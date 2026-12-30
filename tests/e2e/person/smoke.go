package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"sluis.id/kits/go/subject"
)

// services the smoke needs healthy before it starts.
var services = []string{"policy", "signer", "key", "store", "writer", "entry", "forwarder", "rqlite", "session", "exchange", "console",
	"adapter-upstream-oidc", "idp-loopback", "drv-key-software", "drv-writer-spool", "drv-writer-fs"}

// wanted are the records of the run that must be in the log: one for every step of the person's path (PLAN.md §2, "M2":
// every step is audited). An event is its action name in the audit catalogue.
var wanted = []string{
	"entry.authorize", "session.authorize", "upstream.begin", "entry.callback", "upstream.complete", "session.signin",
	"entry.token", "session.token", "session.refresh", "entry.device_authorization", "entry.device", "entry.device_decision", "session.device_issue",
	"session.device_show", "session.device_approve", "entry.signout", "session.signout", "entry.sessions", "entry.userinfo", "session.userinfo", "entry.revoke", "session.chain.end", "policy.decide", "signer.sign", "key.sign", "exchange.token", "exchange.refused",
	"entry.agent_consent", "session.consent_show", "session.consent_deny", "session.consent_approve",
	"entry.sessions_api", "session.list", "session.end",
	"entry.persons_api", "person.hold", "person.release", "person.holds", "person.passkeys", "person.passkey_remove",
	"entry.console_api", "person.list",
}

// smoke runs the M2 proof. With PERSON_TRACE set, a failure also prints the failed steps of the audit log (their closed
// reasons), which is where a refusal of an actor is recorded.
func smoke() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	var from int64
	err = smokeRun(cfg, &from)
	if err != nil && os.Getenv("PERSON_TRACE") != "" && !remote {
		cfg.diagnose(from)
	}
	return err
}

// diagnose prints the failed steps among the records since entry `from`.
func (c *config) diagnose(from int64) {
	time.Sleep(batchWait / 2)
	dir, err := os.MkdirTemp("", "person-diag-")
	if err != nil {
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	_ = os.Chmod(dir, 0o755) //nolint:gosec // the indexer's uid must enter the copy
	if c.copyLog(dir) != nil {
		return
	}
	ev, err := c.events(dir, from)
	if err != nil {
		fmt.Fprintln(os.Stderr, "diagnose:", err)
		return
	}
	for _, r := range ev.Records {
		if r.Status != "" && r.Status != "Success" || r.Reason != "" {
			fmt.Fprintf(os.Stderr, "diagnose: %s by %s: %s %s\n", r.Event, r.Actor, r.Status, r.Reason)
		}
	}
}

func smokeRun(cfg *config, fromOut *int64) error {
	var err error
	if remote {
		skipped("the health check of the services", "it reads the installation's containers")
	} else if err := cfg.requireHealthy(); err != nil {
		return err
	}
	s, err := newSession(cfg, "alice")
	if err != nil {
		return err
	}
	defer s.close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	logCopy, err := os.MkdirTemp("", "person-log-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(logCopy) }()
	if err := os.Chmod(logCopy, 0o755); err != nil { //nolint:gosec // the indexer's uid must enter the copy
		return err
	}
	// The records of this run are the entries after the log's size now.
	from := fromOut
	if !remote {
		if err := cfg.copyLog(logCopy); err == nil {
			if *from, err = logSize(logCopy); err != nil {
				return err
			}
		}
	}

	var jwks jose.JSONWebKeySet
	if err := getJSON(ctx, s.hc, issuer+"/jwks", &jwks); err != nil {
		return err
	}

	// --- 1. The sign-in: sluis login, through the forwarder, entry, session, the adapter and the identity provider.
	fmt.Println("== 1. sluis login --issuer " + issuer + " (alice: password and TOTP, filled in by the harness)")
	out, err := s.login(ctx)
	if err != nil {
		return fmt.Errorf("sluis login: %w", err)
	}
	fmt.Println("cli:           " + out)
	idt, err := s.idToken(ctx)
	if err != nil {
		return fmt.Errorf("the ID token: %w", err)
	}
	idHdr, idClaims, err := parseToken(idt)
	if err != nil {
		return err
	}
	if err := checkIDToken(idClaims); err != nil {
		return err
	}
	kid, err := verifyToken(idt, &jwks)
	if err != nil {
		return fmt.Errorf("the ID token: %w", err)
	}
	fmt.Println("\nID token (the claims; the signature is not shown)")
	printToken(idHdr, idClaims)
	fmt.Printf("signature:     ES384, verified with kid %s from %s/jwks (the forwarder, trusting only the harness CA)\n", kid, issuer)

	loginAT, err := s.cachedAccessToken()
	if err != nil {
		return err
	}
	_, atClaims, err := parseToken(loginAT)
	if err != nil {
		return err
	}
	fmt.Printf("\naccess token of the sign-in (client %s): groups %v\n", cliID, atClaims["groups"])
	if err := s.userinfo(ctx, loginAT, idt, idClaims); err != nil {
		return fmt.Errorf("UserInfo: %w", err)
	}

	if exchangeRuns() {
		if err := s.exchangeSteps(ctx, &jwks, idClaims, atClaims, loginAT); err != nil {
			return err
		}
	} else {
		skipped("2. sluis token --audience "+audience+" and 2b. the confidential client's exchange", "they need the exchange service (SLUIS_E2E_EXCHANGE=1 runs them)")
	}

	// --- 2c. What a client asks of the authentication: prompt and max_age, against the identity provider.
	if err := s.prompts(ctx); err != nil {
		return err
	}

	// --- 2d. Revocation: a session of its own, ended by its refresh token, next to the CLI's.
	fmt.Println("\n== 2d. POST /revoke (RFC 7009)")
	if err := s.revocation(ctx); err != nil {
		return fmt.Errorf("revocation: %w", err)
	}

	// --- 2d'. A confidential client that signs in place of sending a secret (RFC 7523).
	fmt.Println("\n== 2d'. private_key_jwt")
	if remote {
		skipped("2d'. private_key_jwt", "it declares a client, which the run can only do in an installation of its own")
	} else if err := s.assertionClient(ctx, loginAT); err != nil {
		return fmt.Errorf("private_key_jwt: %w", err)
	}

	// --- 2d''. A sign-in that names a resource (RFC 8707).
	fmt.Println("\n== 2d''. a sign-in for a resource")
	if remote {
		skipped("2d''. a sign-in for a resource", "the resource is declared in the local installation's configuration")
	} else if err := s.resource(ctx, &jwks); err != nil {
		return fmt.Errorf("resource: %w", err)
	}

	// --- 2d'''. An agent client gets the consent page; denied, it gets nothing; allowed, it gets an agent session, which it
	// refreshes, also after the person signed out, until the person ends it.
	fmt.Println("\n== 2d'''. the sign-in of an agent client")
	if remote {
		skipped("2d'''. the sign-in of an agent client", "the client is declared in the local installation's configuration")
	} else if err := s.agent(ctx, &jwks); err != nil {
		return fmt.Errorf("agent client: %w", err)
	}

	// --- 2e. The CLI's sign-out: the last step that needs its session.
	fmt.Println("\n== 2e. sluis logout")
	if err := s.logout(ctx); err != nil {
		return err
	}

	// --- 2f. A device signs in: sluis login --device, approved on the page in the person's browser (RFC 8628).
	fmt.Println("\n== 2f. sluis login --device")
	if err := s.deviceLogin(ctx); err != nil {
		return fmt.Errorf("sluis login --device: %w", err)
	}

	// --- 2g. The person signs the browser out: the device's refresh token ends with it.
	fmt.Println("\n== 2g. sign-out of the browser, started by an application (/end_session)")
	if err := s.signOut(ctx); err != nil {
		return fmt.Errorf("sign-out: %w", err)
	}

	// --- 2h. The person's own sign-ins: two browsers, one ends the other, then everywhere.
	fmt.Println("\n== 2h. the person's sign-ins (/sessions)")
	if remote {
		skipped("2h. the person's sign-ins", "it signs the account out everywhere")
	} else if err := ownSessions(ctx, cfg); err != nil {
		return fmt.Errorf("own sessions: %w", err)
	}

	// --- 2i. The operator's surface over another person's sign-ins (sluis sessions).
	fmt.Println("\n== 2i. sluis sessions: an operator lists and ends the sign-ins of another person")
	if remote {
		skipped("2i. sluis sessions", "it needs a second test user and signs that account out everywhere")
	} else if err := operatorSessions(ctx, cfg); err != nil {
		return fmt.Errorf("sluis sessions: %w", err)
	}

	// --- 2j. The operator holds another person and releases them (sluis persons).
	fmt.Println("\n== 2j. sluis persons: an operator holds and releases another person")
	if remote {
		skipped("2j. sluis persons", "it needs a second test user and holds that account")
	} else if err := operatorHolds(ctx, cfg); err != nil {
		return fmt.Errorf("sluis persons: %w", err)
	}

	// --- 2k. Root on the node holds the only operator and releases them (sluis persons --local).
	fmt.Println("\n== 2k. sluis persons --local: root on the node holds and releases the only operator")
	if remote {
		skipped("2k. sluis persons --local", "it needs root on a node and holds the operator's account")
	} else if err := rootHolds(ctx, cfg); err != nil {
		return fmt.Errorf("sluis persons --local: %w", err)
	}

	// --- 2l. The operator removes one of two passkeys of another person, and root the last (sluis persons remove-passkey).
	fmt.Println("\n== 2l. sluis persons remove-passkey: an operator removes one passkey of another person")
	if remote {
		skipped("2l. sluis persons remove-passkey", "it needs a second test user, whose passkeys it removes")
	} else if err := operatorRemovesPasskey(ctx, cfg); err != nil {
		return fmt.Errorf("sluis persons remove-passkey: %w", err)
	}

	// --- 2m. The console: an operator signs in there and acts on another person, through the API that its pages call.
	fmt.Println("\n== 2m. the console: an operator signs in, ends the sign-ins of another person and blocks them")
	if remote {
		skipped("2m. the console", "it needs a second test user and blocks that account")
	} else if err := consoleOperates(ctx, cfg); err != nil {
		return fmt.Errorf("the console: %w", err)
	}

	if remote {
		skipped("3. the records of every step in the audit log", "it reads the writer's volume and containers")
		skipped("sluis audit verify", "it needs a copy of the writer's volume and its log")
		fmt.Println("\nsmoke: the remote steps that ran passed; the skipped ones above did not run, so this is not the M2 proof")
		return nil
	}
	return auditTrail(cfg, logCopy, *from, wanted, "smoke: M2 passed")
}

// exchangeRuns says whether the steps that need the exchange service run: always locally, on request elsewhere.
func exchangeRuns() bool { return !remote || os.Getenv("SLUIS_E2E_EXCHANGE") == "1" }

// exchangeSteps are steps 2 and 2b: the CLI's exchange, and the same exchange as a confidential client.
func (s *session) exchangeSteps(ctx context.Context, jwks *jose.JSONWebKeySet, idClaims, atClaims map[string]any, loginAT string) error {
	// --- 2. The exchange: sluis token --audience example-db.
	fmt.Println("\n== 2. sluis token --audience " + audience + " (exchange, RFC 8693)")
	tok, err := s.token(ctx, audience)
	if err != nil {
		return fmt.Errorf("sluis token: %w", err)
	}
	xHdr, xClaims, err := parseToken(tok)
	if err != nil {
		return err
	}
	if err := checkExchanged(xHdr, xClaims, atClaims); err != nil {
		return err
	}
	// RFC 9068 section 2.2: client_id is the client the token is issued to, here the CLI that asked.
	if xClaims["client_id"] != cliID {
		return fmt.Errorf("the CLI's exchanged token has client_id %v, want %s", xClaims["client_id"], cliID)
	}
	kid, err := verifyToken(tok, jwks)
	if err != nil {
		return fmt.Errorf("the exchanged token: %w", err)
	}
	if other, err := s.token(ctx, signInApp); err == nil || other != "" {
		return fmt.Errorf("sluis token gave a token for %s, a sign-in client", signInApp)
	}
	fmt.Println("exchanged token (the claims; the signature is not shown)")
	printToken(xHdr, xClaims)
	fmt.Printf("signature:     ES384, verified with kid %s from %s/jwks\n", kid, issuer)
	// ADR 0019, ADR 0020: both subjects are the person's own subject, so one person has one. A difference is a failure.
	if idClaims["sub"] != xClaims["sub"] {
		return errors.New("the ID token's sub and the exchanged token's sub differ: session and exchange must give the person's own subject")
	}
	fmt.Println("subjects:      the sign-in's sub and the exchanged token's sub are the same person's own subject")

	// --- 2b. The same exchange as a confidential client: its secret authenticates the client that asks (ADR 0022), and
	// the subject token is still the public native client's.
	if remote && os.Getenv(clientSecretEnv) == "" {
		skipped("2b. the confidential client's exchange", clientSecretEnv+" is not set")
		return nil
	}
	fmt.Println("\n== 2b. token exchange as the confidential client " + confidentialClient + " (HTTP Basic)")
	cHdr, cClaims, err := s.confidentialExchange(ctx, loginAT)
	if err != nil {
		return err
	}
	if err := checkExchanged(cHdr, cClaims, atClaims); err != nil {
		return fmt.Errorf("the confidential client's exchange: %w", err)
	}
	if cClaims["sub"] != xClaims["sub"] {
		return errors.New("the confidential client's exchange gave another sub than the CLI's")
	}
	// The token is issued to the client that asked, not to the client of the subject token.
	if cClaims["client_id"] != confidentialClient {
		return fmt.Errorf("the confidential client's exchanged token has client_id %v, want %s", cClaims["client_id"], confidentialClient)
	}
	fmt.Println("client exchange: 200, a token for " + audience + ", the same subject; the subject token was sluis-cli's")
	return nil
}

// auditTrail is the last step of a smoke, the local installation's alone: it reads the writer's volume and containers.
func auditTrail(cfg *config, logCopy string, from int64, wanted []string, passed string) error {
	// --- 3. The audit trail.
	fmt.Println("\n== 3. The audit trail (emitters, spool, writer, fs blob)")
	var ev *eventsOut
	var err error
	deadline := time.Now().Add(batchWait)
	for {
		if err := os.RemoveAll(logCopy); err != nil {
			return err
		}
		if err := os.MkdirAll(logCopy, 0o755); err != nil { //nolint:gosec // as above
			return err
		}
		if err := cfg.copyLog(logCopy); err != nil {
			return err
		}
		ev, err = cfg.events(logCopy, from)
		if err != nil && !strings.Contains(err.Error(), "no checkpoint yet") {
			return fmt.Errorf("the records of this run: %w", err)
		}
		if err == nil && len(missing(ev, wanted)) == 0 {
			break
		}
		if !time.Now().Before(deadline) {
			if err != nil {
				return fmt.Errorf("the log could not be read within %s: %w", batchWait, err)
			}
			return fmt.Errorf("the log (%d entries, %d records of this run) holds no %s record of this run within %s",
				ev.Size, len(ev.Records), strings.Join(missing(ev, wanted), ", "), batchWait)
		}
		time.Sleep(time.Second)
	}
	counts := map[string]int{}
	for _, r := range ev.Records {
		counts[r.Event]++
	}
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		mark := ""
		if slices.Contains(wanted, n) {
			mark = "  (required)"
		}
		fmt.Printf("record:        %-20s x%d%s\n", n, counts[n], mark)
	}
	vk, err := cfg.verifierKey()
	if err != nil {
		return err
	}
	res, err := cfg.verify(vk, logCopy)
	if err != nil {
		return fmt.Errorf("sluis audit verify: %w", err)
	}
	fmt.Println("audit verify: ", res)
	fmt.Println("\n" + passed)
	return nil
}

func missing(ev *eventsOut, wanted []string) []string {
	have := map[string]bool{}
	for _, r := range ev.Records {
		have[r.Event] = true
	}
	var m []string
	for _, w := range wanted {
		if !have[w] {
			m = append(m, w)
		}
	}
	return m
}

// cachedAccessToken is the access token the CLI cached at the sign-in.
func (s *session) cachedAccessToken() (string, error) {
	files, _ := filepath.Glob(filepath.Join(s.home, "sluis", "tokens", "*.json"))
	if len(files) != 1 {
		return "", fmt.Errorf("the CLI's token cache holds %d files, want 1", len(files))
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		return "", err
	}
	var set struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(b, &set) != nil || set.AccessToken == "" {
		return "", errors.New("the CLI's token cache holds no access token")
	}
	return set.AccessToken, nil
}

// isPersonSubject says whether sub is a person's own subject (ADR 0019, "Assigning a subject"): 128 random bits in 26
// characters of lower-case base32. Nothing else is a sub of a person, and no pairwise form exists (decision SB1 A).
func isPersonSubject(sub string) bool {
	kind, ok := subject.Classify(sub)
	return ok && kind == subject.KindPerson
}

// checkIDToken asserts what the sign-in must show (ADR 0017, 0019, 0020): the issuer, the client as audience, a subject
// that is the person's own and not the user name, and an amr that is only RFC 8176 tokens. An acr, if present, is the
// upstream's own; nothing raises it.
func checkIDToken(c map[string]any) error {
	if c["iss"] != issuer || c["aud"] != cliID {
		return fmt.Errorf("the ID token is for iss %v aud %v, want %s and %s", c["iss"], c["aud"], issuer, cliID)
	}
	sub, _ := c["sub"].(string)
	if !isPersonSubject(sub) {
		return errors.New("the ID token's sub is not a person's own subject (128 bits, 26 characters of base32)")
	}
	amr, ok := c["amr"].([]any)
	if !ok || len(amr) == 0 || len(amr) > 16 {
		return errors.New("the ID token has no amr, or more than 16 entries")
	}
	for _, m := range amr {
		if s, _ := m.(string); !regexp.MustCompile(`^[a-z0-9_-]{1,64}$`).MatchString(s) {
			return errors.New("the ID token has an amr entry that is not an RFC 8176 token")
		}
	}
	return nil
}

// checkExchanged asserts what the exchange must show: an at+jwt for the audience, whose groups are the held names in the
// audience's scope alone, a narrowing of the sign-in's.
func checkExchanged(h, c, signIn map[string]any) error {
	if h["typ"] != "at+jwt" || h["alg"] != "ES384" {
		return fmt.Errorf("the exchanged token's header is %v %v, want at+jwt ES384", h["typ"], h["alg"])
	}
	if c["iss"] != issuer || c["aud"] != audience {
		return fmt.Errorf("the exchanged token is for iss %v aud %v", c["iss"], c["aud"])
	}
	if !isPersonSubject(fmt.Sprint(c["sub"])) {
		return errors.New("the exchanged token's sub is not a person's own subject")
	}
	groups := strs(c["groups"])
	wide := strs(signIn["groups"])
	if len(groups) == 0 {
		return errors.New("the exchanged token has no groups")
	}
	for _, g := range groups {
		if !strings.HasPrefix(g, "dev:example-app:") {
			return fmt.Errorf("the exchanged token holds a group %q outside the audience's scope", g)
		}
		if !slices.Contains(wide, g) {
			return fmt.Errorf("the exchanged token holds a group %q the sign-in did not", g)
		}
	}
	if len(groups) >= len(wide) {
		return fmt.Errorf("the groups were not narrowed: %v from %v", groups, wide)
	}
	return nil
}

func strs(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func printToken(h, c map[string]any) {
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	fmt.Printf("header:        %s\nclaims:        %s\n", hb, cb)
}

// requireHealthy fails with the name of every service of the project that is missing or not healthy.
func (c *config) requireHealthy() error {
	out, err := exec.Command("docker", "ps", "--all", "--filter", "label=com.docker.compose.project="+c.project, //nolint:gosec // G204: the project name is the recipe's own
		"--format", `{{.Label "com.docker.compose.service"}} {{.State}} {{.Status}}`).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker is not usable: %s", strings.TrimSpace(string(out)))
	}
	have := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f := strings.SplitN(l, " ", 3); len(f) == 3 {
			have[f[0]] = f[1] + " " + f[2]
		}
	}
	var bad []string
	for _, s := range services {
		st, ok := have[s]
		switch {
		case !ok:
			bad = append(bad, s+" (missing)")
		case !strings.HasPrefix(st, "running") || strings.Contains(st, "unhealthy") || strings.Contains(st, "starting"):
			bad = append(bad, s+" ("+st+")")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("the local installation is not up: %s; run `just local-up`", strings.Join(bad, ", "))
	}
	return nil
}
