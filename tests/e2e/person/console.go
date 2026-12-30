package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

const (
	// consoleHost is the host of the console of the local installation, and the only origin whose calls it takes.
	consoleHost   = "sluis-console.dev.local.test"
	consoleOrigin = "https://" + consoleHost
	consolePeople = "PeopleService"
	consoleSelf   = "OperatorService"
)

// consolePage is a page of the console in one browser, as far as the API sees it: the cookies of the console's host and the headers
// that a browser and the bundle put on a call. It holds no token, for a page gets none.
type consolePage struct {
	s      *session
	hc     *http.Client
	origin string
}

// newConsolePage opens the console in the browser of s, whose sign-in then ends at the console's host.
func newConsolePage(s *session) (*consolePage, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	hc := *s.hc
	hc.Jar = jar
	s.driver.Stop = func(u *url.URL) bool { return u.Hostname() == consoleHost }
	return &consolePage{s: s, hc: &hc, origin: consoleOrigin}, nil
}

// call makes one call of the API. A refusal is an error with the reason that the page gets, and nothing else is read of it.
func (c *consolePage) call(ctx context.Context, service, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, consoleOrigin+"/api/sluis.console.v2alpha1."+service+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sluis-Console-Api", "1")
	req.Header.Set("Origin", c.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		return fmt.Errorf("%s: the answer may be kept", method)
	}
	if res.StatusCode != http.StatusOK {
		var p struct {
			Reason string `json:"reason"`
		}
		if res.Header.Get("Content-Type") != "application/problem+json" || json.Unmarshal(b, &p) != nil || p.Reason == "" {
			return fmt.Errorf("%s: status %d with no reason", method, res.StatusCode)
		}
		return &consoleRefusal{method: method, reason: p.Reason, status: res.StatusCode}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: the answer is not JSON: %w", method, err)
	}
	return nil
}

// copied is another browser that has a copy of the cookies of the console, as somebody who took them would.
func (c *consolePage) copied() (*consolePage, error) {
	at, err := url.Parse(consoleOrigin + "/")
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	taken := c.hc.Jar.Cookies(at)
	if len(taken) == 0 {
		return nil, errors.New("the browser holds no cookie of the console")
	}
	for _, k := range taken {
		k.Path, k.Secure = "/", true
	}
	jar.SetCookies(at, taken)
	hc := *c.hc
	hc.Jar = jar
	return &consolePage{s: c.s, hc: &hc, origin: c.origin}, nil
}

// consoleRefusal is a refusal of the API, with the reason that the page acts on.
type consoleRefusal struct {
	method, reason string
	status         int
}

func (r *consoleRefusal) Error() string { return r.method + ": refused with " + r.reason }

// wantRefusal wants err to be a refusal for that reason.
func wantRefusal(err error, reason string) error {
	var r *consoleRefusal
	if errors.As(err, &r) && r.reason == reason {
		return nil
	}
	if err == nil {
		return fmt.Errorf("want a refusal with %s, got an answer", reason)
	}
	return fmt.Errorf("want a refusal with %s: %w", reason, err)
}

// signIn goes the way of the page: StartSignIn, the sign-in of sluis, the page /callback and FinishSignIn.
func (c *consolePage) signIn(ctx context.Context, again bool) error {
	var start struct {
		URL string `json:"url"`
	}
	if err := c.call(ctx, consoleSelf, "StartSignIn", map[string]bool{"again": again}, &start); err != nil {
		return err
	}
	back, err := c.s.driver.Authorize(ctx, start.URL, c.s.creds)
	if err != nil {
		return err
	}
	if err := c.page(ctx, back.String()); err != nil {
		return err
	}
	q := back.Query()
	if q.Get("code") == "" {
		return fmt.Errorf("the sign-in at the console ended with %q and no code", q.Get("error"))
	}
	return c.call(ctx, consoleSelf, "FinishSignIn", map[string]string{"code": q.Get("code"), "state": q.Get("state"), "iss": q.Get("iss")}, nil)
}

// page wants an address of the console to be its page, with the policy that keeps every other script out.
func (c *consolePage) page(ctx context.Context, address string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return err
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	csp := res.Header.Get("Content-Security-Policy")
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") || !bytes.Contains(b, []byte("<html")) {
		return fmt.Errorf("the console's %s answered %d and no page", req.URL.Path, res.StatusCode)
	}
	if !strings.HasPrefix(csp, "default-src 'none'; script-src 'self';") || strings.Contains(csp, "unsafe") || res.Header.Get("Cache-Control") != "no-store" {
		return fmt.Errorf("the console's page has the policy %q and Cache-Control %q", csp, res.Header.Get("Cache-Control"))
	}
	return nil
}

// consolePerson is somebody as ListPeople and GetPerson show them.
type consolePerson struct {
	Account string `json:"account"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	You     bool   `json:"you"`
	Blocked string `json:"blocked"`
	Hold    *struct {
		Reason     string `json:"reason"`
		HeldByName string `json:"heldByName"`
	} `json:"hold"`
}

// person reads somebody twice, from the list of everybody and by their account, and wants both to say the same.
func (c *consolePage) person(ctx context.Context, account string) (*consolePerson, error) {
	var out struct {
		People []consolePerson `json:"people"`
	}
	if err := c.call(ctx, consolePeople, "ListPeople", struct{}{}, &out); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(out.People, func(p consolePerson) bool { return p.Account == account })
	if i < 0 {
		return nil, fmt.Errorf("the console lists %d people and not the one who signed in", len(out.People))
	}
	var one struct {
		Person consolePerson `json:"person"`
	}
	if err := c.call(ctx, consolePeople, "GetPerson", map[string]string{"person": account}, &one); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(one.Person, out.People[i]) {
		return nil, errors.New("the console shows a person by account in another way than in the list")
	}
	return &one.Person, nil
}

// knowsWho wants the console to say who its operator is, to mark them, and nobody else, as "you", and to know a person whom nobody
// has seen no better than one whom the operator may not see.
func (c *consolePage) knowsWho(ctx context.Context, self, other string) error {
	var me struct {
		Accounts     []string  `json:"accounts"`
		Name         string    `json:"name"`
		Email        string    `json:"email"`
		ProvedAt     time.Time `json:"provedAt"`
		FreshUntil   time.Time `json:"freshUntil"`
		EndsAt       time.Time `json:"endsAt"`
		Installation string    `json:"installation"`
	}
	if err := c.call(ctx, consoleSelf, "WhoAmI", struct{}{}, &me); err != nil {
		return err
	}
	if !slices.Equal(me.Accounts, []string{self}) || me.Name == "" || me.Email != "alice@example.test" || "https://"+me.Installation != issuer {
		return fmt.Errorf("the console says that %d accounts are signed in at %q (a name: %v, the address of the user: %v)", len(me.Accounts), me.Installation, me.Name != "", me.Email == "alice@example.test")
	}
	if now := time.Now(); me.FreshUntil.Before(now) || me.FreshUntil.Sub(me.ProvedAt) != 15*time.Minute || !me.EndsAt.After(now) {
		return fmt.Errorf("the console says that the operator proved who they are at %v, may act until %v and is signed in until %v", me.ProvedAt, me.FreshUntil, me.EndsAt)
	}
	for account, you := range map[string]bool{self: true, other: false} {
		p, err := c.person(ctx, account)
		if err != nil {
			return err
		}
		if p.You != you || p.Name == "" || p.Email == "" || p.Blocked != "BLOCKED_NO" {
			return fmt.Errorf("the console shows a person as you=%v (want %v), %s, with a name: %v", p.You, you, p.Blocked, p.Name != "")
		}
	}
	return wantRefusal(c.call(ctx, consolePeople, "GetPerson", map[string]string{"person": "workforce/nobody"}, nil), "REASON_NOT_ALLOWED")
}

// consoleProgram is a program as the console shows it.
type consoleProgram struct {
	Client string `json:"client"`
	Name   string `json:"name"`
}

// showsNames wants the sign-ins and the agents of person, who is signed in in the browser of s, to have the names that people are shown.
// It lets the example agent in and ends it in two steps, the first of which says how long a token of it still works.
func (c *consolePage) showsNames(ctx context.Context, person string, s *session) error {
	a, back, err := s.consent(ctx, "allow")
	if err != nil {
		return err
	}
	status, b, err := s.post(ctx, a.token, url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")},
		"redirect_uri": {a.redirect}, "code_verifier": {a.verifier}, "client_id": {agentID}})
	var tokens struct {
		Refresh string `json:"refresh_token"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(b, &tokens) != nil || tokens.Refresh == "" {
		return fmt.Errorf("the agent got no token (status %d): %w", status, err)
	}

	type program struct {
		Program consoleProgram `json:"program"`
	}
	var list struct {
		List    string `json:"list"`
		SignIns []struct {
			Sessions int       `json:"sessions"`
			Programs []program `json:"programs"`
		} `json:"signIns"`
		Agents []struct {
			Number  int            `json:"number"`
			Program consoleProgram `json:"program"`
			Service consoleProgram `json:"service"`
			May     []struct {
				Scope   string `json:"scope"`
				Text    string `json:"text"`
				Changes bool   `json:"changes"`
			} `json:"may"`
		} `json:"agents"`
	}
	if err := c.call(ctx, consolePeople, "ListSignIns", map[string]string{"person": person}, &list); err != nil {
		return err
	}
	named := false
	for _, in := range list.SignIns {
		if in.Sessions < len(in.Programs) {
			return fmt.Errorf("a sign-in has %d programs and %d sessions of programs", len(in.Programs), in.Sessions)
		}
		named = named || slices.Contains(in.Programs, program{consoleProgram{Client: "console", Name: "The console"}})
	}
	if !named {
		return errors.New("the operator's own sign-ins do not show the console by its name")
	}
	// The newest agent session is the first of the list.
	if len(list.Agents) == 0 || list.Agents[0].Program != (consoleProgram{Client: agentID, Name: "Example agent"}) ||
		list.Agents[0].Service != (consoleProgram{Client: audience, Name: "Example database"}) || len(list.Agents[0].May) != 2 {
		return fmt.Errorf("the agent is not shown by its name, with its service: %+v", list.Agents)
	}
	if may := list.Agents[0].May[1]; may.Scope != "example.write" || may.Text != "Change the data of the example database" || !may.Changes {
		return fmt.Errorf("what the agent may do is shown as %+v", may)
	}

	var shown struct {
		Handle        string    `json:"handle"`
		TokensWorkFor string    `json:"tokensWorkFor"`
		Agents        []program `json:"agents"`
	}
	if err := c.call(ctx, consolePeople, "PrepareEnd", map[string]any{"person": person, "agent": list.Agents[0].Number, "list": list.List}, &shown); err != nil {
		return err
	}
	if d, err := time.ParseDuration(shown.TokensWorkFor); err != nil || d <= 0 || d > time.Hour || len(shown.Agents) != 1 || shown.Agents[0].Program.Name != "Example agent" {
		return fmt.Errorf("the first step shows %+v and says that a token works for %q", shown.Agents, shown.TokensWorkFor)
	}
	if err := c.call(ctx, consolePeople, "ConfirmEnd", map[string]string{"person": person, "handle": shown.Handle}, nil); err != nil {
		return err
	}
	status, b, err = s.post(ctx, a.token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}, "client_id": {agentID}})
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(b), "invalid_grant") {
		return fmt.Errorf("the refresh of the ended agent answered %d, want 400 invalid_grant: %w", status, err)
	}
	return nil
}

// signsOut ends the sign-in at the console, also for somebody who has a copy of its cookie.
func (c *consolePage) signsOut(ctx context.Context) error {
	taken, err := c.copied()
	if err != nil {
		return err
	}
	// The copy is as good as the cookie until then, or the refusal below would prove nothing.
	if err := taken.call(ctx, consolePeople, "ListPeople", struct{}{}, nil); err != nil {
		return fmt.Errorf("the copy of the cookie before the sign-out: %w", err)
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := c.call(ctx, consoleSelf, "SignOut", struct{}{}, &out); err != nil {
		return err
	}
	if out.URL != issuer+"/signout" {
		return fmt.Errorf("the sign-out goes on at %q", out.URL)
	}
	for name, p := range map[string]*consolePage{"the browser": c, "a copy of the cookie": taken} {
		if err := wantRefusal(p.call(ctx, consoleSelf, "WhoAmI", struct{}{}, nil), "REASON_SIGNED_OUT"); err != nil {
			return fmt.Errorf("%s after the sign-out: %w", name, err)
		}
		if err := wantRefusal(p.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_SIGNED_OUT"); err != nil {
			return fmt.Errorf("%s after the sign-out: %w", name, err)
		}
	}
	return nil
}

// withoutConsole takes `console_client` out of the Boundary of the run, wants the console to say that this installation has none, and
// puts it back.
func (c *consolePage) withoutConsole(ctx context.Context, cfg *config) (err error) {
	raw, err := os.ReadFile(filepath.Join(cfg.root, "tests", "installations", "local", "config", "boundary.json"))
	if err != nil {
		return err
	}
	var boundary map[string]map[string]any
	if err := json.Unmarshal(raw, &boundary); err != nil {
		return err
	}
	delete(boundary["default"], "console_client")
	if raw, err = json.Marshal(boundary); err != nil {
		return err
	}
	file := filepath.Join(cfg.root, ".cache", "local", "boundary.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		return err
	}
	// The run goes on with a console, so its way back is a part of the step and not a cleanup that may fail in silence.
	defer func() {
		back := errors.Join(os.Remove(file), cfg.reseed(context.WithoutCancel(ctx)))
		if back == nil {
			back = c.untilConsole(ctx, func(err error) bool { return err == nil })
		}
		if back != nil {
			err = errors.Join(err, fmt.Errorf("the console of the run did not come back: %w", back))
		}
	}()
	if err := cfg.reseed(ctx); err != nil {
		return err
	}
	none := func(err error) bool {
		var r *consoleRefusal
		return errors.As(err, &r) && r.status == http.StatusNotImplemented && r.reason == "REASON_FAILED"
	}
	if err := c.untilConsole(ctx, none); err != nil {
		return err
	}
	for service, method := range map[string]string{consoleSelf: "WhoAmI", consolePeople: "ListPeople"} {
		if err := c.call(ctx, service, method, struct{}{}, nil); !none(err) {
			return fmt.Errorf("without console_client %s answered %w, want 501", method, err)
		}
	}
	return nil
}

// untilConsole calls StartSignIn, which needs no sign-in, until its answer is as wanted: the console reads its declaration again after
// some seconds.
func (c *consolePage) untilConsole(ctx context.Context, wanted func(error) bool) error {
	for deadline := time.Now().Add(keyedWait); ; time.Sleep(time.Second) {
		err := c.call(ctx, consoleSelf, "StartSignIn", struct{}{}, nil)
		if wanted(err) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("the console did not take its new declaration within %s; it answered: %w", keyedWait, err)
		}
	}
}

// consoleOperates is the console (ADR 0111) through its API, without a browser: alice, whom the local policy makes the operator, signs
// in at the console, sees bob, ends everything of bob in two steps, blocks bob in two steps and lifts the block. It leaves bob released,
// and the installation with its console, which it takes away for a moment at the end.
func consoleOperates(ctx context.Context, cfg *config) error {
	bob, err := cfg.upstreamPerson("bob")
	if err != nil {
		return err
	}
	alice, err := cfg.upstreamPerson("alice")
	if err != nil {
		return err
	}
	var browsers [2]*session
	for i, user := range []string{"alice", "bob"} {
		s, err := newSession(cfg, user)
		if err != nil {
			return err
		}
		defer s.close()
		browsers[i] = s
	}
	held := browsers[1]
	if _, err := held.login(ctx); err != nil {
		return err
	}
	c, err := newConsolePage(browsers[0])
	if err != nil {
		return err
	}

	// Nobody is signed in, and a page of another host gets nothing at all.
	if err := c.page(ctx, consoleOrigin+"/people"); err != nil {
		return err
	}
	if err := wantRefusal(c.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_SIGNED_OUT"); err != nil {
		return fmt.Errorf("without a sign-in: %w", err)
	}
	other := *c
	other.origin = issuer
	if err := wantRefusal(other.call(ctx, consoleSelf, "StartSignIn", struct{}{}, nil), "REASON_NOT_ALLOWED"); err != nil {
		return fmt.Errorf("a page of the issuer's host: %w", err)
	}
	if err := c.signIn(ctx, false); err != nil {
		return fmt.Errorf("the sign-in at the console: %w", err)
	}
	if err := wantRefusal(other.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_NOT_ALLOWED"); err != nil {
		return fmt.Errorf("a page of the issuer's host, with the cookie: %w", err)
	}
	if err := c.call(ctx, consoleSelf, "WhoAmI", struct{}{}, nil); err != nil {
		return err
	}
	fmt.Println("an operator signs in at the console, and a call from another host is refused")

	// What a dangerous call needs is a sign-in of the last minutes, so the operator proves who they are once more.
	if err := c.signIn(ctx, true); err != nil {
		return fmt.Errorf("signing in again: %w", err)
	}
	if err := c.knowsWho(ctx, alice, bob); err != nil {
		return err
	}
	if err := c.showsNames(ctx, alice, browsers[0]); err != nil {
		return err
	}
	fmt.Println("the console knows its operator, and shows programs, agents and what they may do in the words that people are shown")
	if err := c.endsAll(ctx, bob, held); err != nil {
		return err
	}
	fmt.Println("the operator ends every sign-in of another person in two steps, whose refresh is then refused")

	if err := c.holds(ctx, bob, alice, held); err != nil {
		return err
	}
	fmt.Println("the operator blocks another person in two steps, whose sign-in is then refused, and lifts the block")

	if err := c.signsOut(ctx); err != nil {
		return err
	}
	fmt.Println("the operator signs out of the console, and a copy of the cookie gives nothing any more")

	// Bob holds no grant of an operator, so the client of the console gives no code for them.
	b, err := newConsolePage(held)
	if err != nil {
		return err
	}
	if err := b.signIn(ctx, false); err == nil {
		return errors.New("a person without the grant signed in at the console")
	}
	if err := wantRefusal(b.call(ctx, consolePeople, "ListPeople", struct{}{}, nil), "REASON_SIGNED_OUT"); err != nil {
		return err
	}

	if err := c.withoutConsole(ctx, cfg); err != nil {
		return fmt.Errorf("an installation without a console: %w", err)
	}
	fmt.Println("an installation that names no console_client answers every call of the console with 501")
	return nil
}

// endsAll shows and ends everything of person, whose refresh is then refused.
func (c *consolePage) endsAll(ctx context.Context, person string, held *session) error {
	var list struct {
		SignIns []json.RawMessage `json:"signIns"`
	}
	if err := c.call(ctx, consolePeople, "ListSignIns", map[string]string{"person": person}, &list); err != nil {
		return err
	}
	if len(list.SignIns) == 0 {
		return errors.New("the console lists no sign-in of a person who is signed in")
	}
	var shown struct {
		Handle      string `json:"handle"`
		SessionsEnd int    `json:"sessionsEnd"`
	}
	if err := c.call(ctx, consolePeople, "PrepareEnd", map[string]any{"person": person, "all": true}, &shown); err != nil {
		return err
	}
	if shown.Handle == "" || shown.SessionsEnd == 0 {
		return fmt.Errorf("the first step shows %d sessions that end", shown.SessionsEnd)
	}
	if err := wantRefusal(c.call(ctx, consolePeople, "ConfirmHold", map[string]string{"person": person, "handle": shown.Handle}, nil), "REASON_OUTDATED"); err != nil {
		return fmt.Errorf("the handle of an ending as one of a block: %w", err)
	}
	confirm := map[string]string{"person": person, "handle": shown.Handle}
	var ended struct {
		SessionsEnded int  `json:"sessionsEnded"`
		Incomplete    bool `json:"incomplete"`
	}
	if err := c.call(ctx, consolePeople, "ConfirmEnd", confirm, &ended); err != nil {
		return err
	}
	if ended.SessionsEnded < shown.SessionsEnd || ended.Incomplete {
		return fmt.Errorf("the second step ended %d of %d sessions (incomplete: %v)", ended.SessionsEnded, shown.SessionsEnd, ended.Incomplete)
	}
	if err := held.refused(ctx); err != nil {
		return fmt.Errorf("the refresh after the ending: %w", err)
	}
	return nil
}

// holds blocks person, sees the block and lifts it. The operator cannot block themselves.
func (c *consolePage) holds(ctx context.Context, person, self string, held *session) error {
	const reason = "smoke: a block from the console"
	if err := wantRefusal(c.call(ctx, consolePeople, "PrepareHold", map[string]string{"person": self, "reason": reason}, nil), "REASON_SELF"); err != nil {
		return fmt.Errorf("the operator on themselves: %w", err)
	}
	var shown struct {
		Handle string `json:"handle"`
	}
	if err := c.call(ctx, consolePeople, "PrepareHold", map[string]string{"person": person, "reason": reason}, &shown); err != nil {
		return err
	}
	if err := c.call(ctx, consolePeople, "ConfirmHold", map[string]string{"person": person, "handle": shown.Handle}, nil); err != nil {
		return err
	}
	if err := held.signInRefused(ctx); err != nil {
		return err
	}
	p, err := c.person(ctx, person)
	if err != nil {
		return err
	}
	if p.Blocked != "BLOCKED_YES" || p.Hold == nil || p.Hold.Reason != reason || p.Hold.HeldByName == "" {
		return errors.New("the console does not show the block, its reason and the name of the operator who set it")
	}
	if err := c.call(ctx, consolePeople, "Release", map[string]string{"person": person}, nil); err != nil {
		return err
	}
	if err := held.newLogin(ctx); err != nil {
		return fmt.Errorf("the sign-in after the block: %w", err)
	}
	return nil
}
