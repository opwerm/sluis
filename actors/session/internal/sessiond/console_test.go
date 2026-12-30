//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

const (
	consoleClient   = "operators-console"
	consoleRedirect = "https://console.example.test/callback"
)

// consoles is an env whose caller is the console, with an operator who signed in at it. Its token is the console's, so the calls
// of operators are the console's calls.
type consoles struct {
	*operators
	cookie string
}

func consoleOf(redirects ...string) *configv2alpha1.InstallationClient {
	return &configv2alpha1.InstallationClient{Id: consoleClient, Kind: "public", Redirects: redirects, Requires: []string{testGroup}}
}

// consoleEnv is an env with a console and no sign-in.
func consoleEnv(t *testing.T, change ...func(*options)) *consoles {
	t.Helper()
	e := newEnv(t, func(o *options) {
		o.caller = "console"
		o.boundary.ConsoleClient = consoleClient
		o.extra = []*configv2alpha1.InstallationClient{
			consoleOf(consoleRedirect),
			{Id: "sessions", Kind: "exchange", Requires: []string{testGroup}},
		}
		for _, c := range change {
			c(o)
		}
	})
	e.policy.decide = denyHeld
	return &consoles{operators: &operators{env: e}}
}

func newConsoles(t *testing.T) *consoles {
	t.Helper()
	c := consoleEnv(t)
	c.enter(operatorWho, 0)
	return c
}

func atConsole(r *sessionv2alpha1.AuthorizeRequest) {
	r.ClientId, r.RedirectUri = consoleClient, consoleRedirect
}

// saysMFA is says for a person who used more than one factor.
func (e *env) saysMFA(who string, ago time.Duration) {
	acr := acrMFA
	e.upstream.completeFn = func(*integrationv2alpha1.CompleteRequest) (*integrationv2alpha1.Assertion, error) {
		return &integrationv2alpha1.Assertion{
			Issuer: "https://idp.example.test/realms/test", SubjectClaim: "preferred_username", Subject: who,
			Acr: &acr, Amr: []string{"pwd", "otp", "mfa"}, AmrPresent: true, AuthTime: timestampOf(e.clk.now().Add(-ago)),
		}, nil
	}
}

func (c *consoles) redeemAtConsole(code string, p authorizeParams) (string, error) {
	res, err := c.console.ConsoleSignIn(context.Background(), connect.NewRequest(&sessionv2alpha1.ConsoleSignInRequest{
		Code: code, RedirectUri: p.req.GetRedirectUri(), CodeVerifier: p.verifier,
	}))
	if err != nil {
		return "", err
	}
	return res.Msg.GetSetCookie(), nil
}

// signInAtConsole signs who in at the console in a new browser, and gives the value of the cookie.
func (c *consoles) signInAtConsole(who string, ago time.Duration) (*sessionsTab, string) {
	c.t.Helper()
	c.saysMFA(who, ago)
	p := &pageBrowser{browser: &browser{e: c.env}}
	code, params := p.signIn(atConsole)
	set, err := c.redeemAtConsole(code, params)
	if err != nil {
		c.t.Fatalf("ConsoleSignIn: %v", err)
	}
	v, _, _ := strings.Cut(strings.TrimPrefix(set, sessiond.ConsoleCookie+"="), ";")
	return c.tab(p), v
}

// enter makes who the operator of the console, who authenticated ago.
func (c *consoles) enter(who string, ago time.Duration) {
	c.t.Helper()
	c.browser, c.cookie = c.signInAtConsole(who, ago)
	c.token = c.mustToken(c.cookie)
	c.clk.advance(time.Second)
}

func (c *consoles) tokenOf(cookie string) (*sessionv2alpha1.OperatorTokenResponse, error) {
	res, err := c.console.OperatorToken(context.Background(), connect.NewRequest(&sessionv2alpha1.OperatorTokenRequest{Cookie: cookie}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (c *consoles) mustToken(cookie string) string {
	c.t.Helper()
	res, err := c.tokenOf(cookie)
	if err != nil {
		c.t.Fatalf("OperatorToken: %v", err)
	}
	return res.GetAccessToken()
}

// sid is the session chain of the operator's sign-in.
func (c *consoles) sid() string { return tokenClaimsOf(c.t, c.token)["sid"].(string) }

// editChain changes the stored chain of a sign-in.
func (e *env) editChain(sid string, edit func(*sessionv2alpha1.SessionChain)) {
	e.t.Helper()
	e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
		c := protoOf(e.t, b, &sessionv2alpha1.SessionChain{})
		edit(c)
		out, err := proto.Marshal(c)
		if err != nil {
			e.t.Fatal(err)
		}
		return out
	})
}

// denyAction is a policy that refuses one action, and a held person.
func denyAction(action string) func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	return func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		if r.GetAction() == action {
			return denyAll(r)
		}
		return denyHeld(r)
	}
}

func wantRefusal(t *testing.T, what string, err error, code connect.Code, word string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want %v %s", what, code, word)
		return
	}
	if c, w := refusalOf(t, err); c != code || w != word {
		t.Errorf("%s: %v %q, want %v %q", what, c, w, code, word)
	}
}

// consoleCalls are the calls of ConsoleService, with nothing in them that can work.
func (e *env) consoleCalls() map[string]func() error {
	ctx, c := context.Background(), e.console
	return map[string]func() error{
		"ConsoleSignIn": func() error {
			_, err := c.ConsoleSignIn(ctx, connect.NewRequest(&sessionv2alpha1.ConsoleSignInRequest{}))
			return err
		},
		"OperatorToken": func() error {
			_, err := c.OperatorToken(ctx, connect.NewRequest(&sessionv2alpha1.OperatorTokenRequest{}))
			return err
		},
		"Operator": func() error {
			_, err := c.Operator(ctx, connect.NewRequest(&sessionv2alpha1.OperatorRequest{}))
			return err
		},
		"ConsoleSignOut": func() error {
			_, err := c.ConsoleSignOut(ctx, connect.NewRequest(&sessionv2alpha1.ConsoleSignOutRequest{}))
			return err
		},
		"GetPerson": func() error {
			_, err := c.GetPerson(ctx, connect.NewRequest(&sessionv2alpha1.GetPersonRequest{}))
			return err
		},
		"PrepareEnd": func() error {
			_, err := c.PrepareEnd(ctx, connect.NewRequest(&sessionv2alpha1.PrepareEndRequest{}))
			return err
		},
		"ConfirmEnd": func() error {
			_, err := c.ConfirmEnd(ctx, connect.NewRequest(&sessionv2alpha1.ConfirmEndRequest{}))
			return err
		},
		"PrepareHold": func() error {
			_, err := c.PrepareHold(ctx, connect.NewRequest(&sessionv2alpha1.PrepareHoldRequest{}))
			return err
		},
		"ConfirmHold": func() error {
			_, err := c.ConfirmHold(ctx, connect.NewRequest(&sessionv2alpha1.ConfirmHoldRequest{}))
			return err
		},
		"PrepareRemovePasskey": func() error {
			_, err := c.PrepareRemovePasskey(ctx, connect.NewRequest(&sessionv2alpha1.PrepareRemovePasskeyRequest{}))
			return err
		},
		"ConfirmRemovePasskey": func() error {
			_, err := c.ConfirmRemovePasskey(ctx, connect.NewRequest(&sessionv2alpha1.ConfirmRemovePasskeyRequest{}))
			return err
		},
	}
}

// Another actor that may call session, such as entry, reaches no call of the console, with a good cookie as little as without.
//
// verifies: REQ-SUBJ-091
func TestOnlyTheConsoleCallsTheConsoleService(t *testing.T) {
	// The caller is entry, which may call every other service of the socket.
	c := consoleEnv(t, func(o *options) { o.caller = "entry" })
	calls := c.consoleCalls()
	if n := sessionv2alpha1.File_sluis_session_v2alpha1_console_proto.Services().ByName("ConsoleService").Methods().Len(); n != len(calls) {
		t.Fatalf("the test knows %d calls and the service has %d", len(calls), n)
	}
	for name, call := range calls {
		if err := call(); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "call") {
			t.Errorf("%s from entry: %v", name, err)
		}
	}
	if n := len(c.records()); n != 0 {
		t.Errorf("%d audit records: a call got past the socket", n)
	}

	// The console itself passes the socket, and is refused by the call alone.
	c = consoleEnv(t)
	for name, call := range c.consoleCalls() {
		err := call()
		if name == "ConsoleSignOut" && err == nil {
			continue // without a cookie nobody is signed in, which is what the call is for
		}
		if _, word := refusalOf(t, err); word == "" || word == "call" {
			t.Errorf("%s from the console: the word is %q", name, word)
		}
	}
}

// The browser gets one sealed cookie for the console's host, and nobody gets a token of the console's client: nothing is signed
// in the sign-in, and the token endpoint refuses the client.
//
// verifies: REQ-SUBJ-090
func TestASignInAtTheConsoleGivesACookieAndNoToken(t *testing.T) {
	c := consoleEnv(t)
	c.saysMFA(operatorWho, 0)
	p := &pageBrowser{browser: &browser{e: c.env}}
	code, params := p.signIn(atConsole)

	r := codeRequest(code, params)
	assertOAuth(t, c.env.token(r), http.StatusBadRequest, "unauthorized_client")
	for name, r := range map[string]*sessionv2alpha1.TokenRequest{
		"refresh": {GrantType: "refresh_token", RefreshToken: strings.Repeat("a", 26) + "." + strings.Repeat("b", 43), ClientId: consoleClient},
		"device":  {GrantType: "urn:ietf:params:oauth:grant-type:device_code", DeviceCode: "a", ClientId: consoleClient},
	} {
		if got := c.env.token(r); got.GetStatus() != http.StatusBadRequest || body(t, got)["error"] != "unauthorized_client" {
			t.Errorf("%s: %d %s", name, got.GetStatus(), got.GetBody())
		}
	}

	set, err := c.redeemAtConsole(code, params)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(set, "; ")
	name, value, _ := strings.Cut(parts[0], "=")
	if name != "__Host-sluis_console" || value == "" || strings.Join(parts[1:], "; ") != "Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800" {
		t.Errorf("Set-Cookie = %q", set)
	}
	if n := len(c.signer.requests()); n != 0 {
		t.Errorf("%d tokens were signed", n)
	}
	// The value is a sealed envelope: it says nothing of the operator or of their session.
	chains := c.store.ids("session-chain", testTenant)
	if len(chains) != 1 {
		t.Fatalf("%d chains", len(chains))
	}
	if raw, _ := base64.RawURLEncoding.DecodeString(value[strings.Index(value, ".")+1:]); strings.Contains(string(raw), chains[0]) || strings.Contains(string(raw), consoleClient) {
		t.Error("the cookie is not sealed")
	}
	if _, err := c.redeemAtConsole(code, params); err == nil {
		t.Error("the code works twice")
	}
}

// The cookie ends no later than its sign-in, and nothing renews that one.
//
// verifies: REQ-SUBJ-090
func TestTheCookieEndsWithItsSignIn(t *testing.T) {
	c := consoleEnv(t, func(o *options) { o.lifetime.HumanSessionAbsolute = durationpb.New(time.Hour) })
	c.saysMFA(operatorWho, 0)
	code, params := (&browser{e: c.env}).signIn(atConsole)
	if set, err := c.redeemAtConsole(code, params); err != nil || !strings.HasSuffix(set, "; Max-Age=3600") {
		t.Errorf("%q %v", set, err)
	}
}

// verifies: REQ-SUBJ-090
func TestASignInAtTheConsoleIsRefused(t *testing.T) {
	signIn := func(c *consoles) (string, authorizeParams) {
		c.saysMFA(operatorWho, 0)
		return (&browser{e: c.env}).signIn(atConsole)
	}
	t.Run("a code that is not the console's", func(t *testing.T) {
		c := consoleEnv(t)
		for name, change := range map[string]func(code *string, p *authorizeParams){
			"no code":           func(code *string, _ *authorizeParams) { *code = "" },
			"another verifier":  func(_ *string, p *authorizeParams) { p.verifier = strings.Repeat("v", 50) },
			"no verifier":       func(_ *string, p *authorizeParams) { p.verifier = "" },
			"another redirect":  func(_ *string, p *authorizeParams) { p.req.RedirectUri = "https://console.example.test/other" },
			"of another client": func(code *string, p *authorizeParams) { *code, *p = c.signIn() },
		} {
			code, p := signIn(c)
			change(&code, &p)
			_, err := c.redeemAtConsole(code, p)
			wantRefusal(t, name, err, connect.CodePermissionDenied, "sign_in")
		}
	})
	t.Run("policy", func(t *testing.T) {
		c := consoleEnv(t)
		code, p := signIn(c)
		c.policy.decide = stepUp
		_, err := c.redeemAtConsole(code, p)
		wantRefusal(t, "step up", err, connect.CodePermissionDenied, "step_up")
		c.policy.decide = nil
		code, p = signIn(c)
		c.policy.decide = denyAll
		_, err = c.redeemAtConsole(code, p)
		wantRefusal(t, "denied", err, connect.CodePermissionDenied, "sign_in")
	})
	t.Run("no console", func(t *testing.T) {
		for name, change := range map[string]func(*options){
			"none named":           func(o *options) { o.boundary.ConsoleClient = "" },
			"not declared":         func(o *options) { o.boundary.ConsoleClient = "nobody" },
			"a confidential":       func(o *options) { o.extra[0].Kind = "confidential" },
			"an exchange client":   func(o *options) { o.extra[0].Kind = "exchange" },
			"an agent":             func(o *options) { o.extra[0].SessionClass = "agent" },
			"two hosts":            func(o *options) { o.extra[0].Redirects = append(o.extra[0].Redirects, "https://other.example.test/") },
			"no redirect":          func(o *options) { o.extra[0].Redirects = nil },
			"on a loopback":        func(o *options) { o.extra[0].Redirects = []string{"http://127.0.0.1/callback"} },
			"on the issuer's host": func(o *options) { o.extra[0].Redirects = []string{testIssuer + ":8443/callback"} },
			// A browser takes these spellings for the same host as another one, so they are compared with nothing.
			"on the issuer's host with a dot": func(o *options) { o.extra[0].Redirects = []string{testIssuer + "./callback"} },
			"on an address":                   func(o *options) { o.extra[0].Redirects = []string{"https://192.0.2.1/callback"} },
			"on an address as a number":       func(o *options) { o.extra[0].Redirects = []string{"https://3221225985/callback"} },
			"on a host in Unicode":            func(o *options) { o.extra[0].Redirects = []string{"https://b\u00fccher.example.test/callback"} },
			"an issuer in Unicode": func(o *options) {
				o.boundary.Issuer, o.extra[0].Redirects = "https://b\u00fccher.example.test", []string{"https://xn--bcher-kva.example.test/callback"}
			},
			"an issuer with a dot": func(o *options) {
				o.boundary.Issuer, o.extra[0].Redirects = "https://console.example.test.", []string{consoleRedirect}
			},
		} {
			c := consoleEnv(t, change)
			_, err := c.redeemAtConsole("a", authorizeParams{req: &sessionv2alpha1.AuthorizeRequest{}})
			wantRefusal(t, name+": sign-in", err, connect.CodeFailedPrecondition, "console")
			_, err = c.tokenOf("a")
			wantRefusal(t, name+": token", err, connect.CodeFailedPrecondition, "console")
		}
	})
}

// The console gets a token of the operator for `sessions` that lives for five minutes, and policy has decided on both: the
// operator at the console, and the console asking for `sessions`.
//
// verifies: REQ-SUBJ-091
func TestTheCookieBecomesATokenOfTheOperator(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	res, err := c.tokenOf(c.cookie)
	if err != nil {
		t.Fatal(err)
	}
	typ, claims := tokenClaims(t, res.GetAccessToken())
	now := c.clk.now()
	if typ != "at+jwt" || claims["aud"] != "sessions" || claims["client_id"] != consoleClient || claims["sub"] != c.chainOf(c.sid()).GetSubject() ||
		claims["iss"] != testIssuer || claims["exp"] != float64(now.Add(5*time.Minute).Unix()) || res.GetExpiresAt().AsTime().Unix() != now.Add(5*time.Minute).Unix() {
		t.Errorf("%s %v, ends %v", typ, claims, res.GetExpiresAt().AsTime())
	}
	reqs := c.policy.requests()
	first, second := reqs[len(reqs)-2], reqs[len(reqs)-1]
	if first.GetAction() != "token.issue" || first.GetClient().GetId() != consoleClient ||
		second.GetAction() != "token.exchange" || second.GetClient().GetId() != "sessions" || second.GetRequester().GetId() != consoleClient {
		t.Errorf("policy was asked %v and %v", first, second)
	}
	if r := c.lastRecord(sessiond.ActionToken); userOf(r) == "" || factsOf(r)["sid"] != c.sid() || r["status_id"] != float64(1) || r["policy"] == nil {
		t.Errorf("record = %s", c.text(sessiond.ActionToken))
	}
	// It works for a list, and until it ends.
	c.token = res.GetAccessToken()
	if l := c.mustList(otherPerson); len(l.GetSignIns()) != 1 {
		t.Errorf("%v", l)
	}
	c.clk.advance(5*time.Minute + time.Second)
	_, err = c.list(otherPerson)
	wantRefusal(t, "after its end", err, connect.CodeUnauthenticated, "token")
	c.token = c.mustToken(c.cookie)
	c.mustList(otherPerson)
}

// The token lives no longer than what the installation allows, or than the sign-in.
//
// verifies: REQ-SUBJ-091
func TestTheTokenOfTheConsoleIsNeverLongerThanItsBounds(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*options)
		want   time.Duration
	}{
		"the access token of the installation": {func(o *options) { o.lifetime.AccessToken = durationpb.New(2 * time.Minute) }, 2 * time.Minute},
		"the cap of the console's client":      {func(o *options) { o.extra[0].TtlCap = durationpb.New(3 * time.Minute) }, 3 * time.Minute},
		"the cap of the audience":              {func(o *options) { o.extra[1].TtlCap = durationpb.New(4 * time.Minute) }, 4 * time.Minute},
		"the end of the sign-in":               {func(o *options) { o.lifetime.HumanSessionAbsolute = durationpb.New(time.Minute) }, time.Minute},
		"an hour":                              {func(o *options) { o.lifetime.AccessToken = durationpb.New(time.Hour) }, 5 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			e := consoleEnv(t, c.change)
			_, cookie := e.signInAtConsole(operatorWho, 0)
			res, err := e.tokenOf(cookie)
			if err != nil {
				t.Fatal(err)
			}
			if got := res.GetExpiresAt().AsTime().Sub(e.clk.now()); got != c.want {
				t.Errorf("it lives %v, want %v", got, c.want)
			}
		})
	}
}

// sealedAs is a cookie value with this content, as session seals one at an address of the kind.
func (e *env) sealedAs(kind string, m proto.Message) string {
	e.t.Helper()
	const id = "abcdefghijklmnopqrstuvwxyz"
	env, err := e.key.sealForTest("cookie", &typev2alpha1.Address{Kind: kind, Id: id}, m)
	if err != nil {
		e.t.Fatal(err)
	}
	return id + "." + base64.RawURLEncoding.EncodeToString(env)
}

// A cookie is taken only as it was sealed, and only for the console it was made for: the same client, host and tenant.
//
// verifies: REQ-SUBJ-091
func TestACookieOfAnotherClientOrHostGivesNoToken(t *testing.T) {
	c := newConsoles(t)
	good := func() *sessionv2alpha1.ConsoleCookie {
		claims := tokenClaimsOf(t, c.token)
		return &sessionv2alpha1.ConsoleCookie{
			ClientId: consoleClient, Host: "console.example.test", Tenant: testTenant, Sid: claims["sid"].(string), Subject: claims["sub"].(string),
		}
	}
	const kind = "console-cookie"
	if _, err := c.tokenOf(c.sealedAs(kind, good())); err != nil {
		t.Fatalf("the cookie that the others differ from: %v", err)
	}
	with := func(f func(*sessionv2alpha1.ConsoleCookie)) string {
		m := good()
		f(m)
		return c.sealedAs(kind, m)
	}
	for name, cookie := range map[string]string{
		"none":                 "",
		"not a sealed value":   "abc",
		"altered":              altered(c.cookie),
		"too long":             c.cookie + strings.Repeat("A", 4096),
		"sealed for a list":    c.sealedAs("session-list", good()),
		"the session cookie":   c.browser.session,
		"of another client":    with(func(m *sessionv2alpha1.ConsoleCookie) { m.ClientId = testClient }),
		"of another host":      with(func(m *sessionv2alpha1.ConsoleCookie) { m.Host = "other.example.test" }),
		"of no host":           with(func(m *sessionv2alpha1.ConsoleCookie) { m.Host = "" }),
		"of another tenant":    with(func(m *sessionv2alpha1.ConsoleCookie) { m.Tenant = "globex" }),
		"of another operator":  with(func(m *sessionv2alpha1.ConsoleCookie) { m.Subject = "somebody" }),
		"of a chain not there": with(func(m *sessionv2alpha1.ConsoleCookie) { m.Sid = strings.Repeat("a", 26) }),
	} {
		_, err := c.tokenOf(cookie)
		wantRefusal(t, name, err, connect.CodeUnauthenticated, "cookie")
	}
	// A chain of the operator at another client is no sign-in at the console.
	_, rt := c.another(operatorWho)
	_, err := c.tokenOf(with(func(m *sessionv2alpha1.ConsoleCookie) { m.Sid = sidOf(rt) }))
	wantRefusal(t, "a chain of another client", err, connect.CodeUnauthenticated, "cookie")
	// One that is longer than any cookie does not reach key@.
	c.key.reset()
	if _, err = c.tokenOf(c.cookie + strings.Repeat("A", 4096)); err == nil || slices.Contains(c.key.called(), "open cookie") {
		t.Errorf("%v after %v", err, c.key.called())
	}
	if c.count(sessiond.ActionToken, "cookie") == 0 || c.count(sessiond.ActionToken, "session_ended") == 0 {
		t.Error("the refusals are not recorded")
	}
}

// When the console moves to another host, every cookie of the old one stops working.
//
// verifies: REQ-SUBJ-091
func TestACookieDiesWithTheHostOfTheConsole(t *testing.T) {
	c := newConsoles(t)
	c.store.put("installation-client", "", consoleClient, consoleOf("https://elsewhere.example.test/callback"))
	_, err := c.restarted().OperatorToken(context.Background(), connect.NewRequest(&sessionv2alpha1.OperatorTokenRequest{Cookie: c.cookie}))
	wantRefusal(t, "the old host", err, connect.CodeUnauthenticated, "cookie")
}

// The cookie is a pointer to a sign-in, and is worth nothing once that has ended in any way.
//
// verifies: REQ-SUBJ-091, REQ-SUBJ-099
func TestASignInThatEndedGivesNoToken(t *testing.T) {
	for name, end := range map[string]func(c *consoles){
		"the operator signed out": func(c *consoles) {
			c.browser.signOutPage()
			if r := c.browser.signOut(); r.GetStatus() != http.StatusOK && r.GetStatus() != http.StatusFound {
				t.Fatalf("sign-out: %d %s", r.GetStatus(), r.GetBody())
			}
		},
		"the chain was deleted":           func(c *consoles) { c.store.remove("session-chain", testTenant, c.sid()) },
		"the browser session was deleted": func(c *consoles) { c.store.remove("browser-session", testTenant, c.browser.id()) },
		"the chain names no browser": func(c *consoles) {
			c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.BrowserSession = "" })
		},
		"the chain is of somebody else": func(c *consoles) {
			c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.Subject = "somebody" })
		},
		"the chain is an agent's": func(c *consoles) { c.setClass(c.sid(), "agent") },
		"the absolute limit": func(c *consoles) {
			c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.EndsAt = timestamppb.New(c.clk.now()) })
		},
		"the idle limit, which none moves": func(c *consoles) { c.clk.advance(8 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			end(c)
			n := len(c.signer.requests())
			_, err := c.tokenOf(c.cookie)
			wantRefusal(t, name, err, connect.CodeUnauthenticated, "cookie")
			if len(c.signer.requests()) != n {
				t.Error("a token was signed")
			}
			if c.count(sessiond.ActionToken, "session_ended") != 1 {
				t.Error("the refusal is not recorded")
			}
			_, err = c.operator(c.cookie)
			wantRefusal(t, "who the operator is, "+name, err, connect.CodeUnauthenticated, "cookie")
			if c.count(sessiond.ActionToken, "session_ended") != 2 {
				t.Error("that refusal is not recorded")
			}
		})
	}
}

// Who may have a token: a person who used more than one factor, whatever policy says; whom policy allows the console and the
// audience `sessions`; and who is not held.
//
// verifies: REQ-SUBJ-091, REQ-SUBJ-099
func TestAnOperatorWhoMayNotGetsNoToken(t *testing.T) {
	exchange := func(answer func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error)) func(*consoles) {
		return func(c *consoles) {
			c.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if r.GetAction() == "token.exchange" && r.GetClient().GetId() == "sessions" && r.GetRequester().GetId() == consoleClient {
					return answer(r)
				}
				return nil, nil //nolint:nilnil // the fake's default answers
			}
		}
	}
	for name, x := range map[string]struct {
		change func(*consoles)
		code   connect.Code
		word   string
		reason string
	}{
		"one factor": {func(c *consoles) {
			c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.Amr = []string{"pwd"} })
		}, connect.CodePermissionDenied, "step_up", "step_up"},
		"no methods stated": {func(c *consoles) {
			c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.Amr, s.AmrPresent = nil, false })
		}, connect.CodePermissionDenied, "step_up", "step_up"},
		"policy refuses the console":                    {func(c *consoles) { c.policy.decide = denyAction("token.issue") }, connect.CodePermissionDenied, "rule", "denied"},
		"policy wants a newer sign-in":                  {func(c *consoles) { c.policy.decide = stepUp }, connect.CodePermissionDenied, "step_up", "step_up"},
		"policy refuses the audience":                   {exchange(denyAll), connect.CodePermissionDenied, "rule", "denied"},
		"policy wants a newer sign-in for the audience": {exchange(stepUp), connect.CodePermissionDenied, "step_up", "step_up"},
		"the audience is not declared":                  {func(c *consoles) { c.store.remove("installation-client", "", "sessions") }, connect.CodeFailedPrecondition, "audience", "resource"},
		"the operator is held, policy or no":            {func(c *consoles) { c.placeHoldOn(c.sid()); c.policy.decide = nil }, connect.CodePermissionDenied, "rule", "held"},
	} {
		t.Run(name, func(t *testing.T) {
			c := consoleEnv(t)
			_, cookie := c.signInAtConsole(operatorWho, 0)
			c.cookie, c.token = cookie, ""
			sid := c.store.ids("session-chain", testTenant)[0]
			// sid() reads the token; there is none yet, so that nothing of `sessions` is cached.
			c.token = signAs(c.signer.signingKey(), fakeKID, "at+jwt", mustJSON(map[string]any{"sid": sid}))
			x.change(c)
			n := len(c.signer.requests())
			_, err := c.tokenOf(cookie)
			wantRefusal(t, name, err, x.code, x.word)
			if len(c.signer.requests()) != n {
				t.Error("a token was signed")
			}
			if c.count(sessiond.ActionToken, x.reason) != 1 {
				t.Errorf("the record has not the reason %s: %s", x.reason, c.text(sessiond.ActionToken))
			}
			// Who the operator is depends on the same, but for the audience.
			_, err = c.operator(cookie)
			if strings.Contains(name, "audience") {
				if err != nil {
					t.Errorf("who the operator is: %v", err)
				}
				return
			}
			wantRefusal(t, "who the operator is, "+name, err, x.code, x.word)
			if c.count(sessiond.ActionToken, x.reason) != 2 {
				t.Errorf("that record has not the reason %s: %s", x.reason, c.text(sessiond.ActionToken))
			}
		})
	}
}

// placeHoldOn holds the person of a chain, as an operator did elsewhere.
func (e *env) placeHoldOn(sid string) {
	e.t.Helper()
	subject := e.chainOf(sid).GetSubject()
	raw, err := e.key.sealForTest("data", &typev2alpha1.Address{Kind: "person-hold", Tenant: testTenant, Id: subject},
		&sessionv2alpha1.PersonHold{Account: "workforce/" + operatorWho, HeldAt: timestamppb.New(e.clk.now()), Reason: "gone"})
	if err != nil {
		e.t.Fatal(err)
	}
	e.store.putRaw("person-hold", testTenant, subject, raw)
}

// acts are the calls of the console that end, block or release something, and the first step of each of the two-step ones.
func (c *consoles) acts() map[string]func() error {
	ctx := context.Background()
	return map[string]func() error{
		"PrepareEnd": func() error {
			_, err := c.console.PrepareEnd(ctx, ask(c.token, &sessionv2alpha1.PrepareEndRequest{Person: otherPerson, All: true}))
			return err
		},
		"ConfirmEnd": func() error {
			_, err := c.console.ConfirmEnd(ctx, ask(c.token, &sessionv2alpha1.ConfirmEndRequest{Person: otherPerson, Handle: "none"}))
			return err
		},
		"PrepareHold": func() error {
			_, err := c.console.PrepareHold(ctx, ask(c.token, &sessionv2alpha1.PrepareHoldRequest{Person: otherPerson, Reason: "a lost laptop"}))
			return err
		},
		"ConfirmHold": func() error {
			_, err := c.console.ConfirmHold(ctx, ask(c.token, &sessionv2alpha1.ConfirmHoldRequest{Person: otherPerson, Handle: "none"}))
			return err
		},
		"PrepareRemovePasskey": func() error {
			_, err := c.console.PrepareRemovePasskey(ctx, ask(c.token, &sessionv2alpha1.PrepareRemovePasskeyRequest{Person: otherPerson, Passkey: "abcdefgh"}))
			return err
		},
		"ConfirmRemovePasskey": func() error {
			_, err := c.console.ConfirmRemovePasskey(ctx, ask(c.token, &sessionv2alpha1.ConfirmRemovePasskeyRequest{Person: otherPerson, Handle: "none"}))
			return err
		},
		"Release": func() error { _, err := c.release(otherPerson); return err },
	}
}

// past says that a call got past the rule under test: it was carried out, or refused for its own content.
func past(t *testing.T, err error) bool {
	if err == nil {
		return true
	}
	_, word := refusalOf(t, err)
	return word == "handle" || word == "passkey"
}

// For the console alone each action needs a sign-in of at most 15 minutes ago, and policy, which allows everything here, cannot
// make it longer. Reading needs none.
//
// verifies: REQ-SUBJ-092
func TestAnActionAtTheConsoleNeedsASignInOfTheLast15Minutes(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	c.policy.decide = nil // allows everything, at every age
	const limit = 15 * time.Minute

	// enter lets one second pass after the authentication: at exactly 15 minutes each works, and a second later none does.
	c.enter(operatorWho, limit-time.Second)
	for name, call := range c.acts() {
		if err := call(); !past(t, err) {
			t.Errorf("%s after 15 minutes: %v", name, err)
		}
	}
	c.clk.advance(time.Second)
	for name, call := range c.acts() {
		wantRefusal(t, name+" a second later", call(), connect.CodePermissionDenied, "step_up")
	}
	if c.count(sessiond.ActionSessionEnd, "max_age") != 2 || c.count(sessiond.ActionPersonRelease, "max_age") != 1 {
		t.Error("the refusals are not recorded")
	}
	// Another token of the same sign-in is no newer sign-in.
	c.token = c.mustToken(c.cookie)
	for name, call := range c.acts() {
		wantRefusal(t, name+" with a new token", call(), connect.CodePermissionDenied, "step_up")
	}
	c.mustList(otherPerson)
	c.holds()
	if _, err := c.persons.ListPeople(context.Background(), ask(c.token, &personsv2alpha1.ListPeopleRequest{})); err != nil {
		t.Errorf("ListPeople: %v", err)
	}
	if _, err := c.passkeys(otherPerson); err != nil {
		t.Errorf("ListPasskeys: %v", err)
	}
	// A new sign-in opens it again.
	c.enter(operatorWho, 0)
	if err := c.acts()["PrepareEnd"](); err != nil {
		t.Errorf("after a new sign-in: %v", err)
	}
}

// A sign-in whose time nobody stated, or that lies in the future, counts as too old.
//
// verifies: REQ-SUBJ-092
func TestAnActionAtTheConsoleNeedsASignInWithAKnownTime(t *testing.T) {
	for name, at := range map[string]func(time.Time) *timestamppb.Timestamp{
		"not stated":    func(time.Time) *timestamppb.Timestamp { return nil },
		"in the future": func(now time.Time) *timestamppb.Timestamp { return timestamppb.New(now.Add(11 * time.Second)) },
	} {
		c := newConsoles(t)
		c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.AuthTime = at(c.clk.now()) })
		for call, f := range c.acts() {
			wantRefusal(t, name+": "+call, f(), connect.CodePermissionDenied, "step_up")
		}
	}
	// The clock of the upstream may be a few seconds ahead.
	c := newConsoles(t)
	c.another(otherWho)
	c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.AuthTime = timestamppb.New(c.clk.now().Add(10 * time.Second)) })
	if err := c.acts()["PrepareEnd"](); err != nil {
		t.Errorf("10 seconds ahead: %v", err)
	}
}

// Policy can ask for a newer sign-in than the 15 minutes.
//
// verifies: REQ-SUBJ-092
func TestPolicyShortensTheTimeOfTheConsole(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	c.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		if r.GetContext().GetAuthAge() > 60 {
			return stepUp(r)
		}
		return denyHeld(r)
	}
	if err := c.acts()["PrepareHold"](); err != nil {
		t.Errorf("a new sign-in: %v", err)
	}
	c.clk.advance(2 * time.Minute)
	wantRefusal(t, "after two minutes", c.acts()["PrepareHold"](), connect.CodePermissionDenied, "step_up")
}

// The owner of the calls asks for more than one factor itself, for reading as well: it does not rest on the token having been
// given.
//
// verifies: REQ-SUBJ-092
func TestATokenOfTheConsoleWithOneFactorDoesNothing(t *testing.T) {
	c := newConsoles(t)
	c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.Amr = []string{"pwd"} })
	for name, call := range c.acts() {
		wantRefusal(t, name, call(), connect.CodePermissionDenied, "step_up")
	}
	_, err := c.list(otherPerson)
	wantRefusal(t, "List", err, connect.CodePermissionDenied, "step_up")
}

// The calls that end something at once are refused to the console, whatever they ask, and end nothing.
//
// verifies: REQ-SUBJ-093
func TestTheConsoleEndsNothingInOneCall(t *testing.T) {
	c := newConsoles(t)
	theirs, _ := c.another(otherWho)
	list := c.mustList(otherPerson).GetList()
	_, err := c.endAll(otherPerson)
	wantRefusal(t, "all", err, connect.CodeFailedPrecondition, "confirmation")
	_, err = c.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 1, List: list})
	wantRefusal(t, "one", err, connect.CodeFailedPrecondition, "confirmation")
	_, err = c.hold(otherPerson, "a lost laptop")
	wantRefusal(t, "a hold", err, connect.CodeFailedPrecondition, "confirmation")
	_, err = c.removePasskey(otherPerson, "abcdefgh")
	wantRefusal(t, "a passkey", err, connect.CodeFailedPrecondition, "confirmation")
	if !c.has(theirs.id()) || len(c.holds().GetHolds()) != 0 {
		t.Error("something ended")
	}
}

// names makes the boundary name another client for the console, or none.
func (c *consoles) names(client string) {
	c.store.change("boundary", "", "default", func(b []byte) []byte {
		v := protoOf(c.t, b, &configv2alpha1.Boundary{})
		v.ConsoleClient = client
		out, err := proto.Marshal(v)
		if err != nil {
			c.t.Fatal(err)
		}
		return out
	})
}

// A token that the console was given does not become a token of the command line, with its weaker rules, when the installation
// names no console any more, or another one: it does nothing at all, and neither does the cookie.
//
// verifies: REQ-SUBJ-096
func TestATokenOfAConsoleThatIsNoMoreDoesNothing(t *testing.T) {
	const next = "another-console"
	for name, client := range map[string]string{"none is named": "", "another is named": next} {
		t.Run(name, func(t *testing.T) {
			c := consoleEnv(t, func(o *options) {
				o.extra = append(o.extra, &configv2alpha1.InstallationClient{
					Id: next, Kind: "public", Redirects: []string{"https://next.example.test/callback"}, Requires: []string{testGroup},
				})
			})
			c.enter(operatorWho, 0)
			theirs, _ := c.another(otherWho)
			c.names(client)
			s, ctx := c.restarted(), context.Background()
			_, err := s.End(ctx, ask(c.token, &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
			wantRefusal(t, "End", err, connect.CodePermissionDenied, "client")
			_, err = s.Hold(ctx, ask(c.token, &personsv2alpha1.HoldRequest{Person: otherPerson, Reason: "a lost laptop"}))
			wantRefusal(t, "Hold", err, connect.CodePermissionDenied, "client")
			_, err = s.List(ctx, ask(c.token, &sessionsv2alpha1.ListRequest{Person: otherPerson}))
			wantRefusal(t, "List", err, connect.CodePermissionDenied, "client")
			_, err = s.PrepareEnd(ctx, ask(c.token, &sessionv2alpha1.PrepareEndRequest{Person: otherPerson, All: true}))
			wantRefusal(t, "PrepareEnd", err, connect.CodePermissionDenied, "client")
			_, err = s.GetPerson(ctx, ask(c.token, &sessionv2alpha1.GetPersonRequest{Person: otherPerson}))
			wantRefusal(t, "GetPerson", err, connect.CodePermissionDenied, "client")
			if _, err = s.Operator(ctx, connect.NewRequest(&sessionv2alpha1.OperatorRequest{Cookie: c.cookie})); err == nil {
				t.Error("the cookie says who the operator is")
			}
			if !c.has(theirs.id()) {
				t.Error("something ended")
			}
			if _, err = s.OperatorToken(ctx, connect.NewRequest(&sessionv2alpha1.OperatorTokenRequest{Cookie: c.cookie})); err == nil {
				t.Error("the cookie gives a token")
			}
		})
	}
}

// That a sign-in was made at the console is said by its chain alone: by no chain of another client, and in no token. A chain that
// does not say it gives the console no token.
//
// verifies: REQ-SUBJ-096
func TestTheChainSaysThatASignInWasMadeAtTheConsole(t *testing.T) {
	c := newConsoles(t)
	_, rt := c.another(operatorWho)
	if !c.chainOf(c.sid()).GetConsole() || c.chainOf(sidOf(rt)).GetConsole() {
		t.Error("the chains do not say which sign-in was made at the console")
	}
	if v, ok := tokenClaimsOf(t, c.token)["console"]; ok {
		t.Errorf("the token says it as well: %v", v)
	}
	c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.Console = false })
	_, err := c.tokenOf(c.cookie)
	wantRefusal(t, "a chain that does not say it", err, connect.CodeUnauthenticated, "cookie")
}

// The command line keeps its rules: a token of another client ends something in one call, a long time after its sign-in and with
// what policy asks alone. It does not get the two steps of the console.
//
// verifies: REQ-SUBJ-092, REQ-SUBJ-093
func TestTheCommandLineKeepsItsRules(t *testing.T) {
	c := consoleEnv(t)
	c.operators = operatorsOf(c.env)
	c.another(otherWho)
	for name, call := range c.acts() {
		if name != "Release" {
			wantRefusal(t, name, call(), connect.CodePermissionDenied, "client")
		}
	}
	c.clk.advance(8 * time.Minute)
	c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.AuthTime = timestamppb.New(c.clk.now().Add(-3 * time.Hour)) })
	if slices.Contains(c.chainOf(c.sid()).GetAmr(), "mfa") {
		t.Fatal("the sign-in of the test has a second factor")
	}
	if res, err := c.endAll(otherPerson); err != nil || res.GetSignInsEnded() != 1 {
		t.Errorf("End: %v %v", res, err)
	}
	c.mustHold(otherPerson, "a lost laptop")
	if _, err := c.release(otherPerson); err != nil {
		t.Errorf("Release: %v", err)
	}
}
