//go:build sluis_test

package sessiond_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

const (
	testBye      = "https://app.example.test/bye"
	testByeLocal = "http://127.0.0.1/bye"
	otherApp     = "other-app"
	otherBye     = "https://other.example.test/bye"
)

// logoutEnv has the test client with two places to return to, another client with its own, and an exchange client.
func logoutEnv(t *testing.T) *env {
	t.Helper()
	return newEnv(t, func(o *options) {
		o.client.Profile = "native"
		o.client.PostLogoutRedirects = []string{testBye, testByeLocal, testBye + "?from=sluis"}
		other := clientOf(otherApp)
		other.PostLogoutRedirects = []string{otherBye}
		exchange := &configv2alpha1.InstallationClient{Id: "an-exchange", Kind: "exchange", PostLogoutRedirects: []string{testBye}}
		o.extra = []*configv2alpha1.InstallationClient{other, exchange}
	})
}

// signedInWithHint is a browser that signed in at the test client, with the ID token and the refresh token it got.
func (e *env) signedInWithHint(who string) (p *pageBrowser, hint, refresh string) {
	e.t.Helper()
	e.says(who, acrMFA, 0)
	p = &pageBrowser{browser: &browser{e: e}}
	code, params := p.signIn()
	_, all := e.redeem(code, params)
	return p, all["id_token"].(string), all["refresh_token"].(string)
}

func (p *pageBrowser) endSession(r *sessionv2alpha1.EndSessionRequest) *typev2alpha1.HttpReply {
	p.e.t.Helper()
	r.SessionCookie = p.session
	res, err := p.e.client.EndSession(context.Background(), connect.NewRequest(r))
	if err != nil {
		p.e.t.Fatalf("EndSession: %v", err)
	}
	return p.took(res.Msg)
}

// press is a press of one of the two buttons of the page.
func (p *pageBrowser) press(decision string) *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.SignOut(context.Background(), connect.NewRequest(&sessionv2alpha1.SignOutRequest{
		Csrf: p.csrf, FormCookie: p.form, SessionCookie: p.session, Decision: decision,
	}))
	if err != nil {
		p.e.t.Fatalf("SignOut: %v", err)
	}
	return p.took(res.Msg)
}

var refreshURL = regexp.MustCompile(`http-equiv="refresh" content="0;url=([^"]*)"`)

// goesTo is where the page after a sign-out sends the browser, "" when it is the signed-out page of sluis.
func (e *env) goesTo(r *typev2alpha1.HttpReply) string {
	e.t.Helper()
	if m := refreshURL.FindSubmatch(r.GetBody()); m != nil {
		e.wantPage(r, http.StatusOK, "continue")
		return html.UnescapeString(string(m[1]))
	}
	e.wantPage(r, http.StatusOK, "signed-out")
	return ""
}

// The person confirms and is sent back with the state, the sessions are ended, and nothing ends before the press.
//
// verifies: REQ-SESS-020, REQ-SESS-057
func TestEndSessionAsksAndThenReturnsThePerson(t *testing.T) {
	e := logoutEnv(t)
	p, hint, refresh := e.signedInWithHint("alice")
	page := p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye, State: "a b&c=1"})
	e.wantPage(page, http.StatusOK, "signout")
	text := string(page.GetBody())
	for _, want := range []string{"<strong>" + testClient + "</strong>", `action="/signout"`, `value="sign_out"`, `value="stay"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %s: %s", want, text)
		}
	}
	for _, never := range []string{hint, testBye} {
		if strings.Contains(text, never) {
			t.Errorf("the page holds %q", never)
		}
	}
	// The page alone ends nothing.
	refresh, ok := e.refreshes(refresh)
	if !ok {
		t.Fatal("showing the page ended the session")
	}
	out := p.press("sign_out")
	if got, want := e.goesTo(out), testBye+"?state=a+b%26c%3D1"; got != want {
		t.Errorf("returned to %q, want %q", got, want)
	}
	if p.session != "" {
		t.Error("the cookie still holds the session")
	}
	if _, ok := e.refreshes(refresh); ok {
		t.Error("the refresh token is taken after the sign-out")
	}
}

// An expired ID token is still a hint; it is how the client is known here, as the request names no client_id.
//
// verifies: REQ-SESS-008
func TestEndSessionTakesAnExpiredHint(t *testing.T) {
	e := logoutEnv(t)
	p, hint, _ := e.signedInWithHint("alice")
	e.clk.advance(2 * time.Hour) // the ID token lasts ten minutes, the session twelve hours
	p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye})
	if got := e.goesTo(p.press("sign_out")); got != testBye {
		t.Errorf("returned to %q", got)
	}
}

// Where a sign-out may go: only to a registered address of the client that is known, and nowhere when anything is off. The
// person can sign out either way.
//
// verifies: REQ-SESS-008, REQ-SESS-020
func TestEndSessionRedirectsOnlyToARegisteredAddressOfAKnownClient(t *testing.T) {
	type req = sessionv2alpha1.EndSessionRequest
	// forged signs claims as signer would, or as the test says.
	forged := func(e *env, typ, kid string, key *ecdsa.PrivateKey, change map[string]any) string {
		c := map[string]any{"iss": testIssuer, "sub": "s", "aud": testClient, "iat": 1, "exp": 2}
		for k, v := range change {
			c[k] = v
		}
		if key == nil {
			e.signer.mu.Lock()
			key = e.signer.signingKey()
			e.signer.mu.Unlock()
		}
		return signAs(key, kid, typ, mustJSON(c))
	}
	stranger, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT","kid":"`+fakeKID+`"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(mustJSON(map[string]any{"iss": testIssuer, "sub": "s", "aud": testClient})) + "."
	at := func(uri string) func(*env, string) *req {
		return func(_ *env, hint string) *req { return &req{IdTokenHint: hint, PostLogoutRedirectUri: uri} }
	}
	withHint := func(h func(e *env) string, clientID string) func(*env, string) *req {
		return func(e *env, _ string) *req {
			return &req{IdTokenHint: h(e), ClientId: clientID, PostLogoutRedirectUri: testBye}
		}
	}
	for name, c := range map[string]struct {
		request func(e *env, hint string) *req
		to      string // where the person is sent, "" for nowhere
		named   bool   // whether the page names the client
	}{
		"a hint":      {at(testBye), testBye, true},
		"a client_id": {func(*env, string) *req { return &req{ClientId: testClient, PostLogoutRedirectUri: testBye} }, testBye, true},
		"both": {func(_ *env, h string) *req {
			return &req{IdTokenHint: h, ClientId: testClient, PostLogoutRedirectUri: testBye}
		}, testBye, true},
		"a state on a query": {func(_ *env, h string) *req {
			return &req{IdTokenHint: h, PostLogoutRedirectUri: testBye + "?from=sluis", State: "x"}
		}, testBye + "?from=sluis&state=x", true},
		"a native loopback on a free port": {at("http://127.0.0.1:5555/bye"), "http://127.0.0.1:5555/bye", true},
		"an audience of one": {withHint(func(e *env) string {
			return forged(e, "JWT", fakeKID, nil, map[string]any{"aud": []string{testClient}})
		}, ""), testBye, true},

		"neither":            {func(*env, string) *req { return &req{PostLogoutRedirectUri: testBye} }, "", false},
		"an unknown client":  {func(*env, string) *req { return &req{ClientId: "nobody", PostLogoutRedirectUri: testBye} }, "", false},
		"an exchange client": {func(*env, string) *req { return &req{ClientId: "an-exchange", PostLogoutRedirectUri: testBye} }, "", false},
		"a hint and another client_id": {func(_ *env, h string) *req {
			return &req{IdTokenHint: h, ClientId: otherApp, PostLogoutRedirectUri: otherBye}
		}, "", false},
		"a hint of another client": {withHint(func(e *env) string {
			return forged(e, "JWT", fakeKID, nil, map[string]any{"aud": otherApp})
		}, testClient), "", false},
		"the address of another client": {at(otherBye), "", true},
		"a bad signature": {withHint(func(e *env) string {
			return forged(e, "JWT", fakeKID, stranger, nil)
		}, ""), "", false},
		"a bad signature beside a client_id": {withHint(func(e *env) string {
			return forged(e, "JWT", fakeKID, stranger, nil)
		}, testClient), "", false},
		"an unknown key": {withHint(func(e *env) string { return forged(e, "JWT", "kid-9", stranger, nil) }, ""), "", false},
		"another issuer": {withHint(func(e *env) string {
			return forged(e, "JWT", fakeKID, nil, map[string]any{"iss": "https://other.example.test"})
		}, ""), "", false},
		"an access token": {withHint(func(e *env) string { return forged(e, "at+jwt", fakeKID, nil, nil) }, ""), "", false},
		"two audiences": {withHint(func(e *env) string {
			return forged(e, "JWT", fakeKID, nil, map[string]any{"aud": []string{testClient, otherApp}})
		}, ""), "", false},
		"no signature": {withHint(func(*env) string { return none }, ""), "", false},
		"not a token":  {withHint(func(*env) string { return "x.y.z" }, ""), "", false},

		"no address":            {at(""), "", true},
		"a longer path":         {at(testBye + "/x"), "", true},
		"a shorter path":        {at("https://app.example.test/by"), "", true},
		"a trailing slash":      {at(testBye + "/"), "", true},
		"user information":      {at("https://app.example.test@evil.example.test/bye"), "", true},
		"a user before it":      {at("https://u@app.example.test/bye"), "", true},
		"another port":          {at("https://app.example.test:8443/bye"), "", true},
		"a longer host":         {at("https://app.example.test.evil.example.test/bye"), "", true},
		"a fragment":            {at(testBye + "#f"), "", true},
		"an empty fragment":     {at(testBye + "#"), "", true},
		"another case of path":  {at("https://app.example.test/BYE"), "", true},
		"another case of host":  {at("https://APP.example.test/bye"), "", true},
		"an added query":        {at(testBye + "?next=https://evil.example.test"), "", true},
		"plain http":            {at("http://app.example.test/bye"), "", true},
		"a scheme of its own":   {at("javascript:alert(1)"), "", true},
		"localhost":             {at("http://localhost:5555/bye"), "", true},
		"another loopback path": {at("http://127.0.0.1:5555/byebye"), "", true},
		"a state at the bound": {func(_ *env, h string) *req {
			return &req{IdTokenHint: h, PostLogoutRedirectUri: testBye, State: strings.Repeat("s", 1024)}
		}, testBye + "?state=" + strings.Repeat("s", 1024), true},
		"a state too long": {func(_ *env, h string) *req {
			return &req{IdTokenHint: h, PostLogoutRedirectUri: testBye, State: strings.Repeat("s", 1025)}
		}, "", true},
		"a state that is not text": {func(_ *env, h string) *req {
			return &req{IdTokenHint: h, PostLogoutRedirectUri: testBye, State: "é"}
		}, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			e := logoutEnv(t)
			p, hint, refresh := e.signedInWithHint("alice")
			page := p.endSession(c.request(e, hint))
			e.wantPage(page, http.StatusOK, "signout")
			if named := strings.Contains(string(page.GetBody()), "asks you to sign out"); named != c.named {
				t.Errorf("the page names a client: %v, want %v", named, c.named)
			}
			if got := e.goesTo(p.press("sign_out")); got != c.to {
				t.Errorf("returned to %q, want %q", got, c.to)
			}
			if _, ok := e.refreshes(refresh); ok {
				t.Error("the person was not signed out")
			}
		})
	}
}

// The way back is sealed into the form cookie, which entry reads up to 4096 bytes. An address of 1024 bytes with a state of
// 1024 fits; an address of 1025 bytes means no way back, and the person still signs out. The bound of the state is in the table
// of TestEndSessionRedirectsOnlyToARegisteredAddressOfAKnownClient.
//
// verifies: REQ-SESS-076
func TestEndSessionWithALongStateKeepsTheFormCookieWithinBounds(t *testing.T) {
	long := testBye + "/" + strings.Repeat("p", 1024-len(testBye)-1)
	longer := long + "p"
	for uri, back := range map[string]bool{long: true, longer: false} {
		e := newEnv(t, func(o *options) {
			o.client.PostLogoutRedirects = []string{long, longer}
		})
		p, _, _ := e.signedInWithHint("alice")
		page := p.endSession(&sessionv2alpha1.EndSessionRequest{ClientId: testClient, PostLogoutRedirectUri: uri, State: strings.Repeat("s", 1024)})
		e.wantPage(page, http.StatusOK, "signout")
		if n := len(p.form); n == 0 || n > 4096 {
			t.Fatalf("a form cookie of %d bytes", n)
		}
		t.Logf("an address of %d bytes and a state of 1024: a form cookie of %d bytes", len(uri), len(p.form))
		want := ""
		if back {
			want = uri + "?state=" + strings.Repeat("s", 1024)
		}
		if got := e.goesTo(p.press("sign_out")); got != want {
			t.Errorf("address of %d bytes: returned to %d bytes, want %d", len(uri), len(got), len(want))
		}
	}
}

// A key that no longer signs but is in the key set verifies a hint, an RS256 key too; a revoked key, which the set does not
// hold, verifies none.
//
// verifies: REQ-SESS-008
func TestEndSessionVerifiesAHintWithEveryPublishedKey(t *testing.T) {
	old, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claims := mustJSON(map[string]any{"iss": testIssuer, "sub": "s", "aud": testClient, "exp": 1})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: rs, KeyID: "kid-rs"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	rsHint, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		hint   string
		hidden bool
		to     string
	}{
		"a retired key": {signAs(old, "kid-old", "JWT", claims), false, testBye},
		"an RS256 key":  {rsHint, false, testBye},
		"a revoked key": {"", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := logoutEnv(t)
			e.signer.more = []jose.JSONWebKey{
				{Key: &old.PublicKey, KeyID: "kid-old", Algorithm: "ES384", Use: "sig"},
				{Key: &rs.PublicKey, KeyID: "kid-rs", Algorithm: "RS256", Use: "sig"},
			}
			p, own, _ := e.signedInWithHint("alice")
			hint := c.hint
			if c.hidden {
				e.signer.mu.Lock()
				e.signer.hideKey = true
				e.signer.mu.Unlock()
				hint = own
				e.clk.advance(time.Minute) // past the time the key set is kept
			}
			p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye})
			if got := e.goesTo(p.press("sign_out")); got != c.to {
				t.Errorf("returned to %q, want %q", got, c.to)
			}
		})
	}
}

// Declining ends nothing and sends the person nowhere; the audit log says they declined.
func TestEndSessionDeclined(t *testing.T) {
	e := logoutEnv(t)
	p, hint, refresh := e.signedInWithHint("alice")
	p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye, State: "x"})
	session := p.session
	page := p.press("stay")
	e.wantPage(page, http.StatusOK, "signout-declined")
	if strings.Contains(string(page.GetBody()), "app.example.test") || len(headerOf(page, "Location")) != 0 {
		t.Errorf("a declined sign-out leads away: %s", page.GetBody())
	}
	if p.session != session {
		t.Error("the session cookie changed")
	}
	if _, ok := e.refreshes(refresh); !ok {
		t.Error("the session was ended")
	}
	records, _ := json.Marshal(e.records())
	if !strings.Contains(string(records), `"declined"`) {
		t.Errorf("the refusal is not audited: %s", records)
	}
}

// A value of the button that the page does not have ends nothing.
func TestSignOutRefusesAnUnknownDecision(t *testing.T) {
	e := logoutEnv(t)
	p, _, refresh := e.signedInWithHint("alice")
	p.endSession(&sessionv2alpha1.EndSessionRequest{})
	e.wantPage(p.press("yes"), http.StatusForbidden, "signout-restart")
	if _, ok := e.refreshes(refresh); !ok {
		t.Error("the session was ended")
	}
}

// The address is held to the client's declaration again when the person confirms.
//
// verifies: REQ-SESS-020
func TestEndSessionHoldsTheAddressToTheDeclarationAtThePress(t *testing.T) {
	e := logoutEnv(t)
	p, hint, _ := e.signedInWithHint("alice")
	p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye})
	e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
		Id: testClient, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, Requires: []string{testGroup},
	})
	if got := e.goesTo(p.press("sign_out")); got != "" {
		t.Errorf("returned to %q, which is no longer registered", got)
	}
}

// A post from another site has no session cookie: the page sends the person on from sluis's own origin, with the values in
// the form and never in a URL, escaped, and nothing of the request is read.
func TestEndSessionCrossSitePost(t *testing.T) {
	e := logoutEnv(t)
	p, hint, refresh := e.signedInWithHint("alice")
	calls := len(e.key.called())
	nobody := &pageBrowser{browser: &browser{e: e}}
	page := nobody.endSession(&sessionv2alpha1.EndSessionRequest{
		CrossSite: true, IdTokenHint: hint, ClientId: testClient, PostLogoutRedirectUri: testBye, State: `"><script>x</script>`,
	})
	e.wantPage(page, http.StatusOK, "signout-continue")
	text := string(page.GetBody())
	for _, want := range []string{
		`<form method="post" action="/end_session"`, `name="id_token_hint" value="` + hint + `"`, `name="continue" value="1"`,
		`value="&#34;&gt;&lt;script&gt;x&lt;/script&gt;"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %s: %s", want, text)
		}
	}
	for _, never := range []string{"<script>", "href=", "<strong>"} {
		if strings.Contains(text, never) {
			t.Errorf("the page holds %q: %s", never, text)
		}
	}
	if len(headerOf(page, "Set-Cookie")) != 0 || len(headerOf(page, "Location")) != 0 || len(e.key.called()) != calls {
		t.Error("the page did more than show itself")
	}
	if _, ok := e.refreshes(refresh); !ok {
		t.Fatal("a post from another site ended the session")
	}
	// The post of that page has the cookie.
	e.wantPage(p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye}), http.StatusOK, "signout")
}

// A browser with no session is told so, and goes back by its own click when the address is registered.
func TestEndSessionWithNoSession(t *testing.T) {
	e := logoutEnv(t)
	p := &pageBrowser{browser: &browser{e: e}}
	page := p.endSession(&sessionv2alpha1.EndSessionRequest{ClientId: testClient, PostLogoutRedirectUri: testBye, State: "x"})
	e.wantPage(page, http.StatusOK, "signout-none")
	if !strings.Contains(string(page.GetBody()), `href="`+testBye+`?state=x"`) || len(headerOf(page, "Location")) != 0 {
		t.Errorf("no way back: %s", page.GetBody())
	}
	page = p.endSession(&sessionv2alpha1.EndSessionRequest{ClientId: testClient, PostLogoutRedirectUri: "https://evil.example.test/", State: "x"})
	e.wantPage(page, http.StatusOK, "signout-none")
	if strings.Contains(string(page.GetBody()), "evil") {
		t.Errorf("an unregistered address is on the page: %s", page.GetBody())
	}
}

// The hint, good or bad, is in no log line and no audit record.
func TestEndSessionKeepsTheHintOutOfTheLogsAndTheAudit(t *testing.T) {
	e := logoutEnv(t)
	p, hint, _ := e.signedInWithHint("alice")
	bad := altered(hint)
	_, raw := logLines(t, func() {
		p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: bad, PostLogoutRedirectUri: testBye})
		p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, ClientId: otherApp})
		p.endSession(&sessionv2alpha1.EndSessionRequest{IdTokenHint: hint, PostLogoutRedirectUri: testBye})
		p.press("sign_out")
	})
	records, _ := json.Marshal(e.records())
	if !strings.Contains(raw, "id_token_hint") {
		t.Errorf("the refused hint left no line: %s", raw)
	}
	if !strings.Contains(string(records), sessiond.ActionSignout) {
		t.Errorf("no record of the sign-out: %s", records)
	}
	for _, part := range append(strings.Split(hint, "."), strings.Split(bad, ".")...) {
		if strings.Contains(raw, part) {
			t.Error("a log line holds the hint")
		}
		if strings.Contains(string(records), part) {
			t.Error("an audit record holds the hint")
		}
	}
}
