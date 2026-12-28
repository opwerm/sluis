//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// ---- the sign-in with a passkey, the way entry and a browser drive it --------------------------------------------------

const otherACR = "urn:sluis:acr:other"

// signinPage is what a browser holds once /authorize has shown the page.
type signinPage struct {
	options          []byte
	link             *url.URL // where "Continue with your account at …" goes
	signin, ceremony string   // the two cookies
	reply            *typev2alpha1.HttpReply
}

var linkAttr = regexp.MustCompile(`<a href="([^"]*)" data-sluis-action="upstream">`)

// passkeyPerson is a boundary with passkeys, where alice has signed in at the upstream and registered the key in this browser.
func passkeyPerson(t *testing.T, be bool) (e *env, k *softKey, subject string) {
	t.Helper()
	e = newEnv(t, func(o *options) { o.boundary.AcrValuesSupported = []string{otherACR, passkeyACR} })
	putPasskeyConfig(e, []string{passkeyOrigin})
	subject = e.signedUp()
	k = newSoftKey(t, 32, be)
	k.origin = passkeyOrigin
	opts, cookie, _ := e.registrationPage()
	if r := e.passkeyRegister(string(k.Create(opts)), cookie); r.GetStatus() != http.StatusOK {
		t.Fatalf("register: %d %s", r.GetStatus(), r.GetBody())
	}
	e.upstream.assertion = nil
	return e, k, subject
}

// marked is an authorization request from a browser that has the marker.
func marked(change ...func(*sessionv2alpha1.AuthorizeRequest)) authorizeParams {
	p := newAuthorize()
	p.req.PasskeyMarker = "1"
	for _, c := range change {
		c(p.req)
	}
	return p
}

// page runs an authorization request that must be answered with the sign-in page.
func (e *env) page(p authorizeParams) signinPage {
	e.t.Helper()
	r := e.authorize(p.req)
	if r.GetStatus() != http.StatusOK || r.GetPage() != "passkey-signin" {
		e.t.Fatalf("authorize: status %d page %q body %q", r.GetStatus(), r.GetPage(), r.GetBody())
	}
	o, l := optionsAttr.FindSubmatch(r.GetBody()), linkAttr.FindSubmatch(r.GetBody())
	if o == nil || l == nil {
		e.t.Fatalf("no options or no link in %q", r.GetBody())
	}
	u, err := url.Parse(html.UnescapeString(string(l[1])))
	if err != nil {
		e.t.Fatal(err)
	}
	return signinPage{
		options: []byte(html.UnescapeString(string(o[1]))), link: u,
		signin: cookieValue(e.t, r), ceremony: ceremonyCookieValue(e.t, r), reply: r,
	}
}

// answer posts a response with the cookies of a page.
func (e *env) answer(pg signinPage, response []byte) *typev2alpha1.HttpReply {
	e.t.Helper()
	res, err := e.client.PasskeySignIn(context.Background(), connect.NewRequest(&sessionv2alpha1.PasskeySignInRequest{
		Response: string(response), Cookie: pg.ceremony, SigninCookie: pg.signin,
	}))
	if err != nil {
		e.t.Fatalf("PasskeySignIn: %v", err)
	}
	return res.Msg
}

var refreshAttr = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]*)">`)

// goesTo is where the page that follows the form post sends the browser. The answer is never a redirect: a browser would hold it
// to the form-action of the page that posted.
func goesTo(t *testing.T, r *typev2alpha1.HttpReply) *url.URL {
	t.Helper()
	if r.GetStatus() != http.StatusOK || len(headerOf(r, "Location")) != 0 || r.GetPage() != "" {
		t.Fatalf("status %d, Location %v, page %q, body %q", r.GetStatus(), headerOf(r, "Location"), r.GetPage(), r.GetBody())
	}
	m := refreshAttr.FindSubmatch(r.GetBody())
	if m == nil {
		t.Fatalf("no refresh in %q", r.GetBody())
	}
	if !strings.Contains(string(r.GetBody()), `<a href="`+string(m[1])+`">`) {
		t.Errorf("no link to the same address in %q", r.GetBody())
	}
	if cc := headerOf(r, "Cache-Control"); len(cc) != 1 || cc[0] != "no-store" {
		t.Errorf("Cache-Control %v", cc)
	}
	u, err := url.Parse(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// cookiesOf are the names of the cookies a reply sets (with a value) and clears.
func cookiesOf(r *typev2alpha1.HttpReply) (set, cleared []string) {
	for _, c := range headerOf(r, "Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		if strings.Contains(c, "Max-Age=0") {
			cleared = append(cleared, name)
		} else {
			set = append(set, name)
		}
	}
	slices.Sort(set)
	slices.Sort(cleared)
	return set, cleared
}

// signInRecords are the records of the sign-ins with a passkey: "" for a success, the reason for a refusal.
func (e *env) signInRecords() []string {
	var out []string
	for _, rec := range e.records() {
		if md, _ := rec["metadata"].(map[string]any); md["event_code"] == sessiond.ActionPasskeySignin {
			reason, _ := rec["status_code"].(string)
			out = append(out, reason)
		}
	}
	return out
}

// codes is how many authorization codes were ever written: a stored one goes away with its time.
func (e *env) codes() (n int) {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	for _, ops := range e.store.writes {
		for _, op := range ops {
			if op.GetAddress().GetKind() == "auth-code" && op.GetVerb() == storev2alpha1.Verb_CREATE {
				n++
			}
		}
	}
	return n
}

// redeem exchanges the code of a sign-in and returns the claims of the ID token and the whole answer.
func (e *env) redeem(code string, p authorizeParams) (id, all map[string]any) {
	e.t.Helper()
	r := e.token(codeRequest(code, p))
	if r.GetStatus() != http.StatusOK {
		e.t.Fatalf("token: %d %s", r.GetStatus(), r.GetBody())
	}
	all = body(e.t, r)
	_, id = tokenClaims(e.t, all["id_token"].(string))
	return id, all
}

// ---- the sign-in ------------------------------------------------------------------------------------------------------

// A person who has registered a passkey signs in with it, the client gets its code, and the upstream has no part in it. The tokens
// say what sluis verified: the installation's passkey acr, mfa for a passkey of either class, swk for a synced one, hwk for none,
// and the time of the assertion.
//
// verifies: REQ-AUTHN-020, REQ-AUTHN-083, REQ-AUTHN-088
func TestAPasskeySignsInWithoutTheUpstream(t *testing.T) {
	for _, tc := range []struct {
		class string
		be    bool
		amr   []any
	}{{"hardware", false, []any{"mfa"}}, {"synced", true, []any{"mfa", "swk"}}} {
		t.Run(tc.class, func(t *testing.T) {
			e, k, subject := passkeyPerson(t, tc.be)
			e.clk.advance(24 * time.Hour)
			completes, before := len(e.upstream.completes), e.stored(subject)[0]
			p := marked()
			pg := e.page(p)
			if set, cleared := cookiesOf(pg.reply); !slices.Equal(set, []string{sessiond.CeremonyCookie, sessiond.SigninCookie}) || cleared != nil {
				t.Errorf("the page sets %v and clears %v", set, cleared)
			}
			e.clk.advance(time.Minute)
			now := e.clk.now()
			r := e.answer(pg, k.Get(pg.options))
			back := goesTo(t, r)
			if got := back.Scheme + "://" + back.Host + back.Path; got != testRedirect {
				t.Errorf("the browser goes to %s", got)
			}
			q := back.Query()
			if q.Get("code") == "" || q.Get("state") != "client-state-1" || q.Get("iss") != testIssuer || q.Get("error") != "" {
				t.Fatalf("the client gets %v", q)
			}
			set, cleared := cookiesOf(r)
			if !slices.Equal(set, []string{sessiond.PasskeyCookie, sessiond.SessionCookie}) || !slices.Equal(cleared, []string{sessiond.CeremonyCookie, sessiond.SigninCookie}) {
				t.Errorf("the answer sets %v and clears %v", set, cleared)
			}
			if n := len(e.upstream.completes); n != completes {
				t.Errorf("the upstream was asked for %d sign-ins", n-completes)
			}

			id, all := e.redeem(q.Get("code"), p)
			if id["sub"] == nil || id["acr"] != passkeyACR || num(id, "auth_time") != now.Unix() || id["nonce"] != "client-nonce-1" {
				t.Errorf("claims %v, want acr %s and auth_time %d", id, passkeyACR, now.Unix())
			}
			amr, _ := id["amr"].([]any)
			if !slices.Equal(amr, tc.amr) {
				t.Errorf("amr %v, want %v", amr, tc.amr)
			}
			if groups, _ := id["groups"].([]any); len(groups) != 1 || groups[0] != testGroup {
				t.Errorf("groups %v", id["groups"])
			}
			// The person is the one the upstream signed in, for policy and for the client.
			reqs := e.policy.requests()
			q0 := reqs[len(reqs)-2] // the sign-in's; the last one is the token endpoint's
			if q0.GetPerson().GetSubject() != subject || !slices.Equal(q0.GetPerson().GetAccounts(), []string{"workforce/alice"}) || q0.GetContext().GetAcr() != passkeyACR || q0.GetContext().GetAuthAge() != 0 {
				t.Errorf("policy was asked %v", q0)
			}
			// The refresh token of the sign-in works as any other.
			rr := e.token(&sessionv2alpha1.TokenRequest{GrantType: "refresh_token", RefreshToken: all["refresh_token"].(string), ClientId: testClient})
			if rr.GetStatus() != http.StatusOK {
				t.Errorf("refresh: %d %s", rr.GetStatus(), rr.GetBody())
			}

			after := e.stored(subject)[0]
			if !after.GetLastUsedAt().AsTime().Equal(now) || (!tc.be && after.GetSignCount() <= before.GetSignCount()) {
				t.Errorf("the passkey was not written: count %d then %d, used %v", before.GetSignCount(), after.GetSignCount(), after.GetLastUsedAt().AsTime())
			}
			if !after.GetUpstreamCheckedAt().AsTime().Equal(before.GetUpstreamCheckedAt().AsTime()) {
				t.Error("a sign-in with a passkey counted as one at the upstream")
			}
			if got := e.signInRecords(); !slices.Equal(got, []string{""}) {
				t.Errorf("records %q, want one success", got)
			}
		})
	}
}

// Only the class of a synced passkey gives swk, and no class gives hwk: no attestation is verified yet, so there is no
// hardware-attested credential, and a self-attested statement does not make one.
//
// verifies: REQ-AUTHN-085, REQ-AUTHN-088
func TestNoPasskeySignInClaimsAHardwareKey(t *testing.T) {
	for _, attestation := range []string{"none", "packed"} {
		for _, be := range []bool{false, true} {
			e := newEnv(t, nil)
			putPasskeyConfig(e, []string{passkeyOrigin})
			e.signedUp()
			k := newSoftKey(t, 32, be)
			k.origin, k.attestation = passkeyOrigin, attestation
			opts, cookie, _ := e.registrationPage()
			if r := e.passkeyRegister(string(k.Create(opts)), cookie); r.GetStatus() != http.StatusOK {
				t.Fatalf("register: %s", r.GetBody())
			}
			p := marked()
			pg := e.page(p)
			id, _ := e.redeem(goesTo(t, e.answer(pg, k.Get(pg.options))).Query().Get("code"), p)
			amr, _ := id["amr"].([]any)
			if slices.Contains(amr, any("hwk")) || slices.Contains(amr, any("swk")) != be || !slices.Contains(amr, any("mfa")) {
				t.Errorf("attestation %s, synced %v: amr %v", attestation, be, amr)
			}
		}
	}
}

// ---- when the page is shown -------------------------------------------------------------------------------------------

// Everyone who has no use for a passkey is redirected to the upstream as if there were none: the same answer, with the one cookie.
//
// verifies: REQ-AUTHN-020
func TestThePageIsShownOnlyWhereAPasskeyHasAUse(t *testing.T) {
	type change = func(*sessionv2alpha1.AuthorizeRequest)
	marker := func(v string) change {
		return func(r *sessionv2alpha1.AuthorizeRequest) { r.PasskeyMarker = v }
	}
	acr := func(v string) change { return func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues = v } }
	prompt := func(v string) change { return func(r *sessionv2alpha1.AuthorizeRequest) { r.Prompt = v } }
	for name, tc := range map[string]struct {
		off     bool
		changes []change
		page    bool
	}{
		"no marker":                         {changes: nil},
		"another value of the marker":       {changes: []change{marker("2")}},
		"the marker":                        {changes: []change{marker("1")}, page: true},
		"the marker, passkeys off":          {off: true, changes: []change{marker("1")}},
		"the marker and prompt=login":       {changes: []change{marker("1"), prompt("login")}, page: true},
		"acr_values asks for a passkey":     {changes: []change{acr(passkeyACR)}, page: true},
		"acr_values asks for one of two":    {changes: []change{acr(otherACR + " " + passkeyACR)}, page: true},
		"acr_values, passkeys off":          {off: true, changes: []change{acr(passkeyACR)}},
		"acr_values asks for another":       {changes: []change{acr(otherACR)}},
		"the marker, and another acr":       {changes: []change{marker("1"), acr(otherACR)}},
		"the marker, and an acr not listed": {changes: []change{marker("1"), acr("urn:example:unknown")}, page: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(o *options) { o.boundary.AcrValuesSupported = []string{otherACR, passkeyACR} })
			if !tc.off {
				putPasskeyConfig(e, []string{passkeyOrigin})
			}
			p := newAuthorize()
			for _, c := range tc.changes {
				c(p.req)
			}
			if tc.page {
				pg := e.page(p)
				if pg.link.Host != "idp.example.test" || pg.link.Query().Get("state") != e.upstream.begins[0].GetState() {
					t.Errorf("the link goes to %s", pg.link)
				}
				return
			}
			r := e.authorize(p.req)
			if u := location(t, r); u.Host != "idp.example.test" || u.Query().Get("state") != e.upstream.begins[0].GetState() {
				t.Errorf("redirected to %s", u)
			}
			if set, cleared := cookiesOf(r); !slices.Equal(set, []string{sessiond.SigninCookie}) || cleared != nil {
				t.Errorf("sets %v and clears %v", set, cleared)
			}
			if r.GetPage() != "" || len(r.GetBody()) != 0 {
				t.Errorf("page %q body %q", r.GetPage(), r.GetBody())
			}
		})
	}
}

// The page asks for no identifier and is the same for everyone: what differs between two requests is the challenge, the two random
// values of the upstream request, and nothing else, whether or not anybody has a passkey. The link works as the redirect would have.
//
// verifies: REQ-AUTHN-020
func TestTheSignInPageTellsNothingAboutAnyone(t *testing.T) {
	e := passkeyEnv(t)
	nobody := e.page(marked())
	e2, _, _ := passkeyPerson(t, true)
	somebody := e2.page(marked())

	plain := func(pg signinPage) string {
		b := string(pg.reply.GetBody())
		var o map[string]any
		if err := json.Unmarshal(pg.options, &o); err != nil {
			t.Fatal(err)
		}
		if o["userVerification"] != "required" || o["rpId"] != passkeyRPID || o["allowCredentials"] != nil {
			t.Errorf("options %v", o)
		}
		q := pg.link.Query()
		for _, v := range []string{o["challenge"].(string), q.Get("state"), q.Get("nonce"), q.Get("code_challenge")} {
			if v == "" {
				t.Fatalf("a value is missing in %s", b)
			}
			b = strings.ReplaceAll(b, v, "X")
		}
		return refLine.ReplaceAllString(b, "")
	}
	if a, b := plain(nobody), plain(somebody); a != b {
		t.Errorf("the page differs:\n%s\n%s", a, b)
	}
	b := string(nobody.reply.GetBody())
	if strings.Count(b, "<input") != 1 || !strings.Contains(b, `<input type="hidden" name="response" value="">`) {
		t.Errorf("the page asks for something: %s", b)
	}
	if strings.Count(b, "<script") != 1 || !strings.Contains(b, "<script>"+sessiond.PasskeySigninScript+"</script>") {
		t.Errorf("the page has another script: %s", b)
	}
	for _, h := range headerOf(nobody.reply, "Set-Cookie") {
		if strings.HasPrefix(h, sessiond.CeremonyCookie+"=") && (!strings.Contains(h, "SameSite=Strict") || !strings.Contains(h, "Max-Age=300")) {
			t.Errorf("cookie %q", h)
		}
	}

	// "Continue with your account at …" names the upstream's issuer, and is the sign-in of every other browser.
	if !strings.Contains(b, `data-sluis-action="upstream">Continue with your account at idp.example.test</a>`) {
		t.Errorf("the link does not say whose account: %s", b)
	}
	cb := e2.callback(&sessionv2alpha1.CallbackRequest{
		Code: "upstream-code-1", State: somebody.link.Query().Get("state"), Iss: "https://idp.example.test/realms/test", Cookie: somebody.signin,
	})
	if location(t, cb).Query().Get("code") == "" {
		t.Error("the link did not end in a code")
	}
}

var refLine = regexp.MustCompile(`<p class="ref">If you ask for help, give this reference: <code>[^<]*</code></p>\n?`)

// The marker is a constant: it is set when a passkey is registered and again when one is used, and says nothing of the person.
//
// verifies: REQ-AUTHN-020
func TestTheMarkerIsAConstant(t *testing.T) {
	want := sessiond.PasskeyCookie + "=1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=7776000"
	marker := func(r *typev2alpha1.HttpReply) (out []string) {
		for _, h := range headerOf(r, "Set-Cookie") {
			if strings.HasPrefix(h, sessiond.PasskeyCookie+"=") {
				out = append(out, h)
			}
		}
		return out
	}
	e, k, _ := passkeyPerson(t, false)
	pg := e.page(marked())
	if got := marker(pg.reply); got != nil {
		t.Errorf("the page sets %v", got)
	}
	if got := marker(e.answer(pg, k.Get(pg.options))); !slices.Equal(got, []string{want}) {
		t.Errorf("the sign-in sets %v", got)
	}
	opts, cookie, _ := e.registrationPage()
	other := newSoftKey(t, 32, true)
	other.origin = passkeyOrigin
	if got := marker(e.passkeyRegister(string(other.Create(opts)), cookie)); !slices.Equal(got, []string{want}) {
		t.Errorf("the registration sets %v", got)
	}
	// A refused answer does not set it.
	pg = e.page(marked())
	if got := marker(e.answer(pg, []byte("{}"))); got != nil {
		t.Errorf("a refusal sets %v", got)
	}
}

// ---- the refusals -----------------------------------------------------------------------------------------------------

// Every refusal of an assertion is the same page with the same status and headers, whatever the reason is, and writes nothing; the
// audit record has the reason. Whoever holds a stolen or a made-up credential learns nothing about it.
//
// verifies: REQ-AUTHN-024
func TestEveryRefusedPasskeyGetsTheSameAnswer(t *testing.T) {
	type try = func(e *env, k *softKey, subject string) *typev2alpha1.HttpReply
	cases := map[string]struct {
		reason string
		run    try
	}{
		"an unknown credential": {"passkey_unknown", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			stranger := newSoftKey(e.t, 32, false)
			stranger.origin, stranger.handle = passkeyOrigin, k.handle
			pg := e.page(marked())
			return e.answer(pg, stranger.Get(pg.options))
		}},
		"another person's handle": {"passkey_unknown", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			k.handle = []byte("0123456789abcdef0123456789abcdef")
			pg := e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"a held person": {"held", func(e *env, k *softKey, subject string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			e.store.putRaw("person-hold", testTenant, subject, []byte{1})
			return e.answer(pg, k.Get(pg.options))
		}},
		"a wrong origin": {"passkey", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			k.origin = "https://sluis.example.test"
			pg := e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"another relying party": {"passkey", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			k.rpID = "example.test"
			pg := e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"no user verification": {"passkey", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			k.uv = false
			pg := e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"another challenge": {"passkey", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			k.challenge = b64([]byte("0123456789abcdef0123456789abcdef"))
			pg := e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"a changed backup flag": {"passkey", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			k.be = true
			pg := e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"no answer": {"passkey", func(e *env, _ *softKey, _ string) *typev2alpha1.HttpReply {
			return e.answer(e.page(marked()), nil)
		}},
		"a copied key": {"passkey_clone", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			goesTo(e.t, e.answer(pg, k.Get(pg.options)))
			k.count = 0
			pg = e.page(marked())
			return e.answer(pg, k.Get(pg.options))
		}},
		"an expired ceremony": {"cookie", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			e.clk.advance(5 * time.Minute)
			return e.answer(pg, k.Get(pg.options))
		}},
		"a replayed answer": {"reuse", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			response := k.Get(pg.options)
			goesTo(e.t, e.answer(pg, response))
			return e.answer(pg, response)
		}},
		"a second answer to a refused ceremony": {"reuse", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			e.answer(pg, []byte("{}"))
			return e.answer(pg, k.Get(pg.options))
		}},
		"the ceremony of another request": {"state", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			// The person's browser holds the pending sign-in of one request, and the answer is to the page of another.
			mine, other := e.page(marked()), e.page(marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.State = "another" }))
			mine.ceremony, mine.options = other.ceremony, other.options
			return e.answer(mine, k.Get(mine.options))
		}},
		"no ceremony cookie": {"cookie", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			pg.ceremony = ""
			return e.answer(pg, k.Get(pg.options))
		}},
		"no sign-in cookie": {"cookie", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			pg.signin = ""
			return e.answer(pg, k.Get(pg.options))
		}},
		"the sign-in cookie as the ceremony": {"cookie", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			pg.ceremony = pg.signin
			return e.answer(pg, k.Get(pg.options))
		}},
		"the ceremony of a registration": {"cookie", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			_, pg.ceremony, _ = e.registrationPage()
			return e.answer(pg, k.Get(pg.options))
		}},
		"the pending sign-in of a registration": {"state", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			pg.signin = cookieValue(e.t, e.passkeyAdd())
			return e.answer(pg, k.Get(pg.options))
		}},
		"passkeys turned off": {"passkeys_off", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			e.store.remove("sign-in-methods", "", "default")
			return e.answer(pg, k.Get(pg.options))
		}},
		"a client without the redirect": {"redirect_uri", func(e *env, k *softKey, _ string) *typev2alpha1.HttpReply {
			pg := e.page(marked())
			e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{Id: testClient, Kind: "public", Redirects: []string{"https://app.example.test/cb"}})
			return e.answer(pg, k.Get(pg.options))
		}},
	}
	var first *typev2alpha1.HttpReply
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, k, subject := passkeyPerson(t, false)
			var codes int
			var counter uint32
			mark := func() { codes, counter = e.codes(), e.stored(subject)[0].GetSignCount() }
			mark()
			r := tc.run(e, k, subject)
			records := e.signInRecords()
			// The cases that sign in once first wrote one code and one counter.
			if ok := len(records) == 2 && records[0] == ""; ok {
				codes, counter = codes+1, 1+counter
			}
			if r.GetStatus() != http.StatusBadRequest || r.GetPage() != "" || len(headerOf(r, "Location")) != 0 {
				t.Fatalf("status %d page %q body %q", r.GetStatus(), r.GetPage(), r.GetBody())
			}
			if set, cleared := cookiesOf(r); set != nil || !slices.Equal(cleared, []string{sessiond.CeremonyCookie}) {
				t.Errorf("sets %v and clears %v", set, cleared)
			}
			if last := records[len(records)-1]; last != tc.reason {
				t.Errorf("records %q, want %q last", records, tc.reason)
			}
			if !slices.Contains(sessiond.Reasons, tc.reason) {
				t.Errorf("%q is not a closed reason", tc.reason)
			}
			if e.codes() != codes {
				t.Error("a refused passkey made a code")
			}
			if n := e.stored(subject)[0].GetSignCount(); n != counter {
				t.Errorf("the counter went from %d to %d", counter, n)
			}
			r.Body = refLine.ReplaceAll(r.GetBody(), nil)
			if first == nil {
				first = r
				return
			}
			if string(r.GetBody()) != string(first.GetBody()) || r.GetStatus() != first.GetStatus() || !slices.Equal(headerStrings(r), headerStrings(first)) {
				t.Errorf("the answer tells this refusal from another:\n%v %s\n%v %s", headerStrings(r), r.GetBody(), headerStrings(first), first.GetBody())
			}
		})
	}
}

func headerStrings(r *typev2alpha1.HttpReply) []string {
	var out []string
	for _, h := range r.GetHeaders() {
		out = append(out, h.GetName()+": "+h.GetValue())
	}
	return out
}

// Another assertion with the same passkey that is written between this one's read and its write wins, and this one is refused as a
// replay: no code is made for it.
//
// verifies: REQ-AUTHN-024, REQ-AUTHN-051
func TestAPasskeySignInThatLosesTheRaceMakesNoCode(t *testing.T) {
	e, k, _ := passkeyPerson(t, false)
	pg := e.page(marked())
	codes := e.codes()
	id := key("staff-passkey", testTenant, e.store.ids("staff-passkey", testTenant)[0])
	e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		for _, op := range ops {
			if op.GetAddress().GetKind() == "staff-passkey" {
				s.items[id].version++ // the other assertion was written
			}
		}
	}
	r := e.answer(pg, k.Get(pg.options))
	if r.GetStatus() != http.StatusBadRequest || e.codes() != codes || !failedWith(e, "session.passkey_signin", "reuse") {
		t.Errorf("status %d, %d new codes, records %q", r.GetStatus(), e.codes()-codes, e.signInRecords())
	}
}

// ---- the upstream is asked again --------------------------------------------------------------------------------------

// A passkey signs in for upstream_recheck after the person's last sign-in at the upstream. Past it the browser goes to the upstream
// for the same request, the client gets its answer from there, and the passkey is good again.
//
// verifies: REQ-AUTHN-020
func TestAPasskeyPastTheRecheckGoesToTheUpstreamForTheSameRequest(t *testing.T) {
	const recheck = 14 * 24 * time.Hour
	e, k, subject := passkeyPerson(t, false)
	e.clk.advance(recheck)
	pg := e.page(marked())
	goesTo(t, e.answer(pg, k.Get(pg.options))) // the last moment of the window
	e.clk.advance(time.Second)

	p := marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.State, r.Prompt = "stale-state", "login" })
	pg = e.page(p)
	codes, count, asked := e.codes(), e.stored(subject)[0].GetSignCount(), len(e.policy.requests())
	r := e.answer(pg, k.Get(pg.options))
	up := goesTo(t, r)
	if up.Host != "idp.example.test" || up.RawQuery != pg.link.RawQuery {
		t.Fatalf("the browser goes to %s, want the page's own link %s", up, pg.link)
	}
	if b := e.upstream.begins[len(e.upstream.begins)-1]; b.GetPrompt() != "login" || b.GetMaxAge() != int64(recheck/time.Second) {
		t.Errorf("the upstream was asked with prompt %q and max_age %v", b.GetPrompt(), b.MaxAge)
	}
	// The pending sign-in stays: the callback needs it.
	if set, cleared := cookiesOf(r); set != nil || !slices.Equal(cleared, []string{sessiond.CeremonyCookie}) {
		t.Errorf("sets %v and clears %v", set, cleared)
	}
	if e.codes() != codes || e.stored(subject)[0].GetSignCount() != count || len(e.policy.requests()) != asked {
		t.Error("a passkey past the recheck wrote something or was decided on")
	}
	if !failedWith(e, "session.passkey_signin", "upstream_recheck") {
		t.Errorf("records %q", e.signInRecords())
	}

	e.upstream.assertion = e.freshAssertion()
	cb := e.callback(&sessionv2alpha1.CallbackRequest{
		Code: "upstream-code-1", State: up.Query().Get("state"), Iss: "https://idp.example.test/realms/test", Cookie: pg.signin,
	})
	if q := location(t, cb).Query(); q.Get("code") == "" || q.Get("state") != "stale-state" {
		t.Fatalf("the client gets %v", q)
	}
	if got := e.stored(subject)[0].GetUpstreamCheckedAt().AsTime(); !got.Equal(e.clk.now()) {
		t.Errorf("the upstream sign-in is kept as %v, want now", got)
	}
	e.clk.advance(recheck)
	pg = e.page(marked())
	if goesTo(t, e.answer(pg, k.Get(pg.options))).Query().Get("code") == "" {
		t.Error("the passkey is not good again after the upstream sign-in")
	}
}

// A full sign-in at the upstream is needed again, and not an answer from its single sign-on session: the time kept is the upstream's
// auth_time, it never goes back, and an upstream that ignores max_age signs the person in and leaves the passkey past the window.
func TestAnOldUpstreamSessionDoesNotRenewAPasskey(t *testing.T) {
	const recheck = 14 * 24 * time.Hour
	for name, tc := range map[string]struct {
		age   time.Duration
		none  bool
		fresh bool
	}{
		"an old session":           {age: recheck + time.Hour},
		"a session in the window":  {age: recheck - time.Hour, fresh: true},
		"a sign-in now":            {fresh: true},
		"a clock a little ahead":   {age: -time.Second, fresh: true},
		"no auth_time":             {none: true, fresh: true},
		"older than the last time": {age: 40 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			e, k, subject := passkeyPerson(t, false)
			before := e.stored(subject)[0].GetUpstreamCheckedAt().AsTime()
			e.clk.advance(recheck + time.Minute)
			a := e.freshAssertion()
			want := e.clk.now()
			if tc.age > 0 {
				want = want.Add(-tc.age)
			}
			if want.Before(before) {
				want = before
			}
			a.AuthTime = timestampOf(e.clk.now().Add(-tc.age))
			if tc.none {
				a.AuthTime = nil
			}
			e.upstream.assertion = a
			e.signIn()
			if got := e.stored(subject)[0].GetUpstreamCheckedAt().AsTime(); !got.Equal(want) {
				t.Errorf("kept %v, want %v", got, want)
			}
			pg := e.page(marked())
			host := "idp.example.test"
			if tc.fresh {
				host = "127.0.0.1:43210"
			}
			if got := goesTo(t, e.answer(pg, k.Get(pg.options))).Host; got != host {
				t.Errorf("the browser goes to %s, want %s", got, host)
			}
		})
	}
}

// What the client asked for stays when it is stricter than the window, and what the client asked is not changed by the window.
func TestTheRecheckAsksForTheStricterMaxAge(t *testing.T) {
	const recheck = 14 * 24 * time.Hour
	window := int64(recheck / time.Second)
	for asked, want := range map[string]int64{"": window, "0": 0, "60": 60, "99999999": window} {
		t.Run("max_age "+asked, func(t *testing.T) {
			e, k, _ := passkeyPerson(t, false)
			e.clk.advance(recheck + time.Second)
			pg := e.page(marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = asked }))
			if goesTo(t, e.answer(pg, k.Get(pg.options))).Host != "idp.example.test" {
				t.Fatal("taken past the window")
			}
			if b := e.upstream.begins[len(e.upstream.begins)-1]; b.MaxAge == nil || b.GetMaxAge() != want {
				t.Errorf("max_age %v, want %d", b.MaxAge, want)
			}
			// An upstream that states no auth_time cannot meet a max_age of the client, and the window is not one.
			a := e.freshAssertion()
			a.AuthTime = nil
			e.upstream.assertion = a
			cb := e.callback(&sessionv2alpha1.CallbackRequest{
				Code: "upstream-code-1", State: pg.link.Query().Get("state"), Iss: "https://idp.example.test/realms/test", Cookie: pg.signin,
			})
			if got := location(t, cb).Query().Get("code") != ""; got != (asked == "") {
				t.Errorf("a code: %v", got)
			}
		})
	}
}

// The window is SignInMethods.upstream_recheck, and 14 days when it does not say.
func TestTheRecheckWindowIsTheConfiguredOne(t *testing.T) {
	for name, tc := range map[string]struct {
		set  *durationpb.Duration
		want time.Duration
	}{
		"an hour": {durationpb.New(time.Hour), time.Hour},
		"absent":  {nil, 14 * 24 * time.Hour},
		"zero":    {durationpb.New(0), 14 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			e, k, _ := passkeyPerson(t, true)
			e.store.put("sign-in-methods", "", "default", &configv2alpha1.SignInMethods{PasskeyAcr: passkeyACR, RegistrationClient: testClient, UpstreamRecheck: tc.set})
			e.clk.advance(tc.want)
			pg := e.page(marked())
			if goesTo(t, e.answer(pg, k.Get(pg.options))).Host != "127.0.0.1:43210" {
				t.Error("refused within the window")
			}
			e.clk.advance(time.Second)
			pg = e.page(marked())
			if goesTo(t, e.answer(pg, k.Get(pg.options))).Host != "idp.example.test" {
				t.Error("taken past the window")
			}
		})
	}
}

// The upstream may be down when it must be asked again: the sign-in is unavailable, and never goes on without it.
func TestAPasskeyPastTheRecheckNeedsTheUpstream(t *testing.T) {
	for _, tc := range []struct {
		code   connect.Code
		status int32 // 0 is an RPC error
	}{{connect.CodeUnavailable, 0}, {connect.CodeInvalidArgument, http.StatusBadRequest}} {
		e, k, _ := passkeyPerson(t, false)
		e.clk.advance(15 * 24 * time.Hour)
		pg := e.page(marked())
		codes := e.codes()
		e.upstream.beginErr = connect.NewError(tc.code, nil)
		res, err := e.client.PasskeySignIn(context.Background(), connect.NewRequest(&sessionv2alpha1.PasskeySignInRequest{
			Response: string(k.Get(pg.options)), Cookie: pg.ceremony, SigninCookie: pg.signin,
		}))
		if tc.status == 0 && connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("%v: %v", tc.code, err)
		}
		if tc.status != 0 && (err != nil || res.Msg.GetStatus() != tc.status || !failedWith(e, "session.passkey_signin", "upstream")) {
			t.Errorf("%v: %v %v", tc.code, res, err)
		}
		if e.codes() != codes {
			t.Errorf("%v: a code was made", tc.code)
		}
	}
}

// A sign-in at the upstream is kept in the passkeys that were registered after that account and in no other, and it never fails for
// it: with the passkeys unreadable the person still gets their code.
func TestAnUpstreamSignInIsKeptInThePasskeysOfItsAccount(t *testing.T) {
	e, _, subject := passkeyPerson(t, false)
	other := newSoftKey(t, 32, true)
	opts, sealed, err := e.svc.RegisterBegin(ctx, testTenant, subject, "another/alice", e.grant())
	if err != nil {
		t.Fatal(err)
	}
	other.origin = passkeyOrigin
	if _, err := e.svc.RegisterFinish(ctx, testTenant, sealed, other.Create(opts), e.grant()); err != nil {
		t.Fatal(err)
	}
	registered := e.clk.now()
	e.clk.advance(time.Hour)
	e.upstream.assertion = e.freshAssertion()
	e.signIn()
	for _, r := range e.stored(subject) {
		want := registered
		if r.GetAccount() == "workforce/alice" {
			want = e.clk.now()
		}
		if got := r.GetUpstreamCheckedAt().AsTime(); !got.Equal(want) {
			t.Errorf("%s: checked at %v, want %v", r.GetAccount(), got, want)
		}
		if r.GetLastUsedAt() != nil {
			t.Errorf("%s: a sign-in at the upstream counted as a use", r.GetAccount())
		}
	}
	// The indexes are still there: the passkeys are found again.
	for _, id := range e.store.ids("staff-passkey", testTenant) {
		if n := e.store.indexNames("staff-passkey", testTenant, id); len(n) != 2 {
			t.Errorf("indexes %v", n)
		}
		e.store.putRaw("staff-passkey", testTenant, id, []byte("damaged"))
	}
	e.signIn()
}

// ---- what the client asked --------------------------------------------------------------------------------------------

// A passkey is a fresh authentication of the person, so it meets prompt=login and any max_age; the client's acr_values and
// id_token_hint hold it as they hold the callback.
//
// verifies: REQ-AUTHN-009
func TestAPasskeySignInIsHeldToWhatTheClientAsked(t *testing.T) {
	type change = func(*sessionv2alpha1.AuthorizeRequest)
	for name, tc := range map[string]struct {
		change    change
		err, reas string
	}{
		"prompt=login": {change: func(r *sessionv2alpha1.AuthorizeRequest) { r.Prompt = "login" }},
		"max_age=0":    {change: func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "0" }},
		"max_age=60":   {change: func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "60" }},
		"prompt=login and max_age=1": {change: func(r *sessionv2alpha1.AuthorizeRequest) {
			r.Prompt, r.MaxAge = "login", "1"
		}},
		"acr_values of a passkey": {change: func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues = passkeyACR }},
		"acr_values with another": {change: func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues = otherACR + " " + passkeyACR }},
		"the hint of somebody else": {change: func(r *sessionv2alpha1.AuthorizeRequest) {
			r.IdTokenHint = hintOf(hintClaims("somebody-else"))
		}, err: "login_required", reas: "id_token_hint"},
	} {
		t.Run(name, func(t *testing.T) {
			e, k, subject := passkeyPerson(t, false)
			p := marked(tc.change)
			pg := e.page(p)
			e.clk.advance(4 * time.Minute) // the person takes their time: the assertion is what counts
			codes := e.codes()
			q := goesTo(t, e.answer(pg, k.Get(pg.options))).Query()
			if q.Get("error") != tc.err || q.Get("state") != "client-state-1" {
				t.Fatalf("the client gets %v", q)
			}
			if got := e.signInRecords(); !slices.Equal(got, []string{tc.reas}) {
				t.Errorf("records %q", got)
			}
			if tc.err != "" {
				if e.codes() != codes || e.stored(subject)[0].GetLastUsedAt() != nil {
					t.Error("a refused sign-in wrote something")
				}
				return
			}
			id, _ := e.redeem(q.Get("code"), p)
			if id["acr"] != passkeyACR || num(id, "auth_time") != e.clk.now().Unix() {
				t.Errorf("claims %v", id)
			}
		})
	}
	t.Run("the hint of the person", func(t *testing.T) {
		e, k, _ := passkeyPerson(t, false)
		p := marked()
		pg := e.page(p)
		_, all := e.redeem(goesTo(t, e.answer(pg, k.Get(pg.options))).Query().Get("code"), p)
		pg = e.page(marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.IdTokenHint = all["id_token"].(string) }))
		if q := goesTo(t, e.answer(pg, k.Get(pg.options))).Query(); q.Get("code") == "" {
			t.Errorf("the client gets %v", q)
		}
	})
	t.Run("prompt=none is login_required and never the page", func(t *testing.T) {
		e, _, _ := passkeyPerson(t, false)
		begins := len(e.upstream.begins)
		for _, acr := range []string{"", passkeyACR} {
			a := e.authorize(marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.Prompt, r.AcrValues = "none", acr }).req)
			if q := location(t, a).Query(); q.Get("error") != "login_required" || q.Get("state") != "client-state-1" {
				t.Errorf("the client gets %v", q)
			}
		}
		if len(e.upstream.begins) != begins {
			t.Error("the upstream was asked")
		}
	})
	t.Run("prompt=consent is refused before the page", func(t *testing.T) {
		e, _, _ := passkeyPerson(t, false)
		a := e.authorize(marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.Prompt = "consent" }).req)
		if q := location(t, a).Query(); q.Get("error") != "consent_required" {
			t.Errorf("the client gets %v", q)
		}
	})
}

// Policy decides about a sign-in with a passkey as about any other, on the person, the account and how they authenticated. A denial
// goes to the client, and the passkey is not written.
func TestPolicyDecidesAboutASignInWithAPasskey(t *testing.T) {
	e, k, subject := passkeyPerson(t, true)
	pg := e.page(marked())
	codes := e.codes()
	var asked *policyv2alpha1.DecideRequest
	e.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		asked = r
		return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1", Reasons: []*policyv2alpha1.Reason{{PolicyId: "no"}}}, nil
	}
	r := e.answer(pg, k.Get(pg.options))
	if q := goesTo(t, r).Query(); q.Get("error") != "access_denied" || q.Get("code") != "" {
		t.Errorf("the client gets %v", q)
	}
	if asked.GetPrincipal().GetId() != subject || asked.GetResource().GetId() != testClient || !slices.Equal(asked.GetContext().GetAmr(), []string{"mfa", "swk"}) || !asked.GetContext().GetAmrPresent() {
		t.Errorf("policy was asked %v", asked)
	}
	if e.codes() != codes || e.stored(subject)[0].GetLastUsedAt() != nil {
		t.Error("a denied sign-in wrote something")
	}
	if set, cleared := cookiesOf(r); set != nil || !slices.Equal(cleared, []string{sessiond.CeremonyCookie, sessiond.SigninCookie}) {
		t.Errorf("sets %v and clears %v", set, cleared)
	}
	if got := e.signInRecords(); !slices.Equal(got, []string{"denied"}) {
		t.Errorf("records %q", got)
	}
}

// A client that asked for form_post gets it: the page posts to the client under a policy of its own, so it is not wrapped.
func TestAPasskeySignInAnswersInFormPost(t *testing.T) {
	e, k, _ := passkeyPerson(t, false)
	pg := e.page(marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.ResponseMode = "form_post" }))
	r := e.answer(pg, k.Get(pg.options))
	b := string(r.GetBody())
	if r.GetStatus() != http.StatusOK || r.GetFormPostOrigin() != "http://127.0.0.1:43210" || !strings.Contains(b, `name="code"`) || strings.Contains(b, "refresh") {
		t.Errorf("status %d form_post_origin %q body %q", r.GetStatus(), r.GetFormPostOrigin(), b)
	}
}
