//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// ---- a browser that keeps the session cookie ---------------------------------------------------------------------------

// browser is a browser that keeps the session cookie, with entry in front of session: it sends the cookie to the three routes that
// read it, and takes what the answers set. n makes the codes of the upstream differ.
type browser struct {
	e       *env
	session string
	n       int
}

// take keeps the session cookie of an answer, and says whether the answer had one.
func (b *browser) take(r *typev2alpha1.HttpReply) bool {
	for _, c := range headerOf(r, "Set-Cookie") {
		if v, ok := strings.CutPrefix(c, sessiond.SessionCookie+"="); ok {
			b.session, _, _ = strings.Cut(v, ";")
			return true
		}
	}
	return false
}

func (b *browser) authorize(r *sessionv2alpha1.AuthorizeRequest) *typev2alpha1.HttpReply {
	b.e.t.Helper()
	r.SessionCookie = b.session
	out := b.e.authorize(r)
	b.take(out)
	return out
}

// ask is an authorization request, changed by the test, and where the browser goes: to the upstream, or back to the client.
func (b *browser) ask(change ...func(*sessionv2alpha1.AuthorizeRequest)) (upstream bool, r *typev2alpha1.HttpReply, p authorizeParams) {
	b.e.t.Helper()
	p = newAuthorize()
	for _, c := range change {
		c(p.req)
	}
	r = b.authorize(p.req)
	return location(b.e.t, r).Host == "idp.example.test", r, p
}

// back is the callback of a sign-in that went to the upstream.
func (b *browser) back(a *typev2alpha1.HttpReply) *typev2alpha1.HttpReply {
	b.e.t.Helper()
	b.n++
	r := b.e.callback(&sessionv2alpha1.CallbackRequest{
		Code: fmt.Sprintf("upstream-code-%d", b.n) + location(b.e.t, a).Query().Get("state")[:8], State: location(b.e.t, a).Query().Get("state"),
		Iss: "https://idp.example.test/realms/test", Cookie: cookieValue(b.e.t, a), SessionCookie: b.session,
	})
	b.take(r)
	return r
}

// signIn is a sign-in that must go through the upstream, and returns the client's code.
func (b *browser) signIn(change ...func(*sessionv2alpha1.AuthorizeRequest)) (code string, p authorizeParams) {
	b.e.t.Helper()
	upstream, a, p := b.ask(change...)
	if !upstream {
		b.e.t.Fatalf("the upstream was not asked: %s", location(b.e.t, a))
	}
	q := location(b.e.t, b.back(a)).Query()
	if q.Get("code") == "" {
		b.e.t.Fatalf("the sign-in failed: %v", q)
	}
	return q.Get("code"), p
}

// entries are what the browser's cookie holds.
func (b *browser) entries() []*sessionv2alpha1.SessionCookieEntry {
	b.e.t.Helper()
	if b.session == "" {
		return nil
	}
	id, enc, _ := strings.Cut(b.session, ".")
	env, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		b.e.t.Fatal(err)
	}
	pt, err := b.e.key.openForTest("cookie", &typev2alpha1.Address{Kind: "session-cookie", Id: id}, env)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return protoOf(b.e.t, pt, &sessionv2alpha1.SessionCookie{}).GetEntries()
}

// id is the id of the browser's session of the test tenant.
func (b *browser) id() string {
	b.e.t.Helper()
	for _, x := range b.entries() {
		if x.GetTenant() == testTenant {
			return x.GetSessionId()
		}
	}
	return ""
}

// holding is a browser with a cookie that session sealed for these entries.
func (e *env) holding(entries ...*sessionv2alpha1.SessionCookieEntry) *browser {
	e.t.Helper()
	const id = "abcdefghijklmnopqrstuvwxyz"
	env, err := e.key.sealForTest("cookie", &typev2alpha1.Address{Kind: "session-cookie", Id: id}, &sessionv2alpha1.SessionCookie{Entries: entries})
	if err != nil {
		e.t.Fatal(err)
	}
	return &browser{e: e, session: id + "." + base64.RawURLEncoding.EncodeToString(env)}
}

// session opens a stored BrowserSession.
func (e *env) session(tenant, id string) (rec *sessionv2alpha1.BrowserSession, version uint64) {
	e.t.Helper()
	raw, v, ok := e.store.raw("browser-session", tenant, id)
	if !ok {
		e.t.Fatalf("no session %s", id)
	}
	pt, err := e.key.openForTest("chain", &typev2alpha1.Address{Kind: "browser-session", Tenant: tenant, Id: id}, raw)
	if err != nil {
		e.t.Fatal(err)
	}
	return protoOf(e.t, pt, &sessionv2alpha1.BrowserSession{}), v
}

// says makes the upstream answer for the person with an authentication that is ago old.
func (e *env) says(who, acr string, ago time.Duration) {
	e.upstream.completeFn = func(*integrationv2alpha1.CompleteRequest) (*integrationv2alpha1.Assertion, error) {
		return &integrationv2alpha1.Assertion{
			Issuer: "https://idp.example.test/realms/test", SubjectClaim: "preferred_username", Subject: who,
			Acr: &acr, Amr: []string{"pwd"}, AmrPresent: true, AuthTime: timestampOf(e.clk.now().Add(-ago)),
		}, nil
	}
}

func prompting(v string) func(*sessionv2alpha1.AuthorizeRequest) {
	return func(r *sessionv2alpha1.AuthorizeRequest) { r.Prompt = v }
}

// stepUp is a policy that asks for another authentication (@step_up).
func stepUp(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	return &policyv2alpha1.DecideResponse{
		Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-stale", Digest: "digest-1",
		Reasons: []*policyv2alpha1.Reason{{PolicyId: "fresh-mfa", Annotations: map[string]string{"step_up": "max_age=900"}}},
	}, nil
}

// ---- the admission ----------------------------------------------------------------------------------------------------

// A returning browser gets a code without the upstream. The tokens state the authentication that the session holds, with its time
// and not the time of the request; policy decides again, on the same person; and each chain has a sid of its own and names the
// session. The admission writes nothing but the code and leaves the cookie as it is.
//
// verifies: REQ-SESS-004
func TestAReturningBrowserIsAdmittedFromItsSession(t *testing.T) {
	e := newEnv(t, func(o *options) { o.extra = []*configv2alpha1.InstallationClient{clientOf("other-client")} })
	b := &browser{e: e}
	e.says("alice", acrMFA, 30*time.Second)
	authTime := e.clk.now().Add(-30 * time.Second).Unix()
	code, p := b.signIn()
	first, _ := e.redeem(code, p)
	cookie, id := b.session, b.id()
	_, version := e.session(testTenant, id)

	sids := []any{first["sid"]}
	for i, client := range []string{testClient, "other-client", testClient} {
		e.clk.advance(2 * time.Hour)
		writes := len(e.store.writes)
		upstream, r, p := b.ask(func(r *sessionv2alpha1.AuthorizeRequest) { r.ClientId = client })
		q := location(t, r).Query()
		if upstream || q.Get("code") == "" || q.Get("state") != "client-state-1" || q.Get("iss") != testIssuer {
			t.Fatalf("round %d: upstream %v, redirect %v", i, upstream, q)
		}
		if set, cleared := cookiesOf(r); set != nil || cleared != nil {
			t.Errorf("the admission sets %v and clears %v", set, cleared)
		}
		if n := len(e.store.writes) - writes; n != 1 {
			t.Errorf("the admission made %d writes, want the code alone", n)
		}
		claims, _ := e.redeem(q.Get("code"), p)
		if claims["sub"] != first["sub"] || num(claims, "auth_time") != authTime || claims["acr"] != acrMFA || fmt.Sprint(claims["amr"]) != "[pwd]" {
			t.Errorf("claims %v, want those of the sign-in", claims)
		}
		if slices.Contains(sids, claims["sid"]) {
			t.Errorf("the sid %v is used twice", claims["sid"])
		}
		sids = append(sids, claims["sid"])
	}
	if len(e.upstream.begins) != 1 || len(e.upstream.completes) != 1 {
		t.Errorf("the upstream was asked %d and %d times, want once", len(e.upstream.begins), len(e.upstream.completes))
	}
	if _, v := e.session(testTenant, id); b.session != cookie || v != version {
		t.Error("an admission changed the session or its cookie")
	}
	start := e.clk.now().Add(-6 * time.Hour)
	for _, sid := range sids {
		c, _, ok := e.chain(sid.(string))
		if !ok || c.GetBrowserSession() != id || !c.GetEndsAt().AsTime().Equal(start.Add(12*time.Hour)) {
			t.Errorf("chain %v, want one that names %s and ends with it", c, id)
		}
	}
	// Policy was asked at the admission, about the person themselves, with the age of the authentication.
	reqs := e.policy.requests()
	last := reqs[len(reqs)-2]
	if last.GetPerson().GetSubject() != first["sub"] || !slices.Equal(last.GetPerson().GetAccounts(), []string{"workforce/alice"}) || last.GetContext().GetAuthAge() != 6*3600+30 {
		t.Errorf("policy was asked %v", last)
	}
	// The upstream was not asked, so there is no name to write, and the grant does not reach that far.
	if !slices.Equal(last.GetGrantStoreVerbs(), []string{"create"}) {
		t.Errorf("the grant asks for %v", last.GetGrantStoreVerbs())
	}
}

// The audit record of the authorization says that a session answered it, names the person and the decision, and holds neither the
// id of the session nor the account.
func TestTheAdmissionIsInTheAuditRecordOfTheAuthorization(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	b.ask()
	recs := e.records()
	sluis := func(r map[string]any) map[string]any {
		un, _ := r["unmapped"].(map[string]any)
		m, _ := un["sluis"].(map[string]any)
		return m
	}
	if got := e.eventCodes(); !slices.Equal(got, []string{sessiond.ActionAuthorize, sessiond.ActionSignin, sessiond.ActionAuthorize}) {
		t.Fatalf("records %v", got)
	}
	if _, ok := sluis(recs[0])["browser_session"]; ok {
		t.Error("the authorization that went to the upstream says a session answered it")
	}
	if sluis(recs[2])["browser_session"] != true || recs[2]["authorizations"] == nil || sluis(recs[2])["pkce"] != "s256" {
		t.Errorf("record %v", recs[2])
	}
	for _, raw := range e.transport.records() {
		if strings.Contains(string(raw), b.id()) || strings.Contains(string(raw), "alice") {
			t.Errorf("the record names the session or the account: %s", raw)
		}
	}
}

// A session that is live and not enough for the request sends the person to the upstream, as one with no session, and stays: what
// the client asked is not weakened by it. For prompt=none the answer is login_required, and the upstream is not asked.
//
// verifies: REQ-AUTHN-007, REQ-AUTHN-008, REQ-AUTHN-034
func TestASessionThatIsNotEnoughAsksForSignIn(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*sessionv2alpha1.AuthorizeRequest)
		ok     bool
	}{
		{"nothing asked", func(*sessionv2alpha1.AuthorizeRequest) {}, true},
		{"max_age it meets", func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "3600" }, true},
		{"max_age it is too old for", func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "600" }, false},
		{"max_age=0", func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "0" }, false},
		{"the acr it has", func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues = acrHigh + " " + acrMFA }, true},
		{"an acr it does not have", func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues = acrHigh }, false},
		{"a hint of another person", func(r *sessionv2alpha1.AuthorizeRequest) {
			r.IdTokenHint = hintOf(hintClaims("abcdefghijklmnopqrstuvwxyz"))
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := acrEnv(t)
			b := &browser{e: e}
			e.says("alice", acrMFA, 0)
			b.signIn()
			id := b.id()
			e.clk.advance(30 * time.Minute)
			if upstream, r, _ := b.ask(c.change); upstream == c.ok {
				t.Errorf("redirect %s", location(t, r))
			}
			begins := len(e.upstream.begins)
			_, r, _ := b.ask(c.change, prompting("none"))
			if q := location(t, r).Query(); (q.Get("code") != "") != c.ok || !c.ok && q.Get("error") != "login_required" {
				t.Errorf("prompt=none: %v", q)
			}
			if len(e.upstream.begins) != begins {
				t.Error("prompt=none asked the upstream")
			}
			if b.id() != id {
				t.Error("the session left the cookie")
			}
		})
	}
	t.Run("prompt=login", func(t *testing.T) {
		e := newEnv(t, nil)
		b := &browser{e: e}
		b.signIn()
		if upstream, r, _ := b.ask(prompting("login")); !upstream {
			t.Errorf("redirect %s", location(t, r))
		}
	})
	t.Run("the hint of the person", func(t *testing.T) {
		e := newEnv(t, nil)
		b := &browser{e: e}
		code, p := b.signIn()
		_, all := e.redeem(code, p)
		if upstream, r, _ := b.ask(func(r *sessionv2alpha1.AuthorizeRequest) { r.IdTokenHint = all["id_token"].(string) }); upstream {
			t.Errorf("redirect %s", location(t, r))
		}
	})
	t.Run("an upstream that gives no time", func(t *testing.T) {
		e := newEnv(t, nil)
		e.upstream.assertion = &integrationv2alpha1.Assertion{Issuer: "https://idp.example.test/realms/test", SubjectClaim: "preferred_username", Subject: "alice"}
		b := &browser{e: e}
		b.signIn()
		if upstream, _, _ := b.ask(func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "3600" }); !upstream {
			t.Error("an authentication with no time met max_age")
		}
		upstream, r, p := b.ask()
		if upstream {
			t.Fatal("the session was not used")
		}
		if claims, _ := e.redeem(location(t, r).Query().Get("code"), p); claims["auth_time"] != nil || claims["acr"] != nil {
			t.Errorf("claims %v: sluis filled in what the upstream did not say", claims)
		}
	})
}

// ---- a session that is over --------------------------------------------------------------------------------------------

// A cookie is worth nothing without its item. Whoever ended the session, and however good the cookie is, the next authorization asks
// for sign-in, the cookie loses the entry, and the sign-in that follows is a session of its own.
//
// verifies: REQ-SESS-056
func TestACookieWithoutItsSessionAsksForSignIn(t *testing.T) {
	entry := func(e *env, tenant, subject string) *sessionv2alpha1.SessionCookieEntry {
		return &sessionv2alpha1.SessionCookieEntry{Tenant: tenant, SessionId: e.store.ids("browser-session", testTenant)[0], Subject: subject}
	}
	for name, spoil := range map[string]func(e *env, b *browser) *browser{
		"the item was deleted": func(e *env, b *browser) *browser {
			e.store.remove("browser-session", testTenant, b.id())
			return b
		},
		"the limit has passed": func(e *env, b *browser) *browser { e.clk.advance(12 * time.Hour); return b },
		"the last minute":      func(e *env, b *browser) *browser { e.clk.advance(12*time.Hour - time.Minute); return b },
		"the limit is shorter now": func(e *env, b *browser) *browser {
			e.store.put("token-lifetime", "", "default", &configv2alpha1.TokenLifetime{HumanSessionAbsolute: durationpb.New(time.Hour)})
			e.clk.advance(time.Hour)
			return b
		},
		"the entry names another person": func(e *env, _ *browser) *browser { return e.holding(entry(e, testTenant, "mallory")) },
		"the item is of another address": func(e *env, b *browser) *browser {
			raw, _, _ := e.store.raw("browser-session", testTenant, b.id())
			other := strings.Repeat("a", 52)
			e.store.putRaw("browser-session", testTenant, other, raw)
			return e.holding(&sessionv2alpha1.SessionCookieEntry{Tenant: testTenant, SessionId: other, Subject: b.entries()[0].GetSubject()})
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			b := &browser{e: e}
			b.signIn()
			old, start := b.id(), e.clk.now()
			b = spoil(e, b)
			replayed := b.session
			_, r, _ := b.ask(prompting("none"))
			if q := location(t, r).Query(); q.Get("error") != "login_required" {
				t.Fatalf("prompt=none: %v", q)
			}
			if len(b.entries()) != 0 {
				t.Error("the entry is still in the cookie")
			}
			b.session = replayed
			b.signIn()
			if b.id() == old || b.id() == "" {
				t.Error("the session that was over goes on")
			}
			if rec, _ := e.session(testTenant, b.id()); rec.GetStartedAt().AsTime().Before(start) {
				t.Error("the new session counts from the old start")
			}
		})
	}
}

// A cookie that session did not make for this boundary is no session, and never an error: the browser signs in as one that has
// none. The same cookie at the callback does not fail the sign-in either, and does not name the session that follows.
func TestACookieThatDoesNotOpenIsNoSession(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	good, id := b.session, b.id()
	pending := cookieValue(t, e.authorize(newAuthorize().req))
	invalid := e.holding(&sessionv2alpha1.SessionCookieEntry{Tenant: testTenant, SessionId: "../person/x", Subject: "alice"}).session
	for name, cookie := range map[string]string{
		"garbage":               "not-a-cookie",
		"no envelope":           strings.SplitN(good, ".", 2)[0] + ".",
		"altered":               altered(good),
		"another id":            "bbcdefghijklmnopqrstuvwxyz." + strings.SplitN(good, ".", 2)[1],
		"the sign-in cookie":    pending,
		"an entry with no id":   invalid,
		"a very long one":       good + strings.Repeat("A", 4096),
		"not base64":            strings.SplitN(good, ".", 2)[0] + ".%%%%",
		"a bad id, good values": "../../../../etc/passwd...." + "." + strings.SplitN(good, ".", 2)[1],
	} {
		t.Run(name, func(t *testing.T) {
			b := &browser{e: e, session: cookie}
			upstream, a, _ := b.ask()
			if !upstream {
				t.Fatalf("redirect %s", location(t, a))
			}
			if _, cleared := cookiesOf(a); !slices.Equal(cleared, []string{sessiond.SessionCookie}) {
				t.Errorf("clears %v", cleared)
			}
			b.session = cookie
			if q := location(t, b.back(a)).Query(); q.Get("code") == "" {
				t.Fatalf("the sign-in failed: %v", q)
			}
			if b.id() == id || b.id() == "" {
				t.Errorf("the session is %q", b.id())
			}
		})
	}
}

// ---- a sign-in keeps the session ---------------------------------------------------------------------------------------

// The item is sealed under the tenant's chain key, found by a keyed hash of the subject, and lives as long as the session may. Its
// id is 256 random bits, and nothing of the person is in the clear in the store.
func TestASignInStoresASealedSession(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	ids, subject := e.store.ids("browser-session", testTenant), e.store.ids("person", testTenant)[0]
	if len(ids) != 1 || len(ids[0]) != 52 || ids[0] != b.id() {
		t.Fatalf("sessions %v, the cookie names %q", ids, b.id())
	}
	raw, _, _ := e.store.raw("browser-session", testTenant, ids[0])
	if raw[0] != 1 || strings.Contains(string(raw), subject) || strings.Contains(string(raw), "alice") {
		t.Error("the item is not sealed")
	}
	if got := e.store.indexNames("browser-session", testTenant, ids[0]); !slices.Equal(got, []string{"by_subject"}) {
		t.Errorf("indexes %v", got)
	}
	if ttl := e.store.ttls[key("browser-session", testTenant, ids[0])]; ttl != 12*time.Hour {
		t.Errorf("ttl %v, want the absolute limit", ttl)
	}
	rec, _ := e.session(testTenant, ids[0])
	if rec.GetSubject() != subject || !rec.GetStartedAt().AsTime().Equal(e.clk.now()) || !rec.GetEndsAt().AsTime().Equal(e.clk.now().Add(12*time.Hour)) {
		t.Errorf("session %v", rec)
	}
}

// A session is in the store and in no process: another instance, or one that was restarted, admits the browser as the first does.
func TestASessionSurvivesARestart(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	p := newAuthorize()
	p.req.SessionCookie = b.session
	res, err := e.replica().Authorize(context.Background(), connect.NewRequest(p.req))
	if err != nil {
		t.Fatal(err)
	}
	if q := location(t, res.Msg).Query(); q.Get("code") == "" {
		t.Errorf("redirect %v", q)
	}
}

// Every cookie that session sets has the __Host- prefix and what the prefix needs (Secure, Path=/ and no Domain), and HttpOnly.
//
// verifies: REQ-SESS-007
func TestTheCookiesAreHostPrefixedSecureAndHttpOnly(t *testing.T) {
	e, k, _ := passkeyPerson(t, false)
	b := &browser{e: e}
	_, a, _ := b.ask()
	replies := []*typev2alpha1.HttpReply{a, b.back(a)}
	pg := e.page(marked())
	replies = append(replies, pg.reply, e.answer(pg, k.Get(pg.options)))
	seen := map[string]bool{}
	for _, r := range replies {
		for _, c := range headerOf(r, "Set-Cookie") {
			name, _, _ := strings.Cut(c, "=")
			seen[name] = true
			attrs := strings.Split(c, "; ")[1:]
			if !strings.HasPrefix(name, "__Host-") || !slices.Contains(attrs, "Secure") || !slices.Contains(attrs, "HttpOnly") || !slices.Contains(attrs, "Path=/") || strings.Contains(c, "Domain") {
				t.Errorf("cookie %s has %v", name, attrs)
			}
			if name == sessiond.SessionCookie && (!slices.Contains(attrs, "SameSite=Lax") || !slices.Contains(attrs, "Max-Age=43200")) {
				t.Errorf("the session cookie has %v", attrs)
			}
		}
	}
	for _, n := range []string{sessiond.SigninCookie, sessiond.CeremonyCookie, sessiond.PasskeyCookie, sessiond.SessionCookie} {
		if !seen[n] {
			t.Errorf("no answer sets %s", n)
		}
	}
}

// session holds no cookie key and remembers no cookie: each request that carries the cookie has it opened at key@ under the
// boundary's cookie key, in one call with the sign-in cookie where there is one, and each answer that sets it has it sealed there.
//
// verifies: REQ-SESS-045
func TestTheSessionCookieIsOpenedAtKeyOnEveryRequest(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	count := func(f func()) (opens, seals int) {
		e.key.reset()
		f()
		for _, c := range e.key.called() {
			switch c {
			case "open cookie":
				opens++
			case "seal cookie":
				seals++
			}
		}
		return opens, seals
	}
	for range 3 {
		// The seal is of the code's facts.
		if opens, seals := count(func() { b.ask() }); opens != 1 || seals != 1 {
			t.Errorf("an admission opens %d and seals %d", opens, seals)
		}
	}
	var a *typev2alpha1.HttpReply
	e.says("alice", acrMFA, 0)
	if opens, seals := count(func() { _, a, _ = b.ask(prompting("login")) }); opens != 1 || seals != 1 {
		t.Errorf("a sign-in opens %d and seals %d", opens, seals)
	}
	if opens, seals := count(func() { b.back(a) }); opens != 2 || seals != 2 {
		t.Errorf("a callback opens %d and seals %d", opens, seals)
	}
}

// A new authentication of the same person is kept in the session they have: the assurance and its time change, the id, the start and
// the end do not. One that is older than what the session has does not replace it.
func TestANewAuthenticationRefreshesTheSessionAndNeverItsStart(t *testing.T) {
	e := acrEnv(t)
	b := &browser{e: e}
	e.says("alice", acrLower, 0)
	b.signIn()
	id := b.id()
	first, _ := e.session(testTenant, id)

	e.clk.advance(time.Hour)
	e.says("alice", acrMFA, 0)
	code, p := b.signIn(func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues = acrMFA })
	stepped, _ := e.session(testTenant, id)
	if b.id() != id || stepped.GetAcr() != acrMFA || !stepped.GetAuthTime().AsTime().Equal(e.clk.now()) || !stepped.GetAuthenticatedAt().AsTime().Equal(e.clk.now()) {
		t.Errorf("after the step-up: %v", stepped)
	}
	if !proto.Equal(stepped.GetStartedAt(), first.GetStartedAt()) || !proto.Equal(stepped.GetEndsAt(), first.GetEndsAt()) {
		t.Error("the step-up moved the start or the end")
	}
	if ttl := e.store.ttls[key("browser-session", testTenant, id)]; ttl != 11*time.Hour {
		t.Errorf("ttl %v, want what is left", ttl)
	}
	if got := e.store.indexNames("browser-session", testTenant, id); !slices.Equal(got, []string{"by_subject"}) {
		t.Errorf("indexes %v", got)
	}
	// The chain of the step-up ends with the session that it belongs to.
	claims, _ := e.redeem(code, p)
	if c, _, _ := e.chain(claims["sid"].(string)); !c.GetEndsAt().AsTime().Equal(first.GetEndsAt().AsTime()) {
		t.Errorf("the chain ends at %v", c.GetEndsAt().AsTime())
	}

	// A tab that went to the upstream before the browser had a session comes back, and the upstream answers from its own session, which
	// is older than the step-up.
	e.clk.advance(time.Minute)
	e.says("alice", acrLower, time.Hour)
	if q := location(t, b.back(e.authorize(newAuthorize().req))).Query(); q.Get("code") == "" {
		t.Fatalf("redirect %v", q)
	}
	if after, _ := e.session(testTenant, id); b.id() != id || !proto.Equal(after, stepped) {
		t.Errorf("an older authentication replaced the step-up: %v", after)
	}
}

// Another person in the same browser gets a session with an id of their own, and the cookie names theirs alone; a cookie from before
// admits nobody but the person it was made for. This is what makes a planted session worthless to who planted it: the id that they
// know is never the victim's.
func TestAnotherPersonInTheBrowserGetsAnotherSession(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	e.says("mallory", acrMFA, 0)
	b.signIn()
	planted, mallory := b.session, b.id()
	who := e.store.ids("person", testTenant)[0]

	e.says("alice", acrMFA, 0)
	code, p := b.signIn(prompting("login"))
	claims, _ := e.redeem(code, p)
	if b.id() == mallory || len(b.entries()) != 1 || claims["sub"] == who {
		t.Fatalf("the cookie holds %v", b.entries())
	}
	if rec, _ := e.session(testTenant, mallory); rec.GetSubject() != who {
		t.Error("the first person's session has another subject")
	}
	old := &browser{e: e, session: planted}
	_, r, p := old.ask()
	if got, _ := e.redeem(location(t, r).Query().Get("code"), p); got["sub"] != who {
		t.Errorf("the old cookie admits %v", got["sub"])
	}
}

// Two sign-ins of one browser end at the same moment: both get their codes, they share the one session, and it keeps the later
// authentication.
func TestConcurrentCallbacksShareTheSession(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	id, cookie := b.id(), b.session
	e.clk.advance(time.Hour)
	e.says("alice", acrMFA, 0)
	const n = 6
	var answers [n]*typev2alpha1.HttpReply
	for i := range answers {
		_, answers[i], _ = b.ask(prompting("login"))
	}
	var wg sync.WaitGroup
	for i, a := range answers {
		wg.Go(func() {
			own := &browser{e: e, session: cookie, n: 10 * (i + 1)}
			if q := location(t, own.back(a)).Query(); q.Get("code") == "" {
				t.Errorf("no code: %v", q)
			}
		})
	}
	wg.Wait()
	rec, _ := e.session(testTenant, id)
	if !rec.GetAuthTime().AsTime().Equal(e.clk.now()) {
		t.Errorf("the session has the authentication of %v", rec.GetAuthTime().AsTime())
	}
}

// A sign-in that loses a race for the session reads it again; one that finds it ended in between does not bring it back.
func TestASessionEndedDuringASignInDoesNotComeBack(t *testing.T) {
	for name, tc := range map[string]struct {
		race func(s *fakeStore, k string)
		same bool
	}{
		"another request wrote it": {func(s *fakeStore, k string) { s.items[k].version++ }, true},
		"it was ended":             {func(s *fakeStore, k string) { delete(s.items, k) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			b := &browser{e: e}
			b.signIn()
			id := b.id()
			e.clk.advance(time.Hour)
			e.says("alice", acrMFA, 0)
			_, a, _ := b.ask(prompting("login"))
			raced := false
			e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
				if !raced && ops[0].GetAddress().GetKind() == "browser-session" {
					raced = true
					tc.race(s, key("browser-session", testTenant, id))
				}
			}
			if q := location(t, b.back(a)).Query(); q.Get("code") == "" || !raced {
				t.Fatalf("raced %v, redirect %v", raced, q)
			}
			if (b.id() == id) != tc.same {
				t.Errorf("the session was %s and is %s", id, b.id())
			}
			if n := e.store.count("browser-session", testTenant); n != 1 {
				t.Errorf("%d sessions", n)
			}
		})
	}
}

// ---- who is refused ---------------------------------------------------------------------------------------------------

// The admission is the callback's: a person who is held, or whom policy denies, is refused at the client's redirect. They are not
// sent to the upstream, whose single sign-on would send them straight back, and the refusal is recorded about the person.
func TestTheAdmissionRefusesWhoTheCallbackRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil  func(e *env)
		reason string
	}{
		"held": {func(e *env) {
			e.store.putRaw("person-hold", testTenant, e.store.ids("person", testTenant)[0], []byte{1})
		}, "held"},
		"denied": {func(e *env) {
			e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
			}
		}, "denied"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			b := &browser{e: e}
			b.signIn()
			tc.spoil(e)
			codes := e.codes()
			for _, prompt := range []string{"", "none"} {
				_, r, _ := b.ask(prompting(prompt))
				if q := location(t, r).Query(); q.Get("error") != "access_denied" || q.Get("code") != "" || q.Get("state") != "client-state-1" {
					t.Errorf("prompt %q: %v", prompt, q)
				}
			}
			if len(e.upstream.begins) != 1 || e.codes() != codes {
				t.Errorf("the upstream was asked %d times, %d codes", len(e.upstream.begins), e.codes()-codes)
			}
			recs := e.records()
			if last := recs[len(recs)-1]; last["status_code"] != tc.reason || last["unmapped"].(map[string]any)["sluis"].(map[string]any)["browser_session"] != true {
				t.Errorf("record %v", last)
			}
		})
	}
}

// A sign-in again, which is how a step-up is met, goes to the upstream for a held person as for any other, and the callback
// refuses it.
//
// verifies: REQ-SUBJ-043
func TestASignInAgainOfAHeldPersonIsRefused(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	e.says("alice", acrMFA, 0)
	b.signIn()
	e.store.putRaw("person-hold", testTenant, e.store.ids("person", testTenant)[0], []byte{1})
	e.clk.advance(5 * time.Second)
	codes := e.codes()
	upstream, a, _ := b.ask(prompting("login"))
	if !upstream {
		t.Fatalf("redirect %s", location(t, a))
	}
	if q := location(t, b.back(a)).Query(); q.Get("error") != "access_denied" || q.Get("code") != "" {
		t.Errorf("the callback answers %v", q)
	}
	recs := e.records()
	if e.codes() != codes || recs[len(recs)-1]["status_code"] != "held" {
		t.Errorf("%d codes, record %v", e.codes()-codes, recs[len(recs)-1])
	}
}

// A policy that asks for another authentication gets one: the person goes to the upstream once, and what comes back is decided for
// good at the callback. A refusal there ends at the client, so /authorize and the upstream never send the browser to each other.
func TestAPolicyThatAsksForAStepUpSendsThePersonToTheUpstreamOnce(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	id := b.id()
	e.policy.decide = stepUp
	upstream, a, _ := b.ask()
	if !upstream {
		t.Fatalf("redirect %s", location(t, a))
	}
	if q := location(t, b.back(a)).Query(); q.Get("error") != "access_denied" {
		t.Errorf("the callback answers %v", q)
	}
	_, r, _ := b.ask(prompting("none"))
	if q := location(t, r).Query(); q.Get("error") != "login_required" {
		t.Errorf("prompt=none: %v", q)
	}
	e.policy.decide = nil
	if upstream, _, _ := b.ask(); upstream || b.id() != id {
		t.Error("the refusal ended the session")
	}
}

// The session cookie does not stand in for the sign-in cookie: a callback that this browser did not begin, or whose state is another,
// is refused with the page whatever session the browser has, and changes nothing in it.
//
// verifies: REQ-SESS-049
func TestASessionDoesNotLetAForgedCallbackIn(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	_, version := e.session(testTenant, b.id())
	_, a, _ := b.ask(prompting("login"))
	state := location(t, a).Query().Get("state")
	for name, r := range map[string]*sessionv2alpha1.CallbackRequest{
		"no sign-in cookie":             {State: state},
		"the session in its place":      {State: state, Cookie: b.session},
		"another state":                 {State: "forged", Cookie: cookieValue(t, a)},
		"a sign-in cookie that is bad":  {State: state, Cookie: cookieValue(t, a) + "AA"},
		"a sign-in cookie with no form": {State: state, Cookie: "x"},
	} {
		r.Code, r.SessionCookie = "upstream-code-forged", b.session
		out := e.callback(r)
		if out.GetStatus() != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, out.GetStatus())
		}
		if set, cleared := cookiesOf(out); set != nil || !slices.Equal(cleared, []string{sessiond.SigninCookie}) {
			t.Errorf("%s: sets %v and clears %v", name, set, cleared)
		}
	}
	if _, v := e.session(testTenant, b.id()); v != version || len(e.upstream.completes) != 1 {
		t.Error("a forged callback reached the session or the upstream")
	}
}

// ---- passkeys ---------------------------------------------------------------------------------------------------------

// A sign-in with a passkey begins or refreshes the session, which is then held to upstream_recheck as the passkey is: from the
// person's last sign-in at the upstream, and not from the use of the passkey. Past it the session is live and is not enough.
//
// verifies: REQ-AUTHN-083
func TestASessionDoesNotOutlastUpstreamRecheck(t *testing.T) {
	recheck := 14 * 24 * time.Hour
	signedIn := func(t *testing.T) (*env, *browser) {
		e, k, _ := passkeyPerson(t, false)
		seen := e.stored("")[0].GetUpstreamCheckedAt().AsTime()
		e.clk.advance(seen.Add(recheck - time.Hour).Sub(e.clk.now()))
		pg := e.page(marked())
		r := e.answer(pg, k.Get(pg.options))
		if q := goesTo(t, r).Query(); q.Get("code") == "" {
			t.Fatalf("the passkey did not sign in: %v", q)
		}
		b := &browser{e: e}
		b.take(r)
		return e, b
	}
	t.Run("within, then past", func(t *testing.T) {
		e, b := signedIn(t)
		at := e.clk.now().Unix()
		e.clk.advance(30 * time.Minute)
		upstream, r, p := b.ask()
		if upstream {
			t.Fatal("the session was not used")
		}
		if claims, _ := e.redeem(location(t, r).Query().Get("code"), p); claims["acr"] != passkeyACR || num(claims, "auth_time") != at {
			t.Errorf("claims %v", claims)
		}
		e.clk.advance(31 * time.Minute)
		if upstream, _, _ := b.ask(); !upstream {
			t.Error("the session extended upstream_recheck")
		}
		// A sign-in at the upstream lifts it, also one that the upstream answers from its own session.
		e.says("alice", acrMFA, 90*time.Minute)
		id := b.id()
		b.signIn()
		if upstream, _, _ := b.ask(); upstream || b.id() != id {
			t.Error("the session was not lifted by the sign-in at the upstream")
		}
		rec, _ := e.session(testTenant, id)
		if rec.GetAcr() != passkeyACR {
			t.Errorf("an older authentication replaced the passkey's: %v", rec)
		}
	})
	t.Run("passkeys turned off", func(t *testing.T) {
		e, b := signedIn(t)
		e.store.remove("sign-in-methods", "", "default")
		if upstream, _, _ := b.ask(); !upstream {
			t.Error("a passkey's session is used with passkeys off")
		}
	})
	t.Run("a session of the upstream has no such limit", func(t *testing.T) {
		e, _, _ := passkeyPerson(t, false)
		e.store.put("sign-in-methods", "", "default", &configv2alpha1.SignInMethods{PasskeyAcr: passkeyACR, RegistrationClient: testClient, UpstreamRecheck: durationpb.New(time.Hour)})
		b := &browser{e: e}
		b.signIn()
		e.clk.advance(2 * time.Hour)
		if upstream, _, _ := b.ask(); upstream {
			t.Error("the session was not used")
		}
	})
}

// A passkey as a step-up refreshes the session that the browser has, with the same id and start.
func TestAPasskeyRefreshesTheSession(t *testing.T) {
	e, k, _ := passkeyPerson(t, false)
	b := &browser{e: e}
	b.signIn()
	id := b.id()
	first, _ := e.session(testTenant, id)
	e.clk.advance(time.Hour)
	p := marked(func(r *sessionv2alpha1.AuthorizeRequest) { r.AcrValues, r.SessionCookie = passkeyACR, b.session })
	pg := e.page(p)
	res, err := e.client.PasskeySignIn(context.Background(), connect.NewRequest(&sessionv2alpha1.PasskeySignInRequest{
		Response: string(k.Get(pg.options)), Cookie: pg.ceremony, SigninCookie: pg.signin, SessionCookie: b.session,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if q := goesTo(t, res.Msg).Query(); q.Get("code") == "" {
		t.Fatalf("redirect %v", q)
	}
	b.take(res.Msg)
	rec, _ := e.session(testTenant, b.id())
	if b.id() != id || rec.GetAcr() != passkeyACR || !proto.Equal(rec.GetStartedAt(), first.GetStartedAt()) || rec.GetUpstreamCheckedAt() == nil {
		t.Errorf("session %s is %v", b.id(), rec)
	}
}

// ---- several tenants ---------------------------------------------------------------------------------------------------

// One browser has a session in each of two tenants, with a person of its own in each. The entry of one tenant never answers for the
// other, also when it names the other's session.
//
// verifies: REQ-SESS-058
func TestABrowserHoldsOneSessionForEachTenant(t *testing.T) {
	e := newEnv(t, nil)
	in := func(tenant string) {
		e.store.put("boundary", "", "default", &configv2alpha1.Boundary{Name: testBoundary, Environment: "development", Issuer: testIssuer, DefaultTenant: tenant})
	}
	b := &browser{e: e}
	b.signIn()
	in("globex")
	if upstream, _, _ := b.ask(); !upstream {
		t.Fatal("a session of acme answers for globex")
	}
	b.signIn()
	es := b.entries()
	if len(es) != 2 || es[0].GetTenant() != testTenant || es[1].GetTenant() != "globex" || es[0].GetSubject() == es[1].GetSubject() || es[0].GetSessionId() == es[1].GetSessionId() {
		t.Fatalf("the cookie holds %v", es)
	}
	for i, tenant := range []string{testTenant, "globex"} {
		in(tenant)
		upstream, r, p := b.ask()
		if upstream {
			t.Errorf("the session of %s is not used", tenant)
			continue
		}
		if claims, _ := e.redeem(location(t, r).Query().Get("code"), p); claims["sub"] != es[i].GetSubject() {
			t.Errorf("%s signs in %v", tenant, claims["sub"])
		}
	}
	// The end of one leaves the other.
	in(testTenant)
	e.store.remove("browser-session", testTenant, es[0].GetSessionId())
	if upstream, _, _ := b.ask(); !upstream || len(b.entries()) != 1 {
		t.Errorf("after the end in acme the cookie holds %v", b.entries())
	}
	in("globex")
	if upstream, _, _ := b.ask(); upstream {
		t.Error("the session of globex ended with acme's")
	}
	// The other tenant's session under this tenant's name is no item of this tenant.
	in(testTenant)
	crossed := e.holding(&sessionv2alpha1.SessionCookieEntry{Tenant: testTenant, SessionId: es[1].GetSessionId(), Subject: es[1].GetSubject()})
	if upstream, _, _ := crossed.ask(); !upstream {
		t.Error("a session of globex answers for acme")
	}
}

// The cookie has at most eight entries: a sign-in to a ninth tenant drops the entry of the oldest sign-in. A sign-in to a tenant that
// has an entry makes it the newest. The whole stays within what a browser keeps, however long the names are.
func TestTheCookieIsBounded(t *testing.T) {
	names := func(b *browser) (out []string) {
		for _, x := range b.entries() {
			out = append(out, x.GetTenant())
		}
		return out
	}
	full := func(suffix string) (out []*sessionv2alpha1.SessionCookieEntry) {
		for i := range 8 {
			out = append(out, &sessionv2alpha1.SessionCookieEntry{Tenant: fmt.Sprintf("t%d%s", i, suffix), SessionId: strings.Repeat("a", 52), Subject: "abcdefghijklmnopqrstuvwxyz"})
		}
		return out
	}
	e := newEnv(t, nil)
	b := e.holding(full("")...)
	b.signIn()
	if got := names(b); !slices.Equal(got, []string{"t1", "t2", "t3", "t4", "t5", "t6", "t7", testTenant}) {
		t.Errorf("entries %v", got)
	}
	again := full("")
	again[2].Tenant = testTenant
	b = e.holding(again...)
	b.signIn()
	if got := names(b); !slices.Equal(got, []string{"t0", "t1", "t3", "t4", "t5", "t6", "t7", testTenant}) {
		t.Errorf("entries %v", got)
	}
	long := e.holding(full(strings.Repeat("x", 240))...)
	long.signIn()
	got := names(long)
	if len(long.session)+len(sessiond.SessionCookie)+1 > 4096 || len(got) < 2 || got[len(got)-1] != testTenant {
		t.Errorf("a cookie of %d bytes with %d entries", len(long.session), len(got))
	}
}

// ---- what is not said ---------------------------------------------------------------------------------------------------

// Nothing of a session is in the log: not its id, not the person, not the account and not the cookie, also when it is refused.
func TestASessionIsNotInTheLog(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	var secrets []string
	_, raw := logLines(t, func() {
		b.signIn()
		secrets = append(secrets, "alice", b.id(), b.session, b.entries()[0].GetSubject())
		b.ask()
		b.ask(prompting("none"), func(r *sessionv2alpha1.AuthorizeRequest) { r.MaxAge = "1" })
		e.store.putRaw("person-hold", testTenant, secrets[3], []byte{1})
		b.ask()
		e.store.remove("browser-session", testTenant, secrets[1])
		b.ask(prompting("none"))
	})
	if !strings.Contains(raw, "no_session") || !strings.Contains(raw, "held") {
		t.Errorf("the refusals are not logged: %s", raw)
	}
	for _, s := range secrets {
		if strings.Contains(raw, s) {
			t.Errorf("the log holds %q", s)
		}
	}
}

// A sign-in whose session cannot be written fails, and gives no code that names no session.
func TestASessionThatCannotBeKeptGivesNoCode(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	e.says("alice", acrMFA, 0)
	_, a, _ := b.ask(prompting("login"))
	codes := e.codes()
	e.store.failWrites = connect.NewError(connect.CodeUnavailable, nil)
	_, err := e.client.Callback(context.Background(), connect.NewRequest(&sessionv2alpha1.CallbackRequest{
		Code: "upstream-code-down", State: location(t, a).Query().Get("state"), Cookie: cookieValue(t, a), SessionCookie: b.session,
	}))
	if connect.CodeOf(err) != connect.CodeUnavailable || e.codes() != codes {
		t.Errorf("err %v, %d codes", err, e.codes()-codes)
	}
}

// altered is a sealed or signed value with one character near its end changed. It is never the value itself: a fixed end
// written over a random one is, now and then, what stood there. The last characters stay, because base64 ignores bits of them.
func altered(s string) string {
	i := len(s) - 8
	c := "A"
	if s[i] == 'A' {
		c = "B"
	}
	return s[:i] + c + s[i+1:]
}
