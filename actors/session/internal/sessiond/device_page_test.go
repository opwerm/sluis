//go:build sluis_test

package sessiond_test

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"sluis.id/v2/actors/session/internal/sessiond"
	integrationv2alpha1 "sluis.id/v2/gen/go/sluis/integration/v2alpha1"
	policyv2alpha1 "sluis.id/v2/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/v2/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/v2/gen/go/sluis/type/v2alpha1"
)

func pageEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, func(o *options) {
		o.client.DeviceAuthorization = true
		o.boundary.DeviceVerificationClient = testClient
	})
	e.mfa("alice", 30*time.Second)
	return e
}

// mfa makes the upstream answer for the person with an authentication of two factors that is ago old.
func (e *env) mfa(who string, ago time.Duration) {
	e.upstream.completeFn = func(*integrationv2alpha1.CompleteRequest) (*integrationv2alpha1.Assertion, error) {
		return &integrationv2alpha1.Assertion{
			Issuer: "https://idp.example.test/realms/test", SubjectClaim: "preferred_username", Subject: who,
			Amr: []string{"pwd", "mfa"}, AmrPresent: true, AuthTime: timestampOf(e.clk.now().Add(-ago)),
		}, nil
	}
}

// device is a browser at the approval page.
type pageBrowser struct {
	*browser
	form, csrf string
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// took keeps the cookies and the token of a page.
func (p *pageBrowser) took(r *typev2alpha1.HttpReply) *typev2alpha1.HttpReply {
	p.take(r)
	for _, c := range headerOf(r, "Set-Cookie") {
		if v, ok := strings.CutPrefix(c, sessiond.FormCookie+"="); ok {
			v, attrs, _ := strings.Cut(v, ";")
			if v != "" && !strings.Contains(attrs, "SameSite=Strict") {
				p.e.t.Errorf("the form cookie is not Strict: %s", c)
			}
			p.form = v
		}
	}
	if m := csrfRe.FindSubmatch(r.GetBody()); m != nil {
		p.csrf = string(m[1])
	}
	return r
}

func (p *pageBrowser) get() *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.DevicePage(context.Background(), connect.NewRequest(&sessionv2alpha1.DevicePageRequest{SessionCookie: p.session}))
	if err != nil {
		p.e.t.Fatalf("DevicePage: %v", err)
	}
	return p.took(res.Msg)
}

func (p *pageBrowser) lookup(code string) *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.DeviceLookup(context.Background(), connect.NewRequest(&sessionv2alpha1.DeviceLookupRequest{
		UserCode: code, Csrf: p.csrf, FormCookie: p.form, SessionCookie: p.session,
	}))
	if err != nil {
		p.e.t.Fatalf("DeviceLookup: %v", err)
	}
	return p.took(res.Msg)
}

func (p *pageBrowser) decide(decision string) *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.DeviceDecision(context.Background(), connect.NewRequest(&sessionv2alpha1.DeviceDecisionRequest{
		Decision: decision, Csrf: p.csrf, FormCookie: p.form, SessionCookie: p.session,
	}))
	if err != nil {
		p.e.t.Fatalf("DeviceDecision: %v", err)
	}
	return p.took(res.Msg)
}

// signedIn is a browser that opened the page, signed in and came back to it, and has the code form.
func (e *env) signedIn() *pageBrowser {
	e.t.Helper()
	p := &pageBrowser{browser: &browser{e: e}}
	r := p.get()
	if r.GetStatus() != http.StatusFound || location(e.t, r).Host != "idp.example.test" {
		e.t.Fatalf("no sign-in: %d %s", r.GetStatus(), r.GetBody())
	}
	back := p.back(r)
	if back.GetStatus() != http.StatusFound || location(e.t, back).String() != testIssuer+"/device" {
		e.t.Fatalf("the callback did not return to the page: %d %v %s", back.GetStatus(), headerOf(back, "Location"), back.GetBody())
	}
	e.wantPage(p.get(), http.StatusOK, "device-code")
	return p
}

// page holds an answer to its status and its marker.
func (e *env) wantPage(r *typev2alpha1.HttpReply, status int, marker string) {
	e.t.Helper()
	if int(r.GetStatus()) != status || !strings.Contains(string(r.GetBody()), `data-sluis-page="`+marker+`"`) {
		e.t.Fatalf("want %d %s, got %d %s", status, marker, r.GetStatus(), r.GetBody())
	}
	if cc := headerOf(r, "Cache-Control"); len(cc) != 1 || cc[0] != "no-store" {
		e.t.Errorf("Cache-Control %v", cc)
	}
}

func (e *env) deviceState() string {
	e.t.Helper()
	_, dc, _ := e.deviceItem()
	return dc.GetState()
}

// The page needs a sign-in, returns to itself after it with no code for any client, and states nothing to the client.
//
// verifies: REQ-AUTHN-116
func TestTheDevicePageSendsAPersonWithoutASessionThroughTheSignIn(t *testing.T) {
	e := pageEnv(t)
	p := e.signedIn()
	b := e.upstream.begins[0]
	if b.GetPrompt() != "" || b.MaxAge == nil || b.GetMaxAge() != 900 {
		t.Errorf("the upstream was asked %q %v", b.GetPrompt(), b.MaxAge)
	}
	if n := len(e.store.ids("auth-code", testTenant)); n != 0 {
		t.Errorf("%d authorization codes", n)
	}
	if p.id() == "" {
		t.Error("no browser session is kept")
	}
}

// A session that lacks a second factor, or whose authentication is old, does not reach the code form: the person is sent to
// authenticate anew, and an authentication that is still not enough is refused and keeps nothing.
//
// verifies: REQ-AUTHN-116
func TestTheDevicePageTakesAFreshSecondFactor(t *testing.T) {
	t.Run("no second factor", func(t *testing.T) {
		e := pageEnv(t)
		e.says("alice", acrMFA, 30*time.Second) // amr pwd only
		p := &pageBrowser{browser: &browser{e: e}}
		p.signIn()
		r := p.get()
		if r.GetStatus() != http.StatusFound || location(t, r).Host != "idp.example.test" {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
		if got := e.upstream.begins[len(e.upstream.begins)-1].GetPrompt(); got != "login" {
			t.Errorf("prompt = %q", got)
		}
		back := p.back(r)
		e.wantPage(back, http.StatusForbidden, "device-refused")
		if len(headerOf(back, "Location")) != 0 {
			t.Error("the refusal redirects")
		}
	})
	t.Run("no second factor and no session", func(t *testing.T) {
		e := pageEnv(t)
		e.says("alice", acrMFA, 30*time.Second)
		p := &pageBrowser{browser: &browser{e: e}}
		e.wantPage(p.back(p.get()), http.StatusForbidden, "device-refused")
		if p.session != "" || e.store.count("browser-session", testTenant) != 0 || e.store.count("person", testTenant) != 0 {
			t.Error("a refused sign-in kept something")
		}
	})
	t.Run("old authentication", func(t *testing.T) {
		e := pageEnv(t)
		p := e.signedIn()
		e.clk.advance(15 * time.Minute)
		if r := p.get(); r.GetStatus() != http.StatusFound || location(t, r).Host != "idp.example.test" {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
	})
	t.Run("old between the page and the answer", func(t *testing.T) {
		e := pageEnv(t)
		_, uc := e.deviceCodes(testClient)
		e.mfa("alice", 14*time.Minute)
		q := e.signedIn()
		e.wantPage(q.lookup(uc), http.StatusOK, "device-confirm")
		e.clk.advance(2 * time.Minute)
		e.wantPage(q.decide("approve"), http.StatusForbidden, "device-restart")
		if s := e.deviceState(); s != "pending" {
			t.Errorf("state = %s", s)
		}
	})
	t.Run("a policy that asks for more", func(t *testing.T) {
		e := pageEnv(t)
		p := e.signedIn()
		e.policy.decide = stepUp
		r := p.get()
		if r.GetStatus() != http.StatusFound || location(t, r).Host != "idp.example.test" {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
	})
}

// The page shows what asks, escaped, and an approval lets the device redeem as the person, in a chain that names the browser
// session it was approved in. The decision is in the audit log.
//
// verifies: REQ-AUTHN-117
func TestAnApprovalOnThePageSignsTheDeviceIn(t *testing.T) {
	e := pageEnv(t)
	req := deviceRequest(testClient)
	req.UserAgent = `tool/1.0 <script>alert("x")</script>`
	a := body(t, e.device(req))
	dcode, ucode := a["device_code"].(string), a["user_code"].(string)
	p := e.signedIn()
	r := p.lookup(strings.ToLower(strings.ReplaceAll(ucode, "-", " ")))
	e.wantPage(r, http.StatusOK, "device-confirm")
	html := string(r.GetBody())
	for _, want := range []string{
		`data-sluis-field="client">` + testClient + `<`, `data-sluis-field="address">` + deviceAddress + `<`,
		`data-sluis-field="time">2026-11-04 09:00:00 UTC<`, `data-sluis-field="user_code">` + ucode + `<`,
		`tool/1.0 &lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;`, `value="approve"`, `value="deny"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("the page lacks %q: %s", want, html)
		}
	}
	if strings.Contains(html, "<script") {
		t.Error("the user agent is not escaped")
	}
	if e.deviceState() != "pending" {
		t.Error("showing the request decided it")
	}
	e.wantPage(p.decide("approve"), http.StatusOK, "device-approved")
	_, dc, _ := e.deviceItem()
	if dc.GetState() != "approved" || dc.GetBrowserSession() != p.id() || dc.GetSubject() == "" {
		t.Fatalf("item = %v", dc)
	}
	res := e.poll(dcode)
	if res.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", res.GetStatus(), res.GetBody())
	}
	chains := e.store.ids("session-chain", testTenant)
	if len(chains) != 1 {
		t.Fatalf("%d chains", len(chains))
	}
	raw, _, _ := e.store.raw("session-chain", testTenant, chains[0])
	if c := protoOf(t, raw, &sessionv2alpha1.SessionChain{}); c.GetBrowserSession() != p.id() {
		t.Errorf("the chain names %q", c.GetBrowserSession())
	}
	for _, code := range []string{"session.signin", "session.device_show", "session.device_approve"} {
		if !contains(e.eventCodes(), code) {
			t.Errorf("no %s in %v", code, e.eventCodes())
		}
	}
	// The decision is made once: the same post again decides nothing.
	e.wantPage(p.decide("approve"), http.StatusForbidden, "device-restart")
}

func TestADenialOnThePageRefusesTheDevice(t *testing.T) {
	e := pageEnv(t)
	dcode, ucode := e.deviceCodes(testClient)
	p := e.signedIn()
	p.lookup(ucode)
	e.wantPage(p.decide("deny"), http.StatusOK, "device-denied")
	if r := e.poll(dcode); body(t, r)["error"] != "access_denied" {
		t.Errorf("%s", r.GetBody())
	}
	if !contains(e.eventCodes(), "session.device_deny") {
		t.Errorf("no session.device_deny in %v", e.eventCodes())
	}
}

// A post is believed only as the answer to the page this browser was shown, by the session it was shown to.
//
// verifies: REQ-AUTHN-116
func TestAPostThatIsNotTheAnswerToThePageDecidesNothing(t *testing.T) {
	for name, spoil := range map[string]func(e *env, p *pageBrowser){
		"no token": func(_ *env, p *pageBrowser) { p.csrf = "" },
		"another token": func(_ *env, p *pageBrowser) {
			// The token is random: one in 64 already begins with the character put in its place.
			first := "x"
			if p.csrf[0] == 'x' {
				first = "y"
			}
			p.csrf = first + p.csrf[1:]
		},
		"no form cookie":    func(_ *env, p *pageBrowser) { p.form = "" },
		"no session":        func(_ *env, p *pageBrowser) { p.session = "" },
		"the form expired":  func(e *env, _ *pageBrowser) { e.clk.advance(5 * time.Minute) },
		"the session ended": func(e *env, p *pageBrowser) { e.store.remove("browser-session", testTenant, p.id()) },
		"another person's session": func(e *env, p *pageBrowser) {
			e.mfa("bob", 0)
			p.session = e.signedIn().session
		},
		"a second page in the same browser": func(_ *env, p *pageBrowser) {
			csrf := p.csrf
			p.get()
			p.csrf = csrf
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := pageEnv(t)
			_, ucode := e.deviceCodes(testClient)
			p := e.signedIn()
			e.wantPage(p.lookup(ucode), http.StatusOK, "device-confirm")
			spoil(e, p)
			e.wantPage(p.decide("approve"), http.StatusForbidden, "device-restart")
			if s := e.deviceState(); s != "pending" {
				t.Errorf("state = %s", s)
			}
		})
	}
	t.Run("the code form's token decides nothing", func(t *testing.T) {
		e := pageEnv(t)
		e.deviceCodes(testClient)
		p := e.signedIn()
		e.wantPage(p.decide("approve"), http.StatusForbidden, "device-restart")
	})
	t.Run("a held person", func(t *testing.T) {
		e := pageEnv(t)
		_, ucode := e.deviceCodes(testClient)
		p := e.signedIn()
		p.lookup(ucode)
		e.store.putRaw("person-hold", testTenant, p.entries()[0].GetSubject(), []byte{1})
		e.wantPage(p.decide("approve"), http.StatusForbidden, "device-restart")
		e.wantPage(p.get(), http.StatusForbidden, "device-refused")
		if s := e.deviceState(); s != "pending" {
			t.Errorf("state = %s", s)
		}
	})
	t.Run("policy refuses", func(t *testing.T) {
		e := pageEnv(t)
		_, ucode := e.deviceCodes(testClient)
		p := e.signedIn()
		p.lookup(ucode)
		e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
			return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d", Digest: "g"}, nil
		}
		e.wantPage(p.decide("approve"), http.StatusForbidden, "device-restart")
		if s := e.deviceState(); s != "pending" {
			t.Errorf("state = %s", s)
		}
	})
}

// A code that is malformed, unknown, over, decided or used is one page, apart from the reference of the request.
//
// verifies: REQ-AUTHN-049
func TestEveryCodeThatWaitsForNothingIsTheSamePage(t *testing.T) {
	e := pageEnv(t)
	dcode, used := e.deviceCodes(testClient)
	p := e.signedIn()
	p.lookup(used)
	p.decide("approve")
	e.poll(dcode)
	_, over := e.deviceCodes(testClient)
	_, denied := e.deviceCodes(testClient)
	p.get()
	p.lookup(denied)
	p.decide("deny")
	e.clk.advance(9 * time.Minute)
	e.mfa("alice", 0)
	p = e.signedIn()
	ref := regexp.MustCompile(`<code>[^<]*</code>`)
	var want string
	for _, code := range []string{"BBBB-BBBB", "nonsense", used, over, denied, ""} {
		p.get()
		r := p.lookup(code)
		e.wantPage(r, http.StatusBadRequest, "device-no-code")
		got := ref.ReplaceAllString(string(r.GetBody()), "")
		if want == "" {
			want = got
		}
		if got != want {
			t.Errorf("the page for %q differs: %s", code, got)
		}
	}
}

// With no verification client the page is off.
func TestTheDevicePageIsOffWithoutItsClient(t *testing.T) {
	e := newEnv(t, nil)
	p := &pageBrowser{browser: &browser{e: e}}
	e.wantPage(p.get(), http.StatusForbidden, "device-refused")
	if len(e.upstream.begins) != 0 {
		t.Error("the upstream was asked")
	}
}
