//go:build sluis_test

package sessiond_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// The consent page of an agent client (ADR 0100 "The consent").

const (
	scopeRead  = "example.read"
	scopeWrite = "example.write"
	scopeAdmin = "example.admin"

	textRead  = "Read the example records"
	textWrite = "Change the example records"
	textAdmin = "Administer the example database"
)

// agentResource is the resource that takes agents: a scope that reads, one that changes something, and one that asks for
// a grant that the person does not hold.
func agentResource(rs *configv2alpha1.InstallationClient) {
	rs.Resources[0].Agents = true
	rs.Resources[0].Scopes = []*configv2alpha1.ResourceScope{
		{Name: scopeRead, Text: textRead},
		{Name: scopeWrite, Text: textWrite, Changes: true},
		{Name: scopeAdmin, Text: textAdmin, Requires: []string{rsAdmin}},
	}
}

// noAdmin is a policy that gives the person everything except what a requires of the administrator asks.
func noAdmin(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	if slices.Contains(r.GetClient().GetRequires(), rsAdmin) {
		return denyAll(r)
	}
	return nil, nil //nolint:nilnil // the fake's default answers
}

// takesAgents gives the installation the resource that takes agents and an upstream that declares how sluis learns that
// a person has left, without which no agent is allowed.
func takesAgents(o *options, rs *configv2alpha1.InstallationClient) {
	agentResource(rs)
	o.upstream.Leavers = "operator-hold"
}

// agentEnv is an installation whose test client is an agent, with the resource that takes agents.
func agentEnv(t *testing.T) *env {
	t.Helper()
	e := resourceEnv(t, takesAgents)
	e.becomes("agent")
	e.policy.decide = noAdmin
	e.mfa("alice", 30*time.Second)
	return e
}

// resource writes the resource client anew, changed.
func (e *env) resource(change func(*configv2alpha1.InstallationClient)) {
	rs := resourceClient()
	agentResource(rs)
	change(rs)
	e.store.put("installation-client", "", rsClient, rs)
}

func asked(scope string, resources ...string) func(*sessionv2alpha1.AuthorizeRequest) {
	return func(r *sessionv2alpha1.AuthorizeRequest) {
		r.Scope, r.Nonce, r.Resource = scope, "", resources
	}
}

var pendingRe = regexp.MustCompile(`name="pending" value="([^"]+)"`)

// consentTab is a browser that was shown the consent page.
type consentTab struct {
	*pageBrowser
	pending string
	page    *typev2alpha1.HttpReply
}

// start is an authorization request, and whether the answer sends the browser to the upstream. A signed-in browser gets the
// page at once, so the answer need not be a redirect.
func (e *env) start(b *browser, change ...func(*sessionv2alpha1.AuthorizeRequest)) (upstream bool, r *typev2alpha1.HttpReply) {
	e.t.Helper()
	p := newAuthorize()
	for _, c := range change {
		c(p.req)
	}
	r = b.authorize(p.req)
	return r.GetStatus() == http.StatusFound && location(e.t, r).Host == "idp.example.test", r
}

// show runs the request of an agent, through the upstream when it is asked, and returns the page or the refusal.
func (e *env) show(b *browser, change ...func(*sessionv2alpha1.AuthorizeRequest)) *consentTab {
	e.t.Helper()
	if len(change) == 0 {
		change = []func(*sessionv2alpha1.AuthorizeRequest){asked("openid offline_access "+scopeRead+" "+scopeWrite+" "+scopeAdmin, rsURI)}
	}
	c := &consentTab{pageBrowser: &pageBrowser{browser: b}}
	upstream, a := e.start(b, change...)
	if upstream {
		a = b.back(a)
	}
	c.page = c.took(a)
	if m := pendingRe.FindSubmatch(a.GetBody()); m != nil {
		c.pending = string(m[1])
	}
	return c
}

// shown is a browser at the consent page.
func (e *env) shown() *consentTab {
	e.t.Helper()
	c := e.show(&browser{e: e})
	e.wantPage(c.page, http.StatusOK, "agent-consent")
	return c
}

// post is the request that the page makes with these boxes checked.
func (c *consentTab) post(decision string, chosen ...string) *sessionv2alpha1.AgentConsentDecisionRequest {
	return &sessionv2alpha1.AgentConsentDecisionRequest{
		Decision: decision, Csrf: c.csrf, FormCookie: c.form, SessionCookie: c.session, Pending: c.pending, Chosen: chosen,
	}
}

func (e *env) consent(r *sessionv2alpha1.AgentConsentDecisionRequest) *typev2alpha1.HttpReply {
	e.t.Helper()
	res, err := e.client.AgentConsentDecision(context.Background(), connect.NewRequest(r))
	if err != nil {
		e.t.Fatalf("AgentConsentDecision: %v", err)
	}
	return res.Msg
}

var refreshRe = regexp.MustCompile(`content="0;url=([^"]+)"`)

// toClient is where an answer without a code goes.
func (e *env) toClient(r *typev2alpha1.HttpReply) url.Values {
	e.t.Helper()
	q := e.answered(r)
	if q.Has("code") {
		e.t.Errorf("the answer is %v", q)
	}
	return q
}

// codeOf is the authorization code of an answer to the client.
func (e *env) codeOf(r *typev2alpha1.HttpReply) string {
	e.t.Helper()
	q := e.answered(r)
	if q.Get("code") == "" || q.Has("error") {
		e.t.Fatalf("no code: %v", q)
	}
	return q.Get("code")
}

// answered is where an answer to the client goes: a page that the browser leaves at once, not a redirect of the form post.
func (e *env) answered(r *typev2alpha1.HttpReply) url.Values {
	e.t.Helper()
	e.wantPage(r, http.StatusOK, "continue")
	m := refreshRe.FindSubmatch(r.GetBody())
	if m == nil {
		e.t.Fatalf("no target: %s", r.GetBody())
	}
	u, err := url.Parse(strings.ReplaceAll(string(m[1]), "&amp;", "&"))
	if err != nil {
		e.t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != testRedirect {
		e.t.Errorf("the answer goes to %s", u)
	}
	q := u.Query()
	if q.Get("state") != "client-state-1" || q.Get("iss") != testIssuer {
		e.t.Errorf("the answer is %v", q)
	}
	return q
}

// nothingMade holds that no code and no session chain was written.
func (e *env) nothingMade(what string) {
	e.t.Helper()
	if e.made("auth-code") != 0 || e.made("session-chain") != 0 {
		e.t.Errorf("%s: %d codes, %d chains", what, e.made("auth-code"), e.made("session-chain"))
	}
}

func recordText(r map[string]any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, y := range x {
				b.WriteString(k + " ")
				walk(y)
			}
		case []any:
			for _, y := range x {
				walk(y)
			}
		case string:
			b.WriteString(x + " ")
		}
	}
	walk(r)
	return b.String()
}

func membersOf(t *testing.T, r map[string]any) map[string]any {
	t.Helper()
	u, _ := r["unmapped"].(map[string]any)
	s, _ := u["sluis"].(map[string]any)
	if s == nil {
		t.Fatalf("no members: %v", r)
	}
	return s
}

// checkbox is the input of the page that stands for a scope, "" when there is none.
func checkbox(body []byte, scope string) string {
	return regexp.MustCompile(`<input type="checkbox"[^>]* value="` + regexp.QuoteMeta(scope) + `"[^>]*>`).FindString(string(body))
}

// An agent that uses the name localhost (ADR 0104): the page names the host, and Allow sends the code there.
//
// verifies: REQ-AUTHN-003
func TestAnAgentOnTheNameLocalhostIsNamedAndAnswered(t *testing.T) {
	const redirect = "http://localhost:43210/callback"
	e := agentEnv(t)
	e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
		Id: testClient, Kind: "public", Profile: "native", Redirects: []string{"http://localhost/callback"}, Requires: []string{testGroup},
		SessionClass: "agent", DisplayName: "Example agent",
	})
	c := e.show(&browser{e: e}, asked("openid offline_access "+scopeRead, rsURI), func(r *sessionv2alpha1.AuthorizeRequest) {
		r.RedirectUri = redirect
	})
	e.wantPage(c.page, http.StatusOK, "agent-consent")
	want := `data-sluis-field="redirect">an application on this computer (localhost:43210)</dd>`
	if page := string(c.page.GetBody()); !strings.Contains(page, want) {
		t.Errorf("the page lacks %q: %s", want, page)
	}
	a := e.consent(c.post("allow", scopeRead))
	e.wantPage(a, http.StatusOK, "continue")
	if m := refreshRe.FindSubmatch(a.GetBody()); m == nil || !strings.HasPrefix(string(m[1]), redirect+"?") || !strings.Contains(string(m[1]), "code=") {
		t.Errorf("the answer: %s", a.GetBody())
	}
}

// verifies: REQ-CIAM-004
func TestTheConsentPageShowsWhatIsAsked(t *testing.T) {
	e := agentEnv(t)
	c := e.shown()
	page := string(c.page.GetBody())

	for _, want := range []string{
		`data-sluis-field="client">Example agent</dd>`,
		`data-sluis-field="redirect">an application on this computer (127.0.0.1:43210)</dd>`,
		`data-sluis-field="resource">Example database</dd>`,
		`data-sluis-field="resource-uri">` + rsURI + `</dd>`,
		`<form method="post" action="/login/agent-consent"`,
		"<fieldset>", "<legend>",
		`<label for="s0">` + textRead + `</label>`,
		`<label for="s1">` + textWrite + ` <strong data-sluis-changes="true">(changes things)</strong></label>`,
		"while you are not there", "Signing out does not end it", "14 days",
		`href="` + testIssuer + `/sessions"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// The end of a consent is 30 days after the page.
	if want := e.clk.now().Add(30 * 24 * time.Hour).Format("2 Jan 2006"); !strings.Contains(page, want) {
		t.Errorf("the page does not say %s: %s", want, page)
	}
	if box := checkbox(c.page.GetBody(), scopeRead); box == "" || !strings.Contains(box, " checked") || !strings.Contains(box, `id="s0" name="s0"`) {
		t.Errorf("the reading scope: %q", box)
	}
	if box := checkbox(c.page.GetBody(), scopeWrite); box == "" || strings.Contains(box, "checked") {
		t.Errorf("the changing scope is chosen beforehand, or missing: %q", box)
	}
	// A scope that the person does not hold is left out, its name and its text.
	if strings.Contains(page, scopeAdmin) || strings.Contains(page, textAdmin) {
		t.Errorf("a scope that the person does not hold is offered: %s", page)
	}
	deny, allow := strings.Index(page, `value="deny"`), strings.Index(page, `value="allow"`)
	if deny < 0 || allow < deny || strings.Contains(page, "autofocus") {
		t.Errorf("the buttons: deny at %d, allow at %d", deny, allow)
	}
	if strings.Contains(page, "<script") || c.form == "" || c.pending == "" || c.session == "" {
		t.Errorf("script, or no cookie or no sealed request: form %q, session %q", c.form, c.session)
	}
	e.nothingMade("the page")

	rec := e.lastRecord("session.consent_show")
	facts := membersOf(t, rec)
	if rec["status_id"] != float64(1) || facts["client_id"] != testClient || facts["audience"] != rsClient {
		t.Errorf("the record: %v", rec)
	}
	if got, _ := facts["scopes"].([]any); len(got) != 2 || got[0] != scopeRead || got[1] != scopeWrite {
		t.Errorf("the scopes of the record: %v", facts["scopes"])
	}
	for _, not := range []string{rsURI, "db.example.test", "client-state-1", "client-nonce-1", c.csrf} {
		if strings.Contains(recordText(rec), not) {
			t.Errorf("the record holds %q: %v", not, rec)
		}
	}
}

func TestTheConsentPageNamesTheHostOfARedirectThatIsNotLoopback(t *testing.T) {
	const to = "https://agent.example.test/callback"
	e := agentEnv(t)
	e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
		Id: testClient, Kind: "confidential", Redirects: []string{to}, Requires: []string{testGroup},
		SessionClass: "agent", DisplayName: "Example agent",
	})
	c := e.show(&browser{e: e}, asked(scopeRead, rsURI), func(r *sessionv2alpha1.AuthorizeRequest) { r.RedirectUri = to })
	e.wantPage(c.page, http.StatusOK, "agent-consent")
	if !strings.Contains(string(c.page.GetBody()), `data-sluis-field="redirect">agent.example.test</dd>`) {
		t.Errorf("%s", c.page.GetBody())
	}
}

func TestMarkupInNamesAndTextsIsText(t *testing.T) {
	e := agentEnv(t)
	e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
		Id: testClient, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, Requires: []string{testGroup},
		SessionClass: "agent", DisplayName: `<script>alert(1)</script>`,
	})
	e.resource(func(rs *configv2alpha1.InstallationClient) {
		rs.Resources[0].DisplayName = `"><b>bold</b>`
		rs.Resources[0].Scopes[0].Text = `<img src=x onerror=alert(1)>`
	})
	c := e.shown()
	page := string(c.page.GetBody())
	for _, not := range []string{"<script", "<b>", "<img"} {
		if strings.Contains(page, not) {
			t.Errorf("the page holds %q: %s", not, page)
		}
	}
	for _, want := range []string{"&lt;script&gt;", "&lt;b&gt;bold", "&lt;img src=x"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

// The scope matrix, and the one declared resource that takes agents.
//
// verifies: REQ-CLIENT-022
func TestWhatAnAgentMayAskFor(t *testing.T) {
	for _, c := range []struct {
		name, scope string
		resources   []string
		error       string
	}{
		{"one scope", scopeRead, []string{rsURI}, ""},
		{"openid and offline_access grant nothing", "openid offline_access " + scopeRead, []string{rsURI}, ""},
		{"a scope twice", scopeRead + " " + scopeRead, []string{rsURI}, ""},
		{"no scope", "", []string{rsURI}, "invalid_scope"},
		{"openid alone", "openid offline_access", []string{rsURI}, "invalid_scope"},
		{"an unknown scope", scopeRead + " example.nope", []string{rsURI}, "invalid_scope"},
		{"a scope of OpenID Connect", "openid profile " + scopeRead, []string{rsURI}, "invalid_scope"},
		{"two spaces", scopeRead + "  " + scopeWrite, []string{rsURI}, "invalid_scope"},
		{"too long", strings.Repeat(scopeRead+" ", 30) + scopeRead, []string{rsURI}, "invalid_scope"},
		{"no resource", scopeRead, nil, "invalid_target"},
		{"two resources", scopeRead, []string{rsURI, rsAdminURI}, "invalid_target"},
		{"a resource that takes no agents", scopeRead, []string{rsAdminURI}, "invalid_target"},
		{"an undeclared resource", scopeRead, []string{"https://other.example.test/"}, "invalid_target"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := agentEnv(t)
			b := &browser{e: e}
			upstream, r, _ := b.ask(asked(c.scope, c.resources...))
			if c.error == "" {
				if !upstream {
					t.Fatalf("refused: %s", location(t, r))
				}
				e.wantPage(b.back(r), http.StatusOK, "agent-consent")
				return
			}
			q := location(t, r).Query()
			if upstream || q.Get("error") != c.error || q.Has("code") || len(headerOf(r, "Set-Cookie")) != 0 {
				t.Errorf("want %s, got %s %v", c.error, location(t, r), headerOf(r, "Set-Cookie"))
			}
			e.nothingMade(c.name)
		})
	}
}

func TestAnAgentNeedsPKCEAndNoNonce(t *testing.T) {
	e := agentEnv(t)
	b := &browser{e: e}
	upstream, r, _ := b.ask(asked(scopeRead, rsURI), func(r *sessionv2alpha1.AuthorizeRequest) { r.CodeChallenge, r.CodeChallengeMethod = "", "" })
	if upstream || location(t, r).Query().Get("error") != "invalid_request" {
		t.Errorf("%s", location(t, r))
	}
}

func TestAScopeThatThePersonDoesNotHoldIsNotOffered(t *testing.T) {
	e := agentEnv(t)
	c := e.show(&browser{e: e}, asked(scopeAdmin, rsURI))
	q := location(t, c.page).Query()
	if q.Get("error") != "access_denied" || q.Has("code") {
		t.Errorf("%v", q)
	}
	e.nothingMade("none held")
	if e.actionCount("session.consent_show") != 0 {
		t.Error("a page was shown")
	}

	// Who holds it is offered it.
	e = agentEnv(t)
	e.policy.decide = nil
	c = e.shown()
	if checkbox(c.page.GetBody(), scopeAdmin) == "" {
		t.Errorf("%s", c.page.GetBody())
	}
}

func TestThePromptOfAnAgent(t *testing.T) {
	for prompt, want := range map[string]string{
		"none": "consent_required", "consent": "", "login": "", "login consent": "",
		"none consent": "invalid_request", "consent consent": "invalid_request", "select_account": "account_selection_required",
	} {
		t.Run(prompt, func(t *testing.T) {
			e := agentEnv(t)
			e.mfa("alice", 0) // prompt=login holds the upstream to an authentication after the request
			b := &browser{e: e}
			upstream, r, _ := b.ask(asked(scopeRead, rsURI), prompting(prompt))
			if want == "" {
				if !upstream {
					t.Fatalf("refused: %s", location(t, r))
				}
				e.wantPage(b.back(r), http.StatusOK, "agent-consent")
				return
			}
			if got := location(t, r).Query().Get("error"); upstream || got != want {
				t.Errorf("want %s, got %q", want, got)
			}
		})
	}
}

// A browser that is signed in gets the page without the upstream, and after 15 minutes it signs in again first.
func TestAnAgentIsAllowedOnlyAfterARecentSignIn(t *testing.T) {
	e := agentEnv(t)
	b := e.shown().browser
	upstream, r := e.start(b, asked(scopeRead, rsURI))
	if upstream {
		t.Fatal("a fresh session was not used")
	}
	e.wantPage(r, http.StatusOK, "agent-consent")

	e.clk.advance(15*time.Minute + time.Second)
	if upstream, _ = e.start(b, asked(scopeRead, rsURI)); !upstream {
		t.Fatal("an old session answered")
	}

	// An upstream that answers with an old authentication gets no page.
	e.mfa("alice", 16*time.Minute)
	c := e.show(&browser{e: e})
	if c.pending != "" || e.actionCount("session.consent_show") != 2 {
		t.Errorf("an old authentication was taken: %d %s", c.page.GetStatus(), c.page.GetBody())
	}
	e.nothingMade("old sign-in")
}

func TestOneFactorIsNotEnoughAndIsNotAskedForAgain(t *testing.T) {
	e := agentEnv(t)
	e.says("alice", "", 0)
	c := e.show(&browser{e: e})
	// The upstream was asked once and the answer is a page: nothing sends the browser round again.
	e.wantPage(c.page, http.StatusForbidden, "agent-passkey")
	if c.pending != "" || len(headerOf(c.page, "Location")) != 0 || !strings.Contains(string(c.page.GetBody()), "passkey") {
		t.Errorf("%v %s", headerOf(c.page, "Location"), c.page.GetBody())
	}
	e.nothingMade("one factor")
	if rec := e.lastRecord("session.signin"); rec["status_id"] != float64(2) {
		t.Errorf("the record: %v", rec)
	}
}

// A sign-in that came from outside is told to add a passkey at home, and gets no link: the route is not served there.
func TestOneFactorFromOutsideGetsNoLinkToAddAPasskey(t *testing.T) {
	const link, words = `href="/passkeys/add"`, "You can add a passkey at home."
	for _, outside := range []bool{false, true} {
		e := agentEnv(t)
		e.says("alice", "", 0)
		// Passkeys are on: without them nothing tells a person to add one.
		putPasskeyConfig(e, []string{passkeyOrigin})
		_, a, _ := (&browser{e: e}).ask(asked(scopeRead, rsURI))
		r := e.callback(&sessionv2alpha1.CallbackRequest{
			Code: "up", State: location(t, a).Query().Get("state"), Cookie: cookieValue(t, a), Outside: outside,
		})
		e.wantPage(r, http.StatusForbidden, "agent-passkey")
		body := string(r.GetBody())
		if strings.Contains(body, link) == outside || strings.Contains(body, words) != outside {
			t.Errorf("outside %v: %s", outside, body)
		}
	}
}

// A session of one factor, from a person's sign-in, does not answer: the upstream is asked to authenticate anew.
func TestASessionOfOneFactorSignsInAgain(t *testing.T) {
	e := agentEnv(t)
	e.becomes("")
	e.says("alice", "", 0)
	b := &browser{e: e}
	b.signIn()
	e.becomes("agent")
	upstream, r, _ := b.ask(asked(scopeRead, rsURI))
	if !upstream {
		t.Fatalf("a session of one factor answered: %d %s", r.GetStatus(), r.GetBody())
	}
	if last := e.upstream.begins[len(e.upstream.begins)-1]; last.GetPrompt() != "login" {
		t.Errorf("the upstream was asked with %q", last.GetPrompt())
	}
}

// The pending sign-in of an agent is of a kind of its own: a build that does not know it, which reads the cookie as a
// person's, opens nothing.
func TestThePendingSignInOfAnAgentIsNotAPersons(t *testing.T) {
	e := agentEnv(t)
	b := &browser{e: e}
	upstream, a, _ := b.ask(asked(scopeRead, rsURI))
	if !upstream {
		t.Fatal("the upstream was not asked")
	}
	cookie := cookieValue(t, a)
	old, ok := strings.CutSuffix(cookie, ".agent")
	if !ok {
		t.Fatalf("the cookie is not marked: %q", cookie)
	}
	e.becomes("")
	state := location(t, a).Query().Get("state")
	r := e.callback(&sessionv2alpha1.CallbackRequest{
		Code: "upstream-code-1", State: state, Iss: "https://idp.example.test/realms/test", Cookie: old,
	})
	if r.GetStatus() == http.StatusFound || e.made("browser-session") != 0 {
		t.Errorf("%d %v", r.GetStatus(), headerOf(r, "Location"))
	}
	e.nothingMade("the old kind")
}

// A sign-in that was on its way when the agent became a person's client ends on the fixed page.
func TestASignInOfAnAgentEndsWhenItsClientBecomesAPersons(t *testing.T) {
	e := agentEnv(t)
	b := &browser{e: e}
	upstream, a, _ := b.ask(asked(scopeRead, rsURI))
	if !upstream {
		t.Fatal("the upstream was not asked")
	}
	e.becomes("")
	r := b.back(a)
	if r.GetStatus() == http.StatusFound || r.GetStatus() == http.StatusOK {
		t.Errorf("%d %s", r.GetStatus(), r.GetBody())
	}
	e.nothingMade("a changed client")
}

func TestDenyTellsTheClient(t *testing.T) {
	e := agentEnv(t)
	c := e.shown()
	r := e.consent(c.post("deny", scopeRead))
	if got := e.toClient(r).Get("error"); got != "access_denied" {
		t.Errorf("error %q", got)
	}
	e.nothingMade("deny")
	rec := e.lastRecord("session.consent_deny")
	if rec["status_id"] != float64(1) || membersOf(t, rec)["audience"] != rsClient {
		t.Errorf("the record: %v", rec)
	}
}

// An allowed consent is recorded and answered with a code. It makes no chain: that is what the redemption does.
func TestAllowGivesACodeAndNoChain(t *testing.T) {
	e := agentEnv(t)
	c := e.shown()
	r := e.consent(c.post("allow", scopeRead, scopeWrite))
	code := e.codeOf(r)
	if e.made("auth-code") != 1 || e.made("session-chain") != 0 {
		t.Errorf("%d codes, %d chains", e.made("auth-code"), e.made("session-chain"))
	}
	if strings.Contains(recordText(e.lastRecord("session.consent_approve")), code) {
		t.Error("the record holds the code")
	}
	rec := e.lastRecord("session.consent_approve")
	facts := membersOf(t, rec)
	if got, _ := facts["scopes"].([]any); rec["status_id"] != float64(1) || len(got) != 2 {
		t.Errorf("the record: %v", rec)
	}
	for _, not := range []string{rsURI, "client-state-1", c.csrf} {
		if strings.Contains(recordText(rec), not) {
			t.Errorf("the record holds %q: %v", not, rec)
		}
	}
}

func TestAllowWithNothingChosenIsADenial(t *testing.T) {
	e := agentEnv(t)
	c := e.shown()
	if got := e.toClient(e.consent(c.post("allow"))).Get("error"); got != "access_denied" {
		t.Errorf("error %q", got)
	}
	e.nothingMade("nothing chosen")
}

// The answer ends the form token, so the browser cannot send the page a second time. No code is written in this step, so
// there is nothing else that a second answer could make.
func TestAnAnsweredPageIsNotAnsweredAgain(t *testing.T) {
	e := agentEnv(t)
	c := e.shown()
	r := e.consent(c.post("deny"))
	cleared := false
	for _, h := range headerOf(r, "Set-Cookie") {
		if v, ok := strings.CutPrefix(h, "__Host-sluis_form="); ok {
			v, _, _ = strings.Cut(v, ";")
			cleared = v == ""
		}
	}
	if !cleared {
		t.Fatalf("the form cookie stays: %v", headerOf(r, "Set-Cookie"))
	}
	again := c.post("allow", scopeRead)
	again.FormCookie = ""
	e.wantPage(e.consent(again), http.StatusForbidden, "agent-restart")
}

// A post that is not the answer to the page this browser was shown gets a page of sluis: no redirect, nothing made.
func TestAPostThatIsNotTheAnswerToThePage(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(e *env, c *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest)
	}{
		{"no form token", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) { r.Csrf = "" }},
		{"another form token", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			r.Csrf = strings.Repeat("a", len(r.Csrf))
		}},
		{"no form cookie", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) { r.FormCookie = "" }},
		{"the token of another page", func(e *env, c *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			other := e.show(c.browser)
			r.Csrf, r.FormCookie = other.csrf, other.form
		}},
		{"no sealed request", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) { r.Pending = "" }},
		{"an altered sealed request", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			r.Pending = altered(r.Pending)
		}},
		{"no session", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) { r.SessionCookie = "" }},
		{"another browser", func(e *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			other := e.shown()
			r.SessionCookie = other.session
		}},
		{"another browser with its own page", func(e *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			other := e.shown()
			r.SessionCookie, r.Csrf, r.FormCookie = other.session, other.csrf, other.form
		}},
		{"another person", func(e *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			e.mfa("bob", 0)
			other := e.shown()
			r.SessionCookie, r.Csrf, r.FormCookie = other.session, other.csrf, other.form
		}},
		{"an expired page", func(e *env, _ *consentTab, _ *sessionv2alpha1.AgentConsentDecisionRequest) {
			e.clk.advance(5 * time.Minute)
		}},
		{"another decision", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) { r.Decision = "maybe" }},
		{"a scope that was not offered", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			r.Chosen = []string{scopeRead, scopeAdmin}
		}},
		{"a scope twice", func(_ *env, _ *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			r.Chosen = []string{scopeRead, scopeRead}
		}},
		{"the client is a person's now", func(e *env, _ *consentTab, _ *sessionv2alpha1.AgentConsentDecisionRequest) { e.becomes("") }},
		{"the client is gone", func(e *env, _ *consentTab, _ *sessionv2alpha1.AgentConsentDecisionRequest) {
			e.store.remove("installation-client", "", testClient)
		}},
		{"the redirect is gone", func(e *env, _ *consentTab, _ *sessionv2alpha1.AgentConsentDecisionRequest) {
			e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
				Id: testClient, Kind: "public", Redirects: []string{"https://agent.example.test/callback"}, Requires: []string{testGroup},
				SessionClass: "agent", DisplayName: "Example agent",
			})
		}},
		{"the sign-in is old now", func(e *env, c *consentTab, r *sessionv2alpha1.AgentConsentDecisionRequest) {
			// A page shown at the end of the 15 minutes, answered after them.
			e.clk.advance(14 * time.Minute)
			late := e.show(c.browser)
			e.wantPage(late.page, http.StatusOK, "agent-consent")
			r.Pending, r.Csrf, r.FormCookie = late.pending, late.csrf, late.form
			e.clk.advance(2 * time.Minute)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, decision := range []string{"allow", "deny"} {
				e := agentEnv(t)
				tab := e.shown()
				r := tab.post(decision, scopeRead)
				c.change(e, tab, r)
				// A changed list of scopes and another decision are about the request, not the decision tried.
				out := e.consent(r)
				if decision == "deny" && (c.name == "a scope that was not offered" || c.name == "a scope twice") {
					continue // Deny grants nothing, whatever is checked.
				}
				e.wantPage(out, http.StatusForbidden, "agent-restart")
				if len(headerOf(out, "Location")) != 0 || strings.Contains(string(out.GetBody()), "127.0.0.1") {
					t.Errorf("%s: the browser is sent on: %v %s", decision, headerOf(out, "Location"), out.GetBody())
				}
				e.nothingMade(decision)
			}
		})
	}
}

// What is read again between the page and the answer.
func TestWhatChangesBetweenThePageAndTheAnswer(t *testing.T) {
	for _, c := range []struct {
		name, error, reason string
		change              func(e *env)
	}{
		{"the resource is gone", "invalid_target", "resource", func(e *env) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources = rs.Resources[1:] })
		}},
		{"the resource takes no agents", "invalid_target", "resource", func(e *env) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Agents = false })
		}},
		{"a chosen scope is gone", "access_denied", "scope", func(e *env) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes = rs.Resources[0].Scopes[1:] })
		}},
		{"a chosen scope changes something now", "access_denied", "scope", func(e *env) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes[0].Changes = true })
		}},
		{"a chosen scope asks for a grant now", "access_denied", "scope", func(e *env) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes[0].Requires = []string{rsAdmin} })
		}},
		{"policy refuses the client now", "access_denied", "", func(e *env) { e.policy.decide = denyAll }},
		{"policy refuses the resource now", "access_denied", "", func(e *env) {
			e.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if r.GetAction() == "token.exchange" {
					return denyAll(r)
				}
				return nil, nil //nolint:nilnil // the fake's default answers
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := agentEnv(t)
			tab := e.shown()
			c.change(e)
			if got := e.toClient(e.consent(tab.post("allow", scopeRead))).Get("error"); got != c.error {
				t.Errorf("error %q, want %q", got, c.error)
			}
			e.nothingMade(c.name)
			rec := e.lastRecord("session.consent_approve")
			if rec["status_id"] != float64(2) || (c.reason != "" && rec["status_code"] != c.reason) {
				t.Errorf("the record: %v", rec)
			}
		})
	}
}

// A hold that is made while the page is open refuses the answer, and a held person gets no page.
func TestAHoldBetweenThePageAndTheAnswer(t *testing.T) {
	e := resourceEnv(t, takesAgents)
	o := operatorsOf(e)
	e.becomes("agent")
	e.mfa("alice", 0)
	tab := e.shown()
	// The operator's token is of the test client, which must be a person's while it is used.
	e.becomes("")
	o.mustHold("workforce/alice", why)
	e.becomes("agent")
	if got := e.toClient(e.consent(tab.post("allow", scopeRead))).Get("error"); got != "access_denied" {
		t.Errorf("error %q", got)
	}
	if rec := e.lastRecord("session.consent_approve"); rec["status_id"] != float64(2) || rec["status_code"] != "held" {
		t.Errorf("the record: %v", rec)
	}
	e.policy.decide = denyHeld
	pages := e.actionCount("session.consent_show")
	later := e.show(&browser{e: e})
	if later.pending != "" || e.actionCount("session.consent_show") != pages {
		t.Errorf("a held person was shown the page: %d %s", later.page.GetStatus(), later.page.GetBody())
	}
}

// What cannot be recorded does not happen.
func TestAConsentThatCannotBeRecordedFails(t *testing.T) {
	for _, decision := range []string{"allow", "deny"} {
		e := agentEnv(t)
		tab := e.shown()
		e.transport.err = errors.New("no log")
		res, err := e.client.AgentConsentDecision(context.Background(), connect.NewRequest(tab.post(decision, scopeRead)))
		if err == nil {
			t.Errorf("%s: answered %d %s", decision, res.Msg.GetStatus(), res.Msg.GetBody())
		}
		// The code of an allow is written before the record, as a person's is, and never leaves: nobody can redeem it.
		if want := map[string]int{"allow": 1}[decision]; e.made("auth-code") != want || e.made("session-chain") != 0 {
			t.Errorf("%s: %d codes, %d chains", decision, e.made("auth-code"), e.made("session-chain"))
		}
	}

	e := agentEnv(t)
	b := &browser{e: e}
	upstream, a, _ := b.ask(asked(scopeRead, rsURI))
	if !upstream {
		t.Fatal("the upstream was not asked")
	}
	b.back(a)
	e.transport.err = errors.New("no log")
	res, err := e.client.Authorize(context.Background(), connect.NewRequest(func() *sessionv2alpha1.AuthorizeRequest {
		r := newAuthorize().req
		asked(scopeRead, rsURI)(r)
		r.SessionCookie = b.session
		return r
	}()))
	if err == nil && strings.Contains(string(res.Msg.GetBody()), `name="pending"`) {
		t.Errorf("the page was shown without a record: %s", res.Msg.GetBody())
	}
}
