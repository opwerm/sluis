package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/store"
)

// The page on which a person allows an agent (0100 "The consent").
//
//  1. A sign-in of an agent client goes the way of every sign-in: /authorize, and then the browser's session, the upstream
//     or a passkey. admit holds it to an authentication with more than one factor that is at most agentAuthMaxAge old, to
//     the hold, to policy for the client and the resource, and to policy for each scope. In place of a code it answers with
//     this page. There is no GET that shows it.
//  2. POST /login/agent-consent (AgentConsentDecision) takes the answer. Nothing of the page is believed: what was asked is
//     sealed in it (PendingConsent), the form cookie holds its token, and the session, the client, the resource and policy
//     are read again. The answer can only make the request smaller.
//
// Allow makes the authorization code of the consent, and the agent redeems it for its first token (agent_token.go). The
// code is decided when the page is made, so that one page is answered once. Deny writes nothing.

const (
	// agentAuthMaxAge is how old the authentication may be that allows an agent, as for a device (0100).
	agentAuthMaxAge = deviceAuthMaxAge
	// consentAddr is the address kind a PendingConsent is sealed to.
	consentAddr = "agent-consent"
	// formConsent is the page word of the form cookie of the consent page.
	formConsent = "agent-consent"
	// pendingAgentKind is the address kind of the pending sign-in of an agent client, and agentCookieSuffix marks the
	// sign-in cookie that holds one. A build that knows neither opens no such cookie, so it cannot complete an agent's
	// sign-in as a person's.
	pendingAgentKind  = "pending-agent-sign-in"
	agentCookieSuffix = ".agent"
	// maxAgentScopes is the most scopes a page offers: the parameters s0 to s15. A resource declares no more.
	maxAgentScopes = 16

	decisionAllow = "allow"
	decisionDeny  = "deny"
)

// leaversHeld is the one way there is for sluis to learn that a person has left: an operator holds them (0100).
const leaversHeld = "operator-hold"

// leaversDeclared says whether the upstream of an account, "<upstream>/<subject claim value>", declares how sluis learns
// that a person has left. An account that names no upstream, an upstream that is not declared and a declaration this
// build does not know are all no.
func (s *Service) leaversDeclared(ctx context.Context, account string) (bool, error) {
	name, _, ok := accountOf(account)
	// Config.Upstream reads an empty name as "the only one", which is not the question here.
	if !ok || store.ValidateID(name) != nil {
		return false, nil
	}
	up, err := s.opts.Config.Upstream(ctx, name)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, unavailable("upstream", err)
	}
	return up.GetName() == name && up.GetLeavers() == leaversHeld, nil
}

// agentSessionsFull says whether the person has at least most agent sessions of the client at the resource that can still be
// used: not past their end, and not unused for longer than idle. A session has one resource, so a client that works at many
// servers needs one for each, and the sessions of one server do not count at another (0018). A listing that was not read to its end is full, because what was
// not read cannot be counted.
//
// This is the check before the page. Two answers at once can pass it together: the cap is held again in the write that
// makes a session (0100, agent_token.go).
func (s *Service) agentSessionsFull(ctx context.Context, tenant, subject, clientID, resource string, most int, idle time.Duration, now time.Time) (bool, error) {
	chains, more, err := s.allChainsOf(ctx, tenant, subject)
	if err != nil {
		return false, err
	}
	n := 0
	for _, c := range liveAgents(chains, now) {
		used := c.rec.GetRefreshedAt()
		if c.clientID == clientID && c.rec.GetResource() == resource && (used == nil || now.Before(used.AsTime().Add(idle))) {
			n++
		}
	}
	return more || n >= most, nil
}

// agentCapPage answers an agent's sign-in of a person who may have no further session of the client at the resource. It is a page and no
// redirect: the client is told nothing, and the person ends a session and starts again. The browser session stays, so
// that the page of the sign-ins opens.
func (s *Service) agentCapPage(ctx context.Context, a *admission, c consentShown, headers []*typev2alpha1.Header) (*connect.Response[typev2alpha1.HttpReply], error) {
	p := a.pending
	logRefusal(actionConsentShow, "access_denied", reasonSessionCap, a.client.GetId())
	if err := s.record(ctx, audited{
		action: actionConsentShow, tenant: p.GetTenant(), subject: personSubject(p.GetTenant(), c.subject), policy: c.policy,
		reason: reasonSessionCap, sluis: consentFacts(a.client.GetId(), c.resource.clientID(), nil),
	}); err != nil {
		return nil, err
	}
	sessions := html.EscapeString(strings.TrimSuffix(a.boundary.GetIssuer(), "/") + "/sessions")
	return htmlPage(ctx, http.StatusForbidden, "agent-cap", "Too many agent sessions", `<p>You have as many agent sessions of `+
		html.EscapeString(a.client.GetDisplayName())+` for `+html.EscapeString(c.resource.uri())+` as you may have. Nothing was allowed.</p>
<p>End one on the page of your sign-ins, then start again in the program: <a href="`+sessions+`" data-sluis-action="sessions">`+sessions+`</a></p>
`, headers...), nil
}

// spanText writes a length of time in the largest unit that holds it whole.
func spanText(d time.Duration) string {
	unit, size := "second", time.Second
	for _, u := range []struct {
		name string
		size time.Duration
	}{{"day", 24 * time.Hour}, {"hour", time.Hour}, {"minute", time.Minute}} {
		if d >= u.size && d%u.size == 0 {
			unit, size = u.name, u.size
			break
		}
	}
	n := int64(d / size)
	if n != 1 {
		unit += "s"
	}
	return strconv.FormatInt(n, 10) + " " + unit
}

// isAgent says whether the client is an agent that a person can be asked about: its class is `agent` and it has the name
// that the page shows.
func isAgent(cl *configv2alpha1.InstallationClient) bool {
	return cl.GetSessionClass() == chainClassAgent && cl.GetDisplayName() != ""
}

// fitsSignIn says whether the client's class is still the one of the sign-in: an agent's sign-in completes for an agent
// client and a person's for a person's client, and neither for the other.
func fitsSignIn(cl *configv2alpha1.InstallationClient, agent bool) bool {
	if agent {
		return isAgent(cl)
	}
	return humanSessions(cl)
}

// errAgentScope says an agent did not ask for scopes of the resource it named.
var errAgentScope = errors.New("sessiond: not scopes of the resource")

// agentScope is the scopes of the resource that an agent asked for, each once, in the order asked. openid and
// offline_access are taken and grant nothing (0100). Any other name that the resource does not declare is refused, and so
// is a request that names none that it does.
func agentScope(requested string, declared []*configv2alpha1.ResourceScope) (string, error) {
	if requested == "" || len(requested) > maxScope {
		return "", errAgentScope
	}
	var out []string
	for _, name := range strings.Split(requested, " ") {
		switch {
		case !scopeToken(name):
			return "", errAgentScope
		case name == "openid" || name == "offline_access":
		case declaredScope(declared, name) == nil:
			return "", errAgentScope
		case !slices.Contains(out, name):
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return "", errAgentScope
	}
	return strings.Join(out, " "), nil
}

// declaredScope is the declaration of a name among the scopes of a resource, nil when there is none.
func declaredScope(declared []*configv2alpha1.ResourceScope, name string) *configv2alpha1.ResourceScope {
	for _, sc := range declared {
		if sc.GetName() == name {
			return sc
		}
	}
	return nil
}

// parseAgentPrompt is parsePrompt for an agent client, whose every authorization shows the consent page: `consent` asks for
// what happens anyway, and is taken. The rest of the value is read as without it, so `none consent` is still malformed.
func parseAgentPrompt(raw string) (string, error) {
	pr, err := parsePrompt(raw)
	if !errors.Is(err, errPromptConsent) {
		return pr, err
	}
	rest := slices.DeleteFunc(strings.Split(raw, " "), func(v string) bool { return v == "consent" })
	return parsePrompt(strings.Join(rest, " "))
}

// heldScopes are those of names that the resource declares now and that policy gives the person, in the order given. q is
// the question of the client's gate; the gate of the resource has been passed. A scope with no requires of its own is held
// by those two gates. One that has them is asked as the gate of the resource is, with what the scope requires; a refusal,
// one that asks for another authentication included, leaves it out.
func (s *Service) heldScopes(ctx context.Context, q question, res *declaredResource, names []string) ([]*configv2alpha1.ResourceScope, error) {
	var out []*configv2alpha1.ResourceScope
	for _, name := range names {
		sc := declaredScope(res.resource.GetScopes(), name)
		if sc == nil {
			continue
		}
		if len(sc.GetRequires()) > 0 {
			sq := q
			sq.requester, sq.client, sq.requires, sq.verbs, sq.ops = q.client, res.client, sc.GetRequires(), nil, nil
			v, err := s.decide(ctx, sq)
			if err != nil {
				return nil, unavailable("policy", err)
			}
			if !v.allow {
				continue
			}
		}
		out = append(out, sc)
	}
	return out, nil
}

func scopeNames(scopes []*configv2alpha1.ResourceScope) []string {
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		out = append(out, sc.GetName())
	}
	return out
}

// consentFacts are what a record of the consent says of the request: the agent, the resource client and the names of
// scopes. It never holds the resource URI, the state, a nonce or a code.
func consentFacts(clientID, resourceClient string, scopes []string) map[string]any {
	m := map[string]any{}
	if clientID != "" {
		m["client_id"] = clientID
	}
	if resourceClient != "" {
		m["audience"] = resourceClient
	}
	if len(scopes) > 0 {
		m["scopes"] = scopes
	}
	return m
}

// outsideKey marks the context of a sign-in step that entry says came in on the socket of the edge connector.
type outsideKey struct{}

func withOutside(ctx context.Context, outside bool) context.Context {
	return context.WithValue(ctx, outsideKey{}, outside)
}

func fromOutside(ctx context.Context) bool {
	outside, _ := ctx.Value(outsideKey{}).(bool)
	return outside
}

// needsPasskeyPage answers an agent's sign-in whose authentication used one factor. It is a page and no redirect: the
// person can put it right, and signing in again the same way would not, so nothing sends them round again. Nothing is kept
// of the sign-in.
func (s *Service) needsPasskeyPage(ctx context.Context, a *admission) (*connect.Response[typev2alpha1.HttpReply], error) {
	logRefusal(a.action, "access_denied", reasonStepUp, a.client.GetId())
	if aerr := s.record(ctx, audited{action: a.action, tenant: a.pending.GetTenant(), subject: a.who, reason: reasonStepUp, sluis: a.refused}); aerr != nil {
		return nil, aerr
	}
	next := "Ask whoever runs this sign-in how to add one."
	switch {
	case !s.passkeysOn(ctx):
	case fromOutside(ctx):
		// The edge connector's socket does not serve /passkeys/add: a link would lead nowhere.
		next = "You can add a passkey at home."
	default:
		next = `<a href="/passkeys/add" data-sluis-action="add-passkey">Add a passkey</a>, then start again in the program.`
	}
	return htmlPage(ctx, http.StatusForbidden, "agent-passkey", "A passkey is needed", `<p>To allow an agent you need to sign in with more than one factor, such as a passkey. This sign-in used one. Nothing was allowed.</p>
<p>`+next+`</p>
`, a.spent...), nil
}

// consentShown is what admit found, for the page: the resource, the scopes the person holds, the person and the browser
// session.
type consentShown struct {
	resource         *declaredResource
	offered          []*configv2alpha1.ResourceScope
	subject, session string
	policy           *audit.PolicyRef
}

// showConsent is the end of admit for an agent client: the page, bound to the browser session, in place of a code. headers
// are those of the answer.
func (s *Service) showConsent(ctx context.Context, a *admission, c consentShown, headers []*typev2alpha1.Header) (*connect.Response[typev2alpha1.HttpReply], error) {
	p, now := a.pending, a.now
	redirectTo, err := url.Parse(p.GetRedirectUri())
	if err != nil {
		return nil, internal("redirect", err)
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("config", err)
	}
	full, err := s.agentSessionsFull(ctx, p.GetTenant(), c.subject, a.client.GetId(), c.resource.uri(), agentSessionsPerClient(a.boundary), life.AgentIdle, now)
	if err != nil {
		return nil, err
	}
	if full {
		return s.agentCapPage(ctx, a, c, headers)
	}
	offered := c.offered[:min(len(c.offered), maxAgentScopes)]
	csrf, cookie, err := s.bindForm(ctx, &sessionv2alpha1.FormBinding{Page: formConsent, SessionId: c.session}, now)
	if err != nil {
		return nil, err
	}
	// The code that Allow will give. It is made with the page, so that the page is answered once.
	code, err := randomToken()
	if err != nil {
		return nil, internal("random", err)
	}
	pending := &sessionv2alpha1.PendingConsent{
		Code:   code,
		Tenant: p.GetTenant(), ClientId: a.client.GetId(), RedirectUri: p.GetRedirectUri(), State: p.GetState(),
		CodeChallenge: p.GetCodeChallenge(), ResponseMode: p.GetResponseMode(),
		Resource: c.resource.uri(), ResourceClient: c.resource.clientID(), Offered: scopeNames(offered),
		Subject: c.subject, BrowserSession: c.session, ExpiresAt: timestamppb.New(now.Add(formLife)), Csrf: csrf,
	}
	for _, sc := range offered {
		if sc.GetChanges() {
			pending.Changing = append(pending.Changing, sc.GetName())
		}
	}
	id, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	env, err := s.keys.sealFlow(ctx, consentAddr, id, pending)
	if err != nil {
		return nil, unavailable("key", err)
	}
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	// An answer that stays on this computer says so, and names the host as the redirect has it (ADR 0104).
	where := redirectTo.Host
	if host := redirectTo.Hostname(); loopbackIP(host) || (redirectTo.Scheme == "http" && host == localhostName) {
		where = "an application on this computer (" + redirectTo.Host + ")"
	}
	body := consentBody(consentView{
		client: a.client.GetDisplayName(), where: where, resource: c.resource.resource.GetDisplayName(), uri: c.resource.uri(),
		scopes: offered, until: now.Add(life.AgentSession), idle: life.AgentIdle, csrf: csrf,
		pending:  id + "." + base64.RawURLEncoding.EncodeToString(env),
		sessions: strings.TrimSuffix(b.GetIssuer(), "/") + "/sessions",
	})
	if err := s.record(ctx, audited{
		action: actionConsentShow, tenant: p.GetTenant(), subject: personSubject(p.GetTenant(), c.subject), policy: c.policy,
		sluis: consentFacts(a.client.GetId(), c.resource.clientID(), pending.GetOffered()),
	}); err != nil {
		return nil, err
	}
	return htmlPage(ctx, http.StatusOK, "agent-consent", "Allow this agent to act for you?", body, append(headers, cookie)...), nil
}

// consentView is what the page shows.
type consentView struct {
	client, where, resource, uri string
	scopes                       []*configv2alpha1.ResourceScope
	until                        time.Time
	idle                         time.Duration
	csrf, pending, sessions      string
}

// consentBody is the page. Every name and text is escaped. A scope that changes something is not chosen beforehand and
// says so. Deny comes first, so that it is what the Enter key presses.
func consentBody(v consentView) string {
	var b strings.Builder
	row := func(name, field, value string) {
		b.WriteString(`<dt>` + name + `</dt><dd data-sluis-field="` + field + `">` + html.EscapeString(value) + "</dd>\n")
	}
	b.WriteString(`<p class="note"><strong>Allow it only if you started this yourself, just now.</strong> If you are not sure, choose Deny.</p>
<p class="lead">A program asks to act for you. It is an agent: it can work while you are away.</p>
<p class="lead" data-sluis-field="offline">The program can use this while you are not there, without asking you again.</p>
<dl>
`)
	row("Program", "client", v.client)
	row("The answer goes to", "redirect", v.where)
	row("Service", "resource", v.resource)
	row("Address of the service", "resource-uri", v.uri)
	b.WriteString(`</dl>
<form method="post" action="/login/agent-consent" autocomplete="off" data-sluis-action="agent-consent">
` + csrfField(v.csrf) + `
<input type="hidden" name="pending" value="` + html.EscapeString(v.pending) + `">
<fieldset>
<legend>What the program may do</legend>
<p class="help">Choose only what it needs. What changes something is not chosen for you.</p>
`)
	for i, sc := range v.scopes {
		n := "s" + strconv.Itoa(i)
		checked, mark := " checked", ""
		if sc.GetChanges() {
			checked, mark = "", ` <strong data-sluis-changes="true">(changes things)</strong>`
		}
		b.WriteString(`<div class="check"><input type="checkbox" id="` + n + `" name="` + n + `" value="` + html.EscapeString(sc.GetName()) + `"` + checked + `> <label for="` + n + `">` +
			html.EscapeString(sc.GetText()) + mark + "</label></div>\n")
	}
	b.WriteString(`</fieldset>
<p class="help" data-sluis-field="lasts">This lasts until ` + dayElement(v.until) + `. It stops earlier if the program does not use it for ` + spanText(v.idle) + `.</p>
<p class="help" data-sluis-field="signout">Signing out does not end it.</p>
<p class="help" data-sluis-field="end">You can end it on the page of your sign-ins: <a href="` + html.EscapeString(v.sessions) + `">` + html.EscapeString(v.sessions) + `</a></p>
<p class="help">If you choose nothing, Allow does the same as Deny.</p>
<div class="pair"><button type="submit" name="decision" value="` + decisionDeny + `" data-sluis-action="deny">Deny</button>
<button type="submit" name="decision" value="` + decisionAllow + `" data-sluis-action="allow">Allow</button></div>
</form>
`)
	return b.String()
}

// consentRestartPage answers a post that is not the answer to a page this browser was shown, or that comes too late.
func consentRestartPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusForbidden, "agent-restart", "Start again", `<p>This page is no longer valid. Nothing was allowed. Go back to the program and start again.</p>
`, h...)
}

// openConsent opens the sealed PendingConsent of a post. errNotOurs says it is missing, altered or not one.
func (s *Service) openConsent(ctx context.Context, value string) (*sessionv2alpha1.PendingConsent, error) {
	p := &sessionv2alpha1.PendingConsent{}
	item, err := flowOfCookie(consentAddr, value, p)
	if err != nil {
		return nil, err
	}
	if err := s.keys.openFlows(ctx, item); err != nil {
		return nil, err
	}
	return p, nil
}

// chosenOf says whether what was chosen is a part of what was offered, each name once.
func chosenOf(chosen, offered []string) bool {
	for i, name := range chosen {
		if !slices.Contains(offered, name) || slices.Contains(chosen[:i], name) {
			return false
		}
	}
	return true
}

// AgentConsentDecision serves POST /login/agent-consent. Every answer is made fit for a form post (afterPost), because the
// redirect to the client goes to another origin.
//
// The order is the order of trust. First what makes the post the answer to this page: the form cookie and its token, the
// sealed request, and the browser session and person it was shown to. A post that fails one of these gets a page of sluis
// and no redirect, so that nobody can send another browser to a client. Then the authentication, and only then is the
// client told anything.
func (s *Service) AgentConsentDecision(ctx context.Context, req *connect.Request[sessionv2alpha1.AgentConsentDecisionRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r, now := req.Msg, s.now()
	action := actionConsentDeny
	if r.GetDecision() == decisionAllow {
		action = actionConsentApprove
	}
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	tenant := b.GetDefaultTenant()
	var (
		who   *audit.Subject
		facts map[string]any
	)
	refused := func(oauth, reason string, pol *audit.PolicyRef) error {
		logRefusal(action, oauth, reason, "")
		return s.record(ctx, audited{action: action, tenant: tenant, subject: who, reason: reason, policy: pol, sluis: facts})
	}
	restart := func(reason string) (*connect.Response[typev2alpha1.HttpReply], error) {
		if aerr := refused("access_denied", reason, nil); aerr != nil {
			return nil, aerr
		}
		return consentRestartPage(ctx, clearFormCookie()), nil
	}

	form, err := s.openForm(ctx, formConsent, r.GetFormCookie(), r.GetCsrf(), now)
	switch {
	case errors.Is(err, errForm):
		return restart(reasonCookie)
	case err != nil:
		return nil, err
	}
	p, err := s.openConsent(ctx, r.GetPending())
	switch {
	case errors.Is(err, errNotOurs):
		return restart(reasonRequest)
	case err != nil:
		return nil, unavailable("key", err)
	}
	if !equal(p.GetCsrf(), r.GetCsrf()) || !equal(p.GetBrowserSession(), form.GetSessionId()) || p.GetTenant() == "" ||
		p.GetExpiresAt() == nil || !now.Before(p.GetExpiresAt().AsTime()) || p.GetCode() == "" ||
		(r.GetDecision() != decisionAllow && r.GetDecision() != decisionDeny) {
		return restart(reasonRequest)
	}
	tenant = p.GetTenant()
	facts = consentFacts(p.GetClientId(), p.GetResourceClient(), nil)

	bs, _, err := s.liveSession(ctx, tenant, r.GetSessionCookie(), now)
	if err != nil {
		return nil, err
	}
	if bs == nil || !equal(bs.id, p.GetBrowserSession()) || !equal(bs.rec.GetSubject(), p.GetSubject()) {
		return restart(reasonNoSession)
	}
	who = personSubject(tenant, p.GetSubject())

	cl, err := s.opts.Config.Client(ctx, p.GetClientId())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return restart(reasonClient)
	case err != nil:
		return nil, unavailable("client", err)
	}
	if !isAgent(cl) {
		return restart(reasonSessionClass)
	}
	if t, err := tenantOf(b, cl); err != nil || t != tenant {
		return restart(reasonClient)
	}
	if k := cl.GetKind(); k != kindPublic && k != kindConfidential {
		return restart(reasonClient)
	}
	// The answer goes only where the client's declaration allows it now.
	if !clientRedirectRegistered(cl, p.GetRedirectUri()) || !plainRedirectAllowed(b.GetEnvironment(), cl, p.GetRedirectUri()) {
		return restart(reasonRedirectURI)
	}
	maxAge := int64(agentAuthMaxAge / time.Second)
	fresh, err := s.sessionMeets(ctx, bs.rec, &sessionv2alpha1.PendingSignIn{Tenant: tenant, MaxAge: &maxAge}, now)
	if err != nil {
		return nil, err
	}
	assure := sessionAssurance(bs.rec)
	if !fresh || !hasMFA(assure) {
		return restart(reasonStepUp)
	}

	answer := func(code, desc string) (*connect.Response[typev2alpha1.HttpReply], error) {
		out, err := clientRedirect(p.GetResponseMode(), p.GetRedirectUri(), p.GetState(), b.GetIssuer(),
			url.Values{"error": {code}, "error_description": {desc}}, clearFormCookie())
		if err != nil {
			return nil, internal("redirect", err)
		}
		return afterPost(ctx, out), nil
	}
	if r.GetDecision() == decisionDeny {
		if err := s.record(ctx, audited{action: action, tenant: tenant, subject: who, sluis: facts}); err != nil {
			return nil, err
		}
		return answer("access_denied", "the person did not allow the agent")
	}

	if !chosenOf(r.GetChosen(), p.GetOffered()) {
		return restart(reasonRequest)
	}
	deny := func(code, reason string, pol *audit.PolicyRef) (*connect.Response[typev2alpha1.HttpReply], error) {
		if aerr := refused(code, reason, pol); aerr != nil {
			return nil, aerr
		}
		return answer(code, "the agent was not allowed")
	}
	if len(r.GetChosen()) == 0 {
		return deny("access_denied", reasonScope, nil)
	}
	held, err := s.sealed.held(ctx, tenant, p.GetSubject())
	if err != nil {
		return nil, unavailable("store", err)
	}
	if held {
		return deny("access_denied", reasonHeld, nil)
	}
	// The upstream of the account is asked again: its declaration may have gone since the page, or the browser may have
	// signed in another way since.
	declared, err := s.leaversDeclared(ctx, bs.rec.GetAccount())
	if err != nil {
		return nil, err
	}
	if !declared {
		return deny("access_denied", reasonLeavers, nil)
	}
	res, err := s.resourceOf(ctx, p.GetResource())
	switch {
	case errors.Is(err, errResourceUndeclared):
		return deny("invalid_target", reasonResource, nil)
	case err != nil:
		return nil, err
	}
	if !res.resource.GetAgents() || res.clientID() != p.GetResourceClient() {
		return deny("invalid_target", reasonResource, nil)
	}
	q := question{
		tenant: tenant, subject: p.GetSubject(), accounts: []string{bs.rec.GetAccount()}, state: stateLive,
		client: cl, assure: assure, now: now, verbs: []string{"create"},
	}
	v, err := s.decide(ctx, q)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !v.allow {
		return deny("access_denied", reasonDenied, v.ref())
	}
	rv, err := s.decideResource(ctx, q, res)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !rv.allow {
		return deny("access_denied", reasonResourceDenied, rv.ref())
	}
	allowed, err := s.heldScopes(ctx, q, res, r.GetChosen())
	if err != nil {
		return nil, err
	}
	// A scope that is gone or lost refuses the whole answer, and so does one that changes something now and was not marked
	// on the page: the person did not allow that.
	if len(allowed) != len(r.GetChosen()) || slices.ContainsFunc(allowed, func(sc *configv2alpha1.ResourceScope) bool {
		return sc.GetChanges() && !slices.Contains(p.GetChanging(), sc.GetName())
	}) {
		return deny("access_denied", reasonScope, v.ref())
	}
	facts = consentFacts(cl.GetId(), res.clientID(), scopeNames(allowed))
	err = s.createConsentCode(ctx, p, cl, res, allowed, bs, assure, v.grant, now)
	switch {
	case errors.Is(err, store.ErrExists):
		// The page was answered before. The first code stays as it is, and this answer gets none.
		return restart(reasonReuse)
	case err != nil:
		return nil, err
	}
	// The code leaves only when the approval is recorded.
	if err := s.record(ctx, audited{action: action, tenant: tenant, subject: who, policy: v.ref(), sluis: facts}); err != nil {
		return nil, err
	}
	out, err := clientRedirect(p.GetResponseMode(), p.GetRedirectUri(), p.GetState(), b.GetIssuer(), url.Values{"code": {p.GetCode()}}, clearFormCookie())
	if err != nil {
		return nil, internal("redirect", err)
	}
	return afterPost(ctx, out), nil
}

// createConsentCode writes the authorization code of an allowed consent, from what AgentConsentDecision has just read. It
// is a create under the hash of the code of the page, so store.ErrExists says that the page was answered before. The code
// is redeemed within agentCodeLife; its item is kept longer than the page can be answered. It holds no nonce, as no ID
// token is made of it. It names the browser session of the page: the redemption asks that it still lives, and the session
// of the agent that it makes is not under it.
func (s *Service) createConsentCode(ctx context.Context, p *sessionv2alpha1.PendingConsent, cl *configv2alpha1.InstallationClient, res *declaredResource, allowed []*configv2alpha1.ResourceScope, bs *browserSession, assure assurance, grant []byte, now time.Time) error {
	tenant, id := p.GetTenant(), agentCodeID(p.GetCode())
	facts, err := s.keys.sealFlow(ctx, authCodeKind, id, &sessionv2alpha1.SignInFacts{Accounts: []string{bs.rec.GetAccount()}})
	if err != nil {
		return unavailable("key", err)
	}
	var changing []string
	for _, sc := range allowed {
		if sc.GetChanges() {
			changing = append(changing, sc.GetName())
		}
	}
	item := &sessionv2alpha1.AuthCode{
		ClientId: cl.GetId(), RedirectUri: p.GetRedirectUri(), Scope: strings.Join(scopeNames(allowed), " "),
		CodeChallenge: p.GetCodeChallenge(), Subject: p.GetSubject(), AuthenticatedAt: bs.rec.GetStartedAt(),
		Acr: assure.acr, Amr: assure.amr, AmrPresent: assure.amrPresent, SealedFacts: facts,
		Resource: res.uri(), ResourceClient: res.clientID(), BrowserSession: bs.id,
		Consent:   &sessionv2alpha1.AgentConsent{ConsentedAt: timestamppb.New(now), ChangingScopes: changing},
		ExpiresAt: timestamppb.New(now.Add(agentCodeLife)),
	}
	if assure.hasAuthTime {
		item.AuthTime = timestamppb.New(assure.authTime)
	}
	_, err = s.codes.Create(ctx, tenant, id, item, store.WithGrant(grant), store.WithTTL(agentCodeKept))
	switch {
	case errors.Is(err, store.ErrExists):
		return err
	case err != nil:
		return unavailable("store", err)
	}
	return nil
}
