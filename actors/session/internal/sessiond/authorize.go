package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// pendingLife is how long a sign-in may take between the authorize request and the callback: the time to live of
// the kind PendingSignIn (10 minutes, its default and its maximum).
const pendingLife = 10 * time.Minute

// The bounds of what session takes from a client. They keep a request small enough to seal in a cookie and out of
// an audit field.
const (
	// maxState is long because a reverse proxy with an OpenID Connect sign-in of its own may put the whole address of the page
	// into the state. RFC 6749 appendix A.5 gives no bound. A request with every field at its bound does not fit the sign-in
	// cookie, and the check of maxCookie refuses it.
	maxState       = 1024
	maxNonce       = 256
	maxRedirectURI = 1024
	maxScope       = 256
	// maxACRValues bounds the whole acr_values parameter, and maxACRCount the values in it. A value longer than maxACRLen
	// (assurance.go) could never be an acr of a token anyway.
	maxACRValues = 256
	maxACRCount  = 8

	// maxCookie is what a browser keeps of one cookie, its name, the "=" and the value together; entry passes on a value
	// of at most as many bytes (HEADER_VALUE_MAX in entry's handler.rs). The
	// pending sign-in is sealed into it, so the client-supplied fields above (the state, the nonce, the redirect_uri and the
	// scope) and the subject of an id_token_hint (maxHintSubject) are bounded. Each is bounded on its own: together they can
	// pass it, and such a request is refused.
	maxCookie = 4096
)

// The scopes session grants. The claims for profile and email arrive with the upstream claims allow-list; until
// then a token asked for them carries none (0020: personal data only where the scope asks and the upstream sent it).
var knownScopes = map[string]bool{"openid": true, "profile": true, "email": true}

// Authorize starts a sign-in: it checks the request against the client's declaration (RFC 6749 section 4.1.1, RFC
// 7636, OpenID Connect Core section 3.1.2), and answers a returning browser from its session when that is enough (sessionFor).
// Otherwise it makes the upstream request with a state, a nonce and a PKCE challenge of its own, seals what it must remember in the
// sign-in cookie and redirects the browser to the upstream. A browser in which a passkey was registered or used, and a request
// whose acr_values asks for a passkey, get a page in place of the redirect, with the passkey and the way to the upstream on it
// (passkeyOffered).
//
// An error that cannot go to the client's redirect_uri (an unknown client, a redirect_uri that is not registered)
// gets a fixed page, because redirecting to an address the client did not register is an open redirect (RFC 6749
// section 10.15). Every other error goes to the registered redirect_uri as RFC 6749 section 4.1.2.1 says.
func (s *Service) Authorize(ctx context.Context, req *connect.Request[sessionv2alpha1.AuthorizeRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r := req.Msg
	ctx = withOutside(ctx, r.GetOutside())
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	tenant := b.GetDefaultTenant()
	// page answers what cannot be redirected: code is the error of RFC 6749 section 4.1.2.1 that the client would have had,
	// and declared says the client is one the installation declares.
	page := func(code, reason, clientID string, declared bool) (*connect.Response[typev2alpha1.HttpReply], error) {
		named := ""
		if declared {
			named = clientID
		}
		logRefusal(actionAuthorize, code, reason, named)
		if aerr := s.record(ctx, audited{action: actionAuthorize, tenant: tenant, subject: clientSubject(tenant, clientID), reason: reason}); aerr != nil {
			return nil, aerr
		}
		return errorPage(ctx), nil
	}
	cl, err := s.opts.Config.Client(ctx, r.GetClientId())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return page("invalid_request", reasonClient, "unregistered", false)
	case err != nil:
		return nil, unavailable("client", err)
	}
	// A public client and a confidential client sign people in; the secret of a confidential one is checked at the token
	// endpoint, where the code is redeemed (RFC 6749 section 4.1.3). An exchange client never asks for a person's code.
	if k := cl.GetKind(); k != kindPublic && k != kindConfidential {
		return page("unauthorized_client", reasonClient, cl.GetId(), true)
	}
	if tenant, err = tenantOf(b, cl); err != nil {
		return nil, internal("tenant", err)
	}
	if len(r.GetRedirectUri()) > maxRedirectURI || !clientRedirectRegistered(cl, r.GetRedirectUri()) ||
		!plainRedirectAllowed(b.GetEnvironment(), cl, r.GetRedirectUri()) {
		return page("invalid_request", reasonRedirectURI, cl.GetId(), true)
	}

	// From here the redirect_uri is the client's own. kept is what the answer does to the session cookie, once that is read.
	var kept []*typev2alpha1.Header
	fail := func(code, desc, reason string) (*connect.Response[typev2alpha1.HttpReply], error) {
		logRefusal(actionAuthorize, code, reason, cl.GetId())
		out, rerr := clientRedirect(answerMode(r.GetResponseMode()), r.GetRedirectUri(), safeState(r.GetState()), b.GetIssuer(), url.Values{"error": {code}, "error_description": {desc}}, kept...)
		if rerr != nil {
			return nil, internal("redirect", rerr)
		}
		if aerr := s.record(ctx, audited{action: actionAuthorize, tenant: tenant, subject: clientSubject(tenant, cl.GetId()), reason: reason}); aerr != nil {
			return nil, aerr
		}
		return out, nil
	}
	// An agent client is never given a person's session (ADR 0018, "The classes"): its request ends on the consent page
	// (consent.go). A class that this build does not know, and an agent with no name to show, get nothing: before anything
	// else of the request is read, and before the browser's own session could answer it.
	agent := isAgent(cl)
	if !agent && !humanSessions(cl) {
		return fail("unauthorized_client", "the client may not sign a person in", reasonSessionClass)
	}
	// Parameters of OpenID Connect Core that session does not serve are answered with the error of section 3.1.2.6 for each,
	// to the client's redirect_uri, and are never ignored: ignoring a request object would drop what the client signed or
	// asked for. Discovery says so (request_uri_parameter_supported false; request_parameter_supported is absent, so false).
	switch {
	case r.GetRequest() != "":
		return fail("request_not_supported", "request objects are not served", reasonRequest)
	case r.GetRequestUri() != "":
		return fail("request_uri_not_supported", "request_uri is not served", reasonRequest)
	case r.GetRegistration() != "":
		return fail("registration_not_supported", "registration is not served", reasonRequest)
	}
	if !vschar(r.GetState(), maxState, true) {
		return fail("invalid_request", "state is malformed", reasonRequest)
	}
	if !vschar(r.GetNonce(), maxNonce, true) {
		return fail("invalid_request", "nonce is malformed", reasonRequest)
	}
	// A request with no response_type is missing a required parameter (RFC 6749 section 4.1.2.1: invalid_request); one that
	// names a type session does not serve is unsupported_response_type.
	if r.GetResponseType() == "" {
		return fail("invalid_request", "response_type is required", reasonRequest)
	}
	if r.GetResponseType() != "code" {
		return fail("unsupported_response_type", "only the code flow is served", reasonRequest)
	}
	// The query and form_post are the response modes of the code flow (OAuth 2.0 Form Post Response Mode); fragment, and the
	// JWT modes, are not served. A refusal of the mode itself goes to the client in the query.
	if m := r.GetResponseMode(); m != "" && m != "query" && m != responseModeFormPost {
		return fail("invalid_request", "only the query and form_post response modes are served", reasonRequest)
	}
	// What holds the code to the client that asked (RFC 9700 section 2.1.1). A request that sends a challenge or a method is a
	// PKCE request whatever the client's setting is: it is checked, and a bad one is refused, never read as "no PKCE" (a
	// client set to the nonce that sends a broken challenge has a bug that must show). A request that sends none is held
	// by the nonce, and only for a confidential client that is set to it; every other client needs PKCE.
	pkce := pkceS256
	switch {
	case r.GetCodeChallenge() != "" || r.GetCodeChallengeMethod() != "":
		if r.GetCodeChallengeMethod() != "S256" || !validChallenge(r.GetCodeChallenge()) {
			return fail("invalid_request", "PKCE with S256 is required", reasonPKCE)
		}
	case takesNonce(cl) && !agent: // an agent gets no ID token, so its nonce would hold nothing
		if !plausibleNonce(r.GetNonce()) {
			return fail("invalid_request", "a nonce is required", reasonNonce)
		}
		pkce = pkceNonce
	default:
		return fail("invalid_request", "PKCE with S256 is required", reasonPKCE)
	}
	// An unknown scope is refused, not dropped (REQ-CLIENT-022): invalid_scope is "invalid, unknown, or malformed"
	// (RFC 6749 section 4.1.2.1). The description names no scope; the audit record says which rule refused. The scopes of
	// an agent are those of its resource, so they are read after it.
	var scope string
	if !agent {
		scope, err = grantedScope(r.GetScope())
		switch {
		case errors.Is(err, errScopeUnknown):
			return fail("invalid_scope", "a requested scope is not served", reasonScope)
		case err != nil:
			return fail("invalid_scope", "the openid scope is required", reasonRequest)
		}
	}
	// A resource the client names (RFC 8707) is one declared URI, or the request is refused (REQ-CLIENT-024,
	// REQ-TOKEN-021). It is kept in the sealed pending sign-in, so the upstream and the browser do not read it.
	res, err := s.askedResource(ctx, r.GetResource())
	switch {
	case errors.Is(err, errResourceUndeclared):
		return fail("invalid_target", "the resource is not one declared resource", reasonResource)
	case err != nil:
		return nil, err
	}
	if agent {
		// Exactly one resource, one that takes agents (0097), and at least one scope of it.
		if res == nil || !res.resource.GetAgents() {
			return fail("invalid_target", "an agent needs one resource that takes agents", reasonResource)
		}
		if scope, err = agentScope(r.GetScope(), res.resource.GetScopes()); err != nil {
			return fail("invalid_scope", "a requested scope is not served", reasonScope)
		}
	}
	// What the client asks of the person's authentication (OpenID Connect Core section 3.1.2.1). prompt=none is answered from the
	// browser's session alone. prompt=login and max_age=0 are the upstream's to do, and never the session's: they ask it to
	// authenticate the person again, are passed on in BeginRequest, and the callback holds the upstream to them.
	parse := parsePrompt
	if agent {
		parse = parseAgentPrompt
	}
	pr, perr := parse(r.GetPrompt())
	switch {
	case agent && pr == "none":
		// An agent is allowed on a page, so it is never authorized without the person (0100).
		return fail("consent_required", "the person must allow the agent", reasonPrompt)
	case errors.Is(perr, errPromptMalformed), errors.Is(perr, errPromptNoneAndOther):
		return fail("invalid_request", "the prompt is malformed", reasonPrompt)
	case errors.Is(perr, errPromptConsent):
		return fail("consent_required", "consent is not asked for", reasonPrompt)
	case errors.Is(perr, errPromptAccount):
		return fail("account_selection_required", "an account is not chosen here", reasonPrompt)
	}
	// acr_values (OpenID Connect Core section 3.1.2.1, RFC 9470): the client names the authentication it needs, and admit holds
	// the session, the passkey or the upstream to it. The list goes to the upstream as given, so that the upstream can meet it.
	// The whole request is held to the limits first; then only the values this boundary lists are enforced (OpenID Connect
	// Core makes acr_values voluntary, and a client that asks for a level this boundary does not know is served, not refused),
	// and the others are ignored and counted.
	asked, err := parseACRValues(r.GetAcrValues())
	if err != nil {
		return fail("invalid_request", "acr_values is malformed", reasonACR)
	}
	acrValues, ignoredACR := enforcedACRValues(asked, b.GetAcrValuesSupported())
	// max_age is kept in the pending sign-in and checked against the upstream's auth_time at the callback. max_age=0
	// asks for a fresh authentication, the same as prompt=login.
	var maxAge *int64
	if m := r.GetMaxAge(); m != "" {
		n, err := strconv.ParseUint(m, 10, 31)
		if err != nil {
			return fail("invalid_request", "max_age is malformed", reasonRequest)
		}
		v := int64(n)
		maxAge = &v
	}
	// An agent is allowed only by a person who signed in a short time ago (0100), whatever the client asked.
	if most := int64(agentAuthMaxAge / time.Second); agent && (maxAge == nil || *maxAge > most) {
		maxAge = &most
	}

	// An id_token_hint names the person the client expects (OpenID Connect Core section 3.1.2.1). Its subject is kept in the
	// pending sign-in, and the callback refuses a sign-in of another person with login_required: ignoring the hint would
	// answer for whoever signs in.
	hintSub := ""
	if h := r.GetIdTokenHint(); h != "" {
		if hintSub, err = hintSubject(h, b.GetIssuer(), cl.GetId()); err != nil {
			return fail("invalid_request", "id_token_hint is not an ID token of this issuer for this client", reasonHint)
		}
	}

	now := s.now()
	pending := &sessionv2alpha1.PendingSignIn{
		ClientId: cl.GetId(), RedirectUri: r.GetRedirectUri(), Scope: scope, State: r.GetState(), Nonce: r.GetNonce(),
		CodeChallenge: r.GetCodeChallenge(), Tenant: tenant, CreatedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(pendingLife)),
		MaxAge: maxAge, Prompt: pr, HintSubject: hintSub, ResponseMode: answerMode(r.GetResponseMode()), AcrValues: acrValues,
		Resource: res.uri(), Agent: agent,
	}
	facts := map[string]any{"pkce": pkce}
	if ignoredACR > 0 {
		// A count, never the values: the client chose them.
		facts["ignored_acr_values"] = int64(ignoredACR)
	}

	// A returning browser is answered from its session when that is enough for the request (0059). When policy asks for another
	// authentication, the person goes to the upstream like one with no session, once: the callback's answer is final.
	bs, set, err := s.sessionFor(ctx, r.GetSessionCookie(), pending, now)
	if err != nil {
		return nil, err
	}
	kept = set
	// A session of one factor cannot allow an agent: the upstream is asked to authenticate the person anew, so that its
	// single sign-on session does not answer with the same authentication, as for the device page.
	if bs != nil && agent && !hasMFA(sessionAssurance(bs.rec)) {
		bs, pending.Prompt = nil, "login"
	}
	if bs != nil {
		out, err := s.admitReturning(ctx, b, cl, pending, bs, facts, now)
		if !errors.Is(err, errStepUpNeeded) {
			return out, err
		}
	}
	// prompt=none asks for an answer without the person, and only the session can give one: the upstream is not asked, because its
	// single sign-on session is not sluis's to answer from (0059).
	if pr == "none" {
		return fail("login_required", "the person must sign in", reasonNoSession)
	}

	up, err := s.opts.Config.Upstream(ctx, s.opts.UpstreamName)
	if err != nil {
		return nil, unavailable("upstream", err)
	}
	upState, err := randomToken()
	if err != nil {
		return nil, internal("random", err)
	}
	upNonce, err := randomToken()
	if err != nil {
		return nil, internal("random", err)
	}
	verifier, err := randomToken()
	if err != nil {
		return nil, internal("random", err)
	}
	pid, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	pending.Upstream, pending.UpstreamState, pending.UpstreamNonce, pending.UpstreamVerifier = up.GetName(), upState, upNonce, verifier
	location, err := s.beginUpstream(ctx, b, pending)
	switch {
	case errors.Is(err, errUpstreamRefused):
		return fail("server_error", "the sign-in could not start", reasonUpstream)
	case err != nil:
		return nil, err
	}
	kind, suffix := pendingKind, ""
	if agent {
		kind, suffix = pendingAgentKind, agentCookieSuffix
	}
	envelope, err := s.keys.sealFlow(ctx, kind, pid, pending)
	if err != nil {
		return nil, unavailable("key", err)
	}
	cookie := pid + "." + base64.RawURLEncoding.EncodeToString(envelope) + suffix
	// A browser keeps a cookie whose name and value are together at most 4096 bytes (maxCookie). An ordinary request is well
	// inside it. One with several long fields together is not, and is refused here, at the client's redirect_uri, before a cookie
	// is set that the browser would drop.
	if len(SigninCookie)+1+len(cookie) > maxCookie {
		return fail("invalid_request", "the request is too large", reasonRequest)
	}
	// The answer is the redirect to the upstream, or the page that offers a passkey first when this browser or this request has a
	// use for one. The page is the same sign-in: its link is this redirect, and the pending sign-in is in the same cookie.
	hs := append([]*typev2alpha1.Header{setCookie(cookie, cookieMaxAge)}, kept...)
	out := redirect(location, hs...)
	pk, err := s.passkeyOffered(ctx, r.GetPasskeyMarker(), acrValues)
	if err != nil {
		return nil, err
	}
	if pk != nil {
		if out, err = s.passkeySignInPage(ctx, pk, pid, location, hostOf(up.GetIssuer()), cl.GetDisplayName(), hs...); err != nil {
			return nil, err
		}
	}
	if aerr := s.record(ctx, audited{action: actionAuthorize, tenant: tenant, subject: clientSubject(tenant, cl.GetId()), sluis: facts}); aerr != nil {
		return nil, aerr
	}
	return out, nil
}

// errUpstreamRefused says the upstream adapter refused to start a sign-in: the request to it cannot be made, and a repeat of it
// would be refused again.
var errUpstreamRefused = errors.New("sessiond: the upstream sign-in could not start")

// beginUpstream asks the adapter for the address to send the browser to for a pending sign-in: the upstream's authorization
// request with the state, the nonce and the PKCE challenge of that pending sign-in, and what the client asked of the
// authentication. It writes nothing, so the same pending sign-in may be begun again.
func (s *Service) beginUpstream(ctx context.Context, b *configv2alpha1.Boundary, p *sessionv2alpha1.PendingSignIn) (string, error) {
	begin, err := s.opts.Upstream.Begin(ctx, connect.NewRequest(&integrationv2alpha1.BeginRequest{
		Upstream:      p.GetUpstream(),
		RedirectUri:   callbackURL(b.GetIssuer()),
		State:         p.GetUpstreamState(),
		Nonce:         p.GetUpstreamNonce(),
		CodeChallenge: s256(p.GetUpstreamVerifier()),
		Prompt:        p.GetPrompt(),
		MaxAge:        p.MaxAge,
		AcrValues:     p.GetAcrValues(),
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnavailable || connect.CodeOf(err) == connect.CodeDeadlineExceeded {
			return "", unavailable("upstream", err)
		}
		return "", errUpstreamRefused
	}
	return begin.Msg.GetAuthorizationUrl(), nil
}

// errACRValues says the acr_values parameter is not a space-separated list of acr values.
var errACRValues = errors.New("acr_values: malformed")

// parseACRValues checks the space-separated acr_values of an authorization request and returns it as sent. Each value is
// a non-empty run of the characters of a scope token (RFC 6749 section 3.3: no space, quote or backslash) of at most
// maxACRLen bytes, separated by single spaces; the whole is at most maxACRValues bytes and maxACRCount values, so that it fits the
// sealed pending sign-in. Empty means the client sent none.
func parseACRValues(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > maxACRValues {
		return "", errACRValues
	}
	vs := strings.Split(raw, " ")
	if len(vs) > maxACRCount {
		return "", errACRValues
	}
	for _, v := range vs {
		if len(v) > maxACRLen || !scopeToken(v) {
			return "", errACRValues
		}
	}
	return raw, nil
}

// enforcedACRValues splits a request's acr_values by the boundary's list: the listed values, in the client's order and as one
// space-separated string, and the number of values that are not listed. A request with no listed value is enforced against
// none (the string is empty) and still succeeds; a request with one is enforced against the listed values alone and is met
// when one of them is. The unlisted values are never kept or logged, only counted.
func enforcedACRValues(asked string, supported []string) (enforced string, ignored int) {
	if asked == "" {
		return "", 0
	}
	var keep []string
	for _, v := range strings.Split(asked, " ") {
		if slices.Contains(supported, v) {
			keep = append(keep, v)
		} else {
			ignored++
		}
	}
	return strings.Join(keep, " "), ignored
}

// acrMet says whether the authentication met one of the acr values the client asked for: the acr the upstream stated is one
// of them, exactly. An upstream that stated none has shown nothing, so it meets none (REQ-AUTHN-009, REQ-AUTHN-034: no
// silent downgrade, and no guess from the methods in amr).
func acrMet(asked string, a assurance) bool {
	if a.acr == nil {
		return false
	}
	for _, v := range strings.Split(asked, " ") {
		if v == *a.acr {
			return true
		}
	}
	return false
}

// The ways a prompt is not served (OpenID Connect Core section 3.1.2.1). errPromptMalformed is a value outside the four
// the specification defines, an empty one, or a repeat; errPromptNoneAndOther is "none" with another value, which has no
// meaning; consent and select_account are values session cannot honour, because it shows no consent and no account
// chooser, so it answers the errors the specification names for that.
var (
	errPromptMalformed    = errors.New("prompt: malformed")
	errPromptNoneAndOther = errors.New("prompt: none with another value")
	errPromptConsent      = errors.New("prompt: consent cannot be asked")
	errPromptAccount      = errors.New("prompt: no account chooser")
)

// parsePrompt reads the space-delimited prompt of an authorization request and returns what session acts on:
// "none", "login", or "" when the client sent none. A value session cannot honour is an error, and is answered before
// any other value is acted on, so a client never gets a login in place of the consent it asked for.
func parsePrompt(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	seen := map[string]bool{}
	for _, v := range strings.Split(raw, " ") {
		switch v {
		case "none", "login", "consent", "select_account":
		default:
			return "", errPromptMalformed
		}
		if seen[v] {
			return "", errPromptMalformed
		}
		seen[v] = true
	}
	switch {
	case seen["none"] && len(seen) > 1:
		return "", errPromptNoneAndOther
	case seen["consent"]:
		return "", errPromptConsent
	case seen["select_account"]:
		return "", errPromptAccount
	case seen["none"]:
		return "none", nil
	}
	return "login", nil
}

// freshSkew is how far before the authorization request an upstream's auth_time may lie and still count as a fresh
// authentication for prompt=login or max_age=0: the clocks of sluis and of the upstream differ by seconds.
const freshSkew = 10 * time.Second

// pendingKind is the address segment of the kind PendingSignIn.
const pendingKind = "pending-sign-in"

// callbackURL is sluis's callback: the redirect_uri the upstream sends the person back to. entry serves /callback.
func callbackURL(issuer string) string { return strings.TrimSuffix(issuer, "/") + "/callback" }

// safeState returns the client's state for an error redirect, or "" when it is not a valid state: a malformed state
// is not reflected (RFC 6749 section 4.1.2.1 sends it back "if present").
func safeState(s string) string {
	if vschar(s, maxState, true) {
		return s
	}
	return ""
}

// vschar reports whether s is made of VSCHAR, %x20-7E (RFC 6749 appendix A), at most limit bytes; empty is allowed
// when emptyOK.
func vschar(s string, limit int, emptyOK bool) bool {
	if s == "" {
		return emptyOK
	}
	if len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// The ways a code is held to the client that asked for it, as the audit record names them.
const (
	pkceS256  = "s256"  // a PKCE challenge with the S256 method, checked at the token endpoint
	pkceNonce = "nonce" // the nonce of the ID token, for a confidential client that is set to it
)

// minNonce is the shortest nonce a request without PKCE may carry. The OpenID Foundation's suite makes a nonce of ten characters
// by default, so a longer floor would refuse its clients; the nonce is checked by the client in any case, and what sluis can
// refuse is a missing one and a token that is too short to be a value of the client's own.
const minNonce = 8

// plausibleNonce says whether a nonce can be one: at least minNonce bytes, and not only spaces. That is all session can ask. It does
// not know whether the value is unguessable or fresh for the transaction (a nonce of one repeated character passes), which only
// the client can make so and check (RFC 9700 section 4.5.3.2); the setting is the operator's statement that it does.
func plausibleNonce(n string) bool {
	return len(n) >= minNonce && strings.Trim(n, " ") != ""
}

// takesNonce says whether the client's declaration lets a code be held by the nonce in place of PKCE: a confidential client that
// says `pkce: nonce`. The config loader refuses the setting for any other client; this is the same rule where the setting is used,
// so that a declaration that got past the loader still cannot reach it from a public client. A confidential client's secret is
// in the secret source under a name derived from its id (ADR 0066), so the declaration no longer names it: a client whose secret
// the source does not hold proves nothing at the token endpoint and redeems no code.
func takesNonce(cl *configv2alpha1.InstallationClient) bool {
	return cl.GetKind() == kindConfidential && cl.GetPkce() == "nonce"
}

// validChallenge is an S256 challenge: 43 characters of base64url without padding (RFC 7636 section 4.2).
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for i := 0; i < len(c); i++ {
		ch := c[i]
		if !base64URLChar(ch) {
			return false
		}
	}
	return true
}

// The ways a requested scope is refused.
var (
	errScopeMalformed = errors.New("scope: malformed or without openid")
	errScopeUnknown   = errors.New("scope: unknown")
)

// grantedScope returns the requested scopes, each once, in the order asked. A scope session does not serve is an
// error, errScopeUnknown, and not left out (REQ-CLIENT-022): RFC 6749 section 3.3 lets a server grant less than was
// asked, but a client that asked for a scope it does not get would find out only from the token. A scope over the
// bound, one that is not scope-tokens joined by single spaces, or one without openid (OpenID Connect Core section
// 3.1.2.1), is errScopeMalformed.
func grantedScope(requested string) (string, error) {
	if len(requested) > maxScope {
		return "", errScopeMalformed
	}
	var out []string
	seen := map[string]bool{}
	// scope = scope-token *( SP scope-token ), scope-token = 1*NQCHAR (RFC 6749 section 3.3): one space between
	// tokens, so another whitespace, a doubled, leading or trailing space or a quote makes the scope malformed.
	for _, sc := range strings.Split(requested, " ") {
		if !scopeToken(sc) {
			return "", errScopeMalformed
		}
		if !knownScopes[sc] {
			return "", errScopeUnknown
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	if !seen["openid"] {
		return "", errScopeMalformed
	}
	return strings.Join(out, " "), nil
}

// scopeToken reports whether s is a scope-token of RFC 6749 section 3.3: one or more NQCHAR, %x21 / %x23-5B /
// %x5D-7E (appendix A), which leaves out space, '"' and '\\'.
func scopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// clientRedirectRegistered reports whether got is one of the client's `redirects`: redirectRegistered, and for a public
// client with the native profile also plain http on the name localhost (ADR 0104). Every other client is refused that
// name in every environment, even when it registered it: store@ refuses such a registration at load, and this is the same
// rule where the redirect is used.
func clientRedirectRegistered(cl *configv2alpha1.InstallationClient, got string) bool {
	return redirectMatches(cl.GetRedirects(), got, nativeApp(cl))
}

// redirectRegistered reports whether got is one of the registered redirect URIs, with no plain http on a name. It is the
// rule of a post-logout redirect. The match is an exact string comparison (RFC 6749 section 3.1.2.3, and the Security
// BCP: no pattern), with the one exception of RFC 8252 section 7.3: a registered redirect on this computer without a port
// matches any port, because a native app takes a free one at run time. A URI with a fragment or userinfo never matches
// (RFC 6749 section 3.1.2).
//
// A plain-http URI never matches unless its host is a loopback IP literal, even when the client registered it
// (REQ-AUTHN-004): store@ refuses such a registration at load, and this is the same rule where the redirect is used.
func redirectRegistered(registered []string, got string) bool {
	return redirectMatches(registered, got, false)
}

// redirectMatches is the match of redirectRegistered. localhost says whether plain http on the name localhost may match
// too. The name and the IP literals never stand for one another: the host is compared as written.
func redirectMatches(registered []string, got string, localhost bool) bool {
	u, err := url.Parse(got)
	if err != nil || got == "" || u.Fragment != "" || u.User != nil || u.Opaque != "" || strings.Contains(got, "#") {
		return false
	}
	if strings.HasSuffix(u.Host, ":") { // a colon with no port: store@ registers no such address
		return false
	}
	if u.Scheme != "https" && (u.Scheme != "http" || (!loopbackIP(u.Hostname()) && (!localhost || u.Hostname() != localhostName))) {
		return false
	}
	for _, reg := range registered {
		if reg == got {
			return true
		}
		if loopbackMatch(reg, u) {
			return true
		}
	}
	return false
}

// plainRedirectAllowed is store@'s https floor where the redirect is used: outside a development boundary, a
// plain-http redirect (which the match has already held to the person's own computer) is only a public client's
// with the native profile, an app on the person's own host (ADR 0011, "The local installation"; ADR 0021; RFC 8252
// section 7.3).
func plainRedirectAllowed(environment string, cl *configv2alpha1.InstallationClient, uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || environment == "development" {
		return true
	}
	return nativeApp(cl)
}

// nativeApp reports whether the client is a public one with the native profile: an app on the person's own computer.
func nativeApp(cl *configv2alpha1.InstallationClient) bool {
	return cl.GetKind() == kindPublic && cl.GetProfile() == "native"
}

// loopbackMatch is the free port: reg is plain http on this computer without a port, and got is it with any port. The
// caller has already refused a got whose host the client may not use.
func loopbackMatch(reg string, got *url.URL) bool {
	r, err := url.Parse(reg)
	if err != nil || r.Scheme != "http" || r.Port() != "" || got.Scheme != "http" {
		return false
	}
	if !loopbackIP(r.Hostname()) && r.Hostname() != localhostName {
		return false
	}
	if got.Hostname() != r.Hostname() || got.EscapedPath() != r.EscapedPath() || got.RawQuery != r.RawQuery {
		return false
	}
	if p := got.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

// loopbackIP reports whether host is a loopback IP literal of RFC 8252 section 7.3. Only the IP literals: "localhost"
// is a name that may not resolve to loopback (RFC 8252 section 8.3), and only clientRedirectRegistered takes it.
func loopbackIP(host string) bool { return host == "127.0.0.1" || host == "::1" }

// localhostName is the one name a native app may use in a redirect (ADR 0104), in this spelling only.
const localhostName = "localhost"

func base64URLChar(ch byte) bool {
	return ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_'
}
