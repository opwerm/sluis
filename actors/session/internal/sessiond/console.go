package sessiond

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/gen/go/sluis/session/v2alpha1/sessionv2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// The console (ADR 0111): how an operator signs in there, how the console gets a token to act with, and what holds for that
// token alone. The contract is console.proto. The two steps of an ending are in console_confirm.go.
//
// The console's client gets no token at the token endpoint (tokenContextFor), so the only token of an operator at the console
// is the one of OperatorToken. It names the console's client, and its chain says that the sign-in was made here: the owner's calls
// know it by both (operatorCall), so that a change of the configuration does not turn it into a token of the command line.

const (
	// consoleAddr is the address kind of the sealed cookie of the console.
	consoleAddr = "console-cookie"
	// operatorTokenLife is the longest an access token of the console lives.
	operatorTokenLife = 5 * time.Minute
	// consoleAuthMaxAge is how old the operator's authentication may be for an action. Policy can only shorten it.
	consoleAuthMaxAge = 15 * time.Minute
	// callerConsole is the registry name of the actor that may call ConsoleService.
	callerConsole = "console"
)

// consoleReads are the actions that the console may ask for with an older sign-in: they show something and change nothing. Every
// other action is held to consoleAuthMaxAge, one that is added later as well.
var consoleReads = []string{ActionSessionList, ActionPersonHolds, ActionPersonList, ActionPersonPasskeys}

// ConsoleHandler returns the handler of ConsoleService under cfg's interceptor. It is served on the socket of the contract,
// where ServerConfig lets the console alone call it.
func (s *Service) ConsoleHandler(cfg rpc.ServerConfig) rpc.Handler {
	path, h := sessionv2alpha1connect.NewConsoleServiceHandler(s, rpc.HandlerOptions(cfg)...)
	return rpc.Handler{Path: path, H: h}
}

// mayCall is the call-graph check of the socket: the registry's, and for ConsoleService the console alone.
func mayCall(p rpc.Peer, procedure string) bool {
	if strings.HasPrefix(procedure, "/"+sessionv2alpha1connect.ConsoleServiceName+"/") && p.Name != callerConsole {
		return false
	}
	return registry.MayCall(p.Name, Actor)
}

// isConsole says whether cl is the client that the boundary names for its console.
func isConsole(b *configv2alpha1.Boundary, cl *configv2alpha1.InstallationClient) bool {
	return cl.GetId() != "" && cl.GetId() == b.GetConsoleClient()
}

// console is the console as the installation declares it now.
type console struct {
	boundary *configv2alpha1.Boundary
	client   *configv2alpha1.InstallationClient
	tenant   string
	host     string // the one host of the client's redirects, without a port, because a cookie knows none
}

// theConsole reads the declaration. An installation without a console, or whose client cannot be one, has none: store@ refuses
// such a client when the configuration is loaded, and session does not rest on that.
func (s *Service) theConsole(ctx context.Context) (*console, error) {
	none := refusal.New(connect.CodeFailedPrecondition, "console", "")
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	if b.GetConsoleClient() == "" {
		return nil, none
	}
	cl, err := s.opts.Config.Client(ctx, b.GetConsoleClient())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, none
	case err != nil:
		return nil, unavailable("client", err)
	}
	host := consoleHost(cl)
	issuer := hostname(b.GetIssuer())
	if cl.GetKind() != kindPublic || !humanSessions(cl) || !hostName(host) || !asciiHost(issuer) || host == issuer {
		return nil, none
	}
	tenant, err := tenantOf(b, cl)
	if err != nil {
		return nil, internal("tenant", err)
	}
	return &console{boundary: b, client: cl, tenant: tenant, host: host}, nil
}

// consoleHost is the one host of the https redirects of cl, empty when there is not exactly one.
func consoleHost(cl *configv2alpha1.InstallationClient) string {
	host := ""
	for _, r := range cl.GetRedirects() {
		h := hostname(r)
		if !strings.HasPrefix(r, "https://") || h == "" || host != "" && h != host {
			return ""
		}
		host = h
	}
	return host
}

// hostname is the host of an address in lower case and without its port, or empty.
func hostname(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// One host has several spellings for a browser: a name in Unicode is its xn-- form, a dot at the end changes nothing, and a
// number is an address. So two hosts are compared only when each has the one spelling that a comparison needs: the console's is a
// name (hostName), and the issuer's is at least ASCII with no dot at its end (asciiHost).

// hostName says whether h, in lower case, is a name of letters, digits and hyphens whose last label begins with a letter, which no
// address does.
func hostName(h string) bool {
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	last := labels[len(labels)-1][0]
	return 'a' <= last && last <= 'z'
}

// asciiHost says whether h, in lower case, is a name or an address in ASCII with no dot at its end.
func asciiHost(h string) bool {
	return h != "" && !strings.HasSuffix(h, ".") && strings.Trim(h, "abcdefghijklmnopqrstuvwxyz0123456789-.:") == ""
}

// setConsoleCookie is the value of the Set-Cookie of the console: Secure, HttpOnly, Path=/ and no Domain, as __Host- needs, and
// SameSite=Strict, because no page of another site has to reach the console signed in.
func setConsoleCookie(value string, maxAge int) string {
	return ConsoleCookie + "=" + value + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" + strconv.Itoa(maxAge)
}

// ConsoleSignIn redeems the code of a sign-in at the console's client for the cookie of the console.
func (s *Service) ConsoleSignIn(ctx context.Context, req *connect.Request[sessionv2alpha1.ConsoleSignInRequest]) (*connect.Response[sessionv2alpha1.ConsoleSignInResponse], error) {
	con, err := s.theConsole(ctx)
	if err != nil {
		return nil, err
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("token_lifetime", err)
	}
	tc := &tokenCtx{boundary: con.boundary, client: con.client, tenant: con.tenant, now: s.now(), life: life, action: actionToken}
	cookie := ""
	// The steps are those of the token endpoint, and only the answer differs.
	answer, err := s.redeemCode(ctx, tc, &sessionv2alpha1.TokenRequest{
		GrantType: "authorization_code", ClientId: con.client.GetId(),
		Code: req.Msg.GetCode(), RedirectUri: req.Msg.GetRedirectUri(), CodeVerifier: req.Msg.GetCodeVerifier(),
	}, func(ctx context.Context, sid, subject string, ends time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
		value, err := s.sealHandle(ctx, consoleAddr, &sessionv2alpha1.ConsoleCookie{
			ClientId: con.client.GetId(), Host: con.host, Tenant: con.tenant, Sid: sid, Subject: subject,
		})
		if err != nil {
			return nil, err
		}
		// Nothing renews the chain, so it ends at the idle limit when that is the shorter one (sessionLive).
		cookie = setConsoleCookie(value, int(min(ends.Sub(tc.now), life.RefreshIdle)/time.Second))
		return reply(http.StatusNoContent, nil), nil
	})
	if err != nil {
		return nil, err
	}
	if cookie == "" {
		return nil, signInRefusal(answer.Msg)
	}
	out := connect.NewResponse(&sessionv2alpha1.ConsoleSignInResponse{SetCookie: cookie})
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// signInRefusal is a refusal of the token endpoint as the console gets it: a step-up is told apart, because another sign-in
// helps, and nothing else is.
func signInRefusal(r *typev2alpha1.HttpReply) error {
	var body struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(r.GetBody(), &body) == nil && body.Error == errStepUp(nil).code {
		return refusal.New(connect.CodePermissionDenied, "step_up", "")
	}
	return refusal.New(connect.CodePermissionDenied, "sign_in", "")
}

// openConsoleCookie opens the cookie. errNotOurs says that it is missing, altered or not one of this console: its client, its
// host and its tenant are those of the declaration of now.
func (s *Service) openConsoleCookie(ctx context.Context, con *console, value string) (*sessionv2alpha1.ConsoleCookie, error) {
	if len(value) > maxCookie {
		return nil, errNotOurs
	}
	c := &sessionv2alpha1.ConsoleCookie{}
	item, err := flowOfCookie(consoleAddr, value, c)
	if err != nil {
		return nil, err
	}
	if err := s.keys.openFlows(ctx, item); err != nil {
		return nil, err
	}
	if !equal(c.GetClientId(), con.client.GetId()) || !equal(c.GetHost(), con.host) || !equal(c.GetTenant(), con.tenant) {
		return nil, errNotOurs
	}
	return c, nil
}

// OperatorToken gives the console an access token of the operator of a cookie, for the audience of the operator's calls. The
// steps, each of which refuses:
//
//  1. The cookie is one of this console.
//  2. Its sign-in still lives: the chain, by its own times and the configured ones, and the browser session it began in. The
//     operator is not held.
//  3. The operator signed in with more than one factor. No policy has a say.
//  4. policy allows the operator the console's client, as at every refresh, and then the audience `sessions` with the console's
//     client as the one that asks, as at a token exchange.
//
// The token ends with the shortest of five minutes, the installation's lifetimes and caps, and the end of the sign-in.
func (s *Service) OperatorToken(ctx context.Context, req *connect.Request[sessionv2alpha1.OperatorTokenRequest]) (*connect.Response[sessionv2alpha1.OperatorTokenResponse], error) {
	con, err := s.theConsole(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	facts := map[string]any{"token": map[string]any{"audience": sessionsAudience}}
	who := clientSubject(con.tenant, con.client.GetId())
	refuse := func(code connect.Code, word, reason string, pol *audit.PolicyRef) (*connect.Response[sessionv2alpha1.OperatorTokenResponse], error) {
		logRefusal(actionToken, word, reason, con.client.GetId())
		_ = s.record(ctx, audited{action: actionToken, tenant: con.tenant, subject: who, policy: pol, reason: reason, sluis: facts}) // best effort, as every refusal
		return nil, refusal.New(code, word, "")
	}
	cookie, err := s.openConsoleCookie(ctx, con, req.Msg.GetCookie())
	switch {
	case errors.Is(err, errNotOurs):
		return refuse(connect.CodeUnauthenticated, "cookie", reasonCookie, nil)
	case err != nil:
		return nil, unavailable("key", err)
	}
	sid, subject := cookie.GetSid(), cookie.GetSubject()
	who = personSubject(con.tenant, subject)
	facts["sid"] = sid
	chain, live, err := s.sessionLive(ctx, con.tenant, sid, con.client.GetId(), now.Add(maxSession))
	if err != nil {
		return nil, err
	}
	if live != liveYes || !chain.GetConsole() || !equal(chain.GetSubject(), subject) || chain.GetBrowserSession() == "" {
		return refuse(connect.CodeUnauthenticated, "cookie", reasonSessionEnded, nil)
	}
	alive, err := s.sessionAlive(ctx, con.tenant, chain.GetBrowserSession())
	if err != nil {
		return nil, err
	}
	if !alive {
		return refuse(connect.CodeUnauthenticated, "cookie", reasonSessionEnded, nil)
	}
	state, err := s.stateOf(ctx, con.tenant, subject)
	if err != nil {
		return nil, unavailable("store", err)
	}
	if state != stateLive {
		return refuse(connect.CodePermissionDenied, "rule", grantReason(state), nil)
	}
	assure := assuranceFrom(chain.GetAuthTime(), chain.Acr, chain.GetAmr(), chain.GetAmrPresent())
	if !hasMFA(assure) {
		return refuse(connect.CodePermissionDenied, "step_up", reasonStepUp, nil)
	}
	var in sessionv2alpha1.SignInFacts
	switch err := s.keys.openChain(ctx, con.tenant, sid, chain.GetSealedFacts(), &in); {
	case errors.Is(err, errNotOurs):
		return nil, internal("chain", err)
	case err != nil:
		return nil, unavailable("key", err)
	}
	owner, err := s.opts.Config.Client(ctx, sessionsAudience)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return refuse(connect.CodeFailedPrecondition, "audience", reasonResource, nil)
	case err != nil:
		return nil, unavailable("client", err)
	}
	q := question{
		tenant: con.tenant, subject: subject, accounts: in.GetAccounts(), state: state, client: con.client, assure: assure, now: now,
	}
	v, err := s.decide(ctx, q)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	held := v.grantNames
	if v.allow {
		if v, err = s.decideResource(ctx, q, &declaredResource{client: owner}); err != nil {
			return nil, unavailable("policy", err)
		}
	}
	if !v.allow {
		word := "rule"
		if len(v.stepUp) > 0 {
			word = "step_up"
		}
		return refuse(connect.CodePermissionDenied, word, deniedReason(state, v), v.ref())
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("token_lifetime", err)
	}
	exp, ok := expiry(now, min(life.AccessToken, operatorTokenLife), con.client.GetTtlCap().AsDuration(), chain.GetEndsAt().AsTime(), owner.GetTtlCap().AsDuration())
	if !ok {
		return refuse(connect.CodeUnauthenticated, "cookie", reasonExpired, v.ref())
	}
	jti, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	b, err := claims{
		issuer: con.boundary.GetIssuer(), audience: owner.GetId(), subject: subject, sid: sid, issuedAt: now, expires: exp,
		assure: assure, groups: groupsOf(held, owner), jti: jti, clientID: con.client.GetId(),
	}.accessToken()
	if err != nil {
		return nil, internal("claims", err)
	}
	token, err := s.sign(ctx, "at+jwt", b)
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, audited{action: actionToken, tenant: con.tenant, subject: who, policy: v.ref(), sluis: facts}); err != nil {
		return nil, err
	}
	out := connect.NewResponse(&sessionv2alpha1.OperatorTokenResponse{AccessToken: token, ExpiresAt: timestamppb.New(exp)})
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// holdConsole holds a call that policy has allowed to what is built in for a token of the console's client, so that a rule that
// somebody forgot opens nothing: more than one factor for everything, and for everything but reading a sign-in of at most
// consoleAuthMaxAge ago. What ends or blocks something is done in two steps, so the calls that do it in one are refused;
// lifting a hold ends nothing and stays one call.
func (s *Service) holdConsole(ctx context.Context, c *operatorCall, a operatorAsk) error {
	if !hasMFA(c.ask.assure) {
		return s.refused(ctx, c, connect.CodePermissionDenied, "step_up", reasonStepUp)
	}
	if slices.Contains(consoleReads, c.action.Name) {
		return nil
	}
	// A time in the future is no sign-in of the last 15 minutes: it would stretch them. An upstream's clock is a few seconds ahead
	// at most, as where a fresh sign-in is asked for (freshSkew).
	if age := s.now().Sub(c.ask.assure.authTime); !c.ask.assure.hasAuthTime || age > consoleAuthMaxAge || age < -freshSkew {
		return s.refused(ctx, c, connect.CodePermissionDenied, "step_up", reasonMaxAge)
	}
	if !a.twoSteps && c.action.Name != ActionPersonRelease {
		return s.refused(ctx, c, connect.CodeFailedPrecondition, "confirmation", reasonConfirmation)
	}
	return nil
}
