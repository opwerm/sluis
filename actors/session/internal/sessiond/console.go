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
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/gen/go/sluis/session/v2alpha1/sessionv2alpha1connect"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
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

// consoleCalls is every procedure that the console may call on the socket. A new one is refused to it until it stands here. The calls
// of the command line that end or block something in one step are not here, and holdConsole refuses them for the console's token too.
var consoleCalls = []string{
	sessionv2alpha1connect.ConsoleServiceConsoleSignInProcedure,
	sessionv2alpha1connect.ConsoleServiceOperatorTokenProcedure,
	sessionv2alpha1connect.ConsoleServiceOperatorProcedure,
	sessionv2alpha1connect.ConsoleServiceConsoleSignOutProcedure,
	sessionv2alpha1connect.ConsoleServiceGetPersonProcedure,
	sessionv2alpha1connect.ConsoleServicePrepareEndProcedure,
	sessionv2alpha1connect.ConsoleServiceConfirmEndProcedure,
	sessionv2alpha1connect.ConsoleServicePrepareHoldProcedure,
	sessionv2alpha1connect.ConsoleServiceConfirmHoldProcedure,
	sessionv2alpha1connect.ConsoleServicePrepareRemovePasskeyProcedure,
	sessionv2alpha1connect.ConsoleServiceConfirmRemovePasskeyProcedure,
	sessionsv2alpha1connect.SessionsServiceListProcedure,
	sessionsv2alpha1connect.SessionsServiceListLogoutsProcedure,
	personsv2alpha1connect.PersonsServiceListPeopleProcedure,
	personsv2alpha1connect.PersonsServiceListHoldsProcedure,
	personsv2alpha1connect.PersonsServiceListPasskeysProcedure,
	personsv2alpha1connect.PersonsServiceReleaseProcedure,
}

// mayCall is the call-graph check of the socket: the registry's, with consoleCalls for the console and ConsoleService for it alone.
func mayCall(p rpc.Peer, procedure string) bool {
	if p.Name == callerConsole {
		return slices.Contains(consoleCalls, procedure) && registry.MayCall(p.Name, Actor)
	}
	return !strings.HasPrefix(procedure, "/"+sessionv2alpha1connect.ConsoleServiceName+"/") && registry.MayCall(p.Name, Actor)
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

// ownCall is a call of the console with the cookie of an operator, as far as it has got: who they are and how they signed in.
type ownCall struct {
	con    *console
	who    *audit.Subject
	facts  map[string]any
	sid    string
	chain  *sessionv2alpha1.SessionChain
	assure assurance
	ask    question // what policy is asked about the console's client, as at every refresh
}

// refuseOwn records a call that is not carried out and gives the error of its caller.
func (s *Service) refuseOwn(ctx context.Context, o *ownCall, code connect.Code, word, reason string, pol *audit.PolicyRef) error {
	logRefusal(actionToken, word, reason, o.con.client.GetId())
	_ = s.record(ctx, audited{action: actionToken, tenant: o.con.tenant, subject: o.who, policy: pol, reason: reason, sluis: o.facts}) // best effort, as every refusal
	return refusal.New(code, word, "")
}

// deniedOwn is refuseOwn for a denial of policy.
func (s *Service) deniedOwn(ctx context.Context, o *ownCall, v verdict) error {
	word := "rule"
	if len(v.stepUp) > 0 {
		word = "step_up"
	}
	return s.refuseOwn(ctx, o, connect.CodePermissionDenied, word, deniedReason(o.ask.state, v), v.ref())
}

// ownSignIn is the sign-in behind the cookie of the console. The steps, each of which refuses:
//
//  1. The cookie is one of this console.
//  2. Its sign-in still lives: the chain, by its own times and the configured ones, and the browser session it began in. The
//     operator is not held.
//  3. The operator signed in with more than one factor. No policy has a say.
//
// policy is the caller's to ask. facts are what the record of a refusal says.
func (s *Service) ownSignIn(ctx context.Context, value string, facts map[string]any) (*ownCall, error) {
	con, err := s.theConsole(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	o := &ownCall{con: con, who: clientSubject(con.tenant, con.client.GetId()), facts: facts}
	cookie, err := s.openConsoleCookie(ctx, con, value)
	switch {
	case errors.Is(err, errNotOurs):
		return nil, s.refuseOwn(ctx, o, connect.CodeUnauthenticated, "cookie", reasonCookie, nil)
	case err != nil:
		return nil, unavailable("key", err)
	}
	subject := cookie.GetSubject()
	o.sid, o.who = cookie.GetSid(), personSubject(con.tenant, subject)
	facts["sid"] = o.sid
	chain, live, err := s.sessionLive(ctx, con.tenant, o.sid, con.client.GetId(), now.Add(maxSession))
	if err != nil {
		return nil, err
	}
	if live != liveYes || !chain.GetConsole() || !equal(chain.GetSubject(), subject) || chain.GetBrowserSession() == "" {
		return nil, s.refuseOwn(ctx, o, connect.CodeUnauthenticated, "cookie", reasonSessionEnded, nil)
	}
	alive, err := s.sessionAlive(ctx, con.tenant, chain.GetBrowserSession())
	if err != nil {
		return nil, err
	}
	if !alive {
		return nil, s.refuseOwn(ctx, o, connect.CodeUnauthenticated, "cookie", reasonSessionEnded, nil)
	}
	state, err := s.stateOf(ctx, con.tenant, subject)
	if err != nil {
		return nil, unavailable("store", err)
	}
	if state != stateLive {
		return nil, s.refuseOwn(ctx, o, connect.CodePermissionDenied, "rule", grantReason(state), nil)
	}
	o.chain, o.assure = chain, assuranceFrom(chain.GetAuthTime(), chain.Acr, chain.GetAmr(), chain.GetAmrPresent())
	if !hasMFA(o.assure) {
		return nil, s.refuseOwn(ctx, o, connect.CodePermissionDenied, "step_up", reasonStepUp, nil)
	}
	accounts, err := s.accountsOfChain(ctx, con.tenant, o.sid, chain)
	if err != nil {
		return nil, err
	}
	o.ask = question{
		tenant: con.tenant, subject: subject, accounts: accounts, state: state, client: con.client, assure: o.assure, now: now,
	}
	return o, nil
}

// accountsOfChain are the accounts of the sign-in of a chain.
func (s *Service) accountsOfChain(ctx context.Context, tenant, sid string, chain *sessionv2alpha1.SessionChain) ([]string, error) {
	var in sessionv2alpha1.SignInFacts
	switch err := s.keys.openChain(ctx, tenant, sid, chain.GetSealedFacts(), &in); {
	case errors.Is(err, errNotOurs):
		return nil, internal("chain", err)
	case err != nil:
		return nil, unavailable("key", err)
	}
	return in.GetAccounts(), nil
}

// OperatorToken gives the console an access token of the operator of a cookie, for the audience of the operator's calls. After the
// steps of ownSignIn, policy has to allow the operator the console's client, as at every refresh, and then the audience `sessions`
// with the console's client as the one that asks, as at a token exchange.
//
// The token ends with the shortest of five minutes, the installation's lifetimes and caps, and the end of the sign-in.
func (s *Service) OperatorToken(ctx context.Context, req *connect.Request[sessionv2alpha1.OperatorTokenRequest]) (*connect.Response[sessionv2alpha1.OperatorTokenResponse], error) {
	o, err := s.ownSignIn(ctx, req.Msg.GetCookie(), map[string]any{"token": map[string]any{"audience": sessionsAudience}})
	if err != nil {
		return nil, err
	}
	owner, err := s.opts.Config.Client(ctx, sessionsAudience)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, s.refuseOwn(ctx, o, connect.CodeFailedPrecondition, "audience", reasonResource, nil)
	case err != nil:
		return nil, unavailable("client", err)
	}
	v, err := s.decide(ctx, o.ask)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	held := v.grantNames
	if v.allow {
		if v, err = s.decideResource(ctx, o.ask, &declaredResource{client: owner}); err != nil {
			return nil, unavailable("policy", err)
		}
	}
	if !v.allow {
		return nil, s.deniedOwn(ctx, o, v)
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("token_lifetime", err)
	}
	client, now := o.con.client, o.ask.now
	exp, ok := expiry(now, min(life.AccessToken, operatorTokenLife), client.GetTtlCap().AsDuration(), o.chain.GetEndsAt().AsTime(), owner.GetTtlCap().AsDuration())
	if !ok {
		return nil, s.refuseOwn(ctx, o, connect.CodeUnauthenticated, "cookie", reasonExpired, v.ref())
	}
	jti, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	b, err := claims{
		issuer: o.con.boundary.GetIssuer(), audience: owner.GetId(), subject: o.ask.subject, sid: o.sid, issuedAt: now, expires: exp,
		assure: o.assure, groups: groupsOf(held, owner), jti: jti, clientID: client.GetId(),
	}.accessToken()
	if err != nil {
		return nil, internal("claims", err)
	}
	token, err := s.sign(ctx, "at+jwt", b)
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, audited{action: actionToken, tenant: o.con.tenant, subject: o.who, policy: v.ref(), sluis: o.facts}); err != nil {
		return nil, err
	}
	return noStoreResponse(&sessionv2alpha1.OperatorTokenResponse{AccessToken: token, ExpiresAt: timestamppb.New(exp)}), nil
}

// Operator says who the operator of a cookie is. After the steps of ownSignIn, policy has to allow the operator the console's
// client; the name is opened with that grant. It is a look at oneself, so it leaves no record of its own.
func (s *Service) Operator(ctx context.Context, req *connect.Request[sessionv2alpha1.OperatorRequest]) (*connect.Response[sessionv2alpha1.OperatorResponse], error) {
	o, err := s.ownSignIn(ctx, req.Msg.GetCookie(), map[string]any{})
	if err != nil {
		return nil, err
	}
	q := o.ask
	q.ops = []string{"open"}
	v, err := s.decide(ctx, q)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !v.allow {
		return nil, s.deniedOwn(ctx, o, v)
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("token_lifetime", err)
	}
	kept, _, err := s.nameOf(ctx, q.tenant, q.subject, v.grant)
	if err != nil {
		return nil, err
	}
	ends := o.chain.GetEndsAt().AsTime()
	// Nothing renews the chain, so it ends at the idle limit when that is the shorter one (sessionLive).
	if idle := o.chain.GetRefreshedAt().AsTime().Add(life.RefreshIdle); idle.Before(ends) {
		ends = idle
	}
	res := &sessionv2alpha1.OperatorResponse{
		Accounts: q.accounts, Name: kept.GetName(), Email: kept.GetEmail(), EndsAt: timestamppb.New(ends),
	}
	if o.assure.hasAuthTime {
		res.ProvedAt = timestamppb.New(o.assure.authTime)
		if !tooEarly(o.assure, q.now) {
			res.FreshUntil = timestamppb.New(o.assure.authTime.Add(consoleAuthMaxAge))
		}
	}
	return noStoreResponse(res), nil
}

// ConsoleSignOut ends the sign-in behind a cookie of the console: its chain, and nothing else of the browser. It asks for no factor
// and no fresh sign-in, and an operator who is held may call it. A cookie that is none of this console, and a sign-in that is gone, are
// signed out already.
//
// Only a grant of policy deletes a chain, and a policy that refuses everybody who is held gives none. The answer says so then.
func (s *Service) ConsoleSignOut(ctx context.Context, req *connect.Request[sessionv2alpha1.ConsoleSignOutRequest]) (*connect.Response[sessionv2alpha1.ConsoleSignOutResponse], error) {
	out := &sessionv2alpha1.ConsoleSignOutResponse{}
	con, err := s.theConsole(ctx)
	if err != nil {
		return nil, err
	}
	cookie, err := s.openConsoleCookie(ctx, con, req.Msg.GetCookie())
	switch {
	case errors.Is(err, errNotOurs):
		return noStoreResponse(out), nil
	case err != nil:
		return nil, unavailable("key", err)
	}
	sid, subject := cookie.GetSid(), cookie.GetSubject()
	it, err := s.chains.Get(ctx, con.tenant, sid)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return noStoreResponse(out), nil
	case err != nil:
		return nil, unavailable("store", err)
	}
	chain := it.Value
	if !chain.GetConsole() || !equal(chain.GetClientId(), con.client.GetId()) || !equal(chain.GetSubject(), subject) {
		return noStoreResponse(out), nil
	}
	accounts, err := s.accountsOfChain(ctx, con.tenant, sid, chain)
	if err != nil {
		return nil, err
	}
	state, err := s.stateOf(ctx, con.tenant, subject)
	if err != nil {
		return nil, unavailable("store", err)
	}
	now, who := s.now(), personSubject(con.tenant, subject)
	v, err := s.decide(ctx, question{
		tenant: con.tenant, subject: subject, accounts: accounts, state: state, client: con.client,
		assure: assuranceFrom(chain.GetAuthTime(), chain.Acr, chain.GetAmr(), chain.GetAmrPresent()), now: now, verbs: []string{"delete"},
	})
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !v.allow {
		reason := deniedReason(state, v)
		logRefusal(actionSignout, "rule", reason, con.client.GetId())
		_ = s.record(ctx, audited{action: actionSignout, tenant: con.tenant, subject: who, policy: v.ref(), reason: reason, sluis: map[string]any{"chains_ended": int64(0)}}) // best effort, as every refusal
		out.NotEnded = true
		return noStoreResponse(out), nil
	}
	tc := &tokenCtx{tenant: con.tenant, client: con.client, now: now, action: actionSignout}
	one, cancel := begun(ctx)
	defer cancel()
	ended, err := s.endedChain(one, tc, sid, v.grant, it.Version, reasonSignedOut, false, nil) // the console asked: it knows
	if err != nil {
		return nil, err
	}
	if ended {
		// As at every sign-out, the end is not held back by its record.
		s.emit(ctx, audited{action: actionSignout, tenant: con.tenant, subject: who, policy: v.ref(), sluis: map[string]any{"chains_ended": int64(1)}})
	}
	return noStoreResponse(out), nil
}

// tooEarly says whether the time of an authentication is one that no fresh sign-in has: an upstream's clock is a few seconds ahead
// at most, as where a fresh sign-in is asked for (freshSkew).
func tooEarly(a assurance, now time.Time) bool { return now.Sub(a.authTime) < -freshSkew }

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
	// A time in the future is no sign-in of the last 15 minutes: it would stretch them.
	now := s.now()
	if age := now.Sub(c.ask.assure.authTime); !c.ask.assure.hasAuthTime || age > consoleAuthMaxAge || tooEarly(c.ask.assure, now) {
		return s.refused(ctx, c, connect.CodePermissionDenied, "step_up", reasonMaxAge)
	}
	if !a.atConsole && c.action.Name != ActionPersonRelease {
		return s.refused(ctx, c, connect.CodeFailedPrecondition, "confirmation", reasonConfirmation)
	}
	return nil
}
