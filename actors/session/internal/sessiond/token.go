package sessiond

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/clientauth"
	"sluis.id/kits/go/store"
)

// maxCredential bounds a code or a refresh token a client presents.
const maxCredential = 512

// Token serves the token endpoint: the authorization_code grant (RFC 6749 section 4.1.3), the refresh_token grant (section
// 6) and the device_code grant (RFC 8628 section 3.4). Every other grant type is refused as unsupported; the token exchange
// is exchange's.
func (s *Service) Token(ctx context.Context, req *connect.Request[sessionv2alpha1.TokenRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	ctx = withOutside(ctx, req.Msg.GetOutside())
	switch req.Msg.GetGrantType() {
	case "authorization_code":
		return s.codeGrant(ctx, req.Msg)
	case "refresh_token":
		return s.refreshGrant(ctx, req.Msg)
	case deviceGrantType:
		return s.deviceGrant(ctx, req.Msg)
	}
	return tokenError(errUnsupportedGrant()), nil
}

// tokenCtx is what every grant needs once the client is known.
type tokenCtx struct {
	boundary *configv2alpha1.Boundary
	client   *configv2alpha1.InstallationClient
	tenant   string
	now      time.Time
	life     Lifetimes
	action   audit.Action
	// method is how the request authenticated the client, "" when it presented no credentials; authenticated says the
	// secret was right (only a confidential client's can be). Both are for the audit record.
	method        string
	authenticated bool
}

// refuse answers with an OAuth error and records the step as failed. The reason is a closed word of the audit.
func (s *Service) refuse(ctx context.Context, tc *tokenCtx, subj *audit.Subject, pol *verdict, reason string, e *oauthError) *connect.Response[typev2alpha1.HttpReply] {
	// The client is named in the log when the installation declares it: tokenContext sets tc.client only for one it found.
	declared := ""
	if tc.client != nil {
		declared = tc.client.GetId()
	}
	logRefusal(tc.action, e.code, reason, declared)
	a := audited{action: tc.action, tenant: tc.tenant, subject: subj, reason: reason, sluis: tc.facts(nil)}
	if pol != nil {
		a.policy = pol.ref()
	}
	_ = s.record(ctx, a) // a failed step is recorded best effort; the refusal is the answer either way
	return tokenError(e)
}

// tokenContext authenticates the client of the token endpoint, for every grant, for the revocation and for the device
// authorization request (RFC 6749 section 2.3). Three kinds of client reach it:
//
//   - A public client is known by its id alone (RFC 6749 sections 2.1 and 3.2.1), and one that sends a secret is refused: a
//     secret it was never given proves nothing, and accepting one would make it look like a confidential client
//     (REQ-CLIENT-001).
//   - A confidential client presents its secret by client_secret_basic or client_secret_post (REQ-CLIENT-042); a request
//     with no secret, or the wrong one, is refused.
//   - An exchange client is exchange's, and never signs a person in here.
//
// Every refusal is the same invalid_client (REQ-CLIENT-042), whichever of these it was; the closed reason in the log and
// the audit record says which. A request that presents credentials takes one path whoever the client is: the secret is
// asked for and compared, and the declaration is read, for an unknown client, a public client, a confidential client with
// no secret provisioned and one with the wrong secret alike, so that the answer and the work do not tell them apart
// (REQ-CLIENT-043; the kit counts it: kits/go/clientauth).
func (s *Service) tokenContext(ctx context.Context, r *sessionv2alpha1.TokenRequest, action audit.Action) (*tokenCtx, *connect.Response[typev2alpha1.HttpReply], error) {
	return s.tokenContextFor(ctx, r, action, false)
}

// tokenContextFor is tokenContext for the two grants that an agent client may use as well, the authorization_code grant and
// the refresh_token grant (0100): agents says that this is one of them. Each of the two then holds the class of the client
// to that of the code or the chain.
func (s *Service) tokenContextFor(ctx context.Context, r *sessionv2alpha1.TokenRequest, action audit.Action, agents bool) (*tokenCtx, *connect.Response[typev2alpha1.HttpReply], error) {
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, nil, unavailable("boundary", err)
	}
	tc := &tokenCtx{boundary: b, tenant: b.GetDefaultTenant(), now: s.now(), action: action}
	creds, present, perr := clientauth.Parse(r.GetAuthorization(), r.GetClientId(), r.GetClientSecret(),
		r.GetClientAssertionType(), r.GetClientAssertion())
	switch {
	case errors.Is(perr, clientauth.ErrBothMethods):
		// RFC 6749 section 2.3: more than one method in a request is an invalid request. It depends on the shape of the
		// request alone, not on the client.
		return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, "unregistered"), nil, reasonClientMethods, errInvalidRequest()), nil
	case perr != nil:
		return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, "unregistered"), nil, reasonClientAuth, errInvalidClient()), nil
	}
	clientID := r.GetClientId()
	authenticated, asserted := false, false
	var cl *configv2alpha1.InstallationClient
	// err of the declaration, when an assertion made it be read first.
	var clErr error
	read := false
	why := clientauth.Why("")
	if present {
		clientID, tc.method = creds.ClientID, string(creds.Method)
		if asserted = creds.Method == clientauth.PrivateKeyJWT; asserted {
			// The keys are the declaration's, so it is read before the assertion is checked: once, for every client, with
			// keys or without and declared or not.
			cl, clErr = s.opts.Config.Client(ctx, clientID)
			read = true
			if clErr != nil && !errors.Is(clErr, store.ErrNotFound) {
				return nil, nil, unavailable("client", clErr)
			}
			var keys []*configv2alpha1.ClientKey
			if cl.GetKind() == kindConfidential {
				keys = cl.GetKeys()
			}
			if why, err = s.assertions.Authenticate(ctx, creds, b.GetIssuer(), keys); err != nil {
				return nil, nil, unavailable("store", err)
			}
			authenticated = why == ""
			if why != "" {
				slog.Info("client assertion refused", "action", action.Name, "why", string(why))
			}
		} else if authenticated, err = s.auth.Authenticate(ctx, creds); err != nil {
			return nil, nil, unavailable("store", err)
		}
	}
	if !read {
		cl, clErr = s.opts.Config.Client(ctx, clientID)
	}
	switch err = clErr; {
	case errors.Is(err, store.ErrNotFound):
		return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, "unregistered"), nil, reasonClient, errInvalidClient()), nil
	case err != nil:
		return nil, nil, unavailable("client", err)
	}
	tc.client = cl
	switch cl.GetKind() {
	case kindPublic:
		if present {
			reason := reasonClientSecret
			if asserted {
				reason = reasonAssertion
			}
			return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, cl.GetId()), nil, reason, errInvalidClient()), nil
		}
	case kindConfidential:
		// A client that declares keys authenticates with an assertion only, and one that declares none with its secret
		// only: there is no falling back from one to the other.
		if !present || !authenticated || asserted != (len(cl.GetKeys()) > 0) {
			reason := reasonClientAuth
			switch {
			case why == clientauth.WhyReplay:
				reason = reasonAssertionReplay
			case asserted:
				reason = reasonAssertion
			}
			return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, cl.GetId()), nil, reason, errInvalidClient()), nil
		}
		tc.authenticated = true
	default:
		return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, cl.GetId()), nil, reasonClient, errInvalidClient()), nil
	}
	// The console's client gets no token of its own: its codes are redeemed by ConsoleSignIn alone (console.go), and whoever
	// else has one is not the console.
	if isConsole(b, cl) {
		return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, cl.GetId()), nil, reasonClient, errUnauthorizedClient()), nil
	}
	// An agent client redeems the code of a consent and refreshes the session that this began, and gets nothing from any other
	// grant. Nothing that began while it was a person's client goes on (ADR 0018, "The classes"): a device code it holds is
	// not looked at, and a refresh token of a person's chain is not one of an agent's (refresh_class.go).
	// Revocation is the one other step it keeps, because it only ends a chain. A grant that is added here later is refused
	// without a word of its own.
	if action.Name != ActionRevoke && !humanSessions(cl) && (!agents || !isAgent(cl)) {
		return nil, s.refuse(ctx, tc, clientSubject(tc.tenant, cl.GetId()), nil, reasonSessionClass, errUnauthorizedClient()), nil
	}
	if tc.tenant, err = tenantOf(b, cl); err != nil {
		return nil, nil, internal("tenant", err)
	}
	if tc.life, err = s.opts.Config.Lifetimes(ctx); err != nil {
		return nil, nil, unavailable("token_lifetime", err)
	}
	return tc, nil, nil
}

// The kinds of an InstallationClient (ADR 0021). An exchange client is exchange's: session serves no request of one.
const (
	kindPublic       = "public"
	kindConfidential = "confidential"
	kindExchange     = "exchange" // a resource client: a sign-in only names it as a resource
)

// facts are the members of the audit record of a step of this client: the given ones, and how the client authenticated
// when it presented credentials. The record names the method and the outcome and never a secret, a header or a body.
func (tc *tokenCtx) facts(m map[string]any) map[string]any {
	if tc.method == "" {
		return m
	}
	out := make(map[string]any, len(m)+1)
	maps.Copy(out, m)
	out["client"] = map[string]any{"method": tc.method, "authenticated": tc.authenticated}
	return out
}

// codeGrant redeems an authorization code: the PKCE verifier and the client are checked, and the tokens are issued from the
// sign-in that the code holds (issue).
func (s *Service) codeGrant(ctx context.Context, r *sessionv2alpha1.TokenRequest) (*connect.Response[typev2alpha1.HttpReply], error) {
	tc, done, err := s.tokenContextFor(ctx, r, actionToken, true)
	if done != nil || err != nil {
		return done, err
	}
	return s.redeemCode(ctx, tc, r, nil)
}

// redeemCode is codeGrant for a client that is known. began is as in redemption.
func (s *Service) redeemCode(ctx context.Context, tc *tokenCtx, r *sessionv2alpha1.TokenRequest, began chainBegan) (*connect.Response[typev2alpha1.HttpReply], error) {
	clientSubj := clientSubject(tc.tenant, tc.client.GetId())
	code, uri, verifier := r.GetCode(), r.GetRedirectUri(), r.GetCodeVerifier()
	if !vschar(code, maxCredential, false) || uri == "" || len(uri) > maxRedirectURI || (verifier != "" && !validVerifier(verifier)) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonRequest, errInvalidRequest()), nil
	}

	// The code of a consent is stored under a hash of its own domain, so that neither kind of client finds the other's code.
	agent := isAgent(tc.client)
	id := secretID(code)
	if agent {
		id = agentCodeID(code)
	}
	it, err := s.codes.Get(ctx, tc.tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
	case err != nil:
		return nil, unavailable("store", err)
	}
	ac := it.Value
	if ac.GetSpent() {
		return s.replayed(ctx, tc, id, ac)
	}
	// The code belongs to one client and one redirect_uri, and its PKCE verifier proves the redeemer is the one that
	// asked (RFC 6749 section 4.1.3; RFC 7636 section 4.6). Each check is the same answer.
	if !equal(ac.GetClientId(), tc.client.GetId()) || !equal(ac.GetRedirectUri(), uri) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
	}
	// A code of a consent lives for a minute, although its item is kept longer. An agent redeems only such a code, which is
	// always held by PKCE, and a person's client only one that is not.
	if x := ac.GetExpiresAt(); x != nil && !tc.now.Before(x.AsTime()) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
	}
	if agent != (ac.GetConsent() != nil) || (agent && (ac.GetExpiresAt() == nil || ac.GetCodeChallenge() == "")) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonCode, errInvalidGrant()), nil
	}
	pkce, why, bad := heldBy(tc.client, ac, verifier)
	if bad != nil {
		return s.refuse(ctx, tc, clientSubj, nil, why, bad), nil
	}
	// The resource of the token request is left out or is the one the sign-in asked for (RFC 8707 section 2.2). Another
	// one spends nothing: the code is still good for the request that fits it.
	if !sameResource(r.GetResource(), ac.GetResource()) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonResource, errInvalidTarget()), nil
	}
	if agent {
		return s.issueAgent(ctx, tc, id, it.Version, ac, pkce)
	}
	return s.issue(ctx, tc, redemption{
		address: &typev2alpha1.Address{Kind: authCodeKind, Tenant: tc.tenant, Id: id}, version: it.Version,
		item: ac, acr: ac.Acr, nonce: ac.GetNonce(), browserSession: ac.GetBrowserSession(),
		spend:    func(sid string) { ac.Spent, ac.SessionId = true, sid },
		replayed: func() (*connect.Response[typev2alpha1.HttpReply], error) { return s.replayed(ctx, tc, id, nil) },
		record:   map[string]any{"grant_type": "authorization_code", "pkce": pkce},
		began:    began,
	})
}

// admitted is what a stored item holds of the sign-in it was made for: an AuthCode, and a DeviceCode that a person approved.
type admitted interface {
	proto.Message
	GetSubject() string
	GetScope() string
	GetAuthenticatedAt() *timestamppb.Timestamp
	GetAuthTime() *timestamppb.Timestamp
	GetAmr() []string
	GetAmrPresent() bool
	GetSealedFacts() []byte
	GetResource() string
}

// redemption is a sign-in that tokens can be issued from once: the item that holds it, as it was read, and what differs
// between the grants. The caller has checked that the request may redeem it.
type redemption struct {
	address *typev2alpha1.Address // the item; its facts are sealed to the kind and the id
	version uint64
	ttl     time.Duration // the lifetime the item is written back with; 0 is the default of its kind
	item    admitted
	acr     *string // the item's own, because a getter cannot say that there is none
	nonce   string  // the nonce of the ID token
	// browserSession is the id of the BrowserSession the sign-in was made under; a device has none, and its chain names none.
	browserSession string
	// over says that the item's own time has ended, for an item that the store keeps longer than it can be redeemed; it is
	// asked again after the tokens are signed. A device code has one.
	over func(now time.Time) bool
	// spend marks the item as redeemed by the session chain sid; replayed answers a request that lost the race for it.
	spend    func(sid string)
	replayed func() (*connect.Response[typev2alpha1.HttpReply], error)
	record   map[string]any // the members of the audit record, apart from the sid
	began    chainBegan     // set for a sign-in that is answered with something else than tokens
}

// chainBegan makes the answer in place of the tokens once the chain sid of subject has begun: the console's cookie
// (console.go). The chain's refresh token is then thrown away, so nobody can renew the chain.
type chainBegan func(ctx context.Context, sid, subject string, ends time.Time) (*connect.Response[typev2alpha1.HttpReply], error)

// issue answers a grant with tokens: policy decides again with the person's own subject, signer signs the ID token and the
// access token, the item is spent once and a session chain begins. The tokens are signed first, so that a caller that gives
// up while it waits has spent nothing (REQ-SESS-081); they leave only after the write. The authorization_code grant and the
// device_code grant both end here, so a device gets the lifetimes, scopes, claims and session chain of a sign-in in a
// browser (REQ-AUTHN-119).
func (s *Service) issue(ctx context.Context, tc *tokenCtx, a redemption) (*connect.Response[typev2alpha1.HttpReply], error) {
	subject := a.item.GetSubject()
	person := personSubject(tc.tenant, subject)
	var facts sessionv2alpha1.SignInFacts
	if err := s.keys.openFlow(ctx, a.address.GetKind(), a.address.GetId(), a.item.GetSealedFacts(), &facts); err != nil {
		if errors.Is(err, errNotOurs) {
			return s.refuse(ctx, tc, person, nil, reasonCode, errInvalidGrant()), nil
		}
		return nil, unavailable("key", err)
	}
	assure := assuranceFrom(a.item.GetAuthTime(), a.acr, a.item.GetAmr(), a.item.GetAmrPresent())
	state, err := s.stateOf(ctx, tc.tenant, subject)
	if err != nil {
		return nil, unavailable("store", err)
	}
	q := question{
		tenant: tc.tenant, subject: subject, accounts: facts.GetAccounts(), state: state,
		client: tc.client, assure: assure, now: tc.now, verbs: []string{"update", "create", "delete"}, ops: []string{"seal"},
	}
	v, err := s.decide(ctx, q)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !v.allow {
		return s.refuse(ctx, tc, person, &v, deniedReason(state, v), deniedError(v)), nil
	}
	res, ref, done, err := s.gateResource(ctx, tc, q, person, a.item.GetResource(), v)
	if done != nil || err != nil {
		return done, err
	}

	// A sign-in in a browser that has signed out since gives no tokens.
	if a.browserSession != "" {
		alive, err := s.sessionAlive(ctx, tc.tenant, a.browserSession)
		if err != nil {
			return nil, err
		}
		if !alive {
			return s.refuse(ctx, tc, person, &v, reasonSignedOut, errInvalidGrant()), nil
		}
	}

	ends := a.item.GetAuthenticatedAt().AsTime().Add(tc.life.SessionAbsolute)
	if !tc.now.Before(ends) {
		return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
	}
	// Before anything is spent: a refusal here leaves the code good for the same request a moment later.
	if a.began == nil && !s.admitSigning(fromOutside(ctx), tc.client, a.item.GetScope()) {
		return s.refuse(ctx, tc, person, &v, reasonSigningRate, errSigningRate()), nil
	}
	sid, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	// The salt of the chain's refresh tokens is sealed with the facts, under the tenant's chain key, in the same
	// envelope (ADR 0018 "Session chains"): the copy of the facts that the code held has none. The first token is the
	// chain's generation 0.
	salt, err := randomBytes(refreshSaltLen)
	if err != nil {
		return nil, internal("random", err)
	}
	secret, err := s.keys.refreshSecret(ctx, tc.tenant, sid, 0, salt)
	if err != nil {
		return nil, unavailable("key", err)
	}
	facts.RefreshSalt = salt
	// One copy of the facts, under the chain key of the tenant: session opens it at a refresh, exchange for a token
	// exchange, and the tenant's exit deletes the key (REQ-KEYS-082).
	chainFacts, err := s.keys.sealChain(ctx, tc.tenant, sid, &facts, v.grant)
	if err != nil {
		return nil, unavailable("key", err)
	}

	var out tokenResponse
	if a.began == nil {
		out, err = s.mint(ctx, tc, mintInput{
			person: subject, sid: sid, scope: a.item.GetScope(), nonce: a.nonce, assure: assure,
			groups: groupsOf(v.grantNames, tc.client), chainEnd: ends, refresh: sid + "." + secret, resource: res, held: v.grantNames,
		})
		switch {
		case errors.Is(err, errSessionOver):
			return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
		case err != nil:
			return nil, err
		}
	}
	// The signing takes time, and nothing is written yet: the clock is read again. (A code that the store has dropped
	// meanwhile is found by the write.)
	now := s.now()
	if a.over != nil && a.over(now) {
		return s.refuse(ctx, tc, person, &v, reasonExpired, errExpiredToken()), nil
	}
	if !now.Before(ends) {
		return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
	}
	if a.ttl > 0 {
		// The item is written back with what is left of its life, not with what was left before the signing.
		a.ttl = max(a.ttl-now.Sub(tc.now), time.Second)
	}

	// Spend the code and begin the chain in one write: the conditional update of the code makes it single use (of two
	// redemptions, one wins), and the chain is created with it, so a loser that finds the code spent also finds the
	// chain to end (RFC 6749 section 4.1.2: a replayed code revokes what it issued). Apart, a replay could land between
	// the two writes and find no chain.
	a.spend(sid)
	chain := &sessionv2alpha1.SessionChain{
		Subject: subject, ClientId: tc.client.GetId(), Class: chainClassHuman, Scope: a.item.GetScope(),
		RefreshHash: secretHash(secret), StartedAt: a.item.GetAuthenticatedAt(), EndsAt: timestamppb.New(ends),
		RefreshedAt: timestamppb.New(now), AuthTime: a.item.GetAuthTime(), Acr: a.acr, Amr: a.item.GetAmr(),
		AmrPresent: a.item.GetAmrPresent(), SealedFacts: chainFacts, BrowserSession: a.browserSession,
		Resource: res.uri(), ResourceClient: res.clientID(), Console: a.began != nil,
	}
	if err := s.spendAndBegin(ctx, a, &typev2alpha1.Address{Kind: chainKind, Tenant: tc.tenant, Id: sid}, chain, ends.Sub(now), v.grant); err != nil {
		if errors.Is(err, store.ErrVersion) || errors.Is(err, store.ErrNotFound) {
			return a.replayed()
		}
		return nil, unavailable("store", err)
	}
	if a.browserSession != "" {
		switch over, err := s.endedMeanwhile(ctx, tc, a.browserSession, sid, v.grant); {
		case err != nil:
			return nil, err
		case over:
			return s.refuse(ctx, tc, person, &v, reasonSignedOut, errInvalidGrant()), nil
		}
	}
	answer := func() (*connect.Response[typev2alpha1.HttpReply], error) { return a.began(ctx, sid, subject, ends) }
	if a.began == nil {
		res.nameIn(a.record)
		answer = func() (*connect.Response[typev2alpha1.HttpReply], error) {
			out.ExpiresIn = max(0, tc.now.Unix()+out.ExpiresIn-s.now().Unix())
			return tokenOK(out)
		}
	}
	a.record["sid"] = sid
	if aerr := s.record(ctx, audited{
		action: tc.action, tenant: tc.tenant, subject: person, policy: ref, sluis: tc.facts(a.record),
	}); aerr != nil {
		return nil, aerr
	}
	return answer()
}

// heldBy checks how the code is held to the client that redeems it (RFC 7636 section 4.6; RFC 9700 sections 2.1.1 and 4.8.2)
// and returns the way, for the audit record, or the refusal.
//
//   - A code issued with a challenge needs the verifier that matches it: a missing verifier is an invalid request, a wrong one
//     an invalid grant. The setting of the client does not matter.
//   - A code issued without a challenge is refused when a verifier comes with it, whatever the client says: that is the PKCE
//     downgrade (an attacker strips the challenge from a client's request on the attacker's own device, and the client then
//     redeems the unbound code with the verifier it kept).
//   - A code issued without a challenge and without a verifier is redeemed only by a confidential client that is set to the
//     nonce now (the setting may have been taken away since the code was issued: fail closed), and only if the code holds the
//     nonce that its ID token will carry.
func heldBy(client *configv2alpha1.InstallationClient, ac *sessionv2alpha1.AuthCode, verifier string) (mode, reason string, e *oauthError) {
	switch stored := ac.GetCodeChallenge(); {
	case stored != "":
		if verifier == "" {
			return "", reasonRequest, errInvalidRequest()
		}
		if !equal(stored, s256(verifier)) {
			return "", reasonPKCE, errInvalidGrant()
		}
		return pkceS256, "", nil
	case verifier != "":
		return "", reasonPKCE, errInvalidGrant()
	case takesNonce(client) && ac.GetNonce() != "":
		return pkceNonce, "", nil
	}
	return "", reasonPKCE, errInvalidGrant()
}

// replayed handles a code that was already redeemed. It is refused, and the chain the first redemption made is ended
// (RFC 6749 section 4.1.2: "If an authorization code is used more than once, the authorization server MUST deny the
// request and SHOULD revoke (when possible) all tokens previously issued based on that authorization code"). ac is the
// item when the caller has just read it; nil makes this read it again, after losing a race.
func (s *Service) replayed(ctx context.Context, tc *tokenCtx, id string, ac *sessionv2alpha1.AuthCode) (*connect.Response[typev2alpha1.HttpReply], error) {
	if ac == nil {
		it, err := s.codes.Get(ctx, tc.tenant, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return s.refuse(ctx, tc, clientSubject(tc.tenant, tc.client.GetId()), nil, reasonCode, errInvalidGrant()), nil
		case err != nil:
			return nil, unavailable("store", err)
		}
		ac = it.Value
	}
	// Only the client the code was issued to ends the chain by replaying it. Another client that presents a spent code, with a
	// secret of its own or none, is refused as for any code that is not its own, and ends nothing: a replay is the owner's
	// evidence that the code has leaked, and it is not a way for one client to end another's sessions.
	if !equal(ac.GetClientId(), tc.client.GetId()) {
		return s.refuse(ctx, tc, clientSubject(tc.tenant, tc.client.GetId()), nil, reasonCode, errInvalidGrant()), nil
	}
	return s.reused(ctx, tc, ac.GetSubject(), ac.GetSessionId())
}

// reused refuses a code that its own client presents again after it was redeemed, and ends the chain sid that the redemption
// made.
func (s *Service) reused(ctx context.Context, tc *tokenCtx, subject, sid string) (*connect.Response[typev2alpha1.HttpReply], error) {
	if sid != "" {
		if err := s.endChain(ctx, tc, sid, reasonReuse); err != nil {
			return nil, err
		}
	}
	return s.refuse(ctx, tc, personSubject(tc.tenant, subject), nil, reasonReuse, errInvalidGrant()), nil
}

// gateResource is the gate of the resource of a grant, asked after policy allowed the person the client that asks (v, the
// answer to q). uri is the recorded resource, "" for none. It gives the declaration as it is now, and the decision that
// the record of the token names: the resource's where there is one, which is for the audience of the token. A resource
// that is not declared any more is invalid_target; a refusal of policy is the same answer as for the client, and only the
// log and the record say that it was about the resource.
func (s *Service) gateResource(ctx context.Context, tc *tokenCtx, q question, person *audit.Subject, uri string, v verdict) (*declaredResource, *audit.PolicyRef, *connect.Response[typev2alpha1.HttpReply], error) {
	if uri == "" {
		return nil, v.ref(), nil, nil
	}
	res, err := s.resourceOf(ctx, uri)
	switch {
	case errors.Is(err, errResourceUndeclared):
		return nil, nil, s.refuse(ctx, tc, person, &v, reasonResource, errInvalidTarget()), nil
	case err != nil:
		return nil, nil, nil, err
	}
	rv, err := s.decideResource(ctx, q, res)
	if err != nil {
		return nil, nil, nil, unavailable("policy", err)
	}
	if !rv.allow {
		reason := deniedReason(q.state, rv)
		if reason == reasonDenied {
			reason = reasonResourceDenied
		}
		return nil, nil, s.refuse(ctx, tc, person, &rv, reason, deniedError(rv)), nil
	}
	return res, rv.ref(), nil, nil
}

// stateOf is the person's state for policy (0019 "States"): held when an operator's PersonHold exists, live otherwise.
func (s *Service) stateOf(ctx context.Context, tenant, subject string) (string, error) {
	held, err := s.sealed.held(ctx, tenant, subject)
	if err != nil {
		return "", err
	}
	if held {
		return stateHeld, nil
	}
	return stateLive, nil
}

// deniedError is the answer to a denial: a step-up when a policy that denied asked for one (RFC 9470), and the
// refusal that looks like every other bad grant otherwise.
func deniedError(v verdict) *oauthError {
	if len(v.stepUp) > 0 {
		return errStepUp(v.stepUp)
	}
	return errInvalidGrant()
}

func deniedReason(state string, v verdict) string {
	switch {
	case state == stateHeld:
		return reasonHeld
	case len(v.stepUp) > 0:
		return reasonStepUp
	}
	return reasonDenied
}

// validVerifier is a PKCE code verifier: 43 to 128 characters of the unreserved set (RFC 7636 section 4.1).
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	return strings.IndexFunc(v, func(r rune) bool { return !unreserved(r) }) < 0
}

func unreserved(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' || r == '~'
}

// The class of a chain. A human chain begins with a sign-in.
const chainClassHuman = "human"

// chainClassAgent is the class of the chain of a program that the person allowed to act for them: it begins when the code
// of a consent is redeemed (agent_token.go).
const chainClassAgent = "agent"

// chainKind is the address segment of the kind SessionChain.
const chainKind = "session-chain"

// assuranceFrom rebuilds the assurance a sign-in recorded in an AuthCode or a SessionChain.
func assuranceFrom(authTime *timestamppb.Timestamp, acr *string, amr []string, present bool) assurance {
	a := assurance{acr: acr, amr: amr, amrPresent: present}
	if authTime != nil {
		a.authTime, a.hasAuthTime = authTime.AsTime(), true
	}
	return a
}

// errSessionOver says the session ended before a token could be made.
var errSessionOver = errors.New("sessiond: the session is over")

// mintInput is what a token pair is made of.
type mintInput struct {
	person, sid, scope, nonce string
	assure                    assurance
	groups                    []string
	chainEnd                  time.Time
	refresh                   string
	// resource is the resource of the sign-in, nil for none, and held the full set of grant names the person holds, which
	// the access token of a resource narrows to the resource client.
	resource *declaredResource
	held     []string
}

// mint makes the ID token and the access token, signed by signer through key@, and the response around them. sub is
// the person's own subject (0019 "Assigning a subject"), the same at every tenant (0020 "The sub of a token"). exp is
// the earliest of the issuer's lifetime, the client's ttl_cap and the end of the chain (0020 "Lifetimes").
//
// With a resource, the access token is for the resource client (RFC 8707; ADR 0021 "Resources"): aud is its id, client_id
// stays the client that asked, groups are narrowed to it as an exchange narrows them, and its ttl_cap and the resource's
// shorten the token as well (REQ-TOKEN-051). The ID token is the client's, unchanged, and no token holds the URI.
func (s *Service) mint(ctx context.Context, tc *tokenCtx, in mintInput) (tokenResponse, error) {
	ttlCap := tc.client.GetTtlCap().AsDuration()
	idExp, idOK := expiry(tc.now, tc.life.IDToken, ttlCap, in.chainEnd)
	atExp, atOK := expiry(tc.now, tc.life.AccessToken, ttlCap, in.chainEnd)
	if r := in.resource; r != nil {
		atExp, atOK = expiry(tc.now, tc.life.AccessToken, ttlCap, in.chainEnd, r.client.GetTtlCap().AsDuration(), r.resource.GetTtlCap().AsDuration())
	}
	if !idOK || !atOK {
		return tokenResponse{}, errSessionOver
	}
	jti, err := randomID()
	if err != nil {
		return tokenResponse{}, internal("random", err)
	}
	c := claims{
		issuer: tc.boundary.GetIssuer(), audience: tc.client.GetId(), subject: in.person, sid: in.sid,
		issuedAt: tc.now, assure: in.assure, groups: in.groups,
	}
	out := tokenResponse{TokenType: "Bearer", ExpiresIn: atExp.Unix() - tc.now.Unix(), RefreshToken: in.refresh, Scope: in.scope}
	if hasScope(in.scope, "openid") {
		c.expires, c.nonce = idExp, in.nonce
		b, err := c.idToken()
		if err != nil {
			return tokenResponse{}, internal("claims", err)
		}
		if out.IDToken, err = s.sign(ctx, "JWT", b); err != nil {
			return tokenResponse{}, err
		}
	}
	c.expires, c.nonce, c.jti, c.clientID = atExp, "", jti, tc.client.GetId()
	if r := in.resource; r != nil {
		c.audience, c.groups = r.client.GetId(), groupsOf(in.held, r.client)
	}
	b, err := c.accessToken()
	if err != nil {
		return tokenResponse{}, internal("claims", err)
	}
	if out.AccessToken, err = s.sign(ctx, "at+jwt", b); err != nil {
		return tokenResponse{}, err
	}
	return out, nil
}

// sign has signer sign the claims as a token of the type (0020: the header's typ is JWT for an ID token and at+jwt
// for an access token, RFC 9068 section 2.1). signer checks the claims against the fixed set again.
func (s *Service) sign(ctx context.Context, typ string, claimsJSON []byte) (string, error) {
	res, err := s.opts.Signer.SignToken(ctx, connect.NewRequest(&signerv2alpha1.SignTokenRequest{Typ: typ, ClaimsJson: claimsJSON}))
	if err != nil {
		return "", unavailable("signer", err)
	}
	if res.Msg.GetToken() == "" {
		return "", internal("signer", errors.New("empty token"))
	}
	return res.Msg.GetToken(), nil
}

func hasScope(scope, want string) bool {
	for _, sc := range strings.Fields(scope) {
		if sc == want {
			return true
		}
	}
	return false
}
