package sessiond

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	lifetimekit "sluis.id/kits/go/lifetime"
	"sluis.id/kits/go/store"
)

// The tokens of an agent session (0100 "The consent", 0097).
//
// Allow on the consent page creates an AuthCode that holds the consent (consent.go). The agent redeems it once at the token
// endpoint, and everything that the person's yes rested on is read again. The redemption is one write: the code is spent,
// the SessionChain of the class `agent` is created, and the AgentSessionGate of the person and the client moves on from the
// version it had before the live chains were counted, so that two redemptions at once cannot both pass the cap.
//
// The agent then refreshes the session as a person's client does (refresh.go, refresh_class.go). A redemption and a refresh
// ask whether the consent holds with the same two functions, consentStands and standingScopes, and both make the token with
// mintAgent.

const (
	// agentCodeLife is how long after the person's Allow the code of a consent is redeemed, and agentCodeKept how long its item
	// is kept: longer than the page that made the code can be answered, so that a second Allow finds it.
	agentCodeLife = time.Minute
	agentCodeKept = formLife + agentCodeLife
	// agentCodeDomain keeps the id of an agent's code apart from that of a person's: a build that redeems every code as a
	// person's finds none.
	agentCodeDomain = "sluis-agent-code:"
	// gateKind is the address segment of the kind AgentSessionGate.
	gateKind = "agent-session-gate"
	// gateTries is how often a redemption counts again when another one of the person and the client got there first.
	gateTries = 3
)

// agentCodeID is the id of the AuthCode of a consent.
func agentCodeID(code string) string { return secretID(agentCodeDomain + code) }

// errGateContention says that the gate moved under every try.
var errGateContention = errors.New("sessiond: the agent sessions of the person kept changing")

// issueAgent answers the redemption of the code of a consent. The caller has checked the client, its class, the
// redirect_uri, the age of the code, PKCE and the resource parameter.
//
// A refusal before policy allows the person the client leaves the code: there is no grant to write with, and it is over in a
// minute. Every refusal after that spends it, so that a consent that was found not to hold is not tried again.
//
// The code counts only while the browser session in which the person allowed the agent lives: the end of it, here, from
// another browser or by an operator, is the end of the code. It is asked before anything is written, and again after the
// chain is (endedMeanwhile).
func (s *Service) issueAgent(ctx context.Context, tc *tokenCtx, id string, version uint64, ac *sessionv2alpha1.AuthCode, pkce string) (*connect.Response[typev2alpha1.HttpReply], error) {
	subject := ac.GetSubject()
	person := personSubject(tc.tenant, subject)
	var facts sessionv2alpha1.SignInFacts
	if err := s.keys.openFlow(ctx, authCodeKind, id, ac.GetSealedFacts(), &facts); err != nil {
		if errors.Is(err, errNotOurs) {
			return s.refuse(ctx, tc, person, nil, reasonCode, errInvalidGrant()), nil
		}
		return nil, unavailable("key", err)
	}
	assure := assuranceFrom(ac.GetAuthTime(), ac.Acr, ac.GetAmr(), ac.GetAmrPresent())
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
		return s.refuse(ctx, tc, person, &v, deniedReason(state, v), errInvalidGrant()), nil
	}

	refused := func(reason string, pol *verdict, e *oauthError) (*connect.Response[typev2alpha1.HttpReply], error) {
		ac.Spent, ac.SessionId = true, ""
		_, err := s.codes.Update(ctx, tc.tenant, id, ac, version, store.WithGrant(v.grant), store.WithTTL(agentCodeKept))
		switch {
		case errors.Is(err, store.ErrVersion) || errors.Is(err, store.ErrNotFound):
			return s.replayed(ctx, tc, id, nil)
		case err != nil:
			return nil, unavailable("store", err)
		}
		return s.refuse(ctx, tc, person, pol, reason, e), nil
	}

	// A code that names no browser session is of a build before this rule: nobody can say whether its sign-in lives.
	if ac.GetBrowserSession() == "" {
		return refused(reasonCode, &v, errInvalidGrant())
	}
	switch alive, err := s.sessionAlive(ctx, tc.tenant, ac.GetBrowserSession()); {
	case err != nil:
		return nil, err
	case !alive:
		return refused(reasonSignedOut, &v, errInvalidGrant())
	}
	res, rv, fallen, err := s.consentStands(ctx, q, v, ac.GetResource(), ac.GetResourceClient())
	switch {
	case err != nil:
		return nil, err
	case fallen != nil:
		return refused(fallen.reason, fallen.policy, fallen.answer)
	}
	// Each scope that was allowed must stand: one that does not refuses the redemption.
	names := strings.Fields(ac.GetScope())
	consent := ac.GetConsent()
	standing, err := s.standingScopes(ctx, q, res, names, consent)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 || len(standing) != len(names) {
		return refused(reasonScope, &v, errInvalidGrant())
	}
	if consent.GetConsentedAt() == nil {
		return refused(reasonCode, &v, errInvalidGrant())
	}
	// The session counts from the consent, not from the sign-in that came before it.
	ends := consent.GetConsentedAt().AsTime().Add(tc.life.AgentSession)
	if !tc.now.Before(ends) {
		return refused(reasonExpired, &v, errInvalidGrant())
	}

	sid, err := randomID()
	if err != nil {
		return nil, internal("random", err)
	}
	salt, err := randomBytes(refreshSaltLen)
	if err != nil {
		return nil, internal("random", err)
	}
	secret, err := s.keys.refreshSecret(ctx, tc.tenant, sid, 0, salt)
	if err != nil {
		return nil, unavailable("key", err)
	}
	facts.RefreshSalt = salt
	chainFacts, err := s.keys.sealChain(ctx, tc.tenant, sid, &facts, v.grant)
	if err != nil {
		return nil, unavailable("key", err)
	}
	// No browser_session: signing out does not end an agent (0100).
	chain := &sessionv2alpha1.SessionChain{
		Subject: subject, ClientId: tc.client.GetId(), Class: chainClassAgent, Scope: ac.GetScope(),
		RefreshHash: secretHash(secret), StartedAt: consent.GetConsentedAt(), EndsAt: timestamppb.New(ends),
		AuthTime: ac.GetAuthTime(), Acr: ac.Acr, Amr: ac.GetAmr(),
		AmrPresent: ac.GetAmrPresent(), SealedFacts: chainFacts, Resource: res.uri(), ResourceClient: res.clientID(),
		Consent: consent,
	}

	// The token is signed before the code is spent: an agent that gives up while it waits has spent nothing, and leaves no
	// session that nobody holds (REQ-SESS-081). It leaves only after the write.
	out, err := s.mintAgent(ctx, tc, agentTokenInput{
		person: subject, sid: sid, scopes: names, assure: assure, groups: groupsOf(v.grantNames, res.client), chainEnd: ends,
		refresh: sid + "." + secret, resource: res,
	})
	switch {
	case errors.Is(err, errSessionOver):
		return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
	case err != nil:
		return nil, err
	}
	// The signing takes time, and nothing is written yet: the clock is read again.
	now := s.now()
	if !now.Before(ac.GetExpiresAt().AsTime()) {
		return s.refuse(ctx, tc, person, &v, reasonCode, errInvalidGrant()), nil
	}
	if !now.Before(ends) {
		return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
	}
	chain.RefreshedAt = timestamppb.New(now)

	gateID, err := s.keys.agentGateID(ctx, subject, tc.client.GetId())
	if err != nil {
		return nil, unavailable("key", err)
	}
	begun := false
	for try := 0; try < gateTries && !begun; try++ {
		// The version of the gate is read before the chains are counted: a chain that is made after the count moves the gate, and
		// this write then fails.
		var gateVersion uint64
		gate, err := s.gates.Get(ctx, tc.tenant, gateID)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return nil, unavailable("store", err)
		default:
			gateVersion = gate.Version
		}
		full, err := s.agentSessionsFull(ctx, tc.tenant, subject, tc.client.GetId(), res.uri(), agentSessionsPerClient(tc.boundary), tc.life.AgentIdle, tc.now)
		if err != nil {
			return nil, err
		}
		if full {
			return refused(reasonSessionCap, &v, errInvalidGrant())
		}
		gateWrite, err := gateOperation(tc.tenant, gateID, sid, gateVersion)
		if err != nil {
			return nil, err
		}
		ac.Spent, ac.SessionId = true, sid
		err = s.spendAndBegin(ctx, redemption{
			address: &typev2alpha1.Address{Kind: authCodeKind, Tenant: tc.tenant, Id: id}, version: version, ttl: agentCodeKept, item: ac,
		}, &typev2alpha1.Address{Kind: chainKind, Tenant: tc.tenant, Id: sid}, chain, ends.Sub(now), v.grant, gateWrite)
		switch {
		case err == nil:
			begun = true
		case errors.Is(err, store.ErrVersion) || errors.Is(err, store.ErrExists) || errors.Is(err, store.ErrNotFound):
			// Nothing was written. If the code moved, another redemption of it won; if it did not, the gate did: count again.
			again, gerr := s.codes.Get(ctx, tc.tenant, id)
			switch {
			case errors.Is(gerr, store.ErrNotFound):
				return s.replayed(ctx, tc, id, nil)
			case gerr != nil:
				return nil, unavailable("store", gerr)
			case again.Version != version:
				return s.replayed(ctx, tc, id, nil)
			}
		default:
			return nil, unavailable("store", err)
		}
	}
	if !begun {
		return nil, unavailable("store", errGateContention)
	}
	switch over, err := s.endedMeanwhile(ctx, tc, ac.GetBrowserSession(), sid, v.grant); {
	case err != nil:
		return nil, err
	case over:
		return s.refuse(ctx, tc, person, &v, reasonSignedOut, errInvalidGrant()), nil
	}

	record := map[string]any{"grant_type": "authorization_code", "pkce": pkce, "sid": sid, "client_id": tc.client.GetId(), "scopes": names}
	res.nameIn(record)
	if aerr := s.record(ctx, audited{action: tc.action, tenant: tc.tenant, subject: person, policy: rv.ref(), sluis: tc.facts(record)}); aerr != nil {
		return nil, aerr
	}
	out.ExpiresIn = max(0, tc.now.Unix()+out.ExpiresIn-s.now().Unix())
	return tokenOK(out)
}

// fallenConsent is why a consent does not hold now: the reason for the record, the decision that goes with it and the answer.
type fallenConsent struct {
	reason string
	policy *verdict
	answer *oauthError
}

// consentStands reads again what the person's yes rests on, the scopes apart: no operator holds the person, the upstream of
// their account still declares how sluis learns that they left, the same resource client still declares the resource and lets
// agents use it, and policy allows the person the resource. The redemption of the code asks it and every refresh does, both
// after policy allowed the person the client: v is that answer to q. It gives the resource and policy's answer about it, or
// why the consent does not hold.
func (s *Service) consentStands(ctx context.Context, q question, v verdict, uri, resourceClient string) (*declaredResource, verdict, *fallenConsent, error) {
	fallen := func(reason string, pol *verdict, e *oauthError) (*declaredResource, verdict, *fallenConsent, error) {
		return nil, verdict{}, &fallenConsent{reason: reason, policy: pol, answer: e}, nil
	}
	failed := func(err error) (*declaredResource, verdict, *fallenConsent, error) { return nil, verdict{}, nil, err }

	if q.state == stateHeld {
		return fallen(reasonHeld, &v, errInvalidGrant())
	}
	declared := false
	if len(q.accounts) == 1 {
		var err error
		if declared, err = s.leaversDeclared(ctx, q.accounts[0]); err != nil {
			return failed(err)
		}
	}
	if !declared {
		return fallen(reasonLeavers, &v, errInvalidGrant())
	}
	if uri == "" {
		return fallen(reasonResource, &v, errInvalidTarget())
	}
	res, err := s.resourceOf(ctx, uri)
	switch {
	case errors.Is(err, errResourceUndeclared):
		return fallen(reasonResource, &v, errInvalidTarget())
	case err != nil:
		return failed(err)
	}
	if !res.resource.GetAgents() || res.clientID() != resourceClient {
		return fallen(reasonResource, &v, errInvalidTarget())
	}
	rv, err := s.decideResource(ctx, q, res)
	if err != nil {
		return failed(unavailable("policy", err))
	}
	if !rv.allow {
		return fallen(reasonResourceDenied, &rv, errInvalidGrant())
	}
	return res, rv, nil, nil
}

// standingScopes are those of names that the consent still gives, in the order given: the resource declares the scope, the
// person holds it, and it does not change something now unless the person was told so when they allowed it.
func (s *Service) standingScopes(ctx context.Context, q question, res *declaredResource, names []string, consent *sessionv2alpha1.AgentConsent) ([]string, error) {
	held, err := s.heldScopes(ctx, q, res, names)
	if err != nil {
		return nil, err
	}
	return scopeNames(slices.DeleteFunc(held, func(sc *configv2alpha1.ResourceScope) bool {
		return sc.GetChanges() && !slices.Contains(consent.GetChangingScopes(), sc.GetName())
	})), nil
}

// gateOperation is the write of the gate: a create when there was none, and otherwise an update of the version that was read.
func gateOperation(tenant, id, sid string, version uint64) (*storev2alpha1.Operation, error) {
	value, err := proto.MarshalOptions{Deterministic: true}.Marshal(&sessionv2alpha1.AgentSessionGate{Sid: sid})
	if err != nil {
		return nil, refusal.New(connect.CodeInternal, "schema", "value")
	}
	op := &storev2alpha1.Operation{
		Verb: storev2alpha1.Verb_CREATE, Address: &typev2alpha1.Address{Kind: gateKind, Tenant: tenant, Id: id}, Value: value,
		// It lives as long as the longest chain that any configuration allows.
		Ttl: durationpb.New(lifetimekit.AgentSessionMaximum),
	}
	if version != 0 {
		op.Verb, op.IfVersion = storev2alpha1.Verb_UPDATE, version
	}
	return op, nil
}

// agentTokenInput is what the access token of an agent session is made of.
type agentTokenInput struct {
	person, sid string
	scopes      []string
	assure      assurance
	groups      []string
	chainEnd    time.Time
	refresh     string
	resource    *declaredResource
}

// changesSomething says whether one of the scopes changes something. A token does not say which resource it is for, so
// signer asks this of every resource with `agents` of the resource client, and session asks the same.
func changesSomething(client *configv2alpha1.InstallationClient, scopes []string) bool {
	for _, r := range client.GetResources() {
		if !r.GetAgents() {
			continue
		}
		for _, sc := range r.GetScopes() {
			if sc.GetChanges() && slices.Contains(scopes, sc.GetName()) {
				return true
			}
		}
	}
	return false
}

// agentExpiry is the exp of the access token of an agent session: the shortest of the lifetime of an agent's access token,
// that of any access token, 300 seconds when a scope changes something, the ttl_cap of the client, of the resource client and
// of the resource, and what is left of the chain. Each limit that signer holds is one of these, so session never asks for
// more than signer signs. ok is false when less than a second is left.
func agentExpiry(tc *tokenCtx, res *declaredResource, scopes []string, chainEnd time.Time) (exp time.Time, ok bool) {
	var changing time.Duration // zero is no cap
	if changesSomething(res.client, scopes) {
		changing = lifetimekit.AgentChangesMaximum
	}
	return expiry(tc.now, min(tc.life.AccessToken, tc.life.AgentAccessToken), tc.client.GetTtlCap().AsDuration(), chainEnd,
		res.client.GetTtlCap().AsDuration(), res.resource.GetTtlCap().AsDuration(), changing)
}

// mintAgent makes the access token of an agent session and the response around it. There is no ID token, whatever was asked
// (0100). It lives as long as agentExpiry says.
func (s *Service) mintAgent(ctx context.Context, tc *tokenCtx, in agentTokenInput) (tokenResponse, error) {
	exp, ok := agentExpiry(tc, in.resource, in.scopes, in.chainEnd)
	if !ok {
		return tokenResponse{}, errSessionOver
	}
	jti, err := randomID()
	if err != nil {
		return tokenResponse{}, internal("random", err)
	}
	scope := strings.Join(in.scopes, " ")
	b, err := claims{
		issuer: tc.boundary.GetIssuer(), audience: in.resource.clientID(), subject: in.person, sid: in.sid, issuedAt: tc.now,
		expires: exp, assure: in.assure, groups: in.groups, jti: jti, clientID: tc.client.GetId(), actor: tc.client.GetId(), scope: scope,
	}.accessToken()
	if err != nil {
		return tokenResponse{}, internal("claims", err)
	}
	out := tokenResponse{TokenType: "Bearer", ExpiresIn: exp.Unix() - tc.now.Unix(), RefreshToken: in.refresh, Scope: scope}
	if out.AccessToken, err = s.sign(ctx, "at+jwt", b); err != nil {
		return tokenResponse{}, err
	}
	return out, nil
}
