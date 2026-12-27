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

// The first token of an agent session (0100 "The consent", 0097).
//
// Allow on the consent page creates an AuthCode that holds the consent (consent.go). The agent redeems it once at the token
// endpoint, and everything that the person's yes rested on is read again. The redemption is one write: the code is spent,
// the SessionChain of the class `agent` is created, and the AgentSessionGate of the person and the client moves on from the
// version it had before the live chains were counted, so that two redemptions at once cannot both pass the cap.
//
// The refresh of such a chain is not built: the refresh token is issued and refused, so an agent works until its first
// access token ends.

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
		client: tc.client, assure: assure, now: tc.now, verbs: []string{"update", "create"}, ops: []string{"seal"},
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

	if state == stateHeld {
		return refused(reasonHeld, &v, errInvalidGrant())
	}
	declared := false
	if accounts := facts.GetAccounts(); len(accounts) == 1 {
		if declared, err = s.leaversDeclared(ctx, accounts[0]); err != nil {
			return nil, err
		}
	}
	if !declared {
		return refused(reasonLeavers, &v, errInvalidGrant())
	}
	if ac.GetResource() == "" {
		return refused(reasonResource, &v, errInvalidTarget())
	}
	res, err := s.resourceOf(ctx, ac.GetResource())
	switch {
	case errors.Is(err, errResourceUndeclared):
		return refused(reasonResource, &v, errInvalidTarget())
	case err != nil:
		return nil, err
	}
	if !res.resource.GetAgents() || res.clientID() != ac.GetResourceClient() {
		return refused(reasonResource, &v, errInvalidTarget())
	}
	rv, err := s.decideResource(ctx, q, res)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !rv.allow {
		return refused(reasonResourceDenied, &rv, errInvalidGrant())
	}
	// Each scope that was allowed: still declared, still held, and not changing something unless the person was told so.
	names := strings.Fields(ac.GetScope())
	held, err := s.heldScopes(ctx, q, res, names)
	if err != nil {
		return nil, err
	}
	consent := ac.GetConsent()
	if len(names) == 0 || len(held) != len(names) || slices.ContainsFunc(held, func(sc *configv2alpha1.ResourceScope) bool {
		return sc.GetChanges() && !slices.Contains(consent.GetChangingScopes(), sc.GetName())
	}) {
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
		RefreshedAt: timestamppb.New(tc.now), AuthTime: ac.GetAuthTime(), Acr: ac.Acr, Amr: ac.GetAmr(),
		AmrPresent: ac.GetAmrPresent(), SealedFacts: chainFacts, Resource: res.uri(), ResourceClient: res.clientID(),
		Consent: consent,
	}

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
		full, err := s.agentSessionsFull(ctx, tc.tenant, subject, tc.client.GetId(), agentSessionsPerClient(tc.boundary), tc.life.AgentIdle, tc.now)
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
		}, &typev2alpha1.Address{Kind: chainKind, Tenant: tc.tenant, Id: sid}, chain, ends.Sub(tc.now), v.grant, gateWrite)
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
	record := map[string]any{"grant_type": "authorization_code", "pkce": pkce, "sid": sid, "client_id": tc.client.GetId(), "scopes": names}
	res.nameIn(record)
	if aerr := s.record(ctx, audited{action: tc.action, tenant: tc.tenant, subject: person, policy: rv.ref(), sluis: tc.facts(record)}); aerr != nil {
		return nil, aerr
	}
	return tokenOK(out)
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

// mintAgent makes the access token of an agent session and the response around it. There is no ID token, whatever was asked
// (0100). It lives for the shortest of the lifetime of an agent's access token, that of any access token, 300 seconds when a
// scope changes something, the ttl_cap of the client, of the resource client and of the resource, and what is left of the
// chain. Each limit that signer holds is one of these, so session never asks for more than signer signs.
func (s *Service) mintAgent(ctx context.Context, tc *tokenCtx, in agentTokenInput) (tokenResponse, error) {
	var changing time.Duration // zero is no cap
	if changesSomething(in.resource.client, in.scopes) {
		changing = lifetimekit.AgentChangesMaximum
	}
	exp, ok := expiry(tc.now, min(tc.life.AccessToken, tc.life.AgentAccessToken), tc.client.GetTtlCap().AsDuration(), in.chainEnd,
		in.resource.client.GetTtlCap().AsDuration(), in.resource.resource.GetTtlCap().AsDuration(), changing)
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
