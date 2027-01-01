package sessiond

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/store"
)

// Everything in which the refresh of an agent session differs from that of a person's (0018 "The classes", 0100). The rest
// of refreshGrant is one code for both: which token was presented, the rotation, the grace window, the end of a chain for a
// reuse or a limit, the lost race and the record.
//
//	                       a person's session              an agent session
//	the chain              the class human                 the class agent, with a consent, a resource and its client
//	unused at most         refresh_idle                    agent_refresh_idle
//	signing out            ends it                         does not matter
//	policy denies          may answer with a step-up       invalid_grant: nobody is there to step up
//	read again             the resource, if it has one     all that the consent rests on (consentStands)
//	scope of the token     what the request asks           of that, what still stands (standingScopes)
//	the token              mint                            mintAgent: act, scope and no ID token
//	a retry in the window  answered                        answered; looks for the session before signing too
//	the record                                             names the agent client and the scopes as well
//
// The absolute limit is ends_at of the chain for both, and no refresh moves it.
type refreshClass interface {
	// owns says whether the chain is one that a client of this class refreshes.
	owns(chain *sessionv2alpha1.SessionChain) bool
	// idle is how long a refresh token may sit unused.
	idle(l Lifetimes) time.Duration
	// signedOut says whether the browser session that the chain is under has ended.
	signedOut(ctx context.Context, tenant string, chain *sessionv2alpha1.SessionChain) (bool, error)
	// denied is the answer when policy refuses the person the client.
	denied(v verdict) *oauthError
	// terms decides, before anything is written, what the refresh gives. A refusal of its own is the response, and ends
	// nothing.
	terms(ctx context.Context, tc *tokenCtx, a refreshAsk) (*refreshTerms, *connect.Response[typev2alpha1.HttpReply], error)
	// standsForRetry refuses, before anything is signed, a retry of a session that the class knows is over.
	standsForRetry(ctx context.Context, tc *tokenCtx, sid string) error
	// issue makes the tokens, before anything is written. It may serve overlapping requests (refresh_share.go), so it
	// depends on nothing that is not in signingKey.
	issue(ctx context.Context, tc *tokenCtx, in mintInput) (tokenResponse, error)
}

// refreshAsk is what terms decides on: the chain, the question that policy allowed and its answer, and the scope that the
// request asks for, which is a part of the chain's.
type refreshAsk struct {
	chain  *sessionv2alpha1.SessionChain
	person *audit.Subject
	q      question
	v      verdict
	scope  string
}

// refreshTerms is what a refresh gives.
type refreshTerms struct {
	resource *declaredResource // nil for none
	policy   *audit.PolicyRef  // the decision that the record names
	scope    string
	names    map[string]any // the members that the record of this class has more
}

// errSessionGone says that the session was ended while its refresh ran.
var errSessionGone = errors.New("sessiond: the session is gone")

// refreshClassOf is the class of the client. tokenContextFor has let through a person's client and an agent client only.
func (s *Service) refreshClassOf(cl *configv2alpha1.InstallationClient) refreshClass {
	if isAgent(cl) {
		return agentRefresh{s}
	}
	return personRefresh{s}
}

// ---- a person's session ------------------------------------------------------------------------------------------

type personRefresh struct{ s *Service }

func (personRefresh) owns(chain *sessionv2alpha1.SessionChain) bool {
	return chain.GetClass() == chainClassHuman
}

func (personRefresh) idle(l Lifetimes) time.Duration { return l.RefreshIdle }

// signedOut: the sign-out of the browser ends the chains under its session, and one that it did not reach ends at its
// refresh.
func (c personRefresh) signedOut(ctx context.Context, tenant string, chain *sessionv2alpha1.SessionChain) (bool, error) {
	id := chain.GetBrowserSession()
	if id == "" {
		return false, nil
	}
	alive, err := c.s.sessionAlive(ctx, tenant, id)
	return !alive, err
}

func (personRefresh) denied(v verdict) *oauthError { return deniedError(v) }

// terms: a chain that was started for a resource is checked for it again at every refresh: the declaration, the person's
// entitlement and the policy of the client behind it (REQ-CLIENT-025).
func (c personRefresh) terms(ctx context.Context, tc *tokenCtx, a refreshAsk) (*refreshTerms, *connect.Response[typev2alpha1.HttpReply], error) {
	res, ref, done, err := c.s.gateResource(ctx, tc, a.q, a.person, a.chain.GetResource(), a.v)
	if done != nil || err != nil {
		return nil, done, err
	}
	// The audience of the chain's tokens does not move: a URI that another client declares now is another resource.
	if res.clientID() != a.chain.GetResourceClient() {
		return nil, c.s.refuse(ctx, tc, a.person, &a.v, reasonResource, errInvalidTarget()), nil
	}
	return &refreshTerms{resource: res, policy: ref, scope: a.scope}, nil, nil
}

func (personRefresh) standsForRetry(context.Context, *tokenCtx, string) error { return nil }

func (c personRefresh) issue(ctx context.Context, tc *tokenCtx, in mintInput) (tokenResponse, error) {
	return c.s.mint(ctx, tc, in)
}

// ---- an agent session --------------------------------------------------------------------------------------------

type agentRefresh struct{ s *Service }

// owns: a chain of the class that lacks a part of its consent is none that a redemption made.
func (agentRefresh) owns(chain *sessionv2alpha1.SessionChain) bool {
	return chain.GetClass() == chainClassAgent && chain.GetConsent().GetConsentedAt() != nil &&
		chain.GetResource() != "" && chain.GetResourceClient() != ""
}

func (agentRefresh) idle(l Lifetimes) time.Duration { return l.AgentIdle }

func (agentRefresh) signedOut(context.Context, string, *sessionv2alpha1.SessionChain) (bool, error) {
	return false, nil
}

func (agentRefresh) denied(verdict) *oauthError { return errInvalidGrant() }

// terms: what the consent rests on is read again, as at the redemption, and the scopes are worked out again. The chain
// keeps the scopes and the consent as the person gave them, so that a scope that is left out now is back at the refresh
// after it stands again. At the redemption one scope that does not stand refuses everything; here the others go on, and
// only an empty rest is refused.
func (c agentRefresh) terms(ctx context.Context, tc *tokenCtx, a refreshAsk) (*refreshTerms, *connect.Response[typev2alpha1.HttpReply], error) {
	refused := func(reason string, pol *verdict, e *oauthError) (*refreshTerms, *connect.Response[typev2alpha1.HttpReply], error) {
		return nil, c.s.refuse(ctx, tc, a.person, pol, reason, e), nil
	}
	res, rv, fallen, err := c.s.consentStands(ctx, a.q, a.v, a.chain.GetResource(), a.chain.GetResourceClient())
	switch {
	case err != nil:
		return nil, nil, err
	case fallen != nil:
		return refused(fallen.reason, fallen.policy, fallen.answer)
	}
	scopes, err := c.s.standingScopes(ctx, a.q, res, strings.Fields(a.scope), a.chain.GetConsent())
	if err != nil {
		return nil, nil, err
	}
	if len(scopes) == 0 {
		return refused(reasonScope, &a.v, errInvalidScope())
	}
	// mintAgent refuses a session with less than a second left. That is found here, before the rotation.
	if _, ok := agentExpiry(tc, res, scopes, a.chain.GetEndsAt().AsTime()); !ok {
		return refused(reasonExpired, &a.v, errInvalidGrant())
	}
	return &refreshTerms{
		resource: res, policy: rv.ref(), scope: strings.Join(scopes, " "),
		names: map[string]any{"client_id": tc.client.GetId(), "scopes": scopes},
	}, nil, nil
}

// standsForRetry looks whether the session is there before anything is signed for a retry. refreshGrant looks again after
// the signing, for both classes.
func (c agentRefresh) standsForRetry(ctx context.Context, tc *tokenCtx, sid string) error {
	switch _, err := c.s.chains.Get(ctx, tc.tenant, sid); {
	case errors.Is(err, store.ErrNotFound):
		return errSessionGone
	case err != nil:
		return unavailable("store", err)
	}
	return nil
}

func (c agentRefresh) issue(ctx context.Context, tc *tokenCtx, in mintInput) (tokenResponse, error) {
	return c.s.mintAgent(ctx, tc, agentTokenInput{
		person: in.person, sid: in.sid, scopes: strings.Fields(in.scope), assure: in.assure,
		groups: groupsOf(in.held, in.resource.client), chainEnd: in.chainEnd, refresh: in.refresh, resource: in.resource,
	})
}
