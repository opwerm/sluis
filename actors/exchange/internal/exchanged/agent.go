package exchanged

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/clientauth"
	lifetimekit "sluis.id/kits/go/lifetime"
	"sluis.id/kits/go/store"
)

// This file is the exchange that a server in front of another makes for an agent (ADR 0097, "The second server").
// The words: the agent is the client of `act.sub`; the front is the resource client (kind `exchange`) that is the `aud`
// of the agent's token and that asks; the behind is the resource client that is asked for as `audience`.

const (
	// kindExchange is the kind of a resource client that signs nobody in (ADR 0051).
	kindExchange = "exchange"

	// The two questions policy is asked about the behind, both with the front as the requester.
	policyExchange      = "token.exchange"
	policyExchangeAgent = "token.exchange_agent"

	// maxScopes and maxScopeName bound the `scope` of a subject token and of a request: what signer signs.
	maxScopes    = 16
	maxScopeName = 64
	maxScope     = maxScopes * (maxScopeName + 1)
)

// isFront says whether the client that authenticated is a server in front: a resource client. It has no secret, so it can
// only have authenticated with its key.
func isFront(c *configv2alpha1.InstallationClient) bool { return c.GetKind() == kindExchange }

// agentClaims is what a verified token of an agent session says, beside what every subject token says.
type agentClaims struct {
	agent  string
	scopes []string
}

// readAgentClaims holds a verified token to the shape of the token session issues to an agent (ADR 0097): both `act` and
// `scope`, `act` with the one member `sub`, which is the token's own client, a session, and the front as its audience.
// A token that an exchange made has another client than `act.sub`, so it is never exchanged again: one step and no
// more.
func readAgentClaims(s *Subject, front string) (agentClaims, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(s.agent, &m) != nil {
		return agentClaims{}, invalidRequest(reasonClaims)
	}
	rawAct, hasAct := m["act"]
	rawScope, hasScope := m["scope"]
	if !hasAct || !hasScope {
		return agentClaims{}, invalidRequest(reasonClaims)
	}
	var act map[string]json.RawMessage
	if json.Unmarshal(rawAct, &act) != nil || len(act) != 1 {
		return agentClaims{}, invalidRequest(reasonDelegation)
	}
	var out agentClaims
	if json.Unmarshal(act["sub"], &out.agent) != nil || out.agent == "" || out.agent != s.ClientID {
		return agentClaims{}, invalidRequest(reasonDelegation)
	}
	var scope string
	if json.Unmarshal(rawScope, &scope) != nil || len(scope) > maxScope {
		return agentClaims{}, invalidRequest(reasonClaims)
	}
	out.scopes = strings.Split(scope, " ")
	for i, name := range out.scopes {
		if name == "" || len(name) > maxScopeName || slices.Contains(out.scopes[:i], name) {
			return agentClaims{}, invalidRequest(reasonClaims)
		}
	}
	if len(out.scopes) > maxScopes || s.SID == "" || s.JTI == "" || s.Subject == "" {
		return agentClaims{}, invalidRequest(reasonClaims)
	}
	if s.Audience != front {
		return agentClaims{}, invalidRequest(reasonFront)
	}
	return out, nil
}

// agentResources are the resources of a client that an agent may be allowed to use.
func agentResources(c *configv2alpha1.InstallationClient) []*configv2alpha1.ClientResource {
	var out []*configv2alpha1.ClientResource
	for _, r := range c.GetResources() {
		if r.GetAgents() {
			out = append(out, r)
		}
	}
	return out
}

// declaring are the resources among list that declare the scope, the declarations of it, and whether any of them says
// that it changes something.
func declaring(list []*configv2alpha1.ClientResource, name string) (res []*configv2alpha1.ClientResource, decls []*configv2alpha1.ResourceScope, changes bool) {
	for _, r := range list {
		for _, sc := range r.GetScopes() {
			if sc.GetName() == name {
				res, decls, changes = append(res, r), append(decls, sc), changes || sc.GetChanges()
			}
		}
	}
	return res, decls, changes
}

// runAgent exchanges an agent's token for a token for the behind. The client has authenticated, the request has passed
// checkRequest and the token's signature, issuer and times have verified. Everything that does not depend on the audience
// is checked before the audience is read, as in run.
func (s *Service) runAgent(ctx context.Context, r *exchangev2alpha1.TokenExchangeRequest, a *attempt, front *configv2alpha1.InstallationClient, subject *Subject, b *configv2alpha1.Boundary, tenant Tenant, accessLife time.Duration) (*typev2alpha1.HttpReply, error) {
	// A front proves itself with its key and with nothing else.
	if a.method != string(clientauth.PrivateKeyJWT) || !a.authenticated {
		return nil, invalidClient()
	}
	claimed, err := readAgentClaims(subject, front.GetId())
	if err != nil {
		return nil, err
	}
	a.agent = audienceForRecord(claimed.agent)
	agent, err := s.opts.Config.Client(ctx, claimed.agent)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, invalidRequest(reasonClient)
	case err != nil:
		return nil, unavailable("store", err)
	case agent.GetSessionClass() != classAgent:
		return nil, invalidRequest(reasonSessionClass)
	}
	agentLife, idle, err := s.opts.Config.AgentLifetimes(ctx)
	if err != nil {
		return nil, unavailable("store", err)
	}

	session, err := s.opts.Directory.Agent(ctx, tenant.ID, AgentQuery{
		SID: subject.SID, Agent: claimed.agent, Front: front.GetId(), Scopes: claimed.scopes, Idle: idle,
	})
	switch {
	case errors.Is(err, ErrUnknownPerson):
		return nil, invalidRequest(reasonPerson)
	case errors.Is(err, ErrSessionEnded):
		return nil, invalidRequest(reasonSessionEnded)
	case errors.Is(err, ErrSessionClass):
		return nil, invalidRequest(reasonSessionClass)
	case errors.Is(err, ErrConsent):
		return nil, invalidRequest(reasonConsent)
	case err != nil:
		return nil, unavailable("directory", err)
	}
	person := session.Person
	// The person of the session is the person of the token.
	if person.ID != subject.Subject {
		return nil, invalidRequest(reasonPerson)
	}
	a.person = &person
	// Refused here, not only by policy: a person who is held has no agents at work.
	if person.State != stateLive {
		return nil, invalidRequest(reasonHeld)
	}
	now := s.now()
	if _, _, ok := lifetimekit.Expiry(now, lifetimekit.Limits{Issuer: accessLife, Ends: []time.Time{subject.Exp, session.Ends}}); !ok {
		return nil, invalidRequest(reasonLifetime)
	}
	// The resource the person allowed the agent to use is still one of the front's, and still takes agents.
	var allowed *configv2alpha1.ClientResource
	for _, res := range agentResources(front) {
		if res.GetUri() == session.Resource {
			allowed = res
		}
	}
	if allowed == nil {
		return nil, invalidRequest(reasonConsent)
	}
	// A request narrows the scopes of the token and never adds one.
	var asked []string
	if r.GetScope() != "" {
		asked = strings.Split(r.GetScope(), " ")
		for _, name := range asked {
			if !slices.Contains(claimed.scopes, name) {
				return nil, &refused{code: codeInvalidScope, reason: reasonScope}
			}
		}
	}

	// An audience that is no behind takes the path of one, as in run: policy is asked the same two questions about a
	// stand-in, and every refusal that depends on the audience is the one invalid_target.
	behind, err := s.opts.Config.Client(ctx, r.GetAudience())
	noTarget := ""
	switch {
	case errors.Is(err, store.ErrNotFound):
		noTarget = reasonAudience
	case err != nil:
		return nil, unavailable("store", err)
	case !resourceClient(behind):
		noTarget = reasonSignInClient
	case !isFront(behind) || len(agentResources(behind)) == 0:
		noTarget = reasonNoAgents
	case r.GetAudience() == front.GetId():
		noTarget = reasonFrontAudience
	}
	audience := r.GetAudience()
	if noTarget != "" {
		behind = &configv2alpha1.InstallationClient{Id: unknownAudience, Kind: "public"}
		audience = unknownAudience
	}
	var verdicts [2]*policyv2alpha1.DecideResponse
	for i, action := range []string{policyExchange, policyExchangeAgent} {
		if verdicts[i], err = s.decideAction(ctx, action, tenant, audience, behind.GetRequires(), behind.GetKind(), front, subject, &person); err != nil {
			return nil, err
		}
	}
	if noTarget != "" {
		return nil, invalidTarget(noTarget)
	}
	exchangeVerdict, agentVerdict := verdicts[0], verdicts[1]
	a.exchangeDecision, a.agentDecision = exchangeVerdict.GetDecisionId(), agentVerdict.GetDecisionId()
	if exchangeVerdict.GetDecision() != policyv2alpha1.Decision_ALLOW {
		a.decision = decisionOf(exchangeVerdict)
		return nil, invalidTarget(reasonPolicy)
	}
	a.decision = decisionOf(agentVerdict)
	if !a.decision.allowed {
		return nil, invalidTarget(reasonPolicyAgent)
	}

	scopes, used, err := s.agentScopes(ctx, tenant, front, behind, subject, &person, claimed.scopes, asked, session.ChangingScopes, allowed)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		return nil, &refused{code: codeInvalidScope, reason: reasonScope}
	}
	a.scopes = scopes

	now = s.now()
	// The 300 seconds of a token that may change something bound every token of this path.
	caps := []time.Duration{lifetimekit.AgentChangesMaximum, agentLife, behind.GetTtlCap().AsDuration()}
	for _, res := range used {
		caps = append(caps, res.GetTtlCap().AsDuration())
	}
	iat, exp, ok := lifetimekit.Expiry(now, lifetimekit.Limits{Issuer: accessLife, Caps: caps, Ends: []time.Time{subject.Exp, session.Ends}})
	if !ok {
		return nil, invalidTarget(reasonLifetime)
	}
	jti, err := newJTI()
	if err != nil {
		return nil, err
	}
	c := accessClaimsOf(b.GetIssuer(), person.ID, behind.GetId(), front.GetId(), iat, exp, jti, subject, groupsOf(exchangeVerdict.GetGrantNames(), behind))
	c.Act, c.Scope = &actClaim{Sub: claimed.agent}, strings.Join(scopes, " ")
	claims, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	res, err := s.opts.Signer.SignToken(ctx, connect.NewRequest(&signerv2alpha1.SignTokenRequest{Typ: "at+jwt", ClaimsJson: claims}))
	if err != nil {
		slog.Error("exchange: signer refused or failed", "code", connect.CodeOf(err).String())
		return nil, unavailable("signer", err)
	}
	return successReply(res.Msg.GetToken(), exp-iat, c.Scope), nil
}

// agentScopes are the scopes of the new token, in the order of the subject token, and the resources of the behind that
// they are of. A name is kept when every one of these holds: the token has it, and the request when it names any; the
// resource the person allowed still declares it; a resource of the behind with `agents` declares it; the person holds
// what every such resource and every such declaration of the name requires; and it changes nothing, at the front or at
// the behind, unless the person was told so when they allowed it.
func (s *Service) agentScopes(ctx context.Context, tenant Tenant, front, behind *configv2alpha1.InstallationClient, subject *Subject, person *Person, held, asked, changing []string, allowed *configv2alpha1.ClientResource) ([]string, []*configv2alpha1.ClientResource, error) {
	answers := map[string]bool{}
	holds := func(requires []string) (bool, error) {
		if len(requires) == 0 {
			return true, nil
		}
		key := strings.Join(requires, " ")
		if v, ok := answers[key]; ok {
			return v, nil
		}
		v, err := s.decideAction(ctx, policyExchange, tenant, behind.GetId(), requires, behind.GetKind(), front, subject, person)
		if err != nil {
			return false, err
		}
		answers[key] = v.GetDecision() == policyv2alpha1.Decision_ALLOW
		return answers[key], nil
	}
	var scopes []string
	var used []*configv2alpha1.ClientResource
next:
	for _, name := range held {
		if asked != nil && !slices.Contains(asked, name) {
			continue
		}
		if _, decls, _ := declaring([]*configv2alpha1.ClientResource{allowed}, name); len(decls) == 0 {
			continue
		}
		resources, decls, changes := declaring(agentResources(behind), name)
		if len(decls) == 0 {
			continue
		}
		_, _, changesAtFront := declaring(agentResources(front), name)
		if (changes || changesAtFront) && !slices.Contains(changing, name) {
			continue
		}
		for i, res := range resources {
			for _, requires := range [][]string{res.GetRequires(), decls[i].GetRequires()} {
				ok, err := holds(requires)
				if err != nil {
					return nil, nil, err
				}
				if !ok {
					continue next
				}
			}
		}
		scopes, used = append(scopes, name), append(used, resources...)
	}
	return scopes, used, nil
}
