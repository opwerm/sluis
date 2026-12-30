package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/store"
)

// The sessions service (ADR 0098): an operator lists and ends the browser sign-ins and the agent sessions of another person.
// Each call takes the
// same steps in the same order, so that an answer says nothing a caller was not allowed to learn:
//
//  1. The token (checkBearer): a person's own, exchanged for the audience `sessions`.
//  2. policy, about the account the call names (session.list, session.end). It is told nothing about the person behind it,
//     who is not looked for before policy has allowed the call. So a denial is the same for an account that nobody has, for
//     a person of another tenant and for anybody else.
//  3. The person of the account, by the link that a sign-in looks up, in the operator's tenant. Only now can a call say
//     not_found.
//  4. The reading or the end, with the functions of the person's own page (signins.go, agents.go). Ending all ends the agent
//     sessions too (0100), which the person's own "sign out everywhere" does not.
//
// An operator who is not live is refused after the token, before policy is asked.
//
// The grant is the operator's and does not depend on the other person: nothing about them is asked of policy, so the
// sign-ins of a person who is held, or who may use no client any more, end like any other's.

const (
	// sessionsAudience is the audience of the tokens the service takes.
	sessionsAudience = "sessions"

	// operatorListKind is the address kind of the sealed handle of a list, so that it cannot be taken for the list of a
	// person's own page, nor the other way round.
	operatorListKind = "operator-session-list"

	// maxAccount bounds the account of a request.
	maxAccount = 256
)

// operatorCall is one call of the service as far as it has got: who asks, about which account, and what its record says.
type operatorCall struct {
	action   audit.Action
	tenant   string
	operator string // the operator's subject, empty before the token has said it
	sid      string // the session chain of the operator's token
	subject  *audit.Subject
	account  string
	upstream string
	claim    string
	facts    map[string]any
	ask      question
	root     *rootQuestion // set for a call of root on the node (root.go), and then operator and ask are empty
	v        verdict
	unnamed  bool // a pseudonym of a tightening could not be made: its record does not name everybody
}

// letIn lets a call about an account in, or refuses it: an operator by the token (asOperator), or root on the node
// (asRoot, root.go). What a call then does is the same for both.
type letIn func(ctx context.Context, account string, a operatorAsk) (*operatorCall, error)

// asOperator lets a signed-in operator in by the token in the header of the request.
func (s *Service) asOperator(h http.Header) letIn {
	return func(ctx context.Context, account string, a operatorAsk) (*operatorCall, error) {
		return s.operatorCall(ctx, h.Get("Authorization"), account, a)
	}
}

// operatorAsk is what a call needs from policy.
type operatorAsk struct {
	action     audit.Action
	verbs, ops []string
	// everybody is set for a call whose resource is the boundary. It names no account, but for one that shows an entry of what the
	// right shows of everybody: one is set then, the account is checked and recorded, and policy is not told it.
	everybody, one bool
	// tighten is set for a call that only tightens (a hold): nothing about its audit record holds it back.
	tighten bool
	// atConsole is set for the calls of ConsoleService, which take a token of the console's client and no other: the two steps
	// (console_confirm.go) and the look at one person.
	atConsole bool
}

// sealOperatorList makes the handle of a list, "<id>.<base64url envelope>" as the list of a person's page.
func (s *Service) sealOperatorList(ctx context.Context, l *sessionv2alpha1.OperatorSessionList) (string, error) {
	return s.sealHandle(ctx, operatorListKind, l)
}

// sealHandle seals m under the boundary's cookie key at an address of the kind and a new id, and gives "<id>.<base64url
// envelope>", which flowOfCookie reads.
func (s *Service) sealHandle(ctx context.Context, kind string, m proto.Message) (string, error) {
	id, err := randomID()
	if err != nil {
		return "", internal("random", err)
	}
	env, err := s.keys.sealFlow(ctx, kind, id, m)
	if err != nil {
		return "", unavailable("key", err)
	}
	return id + "." + base64.RawURLEncoding.EncodeToString(env), nil
}

// openOperatorList opens that handle. errNotOurs says it is missing, altered or not one that session sealed as such a list.
func (s *Service) openOperatorList(ctx context.Context, value string) (*sessionv2alpha1.OperatorSessionList, error) {
	l := &sessionv2alpha1.OperatorSessionList{}
	item, err := flowOfCookie(operatorListKind, value, l)
	if err != nil {
		return nil, err
	}
	if err := s.keys.openFlows(ctx, item); err != nil {
		return nil, err
	}
	return l, nil
}

// accountOf splits `<upstream>/<subject claim value>`.
func accountOf(account string) (upstream, claim string, ok bool) {
	upstream, claim, ok = strings.Cut(account, "/")
	ok = ok && upstream != "" && claim != "" && len(account) <= maxAccount && strings.IndexFunc(account, unicode.IsControl) < 0
	return upstream, claim, ok
}

// refused records a call that is not carried out, under the operator's name once the token has given it, and returns the
// error the caller gets.
func (s *Service) refused(ctx context.Context, c *operatorCall, code connect.Code, word, reason string) error {
	logRefusal(c.action, code.String(), reason, "")
	// Best effort, as every refusal: record returns no error for one.
	_ = s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), reason: reason, sluis: c.facts})
	return refusal.New(code, word, "")
}

// pseudonym names the other person, or the account the operator gave for them, in a record. A record of a refusal is
// written without it when it cannot be made.
func (s *Service) pseudonym(ctx context.Context, c *operatorCall, member, kind, value string) error {
	p, err := audit.PseudonymOf(ctx, s.opts.Audit, c.action, audit.Subject{Tenant: c.tenant, Kind: kind, Value: value})
	if err != nil {
		return unavailable("audit", err)
	}
	c.facts[member] = p
	return nil
}

// subjectAccount is the kind of identity of an account that is named before, or without, its person (0029 "Pseudonyms").
const subjectAccount = "account"

// operatorCall checks the token and the account of a call and asks policy. The call it returns is allowed; on an error the
// refusal is recorded already.
func (s *Service) operatorCall(ctx context.Context, authorization, account string, a operatorAsk) (*operatorCall, error) {
	action := a.action
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	c := &operatorCall{action: action, tenant: b.GetDefaultTenant(), account: account, facts: map[string]any{}}
	upstream, claim, named := accountOf(account)
	ok := named
	if a.everybody && !a.one {
		named, ok = false, true
	}
	t, rejected, err := s.checkBearer(ctx, authorization, sessionsAudience, "")
	if err != nil {
		return nil, err
	}
	if t != nil {
		c.tenant, c.operator, c.sid = t.tenant, t.chain.GetSubject(), t.claims.SID
		c.subject = personSubject(c.tenant, c.operator)
		c.facts["client"], c.facts["jti"] = t.client.GetId(), t.claims.JTI
	} else {
		c.tenant, c.subject = rejected.tenant, rejected.subject
	}
	if named {
		c.upstream, c.claim = upstream, claim
		if err := s.pseudonym(ctx, c, "person_account", subjectAccount, account); err != nil && t != nil {
			if !a.tighten {
				return nil, err
			}
			c.unnamed = true
		}
	}
	if rejected != nil {
		return nil, s.refused(ctx, c, connect.CodeUnauthenticated, "token", rejected.reason)
	}
	// The token's subject is the chain's: a token that says otherwise is not one of this session.
	if !equal(t.claims.Sub, c.operator) {
		return nil, s.refused(ctx, c, connect.CodeUnauthenticated, "token", reasonBearer)
	}
	// The chain says that the sign-in was made at the console, and that does not change with the configuration: when the boundary
	// names no console or another one by now, the token is not one of an ordinary client, and does nothing.
	console := isConsole(b, t.client)
	if (a.atConsole || t.chain.GetConsole()) && !console {
		return nil, s.refused(ctx, c, connect.CodePermissionDenied, "client", reasonBearerClient)
	}
	if !ok {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "person", reasonRequest)
	}
	// The operator's accounts and how they signed in are those of the sign-in the token was exchanged from.
	accounts, err := s.accountsOfChain(ctx, c.tenant, t.claims.SID, t.chain)
	if err != nil {
		return nil, err
	}
	state, err := s.stateOf(ctx, c.tenant, c.operator)
	if err != nil {
		return nil, unavailable("store", err)
	}
	// An operator who is held, or not live in any other way, does nothing here, whatever policy says: a token they took
	// before the hold is good until it expires, and must not end sign-ins or lift holds. policy is not asked.
	if state != stateLive {
		return nil, s.refused(ctx, c, connect.CodePermissionDenied, "rule", grantReason(state))
	}
	ch := t.chain
	c.ask = question{
		tenant: c.tenant, subject: c.operator, accounts: accounts, state: state,
		assure: assuranceFrom(ch.GetAuthTime(), ch.Acr, ch.GetAmr(), ch.GetAmrPresent()),
		action: action.Name, account: account, verbs: a.verbs, ops: a.ops,
	}
	if a.everybody {
		c.ask.account = ""
	}
	if err := s.askOperator(ctx, c); err != nil {
		return nil, err
	}
	if !c.v.allow {
		word, reason := "rule", reasonDenied
		if len(c.v.stepUp) > 0 {
			word, reason = "step_up", reasonStepUp
		}
		return nil, s.refused(ctx, c, connect.CodePermissionDenied, word, reason)
	}
	if console {
		if err := s.holdConsole(ctx, c, a); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// askOperator asks policy the question of the call, again when its grant is old.
func (s *Service) askOperator(ctx context.Context, c *operatorCall) error {
	c.ask.now = s.now()
	var (
		v   verdict
		err error
	)
	if c.root != nil {
		v, err = s.decideRoot(ctx, *c.root)
	} else {
		v, err = s.decide(ctx, c.ask)
	}
	if err != nil {
		return unavailable("policy", err)
	}
	c.v = v
	return nil
}

// operatorGrant is a granter over the call's own question, which keeps an answer for grantReuse as keptGrant does.
func (s *Service) operatorGrant(c *operatorCall) granter {
	return func(ctx context.Context) (*verdict, error) {
		if s.now().Sub(c.ask.now) >= grantReuse {
			if err := s.askOperator(ctx, c); err != nil {
				return nil, err
			}
		}
		v := c.v
		if !v.allow {
			return &v, errNoGrant
		}
		return &v, nil
	}
}

// otherPerson is the subject of the person of the call's account, in the operator's tenant. Only a call that policy has
// allowed comes here, and only here can the answer be that there is nobody.
func (s *Service) otherPerson(ctx context.Context, c *operatorCall) (string, error) {
	nobody := func() (string, error) {
		return "", s.refused(ctx, c, connect.CodeNotFound, "person", reasonNoPerson)
	}
	if store.ValidateID(c.upstream) != nil {
		return nobody()
	}
	up, err := s.opts.Config.Upstream(ctx, c.upstream)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nobody()
	case err != nil:
		return "", unavailable("upstream", err)
	}
	id, err := s.keys.linkID(ctx, up.GetIssuer(), c.claim)
	if err != nil {
		return "", unavailable("key", err)
	}
	env, err := s.sealed.get(ctx, "UpstreamLink", c.tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nobody()
	case err != nil:
		return "", unavailable("store", err)
	}
	l := &sessionv2alpha1.UpstreamLink{}
	if err := s.keys.openData(ctx, "upstream-link", c.tenant, id, env, l, c.v.grant); err != nil {
		return "", unavailable("key", err)
	}
	if l.GetIssuer() != up.GetIssuer() {
		return nobody()
	}
	subject, _, err := s.checkSubject(l.GetSubject())
	if err != nil {
		return "", err
	}
	if err := s.pseudonym(ctx, c, "person", subjectPerson, subject); err != nil {
		if c.action.Name != ActionPersonHold {
			return "", err
		}
		c.unnamed = true
	}
	return subject, nil
}

// List is the sign-ins and agent sessions of another person.
func (s *Service) List(ctx context.Context, req *connect.Request[sessionsv2alpha1.ListRequest]) (*connect.Response[sessionsv2alpha1.ListResponse], error) {
	c, err := s.operatorCall(ctx, req.Header().Get("Authorization"), req.Msg.GetPerson(),
		operatorAsk{action: actionSessionList, verbs: []string{"get"}, ops: []string{"open"}})
	if err != nil {
		return nil, err
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	now := s.now()
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("config", err)
	}
	// The chains first: endedSignIns needs the sign-ins as they are after that.
	chains, moreChains, err := s.allChainsOf(ctx, c.tenant, subject)
	if err != nil {
		return nil, err
	}
	read, err := s.signInsOf(ctx, c.tenant, subject)
	if err != nil {
		return nil, err
	}
	shown, more := listedSignIns(read.found, "", now, life), read.more
	if len(shown) > sessionsShown {
		shown, more = shown[:sessionsShown], true
	}
	working := workingApps(chains, now, life)
	ended, moreEnded, err := s.endedSignIns(ctx, c.tenant, read, working, sessionsShown-len(shown))
	if err != nil {
		return nil, err
	}
	more = more || moreEnded
	apps, under := appsBySession(chains, now, life), bySession(working)
	agents, moreAgents := liveAgents(chains, now), moreChains
	if len(agents) > agentsShown {
		agents, moreAgents = agents[:agentsShown], true
	}

	res := &sessionsv2alpha1.ListResponse{More: more, MoreApplications: moreChains, Unreadable: read.unreadable > 0}
	list := &sessionv2alpha1.OperatorSessionList{Operator: c.operator, Tenant: c.tenant, Subject: subject, ExpiresAt: timestamppb.New(now.Add(formLife))}
	clients := s.clientNames(ctx)
	for _, o := range shown {
		res.SignIns = append(res.SignIns, signInEntry(o, apps[o.id], len(under[o.id]), life, clients))
		list.Targets = append(list.Targets, o.id)
	}
	for _, e := range ended {
		res.SignIns = append(res.SignIns, endedEntry(e, apps[e.id], len(under[e.id]), clients))
		list.Targets = append(list.Targets, e.id)
	}
	res.MoreAgents = moreAgents
	for _, a := range agents {
		res.Agents = append(res.Agents, agentEntry(a, clients))
		list.AgentTargets = append(list.AgentTargets, a.id)
	}
	if res.List, err = s.sealOperatorList(ctx, list); err != nil {
		return nil, err
	}
	// The record is made before the answer: a read of another person's sign-ins that cannot be recorded is not answered.
	c.facts["listed"], c.facts["agents_listed"] = int64(len(res.GetSignIns())), int64(len(agents))
	if err := s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	out := connect.NewResponse(res)
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// signInEntry is what an operator is told of a sign-in, with the applications under it, of which there are n sessions.
func signInEntry(o *browserSession, apps []appUse, n int, life Lifetimes, clients clientNames) *sessionsv2alpha1.SignIn {
	started, ends, proved, passkey := signInTimes(o, life)
	return &sessionsv2alpha1.SignIn{
		StartedAt: timestamppb.New(started), EndsAt: timestamppb.New(ends), ProvedAt: timestamppb.New(proved), Passkey: passkey,
		Applications: applicationEntries(apps, clients), ApplicationSessions: uint32(n), //nolint:gosec // a part of a bounded reading
	}
}

// endedEntry is signInEntry for a sign-in that is gone. What is known of it is what its applications say.
func endedEntry(o endedSignIn, apps []appUse, n int, clients clientNames) *sessionsv2alpha1.SignIn {
	e := &sessionsv2alpha1.SignIn{Ended: true, Applications: applicationEntries(apps, clients), ApplicationSessions: uint32(n)} //nolint:gosec // as above
	if !o.started.IsZero() {
		e.StartedAt = timestamppb.New(o.started)
	}
	return e
}

func applicationEntries(apps []appUse, clients clientNames) []*sessionsv2alpha1.Application {
	var out []*sessionsv2alpha1.Application
	for _, a := range apps {
		out = append(out, applicationEntry(a, clients))
	}
	return out
}

func applicationEntry(a appUse, clients clientNames) *sessionsv2alpha1.Application {
	return &sessionsv2alpha1.Application{Client: a.client, RefreshedAt: timestamppb.New(a.refreshed), Name: clients(a.client).GetDisplayName()}
}

// agentEntry is what an operator is told of an agent session.
func agentEntry(a heldChain, clients clientNames) *sessionsv2alpha1.AgentSession {
	resource := declaredAt(clients(a.rec.GetResourceClient()), a.rec.GetResource())
	e := &sessionsv2alpha1.AgentSession{
		Client: a.clientID, ResourceClient: a.rec.GetResourceClient(), Scopes: allowedScopes(a.rec.GetScope()),
		StartedAt: timestamppb.New(consentedAt(a)), EndsAt: a.rec.GetEndsAt(), RefreshedAt: a.rec.GetRefreshedAt(),
		Name: clients(a.clientID).GetDisplayName(), ResourceName: resource.GetDisplayName(),
	}
	for _, name := range e.Scopes {
		if slices.Contains(a.rec.GetConsent().GetChangingScopes(), name) {
			e.ChangingScopes = append(e.ChangingScopes, name)
		}
		e.ScopeTexts = append(e.ScopeTexts, declaredScope(resource.GetScopes(), name).GetText())
	}
	return e
}

// clientNames is the declaration of a client as the configuration has it now, for the names in an answer: nil for one that it does not
// have, and once it could not be read. A name decides nothing, so an answer is given without it.
type clientNames func(id string) *configv2alpha1.InstallationClient

// clientNames reads each client once.
func (s *Service) clientNames(ctx context.Context) clientNames {
	read, failed := s.clientReader(ctx), false
	return func(id string) *configv2alpha1.InstallationClient {
		if failed {
			return nil
		}
		cl, err := read(id)
		failed = err != nil // unavailable has logged it
		return cl
	}
}

// clientReader reads the declaration of a client, each once, and nil for one that is not declared.
func (s *Service) clientReader(ctx context.Context) func(id string) (*configv2alpha1.InstallationClient, error) {
	read := map[string]*configv2alpha1.InstallationClient{}
	return func(id string) (*configv2alpha1.InstallationClient, error) {
		if cl, ok := read[id]; ok || id == "" {
			return cl, nil
		}
		cl, err := s.opts.Config.Client(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			cl = nil
		case err != nil:
			return nil, unavailable("client", err)
		}
		read[id] = cl
		return cl, nil
	}
}

// declaredAt is the resource of the address that cl declares, or nil.
func declaredAt(cl *configv2alpha1.InstallationClient, uri string) *configv2alpha1.ClientResource {
	for _, r := range cl.GetResources() {
		if r.GetUri() == uri {
			return r
		}
	}
	return nil
}

// endTarget is what an EndRequest and a PrepareEndRequest name: everything, or one entry of a list.
type endTarget interface {
	GetAll() bool
	GetSession() uint32
	GetList() string
	GetAgent() uint32
}

// oneTarget says whether r names everything, with no number and no list, or one entry: the number of a sign-in or of an agent
// session, with the list.
func oneTarget(r endTarget) bool {
	signIn, agent, listed := r.GetSession() != 0, r.GetAgent() != 0, r.GetList() != ""
	if r.GetAll() {
		return !signIn && !agent && !listed
	}
	return signIn != agent && listed
}

// End ends one sign-in or one agent session of another person, which a list of the same operator showed, or all of both.
func (s *Service) End(ctx context.Context, req *connect.Request[sessionsv2alpha1.EndRequest]) (*connect.Response[sessionsv2alpha1.EndResponse], error) {
	return s.end(ctx, req.Msg, s.asOperator(req.Header()))
}

// end is End for a caller that enter lets in.
func (s *Service) end(ctx context.Context, r *sessionsv2alpha1.EndRequest, enter letIn) (*connect.Response[sessionsv2alpha1.EndResponse], error) {
	c, err := enter(ctx, r.GetPerson(), operatorAsk{action: actionSessionEnd, verbs: []string{"delete"}, ops: []string{"open"}})
	if err != nil {
		return nil, err
	}
	c.facts["all"] = r.GetAll()
	// Root on a node has no list, so it ends everything or nothing.
	if c.root != nil && !r.GetAll() {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "session", reasonRequest)
	}
	if !oneTarget(r) {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "session", reasonRequest)
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	var (
		n      endedCount
		v      *verdict
		res    = &sessionsv2alpha1.EndResponse{}
		agents int
	)
	switch {
	case r.GetAll():
		n, v, _, err = s.endEverywhere(ctx, c.tenant, subject, "", s.operatorGrant(c), s.now())
		// The agent sessions end also when a bound left sign-ins behind: they are what lasts longest.
		if err == nil || errors.Is(err, errNotAll) {
			m, got, aerr := s.endAgents(ctx, c.tenant, subject, s.operatorGrant(c), s.now())
			agents = m
			if got != nil {
				v = got
			}
			if aerr != nil {
				err = aerr
			}
		}
	case r.GetAgent() != 0:
		agents, v, err = s.endListedAgent(ctx, c, subject, r, res)
	default:
		n, v, err = s.endListed(ctx, c, subject, r, res)
	}
	res.SignInsEnded, res.ApplicationsEnded = uint32(n.sessions), uint32(n.chains) //nolint:gosec // bounded by what one request can delete
	res.AgentSessionsEnded = uint32(agents)
	if res.Incomplete, err = s.recordEnd(ctx, c, n, agents, v, err); err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

// recordEnd records what a call ended, by the verdict v it ended it with, and says whether it stopped at a bound (errNotAll).
// The error it returns is the caller's answer. A denial after something has ended is no refusal of the call: the answer has the
// counts and says incomplete, and the record has them with the denial.
func (s *Service) recordEnd(ctx context.Context, c *operatorCall, n endedCount, agents int, v *verdict, err error) (incomplete bool, _ error) {
	if v != nil {
		c.v = *v
	}
	c.facts["sessions_ended"], c.facts["chains_ended"] = int64(n.sessions), int64(n.chains)
	c.facts["agent_sessions_ended"] = int64(agents)
	switch {
	case errors.Is(err, errNotAll):
		logRefusal(c.action, "incomplete", reasonIncomplete, "")
		_ = s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), reason: reasonIncomplete, sluis: c.facts})
		return true, nil
	case errors.Is(err, errNoGrant) && n.sessions+n.chains+agents > 0:
		_ = s.refused(ctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
		return true, nil
	case errors.Is(err, errNoGrant):
		return false, s.refused(ctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
	case errors.Is(err, errStaleList):
		return false, s.refused(ctx, c, connect.CodeFailedPrecondition, "list", reasonRequest)
	case err != nil:
		// Some of it may have ended: the record says how much, and the caller tries again.
		_ = s.refused(ctx, c, connect.CodeUnavailable, "store", reasonIncomplete)
		return false, err
	}
	// Ending is never held back by its record, as on the person's page: the sign-ins are over.
	s.emit(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts})
	return false, nil
}

// errStaleList says that the handle is not a list of this person that was shown to this operator a short time ago, or has
// no entry of the number.
var errStaleList = errors.New("sessiond: not a list the number can be read from")

// listedID is the id under the number in the operator's list of the request: a sign-in's, or with agent an agent session's.
func (s *Service) listedID(ctx context.Context, c *operatorCall, subject string, r endTarget, agent bool) (string, error) {
	list, err := s.openOperatorList(ctx, r.GetList())
	switch {
	case errors.Is(err, errNotOurs):
		return "", errStaleList
	case err != nil:
		return "", unavailable("key", err)
	}
	number, targets := r.GetSession(), list.GetTargets()
	if agent {
		number, targets = r.GetAgent(), list.GetAgentTargets()
	}
	i := int(number) - 1
	if !equal(list.GetOperator(), c.operator) || !equal(list.GetTenant(), c.tenant) || !equal(list.GetSubject(), subject) ||
		list.GetExpiresAt() == nil || !s.now().Before(list.GetExpiresAt().AsTime()) || i < 0 || i >= len(targets) {
		return "", errStaleList
	}
	return targets[i], nil
}

// endListed ends the sign-in that the operator's list showed under the number of the request.
func (s *Service) endListed(ctx context.Context, c *operatorCall, subject string, r *sessionsv2alpha1.EndRequest, res *sessionsv2alpha1.EndResponse) (endedCount, *verdict, error) {
	id, err := s.listedID(ctx, c, subject, r, false)
	if err != nil {
		return endedCount{}, nil, err
	}
	version, chains, reason := s.listedSignIn(ctx, c.tenant, subject, id)
	switch {
	case reason == reasonDenied:
		return endedCount{}, nil, errStaleList
	case reason != "":
		return endedCount{}, nil, refusal.New(connect.CodeUnavailable, "store", "")
	case version == 0 && len(chains) == 0:
		res.AlreadyEnded = true
		return endedCount{}, nil, nil
	}
	return s.endSignIn(ctx, c.tenant, subject, id, version, chains, s.operatorGrant(c), s.now())
}

// endListedAgent ends the agent session that the operator's list showed under the number of the request.
func (s *Service) endListedAgent(ctx context.Context, c *operatorCall, subject string, r *sessionsv2alpha1.EndRequest, res *sessionsv2alpha1.EndResponse) (int, *verdict, error) {
	id, err := s.listedID(ctx, c, subject, r, true)
	if err != nil {
		return 0, nil, err
	}
	chain, reason := s.listedAgent(ctx, c.tenant, subject, id)
	switch {
	case reason == reasonDenied:
		return 0, nil, errStaleList
	case reason != "":
		return 0, nil, refusal.New(connect.CodeUnavailable, "store", "")
	case chain == nil:
		res.AlreadyEnded = true
		return 0, nil, nil
	}
	c.facts["agent_client"] = chain.clientID
	v, err := s.operatorGrant(c)(ctx)
	if err != nil {
		return 0, v, err
	}
	n, err := s.endAgentChains(ctx, c.tenant, []sessionChain{chain.sessionChain}, v.grant, s.now())
	if err == nil && n == 0 {
		res.AlreadyEnded = true
	}
	return n, v, err
}
