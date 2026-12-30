package sessiond

import (
	"context"
	"errors"
	"slices"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/kits/go/store"
)

// The two steps of the console (ADR 0111). Prepare shows what would end and seals exactly that into a handle; Confirm does what
// the handle holds. Both are operator's calls like any other (operatorCall) with the rules of the console on top (holdConsole),
// so Confirm rests on nothing that Prepare found out but the ids.
//
// Confirm ends no more than was shown. A sign-in, an agent session or an application that began after Prepare is not in the
// handle, and stays. A shown sign-in under which an application was signed in since would take that application with it, so it
// stays whole. The answer counts what is left, and the two steps again end it. One thing cannot be told apart: an application
// that is signed in between the last look and the delete of its sign-in ends with it, because nothing may outlive its sign-in.

const (
	// confirmAddr is the address kind of a sealed handle of the console.
	confirmAddr = "console-confirmation"
	// confirmLife is how long a handle works, and confirmUseKind the kind that says it has been used, which lives longer.
	confirmLife    = 5 * time.Minute
	confirmUseKind = "ConfirmationUse"
	// confirmChains bounds the applications of one handle, so that it stays small enough for a form of a page.
	confirmChains = 500
)

// twoSteps is the ask of a step of the console.
func twoSteps(a operatorAsk) operatorAsk {
	a.twoSteps = true
	return a
}

// sealConfirmation makes the handle of a Prepare for the operator of c and the person subject.
func (s *Service) sealConfirmation(ctx context.Context, c *operatorCall, subject string, h *sessionv2alpha1.Confirmation) (string, *timestamppb.Timestamp, error) {
	h.Action, h.Operator, h.Sid, h.Tenant, h.Subject = c.action.Name, c.operator, c.sid, c.tenant, subject
	h.ExpiresAt = timestamppb.New(s.now().Add(confirmLife))
	handle, err := s.sealHandle(ctx, confirmAddr, h)
	return handle, h.GetExpiresAt(), err
}

// useConfirmation opens the handle of a Confirm and uses it up: it was made for this action, operator, sign-in of theirs and
// person, a short time ago, and has not been used. Every refusal is the same answer. It is the last check before the action.
func (s *Service) useConfirmation(ctx context.Context, c *operatorCall, subject, handle string) (*sessionv2alpha1.Confirmation, error) {
	refuse := func(reason string) (*sessionv2alpha1.Confirmation, error) {
		return nil, s.refused(ctx, c, connect.CodeFailedPrecondition, "handle", reason)
	}
	h := &sessionv2alpha1.Confirmation{}
	item, err := flowOfCookie(confirmAddr, handle, h)
	if err == nil {
		err = s.keys.openFlows(ctx, item)
	}
	switch {
	case errors.Is(err, errNotOurs):
		return refuse(reasonConfirmation)
	case err != nil:
		return nil, unavailable("key", err)
	}
	if !equal(h.GetAction(), c.action.Name) || !equal(h.GetOperator(), c.operator) || !equal(h.GetSid(), c.sid) ||
		!equal(h.GetTenant(), c.tenant) || !equal(h.GetSubject(), subject) {
		return refuse(reasonConfirmation)
	}
	if !s.now().Before(h.GetExpiresAt().AsTime()) {
		return refuse(reasonExpired)
	}
	// Creating the item is the use: of two calls with one handle, one wins.
	err = s.sealed.createAll(ctx, "", nil, newSealed{
		kind: confirmUseKind, id: secretID(item.id), plain: true, value: &sessionv2alpha1.ConfirmationUse{Action: h.GetAction()},
	})
	switch {
	case errors.Is(err, store.ErrExists):
		return refuse(reasonReuse)
	case err != nil:
		return nil, unavailable("store", err)
	}
	return h, nil
}

// noStoreResponse is an answer that no cache keeps.
func noStoreResponse[T any](m *T) *connect.Response[T] {
	out := connect.NewResponse(m)
	out.Header().Set("Cache-Control", "no-store")
	return out
}

// ---- ending sign-ins, agent sessions and applications --------------------------------------------------------------------

// access is what gives a person access now: the live sign-ins, the live agent sessions, and the applications and devices that
// still renew. more says that a bound was reached or a sign-in could not be read, so there is more than this.
type access struct {
	signIns []*browserSession
	agents  []heldChain
	apps    []heldChain
	chains  []heldChain // every chain of the person, whether it still works or not
	more    bool
}

// accessOf reads what gives subject access.
func (s *Service) accessOf(ctx context.Context, tenant, subject string, life Lifetimes) (*access, error) {
	read, err := s.signInsOf(ctx, tenant, subject)
	if err != nil {
		return nil, err
	}
	chains, more, err := s.allChainsOf(ctx, tenant, subject)
	if err != nil {
		return nil, err
	}
	now := s.now()
	a := &access{signIns: listedSignIns(read.found, "", now, life), agents: liveAgents(chains, now), chains: chains, more: read.more || read.unreadable > 0 || more}
	for _, c := range ofClass(chains, chainClassHuman) {
		if now.Before(c.rec.GetEndsAt().AsTime()) && now.Before(c.rec.GetRefreshedAt().AsTime().Add(life.RefreshIdle)) {
			a.apps = append(a.apps, c)
		}
	}
	return a, nil
}

// PrepareEnd shows what of a person ConfirmEnd would end: everything, or one entry of a list. It shows what a list shows, so it
// needs the right to list as well, and is recorded as a list before it is answered.
func (s *Service) PrepareEnd(ctx context.Context, req *connect.Request[sessionv2alpha1.PrepareEndRequest]) (*connect.Response[sessionv2alpha1.PrepareEndResponse], error) {
	r, enter := req.Msg, s.asOperator(req.Header())
	c, err := enter(ctx, r.GetPerson(), twoSteps(operatorAsk{action: actionSessionEnd}))
	if err != nil {
		return nil, err
	}
	if !oneTarget(r) {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "session", reasonRequest)
	}
	l, err := enter(ctx, r.GetPerson(), twoSteps(operatorAsk{action: actionSessionList, verbs: []string{"get"}, ops: []string{"open"}}))
	if err != nil {
		return nil, err
	}
	subject, err := s.otherPerson(ctx, l)
	if err != nil {
		return nil, err
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("config", err)
	}
	has, err := s.accessOf(ctx, l.tenant, subject, life)
	if err != nil {
		return nil, err
	}
	ends := *has
	if !r.GetAll() {
		id, err := s.listedID(ctx, l, subject, r, r.GetAgent() != 0)
		switch {
		case errors.Is(err, errStaleList):
			return nil, s.refused(ctx, l, connect.CodeFailedPrecondition, "list", reasonRequest)
		case err != nil:
			return nil, err
		}
		if ends = has.only(id); len(ends.signIns)+len(ends.agents) == 0 {
			return nil, s.refused(ctx, l, connect.CodeNotFound, "session", reasonSessionEnded)
		}
	}
	res, h := has.show(&ends, s.now(), life)
	h.All = r.GetAll()
	if res.Handle, res.ExpiresAt, err = s.sealConfirmation(ctx, c, subject, h); err != nil {
		return nil, err
	}
	l.facts["listed"], l.facts["agents_listed"] = int64(len(res.GetSignIns())), int64(len(res.GetAgents()))
	if err := s.record(ctx, audited{action: l.action, tenant: l.tenant, subject: l.subject, policy: l.v.ref(), sluis: l.facts}); err != nil {
		return nil, err
	}
	return noStoreResponse(res), nil
}

// only is the one sign-in, with what is under it, or the one agent session of the id.
func (a *access) only(id string) access {
	out := access{chains: a.chains}
	for _, o := range a.signIns {
		if o.id == id {
			out.signIns = append(out.signIns, o)
		}
	}
	for _, c := range a.agents {
		if c.id == id {
			out.agents = append(out.agents, c)
		}
	}
	return out
}

// show is what the operator is told of ends, a part of a, and the content of the handle, which names the same. A handle has
// bounds: what does not fit is in neither of the two and stays.
func (a *access) show(ends *access, now time.Time, life Lifetimes) (*sessionv2alpha1.PrepareEndResponse, *sessionv2alpha1.Confirmation) {
	res, h := &sessionv2alpha1.PrepareEndResponse{More: a.more}, &sessionv2alpha1.Confirmation{}
	under, apps := bySession(ofClass(a.chains, chainClassHuman)), appsBySession(a.apps, now, life)
	room := confirmChains
	shown := map[string]bool{}
	for _, o := range ends.signIns {
		if len(h.SignIns) == sessionsShown || len(under[o.id]) > room {
			continue
		}
		e := &sessionv2alpha1.ConfirmedSignIn{Id: o.id}
		// A chain that is past its limits ends with its sign-in as well. It works no more, so nobody is told of it.
		for _, c := range under[o.id] {
			e.Chains = append(e.Chains, c.id)
		}
		room -= len(e.Chains)
		shown[o.id] = true
		h.SignIns = append(h.SignIns, e)
		res.SignIns = append(res.SignIns, signInEntry(o, apps[o.id], life))
	}
	for _, c := range ends.agents[:min(len(ends.agents), agentsShown)] {
		h.Agents = append(h.Agents, c.id)
		res.Agents = append(res.Agents, agentEntry(c))
	}
	live := map[string]bool{}
	for _, o := range a.signIns {
		live[o.id] = true
	}
	// An application under a sign-in that does not fit stays with it. One under no live sign-in is shown by itself.
	for _, c := range ends.apps {
		if live[c.session] || room == 0 {
			continue
		}
		room--
		h.Chains = append(h.Chains, c.id)
		res.Applications = append(res.Applications, applicationEntry(appUse{client: c.clientID, refreshed: c.rec.GetRefreshedAt().AsTime()}))
	}
	for _, c := range a.apps {
		if shown[c.session] || slices.Contains(h.Chains, c.id) {
			res.ApplicationsEnd++
		} else {
			res.ApplicationsStay++
		}
	}
	res.SignInsStay = uint32(len(a.signIns) - len(h.SignIns)) //nolint:gosec // a part of a bounded reading
	res.AgentsStay = uint32(len(a.agents) - len(h.Agents))    //nolint:gosec // a part of a bounded reading
	return res, h
}

// ConfirmEnd ends what PrepareEnd showed, and nothing else.
func (s *Service) ConfirmEnd(ctx context.Context, req *connect.Request[sessionv2alpha1.ConfirmEndRequest]) (*connect.Response[sessionv2alpha1.ConfirmEndResponse], error) {
	c, err := s.asOperator(req.Header())(ctx, req.Msg.GetPerson(),
		twoSteps(operatorAsk{action: actionSessionEnd, verbs: []string{"delete"}, ops: []string{"open"}}))
	if err != nil {
		return nil, err
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	h, err := s.useConfirmation(ctx, c, subject, req.Msg.GetHandle())
	if err != nil {
		return nil, err
	}
	c.facts["all"] = h.GetAll()
	n, agents, kept, v, err := s.endConfirmed(ctx, c, subject, h)
	if err == nil && kept > 0 {
		err = errNotAll // the record says so too
	}
	res := &sessionv2alpha1.ConfirmEndResponse{
		SignInsEnded: uint32(n.sessions), ApplicationsEnded: uint32(n.chains), AgentSessionsEnded: uint32(agents), Left: uint32(kept), //nolint:gosec // bounded by the handle
	}
	if res.Incomplete, err = s.recordEnd(ctx, c, n, agents, v, err); err != nil {
		return nil, err
	}
	if h.GetAll() {
		// What the person has now, whether it was there at PrepareEnd or not. A reading that fails hides no ending: the
		// operator is told to look again.
		life, err := s.opts.Config.Lifetimes(ctx)
		if err != nil {
			res.Incomplete = true
			return noStoreResponse(res), nil //nolint:nilerr // what ended has ended, and incomplete says that not all is known
		}
		has, err := s.accessOf(ctx, c.tenant, subject, life)
		if err != nil {
			res.Incomplete = true
			return noStoreResponse(res), nil //nolint:nilerr // as above
		}
		res.Left, res.Incomplete = uint32(len(has.signIns)+len(has.agents)+len(has.apps)), res.Incomplete || has.more //nolint:gosec // a bounded reading
	}
	return noStoreResponse(res), nil
}

// endConfirmed ends what h names, as it is now. kept is how many shown sign-ins stay because an application that was not shown
// is under them.
func (s *Service) endConfirmed(ctx context.Context, c *operatorCall, subject string, h *sessionv2alpha1.Confirmation) (n endedCount, agents, kept int, v *verdict, err error) {
	grant := s.operatorGrant(c)
	for _, o := range h.GetSignIns() {
		if err := roomLeft(ctx); err != nil {
			return n, agents, kept, v, err
		}
		exists, chains, reason := s.listedSignIn(ctx, c.tenant, subject, o.GetId())
		switch {
		case reason != "":
			return n, agents, kept, v, unavailable("store", errors.New("sessiond: a shown sign-in cannot be read"))
		case !exists && len(chains) == 0:
			continue // it has ended by itself
		case slices.ContainsFunc(chains, func(ch sessionChain) bool { return !slices.Contains(o.GetChains(), ch.id) }):
			kept++
			continue
		}
		m, got, err := s.endSignIn(ctx, c.tenant, subject, o.GetId(), chains, grant, s.now())
		n.sessions += m.sessions
		n.chains += m.chains
		if got != nil {
			v = got
		}
		if err != nil {
			return n, agents, kept, v, err
		}
	}
	if len(h.GetChains())+len(h.GetAgents()) == 0 {
		return n, agents, kept, v, nil
	}
	all, _, err := s.allChainsOf(ctx, c.tenant, subject)
	if err != nil {
		return n, agents, kept, v, err
	}
	for _, ch := range all {
		agent := ch.agent
		if named := h.GetChains(); !agent && !slices.Contains(named, ch.id) || agent && !slices.Contains(h.GetAgents(), ch.id) {
			continue
		}
		if err := roomLeft(ctx); err != nil {
			return n, agents, kept, v, err
		}
		got, err := grant(ctx)
		if got != nil {
			v = got
		}
		if err != nil {
			return n, agents, kept, v, err
		}
		one := []sessionChain{ch.sessionChain}
		if agent {
			m, err := s.endAgentChains(ctx, c.tenant, one, got.grant, s.now())
			agents += m
			if err != nil {
				return n, agents, kept, v, err
			}
			continue
		}
		m, err := s.endChains(ctx, c.tenant, one, got.grant, s.now())
		n.chains += m
		if err != nil {
			return n, agents, kept, v, err
		}
	}
	return n, agents, kept, v, nil
}

// ---- a hold -------------------------------------------------------------------------------------------------------------

// PrepareHold seals the hold of a person, with its reason. It reads nothing about the person and changes nothing, so it leaves
// no record of its own when it is allowed; policy records its decision.
func (s *Service) PrepareHold(ctx context.Context, req *connect.Request[sessionv2alpha1.PrepareHoldRequest]) (*connect.Response[sessionv2alpha1.PrepareHoldResponse], error) {
	c, err := s.asOperator(req.Header())(ctx, req.Msg.GetPerson(), twoSteps(holdAsk))
	if err != nil {
		return nil, err
	}
	if !validHoldReason(req.Msg.GetReason()) {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "reason", reasonRequest)
	}
	subject, err := s.personButNotSelf(ctx, c)
	if err != nil {
		return nil, err
	}
	res := &sessionv2alpha1.PrepareHoldResponse{}
	if res.Handle, res.ExpiresAt, err = s.sealConfirmation(ctx, c, subject, &sessionv2alpha1.Confirmation{Reason: req.Msg.GetReason()}); err != nil {
		return nil, err
	}
	return noStoreResponse(res), nil
}

// ConfirmHold places the hold that PrepareHold sealed.
func (s *Service) ConfirmHold(ctx context.Context, req *connect.Request[sessionv2alpha1.ConfirmHoldRequest]) (*connect.Response[sessionv2alpha1.ConfirmHoldResponse], error) {
	c, err := s.asOperator(req.Header())(ctx, req.Msg.GetPerson(), twoSteps(holdAsk))
	if err != nil {
		return nil, err
	}
	subject, err := s.personButNotSelf(ctx, c)
	if err != nil {
		return nil, err
	}
	h, err := s.useConfirmation(ctx, c, subject, req.Msg.GetHandle())
	if err != nil {
		return nil, err
	}
	already, missing, err := s.holdNow(ctx, c, subject, h.GetReason())
	if err != nil {
		return nil, err
	}
	return noStoreResponse(&sessionv2alpha1.ConfirmHoldResponse{AlreadyHeld: already, RecordMissing: missing}), nil
}

// ---- a passkey ----------------------------------------------------------------------------------------------------------

// PrepareRemovePasskey shows the passkey that ConfirmRemovePasskey would remove. It shows what the list of the passkeys shows, so
// it needs that right as well, and is recorded as that list before it is answered.
func (s *Service) PrepareRemovePasskey(ctx context.Context, req *connect.Request[sessionv2alpha1.PrepareRemovePasskeyRequest]) (*connect.Response[sessionv2alpha1.PrepareRemovePasskeyResponse], error) {
	enter := s.asOperator(req.Header())
	c, err := enter(ctx, req.Msg.GetPerson(), twoSteps(passkeyRemoveAsk))
	if err != nil {
		return nil, err
	}
	l, err := enter(ctx, req.Msg.GetPerson(), twoSteps(operatorAsk{action: actionPersonPasskeys, verbs: []string{"list"}, ops: []string{"open"}}))
	if err != nil {
		return nil, err
	}
	subject, p, stay, err := s.passkeyToRemove(ctx, c, req.Msg.GetPasskey())
	if err != nil {
		return nil, err
	}
	res := &sessionv2alpha1.PrepareRemovePasskeyResponse{Passkey: passkeyEntry(p), PasskeysStay: stay}
	if res.Handle, res.ExpiresAt, err = s.sealConfirmation(ctx, c, subject, &sessionv2alpha1.Confirmation{Passkey: p.id}); err != nil {
		return nil, err
	}
	if err := s.pseudonym(ctx, l, "person", subjectPerson, subject); err != nil {
		return nil, err
	}
	l.facts["listed"] = int64(1)
	if err := s.record(ctx, audited{action: l.action, tenant: l.tenant, subject: l.subject, policy: l.v.ref(), sluis: l.facts}); err != nil {
		return nil, err
	}
	return noStoreResponse(res), nil
}

// ConfirmRemovePasskey removes the passkey that PrepareRemovePasskey showed.
func (s *Service) ConfirmRemovePasskey(ctx context.Context, req *connect.Request[sessionv2alpha1.ConfirmRemovePasskeyRequest]) (*connect.Response[sessionv2alpha1.ConfirmRemovePasskeyResponse], error) {
	c, err := s.asOperator(req.Header())(ctx, req.Msg.GetPerson(), twoSteps(passkeyRemoveAsk))
	if err != nil {
		return nil, err
	}
	subject, err := s.personButNotSelf(ctx, c)
	if err != nil {
		return nil, err
	}
	h, err := s.useConfirmation(ctx, c, subject, req.Msg.GetHandle())
	if err != nil {
		return nil, err
	}
	list, err := s.passkeysOf(ctx, c.tenant, subject)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(p stored) bool { return p.id == h.GetPasskey() })
	if i < 0 {
		return nil, s.refused(ctx, c, connect.CodeNotFound, "passkey", reasonPasskeyUnknown)
	}
	incomplete, err := s.removeNow(ctx, c, subject, list[i])
	if err != nil {
		return nil, err
	}
	return noStoreResponse(&sessionv2alpha1.ConfirmRemovePasskeyResponse{
		Passkey: h.GetPasskey(), Incomplete: incomplete, Left: uint32(len(list) - 1), //nolint:gosec // a listing has at most passkeyPage items
	}), nil
}
