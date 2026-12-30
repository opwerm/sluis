package sessiond

import (
	"context"
	"errors"
	"slices"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/kits/go/store"
)

// The two steps of the console (ADR 0111). Prepare shows what would end and seals that into a handle; Confirm does what the handle
// holds. Both are operator's calls like any other (operatorCall) with the rules of the console on top (holdConsole), so Confirm
// rests on nothing that Prepare found out but the ids.
//
// A browser sign-in that was shown ends whole, with every application under it: also one that began after Prepare, and one of more
// than Prepare reads. Otherwise whoever has the browser would save the sign-in by one more application between the two steps, and
// nothing may outlive its sign-in anyway. The answer and the record say how many of them had not been shown. What stands by
// itself is ended by its own id: another browser sign-in, an agent session, or an application under no shown sign-in that began
// after Prepare is not in the handle, stays, and is counted as left.
//
// Every reading here is linearizable: the listings ask for it, and a Get is.

const (
	// confirmAddr is the address kind of a sealed handle of the console.
	confirmAddr = "console-confirmation"
	// confirmLife is how long a handle works, and confirmUseKind the kind that says it has been used, which lives longer.
	confirmLife    = 5 * time.Minute
	confirmUseKind = "ConfirmationUse"
	// confirmChains bounds the applications that one handle names, so that it stays small enough for a form of a page. Those under
	// a shown sign-in are not named.
	confirmChains = 500
	// confirmBatch is how many applications of a sign-in end between two looks at the time that is left.
	confirmBatch = 20
)

// twoSteps is the ask of a step of the console.
func twoSteps(a operatorAsk) operatorAsk {
	a.atConsole = true
	return a
}

// sealConfirmation makes the handle of a Prepare for the operator of c and the person subject.
func (s *Service) sealConfirmation(ctx context.Context, c *operatorCall, subject string, h *sessionv2alpha1.Confirmation) (string, *timestamppb.Timestamp, error) {
	h.Action, h.Operator, h.Sid, h.Tenant, h.Subject = c.action.Name, c.operator, c.sid, c.tenant, subject
	now := s.now()
	h.ShownAt, h.ExpiresAt = timestamppb.New(now), timestamppb.New(now.Add(confirmLife))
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
	read    signIns       // the reading behind signIns
	ended   []endedSignIn // only in what is to end: a sign-in that is gone, with the applications under it that are left
}

// accessOf reads what gives subject access, the chains first: endedSignIns needs the sign-ins as they are after that.
func (s *Service) accessOf(ctx context.Context, tenant, subject string, life Lifetimes) (*access, error) {
	chains, more, err := s.allChainsOf(ctx, tenant, subject)
	if err != nil {
		return nil, err
	}
	read, err := s.signInsOf(ctx, tenant, subject)
	if err != nil {
		return nil, err
	}
	now := s.now()
	return &access{
		signIns: listedSignIns(read.found, "", now, life), agents: liveAgents(chains, now), apps: workingApps(chains, now, life),
		chains: chains, more: read.more || read.unreadable > 0 || more, read: read,
	}, nil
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
	if r.GetAll() {
		// The ended ones have the room that the live ones leave. The applications of one that does not fit are shown by themselves.
		if ends.ended, _, err = s.endedSignIns(ctx, l.tenant, has.read, has.apps, sessionsShown-len(has.signIns)); err != nil {
			return nil, err
		}
	} else {
		id, err := s.listedID(ctx, l, subject, r, r.GetAgent() != 0)
		switch {
		case errors.Is(err, errStaleList):
			return nil, s.refused(ctx, l, connect.CodeFailedPrecondition, "list", reasonRequest)
		case err != nil:
			return nil, err
		}
		if ends, err = s.target(ctx, l.tenant, subject, id, r.GetAgent() != 0, life, has); err != nil {
			return nil, err
		}
		if len(ends.signIns)+len(ends.agents)+len(ends.ended) == 0 {
			return nil, s.refused(ctx, l, connect.CodeNotFound, "session", reasonSessionEnded)
		}
		has.with(&ends)
	}
	res, h := has.show(&ends, s.now(), life, s.clientNames(ctx))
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

// target is the one sign-in or agent session of the id, and nothing when it is over. It is read by itself, so that a person with
// more than one reading takes cannot hide it. A sign-in that is gone is over when no application is left under it: has is the
// reading of the person, and one that is not whole cannot say so.
func (s *Service) target(ctx context.Context, tenant, subject, id string, agent bool, life Lifetimes, has *access) (access, error) {
	var (
		out    access
		reason string
		now    = s.now()
	)
	if agent {
		var c *heldChain
		if c, reason = s.listedAgent(ctx, tenant, subject, id); c != nil {
			out.agents = liveAgents([]heldChain{*c}, now)
		}
	} else {
		var o *browserSession
		o, reason = s.signInByID(ctx, tenant, subject, id)
		switch i := slices.IndexFunc(has.apps, func(c heldChain) bool { return c.session == id }); {
		case o != nil:
			out.signIns = listedSignIns([]*browserSession{o}, "", now, life)
		case reason != "":
		case i >= 0:
			out.ended = []endedSignIn{{id: id, started: has.apps[i].rec.GetStartedAt().AsTime()}}
		case has.more:
			out.ended = []endedSignIn{{id: id}}
		}
	}
	if reason == reasonIncomplete {
		return out, refusal.New(connect.CodeUnavailable, "store", "")
	}
	return out, nil
}

// with adds what a bound of the reading left out.
func (a *access) with(target *access) {
	for _, o := range target.signIns {
		if !slices.ContainsFunc(a.signIns, func(x *browserSession) bool { return x.id == o.id }) {
			a.signIns = append(a.signIns, o)
		}
	}
	for _, c := range target.agents {
		if !slices.ContainsFunc(a.agents, func(x heldChain) bool { return x.id == c.id }) {
			a.agents = append(a.agents, c)
		}
	}
}

// show is what the operator is told of ends, a part of a, and the content of the handle, which names the same. A handle has
// bounds: what does not fit is in neither of the two and stays. One target always fits.
func (a *access) show(ends *access, now time.Time, life Lifetimes, clients clientNames) (*sessionv2alpha1.PrepareEndResponse, *sessionv2alpha1.Confirmation) {
	res, h := &sessionv2alpha1.PrepareEndResponse{More: a.more}, &sessionv2alpha1.Confirmation{}
	under, working, apps := bySession(ofClass(a.chains, chainClassHuman)), bySession(a.apps), appsBySession(a.apps, now, life)
	room := confirmChains
	shown := map[string]bool{}
	add := func(id string, e *sessionsv2alpha1.SignIn) {
		shown[id] = true
		// A chain that is past its limits ends with its sign-in as well. It works no more, so nobody is told of it, now or as one
		// that was not shown.
		h.SignIns = append(h.SignIns, &sessionv2alpha1.ConfirmedSignIn{Id: id, Applications: uint32(len(under[id]))}) //nolint:gosec // a part of a bounded reading
		res.SignIns = append(res.SignIns, &sessionv2alpha1.EndingSignIn{SignIn: e, Applications: e.GetApplicationSessions()})
	}
	for _, o := range ends.signIns[:min(len(ends.signIns), sessionsShown)] {
		add(o.id, signInEntry(o, apps[o.id], len(working[o.id]), life, clients))
	}
	res.SignInsStay = uint32(len(a.signIns) - len(h.SignIns)) //nolint:gosec // as above
	for _, o := range ends.ended {
		add(o.id, endedEntry(o, apps[o.id], len(working[o.id]), clients))
	}
	for _, c := range ends.agents[:min(len(ends.agents), agentsShown)] {
		h.Agents = append(h.Agents, c.id)
		res.Agents = append(res.Agents, agentEntry(c, clients))
	}
	live := map[string]bool{}
	for _, o := range a.signIns {
		live[o.id] = true
	}
	// An application under a live sign-in that does not fit stays with it. One that is under no live sign-in and none that is shown
	// is shown by itself.
	for _, c := range ends.apps {
		if live[c.session] || shown[c.session] || room == 0 {
			continue
		}
		room--
		h.Chains = append(h.Chains, c.id)
		res.Applications = append(res.Applications, applicationEntry(appUse{client: c.clientID, refreshed: c.rec.GetRefreshedAt().AsTime()}, clients))
	}
	for _, c := range a.apps {
		if shown[c.session] || slices.Contains(h.Chains, c.id) {
			res.ApplicationsEnd++
		} else {
			res.ApplicationsStay++
		}
	}
	res.AgentsStay = uint32(len(a.agents) - len(h.Agents)) //nolint:gosec // a part of a bounded reading
	if d := tokensWork(res, life); d > 0 {
		res.TokensWorkFor = durationpb.New(d)
	}
	return res, h
}

// tokensWork is how long a token that was made just before the ending of res works at most. A cap of one client or resource can only
// make it shorter, and so does everything that an exchange makes of it.
func tokensWork(res *sessionv2alpha1.PrepareEndResponse, life Lifetimes) time.Duration {
	var d time.Duration
	if len(res.GetSignIns())+len(res.GetApplications()) > 0 {
		d = max(life.IDToken, life.AccessToken)
	}
	if len(res.GetAgents()) > 0 {
		d = max(d, life.AgentAccessToken)
	}
	return d
}

// ConfirmEnd ends what PrepareEnd showed, each sign-in with everything under it.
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
	done, err := s.endConfirmed(ctx, c, subject, h)
	c.facts["chains_not_shown"] = int64(done.notShown)
	res := &sessionv2alpha1.ConfirmEndResponse{
		SignInsEnded: uint32(done.n.sessions), ApplicationsEnded: uint32(done.n.chains), AgentSessionsEnded: uint32(done.agents), //nolint:gosec // bounded by what one request can delete
		ApplicationsNotShown: uint32(done.notShown), //nolint:gosec // as above
	}
	if res.Incomplete, err = s.recordEnd(ctx, c, done.n, done.agents, done.v, err); err != nil {
		return nil, err
	}
	if !h.GetAll() && res.Incomplete {
		res.Left = 1 // the one entry has not ended whole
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

// confirmedEnd is what a Confirm has ended, by the verdict v. notShown are those of n.chains that Prepare had not shown.
type confirmedEnd struct {
	n        endedCount
	agents   int
	notShown int
	v        *verdict
}

// endConfirmed ends what h names, as it is now, and errNotAll says that something of it is left. The sign-ins go first, all of
// them: from then on nothing begins under one and no application of it renews (sessionAlive). What is left when the time runs out
// has only the token that is out, which works until it ends and can be exchanged while its chain is there. Then come the agent
// sessions, which last longest, and the applications.
//
// A redemption that found the sign-in alive before the delete can write its chain after the last reading. It then finds the
// sign-in gone, ends that chain itself and gives no token (endedMeanwhile), and the chain is in no number of the answer.
func (s *Service) endConfirmed(ctx context.Context, c *operatorCall, subject string, h *sessionv2alpha1.Confirmation) (done confirmedEnd, err error) {
	ask := s.operatorGrant(c)
	// use takes the grant for the next delete, while there is time for one.
	use := func() ([]byte, error) {
		if err := roomLeft(ctx); err != nil {
			return nil, err
		}
		got, err := ask(ctx)
		if got != nil {
			done.v = got
		}
		if err != nil {
			return nil, err
		}
		return got.grant, nil
	}
	var skipped bool // an item that was the person's is not now, or does not open: it is left alone
	shown := map[string]int{}
	for _, o := range h.GetSignIns() {
		grant, err := use()
		if err != nil {
			return done, err
		}
		bs, reason := s.signInByID(ctx, c.tenant, subject, o.GetId())
		switch {
		case reason == reasonDenied:
			skipped = true
			continue
		case reason != "":
			return done, refusal.New(connect.CodeUnavailable, "store", "")
		case bs != nil:
			deleted, err := s.deleteBrowserSession(ctx, c.tenant, o.GetId(), bs.version, grant)
			if err != nil {
				return done, err
			}
			if deleted {
				done.n.sessions++
			}
		}
		shown[o.GetId()] = int(o.GetApplications())
	}
	for _, class := range []string{chainClassAgent, chainClassHuman} {
		ids, end, count := h.GetAgents(), s.endAgentChains, &done.agents
		if class == chainClassHuman {
			ids, end, count = h.GetChains(), s.endChains, &done.n.chains
		}
		for _, id := range ids {
			grant, err := use()
			if err != nil {
				return done, err
			}
			ch, reason := s.chainByID(ctx, c.tenant, subject, id, class)
			switch {
			case reason == reasonDenied:
				skipped = true
				continue
			case reason != "":
				return done, refusal.New(connect.CodeUnavailable, "store", "")
			case ch == nil:
				continue // it has ended by itself
			}
			n, err := end(ctx, c.tenant, []sessionChain{ch.sessionChain}, grant, s.now())
			*count += n
			if err != nil {
				return done, err
			}
		}
	}
	if err := s.endUnder(ctx, c.tenant, subject, shown, h.GetShownAt().AsTime(), use, &done); err != nil {
		return done, err
	}
	if skipped {
		return done, errNotAll
	}
	return done, nil
}

// endUnder ends every application under the sign-ins of shown, which are gone already. shown says how many Prepare read under each,
// at the time at. The index is read to its last page, however many there are, and again until a whole reading finds none: one that
// was being signed in at the delete of its sign-in is found then.
func (s *Service) endUnder(ctx context.Context, tenant, subject string, shown map[string]int, at time.Time, use func() ([]byte, error), done *confirmedEnd) error {
	if len(shown) == 0 {
		return nil
	}
	ix, err := s.chainIndex(ctx, subject)
	if err != nil {
		return unavailable("key", err)
	}
	older, newer := map[string]int{}, 0
	alone := done.n.chains // those that stand by themselves, which were all shown
	defer func() {
		// One that began after Prepare was not shown, and of the older ones those past the number that it read.
		done.notShown = newer
		for id, n := range older {
			done.notShown += max(0, n-shown[id])
		}
		done.notShown = min(done.notShown, done.n.chains-alone)
	}()
	for range endPasses {
		found, token := false, ""
		for {
			if err := roomLeft(ctx); err != nil {
				return err
			}
			items, next, err := s.chains.List(ctx, tenant, store.ByIndex(indexBySubject, ix), store.PageSize(chainPage), store.PageToken(token), store.Linearizable())
			if err != nil {
				return unavailable("store", err)
			}
			var under []heldChain
			for _, it := range items {
				c := it.Value
				if _, ok := shown[c.GetBrowserSession()]; ok && c.GetClass() == chainClassHuman && equal(c.GetSubject(), subject) {
					under = append(under, heldChain{sessionChain: listedChain(it), session: c.GetBrowserSession(), rec: c})
				}
			}
			for batch := range slices.Chunk(under, confirmBatch) {
				found = true
				grant, err := use()
				if err != nil {
					return err
				}
				chains := make([]sessionChain, len(batch))
				for i, c := range batch {
					chains[i] = c.sessionChain
					if firstToken(c.rec).After(at) {
						newer++
					} else {
						older[c.session]++
					}
				}
				n, err := s.endChains(ctx, tenant, chains, grant, s.now())
				done.n.chains += n
				if err != nil {
					return err
				}
			}
			if token = next; token == "" {
				break
			}
		}
		if !found {
			return nil
		}
	}
	return errNotAll
}

// firstToken is when an application got its first token, as far as the chain says it. Its started_at is the start of the sign-in, and
// refreshed_at is stamped with the first token and moved by each renewal: of a chain that has renewed only the former is known.
func firstToken(c *sessionv2alpha1.SessionChain) time.Time {
	if c.GetGeneration() == 0 {
		return c.GetRefreshedAt().AsTime()
	}
	return c.GetStartedAt().AsTime()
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
