package keyd

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/store"
)

// The change of a data key, which root on a node starts (ADR 0047, ADR 0115; `sluis key rotate`): the key of a KV store, of a program,
// or a key that seals named by its purpose, with the tenant for a tenant's. It makes the next generation and nothing else: a seal uses it
// from then on (generationOf), and the older generations keep their wraps, because a value that is still sealed under one of them would be
// lost with it. What moves older values is the actor that writes them: `kv` for a store (Rewrap of KvService), a program for its own. An
// older generation is taken away by a call of its own (retire.go): key@ cannot see whether a value uses it.

// The reasons of a refused rotation, both failed_precondition.
const (
	reasonNoKey      = "no-key"     // there is no key of that name, purpose or tenant yet, or there is no such one
	reasonGeneration = "generation" // the generation asked for is neither the newest one nor the next
)

// keyNamer is a request of the admin socket that names one data key.
type keyNamer interface {
	GetStore() string
	GetProgramKey() string
	GetPurpose() string
	GetTenant() string
}

// rotated is whose key the request names: one KV store, one key of a program, or one data key by its purpose. The rules are those of an
// entry of least_generations (leastOwner), so that every key that can be rotated can be named by the plan. When there is no such key,
// reason and path say which field is wrong, and of is what the refusal is audited under.
func rotated(m keyNamer) (of owner, reason, path string) {
	of, at, rule := leastOwner(&configv2alpha1.LeastGeneration{Store: m.GetStore(), ProgramKey: m.GetProgramKey(), Purpose: m.GetPurpose(), Tenant: m.GetTenant()})
	if rule == "" {
		return of, "", ""
	}
	asked := owner{purpose: secretPurpose} // a refused request with no purpose is audited under the purpose of a KV store
	if m.GetPurpose() != "" {
		asked.purpose = m.GetPurpose() // refuseFor takes it in the form of a name only (safeName)
	}
	switch at {
	case ".purpose":
		return asked, reasonPurpose, "purpose"
	case ".tenant":
		return asked, reasonTenant, "tenant"
	}
	return asked, reasonSchema, namedBy(m.GetProgramKey(), m.GetPurpose())
}

// namedBy is the field of a request that says which key is meant: the one of a program, a purpose, or else the store.
func namedBy(program, purpose string) string {
	switch {
	case program != "":
		return "program_key"
	case purpose != "":
		return "purpose"
	}
	return "store"
}

// RotateStoreKey makes the next generation of one data key (rotated). It is made above each generation that this node
// has opened and above the least one of the KeyPlan, but not above one that is too far above the others (maxGenerationStep). When
// every number that the nodes would take has an item already, none is made: a higher least generation is the way out.
// Of one that only another node has opened, this node may know nothing: the node that refuses to seal is the one to ask. One whose item stands
// above the new generation is in the answer, because the rotation is not finished then, or another node may seal under it until it starts again (standAbove).
//
// A key of which there is no generation is not made, unless least_generations of the KeyPlan names it. A key of no tenant is also made
// when this process has opened one that is gone. A tenant's key is not: the tenant may have been erased, and only an entry for exactly
// that key lets this call make it with no grant, on the word of root and of the reviewed plan.
//
// It is refused while the KeyPlan does not list this node: the new key would have no wrap that this node opens. Every
// listed recipient has its key in the plan, so the new key opens for all of them.
func (s *Server) RotateStoreKey(ctx context.Context, req *connect.Request[keyv2alpha1.RotateStoreKeyRequest]) (*connect.Response[keyv2alpha1.RotateStoreKeyResponse], error) {
	want := req.Msg.GetGeneration()
	of, wrong, field := rotated(req.Msg)
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuseFor(ctx, adminCaller, "rotate-store-key", of.purpose, of, code, reason, path)
	}
	if wrong != "" {
		return nil, refuse(connect.CodeInvalidArgument, wrong, field)
	}
	// One at a time, so that the second of two calls sees what the first one made.
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()

	// The writes and the fact do not stop with the caller.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	set, err := s.recipients(wctx)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	for _, ev := range set.events {
		s.audit(wctx, ev)
	}
	if !set.self {
		slog.Warn("no new key is made: this node's pair is not in the KeyPlan recipients", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope(), "pair_label", s.pairLabel)
		return nil, refuse(connect.CodeFailedPrecondition, reasonRecipient, "keyplan.recipients")
	}
	// Read before the listing: a generation that another node made meanwhile, and that this one opened, is the next one and not one to
	// go above.
	least := s.leastOf(of)
	items, err := s.listWraps(wctx, of.tenant, of.purpose, store.Linearizable())
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	newest, exists, opens, err := s.newestOpened(wctx, of, items, set.makers)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonWrap, "")
	}
	if !exists && (least == 0 || of.tenant != "" && s.plannedLeast(of) == 0) {
		return nil, refuse(connect.CodeFailedPrecondition, reasonNoKey, namedBy(req.Msg.GetProgramKey(), req.Msg.GetPurpose()))
	}
	if !opens {
		// The number of an item is no reason to go above it: it may leave no room for the next ones.
		if least == 0 {
			slog.Warn("no new generation is made: this node opens none of the key", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope())
			return nil, refuse(connect.CodeUnavailable, reasonWrap, "")
		}
		newest = 0
	}
	already := want == newest && newest >= least
	var unread error // the listing after the write failed
	if !already {
		// Above each generation that there was: the number of one that is gone does not come back with another key.
		next := nextGeneration(items, of, max(newest, least))
		if next == 0 || (want != 0 && want != next) {
			return nil, refuse(connect.CodeFailedPrecondition, reasonGeneration, "generation")
		}
		newest = next // no more than one step above what the other nodes take, so they take it too
		made, err := s.makeGeneration(wctx, keyRef{tenant: of.tenant, purpose: of.purpose, generation: newest, store: of.store, program: of.program})
		if err != nil {
			reason := reasonStore
			if r, ok := refusal.Reason(err); ok {
				reason = r
			} else if errors.Is(err, errNotWrapped) {
				reason = reasonWrap
			}
			return nil, refuse(connect.CodeUnavailable, reason, "")
		}
		already = !made
		s.cache.raise(of, newest)
		// Listed again: what came while this call ran is not in the listing from before the write.
		items, unread = s.listWraps(wctx, of.tenant, of.purpose, store.Linearizable())
	}
	s.cache.putNewest(of, newest)
	peer, _ := adminPeerOf(ctx)
	out := &keyv2alpha1.RotateStoreKeyResponse{Generation: newest, Already: already}
	if unread != nil {
		// The generation stands, so this is no refusal: a repeat would make one more. The answer says that nobody looked.
		slog.Error("the new generation is made, but the store could not be read after it: nobody knows if another one stands above it. Ask again for the same number",
			"purpose", of.purpose, "tenant", of.tenant, "key", of.scope(), "generation", newest, "err", unread)
	} else {
		out.Above, out.Far = standAbove(items, of, newest)
		out.Finished = out.Above == 0 // said in words of its own: an answer of a release that does not look says nothing
		_, retirable := retirementOf(of)
		out.Undated = retirable && undated(items, of, newest)
	}
	fields := map[string]any{"generation": int64(newest), "already": already, "node": s.cfg.Node, "peer_uid": int64(peer)}
	if out.Far != 0 {
		slog.Error("a generation stands more than 1024 above the new one. This node passes it over, and so does every node that starts. One that runs may seal under it: "+
			"ask each one for the new generation, and restart the one that refuses. Do not put the number into the KeyPlan", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope(), "generation", newest, "far", out.Far)
	}
	if out.Above != 0 {
		fields["above"] = int64(out.Above)
		slog.Error("a rotation is not finished: a generation that this rotation did not go above stands above the new one, and the nodes that open it seal under it. "+
			"Put its number into least_generations of the KeyPlan, and rotate again directly after", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope(), "generation", newest, "above", out.Above)
	}
	// The new key stands whatever the audit transport does, and the answer says when its fact is not durable.
	if of.scope() == "" {
		fields["purpose"] = of.purpose // a key of the boundary or of a tenant: the tenant is that of the record
	}
	out.Audited = s.auditBlocking(wctx, Event{Action: ActionStoreKeyRotate, Tenant: of.tenant, BestEffort: true, Fields: withScope(fields, of)}) == nil
	slog.Warn("a data key was rotated", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope(), "generation", newest, "already", already, "peer_uid", peer, "audited", out.Audited)
	return connect.NewResponse(out), nil
}

// undated says that the item of the key of the generation is there and has no time of making.
func undated(items []wrapItem, of owner, generation uint32) bool {
	id := keyItemID(keyRef{purpose: of.purpose, generation: generation, store: of.store, program: of.program})
	return slices.ContainsFunc(items, func(it wrapItem) bool { return it.ID == id && it.Wrap.GetMadeAt() == nil })
}

// standAbove says what has anything in the store above the newest generation, 0 when there is nothing.
//
// above is the highest one by one step at most. This node does not open it, it was too far above the newest one before the rotation, or it
// came while the rotation ran. Another node may open it, and wraps it for this one at its next pass: then both seal under it again, and it may be the key of a withdrawn
// node. The rotation is not refused for it: an item alone stops none.
//
// far is the lowest one that is further up. A node that starts passes it over. One that has opened it, when there was one between the two, is
// held to it until it starts again (openedOf), whatever is made below it.
func standAbove(items []wrapItem, of owner, newest uint32) (above, far uint32) {
	for ref := range wrapsByKey(of.tenant, items) {
		switch g := ref.generation; {
		case ref.owner() != of || g <= newest:
		case withinStep(g, newest):
			above = max(above, g)
		case far == 0 || g < far:
			far = g
		}
	}
	return above, far
}

// closedTries is how many generations that do not open one rotation passes over. The next call goes on with the rest.
const closedTries = 16

// newestOpened is the newest generation of a key that this node opens, tried now: a rotation goes on from a key that it knows, and not
// from the number of an item. exists says that there is any, and opens that this one opens.
func (s *Server) newestOpened(ctx context.Context, of owner, items []wrapItem, makers map[string]*wrap.PairPublic) (newest uint32, exists, opens bool, err error) {
	for range closedTries {
		newest, exists = s.newestGenerations(ctx, of.tenant, items, makers)[of]
		if !exists {
			return 0, false, false, nil
		}
		if newest == 0 {
			return 0, true, false, nil // it takes none of them
		}
		if newest <= s.cache.openedOf(of) {
			return newest, true, true, nil
		}
		ref := keyRef{tenant: of.tenant, purpose: of.purpose, generation: newest, store: of.store, program: of.program}
		key, err := s.openOwn(ctx, ref)
		if err == nil {
			if of.tenant != "" {
				s.tenants.Store(of.tenant, struct{}{}) // the rewrap pass of this node looks after it from now on
			}
			s.cache.put(ref, key, s.plannedLeast(of))
			s.cache.raise(of, newest)
			return newest, true, true, nil
		}
		if connect.CodeOf(err) == connect.CodeUnavailable {
			return 0, true, false, err
		}
		if _, closed := s.shutAt.Load(ref); !closed || errors.Is(err, errNotWrapped) {
			break // it has no wrap for this node, or no generation opens
		}
	}
	return newest, exists, false, nil
}

// makeGeneration makes the data key of ref with a wrap for every recipient, or opens the one that another node made first. It
// says whether this node made it.
func (s *Server) makeGeneration(ctx context.Context, ref keyRef) (bool, error) {
	_, events, err := s.loadLocked(ctx, ref, true)
	for _, ev := range events {
		s.audit(ctx, ev)
	}
	made := slices.ContainsFunc(events, func(ev Event) bool { return ev.Action == ActionDataKeyMake })
	return made, err
}
