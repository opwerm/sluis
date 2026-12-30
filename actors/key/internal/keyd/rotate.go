package keyd

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/store"
)

// The change of the data key of a KV store or of a key of a program, which root on a node starts (ADR 0047; `sluis key rotate`). It
// makes the next generation and nothing else: a seal uses it from then on (generationOf), `kv` moves the older values of a store to it
// (Rewrap of KvService) and a program seals its own again, and the older generations keep their wraps, because a value that is still
// sealed under one of them would be lost with it. No call of key@ retires a generation: key@ cannot see whether a value uses it.

// The reasons of a refused rotation, both failed_precondition.
const (
	reasonNoKey      = "no-key"     // the store or the program has no key of that name yet, or there is no such one
	reasonGeneration = "generation" // the generation asked for is neither the newest one nor the next
)

// rotated is whose key the request names: one KV store, or one key of a program. path is the field that is wrong when there is none.
func rotated(m *keyv2alpha1.RotateStoreKeyRequest) (of owner, path string) {
	store, program := m.GetStore(), m.GetProgramKey()
	switch {
	case program != "" && store != "":
		return owner{}, "program_key"
	case program != "":
		if !validProgramKey(program) {
			return owner{}, "program_key"
		}
		return owner{program: program}, ""
	case !validStore(store):
		return owner{}, "store"
	}
	return owner{store: store}, ""
}

// RotateStoreKey makes the next generation of the key of a KV store or of a program. It is made above each generation that this node
// has opened and above the least one of the KeyPlan. Of one that only another node has opened, this node may know nothing: the node that
// refuses to seal is the one to ask.
//
// It is refused while the KeyPlan does not list this node: the new key would have no wrap that this node opens. Every
// listed recipient has its key in the plan, so the new key opens for all of them.
func (s *Server) RotateStoreKey(ctx context.Context, req *connect.Request[keyv2alpha1.RotateStoreKeyRequest]) (*connect.Response[keyv2alpha1.RotateStoreKeyResponse], error) {
	want := req.Msg.GetGeneration()
	of, wrong := rotated(req.Msg)
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuseFor(ctx, adminCaller, "rotate-store-key", of.purpose(), of, code, reason, path)
	}
	if wrong != "" {
		return nil, refuse(connect.CodeInvalidArgument, reasonSchema, wrong)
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
		slog.Warn("no new key is made: this node's pair is not in the KeyPlan recipients", "key", of.scope(), "pair_label", s.pairLabel)
		return nil, refuse(connect.CodeFailedPrecondition, reasonRecipient, "keyplan.recipients")
	}
	// Read before the listing: a generation that another node made meanwhile, and that this one opened, is the next one and not one to
	// go above.
	least := s.leastOf(of)
	items, err := s.listWraps(wctx, "", of.purpose(), store.Linearizable())
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	newest, ok, err := s.newestOpened(wctx, of, items, set.makers)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonWrap, "")
	}
	if !ok && least == 0 {
		path := "store"
		if of.program != "" {
			path = "program_key"
		}
		return nil, refuse(connect.CodeFailedPrecondition, reasonNoKey, path)
	}
	already := want == newest && newest >= least
	if !already {
		// Above each generation that there was: the number of one that is gone does not come back with another key.
		next := nextGeneration(items, of, max(newest, least))
		if next == 0 || (want != 0 && want != next) {
			return nil, refuse(connect.CodeFailedPrecondition, reasonGeneration, "generation")
		}
		newest = next
		made, err := s.makeGeneration(wctx, keyRef{purpose: of.purpose(), generation: newest, store: of.store, program: of.program})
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
	}
	s.cache.putNewest(of, newest)
	peer, _ := adminPeerOf(ctx)
	out := &keyv2alpha1.RotateStoreKeyResponse{Generation: newest, Already: already}
	// The new key stands whatever the audit transport does, and the answer says when its fact is not durable.
	out.Audited = s.auditBlocking(wctx, Event{Action: ActionStoreKeyRotate, BestEffort: true, Fields: withScope(map[string]any{
		"generation": int64(newest), "already": already, "node": s.cfg.Node, "peer_uid": int64(peer),
	}, of)}) == nil
	slog.Warn("the key of a KV store or of a program was rotated", "key", of.scope(), "generation", newest, "already", already, "peer_uid", peer, "audited", out.Audited)
	return connect.NewResponse(out), nil
}

// closedTries is how many generations that do not open one rotation passes over. The next call goes on with the rest.
const closedTries = 16

// newestOpened is the newest generation of a key that this node opens, tried now: a rotation goes on from a key that it knows, and not
// from the number of an item. When none opens it is the newest that there is.
func (s *Server) newestOpened(ctx context.Context, of owner, items []wrapItem, makers map[string]*wrap.PairPublic) (newest uint32, ok bool, err error) {
	for range closedTries {
		if newest, ok = s.newestGenerations(items, makers)[of]; !ok || newest <= s.cache.openedOf(of) {
			break
		}
		ref := keyRef{purpose: of.purpose(), generation: newest, store: of.store, program: of.program}
		key, err := s.openOwn(ctx, ref)
		if err == nil {
			s.cache.put(ref, key)
			break
		}
		if connect.CodeOf(err) == connect.CodeUnavailable {
			return 0, false, err
		}
		if _, closed := s.shutAt.Load(ref); !closed || errors.Is(err, errNotWrapped) {
			break // it has no wrap for this node, or no generation opens
		}
	}
	return newest, ok, nil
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
