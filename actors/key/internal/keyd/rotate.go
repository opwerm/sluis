package keyd

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"slices"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// The change of the data key of a KV store, which root on a node starts (ADR 0047; `sluis key rotate`). It makes the next
// generation and nothing else: a seal uses it from then on (generationOf), `kv` moves the older values to it (Rewrap of
// KvService), and the older generations keep their wraps, because a value that is still sealed under one of them would be lost
// with it. No call of key@ retires a generation: key@ cannot see whether a value uses it.

// The reasons of a refused rotation, both failed_precondition.
const (
	reasonNoKey      = "no-key"     // the store has no key yet, or there is no such store
	reasonGeneration = "generation" // the generation asked for is neither the newest one nor the next
)

// RotateStoreKey makes the next generation of the key of a KV store.
//
// It is refused while a listed recipient has no key: the new key would open on fewer nodes than the old one, and a value
// sealed under it could be lost with this node.
func (s *Server) RotateStoreKey(ctx context.Context, req *connect.Request[keyv2alpha1.RotateStoreKeyRequest]) (*connect.Response[keyv2alpha1.RotateStoreKeyResponse], error) {
	name, want := req.Msg.GetStore(), req.Msg.GetGeneration()
	of := owner{}
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuseFor(ctx, adminCaller, "rotate-store-key", secretPurpose, of, code, reason, path)
	}
	if !validStore(name) {
		return nil, refuse(connect.CodeInvalidArgument, reasonSchema, "store")
	}
	of.store = name
	// One at a time, so that the second of two calls sees what the first one made.
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()

	// The writes and the fact do not stop with the caller.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	set, err := s.recipients(wctx)
	if errors.Is(err, errPairPlan) {
		slog.Warn(noPairWraps, "kv_store", name)
		return nil, refuse(connect.CodeFailedPrecondition, reasonRecipient, "keyplan.recipients")
	}
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	for _, ev := range set.events {
		s.audit(wctx, ev)
	}
	if !set.self || len(set.missing) > 0 {
		slog.Warn("no new key is made for a KV store: a listed recipient has no key, or this node is not listed", "kv_store", name, "missing", len(set.missing), "listed", set.self)
		return nil, refuse(connect.CodeFailedPrecondition, reasonRecipient, "keyplan.recipients")
	}
	items, err := s.listWraps(wctx, "", secretPurpose)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	newest, ok := newestGenerations(items)[name]
	if !ok {
		return nil, refuse(connect.CodeFailedPrecondition, reasonNoKey, "store")
	}
	already := want == newest
	if !already {
		if newest == math.MaxUint32 || (want != 0 && want != newest+1) {
			return nil, refuse(connect.CodeFailedPrecondition, reasonGeneration, "generation")
		}
		newest++
		made, err := s.makeGeneration(wctx, keyRef{purpose: secretPurpose, generation: newest, store: name})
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
	s.cache.putNewest(name, newest)
	peer, _ := adminPeerOf(ctx)
	out := &keyv2alpha1.RotateStoreKeyResponse{Generation: newest, Already: already}
	// The new key stands whatever the audit transport does, and the answer says when its fact is not durable.
	out.Audited = s.auditBlocking(wctx, Event{Action: ActionStoreKeyRotate, BestEffort: true, Fields: map[string]any{
		"kv_store": name, "generation": int64(newest), "already": already, "node": s.cfg.Node, "peer_uid": int64(peer),
	}}) == nil
	slog.Warn("the key of a KV store was rotated", "kv_store", name, "generation", newest, "already", already, "peer_uid", peer, "audited", out.Audited)
	return connect.NewResponse(out), nil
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
