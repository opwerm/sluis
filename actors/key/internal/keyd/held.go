package keyd

// The data keys that this node has in its cache when it takes a declaration that withdraws a node (REQ-KEYS-355). One that only the
// withdrawn node had wrapped for it would not open again after a restart, nor when the cache ends. So nothing is sealed under it from the
// moment that the declaration is in force until this node wrote its own wrap (saveKey), which it does at once.
//
// A withdrawal that this node learns from the store waits for the next pass, which does the same.

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"sluis.id/actors/key/internal/wrap"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
)

const (
	// markTimeout bounds the reads that say which keys are to be saved. What was not read by then counts as such a key.
	markTimeout = 5 * time.Second
	// saveTimeout bounds what a declaration waits for its keys to be saved. The next pass goes on with the rest.
	saveTimeout = 10 * time.Second
)

// markUnsaved notes whether a data key in the cache has a wrap for this node by a maker that it believes. While it has none, nothing is
// sealed under it.
func (s *Server) markUnsaved(ref keyRef, got *keyItems, makers map[string]*wrap.PairPublic) (unsaved bool) {
	if s.cache.get(ref) == nil {
		return false
	}
	if got.made() && s.opensHere(ref, got, makers) {
		s.unsaved.Delete(ref)
		return false
	}
	s.unsaved.Store(ref, struct{}{})
	return true
}

// markHeld is markUnsaved for some data keys of the cache, as the store has them now. It gives those that are to be saved, with their
// items. When the store does not answer they all count: the next pass that reads it clears those that need nothing.
func (s *Server) markHeld(ctx context.Context, refs []keyRef) map[keyRef]*keyItems {
	if len(refs) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, markTimeout)
	defer cancel()
	makers, pairs, err := s.makers(ctx)
	if err == nil && !slices.ContainsFunc(pairs.Nodes, func(p spin.Pair) bool { return p.Label == s.pairLabel }) {
		return nil // a node that the plan does not list writes no wrap, so there is nothing to wait for
	}
	if err == nil {
		var out withdrawals
		if out, err = s.withdrawnOf(ctx, pairs); err == nil {
			makers = s.believed(makers, out)
		}
	}
	tenants := map[string]map[keyRef]*keyItems{}
	unsaved := map[keyRef]*keyItems{}
	for _, ref := range refs {
		all, read := tenants[ref.tenant]
		if !read && err == nil {
			var items []wrapItem
			if items, err = s.listWraps(ctx, ref.tenant, "", store.Linearizable()); err == nil {
				all = wrapsByKey(ref.tenant, items)
				tenants[ref.tenant] = all
			}
		}
		if err != nil {
			s.unsaved.Store(ref, struct{}{})
			continue
		}
		got := all[ref]
		if got == nil {
			got = &keyItems{} // erased
		}
		if s.markUnsaved(ref, got, makers) {
			unsaved[ref] = got
		}
	}
	if err != nil {
		slog.Warn("a node is withdrawn, and the store does not say which data keys only that node had wrapped for this one: nothing is sealed under a key of the cache "+
			"until the next pass over the wraps", "err", err)
	}
	return unsaved
}

// saveHeld saves the data keys of the cache that have no wrap for this node any more. When a pass is at work, that pass or the next one does it.
func (s *Server) saveHeld(ctx context.Context) {
	// A key that was being opened when the declaration came was opened by what this node believed before.
	s.loadMu.Lock()
	refs := s.cache.refs()
	s.loadMu.Unlock()
	unsaved := s.markHeld(ctx, refs)
	if len(unsaved) == 0 || !s.rewrapMu.TryLock() {
		return
	}
	defer s.rewrapMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, saveTimeout)
	defer cancel()
	p, err := s.newPass(ctx, false)
	if err != nil {
		slog.Warn("data keys that only a withdrawn node had wrapped for this one are not saved yet", "data_keys", len(unsaved), "err", err)
		return
	}
	for ref, got := range unsaved {
		if ctx.Err() != nil || p.stopped {
			break
		}
		if err := s.rewrapOne(ctx, p, ref, got); err != nil {
			slog.Warn("a data key that only a withdrawn node had wrapped for this one is not saved yet", "purpose", ref.purpose, "generation", ref.generation, "err", err)
		}
	}
}
