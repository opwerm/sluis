package keyd

// The wraps for or by pairs that the KeyPlan does not list (ADR 0101, the note of 2026-12-28). The rewrap pass only adds
// wraps, so a wrap for a recipient that left the list stays, and so does one that such a node made, which nobody opens any
// more. remove_unlisted_wraps of the KeyPlan lets the pass delete them.
//
// What is deleted here is gone for good, so every rule errs on the side of keeping a wrap:
//
//   - Every listed recipient has a wrap by a listed node, of the form that this release opens, whose check says that a holder of the
//     key wrote it. A key that lacks one gets it first and loses nothing.
//   - The node opens the wrap that it made for itself. It counts on no other node for the key.
//   - Only a wrap for a pair is deleted. A wrap of another form, which an older release left, cannot be opened and so not
//     compared: it can be the only copy of a key. key@ leaves it alone.
//   - The write deletes each wrap at the version that was read, and only while the item of the key and the node's own
//     wrap are still those that were read and opened (store.DeleteWhile). Two nodes with two plans that both delete can so never leave a key with no wrap.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"connectrpc.com/connect"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/store"
)

// maxRemovals is the most wraps of one data key that a pass deletes: the operations of one write without the two that
// guard it. The next pass goes on with the rest.
const maxRemovals = store.MaxBatch - 2

// opRewrap is the op of an audit fact about the wraps of a data key that a pass did not remove, and whatDoesNotOpen its what.
const (
	opRewrap           = "rewrap"
	whatDoesNotOpen    = "wrap-does-not-open"
	whatDiffer         = "wraps-differ"
	whatNotAsMade      = "wrap-not-as-made"
	whatNotForNode     = "no-wrap-for-node"
	whatNoWrap         = "key-without-wrap"
	whatNoKeyItem      = "wrap-without-key"
	whatExpires        = "item-expires"
	whatGenerationGone = "generation-gone"
	whatGenerationFar  = "generation-far"
	whatOtherKey       = "other-key"
	noneRemovedCause   = "no wrap for an unlisted recipient is removed"
)

// errWrapsMoved says that the wraps of a data key are not those the pass looked at any more.
var errWrapsMoved = errors.New("keyd: the wraps of the data key changed")

// wrapList is what a KeyPlan says about the wraps of every data key.
type wrapList struct {
	labels map[string]bool // the label of each listed recipient
	nodes  map[string]bool // the labels of those that are nodes, which are the listed makers
	remove bool            // remove_unlisted_wraps
}

// wrapListOf reads the list from a KeyPlan, after its rules.
func wrapListOf(plan *configv2alpha1.KeyPlan) (wrapList, error) {
	listed, err := plannedRecipients(plan)
	if err != nil {
		return wrapList{}, err
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return wrapList{}, err
	}
	l := wrapList{labels: map[string]bool{}, nodes: map[string]bool{}, remove: plan.GetRemoveUnlistedWraps()}
	for _, label := range listed {
		l.labels[label] = true
	}
	for _, p := range pairs.Nodes {
		l.nodes[p.Label] = true
	}
	return l, nil
}

func (l wrapList) equal(o wrapList) bool {
	return l.remove == o.remove && maps.Equal(l.labels, o.labels) && maps.Equal(l.nodes, o.nodes)
}

// forPair says whether the wrap is of the one form that this release makes and opens.
func (it wrapItem) forPair() bool { return it.Wrap.GetForm() == wrap.PairForm }

// otherForm says whether the item is a wrap of a form that this release does not open. The item of a data key itself is none.
func (it wrapItem) otherForm() bool { return !it.forPair() && it.Wrap.GetForm() != keyItemForm }

// fits says whether the wrap is of the key and the ends of its address.
func (it wrapItem) fits(ref keyRef, of ends) bool {
	return it.Wrap.GetPurpose() == ref.purpose && it.Wrap.GetGeneration() == ref.generation &&
		it.Wrap.GetRecipient() == of.recipient && it.Wrap.GetMaker() == of.maker
}

// served says whether a recipient has a wrap of the data key by a listed node other than without.
func (l wrapList) served(ref keyRef, k *keyItems, recipient, without string) bool {
	for maker := range l.nodes {
		if _, ok := k.of(ref, recipient, maker); ok && maker != without {
			return true
		}
	}
	return false
}

// complete says whether every listed recipient has a wrap of the data key that it can open.
func (l wrapList) complete(ref keyRef, k *keyItems) bool {
	for label := range l.labels {
		if !l.served(ref, k, label, "") {
			return false
		}
	}
	return len(l.labels) > 0
}

// lists says whether the plan lists both ends of a wrap.
func (l wrapList) lists(it wrapItem) bool {
	_, of, ok := parseWrapID(it.ID)
	return ok && l.labels[of.recipient] && l.nodes[of.maker]
}

// unlisted is how many wraps of a data key are for or by a pair that the plan does not list. A wrap of another form is counted on
// its own (countWraps).
func (l wrapList) unlisted(k *keyItems) (n int) {
	for _, it := range k.all() {
		if it.forPair() && !l.lists(it) {
			n++
		}
	}
	return n
}

// removable is the unlisted wraps of a data key that the node with the label own may delete once it has opened its own wrap:
// none when the plan does not list the node. A wrap of another form, or one that does not fit its address, is left alone.
func (l wrapList) removable(ref keyRef, k *keyItems, own string) []wrapItem {
	if !l.nodes[own] {
		return nil
	}
	return slices.DeleteFunc(k.all(), func(it wrapItem) bool {
		_, of, _ := parseWrapID(it.ID)
		return !it.forPair() || l.lists(it) || !it.fits(ref, of)
	})
}

// removeUnlisted deletes the wraps of one data key for recipients that the plan of the pass does not list, by the rules at
// the top of this file. got is what the listing of the pass has of the key. The own wrap that is opened counts as one of
// the opens of the pass and waits for its turn as they do.
//
// A key is looked at once in a walk (walk.settled), whatever came of it. So a node that has an older plan and writes the
// wraps again costs one deletion an hour and not one in every pass.
func (s *Server) removeUnlisted(ctx context.Context, p *pass, ref keyRef, got *keyItems) error {
	if !p.remove || s.walk.settled[ref] || s.walk.failed[ref] || !got.made() ||
		!p.list.complete(ref, got) || len(p.list.removable(ref, got, s.pairLabel)) == 0 {
		return nil
	}
	if p.opens <= 0 {
		p.cut = true
		return nil
	}
	left, err := s.removeOpened(ctx, p, ref)
	if left {
		p.cut = true
	} else if ctx.Err() == nil {
		s.walk.settle(ref)
	}
	if errors.Is(err, errWrapsMoved) {
		// Another node was first, or the key was erased meanwhile. The next walk looks again.
		slog.Debug("the wraps of a data key changed before their removal", "purpose", ref.purpose, "generation", ref.generation)
		p.again = true
		return nil
	}
	return err
}

// removeOpened opens this node's wrap and deletes the unlisted ones. left says that wraps are left for the next pass.
func (s *Server) removeOpened(ctx context.Context, p *pass, ref keyRef) (left bool, err error) {
	kept, key, err := s.openForRemoval(ctx, p, ref)
	defer clear(key)
	if err != nil {
		return false, err
	}
	// The wraps as they are now, by a linearizable read: the listing of the pass is older than the open.
	all, err := s.listWraps(ctx, ref.tenant, ref.purpose, store.Linearizable())
	if err != nil {
		p.again = true
		return false, err
	}
	got := wrapsByKey(ref.tenant, all)[ref]
	own, ok := got.of(ref, s.pairLabel, s.pairLabel)
	if !ok || own.Version != kept.Version || !got.made() || !s.checks(ref, key, got.key) || !p.list.complete(ref, s.genuine(ref, key, got)) {
		return false, errWrapsMoved
	}
	// The plan as it is now: a recipient that was listed since the pass began keeps its wrap.
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		p.again = true
		return false, err
	}
	if now, err := wrapListOf(plan); err != nil || !now.equal(p.list) {
		return false, err // another list starts a walk of its own
	}
	gone := p.list.removable(ref, got, s.pairLabel)
	if most := s.maxRemovals(); len(gone) > most {
		gone, left = gone[:most], true
	}
	if len(gone) == 0 {
		return false, nil
	}
	items := make([]store.Versioned, 0, len(gone))
	for _, it := range gone {
		items = append(items, store.Versioned{Tenant: ref.tenant, ID: it.ID, Version: it.Version})
	}
	err = s.wraps.DeleteWhile(ctx, []store.Kept[wrapMessage]{keptWrap(ref.tenant, got.key), keptWrap(ref.tenant, kept)}, items)
	switch {
	case err == nil:
	case errors.Is(err, store.ErrVersion), errors.Is(err, store.ErrNotFound):
		return false, errWrapsMoved // nothing was deleted
	default:
		p.again = true
		return false, err
	}
	s.auditRemoved(ctx, ref, gone)
	slog.Info("wraps for or by unlisted pairs removed", "purpose", ref.purpose, "generation", ref.generation, "wraps", len(gone))
	return left, nil
}

// maxRemovals is maxRemovals, or less in a test.
func (s *Server) maxRemovals() int {
	if s.maxRemovalsOverride > 0 {
		return s.maxRemovalsOverride
	}
	return maxRemovals
}

// openForRemoval waits for its turn, reads the wrap that this node made for itself again and opens it. A wrap that does not open
// proves nothing: it is an audit fact and an error. A key-store driver that does not answer ends the opens of the pass, as in
// rewrapKey.
// The caller wipes the key.
func (s *Server) openForRemoval(ctx context.Context, p *pass, ref keyRef) (wrapItem, []byte, error) {
	if err := s.paceOpen(ctx, p); err != nil {
		return wrapItem{}, nil, err
	}
	it, found, err := s.getWrap(ctx, ref.tenant, wrapID(ref, s.pairLabel, s.pairLabel))
	switch {
	case err != nil:
		p.again = true
		return wrapItem{}, nil, err
	case !found:
		return wrapItem{}, nil, errWrapsMoved
	}
	octx, cancel := context.WithTimeout(ctx, s.openTimeout())
	defer cancel()
	p.spend(s, 2)
	key, err := s.unwrap(octx, ref, s.pairLabel, s.pair.Public(), it.Wrap)
	switch {
	case err == nil:
		return it, key, nil
	case connect.CodeOf(err) == connect.CodeUnavailable:
		p.stop()
		return wrapItem{}, nil, err
	}
	s.auditFound(ctx, ref, whatDoesNotOpen, s.pairLabel)
	return wrapItem{}, nil, fmt.Errorf("%s: %w", noneRemovedCause, err)
}

// auditRemoved writes one fact for each wrap that was deleted.
func (s *Server) auditRemoved(ctx context.Context, ref keyRef, gone []wrapItem) {
	for _, it := range gone {
		_, of, _ := parseWrapID(it.ID)
		s.audit(ctx, Event{Action: ActionWrapRemove, Tenant: ref.tenant, Fields: withScope(map[string]any{
			"purpose": ref.purpose, "generation": int64(ref.generation), "recipient": of.recipient, "maker": of.maker,
		}, ref.owner())})
	}
}

// auditFound writes the fact that something is wrong with the wraps of a data key, once for each data key while this process runs.
// The pass says it in its error at every walk. recipient is the pair that the finding is about, or empty.
func (s *Server) auditFound(ctx context.Context, ref keyRef, what, recipient string) {
	key := fmt.Sprintf("%s:%s:%s:%s", opRewrap, what, ref.tenant, keyItemID(ref))
	if _, dup := s.reported.LoadOrStore(key, struct{}{}); dup {
		return
	}
	// Alarm rules match this message and its fields, so they stay as they are. key names the KV store or the key of a program.
	line := []any{"what", what, "purpose", ref.purpose, "generation", ref.generation}
	if scope := ref.owner().scope(); scope != "" {
		line = append(line, "key", scope)
	}
	slog.Error("the wraps of a data key are not as they should be", line...)
	if what == whatGenerationFar {
		slog.Error("do not put the number of this generation into least_generations of the KeyPlan unless a board that the plan lists, and that was not stolen, made it: "+
			"the number can be much too high, and an entry is never lowered. Except when `sluis key rotate` names the number as not finished: "+
			"then put it there, and rotate again directly after", "key", ref.owner().scope(), "generation", ref.generation)
	}
	fields := map[string]any{"op": opRewrap, "what": what, "purpose": ref.purpose, "generation": int64(ref.generation)}
	if recipient != "" {
		fields["recipient"] = recipient
	}
	s.audit(ctx, Event{Action: ActionRefuse, Failure: true, Reason: reasonRecipient, Tenant: ref.tenant, Fields: withScope(fields, ref.owner())})
}
