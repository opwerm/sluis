package keyd

// The wraps for recipients that the KeyPlan does not list (ADR 0101, the note of 2026-12-28). The rewrap pass only adds
// wraps, so a wrap for a recipient that left the list stays. remove_unlisted_wraps of the KeyPlan lets the pass delete
// them.
//
// What is deleted here is gone for good, so every rule errs on the side of keeping a wrap:
//
//   - Every listed recipient has a wrap that this release opens. A key that lacks one gets it first and loses nothing.
//   - The node opens its own listed wrap.
//   - Only a wrap for a pair is deleted. A wrap of another form, which an older release left, cannot be opened and so not
//     compared: it can be the only copy of a key. key@ leaves it alone.
//   - The write deletes each wrap at the version that was read, and only while the node's own wrap is still the one that
//     was opened (store.DeleteWhile). Two nodes with two plans that both delete can so never leave a key with no wrap.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/store"
)

// maxRemovals is the most wraps of one data key that a pass deletes: the operations of one write without the one that
// guards it. The next pass goes on with the rest.
const maxRemovals = store.MaxBatch - 1

// opRewrap is the op of an audit fact about the wraps of a data key that a pass did not remove, and whatDoesNotOpen its what.
const (
	opRewrap         = "rewrap"
	whatDoesNotOpen  = "wrap-does-not-open"
	noneRemovedCause = "no wrap for an unlisted recipient is removed"
)

// errWrapsMoved says that the wraps of a data key are not those the pass looked at any more.
var errWrapsMoved = errors.New("keyd: the wraps of the data key changed")

// wrapList is what a KeyPlan says about the wraps of every data key.
type wrapList struct {
	labels map[string]bool // the label of each listed recipient
	remove bool            // remove_unlisted_wraps
}

// wrapListOf reads the list from a KeyPlan, after its rules.
func wrapListOf(plan *configv2alpha1.KeyPlan) (wrapList, error) {
	listed, err := plannedRecipients(plan)
	if err != nil {
		return wrapList{}, err
	}
	l := wrapList{labels: map[string]bool{}, remove: plan.GetRemoveUnlistedWraps()}
	for _, label := range listed {
		l.labels[label] = true
	}
	return l, nil
}

func (l wrapList) equal(o wrapList) bool {
	return l.remove == o.remove && maps.Equal(l.labels, o.labels)
}

// forPair says whether the wrap is of the one form that this release makes and opens.
func (it wrapItem) forPair() bool { return it.Wrap.GetForm() == wrap.PairForm }

// fits says whether the wrap is of the key and the recipient of its address.
func (it wrapItem) fits(ref keyRef, label string) bool {
	return it.Wrap.GetPurpose() == ref.purpose && it.Wrap.GetGeneration() == ref.generation && it.Wrap.GetRecipient() == label
}

// complete says whether every listed recipient has a wrap of the data key that it can open.
func (l wrapList) complete(ref keyRef, got map[string]wrapItem) bool {
	for label := range l.labels {
		if it, ok := got[label]; !ok || !it.fits(ref, label) || !it.forPair() {
			return false
		}
	}
	return len(l.labels) > 0
}

// unlisted is how many wraps of a data key are for a pair that the plan does not list. A wrap of another form is counted on
// its own (countWraps).
func (l wrapList) unlisted(got map[string]wrapItem) (n int) {
	for label, it := range got {
		if it.forPair() && !l.labels[label] {
			n++
		}
	}
	return n
}

// removable is the unlisted wraps of a data key that the node with the label own may delete once it has opened its own wrap:
// none when the plan does not list the node. A wrap of another form, or one that does not fit its address, is left alone.
func (l wrapList) removable(ref keyRef, got map[string]wrapItem, own string) []wrapItem {
	if !l.labels[own] {
		return nil
	}
	var out []wrapItem
	for label, it := range got {
		if it.forPair() && !l.labels[label] && it.fits(ref, label) {
			out = append(out, it)
		}
	}
	slices.SortFunc(out, func(a, b wrapItem) int { return strings.Compare(a.Wrap.GetRecipient(), b.Wrap.GetRecipient()) })
	return out
}

// removeUnlisted deletes the wraps of one data key for recipients that the plan of the pass does not list, by the rules at
// the top of this file. got is what the listing of the pass has of the key. The own wrap that is opened counts as one of
// the opens of the pass and waits for its turn as they do.
//
// A key is looked at once in a walk (walk.settled), whatever came of it. So a node that has an older plan and writes the
// wraps again costs one deletion an hour and not one in every pass.
func (s *Server) removeUnlisted(ctx context.Context, p *pass, ref keyRef, got map[string]wrapItem) error {
	if !p.remove || s.walk.settled[ref] || s.walk.failed[ref] ||
		!p.list.complete(ref, got) || len(p.list.removable(ref, got, s.pairLabel)) == 0 {
		return nil
	}
	if p.opens == 0 {
		p.cut = true
		return nil
	}
	p.opens--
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
	kept, err := s.openForRemoval(ctx, p, ref)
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
	if got[s.pairLabel].Version != kept.Version || !p.list.complete(ref, got) { // the version is 0 when there is none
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
	err = s.wraps.DeleteWhile(ctx, newWrap(ref.tenant, kept), kept.Version, items)
	switch {
	case err == nil:
	case errors.Is(err, store.ErrVersion), errors.Is(err, store.ErrNotFound):
		return false, errWrapsMoved // nothing was deleted
	default:
		p.again = true
		return false, err
	}
	for _, it := range gone {
		s.audit(ctx, Event{Action: ActionWrapRemove, Tenant: ref.tenant, Fields: withScope(map[string]any{
			"purpose": ref.purpose, "generation": int64(ref.generation), "recipient": it.Wrap.GetRecipient(),
		}, ref.owner())})
	}
	slog.Info("wraps for unlisted recipients removed", "purpose", ref.purpose, "generation", ref.generation, "wraps", len(gone))
	return left, nil
}

// maxRemovals is maxRemovals, or less in a test.
func (s *Server) maxRemovals() int {
	if s.maxRemovalsOverride > 0 {
		return s.maxRemovalsOverride
	}
	return maxRemovals
}

// openForRemoval waits for its turn, reads this node's wrap again and opens it. A wrap that does not open proves nothing: it
// is an audit fact and an error. A key-store driver that does not answer ends the opens of the pass, as in rewrapKey.
func (s *Server) openForRemoval(ctx context.Context, p *pass, ref keyRef) (wrapItem, error) {
	if p.paced {
		if err := s.paceOpen(ctx); err != nil {
			return wrapItem{}, err
		}
	}
	it, err := s.wraps.Get(ctx, ref.tenant, wrapID(ref, s.pairLabel))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return wrapItem{}, errWrapsMoved
	case err != nil:
		p.again = true
		return wrapItem{}, err
	}
	octx, cancel := context.WithTimeout(ctx, s.openTimeout())
	defer cancel()
	key, err := s.unwrap(octx, ref, it.Value)
	switch {
	case err == nil:
		clear(key)
		return wrapItem{ID: it.ID, Wrap: it.Value, Version: it.Version}, nil
	case connect.CodeOf(err) == connect.CodeUnavailable:
		p.again, p.cut, p.opens = true, true, 0
		return wrapItem{}, err
	}
	s.auditNotRemoved(ctx, ref)
	return wrapItem{}, fmt.Errorf("%s: %w", noneRemovedCause, err)
}

// auditNotRemoved writes the fact that this node's wrap of a data key does not open, so that none of the others was removed:
// once for each data key while this process runs. The pass says it in its error at every walk.
func (s *Server) auditNotRemoved(ctx context.Context, ref keyRef) {
	key := fmt.Sprintf("%s:%s:%s:%s/%d", opRewrap, whatDoesNotOpen, ref.tenant, keyName(ref), ref.generation)
	if _, dup := s.reported.LoadOrStore(key, struct{}{}); dup {
		return
	}
	s.audit(ctx, Event{Action: ActionRefuse, Failure: true, Reason: reasonRecipient, Tenant: ref.tenant, Fields: withScope(map[string]any{
		"op": opRewrap, "what": whatDoesNotOpen, "purpose": ref.purpose, "generation": int64(ref.generation), "recipient": s.pairLabel,
	}, ref.owner())})
}
