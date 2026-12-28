package keyd

// The wraps for recipients that the KeyPlan does not list (ADR 0101, the note of 2026-12-28). The rewrap pass only adds
// wraps, so a wrap for a recipient that left the list stays, and so does the older wrap of a node that has a pair now.
// remove_unlisted_wraps of the KeyPlan lets the pass delete them.
//
// What is deleted here is gone for good, so every rule errs on the side of keeping a wrap:
//
//   - Every listed recipient has a wrap of the form of the plan. A key that lacks one gets it first and loses nothing.
//   - The node opens its own listed wrap, and its own unlisted one when there is one, and both hold the same key. Two
//     boards that had two plans for a moment can have made two keys under one name, one in the older form and one for
//     pairs, and then the older wraps are the only copies of the first.
//   - So a wrap is deleted only when the node has opened a wrap of its own of the same form. A node that has no older wrap
//     cannot tell what the older wraps hold, and leaves them to a node that can.
//   - The write deletes each wrap at the version that was read, and only while the node's own listed wrap is still the one
//     that was opened (store.DeleteWhile). Two nodes with two plans that both delete can so never leave a key with no wrap.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
)

// maxRemovals is the most wraps of one data key that a pass deletes: the operations of one write without the one that
// guards it. The next pass goes on with the rest.
const maxRemovals = store.MaxBatch - 1

// opRewrap is the op of an audit fact about the wraps of a data key that a pass did not remove, and these are its what.
const (
	opRewrap         = "rewrap"
	whatWrapsDiffer  = "wraps-differ"
	whatDoesNotOpen  = "wrap-does-not-open"
	noneRemovedCause = "no wrap for an unlisted recipient is removed"
)

// errWrapsMoved says that the wraps of a data key are not those the pass looked at any more.
var errWrapsMoved = errors.New("keyd: the wraps of the data key changed")

// wrapList is what a KeyPlan says about the wraps of every data key.
type wrapList struct {
	labels map[string]bool // the label of each listed recipient, of one that has no key too
	pairs  bool            // the plan names pairs, so a listed wrap is a wrap for a pair
	remove bool            // remove_unlisted_wraps
}

// wrapListOf reads the list from a KeyPlan, after its rules.
func wrapListOf(plan *configv2alpha1.KeyPlan) (wrapList, error) {
	listed, err := plannedRecipients(plan)
	if err != nil {
		return wrapList{}, err
	}
	l := wrapList{
		labels: map[string]bool{}, remove: plan.GetRemoveUnlistedWraps(),
		pairs: spin.NamesPairs(plan.GetRecipients(), plan.GetRecoveryKeys(), plan.GetNodeKeys()),
	}
	for _, id := range listed {
		if l.pairs {
			l.labels[id] = true
		} else {
			l.labels[recipientLabel(id)] = true
		}
	}
	return l, nil
}

func (l wrapList) equal(o wrapList) bool {
	return l.pairs == o.pairs && l.remove == o.remove && maps.Equal(l.labels, o.labels)
}

// form is the form of a wrap for a listed recipient.
func (l wrapList) form() string {
	if l.pairs {
		return wrap.PairForm
	}
	return ""
}

// ownLabels are the two labels of a node: the one that a plan of this form lists it under, and the other.
func (l wrapList) ownLabels(older, pair string) (listed, other string) {
	if l.pairs {
		return pair, older
	}
	return older, pair
}

// fits says whether the wrap is of the key and the recipient of its address.
func (it wrapItem) fits(ref keyRef, label string) bool {
	return it.Wrap.GetPurpose() == ref.purpose && it.Wrap.GetGeneration() == ref.generation && it.Wrap.GetRecipient() == label
}

// complete says whether every listed recipient has a wrap of the data key, in the form of the plan.
func (l wrapList) complete(ref keyRef, got map[string]wrapItem) bool {
	for label := range l.labels {
		if it, ok := got[label]; !ok || !it.fits(ref, label) || it.Wrap.GetForm() != l.form() {
			return false
		}
	}
	return len(l.labels) > 0
}

// unlisted is how many wraps of a data key are for a recipient that the plan does not list. A label of another length is
// one of the old label format, which is reported on its own (legacyLabels) and never deleted.
func (l wrapList) unlisted(got map[string]wrapItem) (n int) {
	for label := range got {
		if len(label) == derivedLabelLen && !l.labels[label] {
			n++
		}
	}
	return n
}

// removable is the unlisted wraps of a data key that the node with these two labels may delete once it has opened its own
// wraps: those of a form of which it has a wrap itself. A wrap that does not fit its address is left alone. The node's own
// is the last, so that while others are left the node can still compare.
func (l wrapList) removable(ref keyRef, got map[string]wrapItem, own, other string) []wrapItem {
	if !l.labels[own] {
		return nil
	}
	forms := map[string]bool{l.form(): true}
	if it, ok := got[other]; ok {
		forms[it.Wrap.GetForm()] = true
	}
	var out []wrapItem
	for label, it := range got {
		if len(label) == derivedLabelLen && !l.labels[label] && it.fits(ref, label) && forms[it.Wrap.GetForm()] {
			out = append(out, it)
		}
	}
	slices.SortFunc(out, func(a, b wrapItem) int {
		la, lb := a.Wrap.GetRecipient(), b.Wrap.GetRecipient()
		switch {
		case la == other:
			return 1
		case lb == other:
			return -1
		}
		return strings.Compare(la, lb)
	})
	return out
}

// removeUnlisted deletes the wraps of one data key for recipients that the plan of the pass does not list, by the rules at
// the top of this file. got is what the listing of the pass has of the key. Each own wrap that is opened counts as one of
// the opens of the pass and waits for its turn as they do.
//
// A key is looked at once in a walk (walk.settled), whatever came of it. So a node that has an older plan and writes the
// wraps again costs one deletion an hour and not one in every pass.
func (s *Server) removeUnlisted(ctx context.Context, p *pass, ref keyRef, got map[string]wrapItem) error {
	own, other := p.list.ownLabels(s.recipient, s.pairLabel)
	if !p.remove || s.walk.settled[ref] || s.walk.failed[ref] ||
		!p.list.complete(ref, got) || len(p.list.removable(ref, got, own, other)) == 0 {
		return nil
	}
	labels := []string{own}
	if _, ok := got[other]; ok {
		labels = append(labels, other)
	}
	// A pass that has not opened anything yet goes on, so that a budget below the opens of one key does not stop the walk.
	if p.opens < len(labels) && p.opens < p.budget {
		p.cut = true
		return nil
	}
	p.opens = max(0, p.opens-len(labels))
	left, err := s.removeOpened(ctx, p, ref, labels)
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

// removeOpened opens the wraps of this node under labels, the listed one first, and deletes what they prove. left says
// that wraps are left for the next pass.
func (s *Server) removeOpened(ctx context.Context, p *pass, ref keyRef, labels []string) (left bool, err error) {
	own, other := p.list.ownLabels(s.recipient, s.pairLabel)
	opened := map[string]wrapItem{}
	var first []byte
	for _, label := range labels {
		it, key, err := s.openForRemoval(ctx, p, ref, label)
		if err != nil {
			return false, err
		}
		defer clear(key)
		opened[label] = it
		if first == nil {
			first = key
		} else if subtle.ConstantTimeCompare(first, key) != 1 {
			s.auditNotRemoved(ctx, ref, label, whatWrapsDiffer)
			return false, errors.New("the wraps of this node hold different keys: " + noneRemovedCause)
		}
	}
	// The wraps as they are now, by a linearizable read: the listing of the pass is older than the opens.
	all, err := s.listWraps(ctx, ref.tenant, ref.purpose, store.Linearizable())
	if err != nil {
		p.again = true
		return false, err
	}
	got := wrapsByKey(ref.tenant, all)[ref]
	for _, label := range []string{own, other} {
		if got[label].Version != opened[label].Version { // 0 when there is none
			return false, errWrapsMoved
		}
	}
	if !p.list.complete(ref, got) {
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
	gone := p.list.removable(ref, got, own, other)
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
	kept := opened[own]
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
		s.audit(ctx, Event{Action: ActionWrapRemove, Tenant: ref.tenant, Fields: withStore(map[string]any{
			"purpose": ref.purpose, "generation": int64(ref.generation), "recipient": it.Wrap.GetRecipient(),
		}, ref.store)})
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

// openForRemoval waits for its turn, reads the wrap of this node under label again and opens it. A wrap that does not open
// proves nothing: it is an audit fact and an error. A key-store driver that does not answer ends the opens of the pass, as
// in rewrapKey.
func (s *Server) openForRemoval(ctx context.Context, p *pass, ref keyRef, label string) (wrapItem, []byte, error) {
	if p.paced {
		if err := s.paceOpen(ctx); err != nil {
			return wrapItem{}, nil, err
		}
	}
	it, err := s.wraps.Get(ctx, ref.tenant, wrapID(ref, label))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return wrapItem{}, nil, errWrapsMoved
	case err != nil:
		p.again = true
		return wrapItem{}, nil, err
	}
	octx, cancel := context.WithTimeout(ctx, s.openTimeout())
	defer cancel()
	key, err := s.unwrap(octx, ref, label, it.Value)
	switch {
	case err == nil:
		return wrapItem{ID: it.ID, Wrap: it.Value, Version: it.Version}, key, nil
	case connect.CodeOf(err) == connect.CodeUnavailable:
		p.again, p.cut, p.opens = true, true, 0
		return wrapItem{}, nil, err
	}
	s.auditNotRemoved(ctx, ref, label, whatDoesNotOpen)
	return wrapItem{}, nil, fmt.Errorf("%s: %w", noneRemovedCause, err)
}

// auditNotRemoved writes the fact that the wraps of a data key prove nothing, so that none of it was removed: once for each
// data key and cause while this process runs. The pass says it in its error at every walk.
func (s *Server) auditNotRemoved(ctx context.Context, ref keyRef, label, what string) {
	key := fmt.Sprintf("%s:%s:%s:%s/%d", opRewrap, what, ref.tenant, keyName(ref), ref.generation)
	if _, dup := s.reported.LoadOrStore(key, struct{}{}); dup {
		return
	}
	s.audit(ctx, Event{Action: ActionRefuse, Failure: true, Reason: reasonRecipient, Tenant: ref.tenant, Fields: withStore(map[string]any{
		"op": opRewrap, "what": what, "purpose": ref.purpose, "generation": int64(ref.generation), "recipient": label,
	}, ref.store)})
}
