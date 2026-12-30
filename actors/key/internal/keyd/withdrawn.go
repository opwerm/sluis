package keyd

// A node that is withdrawn (ADR 0041, "Boards"): a board that was stolen or lost, taken out with one declaration while the KeyPlan still
// lists it. The declaration names its signing keys and the label of its pair (declaration.go), and `sluis key revoke --node` makes it.
//
// key@ learns of a withdrawal in two ways, and they do not weigh the same. A declaration came as root on this node or from the config
// source. An item of KeyRevocation in the store is what another node's key@ wrote for one, or one that no
// operator declared. So each effect is one that such an item may have, or it does not follow from an item:
//
//   - No new wrap for the node: from an item. The node gets its wraps at the next walk once the item is gone. Only a pair of node_keys
//     can be withdrawn. An item that names a pair of recovery_keys has no effect, or new keys would be made with nothing to restore them.
//   - No new data key by the withdrawn node, nor by a node that only items left alone: from an item. It costs service, and a key with
//     one holder, which one lost board loses, is not made because of an item.
//   - No wrap opened that the node made: from an item, without exception. A key that has no other wrap for this node waits
//     (errNotWrapped), and none is made in its place, so nothing is lost. A node always opens what it made for itself: nobody else
//     can make that, and it is all that an item could take from it.
//   - A key that waits and that this node still has open is saved (rewrap.go): the node writes its own wrap from it, held to the item of
//     the key. It had the key before the withdrawal, so it believes nothing new.
//   - An item at the address of a withdrawal counts whatever its value is, also one that does not parse. A store that does not answer
//     is no "not withdrawn": the operation is refused.
//   - No PIN for the node and none from it (pinrelease.go): from an item. A person can still unlock a board.
//   - Deleting a wrap: never, not from an item and not from a declaration. Only the KeyPlan lists what goes (unlisted.go), and nothing
//     there looks at a withdrawal.
//   - Remembering the withdrawal when the item is gone, and writing the item again: only from a declaration that this node took. An
//     item is never copied into the sticky set, or one that nobody declared would stay for good.
//   - Refusing a withdrawal, or counting what is lost with it: only from declarations. Whoever writes the store may not stop the command
//     nor the reviewed document. The answer about a node names those that only the store says are withdrawn, for a person to judge.
//
// The checks before a withdrawal are in checkWithdrawal.

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"connectrpc.com/connect"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
)

// The reasons of a refused withdrawal, all failed_precondition.
const (
	reasonUnknownNode       = "unknown-node"       // the KeyPlan has no node of that name or label with a pair
	reasonUnknownRecipient  = "unknown-recipient"  // the KeyPlan does not list the pair, in a declaration that does not allow it
	reasonRecoveryRecipient = "recovery-recipient" // the pair is a recovery key: withdrawing it would leave new keys without it
	reasonThisNode          = "this-node"          // the node is the one that is asked
	reasonLastBoard         = "last-board"         // no other listed node would be left that is not withdrawn
	reasonKeysLost          = "keys-lost"          // no recipient that is left could open some data keys
)

// The whats of the audit facts about withdrawals that only the store knows of.
const (
	whatNodeWithdrawn     = "node-withdrawn"
	whatRecoveryWithdrawn = "recovery-withdrawn-ignored"
	whatLeftAlone         = "left-alone"
)

// maxNamedKeys is the most data keys that an answer about a node names.
const maxNamedKeys = 64

// ringDropped is the state of an entry of the signing ring whose key is gone from every key set (signer.proto).
const ringDropped = "dropped"

// stickyRecipient is what stands before the label of a pair in the sticky set; a key id stands alone there.
const stickyRecipient = targetRecipient + "/"

// stickyKeys are the names of what a declaration names in the sticky set.
func stickyKeys(d *keyv2alpha1.KeyRevocationDeclaration) []string {
	out := slices.Clone(d.GetKids())
	for _, label := range d.GetRecipients() {
		out = append(out, stickyRecipient+label)
	}
	return out
}

// withdrew says whether a declaration that this node took withdraws the pair.
func (d *declarations) withdrew(label string) bool { return d.isSticky(stickyRecipient + label) }

// withdrawals is what is known of the withdrawn pairs among some labels.
type withdrawals struct {
	nodes    map[string]bool // the withdrawn nodes; true when this node took a declaration for it, false when only the store says so
	recovery []string        // the recovery pairs that an item names, which has no effect
}

// withdrawnOf looks up which pairs of a plan are withdrawn, by a linearizable listing. A store that cannot be read is an error. An item
// that this node declared and the store lost is written again at the next reload.
func (s *Server) withdrawnOf(ctx context.Context, pairs spin.PlanPairs) (withdrawals, error) {
	out := withdrawals{nodes: map[string]bool{}}
	ids, err := s.revokedIDs(ctx)
	if err != nil {
		return out, unavailable(reasonStore)
	}
	for _, p := range pairs.Nodes {
		_, listed := ids[revocationID(targetRecipient, p.Label)]
		declared := s.declarations.withdrew(p.Label)
		if declared && !listed {
			s.declarations.missing.Store(true)
		}
		if declared || listed {
			out.nodes[p.Label] = declared
		}
	}
	for _, p := range pairs.Recovery {
		if _, listed := ids[revocationID(targetRecipient, p.Label)]; listed {
			out.recovery = append(out.recovery, p.Label)
		}
	}
	return out, nil
}

// believed is the makers without the withdrawn nodes. What this node made for itself it always opens.
func (s *Server) believed(makers map[string]*wrap.PairPublic, out withdrawals) map[string]*wrap.PairPublic {
	left := maps.Clone(makers)
	for label := range out.nodes {
		if label != s.pairLabel {
			delete(left, label)
		}
	}
	return left
}

// leave is the recipients without the withdrawn nodes.
func (w withdrawals) leave(recips []recipient) []recipient {
	return slices.DeleteFunc(slices.Clone(recips), func(r recipient) bool {
		_, gone := w.nodes[r.label]
		return r.node && gone
	})
}

// lookAgain takes out of a rewrap pass the nodes that were withdrawn since it began, before it writes for a data key: a pass over many
// tenants takes minutes. Every write of a pass goes by its recipients and makers, those that put a bad wrap right too. A node whose
// withdrawal is gone meanwhile comes back at the next pass.
func (s *Server) lookAgain(ctx context.Context, p *pass) error {
	out, err := s.withdrawnOf(ctx, p.pairs)
	if err != nil {
		p.again = true
		return err
	}
	p.makers, p.recips = s.believed(p.makers, out), out.leave(p.recips)
	if _, gone := out.nodes[s.pairLabel]; gone {
		p.withdrawn = true
	}
	return nil
}

// withdraw takes the withdrawn nodes out of a recipient set. The list of the plan stays as it is: it decides what may be deleted, and a
// withdrawal does not.
func (s *Server) withdraw(set *recipientSet, out withdrawals) {
	for _, label := range slices.Sorted(maps.Keys(out.nodes)) {
		if !out.nodes[label] {
			// It is right on every node but the one that took the declaration. Where nobody declared one, somebody writes the store.
			set.report("withdrawn:"+label, whatNodeWithdrawn, stickyRecipient+label, label, &s.reported)
		}
	}
	for _, label := range out.recovery {
		set.report("withdrawn:"+label, whatRecoveryWithdrawn, stickyRecipient+label, label, &s.reported)
	}
	if len(out.nodes) == 0 {
		return
	}
	set.makers = s.believed(set.makers, out)
	set.wrap = out.leave(set.wrap)
	_, set.withdrawn = out.nodes[s.pairLabel]
	onlyItems := slices.Contains(slices.Collect(maps.Values(out.nodes)), false)
	others := slices.ContainsFunc(set.wrap, func(r recipient) bool { return r.label != s.pairLabel })
	if onlyItems && !others {
		set.report("withdrawn", whatLeftAlone, "keyplan.recipients", s.pairLabel, &s.reported)
	}
	set.self = set.self && !set.withdrawn && (others || !onlyItems)
}

// without is the list as if the plan did not have some of its nodes. It is for counting, and never for a deletion.
func (l wrapList) without(gone map[string]bool) wrapList {
	out := wrapList{labels: maps.Clone(l.labels), nodes: maps.Clone(l.nodes), remove: l.remove}
	for label := range gone {
		delete(out.labels, label)
		delete(out.nodes, label)
	}
	return out
}

// opened says whether any recipient of the list has a wrap of the data key that it can open.
func (l wrapList) opened(ref keyRef, k *keyItems) bool {
	for label := range l.labels {
		if l.served(ref, k, label, "") {
			return true
		}
	}
	return false
}

// loses says whether some recipient can open the data key now, and none that the list after still has could: the others have only wraps by a
// node that is gone from it, or none at all. One that can still open it makes the wraps that the others lack.
func (l wrapList) loses(ref keyRef, k *keyItems, after wrapList) bool {
	return l.opened(ref, k) && !after.opened(ref, k)
}

// recoverable says whether a recovery key of the list has a wrap of the data key by one of its nodes. A restore reads the same.
func (l wrapList) recoverable(ref keyRef, k *keyItems) bool {
	for label := range l.labels {
		if !l.nodes[label] && l.served(ref, k, label, "") {
			return true
		}
	}
	return false
}

// lostKeys is the data keys that would be lost with some nodes.
type lostKeys struct {
	n           int
	recoverable int      // those of them that have a wrap for a recovery key
	names       []string // the first of them
}

// lostWith counts the data keys that would be lost with some nodes, over every tenant. It opens no key.
func (s *Server) lostWith(ctx context.Context, now, after wrapList) (out lostKeys, err error) {
	tenants, err := s.listTenants(ctx)
	if err != nil {
		return lostKeys{}, err
	}
	for _, t := range sortedTenants(append(tenants, "")) {
		items, err := s.listWraps(ctx, t, "", store.Linearizable())
		if err != nil {
			return lostKeys{}, err
		}
		for ref, got := range wrapsByKey(t, items) {
			if !now.loses(ref, got, after) {
				continue
			}
			name := keyItemID(ref)
			if t != "" {
				name += " of the tenant " + t
			}
			out.n, out.names = out.n+1, append(out.names, name)
			if now.recoverable(ref, got) {
				out.recoverable++
			}
		}
	}
	slices.Sort(out.names)
	out.names = out.names[:min(len(out.names), maxNamedKeys)]
	return out, nil
}

// checkWithdrawal is the checks of the recipients of a declaration, before anything of it is written. It gives the indexes of those that
// the KeyPlan does not list.
//
//   - The pair is a node's: of node_keys, and never of recovery_keys.
//   - On the admin socket it is not this node's own, whose card and store are what the withdrawal needs.
//   - Another listed node is left that no declaration of this node withdraws.
//   - On the admin socket no data key is lost with it, unless even says so. The document of the source was reviewed, and one that waits for
//     a count would leave the nodes with two truths: there the number is only logged.
//
// A recipient that this node withdrew before passes: the same delivery completes one that stopped half way. An item in the store counts for
// none of this: one that nobody declared must neither switch the checks off nor stop a withdrawal.
func (s *Server) checkWithdrawal(ctx context.Context, d *keyv2alpha1.KeyRevocationDeclaration, source string, even bool) (unknown []int, err error) {
	if len(d.GetRecipients()) == 0 {
		return nil, nil
	}
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return nil, reject(connect.CodeUnavailable, reasonStore, "")
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return nil, reject(connect.CodeUnavailable, reasonStore, "")
	}
	list, err := wrapListOf(plan)
	if err != nil {
		return nil, reject(connect.CodeUnavailable, reasonStore, "")
	}
	gone := map[string]bool{}
	for i, label := range d.GetRecipients() {
		path := fmt.Sprintf("recipients[%d]", i)
		switch {
		case slices.ContainsFunc(pairs.Recovery, func(p spin.Pair) bool { return p.Label == label }):
			return nil, reject(connect.CodeFailedPrecondition, reasonRecoveryRecipient, path)
		case source == sourceAdmin && label == s.pairLabel:
			return nil, reject(connect.CodeFailedPrecondition, reasonThisNode, path)
		case s.declarations.withdrew(label):
		case list.nodes[label]:
			gone[label] = true
		case !d.GetAllowUnknown():
			return nil, reject(connect.CodeFailedPrecondition, reasonUnknownRecipient, path)
		default:
			unknown = append(unknown, i)
		}
	}
	if len(gone) == 0 {
		return unknown, nil
	}
	now, after := s.listsAround(list, gone)
	if len(after.nodes) == 0 {
		return nil, reject(connect.CodeFailedPrecondition, reasonLastBoard, "recipients")
	}
	if even {
		return unknown, nil
	}
	lost, err := s.lostWith(ctx, now, after)
	switch {
	case source != sourceAdmin && err != nil:
		slog.Warn("nodes are withdrawn by the declaration of the config source, and what is lost with them cannot be counted: the store does not answer")
	case source != sourceAdmin && lost.n > 0:
		slog.Warn("nodes are withdrawn by the declaration of the config source, and no board that is left can open some data keys: a restore can bring back only those with a wrap for a recovery key",
			"data_keys", lost.n, "for_a_recovery_key", lost.recoverable)
	case source != sourceAdmin:
	case err != nil:
		return nil, reject(connect.CodeUnavailable, reasonStore, "")
	case lost.n > 0:
		slog.Warn("a node is not withdrawn: data keys would be lost with it", "data_keys", lost.n)
		return nil, reject(connect.CodeFailedPrecondition, reasonKeysLost, "recipients")
	}
	return unknown, nil
}

// listsAround is the list of the plan without the nodes that this node declared withdrawn, and the same without those that are to go too. An
// item in the store changes neither.
func (s *Server) listsAround(list wrapList, gone map[string]bool) (now, after wrapList) {
	out := map[string]bool{}
	for label := range list.nodes {
		if !gone[label] && s.declarations.withdrew(label) { // what is lost with one that is to go is counted, also when it went before
			out[label] = true
		}
	}
	now = list.without(out)
	return now, now.without(gone)
}

// slotKid is the thumbprint of a signing key of the slot map, whatever its algorithm.
func slotKid(spki []byte) (string, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return "", errors.New("keyd: a key of the slot map does not parse")
	}
	switch pub := k.(type) {
	case *ecdsa.PublicKey:
		return thumbprint(pub)
	case *rsa.PublicKey:
		return thumbprintRSA(pub), nil
	}
	return "", errors.New("keyd: a key of the slot map is of no kind that signs")
}

// slotKids are the ids of the signing keys of a node of the slot map, in its order.
func slotKids(n *configv2alpha1.NodeSlotMap) ([]string, error) {
	var out []string
	for _, k := range n.GetSlots() {
		if k.GetPurpose() == wrappingPurpose {
			continue
		}
		kid, err := slotKid(k.GetPublicKey())
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, kid) {
			out = append(out, kid)
		}
	}
	return out, nil
}

// findNode finds a node of the plan by its name in the slot map, or by the label of its pair.
func findNode(plan *configv2alpha1.KeyPlan, pairs spin.PlanPairs, name string) (out *keyv2alpha1.DescribeNodeResponse, ok bool, err error) {
	out = &keyv2alpha1.DescribeNodeResponse{RemoveUnlistedWraps: plan.GetRemoveUnlistedWraps()}
	for i, n := range plan.GetSlotMap() {
		for _, k := range n.GetSlots() {
			if k.GetPurpose() != wrappingPurpose {
				continue
			}
			p, listed := pairs.NodeOf(k.GetPublicKey())
			if !listed || n.GetNode() != name && p.Label != name {
				continue
			}
			out.Node, out.Recipient, out.SlotMapIndex = n.GetNode(), p.Label, uint32(i)
			if out.Kids, err = slotKids(n); err != nil {
				return nil, false, err
			}
		}
	}
	if out.Recipient == "" && slices.ContainsFunc(pairs.Nodes, func(p spin.Pair) bool { return p.Label == name }) {
		out.Recipient = name // the plan has no slot map entry for it
	}
	if out.Recipient == "" {
		return nil, false, nil
	}
	out.RecipientIndex = uint32(slices.Index(plan.GetRecipients(), out.Recipient)) //nolint:gosec // planPairs holds the list to the pairs, so it is there
	for i, public := range plan.GetNodeKeys() {
		if p, err := spin.PairOf(public); err == nil && p.Label == out.Recipient {
			out.NodeKeyIndex, out.NodeKey = uint32(i), public
		}
	}
	return out, true, nil
}

// unlistedKids fills in the signing keys that the ring gives a node and that its slots of the plan do not list. They are only told: the
// ring lies in the store, and an entry there proves nothing: it may be the key of a healthy node. So a key that the plan lists for another
// node, or that this node holds, is not told at all. A ring that cannot be read stops nothing, or whoever writes the store could stop a
// withdrawal with it.
func (s *Server) unlistedKids(ctx context.Context, plan *configv2alpha1.KeyPlan, out *keyv2alpha1.DescribeNodeResponse) {
	if out.GetNode() == "" {
		return // the ring knows a node by its name
	}
	it, err := s.ring.Get(ctx, "", "default")
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	others := map[string]bool{}
	for _, n := range plan.GetSlotMap() {
		kids, kerr := slotKids(n)
		err = errors.Join(err, kerr)
		for _, kid := range kids {
			others[kid] = true
		}
	}
	if err != nil {
		slog.Warn("the signing ring cannot be compared with the slot map: signing keys of the node that the slot map does not list are not known", "node", out.GetNode(), "err", err)
		out.RingUnread = true
		return
	}
	for _, pk := range s.keys {
		others[pk.keyID] = true
	}
	var found []string
	for _, k := range it.Value.GetKeys() {
		kid := k.GetKeyId()
		switch {
		case k.GetNode() != out.GetNode(), k.GetState() == ringDropped, slices.Contains(out.GetKids(), kid), s.declarations.isSticky(kid):
		case !kidPattern.MatchString(kid) || others[kid]:
			slog.Warn("the signing ring gives a node an entry that is no key of it: somebody may have written the store", "node", out.GetNode())
		default:
			found = append(found, kid)
		}
	}
	slices.Sort(found)
	found = slices.Compact(found)
	out.UnlistedCount = uint32(len(found)) //nolint:gosec // a count of keys in one item
	out.UnlistedKids = found[:min(len(found), maxNamedKeys)]
}

// nodeNames are the names of nodes for a person: that of the slot map, or the label.
func nodeNames(plan *configv2alpha1.KeyPlan, pairs spin.PlanPairs, labels map[string]bool) []string {
	names := maps.Clone(labels)
	for _, n := range plan.GetSlotMap() {
		for _, k := range n.GetSlots() {
			if p, ok := pairs.NodeOf(k.GetPublicKey()); ok && k.GetPurpose() == wrappingPurpose && labels[p.Label] {
				delete(names, p.Label)
				names[n.GetNode()] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// maxWalkWait is the longest that DescribeNode waits for a walk.
const maxWalkWait = 2 * time.Minute

// walkPause is between two passes of a walk that somebody waits for, so that one that cannot go on does not spin.
const walkPause = 100 * time.Millisecond

// walkNow starts a walk over every tenant and goes on with it, pass after pass, until it ends or the time is over. It says whether it ended
// with nothing left to try again. What is not done by then, the passes that come anyway go on with.
func (s *Server) walkNow(ctx context.Context, limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	pause := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(walkPause):
			return true
		}
	}
	for !s.rewrapMu.TryLock() { // a pass is at work
		if !pause() {
			return false
		}
	}
	defer s.rewrapMu.Unlock()
	s.walk.list = "" // no list of recipients is like it, so the next pass starts a walk
	for {
		if err := s.rewrapLocked(ctx); err != nil {
			slog.Warn("a walk over the data keys before a node is withdrawn", "err", err)
		}
		if s.walk.list != "" && !s.walk.on && !s.walk.again {
			return true
		}
		if !pause() {
			return false
		}
	}
}

// DescribeNode says what the declaration that withdraws a node names, and which data keys would be lost with it. It withdraws nothing. When
// keys would be lost and the caller waits, this node looks at every data key first: one that no request of this node used for an hour may
// have only the wrap that the other node made for it.
func (s *Server) DescribeNode(ctx context.Context, req *connect.Request[keyv2alpha1.DescribeNodeRequest]) (*connect.Response[keyv2alpha1.DescribeNodeResponse], error) {
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuse(ctx, adminCaller, "describe-node", "", "", code, reason, path)
	}
	name := req.Msg.GetNode()
	if !spin.ValidPart(name) {
		return nil, refuse(connect.CodeInvalidArgument, reasonSchema, "node")
	}
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	list, err := wrapListOf(plan)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	out, ok, err := findNode(plan, pairs, name)
	switch {
	case err != nil:
		return nil, refuse(connect.CodeFailedPrecondition, reasonUnknownNode, "keyplan.slot_map")
	case !ok:
		return nil, refuse(connect.CodeFailedPrecondition, reasonUnknownNode, "node")
	case out.GetRecipient() == s.pairLabel || out.GetNode() == s.cfg.Node:
		return nil, refuse(connect.CodeFailedPrecondition, reasonThisNode, "node")
	}
	known, err := s.withdrawnOf(ctx, pairs)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	_, out.Withdrawn = known.nodes[out.GetRecipient()]
	now, after := s.listsAround(list, map[string]bool{out.GetRecipient(): true})
	if len(after.nodes) == 0 && !s.declarations.withdrew(out.GetRecipient()) {
		return nil, refuse(connect.CodeFailedPrecondition, reasonLastBoard, "node")
	}
	out.Left = nodeNames(plan, pairs, after.nodes)
	s.unlistedKids(ctx, plan, out)
	onlyStored := map[string]bool{}
	for label, declared := range known.nodes {
		if !declared && after.nodes[label] {
			onlyStored[label] = true
		}
	}
	out.OnlyStored = nodeNames(plan, pairs, onlyStored)
	lost, err := s.lostWith(ctx, now, after)
	if wait := time.Duration(req.Msg.GetWaitSeconds()) * time.Second; err == nil && lost.n > 0 {
		out.MayFall = true
		if wait > 0 {
			out.MayFall = !s.walkNow(ctx, min(wait, maxWalkWait))
			lost, err = s.lostWith(ctx, now, after)
		}
	}
	if err != nil {
		// The answer says that nothing was counted: a stolen node can still be withdrawn, by somebody who accepts that.
		slog.Warn("the data keys that would be lost with a node cannot be counted", "node", out.GetRecipient(), "err", err)
		out.KeysUncounted, out.MayFall = true, false
		return connect.NewResponse(out), nil
	}
	out.Lost = lost.names
	out.KeysLost, out.KeysRecoverable = uint32(lost.n), uint32(lost.recoverable) //nolint:gosec // counts of data keys
	return connect.NewResponse(out), nil
}
