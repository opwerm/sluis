//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
)

// withdrawal is the declaration that withdraws pairs, with the signing keys it names beside them.
func withdrawal(labels []string, kids ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "boundary: %s\nkids: [%s]\nrecipients:\n", testBoundary, strings.Join(kids, ", "))
	for _, l := range labels {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	b.WriteString("reason: lost-board\n")
	return []byte(b.String())
}

// threeNodes is an installation of three nodes and a recovery pair. The third is the one that is stolen.
type threeNodes struct {
	e        *testEnv
	a, b, c  *node
	recovery *wrap.PairPrivate
	gone     string // the label of the stolen node's pair
}

func newThreeNodes(t *testing.T) threeNodes {
	t.Helper()
	m := threeNodes{e: newTestEnv(t, "development"), recovery: recoveryPair(t)}
	m.e.listRecovery(m.recovery)
	for _, at := range []**node{&m.a, &m.b, &m.c} {
		*at = m.e.newNode(nodeOpts{name: fmt.Sprintf("node-%d", 1+len(m.e.plan.GetNodeKeys()))})
	}
	for _, n := range []*node{m.a, m.b, m.c} {
		n.start()
	}
	m.gone = m.c.srv.pairLabel
	return m
}

// settle runs passes until each node has a wrap of its own of every data key.
func (m threeNodes) settle(t *testing.T) {
	t.Helper()
	for range 4 {
		for _, n := range []*node{m.a, m.b, m.c} {
			runPass(t, n)
		}
	}
}

// holders are the labels that a data key has a wrap for.
func (m threeNodes) holders(ref keyRef) []string {
	return slices.Sorted(maps.Keys(m.e.forms()[ref]))
}

func (m threeNodes) labels(nodes ...*node) []string {
	out := []string{m.recovery.Public().Label()}
	for _, n := range nodes {
		out = append(out, n.srv.pairLabel)
	}
	slices.Sort(out)
	return out
}

func (m threeNodes) revoke(t *testing.T, n *node, kids ...string) {
	t.Helper()
	res, err := n.revoke(withdrawal([]string{m.gone}, kids...))
	if err != nil {
		t.Fatalf("the withdrawal: %v", err)
	}
	if len(res.GetRecipients()) != 1 || res.GetRecipients()[0].GetRecipient() != m.gone || res.GetRecipients()[0].GetPending() || !res.GetAudited() {
		t.Fatalf("the withdrawal = %v", res)
	}
}

// dropWithdrawal deletes the item of a withdrawn pair, as whoever writes the store can.
func (e *testEnv) dropWithdrawal(label string) {
	e.t.Helper()
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	k := itemKey(addr("key-revocation", "", revocationID(targetRecipient, label)))
	if e.store.items[k] == nil {
		e.t.Fatalf("no item of the withdrawal of %s", label)
	}
	delete(e.store.items, k)
}

func (n *node) describe(name string) (*keyv2alpha1.DescribeNodeResponse, error) {
	res, err := n.admin().DescribeNode(context.Background(), connect.NewRequest(&keyv2alpha1.DescribeNodeRequest{Node: name}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// A node that is withdrawn gets no wrap any more, although the KeyPlan still lists it: not of a data key that is made afterwards, and not
// one that a walk would put back. It holds on the node that took the declaration and on another, which knows it from the store. No wrap is
// deleted for it, also when the plan lets unlisted ones go, and the others lose nothing.
//
// verifies: REQ-KEYS-094, REQ-KEYS-346
func TestAWithdrawnNodeGetsNoNewWrap(t *testing.T) {
	m := newThreeNodes(t)
	values := sealThree(t, m.a, "acme")
	m.settle(t)
	if got := m.holders(acme); !slices.Equal(got, m.labels(m.a, m.b, m.c)) {
		t.Fatalf("before the withdrawal the holders are %v", got)
	}
	m.e.putPlan(removing(m.e.plan))
	before := m.e.wrapsSnapshot()
	m.revoke(t, m.a)
	for _, n := range []*node{m.a, m.b} {
		runPass(t, n)
	}
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) {
		t.Error("a withdrawal changed a wrap")
	}

	// The wraps of one key for it are gone: no walk makes them again.
	m.e.drop(func(s storedWrap) bool { return s.ref == acme && s.w.GetRecipient() == m.gone })
	for i, n := range []*node{m.a, m.b} {
		ref := keyRef{tenant: fmt.Sprintf("later-%d", i), purpose: "data", generation: 1}
		if _, err := n.use(ref); err != nil {
			t.Fatalf("a key made after the withdrawal, by node %d: %v", i+1, err)
		}
		m.e.clock.advance(DefaultRewrapWalkEvery + time.Minute)
		for range 2 {
			runPass(t, n)
		}
		for _, r := range []keyRef{ref, acme} {
			if got := m.holders(r); !slices.Equal(got, m.labels(m.a, m.b)) {
				t.Errorf("node %d, %s: the holders are %v, want the two nodes that are left and the recovery pair", i+1, r.tenant, got)
			}
		}
	}
	for _, n := range []*node{m.a, m.b} {
		openThree(t, n.restarted(), "acme", values, "after the withdrawal")
	}
}

// What the check says of a withdrawn node: that it is, and who says so. Its missing wraps are no problem, and the wraps that are left
// for it are not counted as unlisted before the plan drops it.
//
// verifies: REQ-KEYS-346
func TestTheCheckNamesAWithdrawnNode(t *testing.T) {
	m := newThreeNodes(t)
	sealThree(t, m.a, "acme")
	m.settle(t)
	m.revoke(t, m.a)
	m.e.drop(func(s storedWrap) bool { return s.ref == acme && s.w.GetRecipient() == m.gone })
	for n, by := range map[*node]string{m.a: "by a declaration on this node", m.b: "by an entry in the store"} {
		out, err := checkOf(t, n)
		if err != nil {
			t.Errorf("%s: %v", n.srv.cfg.Node, err)
		}
		if want := "node withdrawn: " + m.gone + ", " + by + "\n"; !strings.Contains(out, want) {
			t.Errorf("%s does not say %q:\n%s", n.srv.cfg.Node, want, out)
		}
		if strings.Contains(out, "if the node "+m.gone) || !strings.Contains(out, "data keys without a wrap for a listed recipient: 0\n") {
			t.Errorf("%s counts the withdrawn node:\n%s", n.srv.cfg.Node, out)
		}
	}
}

// A wrap that the withdrawn node made is opened by no other node, and no key is made in the place of the one it holds: the value waits, and
// opens again when an item that nobody declared is gone. The node itself opens what it made for itself.
//
// verifies: REQ-KEYS-347
func TestAWrapThatAWithdrawnNodeMadeIsNotOpened(t *testing.T) {
	m := newThreeNodes(t)
	want, err := m.c.use(acme) // the others have only its wraps
	if err != nil {
		t.Fatal(err)
	}
	before := m.e.wrapsSnapshot()
	m.e.revoke(targetRecipient, m.gone)
	for _, n := range []*node{m.a, m.b} {
		if key, err := n.use(acme); !errors.Is(err, errNotWrapped) {
			t.Errorf("%s used a key that the withdrawn node made (the same: %t): %v", n.srv.cfg.Node, bytes.Equal(key, want), err)
		}
		_ = n.srv.Rewrap(context.Background())
	}
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) {
		t.Error("a wrap was changed, or a key was made beside the one that waits")
	}
	if got, err := m.c.restarted().use(acme); err != nil || !bytes.Equal(got, want) {
		t.Errorf("the node itself: the same key %t, %v", bytes.Equal(got, want), err)
	}
	if got := m.e.opened(m.a, m.recovery)[acme]; got != string(want) {
		t.Error("the recovery pair does not open the key")
	}

	// Nobody had declared it, and the item is gone again.
	m.e.dropWithdrawal(m.gone)
	m.e.clock.advance(closedFor + time.Second)
	for _, n := range []*node{m.a, m.b} {
		if got, err := n.use(acme); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s, without the item: the same key %t, %v", n.srv.cfg.Node, bytes.Equal(got, want), err)
		}
	}
}

// The withdrawn node makes no data key: nobody would open it.
//
// verifies: REQ-KEYS-347
func TestAWithdrawnNodeMakesNoKey(t *testing.T) {
	m := newThreeNodes(t)
	m.revoke(t, m.a)
	before := len(m.e.wraps())
	if _, err := m.c.use(acme); err == nil {
		t.Error("the withdrawn node made a data key")
	}
	runPass(t, m.c)
	if len(m.e.wraps()) != before {
		t.Error("the withdrawn node wrote a wrap")
	}
}

// No PIN goes to the withdrawn board and none is taken from it, on the board that took the declaration, also when the store has lost the
// items, and on another board that has the old plan.
//
// verifies: REQ-KEYS-348
func TestAWithdrawnBoardGetsAndGivesNoPIN(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("items lost %t", lost), func(t *testing.T) {
			e, bs := boards(t, []string{"board-a", "board-b", "board-c"}, nil)
			label := bs[1].n.srv.pairLabel
			if _, err := bs[0].n.srv.Revoke(context.Background(), connect.NewRequest(&keyv2alpha1.RevokeRequest{Declaration: withdrawal([]string{label})})); err != nil {
				t.Fatal(err)
			}
			by := bs[2] // it knows the store alone
			if lost {
				e.dropWithdrawal(label)
				by = bs[0]
			}
			var r *peerRefusal
			if _, err := by.n.srv.peerKey(context.Background(), nil, e.plan, "board-b"); !errors.As(err, &r) || r.why != "revoked" {
				t.Errorf("the withdrawn board as a peer of %s: %v, want revoked", by.name, err)
			}
			id, _ := request(t, e, bs[1], testBoundary, e.clock.now())
			release(t, bs[0])
			if answered(e, id) {
				t.Error("the withdrawn board was given its PIN")
			}
			wantWhy(t, bs[0].n, "revoked")
			if lost {
				return
			}
			// It answers a locked board, which does not take it.
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- by.n.srv.RequestPin(ctx) }()
			id, text := waitRequest(t, e, by.name)
			answerWith(t, e, "board-b", bs[1].d, id, text, false)
			for !slices.Contains(refusedWhy(by.n), "revoked") {
				if ctx.Err() != nil {
					t.Fatalf("the answer of the withdrawn board was not refused: %v", refusedWhy(by.n))
				}
				time.Sleep(5 * time.Millisecond)
			}
			if by.d.pinTries.Load() != 0 || !by.d.isLocked() {
				t.Error("the answer of the withdrawn board came to the card")
			}
			cancel()
			if err := <-done; err == nil {
				t.Error("the locked board was unlocked")
			}
		})
	}
}

// Each check refuses before anything is written: the node itself, a recovery key, a pair that the plan does not list, the last node
// that is left, and data keys that would be lost.
//
// verifies: REQ-KEYS-349
func TestTheChecksOfAWithdrawal(t *testing.T) {
	refused := func(t *testing.T, n *node, doc []byte, reason, path string) {
		t.Helper()
		before, sticky := n.e.wrapsSnapshot(), len(n.srv.declarations.stickyMap())
		_, err := n.revoke(doc)
		n.refusedAdmin(t, err, connect.CodeFailedPrecondition, reason, path)
		if !maps.EqualFunc(before, n.e.wrapsSnapshot(), bytes.Equal) || len(n.srv.declarations.stickyMap()) != sticky {
			t.Error("a refused withdrawal left something")
		}
	}
	t.Run("the node itself", func(t *testing.T) {
		m := newThreeNodes(t)
		refused(t, m.a, withdrawal([]string{m.a.srv.pairLabel}), reasonThisNode, "recipients[0]")
	})
	t.Run("a recovery key", func(t *testing.T) {
		m := newThreeNodes(t)
		refused(t, m.a, withdrawal([]string{m.recovery.Public().Label()}), reasonRecoveryRecipient, "recipients[0]")
	})
	t.Run("a pair that is not listed", func(t *testing.T) {
		m := newThreeNodes(t)
		doc := withdrawal([]string{recoveryPair(t).Public().Label()})
		refused(t, m.a, doc, reasonUnknownRecipient, "recipients[0]")
		res, err := m.a.revoke(append(doc, "allow_unknown: true\n"...))
		if err != nil || !res.GetRecipients()[0].GetUnknown() {
			t.Errorf("with allow_unknown: %v, %v", res, err)
		}
	})
	t.Run("the last node", func(t *testing.T) {
		m := newThreeNodes(t)
		refused(t, m.a, withdrawal([]string{m.b.srv.pairLabel, m.gone, m.a.srv.pairLabel}), reasonThisNode, "recipients[2]")
		// The declaration of the source withdraws a and b, also from a itself: nothing would be left.
		m.e.putSource(declarationFile, withdrawal([]string{m.a.srv.pairLabel, m.b.srv.pairLabel}))
		if err := m.a.reload(); err != nil {
			t.Fatal(err)
		}
		refused(t, m.a, withdrawal([]string{m.gone}), reasonLastBoard, "recipients")
		if _, err := m.a.describe(m.gone); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("DescribeNode = %v", err)
		}
	})
	t.Run("data keys that would be lost", func(t *testing.T) {
		m := newThreeNodes(t)
		if _, err := m.a.use(keyRef{tenant: "globex", purpose: "data", generation: 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.c.use(acme); err != nil {
			t.Fatal(err)
		}
		doc := withdrawal([]string{m.gone})
		refused(t, m.a, doc, reasonKeysLost, "recipients")
		d, err := m.a.describe(m.gone)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{keyItemID(acme) + " of the tenant acme"}; d.GetKeysLost() != 1 || !slices.Equal(d.GetLost(), want) {
			t.Errorf("the keys that would be lost = %d %v, want %v", d.GetKeysLost(), d.GetLost(), want)
		}
		// A key whose nodes have wraps of their own is not lost.
		runPass(t, m.a)
		runPass(t, m.b)
		if d, err = m.a.describe(m.gone); err != nil || d.GetKeysLost() != 0 {
			t.Errorf("after a pass: %v, %v", d, err)
		}
		m.revoke(t, m.a)
	})
	t.Run("the operator lets keys go", func(t *testing.T) {
		m := newThreeNodes(t)
		if _, err := m.c.use(acme); err != nil {
			t.Fatal(err)
		}
		res, err := m.a.admin().Revoke(context.Background(), connect.NewRequest(&keyv2alpha1.RevokeRequest{Declaration: withdrawal([]string{m.gone}), EvenIfKeysAreLost: true}))
		if err != nil || res.Msg.GetRecipients()[0].GetAlready() {
			t.Fatalf("%v, %v", res, err)
		}
		facts := m.a.facts(ActionRevoke)
		if len(facts) != 1 || facts[0].Fields["even_if_keys_are_lost"] != true || !slices.Equal(facts[0].Fields["recipients"].([]string), []string{m.gone}) {
			t.Errorf("the facts are %+v", facts)
		}
		validateAudit(t, facts)
	})
}

// A delivery that store@ stops half way leaves the withdrawal in force on the node that took it, and the same delivery completes it.
//
// verifies: REQ-KEYS-350
func TestAWithdrawalStoppedHalfWayIsCompletedByTheSameDelivery(t *testing.T) {
	m := newThreeNodes(t)
	kid := m.c.srv.keys["audit-log"].keyID
	doc := append(withdrawal([]string{m.gone}, kid), "allow_unknown: true\n"...) // the ring does not list the key
	m.e.store.mu.Lock()
	m.e.store.writesLeft = 1 // the key's item is written, then store@ is down
	m.e.store.mu.Unlock()
	_, err := m.a.revoke(doc)
	wantRefusal(t, err, connect.CodeUnavailable, reasonPartial)
	var ce *connect.Error
	if !errors.As(err, &ce) || len(ce.Details()) == 0 {
		t.Fatalf("no details: %v", err)
	}
	var detail *keyv2alpha1.RevokeResponse
	for _, d := range ce.Details() {
		if v, derr := d.Value(); derr == nil {
			if r, ok := v.(*keyv2alpha1.RevokeResponse); ok {
				detail = r
			}
		}
	}
	if len(detail.GetKeys()) != 1 || detail.GetKeys()[0].GetPending() || len(detail.GetRecipients()) != 1 || !detail.GetRecipients()[0].GetPending() {
		t.Fatalf("the detail = %v", detail)
	}
	m.e.store.mu.Lock()
	m.e.store.failWrites = false
	m.e.store.mu.Unlock()
	if _, err := m.a.use(acme); err != nil {
		t.Fatal(err)
	}
	if got := m.holders(acme); !slices.Equal(got, m.labels(m.a, m.b)) {
		t.Errorf("between the two deliveries the holders are %v", got)
	}
	res, err := m.a.revoke(doc)
	if err != nil || !res.GetKeys()[0].GetAlready() || res.GetRecipients()[0].GetAlready() || res.GetRecipients()[0].GetPending() {
		t.Fatalf("the same delivery again = %v, %v", res, err)
	}
	items := m.e.revocationItems()
	if it := items[revocationID(targetRecipient, m.gone)]; len(items) != 2 || it.GetTargetKind() != targetRecipient || it.GetTarget() != m.gone || it.GetReasonCode() != "lost-board" {
		t.Errorf("the items are %v", items)
	}
	facts := m.a.facts(ActionRevoke)
	if len(facts) != 2 || !facts[0].Failure || !slices.Equal(facts[0].Fields["pending_recipients"].([]string), []string{m.gone}) || facts[1].Failure {
		t.Errorf("the facts are %+v", facts)
	}
	validateAudit(t, facts)
}

// Items of the store that nobody declared delete nothing, lose no data and are remembered by no node: with the plan that lets unlisted
// wraps go, and for every pair of the plan at once. What they cost is service: no data key is made while they are there.
//
// verifies: REQ-KEYS-351
func TestAnUndeclaredWithdrawalDeletesNothingAndLosesNoData(t *testing.T) {
	m := newThreeNodes(t)
	values := sealThree(t, m.a, "acme")
	m.settle(t)
	m.e.putPlan(removing(m.e.plan))
	// Beside its own wrap node a has one by node b: so it looks up who is withdrawn before it opens.
	key := []byte(m.e.opened(m.a, m.recovery)[acme])
	m.e.setWrap(acme, sealedBy(t, m.a, acme, m.b.srv.pair, key))
	before := m.e.wrapsSnapshot()
	all := m.labels(m.a, m.b, m.c)
	for _, label := range all {
		m.e.revoke(targetRecipient, label)
	}
	late := keyRef{tenant: "late", purpose: "data", generation: 1}
	for _, n := range []*node{m.a, m.b, m.c} {
		openThree(t, n, "acme", values, "with every pair withdrawn by the store")
		for range 2 {
			_ = n.srv.Rewrap(context.Background())
			m.e.clock.advance(DefaultRewrapWalkEvery + time.Minute)
		}
		if _, err := n.use(late); err == nil {
			t.Errorf("%s made a data key that no other node would hold", n.srv.cfg.Node)
		}
		if len(n.srv.declarations.stickyMap()) != 0 {
			t.Errorf("%s remembers what the store alone says", n.srv.cfg.Node)
		}
	}
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) {
		t.Error("undeclared items changed the wraps")
	}
	// The nodes come up again with them, and open what they had.
	m.a = m.a.restarted()
	openThree(t, m.a, "acme", values, "after a restart")

	// The recovery pair is left in: an item takes nothing from it.
	m.e.dropWithdrawal(m.a.srv.pairLabel)
	m.e.dropWithdrawal(m.b.srv.pairLabel)
	m.e.clock.advance(closedFor + time.Second)
	if _, err := m.a.use(late); err != nil {
		t.Fatal(err)
	}
	if got := m.holders(late); !slices.Equal(got, m.labels(m.a, m.b)) {
		t.Errorf("the holders are %v, want both nodes and the recovery pair", got)
	}
	reported := map[string]bool{}
	for _, ev := range m.a.audit.all() {
		if what, ok := ev.Fields["what"].(string); ok {
			reported[what] = true
		}
	}
	for _, what := range []string{whatNodeWithdrawn, whatRecoveryWithdrawn} {
		if !reported[what] {
			t.Errorf("no fact of %s", what)
		}
	}
	validateAudit(t, m.a.audit.all())
	// Without the item the node gets its wraps back.
	m.e.dropWithdrawal(m.gone)
	m.e.clock.advance(DefaultRewrapWalkEvery + time.Minute)
	for range 2 {
		runPass(t, m.a)
	}
	if got := m.holders(late); !slices.Equal(got, all) {
		t.Errorf("without the items the holders are %v", got)
	}
}

// A plan of two nodes and no recovery pair: an item for the one leaves the other alone. It makes no key that nobody else would hold, and
// says so. With a declaration on it, it does: somebody on the node decided that it goes on alone.
//
// verifies: REQ-KEYS-351
func TestAnItemLeavesNoNodeAlone(t *testing.T) {
	m := newThreeNodes(t)
	m.e.putPairs(nil, m.a, m.b)
	m.e.revoke(targetRecipient, m.b.srv.pairLabel)
	if _, err := m.a.use(acme); err == nil {
		t.Error("a data key was made with one holder")
	}
	said := func() bool {
		return slices.ContainsFunc(m.a.audit.all(), func(ev Event) bool { return ev.Fields["what"] == whatLeftAlone })
	}
	if !said() || len(m.e.wraps()) != 0 {
		t.Errorf("no fact says why, or wraps were written: %d", len(m.e.wraps()))
	}
	validateAudit(t, m.a.audit.all())
	if _, err := m.a.revoke(withdrawal([]string{m.b.srv.pairLabel})); err != nil {
		t.Fatal(err)
	}
	m.e.clock.advance(closedFor + time.Second)
	if _, err := m.a.use(acme); err != nil {
		t.Errorf("after a declaration on the node: %v", err)
	}
}

// The node that took a declaration keeps the withdrawal when its item is gone, also after a restart, and writes the item again.
//
// verifies: REQ-KEYS-350
func TestAWithdrawalOutlivesItsItem(t *testing.T) {
	m := newThreeNodes(t)
	m.revoke(t, m.a)
	if err := m.a.reload(); err != nil {
		t.Fatal(err)
	}
	m.e.dropWithdrawal(m.gone)
	if _, err := m.a.use(acme); err != nil {
		t.Fatal(err)
	}
	if got := m.holders(acme); !slices.Equal(got, m.labels(m.a, m.b)) {
		t.Errorf("without the item the holders are %v", got)
	}
	if err := m.a.reload(); err != nil {
		t.Fatal(err)
	}
	if m.e.revocationItems()[revocationID(targetRecipient, m.gone)].GetTarget() != m.gone {
		t.Error("the item was not written again")
	}
	m.e.dropWithdrawal(m.gone)
	if m.a = m.a.restarted(); !m.a.srv.declarations.withdrew(m.gone) {
		t.Error("the withdrawal is gone after a restart")
	}
	if m.e.revocationItems()[revocationID(targetRecipient, m.gone)] == nil {
		t.Error("the start did not write the item again")
	}
}

// The declaration of the config source withdraws a node as the admin socket does, on each node that reads it, also after the plan has
// dropped the node. A recovery key is refused there too.
//
// verifies: REQ-KEYS-350
func TestTheSourceWithdrawsANode(t *testing.T) {
	m := newThreeNodes(t)
	doc := append(withdrawal([]string{m.gone}), "allow_unknown: true\n"...)
	m.e.putSource(declarationFile, doc)
	for _, n := range []*node{m.a, m.b} {
		if err := n.reload(); err != nil {
			t.Fatal(err)
		}
		if !n.srv.declarations.withdrew(m.gone) {
			t.Errorf("%s did not take it", n.srv.cfg.Node)
		}
	}
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a, m.b)
	if m.b = m.b.restarted(); !m.b.srv.declarations.withdrew(m.gone) {
		t.Error("the withdrawal is gone with the plan's entry")
	}
	m.e.putSource(declarationFile, append(withdrawal([]string{m.recovery.Public().Label()}), "allow_unknown: true\n"...))
	_ = m.a.reload()
	if m.a.srv.declarations.withdrew(m.recovery.Public().Label()) || m.e.revocationItems()[revocationID(targetRecipient, m.recovery.Public().Label())] != nil {
		t.Error("the source withdrew a recovery key")
	}
}

// The signing ring gives a node keys that its slot map does not list. DescribeNode tells them and leaves them out of what a declaration is
// to name: somebody who writes the store may have put them there. A key of another node is never told, and a ring that cannot be read stops
// nothing.
//
// verifies: REQ-KEYS-359
func TestDescribeNodeTellsTheKeysThatOnlyTheRingKnows(t *testing.T) {
	const x, y, gone = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "S6so4ozvKppaEWY0wKql5mscesqW7SqnwqkfyQ_fabw", "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	e, bs := boards(t, []string{"board-a", "board-b", "board-c"}, nil)
	ask := func(name string) *keyv2alpha1.DescribeNodeResponse {
		t.Helper()
		res, err := bs[0].n.srv.DescribeNode(context.Background(), connect.NewRequest(&keyv2alpha1.DescribeNodeRequest{Node: name}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	want := func(when string, d *keyv2alpha1.DescribeNodeResponse, kids ...string) {
		t.Helper()
		if !slices.Equal(d.GetUnlistedKids(), kids) || int(d.GetUnlistedCount()) != len(kids) || d.GetRingUnread() {
			t.Errorf("%s: %v of %d, unread %t; want %v", when, d.GetUnlistedKids(), d.GetUnlistedCount(), d.GetRingUnread(), kids)
		}
	}
	d := ask("board-b")
	want("with no ring", d)
	listed, other := d.GetKids(), ask("board-c").GetKids()
	if len(listed) == 0 || len(other) == 0 {
		t.Fatal("the boards have no listed keys")
	}
	const own = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // a key that this node holds and that no slot of the plan lists
	bs[0].n.srv.keys["spare"] = purposeKey{keyID: own}
	ring := &signerv2alpha1.SigningRing{}
	for _, k := range []struct{ kid, node, state string }{
		{own, "board-b", "active"},
		{y, "board-b", "active"}, {x, "board-b", "retiring"}, {x, "board-b", "active"}, // to tell, each once and in order
		{listed[0], "board-b", "active"}, {gone, "board-b", "dropped"}, {"DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "board-c", "active"},
		{other[0], "board-b", "active"}, {bs[0].n.srv.keys["pin-release"].keyID, "board-b", "active"}, {"x; reboot", "board-b", "active"}, // none of the node's
	} {
		ring.Keys = append(ring.Keys, &signerv2alpha1.SigningKey{KeyId: k.kid, Node: k.node, State: k.state})
	}
	e.store.put("signing-ring", "", "default", ring)
	d = ask("board-b")
	want("with the ring", d, x, y)
	if !slices.Equal(d.GetKids(), listed) {
		t.Errorf("the kids of the declaration are %v, want %v", d.GetKids(), listed)
	}
	want("by its label", ask(d.GetRecipient()), x, y)

	// The withdrawal does not revoke them. The same declaration with one of them does.
	n := bs[0].n
	revoke := func(kids ...string) {
		t.Helper()
		if _, err := n.srv.Revoke(context.Background(), connect.NewRequest(&keyv2alpha1.RevokeRequest{Declaration: withdrawal([]string{d.GetRecipient()}, kids...)})); err != nil {
			t.Fatal(err)
		}
	}
	revoke(listed...)
	if n.srv.declarations.isSticky(x) || n.srv.declarations.isSticky(y) {
		t.Error("the withdrawal revoked a key that it did not name")
	}
	revoke(append(slices.Clone(listed), x)...)
	want("after one was revoked", ask("board-b"), y)

	for i := range 70 {
		ring.Keys = append(ring.Keys, &signerv2alpha1.SigningKey{KeyId: fmt.Sprintf("E%042d", i), Node: "board-b"})
	}
	e.store.put("signing-ring", "", "default", ring)
	if d = ask("board-b"); len(d.GetUnlistedKids()) != maxNamedKeys || d.GetUnlistedCount() != 71 {
		t.Errorf("of many: %d named, %d counted", len(d.GetUnlistedKids()), d.GetUnlistedCount())
	}
	e.store.mu.Lock()
	e.store.failKind = "signing-ring"
	e.store.mu.Unlock()
	if d = ask("board-b"); !d.GetRingUnread() || d.GetUnlistedCount() != 0 || !slices.Equal(d.GetKids(), listed) {
		t.Errorf("a ring that cannot be read: %v", d)
	}
}

// DescribeNode names what the declaration of a node has to name, and the entries of the plan that are to go.
//
// verifies: REQ-KEYS-349
func TestDescribeNode(t *testing.T) {
	e, bs := boards(t, []string{"board-a", "board-b", "board-c"}, func(p *configv2alpha1.KeyPlan) {
		p.SlotMap[1].Slots = append(p.SlotMap[1].Slots, &configv2alpha1.SlotKey{Slot: "82", Purpose: "audit-log", PublicKey: p.SlotMap[2].Slots[1].PublicKey})
	})
	ask := func(name string) (*keyv2alpha1.DescribeNodeResponse, error) {
		res, err := bs[0].n.srv.DescribeNode(context.Background(), connect.NewRequest(&keyv2alpha1.DescribeNodeRequest{Node: name}))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	kidOf := func(b *board) string {
		kid, err := slotKid(ensureKey(t, b.d, "pin-release", "ES384"))
		if err != nil {
			t.Fatal(err)
		}
		return kid
	}
	label := bs[1].n.srv.pairLabel
	want := &keyv2alpha1.DescribeNodeResponse{Node: "board-b", Recipient: label, Kids: []string{kidOf(bs[1]), kidOf(bs[2])}, Left: []string{"board-a", "board-c"},
		RecipientIndex: uint32(slices.Index(e.plan.Recipients, label)), NodeKeyIndex: 1, SlotMapIndex: 1, NodeKey: bs[1].n.srv.pair.Public().Bytes()} //nolint:gosec // a small index
	for _, name := range []string{"board-b", label} {
		if got, err := ask(name); err != nil || !proto.Equal(got, want) {
			t.Errorf("%s: %v, %v\nwant %v", name, got, err, want)
		}
	}
	for name, reason := range map[string]string{"board-a": reasonThisNode, bs[0].n.srv.pairLabel: reasonThisNode, "board-x": reasonUnknownNode} {
		_, err := ask(name)
		if got, _ := refusal.Reason(err); got != reason {
			t.Errorf("%s: %v, want %s", name, err, reason)
		}
	}
	if _, err := bs[0].n.srv.Revoke(context.Background(), connect.NewRequest(&keyv2alpha1.RevokeRequest{Declaration: withdrawal([]string{label}, want.Kids...)})); err != nil {
		t.Fatalf("the declaration of what it named: %v", err)
	}
	if got, err := ask("board-b"); err != nil || !got.GetWithdrawn() {
		t.Errorf("afterwards: %v, %v", got, err)
	}
	if b, err := os.ReadFile(filepath.Join(bs[0].n.srv.cfg.StateDir, stickyFile)); err != nil || !bytes.Contains(b, []byte(stickyRecipient+label)) {
		t.Errorf("the file of the sticky set: %q, %v", b, err)
	}
}
