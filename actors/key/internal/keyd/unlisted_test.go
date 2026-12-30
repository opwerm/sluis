//go:build sluis_test

package keyd

// The removal of the wraps for recipients that the KeyPlan does not list (unlisted.go). What is deleted is gone for good,
// so most of these tests say what is not deleted.

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1alpha1 "atoom.id/common/gen/atoom/common/v1alpha1"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// changedPlan is an installation of two nodes whose recovery keys were replaced: each of its four data keys has a wrap for
// each node and for the new recovery pair, which are listed, and for the three recovery pairs of before, which are not.
type changedPlan struct {
	e        *testEnv
	a, b     *node
	former   *configv2alpha1.KeyPlan // the plan with the recovery pairs of before
	plan     *configv2alpha1.KeyPlan // the plan with the new one, without the switch
	gone     []*wrap.PairPrivate     // the recovery pairs of before
	recovery *wrap.PairPrivate
	values   sealed
}

const (
	changedKeys = 4 // of the tenant acme, of the cookies, of a KV store and of the grants
	pairLabels  = 52
)

// acme is the data key of the tenant, which every pass visits.
var acme = keyRef{tenant: "acme", purpose: "data", generation: 1}

func newChangedPlan(t *testing.T, o nodeOpts) changedPlan {
	t.Helper()
	m := changedPlan{e: newTestEnv(t, "development"), recovery: recoveryPair(t)}
	for range 3 {
		m.gone = append(m.gone, recoveryPair(t))
	}
	m.e.listRecovery(m.gone...)
	o.name = "node-1"
	m.a = m.e.startedNode(o)
	m.b = m.e.startedNode(nodeOpts{name: "node-2"})
	runPass(t, m.a) // node-2 was listed after the first keys were made
	m.values = sealThree(t, m.a, "acme")
	m.former = proto.Clone(m.e.plan).(*configv2alpha1.KeyPlan)
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a, m.b)
	m.plan = proto.Clone(m.e.plan).(*configv2alpha1.KeyPlan)
	for range 3 * changedKeys { // a small budget needs more than one, and in the end each node has a wrap of its own
		runPass(t, m.a)
		runPass(t, m.b)
	}
	m.wantWraps(t, "after the change", 3, 3)
	return m
}

// removing is the plan with the switch on.
func removing(p *configv2alpha1.KeyPlan) *configv2alpha1.KeyPlan {
	p = proto.Clone(p).(*configv2alpha1.KeyPlan)
	p.RemoveUnlistedWraps = true
	return p
}

// wantWraps says how many wraps for recipients that are gone, and how many others, each data key has.
func (m changedPlan) wantWraps(t *testing.T, when string, gone, others int) {
	t.Helper()
	forms := m.e.forms()
	if len(forms) != changedKeys {
		t.Fatalf("%s: %d data keys, want %d", when, len(forms), changedKeys)
	}
	for ref := range forms {
		if g, o := m.count(ref); g != gone || o != others {
			t.Fatalf("%s: %s/%d has %d wraps for recipients that are gone and %d others, want %d and %d", when, keyName(ref), ref.generation, g, o, gone, others)
		}
	}
}

// count is how many wraps of the data key are for recipients that are gone, and how many for others.
func (m changedPlan) count(ref keyRef) (gone, others int) {
	for label := range m.e.forms()[ref] {
		if slices.ContainsFunc(m.gone, func(p *wrap.PairPrivate) bool { return p.Public().Label() == label }) {
			gone++
		} else {
			others++
		}
	}
	return gone, others
}

// setWrap puts a wrap into the store as a writer does: with its indexes and with the next version.
func (e *testEnv) setWrap(ref keyRef, w *keyv2alpha1.DataKeyWrap) {
	e.t.Helper()
	b, err := proto.Marshal(w)
	if err != nil {
		e.t.Fatal(err)
	}
	a := &typev2alpha1.Address{Kind: "data-key-wrap", Tenant: ref.tenant, Id: storedID(ref, w)}
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	e.store.items[itemKey(a)] = &storev2alpha1.Item{
		Address: a, Version: e.store.items[itemKey(a)].GetVersion() + 1, Value: b,
		Indexes: []*commonv1alpha1.IndexEntry{
			{Name: indexByPurpose, Value: []byte(w.GetPurpose())}, {Name: indexByRecipient, Value: []byte(w.GetRecipient())},
		},
	}
}

// hookWrite runs f once, before the next write to the tenant.
func (m changedPlan) hookWrite(tenant string, f func()) {
	m.e.store.mu.Lock()
	defer m.e.store.mu.Unlock()
	m.e.store.beforeWrite = func(at string) bool {
		if at != tenant {
			return false
		}
		f()
		return true
	}
}

// refusals are the facts of a removal that was refused.
// removals are the facts of the wraps that were deleted for a recipient that is gone, and not those that a node deleted for itself.
func (m changedPlan) removals(n *node) (out []Event) {
	for _, ev := range n.facts(ActionWrapRemove) {
		if slices.ContainsFunc(m.gone, func(p *wrap.PairPrivate) bool { return p.Public().Label() == ev.Fields["recipient"] }) {
			out = append(out, ev)
		}
	}
	return out
}

func (n *node) refusals() (out []Event) {
	for _, ev := range n.facts(ActionRefuse) {
		if ev.Fields["op"] == opRewrap {
			out = append(out, ev)
		}
	}
	return out
}

// Without the switch no pass deletes a wrap or opens a key for it, now or an hour later.
func TestUnlistedWrapsStayWithoutTheSwitch(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	before, ecdhs := m.e.wrapsSnapshot(), m.a.driver.ecdhs.Load()
	for range 3 {
		runPass(t, m.a)
		runPass(t, m.b)
		m.e.clock.advance(DefaultRewrapWalkEvery)
	}
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) || m.a.driver.ecdhs.Load() != ecdhs {
		t.Error("a pass changed a wrap or opened a key")
	}
	if got := m.removals(m.a); len(got) != 0 {
		t.Errorf("facts of removals: %v", got)
	}
}

// verifies: REQ-KEYS-296, REQ-KEYS-299, REQ-KEYS-300
// With the switch the next pass deletes every wrap for a recipient that is not listed: one fact for each, and every value
// still opens, from the cache and from the wraps that are left.
func TestUnlistedWrapsAreRemoved(t *testing.T) {
	logs := captureLog(t)
	m := newChangedPlan(t, nodeOpts{})
	keys := m.e.opened(m.a, m.recovery)
	out, err := checkOf(t, m.a)
	for _, want := range []string{
		"wraps for or by unlisted pairs: 12\n", "data keys with a wrap for or by an unlisted pair: 4\n",
		"data keys with an unlisted wrap that this node cannot compare: 0\n", "unlisted wraps are removed: false\n",
	} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("check before does not say %q: %v\n%s", want, err, out)
		}
	}
	m.e.putPlan(removing(m.plan))
	out, err = checkOf(t, m.a)
	if err != nil || !strings.Contains(out, "unlisted wraps are removed: true\n") || !strings.Contains(out, "look for key.refuse with op rewrap") {
		t.Errorf("check with the switch on: %v\n%s", err, out)
	}

	// The pass of the start deletes nothing: it runs before key@ serves.
	again := m.b.restarted()
	m.wantWraps(t, "after a start", 3, 3)

	ecdhs := m.a.driver.ecdhs.Load()
	runPass(t, m.a)
	m.wantWraps(t, "after the pass", 0, 3)
	if got := m.a.driver.ecdhs.Load() - ecdhs; got != 2*changedKeys {
		t.Errorf("%d agreements for %d data keys, want the two of one open for each", got, changedKeys)
	}
	if got := m.e.opened(m.a, m.recovery); !maps.Equal(got, keys) {
		t.Error("the recovery pair opens other keys than before")
	}

	facts := m.removals(m.a)
	if len(facts) != 3*changedKeys {
		t.Fatalf("%d facts for %d removed wraps", len(facts), 3*changedKeys)
	}
	kv := 0
	for _, f := range facts {
		if f.Failure || len(f.Fields["recipient"].(string)) != pairLabels || f.Fields["generation"] != int64(1) || (f.Fields["purpose"] == "data") != (f.Tenant == "acme") {
			t.Errorf("the fact %+v", f)
		}
		if f.Fields["kv_store"] == "team" {
			kv++
		}
	}
	if kv != 3 {
		t.Errorf("%d facts name the KV store, want 3", kv)
	}
	if strings.Contains(logs.String(), "acme") {
		t.Error("the log names the tenant")
	}

	// The next passes find nothing to do and drop nothing from the cache.
	runPass(t, m.a)
	if m.a.driver.ecdhs.Load() != ecdhs+2*changedKeys || m.a.srv.cache.get(acme) == nil {
		t.Error("a pass over a clean store opened a key, or dropped one from the cache")
	}
	openThree(t, m.a, "acme", m.values, "from the cache")
	openThree(t, m.a.restarted(), "acme", m.values, "from the wraps that are left")
	openThree(t, again, "acme", m.values, "on the other node")
	out, err = checkOf(t, again)
	if err != nil || !strings.Contains(out, "wraps for or by unlisted pairs: 0\n") || strings.Contains(out, "key.refuse") {
		t.Errorf("check after: %v\n%s", err, out)
	}
}

// A data key that lacks a wrap for a listed recipient gets it and loses nothing in that pass, and a wrap of another form
// under the label of a listed recipient is no wrap for it.
//
// verifies: REQ-KEYS-296
func TestOneLackingRecipientStopsTheRemoval(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	third := recoveryPair(t)
	m.e.putPairs([]*wrap.PairPrivate{m.recovery, third}, m.a, m.b)
	m.e.putPlan(removing(m.e.plan))
	runPass(t, m.a)
	m.wantWraps(t, "the pass that adds the wraps", 3, 4)
	runPass(t, m.a)
	if g, o := m.count(acme); g != 0 || o != 4 {
		t.Errorf("after the next pass %d wraps for recipients that are gone and %d others", g, o)
	}

	for _, form := range []string{"", "later"} {
		for name, label := range map[string]func(changedPlan) string{
			"the recovery pair": func(m changedPlan) string { return m.recovery.Public().Label() },
		} {
			m = newChangedPlan(t, nodeOpts{})
			for _, s := range m.e.stored() { // by either node
				if s.ref == acme && s.w.GetRecipient() == label(m) {
					s.w.Form = form
					m.e.setWrap(acme, s.w)
				}
			}
			m.e.putPlan(removing(m.plan))
			runPass(t, m.a)
			if g, o := m.count(acme); g != 3 || o != 3 {
				t.Errorf("the wrap of %s has the form %q: %d wraps for recipients that are gone and %d others, want all six", name, form, g, o)
			}
			// The node made its own anew in that pass, and removes only in the next one.
			if out, err := checkOf(t, m.a); err != nil || !strings.Contains(out, "data keys without a wrap for a listed recipient: 0\n") {
				t.Errorf("the check with the form %q for %s: %v\n%s", form, name, err, out)
			}
		}
	}
}

// The wrap of this node does not open: nothing of that data key goes, the pass says so, an audit fact says it once, and the
// other keys are not held up.
//
// verifies: REQ-KEYS-298
func TestAnOwnWrapThatDoesNotOpenStopsTheRemoval(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	w := ownWrapOf(t, m.e, "acme", "data", m.a.srv.pairLabel)
	w.WrappedKey[0] ^= 1
	m.e.setWrap(acme, w)
	m.a.srv.cache.drop(acme) // else the node puts its wrap right from the key in its cache
	before := m.e.forms()[acme]
	m.e.putPlan(removing(m.plan))
	err := m.a.srv.Rewrap(context.Background())
	if err == nil || !strings.Contains(err.Error(), "data/1: ") || !strings.Contains(err.Error(), "does not open") || strings.Count(err.Error(), "tenant ") != 1 {
		t.Fatalf("the pass says %v", err)
	}
	for ref := range m.e.forms() {
		if g, o := m.count(ref); ref != acme && (g != 0 || o != 3) {
			t.Errorf("%s: %d wraps for recipients that are gone and %d others: another key was held up", keyName(ref), g, o)
		}
	}
	if got := m.e.forms()[acme]; !maps.Equal(got, before) {
		t.Errorf("the wraps of the key are %v, before %v", got, before)
	}
	facts := m.a.refusals()
	if len(facts) != 1 || facts[0].Tenant != "acme" || facts[0].Reason != reasonRecipient || !facts[0].Failure || facts[0].Fields["what"] != whatDoesNotOpen ||
		facts[0].Fields["purpose"] != "data" || facts[0].Fields["generation"] != int64(1) || facts[0].Fields["recipient"] != m.a.srv.pairLabel {
		t.Fatalf("the facts %+v", facts)
	}

	// It is not tried again in this walk; the next one says it again, with no second fact.
	ecdhs := m.a.driver.ecdhs.Load()
	runPass(t, m.a)
	if m.a.driver.ecdhs.Load() != ecdhs {
		t.Error("the key was opened again in the same walk")
	}
	m.e.clock.advance(DefaultRewrapWalkEvery)
	if err := m.a.srv.Rewrap(context.Background()); err == nil || len(m.a.refusals()) != 1 {
		t.Errorf("the next walk: %v, %d facts", err, len(m.a.refusals()))
	}
	if out, err := checkOf(t, m.a); err != nil || !strings.Contains(out, "look for key.refuse with op rewrap") {
		t.Errorf("check: %v\n%s", err, out)
	}
	// The other node opens its own wrap of the key, and the refusal here does not hold up the removal there.
	// It sees by the check that the wrap is not as it was made, so the node gets another one first.
	for range 4 {
		runPass(t, m.b)
		_ = m.a.srv.Rewrap(context.Background())
		m.e.clock.advance(DefaultRewrapWalkEvery)
	}
	m.wantWraps(t, "after passes of both nodes", 0, 3)
}

// The wraps of a board that left the list, such as a stolen one, go. The board that is not listed removes nothing itself,
// whatever it holds.
//
// verifies: REQ-KEYS-296
func TestTheWrapsOfAStolenBoardAreRemoved(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a)
	m.e.putPlan(removing(m.e.plan))
	ecdhs := m.b.driver.ecdhs.Load()
	runPass(t, m.b)
	m.wantWraps(t, "after a pass of the unlisted board", 3, 3)
	if m.b.driver.ecdhs.Load() != ecdhs {
		t.Error("the unlisted board opened a key for nothing")
	}
	out, err := checkOf(t, m.b)
	if err != nil || !strings.Contains(out, "data keys with an unlisted wrap that this node cannot compare: 4\n") || strings.Contains(out, "key.refuse") {
		t.Errorf("check on the unlisted board: %v\n%s", err, out)
	}

	runPass(t, m.a)
	m.wantWraps(t, "without the second board", 0, 2)
	if got := m.e.wrapRecipients()[m.b.srv.pairLabel]; got != 0 {
		t.Errorf("%d wraps for the stolen board", got)
	}
	openThree(t, m.a.restarted(), "acme", m.values, "after the removal")
}

// What is written between the open and the deletion wins: nothing is deleted, it is no error, and the next pass looks
// again. A tenant that is erased meanwhile stays erased.
//
// verifies: REQ-KEYS-297
func TestAChangeDuringTheRemovalWins(t *testing.T) {
	for name, c := range map[string]struct {
		change     func(t *testing.T, m changedPlan, label string)
		gone, left int // the unlisted wraps of the key after the pass, and after the next
	}{
		"the own wrap was written again": {func(t *testing.T, m changedPlan, _ string) {
			m.e.setWrap(acme, ownWrapOf(t, m.e, "acme", "data", m.a.srv.pairLabel))
		}, 3, 0},
		"an unlisted wrap was written again": {func(t *testing.T, m changedPlan, label string) {
			m.e.setWrap(acme, ownWrapOf(t, m.e, "acme", "data", label))
		}, 3, 0},
		"an unlisted wrap is gone": {func(_ *testing.T, m changedPlan, label string) {
			m.e.drop(func(s storedWrap) bool { return s.ref == acme && s.w.GetRecipient() == label })
		}, 2, 0},
		"the tenant is erased": {func(_ *testing.T, m changedPlan, _ string) { m.e.store.eraseWraps("acme") }, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			m := newChangedPlan(t, nodeOpts{})
			m.e.putPlan(removing(m.plan))
			m.hookWrite("acme", func() { c.change(t, m, m.gone[0].Public().Label()) })
			runPass(t, m.a)
			if g, _ := m.count(acme); g != c.gone {
				t.Fatalf("%d unlisted wraps after the pass, want %d", g, c.gone)
			}
			for _, f := range m.removals(m.a) {
				if f.Tenant == "acme" {
					t.Fatalf("a fact of a wrap that was not removed: %+v", f)
				}
			}
			runPass(t, m.a)
			g, o := m.count(acme)
			if g != c.left {
				t.Errorf("%d unlisted wraps after the next pass, want %d", g, c.left)
			}
			if erased := strings.Contains(name, "erased"); erased != (o == 0) {
				t.Errorf("%d other wraps of the key", o)
			}
		})
	}
}

// The listing after the open and the plan at that moment decide, not those the pass began with.
//
// verifies: REQ-KEYS-296
func TestTheRemovalLooksAgainAfterTheOpen(t *testing.T) {
	for name, change := range map[string]func(m changedPlan){
		"the switch is off again":     func(m changedPlan) { m.e.putPlan(m.plan) },
		"the former plan is back":     func(m changedPlan) { m.e.putPlan(removing(m.former)) },
		"a listed wrap is gone":       func(m changedPlan) { m.dropFor(m.b.srv.pairLabel) },
		"the node's own wrap is gone": func(m changedPlan) { m.dropFor(m.a.srv.pairLabel) },
		"the listing fails": func(m changedPlan) {
			m.e.store.mu.Lock()
			defer m.e.store.mu.Unlock()
			m.e.store.listKind, m.e.store.refuseLinearizable = "data-key-wrap", true
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newChangedPlan(t, nodeOpts{})
			m.e.putPlan(removing(m.plan))
			opens := m.a.driver.ecdhs.Load() + 1
			m.e.store.mu.Lock()
			// The first listing after the first key was opened.
			m.e.store.beforeList = func(kind string) bool {
				if kind != "data-key-wrap" || m.a.driver.ecdhs.Load() < opens {
					return false
				}
				change(m)
				return true
			}
			m.e.store.mu.Unlock()
			err := m.a.srv.Rewrap(context.Background())
			if m.a.driver.ecdhs.Load() < opens {
				t.Fatal("no key was opened")
			}
			for ref := range m.e.forms() {
				if g, _ := m.count(ref); g != 3 {
					t.Errorf("%s has %d of its 3 unlisted wraps: something was deleted", keyName(ref), g)
				}
			}
			if got := m.removals(m.a); len(got) != 0 {
				t.Errorf("%d facts of removals", len(got))
			}
			if name == "the listing fails" && err == nil {
				t.Error("a pass that cannot list has no error")
			}
		})
	}
}

// dropFor deletes every wrap for a recipient.
func (m changedPlan) dropFor(label string) {
	m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == label })
}

// The switch starts a walk at once, so it reaches a tenant that nothing used, an hour after the last walk or not.
//
// verifies: REQ-KEYS-296
func TestTheSwitchReachesATenantThatNothingUsed(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	without := proto.Clone(i.e.plan).(*configv2alpha1.KeyPlan)
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	i.rewrap(t)
	i.e.putPlan(without)
	i.rewrap(t)
	if got := i.lacking(t, recovery); got != 0 {
		t.Fatalf("%d keys lost a wrap without the switch", got)
	}
	i.e.putPlan(removing(without))
	i.rewrap(t)
	if got, keys := i.lacking(t, recovery), len(i.e.keysOfWraps(t)); got != keys || keys < 3 {
		t.Errorf("%d of %d keys have no wrap for the recipient that left the list", got, keys)
	}
}

// While store@ does not list the tenants, nothing is deleted, of the tenants that are known either.
func TestNoRemovalFromAnIncompleteListing(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.plan))
	set := func(v bool) {
		m.e.store.mu.Lock()
		defer m.e.store.mu.Unlock()
		m.e.store.failTenants = v
	}
	set(true)
	if err := m.a.srv.Rewrap(context.Background()); err == nil {
		t.Error("the pass has no error")
	}
	m.wantWraps(t, "without the list of tenants", 3, 3)
	set(false)
	runPass(t, m.a)
	m.wantWraps(t, "with it", 0, 3)
}

// A locked card stops the removal, and the wraps go when it answers again, without the wait for the next walk.
func TestALockedCardRemovesNothing(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.plan))
	lock := func(v bool) {
		m.a.driver.mu.Lock()
		defer m.a.driver.mu.Unlock()
		m.a.driver.locked = v
	}
	lock(true)
	if err := m.a.srv.Rewrap(context.Background()); err == nil || strings.Count(err.Error(), "tenant ") != 1 {
		t.Errorf("want one failure from a locked card, got %v", err)
	}
	m.wantWraps(t, "with a locked card", 3, 3)
	if got := m.a.refusals(); len(got) != 0 {
		t.Errorf("a card that does not answer is no refusal: %v", got)
	}
	lock(false)
	runPass(t, m.a)
	runPass(t, m.a)
	m.wantWraps(t, "after the card is back", 0, 3)
}

// The opens of a removal are opens of the pass: they count against its budget and wait for their turn.
//
// verifies: REQ-KEYS-291
func TestTheRemovalKeepsTheBudgetAndThePace(t *testing.T) {
	for _, budget := range []int{1, 3} {
		m := newChangedPlan(t, nodeOpts{rewrapOpens: budget})
		m.e.putPlan(removing(m.plan))
		for left := changedKeys; left > 0; {
			want := min(budget, left)
			left -= want
			ecdhs := m.a.driver.ecdhs.Load()
			runPass(t, m.a)
			if got := m.a.driver.ecdhs.Load() - ecdhs; got != int64(2*want) {
				t.Fatalf("budget %d: %d agreements in a pass, want two for each of %d keys", budget, got, want)
			}
			if got := len(m.e.stored()); got != 4*changedKeys+3*left { // one of each node for itself and for the recovery pair
				t.Fatalf("budget %d, with %d keys left: %d wraps", budget, left, got)
			}
		}
		m.wantWraps(t, "after a pass for each key", 0, 3)
	}

	const gap = 20 * time.Millisecond
	m := newChangedPlan(t, nodeOpts{rewrapGap: gap})
	m.e.putPlan(removing(m.plan))
	start := time.Now()
	runPass(t, m.a)
	// Four opens have at least three gaps between them.
	if took := time.Since(start); took < 3*gap {
		t.Errorf("four opens took %s with a gap of %s", took, gap)
	}
	m.wantWraps(t, "after the slow pass", 0, 3)
}

// A node that stops between two deletions leaves a state that it finishes when it is back.
//
// verifies: REQ-KEYS-297
func TestACrashBetweenTwoDeletions(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.plan))
	m.a.srv.maxRemovalsOverride = 1
	for left := 2; left >= 1; left-- {
		runPass(t, m.a)
		m.wantWraps(t, "part of the way", left, 3)
	}
	// The third deletion does not come: the pass ends before its write.
	ctx, cancel := context.WithCancel(context.Background())
	m.hookWrite("acme", cancel)
	if err := m.a.srv.Rewrap(ctx); err == nil {
		t.Fatal("an interrupted pass said it was complete")
	}
	n := m.a.restarted()
	openThree(t, n, "acme", m.values, "half way")
	runPass(t, n)
	m.wantWraps(t, "after the restart", 0, 3)
	openThree(t, n, "acme", m.values, "at the end")
}

// Two nodes remove at the same time: every wrap goes once, and every value opens on both.
//
// verifies: REQ-KEYS-297
func TestTwoNodesRemoveAtTheSameTime(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.plan))
	for range 3 {
		var wg sync.WaitGroup
		for _, n := range []*node{m.a, m.b} {
			wg.Go(func() {
				if err := n.srv.Rewrap(context.Background()); err != nil {
					t.Errorf("Rewrap: %v", err)
				}
			})
		}
		wg.Wait()
	}
	m.wantWraps(t, "after both", 0, 3)
	if got := len(m.removals(m.a)) + len(m.removals(m.b)); got != 3*changedKeys {
		t.Errorf("%d facts for %d removed wraps", got, 3*changedKeys)
	}
	for _, n := range []*node{m.a, m.b} {
		openThree(t, n.restarted(), "acme", m.values, "after both")
	}
}

// Two nodes have two plans, as they do while a new KeyPlan reaches one after the other. The one with the former plan writes
// its wraps again, which costs no more than one removal in a walk; and when both plans remove, no data key ever loses its
// last wrap.
//
// verifies: REQ-KEYS-297
func TestTwoNodesWithTwoPlans(t *testing.T) {
	for name, both := range map[string]bool{"one removes": false, "both remove": true} {
		t.Run(name, func(t *testing.T) {
			m := newChangedPlan(t, nodeOpts{})
			keys := m.e.opened(m.a, m.recovery)
			m.b.stop()
			dir := shortDir(t)
			theirs := m.former
			if both {
				theirs = removing(m.former)
			}
			for _, f := range []string{planFile, boundaryFile, declarationFile} {
				if doc := readSourceFile(t, m.e.configDir, f); doc != nil {
					writeSource(t, dir, f, doc)
				}
			}
			writeSource(t, dir, planFile, planPayload(t, theirs))
			b := m.e.newNode(nodeOpts{name: "node-2", driver: m.b.driver, stateDir: m.b.srv.cfg.StateDir, unlisted: true})
			b.srv.cfg.ConfigDir = dir
			b.start()
			m.e.putPlan(removing(m.plan))

			writes := m.e.store.wrapWriteCount()
			const passes = 6
			for range passes {
				var wg sync.WaitGroup
				for _, n := range []*node{m.a, b} {
					wg.Go(func() { _ = n.srv.Rewrap(context.Background()) })
					if !both {
						wg.Wait() // one after the other: a write that another one delays starts a new walk, and the counts below are of one
					}
				}
				wg.Wait()
				if got := len(m.e.forms()); got != changedKeys {
					t.Fatalf("%d data keys have a wrap, want %d", got, changedKeys)
				}
			}
			if !both {
				// node-2 wrote the former wraps again at most once for each key: node-1 removes them once in a walk.
				if got := m.e.store.wrapWriteCount() - writes; got > 3*changedKeys {
					t.Errorf("%d wraps were written again in %d passes", got, passes)
				}
				// Those by node-1 from before, and those that node-2 made at its start.
				if got := len(m.removals(m.a)); got > 2*3*changedKeys {
					t.Errorf("%d wraps were removed in one walk", got)
				}
			}
			// Both get the new plan, and one more walk leaves the same keys and only their listed wraps.
			writeSource(t, dir, planFile, planPayload(t, removing(m.plan)))
			for range 3 {
				m.e.clock.advance(DefaultRewrapWalkEvery)
				runPass(t, b)
				runPass(t, m.a)
			}
			m.wantWraps(t, "with one plan", 0, 3)
			if got := m.e.opened(m.a, m.recovery); !maps.Equal(got, keys) {
				t.Error("the data keys are not those of before")
			}
			openThree(t, m.a.restarted(), "acme", m.values, "with one plan")
		})
	}
}

// A wrap that this build cannot read is left alone: one with no form, with an id that does not parse, of an unknown form, or
// that is not the one of its address.
//
// verifies: REQ-KEYS-304
func TestWhatIsNotUnderstoodStays(t *testing.T) {
	m := newChangedPlan(t, nodeOpts{})
	gone := m.gone[0].Public().Label()
	good := ownWrapOf(t, m.e, "acme", "data", gone)
	stays := map[string]*keyv2alpha1.DataKeyWrap{}
	put := func(id string, change func(*keyv2alpha1.DataKeyWrap)) {
		w := proto.Clone(good).(*keyv2alpha1.DataKeyWrap)
		change(w)
		m.e.store.put("data-key-wrap", "acme", id, w)
		m.e.store.mu.Lock()
		m.e.store.items["acme|data-key-wrap|"+id].Indexes = []*commonv1alpha1.IndexEntry{{Name: indexByPurpose, Value: []byte("data")}}
		m.e.store.mu.Unlock()
		stays[id] = w
	}
	label := func(c string) string { return strings.Repeat(c, pairLabels) }
	put("data/1/node-9-abc", func(w *keyv2alpha1.DataKeyWrap) { w.Recipient, w.Form = "node-9-abc", "" })
	put("data/one/"+label("a"), func(w *keyv2alpha1.DataKeyWrap) { w.Recipient = label("a") })
	put("data/1/"+label("b"), func(w *keyv2alpha1.DataKeyWrap) { w.Recipient, w.Form = label("b"), "later" })
	put("data/1/"+label("c"), func(*keyv2alpha1.DataKeyWrap) {})
	put("data/1/"+label("d"), func(w *keyv2alpha1.DataKeyWrap) { w.Recipient, w.Generation = label("d"), 2 })
	m.e.putPlan(removing(m.plan))
	runPass(t, m.a)
	have := m.e.wraps()
	for id := range stays {
		if _, ok := have["acme|data-key-wrap|"+id]; !ok {
			t.Errorf("%s was deleted", id)
		}
	}
	if _, ok := have["acme|data-key-wrap|"+storedID(acme, good)]; ok {
		t.Error("the wrap that is understood stays")
	}
	out, _ := checkOf(t, m.a)
	if !strings.Contains(out, "wraps for or by unlisted pairs: 2\n") || !strings.Contains(out, "cannot compare: 1\n") ||
		!strings.Contains(out, "wraps of a form that this release does not open: 2\n") {
		t.Errorf("check:\n%s", out)
	}
}
