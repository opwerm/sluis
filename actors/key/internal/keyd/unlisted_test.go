//go:build sluis_test

package keyd

// The removal of the wraps for recipients that the KeyPlan does not list (unlisted.go). What is deleted is gone for good,
// so most of these tests say what is not deleted.

import (
	"bytes"
	"context"
	"maps"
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

// movedPlan is an installation of two nodes after the move to a plan of pairs: each of its four data keys has an older wrap
// for each node and for the older recovery key, and a pair wrap for each node and for the recovery pair.
type movedPlan struct {
	e        *testEnv
	a, b     *node
	older    *configv2alpha1.KeyPlan // the plan of thumbprints
	pairs    *configv2alpha1.KeyPlan // the plan of pairs, without the switch
	recovery *wrap.PairPrivate
	values   sealed
}

const movedKeys = 4 // of the tenant acme, of the cookies, of a KV store and of the grants

// acme is the data key of the tenant, which every pass visits.
var acme = keyRef{tenant: "acme", purpose: "data", generation: 1}

func newMovedPlan(t *testing.T, o nodeOpts) movedPlan {
	t.Helper()
	m := movedPlan{e: newTestEnv(t, "development"), recovery: recoveryPair(t)}
	m.e.listRecovery(newOutsider(t))
	o.name = "node-1"
	m.a = m.e.startedNode(o)
	m.b = m.e.startedNode(nodeOpts{name: "node-2"})
	runPass(t, m.a) // node-2 was listed after the first keys were made
	m.values = sealThree(t, m.a, "acme")
	m.older = proto.Clone(m.e.plan).(*configv2alpha1.KeyPlan)
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a, m.b)
	m.pairs = proto.Clone(m.e.plan).(*configv2alpha1.KeyPlan)
	for range movedKeys {
		runPass(t, m.a) // a small budget needs more than one
	}
	m.wantForms(t, "after the move", 3, 3)
	return m
}

// removing is the plan with the switch on.
func removing(p *configv2alpha1.KeyPlan) *configv2alpha1.KeyPlan {
	p = proto.Clone(p).(*configv2alpha1.KeyPlan)
	p.RemoveUnlistedWraps = true
	return p
}

// wantForms says how many older and how many pair wraps each data key has.
func (m movedPlan) wantForms(t *testing.T, when string, older, pairs int) {
	t.Helper()
	forms := m.e.forms()
	if len(forms) != movedKeys {
		t.Fatalf("%s: %d data keys, want %d", when, len(forms), movedKeys)
	}
	for ref, f := range forms {
		if o, p := countForms(f); o != older || p != pairs {
			t.Fatalf("%s: %s/%d has %d older and %d pair wraps, want %d and %d", when, keyName(ref), ref.generation, o, p, older, pairs)
		}
	}
}

func countForms(f map[string]string) (older, pairs int) {
	for _, form := range f {
		if form == wrap.PairForm {
			pairs++
		} else {
			older++
		}
	}
	return older, pairs
}

// setWrap puts a wrap into the store as a writer does: with its indexes and with the next version.
func (e *testEnv) setWrap(ref keyRef, w *keyv2alpha1.DataKeyWrap) {
	e.t.Helper()
	b, err := proto.Marshal(w)
	if err != nil {
		e.t.Fatal(err)
	}
	a := &typev2alpha1.Address{Kind: "data-key-wrap", Tenant: ref.tenant, Id: wrapID(ref, w.GetRecipient())}
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	e.store.items[itemKey(a)] = &storev2alpha1.Item{
		Address: a, Version: e.store.items[itemKey(a)].GetVersion() + 1, Value: b,
		Indexes: []*commonv1alpha1.IndexEntry{
			{Name: indexByPurpose, Value: []byte(w.GetPurpose())}, {Name: indexByRecipient, Value: []byte(w.GetRecipient())},
		},
	}
}

// olderWrap makes a wrap of the older form for a node, of the data key given.
func olderWrap(t *testing.T, n *node, ref keyRef, key []byte) *keyv2alpha1.DataKeyWrap {
	t.Helper()
	it, err := n.srv.wrapFor(ref, recipient{id: n.srv.wrappingID, label: n.srv.recipient, pub: n.srv.wrappingPub}, key)
	if err != nil {
		t.Fatal(err)
	}
	return it.Wrap
}

// hookWrite runs f once, before the next write to the tenant.
func (m movedPlan) hookWrite(tenant string, f func()) {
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
	m := newMovedPlan(t, nodeOpts{})
	before, ecdhs := m.e.wrapsSnapshot(), m.a.driver.ecdhs.Load()
	for range 3 {
		runPass(t, m.a)
		runPass(t, m.b)
		m.e.clock.advance(DefaultRewrapWalkEvery)
	}
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) || m.a.driver.ecdhs.Load() != ecdhs {
		t.Error("a pass changed a wrap or opened a key")
	}
	if got := m.a.facts(ActionWrapRemove); len(got) != 0 {
		t.Errorf("facts of removals: %v", got)
	}
}

// verifies: REQ-KEYS-296, REQ-KEYS-299, REQ-KEYS-300
// With the switch the next pass deletes every wrap for a recipient that is not listed: one fact for each, and every value
// still opens, from the cache and from the wraps that are left.
func TestUnlistedWrapsAreRemoved(t *testing.T) {
	logs := captureLog(t)
	m := newMovedPlan(t, nodeOpts{})
	keys := m.e.opened(m.a, m.recovery)
	out, err := checkOf(t, m.a)
	for _, want := range []string{
		"wraps for unlisted recipients: 12\n", "data keys with a wrap for an unlisted recipient: 4\n",
		"data keys with an unlisted wrap that this node cannot compare: 0\n", "unlisted wraps are removed: false\n",
	} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("check before does not say %q: %v\n%s", want, err, out)
		}
	}
	m.e.putPlan(removing(m.pairs))
	out, err = checkOf(t, m.a)
	if err != nil || !strings.Contains(out, "unlisted wraps are removed: true\n") || !strings.Contains(out, "look for key.refuse with op rewrap") {
		t.Errorf("check with the switch on: %v\n%s", err, out)
	}

	// The pass of the start deletes nothing: it runs before key@ serves.
	again := m.b.restarted()
	m.wantForms(t, "after a start", 3, 3)

	ecdhs := m.a.driver.ecdhs.Load()
	runPass(t, m.a)
	m.wantForms(t, "after the pass", 0, 3)
	if got := m.a.driver.ecdhs.Load() - ecdhs; got != 2*movedKeys {
		t.Errorf("%d unwraps for %d data keys, want two for each", got, movedKeys)
	}
	if got := m.e.opened(m.a, m.recovery); !maps.Equal(got, keys) {
		t.Error("the recovery pair opens other keys than before")
	}

	facts := m.a.facts(ActionWrapRemove)
	if len(facts) != 3*movedKeys {
		t.Fatalf("%d facts for %d removed wraps", len(facts), 3*movedKeys)
	}
	kv := 0
	for _, f := range facts {
		if f.Failure || len(f.Fields["recipient"].(string)) != derivedLabelLen || f.Fields["generation"] != int64(1) || (f.Fields["purpose"] == "data") != (f.Tenant == "acme") {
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
	if m.a.driver.ecdhs.Load() != ecdhs+2*movedKeys || m.a.srv.cache.get(acme) == nil {
		t.Error("a pass over a clean store opened a key, or dropped one from the cache")
	}
	openThree(t, m.a, "acme", m.values, "from the cache")
	openThree(t, m.a.restarted(), "acme", m.values, "from the pair wraps")
	openThree(t, again, "acme", m.values, "on the other node")
	out, err = checkOf(t, again)
	if err != nil || !strings.Contains(out, "wraps for unlisted recipients: 0\n") || strings.Contains(out, "key.refuse") {
		t.Errorf("check after: %v\n%s", err, out)
	}
}

// A data key that lacks a wrap for a listed recipient gets it and loses nothing in that pass; a listed recipient that has
// no key at all stops the removal for good.
//
// verifies: REQ-KEYS-296
func TestOneLackingRecipientStopsTheRemoval(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	third := recoveryPair(t)
	m.e.putPairs([]*wrap.PairPrivate{m.recovery, third}, m.a, m.b)
	m.e.putPlan(removing(m.e.plan))
	runPass(t, m.a)
	m.wantForms(t, "the pass that adds the wraps", 3, 4)
	runPass(t, m.a)
	if o, p := countForms(m.e.forms()[acme]); o != 0 || p != 4 {
		t.Errorf("after the next pass %d older and %d pair wraps", o, p)
	}

	// A plan of thumbprints that lists a recipient whose certificate nobody has.
	m = newMovedPlan(t, nodeOpts{})
	plan := removing(m.older)
	plan.Recipients = append(plan.Recipients, newOutsider(t).id)
	m.e.putPlan(plan)
	for range 2 {
		runPass(t, m.a)
		m.e.clock.advance(DefaultRewrapWalkEvery)
	}
	m.wantForms(t, "with a recipient that has no key", 3, 3)
	// A wrap under the label of a listed recipient that is not one of the plan's form is no wrap for it.
	m = newMovedPlan(t, nodeOpts{})
	w := ownWrapOf(t, m.e, "acme", "data", m.recovery.Public().Label())
	w.Form = ""
	m.e.setWrap(acme, w)
	m.e.putPlan(removing(m.pairs))
	runPass(t, m.a)
	if o, _ := countForms(m.e.forms()[acme]); o != 4 {
		t.Errorf("%d older wraps of the key whose recovery wrap has another form, want all 4", o)
	}
}

// The two wraps of this node hold different keys, or one of them does not open: nothing of that data key goes, the pass
// says so, an audit fact says it once, and the other keys are not held up.
//
// verifies: REQ-KEYS-298
func TestWrapsThatProveNothingStopTheRemoval(t *testing.T) {
	broken := func(w *keyv2alpha1.DataKeyWrap) *keyv2alpha1.DataKeyWrap {
		w.WrappedKey[0] ^= 1
		return w
	}
	for name, c := range map[string]struct {
		spoil func(t *testing.T, m movedPlan) *keyv2alpha1.DataKeyWrap
		what  string
		said  string
		pair  bool // the fact names the pair's label
	}{
		"another key": {func(t *testing.T, m movedPlan) *keyv2alpha1.DataKeyWrap {
			return olderWrap(t, m.a, acme, bytes.Repeat([]byte{7}, wrap.DataKeyLen))
		}, "wraps-differ", "hold different keys", false},
		"the older one does not open": {func(t *testing.T, m movedPlan) *keyv2alpha1.DataKeyWrap {
			return broken(ownWrapOf(t, m.e, "acme", "data", m.a.srv.recipient))
		}, "wrap-does-not-open", "does not open", false},
		"the listed one does not open": {func(t *testing.T, m movedPlan) *keyv2alpha1.DataKeyWrap {
			return broken(ownWrapOf(t, m.e, "acme", "data", m.a.srv.pairLabel))
		}, "wrap-does-not-open", "does not open", true},
		"the older one has an unknown form": {func(t *testing.T, m movedPlan) *keyv2alpha1.DataKeyWrap {
			w := ownWrapOf(t, m.e, "acme", "data", m.a.srv.recipient)
			w.Form = "later"
			return w
		}, "wrap-does-not-open", "does not know", false},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMovedPlan(t, nodeOpts{})
			m.e.setWrap(acme, c.spoil(t, m))
			before := m.e.forms()[acme]
			m.e.putPlan(removing(m.pairs))
			err := m.a.srv.Rewrap(context.Background())
			if err == nil || !strings.Contains(err.Error(), "data/1: ") || !strings.Contains(err.Error(), c.said) || strings.Count(err.Error(), "tenant ") != 1 {
				t.Fatalf("the pass says %v", err)
			}
			for ref, f := range m.e.forms() {
				if o, p := countForms(f); ref != acme && (o != 0 || p != 3) {
					t.Errorf("%s: %d older and %d pair wraps: another key was held up", keyName(ref), o, p)
				}
			}
			if got := m.e.forms()[acme]; !maps.Equal(got, before) {
				t.Errorf("the wraps of the key are %v, before %v", got, before)
			}
			label := m.a.srv.recipient
			if c.pair {
				label = m.a.srv.pairLabel
			}
			facts := m.a.refusals()
			if len(facts) != 1 || facts[0].Tenant != "acme" || facts[0].Reason != reasonRecipient || !facts[0].Failure || facts[0].Fields["what"] != c.what ||
				facts[0].Fields["purpose"] != "data" || facts[0].Fields["generation"] != int64(1) || facts[0].Fields["recipient"] != label {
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
			// The refusal does not stop a wrap that a listed recipient lacks.
			if name == "another key" {
				lost := "acme|data-key-wrap|" + wrapID(acme, m.recovery.Public().Label())
				m.e.drop(func(s storedWrap) bool { return s.at == lost })
				runPass(t, m.a)
				if f := m.e.forms()[acme]; f[m.recovery.Public().Label()] != wrap.PairForm {
					t.Error("the listed recipient did not get its wrap")
				}
			}
			hint := "look for key.refuse with op rewrap"
			if strings.Contains(name, "unknown form") { // that much the check sees without opening it
				hint = "data keys with an unlisted wrap that this node cannot compare: 1\n"
			}
			if out, err := checkOf(t, m.a); err != nil || !strings.Contains(out, hint) {
				t.Errorf("check: %v\n%s", err, out)
			}
		})
	}
}

// Two boards had two plans for a moment and each made a key of the same name: the older wraps are the only copies of the
// first key. A node that has no older wrap cannot see that, and removes none; one that has both sees it.
//
// verifies: REQ-KEYS-296
func TestANodeRemovesOnlyWhatItCanCompare(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	first := bytes.Repeat([]byte{7}, wrap.DataKeyLen)
	m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == m.a.srv.recipient }) // node-1 came later
	m.e.setWrap(acme, olderWrap(t, m.b, acme, first))
	m.e.putPlan(removing(m.pairs))
	ecdhs := m.a.driver.ecdhs.Load()
	runPass(t, m.a)
	m.wantForms(t, "a node without an older wrap", 2, 3)
	if m.a.driver.ecdhs.Load() != ecdhs {
		t.Error("a key was opened for nothing")
	}
	out, err := checkOf(t, m.a)
	if err != nil || !strings.Contains(out, "data keys with an unlisted wrap that this node cannot compare: 4\n") || strings.Contains(out, "key.refuse") {
		t.Errorf("check: %v\n%s", err, out)
	}

	if err := m.b.srv.Rewrap(context.Background()); err == nil || !strings.Contains(err.Error(), "hold different keys") {
		t.Errorf("the node that has both wraps says %v", err)
	}
	for ref, f := range m.e.forms() {
		want := 0
		if ref == acme {
			want = 2
		}
		if o, _ := countForms(f); o != want {
			t.Errorf("%s has %d older wraps, want %d", keyName(ref), o, want)
		}
	}
}

// A wrap for a pair that left the list, such as the one of a stolen board, goes under a plan of pairs although the node
// has no older wrap: it is of the form of the node's own.
func TestTheWrapsOfAStolenBoardAreRemoved(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	m.e.drop(olderForm)
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a)
	m.e.putPlan(removing(m.e.plan))
	runPass(t, m.a)
	m.wantForms(t, "without the second board", 0, 2)
	if got := m.e.wrapRecipients()[m.b.srv.pairLabel]; got != 0 {
		t.Errorf("%d wraps for the stolen board", got)
	}
	openThree(t, m.a.restarted(), "acme", m.values, "after the removal")
	// The board that is not listed removes nothing itself, whatever it holds.
	m = newMovedPlan(t, nodeOpts{})
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a)
	m.e.putPlan(removing(m.e.plan))
	runPass(t, m.b)
	m.wantForms(t, "after a pass of the unlisted board", 3, 3)
}

// The plan of thumbprints comes back: the switch removes the pair wraps, and everything opens from the older ones.
func TestTheWayBackRemovesThePairWraps(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.older))
	runPass(t, m.a)
	m.wantForms(t, "under the older plan", 3, 0)
	openThree(t, m.b.restarted(), "acme", m.values, "from the older wraps")
}

// What is written between the opens and the deletion wins: nothing is deleted, it is no error, and the next pass looks
// again. A tenant that is erased meanwhile stays erased.
//
// verifies: REQ-KEYS-297
func TestAChangeDuringTheRemovalWins(t *testing.T) {
	older := func(m movedPlan) string { return "acme|data-key-wrap|" + wrapID(acme, m.b.srv.recipient) }
	for name, c := range map[string]struct {
		change      func(t *testing.T, m movedPlan)
		older, left int // the older wraps of the key after the pass, and after the next
	}{
		"the own wrap was written again": {func(t *testing.T, m movedPlan) {
			m.e.setWrap(acme, ownWrapOf(t, m.e, "acme", "data", m.a.srv.pairLabel))
		}, 3, 0},
		"an unlisted wrap was written again": {func(t *testing.T, m movedPlan) {
			m.e.setWrap(acme, ownWrapOf(t, m.e, "acme", "data", m.b.srv.recipient))
		}, 3, 0},
		"an unlisted wrap is gone": {func(_ *testing.T, m movedPlan) {
			m.e.drop(func(s storedWrap) bool { return s.at == older(m) })
		}, 2, 0},
		"the tenant is erased": {func(_ *testing.T, m movedPlan) { m.e.store.eraseWraps("acme") }, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMovedPlan(t, nodeOpts{})
			m.e.putPlan(removing(m.pairs))
			m.hookWrite("acme", func() { c.change(t, m) })
			runPass(t, m.a)
			if o, _ := countForms(m.e.forms()[acme]); o != c.older {
				t.Fatalf("%d older wraps after the pass, want %d", o, c.older)
			}
			for _, f := range m.a.facts(ActionWrapRemove) {
				if f.Tenant == "acme" {
					t.Fatalf("a fact of a wrap that was not removed: %+v", f)
				}
			}
			runPass(t, m.a)
			f := m.e.forms()[acme]
			if o, _ := countForms(f); o != c.left {
				t.Errorf("%d older wraps after the next pass, want %d", o, c.left)
			}
			if erased := strings.Contains(name, "erased"); erased != (len(f) == 0) {
				t.Errorf("the wraps of the key: %v", f)
			}
		})
	}
}

// The listing after the opens and the plan at that moment decide, not those the pass began with.
//
// verifies: REQ-KEYS-296
func TestTheRemovalLooksAgainAfterTheOpens(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, m movedPlan){
		"the switch is off again": func(_ *testing.T, m movedPlan) { m.e.putPlan(m.pairs) },
		"the older plan is back":  func(_ *testing.T, m movedPlan) { m.e.putPlan(removing(m.older)) },
		"a listed wrap is gone": func(_ *testing.T, m movedPlan) {
			m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == m.b.srv.pairLabel })
		},
		"the own older wrap is another": func(t *testing.T, m movedPlan) {
			for ref := range m.e.forms() {
				m.e.setWrap(ref, olderWrap(t, m.a, ref, bytes.Repeat([]byte{7}, wrap.DataKeyLen)))
			}
		},
		"the listing fails": func(_ *testing.T, m movedPlan) {
			m.e.store.mu.Lock()
			defer m.e.store.mu.Unlock()
			m.e.store.listKind, m.e.store.refuseLinearizable = "data-key-wrap", true
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMovedPlan(t, nodeOpts{})
			m.e.putPlan(removing(m.pairs))
			opens := m.a.driver.ecdhs.Load() + 2
			m.e.store.mu.Lock()
			// The first listing after the first key was opened twice.
			m.e.store.beforeList = func(kind string) bool {
				if kind != "data-key-wrap" || m.a.driver.ecdhs.Load() < opens {
					return false
				}
				change(t, m)
				return true
			}
			m.e.store.mu.Unlock()
			err := m.a.srv.Rewrap(context.Background())
			if m.a.driver.ecdhs.Load() < opens {
				t.Fatal("no key was opened")
			}
			if o := len(m.e.stored()); o < 3*movedKeys {
				t.Errorf("%d wraps are left: something was deleted", o)
			}
			if got := m.a.facts(ActionWrapRemove); len(got) != 0 {
				t.Errorf("%d facts of removals", len(got))
			}
			if name == "the listing fails" && err == nil {
				t.Error("a pass that cannot list has no error")
			}
		})
	}
}

// The switch starts a walk at once, so it reaches a tenant that nothing used, an hour after the last walk or not.
//
// verifies: REQ-KEYS-296
func TestTheSwitchReachesATenantThatNothingUsed(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	without := proto.Clone(i.e.plan).(*configv2alpha1.KeyPlan)
	recovery := newOutsider(t)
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
	m := newMovedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.pairs))
	set := func(v bool) {
		m.e.store.mu.Lock()
		defer m.e.store.mu.Unlock()
		m.e.store.failTenants = v
	}
	set(true)
	if err := m.a.srv.Rewrap(context.Background()); err == nil {
		t.Error("the pass has no error")
	}
	m.wantForms(t, "without the list of tenants", 3, 3)
	set(false)
	runPass(t, m.a)
	m.wantForms(t, "with it", 0, 3)
}

// A locked card stops the removal, and the wraps go when it answers again, without the wait for the next walk.
func TestALockedCardRemovesNothing(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.pairs))
	lock := func(v bool) {
		m.a.driver.mu.Lock()
		defer m.a.driver.mu.Unlock()
		m.a.driver.locked = v
	}
	lock(true)
	if err := m.a.srv.Rewrap(context.Background()); err == nil || strings.Count(err.Error(), "tenant ") != 1 {
		t.Errorf("want one failure from a locked card, got %v", err)
	}
	m.wantForms(t, "with a locked card", 3, 3)
	if got := m.a.refusals(); len(got) != 0 {
		t.Errorf("a card that does not answer is no refusal: %v", got)
	}
	lock(false)
	runPass(t, m.a)
	runPass(t, m.a)
	m.wantForms(t, "after the card is back", 0, 3)
}

// The opens of a removal are opens of the pass: they count against its budget and wait for their turn.
//
// verifies: REQ-KEYS-291
func TestTheRemovalKeepsTheBudgetAndThePace(t *testing.T) {
	for _, budget := range []int{1, 3} {
		m := newMovedPlan(t, nodeOpts{rewrapOpens: budget})
		m.e.putPlan(removing(m.pairs))
		for pass := 1; pass <= movedKeys; pass++ {
			ecdhs := m.a.driver.ecdhs.Load()
			runPass(t, m.a)
			if got := m.a.driver.ecdhs.Load() - ecdhs; got != 2 {
				t.Fatalf("budget %d, pass %d: %d unwraps, want those of one key", budget, pass, got)
			}
			if got := len(m.e.stored()); got != 6*movedKeys-3*pass {
				t.Fatalf("budget %d, after pass %d: %d wraps", budget, pass, got)
			}
		}
		m.wantForms(t, "after a pass for each key", 0, 3)
	}

	const gap = 20 * time.Millisecond
	m := newMovedPlan(t, nodeOpts{rewrapGap: gap})
	m.e.putPlan(removing(m.pairs))
	start := time.Now()
	runPass(t, m.a)
	// Eight opens have at least seven gaps between them.
	if took := time.Since(start); took < 7*gap {
		t.Errorf("eight opens took %s with a gap of %s", took, gap)
	}
	m.wantForms(t, "after the slow pass", 0, 3)
}

// A node that stops between two deletions leaves a state that it finishes when it is back: its own older wrap is the
// last to go, so it can still compare.
//
// verifies: REQ-KEYS-297
func TestACrashBetweenTwoDeletions(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.pairs))
	m.a.srv.maxRemovalsOverride = 1
	for left := 2; left >= 1; left-- {
		runPass(t, m.a)
		m.wantForms(t, "part of the way", left, 3)
		if got := m.e.wrapRecipients()[m.a.srv.recipient]; got != movedKeys {
			t.Fatalf("with %d older wraps left, %d of the node's own", left, got)
		}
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
	m.wantForms(t, "after the restart", 0, 3)
	openThree(t, n, "acme", m.values, "at the end")
}

// Two nodes remove at the same time: every wrap goes once, and every value opens on both.
//
// verifies: REQ-KEYS-297
func TestTwoNodesRemoveAtTheSameTime(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	m.e.putPlan(removing(m.pairs))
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
	m.wantForms(t, "after both", 0, 3)
	if got := len(m.a.facts(ActionWrapRemove)) + len(m.b.facts(ActionWrapRemove)); got != 3*movedKeys {
		t.Errorf("%d facts for %d removed wraps", got, 3*movedKeys)
	}
	for _, n := range []*node{m.a, m.b} {
		openThree(t, n.restarted(), "acme", m.values, "after both")
	}
}

// Two nodes have two plans, as they do while a new KeyPlan reaches one after the other. The one with the older plan writes
// its wraps again, which costs no more than one removal in a walk; and when both plans remove, no data key ever loses its
// last wrap.
//
// verifies: REQ-KEYS-297
func TestTwoNodesWithTwoPlans(t *testing.T) {
	for name, both := range map[string]bool{"one removes": false, "both remove": true} {
		t.Run(name, func(t *testing.T) {
			m := newMovedPlan(t, nodeOpts{})
			keys := m.e.opened(m.a, m.recovery)
			m.b.stop()
			dir := shortDir(t)
			theirs := m.older
			if both {
				theirs = removing(m.older)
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
			m.e.putPlan(removing(m.pairs))

			writes := m.e.store.wrapWriteCount()
			const passes = 6
			for range passes {
				var wg sync.WaitGroup
				for _, n := range []*node{m.a, b} {
					wg.Go(func() { _ = n.srv.Rewrap(context.Background()) })
				}
				wg.Wait()
				if got := len(m.e.forms()); got != movedKeys {
					t.Fatalf("%d data keys have a wrap, want %d", got, movedKeys)
				}
			}
			if !both {
				// node-2 wrote the older wraps again at most once for each key: node-1 removes them once in a walk.
				if got := m.e.store.wrapWriteCount() - writes; got > 3*movedKeys {
					t.Errorf("%d wraps were written again in %d passes", got, passes)
				}
				if got := len(m.a.facts(ActionWrapRemove)); got > 3*movedKeys {
					t.Errorf("%d wraps were removed in one walk", got)
				}
			}
			// Both get the plan of pairs, and one more walk leaves the same keys and only their pair wraps.
			writeSource(t, dir, planFile, planPayload(t, removing(m.pairs)))
			for range 3 {
				m.e.clock.advance(DefaultRewrapWalkEvery)
				runPass(t, b)
				runPass(t, m.a)
			}
			m.wantForms(t, "with one plan", 0, 3)
			if got := m.e.opened(m.a, m.recovery); !maps.Equal(got, keys) {
				t.Error("the data keys are not those of before")
			}
			openThree(t, m.a.restarted(), "acme", m.values, "with one plan")
		})
	}
}

// A wrap that this build cannot read is left alone: under the old label format, with an id that does not parse, of an
// unknown form, or that is not the one of its address.
func TestWhatIsNotUnderstoodStays(t *testing.T) {
	m := newMovedPlan(t, nodeOpts{})
	good := ownWrapOf(t, m.e, "acme", "data", m.b.srv.recipient)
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
	label := func(c string) string { return strings.Repeat(c, derivedLabelLen) }
	put("data/1/node-9-abc", func(w *keyv2alpha1.DataKeyWrap) { w.Recipient = "node-9-abc" })
	put("data/one/"+label("a"), func(w *keyv2alpha1.DataKeyWrap) { w.Recipient = label("a") })
	put("data/1/"+label("b"), func(w *keyv2alpha1.DataKeyWrap) { w.Recipient, w.Form = label("b"), "later" })
	put("data/1/"+label("c"), func(*keyv2alpha1.DataKeyWrap) {})
	put("data/1/"+label("d"), func(w *keyv2alpha1.DataKeyWrap) { w.Recipient, w.Generation = label("d"), 2 })
	m.e.putPlan(removing(m.pairs))
	runPass(t, m.a)
	have := m.e.wraps()
	for id := range stays {
		if _, ok := have["acme|data-key-wrap|"+id]; !ok {
			t.Errorf("%s was deleted", id)
		}
	}
	if _, ok := have["acme|data-key-wrap|"+wrapID(acme, m.b.srv.recipient)]; ok {
		t.Error("the wrap that is understood stays")
	}
	out, _ := checkOf(t, m.a)
	if !strings.Contains(out, "wraps for unlisted recipients: 3\n") || !strings.Contains(out, "cannot compare: 1\n") {
		t.Errorf("check:\n%s", out)
	}
}
