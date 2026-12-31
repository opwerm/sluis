//go:build sluis_test

package keyd

// A node uses only the items of a data key that a node of the KeyPlan made. An unknown item gives no key and holds up no other one.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// everyKind is a data key of each kind: of the boundary, of a tenant, of a KV store and of a program.
var everyKind = []keyRef{
	{purpose: "cookie", generation: 1}, {purpose: "mac", generation: 1}, {purpose: "grant", generation: 1},
	{purpose: "data", generation: 1, tenant: "globex"}, {purpose: secretPurpose, generation: 1, store: "team"}, programRef(programPhotos, 1),
}

// bindingOf is what a wrap is bound to, written here from the documented layout.
func bindingOf(c wrap.Context) []byte {
	b := []byte("sluis-wrap-v1")
	str := func(s string) { b = append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...) } //nolint:gosec // short
	str(c.Boundary)
	str(c.Tenant)
	str(c.Purpose)
	b = binary.BigEndian.AppendUint32(b, c.Generation)
	str(c.Recipient)
	return b
}

// wrapBy is a wrap for the node that the pair by made, or one of the first form, which has no maker, when by is nil. It is at the
// address of the maker that it names.
func wrapBy(t *testing.T, n *node, ref keyRef, by *wrap.PairPrivate, maker, form string, key []byte) *keyv2alpha1.DataKeyWrap {
	t.Helper()
	c := n.srv.wrapContext(ref, n.srv.pairLabel)
	w := &keyv2alpha1.DataKeyWrap{Purpose: ref.purpose, Generation: ref.generation, Recipient: n.srv.pairLabel, Maker: maker, Form: form}
	var err error
	if by == nil {
		w.EphemeralPublic, w.WrappedKey, err = n.srv.pair.Public().Seal(bindingOf(c), key)
	} else {
		w.EphemeralPublic, w.WrappedKey, err = wrap.SealPair(t.Context(), c, by, n.srv.pair.Public(), key)
	}
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// keyItemFor is the item of a data key, as a node writes it that holds the key.
func keyItemFor(t *testing.T, s *Server, ref keyRef, key []byte) *keyv2alpha1.DataKeyWrap {
	t.Helper()
	it, err := s.keyItem(ref, key)
	if err != nil {
		t.Fatal(err)
	}
	return it.Wrap
}

// use is what the node seals under, or the refusal: the key itself, which no caller of key@ sees.
func (n *node) use(ref keyRef) (key []byte, err error) {
	err = n.srv.withKey(context.Background(), ref, true, func(k []byte) error { key = bytes.Clone(k); return nil })
	return key, err
}

// A wrap that no node of the KeyPlan made opens under no name, for any kind of key: nothing is sealed under it, and no key is made
// beside it.
//
// verifies: REQ-KEYS-331
func TestAWrapFromAnUnknownMakerIsNotUsed(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	recovery, unknown := recoveryPair(t), recoveryPair(t)
	e.listRecovery(recovery)
	another := bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)
	own, other, unlisted := a.srv.pairLabel, b.srv.pairLabel, unknown.Public().Label()
	for name, c := range map[string]struct {
		by          *wrap.PairPrivate
		maker, form string
	}{
		"sealed without a maker, as the node itself": {nil, own, wrap.PairForm},
		"sealed without a maker, as the other node":  {nil, other, wrap.PairForm},
		"the first form by its name":                 {nil, own, "atoom-key-pair-v1"},
		"the first form, as a recovery recipient":    {nil, recovery.Public().Label(), wrap.PairForm},
		"an unknown pair, as the node itself":        {unknown, own, wrap.PairForm},
		"an unknown pair, as the other node":         {unknown, other, wrap.PairForm},
		"an unknown pair, under its own label":       {unknown, unlisted, wrap.PairForm},
		"an unknown pair, with no maker at all":      {unknown, "", wrap.PairForm},
	} {
		for _, withItem := range []bool{false, true} {
			for _, ref := range everyKind {
				e.store.mu.Lock()
				clear(e.store.items)
				e.store.mu.Unlock()
				a.srv.cache.wipeAll()
				e.setWrap(ref, wrapBy(t, a, ref, c.by, c.maker, c.form, another))
				if withItem {
					e.setWrap(ref, keyItemFor(t, a.srv, ref, another))
				}
				before := e.versions()
				if key, err := a.use(ref); err == nil {
					t.Fatalf("%s, %s: a key was used, the unknown one: %t", name, keyItemID(ref), bytes.Equal(key, another))
				}
				_ = a.srv.Rewrap(context.Background())
				if key, err := a.use(ref); err == nil {
					t.Fatalf("%s, %s: a key was used after a pass, the unknown one: %t", name, keyItemID(ref), bytes.Equal(key, another))
				}
				for at := range e.versions() {
					if _, was := before[at]; !was {
						t.Errorf("%s, %s: %s was written", name, keyItemID(ref), at)
					}
				}
			}
		}
	}
}

// An unknown wrap beside a real one changes nothing: the node seals under the real key, deletes the unknown one from the addresses that
// are its own to clean, and says once that it did not open.
func TestAnUnknownWrapBesideTheRealOne(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	unknown := recoveryPair(t)
	another := bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)
	want, err := a.use(acme)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runPass(t, b)
		runPass(t, a)
	}
	before := e.forms()[acme]
	e.setWrap(acme, wrapBy(t, a, acme, unknown, b.srv.pairLabel, wrap.PairForm, another))
	e.setWrap(acme, wrapBy(t, a, acme, unknown, unknown.Public().Label(), wrap.PairForm, another))
	for range 2 {
		a.srv.cache.wipeAll()
		if got, err := a.use(acme); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("beside an unknown wrap: the real key: %t, %v", bytes.Equal(got, want), err)
		}
		runPass(t, a)
	}
	facts := a.refusals()
	if len(facts) != 1 || facts[0].Fields["what"] != whatNotAsMade || facts[0].Tenant != "acme" {
		t.Errorf("the facts %+v, want one of a wrap that no node made", facts)
	}
	at := "acme|data-key-wrap|" + keyItemID(acme) + "/" + a.srv.pairLabel + "/"
	have := e.wraps()
	if _, ok := have[at+b.srv.pairLabel]; ok {
		t.Error("the unknown wrap under the other node's name is still there")
	}
	if _, ok := have[at+unknown.Public().Label()]; !ok {
		t.Error("a wrap by a pair that is not listed was deleted without remove_unlisted_wraps")
	}
	e.putPlan(removing(e.plan))
	runPass(t, a)
	if got := e.forms()[acme]; len(e.wraps()) != 2 || !maps.Equal(got, before) {
		t.Errorf("the wraps are %v, before %v", got, before)
	}
}

// In the end every node has a wrap that it made itself, and no other of its own; and every recovery recipient has one by each node. So
// a node can leave, and its wraps with it, and no key is lost.
//
// verifies: REQ-KEYS-052
func TestANodeThatMadeTheKeysLeaves(t *testing.T) {
	e := newTestEnv(t, "development")
	recovery := recoveryPair(t)
	e.listRecovery(recovery)
	a, b, c := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"}), e.startedNode(nodeOpts{name: "node-3"})
	values := sealThree(t, a, "acme")
	leaves := "data keys that would be lost if the node " + a.srv.pairLabel + " left now: "
	if out, err := checkOf(t, b); err != nil || !strings.Contains(out, leaves+"4\n") {
		t.Errorf("the check before the others have their own: %v\n%s", err, out)
	}
	for range 3 {
		for _, n := range []*node{b, c, a} {
			runPass(t, n)
		}
	}
	for _, s := range e.stored() {
		if to, by := s.w.GetRecipient(), s.w.GetMaker(); to != by && to != recovery.Public().Label() {
			t.Errorf("%s: the node %s still has a wrap by %s", keyItemID(s.ref), to, by)
		}
	}
	if got := len(e.stored()); got != changedKeys*(3+3) {
		t.Errorf("%d wraps for %d keys, want one of each of three nodes for itself and for the recovery pair", got, changedKeys)
	}
	if out, err := checkOf(t, b); err != nil || !strings.Contains(out, leaves+"0\n") {
		t.Errorf("the check after it: %v\n%s", err, out)
	}

	// The node leaves, and what it made goes too.
	a.stop()
	e.putPairs([]*wrap.PairPrivate{recovery}, b, c)
	e.putPlan(removing(e.plan))
	for _, n := range []*node{b, c} {
		n.srv.cache.wipeAll()
		openThree(t, n, "acme", values, "without the first node")
		runPass(t, n)
	}
	for _, s := range e.stored() {
		if s.w.GetRecipient() == a.srv.pairLabel || s.w.GetMaker() == a.srv.pairLabel {
			t.Errorf("%s: a wrap for %s by %s is left", keyItemID(s.ref), s.w.GetRecipient(), s.w.GetMaker())
		}
	}
	openThree(t, c.restarted(), "acme", values, "after the removal")
	if got := e.opened(b, recovery); len(got) != changedKeys {
		t.Errorf("the recovery pair opens %d of %d keys", len(got), changedKeys)
	}
}

// A node that has no wrap of its own yet when the maker leaves the plan opens nothing that the maker made, and makes no key of its own
// beside it.
func TestAWrapByANodeThatLeftIsNotOpened(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	if _, err := a.use(acme); err != nil {
		t.Fatal(err)
	}
	a.stop()
	e.putPairs(nil, b)
	before := e.wraps()
	if _, err := b.use(acme); !errors.Is(err, errNotWrapped) {
		t.Errorf("a wrap by a node that left: %v", err)
	}
	runPass(t, b)
	if !maps.Equal(before, e.wraps()) {
		t.Error("the wraps changed")
	}
	if out, err := checkOf(t, b); err == nil || !strings.Contains(out, "data keys without a wrap for a listed recipient: 1\n") {
		t.Errorf("check: %v\n%s", err, out)
	}
	// The node is listed again, for the time that the other one needs to make its own.
	e.putPairs(nil, a, b)
	if _, err := b.use(acme); err != nil {
		t.Error(err)
	}
}

// Two nodes make the same key at once. They meet at the item of the key, so one of them made it, and both use that one.
//
// verifies: REQ-KEYS-334
func TestTwoNodesMakeOneKeyAtOnce(t *testing.T) {
	for _, ref := range everyKind {
		e := newTestEnv(t, "development")
		a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
		var first []byte
		var ran atomic.Bool
		e.store.mu.Lock()
		e.store.beforeWrite = func(tenant string) bool { // the last moment before b writes the key that it made
			if tenant != ref.tenant || ran.Swap(true) {
				return false
			}
			var err error
			if first, err = a.use(ref); err != nil {
				t.Errorf("%s: %v", keyItemID(ref), err)
			}
			return true
		}
		e.store.mu.Unlock()
		second, err := b.use(ref)
		if err != nil || !ran.Load() || !bytes.Equal(first, second) {
			t.Errorf("%s: the two nodes use one key: %t, %v", keyItemID(ref), bytes.Equal(first, second), err)
		}
		for _, s := range e.stored() {
			if s.ref == ref && s.w.GetMaker() != a.srv.pairLabel {
				t.Errorf("%s: a wrap by the node that was second", keyItemID(ref))
			}
		}
	}
}

// A key was erased and made again, and a wrap of the first one is in the store. A node made it, so it opens. The item of the key says
// which key it is: every node goes on with that one, and the older wrap goes.
//
// verifies: REQ-KEYS-333
func TestAnOlderWrapLeadsNoNodeToAnotherKey(t *testing.T) {
	for name, by := range map[string]func(a, b *node) string{
		"made by the node itself": func(a, _ *node) string { return a.srv.pairLabel },
		"made by the other node":  func(_, b *node) string { return b.srv.pairLabel },
	} {
		for _, ownStays := range []bool{true, false} {
			e := newTestEnv(t, "development")
			a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
			maker := by(a, b)
			first := map[string]*node{a.srv.pairLabel: a, b.srv.pairLabel: b}[maker]
			old, err := first.use(acme)
			if err != nil {
				t.Fatal(err)
			}
			at := "acme|data-key-wrap|" + wrapID(acme, a.srv.pairLabel, maker)
			e.store.mu.Lock()
			older := proto.Clone(e.store.items[at]).(*storev2alpha1.Item)
			e.store.mu.Unlock()
			e.store.eraseWraps("acme")
			// The second key is made by a process that opened no first one: one that did does not make that generation again.
			b = b.restarted()
			a.srv.cache.wipeAll()
			want, err := b.use(acme)
			if err != nil || bytes.Equal(old, want) {
				t.Fatalf("the second key: %v", err)
			}
			if ownStays {
				for range 2 {
					runPass(t, a)
				}
			}
			e.store.mu.Lock()
			e.store.items[at] = older
			e.store.mu.Unlock()
			a.srv.cache.wipeAll()
			for range 4 {
				if got, err := a.use(acme); err == nil && !bytes.Equal(got, want) {
					t.Fatalf("%s, %t: the node uses the older key", name, ownStays)
				}
				_ = a.srv.Rewrap(context.Background())
				_ = b.srv.Rewrap(context.Background())
				a.srv.cache.wipeAll()
				e.clock.advance(DefaultRewrapWalkEvery)
			}
			if got, err := a.use(acme); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s, %t: the node uses the key of the other one: %t, %v", name, ownStays, bytes.Equal(got, want), err)
			}
			if got := len(e.wraps()); got != 2 {
				t.Errorf("%s, %t: %d wraps, want one of each node for itself", name, ownStays, got)
			}
			if facts := a.refusals(); len(facts) == 0 {
				t.Errorf("%s, %t: nothing says that there was an older wrap", name, ownStays)
			}
		}
	}
}

// The item of a key names the first one, and the nodes have wraps of the second: no node seals under two keys. Each refuses, and keeps
// the wrap that it made while no other holds what the item names.
func TestTheItemOfAnOlderKey(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	if _, err := a.use(acme); err != nil {
		t.Fatal(err)
	}
	e.store.mu.Lock()
	item := proto.Clone(e.store.items["acme|data-key-wrap|"+keyItemID(acme)]).(*storev2alpha1.Item)
	e.store.mu.Unlock()
	e.store.eraseWraps("acme")
	a.srv.cache.wipeAll()
	if _, err := b.use(acme); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runPass(t, a)
		runPass(t, b)
	}
	e.store.mu.Lock()
	e.store.items["acme|data-key-wrap|"+keyItemID(acme)] = item
	e.store.mu.Unlock()
	before := e.wraps()
	for _, n := range []*node{a, b} {
		n.srv.cache.wipeAll()
		if _, err := n.use(acme); !errors.Is(err, errWrapsDiffer) {
			t.Errorf("%s: %v", n.srv.cfg.Node, err)
		}
		_ = n.srv.Rewrap(context.Background())
		if facts := n.refusals(); len(facts) != 1 || facts[0].Fields["what"] != whatDiffer {
			t.Errorf("%s: the facts %+v", n.srv.cfg.Node, facts)
		}
	}
	if !maps.Equal(before, e.wraps()) {
		t.Error("the wraps changed")
	}
}

// A wrap that a node made for the recovery pair is not as the node made it. A pass finds it, makes the wrap anew, and says so.
//
// verifies: REQ-KEYS-338
func TestASpoiledWrapForAnotherIsMadeAnew(t *testing.T) {
	spoil := map[string]func(*keyv2alpha1.DataKeyWrap){
		"changed":       func(w *keyv2alpha1.DataKeyWrap) { w.WrappedKey[0] ^= 1 },
		"without check": func(w *keyv2alpha1.DataKeyWrap) { w.Check = nil },
		"another form":  func(w *keyv2alpha1.DataKeyWrap) { w.Form = "sluis-of-tomorrow" },
	}
	for name, change := range spoil {
		for _, cached := range []bool{true, false} {
			e := newTestEnv(t, "development")
			recovery := recoveryPair(t)
			e.listRecovery(recovery)
			a := e.startedNode(nodeOpts{name: "node-1"})
			want, err := a.use(acme)
			if err != nil {
				t.Fatal(err)
			}
			runPass(t, a)
			at := "acme|data-key-wrap|" + wrapID(acme, recovery.Public().Label(), a.srv.pairLabel)
			e.store.mu.Lock()
			w := &keyv2alpha1.DataKeyWrap{}
			if err := proto.Unmarshal(e.store.items[at].Value, w); err != nil {
				t.Fatal(err)
			}
			change(w)
			e.store.items[at].Value = mustMarshal(w) // at the version that it had
			e.store.mu.Unlock()
			if !cached {
				a.srv.cache.wipeAll()
			}
			for range 3 {
				runPass(t, a)
			}
			if got := e.opened(a, recovery)[acme]; got != string(want) {
				t.Errorf("%s, cached %t: the recovery pair does not open the key", name, cached)
			}
			if facts := a.refusals(); len(facts) != 1 || facts[0].Fields["what"] != whatNotAsMade || facts[0].Fields["recipient"] != recovery.Public().Label() {
				t.Errorf("%s, cached %t: the facts %+v", name, cached, facts)
			}
		}
	}
}

// Of two nodes, the first one has no wrap that opens, neither its own nor one under the name of the other. The other one holds the key
// all the time, so the first one gets it back.
//
// verifies: REQ-KEYS-338
func TestANodeWhoseWrapsAreAllSpoiledGetsItsKeyBack(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	want, err := a.use(acme)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runPass(t, b)
		runPass(t, a)
	}
	another := bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)
	e.setWrap(acme, wrapBy(t, a, acme, nil, a.srv.pairLabel, wrap.PairForm, another))
	e.setWrap(acme, wrapBy(t, a, acme, nil, b.srv.pairLabel, wrap.PairForm, another))
	a.srv.cache.wipeAll()
	if _, err := a.use(acme); err == nil {
		t.Fatal("a spoiled wrap opened")
	}
	for range 4 {
		_ = a.srv.Rewrap(context.Background())
		_ = b.srv.Rewrap(context.Background())
		e.clock.advance(DefaultRewrapWalkEvery)
	}
	if got, err := a.use(acme); err != nil || !bytes.Equal(got, want) {
		t.Errorf("the key after it: the same: %t, %v", bytes.Equal(got, want), err)
	}
}

// A value that is no message, in the place of one wrap, does not stop the passes of its tenant or the other wraps of the key.
func TestAValueThatDoesNotDecode(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	want, err := a.use(acme)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runPass(t, b)
		runPass(t, a)
	}
	for _, id := range []string{wrapID(acme, a.srv.pairLabel, b.srv.pairLabel), wrapID(acme, "x", "y"), keyItemID(keyRef{purpose: "data", generation: 2}), "x"} {
		e.store.mu.Lock()
		e.store.items["acme|data-key-wrap|"+id] = &storev2alpha1.Item{
			Address: &typev2alpha1.Address{Kind: "data-key-wrap", Tenant: "acme", Id: id}, Version: 1, Value: []byte{0xff, 0xff, 0xff},
		}
		e.store.mu.Unlock()
	}
	recovery := recoveryPair(t)
	e.listRecovery(recovery)
	for range 2 {
		_ = a.srv.Rewrap(context.Background())
	}
	e.store.mu.Lock() // the test reads the store with a reader that takes no such value
	maps.DeleteFunc(e.store.items, func(_ string, it *storev2alpha1.Item) bool { return len(it.Value) == 3 })
	e.store.mu.Unlock()
	a.srv.cache.wipeAll()
	if got, err := a.use(acme); err != nil || !bytes.Equal(got, want) {
		t.Errorf("the key: the same: %t, %v", bytes.Equal(got, want), err)
	}
	if got := e.opened(a, recovery)[acme]; got != string(want) {
		t.Error("the recovery pair got no wrap")
	}
}

// The item of an unknown key stands in the way of a key of that name. When no node has made a wrap for this one after an hour, a fact
// says so.
func TestAnUnknownKeyIsReported(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	another := bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)
	e.setWrap(acme, keyItemFor(t, a.srv, acme, another))
	w := wrapBy(t, a, acme, nil, a.srv.pairLabel, wrap.PairForm, another)
	w.Recipient = "x"
	e.setWrap(acme, w)
	a.srv.tenants.Store("acme", struct{}{})
	runPass(t, a)
	if facts := a.refusals(); len(facts) != 0 {
		t.Fatalf("at once: %+v", facts)
	}
	e.clock.advance(DefaultRewrapWalkEvery)
	for range 2 {
		runPass(t, a)
	}
	if facts := a.refusals(); len(facts) != 1 || facts[0].Fields["what"] != whatNotForNode || facts[0].Tenant != "acme" {
		t.Errorf("after an hour: %+v", facts)
	}
}

// A wrap that a node made for itself and that does not open any more is made anew from one that another node makes for it.
func TestANodeHealsItsOwnWrap(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	want, err := a.use(acme)
	if err != nil {
		t.Fatal(err)
	}
	passes := func(n int) {
		for range n {
			_ = b.srv.Rewrap(context.Background())
			_ = a.srv.Rewrap(context.Background())
			e.clock.advance(DefaultRewrapWalkEvery)
		}
	}
	passes(3)
	for name, change := range map[string]func(*keyv2alpha1.DataKeyWrap){
		"changed":               func(w *keyv2alpha1.DataKeyWrap) { w.WrappedKey[0] ^= 1 },
		"moved from another":    func(w *keyv2alpha1.DataKeyWrap) { w.Generation = 2 },
		"under another's label": func(w *keyv2alpha1.DataKeyWrap) { w.Maker = b.srv.pairLabel },
	} {
		w := ownWrapOf(t, e, "acme", "data", a.srv.pairLabel)
		at := storedID(acme, w)
		change(w)
		e.setWrap(acme, w)
		if storedID(acme, w) != at { // the address stays that of the node itself
			e.store.mu.Lock()
			e.store.items["acme|data-key-wrap|"+at].Value = mustMarshal(w)
			delete(e.store.items, "acme|data-key-wrap|"+storedID(acme, w))
			e.store.mu.Unlock()
		}
		a.srv.cache.wipeAll()
		if _, err := a.use(acme); err == nil {
			t.Fatalf("%s: the wrap opened", name)
		}
		passes(4)
		if got, err := a.use(acme); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: the key after it: the same: %t, %v", name, bytes.Equal(got, want), err)
		}
		if got := e.forms()[acme]; len(e.wraps()) != 2 || len(got) != 2 {
			t.Errorf("%s: %d wraps for %d recipients, want one of each node for itself", name, len(e.wraps()), len(got))
		}
	}
}

// The item of a key alone, and wraps alone, are states that no pass repairs: nothing is made, one fact says which it is, and the check fails.
func TestAKeyWithoutItsItemOrItsWraps(t *testing.T) {
	for what, keep := range map[string]func(string) bool{
		whatNoWrap:    func(id string) bool { return id == keyItemID(acme) },
		whatNoKeyItem: func(id string) bool { return id != keyItemID(acme) },
	} {
		e := newTestEnv(t, "development")
		a := e.startedNode(nodeOpts{})
		if _, err := a.use(acme); err != nil {
			t.Fatal(err)
		}
		recovery := recoveryPair(t)
		e.listRecovery(recovery)
		e.store.mu.Lock()
		maps.DeleteFunc(e.store.items, func(_ string, it *storev2alpha1.Item) bool {
			return it.GetAddress().GetTenant() == "acme" && !keep(it.GetAddress().GetId())
		})
		e.store.mu.Unlock()
		a.srv.cache.wipeAll()
		before := e.versions()
		// Without the item nothing says which key the wraps should hold.
		if _, err := a.use(acme); !errors.Is(err, errNotWrapped) {
			t.Errorf("%s: %v", what, err)
		}
		for range 2 {
			runPass(t, a)
		}
		if !maps.Equal(before, e.versions()) {
			t.Errorf("%s: a pass wrote something", what)
		}
		if facts := a.refusals(); len(facts) != 1 || facts[0].Fields["what"] != what || facts[0].Tenant != "acme" {
			t.Errorf("%s: the facts %+v", what, facts)
		}
		if _, err := checkOf(t, a); err == nil || !strings.Contains(err.Error(), "the item of the key itself") {
			t.Errorf("%s: the check says %v", what, err)
		}
	}
}

// An erasure deletes the item of the key first. A pass that opened the key before that adds nothing after it.
//
// verifies: REQ-KEYS-290
func TestAnErasureThatHasBegunGetsNoNewWrap(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	if _, err := a.use(acme); err != nil {
		t.Fatal(err)
	}
	recovery := recoveryPair(t)
	e.listRecovery(recovery)
	e.store.mu.Lock()
	e.store.beforeWrite = func(tenant string) bool {
		if tenant != "acme" {
			return false
		}
		e.store.mu.Lock()
		defer e.store.mu.Unlock()
		delete(e.store.items, "acme|data-key-wrap|"+keyItemID(acme))
		return true
	}
	e.store.mu.Unlock()
	runPass(t, a)
	runPass(t, a)
	if got := e.forms()[acme]; len(got) != 1 {
		t.Errorf("the wraps of the key are %v, want the one that was there", got)
	}
}

// otherKey is a key store that names one wrapping key and agrees with another, as a card would that was changed behind it.
type otherKey struct {
	keyv1alpha1connect.KeyStoreServiceClient
	other *ecdh.PrivateKey
	on    atomic.Bool
}

func (d *otherKey) Ecdh(ctx context.Context, req *connect.Request[keyv1alpha1.EcdhRequest]) (*connect.Response[keyv1alpha1.EcdhResponse], error) {
	if !d.on.Load() {
		return d.KeyStoreServiceClient.Ecdh(ctx, req)
	}
	peer, err := ecdh.P384().NewPublicKey(req.Msg.GetPeerPublic())
	if err != nil {
		return nil, err
	}
	secret, err := d.other.ECDH(peer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keyv1alpha1.EcdhResponse{SharedSecret: secret}), nil
}

// A key store that answers for another key than the one it names seals what never opens. The node does not start with one, stores no
// key that it made with one, and deletes no wrap because one did not open it. A key store that does not answer stops no start.
func TestAKeyStoreThatAnswersForAnotherKey(t *testing.T) {
	e := newTestEnv(t, "development")
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	with := func(n *node, on bool) *otherKey {
		d := &otherKey{KeyStoreServiceClient: n.srv.driver, other: k}
		d.on.Store(on)
		n.srv.driver = d
		return d
	}
	n := e.newNode(nodeOpts{})
	with(n, true)
	if err := n.srv.Init(context.Background()); !errors.Is(err, errPairWrong) {
		t.Fatalf("the start: %v", err)
	}

	n = e.newNode(nodeOpts{driver: n.driver, stateDir: n.srv.cfg.StateDir})
	d := with(n, false)
	n.start()
	e.startedNode(nodeOpts{name: "node-2"}) // another node could heal the wrap, so nothing else than the trial keeps it
	if _, err := n.use(acme); err != nil {
		t.Fatal(err)
	}
	d.on.Store(true)
	before := e.wraps()
	if _, err := n.use(keyRef{purpose: "cookie", generation: 1}); err == nil {
		t.Error("a key was made that its maker cannot open")
	}
	n.srv.cache.wipeAll()
	if _, err := n.use(acme); err == nil {
		t.Error("a wrap opened with another key")
	}
	if err := n.srv.Rewrap(context.Background()); !errors.Is(err, errPairWrong) {
		t.Errorf("the pass says %v", err)
	}
	if !maps.Equal(before, e.wraps()) {
		t.Error("the wraps changed")
	}

	locked := e.newNode(nodeOpts{name: "node-3"})
	locked.driver.locked = true
	if err := locked.srv.Init(context.Background()); err != nil {
		t.Errorf("a locked key store stops the start: %v", err)
	}
}

// One write holds the item of a new key and a wrap for each recipient, so a plan with more recipients is refused.
func TestAPlanWithMoreRecipientsThanAWriteHolds(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	var many []*wrap.PairPrivate
	for range maxRecipients - 1 {
		many = append(many, recoveryPair(t))
	}
	e.listRecovery(many...)
	if _, err := a.use(acme); err != nil {
		t.Errorf("with %d recipients: %v", maxRecipients, err)
	}
	if got := len(slices.Collect(maps.Keys(e.forms()[acme]))); got != maxRecipients {
		t.Errorf("%d wraps, want %d", got, maxRecipients)
	}
	plan := e.plan
	plan.Recipients = append(plan.Recipients, recoveryPair(t).Public().Label())
	if _, err := plannedRecipients(plan); err == nil || !strings.Contains(err.Error(), "more than one write") {
		t.Errorf("with one more: %v", err)
	}
}
