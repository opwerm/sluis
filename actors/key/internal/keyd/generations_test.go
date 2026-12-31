//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

func teamKey(generation uint32) keyRef {
	return keyRef{purpose: secretPurpose, generation: generation, store: "team"}
}

// change alters the item of a data key, or one of its wraps, in the store.
func (e *testEnv) change(t *testing.T, ref keyRef, id string, fn func(w *keyv2alpha1.DataKeyWrap)) {
	t.Helper()
	found := false
	e.eachItem(ref, func(_, at string, it *storev2alpha1.Item) {
		if at != id {
			return
		}
		w := &keyv2alpha1.DataKeyWrap{}
		if err := proto.Unmarshal(it.Value, w); err != nil {
			t.Fatal(err)
		}
		fn(w)
		it.Value, it.Version, found = mustMarshal(w), it.Version+1, true
	})
	if !found {
		t.Fatalf("no item %s", id)
	}
}

func (e *testEnv) erase(ref keyRef) {
	e.eachItem(ref, func(k, _ string, _ *storev2alpha1.Item) { delete(e.store.items, k) })
}

// twoNodes are two nodes that both have the first generation of a store's key and remember it as the newest.
func twoNodes(t *testing.T) (*testEnv, *node, *node) {
	t.Helper()
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	newGeneration(t, a, "team", 1)
	for range 3 {
		runPass(t, a)
		runPass(t, b)
	}
	if got, err := sealTeam(t, b); err != nil || got != 1 {
		t.Fatalf("generation %d, %v", got, err)
	}
	return e, a, b
}

// Another node makes the next generation, and this one opens a value under it before its next pass. It goes on sealing, under the new
// one, and reports nothing: no generation is gone.
//
// verifies: REQ-KEYS-339
func TestAValueUnderANewerGenerationDoesNotStopASeal(t *testing.T) {
	_, a, b := twoNodes(t)
	if _, err := a.rotate("team", 0); err != nil {
		t.Fatal(err)
	}
	if err := b.srv.withKey(t.Context(), teamKey(2), false, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got, err := sealTeam(t, b); err != nil || got != 2 {
		t.Errorf("generation %d, %v", got, err)
	}
	b.srv.cache.putNewest(teamKey(1).owner(), 1) // as a pass does whose listing is older than the rotation
	if got, err := sealTeam(t, b); err != nil || got != 2 {
		t.Errorf("after an older listing: generation %d, %v", got, err)
	}
	if slices.Contains(whats(b), whatGenerationGone) {
		t.Errorf("the facts are %v", whats(b))
	}
}

// A wrap does not open for a while, and then the same bytes are back. The node seals under the key again, and not under an older one,
// without a restart and without waiting for the next walk.
//
// verifies: REQ-KEYS-339
func TestAGenerationThatOpensAgainIsTheNewestAgain(t *testing.T) {
	for _, found := range []string{"pass", "request"} {
		for _, fresh := range []bool{true, false} {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			newGeneration(t, a, "team", 1)
			newGeneration(t, a, "team", 2)
			if fresh {
				a = a.restarted()
			}
			runPass(t, a)
			runPass(t, a)
			a.srv.cache.wipeAll()
			own, was := wrapID(teamKey(2), a.srv.pairLabel, a.srv.pairLabel), []byte(nil)
			e.change(t, teamKey(2), own, func(w *keyv2alpha1.DataKeyWrap) { was = bytes.Clone(w.WrappedKey); w.WrappedKey[0] ^= 1 })
			if found == "pass" {
				_ = a.srv.Rewrap(t.Context())
			} else if err := a.srv.withKey(t.Context(), teamKey(2), false, func([]byte) error { return nil }); err == nil {
				t.Fatal("a spoiled wrap opens")
			}
			_ = a.srv.Rewrap(t.Context())
			e.change(t, teamKey(2), own, func(w *keyv2alpha1.DataKeyWrap) { w.WrappedKey = was })
			e.clock.advance(closedFor + time.Second)
			_ = a.srv.Rewrap(t.Context())
			if got, err := sealTeam(t, a); err != nil || got != 2 {
				t.Errorf("found by a %s, new process %t: generation %d, %v", found, fresh, got, err)
			}
		}
	}
}

// Another node makes a good wrap for one whose own does not open. The node takes it at its next pass.
//
// verifies: REQ-KEYS-341
func TestANodeTakesAGoodWrapAtItsNextPass(t *testing.T) {
	e, a, b := twoNodes(t)
	a.srv.cache.wipeAll()
	e.change(t, teamKey(1), wrapID(teamKey(1), a.srv.pairLabel, a.srv.pairLabel), func(w *keyv2alpha1.DataKeyWrap) { w.WrappedKey[0] ^= 1 })
	_ = a.srv.Rewrap(t.Context())
	for range 3 {
		_ = b.srv.Rewrap(t.Context())
		_ = a.srv.Rewrap(t.Context())
	}
	if got, err := sealTeam(t, a); err != nil || got != 1 {
		t.Errorf("generation %d, %v", got, err)
	}
}

// A field of the item of a key says something else than its address. The node writes the item as it was, with its index row, and says so.
//
// verifies: REQ-KEYS-345
func TestTheItemOfAKeySaysWhatItsAddressSays(t *testing.T) {
	for how, change := range map[string]func(*keyv2alpha1.DataKeyWrap){
		"purpose":    func(w *keyv2alpha1.DataKeyWrap) { w.Purpose = "mac" },
		"generation": func(w *keyv2alpha1.DataKeyWrap) { w.Generation = 7 },
		"maker":      func(w *keyv2alpha1.DataKeyWrap) { w.Maker = "node-9" },
	} {
		e := newTestEnv(t, "development")
		a := e.startedNode(nodeOpts{})
		newGeneration(t, a, "team", 1)
		runPass(t, a)
		runPass(t, a)
		var before []byte
		id := keyItemID(teamKey(1))
		e.change(t, teamKey(1), id, func(w *keyv2alpha1.DataKeyWrap) { before = mustMarshal(w); change(w) })
		_ = a.srv.Rewrap(t.Context())
		e.eachItem(teamKey(1), func(_, at string, it *storev2alpha1.Item) {
			if at != id {
				return
			}
			w := &keyv2alpha1.DataKeyWrap{}
			_ = proto.Unmarshal(it.Value, w)
			if !bytes.Equal(mustMarshal(w), before) {
				t.Errorf("%s: the item is not as it was: %v", how, w)
			}
			if len(it.Indexes) != 1 || string(it.Indexes[0].GetValue()) != secretPurpose {
				t.Errorf("%s: the index rows are %v", how, it.Indexes)
			}
		})
		if !slices.Contains(whats(a), whatNotAsMade) {
			t.Errorf("%s: the facts are %v", how, whats(a))
		}
		if got, err := sealTeam(t, a); err != nil || got != 1 {
			t.Errorf("%s: generation %d, %v", how, got, err)
		}
	}
}

// All items of a key are erased while the node still remembers its generation and holds no copy any more. It makes no other key under the
// name of the erased one, which another node may still hold.
//
// verifies: REQ-KEYS-340
func TestAnErasedGenerationIsNotMadeAgain(t *testing.T) {
	e, a, _ := twoNodes(t)
	a.srv.cache.drop(teamKey(1))
	a.srv.cache.putNewest(teamKey(1).owner(), 1)
	e.erase(teamKey(1))
	if got, err := sealTeam(t, a); err != nil || got != 2 {
		t.Errorf("generation %d, %v", got, err)
	}
}

// A key was erased on another node while this one still holds it, and an item that opens nothing is at the address of this node's wrap.
// The erased key does not come back, neither with that item alone nor with an item of the key beside it.
//
// verifies: REQ-KEYS-341
func TestAnErasedKeyIsNotWrittenBackFromTheCache(t *testing.T) {
	for _, item := range []bool{false, true} {
		e, a, _ := twoNodes(t)
		own := wrapID(teamKey(1), a.srv.pairLabel, a.srv.pairLabel)
		e.erase(teamKey(1))
		junk := &keyv2alpha1.DataKeyWrap{
			Purpose: secretPurpose, Generation: 1, Recipient: a.srv.pairLabel, Maker: a.srv.pairLabel, Form: "atoom-key-pair-proven-v1",
			EphemeralPublic: make([]byte, 1665), WrappedKey: make([]byte, 48), Check: make([]byte, 48),
		}
		e.store.put("data-key-wrap", "", own, junk)
		if item {
			e.store.put("data-key-wrap", "", keyItemID(teamKey(1)), &keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Generation: 1, Form: keyItemForm, Check: make([]byte, 48)})
		}
		_ = a.srv.Rewrap(t.Context())
		_ = a.srv.Rewrap(t.Context())
		e.eachItem(teamKey(1), func(_, id string, it *storev2alpha1.Item) {
			if strings.HasPrefix(id, keyItemID(teamKey(1))+"/") && !bytes.Equal(it.Value, mustMarshal(junk)) {
				t.Errorf("with an item %t: the pass wrote %s", item, id)
			}
		})
	}
}

// There are whole generations at high numbers that a node would take, and at the highest one, with wraps for the node that do not open. A
// seal and a rotation do not wait for a pass.
//
// verifies: REQ-KEYS-340
func TestANewestGenerationThatDoesNotOpenHoldsUpNothing(t *testing.T) {
	for _, what := range []string{"seal", "rotation"} {
		e := newTestEnv(t, "development")
		a := e.startedNode(nodeOpts{})
		newGeneration(t, a, "team", 1)
		for _, g := range []uint32{maxGenerationStep, maxGenerationStep - 1, math.MaxUint32} {
			ref := teamKey(g)
			e.store.put("data-key-wrap", "", keyItemID(ref), &keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Generation: g, Form: keyItemForm, Check: make([]byte, 48)})
			e.store.put("data-key-wrap", "", wrapID(ref, a.srv.pairLabel, a.srv.pairLabel), &keyv2alpha1.DataKeyWrap{
				Purpose: secretPurpose, Generation: g, Recipient: a.srv.pairLabel, Maker: a.srv.pairLabel, Form: "atoom-key-pair-proven-v1",
				EphemeralPublic: make([]byte, 1665), WrappedKey: make([]byte, 48), Check: make([]byte, 48),
			})
		}
		want := uint32(1)
		if what == "rotation" {
			want = 2
			if r, err := a.rotate("team", 0); err != nil || r.GetGeneration() != 2 {
				t.Errorf("the rotation: %v, %v", r, err)
			}
		}
		if got, err := sealTeam(t, a); err != nil || got != want {
			t.Errorf("%s: generation %d, %v", what, got, err)
		}
	}
}

// A node remembers a number that a pass saw, and the item there is gone. No key is made at that number.
//
// verifies: REQ-KEYS-353
func TestNoKeyIsMadeAtARememberedNumber(t *testing.T) {
	for _, have := range []uint32{0, 1} {
		e := newTestEnv(t, "development")
		a := e.startedNode(nodeOpts{})
		if have > 0 {
			newGeneration(t, a, "team", have)
		}
		a.srv.cache.putNewest(teamKey(1).owner(), math.MaxUint32)
		if got, err := sealTeam(t, a); err != nil || got != 1 {
			t.Errorf("with %d generations: a seal at generation %d, %v", have, got, err)
		}
		e.eachItem(teamKey(math.MaxUint32), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("with %d generations: %s was made", have, id) })
		if r, err := a.rotate("team", 0); err != nil || r.GetGeneration() != 2 {
			t.Errorf("with %d generations: the rotation: %v, %v", have, r, err)
		}
	}
}

// While a node looks at the store, another call makes the generation that it is about to make. There is one, and not two, and nobody
// reports that a generation is gone.
//
// verifies: REQ-KEYS-353
func TestACallThatLookedBeforeAnotherMadeTheKeyMakesNoSecond(t *testing.T) {
	setUp := func(t *testing.T, have uint32) (*testEnv, *node, *node, func(kind string, fn func())) {
		e := newTestEnv(t, "development")
		a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
		if have > 0 {
			newGeneration(t, a, "team", have)
		}
		// Twice, so that the node remembers the generation of the grant key and the next listing is for the key of the store.
		for range 2 {
			a.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
		}
		return e, a, b, func(kind string, fn func()) {
			e.store.mu.Lock()
			e.store.afterList = map[string]func(){kind: fn}
			e.store.mu.Unlock()
		}
	}
	t.Run("two first seals", func(t *testing.T) {
		_, a, _, after := setUp(t, 0)
		after("data-key-wrap", func() { newGeneration(t, a, "team", 1) })
		if got, err := sealTeam(t, a); err != nil || got != 1 {
			t.Errorf("generation %d, %v", got, err)
		}
	})
	next := func(a, b *node) func() {
		return func() {
			if _, err := b.rotate("team", 0); err != nil {
				t.Error(err)
			}
			if err := a.srv.withKey(t.Context(), teamKey(2), false, func([]byte) error { return nil }); err != nil {
				t.Error(err)
			}
		}
	}
	t.Run("a rotation", func(t *testing.T) {
		_, a, b, after := setUp(t, 1)
		after("data-key-wrap", next(a, b))
		if r, err := a.rotate("team", 0); err != nil || r.GetGeneration() != 2 || !r.GetAlready() {
			t.Errorf("%v, %v", r, err)
		}
	})
	t.Run("a seal that looks", func(t *testing.T) {
		_, a, b, after := setUp(t, 1)
		a.srv.cache.forgetNewest(teamKey(1).owner())
		after("data-key-wrap", next(a, b))
		if got, err := sealTeam(t, a); err != nil || got != 1 {
			t.Errorf("generation %d, %v", got, err)
		}
		if got, err := sealTeam(t, a); err != nil || got != 2 {
			t.Errorf("the next one: generation %d, %v", got, err)
		}
		if slices.Contains(whats(a), whatGenerationGone) {
			t.Errorf("the facts are %v", whats(a))
		}
	})
}

// A rotation goes on from a generation that this node opens or that the KeyPlan names. An item of a key that this node does not open is
// passed over, and when there is nothing else the rotation is refused.
//
// verifies: REQ-KEYS-340
func TestARotationGoesOnFromAGenerationThatTheNodeOpens(t *testing.T) {
	for _, c := range []struct {
		name        string
		real, least uint32
		want        uint32 // 0: refused
	}{
		{"it opens the first one", 1, 0, 2},
		{"it opens none, and the KeyPlan names one", 0, 3, 4},
		{"it opens none, and the KeyPlan names none", 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			if c.real > 0 {
				newGeneration(t, a, "team", c.real)
			}
			e.junkGeneration(9)
			if c.least > 0 {
				leastOfTeam(e, c.least)
			}
			r, err := a.rotate("team", 0)
			if c.want == 0 {
				wantRefusalNamed(t, "a rotation", err, connect.CodeUnavailable, reasonWrap)
				e.eachItem(teamKey(10), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
				return
			}
			if err != nil || r.GetGeneration() != c.want {
				t.Fatalf("the rotation: %v, %v; want generation %d", r, err, c.want)
			}
			wantSeals(t, "after the rotation", c.want, a)
		})
	}
}

// Generation 0 is no generation: an item with it is not of a key.
func TestThereIsNoGenerationZero(t *testing.T) {
	for _, id := range []string{"secret/team/0", "data/0", "program/photos.root/0/a/b"} {
		if _, _, ok := parseWrapID(id); ok {
			t.Errorf("%s is read as the id of a key", id)
		}
	}
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	e.store.put("data-key-wrap", "", "secret/team/0", &keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Form: keyItemForm, Check: make([]byte, 48)})
	if got, err := sealTeam(t, a); err != nil || got != 1 {
		t.Errorf("generation %d, %v", got, err)
	}
}

// Root starts a new generation of one key of a program. The node seals under it, and opens what is under the one before.
//
// verifies: REQ-KEYS-340
func TestAProgramsKeyIsRotated(t *testing.T) {
	const key = "photos.root"
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	ask := func(m *keyv2alpha1.RotateStoreKeyRequest) (*keyv2alpha1.RotateStoreKeyResponse, error) {
		r, err := a.admin().RotateStoreKey(context.Background(), connect.NewRequest(m))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	_, err := ask(&keyv2alpha1.RotateStoreKeyRequest{ProgramKey: key})
	wantRefusalNamed(t, "a key that was never made", err, connect.CodeFailedPrecondition, reasonNoKey)
	newProgramGeneration(t, a, key, 1)
	_, err = ask(&keyv2alpha1.RotateStoreKeyRequest{ProgramKey: key, Store: "team"})
	wantRefusalNamed(t, "a store and a program", err, connect.CodeInvalidArgument, reasonSchema)
	_, err = ask(&keyv2alpha1.RotateStoreKeyRequest{ProgramKey: "photos"})
	wantRefusalNamed(t, "a name without a dot", err, connect.CodeInvalidArgument, reasonSchema)
	for i, want := range []bool{false, true} {
		r, err := ask(&keyv2alpha1.RotateStoreKeyRequest{ProgramKey: key, Generation: 2})
		if err != nil || r.GetGeneration() != 2 || r.GetAlready() != want || !r.GetAudited() {
			t.Fatalf("call %d: %v, %v", i, r, err)
		}
	}
	if g, _, _, err := a.srv.generationOf(t.Context(), owner{purpose: programPurpose, program: key}); err != nil || g != 2 {
		t.Errorf("generation %d, %v", g, err)
	}
	if err := a.srv.withKey(t.Context(), programRef(key, 1), false, func([]byte) error { return nil }); err != nil {
		t.Errorf("the generation before: %v", err)
	}
	facts := a.facts(ActionStoreKeyRotate)
	if len(facts) != 2 || facts[0].Fields["program_key"] != key {
		t.Fatalf("the facts: %v", facts)
	}
	if _, err := ToAudit(facts[0]); err != nil {
		t.Errorf("the fact cannot be sent: %v", err)
	}
}

// The key of a store and the key of a program belong to no tenant. With every item of one gone, a rotation on a node that had opened
// it makes a generation again, above the one that the node saw. A tenant's key is refused in the same place, and stays gone.
//
// verifies: REQ-KEYS-379
func TestRotateMakesAStoreOrProgramKeyAgainWhenEveryItemIsGone(t *testing.T) {
	for _, c := range []struct {
		name string
		ref  keyRef
		req  *keyv2alpha1.RotateStoreKeyRequest
		made bool
	}{
		{"store", teamKey(1), &keyv2alpha1.RotateStoreKeyRequest{Store: "team"}, true},
		{"program", keyRef{purpose: programPurpose, generation: 1, program: "photos.root"}, &keyv2alpha1.RotateStoreKeyRequest{ProgramKey: "photos.root"}, true},
		{"tenant", keyRef{purpose: "data", generation: 1, tenant: "acme"}, &keyv2alpha1.RotateStoreKeyRequest{Purpose: "data", Tenant: "acme"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			n := e.startedNode(nodeOpts{name: "node-1"})
			makeGeneration(t, n, c.ref)
			e.erase(c.ref)
			res, err := n.rotateKey(c.req)
			if !c.made {
				if err == nil || e.items(c.ref) != 0 {
					t.Errorf("answer %v, error %v, %d items: a tenant's key with every item gone is not made again", res, err, e.items(c.ref))
				}
				return
			}
			if err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if res.GetGeneration() <= c.ref.generation || res.GetAlready() {
				t.Errorf("generation %d, already %v: a new generation above %d was wanted", res.GetGeneration(), res.GetAlready(), c.ref.generation)
			}
			again := c.ref
			again.generation = res.GetGeneration()
			if _, err := n.use(again); err != nil {
				t.Errorf("generation %d does not open: %v", again.generation, err)
			}
		})
	}
}
