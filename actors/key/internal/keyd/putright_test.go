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
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

func whats(n *node) (out []string) {
	for _, f := range n.refusals() {
		if w, ok := f.Fields["what"].(string); ok {
			out = append(out, w)
		}
	}
	return out
}

// eachItem calls fn with each item of a data key, under the lock of the store.
func (e *testEnv) eachItem(ref keyRef, fn func(key, id string, it *storev2alpha1.Item)) {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	at := ref.tenant + "|data-key-wrap|"
	for k, it := range e.store.items {
		if id, ok := strings.CutPrefix(k, at); ok && (id == keyItemID(ref) || strings.HasPrefix(id, keyItemID(ref)+"/")) {
			fn(k, id, it)
		}
	}
}

func leastOfTeam(e *testEnv, generation uint32) {
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.LeastGenerations = []*configv2alpha1.LeastGeneration{{Store: "team", Generation: generation}}
	e.putPlan(plan)
}

func sealTeam(t *testing.T, n *node) (uint32, error) {
	t.Helper()
	grant := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	env, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("value"), grant)
	if err != nil {
		return 0, err
	}
	return generationIn(t, env), nil
}

// The newest generation of a store's key is gone. No node seals under the one before it: neither a node that opened the newest, nor one
// that starts with nothing and reads the least generation in the KeyPlan. A rotation is the way out.
//
// verifies: REQ-KEYS-339
func TestANodeDoesNotGoBackToAnOlderGeneration(t *testing.T) {
	second := keyRef{purpose: secretPurpose, generation: 2, store: "team"}
	for _, how := range []string{"nothing", "all items", "the wraps for the node", "the wraps for the node spoiled", "the item of the key"} {
		for _, fresh := range []bool{false, true} {
			t.Run(how+map[bool]string{true: " and the node is new"}[fresh], func(t *testing.T) {
				e := newTestEnv(t, "development")
				a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
				newGeneration(t, a, "team", 1)
				newGeneration(t, a, "team", 2)
				for range 3 {
					runPass(t, a)
					runPass(t, b)
				}
				if fresh {
					leastOfTeam(e, 2)
				}
				e.eachItem(second, func(k, id string, it *storev2alpha1.Item) {
					forA := strings.HasPrefix(id, keyItemID(second)+"/"+a.srv.pairLabel+"/")
					switch {
					case how == "all items", how == "the item of the key" && id == keyItemID(second), how == "the wraps for the node" && forA:
						delete(e.store.items, k)
					case how == "the wraps for the node spoiled" && forA:
						w := &keyv2alpha1.DataKeyWrap{}
						if err := proto.Unmarshal(it.Value, w); err != nil {
							t.Fatal(err)
						}
						w.WrappedKey[0] ^= 1
						it.Value = mustMarshal(w)
					}
				})
				if fresh {
					a = a.restarted()
				} else {
					a.srv.cache.wipeAll()
				}
				for try := range 3 {
					got, err := sealTeam(t, a)
					switch {
					case how == "nothing" && (err != nil || got != 2):
						t.Fatalf("try %d: generation %d, %v", try, got, err)
					case how != "nothing" && err == nil && got != 2:
						t.Fatalf("try %d: sealed under generation %d", try, got)
					case how != "nothing" && err == nil:
						t.Fatalf("try %d: sealed under a generation that is not there", try)
					case err != nil && connect.CodeOf(err) != connect.CodeUnavailable && connect.CodeOf(err) != connect.CodeInternal:
						t.Fatalf("try %d: %v", try, err)
					}
					_ = a.srv.Rewrap(t.Context())
					e.clock.advance(a.srv.cache.ttl + time.Second)
				}
				if how == "nothing" {
					return
				}
				if how == "all items" && !slices.Contains(whats(a), whatGenerationGone) {
					t.Errorf("the facts are %v", whats(a))
				}
				if how != "all items" {
					return
				}
				r, err := a.srv.RotateStoreKey(context.WithoutCancel(t.Context()), connect.NewRequest(&keyv2alpha1.RotateStoreKeyRequest{Store: "team"}))
				if err != nil || r.Msg.GetGeneration() != 3 {
					t.Fatalf("the rotation: %v, %v", r, err)
				}
				if got, err := sealTeam(t, a); err != nil || got != 3 {
					t.Errorf("after the rotation: generation %d, %v", got, err)
				}
			})
		}
	}
}

// A least generation that was never made is refused and said, and no key is made for it, also for a store that has none at all.
//
// verifies: REQ-KEYS-339
func TestALeastGenerationThatWasNeverMade(t *testing.T) {
	for _, made := range []bool{true, false} {
		e := newTestEnv(t, "development")
		a := e.startedNode(nodeOpts{})
		if made {
			newGeneration(t, a, "team", 1)
		}
		ofTeam := func() (n int) {
			e.store.mu.Lock()
			defer e.store.mu.Unlock()
			for k := range e.store.items {
				if strings.HasPrefix(k, "|data-key-wrap|"+secretPurpose+"/team/") {
					n++
				}
			}
			return n
		}
		before := ofTeam()
		leastOfTeam(e, 7)
		runPass(t, a)
		if g, err := sealTeam(t, a); err == nil {
			t.Fatalf("sealed under generation %d", g)
		}
		if now := ofTeam(); now != before || !slices.Contains(whats(a), whatGenerationGone) {
			t.Errorf("%d items, before %d; the facts are %v", now, before, whats(a))
		}
	}
}

// There is an item at the generation that a rotation would make next. It takes the first that is free.
//
// verifies: REQ-KEYS-340
func TestARotationPassesOverAGenerationThatHasAnItem(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	newGeneration(t, a, "team", 1)
	for _, g := range []uint32{2, 4, math.MaxUint32} {
		e.store.put("data-key-wrap", "", keyItemID(keyRef{purpose: secretPurpose, generation: g, store: "team"}), &keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Generation: g})
	}
	r, err := a.srv.RotateStoreKey(t.Context(), connect.NewRequest(&keyv2alpha1.RotateStoreKeyRequest{Store: "team"}))
	if err != nil || r.Msg.GetGeneration() != 3 {
		t.Fatalf("the rotation: %v, %v", r, err)
	}
	if got, err := sealTeam(t, a); err != nil || got != 3 {
		t.Errorf("generation %d, %v", got, err)
	}
}

// The wrap that a node made for itself is not as it made it, and still opens or does not. The node puts it right in one write, a node
// alone too, and then nothing changes any more.
//
// verifies: REQ-KEYS-341
func TestANodePutsItsOwnWrapRightInOneWrite(t *testing.T) {
	for _, nodes := range []int{1, 2} {
		for how, change := range map[string]func(*keyv2alpha1.DataKeyWrap, *storev2alpha1.Item){
			"no check":      func(w *keyv2alpha1.DataKeyWrap, _ *storev2alpha1.Item) { w.Check = nil },
			"another check": func(w *keyv2alpha1.DataKeyWrap, _ *storev2alpha1.Item) { w.Check[0] ^= 1 },
			"does not open": func(w *keyv2alpha1.DataKeyWrap, _ *storev2alpha1.Item) { w.WrappedKey[0] ^= 1 },
			"expires": func(_ *keyv2alpha1.DataKeyWrap, it *storev2alpha1.Item) {
				it.ExpiresAt = timestamppb.New(time.Now().Add(24 * time.Hour))
			},
		} {
			e := newTestEnv(t, "development")
			all := []*node{e.startedNode(nodeOpts{name: "node-1"})}
			if nodes == 2 {
				all = append(all, e.startedNode(nodeOpts{name: "node-2"}))
			}
			a := all[0]
			want, err := a.use(acme)
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				for _, n := range all {
					runPass(t, n)
				}
			}
			own := wrapID(acme, a.srv.pairLabel, a.srv.pairLabel)
			e.eachItem(acme, func(_, id string, it *storev2alpha1.Item) {
				if id != own {
					return
				}
				w := &keyv2alpha1.DataKeyWrap{}
				if err := proto.Unmarshal(it.Value, w); err != nil {
					t.Fatal(err)
				}
				change(w, it)
				it.Value = mustMarshal(w)
				it.Version++
			})
			count := len(e.wraps())
			_ = a.srv.Rewrap(t.Context())
			if len(e.wraps()) != count {
				t.Errorf("%d nodes, %s: %d wraps after the pass, before %d", nodes, how, len(e.wraps()), count)
			}
			good := false
			e.eachItem(acme, func(_, id string, it *storev2alpha1.Item) {
				if id == own {
					w := &keyv2alpha1.DataKeyWrap{}
					_ = proto.Unmarshal(it.Value, w)
					good = it.ExpiresAt == nil && a.srv.checks(acme, want, wrapItem{ID: id, Wrap: w})
				}
			})
			if !good {
				t.Errorf("%d nodes, %s: the wrap is not right after one pass", nodes, how)
			}
			if !slices.Contains(whats(a), whatNotAsMade) {
				t.Errorf("%d nodes, %s: the facts are %v", nodes, how, whats(a))
			}
			for range 3 {
				for _, n := range all {
					runPass(t, n)
				}
				e.clock.advance(DefaultRewrapWalkEvery)
			}
			before := e.wrapsSnapshot()
			for _, n := range all {
				runPass(t, n)
			}
			if now := e.wrapsSnapshot(); len(now) != len(before) || !bytes.Equal(now["acme|data-key-wrap|"+own], before["acme|data-key-wrap|"+own]) {
				t.Errorf("%d nodes, %s: the wraps still change", nodes, how)
			}
			a.srv.cache.wipeAll()
			if got, err := a.use(acme); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%d nodes, %s: the key: %v", nodes, how, err)
			}
		}
	}
}

// The items of a key have an end date. The next pass takes it away and says so.
//
// verifies: REQ-KEYS-342
func TestAnItemOfAKeyKeepsNoEndDate(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	if _, err := a.use(acme); err != nil {
		t.Fatal(err)
	}
	runPass(t, a)
	runPass(t, a) // so that it has been looked at
	e.eachItem(acme, func(_, _ string, it *storev2alpha1.Item) {
		it.ExpiresAt = timestamppb.New(time.Now().Add(24 * time.Hour))
	})
	runPass(t, a)
	e.eachItem(acme, func(_, id string, it *storev2alpha1.Item) {
		if it.ExpiresAt != nil {
			t.Errorf("%s still expires", id)
		}
	})
	if !slices.Contains(whats(a), whatExpires) {
		t.Errorf("the facts are %v", whats(a))
	}
}

// An item without its index rows is still seen.
//
// verifies: REQ-KEYS-343
func TestAnItemOutOfItsIndexIsSeen(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	newGeneration(t, a, "team", 1)
	newGeneration(t, a, "team", 2)
	e.eachItem(keyRef{purpose: secretPurpose, generation: 2, store: "team"}, func(_, _ string, it *storev2alpha1.Item) { it.Indexes = nil })
	a = a.restarted()
	if got, err := sealTeam(t, a); err != nil || got != 2 {
		t.Errorf("generation %d, %v", got, err)
	}
}

// A key was erased and made again by another node while this one still holds the old one. It drops the old one at its next pass.
//
// verifies: REQ-KEYS-344
func TestAKeyInTheCacheThatIsNotTheOneInTheStore(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	old, err := a.use(acme)
	if err != nil {
		t.Fatal(err)
	}
	runPass(t, a)
	e.eachItem(acme, func(k, _ string, _ *storev2alpha1.Item) { delete(e.store.items, k) })
	b.srv.cache.wipeAll()
	made, err := b.use(acme)
	if err != nil || bytes.Equal(made, old) {
		t.Fatalf("the other node: %v", err)
	}
	runPass(t, a)
	if got, err := a.use(acme); err != nil || !bytes.Equal(got, made) {
		t.Errorf("the node goes on with the old key: %t, %v", bytes.Equal(got, old), err)
	}
}
