//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// whenThePassReads writes the withdrawal of the stolen node when the next pass lists its first wraps: it has read the plan and who is
// withdrawn by then.
func (m threeNodes) whenThePassReads(t *testing.T) (written func()) {
	t.Helper()
	done := false
	m.e.store.mu.Lock()
	m.e.store.beforeList = func(kind string) bool {
		if done || kind != "data-key-wrap" {
			return done
		}
		done = true
		m.e.revoke(targetRecipient, m.gone)
		return true
	}
	m.e.store.mu.Unlock()
	return func() {
		t.Helper()
		if !done {
			t.Fatal("the pass read no wrap")
		}
	}
}

// spoil makes the wrap that a node made for a recipient one that does not open.
func (m threeNodes) spoil(t *testing.T, ref keyRef, recipient, maker string) {
	t.Helper()
	m.e.change(t, ref, wrapID(ref, recipient, maker), func(w *keyv2alpha1.DataKeyWrap) { w.WrappedKey[0] ^= 1 })
}

// forGone is the wraps of a data key for the stolen node, by their address.
func (m threeNodes) forGone(ref keyRef) map[string][]byte {
	out := map[string][]byte{}
	m.e.eachItem(ref, func(_, id string, it *storev2alpha1.Item) {
		if strings.HasPrefix(id, keyItemID(ref)+"/"+m.gone+"/") {
			out[id] = bytes.Clone(it.Value)
		}
	})
	return out
}

// Every path that writes a wrap looks first whether the recipient is withdrawn. A path of the rewrap pass looks again for each data key:
// here the withdrawal comes after the pass began.
//
// verifies: REQ-KEYS-094, REQ-KEYS-346
func TestEveryPathThatWritesAWrapLooksForAWithdrawal(t *testing.T) {
	for _, now := range []string{"before the pass", "during the pass"} {
		// pass is one pass of node a, with the withdrawal before it or in it. It writes nothing for the stolen node.
		pass := func(t *testing.T, m threeNodes) {
			t.Helper()
			before := m.forGone(acme)
			if now == "before the pass" {
				m.e.revoke(targetRecipient, m.gone)
				runPass(t, m.a)
			} else {
				written := m.whenThePassReads(t)
				runPass(t, m.a)
				written()
			}
			if !maps.EqualFunc(before, m.forGone(acme), bytes.Equal) {
				t.Error("the pass wrote a wrap for the withdrawn node")
			}
		}
		t.Run("a missing wrap, "+now, func(t *testing.T) {
			m := newThreeNodes(t)
			if _, err := m.a.use(acme); err != nil {
				t.Fatal(err)
			}
			// Another wrap is missing beside it, so that the pass has work to do.
			m.e.drop(func(s storedWrap) bool {
				return slices.Contains([]string{m.gone, m.b.srv.pairLabel}, s.w.GetRecipient())
			})
			pass(t, m)
			if got := m.holders(acme); !slices.Equal(got, m.labels(m.a, m.b)) {
				t.Errorf("the holders are %v", got)
			}
		})
		t.Run("a bad wrap that is put right, "+now, func(t *testing.T) {
			m := newThreeNodes(t)
			if _, err := m.a.use(acme); err != nil {
				t.Fatal(err)
			}
			m.spoil(t, acme, m.gone, m.a.srv.pairLabel)
			m.spoil(t, acme, m.b.srv.pairLabel, m.a.srv.pairLabel)
			pass(t, m)
			if m.e.opened(m.b, m.b.srv.pair)[acme] == "" {
				t.Error("the bad wrap of the other node was not put right")
			}
		})
		t.Run("a bad wrap that is put right from the cache, "+now, func(t *testing.T) {
			m := newThreeNodes(t)
			if _, err := m.a.use(acme); err != nil {
				t.Fatal(err)
			}
			m.spoil(t, acme, m.gone, m.a.srv.pairLabel)
			m.spoil(t, acme, m.a.srv.pairLabel, m.a.srv.pairLabel)
			pass(t, m)
			if m.e.opened(m.a, m.a.srv.pair)[acme] == "" {
				t.Error("the node's own bad wrap was not put right")
			}
		})
		t.Run("a key that another node made again, "+now, func(t *testing.T) {
			m := newThreeNodes(t)
			if _, err := m.a.use(acme); err != nil {
				t.Fatal(err)
			}
			m.e.erase(acme)
			if _, err := m.b.use(acme); err != nil {
				t.Fatal(err)
			}
			m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == m.gone })
			pass(t, m)
			if !slices.Contains(whats(m.a), whatOtherKey) {
				t.Errorf("node a did not drop the old key from its cache: %v", whats(m.a))
			}
		})
	}
	t.Run("a new data key", func(t *testing.T) {
		m := newThreeNodes(t)
		m.e.revoke(targetRecipient, m.gone)
		if _, err := m.a.use(acme); err != nil {
			t.Fatal(err)
		}
		if got := m.holders(acme); !slices.Equal(got, m.labels(m.a, m.b)) {
			t.Errorf("the holders are %v", got)
		}
	})
	t.Run("a rotation", func(t *testing.T) {
		m := newThreeNodes(t)
		newGeneration(t, m.a, "team", 1)
		m.e.revoke(targetRecipient, m.gone)
		if _, err := m.a.rotate("team", 0); err != nil {
			t.Fatal(err)
		}
		if got := m.holders(teamKey(2)); !slices.Equal(got, m.labels(m.a, m.b)) {
			t.Errorf("the holders are %v", got)
		}
	})
}

// The node that a pass runs on is withdrawn while it runs: it writes nothing more.
//
// verifies: REQ-KEYS-347
func TestANodeWithdrawnDuringItsPassWritesNothing(t *testing.T) {
	m := newThreeNodes(t)
	if _, err := m.c.use(acme); err != nil {
		t.Fatal(err)
	}
	m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == m.b.srv.pairLabel })
	before := m.e.wrapsSnapshot()
	written := m.whenThePassReads(t)
	runPass(t, m.c)
	written()
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) {
		t.Error("the withdrawn node wrote a wrap")
	}
}

// An item at the address of a withdrawal whose value does not parse withdraws all the same. It stops nothing for the others, and no wrap
// is deleted because of it.
//
// verifies: REQ-KEYS-346, REQ-KEYS-348, REQ-KEYS-351
func TestAWithdrawalThatDoesNotParseCounts(t *testing.T) {
	garble := func(e *testEnv, label string) {
		e.revoke(targetRecipient, label)
		e.store.mu.Lock()
		defer e.store.mu.Unlock()
		e.store.items[itemKey(addr("key-revocation", "", revocationID(targetRecipient, label)))].Value = []byte{0xff, 0xff}
	}
	t.Run("a wrap", func(t *testing.T) {
		m := newThreeNodes(t)
		values := sealThree(t, m.a, "acme")
		m.settle(t)
		m.e.putPlan(removing(m.e.plan))
		before := m.e.wrapsSnapshot()
		garble(m.e, m.gone)
		runPass(t, m.a)
		if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) {
			t.Error("the item changed a wrap")
		}
		late := keyRef{tenant: "late", purpose: "data", generation: 1}
		if _, err := m.a.use(late); err != nil {
			t.Fatalf("a key for the nodes that are left: %v", err)
		}
		if got := m.holders(late); !slices.Equal(got, m.labels(m.a, m.b)) {
			t.Errorf("the holders are %v", got)
		}
		openThree(t, m.b.restarted(), "acme", values, "with the item")
	})
	t.Run("a PIN", func(t *testing.T) {
		e, bs := boards(t, []string{"board-a", "board-b", "board-c"}, nil)
		garble(e, bs[1].n.srv.pairLabel)
		stolen, _ := request(t, e, bs[1], testBoundary, e.clock.now())
		other, _ := request(t, e, bs[2], testBoundary, e.clock.now())
		release(t, bs[0])
		if answered(e, stolen) || !answered(e, other) {
			t.Errorf("the withdrawn board has an answer: %t, the other one: %t", answered(e, stolen), answered(e, other))
		}
		wantWhy(t, bs[0].n, "revoked")
	})
}

// A store that does not say who is withdrawn is a refusal, not "nobody": no key is made, and no pass writes a wrap or opens one of
// another node.
//
// verifies: REQ-KEYS-346, REQ-KEYS-347
func TestAStoreThatDoesNotSayWhoIsWithdrawnIsARefusal(t *testing.T) {
	m := newThreeNodes(t)
	if _, err := m.a.use(acme); err != nil {
		t.Fatal(err)
	}
	m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == m.gone })
	before := m.e.wrapsSnapshot()
	fail := func(kind string) {
		m.e.store.mu.Lock()
		defer m.e.store.mu.Unlock()
		m.e.store.failKind = kind
	}
	fail("key-revocation")
	if _, err := m.a.use(keyRef{tenant: "late", purpose: "data", generation: 1}); err == nil {
		t.Error("a data key was made")
	}
	if _, err := m.b.use(acme); err == nil {
		t.Error("a wrap of another node was opened")
	}
	if err := m.a.srv.Rewrap(context.Background()); err == nil {
		t.Error("the pass reported no error")
	}
	fail("")
	// The same in the middle of a pass.
	m.e.store.mu.Lock()
	m.e.store.beforeList = func(kind string) bool {
		if kind == "data-key-wrap" {
			fail("key-revocation")
			return true
		}
		return false
	}
	m.e.store.mu.Unlock()
	if err := m.a.srv.Rewrap(context.Background()); err == nil {
		t.Error("the pass that lost the store reported no error")
	}
	if !maps.EqualFunc(before, m.e.wrapsSnapshot(), bytes.Equal) {
		t.Error("a wrap was written")
	}
	fail("")
	m.e.clock.advance(closedFor + time.Second)
	runPass(t, m.a)
	if got := m.holders(acme); !slices.Equal(got, m.labels(m.a, m.b, m.c)) {
		t.Errorf("with the store back the holders are %v", fmt.Sprint(got))
	}
}
