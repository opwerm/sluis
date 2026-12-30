//go:build sluis_test

package keyd

import (
	"maps"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// A node opens a generation that is too far, and one that is near is there without a wrap for it. The near one is the newest: the node waits
// for a wrap of it and seals nothing under the far one. A rotation makes nothing either.
//
// verifies: REQ-KEYS-354, REQ-KEYS-358
func TestANearGenerationIsWaitedForBesideAFarOneThatOpens(t *testing.T) {
	e, a, b := twoNodes(t)
	newGeneration(t, b, "team", 5000)
	runPass(t, a)
	e.drop(func(s storedWrap) bool { return s.ref == teamKey(1) && s.w.GetRecipient() == a.srv.pairLabel })
	a = a.restarted()
	opens(t, "the far one", a, 5000)
	before := len(e.storeWraps("team"))
	_, err := sealTeam(t, a)
	wantRefusal(t, err, connect.CodeUnavailable, reasonWrap)
	_, err = a.rotate("team", 0)
	wantRefusal(t, err, connect.CodeUnavailable, reasonWrap)
	if after := len(e.storeWraps("team")); after != before {
		t.Errorf("%d generations have a wrap, want %d", after, before)
	}
	runPass(t, b) // gives it the wrap
	runPass(t, a)
	wantSeals(t, "with a wrap of the near one", 1, a, b)
}

// A key that has no generation yet starts at 1, by the first seal and not by a rotation. When all are gone, a process that had one goes on
// above it, and a new one that the KeyPlan holds to a number refuses to seal, and rotates above that number.
//
// verifies: REQ-KEYS-339, REQ-KEYS-340
func TestAKeyWithNoGenerationAtAll(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	_, err := a.rotate("team", 0)
	wantRefusal(t, err, connect.CodeFailedPrecondition, reasonNoKey)
	wantSeals(t, "the first seal", 1, a)
	wantRotation(t, "above it", a, 2)
	wantRotation(t, "above it", a, 3)

	for g := range uint32(3) {
		e.erase(teamKey(g + 1))
	}
	runPass(t, a)
	wantSeals(t, "all are gone, and this process had 3", 4, a)

	e.erase(teamKey(4))
	leastOfTeam(e, 7)
	a = a.restarted()
	_, err = sealTeam(t, a)
	wantRefusal(t, err, connect.CodeUnavailable, reasonWrap)
	wantRotation(t, "above the least one", a, 8)
	wantSeals(t, "after the rotation", 8, a)
}

// The least generation of the KeyPlan is where a new process starts from, and what it takes above it counts as before.
//
// verifies: REQ-KEYS-354
func TestTheLeastGenerationIsTheBase(t *testing.T) {
	e, a, b := twoNodes(t)
	newGeneration(t, b, "team", 2000)
	runPass(t, a)
	wantSeals(t, "without it", 1, a)
	leastOfTeam(e, 1000)
	a = a.restarted()
	wantSeals(t, "with it", 2000, a)
}

// The items of a generation are taken out of the store, and put back later as they were. The process that used it refuses to seal while they
// are gone, and goes on without a rotation. A process that starts meanwhile rotates and is finished, and the generation is the newest one
// again when it is back: the answer of a rotation speaks of the store as it is.
//
// verifies: REQ-KEYS-339, REQ-KEYS-354
func TestAGenerationThatWasTakenAwayComesBack(t *testing.T) {
	for _, rotated := range []bool{false, true} {
		e, a, b := twoNodes(t)
		newGeneration(t, b, "team", 1001)
		runPass(t, a)
		wantSeals(t, "before", 1001, a)
		kept := map[string]*storev2alpha1.Item{}
		e.eachItem(teamKey(1001), func(k, _ string, it *storev2alpha1.Item) { kept[k] = proto.CloneOf(it) })
		e.erase(teamKey(1001))
		if rotated {
			a, b = a.restarted(), b.restarted()
			wantAbove(t, "while it is gone", a, 2, 0)
		} else {
			_ = a.srv.Rewrap(t.Context())
			_, err := sealTeam(t, a)
			wantRefusal(t, err, connect.CodeUnavailable, reasonWrap)
		}
		e.store.mu.Lock()
		maps.Copy(e.store.items, kept)
		e.store.mu.Unlock()
		runPass(t, a)
		runPass(t, b)
		wantSeals(t, "put back", 1001, a, b)
		wantAbove(t, "once more", a, 1002, 0)
	}
}

// Twenty numbers have an item and a wrap for the node that does not open. A new process puts 16 of them aside in one rotation, and the next
// one goes on from there.
//
// verifies: REQ-KEYS-340
func TestARotationPutsAtMostSixteenAside(t *testing.T) {
	e, a, _ := twoNodes(t)
	a = a.restarted()
	for g := uint32(2); g < 22; g++ {
		e.junkGeneration(g)
		e.store.put("data-key-wrap", "", wrapID(teamKey(g), a.srv.pairLabel, a.srv.pairLabel), &keyv2alpha1.DataKeyWrap{
			Purpose: secretPurpose, Generation: g, Recipient: a.srv.pairLabel, Maker: a.srv.pairLabel, Form: "atoom-key-pair-proven-v1",
			EphemeralPublic: make([]byte, 1665), WrappedKey: make([]byte, 48), Check: make([]byte, 48),
		})
	}
	_, err := a.rotate("team", 0)
	wantRefusal(t, err, connect.CodeUnavailable, reasonWrap)
	wantAbove(t, "the next call", a, 22, 0)
}

// Two nodes that are 1025 apart: one rotation of the lower one brings them together, and says that it is not finished although nobody stole
// anything. A restart of the higher one brings it back to the lower one, when nobody rotated before.
//
// verifies: REQ-KEYS-354, REQ-KEYS-361
func TestTwoNodesOneNumberFurtherApartThanAStep(t *testing.T) {
	for _, restart := range []bool{false, true} {
		e, a, b := twoNodes(t)
		newGeneration(t, b, "team", 2)
		runPass(t, b)
		newGeneration(t, b, "team", 1026)
		runPass(t, b)
		wantSeals(t, "the higher one", 1026, b)
		e.erase(teamKey(2))
		a = a.restarted()
		wantSeals(t, "the lower one", 1, a)
		if restart {
			b = b.restarted()
			wantSeals(t, "after the restart of the higher one", 1, a, b)
			continue
		}
		wantAbove(t, "the lower one rotates", a, 2, 1026)
		runPass(t, a)
		runPass(t, b)
		wantSeals(t, "after one rotation", 1026, a, b)
	}
}
