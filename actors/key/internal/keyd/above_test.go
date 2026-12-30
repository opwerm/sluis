//go:build sluis_test

package keyd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// wantAbove rotates the key of the store and says which generation it made, and which one stands above it. It is finished when none does, and
// the answer says so in a field of its own (REQ-KEYS-364).
func wantAbove(t *testing.T, when string, n *node, generation, above uint32) {
	t.Helper()
	before := len(n.facts(ActionStoreKeyRotate))
	r, err := n.rotate("team", 0)
	if err != nil || r.GetGeneration() != generation || r.GetAbove() != above || r.GetAlready() {
		t.Fatalf("%s, %s: the rotation: %v, %v; want generation %d, and %d above it", when, n.srv.cfg.Node, r, err, generation, above)
	}
	if r.GetFinished() != (above == 0) {
		t.Errorf("%s: finished = %v with %d above", when, r.GetFinished(), above)
	}
	facts := n.facts(ActionStoreKeyRotate)[before:]
	if len(facts) != 1 {
		t.Fatalf("%s: the facts of the rotation: %v", when, facts)
	}
	got, has := facts[0].Fields["above"]
	if has != (above != 0) || has && got != int64(above) {
		t.Errorf("%s: the fact holds above = %v, want %d", when, got, above)
	}
	validateAudit(t, n.audit.all())
}

// A board that is withdrawn made a generation, another board made its own wrap of it and is down, and the board that rotates has none. The
// rotation says that it is not finished, because the generation comes back with the other board, and which least generation
// finishes it.
//
// verifies: REQ-KEYS-361
func TestARotationSaysThatAGenerationStandsAboveIt(t *testing.T) {
	m := newThreeNodes(t)
	newGeneration(t, m.a, "team", 1)
	m.settle(t)
	newGeneration(t, m.c, "team", 1001)
	theirs, err := m.c.use(teamKey(1001))
	if err != nil {
		t.Fatal(err)
	}
	theirs = bytes.Clone(theirs)
	runPass(t, m.b)
	m.e.drop(func(s storedWrap) bool { return s.ref == teamKey(1001) && s.w.GetRecipient() == m.a.srv.pairLabel })
	m.revoke(t, m.a)
	wantAbove(t, "the other board is down", m.a, 2, 1001)

	// A repeat for the same number says it too.
	if r, err := m.a.rotate("team", 2); err != nil || !r.GetAlready() || r.GetAbove() != 1001 || r.GetFinished() {
		t.Errorf("a repeat: %v, %v", r, err)
	}

	for range 3 {
		runPass(t, m.b)
		runPass(t, m.a)
	}
	wantSeals(t, "the other board is back", 1001, m.a, m.b) // what the answer warned of
	leastOfTeam(m.e, 1001)
	runPass(t, m.a)
	runPass(t, m.b)
	wantAbove(t, "with the least generation", m.a, 1002, 0)
	for range 2 {
		runPass(t, m.b)
		runPass(t, m.a)
	}
	wantSeals(t, "in the end", 1002, m.a, m.b)
	if k, err := m.a.use(teamKey(1002)); err != nil || bytes.Equal(k, theirs) {
		t.Errorf("the key in the end is the one that the withdrawn board made, or does not open: %v", err)
	}
}

// The least generation that the answer names finishes the rotation also while the other board stays down.
//
// verifies: REQ-KEYS-361
func TestTheNumberThatARotationNamesFinishesIt(t *testing.T) {
	e, a, b := twoNodes(t)
	for g := uint32(2); g < 10; g++ {
		e.junkGeneration(g)
	}
	wantAbove(t, "past the numbers that are taken", b, 10, 0)
	for g := uint32(2); g < 10; g++ {
		e.erase(teamKey(g))
	}
	e.drop(func(s storedWrap) bool { return s.ref == teamKey(10) && s.w.GetRecipient() == a.srv.pairLabel })
	a = a.restarted()
	wantAbove(t, "a good generation that this board does not open", a, 2, 10)
	leastOfTeam(e, 10)
	runPass(t, a)
	wantAbove(t, "with the least generation", a, 11, 0)
	runPass(t, b)
	wantSeals(t, "in the end", 11, a, b)
}

// An unknown item stops no rotation. Only one of the same key counts, and only as far as a node would take it.
//
// verifies: REQ-KEYS-361
func TestWhatCountsAsAboveARotation(t *testing.T) {
	const step = 1024
	for _, c := range []struct {
		name  string
		write func(e *testEnv)
		above uint32
	}{
		{"nothing", func(*testEnv) {}, 0},
		{"one step above", func(e *testEnv) { e.junkGeneration(2 + step) }, 2 + step},
		{"the highest of many", func(e *testEnv) {
			for g := uint32(150); g >= 50; g-- {
				e.junkGeneration(g)
			}
		}, 150},
		{"more than a step above", func(e *testEnv) { e.junkGeneration(3 + step); e.junkGeneration(9000) }, 0},
		{"another store", func(e *testEnv) {
			ref := keyRef{purpose: secretPurpose, generation: 50, store: "other"}
			e.store.put("data-key-wrap", "", keyItemID(ref), &keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Generation: 50, Form: keyItemForm, Check: make([]byte, 48)})
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, a, _ := twoNodes(t)
			c.write(e)
			wantAbove(t, c.name, a, 2, c.above)
			far := uint32(0)
			if c.name == "more than a step above" {
				far = 3 + step // the lowest one
			}
			if r, err := a.rotate("team", 2); err != nil || r.GetFar() != far {
				t.Errorf("far: %v, %v; want %d", r, err, far)
			}
		})
	}
}

// The rotation lists again after it made the new generation. So the answer also names what came between the first listing and the write, and
// it says that nobody looked when the store cannot be read then. The generation that was made stands in both cases.
//
// verifies: REQ-KEYS-361, REQ-KEYS-363, REQ-KEYS-364
func TestARotationLooksAgainAfterItsWrite(t *testing.T) {
	setUp := func(t *testing.T) (*testEnv, *node) {
		e, a, _ := twoNodes(t)
		wantSeals(t, "before the rotation", 1, a)
		return e, a
	}
	for _, c := range []struct {
		name       string
		came       []uint32
		above, far uint32
	}{
		{"nothing", nil, 0, 0},
		{"one that a node takes", []uint32{500}, 500, 0},
		{"one that is too far", []uint32{5000}, 0, 5000},
		{"both", []uint32{500, 5000}, 500, 5000},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, a := setUp(t)
			ran := false
			e.store.afterList = map[string]func(){"data-key-wrap": func() {
				ran = true
				for _, g := range c.came {
					e.junkGeneration(g)
				}
			}}
			r, err := a.rotate("team", 0)
			if !ran {
				t.Fatal("nothing was written between the listing and the write")
			}
			if err != nil || r.GetGeneration() != 2 || r.GetAlready() || r.GetAbove() != c.above || r.GetFar() != c.far || r.GetFinished() != (c.above == 0) {
				t.Fatalf("the rotation: %v, %v; want generation 2, %d above it and %d far above", r, err, c.above, c.far)
			}
			facts := a.facts(ActionStoreKeyRotate)
			if got, has := facts[len(facts)-1].Fields["above"]; has != (c.above != 0) || has && got != int64(c.above) {
				t.Errorf("the fact holds above = %v, want %d", got, c.above)
			}
			validateAudit(t, a.audit.all())
		})
	}
	t.Run("the store cannot be read after the write", func(t *testing.T) {
		e, a := setUp(t)
		e.store.listKind = "data-key-wrap"
		calls := e.store.listCallCount()
		if r, err := a.rotate("team", 0); err != nil || !r.GetFinished() {
			t.Fatalf("a rotation to count the listings: %v, %v", r, err)
		}
		e.store.failListAt = e.store.listCallCount() + e.store.listCallCount() - calls // the last listing of the next rotation
		logs := captureLog(t)
		r, err := a.rotate("team", 0)
		if err != nil || r.GetGeneration() != 3 || r.GetAlready() || r.GetFinished() || r.GetAbove() != 0 || r.GetFar() != 0 {
			t.Fatalf("the rotation: %v, %v; want generation 3, not finished, and no number", r, err)
		}
		if out := logs.String(); !strings.Contains(out, "could not be read after it") {
			t.Errorf("the log does not say it: %s", out)
		}
		wantSeals(t, "after the rotation", 3, a)
		if r, err := a.rotate("team", 3); err != nil || !r.GetAlready() || !r.GetFinished() || r.GetGeneration() != 3 {
			t.Errorf("the same number again: %v, %v; want it there already, and finished", r, err)
		}
	})
}

// Two boards took two generations, one step apart each, and the lower one is gone since. The board that was started again passes the higher one over and rotates to 2; the other one is held to it until it starts again. So the answer names the higher
// one, the other board refuses the number that the rotation made, and says "already" after its restart.
//
// verifies: REQ-KEYS-363
func TestABoardOnAFarGenerationIsFoundAndARestartBringsItBack(t *testing.T) {
	m := newThreeNodes(t)
	newGeneration(t, m.a, "team", 1)
	m.settle(t)
	newGeneration(t, m.c, "team", 1025)
	newGeneration(t, m.c, "team", 2049)
	runPass(t, m.a)
	runPass(t, m.b)
	wantSeals(t, "with both", 2049, m.a, m.b)
	m.e.erase(teamKey(1025))
	m.a = m.a.restarted()
	m.revoke(t, m.a)
	r, err := m.a.rotate("team", 0)
	if err != nil || r.GetGeneration() != 2 || r.GetAbove() != 0 || r.GetFar() != 2049 || !r.GetFinished() {
		t.Fatalf("the rotation: %v, %v; want 2, nothing one step above, and 2049 far above", r, err)
	}
	leastOfTeam(m.e, 2)
	for range 3 {
		m.e.clock.advance(20 * time.Minute)
		runPass(t, m.b)
		runPass(t, m.a)
	}
	wantSeals(t, "after the rotation", 2, m.a)
	wantSeals(t, "after the rotation, not started again", 2049, m.b) // what the answer warned of
	_, err = m.b.rotate("team", 2)
	wantRefusal(t, err, connect.CodeFailedPrecondition, reasonGeneration)
	wantSeals(t, "after the refusal", 2049, m.b)

	m.b = m.b.restarted()
	if r, err := m.b.rotate("team", 2); err != nil || !r.GetAlready() || r.GetGeneration() != 2 || r.GetFar() != 2049 {
		t.Errorf("after the restart: %v, %v; want 2, there already", r, err)
	}
	for range 2 {
		runPass(t, m.a)
		runPass(t, m.b)
	}
	wantSeals(t, "in the end", 2, m.a, m.b)
}

// A board that opens the generation goes above it, and says nothing more.
//
// verifies: REQ-KEYS-361
func TestARotationAboveAGenerationThatTheOtherBoardWrapsIsFinished(t *testing.T) {
	m := newThreeNodes(t)
	newGeneration(t, m.a, "team", 1)
	m.settle(t)
	newGeneration(t, m.c, "team", 1001)
	runPass(t, m.b)
	m.revoke(t, m.a)
	runPass(t, m.b)
	runPass(t, m.a)
	m.e.clock.advance(time.Second)
	wantAbove(t, "both boards run", m.a, 1002, 0)
}
