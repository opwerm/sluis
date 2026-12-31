//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// wantSeals says under which generation of the store's key each node seals.
func wantSeals(t *testing.T, when string, want uint32, nodes ...*node) {
	t.Helper()
	for _, n := range nodes {
		if got, err := sealTeam(t, n); err != nil || got != want {
			t.Errorf("%s, %s: a seal at generation %d, %v; want %d", when, n.srv.cfg.Node, got, err, want)
		}
	}
}

func wantRotation(t *testing.T, when string, n *node, want uint32) {
	t.Helper()
	if r, err := n.rotate("team", 0); err != nil || r.GetGeneration() != want {
		t.Errorf("%s, %s: the rotation: %d, %v; want %d", when, n.srv.cfg.Node, r.GetGeneration(), err, want)
	}
}

// opens is a value sealed under a generation being opened: it loads the key and makes nothing.
func opens(t *testing.T, when string, n *node, generation uint32) {
	t.Helper()
	if err := n.srv.withKey(context.Background(), teamKey(generation), false, func([]byte) error { return nil }); err != nil {
		t.Errorf("%s, %s: a value under generation %d: %v", when, n.srv.cfg.Node, generation, err)
	}
}

// junkGeneration writes the item of a data key that no node made.
func (e *testEnv) junkGeneration(generation uint32) {
	e.store.put("data-key-wrap", "", keyItemID(teamKey(generation)), &keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Generation: generation, Form: keyItemForm, Check: make([]byte, 48)})
}

// A whole generation lies further above the others than a node takes. No node seals under it, a rotation makes the next one of the others,
// and that is so also after a node opened a value under it, after a withdrawal and after a restart.
//
// verifies: REQ-KEYS-354
func TestAGenerationThatIsTooFarIsPassedOver(t *testing.T) {
	const far = 9000
	m := newThreeNodes(t)
	newGeneration(t, m.a, "team", 1)
	m.settle(t)
	newGeneration(t, m.c, "team", far)
	m.settle(t)
	opens(t, "before the withdrawal", m.a, far)
	wantSeals(t, "before the withdrawal", 1, m.a, m.b)
	runPass(t, m.a)
	wantSeals(t, "after the next pass", 1, m.a)
	if got := whats(m.a); !slices.Equal(got, []string{whatGenerationFar}) {
		t.Errorf("the facts are %v, want one of a generation that is too far", got)
	}
	validateAudit(t, m.a.audit.all())
	wantRotation(t, "before the withdrawal", m.a, 2)

	// The log says what not to do with the number, once.
	m.revoke(t, m.a)
	runPass(t, m.b)
	logs := captureLog(t)
	m.a, m.b = m.a.restarted(), m.b.restarted()
	if out := logs.String(); strings.Count(out, "do not put the number of this generation into least_generations") != 2 ||
		strings.Count(out, "Except when `sluis key rotate` names the number as not finished: then put it there, and rotate again directly after") != 2 {
		t.Errorf("the two boards do not each say once what not to do with the number:\n%s", out)
	}
	opens(t, "after a restart", m.a, far) // this node made its own wrap of it before
	wantSeals(t, "after a restart", 2, m.a, m.b)
	wantRotation(t, "after a restart", m.b, 3)
	runPass(t, m.a)
	wantSeals(t, "in the end", 3, m.a, m.b)
}

// The number of a generation is held to the one below it, and the lowest to the first. A chain of generations is taken as far as no step is
// too long.
//
// verifies: REQ-KEYS-354
func TestHowFarAGenerationMayBeAboveTheOneBelow(t *testing.T) {
	const step = 1024 // the number itself: other programs hold their keys to the same one
	for _, c := range []struct {
		have []uint32
		want uint32 // what a seal takes; the rotation makes the next one
	}{
		{[]uint32{1, 1 + step}, 1 + step},
		{[]uint32{1, 2 + step}, 1},
		{[]uint32{1, 1 + step, 1 + 2*step}, 1 + 2*step},
		{[]uint32{1, 1 + step, 2 + 2*step}, 1 + step},
		{[]uint32{1 + step}, 1 + step}, // the first one was erased
		{[]uint32{2 + step}, 2 + step}, // nothing else is there: a second key is not started beside it
		{[]uint32{5000, 5000 + step, 5001 + 2*step}, 5000 + step},
	} {
		for _, fresh := range []bool{false, true} {
			e := newTestEnv(t, "development")
			a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
			for _, g := range c.have {
				newGeneration(t, a, "team", g)
			}
			n := a
			if fresh {
				n = b
			}
			wantSeals(t, "", c.want, n)
			wantRotation(t, "", n, c.want+1)
			if t.Failed() {
				t.Fatalf("with the generations %v, another node than the maker: %t", c.have, fresh)
			}
		}
	}
}

// The generations of a store that a node finds are all too far from the first: an operator had raised the least generation, and lowered it
// again, or a node starts on what another one left. It goes on with them and starts no second key, and says that they are far.
//
// verifies: REQ-KEYS-358
func TestTheOnlyGenerationCountsHoweverFarItIs(t *testing.T) {
	e, a, b := twoNodes(t)
	before := e.plan
	leastOfTeam(e, 5000)
	runPass(t, a)
	wantRotation(t, "with the least generation", a, 5001)
	runPass(t, b)
	e.putPlan(before)
	e.erase(teamKey(1))
	a, b = a.restarted(), b.restarted()
	wantSeals(t, "after a restart", 5001, a)
	runPass(t, b)
	wantSeals(t, "after a restart and a pass", 5001, b)
	for _, n := range []*node{a, b} {
		if got := whats(n); !slices.Equal(got, []string{whatGenerationFar}) {
			t.Errorf("%s: the facts are %v, want one of a generation that is too far", n.srv.cfg.Node, got)
		}
	}
	wantRotation(t, "after a restart", b, 5002)
	runPass(t, a)
	wantSeals(t, "after a rotation", 5002, a, b)
	wantSeals(t, "after a rotation and a restart", 5002, a.restarted(), b.restarted())
	e.eachItem(teamKey(1), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("a second key was started: %s", id) })
}

// The only generation is too far, and this node has no wrap of it. It waits, as it does for one that is near: it makes no key beside it, and
// the least generation of the KeyPlan is the way out.
//
// verifies: REQ-KEYS-358
func TestTheOnlyGenerationIsWaitedForHoweverFarItIs(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	e.junkGeneration(5000)
	for range 2 {
		if g, err := sealTeam(t, a); err == nil {
			t.Errorf("a seal at generation %d beside one that the node has no wrap of", g)
		}
		_ = a.srv.Rewrap(context.Background())
	}
	e.eachItem(teamKey(1), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("a second key was started: %s", id) })
	leastOfTeam(e, 5000)
	wantRotation(t, "with a least generation", a, 5001)
	wantSeals(t, "with a least generation", 5001, a)
}

// All generations are gone but one that is too far. A node that was held to one of the others, by what it opened or by the KeyPlan, does not
// seal under what is left, and starts no second key. A rotation is the way out.
//
// verifies: REQ-KEYS-339, REQ-KEYS-358
func TestAGenerationThatIsTooFarDoesNotTakeThePlaceOfTheOthers(t *testing.T) {
	const far = 9000
	for _, held := range []string{"by what it opened", "by the KeyPlan"} {
		e, a, b := twoNodes(t)
		newGeneration(t, b, "team", far)
		if held == "by the KeyPlan" {
			leastOfTeam(e, 1)
			e.erase(teamKey(1))
			a = a.restarted()
		} else {
			wantSeals(t, held, 1, a)
			e.erase(teamKey(1))
		}
		for range 2 {
			_ = a.srv.Rewrap(context.Background())
			if g, err := sealTeam(t, a); err == nil {
				t.Errorf("%s: a seal at generation %d", held, g)
			}
		}
		opens(t, held, a, far)
		if got := whats(a); !slices.Contains(got, whatGenerationGone) || !slices.Contains(got, whatGenerationFar) {
			t.Errorf("%s: the facts are %v", held, got)
		}
		e.eachItem(teamKey(1), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s: a second key was started: %s", held, id) })
		wantRotation(t, held, a, 2)
		wantSeals(t, held, 2, a)
	}
}

// Boards of two releases run beside each other, and one seals under a generation that the other passes over. The board that knows the rule
// opens that value, and seals under the generation that it takes itself.
//
// verifies: REQ-KEYS-354
func TestAValueOfABoardWithoutTheRuleOpens(t *testing.T) {
	const far = 9000
	_, old, updated := twoNodes(t)
	newGeneration(t, old, "team", far)
	old.srv.cache.putNewest(owner{purpose: secretPurpose, store: "team"}, far) // what a board without the rule takes
	old.srv.cache.raise(owner{purpose: secretPurpose, store: "team"}, far)
	runPass(t, updated)
	wantSeals(t, "without the rule", far, old)
	grant := old.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	env, err := seal1(old.client("kv"), "secret", "kv-version", "", kvOne, []byte("value"), grant)
	if err != nil || generationIn(t, env) != far {
		t.Fatalf("a seal without the rule: %v", err)
	}
	for _, when := range []string{"before a restart", "after a restart"} {
		grant := updated.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
		got, err := open1(updated.client("kv"), "secret", "kv-version", "", kvOne, env, grant)
		if err != nil || string(got) != "value" {
			t.Errorf("%s: the value of a board without the rule: %q, %v", when, got, err)
		}
		wantSeals(t, when, 1, updated)
		updated = updated.restarted()
	}
	wantRotation(t, "with the rule", updated, 2)
	opens(t, "a value of a board with the rule", old, 2)
}

// A node that uses a generation several steps up is held to it as to any other: when it is gone, the node does not go back.
//
// verifies: REQ-KEYS-339, REQ-KEYS-354
func TestAGenerationAfterSeveralStepsHoldsToo(t *testing.T) {
	const top = 1 + 2*maxGenerationStep
	for _, used := range []string{"a seal", "an open and a pass"} {
		e := newTestEnv(t, "development")
		a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
		for _, g := range []uint32{1, 1 + maxGenerationStep, top} {
			newGeneration(t, b, "team", g)
		}
		if used == "a seal" {
			wantSeals(t, used, top, a)
		} else {
			opens(t, used, a, top)
			runPass(t, a)
		}
		e.erase(teamKey(top))
		_ = a.srv.Rewrap(context.Background())
		if g, err := sealTeam(t, a); err == nil {
			t.Errorf("after %s: it went back to generation %d", used, g)
		}
		if !slices.Contains(whats(a), whatGenerationGone) {
			t.Errorf("after %s: the facts are %v", used, whats(a))
		}
		wantRotation(t, "after "+used, a, top+1)
		wantSeals(t, "after "+used, top+1, a)
	}
}

// An operator raises the least generation by more than one step, and the boards read the new plan at different times. No board refuses for
// good: one with the old plan passes the new generation over, opens what is sealed under it, and may make one more of its own. With the new
// plan it takes the new one and does not call it too far.
//
// verifies: REQ-KEYS-354
func TestALeastGenerationIsRaisedByMoreThanOneStep(t *testing.T) {
	e, a, b := twoNodes(t)
	before := e.plan
	leastOfTeam(e, 5000)
	raised := e.plan
	runPass(t, a)
	if g, err := sealTeam(t, a); err == nil {
		t.Errorf("a seal at generation %d, below the least one", g)
	}
	wantRotation(t, "with the new plan", a, 5001)
	wantSeals(t, "with the new plan", 5001, a)

	e.putPlan(before)
	runPass(t, b)
	opens(t, "with the old plan", b, 5001)
	wantSeals(t, "with the old plan", 1, b)
	wantRotation(t, "with the old plan", b, 2)
	wantSeals(t, "with the old plan", 2, b)

	e.putPlan(raised)
	b.srv.reported.Clear() // what it says from here on, it says with the new plan
	was := len(whats(b))
	for range 2 {
		runPass(t, b)
		runPass(t, a)
	}
	opens(t, "with the new plan", a, 2)
	wantSeals(t, "with the new plan", 5001, a, b)
	wantRotation(t, "with the new plan", b, 5002)
	runPass(t, a)
	wantSeals(t, "after another rotation", 5002, a, b)
	if now := whats(b)[was:]; len(now) != 0 {
		t.Errorf("with the new plan the node reports %v", now)
	}
	wantSeals(t, "after a restart", 5002, a.restarted(), b.restarted())
}

// Two boards have opened different generations, of which one is gone since, and do not agree which is the newest. Both go on, and each
// opens what the other sealed. One more generation by the board that is behind brings them together, and so does a least generation.
//
// verifies: REQ-KEYS-354
func TestTwoNodesThatDisagreeOnTheNewestGenerationGoOn(t *testing.T) {
	for _, rotated := range []bool{true, false} {
		disagree(t, rotated)
	}
}

func disagree(t *testing.T, rotated bool) {
	t.Helper()
	const high = 1 + maxGenerationStep
	e, a, b := twoNodes(t)
	newGeneration(t, a, "team", high)
	wantSeals(t, "with the high one", 1, b) // it remembers the first until its pass
	runPass(t, a)
	e.erase(teamKey(high))
	_ = a.srv.Rewrap(context.Background())
	wantRotation(t, "the node that opened it", a, high+1) // more than one step above what the other knows
	check := func(when string, ofB uint32) {
		t.Helper()
		for range 2 {
			runPass(t, a)
			runPass(t, b)
		}
		wantSeals(t, when, high+1, a)
		wantSeals(t, when, ofB, b)
		opens(t, when, a, ofB)
		opens(t, when, b, high+1)
	}
	check("before", 1)
	if rotated {
		wantAbove(t, "the other node", b, 2, high+1) // from there the high one is within one step, and the answer names it
	} else {
		leastOfTeam(e, high+1)
	}
	check("together", high+1)
	b = b.restarted()
	check("after a restart", high+1)
	wantRotation(t, "together", b, high+2)
	runPass(t, a)
	wantSeals(t, "in the end", high+2, a, b)
}

// The two boards are further apart than one step: a rotation of the one that is behind does not bring them together, and a least generation
// does.
//
// verifies: REQ-KEYS-354
func TestTwoNodesThatAreFarApartNeedALeastGeneration(t *testing.T) {
	e, a, b := twoNodes(t)
	before := e.plan
	leastOfTeam(e, 5000)
	runPass(t, a)
	wantRotation(t, "with the least generation", a, 5001)
	e.putPlan(before)
	b = b.restarted()
	pass := func() {
		for range 2 {
			runPass(t, a)
			runPass(t, b)
		}
	}
	pass()
	wantSeals(t, "without it", 5001, a)
	wantSeals(t, "without it", 1, b)
	wantAbove(t, "the board that is behind", b, 2, 0)
	pass()
	wantSeals(t, "after its rotation", 5001, a)
	wantSeals(t, "after its rotation", 2, b)
	leastOfTeam(e, 5001)
	pass()
	wantSeals(t, "with the entry again", 5001, a, b)
}

// There is an unknown item at each number that a rotation could take. The seals go on, and no key is made that the nodes would not take. A
// higher least generation is the way out.
//
// verifies: REQ-KEYS-354
func TestARotationWithAnItemAtEveryNumber(t *testing.T) {
	e, a, b := twoNodes(t)
	for g := uint32(2); g <= 1+maxGenerationStep; g++ {
		e.junkGeneration(g)
	}
	_, err := a.rotate("team", 0)
	if reason, _ := refusal.Reason(err); connect.CodeOf(err) != connect.CodeFailedPrecondition || reason != reasonGeneration {
		t.Errorf("the rotation: %v", err)
	}
	wantSeals(t, "with the unknown items", 1, a, b)
	leastOfTeam(e, 1+maxGenerationStep)
	wantRotation(t, "with a least generation", a, 2+maxGenerationStep)
	_ = b.srv.Rewrap(context.Background())
	wantSeals(t, "with a least generation", 2+maxGenerationStep, a, b)
}

// There are unknown items at the next numbers: a rotation passes them over, and every node takes the one above them, also a new process.
//
// verifies: REQ-KEYS-340, REQ-KEYS-354
func TestARotationPassesTakenNumbersOver(t *testing.T) {
	e, a, b := twoNodes(t)
	for g := uint32(2); g < 10; g++ {
		e.junkGeneration(g)
	}
	wantRotation(t, "with the unknown items", a, 10)
	_ = b.srv.Rewrap(context.Background())
	wantSeals(t, "with the unknown items", 10, a, b)
	wantSeals(t, "after a restart", 10, a.restarted(), b.restarted())
}

// The stolen board made the second generation, and this board has a wrap of it from there alone. After the withdrawal a seal takes the first
// one at once, before any pass, and does not try the second.
//
// verifies: REQ-KEYS-347
func TestASealTakesNoGenerationOfAWithdrawnMaker(t *testing.T) {
	m := newThreeNodes(t)
	newGeneration(t, m.a, "team", 1)
	m.settle(t)
	newGeneration(t, m.c, "team", 2)
	m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
	m.a.srv.cache.forgetNewest(owner{purpose: secretPurpose, store: "team"}) // as after its time to live: the seal looks the newest one up
	wantSeals(t, "after the withdrawal", 1, m.a)
	if _, tried := m.a.srv.shutAt.Load(teamKey(2)); tried {
		t.Error("the seal tried the stolen board's generation first")
	}
	if key, err := m.a.use(teamKey(2)); err == nil {
		t.Errorf("the board opened the stolen board's key, of %d octets", len(bytes.Clone(key)))
	}
	wantRotation(t, "after the withdrawal", m.a, 3)
	runPass(t, m.b)
	wantSeals(t, "after the rotation", 3, m.a, m.b)
}
