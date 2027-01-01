//go:build sluis_test

package keyd

import (
	"math"
	"testing"
)

// There is a whole generation at the highest number, made by a node that is withdrawn later. No node seals under it and a rotation makes
// the next one of the others, so there is still room for rotations. That is so also after a node opened a value under it, after the
// withdrawal and after a restart.
//
// verifies: REQ-KEYS-354
func TestTheHighestGenerationIsPassedOver(t *testing.T) {
	m := newThreeNodes(t)
	newGeneration(t, m.a, "team", 1)
	m.settle(t)
	newGeneration(t, m.c, "team", math.MaxUint32)
	m.settle(t)
	opens(t, "before the withdrawal", m.a, math.MaxUint32)
	wantSeals(t, "before the withdrawal", 1, m.a, m.b)
	runPass(t, m.a)
	wantSeals(t, "after the next pass", 1, m.a)
	wantRotation(t, "before the withdrawal", m.a, 2)

	m.revoke(t, m.a)
	runPass(t, m.b)
	m.a, m.b = m.a.restarted(), m.b.restarted()
	wantSeals(t, "after a restart", 2, m.a, m.b)
	wantRotation(t, "after a restart", m.b, 3)
	runPass(t, m.a)
	wantSeals(t, "in the end", 3, m.a, m.b)
}
