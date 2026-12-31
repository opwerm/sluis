//go:build sluis_test

package keyd

import (
	"slices"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// leastOfPurpose publishes a plan whose least_generations names the data key of the purpose and tenant at the generation.
func leastOfPurpose(e *testEnv, k sealingKey, generation uint32) {
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.LeastGenerations = []*configv2alpha1.LeastGeneration{{Purpose: k.purpose, Tenant: k.tenant, Generation: generation}}
	e.putPlan(plan)
}

// refusedBelow seals and wants the refusal of a key that is below its least generation.
func (k sealingKey) refusedBelow(t *testing.T, when string, n *node) {
	t.Helper()
	_, err := k.seal(t, n)
	wantRefusalNamed(t, k.String()+", "+when, err, connect.CodeUnavailable, reasonWrap)
}

// The plan names generation 2 of a data key by its purpose, and the store has the first only. Neither the node that holds the
// first nor one that starts seals under it, what was sealed still opens, and nothing is made. With generation 2 the seal goes on.
//
// verifies: REQ-KEYS-380
func TestALeastGenerationOfAPurposeRefusesTheSeal(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			first := k.sealsAt(t, "the first generation", 1, a)
			leastOfPurpose(e, k, 2)
			runPass(t, a)
			refused := func(n *node) {
				t.Helper()
				k.refusedBelow(t, "with the first generation only", n)
				if err := k.open(t, n, first); err != nil {
					t.Errorf("a value of generation 1: %v", err)
				}
				if !slices.Contains(whats(n), whatGenerationGone) {
					t.Errorf("the facts are %v", whats(n))
				}
			}
			refused(a)
			a = a.restarted()
			refused(a)
			e.eachItem(k.ref(2), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			makeGeneration(t, a, k.ref(2))
			runPass(t, a)
			k.sealsAt(t, "with the generation that the plan names", 2, a)
		})
	}
}

// A key that there is none of is not made for an entry of the plan.
//
// verifies: REQ-KEYS-380
func TestALeastGenerationOfAPurposeMakesNoKey(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			leastOfPurpose(e, k, 2)
			runPass(t, a)
			k.refusedBelow(t, "with no key", a)
			for g := range uint32(3) {
				e.eachItem(k.ref(g), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			}
		})
	}
}

// An entry holds the key that it names and no other: not the key of the same purpose of another tenant, and not, for `data`, the
// boundary's key when it names a tenant's or the other way round.
//
// verifies: REQ-KEYS-380
func TestALeastGenerationOfAPurposeHoldsThatKeyAlone(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			var others []sealingKey
			if k.tenant != "" {
				other := k
				other.tenant = "globex"
				others = append(others, other)
			}
			for _, o := range sealingKeys {
				if o != k {
					others = append(others, o)
				}
			}
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			for _, o := range others {
				o.sealsAt(t, "the first generation", 1, a)
			}
			leastOfPurpose(e, k, 2)
			for range 2 {
				runPass(t, a)
			}
			k.refusedBelow(t, "named by the plan", a)
			for _, o := range others {
				// The test seals a tenant's key under a grant, which the held grant key does not seal.
				if k.purpose == "grant" && o.tenant != "" {
					continue
				}
				o.sealsAt(t, "not named by the plan", 1, a)
			}
		})
	}
}
