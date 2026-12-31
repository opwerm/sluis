//go:build sluis_test

package keyd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

type retireReq = keyv2alpha1.RetireKeyGenerationRequest

func (n *node) retire(m *retireReq) (*keyv2alpha1.RetireKeyGenerationResponse, error) {
	res, err := n.admin().RetireKeyGeneration(context.Background(), connect.NewRequest(m))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (n *node) generations(t *testing.T, m *keyv2alpha1.ListKeyGenerationsRequest) *keyv2alpha1.ListKeyGenerationsResponse {
	t.Helper()
	res, err := n.admin().ListKeyGenerations(context.Background(), connect.NewRequest(m))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

// retirement is the request for one generation of the key, with the word of the operator that nothing is left under it.
func (k sealingKey) retirement(generation uint32) *retireReq {
	return &retireReq{Purpose: k.purpose, Tenant: k.tenant, Generation: generation, ValuesMoved: true}
}

// items is the number of items of one generation: the item of the key and its wraps.
func (e *testEnv) items(ref keyRef) (n int) {
	e.eachItem(ref, func(string, string, *storev2alpha1.Item) { n++ })
	return n
}

// retirable are the sealing keys whose generations can be retired, each with its wait.
func retirable(t *testing.T) map[sealingKey]time.Duration {
	t.Helper()
	out := map[sealingKey]time.Duration{}
	for _, k := range sealingKeys {
		switch {
		case k.purpose == "evidence":
		case k.purpose == "cookie":
			out[k] = 25 * time.Hour
		case k.purpose == "chain":
			out[k] = 90*24*time.Hour + time.Hour
		case k.purpose == "data" && k.tenant == "":
			out[k] = 30*24*time.Hour + time.Hour
		default:
			out[k] = 2 * time.Hour
		}
	}
	return out
}

// twoGenerations is two nodes with two generations of the key, and a plan that names the second.
func twoGenerations(t *testing.T, k sealingKey) (e *testEnv, a, b *node, first []byte) {
	t.Helper()
	e = newTestEnv(t, "development")
	a, b = e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	first = k.sealsAt(t, "the first generation", 1, a, b)
	if _, err := k.rotate(a, 0); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runPass(t, a)
		runPass(t, b)
	}
	leastOfPurpose(e, k, 2)
	return e, a, b, first
}

func wantNotRetired(t *testing.T, e *testEnv, n *node, what string, m *retireReq, code connect.Code, reason string) {
	t.Helper()
	ref := keyRef{tenant: m.GetTenant(), purpose: m.GetPurpose(), generation: m.GetGeneration(), store: m.GetStore(), program: m.GetProgramKey()}
	before := e.items(ref)
	_, err := n.retire(m)
	wantRefusalNamed(t, what, err, code, reason)
	if after := e.items(ref); after != before {
		t.Errorf("%s: the generation had %d items and has %d", what, before, after)
	}
}

// A generation is retired when the wait of its purpose is over: nothing of it is left, what was sealed under it opens on no node,
// both seal under the newer one, no pass brings it back, a rotation does not use its number, and the fact is one of the table.
//
// verifies: REQ-KEYS-381
func TestAGenerationIsRetiredAfterItsWait(t *testing.T) {
	for k, wait := range retirable(t) {
		t.Run(k.String(), func(t *testing.T) {
			e, a, b, first := twoGenerations(t, k)
			e.clock.advance(wait - time.Second)
			wantNotRetired(t, e, a, "a second too early", k.retirement(1), connect.CodeFailedPrecondition, reasonWait)
			e.clock.advance(time.Second)
			// A sealed grant ends after a minute, so the wait is past its life: that the key is gone is tried with compromised.
			opens := k.purpose != "grant"
			if opens {
				for _, n := range []*node{a, b} {
					if err := k.open(t, n, first); err != nil {
						t.Fatalf("before the retirement: %v", err)
					}
				}
			}
			had := e.items(k.ref(1))
			got, err := a.retire(k.retirement(1))
			if err != nil {
				t.Fatal(err)
			}
			if got.GetAlready() || !got.GetAudited() || int(got.GetItemsDeleted()) != had || got.GetBeforeRetiring() == "" {
				t.Errorf("the answer is %v, want %d items deleted and an audited fact", got, had)
			}
			if a.srv.cache.get(k.ref(1)) != nil {
				t.Error("the node that retired still holds the key")
			}
			runPass(t, b)
			if b.srv.cache.get(k.ref(1)) != nil {
				t.Error("the other node holds the key after its pass")
			}
			for _, n := range []*node{a, b} {
				if err := k.open(t, n, first); opens && err == nil {
					t.Errorf("%s opens a value of the retired generation", n.srv.cfg.Node)
				}
				runPass(t, n)
			}
			k.sealsAt(t, "after the retirement", 2, a, b)
			if n := e.items(k.ref(1)); n != 0 {
				t.Errorf("%d items of the retired generation are there again", n)
			}
			facts := a.facts(ActionDataKeyRetire)
			if len(facts) != 1 || facts[0].Tenant != k.tenant || facts[0].Fields["purpose"] != k.purpose || facts[0].Fields["generation"] != int64(1) ||
				facts[0].Fields["compromised"] != false || !facts[0].Blocking || facts[0].BestEffort {
				t.Fatalf("the facts of the retirement: %+v", facts)
			}
			if out := wantRecord(t, facts[0]); out.Entity == nil || out.Entity.Name != k.purpose || out.Entity.Version != "1" {
				t.Errorf("the entity of the record: %+v", out.Entity)
			}
			// A repeat finds nothing and makes no fact.
			if got, err := b.retire(k.retirement(1)); err != nil || !got.GetAlready() || got.GetItemsDeleted() != 0 || got.GetAudited() || len(b.facts(ActionDataKeyRetire)) != 0 {
				t.Errorf("a repeat: %v, %v", got, err)
			}
			if got, err := k.rotate(b, 0); err != nil || got.GetGeneration() != 3 {
				t.Errorf("a rotation after the retirement: %v, %v", got, err)
			}
		})
	}
}

// Each condition of a retirement alone refuses it, with its own reason, and deletes nothing.
//
// verifies: REQ-KEYS-381
func TestARetirementIsRefused(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	wantNotRetired(t, e, a, "no key", k.retirement(1), connect.CodeFailedPrecondition, reasonNoKey)
	k.sealsAt(t, "the first generation", 1, a)
	leastOfPurpose(e, k, 2)
	wantNotRetired(t, e, a, "no higher generation", k.retirement(1), connect.CodeFailedPrecondition, reasonNewest)
	e.putPlan(defaultPlanWith(e))
	if _, err := k.rotate(a, 0); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(26 * time.Hour)
	wantNotRetired(t, e, a, "no least generation", k.retirement(1), connect.CodeFailedPrecondition, reasonLeast)
	leastOfPurpose(e, k, 1)
	wantNotRetired(t, e, a, "a least generation that is not above it", k.retirement(1), connect.CodeFailedPrecondition, reasonLeast)
	leastOfPurpose(e, k, 3)
	wantNotRetired(t, e, a, "a least generation that nothing opens at", k.retirement(1), connect.CodeUnavailable, reasonWrap)
	leastOfPurpose(e, k, 2)
	wantNotRetired(t, e, a, "a higher one is not the lowest", k.retirement(2), connect.CodeFailedPrecondition, reasonOrder)
	wantNotRetired(t, e, a, "a generation that was never made", k.retirement(7), connect.CodeFailedPrecondition, reasonGeneration)
	wantNotRetired(t, e, a, "no generation", k.retirement(0), connect.CodeInvalidArgument, reasonSchema)

	set := func(at *timestamppb.Timestamp) {
		e.change(t, k.ref(2), keyItemID(k.ref(2)), func(w *keyv2alpha1.DataKeyWrap) { w.MadeAt = at })
	}
	for what, at := range map[string]*timestamppb.Timestamp{
		"no time of making":          nil,
		"a time in the future":       timestamppb.New(e.clock.now().Add(time.Hour)),
		"a time of a clock not set":  timestamppb.New(time.Unix(0, 0)),
		"a time that is no time":     {Seconds: 1, Nanos: -1},
		"a time before any release":  timestamppb.New(madeAtFloor.Add(-time.Second)),
		"a time of a far later year": {Seconds: 1 << 62},
	} {
		set(at)
		runPass(t, a) // a pass keeps what it finds
		wantNotRetired(t, e, a, what, k.retirement(1), connect.CodeFailedPrecondition, reasonMadeAt)
	}
	// The way out: one more generation, which says when it was made, and its wait.
	set(nil)
	if got, err := k.rotate(a, 0); err != nil || got.GetGeneration() != 3 {
		t.Fatal(got, err)
	}
	wantNotRetired(t, e, a, "the wait from the new generation", k.retirement(1), connect.CodeFailedPrecondition, reasonWait)
	e.clock.advance(25 * time.Hour)
	for _, ev := range a.refusals() {
		if ev.Fields["op"] != "retire-key-generation" {
			t.Errorf("a refusal of another operation: %v", ev.Fields)
		}
	}
	a.audit.fail(true)
	wantNotRetired(t, e, a, "a fact that is not durable", k.retirement(1), connect.CodeUnavailable, reasonAudit)
	a.audit.fail(false)
	if _, err := a.retire(k.retirement(1)); err != nil {
		t.Fatal(err)
	}
}

// defaultPlanWith is the plan of the environment without a least generation.
func defaultPlanWith(e *testEnv) *configv2alpha1.KeyPlan {
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.LeastGenerations = nil
	return plan
}

// The generation that replaces the old one has to open on the node that is asked, also when the node still holds it in its cache.
//
// verifies: REQ-KEYS-381
func TestARetirementNeedsAHigherGenerationThatOpens(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, _, _ := twoGenerations(t, k)
	e.clock.advance(25 * time.Hour)
	k.sealsAt(t, "the second generation is in the cache", 2, a)
	e.eachItem(k.ref(2), func(at, id string, _ *storev2alpha1.Item) {
		if id != keyItemID(k.ref(2)) {
			delete(e.store.items, at)
		}
	})
	wantNotRetired(t, e, a, "no wrap of the higher one", k.retirement(1), connect.CodeUnavailable, reasonWrap)
}

// The keys that are never retired, and compromised where it does not go.
//
// verifies: REQ-KEYS-383, REQ-KEYS-382
func TestSomeKeysAreNeverRetired(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	evidence := sealingKey{purpose: "evidence", tenant: "acme", kind: "usage", actor: "writer", opener: "indexer"}
	evidence.sealsAt(t, "the first generation", 1, a)
	if _, err := evidence.rotate(a, 0); err != nil {
		t.Fatal(err)
	}
	leastOfPurpose(e, evidence, 2)
	e.clock.advance(1000 * 24 * time.Hour)
	wantNotRetired(t, e, a, "evidence", evidence.retirement(1), connect.CodeInvalidArgument, reasonPurpose)
	compromised := evidence.retirement(1)
	compromised.Compromised = true
	wantNotRetired(t, e, a, "evidence as compromised", compromised, connect.CodeInvalidArgument, reasonPurpose)
	for _, purpose := range []string{"mac", "pseudonym"} {
		tenant := ""
		if purpose == "pseudonym" {
			tenant = "acme"
		}
		wantNotRetired(t, e, a, purpose, &retireReq{Purpose: purpose, Tenant: tenant, Generation: 1, ValuesMoved: true}, connect.CodeInvalidArgument, reasonPurpose)
	}
	for _, m := range []*retireReq{
		{Purpose: "data", Tenant: "acme"}, {Purpose: "data"}, {Purpose: "credential", Tenant: "acme"},
		{Store: "team"}, {ProgramKey: "photos.root"},
	} {
		m.Generation, m.Compromised, m.ValuesMoved = 1, true, true
		wantNotRetired(t, e, a, "compromised for "+m.GetPurpose()+m.GetStore()+m.GetProgramKey(), m, connect.CodeInvalidArgument, reasonCompromised)
	}
	list := a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Purpose: "evidence", Tenant: "acme"})
	for _, g := range list.GetGenerations() {
		if g.GetRefused() != reasonPurpose || g.GetRetirableFrom() != nil {
			t.Errorf("evidence in the list: %v", g)
		}
	}
}

// compromised skips the wait and nothing else.
//
// verifies: REQ-KEYS-382
func TestACompromisedGenerationDoesNotWait(t *testing.T) {
	for k := range retirable(t) {
		if k.purpose != "grant" && k.purpose != "cookie" && k.purpose != "chain" {
			continue
		}
		t.Run(k.String(), func(t *testing.T) {
			e, a, b, first := twoGenerations(t, k)
			m := &retireReq{Purpose: k.purpose, Tenant: k.tenant, Generation: 1}
			wantNotRetired(t, e, a, "without the word", m, connect.CodeFailedPrecondition, reasonWait)
			m.Compromised = true
			e.putPlan(defaultPlanWith(e))
			wantNotRetired(t, e, a, "no least generation", m, connect.CodeFailedPrecondition, reasonLeast)
			leastOfPurpose(e, k, 2)
			if _, err := a.retire(m); err != nil {
				t.Fatal(err)
			}
			if facts := a.facts(ActionDataKeyRetire); len(facts) != 1 || facts[0].Fields["compromised"] != true {
				t.Errorf("the facts: %+v", facts)
			}
			// The other node did not take the command: it drops the key at its next pass, and makes nothing of it.
			runPass(t, b)
			if b.srv.cache.get(k.ref(1)) != nil {
				t.Error("the other node holds the key after its pass")
			}
			if err := k.open(t, b, first); err == nil {
				t.Error("the other node opens a value of the retired generation")
			}
			k.sealsAt(t, "after the retirement", 2, a, b)
			if n := e.items(k.ref(1)); n != 0 {
				t.Errorf("%d items are there again", n)
			}
		})
	}
}

// A node that was away keeps the old generation in its memory. It makes nothing of it, also when it seals before its first pass,
// and after the pass it has the new one.
//
// verifies: REQ-KEYS-381
func TestANodeThatWasAwayMakesNothingOfARetiredGeneration(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	k.sealsAt(t, "the first generation", 1, a, b)
	for range 3 {
		runPass(t, a)
		runPass(t, b)
	}
	k.sealsAt(t, "b remembers it", 1, b)
	if _, err := k.rotate(a, 0); err != nil {
		t.Fatal(err)
	}
	runPass(t, a)
	leastOfPurpose(e, k, 2)
	if _, err := a.retire(&retireReq{Purpose: k.purpose, Generation: 1, Compromised: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.seal(t, b); err != nil {
		t.Logf("before its pass the node refuses: %v", err)
	}
	if n := e.items(k.ref(1)); n != 0 {
		t.Fatalf("%d items are there again", n)
	}
	runPass(t, b)
	k.sealsAt(t, "after its pass", 2, b)
	b = b.restarted()
	k.sealsAt(t, "after a start", 2, b)
	if n := e.items(k.ref(1)); n != 0 {
		t.Errorf("%d items are there again", n)
	}
}

// A retirement that stopped after the item of the key: no node opens the generation or adds to it, and the same call finishes it.
//
// verifies: REQ-KEYS-381
func TestARetirementThatStoppedIsFinishedByTheSameCall(t *testing.T) {
	k := sealingKey{purpose: "data", tenant: "acme", kind: "person", actor: "session"}
	e, a, b, first := twoGenerations(t, k)
	e.clock.advance(2 * time.Hour)
	before := e.items(k.ref(1))
	e.store.mu.Lock()
	e.store.writesLeft = 1
	e.store.mu.Unlock()
	_, err := a.retire(k.retirement(1))
	wantRefusalNamed(t, "the store goes down", err, connect.CodeUnavailable, reasonStore)
	e.store.mu.Lock()
	e.store.failWrites = false
	e.store.mu.Unlock()
	left := e.items(k.ref(1))
	if left != before-1 {
		t.Fatalf("%d items of %d are left, want all but the item of the key", left, before)
	}
	e.eachItem(k.ref(1), func(_, id string, _ *storev2alpha1.Item) {
		if id == keyItemID(k.ref(1)) {
			t.Error("the item of the key is still there")
		}
	})
	if err := k.open(t, a, first); err == nil {
		t.Error("a value of the generation opens")
	}
	runPass(t, a)
	runPass(t, b)
	if n := e.items(k.ref(1)); n != left {
		t.Fatalf("after a pass %d items, want %d", n, left)
	}
	k.sealsAt(t, "half way", 2, a, b)
	got, err := b.retire(k.retirement(1))
	if err != nil {
		t.Fatal(err)
	}
	if int(got.GetItemsDeleted()) != left || got.GetAlready() || e.items(k.ref(1)) != 0 {
		t.Errorf("the second call: %v, %d items are left", got, e.items(k.ref(1)))
	}
}

// A retirement and a rotation at the same time, and two retirements on two nodes: the old generation is gone and the new ones stand.
//
// verifies: REQ-KEYS-381
func TestARetirementBesideOtherCalls(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, b, _ := twoGenerations(t, k)
	e.clock.advance(25 * time.Hour)
	var wg sync.WaitGroup
	for _, call := range []func() error{
		func() error { _, err := a.retire(k.retirement(1)); return err },
		func() error { _, err := b.retire(k.retirement(1)); return err },
		func() error { _, err := k.rotate(a, 0); return err },
		func() error { return a.srv.Rewrap(context.Background()) },
	} {
		wg.Go(func() {
			if err := call(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if e.items(k.ref(1)) != 0 || e.items(k.ref(2)) == 0 || e.items(k.ref(3)) == 0 {
		t.Errorf("items of the generations 1 to 3: %d, %d, %d", e.items(k.ref(1)), e.items(k.ref(2)), e.items(k.ref(3)))
	}
}

// A retirement takes the generation of one key: of one tenant and not of another, nor of the boundary's key of the same purpose.
//
// verifies: REQ-KEYS-381
func TestARetirementTakesOneKey(t *testing.T) {
	k := sealingKey{purpose: "data", tenant: "acme", kind: "person", actor: "session"}
	others := []sealingKey{{purpose: "data", tenant: "globex", kind: "person", actor: "session"}, {purpose: "data", kind: "enrolment-token", actor: "exchange"}}
	e, a, _, _ := twoGenerations(t, k)
	sealed := map[sealingKey][]byte{}
	for _, o := range others {
		sealed[o] = o.sealsAt(t, "another key", 1, a)
	}
	e.clock.advance(2 * time.Hour)
	if _, err := a.retire(k.retirement(1)); err != nil {
		t.Fatal(err)
	}
	for o, v := range sealed {
		if e.items(o.ref(1)) == 0 {
			t.Errorf("%s was deleted", o)
		}
		if err := o.open(t, a, v); err != nil {
			t.Errorf("%s: %v", o, err)
		}
	}
}

// The key of a KV store and of a program: only with the word that the values were moved, and the answer says what that means.
//
// verifies: REQ-KEYS-381
func TestTheKeyOfAStoreAndOfAProgramIsRetired(t *testing.T) {
	for name, c := range map[string]struct {
		ref   keyRef
		least *configv2alpha1.LeastGeneration
		says  string
	}{
		"store":   {keyRef{purpose: secretPurpose, store: "team"}, &configv2alpha1.LeastGeneration{Store: "team", Generation: 2}, "sluis kv rewrap team"},
		"program": {keyRef{purpose: programPurpose, program: "photos.root"}, &configv2alpha1.LeastGeneration{ProgramKey: "photos.root", Generation: 2}, "program that owns the key photos.root"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			ref := c.ref
			ref.generation = 1
			makeGeneration(t, a, ref)
			m := &retireReq{Store: c.ref.store, ProgramKey: c.ref.program, Generation: 1}
			if _, err := a.rotateKey(&keyv2alpha1.RotateStoreKeyRequest{Store: m.Store, ProgramKey: m.ProgramKey}); err != nil {
				t.Fatal(err)
			}
			plan := defaultPlanWith(e)
			plan.Recipients, plan.NodeKeys = e.plan.GetRecipients(), e.plan.GetNodeKeys()
			plan.LeastGenerations = []*configv2alpha1.LeastGeneration{c.least}
			e.putPlan(plan)
			e.clock.advance(2 * time.Hour)
			wantNotRetired(t, e, a, "without the word", m, connect.CodeFailedPrecondition, reasonValues)
			list := a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Store: m.Store, ProgramKey: m.ProgramKey})
			if !list.GetNeedsValuesMoved() || list.GetMayBeCompromised() || !strings.Contains(list.GetBeforeRetiring(), c.says) || !strings.Contains(list.GetBeforeRetiring(), "cannot see") {
				t.Errorf("the list says %v", list)
			}
			m.ValuesMoved = true
			got, err := a.retire(m)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(got.GetBeforeRetiring(), c.says) || e.items(ref) != 0 {
				t.Errorf("the answer is %v", got)
			}
			facts := a.facts(ActionDataKeyRetire)
			if len(facts) != 1 || facts[0].Fields["values_moved"] != true {
				t.Fatalf("the facts: %+v", facts)
			}
			wantRecord(t, facts[0])
		})
	}
}

// The list says which generations there are, which one seals, and what stands in the way of each.
//
// verifies: REQ-KEYS-381
func TestTheListOfGenerations(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, _, _ := twoGenerations(t, k)
	madeAt := e.clock.now()
	req := &keyv2alpha1.ListKeyGenerationsRequest{Purpose: "cookie"}
	got := a.generations(t, req)
	rows := got.GetGenerations()
	if len(rows) != 2 || got.GetNewest() != 2 || got.GetLeastGeneration() != 2 || got.GetNeedsValuesMoved() || !got.GetMayBeCompromised() {
		t.Fatalf("the list: %v", got)
	}
	var refused []string
	for i, g := range rows {
		if g.GetGeneration() != uint32(i+1) || !g.GetItem() || !g.GetWrappedHere() || g.GetMadeAt() == nil {
			t.Errorf("row %d: %v", i, g)
		}
		refused = append(refused, g.GetRefused())
	}
	if want := []string{reasonWait, reasonOrder}; !slices.Equal(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
	if from := rows[0].GetRetirableFrom().AsTime(); !from.Equal(madeAt.Add(25 * time.Hour)) {
		t.Errorf("retirable from %v, made at %v", from, madeAt)
	}
	e.clock.advance(25 * time.Hour)
	if g := a.generations(t, req).GetGenerations()[0]; g.GetRefused() != "" {
		t.Errorf("after the wait: %v", g)
	}
	if len(a.facts(ActionDataKeyRetire)) != 0 {
		t.Error("a list made a fact of a retirement")
	}
}

// behindTwo is two nodes and a key of which node-2 cannot open the second generation: it has no wrap of it, and its plan does not name it,
// so it keeps sealing under the first. It returns what node-2 sealed there, after the second generation was made.
func behindTwo(t *testing.T, k sealingKey, break2 func(*testing.T, *testEnv, keyRef, *node)) (e *testEnv, a, b *node, sealed []byte) {
	t.Helper()
	e = newTestEnv(t, "development")
	a, b = e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	k.sealsAt(t, "the first generation", 1, a, b)
	for range 3 {
		runPass(t, a)
		runPass(t, b)
	}
	if _, err := k.rotate(a, 0); err != nil {
		t.Fatal(err)
	}
	break2(t, e, k.ref(2), b)
	// A pass of node-2 changes nothing: it has nothing to open the generation with. A wrap that does not open is an error of the pass.
	if err := b.srv.Rewrap(context.Background()); err != nil {
		t.Log(err)
	}
	sealed = k.sealsAt(t, "node-2 is behind", 1, b)
	leastOfPurpose(e, k, 2)
	e.clock.advance(91 * 24 * time.Hour)
	return e, a, b, sealed
}

// noWrapFor takes away the wraps of the generation for one node.
func noWrapFor(_ *testing.T, e *testEnv, ref keyRef, n *node) {
	e.eachItem(ref, func(at, id string, _ *storev2alpha1.Item) {
		if _, w, ok := parseWrapID(id); ok && w.recipient == n.srv.pairLabel {
			delete(e.store.items, at)
		}
	})
}

// closedWrapFor changes the wraps of the generation for one node, so that none opens there.
func closedWrapFor(t *testing.T, e *testEnv, ref keyRef, n *node) {
	var ids []string
	e.eachItem(ref, func(_, id string, _ *storev2alpha1.Item) {
		if _, w, ok := parseWrapID(id); ok && w.recipient == n.srv.pairLabel {
			ids = append(ids, id)
		}
	})
	for _, id := range ids {
		e.change(t, ref, id, func(w *keyv2alpha1.DataKeyWrap) { w.WrappedKey[0] ^= 1 })
	}
}

// unlistNode takes a node out of the KeyPlan.
func (e *testEnv) unlistNode(n *node) {
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	i := slices.Index(plan.Recipients, n.srv.pairLabel)
	plan.Recipients = slices.Delete(plan.Recipients, i, i+1)
	plan.NodeKeys = slices.DeleteFunc(plan.NodeKeys, func(public []byte) bool {
		p, err := wrap.ParsePairPublic(public)
		return err == nil && p.Label() == n.srv.pairLabel
	})
	e.putPlan(plan)
}

// behindNodes are the names that the detail of a refusal "nodes" gives.
func behindNodes(t *testing.T, err error) []string {
	t.Helper()
	var ce *connect.Error
	if errors.As(err, &ce) {
		for _, d := range ce.Details() {
			if v, err := d.Value(); err == nil {
				if m, ok := v.(*keyv2alpha1.NodesBehind); ok {
					return m.GetNodes()
				}
			}
		}
	}
	return nil
}

// A node that has no wrap of a higher generation by itself holds the retirement back: it may still seal under the old one, and what it
// seals would open nowhere. The refusal and the list name it. It goes when the node has caught up, or has left the KeyPlan.
//
// verifies: REQ-KEYS-381
func TestARetirementWaitsForEveryNode(t *testing.T) {
	for _, k := range []sealingKey{
		{purpose: "data", tenant: "acme", kind: "person", actor: "session"},
		{purpose: "chain", tenant: "acme", kind: "session-chain", actor: "session"},
	} {
		if _, known := retirable(t)[k]; !known {
			t.Fatalf("%s is no sealing key of the tests", k)
		}
		for what, break2 := range map[string]func(*testing.T, *testEnv, keyRef, *node){
			"no wrap":                   noWrapFor,
			"a wrap that does not open": closedWrapFor,
		} {
			t.Run(k.String()+"/"+what, func(t *testing.T) {
				_, a, b, sealed := behindTwo(t, k, break2)
				m := k.retirement(1)
				_, err := a.retire(m)
				wantRefusalNamed(t, "node-2 is behind", err, connect.CodeFailedPrecondition, reasonNodes)
				if got := behindNodes(t, err); !slices.Equal(got, []string{b.srv.pairLabel}) {
					t.Errorf("the refusal names %v, want %s", got, b.srv.pairLabel)
				}
				row := a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Purpose: k.purpose, Tenant: k.tenant}).GetGenerations()[0]
				if row.GetRefused() != reasonNodes || !slices.Equal(row.GetNodesBehind(), []string{b.srv.pairLabel}) {
					t.Errorf("the list says %v", row)
				}
				if err := k.open(t, b, sealed); err != nil {
					t.Fatalf("what node-2 sealed does not open any more: %v", err)
				}
			})
		}
		t.Run(k.String()+"/its own wrap is not one", func(t *testing.T) {
			e, a, b, _ := behindTwo(t, k, noWrapFor)
			for range 3 {
				runPass(t, a)
				runPass(t, b)
			}
			closedWrapFor(t, e, k.ref(2), b)
			_, err := a.retire(k.retirement(1))
			wantRefusalNamed(t, "an own wrap with another content", err, connect.CodeFailedPrecondition, reasonNodes)
		})
		t.Run(k.String()+"/it catches up late", func(t *testing.T) {
			e, a, b, sealed := behindTwo(t, k, noWrapFor)
			_, err := a.retire(k.retirement(1))
			wantRefusalNamed(t, "behind", err, connect.CodeFailedPrecondition, reasonNodes)
			// The next pass of node-1 gives node-2 its wrap, and that of node-2 makes its own. Until then node-2 sealed under the old
			// generation, so the wait starts here and not when the new generation was made, 91 days ago.
			for range 3 {
				runPass(t, a)
				runPass(t, b)
			}
			took := e.clock.now()
			wait := retirable(t)[k]
			row := a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Purpose: k.purpose, Tenant: k.tenant}).GetGenerations()[0]
			if row.GetRefused() != reasonWait || !row.GetRetirableFrom().AsTime().Equal(took.Add(wait)) {
				t.Errorf("the list says %v, want retirable from %v", row, took.Add(wait))
			}
			wantNotRetired(t, e, a, "it has only just caught up", k.retirement(1), connect.CodeFailedPrecondition, reasonWait)
			e.clock.advance(wait - time.Minute)
			wantNotRetired(t, e, a, "a minute early", k.retirement(1), connect.CodeFailedPrecondition, reasonWait)
			e.clock.advance(time.Minute)
			if _, err := a.retire(k.retirement(1)); err != nil {
				t.Fatal(err)
			}
			if k.open(t, a, sealed) == nil {
				t.Error("a value of the retired generation opens")
			}
			k.sealsAt(t, "after it", 2, a, b)
		})
		t.Run(k.String()+"/it leaves the plan", func(t *testing.T) {
			e, a, b, _ := behindTwo(t, k, noWrapFor)
			_, err := a.retire(k.retirement(1))
			wantRefusalNamed(t, "behind", err, connect.CodeFailedPrecondition, reasonNodes)
			e.unlistNode(b)
			if _, err := a.retire(k.retirement(1)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// With compromised an emergency does not wait for a node that is behind, for a synchronised clock or for the wait, and the answer and
// the fact name the node.
//
// verifies: REQ-KEYS-382
func TestACompromisedRetirementNamesTheNodesBehind(t *testing.T) {
	k := sealingKey{purpose: "chain", tenant: "acme", kind: "session-chain", actor: "session"}
	_, a, b, _ := behindTwo(t, k, noWrapFor)
	a.unsynced.Store(true)
	m := k.retirement(1)
	m.Compromised = true
	got, err := a.retire(m)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.GetNodesBehind(), []string{b.srv.pairLabel}) || !got.GetAudited() {
		t.Errorf("the answer is %v", got)
	}
	facts := a.facts(ActionDataKeyRetire)
	if len(facts) != 1 || facts[0].Fields["nodes_behind"] != b.srv.pairLabel || !facts[0].BestEffort || !facts[0].Blocking {
		t.Fatalf("the facts: %+v", facts)
	}
	wantRecord(t, facts[0])
}

// A full spool holds an ordinary retirement back and not a compromised one, whose answer says that the fact is not durable.
//
// verifies: REQ-KEYS-382
func TestAFullSpoolDoesNotHoldACompromisedRetirement(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, _, _ := twoGenerations(t, k)
	e.clock.advance(25 * time.Hour)
	a.audit.fail(true)
	wantNotRetired(t, e, a, "an ordinary one", k.retirement(1), connect.CodeUnavailable, reasonAudit)
	m := k.retirement(1)
	m.Compromised = true
	got, err := a.retire(m)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetAudited() || e.items(k.ref(1)) != 0 {
		t.Errorf("the answer is %v, %d items are left", got, e.items(k.ref(1)))
	}
}

// The boards have no clock that runs without power. A node whose clock is not synchronised writes no time of making, the rotation says so,
// and it retires nothing: with a clock that runs ahead a wait would be over at once.
//
// verifies: REQ-KEYS-381
func TestARetirementNeedsASynchronisedClock(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	k.sealsAt(t, "the first generation", 1, a)
	a.unsynced.Store(true)
	// The clock is behind.
	e.clock.advance(-48 * time.Hour)
	got, err := k.rotate(a, 0)
	if err != nil || !got.GetUndated() {
		t.Fatalf("a rotation with an unsynchronised clock: %v, %v", got, err)
	}
	if again, err := k.rotate(a, 2); err != nil || !again.GetUndated() {
		t.Errorf("the same number again: %v, %v", again, err)
	}
	leastOfPurpose(e, k, 2)
	// The clock runs ahead.
	e.clock.advance(1000 * time.Hour)
	wantNotRetired(t, e, a, "the clock is not synchronised", k.retirement(1), connect.CodeFailedPrecondition, reasonClock)
	row := a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Purpose: "cookie"}).GetGenerations()[0]
	if row.GetRefused() != reasonClock || row.GetRetirableFrom() != nil {
		t.Errorf("the list says %v", row)
	}
	a.unsynced.Store(false)
	wantNotRetired(t, e, a, "no time of making", k.retirement(1), connect.CodeFailedPrecondition, reasonMadeAt)
	got, err = k.rotate(a, 0)
	if err != nil || got.GetUndated() || got.GetGeneration() != 3 {
		t.Fatalf("a rotation with a synchronised clock: %v, %v", got, err)
	}
	// The node's own wrap of the second generation was made with the clock not synchronised: the next pass writes its time.
	wantNotRetired(t, e, a, "its own wrap has no time", k.retirement(1), connect.CodeFailedPrecondition, reasonMadeAt)
	runPass(t, a)
	wantNotRetired(t, e, a, "the wait from the dated generation", k.retirement(1), connect.CodeFailedPrecondition, reasonWait)
	e.clock.advance(25 * time.Hour)
	if _, err := a.retire(k.retirement(1)); err != nil {
		t.Fatal(err)
	}
}

// The wait counts from the lowest higher generation that says when it was made: a later rotation does not start it anew.
//
// verifies: REQ-KEYS-381
func TestTheWaitCountsFromTheLowestHigherGeneration(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, b, _ := twoGenerations(t, k)
	e.clock.advance(25 * time.Hour)
	if _, err := k.rotate(a, 0); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runPass(t, a)
		runPass(t, b)
	}
	if _, err := a.retire(k.retirement(1)); err != nil {
		t.Fatalf("the wait from the second generation is over: %v", err)
	}
}

// A node whose own pair the KeyPlan does not list retires nothing.
//
// verifies: REQ-KEYS-381
func TestANodeThatIsNotARecipientRetiresNothing(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, b, _ := twoGenerations(t, k)
	e.clock.advance(25 * time.Hour)
	e.unlistNode(b)
	wantNotRetired(t, e, b, "it is not listed", k.retirement(1), connect.CodeFailedPrecondition, reasonRecipient)
	if _, err := a.retire(k.retirement(1)); err != nil {
		t.Fatal(err)
	}
}

// ownItemID is the item id of the wrap that a node made for itself.
func ownItemID(ref keyRef, n *node) string {
	return keyItemID(ref) + "/" + n.srv.pairLabel + "/" + n.srv.pairLabel
}

// ownWrapItem reads the item of a node's own wrap: its version and the time in it.
func (e *testEnv) ownWrapItem(t *testing.T, ref keyRef, n *node) (version uint64, dated bool) {
	t.Helper()
	found := false
	e.eachItem(ref, func(_, id string, it *storev2alpha1.Item) {
		if id != ownItemID(ref, n) {
			return
		}
		w := &keyv2alpha1.DataKeyWrap{}
		if err := proto.Unmarshal(it.Value, w); err != nil {
			t.Fatal(err)
		}
		version, dated, found = it.Version, w.GetMadeAt() != nil, true
	})
	if !found {
		t.Fatalf("no own wrap of %s", n.srv.pairLabel)
	}
	return version, dated
}

// undatedWrapOfSecond is two nodes past a rotation whose second one has no time in its own wrap of the new generation, a day and more on.
func undatedWrapOfSecond(t *testing.T, k sealingKey) (e *testEnv, a, b *node) {
	t.Helper()
	e, a, b, _ = twoGenerations(t, k)
	e.change(t, k.ref(2), ownItemID(k.ref(2), b), func(w *keyv2alpha1.DataKeyWrap) { w.MadeAt = nil })
	e.clock.advance(25 * time.Hour)
	return e, a, b
}

func TestAnOwnWrapWithoutATimeIsDatedAtALaterPass(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, b := undatedWrapOfSecond(t, k)
	ref := k.ref(2)
	m := k.retirement(1)
	_, err := a.retire(m)
	wantRefusalNamed(t, "a wrap without a time", err, connect.CodeFailedPrecondition, reasonMadeAt)
	if got := behindNodes(t, err); !slices.Equal(got, []string{b.srv.pairLabel}) {
		t.Errorf("the refusal names %v, want %s", got, b.srv.pairLabel)
	}
	row := a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Purpose: k.purpose}).GetGenerations()[0]
	if row.GetRefused() != reasonMadeAt || row.GetRetirableFrom() != nil || !slices.Equal(row.GetNodesBehind(), []string{b.srv.pairLabel}) {
		t.Errorf("the list says %v", row)
	}
	// Without a synchronised clock the node writes nothing.
	b.unsynced.Store(true)
	before, _ := e.ownWrapItem(t, ref, b)
	runPass(t, b)
	if after, dated := e.ownWrapItem(t, ref, b); dated || after != before {
		t.Fatalf("an unsynchronised node wrote its wrap: version %d, then %d, dated %v", before, after, dated)
	}
	b.unsynced.Store(false)
	runPass(t, b)
	filled, dated := e.ownWrapItem(t, ref, b)
	if !dated {
		t.Fatal("the pass did not write the time")
	}
	at := e.clock.now()
	// It is written once.
	for range 3 {
		e.clock.advance(time.Minute)
		runPass(t, b)
		runPass(t, a)
	}
	if again, _ := e.ownWrapItem(t, ref, b); again != filled {
		t.Errorf("a later pass wrote the wrap again: version %d, then %d", filled, again)
	}
	row = a.generations(t, &keyv2alpha1.ListKeyGenerationsRequest{Purpose: k.purpose}).GetGenerations()[0]
	if row.GetRefused() != reasonWait || !row.GetRetirableFrom().AsTime().Equal(at.Add(retirable(t)[k])) {
		t.Errorf("the list says %v, want retirable from %v", row, at.Add(retirable(t)[k]))
	}
	wantNotRetired(t, e, a, "the wait from the filled time", m, connect.CodeFailedPrecondition, reasonWait)
	e.clock.advance(retirable(t)[k])
	if _, err := a.retire(m); err != nil {
		t.Fatal(err)
	}
}

func TestACompromisedRetirementDoesNotAskForTheTimeOfAWrap(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	_, a, _ := undatedWrapOfSecond(t, k)
	m := k.retirement(1)
	m.Compromised = true
	if _, err := a.retire(m); err != nil {
		t.Fatal(err)
	}
}

// A time in the future is not written over: the retirement is refused until it has passed, and the wait counts from it.
//
// verifies: REQ-KEYS-381
func TestAnOwnWrapWithATimeInTheFutureIsLeftAlone(t *testing.T) {
	k := sealingKey{purpose: "cookie", kind: "cookie", actor: "session"}
	e, a, b, _ := twoGenerations(t, k)
	ref := k.ref(2)
	e.clock.advance(25 * time.Hour)
	ahead := e.clock.now().Add(48 * time.Hour)
	e.change(t, ref, ownItemID(ref, b), func(w *keyv2alpha1.DataKeyWrap) { w.MadeAt = timestamppb.New(ahead) })
	before, _ := e.ownWrapItem(t, ref, b)
	for range 3 {
		runPass(t, b)
	}
	if after, _ := e.ownWrapItem(t, ref, b); after != before {
		t.Errorf("a pass wrote over a time in the future: version %d, then %d", before, after)
	}
	m := k.retirement(1)
	wantNotRetired(t, e, a, "a time in the future", m, connect.CodeFailedPrecondition, reasonMadeAt)
	e.clock.advance(48 * time.Hour)
	wantNotRetired(t, e, a, "the time has passed, the wait has not", m, connect.CodeFailedPrecondition, reasonWait)
	e.clock.advance(retirable(t)[k])
	if _, err := a.retire(m); err != nil {
		t.Fatal(err)
	}
}
