//go:build sluis_test

package keyd

import (
	"context"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect"

	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// rotate asks the node for a new generation of the key of a store, on its admin socket.
func (n *node) rotate(store string, generation uint32) (*keyv2alpha1.RotateStoreKeyResponse, error) {
	res, err := n.admin().RotateStoreKey(context.Background(), connect.NewRequest(&keyv2alpha1.RotateStoreKeyRequest{Store: store, Generation: generation}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// storeWraps counts the wraps of each generation of the key of a store.
func (e *testEnv) storeWraps(store string) map[uint32]int {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	out := map[uint32]int{}
	for _, it := range e.store.items {
		if it.GetAddress().GetKind() != "data-key-wrap" {
			continue
		}
		if ref, _, ok := parseWrapID(it.GetAddress().GetId()); ok && ref.store == store {
			out[ref.generation]++
		}
	}
	return out
}

// verifies: REQ-KV-034
// Root on one node starts a new generation of the key of one store. That node seals under it at once. The other node still seals
// under the old one until its next pass, and opens what either of them sealed all the time. The old generation keeps its wraps.
func TestAStoreKeyGetsItsNextGenerationFromTheAdminSocket(t *testing.T) {
	e := newTestEnv(t, "development")
	a, _ := e.spiedNode("node-1")
	b, _ := e.spiedNode("node-2")
	both := []*node{a, b}
	stores := []string{"team", "other"}
	seal := func(n *node, id string) []byte {
		t.Helper()
		grant := n.storeGrant("kv", stores, sealOpen, time.Minute)
		env, err := seal1(n.client("kv"), "secret", "kv-version", "", id, []byte(id), grant)
		if err != nil {
			t.Fatalf("Seal %s: %v", id, err)
		}
		return env
	}
	opens := func(when, id string, env []byte) {
		t.Helper()
		for i, n := range both {
			grant := n.storeGrant("kv", stores, sealOpen, time.Minute)
			if pt, err := open1(n.client("kv"), "secret", "kv-version", "", id, env, grant); err != nil || string(pt) != id {
				t.Errorf("%s: node %d does not open %s of generation %d: %v", when, i+1, id, generationIn(t, env), err)
			}
		}
	}
	old := seal(a, kvOne)
	remembered := seal(b, "team.abc234.9") // the other node knows the newest generation from now on
	other := seal(b, "other.abc234.1")
	opens("before", kvOne, old)
	opens("before", "team.abc234.9", remembered)

	got, err := a.rotate("team", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetGeneration() != 2 || got.GetAlready() || !got.GetAudited() {
		t.Fatalf("the first rotation answers %v, want generation 2, made and audited", got)
	}
	if w := e.storeWraps("team"); w[1] != 2 || w[2] != 2 {
		t.Fatalf("the wraps of the store by generation: %v, want two of each", w)
	}
	fresh, stale := seal(a, "team.abc234.2"), seal(b, "team.abc234.3")
	if g := generationIn(t, fresh); g != 2 {
		t.Errorf("the node that made the key seals under generation %d, want 2", g)
	}
	if g := generationIn(t, stale); g != 1 {
		t.Errorf("the other node seals under generation %d before its pass, want the one it remembers, 1", g)
	}
	opens("during", kvOne, old)
	opens("during", "team.abc234.2", fresh)
	opens("during", "team.abc234.3", stale)
	if err := b.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := seal(b, "team.abc234.4")
	if g := generationIn(t, after); g != 2 {
		t.Errorf("the other node seals under generation %d after its pass, want 2", g)
	}
	opens("after", kvOne, old)
	opens("after", "team.abc234.4", after)
	opens("after", "other.abc234.1", other)
	if w := e.storeWraps("other"); len(w) != 1 || w[1] != 2 {
		t.Errorf("the wraps of the other store: %v, want generation 1 alone", w)
	}

	// A repeat with the number changes nothing, on either node; without one it asks for one more.
	for _, n := range both {
		if got, err := n.rotate("team", 2); err != nil || !got.GetAlready() || got.GetGeneration() != 2 {
			t.Errorf("a repeat for generation 2: %v, %v; want that it is there already", got, err)
		}
	}
	if got, err := b.rotate("team", 3); err != nil || got.GetAlready() || got.GetGeneration() != 3 {
		t.Errorf("generation 3 from the other node: %v, %v", got, err)
	}
	if w := e.storeWraps("team"); len(w) != 3 {
		t.Errorf("the generations of the store: %v, want 1, 2 and 3", w)
	}

	facts := a.facts(ActionStoreKeyRotate)
	if len(facts) != 2 || facts[0].Fields["kv_store"] != "team" || facts[0].Fields["generation"] != int64(2) || facts[0].Fields["already"] != false || facts[1].Fields["already"] != true {
		t.Fatalf("the facts of the rotation: %v", facts)
	}
	for _, ev := range facts {
		if out, err := ToAudit(ev); err != nil || out.Caller != "admin" || !ev.Blocking {
			t.Errorf("the fact of a rotation cannot be sent as it must: %+v, %v", out, err)
		}
	}
	if made := a.facts(ActionDataKeyMake); len(made) == 0 || made[len(made)-1].Fields["generation"] != int64(2) {
		t.Errorf("the new key has no fact of its own: %v", made)
	}
}

// Two nodes that are asked at the same time make one generation, or two that follow each other, and never two keys for one.
func TestTwoRotationsAtOnceMakeNoTwoKeysOfOneGeneration(t *testing.T) {
	e := newTestEnv(t, "development")
	a, _ := e.spiedNode("node-1")
	b, _ := e.spiedNode("node-2")
	grant := a.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	if _, err := seal1(a.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), grant); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		res *keyv2alpha1.RotateStoreKeyResponse
		err error
	}
	answers := make(chan answer, 6)
	for i := range 6 {
		n := []*node{a, b}[i%2]
		go func() {
			res, err := n.rotate("team", 2)
			answers <- answer{res, err}
		}()
	}
	made := 0
	for range 6 {
		got := <-answers
		if got.err != nil || got.res.GetGeneration() != 2 {
			t.Fatalf("a rotation to generation 2: %v, %v", got.res, got.err)
		}
		if !got.res.GetAlready() {
			made++
		}
	}
	if w := e.storeWraps("team"); made != 1 || w[2] != 2 || len(w) != 2 {
		t.Errorf("%d calls made generation 2 and the wraps are %v, want one call and two wraps", made, w)
	}
	// Both nodes hold the same key: what one seals the other opens.
	grant = a.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	env, err := seal1(a.client("kv"), "secret", "kv-version", "", kvOne, []byte("new"), grant)
	if err != nil || generationIn(t, env) != 2 {
		t.Fatalf("a seal after the rotation: %v", err)
	}
	grant = b.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	if pt, err := open1(b.client("kv"), "secret", "kv-version", "", kvOne, env, grant); err != nil || string(pt) != "new" {
		t.Errorf("the other node opens %q, %v", pt, err)
	}
}

// No key is made for a name that has none, for a generation that is not the next, or by a node that could not open it.
func TestARotationThatWouldHarmIsRefused(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	env, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), grant)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, store string
		generation  uint32
		code        connect.Code
		reason      string
		path        string
	}{
		{"no name", "", 0, connect.CodeInvalidArgument, reasonSchema, "store"},
		{"a name that is not in form", "a.b", 0, connect.CodeInvalidArgument, reasonSchema, "store"},
		{"the name that stands for no scope", "-", 0, connect.CodeInvalidArgument, reasonSchema, "store"},
		{"a store with no key", "nowhere", 0, connect.CodeFailedPrecondition, reasonNoKey, "store"},
		{"a generation past the next", "team", 3, connect.CodeFailedPrecondition, reasonGeneration, "generation"},
	} {
		_, err := n.rotate(c.store, c.generation)
		wantRefusalNamed(t, c.what, err, c.code, c.reason)
		if last := n.facts(ActionRefuse); len(last) == 0 || last[len(last)-1].Fields["path"] != c.path || last[len(last)-1].Fields["caller"] != "admin" {
			t.Errorf("%s: the fact of the refusal is %v, want the path %q and the caller admin", c.what, last, c.path)
		}
	}
	// A plan that does not list this node: it could not open the new key.
	listed := e.plan
	e.putPairs([]*wrap.PairPrivate{recoveryPair(t)})
	_, err = n.rotate("team", 0)
	wantRefusalNamed(t, "a node that is not listed", err, connect.CodeFailedPrecondition, reasonRecipient)
	e.putPlan(listed)
	if w := e.storeWraps("team"); len(w) != 1 {
		t.Errorf("a refused rotation left the generations %v, want 1 alone", w)
	}
	if len(n.facts(ActionStoreKeyRotate)) != 0 {
		t.Error("a refused rotation has the fact of one that happened")
	}
	if pt, err := open1(n.client("kv"), "secret", "kv-version", "", kvOne, env, grant); err != nil || string(pt) != "v" {
		t.Errorf("after the refusals the value opens as %q, %v", pt, err)
	}
}

// A store@ that takes no write leaves the store with the key it had, and the next call makes the new one. An audit transport that
// takes no fact does not undo a key: the answer says that the fact is not durable.
func TestARotationSaysWhenTheStoreOrTheAuditFails(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	if _, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), grant); err != nil {
		t.Fatal(err)
	}
	writes := func(fail bool) {
		e.store.mu.Lock()
		defer e.store.mu.Unlock()
		e.store.failWrites = fail
	}
	writes(true)
	if _, err := n.rotate("team", 0); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("a rotation while store@ takes no write: %v, want unavailable", err)
	}
	if env, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), grant); err != nil || generationIn(t, env) != 1 {
		t.Errorf("a seal after the failed rotation: %v, want generation 1", err)
	}
	writes(false)
	n.audit.mu.Lock()
	n.audit.failing = true
	n.audit.mu.Unlock()
	got, err := n.rotate("team", 0)
	if err != nil || got.GetAudited() || got.GetGeneration() != 2 {
		t.Fatalf("a rotation while the audit transport is down: %v, %v; want generation 2 and no durable fact", got, err)
	}
	if w := e.storeWraps("team"); len(w) != 2 {
		t.Errorf("the generations of the store: %v, want 1 and 2", w)
	}
}

// The rotation is behind the guard of the admin socket. The guard is chosen when the socket is served, so the rule here names
// the user of this test as one who is not root.
func TestARotationByAnotherUserIsRefused(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{})
	n.srv.adminAllow = func(uid uint32) bool { return int(uid) != os.Getuid() }
	n.start()
	grant := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	if _, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), grant); err != nil {
		t.Fatal(err)
	}
	if _, err := n.rotate("team", 0); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a rotation by another user: %v, want permission_denied", err)
	}
	if w := e.storeWraps("team"); len(w) != 1 {
		t.Errorf("a rotation by another user left the generations %v, want 1 alone", w)
	}
}
