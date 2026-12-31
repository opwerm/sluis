//go:build sluis_test

package keyd

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"

	audit "sluis.id/kits/go/audit"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// rotateKey asks the node for a new generation on its admin socket.
func (n *node) rotateKey(m *keyv2alpha1.RotateStoreKeyRequest) (*keyv2alpha1.RotateStoreKeyResponse, error) {
	res, err := n.admin().RotateStoreKey(context.Background(), connect.NewRequest(m))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (k sealingKey) rotate(n *node, generation uint32) (*keyv2alpha1.RotateStoreKeyResponse, error) {
	return n.rotateKey(&keyv2alpha1.RotateStoreKeyRequest{Purpose: k.purpose, Tenant: k.tenant, Generation: generation})
}

// othersThan are the data keys that a rotation of k leaves alone: every other purpose, and for a tenant's key the same purpose of
// another tenant.
func othersThan(k sealingKey) []sealingKey {
	out := slices.DeleteFunc(slices.Clone(sealingKeys), func(o sealingKey) bool { return o == k })
	if k.tenant != "" {
		other := k
		other.tenant = "globex"
		out = append(out, other)
	}
	return out
}

// wantNoKeyItems says that the store has no item of the first generations of the data key.
func (e *testEnv) wantNoKeyItems(t *testing.T, k sealingKey) {
	t.Helper()
	for g := range uint32(5) {
		e.eachItem(k.ref(g), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
	}
}

// wantRecord says that the fact is one that the action table takes, and returns it.
func wantRecord(t *testing.T, ev Event) audit.Event {
	t.Helper()
	out, err := ToAudit(ev)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.BuildRecord(audit.RecordInput{Component: "key", Scope: "dev", Release: "0.0.0", UID: "01950000-0000-7000-8000-000000000001", TimeMS: 1793750400000, Event: out})
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Sluis().Validate(rec); err != nil {
		t.Errorf("the table refuses the record %s: %v", rec, err)
	}
	return out
}

// Root asks one node for a new generation of a data key by its purpose. That node seals under it at once and the other one after
// its pass, what was sealed before opens on both, and no other key moves. The fact names the purpose, and the tenant of a tenant's
// key.
//
// verifies: REQ-KEYS-379
func TestAKeyIsRotatedByItsPurpose(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
			first := k.sealsAt(t, "the first generation", 1, a, b)
			others := othersThan(k)
			for _, o := range others {
				o.sealsAt(t, "the first generation", 1, a, b)
			}
			got, err := k.rotate(a, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got.GetGeneration() != 2 || got.GetAlready() || !got.GetAudited() || !got.GetFinished() {
				t.Fatalf("the rotation answers %v, want generation 2, made, audited and finished", got)
			}
			k.sealsAt(t, "on the node that made it", 2, a)
			runPass(t, b)
			second := k.sealsAt(t, "after one pass", 2, a, b)
			for _, n := range []*node{a, b} {
				for _, v := range [][]byte{first, second} {
					if err := k.open(t, n, v); err != nil {
						t.Errorf("%s: a value of generation %d: %v", n.srv.cfg.Node, k.generation(t, v), err)
					}
				}
			}
			for _, o := range others {
				o.sealsAt(t, "another key", 1, a, b)
				e.eachItem(o.ref(2), func(_, id string, _ *storev2alpha1.Item) {
					if o.tenant != k.tenant || o.purpose != k.purpose {
						t.Errorf("%s: %s was made for %s", k, id, o)
					}
				})
			}
			facts := a.facts(ActionStoreKeyRotate)
			if len(facts) != 1 || facts[0].Fields["purpose"] != k.purpose || facts[0].Tenant != k.tenant || facts[0].Fields["generation"] != int64(2) {
				t.Fatalf("the facts of the rotation: %+v", facts)
			}
			for _, name := range []string{"kv_store", "program_key", "tenant"} {
				if _, has := facts[0].Fields[name]; has {
					t.Errorf("the fact has the member %s: %v", name, facts[0].Fields)
				}
			}
			if out := wantRecord(t, facts[0]); out.Tenant != k.tenant {
				t.Errorf("the record is of the tenant %q", out.Tenant)
			}
			// A repeat with the number makes nothing.
			if got, err := k.rotate(b, 2); err != nil || !got.GetAlready() || got.GetGeneration() != 2 {
				t.Errorf("a repeat: %v, %v", got, err)
			}
		})
	}
}

// What names no key that can be rotated is refused with the field that is wrong, and nothing is made.
//
// verifies: REQ-KEYS-379
func TestARotationByPurposeThatNamesNoKeyIsRefused(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	for _, k := range sealingKeys {
		k.sealsAt(t, "the first generation", 1, n)
	}
	type req = keyv2alpha1.RotateStoreKeyRequest
	for _, c := range []struct {
		what   string
		m      *req
		code   connect.Code
		reason string
		path   string
	}{
		{"mac", &req{Purpose: "mac"}, connect.CodeInvalidArgument, reasonPurpose, "purpose"},
		{"pseudonym", &req{Purpose: "pseudonym", Tenant: "acme"}, connect.CodeInvalidArgument, reasonPurpose, "purpose"},
		{"secret as a purpose", &req{Purpose: secretPurpose}, connect.CodeInvalidArgument, reasonPurpose, "purpose"},
		{"program as a purpose", &req{Purpose: programPurpose}, connect.CodeInvalidArgument, reasonPurpose, "purpose"},
		{"an unknown purpose", &req{Purpose: "nothing"}, connect.CodeInvalidArgument, reasonPurpose, "purpose"},
		{"chain without a tenant", &req{Purpose: "chain"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"credential without a tenant", &req{Purpose: "credential"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"evidence without a tenant", &req{Purpose: "evidence"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"a tenant on cookie", &req{Purpose: "cookie", Tenant: "acme"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"a tenant on grant", &req{Purpose: "grant", Tenant: "acme"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"every tenant", &req{Purpose: "chain", Tenant: "*"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"the name of no tenant", &req{Purpose: "data", Tenant: "-"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"a tenant on a store", &req{Store: "team", Tenant: "acme"}, connect.CodeInvalidArgument, reasonTenant, "tenant"},
		{"a purpose and a store", &req{Purpose: "cookie", Store: "team"}, connect.CodeInvalidArgument, reasonSchema, "purpose"},
		{"a purpose and a program", &req{Purpose: "cookie", ProgramKey: "photos.root"}, connect.CodeInvalidArgument, reasonSchema, "program_key"},
		{"nothing", &req{}, connect.CodeInvalidArgument, reasonSchema, "store"},
		{"a tenant with no key", &req{Purpose: "chain", Tenant: "globex"}, connect.CodeFailedPrecondition, reasonNoKey, "purpose"},
		{"a generation past the next", &req{Purpose: "cookie", Generation: 3}, connect.CodeFailedPrecondition, reasonGeneration, "generation"},
	} {
		_, err := n.rotateKey(c.m)
		wantRefusalNamed(t, c.what, err, c.code, c.reason)
		if last := n.facts(ActionRefuse); len(last) == 0 || last[len(last)-1].Fields["path"] != c.path || last[len(last)-1].Fields["caller"] != "admin" {
			t.Errorf("%s: the fact of the refusal is %v, want the path %q and the caller admin", c.what, last, c.path)
		} else {
			wantRecord(t, last[len(last)-1])
		}
	}
	if facts := n.facts(ActionStoreKeyRotate); len(facts) != 0 {
		t.Errorf("a refused rotation has the fact of one that happened: %v", facts)
	}
	for _, k := range sealingKeys {
		e.eachItem(k.ref(2), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
	}
	e.wantNoKeyItems(t, sealingKey{purpose: "chain", tenant: "globex"})
}

// A key that there is none of is made by a rotation only when the KeyPlan has an entry for exactly that key, and then above it, as
// the key of a store is. It is the way out of a plan that names a generation of a key that was never made.
//
// verifies: REQ-KEYS-379
func TestARotationMakesAKeyOnlyForItsEntryOfThePlan(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			// The key is one of a tenant that has none: the default tenant's are made at the start.
			absent := k
			if absent.tenant != "" {
				absent.tenant = "globex"
			}
			noKey := func(when string) {
				t.Helper()
				_, err := absent.rotate(a, 0)
				wantRefusalNamed(t, when, err, connect.CodeFailedPrecondition, reasonNoKey)
				e.wantNoKeyItems(t, absent)
			}
			noKey("with no entry")
			// An entry for another key is no entry for this one.
			another := sealingKey{purpose: "credential", tenant: "initech"}
			leastOfPurpose(e, another, 2)
			noKey("with an entry for another key")

			leastOfPurpose(e, absent, 2)
			_, err := absent.rotate(a, 2)
			wantRefusalNamed(t, "the number of the entry itself", err, connect.CodeFailedPrecondition, reasonGeneration)
			got, err := absent.rotate(a, 0)
			if err != nil || got.GetGeneration() != 3 || got.GetAlready() {
				t.Fatalf("with the entry: %v, %v; want generation 3, the one above it", got, err)
			}
			absent.sealsAt(t, "with the key", 3, a)
		})
	}
}

// A node that rotates a tenant's key that it has not used looks after that tenant in its passes from then on, also when it made
// nothing.
func TestARotationAddsTheTenantToThePasses(t *testing.T) {
	k := sealingKey{purpose: "chain", tenant: "globex", kind: "session-chain", actor: "session"}
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	k.sealsAt(t, "the first generation", 1, a)
	if slices.Contains(b.srv.knownTenants(), "globex") {
		t.Fatal("the other node knows the tenant before the rotation: the test says nothing")
	}
	if got, err := k.rotate(b, 1); err != nil || !got.GetAlready() {
		t.Fatalf("a rotation to the generation that is there: %v, %v", got, err)
	}
	if !slices.Contains(b.srv.knownTenants(), "globex") {
		t.Errorf("the passes of the node visit %v", b.srv.knownTenants())
	}
}

// A rotation whose write fails leaves the key as it was, and the same call makes the generation. One whose answer is lost after
// the write is run again with its number and makes nothing more.
//
// verifies: REQ-KEYS-379
func TestARotationByPurposeThatStoppedIsRunAgain(t *testing.T) {
	for _, k := range []sealingKey{sealingKeys[1], sealingKeys[3]} {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			writes := func(fail bool) {
				e.store.mu.Lock()
				defer e.store.mu.Unlock()
				e.store.failWrites = fail
			}
			writes(true)
			if _, err := k.rotate(a, 2); connect.CodeOf(err) != connect.CodeUnavailable {
				t.Errorf("a rotation while store@ takes no write: %v", err)
			}
			writes(false)
			e.eachItem(k.ref(2), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			k.sealsAt(t, "after the failure", 1, a)
			// A rotation lists the wraps before it, to make the key, and after the write: the third listing fails.
			e.store.mu.Lock()
			e.store.listKind, e.store.listCalls, e.store.failListAt = "data-key-wrap", 0, 3
			e.store.mu.Unlock()
			got, err := k.rotate(a, 2)
			if err != nil || got.GetGeneration() != 2 || got.GetAlready() || got.GetFinished() {
				t.Fatalf("a rotation whose store could not be read after it: %v, %v; want generation 2, not finished", got, err)
			}
			got, err = k.rotate(a, 2)
			if err != nil || !got.GetAlready() || !got.GetFinished() {
				t.Fatalf("the same number again: %v, %v", got, err)
			}
			e.eachItem(k.ref(3), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			k.sealsAt(t, "at the end", 2, a)
		})
	}
}

// Two nodes that are asked at the same time for the same generation make one key.
//
// verifies: REQ-KEYS-379
func TestTwoNodesRotateAKeyByItsPurposeAtOnce(t *testing.T) {
	for _, k := range []sealingKey{sealingKeys[1], sealingKeys[3]} {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
			k.sealsAt(t, "the first generation", 1, a, b)
			type answer struct {
				res *keyv2alpha1.RotateStoreKeyResponse
				err error
			}
			answers := make(chan answer, 6)
			for i := range 6 {
				n := []*node{a, b}[i%2]
				go func() {
					res, err := k.rotate(n, 2)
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
			if made != 1 {
				t.Errorf("%d calls made generation 2", made)
			}
			e.eachItem(k.ref(3), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			sealed := k.sealsAt(t, "after the rotation", 2, a)
			if err := k.open(t, b, sealed); err != nil {
				t.Errorf("the other node: %v", err)
			}
		})
	}
}

// A seal that may not make the key and finds nothing of it costs the store one listing and no read of wraps, and is refused as
// before. The same call opens the way once another node has made the key.
//
// verifies: REQ-KEYS-260
func TestARefusedSealOfAKeyThatIsNotThereReadsNoWrap(t *testing.T) {
	for _, k := range []sealingKey{sealingKeys[3], sealingKeys[5]} {
		t.Run(k.String(), func(t *testing.T) {
			k.tenant = "initech"
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			seal := func() error {
				_, err := seal1(a.client(k.actor), k.purpose, k.kind, k.tenant, "s1", []byte("value"), nil)
				return err
			}
			// The first call reads what every seal reads, the plan and the revocations.
			wantRefusalNamed(t, "no key", seal(), connect.CodePermissionDenied, reasonGrant)
			before, facts := e.store.itemCallCount(), len(a.facts(ActionRefuse))
			wantRefusalNamed(t, "no key, again", seal(), connect.CodePermissionDenied, reasonGrant)
			if got := e.store.itemCallCount() - before; got > 2 {
				t.Errorf("a refused seal made %d store calls", got)
			}
			if got := len(a.facts(ActionRefuse)); got < facts {
				t.Errorf("the refusal has no fact: %d then %d", facts, got)
			}
			e.wantNoKeyItems(t, k)
			other := e.startedNode(nodeOpts{name: "node-2"})
			k.sealsAt(t, "another node makes the key", 1, other)
			if err := seal(); err != nil {
				t.Errorf("the next call, with no grant: %v", err)
			}
		})
	}
}

// A node that used a tenant's key and then saw the tenant erased does not make the key again for a rotation: that would give a
// tenant that left a key, with no grant. Only an entry of the KeyPlan for exactly that key lets it.
//
// verifies: REQ-KEYS-379
// verifies: REQ-KEYS-260
func TestARotationDoesNotMakeTheKeyOfAnErasedTenantAgain(t *testing.T) {
	for _, k := range tenantKeys() {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			e.store.eraseWraps(k.tenant)
			runPass(t, a)
			_, err := k.rotate(a, 0)
			wantRefusalNamed(t, "a rotation after the erasure", err, connect.CodeFailedPrecondition, reasonNoKey)
			e.wantNoKeyItems(t, k)

			leastOfPurpose(e, k, 2)
			got, err := k.rotate(a, 0)
			if err != nil || got.GetGeneration() != 3 || got.GetAlready() {
				t.Fatalf("with the entry: %v, %v; want generation 3, the one above it", got, err)
			}
			k.sealsAt(t, "with the key", 3, a)
		})
	}
}

// A tenant that has only an item under the purpose that key@ cannot read is not one with no item: a seal that may not make the key
// still looks for its wraps, and does not answer as if there were no key.
//
// verifies: REQ-KEYS-260
func TestARefusedSealWithAnItemThatCannotBeReadLooksForTheKey(t *testing.T) {
	k := sealingKeys[3]
	k.tenant = "initech"
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	// Under the first generation, with more parts than the id of a wrap has.
	e.store.put("data-key-wrap", k.tenant, keyItemID(k.ref(1))+"/a/b/c", &keyv2alpha1.DataKeyWrap{Purpose: k.purpose, Generation: 1})
	before := e.store.itemCallCount()
	_, err := seal1(a.client(k.actor), k.purpose, k.kind, k.tenant, "s1", []byte("value"), nil)
	wantRefusalNamed(t, "a seal with no grant", err, connect.CodeUnavailable, reasonWrap)
	if got := e.store.itemCallCount() - before; got <= 2 {
		t.Errorf("the seal made %d store calls: it did not look for the wraps", got)
	}
}

// A purpose that the audit table takes for no name is refused like any unknown one, and the fact of the refusal says "invalid" in
// its place.
//
// verifies: REQ-KEYS-379
func TestARefusedRotationOfAnOddPurposeStillHasItsFact(t *testing.T) {
	for what, purpose := range map[string]string{"a newline": "cookie\nmore", "an upper-case letter": "Cookie"} {
		t.Run(what, func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			_, err := a.rotateKey(&keyv2alpha1.RotateStoreKeyRequest{Purpose: purpose})
			wantRefusalNamed(t, what, err, connect.CodeInvalidArgument, reasonPurpose)
			facts := a.facts(ActionRefuse)
			if len(facts) != 1 || facts[0].Fields["purpose"] != "invalid" || facts[0].Fields["path"] != "purpose" {
				t.Fatalf("the facts of the refusal: %+v", facts)
			}
			wantRecord(t, facts[0])
		})
	}
}
