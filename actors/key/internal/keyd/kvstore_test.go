//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/registry"
)

// Two ids of the KV kinds in the store "team": the metadata of a path, and its first version.
const (
	kvMeta = "team.abc234"
	kvOne  = "team.abc234.1"
)

var sealOpen = []string{"seal", "open"}

// generationIn is the generation an envelope was sealed under.
func generationIn(t *testing.T, env []byte) uint32 {
	t.Helper()
	h, err := envelope.ParseHeader(env)
	if err != nil {
		t.Fatal(err)
	}
	if h.Purpose != envelope.CodeSecret {
		t.Fatalf("the envelope has the purpose code %d, want the one of secret", h.Purpose)
	}
	return h.Generation
}

// newGeneration makes a generation of the key of a KV store, without the admin call (rotate_test.go has that).
func newGeneration(t *testing.T, n *node, store string, generation uint32) {
	t.Helper()
	ref := keyRef{purpose: secretPurpose, generation: generation, store: store}
	if err := n.srv.withKey(context.Background(), ref, true, func([]byte) error { return nil }); err != nil {
		t.Fatalf("make generation %d of the store %s: %v", generation, store, err)
	}
}

// verifies: REQ-KV-003
// key@ uses the data key of a KV store only under a grant that names exactly that store, for the caller and for the operation. No
// grant, a grant for another store, for a store whose name begins with this one, for a tenant of the same name, for every
// tenant, for another holder, for the other operation or past its end is refused, for a seal and for an open, and no refused
// call makes a key. The audit fact of the refusal names the store.
func TestAStoreKeyIsUsedOnlyUnderAGrantThatNamesTheStore(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	good := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	expired := n.storeGrant("kv", []string{"team"}, sealOpen, time.Second)
	bad := []struct {
		name         string
		grant        []byte
		seals, opens bool // what the grant is good for
	}{
		{name: "no grant"},
		{name: "another store", grant: n.storeGrant("kv", []string{"other"}, sealOpen, time.Minute)},
		{name: "a longer name", grant: n.storeGrant("kv", []string{"team2", "team-"}, sealOpen, time.Minute)},
		{name: "a tenant of that name", grant: n.grant("kv", []string{"team"}, sealOpen, time.Minute)},
		{name: "every tenant", grant: n.grant("kv", []string{"*"}, sealOpen, time.Minute)},
		{name: "another holder", grant: n.storeGrant("session", []string{"team"}, sealOpen, time.Minute)},
		{name: "open only", grant: n.storeGrant("kv", []string{"team"}, []string{"open"}, time.Minute), opens: true},
		{name: "seal only", grant: n.storeGrant("kv", []string{"team"}, []string{"seal"}, time.Minute), seals: true},
		{name: "expired", grant: expired},
	}
	e.clock.advance(2 * time.Second)

	// Before the store has a key: no refused call makes one.
	for _, c := range bad {
		if c.seals {
			continue
		}
		_, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("x"), c.grant)
		wantRefusalNamed(t, "seal, "+c.name, err, connect.CodePermissionDenied, "grant")
	}
	if got := wrapPurposes(t, e)[""]; len(got) != 1 || got[0] != "grant" {
		t.Fatalf("after the refused seals the boundary has the keys %v, want grant only", got)
	}
	env, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("a value"), good)
	if err != nil {
		t.Fatalf("Seal under a grant that names the store: %v", err)
	}
	if pt, err := open1(n.client("kv"), "secret", "kv-version", "", kvOne, env, good); err != nil || string(pt) != "a value" {
		t.Fatalf("Open under a grant that names the store: %q, %v", pt, err)
	}
	// And now that it has one, in the cache too.
	for _, c := range bad {
		if !c.seals {
			_, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("x"), c.grant)
			wantRefusalNamed(t, "seal with a key there, "+c.name, err, connect.CodePermissionDenied, "grant")
		}
		if !c.opens {
			_, err := open1(n.client("kv"), "secret", "kv-version", "", kvOne, env, c.grant)
			wantRefusalNamed(t, "open, "+c.name, err, connect.CodePermissionDenied, "grant")
		}
	}
	facts := 0
	for _, ev := range n.audit.all() {
		if ev.Action != ActionRefuse || ev.Fields["purpose"] != "secret" {
			continue
		}
		if ev.Reason != reasonGrant || ev.Fields["kv_store"] != "team" || ev.Tenant != "" {
			t.Errorf("the fact of a refusal: reason %q, tenant %q, members %v; want grant, no tenant and the store", ev.Reason, ev.Tenant, ev.Fields)
		}
		facts++
	}
	if facts == 0 {
		t.Fatal("no refusal is an audit fact")
	}
}

// verifies: REQ-KV-003
// The other direction: a grant that names KV stores opens and seals nothing of a tenant, not even of a tenant with the name of the
// store, makes no first key of a tenant, and a grant that names tenants and stores (which SealGrant refuses to make) is good for neither.
func TestAGrantForAStoreIsNoGrantForATenant(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	tenantGrant := n.grant("session", []string{"team"}, sealOpen, time.Minute)
	env, err := seal1(n.client("session"), "data", "person", "team", vecID, []byte("a person"), tenantGrant)
	if err != nil {
		t.Fatal(err)
	}
	storeGrant := n.storeGrant("session", []string{"team"}, sealOpen, time.Minute)
	_, err = seal1(n.client("session"), "data", "person", "team", vecID, []byte("x"), storeGrant)
	wantRefusalNamed(t, "seal of a tenant's data", err, connect.CodePermissionDenied, "grant")
	_, err = open1(n.client("session"), "data", "person", "team", vecID, env, storeGrant)
	wantRefusalNamed(t, "open of a tenant's data", err, connect.CodePermissionDenied, "grant")
	_, err = seal1(n.client("session"), "chain", "session-chain", "team", vecID, []byte("x"), storeGrant)
	wantRefusalNamed(t, "the first chain key of a tenant", err, connect.CodePermissionDenied, "grant")
	if got := wrapPurposes(t, e)["team"]; len(got) != 1 || got[0] != "data" {
		t.Errorf("the tenant has the keys %v, want data only", got)
	}

	both := func(holder string) []byte {
		g := grantProto(holder, []string{"team"}, e.clock.now(), time.Minute)
		g.Stores = []string{"team"}
		return sealGrantUnchecked(t, n, g)
	}
	_, err = open1(n.client("session"), "data", "person", "team", vecID, env, both("session"))
	wantRefusalNamed(t, "a tenant's data under a grant for both", err, connect.CodePermissionDenied, "grant")
	_, err = seal1(n.client("kv"), "secret", "kv-secret", "", kvMeta, []byte("x"), both("kv"))
	wantRefusalNamed(t, "a store's secret under a grant for both", err, connect.CodePermissionDenied, "grant")
}

// verifies: REQ-KV-003
// SealGrant takes a grant for tenants or for KV stores: not both and not neither, at most 16 stores, each once and each a name of a
// store, with no name for every store, and only the operations seal and open.
func TestSealGrantLimitsTheStoresOfAGrant(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	names := func(k int) []string {
		var out []string
		for i := range k {
			out = append(out, fmt.Sprintf("s%d", i))
		}
		return out
	}
	for _, c := range []struct {
		name            string
		tenants, stores []string
		ops             []string
		path            string // "" is a grant that is sealed
	}{
		{name: "one store", stores: []string{"team"}, ops: sealOpen},
		{name: "every sign a name may have", stores: []string{"_a-9", strings.Repeat("a", 32)}, ops: sealOpen},
		{name: "16 stores", stores: names(16), ops: sealOpen},
		{name: "17 stores", stores: names(17), ops: sealOpen, path: "grant.stores"},
		{name: "no tenant and no store", ops: sealOpen, path: "grant.tenants"},
		{name: "a tenant and a store", tenants: []string{"acme"}, stores: []string{"team"}, ops: sealOpen, path: "grant.stores"},
		{name: "every store", stores: []string{"*"}, ops: sealOpen, path: "grant.stores"},
		{name: "an empty name", stores: []string{""}, ops: sealOpen, path: "grant.stores"},
		{name: "a name of 33 characters", stores: []string{strings.Repeat("a", 33)}, ops: sealOpen, path: "grant.stores"},
		{name: "a dot", stores: []string{"team.a"}, ops: sealOpen, path: "grant.stores"},
		{name: "a slash", stores: []string{"team/a"}, ops: sealOpen, path: "grant.stores"},
		{name: "a capital", stores: []string{"Team"}, ops: sealOpen, path: "grant.stores"},
		{name: "a line end", stores: []string{"team\n"}, ops: sealOpen, path: "grant.stores"},
		{name: "a name twice", stores: []string{"team", "team"}, ops: sealOpen, path: "grant.stores"},
		{name: "mac", stores: []string{"team"}, ops: []string{"open", "mac"}, path: "grant.key_ops"},
		{name: "sign", stores: []string{"team"}, ops: []string{"sign"}, path: "grant.key_ops"},
	} {
		g := grantProto("kv", c.tenants, e.clock.now(), time.Minute)
		g.Stores, g.KeyOps = c.stores, c.ops
		res, err := n.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
		if c.path == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				continue
			}
			og, err := n.client("store").OpenGrant(context.Background(), connect.NewRequest(&keyv2alpha1.OpenGrantRequest{SealedGrant: res.Msg.GetSealedGrant()}))
			if err != nil || !proto.Equal(og.Msg.GetGrant(), g) {
				t.Errorf("%s: the opened grant is %v (%v), want what was sealed", c.name, og, err)
			}
			continue
		}
		wantRefusalNamed(t, c.name, err, connect.CodeInvalidArgument, "schema")
		if path, _ := refusal.FieldPath(err); path != c.path {
			t.Errorf("%s: refused at %q, want %q", c.name, path, c.path)
		}
	}
}

// A grant that names a target of MinterBounds names nothing else, and opens nothing (ADR 0107).
func TestAGrantForATargetNamesOnlyTheTarget(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	seal := func(change func(*typev2alpha1.Grant)) ([]byte, error) {
		g := grantProto("adapter-cloudflare", nil, e.clock.now(), time.Minute)
		g.KeyOps, g.StoreVerbs, g.MintTarget = nil, nil, "build-cache"
		change(g)
		res, err := n.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
		if err != nil {
			return nil, err
		}
		return res.Msg.GetSealedGrant(), nil
	}
	sealed, err := seal(func(*typev2alpha1.Grant) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seal1(n.client("session"), "data", "person", "acme", "p1", []byte("x"), sealed); err == nil {
		t.Error("a grant for a target sealed a value of a tenant")
	}
	for name, change := range map[string]func(*typev2alpha1.Grant){
		"a tenant":     func(g *typev2alpha1.Grant) { g.Tenants = []string{"acme"} },
		"every tenant": func(g *typev2alpha1.Grant) { g.Tenants = []string{"*"} },
		"a store":      func(g *typev2alpha1.Grant) { g.Stores = []string{"team"} },
		"a verb":       func(g *typev2alpha1.Grant) { g.StoreVerbs = []string{"get"} },
		"an operation": func(g *typev2alpha1.Grant) { g.KeyOps = []string{"open"} },
		"a slash":      func(g *typev2alpha1.Grant) { g.MintTarget = "a/b" },
		"a capital":    func(g *typev2alpha1.Grant) { g.MintTarget = "A" },
		"a line end":   func(g *typev2alpha1.Grant) { g.MintTarget = "a\n" },
		"64 letters":   func(g *typev2alpha1.Grant) { g.MintTarget = strings.Repeat("a", 64) },
	} {
		_, err := seal(change)
		wantRefusalNamed(t, name, err, connect.CodeInvalidArgument, "schema")
		if path, _ := refusal.FieldPath(err); path != "grant.mint_target" {
			t.Errorf("%s: refused at %q", name, path)
		}
	}
	_, err = seal(func(g *typev2alpha1.Grant) { g.ExpiresAt = nil })
	if path, _ := refusal.FieldPath(err); path != "grant.expires_at" {
		t.Errorf("a grant without an end is refused at %q", path)
	}
}

// verifies: REQ-KV-002
// Each KV store has a data key of its own. The keys of two stores are different, a value of one store does not open as a value of the
// other, at any path or version, nor at another path, version or kind of its own store, and the wrap of one store's key, copied
// to the id of another store, does not open there. A generation 1 and a purpose are the same for both, so the store is what tells
// them apart.
func TestAStoreHasItsOwnKeyAndAValueCannotBeMoved(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.storeGrant("kv", []string{"team", "other", "third"}, sealOpen, time.Minute)
	seal := func(kind, id string) []byte {
		t.Helper()
		env, err := seal1(n.client("kv"), "secret", kind, "", id, []byte("value of "+id), grant)
		if err != nil {
			t.Fatalf("Seal %s: %v", id, err)
		}
		return env
	}
	env := seal("kv-version", kvOne)
	seal("kv-version", "other.abc234.1")
	keys := recoverKeys(t, e, n)
	team, other := keys[keyRef{purpose: "secret", generation: 1, store: "team"}], keys[keyRef{purpose: "secret", generation: 1, store: "other"}]
	if len(team) != 32 || len(other) != 32 || bytes.Equal(team, other) {
		t.Fatal("the two stores do not have a key each")
	}
	for _, to := range []struct{ name, kind, id string }{
		{"another store", "kv-version", "other.abc234.1"},
		{"another path", "kv-version", "team.abc235.1"},
		{"another version", "kv-version", "team.abc234.2"},
		{"the metadata", "kv-secret", kvMeta},
	} {
		_, err := open1(n.client("kv"), "secret", to.kind, "", to.id, env, grant)
		wantRefusalNamed(t, "a value moved to "+to.name, err, connect.CodePermissionDenied, "open")
	}
	// The address is bound on its own, and not only through the key: with the key of the store in hand, the other address fails.
	at := func(id string) envelope.Address {
		return envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: "kv-version", ID: id}
	}
	if pt, err := envelope.Open(team, env, at(kvOne)); err != nil || string(pt) != "value of "+kvOne {
		t.Fatalf("the recovered key of the store does not open its value: %v", err)
	}
	for _, id := range []string{"other.abc234.1", "team.abc235.1", "team.abc234.2"} {
		if _, err := envelope.Open(team, env, at(id)); err == nil {
			t.Errorf("the envelope opens at %s under the same key", id)
		}
	}

	// A wrap copied to a store that has no key yet, by one who can write to the store.
	own := wrapID(keyRef{purpose: "secret", generation: 1, store: "team"}, n.srv.pairLabel, n.srv.pairLabel)
	w := &keyv2alpha1.DataKeyWrap{}
	e.store.mu.Lock()
	err := proto.Unmarshal(e.store.items["|data-key-wrap|"+own].GetValue(), w)
	e.store.mu.Unlock()
	if err != nil || w.GetPurpose() != "secret" {
		t.Fatalf("no wrap at %s: %v", own, err)
	}
	e.store.put("data-key-wrap", "", wrapID(keyRef{purpose: "secret", generation: 1, store: "third"}, n.srv.pairLabel, n.srv.pairLabel), w)
	_, err = seal1(n.client("kv"), "secret", "kv-version", "", "third.abc234.1", []byte("x"), grant)
	wantRefusalNamed(t, "a seal under the wrap of another store", err, connect.CodeUnavailable, "wrap")
}

// verifies: REQ-KV-003
// The rule of the purpose `secret`: kv alone, in the scope of a KV store, to seal and to open. It seals the two KV kinds and nothing
// else, those kinds are sealed under no other key, and an address that names no store in the form of ADR 0047 is refused, so the
// store that the grant is checked for is never in doubt.
func TestTheSecretKeyIsKvsAloneAndSealsOnlyTheKvKinds(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	env, err := seal1(n.client("kv"), "secret", "kv-secret", "", kvMeta, []byte("metadata"), grant)
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range registry.Actors() {
		for _, op := range []string{"seal", "open", "mac", "sign", "public-key", "wrap", "unwrap"} {
			want := act.Name == "kv" && (op == "seal" || op == "open")
			if got := registry.KeyAllows(act.Name, registry.ScopeKvStore, "secret", op); got != want {
				t.Errorf("registry: %s %s secret = %v, want %v", act.Name, op, got, want)
			}
			for _, scope := range []string{registry.ScopeBoundary, registry.ScopeTenant} {
				if registry.KeyAllows(act.Name, scope, "secret", op) {
					t.Errorf("registry: %s %s secret in the scope %s, which has no such key", act.Name, op, scope)
				}
			}
		}
	}
	refused := 0
	for _, actor := range registry.CallersOf("key") {
		if actor == "kv" {
			continue
		}
		g := n.storeGrant(actor, []string{"team"}, sealOpen, time.Minute)
		_, err := seal1(n.client(actor), "secret", "kv-secret", "", kvMeta, []byte("x"), g)
		wantRefusalNamed(t, actor+" seals", err, connect.CodePermissionDenied, "rule")
		_, err = open1(n.client(actor), "secret", "kv-secret", "", kvMeta, env, g)
		wantRefusalNamed(t, actor+" opens", err, connect.CodePermissionDenied, "rule")
		refused++
	}
	if refused == 0 {
		t.Fatal("the sweep refused no call: it checked nothing")
	}

	for _, c := range []struct{ kind, tenant, id, reason string }{
		{"person", "", kvMeta, "address"},
		{"staff-passkey", "", kvMeta, "address"},
		{"kv-store", "", "team", "address"},
		{"kv-secret", "acme", kvMeta, "tenant"},
		{"kv-secret", "", "team", "address"},
		{"kv-secret", "", kvOne, "address"},
		{"kv-secret", "", "team/abc234", "address"},
		{"kv-secret", "", "team.", "address"},
		{"kv-secret", "", ".abc234", "address"},
		{"kv-secret", "", "team.abc189", "address"}, // 1, 8 and 9 are not base32
		{"kv-secret", "", strings.Repeat("a", 33) + ".abc234", "address"},
		{"kv-version", "", kvMeta, "address"},
		{"kv-version", "", "team.abc234.0", "address"},
		{"kv-version", "", "team.abc234.01", "address"},
		{"kv-version", "", "team.abc234.x", "address"},
		{"kv-version", "", "team.abc234.1.1", "address"},
		{"kv-version", "", "team.abc234.1/2", "address"},
	} {
		name := c.kind + " " + c.tenant + " " + c.id
		_, err := seal1(n.client("kv"), "secret", c.kind, c.tenant, c.id, []byte("x"), grant)
		wantRefusalNamed(t, "seal "+name, err, connect.CodeInvalidArgument, c.reason)
		_, err = open1(n.client("kv"), "secret", c.kind, c.tenant, c.id, env, grant)
		wantRefusalNamed(t, "open "+name, err, connect.CodeInvalidArgument, c.reason)
	}
	// The KV kinds under `data`, by the actor that may use the boundary's `data` key.
	for _, kind := range []string{"kv-secret", "kv-version"} {
		_, err := seal1(n.client("exchange"), "data", kind, "", kvMeta, []byte("x"), nil)
		wantRefusalNamed(t, kind+" under data", err, connect.CodeInvalidArgument, "address")
		_, err = open1(n.client("exchange"), "data", kind, "", kvMeta, env, nil)
		wantRefusalNamed(t, kind+" opened as data", err, connect.CodeInvalidArgument, "address")
	}
	// The key of a store makes no keyed hash, for kv or for anyone: the hashes of the addresses are of the purpose `mac`.
	for _, actor := range registry.CallersOf("key") {
		_, err := n.client(actor).Mac(context.Background(), connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: "secret", Label: "sluis-kv-path-v1", Input: []byte("x")}))
		wantRefusalNamed(t, actor+" Mac", err, connect.CodeInvalidArgument, "purpose")
	}
}

// The key of a KV store has generations, which a rewrap needs (REQ-KV-034). A seal uses the newest one that has a wrap, on the node that made it and on another after a
// rewrap pass, and an open uses the one the value names, so a value of the old generation still opens and one that is sealed
// again is under the newest. One store's new generation changes nothing for another store.
func TestASealUsesTheNewestGenerationOfAStoreKey(t *testing.T) {
	e := newTestEnv(t, "development")
	a, _ := e.spiedNode("node-1")
	b, _ := e.spiedNode("node-2")
	ctx := context.Background()
	stores := []string{"team", "other"}
	seal := func(n *node, id string) []byte {
		t.Helper()
		grant := n.storeGrant("kv", stores, sealOpen, time.Minute) // before the client: making a grant speaks as policy
		env, err := seal1(n.client("kv"), "secret", "kv-version", "", id, []byte("value"), grant)
		if err != nil {
			t.Fatalf("Seal %s: %v", id, err)
		}
		return env
	}
	old := seal(a, kvOne)
	if g := generationIn(t, old); g != 1 {
		t.Fatalf("the first key of a store is generation %d, want 1", g)
	}
	if g := generationIn(t, seal(b, kvOne)); g != 1 {
		t.Fatalf("the second node seals under generation %d, want 1", g)
	}
	seal(a, "other.abc234.1")

	newGeneration(t, a, "team", 2)
	for _, n := range []*node{a, b} {
		if err := n.srv.Rewrap(ctx); err != nil {
			t.Fatal(err)
		}
		fresh := seal(n, "team.abc234.2")
		if g := generationIn(t, fresh); g != 2 {
			t.Errorf("after the pass a seal uses generation %d, want the newest, 2", g)
		}
		if g := generationIn(t, seal(n, "other.abc234.2")); g != 1 {
			t.Errorf("the other store is at generation %d, want 1", g)
		}
		grant := n.storeGrant("kv", stores, sealOpen, time.Minute)
		for id, env := range map[string][]byte{kvOne: old, "team.abc234.2": fresh} {
			if pt, err := open1(n.client("kv"), "secret", "kv-version", "", id, env, grant); err != nil || string(pt) != "value" {
				t.Errorf("%s of generation %d does not open: %q, %v", id, generationIn(t, env), pt, err)
			}
		}
	}

	// With no pass, a node learns of a new generation when what it remembers is past the time to live of a key.
	newGeneration(t, a, "team", 3)
	if g := generationIn(t, seal(b, "team.abc234.3")); g != 2 {
		t.Errorf("before the time to live is over a seal uses generation %d, want the remembered 2", g)
	}
	e.clock.advance(b.srv.cache.ttl + time.Second)
	if g := generationIn(t, seal(b, "team.abc234.3")); g != 3 {
		t.Errorf("after the time to live a seal uses generation %d, want 3", g)
	}
	// A generation that no wrap has does not open, whatever the header says.
	forged := bytes.Clone(old)
	forged[5] = 9
	grant := b.storeGrant("kv", stores, sealOpen, time.Minute)
	_, err := open1(b.client("kv"), "secret", "kv-version", "", kvOne, forged, grant)
	wantRefusalNamed(t, "a generation that does not exist", err, connect.CodePermissionDenied, "open")
}

// verifies: REQ-KV-002
// A KV store is erased by the deletion of its wraps: at the next pass the key leaves the cache, what was sealed opens no more, and the
// other stores and the boundary's own keys are untouched. A later seal under a grant makes a new key, which opens nothing of
// the old one. The facts of a new key and of its wraps name the store.
func TestAStoreIsErasedByTheDeletionOfItsWraps(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.storeGrant("kv", []string{"team", "other"}, sealOpen, time.Minute)
	envs := map[string][]byte{}
	for _, id := range []string{kvOne, "other.abc234.1"} {
		env, err := seal1(n.client("kv"), "secret", "kv-version", "", id, []byte("value"), grant)
		if err != nil {
			t.Fatal(err)
		}
		envs[id] = env
	}
	newGeneration(t, n, "team", 2)
	e.store.mu.Lock()
	for k := range e.store.items {
		if strings.HasPrefix(k, "|data-key-wrap|secret/team/") {
			delete(e.store.items, k)
		}
	}
	e.store.mu.Unlock()
	if err := n.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, err := open1(n.client("kv"), "secret", "kv-version", "", kvOne, envs[kvOne], grant)
	wantRefusalNamed(t, "a value of the erased store", err, connect.CodePermissionDenied, "open")
	if _, err := open1(n.client("kv"), "secret", "kv-version", "", "other.abc234.1", envs["other.abc234.1"], grant); err != nil {
		t.Errorf("the other store does not open: %v", err)
	}
	env, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("new"), grant)
	if err != nil || generationIn(t, env) != 3 {
		t.Fatalf("a seal after the erasure: %v; want a new key at the generation after the erased ones", err)
	}
	_, err = open1(n.client("kv"), "secret", "kv-version", "", kvOne, envs[kvOne], grant)
	wantRefusalNamed(t, "a value of the erased store under the new key", err, connect.CodePermissionDenied, "open")

	made := map[string]int{}
	for _, ev := range n.audit.all() {
		if ev.Action == ActionRefuse {
			continue
		}
		if ev.Fields["purpose"] != "secret" || (ev.Action != ActionDataKeyMake && ev.Action != ActionWrapWrite) {
			if _, ok := ev.Fields["kv_store"]; ok {
				t.Errorf("the fact %s names a KV store: %v", ev.Action, ev.Fields)
			}
			continue
		}
		if _, err := ToAudit(ev); err != nil {
			t.Errorf("the fact %s cannot be sent: %v", ev.Action, err)
		}
		made[ev.Action+" "+fmtAny(ev.Fields["kv_store"])]++
	}
	if made[ActionDataKeyMake+" team"] != 3 || made[ActionDataKeyMake+" other"] != 1 || made[ActionWrapWrite+" team"] < 3 {
		t.Errorf("the facts of the keys made: %v, want three for team and one for other", made)
	}
}

// The id of a wrap has the store for the purpose secret and for no other, both ways.
func TestTheWrapIDOfAStoreKey(t *testing.T) {
	for id, want := range map[string]keyRef{
		"secret/team/2": {purpose: "secret", generation: 2, store: "team"},
		"data/1":        {purpose: "data", generation: 1},
	} {
		// The item of the key itself, a wrap, and a wrap at an address of an older release, which has no maker.
		for tail, of := range map[string]ends{"": {}, "/r/m": {"r", "m"}, "/r": {recipient: "r"}} {
			ref, got, ok := parseWrapID(id + tail)
			if !ok || ref != want || got != of {
				t.Errorf("parseWrapID(%q) = %+v, %q, %v", id+tail, ref, got, ok)
			}
		}
		if got := keyItemID(want); got != id {
			t.Errorf("keyItemID(%+v) = %q, want %q", want, got, id)
		}
		if got := wrapID(want, "r", "m"); got != id+"/r/m" {
			t.Errorf("wrapID(%+v) = %q", want, got)
		}
	}
	for _, id := range []string{"secret/2/r", "secret/a.b/2/r", "secret//2/r", "secret/team/x/r", "secret/team/2/r/m/x", "secret/team", "secret", "data/team/1/r", "data/1/r/m/x", "data/01", "data/1/", "data/1//m", "data", ""} {
		if ref, _, ok := parseWrapID(id); ok {
			t.Errorf("parseWrapID(%q) = %+v, want none", id, ref)
		}
	}
	// The context of the key derivation is not the one of any other purpose or store.
	s := &Server{}
	seen := map[wrap.Context]bool{}
	for _, ref := range []keyRef{{purpose: "secret", generation: 1, store: "a"}, {purpose: "secret", generation: 1, store: "b"}, {purpose: "secret", generation: 1}, {purpose: "data", generation: 1}} {
		seen[s.wrapContext(ref, "r")] = true
	}
	if len(seen) != 4 {
		t.Errorf("%d contexts for four keys", len(seen))
	}
	// What is stored under these texts must open for ever: the context of the derivation and the code of the envelope.
	if c := s.wrapContext(keyRef{purpose: "secret", generation: 1, store: "team"}, "r"); c.Purpose != "secret" || c.Tenant != "team" {
		t.Errorf("the context of a store's wrap is %+v, want the purpose secret and the store team in the tenant's place", c)
	}
	if code, ok := envelope.Code("secret"); !ok || code != 0x07 {
		t.Errorf("the code of secret is %#x, want 0x07", code)
	}
	for _, name := range []string{"-a", "a-b", "--", "_", strings.Repeat("a", 32)} {
		if !validStore(name) {
			t.Errorf("the store name %q is refused", name)
		}
	}
	for _, name := range []string{"-", "", "a.b", strings.Repeat("a", 33), "-" + strings.Repeat("a", 32)} {
		if validStore(name) || storesOK([]string{name}) {
			t.Errorf("the store name %q is taken", name)
		}
	}
	for _, id := range []string{"secret/-/1/r"} {
		if ref, _, ok := parseWrapID(id); ok {
			t.Errorf("parseWrapID(%q) = %+v, want none", id, ref)
		}
	}
	for _, kind := range []string{kvSecretKind, kvVersionKind} {
		a := envelope.Address{Kind: kind, ID: "-.abc234"}
		if kind == kvVersionKind {
			a.ID += ".1"
		}
		if of, ok := ownerOf(secretPurpose, "", a); ok {
			t.Errorf("the address %s %s is of %+v, want no owner", a.Kind, a.ID, of)
		}
	}
}

// verifies: REQ-KEYS-301
// The wrap of a store's key opens for that store only: not for another store, not as a key of the boundary and not as a key of
// a tenant of the store's name. A tenant has no key of the purpose secret, so the last is not a matter of the context alone: key@
// takes no seal for one, takes no wrap id for one and opens no store's wrap at a tenant's address.
func TestAWrapOfAStoreKeyOpensForThatStoreOnly(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	s, ctx := n.srv, context.Background()
	dk := make([]byte, wrap.DataKeyLen)
	if _, err := rand.Read(dk); err != nil {
		t.Fatal(err)
	}
	of := keyRef{purpose: secretPurpose, generation: 1, store: "team"}
	enc, wrapped, err := wrap.SealPair(ctx, s.wrapContext(of, s.pairLabel), s.pair, s.pair.Public(), dk)
	if err != nil {
		t.Fatal(err)
	}
	// As atoom binds it: the installation, the scope, the purpose.
	got, err := wrap.OpenPair(ctx, wrap.Context{Boundary: testBoundary, Tenant: "team", Purpose: "secret", Generation: 1, Recipient: s.pairLabel}, s.pair, s.pair.Public(), enc, wrapped)
	if err != nil || !bytes.Equal(got, dk) {
		t.Fatalf("the wrap of a store does not open with the store as its scope: %v", err)
	}
	for what, ref := range map[string]keyRef{
		"another store":                   {purpose: secretPurpose, generation: 1, store: "other"},
		"the boundary's own":              {purpose: secretPurpose, generation: 1},
		"the boundary's data key":         {purpose: "data", generation: 1},
		"a tenant of the name, its data":  {purpose: "data", generation: 1, tenant: "team"},
		"a tenant of the name, its chain": {purpose: "chain", generation: 1, tenant: "team"},
	} {
		if _, err := wrap.OpenPair(ctx, s.wrapContext(ref, s.pairLabel), s.pair, s.pair.Public(), enc, wrapped); err == nil {
			t.Errorf("the wrap of the store team opened as %s", what)
		}
	}
	// A tenant of the name with the purpose secret would have the same context. There is no such key.
	if tenantFits(secretPurpose, "team") {
		t.Error("a tenant may have a key of the purpose secret")
	}
	if ref, _, ok := parseWrapID("secret/1/r"); ok {
		t.Errorf("the wrap id of a tenant's secret key is read as %+v", ref)
	}
	_, err = s.unwrap(ctx, keyRef{purpose: secretPurpose, generation: 1, tenant: "team", store: "team"}, s.pairLabel, s.pair.Public(),
		&keyv2alpha1.DataKeyWrap{Purpose: secretPurpose, Generation: 1, Recipient: s.pairLabel, Maker: s.pairLabel, Form: wrap.PairForm, EphemeralPublic: enc, WrappedKey: wrapped})
	if err == nil || !strings.Contains(err.Error(), "address") {
		t.Errorf("a store's wrap at a tenant's address: %v, want a refusal for the address", err)
	}
}

// verifies: REQ-KEYS-301
// The wraps of the vectors of a pair (tests/testdata/key/pair-wrap-vectors.json; its keys are public test data and protect
// nothing), which Go and Rust made, open with the context that key@ makes from the address of a data key: of a tenant, of the
// boundary, and of a KV store, whose scope stands where a tenant would. Rust opens the same wraps in a restore.
func TestTheWrapVectorsOpenWithTheContextOfKey(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/testdata/key/pair-wrap-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys []struct {
			Name    string `json:"name"`
			Seed    string `json:"mlkem1024_seed"`
			Private string `json:"p384_private"`
		} `json:"keys"`
		Wraps []struct {
			Name      string `json:"name"`
			Key       string `json:"key"`
			Maker     string `json:"maker"`
			Boundary  string `json:"boundary"`
			Recipient string `json:"recipient"`
			Enc       string `json:"enc"`
			Wrapped   string `json:"wrapped"`
			DataKey   string `json:"data_key"`
		} `json:"wraps"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pairs := map[string]*wrap.PairPrivate{}
	for _, k := range v.Keys {
		half, err := ecdh.P384().NewPrivateKey(unhex(t, k.Private))
		if err != nil {
			t.Fatal(err)
		}
		if pairs[k.Name], err = wrap.NewPairPrivate(unhex(t, k.Seed), half.PublicKey(), wrap.SoftwareAgree(half)); err != nil {
			t.Fatal(err)
		}
	}
	refs := map[string]keyRef{
		"tenant":   {tenant: "acme", purpose: "data", generation: 1},
		"boundary": {purpose: "chain", generation: 7},
		"kv-store": {store: "team", purpose: secretPurpose, generation: 202612},
	}
	opened := 0
	for _, w := range v.Wraps {
		ref, ok := refs[w.Name]
		if !ok { // the key of an archive, which key@ does not open
			continue
		}
		s := &Server{cfg: Config{Boundary: w.Boundary}}
		s.pair, s.pairLabel = pairs[w.Key], w.Recipient
		maker := pairs[w.Maker].Public()
		got, err := s.unwrap(context.Background(), ref, maker.Label(), maker, &keyv2alpha1.DataKeyWrap{Purpose: ref.purpose, Generation: ref.generation,
			Recipient: w.Recipient, Maker: maker.Label(), Form: wrap.PairForm, EphemeralPublic: unhex(t, w.Enc), WrappedKey: unhex(t, w.Wrapped)})
		if err != nil || !bytes.Equal(got, unhex(t, w.DataKey)) {
			t.Errorf("the wrap %s does not open with the context of key@: %v", w.Name, err)
		}
		opened++
	}
	if opened != len(refs) {
		t.Fatalf("%d wraps of the vectors were opened, want %d", opened, len(refs))
	}
}
