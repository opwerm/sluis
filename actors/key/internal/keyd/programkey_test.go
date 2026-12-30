//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base32"
	"fmt"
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

const programPhotos = "photos.root"

// programID is the id of a value of a program: the name of the key and the hash of the address the program gave.
func programID(key, address string) string {
	h := sha512.Sum384([]byte(address))
	return key + "." + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:]))
}

func programRef(key string, generation uint32) keyRef {
	return keyRef{purpose: programPurpose, generation: generation, program: key}
}

func sealProgram(n *node, id string, pt, grant []byte) ([]byte, error) {
	return seal1(n.client("programs"), programPurpose, programKind, "", id, pt, grant)
}

func openProgram(n *node, id string, env, grant []byte) ([]byte, error) {
	return open1(n.client("programs"), programPurpose, programKind, "", id, env, grant)
}

// programGeneration is the generation of an envelope of the purpose program.
func programGeneration(t *testing.T, env []byte) uint32 {
	t.Helper()
	h, err := envelope.ParseHeader(env)
	if err != nil {
		t.Fatal(err)
	}
	if h.Purpose != envelope.CodeProgram {
		t.Fatalf("the envelope has the purpose code %d, want the one of program", h.Purpose)
	}
	return h.Generation
}

// newProgramGeneration makes a generation of the key of a program. No call of key@ does it yet.
func newProgramGeneration(t *testing.T, n *node, key string, generation uint32) {
	t.Helper()
	if err := n.srv.withKey(context.Background(), programRef(key, generation), true, func([]byte) error { return nil }); err != nil {
		t.Fatalf("make generation %d of %s: %v", generation, key, err)
	}
}

// verifies: REQ-KEYS-308, REQ-KEYS-310
// key@ uses the key of a program only under a grant that names exactly that key, for the caller and for the operation. Every other
// grant is refused, for a seal and for an open, before the key exists and after, and no refused call makes a key. The audit fact
// of the refusal names the key.
func TestAProgramsKeyIsUsedOnlyUnderAGrantThatNamesIt(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	id := programID(programPhotos, "a")
	good := n.programGrant("programs", []string{programPhotos}, sealOpen, time.Minute)
	two := func(change func(*typev2alpha1.Grant)) []byte {
		g := grantProto("programs", nil, e.clock.now(), time.Minute)
		g.ProgramKeys = []string{programPhotos}
		change(g)
		return sealGrantUnchecked(t, n, g)
	}
	bad := []struct {
		name         string
		grant        []byte
		seals, opens bool // what the grant is good for
	}{
		{name: "no grant"},
		{name: "another key of the program", grant: n.programGrant("programs", []string{"photos.index"}, sealOpen, time.Minute)},
		{name: "the key of another program", grant: n.programGrant("programs", []string{"music.root"}, sealOpen, time.Minute)},
		{name: "a longer name", grant: n.programGrant("programs", []string{"photos.root2", "photos2.root"}, sealOpen, time.Minute)},
		{name: "a KV store of the program's name", grant: n.storeGrant("programs", []string{"photos", "root"}, sealOpen, time.Minute)},
		{name: "a tenant of the program's name", grant: n.grant("programs", []string{"photos"}, sealOpen, time.Minute)},
		{name: "every tenant", grant: n.grant("programs", []string{"*"}, sealOpen, time.Minute)},
		{name: "another holder", grant: n.programGrant("kv", []string{programPhotos}, sealOpen, time.Minute)},
		{name: "open only", grant: n.programGrant("programs", []string{programPhotos}, []string{"open"}, time.Minute), opens: true},
		{name: "seal only", grant: n.programGrant("programs", []string{programPhotos}, []string{"seal"}, time.Minute), seals: true},
		{name: "expired", grant: n.programGrant("programs", []string{programPhotos}, sealOpen, time.Second)},
		// SealGrant makes none of the next: a grant that names two of the three is good for none.
		{name: "the key and every tenant", grant: two(func(g *typev2alpha1.Grant) { g.Tenants = []string{"*"} })},
		{name: "the key and a KV store", grant: two(func(g *typev2alpha1.Grant) { g.Stores = []string{"photos"} })},
		{name: "another installation", grant: two(func(g *typev2alpha1.Grant) { g.Boundary = "elsewhere" })},
		{name: "every key of the program", grant: two(func(g *typev2alpha1.Grant) { g.ProgramKeys = []string{"photos.*", "photos", "*"} })},
		{name: "bytes that are no grant", grant: []byte("not a grant at all, only some text that is long enough")},
	}
	e.clock.advance(2 * time.Second)

	for _, c := range bad {
		if c.seals {
			continue
		}
		_, err := sealProgram(n, id, []byte("x"), c.grant)
		wantRefusalNamed(t, "seal, "+c.name, err, connect.CodePermissionDenied, "grant")
	}
	if got := wrapPurposes(t, e)[""]; len(got) != 1 || got[0] != "grant" {
		t.Fatalf("after the refused seals the boundary has the keys %v, want grant only", got)
	}
	env, err := sealProgram(n, id, []byte("a value"), good)
	if err != nil {
		t.Fatalf("Seal under a grant that names the key: %v", err)
	}
	if pt, err := openProgram(n, id, env, good); err != nil || string(pt) != "a value" {
		t.Fatalf("Open under a grant that names the key: %q, %v", pt, err)
	}
	if g := programGeneration(t, env); g != 1 {
		t.Errorf("the first key is generation %d, want 1", g)
	}
	for _, c := range bad {
		if !c.seals {
			_, err := sealProgram(n, id, []byte("x"), c.grant)
			wantRefusalNamed(t, "seal with a key there, "+c.name, err, connect.CodePermissionDenied, "grant")
		}
		if !c.opens {
			_, err := openProgram(n, id, env, c.grant)
			wantRefusalNamed(t, "open, "+c.name, err, connect.CodePermissionDenied, "grant")
		}
	}
	refusals, made := 0, map[string]int{}
	for _, ev := range n.audit.all() {
		if ev.Fields["purpose"] != programPurpose {
			if _, ok := ev.Fields["program_key"]; ok {
				t.Errorf("the fact %s names a key of a program: %v", ev.Action, ev.Fields)
			}
			continue
		}
		if ev.Fields["program_key"] != programPhotos || ev.Tenant != "" {
			t.Errorf("the fact %s: tenant %q, members %v; want no tenant and the name of the key", ev.Action, ev.Tenant, ev.Fields)
		}
		if _, ok := ev.Fields["kv_store"]; ok {
			t.Errorf("the fact %s names a KV store: %v", ev.Action, ev.Fields)
		}
		if _, err := ToAudit(ev); err != nil {
			t.Errorf("the fact %s cannot be sent: %v", ev.Action, err)
		}
		if ev.Action == ActionRefuse {
			refusals++
			if ev.Reason != reasonGrant {
				t.Errorf("a refusal for %q, want grant", ev.Reason)
			}
			continue
		}
		made[ev.Action]++
	}
	if refusals == 0 || made[ActionDataKeyMake] != 1 || made[ActionWrapWrite] == 0 {
		t.Errorf("%d refusals and the facts %v, want some, one key made and its wraps", refusals, made)
	}
}

// verifies: REQ-KEYS-308
// The other direction: a grant that names the key of a program seals and opens nothing of a tenant and nothing of a KV store,
// and makes no first key of either.
func TestAGrantForAProgramsKeyOpensNothingElse(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	tenants := n.grant("session", []string{"photos"}, sealOpen, time.Minute)
	person, err := seal1(n.client("session"), "data", "person", "photos", vecID, []byte("a person"), tenants)
	if err != nil {
		t.Fatal(err)
	}
	stores := n.storeGrant("kv", []string{"photos"}, sealOpen, time.Minute)
	value, err := seal1(n.client("kv"), "secret", "kv-version", "", "photos.abc234.1", []byte("a value"), stores)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{programPhotos, "photos.photos"}
	bySession, byKv := n.programGrant("session", names, sealOpen, time.Minute), n.programGrant("kv", names, sealOpen, time.Minute)
	before := e.store.wrapWriteCount()
	for name, call := range map[string]func() error{
		"open of a tenant's data": func() error {
			_, err := open1(n.client("session"), "data", "person", "photos", vecID, person, bySession)
			return err
		},
		"seal of a tenant's data": func() error {
			_, err := seal1(n.client("session"), "data", "person", "photos", vecID, []byte("x"), bySession)
			return err
		},
		"the first chain key of a tenant": func() error {
			_, err := seal1(n.client("session"), "chain", "session-chain", "photos", vecID, []byte("x"), bySession)
			return err
		},
		"open of a store's value": func() error {
			_, err := open1(n.client("kv"), "secret", "kv-version", "", "photos.abc234.1", value, byKv)
			return err
		},
		"the first key of a store": func() error {
			_, err := seal1(n.client("kv"), "secret", "kv-version", "", "root.abc234.1", []byte("x"), byKv)
			return err
		},
	} {
		wantRefusalNamed(t, name, call(), connect.CodePermissionDenied, "grant")
	}
	if e.store.wrapWriteCount() != before {
		t.Error("a refused call made a key")
	}
}

// verifies: REQ-KEYS-308
// SealGrant takes a grant for tenants, for KV stores or for keys of programs, and never for two of them; at most 64 keys, each once
// and each the whole name of a key, with no name for every key, and only the operations seal and open.
func TestSealGrantLimitsTheProgramKeysOfAGrant(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	names := func(k int) []string {
		var out []string
		for i := range k {
			out = append(out, fmt.Sprintf("photos.k%d", i))
		}
		return out
	}
	const at = "grant.program_keys"
	long := strings.Repeat("a", 32)
	for _, c := range []struct {
		name                  string
		tenants, stores, keys []string
		ops                   []string
		path                  string // "" is a grant that is sealed
	}{
		{name: "one key", keys: []string{programPhotos}},
		{name: "every sign and the longest name", keys: []string{"_a-9.-0_", long + "." + long}},
		{name: "64 keys", keys: names(64)},
		{name: "no operation", keys: []string{programPhotos}, ops: []string{}},
		{name: "65 keys", keys: names(65), path: at},
		{name: "a tenant and a key", tenants: []string{"acme"}, keys: []string{programPhotos}, path: at},
		{name: "every tenant and a key", tenants: []string{"*"}, keys: []string{programPhotos}, path: at},
		{name: "a KV store and a key", stores: []string{"team"}, keys: []string{programPhotos}, path: at},
		{name: "all three", tenants: []string{"acme"}, stores: []string{"team"}, keys: []string{programPhotos}, path: at},
		{name: "a key twice", keys: []string{programPhotos, programPhotos}, path: at},
		{name: "every key", keys: []string{"*"}, path: at},
		{name: "every key of a program", keys: []string{"photos.*"}, path: at},
		{name: "a program alone", keys: []string{"photos"}, path: at},
		{name: "an empty name", keys: []string{""}, path: at},
		{name: "one good and one bad", keys: []string{programPhotos, "photos"}, path: at},
		{name: "mac", keys: []string{programPhotos}, ops: []string{"open", "mac"}, path: "grant.key_ops"},
		{name: "sign", keys: []string{programPhotos}, ops: []string{"sign"}, path: "grant.key_ops"},
	} {
		g := grantProto("programs", c.tenants, e.clock.now(), time.Minute)
		g.Stores, g.ProgramKeys, g.KeyOps = c.stores, c.keys, c.ops
		if c.ops == nil {
			g.KeyOps = sealOpen
		}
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

// verifies: REQ-KEYS-309
// Each key of a program is a key of its own. A value does not open as the value of another key, of the same program or of another,
// nor at another address of its own key, and it is no value of a KV store. The wrap of one key, copied to the id of another,
// does not open there.
func TestAProgramHasItsOwnKeysAndAValueCannotBeMoved(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	all := []string{programPhotos, "photos.index", "music.root", "music.spare"}
	grant := n.programGrant("programs", all, sealOpen, time.Minute)
	id := programID(programPhotos, "a")
	env, err := sealProgram(n, id, []byte("a value"), grant)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range all[1:3] {
		if _, err := sealProgram(n, programID(k, "a"), []byte("x"), grant); err != nil {
			t.Fatal(err)
		}
	}
	keys := recoverKeys(t, e, n)
	seen := map[string]string{}
	for _, k := range all[:3] {
		key := keys[programRef(k, 1)]
		if len(key) != 32 {
			t.Fatalf("%s has no key", k)
		}
		if other, ok := seen[string(key)]; ok {
			t.Fatalf("%s and %s have one key", k, other)
		}
		seen[string(key)] = k
	}
	moved := map[string]string{
		"another key of the program": programID("photos.index", "a"),
		"another program":            programID("music.root", "a"),
		"another address":            programID(programPhotos, "b"),
	}
	for name, to := range moved {
		_, err := openProgram(n, to, env, grant)
		wantRefusalNamed(t, "a value moved to "+name, err, connect.CodePermissionDenied, "open")
		// The address is bound on its own, and not only through the key.
		if _, err := envelope.Open(keys[programRef(programPhotos, 1)], env, envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: programKind, ID: to}); err == nil {
			t.Errorf("the envelope opens at %s under the same key", name)
		}
	}
	if pt, err := envelope.Open(keys[programRef(programPhotos, 1)], env, envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: programKind, ID: id}); err != nil || string(pt) != "a value" {
		t.Fatalf("the recovered key does not open its value: %v", err)
	}
	// Under the purpose of a KV store, at an address that one can have, and the other way round.
	kvGrant := n.storeGrant("kv", []string{"photos"}, sealOpen, time.Minute)
	kvEnv, err := seal1(n.client("kv"), "secret", "kv-secret", "", "photos.abc234", []byte("x"), kvGrant)
	if err != nil {
		t.Fatal(err)
	}
	_, err = open1(n.client("kv"), "secret", "kv-secret", "", "photos.abc234", env, kvGrant)
	wantRefusalNamed(t, "a program's value as a store's", err, connect.CodePermissionDenied, "open")
	_, err = openProgram(n, id, kvEnv, grant)
	wantRefusalNamed(t, "a store's value as a program's", err, connect.CodePermissionDenied, "open")

	// A wrap copied to a key that has none yet, by one who can write to the store.
	w := &keyv2alpha1.DataKeyWrap{}
	e.store.mu.Lock()
	err = proto.Unmarshal(e.store.items["|data-key-wrap|"+wrapID(programRef(programPhotos, 1), n.srv.pairLabel, n.srv.pairLabel)].GetValue(), w)
	e.store.mu.Unlock()
	if err != nil || w.GetPurpose() != programPurpose {
		t.Fatalf("no wrap of %s: %v", programPhotos, err)
	}
	e.store.put("data-key-wrap", "", wrapID(programRef("music.spare", 1), n.srv.pairLabel, n.srv.pairLabel), w)
	_, err = sealProgram(n, programID("music.spare", "a"), []byte("x"), grant)
	wantRefusalNamed(t, "a seal under the wrap of another key", err, connect.CodeUnavailable, "wrap")
}

// verifies: REQ-KEYS-307
// The rule of the purpose: programs alone, in the scope of a program's key, to seal and to open. programs has no other data key that
// seals, and kv none of a program's.
func TestTheProgramPurposeIsOfTheActorProgramsAlone(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	id := programID(programPhotos, "a")
	env, err := sealProgram(n, id, []byte("x"), n.programGrant("programs", []string{programPhotos}, sealOpen, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range registry.Actors() {
		for _, op := range []string{"seal", "open", "mac", "sign", "public-key", "wrap", "unwrap"} {
			want := act.Name == "programs" && (op == "seal" || op == "open")
			if got := registry.KeyAllows(act.Name, registry.ScopeProgramKey, programPurpose, op); got != want {
				t.Errorf("registry: %s %s program = %v, want %v", act.Name, op, got, want)
			}
			for _, scope := range []string{registry.ScopeBoundary, registry.ScopeTenant, registry.ScopeKvStore} {
				if registry.KeyAllows(act.Name, scope, programPurpose, op) {
					t.Errorf("registry: %s %s program in the scope %s, which has no such key", act.Name, op, scope)
				}
			}
		}
	}
	refused := 0
	for _, actor := range registry.CallersOf("key") {
		// The key of a program makes no keyed hash, for programs or for anyone.
		_, err := n.client(actor).Mac(context.Background(), connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: programPurpose, Label: "l", Input: []byte("x")}))
		wantRefusalNamed(t, actor+" Mac", err, connect.CodeInvalidArgument, "purpose")
		if actor == "programs" {
			continue
		}
		g := n.programGrant(actor, []string{programPhotos}, sealOpen, time.Minute)
		_, err = seal1(n.client(actor), programPurpose, programKind, "", id, []byte("x"), g)
		wantRefusalNamed(t, actor+" seals", err, connect.CodePermissionDenied, "rule")
		_, err = open1(n.client(actor), programPurpose, programKind, "", id, env, g)
		wantRefusalNamed(t, actor+" opens", err, connect.CodePermissionDenied, "rule")
		refused++
	}
	if refused == 0 {
		t.Fatal("the sweep refused no call: it checked nothing")
	}
	for _, c := range []struct {
		purpose, kind, tenant, id string
		grant                     []byte
	}{
		{"secret", "kv-secret", "", kvMeta, n.storeGrant("programs", []string{"team"}, sealOpen, time.Minute)},
		{"secret", "kv-version", "", kvOne, n.storeGrant("programs", []string{"team"}, sealOpen, time.Minute)},
		{"data", "person", "acme", vecID, n.grant("programs", []string{"acme"}, sealOpen, time.Minute)},
		{"data", "enrolment-token", "", vecID, nil},
		{"evidence", "evidence", "acme", vecID, n.grant("programs", []string{"acme"}, sealOpen, time.Minute)},
		{"credential", "staff-passkey", "acme", vecID, n.grant("programs", []string{"acme"}, sealOpen, time.Minute)},
		{"cookie", "cookie", "", vecID, nil},
	} {
		_, err := seal1(n.client("programs"), c.purpose, c.kind, c.tenant, c.id, []byte("x"), c.grant)
		wantRefusalNamed(t, "programs seals under "+c.purpose, err, connect.CodePermissionDenied, "rule")
		_, err = open1(n.client("programs"), c.purpose, c.kind, c.tenant, c.id, env, c.grant)
		wantRefusalNamed(t, "programs opens under "+c.purpose, err, connect.CodePermissionDenied, "rule")
	}
}

// verifies: REQ-KEYS-309
// The purpose seals at the addresses of the kind program-key and at no other, that kind is sealed under no other purpose, and an
// address that does not name a key and a whole SHA-384 is refused, so the key that the grant is checked for is never in doubt.
func TestTheAddressOfAProgramsValueNamesItsKey(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.programGrant("programs", []string{programPhotos}, sealOpen, time.Minute)
	good := programID(programPhotos, "a")
	hash := good[len(programPhotos)+1:]
	if len(hash) != 77 {
		t.Fatalf("a SHA-384 is %d characters of base32, want 77", len(hash))
	}
	env, err := sealProgram(n, good, []byte("x"), grant)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ kind, tenant, id, reason string }{
		{"person", "", good, "address"},
		{"kv-secret", "", good, "address"},
		{"kv-secret", "", kvMeta, "address"},
		{"kv-version", "", kvOne, "address"},
		{programKind, "acme", good, "tenant"},
		{programKind, "", "", "address"},
		{programKind, "", hash, "address"},
		{programKind, "", programPhotos, "address"},
		{programKind, "", programPhotos + ".", "address"},
		{programKind, "", "photos." + hash, "address"},
		{programKind, "", ".root." + hash, "address"},
		{programKind, "", "photos.." + hash, "address"},
		{programKind, "", "photos.root.x." + hash, "address"},
		{programKind, "", "-.root." + hash, "address"},
		{programKind, "", "photos.-." + hash, "address"},
		{programKind, "", "Photos.root." + hash, "address"},
		{programKind, "", "photos.ro*t." + hash, "address"},
		{programKind, "", strings.Repeat("a", 33) + ".root." + hash, "address"},
		{programKind, "", "photos." + strings.Repeat("a", 33) + "." + hash, "address"},
		{programKind, "", "photos/root." + hash, "address"},
		{programKind, "", "photos.root/" + hash, "address"},
		{programKind, "", good[:len(good)-1], "address"},
		{programKind, "", good + "a", "address"},
		{programKind, "", programPhotos + "." + strings.ToUpper(hash), "address"},
		{programKind, "", good[:len(good)-1] + "1", "address"}, // 1, 8 and 9 are not base32
		{programKind, "", good[:len(good)-1] + "=", "address"},
		{programKind, "", good + "\n", "address"},
		{programKind, "", good + ".1", "address"},
	} {
		name := fmt.Sprintf("%s %q %q", c.kind, c.tenant, c.id)
		_, err := seal1(n.client("programs"), programPurpose, c.kind, c.tenant, c.id, []byte("x"), grant)
		wantRefusalNamed(t, "seal "+name, err, connect.CodeInvalidArgument, c.reason)
		_, err = open1(n.client("programs"), programPurpose, c.kind, c.tenant, c.id, env, grant)
		wantRefusalNamed(t, "open "+name, err, connect.CodeInvalidArgument, c.reason)
	}
	// The kind under another purpose, by actors that may use it.
	for _, c := range []struct {
		actor, purpose, tenant string
		grant                  []byte
	}{
		{"exchange", "data", "", nil},
		{"session", "data", "acme", n.grant("session", []string{"acme"}, sealOpen, time.Minute)},
		{"kv", "secret", "", n.storeGrant("kv", []string{"photos"}, sealOpen, time.Minute)},
		{"session", "cookie", "", nil},
	} {
		_, err := seal1(n.client(c.actor), c.purpose, programKind, c.tenant, good, []byte("x"), c.grant)
		wantRefusalNamed(t, programKind+" sealed under "+c.purpose, err, connect.CodeInvalidArgument, "address")
		_, err = open1(n.client(c.actor), c.purpose, programKind, c.tenant, good, env, c.grant)
		wantRefusalNamed(t, programKind+" opened under "+c.purpose, err, connect.CodeInvalidArgument, "address")
	}
}

// verifies: REQ-KEYS-310
// An Open makes no key: not of a name that has none, also under a grant that names it, and not in place of one whose wraps are gone.
func TestAnOpenMakesNoKeyOfAProgram(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.programGrant("programs", []string{programPhotos, "photos.index"}, sealOpen, time.Minute)
	id := programID(programPhotos, "a")
	env, err := sealProgram(n, id, []byte("x"), grant)
	if err != nil {
		t.Fatal(err)
	}
	before := e.store.wrapWriteCount()
	_, err = openProgram(n, programID("photos.index", "a"), env, grant)
	wantRefusalNamed(t, "open under a key that does not exist", err, connect.CodePermissionDenied, "open")
	e.store.mu.Lock()
	for k := range e.store.items {
		if strings.HasPrefix(k, "|data-key-wrap|program/"+programPhotos+"/") {
			delete(e.store.items, k)
		}
	}
	e.store.mu.Unlock()
	if err := n.srv.Rewrap(context.Background()); err != nil { // the pass takes the key out of the cache
		t.Fatal(err)
	}
	_, err = openProgram(n, id, env, grant)
	wantRefusalNamed(t, "open under a key whose wraps are gone", err, connect.CodePermissionDenied, "open")
	if e.store.wrapWriteCount() != before {
		t.Error("an Open made a key")
	}
}

// verifies: REQ-KEYS-315
// A node that has no wrap of a key which exists answers unavailable with the reason wrap, for an open and for a seal, and not that the value
// does not open: another node gives it the wrap in its next pass, and then it opens the value.
func TestANodeWithoutAWrapOfAProgramsKeyIsUnavailable(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	id := programID(programPhotos, "a")
	grant := a.programGrant("programs", []string{programPhotos}, sealOpen, time.Minute)
	env, err := sealProgram(a, id, []byte("a value"), grant)
	if err != nil {
		t.Fatal(err)
	}
	b := e.startedNode(nodeOpts{name: "node-2"})
	// Both nodes hold the grant key, so what node-2 misses is the wrap of the program's key alone.
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.store.mu.Lock()
	for _, maker := range []*node{a, b} {
		delete(e.store.items, "|data-key-wrap|"+wrapID(programRef(programPhotos, 1), b.srv.pairLabel, maker.srv.pairLabel))
	}
	e.store.mu.Unlock()
	before := e.store.wrapWriteCount()
	_, err = openProgram(b, id, env, grant)
	wantRefusalNamed(t, "open", err, connect.CodeUnavailable, "wrap")
	_, err = sealProgram(b, id, []byte("x"), grant)
	wantRefusalNamed(t, "seal", err, connect.CodeUnavailable, "wrap")
	if e.store.wrapWriteCount() != before {
		t.Error("the node made a second key")
	}
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pt, err := openProgram(b, id, env, grant); err != nil || string(pt) != "a value" {
		t.Fatalf("after the pass of the other node: %q, %v", pt, err)
	}
}

// The key of a program can have generations, as the key of a KV store has. A seal uses the newest that has a wrap, an open the one
// that the value names, and the new generation of one key changes nothing for another, nor for a KV store.
func TestASealUsesTheNewestGenerationOfAProgramsKey(t *testing.T) {
	e := newTestEnv(t, "development")
	a, _ := e.spiedNode("node-1")
	b, _ := e.spiedNode("node-2")
	keys := []string{programPhotos, "photos.index"}
	grant := a.programGrant("programs", keys, sealOpen, time.Minute)
	seal := func(n *node, key string) []byte {
		t.Helper()
		env, err := sealProgram(n, programID(key, "a"), []byte("value"), grant)
		if err != nil {
			t.Fatalf("Seal under %s: %v", key, err)
		}
		return env
	}
	old := seal(a, programPhotos)
	seal(a, "photos.index")
	stores := a.storeGrant("kv", []string{"photos"}, sealOpen, time.Minute)
	if _, err := seal1(a.client("kv"), "secret", "kv-version", "", "photos.abc234.1", []byte("x"), stores); err != nil {
		t.Fatal(err)
	}
	newProgramGeneration(t, a, programPhotos, 2)
	for _, n := range []*node{a, b} {
		if err := n.srv.Rewrap(context.Background()); err != nil {
			t.Fatal(err)
		}
		fresh := seal(n, programPhotos)
		if g := programGeneration(t, fresh); g != 2 {
			t.Errorf("a seal uses generation %d, want the newest, 2", g)
		}
		if g := programGeneration(t, seal(n, "photos.index")); g != 1 {
			t.Errorf("the other key is at generation %d, want 1", g)
		}
		env, err := seal1(n.client("kv"), "secret", "kv-version", "", "photos.abc234.1", []byte("x"), stores)
		if err != nil || generationIn(t, env) != 1 {
			t.Errorf("the KV store of the program's name: %v, want generation 1", err)
		}
		for _, env := range [][]byte{old, fresh} {
			if pt, err := openProgram(n, programID(programPhotos, "a"), env, grant); err != nil || string(pt) != "value" {
				t.Errorf("generation %d does not open: %q, %v", programGeneration(t, env), pt, err)
			}
		}
	}
	forged := bytes.Clone(old)
	forged[5] = 9
	_, err := openProgram(b, programID(programPhotos, "a"), forged, grant)
	wantRefusalNamed(t, "a generation that does not exist", err, connect.CodePermissionDenied, "open")

	// With no pass, a node learns of a new generation from the wraps when what it remembers is past the time to live of a key.
	newProgramGeneration(t, a, programPhotos, 3)
	e.clock.advance(b.srv.cache.ttl + time.Second)
	grant = a.programGrant("programs", keys, sealOpen, time.Minute)
	if g := programGeneration(t, seal(b, programPhotos)); g != 3 {
		t.Errorf("after the time to live a seal uses generation %d, want 3", g)
	}
}

// The id of a wrap has the name of the key for the purpose program, and what the wrap is bound to has it in the place of the
// tenant. What is stored under these texts must open for ever.
func TestTheWrapOfAProgramsKey(t *testing.T) {
	ref, of, ok := parseWrapID("program/photos.root/2/r/m")
	if !ok || ref != programRef(programPhotos, 2) || of != (ends{"r", "m"}) || wrapID(ref, "r", "m") != "program/photos.root/2/r/m" {
		t.Errorf("parseWrapID = %+v, %q, %v", ref, of, ok)
	}
	if ref, of, ok := parseWrapID("program/photos.root/2"); !ok || ref != programRef(programPhotos, 2) || of != (ends{}) || keyItemID(ref) != "program/photos.root/2" {
		t.Errorf("the item of the key: %+v, %q, %v", ref, of, ok)
	}
	for _, id := range []string{
		"program/2/r", "program/photos/2/r", "program//2/r", "program/photos./2/r", "program/.root/2/r", "program/photos.root.x/2/r", "program/-.root/2/r",
		"program/photos.-/2/r", "program/photos.root/x/r", "program/photos.root/2/r/m/x", "program/photos.root/02/r/m", "program/photos.root/2/r/", "program/photos.root/2//m", "program/photos.root", "program", "secret/photos.root/1/r", "data/photos.root/1/r",
	} {
		if ref, _, ok := parseWrapID(id); ok {
			t.Errorf("parseWrapID(%q) = %+v, want none", id, ref)
		}
	}
	for _, name := range []string{"a.b", "-a.b-", "_._", strings.Repeat("a", 32) + "." + strings.Repeat("b", 32)} {
		if !validProgramKey(name) || !programKeysOK([]string{name}) {
			t.Errorf("the name %q is refused", name)
		}
	}
	for _, name := range []string{"", ".", "a", "a.", ".b", "a.b.c", "-.b", "a.-", "A.b", "a.b\n", "a b.c", "a/b.c", strings.Repeat("a", 33) + ".b", "a." + strings.Repeat("b", 33)} {
		if validProgramKey(name) || programKeysOK([]string{name}) {
			t.Errorf("the name %q is taken", name)
		}
	}
	if code, ok := envelope.Code(programPurpose); !ok || code != 0x08 {
		t.Errorf("the code of program is %#x, want 0x08", code)
	}
	if tenantFits(programPurpose, "photos") {
		t.Error("a tenant may have a key of the purpose program")
	}

	e := newTestEnv(t, "development")
	s, ctx := e.startedNode(nodeOpts{}).srv, context.Background()
	dk := make([]byte, wrap.DataKeyLen)
	if _, err := rand.Read(dk); err != nil {
		t.Fatal(err)
	}
	enc, wrapped, err := wrap.SealPair(ctx, s.wrapContext(programRef(programPhotos, 1), s.pairLabel), s.pair, s.pair.Public(), dk)
	if err != nil {
		t.Fatal(err)
	}
	own := wrap.Context{Boundary: testBoundary, Tenant: programPhotos, Purpose: "program", Generation: 1, Recipient: s.pairLabel}
	if got, err := wrap.OpenPair(ctx, own, s.pair, s.pair.Public(), enc, wrapped); err != nil || !bytes.Equal(got, dk) {
		t.Fatalf("the wrap does not open with the name of the key as its scope: %v", err)
	}
	for what, ref := range map[string]keyRef{
		"another key of the program": programRef("photos.index", 1),
		"another program":            programRef("music.root", 1),
		"another generation":         programRef(programPhotos, 2),
		"no key":                     {purpose: programPurpose, generation: 1},
		"a KV store of the name":     {purpose: secretPurpose, generation: 1, store: programPhotos},
		"a tenant of the name":       {purpose: "data", generation: 1, tenant: programPhotos},
		"the boundary's data key":    {purpose: "data", generation: 1},
	} {
		if _, err := wrap.OpenPair(ctx, s.wrapContext(ref, s.pairLabel), s.pair, s.pair.Public(), enc, wrapped); err == nil {
			t.Errorf("the wrap opened as that of %s", what)
		}
	}
	held := &keyv2alpha1.DataKeyWrap{Purpose: programPurpose, Generation: 1, Recipient: s.pairLabel, Maker: s.pairLabel, Form: wrap.PairForm, EphemeralPublic: enc, WrappedKey: wrapped}
	if got, err := s.unwrap(ctx, programRef(programPhotos, 1), s.pairLabel, s.pair.Public(), held); err != nil || !bytes.Equal(got, dk) {
		t.Errorf("key@ does not open the wrap: %v", err)
	}
	_, err = s.unwrap(ctx, keyRef{purpose: programPurpose, generation: 1, tenant: "photos", program: programPhotos}, s.pairLabel, s.pair.Public(), held)
	if err == nil || !strings.Contains(err.Error(), "address") {
		t.Errorf("the wrap at a tenant's address: %v, want a refusal for the address", err)
	}
}
