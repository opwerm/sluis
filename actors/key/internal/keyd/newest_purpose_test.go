package keyd

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"

	"sluis.id/actors/key/internal/envelope"
)

// sealingKey is one data key that seals, and how a test seals and opens under it.
type sealingKey struct {
	purpose, tenant, kind, actor string
	opener                       string // the actor that opens, when it is not the one that seals
}

func (k sealingKey) String() string {
	if k.tenant == "" {
		return k.purpose
	}
	return k.purpose + " of " + k.tenant
}

func (k sealingKey) ref(generation uint32) keyRef {
	return keyRef{tenant: k.tenant, purpose: k.purpose, generation: generation}
}

// sealingKeys are the data keys that seal at their newest generation, those of a store and of a program aside (generations_test.go):
// the boundary's, and each kind of a tenant's.
var sealingKeys = []sealingKey{
	{purpose: "grant", actor: "policy"},
	{purpose: "cookie", kind: "cookie", actor: "session"},
	{purpose: "data", kind: "enrolment-token", actor: "exchange"},
	{purpose: "chain", tenant: "acme", kind: "session-chain", actor: "session"},
	{purpose: "data", tenant: "acme", kind: "person", actor: "session"},
	{purpose: "credential", tenant: "acme", kind: "staff-passkey", actor: "session"},
	{purpose: "evidence", tenant: "acme", kind: "usage", actor: "writer", opener: "indexer"},
}

// seal seals a value as the actor of the key does, with a grant where the tenant's key asks for one.
func (k sealingKey) seal(t *testing.T, n *node) ([]byte, error) {
	t.Helper()
	if k.purpose == "grant" {
		g := grantProto("session", []string{"acme"}, n.e.clock.now(), time.Minute)
		res, err := n.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
		if err != nil {
			return nil, err
		}
		return res.Msg.GetSealedGrant(), nil
	}
	var grant []byte
	if k.tenant != "" {
		grant = n.grant(k.actor, []string{k.tenant}, []string{"seal", "open"}, time.Minute)
	}
	return seal1(n.client(k.actor), k.purpose, k.kind, k.tenant, "s1", []byte("value"), grant)
}

// generation is the generation that the sealed value names. A sealed grant has the length of its id and the id before the envelope.
func (k sealingKey) generation(t *testing.T, sealed []byte) uint32 {
	t.Helper()
	if k.purpose == "grant" {
		sealed = sealed[2+int(sealed[0])<<8+int(sealed[1]):]
	}
	h, err := envelope.ParseHeader(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return h.Generation
}

func (k sealingKey) open(t *testing.T, n *node, sealed []byte) error {
	t.Helper()
	if k.purpose == "grant" {
		_, err := n.client("store").OpenGrant(context.Background(), connect.NewRequest(&keyv2alpha1.OpenGrantRequest{SealedGrant: sealed}))
		return err
	}
	actor := k.actor
	if k.opener != "" {
		actor = k.opener
	}
	var grant []byte
	if k.tenant != "" {
		grant = n.grant(actor, []string{k.tenant}, []string{"open"}, time.Minute)
	}
	pt, err := open1(n.client(actor), k.purpose, k.kind, k.tenant, "s1", sealed, grant)
	if err == nil && string(pt) != "value" {
		return fmt.Errorf("opened %q", pt)
	}
	return err
}

// sealsAt seals on each node and says when one is not at the generation.
func (k sealingKey) sealsAt(t *testing.T, when string, want uint32, nodes ...*node) (sealed []byte) {
	t.Helper()
	for _, n := range nodes {
		got, err := k.seal(t, n)
		if err != nil {
			t.Fatalf("%s, %s, %s: %v", k, when, n.srv.cfg.Node, err)
		}
		if g := k.generation(t, got); g != want {
			t.Errorf("%s, %s, %s: a seal at generation %d, want %d", k, when, n.srv.cfg.Node, g, want)
		}
		sealed = got
	}
	return sealed
}

// makeGeneration makes a generation of a data key with a wrap for every recipient, as a rotation does.
func makeGeneration(t *testing.T, n *node, ref keyRef) {
	t.Helper()
	if _, err := n.use(ref); err != nil {
		t.Fatalf("make generation %d of %s %q: %v", ref.generation, ref.purpose, ref.tenant, err)
	}
}

// A second generation is made on one node. A node that looks seals under it, the other one does too after one pass, and what was
// sealed under the first one still opens on both.
//
// verifies: REQ-KEYS-378
func TestAKeySealsAtItsNewestGeneration(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
			first := k.sealsAt(t, "the first generation", 1, a, b)
			makeGeneration(t, a, k.ref(2))
			runPass(t, a)
			runPass(t, b)
			second := k.sealsAt(t, "after one pass", 2, a, b)
			for _, n := range []*node{b, a.restarted()} {
				for _, v := range [][]byte{first, second} {
					if err := k.open(t, n, v); err != nil {
						t.Errorf("%s: a value of generation %d: %v", n.srv.cfg.Node, k.generation(t, v), err)
					}
				}
			}
		})
	}
}

// The newest generation is used and then its items are gone, the first one still there. No node makes it again, and a seal is
// refused.
//
// verifies: REQ-KEYS-378
// verifies: REQ-KEYS-339
func TestAnErasedGenerationOfAKeyIsNotMadeAgain(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			makeGeneration(t, a, k.ref(2))
			runPass(t, a)
			k.sealsAt(t, "after one pass", 2, a)
			e.erase(k.ref(2))
			runPass(t, a)
			_, err := k.seal(t, a)
			wantRefusalNamed(t, "a seal after the newest generation is gone", err, connect.CodeUnavailable, reasonWrap)
			e.eachItem(k.ref(2), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made again", id) })
			if !slices.Contains(whats(a), whatGenerationGone) {
				t.Errorf("the facts are %v", whats(a))
			}
		})
	}
}

// Every item of a key is erased while the node remembers its generation. The next key stands above the erased one.
//
// verifies: REQ-KEYS-378
func TestAKeyAfterAnErasedOneStandsAboveIt(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			e.erase(k.ref(1))
			a.srv.cache.drop(k.ref(1))
			k.sealsAt(t, "after the erasure", 2, a)
			e.eachItem(k.ref(1), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made again", id) })
		})
	}
}

// A generation that is far above the others is passed over by a seal and reported (the rule of REQ-KEYS-354).
//
// verifies: REQ-KEYS-384
func TestAGenerationOfAKeyThatIsTooFarIsPassedOver(t *testing.T) {
	for _, k := range sealingKeys {
		t.Run(k.String(), func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			makeGeneration(t, a, k.ref(9000))
			b := a.restarted()
			k.sealsAt(t, "with a far one", 1, b)
			runPass(t, b)
			k.sealsAt(t, "after a pass", 1, b)
			if !slices.Contains(whats(b), whatGenerationFar) {
				t.Errorf("the facts are %v", whats(b))
			}
		})
	}
}

// `mac` gets no new generation in place and the generation of `pseudonym` is its month: an item of another one changes no tag.
//
// verifies: REQ-KEYS-378
func TestMacAndPseudonymKeepTheirGeneration(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	parsed, err := strconv.ParseUint(e.clock.now().Format("200601"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	month := uint32(parsed)
	for _, c := range []struct {
		purpose, tenant string
		generation      uint32
	}{{"mac", "", 1}, {"pseudonym", "acme", month}} {
		tag := func() []byte {
			req := &keyv2alpha1.MacRequest{Purpose: c.purpose, Tenant: c.tenant, Label: "audit.pseudonym.v1", Input: []byte("x")}
			if c.purpose == "pseudonym" {
				req.Epoch = fmt.Sprint(c.generation)
			}
			if c.purpose == "mac" {
				req.Label = "session.refresh.v1"
			}
			res, err := n.client("session").Mac(context.Background(), connect.NewRequest(req))
			if err != nil {
				t.Fatalf("%s: %v", c.purpose, err)
			}
			return res.Msg.GetMac()
		}
		before := tag()
		makeGeneration(t, n, keyRef{tenant: c.tenant, purpose: c.purpose, generation: c.generation + 1})
		runPass(t, n)
		if !bytes.Equal(before, tag()) {
			t.Errorf("%s: the tag changed with another generation beside it", c.purpose)
		}
		if n.srv.cache.get(keyRef{tenant: c.tenant, purpose: c.purpose, generation: c.generation}) == nil {
			t.Errorf("%s: the key of generation %d is not the one in use", c.purpose, c.generation)
		}
		if _, noted := n.srv.cache.newestOf(owner{purpose: c.purpose, tenant: c.tenant}); noted {
			t.Errorf("%s: a newest generation is noted", c.purpose)
		}
	}
}

// tenantKeys are those of sealingKeys that are a tenant's.
func tenantKeys() []sealingKey {
	return slices.DeleteFunc(slices.Clone(sealingKeys), func(k sealingKey) bool { return k.tenant == "" })
}

// A second generation of one tenant's key is that tenant's alone: another tenant stays at its first, on both nodes, and no pass
// takes a key of the one for a key of the other. Neither a pass over one tenant forgets what is known of another, nor is a tenant's
// key held against the listing of the boundary.
//
// verifies: REQ-KEYS-378
func TestASecondGenerationOfOneTenantLeavesAnotherAtItsFirst(t *testing.T) {
	for _, k := range tenantKeys() {
		t.Run(k.purpose, func(t *testing.T) {
			other := k
			other.tenant = "globex"
			e := newTestEnv(t, "development")
			a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
			k.sealsAt(t, "the first generation", 1, a, b)
			theirs := other.sealsAt(t, "the first generation", 1, a, b)
			makeGeneration(t, a, k.ref(2))
			for range 3 {
				runPass(t, a)
				runPass(t, b)
			}
			for _, n := range []*node{a, b} {
				for owned, want := range map[sealingKey]uint32{k: 2, other: 1} {
					got, noted := n.srv.cache.newestOf(owned.ref(1).owner())
					if !noted || got != want {
						t.Errorf("%s, %s: the pass noted generation %d (%t), want %d", n.srv.cfg.Node, owned, got, noted, want)
					}
				}
				if facts := whats(n); len(facts) != 0 {
					t.Errorf("%s: the facts are %v", n.srv.cfg.Node, facts)
				}
			}
			k.sealsAt(t, "after the passes", 2, a, b)
			other.sealsAt(t, "after the passes", 1, a, b)
			if err := other.open(t, b, theirs); err != nil {
				t.Error(err)
			}
		})
	}
}

// Who may make a key with no grant is as it was: nobody may make a tenant's, also when another tenant has a second generation and
// after the tenant's own key was erased; a key of the boundary is made with none.
//
// verifies: REQ-KEYS-260
func TestNoTenantKeyIsMadeWithoutAGrant(t *testing.T) {
	for _, k := range tenantKeys() {
		t.Run(k.purpose, func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			k.sealsAt(t, "the first generation", 1, a)
			makeGeneration(t, a, k.ref(2))
			runPass(t, a)
			refused := func(when, tenant string) {
				t.Helper()
				_, err := seal1(a.client(k.actor), k.purpose, k.kind, tenant, "s1", []byte("value"), nil)
				wantRefusalNamed(t, when, err, connect.CodePermissionDenied, reasonGrant)
			}
			refused("a tenant that has no key", "globex")
			e.eachItem(keyRef{tenant: "globex", purpose: k.purpose, generation: 1}, func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			e.store.eraseWraps("acme")
			a.srv.cache.drop(k.ref(1))
			a.srv.cache.drop(k.ref(2))
			runPass(t, a)
			refused("a tenant whose key was erased", "acme")
			for g := range uint32(4) {
				e.eachItem(k.ref(g), func(_, id string, _ *storev2alpha1.Item) { t.Errorf("%s was made", id) })
			}
		})
	}
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	for _, k := range sealingKeys {
		if k.tenant == "" {
			k.sealsAt(t, "with no grant", 1, a)
		}
	}
}

// An installation that has only first generations reads and writes what it did: the items of the data keys have the names they had,
// a value names generation 1 and opens with that key at the address, and a value that was sealed at generation 1 opens.
//
// verifies: REQ-KEYS-378
func TestWithOnlyFirstGenerationsNothingChanges(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	sealed := map[sealingKey][]byte{}
	for _, k := range sealingKeys {
		sealed[k] = k.sealsAt(t, "the only generation", 1, a)
	}
	runPass(t, a)
	runPass(t, a)
	var want []string
	for _, k := range sealingKeys {
		at := k.tenant + "|data-key-wrap|" + k.purpose + "/1"
		want = append(want, at, at+"/"+a.srv.pairLabel+"/"+a.srv.pairLabel)
	}
	var got []string
	e.store.mu.Lock()
	for at := range e.store.items {
		if strings.Contains(at, "|data-key-wrap|") {
			got = append(got, at)
		}
	}
	e.store.mu.Unlock()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the items of the data keys are\n%v\nwant\n%v", got, want)
	}
	b := a.restarted()
	for _, k := range sealingKeys {
		key, err := b.use(k.ref(1))
		if err != nil {
			t.Fatal(err)
		}
		if k.purpose != "grant" {
			tenant := k.tenant
			if tenant == "" {
				tenant = envelope.NoTenant
			}
			at := envelope.Address{Boundary: testBoundary, Tenant: tenant, Kind: k.kind, ID: "s1"}
			if pt, err := envelope.Open(key, sealed[k], at); err != nil || string(pt) != "value" {
				t.Errorf("%s: the value at its address: %q, %v", k, pt, err)
			}
			old, err := sealAt(key, 1, k.purpose, testBoundary, tenant, k.kind, "s1", []byte("value"))
			if err != nil {
				t.Fatal(err)
			}
			if err := k.open(t, b, old); err != nil {
				t.Errorf("%s: a value that was sealed at generation 1: %v", k, err)
			}
		}
		if err := k.open(t, b, sealed[k]); err != nil {
			t.Errorf("%s: %v", k, err)
		}
		k.sealsAt(t, "after the restart", 1, b)
	}
}
