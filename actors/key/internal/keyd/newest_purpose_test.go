package keyd

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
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

// boundaryKeys are the data keys of the boundary that seal.
var boundaryKeys = []sealingKey{
	{purpose: "grant", actor: "policy"},
	{purpose: "cookie", kind: "cookie", actor: "session"},
	{purpose: "data", kind: "enrolment-token", actor: "exchange"},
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
	var grant []byte
	if k.tenant != "" {
		grant = n.grant(k.actor, []string{k.tenant}, []string{"open"}, time.Minute)
	}
	pt, err := open1(n.client(k.actor), k.purpose, k.kind, k.tenant, "s1", sealed, grant)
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
func TestABoundaryKeySealsAtItsNewestGeneration(t *testing.T) {
	for _, k := range boundaryKeys {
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
func TestAnErasedGenerationOfABoundaryKeyIsNotMadeAgain(t *testing.T) {
	for _, k := range boundaryKeys {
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
func TestAKeyAfterAnErasedBoundaryKeyStandsAboveIt(t *testing.T) {
	for _, k := range boundaryKeys {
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
func TestABoundaryGenerationThatIsTooFarIsPassedOver(t *testing.T) {
	for _, k := range boundaryKeys {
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
