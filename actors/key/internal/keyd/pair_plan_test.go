//go:build sluis_test

package keyd

// A KeyPlan that names pairs (ADR 0101): its rules, the PIN release under it, and what key@ does not do with it. The
// test keys are public and protect nothing: the pairs are made of the public vectors of the wrap for a pair and of P-384
// keys made for these tests.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
)

const (
	// The names of the keys of the vectors of a wrap for a pair.
	vectorOwn        = "own"
	vectorOtherMLKEM = "own, with another ML-KEM-1024 half"
	vectorOtherP384  = "own, with another P-384 half"

	// The joined public pair is the ML-KEM-1024 half and then the P-384 point; the SubjectPublicKeyInfo of a P-384 key
	// is a head and then the point.
	mlkemLen = spin.PairSize - 97
	spkiHead = 120 - 97
)

// vectorPair is the joined public pair of a key of the vectors, or nil.
func vectorPair(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../../../tests/testdata/key/pair-wrap-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Keys []struct {
			Name   string `json:"name"`
			Public string `json:"public"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, k := range f.Keys {
		if k.Name == name {
			b, err := hex.DecodeString(k.Public)
			if err != nil || len(b) != spin.PairSize {
				t.Fatalf("the vector %q: %d bytes, %v", name, len(b), err)
			}
			return b
		}
	}
	t.Fatalf("no key %q in the vectors", name)
	return nil
}

// pairFor is the pair of the ML-KEM half of a key of the vectors and the P-384 key spki, and its label.
func pairFor(t *testing.T, vector string, spki []byte) ([]byte, string) {
	t.Helper()
	public := slices.Concat(vectorPair(t, vector)[:mlkemLen], spki[spkiHead:])
	p, err := spin.PairOf(public)
	if err != nil {
		t.Fatal(err)
	}
	return public, p.Label
}

// expandPairCase puts the public values of the pairs of the case file into a payload.
func expandPairCase(t *testing.T, payload string, pairs map[string]struct {
	MLKEM string `json:"mlkem"`
	SPKI  string `json:"spki"`
}) string {
	t.Helper()
	enc := base64.RawURLEncoding
	for name, p := range pairs {
		spki, err := enc.DecodeString(p.SPKI)
		if err != nil || len(spki) != 120 {
			t.Fatalf("pair %s: %v", name, err)
		}
		public, label := pairFor(t, p.MLKEM, spki)
		point := spki[spkiHead:]
		compressed := slices.Concat([]byte{0x30, 0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
			0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00, 2 | point[96]&1}, point[1:49])
		badMLKEM, badPoint := slices.Clone(public), slices.Clone(public)
		badMLKEM[0], badMLKEM[1] = 0xff, 0xff
		badPoint[len(badPoint)-1] ^= 1
		for what, v := range map[string]string{
			"label": label, "pair": enc.EncodeToString(public), "spki": p.SPKI, "compressed": enc.EncodeToString(compressed),
			"short": enc.EncodeToString(public[:len(public)-1]), "badmlkem": enc.EncodeToString(badMLKEM), "badpoint": enc.EncodeToString(badPoint),
		} {
			payload = strings.ReplaceAll(payload, "{{"+what+":"+name+"}}", v)
		}
	}
	if strings.Contains(payload, "{{") {
		t.Fatalf("a placeholder is left: %.200s", payload)
	}
	return payload
}

// The cases of a KeyPlan that names pairs, which store@ reads too (actors/store/src/config/rules.rs): key@ accepts the
// same plans and refuses the same ones, naming the same field and the same rule.
func TestPairPlanCases(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/testdata/signed-config/plan-pair-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Pairs map[string]struct {
			MLKEM string `json:"mlkem"`
			SPKI  string `json:"spki"`
		} `json:"pairs"`
		Cases []struct {
			Name        string          `json:"name"`
			Kind        string          `json:"kind"`
			Payload     json.RawMessage `json:"payload"`
			RefusedPath string          `json:"refused_path"`
			Rule        string          `json:"rule"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range f.Cases {
		if c.Kind != "KeyPlan" { // a BackupPlan is judged by store@ alone
			continue
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			plan, err := decodeKeyPlan([]byte(expandPairCase(t, string(c.Payload), f.Pairs)))
			if err == nil {
				_, err = plannedRecipients(plan)
			}
			switch {
			case c.RefusedPath == "" && err != nil:
				t.Fatalf("want it read, got %v", err)
			case c.RefusedPath == "":
			case err == nil:
				t.Fatal("want a refusal, got a plan")
			case !strings.Contains(err.Error(), c.RefusedPath+" ") || !strings.Contains(err.Error(), c.Rule):
				t.Fatalf("the refusal %q does not name %q and %q", err, c.RefusedPath, c.Rule)
			}
		})
	}
	if ran < 20 {
		t.Fatalf("%d cases: a sweep over nothing proves nothing", ran)
	}
}

// A recipient listed twice is refused. The schema of the kind refuses it first in a document, with its own words, so the
// rule of the loader is asked here by itself.
func TestARecipientListedTwiceIsRefused(t *testing.T) {
	o := newOutsider(t)
	_, label := pairFor(t, vectorOwn, o.spki)
	for _, id := range []string{o.id, label} {
		err := spin.CheckRecipients([]string{id, id})
		if err == nil || err.Error() != "recipients[1] is listed twice" {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// asPairPlan is the plan with every node of its slot map named by a pair, and with no other recipient.
func asPairPlan(t *testing.T, plan *configv2alpha1.KeyPlan) (*configv2alpha1.KeyPlan, map[string]string) {
	t.Helper()
	p := proto.Clone(plan).(*configv2alpha1.KeyPlan)
	p.Recipients, p.RecoveryKeys, p.NodeKeys = nil, nil, nil
	labels := map[string]string{}
	for _, n := range p.GetSlotMap() {
		for _, k := range n.GetSlots() {
			if k.GetPurpose() != wrappingPurpose {
				continue
			}
			public, label := pairFor(t, vectorOwn, k.GetPublicKey())
			p.Recipients = append(p.Recipients, label)
			p.NodeKeys = append(p.NodeKeys, public)
			labels[n.GetNode()] = label
		}
	}
	return p, labels
}

// The PIN release under a plan that names pairs: a board is listed when the P-384 half of an entry of node_keys, whose
// label is in recipients, is its wrapping key.
func TestThePINPeerUnderAPlanThatNamesPairs(t *testing.T) {
	e, bs := boards(t, []string{"board-a", "board-b"}, nil)
	plan, labels := asPairPlan(t, e.plan)
	ask := func(t *testing.T, plan *configv2alpha1.KeyPlan) error {
		t.Helper()
		pub, err := bs[0].n.srv.peerKey(context.Background(), nil, plan, "board-b")
		if (pub == nil) == (err == nil) {
			t.Fatalf("a key and an error, or neither: %v", err)
		}
		return err
	}
	refusedAs := func(t *testing.T, err error, why string) {
		t.Helper()
		var r *peerRefusal
		if !errors.As(err, &r) || r.why != why {
			t.Fatalf("got %v, want the refusal %q", err, why)
		}
	}
	other := vectorPair(t, vectorOtherP384)
	otherPair, err := spin.PairOf(other)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.Index(plan.Recipients, labels["board-b"])
	for _, c := range []struct {
		name string
		edit func(p *configv2alpha1.KeyPlan)
		why  string
	}{
		{"listed", func(*configv2alpha1.KeyPlan) {}, ""},
		{"taken out of recipients", func(p *configv2alpha1.KeyPlan) { p.Recipients = slices.Delete(p.Recipients, at, at+1) }, "unlisted"},
		{"taken out of node_keys", func(p *configv2alpha1.KeyPlan) { p.NodeKeys = slices.Delete(p.NodeKeys, at, at+1) }, "unlisted"},
		{"taken out of both, still in the slot map", func(p *configv2alpha1.KeyPlan) {
			p.Recipients = slices.Delete(p.Recipients, at, at+1)
			p.NodeKeys = slices.Delete(p.NodeKeys, at, at+1)
		}, "unlisted"},
		{"another P-384 half", func(p *configv2alpha1.KeyPlan) { p.Recipients[at], p.NodeKeys[at] = otherPair.Label, other }, "unlisted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := proto.Clone(plan).(*configv2alpha1.KeyPlan)
			c.edit(p)
			err := ask(t, p)
			if c.why == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			refusedAs(t, err, c.why)
		})
	}
}

// What a revocation names under a plan that names pairs: the pin-release key or the wrapping key by kid, or the
// recipient by the label made from the wrapping key's thumbprint or by the label of the pair. Each stops the peer and
// the node itself.
func TestARevocationStopsABoardOfAPlanThatNamesPairs(t *testing.T) {
	type named func(t *testing.T, b *board, pairLabel string) (kind, target string)
	for name, target := range map[string]named{
		"the pin-release kid": func(t *testing.T, b *board, _ string) (string, string) {
			pub, err := parseP384(ensureKey(t, b.d, "pin-release", "ES384"))
			if err != nil {
				t.Fatal(err)
			}
			kid, err := thumbprint(pub)
			if err != nil {
				t.Fatal(err)
			}
			return targetKid, kid
		},
		"the wrapping kid": func(_ *testing.T, b *board, _ string) (string, string) { return targetKid, b.d.wrappingID() },
		"the card key's recipient label": func(_ *testing.T, b *board, _ string) (string, string) {
			return targetRecipient, recipientLabel(b.d.wrappingID())
		},
		"the pair label": func(_ *testing.T, _ *board, pairLabel string) (string, string) { return targetRecipient, pairLabel },
	} {
		t.Run(name, func(t *testing.T) {
			e, bs := boards(t, []string{"board-a", "board-b"}, nil)
			plan, labels := asPairPlan(t, e.plan)
			e.putPlan(plan)
			if _, err := bs[0].n.srv.peerKey(context.Background(), nil, plan, "board-b"); err != nil {
				t.Fatalf("before the revocation: %v", err)
			}
			if why, err := bs[1].n.srv.selfRevoked(context.Background(), nil); err != nil || why != "" {
				t.Fatalf("before the revocation: %q, %v", why, err)
			}
			kind, what := target(t, bs[1], labels["board-b"])
			e.revoke(kind, what)
			var r *peerRefusal
			if _, err := bs[0].n.srv.peerKey(context.Background(), nil, plan, "board-b"); !errors.As(err, &r) || r.why != "revoked" {
				t.Errorf("the peer: %v, want revoked", err)
			}
			if why, err := bs[1].n.srv.selfRevoked(context.Background(), nil); err != nil || why != "self-revoked" {
				t.Errorf("the node itself: %q, %v, want self-revoked", why, err)
			}
		})
	}
}

// wraps is every stored DataKeyWrap, by its address.
func (e *testEnv) wraps() map[string]string {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	out := map[string]string{}
	for key, it := range e.store.items {
		if it.GetAddress().GetKind() == "data-key-wrap" {
			out[key] = string(it.GetValue())
		}
	}
	return out
}

// Until key@ makes wraps for a pair it fails closed with a plan that names pairs: it makes no data key and no wrap,
// deletes no wrap, and says why. What older wraps open, it still opens, and an erased key leaves the cache.
func TestKeyMakesNothingUnderAPlanThatNamesPairs(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	g := n.grant("session", []string{"acme", "globex"}, []string{"seal", "open"}, time.Minute)
	acme, err := seal1(n.client("session"), "data", "person", "acme", vecID, []byte("acme value"), g)
	if err != nil {
		t.Fatal(err)
	}
	cookie := e.cookieEnvelope(n, "s1")
	kv := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	if _, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), kv); err != nil {
		t.Fatal(err)
	}
	public, label := pairFor(t, vectorOwn, n.srv.keys[wrappingPurpose].spki)
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.Recipients, plan.NodeKeys = []string{label}, [][]byte{public}
	e.putPlan(plan)
	before, writes := e.wraps(), e.store.wrapWriteCount()
	untouched := func(t *testing.T, when string) {
		t.Helper()
		after := e.wraps()
		if len(after) != len(before) || e.store.wrapWriteCount() != writes {
			t.Fatalf("%s: %d wraps and %d writes, before %d and %d", when, len(after), e.store.wrapWriteCount(), len(before), writes)
		}
		for k, v := range before {
			if !bytes.Equal([]byte(after[k]), []byte(v)) {
				t.Fatalf("%s: the wrap %s changed or is gone", when, k)
			}
		}
	}

	if err := n.srv.Rewrap(context.Background()); err == nil || !strings.Contains(err.Error(), noPairWraps) {
		t.Fatalf("Rewrap: %v, want %q", err, noPairWraps)
	}
	untouched(t, "after a pass")
	// A tenant with no key yet gets none.
	_, err = seal1(n.client("session"), "data", "person", "globex", vecID, []byte("globex value"), g)
	wantRefusal(t, err, connect.CodeUnavailable, reasonWrap)
	untouched(t, "after a Seal for a new tenant")
	_, err = n.rotate("team", 0)
	wantRefusal(t, err, connect.CodeFailedPrecondition, reasonRecipient)
	untouched(t, "after a rotation")
	if err := n.srv.Check(context.Background()); err == nil || !strings.Contains(err.Error(), noPairWraps) {
		t.Errorf("Check: %v, want %q", err, noPairWraps)
	}
	// The older wraps still open what was sealed.
	if _, err := open1(n.client("session"), "data", "person", "acme", vecID, acme, g); err != nil {
		t.Errorf("Open: %v", err)
	}
	if _, err := open1(n.client("session"), "cookie", "cookie", "", "s1", cookie, nil); err != nil {
		t.Errorf("Open of the boundary's key: %v", err)
	}
	// A node that starts anew opens them too, and writes nothing.
	again := e.startedNode(nodeOpts{driver: n.driver, stateDir: n.srv.cfg.StateDir, unlisted: true})
	if _, err := open1(again.client("session"), "cookie", "cookie", "", "s1", cookie, nil); err != nil {
		t.Errorf("Open by a node that started under the plan: %v", err)
	}
	untouched(t, "after a start")

	// Erasure still reaches the cache.
	if e.store.eraseWraps("acme") == 0 {
		t.Fatal("the tenant had no wraps to erase")
	}
	before, writes = e.wraps(), e.store.wrapWriteCount()
	_ = n.srv.Rewrap(context.Background())
	_, err = open1(n.client("session"), "data", "person", "acme", vecID, acme, g)
	wantRefusal(t, err, connect.CodePermissionDenied, "open")
	untouched(t, "after an erasure")
}

// The form of a stored wrap says what its other fields hold: the older form is opened, and the form of a pair and one
// this build does not know are refused by name, never read as the older form.
func TestAWrapOfAnotherFormIsNotOpened(t *testing.T) {
	e := newTestEnv(t, "development")
	s := e.startedNode(nodeOpts{}).srv
	ref := keyRef{purpose: "data", generation: 1, tenant: "acme"}
	key := bytes.Repeat([]byte{7}, 32)
	made, err := s.wrapFor(ref, recipient{id: s.wrappingID, label: s.recipient, pub: s.wrappingPub}, key)
	if err != nil {
		t.Fatal(err)
	}
	of := func(form string) *keyv2alpha1.DataKeyWrap {
		w := proto.Clone(made.Wrap).(*keyv2alpha1.DataKeyWrap)
		w.Form = form
		return w
	}
	got, err := s.unwrap(context.Background(), ref, of(""))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the older form: %v", err)
	}
	for form, want := range map[string]string{
		"atoom-key-pair-v1": "of the form atoom-key-pair-v1, for a pair, and this build does not open it",
		"atoom-key-pair-v9": `the form "atoom-key-pair-v9", which this build does not know`,
	} {
		if _, err := s.unwrap(context.Background(), ref, of(form)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", form, err, want)
		}
	}
}

// Under a plan that names pairs the wrapping key of another node is still known for what it is: a declaration of signing
// keys does not revoke it.
func TestAWrappingKeyOfAPairIsNotRevokedAsASigningKey(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{name: "node-1"})
	// The other node is known from the KeyPlan alone: it has put no KeyCertificate into the store.
	other := newSPKIKid(t)
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.Recipients, plan.NodeKeys = nil, nil
	for _, spki := range [][]byte{n.srv.keys[wrappingPurpose].spki, other.spki} {
		public, label := pairFor(t, vectorOwn, spki)
		plan.Recipients = append(plan.Recipients, label)
		plan.NodeKeys = append(plan.NodeKeys, public)
	}
	e.putPlan(plan)
	payload := string(declarationPayload(testBoundary, "lost-board", n.srv.keys["token-signing"].keyID, other.kid))
	_, err := n.revoke([]byte(payload + "allow_unknown: true\n"))
	n.refusedAdmin(t, err, connect.CodeFailedPrecondition, reasonWrappingKey, "kids[1]")
}
