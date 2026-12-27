//go:build sluis_test

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"atoom.id/key/yubikeypiv"

	"sluis.id/kits/go/pinrelease"
)

// The card driver is atoom's: it asks its host, through yubikeypiv.PeerKeys, for the pin-release key of one node. The KeyPlan
// is sluis's own contract, so the read is made here, and tested here: the plain documents of the config directory, the schema of
// the payload, the slot map, the recipients and the key revocation declaration. No configuration is signed; the tests of the
// driver's side of the PIN release are in atoom.

const testBoundary = "test"

func p384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// node is a board of the KeyPlan: its pin-release key, slot 87, and its wrapping key, which is in recipients.
type node struct {
	name string
	key  *ecdsa.PrivateKey
	wrap *ecdsa.PrivateKey
}

func board(t *testing.T, name string) node {
	t.Helper()
	return node{name, p384(t), p384(t)}
}

func spki(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

func kid(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	id, err := pinrelease.Thumbprint(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// planOf is a plain KeyPlan whose slot map lists the nodes, with the recipients given.
func planOf(t *testing.T, recipients []string, nodes ...node) []byte {
	t.Helper()
	var p strings.Builder
	p.WriteString("default:\n  cache_ttl: 15m\n")
	fmt.Fprintf(&p, "  recipients: [%s]\n  slot_map:", strings.Join(recipients, ", "))
	if len(nodes) == 0 {
		p.WriteString(" []")
	}
	p.WriteString("\n")
	for _, n := range nodes {
		fmt.Fprintf(&p, "    - node: %s\n      slots:\n        - { slot: \"87\", purpose: pin-release, public_key: %s }\n",
			n.name, spki(t, n.key))
		fmt.Fprintf(&p, "        - { slot: \"9d\", purpose: wrapping, public_key: %s }\n", spki(t, n.wrap))
	}
	return []byte(p.String())
}

// planWith lists the nodes as boards: in the slot map and in recipients.
func planWith(t *testing.T, nodes ...node) []byte {
	t.Helper()
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, kid(t, n.wrap))
	}
	return planOf(t, ids, nodes...)
}

// configDir is a config directory that holds the KeyPlan, if there is one.
func configDir(t *testing.T, doc []byte) string {
	t.Helper()
	d := t.TempDir()
	if doc != nil {
		put(t, d, planFile, doc)
	}
	return d
}

func put(t *testing.T, dir, file string, doc []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), doc, 0o600); err != nil {
		t.Fatal(err)
	}
}

func reader(t *testing.T, dir string) *planKeys {
	t.Helper()
	k, err := newPlanKeys(dir, testBoundary)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func wantKey(t *testing.T, k *planKeys, n node) {
	t.Helper()
	got, err := k.PeerKey(context.Background(), n.name)
	if err != nil {
		t.Fatalf("PeerKey(%s): %v", n.name, err)
	}
	if !got.Equal(&n.key.PublicKey) {
		t.Fatalf("PeerKey(%s) returned another key", n.name)
	}
}

func wantUnlisted(t *testing.T, what string, k *planKeys, name string) {
	t.Helper()
	if pub, err := k.PeerKey(context.Background(), name); pub != nil || !errors.Is(err, yubikeypiv.ErrUnlisted) {
		t.Fatalf("%s: err = %v, want ErrUnlisted and no key", what, err)
	}
}

func wantRefusedSource(t *testing.T, what string, k *planKeys, n node) {
	t.Helper()
	pub, err := k.PeerKey(context.Background(), n.name)
	var es *errSource
	if pub != nil || errors.Is(err, yubikeypiv.ErrUnlisted) || !errors.As(err, &es) {
		t.Fatalf("%s: err = %v, want a refused document and no key", what, err)
	}
}

// The driver reads the KeyPlan from its own path and answers for one node: a board that the plan lists, and nothing else.
//
// verifies: REQ-KEYS-115
func TestThePlanKeysAnswerForOneBoardOfTheSource(t *testing.T) {
	a, b, other := board(t, "node-a"), board(t, "node-b"), board(t, "node-c")
	k := reader(t, configDir(t, planWith(t, a, b)))
	wantKey(t, k, a)
	wantKey(t, k, b)
	wantUnlisted(t, "a node that the plan does not list", k, other.name)
	wantUnlisted(t, "no node", k, "")
	wantUnlisted(t, "an empty slot map", reader(t, configDir(t, planWith(t))), a.name)

	// A board whose wrapping key is not a recipient any more, and one with no wrapping key, is not a board.
	wantUnlisted(t, "a board that is not in recipients", reader(t, configDir(t, planOf(t, []string{kid(t, b.wrap)}, a, b))), a.name)
}

// The document is read on every call, not once: a KeyPlan that the source drops a node from stops the answer to it at the next call.
func TestAChangeOfTheSourceIsTakenAtTheNextCall(t *testing.T) {
	a, b := board(t, "node-a"), board(t, "node-b")
	dir := configDir(t, planWith(t, a, b))
	k := reader(t, dir)
	wantKey(t, k, a)
	put(t, dir, planFile, planWith(t, b))
	wantUnlisted(t, "a node dropped from the plan", k, a.name)
	wantKey(t, k, b)
}

// A pin-release key that the key revocation declaration of the source names gets no answer, and it stays revoked when the
// declaration is emptied or removed. A declaration that the driver refuses stops every answer.
//
// verifies: REQ-KEYS-115
func TestARevokedPinReleaseKeyGetsNoAnswer(t *testing.T) {
	a, b := board(t, "node-a"), board(t, "node-b")
	declaration := func(boundary, list string) []byte {
		return []byte("boundary: " + boundary + "\nkids: " + list + "\nreason: lost-board\n")
	}
	dir := configDir(t, planWith(t, a, b))
	k := reader(t, dir)
	wantKey(t, k, a)
	put(t, dir, pinrelease.DeclarationFile, declaration(testBoundary, "["+kid(t, a.key)+"]"))
	wantUnlisted(t, "a revoked key", k, a.name)
	wantKey(t, k, b)
	put(t, dir, pinrelease.DeclarationFile, declaration(testBoundary, "[]"))
	wantUnlisted(t, "a key taken out of the declaration", k, a.name)
	if err := os.Remove(filepath.Join(dir, pinrelease.DeclarationFile)); err != nil {
		t.Fatal(err)
	}
	wantUnlisted(t, "a declaration that was removed", k, a.name)

	for name, doc := range map[string][]byte{
		"of another boundary": declaration("other", "[]"),
		"not a declaration":   []byte("kids: nope\n"),
		"signed":              []byte(`{"payload":"cGxhaW4","signatures":[{"protected":"e30","signature":"c2ln"}]}`),
		"too big":             []byte("# " + strings.Repeat("x", 4<<20) + "\n"),
	} {
		put(t, dir, pinrelease.DeclarationFile, doc)
		wantRefusedSource(t, name, k, b)
	}
}

// A document that is not a plain KeyPlan is refused: a signed document (a JWS), a payload the schema refuses, a missing file, an
// empty one, a document that is too big.
//
// verifies: REQ-KEYS-115, REQ-DATA-038
func TestADocumentThatIsNotAPlainKeyPlanIsRefused(t *testing.T) {
	a := board(t, "node-a")
	signed := []byte(`{"payload":"cGxhaW4","signatures":[{"protected":"e30","signature":"c2ln"}]}`)
	for name, doc := range map[string][]byte{
		"a signed document":            signed,
		"a payload the schema refuses": []byte("default:\n  cache_ttl: PT15M\n"),
		"an empty document":            {},
		"a document that is too big":   []byte("# " + strings.Repeat("x", 4<<20) + "\n"),
		"no document":                  nil,
	} {
		wantRefusedSource(t, name, reader(t, configDir(t, doc)), a)
	}
}

// The slot map lists only P-384 keys: a node with another kind of key is not a listed peer.
func TestAKeyThatIsNotP384IsNotAListedPeer(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := board(t, "node-a")
	a.key = p256
	wantUnlisted(t, "a P-256 key", reader(t, configDir(t, planWith(t, a))), a.name)
}

// The reader needs a config directory that is there.
func TestTheReaderNeedsAConfigDirectory(t *testing.T) {
	if _, err := newPlanKeys("", testBoundary); err == nil {
		t.Fatal("no directory was taken")
	}
	if _, err := newPlanKeys(filepath.Join(t.TempDir(), "missing"), testBoundary); err == nil {
		t.Fatal("a directory that is missing was taken")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newPlanKeys(f, testBoundary); err == nil {
		t.Fatal("a file was taken for a directory")
	}
}
