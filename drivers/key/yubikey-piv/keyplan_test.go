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

	"github.com/truvity/atoom/key/yubikeypiv"
)

// The card driver is atoom's: it asks its host, through yubikeypiv.PeerKeys, for the pin-release key that the KeyPlan lists for a node.
// The KeyPlan is sluis's own contract, so the read is made here, and tested here: the plain document of the config directory, the
// cross-check against the bytes key@ passes, the schema of the payload and the slot map. No configuration is signed; the tests of the
// driver's side of the PIN release are in atoom.

func p384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// node is a node of the slot map: its pin-release key, slot 87.
type node struct {
	name string
	key  *ecdsa.PrivateKey
}

func (n node) spki(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&n.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// planWith is a plain KeyPlan whose slot map lists the nodes.
func planWith(t *testing.T, nodes ...node) []byte {
	t.Helper()
	var p strings.Builder
	p.WriteString("default:\n  cache_ttl: 15m\n  slot_map:")
	if len(nodes) == 0 {
		p.WriteString(" []")
	}
	p.WriteString("\n")
	for _, n := range nodes {
		fmt.Fprintf(&p, "    - node: %s\n      slots:\n        - { slot: \"87\", purpose: pin-release, public_key: %s }\n",
			n.name, base64.RawURLEncoding.EncodeToString(n.spki(t)))
	}
	return []byte(p.String())
}

// configDir is a config directory that holds the KeyPlan, if there is one.
func configDir(t *testing.T, doc []byte) string {
	t.Helper()
	d := t.TempDir()
	if doc != nil {
		if err := os.WriteFile(filepath.Join(d, planFile), doc, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func reader(t *testing.T, dir string) *planKeys {
	t.Helper()
	k, err := newPlanKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func wantKey(t *testing.T, k *planKeys, given []byte, n node) {
	t.Helper()
	got, err := k.PeerKey(context.Background(), given, n.name)
	if err != nil {
		t.Fatalf("PeerKey(%s): %v", n.name, err)
	}
	if !got.Equal(&n.key.PublicKey) {
		t.Fatalf("PeerKey(%s) returned another key", n.name)
	}
}

func wantRefusedPlan(t *testing.T, what string, k *planKeys, given []byte, n node) {
	t.Helper()
	_, err := k.PeerKey(context.Background(), given, n.name)
	var ep *errPlan
	if err == nil || errors.Is(err, yubikeypiv.ErrUnlisted) || !errors.As(err, &ep) {
		t.Fatalf("%s: err = %v, want a refused KeyPlan", what, err)
	}
}

// The driver reads the KeyPlan from its own path, and what key@ passes does not decide: the same bytes, or none, are taken; other bytes
// are refused, so a key@ that holds another plan than the source cannot make the driver answer to a key the source does not list. A node
// the plan does not list is ErrUnlisted, not a refused plan.
//
// verifies: REQ-KEYS-115
func TestThePlanKeysReadTheKeyPlanOfTheSourceAndCrossCheckWhatKeyGave(t *testing.T) {
	a, b := node{"node-a", p384(t)}, node{"node-b", p384(t)}
	doc := planWith(t, a, b)
	k := reader(t, configDir(t, doc))

	wantKey(t, k, doc, a)
	wantKey(t, k, nil, b)
	wantRefusedPlan(t, "another plan than the source", k, planWith(t, a), a)
	wantRefusedPlan(t, "bytes that are not a plan", k, []byte("{}"), a)

	// A node the plan does not list is unlisted, not a refused plan.
	only := planWith(t, b)
	k = reader(t, configDir(t, only))
	if _, err := k.PeerKey(context.Background(), only, a.name); !errors.Is(err, yubikeypiv.ErrUnlisted) {
		t.Fatalf("a node that the plan does not list: %v, want ErrUnlisted", err)
	}
	empty := planWith(t)
	k = reader(t, configDir(t, empty))
	if _, err := k.PeerKey(context.Background(), empty, a.name); !errors.Is(err, yubikeypiv.ErrUnlisted) {
		t.Fatalf("an empty slot map: %v, want ErrUnlisted", err)
	}
}

// The document is read on every call, not once: a KeyPlan that the source drops a node from stops the answer to it at the next call.
func TestAChangeOfTheSourceIsTakenAtTheNextCall(t *testing.T) {
	a, b := node{"node-a", p384(t)}, node{"node-b", p384(t)}
	dir := configDir(t, planWith(t, a, b))
	k := reader(t, dir)
	wantKey(t, k, nil, a)
	if err := os.WriteFile(filepath.Join(dir, planFile), planWith(t, b), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.PeerKey(context.Background(), nil, a.name); !errors.Is(err, yubikeypiv.ErrUnlisted) {
		t.Fatalf("a node dropped from the plan: %v, want ErrUnlisted", err)
	}
	wantKey(t, k, nil, b)
}

// A document that is not a plain KeyPlan is refused: a signed document (a JWS), a payload the schema refuses, a missing file, an
// empty one, a document that is too big.
//
// verifies: REQ-KEYS-115, REQ-DATA-038
func TestADocumentThatIsNotAPlainKeyPlanIsRefused(t *testing.T) {
	a := node{"node-a", p384(t)}
	signed := []byte(`{"payload":"cGxhaW4","signatures":[{"protected":"e30","signature":"c2ln"}]}`)
	for name, doc := range map[string][]byte{
		"a signed document":            signed,
		"a payload the schema refuses": []byte("default:\n  cache_ttl: PT15M\n"),
		"an empty document":            {},
		"a document that is too big":   []byte("# " + strings.Repeat("x", 4<<20) + "\n"),
		"no document":                  nil,
	} {
		wantRefusedPlan(t, name, reader(t, configDir(t, doc)), nil, a)
	}
}

// The slot map lists only P-384 keys: a node with another kind of key is not a listed peer.
func TestAKeyThatIsNotP384IsNotAListedPeer(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := node{"node-a", p256}
	doc := planWith(t, n)
	k := reader(t, configDir(t, doc))
	if _, err := k.PeerKey(context.Background(), doc, n.name); !errors.Is(err, yubikeypiv.ErrUnlisted) {
		t.Fatalf("a P-256 key: %v, want ErrUnlisted", err)
	}
}

// The reader needs a config directory that is there.
func TestTheReaderNeedsAConfigDirectory(t *testing.T) {
	if _, err := newPlanKeys(""); err == nil {
		t.Fatal("no directory was taken")
	}
	if _, err := newPlanKeys(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a directory that is missing was taken")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newPlanKeys(f); err == nil {
		t.Fatal("a file was taken for a directory")
	}
}
