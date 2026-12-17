package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/truvity/atoom/key/yubikeypiv"

	configv2alpha1 "github.com/truvity/sluis/v2/gen/go/sluis/config/v2alpha1"
	"github.com/truvity/sluis/v2/kits/go/configpayload"
	"github.com/truvity/sluis/v2/kits/go/pinrelease"
)

// The card driver reads the KeyPlan of a PIN release itself (ADR 0006, "Touch and PIN"; #914): from its own read-only path of
// the boundary's config source (--config-dir), the plain document, and it reads the slot map from those bytes. What key@
// hands it is not what it trusts: the bytes are only cross-checked against the source, and a mismatch is refused. So a
// compromised key@ cannot make it seal the PIN to, or take an answer from, a key that the source does not list.
//
// No configuration is signed. What makes the bytes trustworthy is the path they travel: the directory is written by the review
// of the repository that holds the configuration and by nobody on the node, store@'s user cannot write it, and the driver
// reads it read-only under its own identity.
//
// The driver is atoom's (github.com/truvity/atoom/key/yubikeypiv); the KeyPlan is sluis's own contract, so the read is made here
// and plugged in through the interface yubikeypiv.PeerKeys: the driver asks for the pin-release key that the plan lists for a
// node, and checks the signature of the text with it.
//
// What the driver does not check: revocation. It cannot read the store, so a KeyRevocation of a peer's pin-release key
// is key@'s check; a compromised key@ can still use a revoked peer key until a KeyPlan that drops it is in the source.

// planFile is the KeyPlan document in the config directory: `<kebab-case kind>.jws`, whose name the file driver of store@
// hard-codes; what it holds is the plain payload.
const planFile = "key-plan.jws"

// planKeys is the PeerKeys of the card driver: the config directory it reads the KeyPlan from.
type planKeys struct {
	dir string
}

// newPlanKeys makes the reader. dir is the boundary's config directory, which the driver reads and never writes; it must be there.
func newPlanKeys(dir string) (*planKeys, error) {
	if dir == "" {
		return nil, errors.New("the config directory is required")
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("config directory %s is missing", dir)
	}
	return &planKeys{dir: dir}, nil
}

// PeerKey implements yubikeypiv.PeerKeys: it reads the KeyPlan of the source and returns the pin-release key that its slot map
// lists for the node. A document that is refused is any error but ErrUnlisted; a node that the plan does not list with an EC
// P-384 pin-release key is ErrUnlisted. (The driver also refuses its own node.) given is what key@ read; it is not trusted, and a
// plan that differs from the one in the source is refused.
func (k *planKeys) PeerKey(_ context.Context, given []byte, node string) (*ecdsa.PublicKey, error) {
	slotMap, err := k.slotMap(given)
	if err != nil {
		return nil, err
	}
	pub, ok := peerKey(slotMap, node)
	if !ok {
		return nil, yubikeypiv.ErrUnlisted
	}
	return pub, nil
}

var _ yubikeypiv.PeerKeys = (*planKeys)(nil)

// errPlan is a KeyPlan that the driver refuses. It names the rule, never a value of the document.
type errPlan struct{ why string }

func (e *errPlan) Error() string { return "the KeyPlan is refused: " + e.why }

// slotMap reads the KeyPlan of the source and returns its slot map. A document that is signed, not plain, or one the schema or the
// reader refuses, is refused. given, the bytes key@ passed, is only compared with the document of the source: a plan that key@
// holds and the source does not is refused, and so is a source whose document has changed under the driver, which key@ retries.
func (k *planKeys) slotMap(given []byte) ([]*configv2alpha1.NodeSlotMap, error) {
	doc, err := readPlan(k.dir)
	if err != nil {
		return nil, &errPlan{err.Error()}
	}
	if err := configpayload.RefuseSigned(doc); err != nil {
		return nil, &errPlan{err.Error()}
	}
	if len(given) > 0 && !bytes.Equal(given, doc) {
		return nil, &errPlan{"the KeyPlan that key@ gave is not the one in the config source"}
	}
	m, err := pinrelease.SlotMapOf(doc)
	if err != nil {
		return nil, &errPlan{"the slot map: " + err.Error()}
	}
	return m, nil
}

// readPlan reads the KeyPlan document of the config directory, to at most configpayload.MaxDocument bytes.
func readPlan(dir string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, planFile)) //nolint:gosec // the boundary's config directory, named by the operator
	if err != nil {
		return nil, errors.New("the document cannot be read from the config directory")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, configpayload.MaxDocument+1))
	if err != nil || len(b) > configpayload.MaxDocument {
		return nil, errors.New("the document cannot be read from the config directory")
	}
	return b, nil
}

// peerKey is the pin-release key that the slot map lists for a peer: slot 87 of a node, an EC P-384 key.
func peerKey(slotMap []*configv2alpha1.NodeSlotMap, node string) (*ecdsa.PublicKey, bool) {
	if node == "" {
		return nil, false
	}
	k, ok := pinrelease.SignerKey(slotMap, node)
	if !ok {
		return nil, false
	}
	pub, err := x509.ParsePKIXPublicKey(k.GetPublicKey())
	if err != nil {
		return nil, false
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P384() {
		return nil, false
	}
	return ec, true
}
