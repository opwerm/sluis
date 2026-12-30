package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"atoom.id/key/yubikeypiv"

	"sluis.id/kits/go/configpayload"
	"sluis.id/kits/go/pinrelease"
)

// The card driver reads the list of its peers' keys itself (ADR 0006, "Touch and PIN"; #914): from its own read-only path
// of the boundary's config source (--config-dir), the plain documents. Nothing of it comes from the request or from key@, so a
// compromised key@ cannot make it seal the PIN to, or take an answer from, a key that the source does not list.
//
// No configuration is signed. What makes the bytes trustworthy is the path they travel: the directory is written by the review
// of the repository that holds the configuration and by nobody on the node, store@'s user cannot write it, and the driver
// reads it read-only under its own identity.
//
// The driver is atoom's (atoom.id/key/yubikeypiv); the KeyPlan is sluis's own contract, so the read is made here
// and plugged in through the interface yubikeypiv.PeerKeys: the driver asks for the pin-release key of one node, and checks
// the signature of the text with it.
//
// Revocation: a node that the KeyPlan no longer lists as a board, and one whose pin-release key or pair the key revocation
// declaration of the source names, get no answer. What the driver does not check is what it cannot read, the store: a key or a
// node that was revoked on key@'s admin socket alone is key@'s check.

// planFile is the KeyPlan document in the config directory: `<kebab-case kind>.jws`, whose name the file driver of store@
// hard-codes; what it holds is the plain payload.
const planFile = "key-plan.jws"

// planKeys is the PeerKeys of the card driver: the config directory it reads the KeyPlan and the declaration from.
type planKeys struct {
	dir      string
	boundary string

	mu sync.Mutex
	// revoked are the key ids and the labels of pairs that a declaration has named since the start: a revocation seen is not taken back
	// (ADR 0041). A key id has 43 characters and a label 52. It is in memory; key@ keeps its own set.
	revoked map[string]bool
}

// newPlanKeys makes the reader. dir is the boundary's config directory, which the driver reads and never writes; it must be there.
func newPlanKeys(dir, boundary string) (*planKeys, error) {
	if dir == "" {
		return nil, errors.New("the config directory is required")
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("config directory %s is missing", dir)
	}
	return &planKeys{dir: dir, boundary: boundary, revoked: map[string]bool{}}, nil
}

// PeerKey implements yubikeypiv.PeerKeys: it reads the source and returns the pin-release key that the KeyPlan lists for the
// node. A node that is not listed as a board, or whose key is revoked, is ErrUnlisted. A document that is refused is any other
// error, and then nothing is released to anybody.
func (k *planKeys) PeerKey(_ context.Context, node string) (*ecdsa.PublicKey, error) {
	revoked, err := k.revokedNames()
	if err != nil {
		return nil, &errSource{"the key revocation declaration", err}
	}
	doc, err := readDocument(k.dir, planFile)
	if err == nil {
		err = configpayload.RefuseSigned(doc)
	}
	if err != nil {
		return nil, &errSource{"the KeyPlan", err}
	}
	pub, label, err := pinrelease.ListedPeer(doc, node)
	if err != nil {
		return nil, &errSource{"the KeyPlan", err}
	}
	if pub == nil {
		return nil, yubikeypiv.ErrUnlisted
	}
	kid, err := pinrelease.Thumbprint(pub)
	if err != nil || revoked[kid] || revoked[label] {
		return nil, yubikeypiv.ErrUnlisted
	}
	return pub, nil
}

// revokedNames is every key id, and every label of a pair, that the declaration of the source names now or has named since the start. A
// source with no declaration names none. A declaration that cannot be read or is refused is an error: "not revoked" is not assumed.
func (k *planKeys) revokedNames() (map[string]bool, error) {
	var named []string
	doc, err := readDocument(k.dir, pinrelease.DeclarationFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := configpayload.RefuseSigned(doc); err != nil {
			return nil, err
		}
		d, err := pinrelease.DecodeDeclaration(doc, 0)
		if err != nil {
			return nil, err
		}
		if d.GetBoundary() != k.boundary {
			return nil, errors.New("boundary: of another boundary")
		}
		named = slices.Concat(d.GetKids(), d.GetRecipients())
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, name := range named {
		k.revoked[name] = true
	}
	return maps.Clone(k.revoked), nil
}

var _ yubikeypiv.PeerKeys = (*planKeys)(nil)

// errSource is a document of the source that the driver refuses. It names the rule, never a value of the document.
type errSource struct {
	doc string
	err error
}

func (e *errSource) Error() string { return e.doc + " is refused: " + e.err.Error() }

func (e *errSource) Unwrap() error { return e.err }

// errRead is a document that cannot be read.
var errRead = errors.New("the document cannot be read from the config directory")

// readDocument reads one document of the config directory, to at most configpayload.MaxDocument bytes. The error of a document
// that is absent is os.ErrNotExist too.
func readDocument(dir, file string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, file)) //nolint:gosec // the boundary's config directory, named by the operator
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", errRead, os.ErrNotExist)
		}
		return nil, errRead
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, configpayload.MaxDocument+1))
	if err != nil || len(b) > configpayload.MaxDocument {
		return nil, errRead
	}
	return b, nil
}
