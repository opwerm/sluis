package wrap

import (
	"context"
	"errors"
	"fmt"
	"math"

	"atoom.id/key/pair"
)

// The form of a wrap (ADR 0101): a data key sealed by one pair of an ML-KEM-1024 key and a P-384 key for another, or for
// itself. Whoever wants to open it must break both keys of the recipient, and it opens only under the maker that made it. The
// form is atoom's, pair.FormProven, and its name stands in what the wrap is bound to. What sluis binds a wrap to is
// Context.info.

const (
	// PairForm is the name of the form, as a DataKeyWrap says it in its field form. It is the one form that key@ makes and
	// opens.
	PairForm = pair.FormProven
	// PairEncLen is the length of what the maker adds: the ML-KEM ciphertext and an ephemeral P-384 point.
	PairEncLen = pair.EncapsulatedSize
	// PairWrappedLen is the length of a data key that is sealed for a pair.
	PairWrappedLen = DataKeyLen + pair.Overhead
)

// The pair itself, for the rest of key@, which reaches atoom's key pair through this package alone
// (docs/reference/approved-libraries.md).
type (
	// PairPrivate is a pair that opens: the ML-KEM-1024 half in memory and the P-384 half behind PairAgree.
	PairPrivate = pair.Private
	// PairPublic is the two public halves of a pair.
	PairPublic = pair.Public
	// PairAgree is one key agreement of the P-384 half.
	PairAgree = pair.Agree
)

// PairSeedSize is the length of the seed of the ML-KEM-1024 half.
const PairSeedSize = pair.SeedSize

var (
	// NewPairPrivate is the pair of a seed, a P-384 public key and whoever holds its private half.
	NewPairPrivate = pair.NewPrivate
	// ParsePairPublic reads a joined public pair.
	ParsePairPublic = pair.ParsePublic
	// SoftwareAgree is the P-384 half of a key that is held in software.
	SoftwareAgree = pair.Software
	// ErrAgree is a key agreement that failed, told apart from a wrap that does not open.
	ErrAgree = pair.ErrAgree
)

// ErrRecipient is a context that names another recipient than the pair that was given.
var ErrRecipient = errors.New("wrap: the context names another recipient than this pair")

// pairBinding is what a wrap for the pair p is bound to: the octets of info. It refuses a context that is not for p, and one
// that info would not write in the one way that both languages read: a part that is longer than its length field can say, and
// a tenant that is left out in place of "-".
func (c Context) pairBinding(p *pair.Public) ([]byte, error) {
	if c.Recipient != p.Label() {
		return nil, ErrRecipient
	}
	if c.Tenant == "" {
		return nil, errors.New(`wrap: the context names no tenant, not even "-"`)
	}
	for _, s := range []string{c.Boundary, c.Tenant, c.Purpose} {
		if len(s) > math.MaxUint16 {
			return nil, errors.New("wrap: a part of the context is too long")
		}
	}
	return c.info(), nil
}

// ErrMaker is a wrap that is made or opened without a maker.
var ErrMaker = errors.New("wrap: no maker")

// SealPair wraps dataKey, as the pair maker, for both public halves of recipient, whose label c.Recipient must be. The maker may
// be the recipient. It asks the maker's P-384 half for one key agreement. It returns what the recipient needs beside its keys
// (PairEncLen bytes) and the wrapped key (PairWrappedLen bytes). Neither is secret.
//
// An agreement that failed is pair.ErrAgree with the error of whoever holds the P-384 half.
func SealPair(ctx context.Context, c Context, maker *pair.Private, recipient *pair.Public, dataKey []byte) (enc, wrapped []byte, err error) {
	if maker == nil {
		return nil, nil, ErrMaker
	}
	if recipient == nil {
		return nil, nil, errors.New("wrap: no recipient")
	}
	binding, err := c.pairBinding(recipient)
	if err != nil {
		return nil, nil, err
	}
	if len(dataKey) != DataKeyLen {
		return nil, nil, errors.New("wrap: data key is not 32 bytes")
	}
	if enc, wrapped, err = maker.SealTo(ctx, recipient, binding, dataKey); err != nil {
		return nil, nil, fmt.Errorf("wrap: %w", err)
	}
	return enc, wrapped, nil
}

// OpenPair opens a wrap that SealPair of the pair maker made for the pair of key, whose label c.Recipient must be. The caller
// takes maker from the KeyPlan and never from the store. It asks the P-384 half for two key agreements, and for none when the
// context names another recipient or a part of the wrap has another length.
//
// For errors.Is, a refusal is ErrRecipient; or pair.ErrOpen, a wrap that does not open or that another maker made, which says
// nothing more; or pair.ErrAgree, an agreement that failed, with the error of whoever holds the P-384 half. So a card that did
// not answer is not taken for a wrap that was changed. A call without a key or a maker, or with a context that is none, is
// another error. The caller wipes the data key.
func OpenPair(ctx context.Context, c Context, key *pair.Private, maker *pair.Public, enc, wrapped []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("wrap: no key to open with")
	}
	if maker == nil {
		return nil, ErrMaker
	}
	binding, err := c.pairBinding(key.Public())
	if err != nil {
		return nil, err
	}
	if len(enc) != PairEncLen || len(wrapped) != PairWrappedLen {
		return nil, fmt.Errorf("wrap: a part has the wrong length: %w", pair.ErrOpen)
	}
	dataKey, err := key.OpenFrom(ctx, maker, binding, enc, wrapped)
	if err != nil {
		return nil, fmt.Errorf("wrap: %w", err)
	}
	if len(dataKey) != DataKeyLen {
		clear(dataKey)
		return nil, fmt.Errorf("wrap: unwrapped key has the wrong length: %w", pair.ErrOpen)
	}
	return dataKey, nil
}
