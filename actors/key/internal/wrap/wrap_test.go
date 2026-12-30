package wrap_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"

	"atoom.id/key/pair"

	"sluis.id/actors/key/internal/wrap"
)

// newPair is a new pair with its P-384 half in software.
func newPair(t *testing.T) *wrap.PairPrivate {
	t.Helper()
	seed := make([]byte, wrap.PairSeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := wrap.NewPairPrivate(seed, k.PublicKey(), wrap.SoftwareAgree(k))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// verifies: REQ-ISO-068
func TestWrapRoundTrip(t *testing.T) {
	own, maker, other := newPair(t), newPair(t), newPair(t)
	label := own.Public().Label()
	c := wrap.Context{Boundary: "dev", Tenant: "acme", Purpose: "data", Generation: 1, Recipient: label}
	dk := bytes.Repeat([]byte{7}, 32)
	enc, wrapped, err := wrap.SealPair(t.Context(), c, maker, own.Public(), dk)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 1665 || len(wrapped) != 48 {
		t.Fatalf("enc %d bytes, wrapped %d bytes", len(enc), len(wrapped))
	}
	got, err := wrap.OpenPair(t.Context(), c, own, maker.Public(), enc, wrapped)
	if err != nil || !bytes.Equal(got, dk) {
		t.Fatalf("OpenPair = %x, %v", got, err)
	}
	// The wrap is bound to its context: it opens under no other.
	for name, c := range map[string]wrap.Context{
		"boundary":   {Boundary: "prod", Tenant: "acme", Purpose: "data", Generation: 1, Recipient: label},
		"tenant":     {Boundary: "dev", Tenant: "globex", Purpose: "data", Generation: 1, Recipient: label},
		"purpose":    {Boundary: "dev", Tenant: "acme", Purpose: "evidence", Generation: 1, Recipient: label},
		"generation": {Boundary: "dev", Tenant: "acme", Purpose: "data", Generation: 2, Recipient: label},
	} {
		if _, err := wrap.OpenPair(t.Context(), c, own, maker.Public(), enc, wrapped); !errors.Is(err, pair.ErrOpen) {
			t.Errorf("opened under another %s: %v", name, err)
		}
	}
	// It opens under the maker that made it alone, and the recipient itself is another maker too.
	for name, as := range map[string]*wrap.PairPublic{"another maker": other.Public(), "the recipient": own.Public()} {
		if got, err := wrap.OpenPair(t.Context(), c, own, as, enc, wrapped); !errors.Is(err, pair.ErrOpen) || got != nil {
			t.Errorf("opened as made by %s: %x, %v", name, got, err)
		}
	}
	c.Recipient = other.Public().Label()
	if _, err := wrap.OpenPair(t.Context(), c, own, maker.Public(), enc, wrapped); !errors.Is(err, wrap.ErrRecipient) {
		t.Errorf("opened for another recipient: %v", err)
	}
	if _, err := wrap.OpenPair(t.Context(), c, other, maker.Public(), enc, wrapped); !errors.Is(err, pair.ErrOpen) {
		t.Errorf("opened with another recipient's pair: %v", err)
	}
}

// A wrap opens only under the maker that made it: one of an unknown pair and one of the first form, which has no maker, open under none
// that is listed.
func TestAWrapFromAnUnknownMakerDoesNotOpen(t *testing.T) {
	own, maker, unknown := newPair(t), newPair(t), newPair(t)
	c := wrap.Context{Boundary: "dev", Tenant: "-", Purpose: "grant", Generation: 1, Recipient: own.Public().Label()}
	dk := bytes.Repeat([]byte{9}, 32)
	enc, wrapped, err := wrap.SealPair(t.Context(), c, unknown, own.Public(), dk)
	if err != nil {
		t.Fatal(err)
	}
	first, firstWrapped, err := own.Public().Seal(wrap.Info(c), dk)
	if err != nil {
		t.Fatal(err)
	}
	for name, of := range map[string][2][]byte{"an unknown pair": {enc, wrapped}, "the first form": {first, firstWrapped}} {
		for as, listed := range map[string]*wrap.PairPublic{"a listed maker": maker.Public(), "the recipient itself": own.Public()} {
			if got, err := wrap.OpenPair(t.Context(), c, own, listed, of[0], of[1]); !errors.Is(err, pair.ErrOpen) || got != nil {
				t.Errorf("%s opened as made by %s: %x, %v", name, as, got, err)
			}
		}
	}
}

// A wrap for oneself is how a node keeps a data key that another node made.
func TestAPairWrapsForItself(t *testing.T) {
	own := newPair(t)
	c := wrap.Context{Boundary: "dev", Tenant: "acme", Purpose: "data", Generation: 1, Recipient: own.Public().Label()}
	dk := bytes.Repeat([]byte{7}, 32)
	enc, wrapped, err := wrap.SealPair(t.Context(), c, own, own.Public(), dk)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wrap.OpenPair(t.Context(), c, own, own.Public(), enc, wrapped); err != nil || !bytes.Equal(got, dk) {
		t.Fatalf("OpenPair = %x, %v", got, err)
	}
	if _, _, err := wrap.SealPair(t.Context(), c, nil, own.Public(), dk); !errors.Is(err, wrap.ErrMaker) {
		t.Errorf("sealed without a maker: %v", err)
	}
	if _, err := wrap.OpenPair(t.Context(), c, own, nil, enc, wrapped); !errors.Is(err, wrap.ErrMaker) {
		t.Errorf("opened without a maker: %v", err)
	}
}
