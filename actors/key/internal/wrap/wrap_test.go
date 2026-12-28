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
	own, other := newPair(t), newPair(t)
	label := own.Public().Label()
	c := wrap.Context{Boundary: "dev", Tenant: "acme", Purpose: "data", Generation: 1, Recipient: label}
	dk := bytes.Repeat([]byte{7}, 32)
	enc, wrapped, err := wrap.SealPair(c, own.Public(), dk)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 1665 || len(wrapped) != 48 {
		t.Fatalf("enc %d bytes, wrapped %d bytes", len(enc), len(wrapped))
	}
	got, err := wrap.OpenPair(t.Context(), c, own, enc, wrapped)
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
		if _, err := wrap.OpenPair(t.Context(), c, own, enc, wrapped); !errors.Is(err, pair.ErrOpen) {
			t.Errorf("opened under another %s: %v", name, err)
		}
	}
	c.Recipient = other.Public().Label()
	if _, err := wrap.OpenPair(t.Context(), c, own, enc, wrapped); !errors.Is(err, wrap.ErrRecipient) {
		t.Errorf("opened for another recipient: %v", err)
	}
	if _, err := wrap.OpenPair(t.Context(), c, other, enc, wrapped); !errors.Is(err, pair.ErrOpen) {
		t.Errorf("opened with another recipient's pair: %v", err)
	}
}
