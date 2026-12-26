//go:build sluis_test

package keyd

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
)

// verifies: REQ-KEYS-053
// What a restore on the operator's machine opens with Rust is what key@ makes: a tenant's wrap and a boundary's wrap of a
// data key, for a recipient named by its label, and a sealed record under the key of the first. The vectors are the members
// wraps and record of tests/testdata/key/kv-wrap-vector.json, which the Rust tests read too (their keys are public test
// data and protect nothing).
func TestTheRestoreWrapAndRecordVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/testdata/key/kv-wrap-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Installation     string `json:"installation"`
		RecipientPrivate string `json:"recipient_private"`
		Wraps            []struct {
			Name             string `json:"name"`
			Tenant           string `json:"tenant"`
			Purpose          string `json:"purpose"`
			Generation       uint32 `json:"generation"`
			Recipient        string `json:"recipient"`
			EphemeralPrivate string `json:"ephemeral_private"`
			EphemeralPublic  string `json:"ephemeral_public"`
			DataKey          string `json:"data_key"`
			Wrapped          string `json:"wrapped_key"`
		} `json:"wraps"`
		Record struct {
			Wrap       string `json:"wrap"`
			Tenant     string `json:"tenant"`
			Kind       string `json:"kind"`
			ID         string `json:"id"`
			Generation uint32 `json:"generation"`
			Plaintext  string `json:"plaintext"`
			Envelope   string `json:"envelope"`
		} `json:"record"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Wraps) != 2 {
		t.Fatalf("%d wraps, want the tenant's and the boundary's", len(v.Wraps))
	}
	recipient, err := ecdh.P384().NewPrivateKey(unhex(t, v.RecipientPrivate))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(recipient.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	id, err := spkiThumbprint(spki)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: Config{Boundary: v.Installation}}
	keys := map[string][]byte{}
	for _, w := range v.Wraps {
		if w.Recipient != recipientLabel(id) {
			t.Errorf("%s: recipient %q is not the label of the recipient key, %q", w.Name, w.Recipient, recipientLabel(id))
		}
		ephemeral, err := ecdh.P384().NewPrivateKey(unhex(t, w.EphemeralPrivate))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ephemeral.PublicKey().Bytes(), unhex(t, w.EphemeralPublic)) {
			t.Fatalf("%s: the ephemeral keys are not one pair", w.Name)
		}
		secret, err := recipient.ECDH(ephemeral.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		c := s.wrapContext(keyRef{tenant: w.Tenant, purpose: w.Purpose, generation: w.Generation}, w.Recipient)
		key, err := wrap.Unwrap(c, secret, unhex(t, w.Wrapped))
		if err != nil || !bytes.Equal(key, unhex(t, w.DataKey)) {
			t.Fatalf("%s: the wrap does not open with the context of key@: %v", w.Name, err)
		}
		keys[w.Name] = key
	}
	r := v.Record
	env, err := hex.DecodeString(r.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	h, err := envelope.ParseHeader(env)
	if err != nil || h.Purpose != envelope.CodeEvidence || h.Generation != r.Generation {
		t.Fatalf("header %+v, %v", h, err)
	}
	plain, err := envelope.Open(keys[r.Wrap], env, envelope.Address{Boundary: v.Installation, Tenant: r.Tenant, Kind: r.Kind, ID: r.ID})
	if err != nil || string(plain) != r.Plaintext {
		t.Fatalf("the record does not open: %q, %v", plain, err)
	}
}
