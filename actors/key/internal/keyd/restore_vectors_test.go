//go:build sluis_test

package keyd

import (
	"encoding/json"
	"os"
	"testing"

	"sluis.id/actors/key/internal/envelope"
)

// What a restore on the operator's machine opens with Rust is what key@ makes: a sealed record under the data key of a
// tenant. The vector is tests/testdata/key/record-vector.json, which the Rust tests read too (its key is public test data
// and protects nothing). The wraps of a data key are in the vectors of a pair (TestTheWrapVectorsOpenWithTheContextOfKey).
func TestTheRestoreRecordVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/testdata/key/record-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Installation string `json:"installation"`
		DataKey      string `json:"data_key"`
		Record       struct {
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
	r := v.Record
	env := unhex(t, r.Envelope)
	h, err := envelope.ParseHeader(env)
	if err != nil || h.Purpose != envelope.CodeEvidence || h.Generation != r.Generation {
		t.Fatalf("header %+v, %v", h, err)
	}
	plain, err := envelope.Open(unhex(t, v.DataKey), env, envelope.Address{Boundary: v.Installation, Tenant: r.Tenant, Kind: r.Kind, ID: r.ID})
	if err != nil || string(plain) != r.Plaintext {
		t.Fatalf("the record does not open: %q, %v", plain, err)
	}
}
