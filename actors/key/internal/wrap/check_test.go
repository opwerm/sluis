package wrap_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"sluis.id/actors/key/internal/wrap"
)

type checkVector struct {
	Name       string  `json:"name"`
	DataKey    unhexed `json:"data_key"`
	Boundary   string  `json:"boundary"`
	Tenant     string  `json:"tenant"`
	Purpose    string  `json:"purpose"`
	Generation uint32  `json:"generation"`
	Recipient  string  `json:"recipient"`
	ID         string  `json:"id"`
	Form       string  `json:"form"`
	Ephemeral  unhexed `json:"ephemeral"`
	Wrapped    unhexed `json:"wrapped"`
	Check      unhexed `json:"check"`
}

func (v checkVector) context() wrap.Context {
	return wrap.Context{Boundary: v.Boundary, Tenant: v.Tenant, Purpose: v.Purpose, Generation: v.Generation, Recipient: v.Recipient}
}

func (v checkVector) item() wrap.Item {
	return wrap.Item{ID: v.ID, Form: v.Form, Ephemeral: v.Ephemeral, Wrapped: v.Wrapped}
}

func checkVectors(t *testing.T) []checkVector {
	t.Helper()
	raw, err := os.ReadFile("../../../../tests/testdata/key/data-key-check-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Checks []checkVector `json:"checks"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Checks) != 4 {
		t.Fatalf("%d vectors, want 4", len(file.Checks))
	}
	return file.Checks
}

// The Rust tests of sluis-backup read the same vectors, which neither language made.
//
// verifies: REQ-KEYS-338
func TestTheVectorsOfTheCheck(t *testing.T) {
	for _, v := range checkVectors(t) {
		got, err := wrap.Check(v.DataKey, v.context(), v.item())
		if err != nil || !bytes.Equal(got, v.Check) {
			t.Errorf("%s: %x, %v, want %x", v.Name, got, err, v.Check)
		}
		if !wrap.Checks(v.DataKey, v.context(), v.item(), v.Check) {
			t.Errorf("%s: the check of the vector is refused", v.Name)
		}
	}
}

// The check covers each part of the item and of its context, and where one part ends.
//
// verifies: REQ-KEYS-338
func TestTheCheckCoversEveryPart(t *testing.T) {
	v := checkVectors(t)[1]
	for name, change := range map[string]func(*checkVector){
		"the data key":    func(v *checkVector) { v.DataKey = bytes.Repeat([]byte{1}, wrap.DataKeyLen) },
		"the boundary":    func(v *checkVector) { v.Boundary = "prod" },
		"the tenant":      func(v *checkVector) { v.Tenant = "globex" },
		"the purpose":     func(v *checkVector) { v.Purpose = "mac" },
		"the generation":  func(v *checkVector) { v.Generation++ },
		"the recipient":   func(v *checkVector) { v.Recipient = strings.ToUpper(v.Recipient) },
		"the id":          func(v *checkVector) { v.ID += "x" },
		"the form":        func(v *checkVector) { v.Form = "atoom-key-pair-v1" },
		"the first part":  func(v *checkVector) { v.Ephemeral = append(bytes.Clone(v.Ephemeral), 0) },
		"the second part": func(v *checkVector) { v.Wrapped = v.Wrapped[1:] },
		"an octet moved between the parts": func(v *checkVector) {
			v.Ephemeral, v.Wrapped = append(bytes.Clone(v.Ephemeral), v.Wrapped[0]), v.Wrapped[1:]
		},
		"the check":     func(v *checkVector) { v.Check = append([]byte{v.Check[0] ^ 1}, v.Check[1:]...) },
		"no check":      func(v *checkVector) { v.Check = nil },
		"a short check": func(v *checkVector) { v.Check = v.Check[:32] },
	} {
		other := v
		change(&other)
		if wrap.Checks(other.DataKey, other.context(), other.item(), other.Check) {
			t.Errorf("%s changed, and the check is right", name)
		}
	}
	if _, err := wrap.Check(v.DataKey[:31], v.context(), v.item()); err == nil {
		t.Error("a check under a key of 31 octets")
	}
	long := v.context()
	long.Tenant = strings.Repeat("a", 1<<16)
	if _, err := wrap.Check(v.DataKey, long, v.item()); err == nil {
		t.Error("a check with a tenant that its length does not count")
	}
}
