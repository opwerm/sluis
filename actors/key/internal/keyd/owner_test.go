package keyd

import "testing"

// Every key that seals gets generations; `mac` and `pseudonym` do not (REQ-KEYS-043).
func TestOwnerVersioned(t *testing.T) {
	for _, p := range []string{"grant", "cookie", "chain", "data", "credential", "evidence", secretPurpose, programPurpose} {
		if !(owner{purpose: p}).versioned() {
			t.Errorf("%s is not versioned", p)
		}
	}
	for _, p := range []string{"mac", "pseudonym"} {
		if (owner{purpose: p}).versioned() {
			t.Errorf("%s is versioned", p)
		}
	}
}
