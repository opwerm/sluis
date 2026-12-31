package keyd

import "testing"

// Every key that seals is used at its newest generation; `mac` and `pseudonym` do not (REQ-KEYS-043).
func TestOwnerSealsAtNewest(t *testing.T) {
	for _, p := range []string{"grant", "cookie", "chain", "data", "credential", "evidence", secretPurpose, programPurpose} {
		if !(owner{purpose: p}).sealsAtNewest() {
			t.Errorf("%s does not seal at its newest generation", p)
		}
	}
	for _, p := range []string{"mac", "pseudonym"} {
		if (owner{purpose: p}).sealsAtNewest() {
			t.Errorf("%s seals at its newest generation", p)
		}
	}
}
