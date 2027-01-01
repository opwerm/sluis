//go:build sluis_test

package keyd

import (
	"strings"
	"testing"
)

// The tenant of a refusal is a tenant id or none, as the emitter accepts it: every other word is "invalid".
func TestTheTenantOfARefusalIsATenantID(t *testing.T) {
	long := strings.Repeat("a", 128)
	for in, want := range map[string]string{
		"": "", "acme": "acme", "a.b-c_d": "a.b-c_d", "-a": "-a", "_": "_", "...": "...", long: long,
		"*": "invalid", "-": "invalid", ".": "invalid", "..": "invalid", "Acme": "invalid", "a b": "invalid", long + "a": "invalid",
	} {
		if got := safeTenant(in); got != want {
			t.Errorf("safeTenant(%q) = %q, want %q", in, got, want)
		}
	}
}
