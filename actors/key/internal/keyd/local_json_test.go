//go:build sluis_test

package keyd

import (
	"os"
	"slices"
	"testing"
)

// The config sources of the local installation are JSON in the Protobuf JSON mapping (ADR 0066), durations in whole seconds.
// key@ takes its KeyPlan and Boundary from the bytes it verified, so its readers read the committed sources as they are,
// schema first, with the values the local installation means.
func TestTheReadersTakeTheJSONSourcesOfTheLocalInstallation(t *testing.T) {
	const dir = "../../../../tests/installations/local/config/"
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(dir + name) //nolint:gosec // a file of the repository
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	plan, err := decodeKeyPlan(read("key-plan.json"))
	if err != nil {
		t.Fatalf("key-plan.json: %v", err)
	}
	if got := plan.GetCacheTtl().GetSeconds(); got != 900 {
		t.Errorf("cache_ttl: %d s, want 900", got)
	}
	var purposes []string
	for _, p := range plan.GetPurposes() {
		purposes = append(purposes, p.GetPurpose()+"/"+p.GetAlgorithm()+"/"+p.GetSlot())
	}
	want := []string{"wrapping/ECDH-P384/9d", "token-signing/ES384/9a", "audit-log/ES256/84", "data/AES-256-GCM/"}
	if !slices.Equal(purposes, want) {
		t.Errorf("purposes: %v, want %v", purposes, want)
	}
	if len(plan.GetRecipients()) != 0 || len(plan.GetSlotMap()) != 0 {
		t.Error("the committed plan names recipients or a slot map; the harness fills them")
	}

	b, err := decodeBoundary(read("boundary.json"))
	if err != nil {
		t.Fatalf("boundary.json: %v", err)
	}
	for field, c := range map[string][2]string{
		"name":           {b.GetName(), "dev"},
		"kind":           {b.GetKind(), "environment"},
		"level":          {b.GetLevel(), "L2"},
		"environment":    {b.GetEnvironment(), "development"},
		"issuer":         {b.GetIssuer(), "https://sluis.dev.local.test"},
		"default_tenant": {b.GetDefaultTenant(), "operator"},
		"trust_domain":   {b.GetTrustDomain(), "dev.local.test"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: %q, want %q", field, c[0], c[1])
		}
	}
	if b.GetUidBlock() != 0 || b.GetTokenCertificate() {
		t.Error("uid_block or token_certificate is not as committed")
	}
	if got := b.GetAcrValuesSupported(); !slices.Equal(got, []string{"urn:example:acr:mfa", "urn:sluis:acr:passkey"}) {
		t.Errorf("acr_values_supported: %v", got)
	}
	if got := b.GetDeclaredKinds(); len(got) != 11 || !slices.Contains(got, "KeyPlan") || !slices.Contains(got, "SignInMethods") {
		t.Errorf("declared_kinds: %v", got)
	}
}
