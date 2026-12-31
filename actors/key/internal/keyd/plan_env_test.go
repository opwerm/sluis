//go:build sluis_test

package keyd

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// writeSource puts a document into a config directory as a delivery path does: a file of its own, replaced by a rename, so a
// reader sees the old document or the new one and never half of one.
func writeSource(t *testing.T, dir, name string, doc []byte) {
	t.Helper()
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

// jwsLooking wraps a payload in the general JSON serialisation of a JWS, as a signed document of the old protocol was. Nothing
// verifies it: key@ refuses it for what it is, a document that is not plain.
func jwsLooking(payload []byte) []byte {
	return []byte(`{"payload":"` + base64.RawURLEncoding.EncodeToString(payload) + `","signatures":[{"protected":"e30","signature":"AAAA"}]}`)
}

// sha384Hex is the SHA-384 of a document in lower-case hex, as the facts of key@ give it.
func sha384Hex(doc []byte) string {
	sum := sha512.Sum384(doc)
	return hex.EncodeToString(sum[:])
}

// readSourceFile is the document of a config directory, or nil when there is none.
func readSourceFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the test's own directory
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// planPayload renders a KeyPlan as the reviewed file: the mapping from item id to item, as JSON, which is YAML.
func planPayload(t *testing.T, plan *configv2alpha1.KeyPlan) []byte {
	t.Helper()
	item := map[string]any{}
	if plan.GetCacheTtl() != nil {
		item["cache_ttl"] = fmt.Sprintf("%ds", int64(plan.GetCacheTtl().AsDuration().Seconds()))
	}
	if plan.GetRemoveUnlistedWraps() {
		item["remove_unlisted_wraps"] = true
	}
	for _, l := range plan.GetLeastGenerations() {
		of := map[string]any{"generation": l.GetGeneration()}
		if l.GetStore() != "" {
			of["store"] = l.GetStore()
		}
		if l.GetProgramKey() != "" {
			of["program_key"] = l.GetProgramKey()
		}
		if l.GetPurpose() != "" {
			of["purpose"] = l.GetPurpose()
		}
		if l.GetTenant() != "" {
			of["tenant"] = l.GetTenant()
		}
		least, _ := item["least_generations"].([]any)
		item["least_generations"] = append(least, of)
	}
	if len(plan.GetRecipients()) > 0 {
		item["recipients"] = plan.GetRecipients()
	}
	if len(plan.GetRecoveryKeys()) > 0 {
		var keys []string
		for _, k := range plan.GetRecoveryKeys() {
			keys = append(keys, base64.RawURLEncoding.EncodeToString(k))
		}
		item["recovery_keys"] = keys
	}
	if len(plan.GetNodeKeys()) > 0 {
		var keys []string
		for _, k := range plan.GetNodeKeys() {
			keys = append(keys, base64.RawURLEncoding.EncodeToString(k))
		}
		item["node_keys"] = keys
	}
	var purposes []map[string]string
	for _, p := range plan.GetPurposes() {
		m := map[string]string{"purpose": p.GetPurpose(), "algorithm": p.GetAlgorithm()}
		if p.GetSlot() != "" {
			m["slot"] = p.GetSlot()
		}
		purposes = append(purposes, m)
	}
	if purposes != nil {
		item["purposes"] = purposes
	}
	if len(plan.GetSlotMap()) > 0 {
		enc := base64.RawURLEncoding
		var nodes []map[string]any
		for _, n := range plan.GetSlotMap() {
			var slots []map[string]string
			for _, k := range n.GetSlots() {
				m := map[string]string{"slot": k.GetSlot(), "purpose": k.GetPurpose(), "public_key": enc.EncodeToString(k.GetPublicKey())}
				if len(k.GetAttestation()) > 0 {
					m["attestation"] = enc.EncodeToString(k.GetAttestation())
					m["attestation_signer"] = enc.EncodeToString(k.GetAttestationSigner())
				}
				slots = append(slots, m)
			}
			nodes = append(nodes, map[string]any{"node": n.GetNode(), "slots": slots})
		}
		item["slot_map"] = nodes
	}
	b, err := json.Marshal(map[string]any{"default": item})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// boundaryPayload renders a Boundary as the reviewed file: the mapping from item id to item, as JSON, which is YAML.
func boundaryPayload(t *testing.T, b *configv2alpha1.Boundary) []byte {
	t.Helper()
	item := map[string]any{
		"name": b.GetName(), "kind": b.GetKind(), "level": b.GetLevel(), "environment": b.GetEnvironment(),
		"issuer": b.GetIssuer(), "uid_block": b.GetUidBlock(),
	}
	if b.GetDefaultTenant() != "" {
		item["default_tenant"] = b.GetDefaultTenant()
	}
	if len(b.GetDeclaredKinds()) > 0 {
		item["declared_kinds"] = b.GetDeclaredKinds()
	}
	if b.GetTokenCertificate() {
		item["token_certificate"] = true
	}
	out, err := json.Marshal(map[string]any{"default": item})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
