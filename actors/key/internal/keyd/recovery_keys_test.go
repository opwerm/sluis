//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"sluis.id/actors/key/internal/envelope"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// A key of recovery_keys is base64url without padding, as the byte fields of the slot map are.
func TestRecoveryKeyEncoding(t *testing.T) {
	pair := recoveryPair(t).Public()
	for name, key := range map[string]string{
		"padded":   base64.URLEncoding.EncodeToString(append(pair.Bytes(), 0)),
		"standard": "ab+/",
		"empty":    "",
	} {
		b, err := json.Marshal(map[string]any{"default": map[string]any{
			"cache_ttl": "900s", "recipients": []string{pair.Label()}, "recovery_keys": []string{key},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeKeyPlan(b); err == nil || !strings.Contains(err.Error(), "recovery_keys") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// verifies: REQ-KEYS-052, REQ-KEYS-286
// The recovery pair is listed in the KeyPlan and nowhere else: no KeyCertificate is injected into the store. A data key
// made before it was listed gains its wrap in the next rewrap pass, with no sealed value touched, a data key made
// after has it from the start, the holder of the private halves opens both, and the check names it and passes.
func TestRecoveryKeyOfTheKeyPlanOpensNewAndExistingDataKeys(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	old := e.cookieEnvelope(a, "s1")
	oldCopy := bytes.Clone(old)

	recovery := recoveryPair(t)
	label := recovery.Public().Label()
	e.listRecovery(recovery)
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	grant := a.grant("session", []string{"acme"}, []string{"seal", "open"}, time.Minute)
	fresh, err := seal1(a.client("session"), "data", "person", "acme", vecID, []byte("tenant value"), grant)
	if err != nil {
		t.Fatal(err)
	}

	for key, got := range e.keysOfWraps(t) {
		if len(got) != 2 || !got[label] || !got[a.srv.pairLabel] {
			t.Errorf("%s has wraps for %v, want the node and the recovery recipient", key, got)
		}
	}
	addr := envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: "cookie", ID: "s1"}
	if pt, err := envelope.Open(openAsHolder(t, e, recovery, "", "cookie"), oldCopy, addr); err != nil || string(pt) != "a cookie" {
		t.Errorf("the recovery key does not open the existing data key's value: %q, %v", pt, err)
	}
	addr = envelope.Address{Boundary: testBoundary, Tenant: "acme", Kind: "person", ID: vecID}
	if pt, err := envelope.Open(openAsHolder(t, e, recovery, "acme", "data"), fresh, addr); err != nil || string(pt) != "tenant value" {
		t.Errorf("the recovery key does not open the new data key's value: %q, %v", pt, err)
	}
	certs, err := a.srv.listCertificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 || certs[0].id != a.srv.wrappingID {
		t.Fatalf("the store holds the certificates %v, want the one of the node", certs)
	}

	var out bytes.Buffer
	a.srv.cfg.Out = &out
	if err := a.srv.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	for _, line := range []string{"recipients listed: 2\n", "recovery recipients: 1\n", "recovery recipient id: " + label + "\n"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("check printed %q, without %q", out.String(), line)
		}
	}
}

// verifies: REQ-KEYS-286
// A KeyCertificate in the store does not supply the key of a recovery recipient: beside one under the recovery recipient's
// own label, with another key, the wrap under that label opens for the pair of the KeyPlan.
func TestCertificateDoesNotSupplyARecoveryKey(t *testing.T) {
	e := newTestEnv(t, "development")
	recovery, thief := recoveryPair(t), newOutsider(t)
	label := recovery.Public().Label()
	e.listRecovery(recovery)
	e.store.put("key-certificate", "", certPrefix+label, &keyv2alpha1.KeyCertificate{
		Purpose: wrappingPurpose, Recipient: label, SpkiDer: thief.spki,
	})
	a := e.startedNode(nodeOpts{name: "node-1"})
	env := e.cookieEnvelope(a, "s1")
	got := e.wrapRecipients()
	if len(got) != 2 || got[label] != 1 || got[thief.label] != 0 {
		t.Fatalf("wrap recipients = %v, want the node and the recovery recipient", got)
	}
	addr := envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: "cookie", ID: "s1"}
	if pt, err := envelope.Open(openAsHolder(t, e, recovery, "", "cookie"), env, addr); err != nil || string(pt) != "a cookie" {
		t.Fatalf("the recovery key does not open the value: %q, %v", pt, err)
	}
}
