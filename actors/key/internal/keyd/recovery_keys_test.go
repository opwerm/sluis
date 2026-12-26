//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"sluis.id/actors/key/internal/envelope"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// listRecovery lists a backup recovery key in the KeyPlan, as a reviewed commit would: its public key in
// recovery_keys and its thumbprint in recipients. Nothing is written to the store.
func (e *testEnv) listRecovery(o outsider) {
	e.t.Helper()
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.Recipients = append(plan.Recipients, o.id)
	plan.RecoveryKeys = append(plan.RecoveryKeys, o.spki)
	e.putPlan(plan)
}

// verifies: REQ-KEYS-285
// The cases of recovery_keys that store@ reads too (actors/store/src/config/rules.rs): key@ accepts the same plans and
// refuses the same ones, naming the field, its index and the rule.
func TestRecoveryKeyCases(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/testdata/signed-config/keyplan-recovery-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Name        string   `json:"name"`
			Payload     string   `json:"payload"`
			RecoveryIDs []string `json:"recovery_ids"`
			RefusedPath string   `json:"refused_path"`
			Rule        string   `json:"rule"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 10 {
		t.Fatalf("%d cases: a sweep over nothing proves nothing", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			plan, err := decodeKeyPlan([]byte(c.Payload))
			if c.RefusedPath != "" {
				if err == nil {
					t.Fatal("want a refusal, got a plan")
				}
				if !strings.Contains(err.Error(), c.RefusedPath) || !strings.Contains(err.Error(), c.Rule) {
					t.Fatalf("the refusal %q does not name %q and %q", err, c.RefusedPath, c.Rule)
				}
				return
			}
			if err != nil {
				t.Fatalf("want it read, got %v", err)
			}
			got, err := recoveryRecipients(plan)
			if err != nil {
				t.Fatal(err)
			}
			want := slices.Sorted(slices.Values(c.RecoveryIDs))
			if ids := slices.Sorted(maps.Keys(got)); !slices.Equal(ids, want) {
				t.Fatalf("recovery recipients %v, want %v", ids, want)
			}
		})
	}
}

// A key of recovery_keys is base64url without padding, as the byte fields of the slot map are.
func TestRecoveryKeyEncoding(t *testing.T) {
	o := newOutsider(t)
	for name, key := range map[string]string{
		"padded":   base64.URLEncoding.EncodeToString(append(slices.Clone(o.spki), 0)),
		"standard": "ab+/",
		"empty":    "",
	} {
		b, err := json.Marshal(map[string]any{"default": map[string]any{
			"cache_ttl": "900s", "recipients": []string{o.id}, "recovery_keys": []string{key},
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
// The recovery key is listed in the KeyPlan and nowhere else: no KeyCertificate is injected into the store. A data key
// made before it was listed gains its wrap in the next rewrap pass, with no sealed value touched, a data key made
// after has it from the start, the holder of the private key opens both, and the check names it and passes.
func TestRecoveryKeyOfTheKeyPlanOpensNewAndExistingDataKeys(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	old := e.cookieEnvelope(a, "s1")
	oldCopy := bytes.Clone(old)

	recovery := newOutsider(t)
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
		if len(got) != 2 || !got[recovery.label] || !got[a.srv.recipient] {
			t.Errorf("%s has wraps for %v, want the node and the recovery recipient", key, got)
		}
	}
	addr := envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: "cookie", ID: "s1"}
	if pt, err := envelope.Open(unwrapAsOutsider(t, e, recovery, "", "cookie"), oldCopy, addr); err != nil || string(pt) != "a cookie" {
		t.Errorf("the recovery key does not open the existing data key's value: %q, %v", pt, err)
	}
	addr = envelope.Address{Boundary: testBoundary, Tenant: "acme", Kind: "person", ID: vecID}
	if pt, err := envelope.Open(unwrapAsOutsider(t, e, recovery, "acme", "data"), fresh, addr); err != nil || string(pt) != "tenant value" {
		t.Errorf("the recovery key does not open the new data key's value: %q, %v", pt, err)
	}
	certs, err := a.srv.listCertificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(certs, func(c certificate) bool { return c.id == recovery.id }) {
		t.Fatal("the store holds a certificate of the recovery key")
	}

	var out bytes.Buffer
	a.srv.cfg.Out = &out
	if err := a.srv.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	for _, line := range []string{"recipients listed: 2\n", "recovery recipients: 1\n", "recovery recipient id: " + recovery.id + "\n"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("check printed %q, without %q", out.String(), line)
		}
	}
}

// verifies: REQ-KEYS-286
// A KeyCertificate in the store does not supply the key of a recovery recipient: one under the recovery recipient's own
// label, with another key, gets no wrap, and the wrap under that label opens for the key of the KeyPlan.
func TestCertificateDoesNotSupplyARecoveryKey(t *testing.T) {
	e := newTestEnv(t, "development")
	recovery, thief := newOutsider(t), newOutsider(t)
	e.listRecovery(recovery)
	e.store.put("key-certificate", "", certPrefix+recovery.label, &keyv2alpha1.KeyCertificate{
		Purpose: wrappingPurpose, Recipient: recovery.label, SpkiDer: thief.spki,
	})
	a := e.startedNode(nodeOpts{name: "node-1"})
	env := e.cookieEnvelope(a, "s1")
	got := e.wrapRecipients()
	if len(got) != 2 || got[recovery.label] != 1 || got[thief.label] != 0 {
		t.Fatalf("wrap recipients = %v, want the node and the recovery recipient", got)
	}
	addr := envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: "cookie", ID: "s1"}
	if pt, err := envelope.Open(unwrapAsOutsider(t, e, recovery, "", "cookie"), env, addr); err != nil || string(pt) != "a cookie" {
		t.Fatalf("the recovery key does not open the value: %q, %v", pt, err)
	}
}
