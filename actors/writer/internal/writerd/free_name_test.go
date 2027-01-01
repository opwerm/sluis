//go:build sluis_test

package writerd

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sluis.id/kits/go/audit"
)

// A "*" at the end of the path of a refusal stands for a member whose name the schema leaves free, and stays in the
// path. A path of any other form is "record".
func TestSchemaPathKeepsTheMarkOfAFreeName(t *testing.T) {
	for in, want := range map[string]string{
		"unmapped.sluis.kinds.*": "unmapped.sluis.kinds.*",
		"*":                      "*",
		"unmapped.sluis.purpose": "unmapped.sluis.purpose",
		"record":                 "record",
		"unmapped.na*":           "record",
		"unmapped.*.items":       "record",
		"a name":                 "record",
		"":                       "record",
	} {
		if got := schemaPath(&audit.SchemaError{Keyword: "type", Path: in}); got != want {
			t.Errorf("schemaPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// The schema of backup.completed leaves the names of unmapped.sluis.kinds free. A record with a wrong value below such a
// name is refused, and the refusal says where without the name: not in the path, not in the clear part of the quarantine
// object and not in the log.
//
// verifies: REQ-AUDIT-113
func TestARefusalBelowAFreeNameDoesNotHoldTheName(t *testing.T) {
	const name = "FreeNameOfTheRecord"
	var base exampleCase
	for _, ex := range exampleCases(t) {
		if ex.Name == "backup.completed" {
			base = ex
		}
	}
	v, err := parseStrict([]byte(base.Expected))
	if err != nil {
		t.Fatal(err)
	}
	r := v.(map[string]any)
	uid := exampleUIDTime + "-7000-8000-00000000000a"
	r["metadata"].(map[string]any)["uid"] = uid
	r["unmapped"].(map[string]any)["sluis"].(map[string]any)["kinds"] = map[string]any{
		name: map[string]any{"items": "not a number"},
	}

	e := newEnv(t)
	e.cfg.Now = func() time.Time { return time.UnixMilli(1_793_750_400_000) } // the time of the examples
	e.store.items["audit-catalogue"] = realCatalogue(t, "0.0.0")
	s := e.direct(t)

	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	d := deliveries(message{uid: uid, rec: canonical(t, r)})
	d[0].Emitter = base.Actor + "@" + testBoundary
	if err := s.processBatch(ctx(), d); err != nil {
		t.Fatal(err)
	}

	reports, _ := filepath.Glob(filepath.Join(e.root, "quarantine", "*"))
	if len(reports) != 1 {
		t.Fatalf("%d quarantine objects, want 1", len(reports))
	}
	raw, err := os.ReadFile(reports[0])
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep["reason"] != reasonSchema {
		t.Fatalf("reason = %v, want %s", rep["reason"], reasonSchema)
	}
	if rep["path"] != "unmapped.sluis.kinds.*" {
		t.Errorf("path = %v, want unmapped.sluis.kinds.*", rep["path"])
	}
	delete(rep, "sealed") // the record itself, under the evidence key
	shown, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(shown), name) {
		t.Errorf("the clear part of the quarantine object holds the name: %s", shown)
	}
	if !strings.Contains(logged.String(), "refused and quarantined") {
		t.Fatalf("the refusal is not in the log: %s", logged.String())
	}
	if strings.Contains(logged.String(), name) {
		t.Errorf("the log holds the name: %s", logged.String())
	}
}
