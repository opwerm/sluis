//go:build sluis_test

package writerd

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"sluis.id/kits/go/audit"
)

// A repair names the message that it stands for in unmapped.sluis.original_id, which no schema of the catalogue names. The
// writer takes it like any record: it is sealed into the log, not quarantined, and what is sealed opens to the same bytes.
// The original id may be older than the writer's window of 14 days; only the id of the repair itself is held to it.
//
// verifies: REQ-AUDIT-113
func TestARepairIsSealedAndOpensWithItsOriginalID(t *testing.T) {
	e := newEnv(t)
	e.store.items["audit-catalogue"] = realCatalogue(t, "0.0.0")
	em, err := audit.New(audit.Config{Actor: "key", Boundary: testBoundary, Release: "0.0.0", Transport: dummyTransport{}})
	if err != nil {
		t.Fatal(err)
	}
	e.start()
	original := audit.NewUUIDv7(time.Now().Add(-40 * 24 * time.Hour))
	act, ok := audit.Sluis().Action("key.revoke")
	if !ok {
		t.Fatal("no key.revoke in the table")
	}
	rec, uid, err := em.Record(context.Background(), audit.Event{
		Action: act, Status: audit.StatusSuccess, Caller: "admin", Operation: "Revoke", OriginalID: original,
		ProductObject: map[string]any{
			"kids": []string{"kid-1"}, "written": []string{"kid-1"}, "already": []string{}, "pending": []string{}, "unknown": []string{},
			"reason": "lost-board", "source": "admin", "document_sha384": "0000000000000000000000000000000000000000000000000000000000000000" +
				"00000000000000000000000000000000",
			"partial": false, "retry": false, "node": "node-1", "peer_uid": int64(0),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.push(message{uid, rec})
	wait(t, "the repair to be acknowledged", func() bool { return e.tr.ackedCount() == 1 })
	if reports, _ := filepath.Glob(filepath.Join(e.root, "quarantine", "*")); len(reports) != 0 {
		t.Fatalf("the repair was quarantined: %v", reports)
	}
	recs := recordEntries(logEntries(t, e.logDir()))
	if len(recs) != 1 {
		t.Fatalf("the log holds %d records, want the repair", len(recs))
	}
	pt := openEntry(t, e, recs[0])
	v, err := parseStrict(pt)
	if err != nil {
		t.Fatal(err)
	}
	members := v.(map[string]any)["unmapped"].(map[string]any)["sluis"].(map[string]any)
	if members["original_id"] != original || string(pt) != string(rec) {
		t.Fatalf("the record reads back as %s", pt)
	}
	e.mustVerify(t)
}
