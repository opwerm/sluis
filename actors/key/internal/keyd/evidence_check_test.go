package keyd

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The check of the wraps says by when the newest evidence key was there, over every tenant, so that `boards-key-check` can hold it
// against the backups: the first key of a new tenant moves it. A key whose item and wraps say nothing is counted apart.
//
// verifies: REQ-BACKUP-118
func TestTheCheckSaysWhenTheNewestEvidenceKeyWasMade(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	check := func() string {
		t.Helper()
		out, err := idleTenants{node: a}.check(t, true)
		if err != nil {
			t.Fatalf("check: %v\n%s", err, out)
		}
		return out
	}
	seal := func(tenant string) {
		t.Helper()
		if _, err := sealBy(a, "writer", "evidence", "audit-record", tenant, vecID, []byte("r"),
			a.grant("writer", []string{tenant}, []string{"seal"}, time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	line := func(at time.Time) string { return fmt.Sprintf("newest evidence data key made at: %d ", at.Unix()) }

	if out := check(); !strings.Contains(out, "evidence data keys: 0\n") || strings.Contains(out, "newest evidence data key") {
		t.Errorf("with no evidence key: %s", out)
	}
	first := e.clock.now()
	seal("acme")
	if out := check(); !strings.Contains(out, "evidence data keys: 1\n") || !strings.Contains(out, line(first)) {
		t.Errorf("with one key: %s", out)
	}
	e.clock.advance(time.Hour)
	second := e.clock.now()
	seal("globex")
	if out := check(); !strings.Contains(out, "evidence data keys: 2\n") || !strings.Contains(out, line(second)) {
		t.Errorf("with the key of a new tenant: %s", out)
	}
	a.unsynced.Store(true)
	e.clock.advance(time.Hour)
	seal("initech")
	if out := check(); !strings.Contains(out, "evidence data keys that do not say when they were made: 1\n") || !strings.Contains(out, line(second)) {
		t.Errorf("with a key of an unsynchronised clock: %s", out)
	}
}
