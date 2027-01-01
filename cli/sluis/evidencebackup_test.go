//go:build sluis_test

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/cli"
)

// writeJobState writes exporter@'s state file of the boundary `prod` under the app's state root.
func writeJobState(t *testing.T, ta *testApp, text string) {
	t.Helper()
	dir := filepath.Join(ta.stateRoot, "prod", "exporter")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "job-state.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func lastArchive(at time.Time) string {
	return fmt.Sprintf(`{"last":{"at":%d,"path":"prod/a"}}`, at.Unix())
}

// A rotation of an evidence key asks the exporter for a backup after key@ answered and says so when one that began after the new
// generation is recorded. An older record, a pending one or a refusal to ask leaves the warning.
//
// verifies: REQ-BACKUP-116
func TestKeyRotateOfAnEvidenceKeyAsksForABackupAndSaysHowItEnded(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct {
		name  string
		state string // what the run that was asked for leaves
		ask   error
		held  bool
		says  string
	}{
		{"a later archive", lastArchive(now.Add(time.Second)), nil, true, "A backup is finished: it began at 2027-01-02T03:04:06Z"},
		{"only an earlier one", lastArchive(now), nil, false, "none was recorded within 2m0s"},
		{"a later one that is not announced", fmt.Sprintf(`{"pending":{"path":"prod/a"},"last":{"at":%d,"path":"prod/a"}}`, now.Unix()+1), nil, false, "none was recorded"},
		{"no record", `{}`, nil, false, "none was recorded"},
		{"not the job's file", `nonsense`, nil, false, "is not what it writes"},
		{"the exporter cannot be asked", `{}`, errors.New("the unit is not running"), false, "exporter@ could not be asked: the unit is not running"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Audited: true, Finished: true}}
			sock := serveRotation(t, f)
			ta := newTestApp(t)
			ta.now = func() time.Time { return now }
			ta.sleep = func(context.Context, time.Duration) error { return nil }
			var asked []string
			ta.askBackup = func(_ context.Context, boundary string) error {
				if len(f.got) != 1 {
					t.Errorf("asked before the generation was made")
				}
				asked = append(asked, boundary)
				if c.ask == nil {
					writeJobState(t, ta, c.state)
				}
				return c.ask
			}
			if code := ta.do("key", "rotate", "--boundary", "prod", "--purpose", "evidence", "--tenant", "acme", "--socket", sock); code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, ta.err.String())
			}
			out := ta.out.String()
			if len(asked) != 1 || asked[0] != "prod" {
				t.Errorf("asked for %v", asked)
			}
			if !strings.Contains(out, c.says) || strings.Contains(out, evidenceWarning) == c.held {
				t.Errorf("the text: %q", out)
			}
		})
	}

	// No other purpose asks.
	f := &fakeRotation{resp: &keyv2alpha1.RotateStoreKeyResponse{Generation: 2, Audited: true, Finished: true}}
	sock := serveRotation(t, f)
	ta := newTestApp(t)
	ta.askBackup = func(context.Context, string) error { t.Error("asked for a backup"); return nil }
	if code := ta.do("key", "rotate", "--boundary", "prod", "--purpose", "chain", "--tenant", "acme", "--socket", sock); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
}

// `key generations` of an evidence key warns while no recorded backup began after the newest generation was made, keeps its exit code,
// and says nothing of a backup for another purpose.
//
// verifies: REQ-BACKUP-117
func TestKeyGenerationsWarnsOfAnEvidenceKeyThatNoBackupHolds(t *testing.T) {
	made := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	dated := []*keyv2alpha1.KeyGeneration{
		{Generation: 1, Item: true, WrappedHere: true, MadeAt: timestamppb.New(made.Add(-time.Hour))},
		{Generation: 2, Item: true, WrappedHere: true, MadeAt: timestamppb.New(made)},
	}
	for _, c := range []struct {
		name, purpose, state, want string
		rows                       []*keyv2alpha1.KeyGeneration
	}{
		{"no record at all", "evidence", "", "not-held", dated},
		{"between the generations", "evidence", lastArchive(made.Add(-time.Minute)), "not-held", dated},
		{"the same second", "evidence", lastArchive(made), "not-held", dated},
		{"after the newest", "evidence", lastArchive(made.Add(time.Second)), "held", dated},
		{"the first key of a tenant", "evidence", "", "not-held", dated[:1]},
		{"a generation without a time", "evidence", lastArchive(made), "unknown", []*keyv2alpha1.KeyGeneration{{Generation: 1, Item: true}}},
		{"a state that is not the job's", "evidence", "nonsense", "unknown", dated},
		{"another purpose", "chain", "", "", dated},
	} {
		t.Run(c.name, func(t *testing.T) {
			sock := serveKeyAdminStandIn(t, &fakeAdmin{list: &keyv2alpha1.ListKeyGenerationsResponse{Generations: c.rows, Newest: 2}})
			args := []string{"key", "generations", "--boundary", "prod", "--purpose", c.purpose, "--tenant", "acme", "--socket", sock}
			ta := newTestApp(t)
			if c.state != "" {
				writeJobState(t, ta, c.state)
			}
			if code := ta.do(args...); code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, ta.err.String())
			}
			if got := strings.Contains(ta.out.String(), "WARNING "+evidenceWarning); got != (c.want == "not-held" || c.want == "unknown") {
				t.Errorf("the text: %q", ta.out.String())
			}
			if code := ta.do(append(args, "--output", "json")...); code != cli.ExitOK {
				t.Fatalf("json: exit %d: %s", code, ta.err.String())
			}
			g, _ := ta.object(t)["generations"].(map[string]any)
			b, _ := g["backup"].(map[string]any)
			if state, _ := b["state"].(string); state != c.want {
				t.Errorf("the backup member: %v", b)
			}
		})
	}
}

// The reader of exporter@'s state file reads the test file that exporter@'s own test writes back byte for byte (state.rs).
//
// verifies: REQ-BACKUP-117
func TestTheStateFileOfExporterIsReadByItsFieldNames(t *testing.T) {
	text, err := os.ReadFile("../../tests/testdata/exporter/job-state.json")
	if err != nil {
		t.Fatal(err)
	}
	ta := newTestApp(t)
	ta.boundary = "prod"
	for _, c := range []struct {
		name, state string
		want        int64
	}{
		{"a finished archive beside a pending one", string(text), 1800000000},
		{"the last archive is the pending one", strings.Replace(string(text), `"path":"dev/pending"`, `"path":"dev/last"`, 1), 0},
	} {
		writeJobState(t, ta, c.state)
		began, err := ta.lastBackupBegan()
		if err != nil || c.want == 0 && !began.IsZero() || c.want != 0 && began.Unix() != c.want {
			t.Errorf("%s: %v, %v", c.name, began, err)
		}
	}
	if !strings.Contains(string(text), `"path":"dev/pending"`) {
		t.Error("the test file has no pending path")
	}
}
