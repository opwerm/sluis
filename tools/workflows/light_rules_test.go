package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// light.yaml runs each code job only when tools/ci/changed-jobs.sh says so. A skipped job is a pass of the one required
// check only then. These tests hold the wiring, the check itself and the job that removes old build caches.

var codeJobs = []string{"go", "tools", "rust"}

type lightJob struct {
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Outputs     map[string]string `yaml:"outputs"`
	Continue    bool              `yaml:"continue-on-error"`
	Steps       []struct {
		ID   string            `yaml:"id"`
		Uses string            `yaml:"uses"`
		Run  string            `yaml:"run"`
		Env  map[string]string `yaml:"env"`
	} `yaml:"steps"`
}

func light(t *testing.T) map[string]lightJob {
	t.Helper()
	var w struct {
		Jobs map[string]lightJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflowFiles(t)["light.yaml"], &w); err != nil {
		t.Fatal(err)
	}
	return w.Jobs
}

func TestEachCodeJobRunsOnWhatIsSaidOfIt(t *testing.T) {
	jobs := light(t)
	gate := jobs["light"]
	if len(gate.Steps) != 1 {
		t.Fatal("the job light has not one step")
	}
	needs, _ := gate.Needs.([]any)
	for name := range jobs {
		if name != "light" && name != "caches" && !slices.Contains(needs, any(name)) {
			t.Errorf("the job light does not need %s", name)
		}
	}
	for _, c := range codeJobs {
		job := jobs["code-"+c]
		if want := "${{ needs.changes.outputs." + c + " == 'true' }}"; job.If != want || job.Needs != "changes" {
			t.Errorf("code-%s: needs %v, if %q, want changes and %q", c, job.Needs, job.If, want)
		}
		if want := "${{ steps.diff.outputs." + c + " }}"; jobs["changes"].Outputs[c] != want {
			t.Errorf("changes gives %s as %q", c, jobs["changes"].Outputs[c])
		}
		want := "${{ needs.changes.outputs." + c + " }} ${{ needs.code-" + c + ".result }}"
		if got := gate.Steps[0].Env[strings.ToUpper(c)]; got != want {
			t.Errorf("the job light reads %s as %q, want %q", c, got, want)
		}
	}
}

func TestTheRequiredCheckIsStrict(t *testing.T) {
	gate := light(t)["light"]
	if gate.If != "${{ !cancelled() }}" {
		t.Errorf("the job light runs if %q", gate.If)
	}
	passes := func(results, golang, tools, rust string) bool {
		t.Helper()
		c := exec.Command("bash", "-e", "-c", gate.Steps[0].Run) //nolint:gosec // the script of this repository's own workflow
		c.Env = append(os.Environ(), "RESULTS="+results, "GO="+golang, "TOOLS="+tools, "RUST="+rust)
		return c.Run() == nil
	}
	const ok, ran, skipped = "success success success success success success", "true success", "false skipped"
	if !passes(ok, ran, ran, ran) || !passes(ok, skipped, skipped, skipped) || !passes(ok, ran, skipped, ran) {
		t.Error("a run where every job that had to run passed fails")
	}
	// What a job may not be: skipped without being told, failed, cancelled, run when told not to, or not spoken of.
	for _, bad := range []string{"true skipped", "true failure", "true cancelled", "false success", "false failure", "false cancelled", " skipped", " success", ""} {
		for i, name := range codeJobs {
			of := []string{ran, ran, ran}
			of[i] = bad
			if passes(ok, of[0], of[1], of[2]) {
				t.Errorf("code-%s as %q passes", name, bad)
			}
		}
	}
	for _, bad := range []string{"failure", "cancelled", "skipped"} {
		if passes("success success success success success "+bad, ran, ran, ran) {
			t.Errorf("another job that ended as %s passes", bad)
		}
	}
}

func TestEveryNightEverythingRunsOnMain(t *testing.T) {
	w, err := parse(workflowFiles(t)["light.yaml"])
	if err != nil {
		t.Fatal(err)
	}
	nights, _ := w.On["schedule"].([]any)
	if len(nights) != 1 {
		t.Fatalf("light.yaml has the schedule %v, want one time", w.On["schedule"])
	}
	cron, _ := nights[0].(map[string]any)["cron"].(string)
	if f := strings.Fields(cron); len(f) != 5 || f[2] != "*" || f[3] != "*" || f[4] != "*" || strings.ContainsAny(f[0]+f[1], "*/,") {
		t.Errorf("the schedule %q is not once a night", cron)
	}
	preview, err := parse(workflowFiles(t)["preview.yaml"])
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range preview.On["schedule"].([]any) {
		if p.(map[string]any)["cron"] == cron {
			t.Errorf("light.yaml and preview.yaml start at the same time, %q", cron)
		}
	}
}

// The job that may delete caches: on main alone, after a green run, with that one permission and none of the repository.
func TestTheCacheJobMayOnlyDeleteCaches(t *testing.T) {
	jobs := light(t)
	job := jobs["caches"]
	const want = "${{ !cancelled() && needs.light.result == 'success' && github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'schedule') }}"
	if job.If != want || job.Needs != "light" || !job.Continue {
		t.Errorf("caches: needs %v, continue-on-error %v, if %q", job.Needs, job.Continue, job.If)
	}
	if len(job.Permissions) != 1 || job.Permissions["actions"] != "write" {
		t.Errorf("caches has the permissions %v, want actions: write alone", job.Permissions)
	}
	if len(job.Steps) != 1 || job.Steps[0].Uses != "" || strings.Contains(job.Steps[0].Run, "tools/") {
		t.Error("caches must be one step of its own, with no checkout and no program of the repository")
	}
	for name, j := range jobs {
		for scope, level := range j.Permissions {
			if level == "write" && (name != "caches" || scope != "actions") {
				t.Errorf("the job %s may write %s", name, scope)
			}
		}
	}
}

func TestOnlyTheOlderCopiesOfABuildCacheAreRemoved(t *testing.T) {
	old, young := strings.Repeat("a", 64), strings.Repeat("b", 64)
	entry := func(id int, key, ref string, hour int) string {
		return strings.NewReplacer("ID", strconv.Itoa(id), "KEY", key, "REF", ref, "HOUR", strconv.Itoa(10+hour)).
			Replace(`{"id":ID,"key":"KEY","ref":"REF","created_at":"2026-12-24THOUR:00:00Z"}`)
	}
	const main = "refs/heads/main"
	list := []string{
		entry(1, "code-go-Linux-X64-"+old+"-2026-12-22", main, 1),
		entry(2, "code-go-Linux-X64-"+old+"-2026-12-23", main, 2),
		entry(3, "code-go-Linux-X64-"+young+"-2026-12-24", main, 3),
		entry(4, "code-go-Linux-ARM64-"+old+"-2026-12-22", main, 1),
		entry(5, "code-rust-Linux-X64-"+young+"-2026-12-22", main, 1),
		entry(6, "code-rust-Linux-X64-"+old+"-2026-12-23", main, 2),
		entry(7, "code-tools-Linux-X64-"+old+"-2026-12-22", main, 1),
		entry(8, "preview-rust-aarch64-unknown-linux-musl-0-"+old, main, 1),
		entry(9, "preview-rust-aarch64-unknown-linux-musl-0-"+young, main, 2),
		entry(10, "preview-rust-aarch64-unknown-linux-musl-1-"+old, main, 1),
		entry(11, "preview-go-"+old, main, 1),
		entry(12, "preview-go-"+young, main, 2),
		// Never touched: the digests of the archives, other caches, and the caches of other refs.
		entry(13, "archive-code-go-0123456789ab-"+old+"-1-1", main, 1),
		entry(14, "archive-code-go-0123456789ab-"+old+"-2-1", main, 2),
		entry(15, "lychee-Linux-2026-12-22", main, 1),
		entry(16, "lychee-Linux-2026-12-23", main, 2),
		entry(17, "code-go-Linux-X64-"+old+"-2026-12-21", "refs/pull/1/merge", 0),
		entry(18, "code-go-notes", main, 1),
		entry(19, "code-go-notes", main, 2),
	}
	dir := stubDir(t, map[string]string{"caches": `{"actions_caches":[` + strings.Join(list, ",") + `]}`})
	job := light(t)["caches"]
	c := exec.Command("bash", "-c", job.Steps[0].Run) //nolint:gosec // the script of this repository's own workflow
	c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "STUB="+dir, "GITHUB_REPOSITORY=o/r")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "deleted")) //nolint:gosec // a test file
	got := strings.Fields(string(b))
	slices.Sort(got)
	want := []string{"1", "11", "2", "5", "8"}
	if !slices.Equal(got, want) {
		t.Errorf("removed %v, want %v", got, want)
	}
}
