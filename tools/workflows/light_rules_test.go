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

// The code jobs: the job's name, what `changes` says whether it runs, and the name under which the job light reads it.
var codeJobs = []struct{ job, output, env string }{
	{"code-go-checks", "go", "GO_CHECKS"},
	{"code-go-tests", "go", "GO_TESTS"},
	{"code-tools", "tools", "TOOLS"},
	{"code-rust", "rust", "RUST"},
}

type lightJob struct {
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Outputs     map[string]string `yaml:"outputs"`
	Continue    bool              `yaml:"continue-on-error"`
	Uses        string            `yaml:"uses"`
	Steps       []struct {
		ID   string            `yaml:"id"`
		Uses string            `yaml:"uses"`
		Run  string            `yaml:"run"`
		Env  map[string]string `yaml:"env"`
	} `yaml:"steps"`
	Strategy struct {
		Matrix struct {
			Part    []int `yaml:"part"`
			Exclude any   `yaml:"exclude"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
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
		job := jobs[c.job]
		if want := "${{ needs.changes.outputs." + c.output + " == 'true' }}"; job.If != want || job.Needs != "changes" {
			t.Errorf("%s: needs %v, if %q, want changes and %q", c.job, job.Needs, job.If, want)
		}
		if want := "${{ steps.diff.outputs." + c.output + " }}"; jobs["changes"].Outputs[c.output] != want {
			t.Errorf("changes gives %s as %q", c.output, jobs["changes"].Outputs[c.output])
		}
		want := "${{ needs.changes.outputs." + c.output + " }} ${{ needs." + c.job + ".result }}"
		if got := gate.Steps[0].Env[c.env]; got != want {
			t.Errorf("the job light reads %s as %q, want %q", c.job, got, want)
		}
	}
	// The tests of the main Go module are two parts, and both run: a matrix of one, or a part that the step does not
	// pass on, would drop tests while the check stays green.
	tests := jobs["code-go-tests"]
	if got := tests.Strategy.Matrix.Part; !slices.Equal(got, []int{1, 2}) || tests.Strategy.Matrix.Exclude != nil {
		t.Errorf("code-go-tests runs the parts %v", got)
	}
	runs := 0
	for _, s := range tests.Steps {
		if strings.HasSuffix(strings.TrimSpace(s.Run), "-- just check-code-go-tests ${{ matrix.part }}") {
			runs++
		}
	}
	if runs != 1 {
		t.Errorf("code-go-tests runs `just check-code-go-tests` with its part %d times", runs)
	}
}

// The advisory check is advisories.yaml, the job of checks.yaml: a pull request that changes dependencies runs it.
func TestTheAdvisoryCheckRunsOnAPullRequestThatChangesDependencies(t *testing.T) {
	jobs := light(t)
	job := jobs["advisories"]
	const want = "${{ github.event_name == 'pull_request' && needs.changes.outputs.deps == 'true' }}"
	if job.If != want || job.Needs != "changes" || job.Continue {
		t.Errorf("advisories: needs %v, continue-on-error %v, if %q, want changes and %q", job.Needs, job.Continue, job.If, want)
	}
	if job.Uses != "./.github/workflows/advisories.yaml" || len(job.Steps) != 0 {
		t.Errorf("advisories uses %q: the check has one definition, advisories.yaml", job.Uses)
	}
	if got := jobs["changes"].Outputs["deps"]; got != "${{ steps.diff.outputs.deps }}" {
		t.Errorf("changes gives deps as %q", got)
	}
	gate := jobs["light"]
	needs, _ := gate.Needs.([]any)
	if !slices.Contains(needs, any("advisories")) {
		t.Error("the job light does not need advisories")
	}
	if got := gate.Steps[0].Env["ADVISORIES"]; got != "${{ needs.changes.outputs.deps }} ${{ needs.advisories.result }}" {
		t.Errorf("the job light reads advisories as %q", got)
	}
	if got := gate.Steps[0].Env["EVENT"]; got != "${{ github.event_name }}" {
		t.Errorf("the job light reads the event as %q", got)
	}
}

// The restore smokes: a pull request that can affect keys, storage or backup runs them, in the order in which each leaves
// an installation that the next can use, and nothing but a success of theirs passes then.
func TestTheRestoreSmokesRunOnAPullRequestThatCanAffectThem(t *testing.T) {
	jobs := light(t)
	job := jobs["restore-smokes"]
	const want = "${{ github.event_name == 'pull_request' && needs.changes.outputs.restore == 'true' }}"
	if job.If != want || job.Needs != "changes" || job.Continue {
		t.Errorf("restore-smokes: needs %v, continue-on-error %v, if %q, want changes and %q", job.Needs, job.Continue, job.If, want)
	}
	var smokes []string
	for _, s := range job.Steps {
		if _, recipe, ok := strings.Cut(strings.TrimSpace(s.Run), "devbox run -- just local-"); ok && strings.Contains(recipe, "-smoke") {
			smokes = append(smokes, recipe)
		}
		if strings.HasPrefix(s.Uses, "actions/cache@") || strings.HasPrefix(s.Uses, "actions/cache/save@") {
			t.Errorf("restore-smokes saves a cache (%s): the job `smokes` of checks.yaml alone saves it", s.Uses)
		}
	}
	if order := []string{"backup-smoke", "restore-smoke", "lost-node-smoke stolen"}; !slices.Equal(smokes, order) {
		t.Errorf("restore-smokes runs %q, want %q", smokes, order)
	}
	if got := jobs["changes"].Outputs["restore"]; got != "${{ steps.diff.outputs.restore }}" {
		t.Errorf("changes gives restore as %q", got)
	}
	gate := jobs["light"]
	needs, _ := gate.Needs.([]any)
	if !slices.Contains(needs, any("restore-smokes")) {
		t.Error("the job light does not need restore-smokes")
	}
	if got := gate.Steps[0].Env["RESTORE"]; got != "${{ needs.changes.outputs.restore }} ${{ needs.restore-smokes.result }}" {
		t.Errorf("the job light reads restore-smokes as %q", got)
	}
}

// What the job light accepts of a job that runs on a pull request alone: on a pull request it ran and passed where it had
// to, and was skipped where it did not. On every other event it is skipped, whatever changed.
func TestTheRestoreSmokesCountByTheEvent(t *testing.T) {
	script := light(t)["light"].Steps[0].Run
	const ok, ran, skipped = "success success success success success success", "true success", "false skipped"
	for event, passing := range pullRequestOnly {
		for _, restore := range pullRequestOnlyAll {
			want := slices.Contains(passing, restore)
			if got := gatePasses(t, script, ok, event, skipped, restore, ran, ran, ran, ran); got != want {
				t.Errorf("on %s, restore-smokes as %q: passes = %v, want %v", event, restore, got, want)
			}
		}
	}
}

// What a job that runs on a pull request alone may be, by the event, and everything that could be said of it.
var (
	pullRequestOnly = map[string][]string{
		"pull_request":      {"true success", "false skipped"},
		"push":              {"true skipped", "false skipped"},
		"schedule":          {"true skipped", "false skipped"},
		"workflow_dispatch": {"true skipped", "false skipped"},
	}
	pullRequestOnlyAll = []string{
		"true success", "false skipped", "true skipped", "true failure", "true cancelled", "false success", "false failure",
		"false cancelled", " skipped", " success", "",
	}
)

// gatePasses runs the script of the job light: `results` of the other jobs, the event, what was said of the advisory check
// and of the restore smokes and how each ended, and the same of the code jobs, in the order of codeJobs.
func gatePasses(t *testing.T, script, results, event, advisories, restore string, of ...string) bool {
	t.Helper()
	c := exec.Command("bash", "-e", "-c", script) //nolint:gosec // the script of this repository's own workflow
	c.Env = append(os.Environ(), "RESULTS="+results, "EVENT="+event, "ADVISORIES="+advisories, "RESTORE="+restore)
	for i, j := range codeJobs {
		c.Env = append(c.Env, j.env+"="+of[i])
	}
	return c.Run() == nil
}

func TestTheAdvisoryCheckCountsByTheEvent(t *testing.T) {
	script := light(t)["light"].Steps[0].Run
	const ok, ran = "success success success success success success", "true success"
	for event, passing := range pullRequestOnly {
		for _, adv := range pullRequestOnlyAll {
			want := slices.Contains(passing, adv)
			if got := gatePasses(t, script, ok, event, adv, "false skipped", ran, ran, ran, ran); got != want {
				t.Errorf("on %s, advisories as %q: passes = %v, want %v", event, adv, got, want)
			}
		}
	}
}

func TestTheRequiredCheckIsStrict(t *testing.T) {
	gate := light(t)["light"]
	// Under `!cancelled()` a cancelled run would skip the job, and GitHub takes a skipped required check for a passed one.
	if gate.If != "${{ always() }}" {
		t.Errorf("the job light runs if %q", gate.If)
	}
	// passes runs the check of a pull request that changes no dependency and nothing of keys, storage or backup, where the
	// code jobs ended as `of` says.
	passes := func(results string, of ...string) bool {
		t.Helper()
		return gatePasses(t, gate.Steps[0].Run, results, "pull_request", "false skipped", "false skipped", of...)
	}
	const ok, ran, skipped = "success success success success success success", "true success", "false skipped"
	if !passes(ok, ran, ran, ran, ran) || !passes(ok, skipped, skipped, skipped, skipped) || !passes(ok, ran, ran, skipped, ran) {
		t.Error("a run where every job that had to run passed fails")
	}
	// What a job may not be: skipped without being told, failed, cancelled, run when told not to, or not spoken of.
	for _, bad := range []string{"true skipped", "true failure", "true cancelled", "false success", "false failure", "false cancelled", " skipped", " success", ""} {
		for i, j := range codeJobs {
			of := []string{ran, ran, ran, ran}
			of[i] = bad
			if passes(ok, of...) {
				t.Errorf("%s as %q passes", j.job, bad)
			}
		}
	}
	for _, bad := range []string{"failure", "cancelled", "skipped"} {
		if passes("success success success success success "+bad, ran, ran, ran, ran) {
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
		entry(1, "code-go-tests-1-Linux-X64-"+old+"-2026-12-22", main, 1),
		entry(2, "code-go-tests-1-Linux-X64-"+old+"-2026-12-23", main, 2),
		entry(3, "code-go-tests-1-Linux-X64-"+young+"-2026-12-24", main, 3),
		// Each of these is a name of its own, with one copy that stays.
		entry(4, "code-go-tests-1-Linux-ARM64-"+old+"-2026-12-22", main, 1),
		entry(20, "code-go-tests-2-Linux-X64-"+old+"-2026-12-22", main, 1),
		entry(21, "code-go-checks-Linux-X64-"+old+"-2026-12-22", main, 1),
		entry(5, "code-rust-Linux-X64-"+young+"-2026-12-22", main, 1),
		entry(6, "code-rust-Linux-X64-"+old+"-2026-12-23", main, 2),
		entry(7, "code-tools-Linux-X64-"+old+"-2026-12-22", main, 1),
		entry(8, "preview-rust-aarch64-unknown-linux-musl-0-"+old, main, 1),
		entry(9, "preview-rust-aarch64-unknown-linux-musl-0-"+young, main, 2),
		entry(10, "preview-rust-aarch64-unknown-linux-musl-1-"+old, main, 1),
		entry(11, "preview-go-"+old, main, 1),
		entry(12, "preview-go-"+young, main, 2),
		// Keyed by the lock files alone: a new hash leaves the older copy behind.
		entry(22, "release-Linux-"+old, main, 1),
		entry(23, "release-Linux-"+young, main, 2),
		entry(24, "smokes-Linux-"+old, main, 1),
		entry(25, "smokes-Linux-"+young, main, 2),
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
	want := []string{"1", "11", "2", "22", "24", "5", "8"}
	if !slices.Equal(got, want) {
		t.Errorf("removed %v, want %v", got, want)
	}
}
