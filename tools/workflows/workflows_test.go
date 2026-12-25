// Package workflows holds the tests of the workflow files in .github/workflows/: rules about CI that a reader of one
// workflow cannot see, and that actionlint does not know.
package workflows

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The two shapes of the concurrency of a CI workflow. A group is per commit, except for the runs that a newer one
// supersedes: those of a pull request, or those of a release/** branch. cancel-in-progress is false, or true for exactly
// those runs, and so never for a run on main.
const (
	prGroup      = "github.event_name == 'pull_request' && github.ref || github.sha"
	prOnly       = "${{ github.event_name == 'pull_request' }}"
	releaseGroup = "startsWith(github.ref, 'refs/heads/release/') && github.ref || github.sha"
	releaseOnly  = "${{ startsWith(github.ref, 'refs/heads/release/') }}"
)

// serialDeploys are the workflows that run on a push to main and are not CI: one runs at a time and of those that wait the
// newest push wins. A deploy does so because an older commit must not be deployed over a newer one.
var serialDeploys = map[string]string{
	"site.yaml":    "publishes the site: one deploy at a time, the newest push replaces a pending one",
	"preview.yaml": "builds the preview packages: one build at a time, the newest push replaces a pending one",
}

type workflow struct {
	On          map[string]any `yaml:"on"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress any    `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		Needs any              `yaml:"needs"`
		Steps []map[string]any `yaml:"steps"`
	} `yaml:"jobs"`
}

func parse(raw []byte) (workflow, error) {
	var w workflow
	if err := yaml.Unmarshal(raw, &w); err != nil {
		return w, err
	}
	return w, nil
}

// pushesToMain is true when the workflow runs on a push to the branch main.
func (w workflow) pushesToMain() bool {
	push, ok := w.On["push"]
	if !ok {
		return false
	}
	m, ok := push.(map[string]any)
	if !ok {
		return true // `push:` with no filter runs for every branch, main included
	}
	if branches, ok := m["branches"].([]any); ok {
		return slices.Contains(branches, any("main"))
	}
	if ignored, ok := m["branches-ignore"].([]any); ok {
		return !slices.Contains(ignored, any("main"))
	}
	// A push block with tags and no branch filter runs for tag pushes only.
	_, tags := m["tags"]
	_, tagsIgnore := m["tags-ignore"]
	return !tags && !tagsIgnore
}

// pushesToReleaseBranches is true when the workflow runs on a push to a release/** branch that it names.
func (w workflow) pushesToReleaseBranches() bool {
	m, _ := w.On["push"].(map[string]any)
	branches, _ := m["branches"].([]any)
	return slices.Contains(branches, any("release/**"))
}

// concurrencyProblems judges the concurrency block of a CI workflow that runs on a push to main: a push to main must
// never cancel the run of an earlier commit, and must not share a group with it either, because a group keeps one
// running and one pending run and drops older pending runs even when cancel-in-progress is false. A pull request run,
// and a run of a release/** branch, may cancel the run it supersedes.
func concurrencyProblems(w workflow) []string {
	var out []string
	c := w.Concurrency
	if c.Group == "" {
		return []string{"has no concurrency group: runs queue by default only per workflow, set a group per commit for pushes"}
	}
	cancel := ""
	switch {
	case strings.Contains(c.Group, "${{ "+prGroup+" }}"):
		cancel = prOnly
	case strings.Contains(c.Group, "${{ "+releaseGroup+" }}"):
		cancel = releaseOnly
	default:
		out = append(out, fmt.Sprintf("group %q is neither ${{ %s }} nor ${{ %s }}: a group per commit for pushes to main, and per ref for the runs that a newer one supersedes", c.Group, prGroup, releaseGroup))
	}
	_, pr := w.On["pull_request"]
	if pr && cancel == releaseOnly {
		out = append(out, "a superseded pull request run would no longer be cancelled: the group does not separate pull requests by ref")
	}
	if w.pushesToReleaseBranches() && cancel == prOnly {
		out = append(out, "a superseded run of a release/** branch would not be cancelled: the group does not separate release branches by ref")
	}
	switch v := c.CancelInProgress.(type) {
	case string:
		if v != cancel {
			out = append(out, fmt.Sprintf("cancel-in-progress is %q, want %q or false", v, cancel))
		}
	case bool:
		if v {
			out = append(out, "cancel-in-progress is true: a push to main cancels the run of the commit before it")
		}
	default:
		out = append(out, "cancel-in-progress is not set")
	}
	return out
}

func workflowFiles(t *testing.T) map[string][]byte {
	t.Helper()
	dir := filepath.Join("..", "..", ".github", "workflows")
	paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflow found in %s (an empty sweep is a failure): %v", dir, err)
	}
	out := map[string][]byte{}
	for _, p := range paths {
		raw, err := os.ReadFile(p) //nolint:gosec // the workflow files of this repository
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = raw
	}
	return out
}

// verifies: REQ-SUPPLY-031
func TestNoPushToMainCancelsTheCIOfAnEarlierCommit(t *testing.T) {
	checked := 0
	for name, raw := range workflowFiles(t) {
		w, err := parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !w.pushesToMain() {
			continue
		}
		if reason, ok := serialDeploys[name]; ok {
			if v := w.Concurrency.CancelInProgress; v != false && v != prOnly {
				t.Errorf("%s (%s) must set cancel-in-progress to false, or to %s", name, reason, prOnly)
			}
			continue
		}
		checked++
		for _, p := range concurrencyProblems(w) {
			t.Errorf("%s: %s", name, p)
		}
	}
	if checked == 0 {
		t.Fatal("no CI workflow runs on a push to main: the sweep checked nothing")
	}
}

// verifies: REQ-SUPPLY-031
func TestTheConcurrencyRuleFailsTheOldShapeAndPassesTheNewOne(t *testing.T) {
	old := "on: {push: {branches: [main]}, pull_request: {}}\nconcurrency:\n  group: checks-${{ github.ref }}\n  cancel-in-progress: true\njobs: {}\n"
	good := "on: {push: {branches: [main]}, pull_request: {}}\nconcurrency:\n  group: checks-${{ github.event_name == 'pull_request' && github.ref || github.sha }}\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\njobs: {}\n"
	noGroupChange := "on: {push: {branches: [main]}}\nconcurrency:\n  group: checks-${{ github.ref }}\n  cancel-in-progress: false\njobs: {}\n"
	release := "on: {push: {branches: [main, 'release/**']}}\nconcurrency:\n  group: checks-${{ startsWith(github.ref, 'refs/heads/release/') && github.ref || github.sha }}\n  cancel-in-progress: ${{ startsWith(github.ref, 'refs/heads/release/') }}\njobs: {}\n"
	releaseCancelsAll := strings.Replace(release, "cancel-in-progress: ${{ startsWith(github.ref, 'refs/heads/release/') }}", "cancel-in-progress: true", 1)
	releaseShapeOnPR := strings.Replace(release, "push:", "pull_request: {}, push:", 1)
	prShapeOnRelease := strings.Replace(good, "[main]", "[main, 'release/**']", 1)
	mixed := strings.Replace(release, "cancel-in-progress: ${{ startsWith(github.ref, 'refs/heads/release/') }}", "cancel-in-progress: ${{ github.event_name != 'merge_group' }}", 1)
	for name, c := range map[string]struct {
		doc  string
		fail bool
	}{
		"old": {old, true}, "good": {good, false}, "queued_by_ref": {noGroupChange, true},
		"release": {release, false}, "release_cancels_all": {releaseCancelsAll, true}, "release_shape_on_a_pull_request": {releaseShapeOnPR, true},
		"pull_request_shape_on_a_release_branch": {prShapeOnRelease, true}, "another_cancel": {mixed, true},
	} {
		w, err := parse([]byte(c.doc))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(concurrencyProblems(w)) > 0; got != c.fail {
			t.Errorf("%s: problems = %v, want failure = %v", name, concurrencyProblems(w), c.fail)
		}
	}
}

// advisoryProblems are the rules of the advisory gate: advisories.yaml is called and has no trigger of its own, it runs
// the two recipes with no way past a failure, and checks.yaml calls it always and its one name to require needs it.
func advisoryProblems(checks, gate string) []string {
	type job struct {
		If       string `yaml:"if"`
		Uses     string `yaml:"uses"`
		Needs    any    `yaml:"needs"`
		Continue any    `yaml:"continue-on-error"`
		Steps    []struct {
			Run      string `yaml:"run"`
			If       string `yaml:"if"`
			Continue any    `yaml:"continue-on-error"`
		} `yaml:"steps"`
	}
	var c, g struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]job    `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(checks), &c); err != nil {
		return []string{err.Error()}
	}
	if err := yaml.Unmarshal([]byte(gate), &g); err != nil {
		return []string{err.Error()}
	}
	var out []string
	if _, ok := g.On["workflow_call"]; !ok || len(g.On) != 1 {
		out = append(out, fmt.Sprintf("advisories.yaml has the triggers %v, want workflow_call alone", g.On))
	}
	if len(g.Permissions) != 1 || g.Permissions["contents"] != "read" {
		out = append(out, fmt.Sprintf("advisories.yaml has the permissions %v, want contents: read alone", g.Permissions))
	}
	j := g.Jobs["advisories"]
	if len(g.Jobs) != 1 || j.If != "" || j.Continue != nil {
		out = append(out, "advisories.yaml must have the one job advisories, with no if and no continue-on-error")
	}
	for _, cmd := range []string{"just check-advisories", "just check-licenses"} {
		runs := false
		for _, s := range j.Steps {
			runs = runs || strings.HasSuffix(strings.TrimSpace(s.Run), cmd) && s.If == "" && s.Continue == nil
		}
		if !runs {
			out = append(out, "the job advisories does not run `"+cmd+"` with no condition")
		}
	}
	call, ok := c.Jobs["advisories"]
	if !ok || call.Uses != "./.github/workflows/advisories.yaml" {
		out = append(out, "checks.yaml has no job advisories that calls advisories.yaml")
	}
	if call.If != "" || call.Needs != nil || call.Continue != nil {
		out = append(out, "checks.yaml must run advisories always: no if, no needs, no continue-on-error")
	}
	needs, _ := c.Jobs["checks"].Needs.([]any)
	if !slices.Contains(needs, any("advisories")) {
		out = append(out, "the job checks, the one name to require, does not need advisories")
	}
	if !strings.Contains(checks, "${{ needs.advisories.result }}") {
		out = append(out, "the job checks does not look at the result of advisories")
	}
	return out
}

// verifies: REQ-SUPPLY-030
func TestTheAdvisoryGateIsAJobOfChecksAndIsRequiredByIt(t *testing.T) {
	checks := string(workflowFiles(t)["checks.yaml"])
	gate := string(workflowFiles(t)["advisories.yaml"])
	if p := advisoryProblems(checks, gate); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct {
		inChecks bool
		from, to string
	}{
		"not called":            {true, "uses: ./.github/workflows/advisories.yaml", "uses: ./.github/workflows/other.yaml"},
		"narrowed":              {true, "    name: advisories\n", "    name: advisories\n    if: ${{ github.event_name != 'push' }}\n"},
		"not needed":            {true, "smokes-certificate, advisories, release", "smokes-certificate, release"},
		"result not read":       {true, "${{ needs.advisories.result }}", "success"},
		"a trigger of its own":  {false, "  workflow_call:\n", "  workflow_call:\n  push:\n"},
		"no advisory scan":      {false, "just check-advisories\n", "true\n"},
		"no licence rule":       {false, "just check-licenses\n", "true\n"},
		"a failure is ignored":  {false, "    timeout-minutes: 15\n", "    timeout-minutes: 15\n    continue-on-error: true\n"},
		"may write":             {false, "  contents: read\n", "  contents: write\n"},
		"the scan is skippable": {false, "      - run: devbox run -- just check-advisories\n", "      - if: ${{ false }}\n        run: devbox run -- just check-advisories\n"},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := checks, gate
			if c.inChecks {
				a = strings.Replace(a, c.from, c.to, 1)
			} else {
				b = strings.Replace(b, c.from, c.to, 1)
			}
			if a == checks && b == gate {
				t.Fatal("the fixture was not changed")
			}
			if len(advisoryProblems(a, b)) == 0 {
				t.Error("the rule passed it")
			}
		})
	}
}

// verifies: REQ-SUPPLY-031
func TestWhichWorkflowsRunOnAPushToMain(t *testing.T) {
	for name, c := range map[string]struct {
		on   string
		want bool
	}{
		"branches_main":     {"on: {push: {branches: [main]}}", true},
		"branches_other":    {"on: {push: {branches: [release]}}", false},
		"no_filter":         {"on: {push: }", true},
		"empty_map":         {"on: {push: {}}", true},
		"tags_only":         {"on: {push: {tags: ['v*']}}", false},
		"tags_ignore_only":  {"on: {push: {tags-ignore: ['v*']}}", false},
		"branches_ignore":   {"on: {push: {branches-ignore: [dev]}}", true},
		"main_ignored":      {"on: {push: {branches-ignore: [main]}}", false},
		"tags_and_branches": {"on: {push: {branches: [main], tags: ['v*']}}", true},
		"pull_request_only": {"on: {pull_request: {}}", false},
	} {
		w, err := parse([]byte(c.on + "\njobs: {}\n"))
		if err != nil {
			t.Fatal(name, err)
		}
		if got := w.pushesToMain(); got != c.want {
			t.Errorf("%s: pushesToMain = %v, want %v", name, got, c.want)
		}
	}
}

// fullSetProblems are the rules of the full set (checks.yaml): it runs on every push to main, before a release (a push to
// a release/** branch, the branch of a release's pull request) and in the merge queue, not on a pull request (light.yaml
// is that), and it never cancels a run on main.
func fullSetProblems(w workflow) []string {
	var out []string
	for _, ev := range []string{"pull_request", "pull_request_target"} {
		if _, ok := w.On[ev]; ok {
			out = append(out, "it has a "+ev+" trigger: a pull request runs the quick set (light.yaml)")
		}
	}
	if _, ok := w.On["merge_group"]; !ok {
		out = append(out, "it does not run in the merge queue")
	}
	push, _ := w.On["push"].(map[string]any)
	branches, _ := push["branches"].([]any)
	for _, b := range []string{"main", "release/**"} {
		if !slices.Contains(branches, any(b)) {
			out = append(out, "it does not run on a push to "+b)
		}
	}
	for k := range push {
		if k != "branches" {
			out = append(out, "its push trigger is narrowed by "+k+": every push to main runs the full set")
		}
	}
	if !strings.Contains(w.Concurrency.Group, "${{ "+releaseGroup+" }}") {
		out = append(out, "its group is not per commit outside release/**: a push to main could drop the run of an earlier commit")
	}
	if v := w.Concurrency.CancelInProgress; v != releaseOnly {
		out = append(out, fmt.Sprintf("cancel-in-progress is %v, want %s: only a run of a release/** branch is cancelled", v, releaseOnly))
	}
	return out
}

// verifies: REQ-SUPPLY-031
func TestTheFullSetRunsOnMainAndReleaseBranchesAndNotOnPullRequests(t *testing.T) {
	raw := string(workflowFiles(t)["checks.yaml"])
	w, err := parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if p := fullSetProblems(w); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct{ from, to string }{
		"a pull request trigger": {"on:\n  merge_group:", "on:\n  pull_request:\n  merge_group:"},
		"no release branches":    {"branches: [main, 'release/**']", "branches: [main]"},
		"not on main":            {"branches: [main, 'release/**']", "branches: ['release/**']"},
		"a path filter":          {"branches: [main, 'release/**']", "branches: [main, 'release/**']\n    paths-ignore: ['docs/**']"},
		"no merge queue":         {"  merge_group:\n", ""},
		"main is cancelled":      {"cancel-in-progress: ${{ startsWith(github.ref, 'refs/heads/release/') }}", "cancel-in-progress: true"},
		"one group for main":     {"group: checks-${{ startsWith(github.ref, 'refs/heads/release/') && github.ref || github.sha }}", "group: checks-${{ github.ref }}"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(raw, c.from, c.to, 1)
			if doc == raw {
				t.Fatal("the fixture was not changed")
			}
			w, err := parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			if len(fullSetProblems(w)) == 0 {
				t.Error("the rule passed it")
			}
		})
	}
}

// The rehearsal of the release train is a job of checks.yaml, which runs on every push to main and to a release/** branch,
// and the one name of the full set needs it: a change that breaks the release must fail before a tag, not on the day of one.
func TestTheReleaseRehearsalIsAJobOfChecksAndIsRequiredByIt(t *testing.T) {
	w, err := parse(workflowFiles(t)["checks.yaml"])
	if err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["release"]
	if !ok {
		t.Fatal("checks.yaml has no job release")
	}
	runs := false
	for _, s := range job.Steps {
		if r, _ := s["run"].(string); strings.Contains(r, "just release-rehearsal") {
			runs = true
		}
	}
	if !runs {
		t.Error("the job release does not run `just release-rehearsal`")
	}
	needs, _ := w.Jobs["checks"].Needs.([]any)
	if !slices.Contains(needs, any("release")) {
		t.Error("the job checks, the one name to require, does not need release")
	}
}
