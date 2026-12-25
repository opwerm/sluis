package workflows

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// The steps and the script that decide what is removed and what is built, run against a stand-in for gh.

// ghStub answers `gh api` with the file named after the path of the request (without its query, every `/` a `_`), read through the
// filter of --jq, and writes the id of each artifact it is told to delete into `deleted`. A request with no file fails.
const ghStub = `#!/usr/bin/env bash
method=GET path= filter=.
while [ $# -gt 0 ]; do
    case $1 in
    api | --paginate) ;;
    -X) method=$2; shift ;;
    --jq) filter=$2; shift ;;
    *) path=$1 ;;
    esac
    shift
done
if [ "$method" = DELETE ]; then echo "${path##*/}" >>"$STUB/deleted"; exit 0; fi
path=${path%%\?*}
file=$STUB/${path//\//_}
[ -f "$file" ] || { echo "HTTP 404 $path" >&2; exit 1; }
jq -r "$filter" "$file"
`

// stubDir makes the stand-in and its answers, keyed by the path below repos/o/r/actions.
func stubDir(t *testing.T, answers map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(ghStub), 0o700); err != nil { //nolint:gosec // the test runs it
		t.Fatal(err)
	}
	for path, body := range answers {
		if err := os.WriteFile(filepath.Join(dir, strings.ReplaceAll("repos/o/r/actions/"+path, "/", "_")), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func artifact(id int, name string, run int, branch string, fork, expired bool, hour int) string {
	head := 1
	if fork {
		head = 2
	}
	return fmt.Sprintf(`{"id":%d,"name":%q,"expired":%t,"created_at":"2026-12-24T%02d:00:00Z","workflow_run":{"id":%d,"head_branch":%q,"repository_id":1,"head_repository_id":%d}}`,
		id, name, expired, hour, run, branch, head)
}

func artifacts(a ...string) string { return `{"artifacts":[` + strings.Join(a, ",") + `]}` }

func stepOf(t *testing.T, file, job string) string {
	t.Helper()
	var w candWF
	if err := yaml.Unmarshal(workflowFiles(t)[file], &w); err != nil {
		t.Fatal(err)
	}
	if len(w.Jobs[job].Steps) != 1 {
		t.Fatalf("%s: job %s has not one step", file, job)
	}
	run, _ := w.Jobs[job].Steps[0]["run"].(string)
	return run
}

func TestTheDeletingStepsRemoveOnlyTheNamedArtifacts(t *testing.T) {
	all := []string{
		artifact(1, "preview-previous", 7, "main", false, false, 1),
		artifact(2, "preview-smoke-input", 7, "main", false, false, 1),
		artifact(3, "preview-rust-0", 7, "main", false, false, 1),
		artifact(4, "preview-repository", 7, "main", false, false, 1),
		artifact(5, "preview-packages-0.1.0-alpha.0.3", 7, "main", false, false, 3),
		artifact(6, "preview-packages-0.1.0-alpha.0.2", 8, "main", false, false, 2),
		artifact(7, "preview-packages-0.1.0-alpha.0.1", 9, "main", false, false, 1),
		artifact(8, "preview-packages-0.1.0-alpha.0.9", 10, "other", false, false, 9),
		artifact(9, "preview-packages-0.1.0-alpha.0.8", 11, "main", true, false, 8),
		artifact(10, "site", 7, "main", false, false, 1),
		artifact(11, "preview-previous-notes", 7, "main", false, false, 1),
		artifact(12, "preview-rust-1", 7, "main", false, true, 1),
	}
	long := time.Now().UTC().Add(-4 * time.Hour).Format(time.RFC3339)
	recent := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	run := func(status, updated, path string) string {
		return fmt.Sprintf(`{"status":%q,"updated_at":%q,"path":%q}`, status, updated, path)
	}
	const preview = ".github/workflows/preview.yaml"
	for name, c := range map[string]struct {
		file, job string
		answers   map[string]string
		want      []string
	}{
		"the hand-over of a passed run": {"preview-tidy.yaml", "tidy", map[string]string{"runs/7/artifacts": artifacts(all...)}, []string{"1", "2", "3"}},
		"all but two builds of main":    {"preview-tidy.yaml", "kept", map[string]string{"artifacts": artifacts(all...)}, []string{"7"}},
		"the leftovers of an old run": {"preview-tidy.yaml", "leftovers", map[string]string{
			"artifacts": artifacts(all...), "runs/7": run("completed", long, preview),
		}, []string{"1", "2", "3"}},
		"not of a run that ended lately": {"preview-tidy.yaml", "leftovers", map[string]string{
			"artifacts": artifacts(all...), "runs/7": run("completed", recent, preview),
		}, nil},
		"not of a run that runs again": {"preview-tidy.yaml", "leftovers", map[string]string{
			"artifacts": artifacts(all...), "runs/7": run("in_progress", long, preview),
		}, nil},
		"not of another workflow": {"preview-tidy.yaml", "leftovers", map[string]string{
			"artifacts": artifacts(all...), "runs/7": run("completed", long, ".github/workflows/other.yaml"),
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dir := stubDir(t, c.answers)
			cmd := exec.Command("bash", "-c", stepOf(t, c.file, c.job)) //nolint:gosec // the script of this repository's own workflow
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "STUB="+dir, "GITHUB_REPOSITORY=o/r", "RUN=7")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "deleted")) //nolint:gosec // a test file
			got := strings.Fields(string(b))
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("removed %v, want %v", got, c.want)
			}
		})
	}
}

func TestAPushIsNotBuiltOnlyWhenNothingOfThePackagesChanged(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "release", "preview-changed.sh"))
	if err != nil {
		t.Fatal(err)
	}
	type setup struct {
		event, attempt, run, checks string
		list                        func(commit string) string
		change                      []string
	}
	kept := func(commit string) string {
		return artifacts(artifact(1, "preview-packages-0.1.0-alpha.0.20261224000000.g"+commit[:12], 5, "main", false, false, 1))
	}
	// decide makes a repository with a built commit and one on top of it that writes the files of the change, and asks the script.
	decide := func(t *testing.T, s setup) string {
		t.Helper()
		dir := t.TempDir()
		git := func(args ...string) string {
			c := exec.Command("git", args...) //nolint:gosec // git, with the arguments of the test
			c.Dir = dir
			c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test",
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v: %s", args, err, out)
			}
			return strings.TrimSpace(string(out))
		}
		git("init", "-q", "--initial-branch=main")
		git("commit", "-q", "--allow-empty", "-m", "built")
		built := git("rev-parse", "HEAD")
		for _, name := range s.change {
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		git("add", "-A")
		git("commit", "-q", "--allow-empty", "-m", "pushed")
		answers := map[string]string{"runs/5": `{"conclusion":"` + s.run + `"}`, "workflows/light.yaml/runs": `{"workflow_runs":[{"created_at":"1","conclusion":"` + s.checks + `"}]}`}
		if s.list != nil {
			answers["artifacts"] = s.list(built)
		}
		stub := stubDir(t, answers)
		cmd := exec.Command("bash", script) //nolint:gosec // this repository's script
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+stub+":"+os.Getenv("PATH"), "STUB="+stub, "GITHUB_REPOSITORY=o/r", "GITHUB_EVENT_NAME="+s.event, "GITHUB_RUN_ATTEMPT="+s.attempt)
		var out, errs strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errs
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %s", err, errs.String())
		}
		return out.String()
	}
	docs := setup{event: "push", attempt: "1", run: "success", checks: "success", list: kept, change: []string{"docs/a.md", "docs/b/c.mdx", "site/src/x.astro", "README.md", ".github/workflows/light.yaml"}}
	with := func(f func(*setup)) setup { s := docs; f(&s); return s }
	files := func(names ...string) setup { return with(func(s *setup) { s.change = names }) }
	cases := map[string]struct {
		setup setup
		build bool
	}{
		"pages, the site and another workflow": {docs, false},
		"nothing at all":                       {files(), false},
		"the night":                            {with(func(s *setup) { s.event = "schedule" }), true},
		"a manual start":                       {with(func(s *setup) { s.event = "workflow_dispatch" }), true},
		"a pull request":                       {with(func(s *setup) { s.event = "pull_request" }), true},
		"a run started again":                  {with(func(s *setup) { s.attempt = "2" }), true},
		"a list that cannot be read":           {with(func(s *setup) { s.list = nil }), true},
		"no kept build":                        {with(func(s *setup) { s.list = func(string) string { return artifacts() } }), true},
		"a build of an unknown commit": {with(func(s *setup) {
			s.list = func(string) string { return kept(strings.Repeat("a", 40)) }
		}), true},
		"a build of a fork": {with(func(s *setup) {
			s.list = func(c string) string {
				return strings.Replace(kept(c), `"head_repository_id":1`, `"head_repository_id":2`, 1)
			}
		}), true},
		"a build whose run failed":   {with(func(s *setup) { s.run = "failure" }), true},
		"a commit with red checks":   {with(func(s *setup) { s.checks = "failure" }), true},
		"code":                       {files("docs/a.md", "actors/x/src/main.rs"), true},
		"an embedded file of docs":   {files("docs/reference/policy-schema.cedarschema"), true},
		"the actor registry":         {files("docs/architecture/actors.yaml"), true},
		"a page beside the registry": {files("docs/architecture/a.md"), true},
		"a page inside the code":     {files("actors/x/README.md"), true},
		"the licence":                {files("LICENSE"), true},
		"the build's own workflow":   {files(".github/workflows/preview.yaml"), true},
		"the build's devbox":         {files(".github/devbox/packages/devbox.lock"), true},
		"something new":              {files("unheard/of"), true},
	}
	// What a shipped executable embeds is built, wherever it lives (scope_test.go).
	for rel := range shippedEmbeds(t) {
		cases["embedded "+rel] = struct {
			setup setup
			build bool
		}{files(rel), true}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got, want := decide(t, c.setup), fmt.Sprintf("build=%t\n", c.build); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}
