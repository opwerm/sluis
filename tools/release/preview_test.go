package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/semver"
)

// previewVersion runs preview-version.sh on a commit of the repository dir.
func previewVersion(t *testing.T, dir, commit string) (string, error) {
	t.Helper()
	c := exec.Command("bash", mustAbs(t, "preview-version.sh"), commit) //nolint:gosec // this repository's script
	c.Dir = dir
	out, err := c.Output()
	return strings.TrimSpace(string(out)), err
}

// commitAt makes an empty commit with a commit time and returns its hash.
func commitAt(t *testing.T, dir, when string) string {
	t.Helper()
	t.Setenv("GIT_COMMITTER_DATE", when)
	git(t, dir, "commit", "--quiet", "--allow-empty", "-m", "c")
	return git(t, dir, "rev-parse", "HEAD")
}

// The version of a preview build sorts above the last release and the builds before it, and below every release that can come next, by
// the rules of semantic versioning. The smoke of the packages asks dpkg and rpm the same (preview-smoke.sh).
func TestAPreviewSortsByCommitTimeBetweenTheLastReleaseAndTheNext(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "--quiet", "--initial-branch=main", ".")
	version := func(commit string) string {
		t.Helper()
		v, err := previewVersion(t, dir, commit)
		if err != nil {
			t.Fatalf("%s: %v", commit, err)
		}
		return v
	}
	released := commitAt(t, dir, "2026-11-07T10:00:00Z")
	git(t, dir, "tag", "v1.99.0")
	if v, err := previewVersion(t, dir, "HEAD"); err == nil {
		t.Errorf("with no tag of this line, as in a clone that did not fetch them, it gave %q", v)
	}
	git(t, dir, "tag", "v2.0.0-alpha.1")
	// No v0 release yet: neither the 2.x alpha nor the v1 tag is the last release.
	z := commitAt(t, dir, "2026-11-08T10:00:00Z")
	vz := version(z)
	if want := "0.1.0-alpha.0.20261108100000.g" + z[:12]; vz != want {
		t.Errorf("got %s, want %s", vz, want)
	}
	if v := version(released); v != "0.1.0-alpha.0.20261107100000.g"+released[:12] {
		t.Errorf("a commit with no v0 release before it: %s", v)
	}
	git(t, dir, "tag", "v0.1.0-alpha.9")
	if again := version(z); again != vz {
		t.Errorf("a tag on the commit itself counted: %s became %s", vz, again)
	}
	// The second commit is earlier in the day by its text and later in UTC.
	a := commitAt(t, dir, "2026-12-01T23:30:00+01:00")
	b := commitAt(t, dir, "2026-12-01T23:00:00Z")
	va, vb := version(a), version(b)
	if want := "0.1.0-alpha.9.20261201223000.g" + a[:12]; va != want {
		t.Errorf("got %s, want %s", va, want)
	}
	git(t, dir, "tag", "v0.1.0-alpha.10")
	if again := version(b); again != vb {
		t.Errorf("the release of the commit changed its version from %s to %s", vb, again)
	}
	c := commitAt(t, dir, "2026-12-02T08:00:00Z")
	vc := version(c)
	git(t, dir, "tag", "v0.1.0")
	d := commitAt(t, dir, "2026-12-03T08:00:00Z")
	vd := version(d)
	if again := version(a); again != va {
		t.Errorf("later releases changed the version of an old commit from %s to %s", va, again)
	}
	order := []string{vz, "0.1.0-alpha.1", "0.1.0-alpha.9", va, vb, "0.1.0-alpha.10", vc, "0.1.0-alpha.11", "0.1.0", vd, "0.1.1-alpha.1", "0.1.1", "0.2.0-alpha.1"}
	for i := 1; i < len(order); i++ {
		if semver.Compare("v"+order[i-1], "v"+order[i]) >= 0 {
			t.Errorf("%s does not sort below %s", order[i-1], order[i])
		}
	}
	// What the packages accept: no hyphen after the first, which a .deb would read as a revision.
	shape := regexp.MustCompile(`^0\.1\.[01]-alpha\.[0-9]+\.[0-9]{14}\.g[0-9a-f]{12}$`)
	for _, v := range []string{vz, va, vb, vc, vd} {
		if !shape.MatchString(v) {
			t.Errorf("%s has another shape", v)
		}
	}
	shallow := filepath.Join(t.TempDir(), "shallow")
	git(t, dir, "clone", "--quiet", "--depth=1", "file://"+dir, shallow)
	if v, err := previewVersion(t, shallow, "HEAD"); err == nil {
		t.Errorf("a shallow clone, which may lack a release, gave %q", v)
	}
}

// preview-previous.sh takes the newest kept build below the version under test, and no artifact but a tested build's.
func TestTheUpgradeStartsFromTheNewestOlderPreview(t *testing.T) {
	const version = "2.0.0-alpha.1.20261223120000.gaaaaaaaaaaaa"
	for _, c := range []struct{ name, workflows, artifacts, want, says string }{
		{"the first older one", ".github/workflows/preview.yaml", "preview-packages-2.0.0-alpha.1.20261224120000.gbbbbbbbbbbbb preview-packages-" + version + " preview-packages-2.0.0-alpha.1.20261222120000.gcccccccccccc",
			"2.0.0-alpha.1.20261222120000.gcccccccccccc", "of run 7"},
		{"none is older", ".github/workflows/preview.yaml", "preview-packages-" + version, "", "no older preview build is kept"},
		{"no run yet", ".github/workflows/light.yaml", "", "", "no run of preview.yaml yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			// A stand-in for gh: the lists the script asks for, one name on a line, and a download that makes the build's directory.
			stub := `#!/usr/bin/env bash
case "$*" in
*/workflows\?*) echo "$WORKFLOWS" ;;
*preview.yaml/runs*event=push*status=success*branch=main*) echo 7 ;;
*/runs/7/artifacts*preview-packages-*) printf '%s\n' $ARTIFACTS ;;
"run download 7 "*) mkdir -p "$9/${7#preview-packages-}" && : >"$9/${7#preview-packages-}/SHA256SUMS" ;;
*) echo "gh: unexpected: $*" >&2; exit 1 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(stub), 0o700); err != nil { //nolint:gosec // the test runs it
				t.Fatal(err)
			}
			builds := filepath.Join(dir, "builds")
			if err := os.Mkdir(builds, 0o750); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", mustAbs(t, "preview-previous.sh"), version, builds) //nolint:gosec // this repository's script
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=example/sluis", "WORKFLOWS="+c.workflows, "ARTIFACTS="+c.artifacts)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), c.says) {
				t.Fatalf("%v: %s", err, out)
			}
			got, _ := filepath.Glob(filepath.Join(builds, "*"))
			if (c.want == "" && len(got) != 0) || (c.want != "" && (len(got) != 1 || filepath.Base(got[0]) != c.want)) {
				t.Errorf("fetched %v, want %q", got, c.want)
			}
		})
	}
}

// preview-ready.sh names the run of the build only when the checks and the build of exactly that commit have passed on main.
func TestAPreviewIsPublishedOnlyWhenItsChecksAndItsBuildPassed(t *testing.T) {
	sha, other := strings.Repeat("a", 40), strings.Repeat("b", 40)
	run := func(id int, sha, branch, event, status, conclusion, created string) string {
		return fmt.Sprintf(`{"id":%d,"head_sha":%q,"head_branch":%q,"event":%q,"status":%q,"conclusion":%s,"created_at":"2026-12-24T%s:00Z"}`, id, sha, branch, event, status, conclusion, created)
	}
	list := func(runs ...string) string { return `{"workflow_runs":[` + strings.Join(runs, ",") + `]}` }
	const pass, fail = `"success"`, `"failure"`
	green := list(run(1, sha, "main", "push", "completed", pass, "10:00"))
	built := list(run(2, sha, "main", "push", "completed", pass, "10:00"))
	for name, c := range map[string]struct {
		sha, light, preview string
		want, says          string
		fails               bool
	}{
		"both passed":                  {sha, green, built, "run=2\n", "have passed", false},
		"the checks still run":         {sha, list(run(1, sha, "main", "push", "in_progress", "null", "10:00")), built, "run=\n", "light.yaml", false},
		"the checks failed":            {sha, list(run(1, sha, "main", "push", "completed", fail, "10:00")), built, "run=\n", "failure", false},
		"the checks were cancelled":    {sha, list(run(1, sha, "main", "push", "completed", `"cancelled"`, "10:00")), built, "run=\n", "cancelled", false},
		"no checks":                    {sha, list(), built, "run=\n", "light.yaml", false},
		"the build still runs":         {sha, green, list(run(2, sha, "main", "push", "queued", "null", "10:00")), "run=\n", "preview.yaml", false},
		"the build failed":             {sha, green, list(run(2, sha, "main", "push", "completed", fail, "10:00")), "run=\n", "preview.yaml", false},
		"the checks of another commit": {sha, list(run(1, other, "main", "push", "completed", pass, "10:00")), built, "run=\n", "light.yaml", false},
		"the checks of a pull request": {sha, list(run(1, sha, "main", "pull_request", "completed", pass, "10:00")), built, "run=\n", "light.yaml", false},
		"the checks of another branch": {sha, list(run(1, sha, "dev", "push", "completed", pass, "10:00")), built, "run=\n", "light.yaml", false},
		"a newer run failed":           {sha, list(run(1, sha, "main", "push", "completed", pass, "10:00"), run(3, sha, "main", "push", "completed", fail, "11:00")), built, "run=\n", "failure", false},
		"a list that is not one":       {sha, "<html>", built, "", "could not be parsed", true},
		"an answer with no list":       {sha, `{}`, built, "", "could not be parsed", true},
		"an API that does not answer":  {sha, "", built, "", "could not be read", true},
		"a build with no repository":   {sha, green, list(run(4, sha, "main", "push", "completed", pass, "10:00")), "run=\n", "keeps no repository", false},
		"not a commit":                 {"main", green, built, "", "not a full commit id", true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			stub := `#!/usr/bin/env bash
case "$*" in
*/runs/4/artifacts*) echo 0; exit 0 ;;
*/runs/*/artifacts*) echo 1; exit 0 ;;
*/workflows/light.yaml/runs*) body=$LIGHT ;;
*/workflows/preview.yaml/runs*) body=$PREVIEW ;;
esac
[ -n "${body:-}" ] || { echo "HTTP 502" >&2; exit 1; }
printf '%s' "$body"
`
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(stub), 0o700); err != nil { //nolint:gosec // the test runs it
				t.Fatal(err)
			}
			cmd := exec.Command("bash", mustAbs(t, "preview-ready.sh"), c.sha) //nolint:gosec // this repository's script
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=example/sluis", "LIGHT="+c.light, "PREVIEW="+c.preview)
			var out, errs strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &errs
			err := cmd.Run()
			if (err != nil) != c.fails || out.String() != c.want || !strings.Contains(errs.String(), c.says) {
				t.Errorf("error %v, output %q, messages %q; want failure %v, output %q, a message with %q", err, out.String(), errs.String(), c.fails, c.want, c.says)
			}
		})
	}
}

// The parts of a preview build together are every Rust build of .goreleaser.yaml, each once.
func TestThePartsOfAPreviewBuildEveryRustExecutableOnce(t *testing.T) {
	list := func(part string) []string {
		c := exec.Command("bash", mustAbs(t, "preview-rust.sh"), "list", part) //nolint:gosec // this repository's script
		c.Dir = mustAbs(t, "../..")
		out, err := c.Output()
		if err != nil {
			t.Fatalf("preview-rust.sh list %s: %v", part, err)
		}
		return strings.Split(strings.TrimSpace(string(out)), "\n")
	}
	raw, err := os.ReadFile(mustAbs(t, "../../.goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	all := list("1/1")
	if want := strings.Count(string(raw), "builder: rust\n"); len(all) != want {
		t.Errorf("the whole is %d builds, .goreleaser.yaml has %d Rust builds", len(all), want)
	}
	parts := append(list("1/2"), list("2/2")...)
	slices.Sort(all)
	slices.Sort(parts)
	if !slices.Equal(all, parts) {
		t.Errorf("the parts %v are not the whole %v", parts, all)
	}
}
