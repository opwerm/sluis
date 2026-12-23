// Package ci holds the tests of the scripts of the CI jobs in this directory.
package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runner is a runner with a directory of archives, and one directory of build files that the jobs keep.
type runner struct {
	t                                *testing.T
	archives, digest, build, scripts string
}

func newRunner(t *testing.T) runner {
	t.Helper()
	scripts, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := runner{t: t, archives: filepath.Join(dir, "archives"), digest: filepath.Join(dir, "cache", "digest"), build: filepath.Join(dir, "build"), scripts: scripts}
	for _, d := range []string{r.archives, r.build} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// archive runs archive.sh, which must not fail whatever it finds, and returns the outputs it gives to the workflow.
func (r runner) archive(args ...string) string {
	r.t.Helper()
	out := filepath.Join(r.t.TempDir(), "output")
	c := exec.Command(filepath.Join(r.scripts, "archive.sh"), args...) //nolint:gosec // the script of this directory
	c.Env = append(os.Environ(), "CI_ARCHIVE_DIR="+r.archives, "GITHUB_OUTPUT="+out)
	b, err := c.CombinedOutput()
	if err != nil {
		r.t.Fatalf("archive.sh %v: %v: %s", args, err, b)
	}
	got, err := os.ReadFile(out) //nolint:gosec // a test file
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.TrimSpace(string(got))
}

func (r runner) save() string    { return r.archive("save", "job", r.digest, r.build) }
func (r runner) restore() string { return r.archive("restore", "job", r.digest, r.build) }

func (r runner) write(path, body string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r runner) read(path string) string {
	r.t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a test file
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

// theArchive is the one archive on the runner's disk.
func (r runner) theArchive() string {
	r.t.Helper()
	m, err := filepath.Glob(filepath.Join(r.archives, "*"))
	if err != nil || len(m) != 1 {
		r.t.Fatalf("the archives are %v (%v), want one", m, err)
	}
	return m[0]
}

func TestAnArchiveComesBackAsItWasSaved(t *testing.T) {
	r := newRunner(t)
	mod := filepath.Join(r.build, "mod", "a.go")
	r.write(mod, "main\n")
	then := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(mod, then, then); err != nil {
		t.Fatal(err)
	}
	if got := r.save(); got != "saved=true" {
		t.Fatal(got)
	}
	// Go's module cache is read-only, and a job has its own files there before the restore.
	r.write(mod, "of this job\n")
	r.write(filepath.Join(r.build, "mod", "left.go"), "of this job\n")
	if err := os.Chmod(filepath.Dir(mod), 0o500); err != nil { //nolint:gosec // a directory
		t.Fatal(err)
	}
	if got := r.restore(); got != "hit=true" {
		t.Fatal(got)
	}
	if got := r.read(mod); got != "main\n" {
		t.Errorf("the restored file holds %q", got)
	}
	if got := r.read(filepath.Join(r.build, "mod", "left.go")); got != "" {
		t.Errorf("a file that main did not save is still there: %q", got)
	}
	// Cargo compares times.
	if st, err := os.Stat(mod); err != nil || !st.ModTime().Equal(then) {
		t.Errorf("the restored file has the time %v (%v), want %v", st.ModTime(), err, then)
	}
}

// Any job can write the directory of the archives. Only the digest, which GitHub keeps for main, makes one usable.
func TestOnlyTheArchiveOfMainIsRestored(t *testing.T) {
	for name, damage := range map[string]func(r runner){
		"an archive that another job wrote over": func(r runner) {
			good, digest := r.theArchive(), r.read(r.digest)
			r.write(filepath.Join(r.build, "a"), "poison\n")
			r.save()
			m, err := filepath.Glob(filepath.Join(r.archives, "*"))
			if err != nil || len(m) != 2 {
				r.t.Fatalf("the archives are %v (%v), want two", m, err)
			}
			for _, other := range m {
				if other == good {
					continue
				}
				if err := os.Rename(other, good); err != nil {
					r.t.Fatal(err)
				}
			}
			r.write(r.digest, digest)
		},
		"a truncated archive": func(r runner) {
			if err := os.Truncate(r.theArchive(), 20); err != nil {
				r.t.Fatal(err)
			}
		},
		"an empty archive": func(r runner) {
			if err := os.Truncate(r.theArchive(), 0); err != nil {
				r.t.Fatal(err)
			}
		},
		"no archive": func(r runner) {
			if err := os.Remove(r.theArchive()); err != nil {
				r.t.Fatal(err)
			}
		},
		"no digest": func(r runner) {
			if err := os.Remove(r.digest); err != nil {
				r.t.Fatal(err)
			}
		},
		"a digest that is a path": func(r runner) { r.write(r.digest, "../../etc/passwd\n") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunner(t)
			r.write(filepath.Join(r.build, "a"), "main\n")
			if got := r.save(); got != "saved=true" {
				t.Fatal(got)
			}
			damage(r)
			r.write(filepath.Join(r.build, "a"), "of this job\n")
			if got := r.restore(); got != "hit=false" {
				t.Errorf("the restore says %q", got)
			}
			if got := r.read(filepath.Join(r.build, "a")); got != "of this job\n" {
				t.Errorf("the job's file now holds %q", got)
			}
		})
	}
}

func TestARunnerWithoutArchivesGoesOn(t *testing.T) {
	r := newRunner(t)
	r.archives = ""
	r.write(filepath.Join(r.build, "a"), "x")
	if got := r.save(); got != "saved=false" {
		t.Error(got)
	}
	if got := r.restore(); got != "hit=false" {
		t.Error(got)
	}
	r.archives = filepath.Join(t.TempDir(), "gone")
	if got := r.save(); got != "saved=false" {
		t.Error(got)
	}
}

func TestTheRunnerKeepsTwoArchivesOfAJob(t *testing.T) {
	r := newRunner(t)
	r.write(filepath.Join(r.archives, "other-1.tar.zst"), "of another job")
	for _, body := range []string{"1", "2", "3", "4"} {
		r.write(filepath.Join(r.build, "a"), body)
		if got := r.save(); got != "saved=true" {
			t.Fatal(got)
		}
	}
	m, err := filepath.Glob(filepath.Join(r.archives, "*"))
	if err != nil || len(m) != 3 {
		t.Errorf("the archives are %v (%v), want two of the job and the other job's", m, err)
	}
	if got := r.restore(); got != "hit=true" || r.read(filepath.Join(r.build, "a")) != "4" {
		t.Errorf("the newest archive is not there: %s", got)
	}
}

// What source-times.sh calls unchanged, Cargo does not compile: a file or directory may only get the old time when its whole
// content is the recorded one.
func TestOnlyUnchangedSourcesGetTheTimeOfTheRestoredBuild(t *testing.T) {
	r := newRunner(t)
	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		c := exec.Command(name, args...) //nolint:gosec // git and the script of this directory
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, b)
		}
	}
	script := filepath.Join(r.scripts, "source-times.sh")
	record := filepath.Join(dir, "target", "sources")
	run("git", "init", "-q")
	for _, f := range []string{"same/a.rs", "same/with a space.rs", "edited/a.rs", "added/a.rs", "removed/a.rs", "removed/b.rs"} {
		r.write(filepath.Join(dir, f), "fn main() {}\n")
	}
	run("git", "add", "same", "edited", "added", "removed")
	run("git", "commit", "-q", "-m", "main")

	run(script, "apply", record) // with no record yet it does nothing
	run(script, "record", record)
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(record, old, old); err != nil {
		t.Fatal(err)
	}

	r.write(filepath.Join(dir, "edited/a.rs"), "fn main() { }\n")
	r.write(filepath.Join(dir, "added/b.rs"), "")
	if err := os.Remove(filepath.Join(dir, "removed/b.rs")); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "same", "edited", "added", "removed")
	run("git", "commit", "-q", "-m", "change")
	run(script, "apply", record)
	want := map[string]bool{
		"same": true, "same/a.rs": true, "same/with a space.rs": true,
		"edited": false, "edited/a.rs": false,
		"added": false, "added/a.rs": true, "added/b.rs": false,
		"removed": false, "removed/a.rs": true,
	}
	check := func(want map[string]bool) {
		t.Helper()
		for f, isOld := range want {
			st, err := os.Stat(filepath.Join(dir, f))
			if err != nil {
				t.Fatal(err)
			}
			if st.ModTime().Equal(old) != isOld {
				t.Errorf("%s: the time is %v, want the old one: %v", f, st.ModTime(), isOld)
			}
		}
	}
	check(want)

	// A checkout that a step has already changed is not what git says it is: nothing gets the old time.
	now := time.Now()
	for f := range want {
		if err := os.Chtimes(filepath.Join(dir, f), now, now); err != nil {
			t.Fatal(err)
		}
		want[f] = false
	}
	r.write(filepath.Join(dir, "same/a.rs"), "fn main() { panic!() }\n")
	run(script, "apply", record)
	check(want)
}
