package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"sluis.id/tools/verify/evidence"
)

// The install tier (deploy/verify) boots systemd containers and runs the scripts of the packages in them, so it runs in GitHub CI
// only, on a runner that is thrown away (deploy/verify/run.sh says why). There the job sets SLUIS_INSTALL_TIER=1 and runs this test
// binary, which runs the lifecycle on every system with `run.sh --gate`, reads the evidence it wrote, and holds each requirement to the
// suites that claim it. Without the variable the tests skip, as the other tests of a CI job that needs docker do
// (tools/gen/units, TestBoardsDeployOnASystemdContainer).

var (
	tierOnce sync.Once
	tierEv   *evidence.Evidence
	tierErr  error
	tierLog  string
)

func rootDir(t *testing.T) string {
	t.Helper()
	if r := os.Getenv("SLUIS_ROOT"); r != "" {
		return r
	}
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("the root of the repository: %v (set SLUIS_ROOT)", err)
	}
	return strings.TrimSpace(string(out))
}

func hostArch() string {
	if runtime.GOARCH == "arm64" {
		return "arm64"
	}
	return "amd64"
}

// tier runs the lifecycle on every system once and returns the evidence it left.
func tier(t *testing.T) *evidence.Evidence {
	t.Helper()
	if os.Getenv("SLUIS_INSTALL_TIER") == "" {
		t.Skip("SLUIS_INSTALL_TIER is not set: the install tier runs in GitHub CI (job install), on a runner that is thrown away")
	}
	tierOnce.Do(func() {
		root := rootDir(t)
		out := os.Getenv("SLUIS_VERIFY_OUT")
		if out == "" {
			out = filepath.Join(root, "dist", "verify")
		}
		cmd := exec.Command(filepath.Join(root, "deploy", "verify", "run.sh"), "--gate", "--out", out) //nolint:gosec // the script of this repository, run by a test of it
		cmd.Dir = root
		b, err := cmd.CombinedOutput()
		tierLog = string(b)
		if err != nil {
			// A failed gate still leaves the evidence; the tests below say which suite failed.
			tierLog += "\n(run.sh: " + err.Error() + ")"
		}
		raw, rerr := os.ReadFile(filepath.Join(out, "evidence-"+hostArch()+".json")) //nolint:gosec // the evidence this run wrote
		if rerr != nil {
			tierErr = rerr
			return
		}
		tierEv, tierErr = evidence.Parse(raw)
	})
	if tierErr != nil {
		t.Fatalf("no evidence: %v\n%s", tierErr, tierLog)
	}
	return tierEv
}

var systems = []string{"ubuntu-26.04", "rocky-10", "al2023"}

// passes holds the evidence to being complete for the three systems on this architecture, and the named suites to having passed on
// every one of them.
func passes(t *testing.T, e *evidence.Evidence, suites ...string) {
	t.Helper()
	if p := evidence.Check(e, evidence.Expect{Nodes: systems, Arches: []string{hostArch()}, Gate: true}); len(p) > 0 {
		t.Errorf("the evidence is not complete:\n  %s", strings.Join(p, "\n  "))
	}
	for _, r := range e.Runs {
		n := 0
		for _, res := range r.Results {
			for _, s := range suites {
				if res.Suite == "lifecycle/"+s {
					n++
					if res.Result != evidence.Pass {
						t.Errorf("%s on %s is %s: %s", res.Suite, res.Node, res.Result, res.Reason)
					}
				}
			}
		}
		if n != len(suites)*len(systems) {
			t.Errorf("%d results for %v, want %d (one for each system)", n, suites, len(suites)*len(systems))
		}
	}
	if t.Failed() {
		t.Logf("the log of the run:\n%s", tierLog)
	}
}

// verifies: REQ-DEPLOY-048
func TestEveryPackageInstallsFromTheRepositoryAndItsUnitsVerifyAndServe(t *testing.T) {
	passes(t, tier(t), "install", "serve")
}

// verifies: REQ-DEPLOY-049
func TestNoScriptOfAPackageStartsEnablesOrDeletesAnythingOnTheSystems(t *testing.T) {
	passes(t, tier(t), "install", "remove", "console")
}

// verifies: REQ-DEPLOY-050
func TestANodeServesAgainOnItsKeptStateAfterTheRemovalAndAReinstall(t *testing.T) {
	passes(t, tier(t), "remove", "reinstall")
}

// verifies: REQ-DEPLOY-051
func TestTheSmallestInstallStartsItsUnitsWithoutThePackagesThatOwnTheirGroups(t *testing.T) {
	passes(t, tier(t), "minimal")
}

// The release under test is above the previous one, with the one exception of ADR 0087.
func TestOnlyTheStepFromTheAlphaBeforeThisLineGoesDown(t *testing.T) {
	root := rootDir(t)
	for _, c := range []struct{ from, to, want string }{
		{"2.0.0-alpha.1", "2.0.0-alpha.2", "upgrade"},
		{"0.1.0-alpha.1", "0.1.0-alpha.2", "upgrade"},
		{"0.1.0-alpha.2", "0.1.0", "upgrade"},
		{"0.1.0-alpha.9", "0.1.0-alpha.10", "upgrade"},
		{"2.0.0-alpha.1", "0.1.0-alpha.1", "downgrade"},
		{"2.0.0-alpha.1", "0.2.0", "downgrade"},
		{"2.0.0-alpha.1", "1.0.0", ""},
		{"2.0.0-alpha.2", "0.1.0", ""},
		{"2.0.0", "0.1.0", ""},
		{"0.2.0", "0.1.0", ""},
		{"0.1.0", "0.1.0-alpha.1", ""},
		{"0.1.0", "0.1.0", ""},
	} {
		cmd := exec.Command(filepath.Join(root, "deploy", "verify", "versions.sh"), "step", c.from, c.to) //nolint:gosec // the script of this repository
		b, err := cmd.Output()
		if got := strings.TrimSpace(string(b)); got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("step %s %s: %q (%v), want %q", c.from, c.to, got, err, c.want)
		}
	}
	for _, s := range []string{"run.sh", "lifecycle.sh"} {
		b, err := os.ReadFile(filepath.Join(root, "deploy", "verify", s)) //nolint:gosec // the script of this repository
		if err != nil || !strings.Contains(string(b), `"$here/versions.sh" step `) {
			t.Errorf("%s does not ask versions.sh for the step (%v)", s, err)
		}
	}
}

// v2.0.0-alpha.1 was published before the line moved to opwerm/sluis, and every v0.* release is published there.
func TestThePreviousReleaseIsFetchedFromTheRepositoryThatPublishedIt(t *testing.T) {
	root := rootDir(t)
	for _, c := range []struct{ version, want string }{
		{"2.0.0-alpha.1", "truvity/sluis"},
		{"0.1.0-alpha.1", "opwerm/sluis"},
		{"0.1.0", "opwerm/sluis"},
		{"0.12.3", "opwerm/sluis"},
		{"2.0.0-alpha.2", ""},
		{"1.0.0", ""},
	} {
		cmd := exec.Command(filepath.Join(root, "deploy", "verify", "versions.sh"), "repository", c.version) //nolint:gosec // the script of this repository
		b, err := cmd.Output()
		if got := strings.TrimSpace(string(b)); got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("repository %s: %q (%v), want %q", c.version, got, err, c.want)
		}
	}
	b, err := os.ReadFile(filepath.Join(root, "deploy", "verify", "previous.sh")) //nolint:gosec // the script of this repository
	if err != nil || !strings.Contains(string(b), `versions.sh" repository "$version"`) {
		t.Errorf("previous.sh does not ask versions.sh for the repository (%v)", err)
	}
}

// replace runs a line of bash with the functions of replace.sh, on a node whose `x` prints the command line it is given.
func replace(t *testing.T, fam, way, line string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", "-c", `set -u; fam=$1 way=$2; x() { echo "$*"; }; source "$3"; `+line, "bash", //nolint:gosec // the script of this repository
		fam, way, filepath.Join(rootDir(t), "deploy", "verify", "replace.sh"))
	b, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(b)), err
}

func TestTheStepDownTakesTheDowngradeCommandOfThePackageManager(t *testing.T) {
	for _, c := range []struct{ fam, way, step, want string }{
		{"rpm", "upgrade", "upgrade", "dnf -y install a-1 b-1 "},
		{"rpm", "upgrade", "downgrade", "dnf -y downgrade a-1 b-1 "},
		{"rpm", "downgrade", "upgrade", "dnf -y downgrade a-1 b-1 "},
		{"rpm", "downgrade", "downgrade", "dnf -y install a-1 b-1 "},
		{"deb", "upgrade", "upgrade", "--allow-downgrades a=1 b=1 "},
		{"deb", "downgrade", "upgrade", "--allow-downgrades a=1 b=1 "},
		{"deb", "downgrade", "downgrade", "--allow-downgrades a=1 b=1 "},
	} {
		out, err := replace(t, c.fam, c.way, "pm_step "+c.step+" 1 a b")
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s, the release is a step %s, %s: %q (%v), want %q", c.fam, c.way, c.step, out, err, c.want)
		}
	}
}

func TestAptIsToldTheVersionWhenTheReleaseHasTheLowerNumber(t *testing.T) {
	for _, c := range []struct {
		fam, way string
		pinned   bool
	}{{"deb", "downgrade", true}, {"deb", "upgrade", false}, {"rpm", "downgrade", false}} {
		out, err := replace(t, c.fam, c.way, "prefer_release 1")
		if err != nil || (out != "") != c.pinned || (c.pinned && !strings.Contains(out, "/etc/apt/preferences.d/")) {
			t.Errorf("%s, the release is a step %s: %q (%v), want a pin %v", c.fam, c.way, out, err, c.pinned)
		}
	}
	out, err := replace(t, "deb", "downgrade", `x() { bash -c "${*%%>*}"; }; prefer_release 0.1.0~alpha.1`)
	if want := "Package: sluis sluis-*\nPin: version 0.1.0~alpha.1\nPin-Priority: 1001"; err != nil || out != want {
		t.Errorf("the pin is %q (%v), want %q", out, err, want)
	}
}

func TestAPackageBetweenTwoStatesIsNotSettled(t *testing.T) {
	for _, c := range []struct {
		name, states string
		settled      bool
	}{
		{"installed", "ii", true},
		{"no package", "", true},
		{"one removed, its configuration kept", `ii\nrc`, true},
		{"one never installed", `ii\nun`, true},
		{"unpacked, not configured", `ii\niU`, false},
		{"half configured", `ii\niF`, false},
		{"half installed", `ii\niH`, false},
		{"waits for a trigger", `iW\nii`, false},
		{"held", `hi`, false},
		{"needs a reinstall", `iHR`, false},
	} {
		list := `$'Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files\n||/ Name Version\n+++-====-====\n` +
			strings.ReplaceAll(c.states, `\n`, ` sluis-x 1 all text\n`) + ` sluis-y 1 all text'`
		if c.states == "" {
			list = `''`
		}
		if out, err := replace(t, "deb", "upgrade", "dpkg_settled "+list); (err == nil) != c.settled {
			t.Errorf("%s: %q (%v), want settled %v", c.name, out, err, c.settled)
		}
	}
}

func TestAReleaseMayAddPackagesAndMayNotDropOne(t *testing.T) {
	for _, c := range []struct {
		name, line, want string
		fails            bool
	}{
		{"the same packages", `new_packages $'a\nb' $'a\nb'`, "", false},
		{"new ones are named", `new_packages $'sluis\nsluis-cli' $'sluis\nsluis-cli\nsluis-kv\nsluis-z'`, "sluis-kv\nsluis-z", false},
		{"a dropped one", `new_packages $'sluis\nsluis-old' $'sluis\nsluis-kv'`, "not: sluis-old", true},
		{"one for one", `replaced $'a=2\nb=2' 2 "a b" ""`, "", false},
		{"a new one as a dependency", `replaced $'a=2\nc=2' 2 "a" "c"`, "", false},
		{"a new one that was not brought", `replaced 'a=2' 2 "a" "c"`, "", false},
		{"one was not replaced", `replaced $'a=2\nb=1' 2 "a b" ""`, "", true},
		{"one is gone", `replaced 'a=2' 2 "a b" ""`, "", true},
		{"one that is in neither release", `replaced $'a=2\nz=2' 2 "a" "c"`, "", true},
		{"a new one at another version", `replaced $'a=2\nc=1' 2 "a" "c"`, "", true},
	} {
		out, err := replace(t, "deb", "upgrade", c.line)
		if (err != nil) != c.fails || !strings.Contains(out, c.want) || (!c.fails && out != c.want) {
			t.Errorf("%s: %q (%v), want %q, a failure %v", c.name, out, err, c.want, c.fails)
		}
	}
}

// versions.sh names the previous release and the one under test from the tags. It only reads tags of a repository made for the test.
func TestVersionsSaysWhatTheInstallTierUpgradesFromAndTo(t *testing.T) {
	root := rootDir(t)
	script := filepath.Join(root, "deploy", "verify", "versions.sh")
	for _, c := range []struct {
		name          string
		tags          []string
		prev, current string
		fails         bool
	}{
		{"no v0 release yet: the last 2.x alpha", []string{"v1.81.0", "v2.0.0-alpha.1"}, "2.0.0-alpha.1", "0.1.0-alpha.1", false},
		{"the first v0 release replaces the 2.x alpha, though its number is lower", []string{"v2.0.0-alpha.1", "v0.1.0-alpha.1"}, "0.1.0-alpha.1", "0.1.0-alpha.2", false},
		{"alphas are ordered as numbers", []string{"v0.1.0-alpha.2", "v0.1.0-alpha.10", "v0.1.0-alpha.9"}, "0.1.0-alpha.10", "0.1.0-alpha.11", false},
		{"the stable release is above its alphas", []string{"v0.1.0-alpha.1", "v0.1.0-alpha.12", "v0.1.0"}, "0.1.0", "0.1.1-alpha.1", false},
		{"an alpha of the next patch is above the stable release", []string{"v0.1.0", "v0.1.1-alpha.1"}, "0.1.1-alpha.1", "0.1.1-alpha.2", false},
		{"a release candidate counts like an alpha", []string{"v0.2.0-rc.1", "v0.1.5"}, "0.2.0-rc.1", "0.2.0-rc.2", false},
		{"a tag with a build metadata or a second hyphen is left out", []string{"v0.1.0", "v0.1.1+build.5", "v0.1.2-alpha-x.1"}, "0.1.0", "0.1.1-alpha.1", false},
		{"a v1 tag is never a release of this line", []string{"v0.1.0", "v1.81.0"}, "0.1.0", "0.1.1-alpha.1", false},
		{"v1 tags alone are no release", []string{"v1.81.0", "v1.9.0"}, "", "", true},
		{"no tag", nil, "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			git := func(args ...string) {
				cmd := exec.Command("git", args...) //nolint:gosec // git, on a repository made for the test
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, b)
				}
			}
			git("init", "-q", "-b", "main")
			git("commit", "-q", "--allow-empty", "-m", "x")
			for _, tag := range c.tags {
				git("tag", tag)
			}
			// A v0 tag that is not on this history, as the line of v1 has from before its 1.0.0, changes nothing.
			git("checkout", "-q", "--orphan", "other")
			git("commit", "-q", "--allow-empty", "-m", "another line")
			git("tag", "v0.17.1")
			git("checkout", "-q", "-f", "main")
			run := func(what string) (string, error) { // versions.sh runs git: its own configuration is the repository's
				cmd := exec.Command(script, what) //nolint:gosec // the script of this repository, on a repository made for the test
				cmd.Dir = dir
				b, err := cmd.Output()
				return strings.TrimSpace(string(b)), err
			}
			prev, err1 := run("previous")
			cur, err2 := run("current")
			if c.fails {
				if err1 == nil || err2 == nil {
					t.Fatalf("it named %q and %q for no release", prev, cur)
				}
				return
			}
			if err1 != nil || err2 != nil || prev != c.prev || cur != c.current {
				t.Errorf("previous %q (%v), current %q (%v); want %q and %q", prev, err1, cur, err2, c.prev, c.current)
			}
		})
	}
}
