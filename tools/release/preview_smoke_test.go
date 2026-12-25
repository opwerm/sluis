package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	smokeOld   = "2.0.0-alpha.1"
	smokeOlder = "0.1.0-alpha.0.20261224120000.gbbbbbbbbbbbb"
	smokeNew   = "0.1.0-alpha.0.20261225120000.gaaaaaaaaaaaa"
	smokeNewer = "0.1.0-alpha.0.20261226120000.gcccccccccccc"
	smokeStale = "2.0.0-alpha.1.20261223120000.gdddddddddddd" // a preview of the numbering before 0087
)

type smokeRun struct {
	out    string
	err    error
	repos  map[string][]string          // the builds that went into each repository, by its name
	env    map[string]map[string]string // the variables of each container, by platform and scenario
	script map[string]string            // the script of each container
}

// smoke runs preview-smoke.sh on a folder of empty packages of the builds, with stand-ins for docker, gpg and the repository tool, so
// that it says what it would serve and what each container would be given.
func smoke(t *testing.T, version string, builds ...string) smokeRun {
	t.Helper()
	dir := t.TempDir()
	for _, b := range builds {
		d := filepath.Join(dir, "builds", b)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		v := strings.Replace(b, "-", "~", 1)
		if err := os.WriteFile(filepath.Join(d, "sluis_"+v+"_"+runtime.GOARCH+".deb"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"bin", "log"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"gpg": `case "$*" in
*--list-secret-keys*) echo "fpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:" ;;
*--output*) while [ "$1" != --output ]; do shift; done; : >"$2" ;;
esac`,
		"gpgconf": `:`,
		"tool": `case $1 in
repo) out=$4; shift 4
    for d in "$@"; do basename "$d"; done >"$LOG/repo-$(basename "$out")"
    mkdir -p "$out/apt/dists/preview" "$out/dnf/x86_64/repodata" "$out/dnf/aarch64/repodata"; : >"$out/apt/dists/preview/Release" ;;
serve) echo "serving x on http://127.0.0.1:1"; exec sleep 60 ;;
esac`,
		"docker": `[ "$1" = run ] || exit 0
name=
while [ $# -gt 0 ]; do
    case $1 in
    --name) name=${2#preview-pkg-*-} ;;
    -e) case $2 in SMOKE_KEY=*) ;; *) printf '%s\n' "$2" >>"$LOG/env-$name" ;; esac ;;
    esac
    shift
done
cat >"$LOG/script-$name"`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // the test runs it
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", mustAbs(t, "preview-smoke.sh"), filepath.Join(dir, "builds"), version, "debian", "rocky") //nolint:gosec // this repository's script
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "SLUIS_PACKAGES_TOOL="+filepath.Join(dir, "bin", "tool"), "LOG="+filepath.Join(dir, "log"))
	out, err := cmd.CombinedOutput()
	r := smokeRun{out: string(out), err: err, repos: map[string][]string{}, env: map[string]map[string]string{}, script: map[string]string{}}
	logs, _ := filepath.Glob(filepath.Join(dir, "log", "*"))
	for _, p := range logs {
		b, err := os.ReadFile(p) //nolint:gosec // a file the stand-ins wrote
		if err != nil {
			t.Fatal(err)
		}
		kind, name, _ := strings.Cut(filepath.Base(p), "-")
		switch kind {
		case "repo":
			r.repos[name] = strings.Fields(string(b))
		case "script":
			r.script[name] = string(b)
		case "env":
			r.env[name] = map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				k, v, _ := strings.Cut(line, "=")
				r.env[name][k] = v
			}
		}
	}
	return r
}

// upgradePath runs the steps of the upgrade of a container script, with each command of the package manager replaced by its name, and
// returns them in their order.
func upgradePath(t *testing.T, r smokeRun, platform string) string {
	t.Helper()
	script, env := r.script[platform+"-upgrade"], r.env[platform+"-upgrade"]
	end := "export DEBIAN_FRONTEND"
	if platform == "rocky" {
		end = `printf "%s\n" "$SMOKE_KEY"`
	}
	common, _, ok := strings.Cut(script, end)
	if !ok {
		t.Fatalf("%s: the script has no %q:\n%s", platform, end, script)
	}
	stubs := `
at() { :; }
ok() { :; }
start_from_old() { echo "old $SMOKE_OLD"; }
use_line() { :; }
install_at() { echo "install $1"; }
cross_to() { echo "cross $1"; }
ask_for_the_newest() { echo "ask"; }
stays() { echo "stays $1"; }
upgrade_path
`
	cmd := exec.Command("bash")
	cmd.Stdin = strings.NewReader(common + stubs)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", platform, err, out)
	}
	return strings.Join(strings.Split(strings.TrimSpace(string(out)), "\n"), "; ")
}

func TestThePreviewSmokeReachesTheBuildUnderTest(t *testing.T) {
	tilde := func(v string) string { return strings.Replace(v, "-", "~", 1) }
	old, older, now := tilde(smokeOld), tilde(smokeOlder), tilde(smokeNew)
	for _, c := range []struct {
		name           string
		builds         []string
		old            string
		line, path     []string
		leftOutOfChain []string
	}{
		{"from the release before this line", []string{smokeOld, smokeNew}, old, []string{smokeNew},
			[]string{"old " + old, "stays " + old, "cross " + now}, nil},
		{"and through an older build", []string{smokeOld, smokeOlder, smokeNew, smokeNewer, smokeStale}, old, []string{smokeOlder, smokeNew},
			[]string{"old " + old, "stays " + old, "cross " + older, "stays " + older, "ask"}, []string{tilde(smokeNewer), tilde(smokeStale)}},
		{"two builds of this line", []string{smokeOlder, smokeNew}, "", []string{smokeOlder, smokeNew},
			[]string{"install " + older, "stays " + older, "ask"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := smoke(t, smokeNew, c.builds...)
			if r.err != nil {
				t.Fatalf("%v: %s", r.err, r.out)
			}
			// The old release has a repository of its own, so that no command can take its higher version for the newest.
			if !slices.Equal(r.repos["line"], c.line) {
				t.Errorf("the repository of this line holds %v, want %v", r.repos["line"], c.line)
			}
			var wantOld []string
			if c.old != "" {
				wantOld = []string{smokeOld}
			}
			if !slices.Equal(r.repos["old"], wantOld) {
				t.Errorf("the repository of the old release holds %v, want %v", r.repos["old"], wantOld)
			}
			chain := make([]string, 0, len(c.line))
			for _, v := range c.line {
				chain = append(chain, tilde(v))
			}
			for _, p := range []string{"debian-fresh", "debian-upgrade", "rocky-fresh", "rocky-upgrade"} {
				env := r.env[p]
				if env["SMOKE_OLD"] != c.old || env["SMOKE_CHAIN"] != strings.Join(chain, " ") || strings.Contains(env["SMOKE_ORDER"], "2.0.0") {
					t.Errorf("%s: old %q, chain %q, order %q; want old %q, chain %v and no 2.0.0 in the order", p, env["SMOKE_OLD"], env["SMOKE_CHAIN"], env["SMOKE_ORDER"], c.old, chain)
				}
			}
			for _, p := range []string{"debian", "rocky"} {
				if got, want := upgradePath(t, r, p), strings.Join(c.path, "; "); got != want {
					t.Errorf("%s does %q, want %q", p, got, want)
				}
			}
			for _, v := range c.leftOutOfChain {
				if !strings.Contains(r.out, v+" is not older than the build under test") {
					t.Errorf("it does not say that %s is left out: %s", v, r.out)
				}
			}
			// The one downgrade is by name.
			for p, want := range map[string]string{
				"debian-upgrade": `cross_to() { quiet apt-get install -y --allow-downgrades $(printf "%s=$1 " $host); }`,
				"rocky-upgrade":  `cross_to() { quiet dnf -y --enablerepo=sluis-preview downgrade $(printf "%s-$1 " $host); }`,
			} {
				if !strings.Contains(r.script[p], want) {
					t.Errorf("%s does not have %q", p, want)
				}
			}
		})
	}
}

func TestThePreviewSmokeRefusesWhatItCannotTest(t *testing.T) {
	for name, c := range map[string]struct {
		version string
		builds  []string
		says    string
	}{
		"the build under test is not there": {smokeNew, []string{smokeOld, smokeOlder}, "holds no build " + smokeNew + ", the build under test"},
		"no version":                        {"", []string{smokeOld, smokeNew}, "usage: preview-smoke.sh"},
		"nothing to upgrade from":           {smokeNew, []string{smokeNew}, "there is nothing to upgrade from"},
		"only a later build beside it":      {smokeNew, []string{smokeNew, smokeNewer}, "there is nothing to upgrade from"},
		"a release is no preview":           {smokeOld, []string{smokeOld, smokeNew}, "is not a preview"},
	} {
		t.Run(name, func(t *testing.T) {
			builds := c.builds
			if c.version == smokeOld {
				builds = []string{"0.0.1", smokeOld}
			}
			r := smoke(t, c.version, builds...)
			if r.err == nil || !strings.Contains(r.out, c.says) || len(r.script) != 0 {
				t.Errorf("error %v, %d containers, output %s; want a refusal with %q", r.err, len(r.script), r.out, c.says)
			}
		})
	}
}
