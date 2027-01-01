package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests of go-test-part.sh, which divides the tests of the main Go module into the two parts that light.yaml runs as
// two jobs. A stand-in for go answers `go list` and writes down each `go test` it is asked for, so what is held here is
// what the script really runs. A part runs two of them side by side, so each writes a file of its own.

const (
	testFlags = "test -race -count=1 -v -tags sluis_test "
	module    = "sluis.id"
)

// invocation is one `go test` of a part: the packages, and -run or -skip with its expression, or neither.
type invocation struct {
	selects, expr string
	packages      []string
}

// runPart runs a part where `go list ./...` answers with packages, and returns the go test commands. A go test whose
// arguments hold `failing` fails.
func runPart(t *testing.T, part string, packages []string, failing string) ([]invocation, error) {
	t.Helper()
	dir := t.TempDir()
	stub := `#!/usr/bin/env bash
case "$*" in
    'list -m') echo ` + module + ` ;;
    'list -tags sluis_test ./...') cat "$STUB/list" ;;
    test\ *) echo "$*" >"$STUB/call.$$"; [ -z "$FAILING" ] || case "$*" in *"$FAILING"*) exit 1 ;; esac ;;
    *) echo "go $*: not a command the stand-in knows" >&2; exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(stub), 0o700); err != nil { //nolint:gosec // the test runs it
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "list"), []byte(strings.Join(packages, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("bash", "go-test-part.sh", part) //nolint:gosec // the script of this directory
	c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "STUB="+dir, "FAILING="+failing)
	out, runErr := c.CombinedOutput()
	files, err := filepath.Glob(filepath.Join(dir, "call.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		if runErr != nil {
			return nil, runErr
		}
		t.Fatalf("part %s ran no go test: %s", part, out)
	}
	var calls []invocation
	for _, file := range files {
		b, err := os.ReadFile(file) //nolint:gosec // a test file
		if err != nil {
			t.Fatal(err)
		}
		line := strings.TrimSpace(string(b))
		args, ok := strings.CutPrefix(line, testFlags)
		if !ok {
			t.Fatalf("part %s ran `go %s`, want the flags `%s`", part, line, testFlags)
		}
		var call invocation
		f := strings.Fields(args)
		if f[0] == "-run" || f[0] == "-skip" {
			call.selects, call.expr, f = f[0], f[1], f[2:]
		}
		call.packages = f
		calls = append(calls, call)
	}
	return calls, runErr
}

func mainPackages(t *testing.T) []string {
	t.Helper()
	c := exec.Command("go", "list", "-tags", "sluis_test", "./...")
	c.Dir = root
	out, err := c.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	return strings.Fields(string(out))
}

// ran says how each package is run by the two parts: "whole 1", "run X 1", "skip X 2" and so on.
func ran(t *testing.T, packages []string) map[string][]string {
	t.Helper()
	got := map[string][]string{}
	for _, part := range []string{"1", "2"} {
		calls, err := runPart(t, part, packages, "")
		if err != nil {
			t.Fatalf("part %s: %v", part, err)
		}
		for _, c := range calls {
			how := "whole " + part
			if c.selects != "" {
				how = strings.TrimPrefix(c.selects, "-") + " " + c.expr + " " + part
			}
			for _, p := range c.packages {
				got[p] = append(got[p], how)
			}
		}
	}
	return got
}

func TestEveryTestOfTheMainModuleIsInExactlyOnePart(t *testing.T) {
	packages := mainPackages(t)
	got := ran(t, packages)
	halved := 0
	for _, p := range packages {
		how := got[p]
		if len(how) == 1 && strings.HasPrefix(how[0], "whole ") {
			continue
		}
		// Halved: part 1 runs what an expression selects, part 2 skips what the same expression selects.
		expr := ""
		if len(how) == 2 {
			if e, ok := strings.CutPrefix(how[0], "run "); ok {
				expr = strings.TrimSuffix(e, " 1")
			}
		}
		if expr == "" || how[1] != "skip "+expr+" 2" {
			t.Errorf("%s is run as %q: want whole in one part, or -run in part 1 and -skip of the same in part 2", p, how)
			continue
		}
		halved++
		// Both halves hold tests: a half with none would be a part that does not share the package's time.
		re := regexp.MustCompile(expr)
		rel := strings.TrimPrefix(p, module+"/")
		files, err := filepath.Glob(filepath.Join(root, rel, "*_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		n := map[bool]int{}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // a source of this repository
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range regexp.MustCompile(`(?m)^func (Test\w*)\(\w+ \*testing\.T\)`).FindAllStringSubmatch(string(b), -1) {
				n[re.MatchString(m[1])]++
			}
		}
		if n[true] == 0 || n[false] == 0 {
			t.Errorf("%s: %d tests match %q and %d do not: move the cut in go-test-part.sh", p, n[true], expr, n[false])
		}
	}
	if halved == 0 {
		t.Error("no package is halved")
	}
	for p := range got {
		if !slices.Contains(packages, p) {
			t.Errorf("a part runs %s, which go list does not list", p)
		}
	}
}

func TestANewPackageRunsByItself(t *testing.T) {
	const added = module + "/kits/go/brandnew"
	if got := ran(t, append(mainPackages(t), added))[added]; !slices.Equal(got, []string{"whole 2"}) {
		t.Errorf("a new package is run as %q, want whole in part 2", got)
	}
}

func TestAPartThatCannotBeRightFails(t *testing.T) {
	packages := mainPackages(t)
	for _, gone := range []string{module + "/cli/sluis", module + "/actors/session/internal/sessiond"} {
		without := slices.DeleteFunc(slices.Clone(packages), func(p string) bool { return p == gone })
		for _, part := range []string{"1", "2"} {
			if _, err := runPart(t, part, without, ""); err == nil {
				t.Errorf("part %s passes although %s, which the script names, is not there", part, gone)
			}
		}
	}
	for _, part := range []string{"", "3", "all"} {
		if _, err := runPart(t, part, packages, ""); err == nil {
			t.Errorf("the part %q passes", part)
		}
	}
	// A failure of either of the two commands of a part fails the part.
	for part, failing := range map[int][]string{1: {"-run", "/tools/gen/units"}, 2: {"-skip", "/tools/ci"}} {
		for _, f := range failing {
			if _, err := runPart(t, strconv.Itoa(part), packages, f); err == nil {
				t.Errorf("part %d passes although the go test with %s failed", part, f)
			}
		}
	}
}

// The parts run go test as `just go-test-main` does.
func TestThePartsUseTheFlagsOfTheWholeRun(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "Justfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "    go "+testFlags+"./... 2>&1 \\\n") {
		t.Errorf("`just go-test-main` does not run `go %s./...`: give go-test-part.sh the same flags", testFlags)
	}
}
