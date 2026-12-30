package ci

import (
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The tests of changed-jobs.sh, which says which code jobs of light.yaml run, and whether a pull request runs the advisory
// check and the restore smokes. A job that does not run is counted as passed, so the script's rules are held to what the
// sources of each job name, to the lock files that tools/advisories scans, and to what the programs under the restore
// smokes are built of.

const root = "../.."

// jobs is the answer of the script.
type jobs struct{ Go, Tools, Rust, Deps, Restore bool }

var (
	none   = jobs{}
	all    = jobs{true, true, true, true, true}
	code   = jobs{Go: true, Tools: true, Rust: true} // every code job, and no dependency changed
	onlyGo = jobs{Go: true}
	goRust = jobs{Go: true, Rust: true}
	goTool = jobs{Go: true, Tools: true}
)

// deps is the answer with a changed dependency.
func deps(j jobs) jobs {
	j.Deps = true
	return j
}

// restored is the answer for a change that runs the restore smokes too.
func restored(j jobs) jobs {
	j.Restore = true
	return j
}

func script(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("changed-jobs.sh")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// answer reads the five lines of the script, which must be all of its standard output.
func answer(t *testing.T, out string) jobs {
	t.Helper()
	got := map[string]bool{}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		name, value, _ := strings.Cut(l, "=")
		if value != "true" && value != "false" {
			t.Fatalf("the script printed %q", out)
		}
		got[name] = value == "true"
	}
	if len(lines) != 5 || len(got) != 5 {
		t.Fatalf("the script printed %q, want go=, tools=, rust=, deps= and restore=", out)
	}
	return jobs{got["go"], got["tools"], got["rust"], got["deps"], got["restore"]}
}

func judge(t *testing.T, files ...string) jobs {
	t.Helper()
	c := exec.Command("bash", script(t), "--files") //nolint:gosec // the script of this directory
	c.Stdin = strings.NewReader(strings.Join(files, "\n") + "\n")
	out, err := c.Output()
	if err != nil {
		t.Fatalf("changed-jobs.sh --files %v: %v", files, err)
	}
	return answer(t, string(out))
}

func TestTheJobsOfTypicalChanges(t *testing.T) {
	for name, c := range map[string]struct {
		files []string
		want  jobs
	}{
		"a page of the documentation":         {[]string{"docs/concepts/storage.md"}, none},
		"a page of the architecture":          {[]string{"docs/architecture/index.md"}, none},
		"the site, and the prose at the top":  {[]string{"site/src/x.astro", "README.md", "CHANGELOG.md", ".claude/skills/x/SKILL.md"}, none},
		"a requirement":                       {[]string{"docs/requirements/supply.yaml"}, onlyGo},
		"one Go actor":                        {[]string{"actors/session/internal/sessiond/authorize.go"}, onlyGo},
		"the key actor, which Rust builds":    {[]string{"actors/key/internal/keyd/server.go"}, goRust},
		"a Go file that a Rust test reads":    {[]string{"actors/session/internal/sessiond/passkey.go"}, goRust},
		"one Rust actor":                      {[]string{"actors/policy/src/schema.rs"}, goRust},
		"a proto file":                        {[]string{"proto/sluis/kv/v2alpha1/kv.proto"}, goRust},
		"a proto change with its Go code":     {[]string{"proto/sluis/config/v2alpha1/config.proto", "gen/go/sluis/config/v2alpha1/config.pb.go"}, code},
		"the registry of the kinds":           {[]string{"docs/architecture/kinds.yaml"}, goRust},
		"the registry of the actors":          {[]string{"docs/architecture/actors.yaml"}, goTool},
		"a page that the packages tool reads": {[]string{"docs/distribution/dependencies.md"}, goTool},
		"the Justfile":                        {[]string{"Justfile"}, all},
		"go.mod":                              {[]string{"go.mod"}, all},
		"go.sum":                              {[]string{"go.sum"}, all},
		"Cargo.lock":                          {[]string{"Cargo.lock"}, deps(goRust)},
		"a manifest of a crate":               {[]string{"actors/policy/Cargo.toml"}, deps(goRust)},
		"the go.mod of another module":        {[]string{"tools/release/packages/go.mod"}, deps(goTool)},
		"the go.sum of another module":        {[]string{"tools/auditlog/go.sum"}, deps(code)},
		"a Go workspace":                      {[]string{"go.work"}, deps(code)},
		"the lock file of the site":           {[]string{"site/yarn.lock"}, deps(none)},
		"the manifest of the site":            {[]string{"site/package.json"}, deps(none)},
		"the lock file of the console":        {[]string{"console/yarn.lock"}, deps(none)},
		"a page of the console":               {[]string{"console/src/people.tsx"}, none},
		"the devbox of the console":           {[]string{".github/devbox/console/devbox.lock"}, onlyGo},
		"a new lock file in a vendored tree":  {[]string{"third_party/x/go.mod"}, deps(goRust)},
		"devbox":                              {[]string{"devbox.json"}, all},
		"the lock of devbox":                  {[]string{"devbox.lock"}, all},
		"the licence rule":                    {[]string{"deny.toml"}, deps(code)},
		"an ignore list of osv-scanner":       {[]string{"site/osv-scanner.toml"}, deps(none)},
		"the advisory ignore list":            {[]string{"tools/advisories/ignore.yaml"}, deps(onlyGo)},
		"the advisory program":                {[]string{"tools/advisories/main.go"}, deps(onlyGo)},
		"the advisory workflow":               {[]string{".github/workflows/advisories.yaml"}, deps(onlyGo)},
		"a page and a lock file":              {[]string{"docs/a.md", "site/yarn.lock"}, deps(none)},
		"the Rust toolchain":                  {[]string{"rust-toolchain.toml"}, all},
		"the release tools":                   {[]string{"tools/release/publish.go"}, code},
		"the packages tool":                   {[]string{"tools/release/packages/build.go"}, goTool},
		"a script of the release":             {[]string{"tools/release/gate.sh"}, goTool},
		"the workflow of the jobs":            {[]string{".github/workflows/light.yaml"}, code},
		"an action":                           {[]string{".github/actions/build-cache/save/action.yaml"}, code},
		"a script of the jobs":                {[]string{"tools/ci/archive.sh"}, code},
		"another workflow":                    {[]string{".github/workflows/site.yaml"}, onlyGo},
		"the devbox of one job":               {[]string{".github/devbox/code-tools/devbox.lock"}, goTool},
		"a new folder":                        {[]string{"newthing/README.md"}, code},
		"a new folder below docs":             {[]string{"docs/newthing/a.yaml"}, code},
		"a page and a Rust file":              {[]string{"docs/a.md", "kits/rust/sluis-kit/src/cli.rs"}, goRust},
		"a page and a new folder":             {[]string{"docs/a.md", "newthing/x"}, code},
		"a policy of the local installation":  {[]string{"tests/installations/local/policy/local.cedar"}, goRust},
		"an audit document of it":             {[]string{"tests/installations/local/audit/audit-log.yaml"}, code},
		"generated Go of another service":     {[]string{"gen/go/sluis/session/v2alpha1/session.pb.go"}, onlyGo},
		"no file at all":                      {nil, all},
	} {
		t.Run(name, func(t *testing.T) {
			// The restore smokes have their own table (TestWhatRunsTheRestoreSmokes).
			got, want := judge(t, c.files...), c.want
			got.Restore, want.Restore = false, false
			if got != want {
				t.Errorf("%v: %+v, want %+v", c.files, got, want)
			}
		})
	}
}

// The backup, restore and lost-node smokes run for a change that can affect keys, storage or backup, and in doubt.
func TestWhatRunsTheRestoreSmokes(t *testing.T) {
	for name, c := range map[string]struct {
		files []string
		want  bool
	}{
		"the key actor":                          {[]string{"actors/key/internal/keyd/server.go"}, true},
		"the store actor":                        {[]string{"actors/store/src/restore/rollforward.rs"}, true},
		"the exporter":                           {[]string{"actors/exporter/src/keyset.rs"}, true},
		"a driver of keys":                       {[]string{"drivers/key/software/main.go"}, true},
		"a driver of storage":                    {[]string{"drivers/store/rqlite/src/main.rs"}, true},
		"a driver of the exporter":               {[]string{"drivers/exporter/fs/src/main.rs"}, true},
		"a Rust kit":                             {[]string{"kits/rust/sluis-backup/src/lib.rs"}, true},
		"a Go kit":                               {[]string{"kits/go/store/store.go"}, true},
		"a contract":                             {[]string{"proto/sluis/store/v2alpha1/store.proto"}, true},
		"the schema of the key plan":             {[]string{"schema/key-plan/v1/key-plan.schema.json"}, true},
		"the schema of the backup plan":          {[]string{"schema/backup-plan/v1/backup-plan.schema.json"}, true},
		"the schema of the boundary":             {[]string{"schema/boundary/v1/boundary.schema.json"}, true},
		"the local installation":                 {[]string{"deploy/local/local.sh"}, true},
		"the smokes themselves":                  {[]string{"tests/e2e/person/restore.go"}, true},
		"the seed of the configuration":          {[]string{"tools/harness/config-seed/seed.go"}, true},
		"the identity provider":                  {[]string{"tests/installations/local/idp/start.sh"}, true},
		"the recipes":                            {[]string{"Justfile"}, true},
		"the workflow":                           {[]string{".github/workflows/light.yaml"}, true},
		"the rules":                              {[]string{"tools/ci/changed-jobs.sh"}, true},
		"a dependency":                           {[]string{"Cargo.lock"}, true},
		"a page and the store":                   {[]string{"docs/a.md", "actors/store/src/lib.rs"}, true},
		"a new folder":                           {[]string{"newthing/x"}, true},
		"a new actor":                            {[]string{"actors/newthing/main.go"}, true},
		"no file at all":                         {nil, true},
		"documents only":                         {[]string{"docs/operations/restore.md", "docs/architecture/keys.yaml", "README.md"}, false},
		"the site":                               {[]string{"site/src/x.astro", "site/yarn.lock"}, false},
		"the pages of the console":               {[]string{"console/src/people.tsx", "console/yarn.lock"}, false},
		"another actor":                          {[]string{"actors/session/internal/sessiond/authorize.go"}, false},
		"the actor of the secret stores":         {[]string{"actors/kv/src/main.rs"}, true},
		"another Rust actor":                     {[]string{"actors/policy/src/schema.rs"}, false},
		"another driver":                         {[]string{"drivers/indexer/fs/src/main.rs"}, false},
		"another test":                           {[]string{"tests/e2e/cli/commands.go"}, false},
		"another workflow":                       {[]string{".github/workflows/checks.yaml"}, false},
		"the release tools":                      {[]string{"tools/release/publish.go"}, false},
		"a kit that the programs do not contain": {[]string{"kits/go/tokencert/x.go"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := judge(t, c.files...).Restore; got != c.want {
				t.Errorf("%v: restore=%v, want %v", c.files, got, c.want)
			}
		})
	}
}

// rustPathRE is a dependency of a crate on another crate of this repository.
var rustPathRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\s*=\s*\{.*\bpath\s*=\s*"([^"]+)"`)

// crates returns the folders of the crates and of every crate of this repository that they are built of. The
// dev-dependencies are not part of what the smokes run.
func crates(t *testing.T, dirs []string) []string {
	t.Helper()
	found := map[string]bool{}
	for len(dirs) > 0 {
		dir := dirs[0]
		dirs = dirs[1:]
		if found[dir] {
			continue
		}
		found[dir] = true
		b, err := os.ReadFile(filepath.Join(root, dir, "Cargo.toml")) //nolint:gosec // a manifest of this repository
		if err != nil {
			t.Fatal(err)
		}
		section := ""
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "[") {
				section = l
				continue
			}
			if !strings.HasSuffix(section, "dependencies]") || strings.HasSuffix(section, "dev-dependencies]") {
				continue
			}
			if m := rustPathRE.FindStringSubmatch(l); m != nil {
				dirs = append(dirs, path.Join(dir, m[1]))
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// Every source of the programs that the restore smokes prove must run them: the Go packages by `go list`, the crates by
// their manifests.
func TestEverySourceOfTheProgramsUnderTheRestoreSmokesRunsThem(t *testing.T) {
	files := tracked(t)
	// Without the packages of their tests, which the smokes do not run.
	pkgs := list(t, ".", "./actors/key", "./drivers/key/...", "./drivers/exporter/...", "./cli/sluis",
		"./tests/e2e/person", "./tools/harness/ca", "./tools/harness/config-seed", "./tools/harness/upstream-subjects")
	sources := goSources(files, pkgs, func(goPackage) bool { return false })

	var roots []string
	for _, f := range files {
		if path.Base(f) == "Cargo.toml" && (f == "actors/store/Cargo.toml" || f == "actors/exporter/Cargo.toml" ||
			strings.HasPrefix(f, "drivers/store/") || strings.HasPrefix(f, "drivers/exporter/")) {
			roots = append(roots, path.Dir(f))
		}
	}
	built := crates(t, roots)
	for _, k := range []string{"kits/rust/sluis-backup", "kits/rust/sluis-proto", "drivers/store/rqlite"} {
		if !slices.Contains(built, k) {
			t.Errorf("the search did not find the crate %s: the sweep is wrong", k)
		}
	}
	for _, f := range files {
		if slices.ContainsFunc(built, func(d string) bool { return strings.HasPrefix(f, d+"/") }) {
			sources = append(sources, f)
		}
	}
	for _, k := range []string{"kits/go/store", "tools/harness/kclogin", "actors/key/internal/keyd"} {
		if !slices.ContainsFunc(sources, func(f string) bool { return path.Dir(f) == k }) {
			t.Errorf("the search did not find the package %s: the sweep is wrong", k)
		}
	}
	slices.Sort(sources)
	for _, f := range slices.Compact(sources) {
		if !judge(t, f).Restore {
			t.Errorf("a program under the restore smokes is built of %s, and a change to it would not run them", f)
		}
	}
}

// The events: what the script compares with, and when it does not compare at all. A stand-in for gh answers the list of
// the runs of main that passed.
func TestTheBaseOfTheChange(t *testing.T) {
	dir := t.TempDir()
	env := append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@example.test", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	git := func(args ...string) string {
		c := exec.Command("git", args...) //nolint:gosec // git, with the arguments of the test
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		git("add", "-A")
		git("commit", "-q", "-m", name)
		return git("rev-parse", "HEAD")
	}
	git("init", "-q", "--initial-branch=main")
	first := commit("actors/x/src/a.rs", "one line that is long enough for git to see a rename of it, when it moves\n")
	git("checkout", "-q", "-b", "other")
	elsewhere := commit("docs/other.md", "x\n")
	git("checkout", "-q", "main")
	rust := commit("actors/x/src/a.rs", "another line that is long enough for git to see a rename of it, when it moves\n")
	page := commit("docs/a.md", "x\n")

	ghDir := t.TempDir()
	// gh answers with the lines of $PASSED, and fails when there is no such variable.
	stub := "#!/usr/bin/env bash\n[ -n \"${PASSED+set}\" ] || exit 1\nprintf '%s\\n' $PASSED\n"
	if err := os.WriteFile(filepath.Join(ghDir, "gh"), []byte(stub), 0o700); err != nil { //nolint:gosec // the test runs it
		t.Fatal(err)
	}
	decide := func(t *testing.T, vars ...string) jobs {
		t.Helper()
		c := exec.Command("bash", script(t)) //nolint:gosec // the script of this directory
		c.Dir = dir
		c.Env = append(append(slices.Clone(env), "PATH="+ghDir+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=o/r"), vars...)
		out, err := c.Output()
		if err != nil {
			t.Fatalf("%v: %v", vars, err)
		}
		return answer(t, string(out))
	}
	unknown := strings.Repeat("0", 40)
	for name, c := range map[string]struct {
		vars []string
		want jobs
	}{
		"a pull request with a page":            {[]string{"EVENT=pull_request", "BASE=" + rust}, none},
		"a pull request with a Rust file":       {[]string{"EVENT=pull_request", "BASE=" + first}, restored(goRust)},
		"a pull request without a base":         {[]string{"EVENT=pull_request", "BASE="}, all},
		"a pull request with an unknown base":   {[]string{"EVENT=pull_request", "BASE=" + unknown}, all},
		"a run by hand":                         {[]string{"EVENT=workflow_dispatch", "BASE=" + rust}, all},
		"the run of the night":                  {[]string{"EVENT=schedule", "BASE=" + rust}, all},
		"an event nobody thought of":            {[]string{"EVENT=merge_group", "BASE=" + rust}, all},
		"a push after a run that passed":        {[]string{"EVENT=push", "PASSED=" + rust + " " + first}, none},
		"a push after a run that did not pass":  {[]string{"EVENT=push", "PASSED=" + first}, restored(goRust)},
		"a push, a newer pass of another line":  {[]string{"EVENT=push", "PASSED=" + elsewhere + " " + first}, restored(goRust)},
		"a push, and nothing has passed":        {[]string{"EVENT=push", "PASSED="}, all},
		"a push, and only unknown commits":      {[]string{"EVENT=push", "PASSED=" + unknown}, all},
		"a push, and the runs cannot be read":   {[]string{"EVENT=push", "BASE=" + rust}, all},
		"a push, this commit itself has passed": {[]string{"EVENT=push", "PASSED=" + page}, all},
	} {
		t.Run(name, func(t *testing.T) {
			if got := decide(t, c.vars...); got != c.want {
				t.Errorf("%v: %+v, want %+v", c.vars, got, c.want)
			}
		})
	}
	// A file that moved into the documentation is named by its old path too.
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0o750); err != nil {
		t.Fatal(err)
	}
	git("mv", "actors/x/src/a.rs", "docs/moved.md")
	git("commit", "-q", "-m", "moved")
	if got := decide(t, "EVENT=pull_request", "BASE="+page); got != restored(goRust) {
		t.Errorf("a Rust file moved into the documentation: %+v", got)
	}
}

// --- The rules are held to the code.

// rustPrograms are the Go programs that the Rust tests build or run, and the release tool that `just rust-check-isolated`
// runs. `tests` says that the Rust job runs the package's Go tests too, so what they read is its input.
var rustPrograms = []struct {
	pkg   string
	tests bool
}{
	{"./actors/key", false},
	{"./actors/programs/internal/programsd", true},
	{"./actors/signer/tests/gojose", true},
	{"./cli/sluis", false},
	{"./drivers/key/software", true},
	{"./kits/conformance/kit/cmd/echo", false},
	{"./tools/release", false},
}

// The Rust job runs one command of the release tool, rust-changed. Of its sources only that command's file says what the
// job reads; the rest is compiled (the folders are inputs as a whole) and its other commands do not run.
func readBySubcommand(file string) bool {
	return !strings.HasPrefix(file, "tools/release/") || file == "tools/release/changed.go"
}

// notRead are literals that look like paths of the repository in the sources of a job and that the job does not read.
var notRead = map[string]map[string]string{
	"go": {
		"docs/":          "a prefix that tools/workflows compares paths with",
		"site/":          "a prefix that tools/workflows compares paths with",
		"site/yarn.lock": "a name that tools/advisories compares under a folder that is not there",
		".github":        "a part of filepath.Join: the joined path is read, and judged, as a whole",
		"README.md":      "tests write and name files of this name in folders of their own",
		"CHANGELOG.md":   "the release tests write a change log of their own",
	},
	"tools": {
		"drivers/key/software": "the end of a path where a package installs the driver (tools/release/packages)",
		"actors/key":           "the end of a path where a package installs the actor (tools/release/packages)",
	},
}

func tracked(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	return strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
}

type goPackage struct {
	dir    string
	target bool // named by the pattern, not only a dependency
}

// goList lists the packages of this repository that the patterns are built of, seen from the module in dir.
func goList(t *testing.T, dir string, patterns ...string) []goPackage {
	t.Helper()
	return list(t, dir, append([]string{"-test"}, patterns...)...)
}

// list is `go list -deps` of the arguments, flags and patterns; goList adds what the tests of the patterns are built of.
func list(t *testing.T, dir string, patterns ...string) []goPackage {
	t.Helper()
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"list", "-deps", "-tags", "sluis_test", "-f", "{{if not .Standard}}{{.Dir}}\t{{.DepOnly}}{{end}}"}, patterns...)
	c := exec.Command("go", args...) //nolint:gosec // go list, with the patterns of this test
	c.Dir = filepath.Join(abs, dir)
	out, err := c.Output()
	if err != nil {
		t.Fatalf("go list %v in %s: %v", patterns, dir, err)
	}
	found := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		d, depOnly, ok := strings.Cut(l, "\t")
		if !ok {
			continue
		}
		rel, err := filepath.Rel(abs, d)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		found[rel] = found[rel] || depOnly == "false"
	}
	var pkgs []goPackage
	for _, d := range slices.Sorted(maps.Keys(found)) {
		pkgs = append(pkgs, goPackage{d, found[d]})
	}
	return pkgs
}

// goSources are the tracked Go files of the packages; the test files of a package only where `tests` says so.
func goSources(files []string, pkgs []goPackage, tests func(goPackage) bool) []string {
	var out []string
	for _, p := range pkgs {
		for _, f := range files {
			if path.Dir(f) == p.dir && strings.HasSuffix(f, ".go") && (!strings.HasSuffix(f, "_test.go") || tests(p)) {
				out = append(out, f)
			}
		}
	}
	return out
}

var (
	literalRE = regexp.MustCompile(`"([^"\\\n]*)"`)
	joinRE    = regexp.MustCompile(`Join\(([^()]*)\)`)
)

// named returns the tracked files that the source names, each with a source that names it: every string literal (and
// the literals of one filepath.Join put together) is read as a path from the file's folder, from its crate's folder and
// from the root. A folder stands for every file in it. The literals of skip are not read, and each must be there.
func named(t *testing.T, files, sources []string, skip map[string]string) map[string]string {
	t.Helper()
	isFile := map[string]bool{}
	below := map[string][]string{}
	for _, f := range files {
		isFile[f] = true
		for d := path.Dir(f); d != "."; d = path.Dir(d) {
			below[d] = append(below[d], f)
		}
	}
	found := map[string]string{}
	skipped := map[string]bool{}
	for _, src := range sources {
		b, err := os.ReadFile(filepath.Join(root, src)) //nolint:gosec // a source of this repository
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		var lits []string
		for _, m := range literalRE.FindAllStringSubmatch(text, -1) {
			lits = append(lits, m[1])
		}
		for _, m := range joinRE.FindAllStringSubmatch(text, -1) {
			var parts []string
			for _, p := range literalRE.FindAllStringSubmatch(m[1], -1) {
				parts = append(parts, p[1])
			}
			lits = append(lits, strings.Join(parts, "/"))
		}
		folders := []string{path.Dir(src)}
		if strings.HasSuffix(src, ".rs") {
			for d := path.Dir(src); d != "."; d = path.Dir(d) {
				if isFile[d+"/Cargo.toml"] {
					folders = append(folders, d)
					break
				}
			}
		}
		for _, lit := range lits {
			// A bare word ("docs", "tools") is not taken for a path, nor a way up alone ("..", "../.."): what comes after
			// it is a literal of its own, or part of the same Join.
			if !strings.Contains(lit, "/") && !strings.Contains(lit, ".") || strings.Trim(lit, "./") == "" {
				continue
			}
			// An absolute path is not of this repository; "/../.." after a folder of the crate (concat!) is.
			if strings.HasPrefix(lit, "/") && !strings.Contains(lit, "..") {
				continue
			}
			if skip[lit] != "" {
				skipped[lit] = true
				continue
			}
			candidates := []string{path.Clean(strings.TrimPrefix(lit, "/"))}
			for _, d := range folders {
				candidates = append(candidates, path.Join(d, lit))
			}
			for _, c := range candidates {
				if c == "." || strings.HasPrefix(c, "..") {
					continue
				}
				if isFile[c] {
					found[c] = src
				}
				for _, f := range below[c] {
					found[f] = src
				}
			}
		}
	}
	for lit := range skip {
		if !skipped[lit] {
			t.Errorf("notRead lists %q, which no source names any more", lit)
		}
	}
	return found
}

func TestEveryFileThatTheSourcesOfAJobNameMakesTheJobRun(t *testing.T) {
	files := tracked(t)
	ofSuffix := func(suffix string) []string {
		var out []string
		for _, f := range files {
			// This file names paths to say what the script does with them.
			if strings.HasSuffix(f, suffix) && !strings.HasPrefix(f, "tools/ci/") {
				out = append(out, f)
			}
		}
		return out
	}

	tools := goList(t, ".", "./tools/release/pkgs", "./tools/release/repo")
	tools = append(tools, goList(t, "tools/auditlog", "./...")...)
	tools = append(tools, goList(t, "tools/release/packages", "./...")...)

	var patterns []string
	withTests := map[string]bool{}
	for _, p := range rustPrograms {
		patterns = append(patterns, p.pkg)
		withTests[strings.TrimPrefix(p.pkg, "./")] = p.tests
	}
	programs := goList(t, ".", patterns...)

	judged := map[string]jobs{}
	runs := func(t *testing.T, file string) jobs {
		t.Helper()
		j, ok := judged[file]
		if !ok {
			j = judge(t, file)
			judged[file] = j
		}
		return j
	}
	for _, c := range []struct {
		job     string
		runs    func(jobs) bool
		sources []string
		built   []goPackage // the packages whose folders are inputs as a whole
		known   []string    // files the search must find, or it is wrong
	}{
		{
			"go", func(j jobs) bool { return j.Go }, ofSuffix(".go"), nil,
			[]string{"docs/requirements/attestations.yaml", "docs/runtimes/bare-metal.md", "actors/entry/src/headers.rs", ".github/workflows/checks.yaml"},
		},
		{
			"tools", func(j jobs) bool { return j.Tools },
			goSources(files, tools, func(p goPackage) bool { return p.target }), tools,
			[]string{"docs/concepts/audit.md", "docs/distribution/dependencies.md", "deploy/release/images.yaml", "tests/installations/local/config/boundary.json"},
		},
		{
			"rust", func(j jobs) bool { return j.Rust },
			append(ofSuffix(".rs"), slices.DeleteFunc(goSources(files, programs, func(p goPackage) bool { return withTests[p.dir] }),
				func(f string) bool { return !readBySubcommand(f) })...), programs,
			[]string{
				"proto/sluis/kv/v2alpha1/kv.proto", "docs/reference/bootstrap-file.md", "docs/reference/policy-schema.cedarschema",
				"docs/architecture/kinds.yaml", "actors/session/internal/sessiond/passkey.go", "actors/signer/tests/gojose/gojose_test.go",
				"tests/installations/local/bootstrap.yaml", "schema/upstream/v2/upstream.schema.json",
			},
		},
	} {
		t.Run(c.job, func(t *testing.T) {
			found := named(t, files, c.sources, notRead[c.job])
			for _, k := range c.known {
				if found[k] == "" {
					t.Errorf("the search did not find %s, which the job reads: the sweep is wrong", k)
				}
			}
			for _, p := range c.built {
				for _, f := range files {
					if path.Dir(f) == p.dir && strings.HasSuffix(f, ".go") {
						found[f] = "go list"
					}
				}
			}
			for _, f := range slices.Sorted(maps.Keys(found)) {
				if !c.runs(runs(t, f)) {
					t.Errorf("%s names %s, and a change to it would not run the job code-%s", found[f], f, c.job)
				}
			}
		})
	}
}

var (
	lockNamesRE = regexp.MustCompile(`(?s)var lockNames = map\[string\]bool\{(.*?)\}`)
	baseCaseRE  = regexp.MustCompile(`case "([^"]+\.(?:mod|sum|lock|toml|json|yaml))":`)
)

// A pull request runs the advisory check when `deps` is true, so every file that tools/advisories reads must make it true:
// the lock names of its program, wherever such a file is, and the program's own folder.
func TestEveryLockFileThatTheAdvisoryCheckScansMakesItRun(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(root, "tools/advisories/main.go"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	m := lockNamesRE.FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("tools/advisories/main.go has no lockNames: the sweep is wrong")
	}
	for _, l := range literalRE.FindAllStringSubmatch(m[1], -1) {
		names = append(names, l[1])
	}
	for _, c := range baseCaseRE.FindAllStringSubmatch(string(src), -1) {
		names = append(names, c[1])
	}
	for _, k := range []string{"go.mod", "Cargo.lock", "yarn.lock"} {
		if !slices.Contains(names, k) {
			t.Errorf("the search did not find %s, which tools/advisories scans: the sweep is wrong", k)
		}
	}
	var files []string
	for _, n := range names {
		files = append(files, n, "a/new/folder/"+n)
	}
	for _, f := range tracked(t) {
		if slices.Contains(names, path.Base(f)) || strings.HasPrefix(f, "tools/advisories/") {
			files = append(files, f)
		}
	}
	slices.Sort(files)
	for _, f := range slices.Compact(files) {
		if !judge(t, f).Deps {
			t.Errorf("tools/advisories scans %s, and a pull request that changes it would not run the advisory check", f)
		}
	}
}

// A new Go program that a Rust test runs must be in rustPrograms, whose packages the rules are held to above.
func TestEveryGoProgramThatRustRunsIsListed(t *testing.T) {
	listed := map[string]bool{}
	for _, p := range rustPrograms {
		listed[p.pkg] = true
	}
	program := regexp.MustCompile(`"(\./(?:actors|cli|drivers|kits|tests|tools)/[^"]*)"`)
	n := 0
	for _, f := range tracked(t) {
		if !strings.HasSuffix(f, ".rs") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, f)) //nolint:gosec // a source of this repository
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range program.FindAllStringSubmatch(string(b), -1) {
			n++
			if !listed[strings.TrimSuffix(m[1], "/")] {
				t.Errorf("%s runs %s, which rustPrograms does not list", f, m[1])
			}
		}
	}
	if n == 0 {
		t.Fatal("no Rust file runs a Go program: the sweep is wrong")
	}
}
