package workflows

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// GitHub keeps a limited size of caches for a repository and removes the oldest beyond it. So in the workflows below a
// build cache is saved by a run on main alone, a cache that two jobs share is saved by one of them, and the others restore.

// smallCaches are the paths that actions/cache may still save on any ref.
var smallCaches = []string{".lycheecache", "~/.cargo/advisory-db"}

type cacheStep struct {
	Uses string         `yaml:"uses"`
	Run  string         `yaml:"run"`
	If   string         `yaml:"if"`
	With map[string]any `yaml:"with"`
}

// setup-devbox runs `go` in the repository, so the Go toolchain that go.mod names lies in the module cache, read-only,
// before any step of ours: tar cannot write over it, and actions/cache then calls the whole restore a miss. So a job that
// restores the module cache empties it first. (The composite action build-cache/restore does it itself.)
const (
	moduleCache = "~/go/pkg/mod"
	emptyModule = "tools/ci/archive.sh clear " + moduleCache
)

func toolchainProblems(ws map[string]cacheJobs) []string {
	var out []string
	for file, w := range ws {
		for id, j := range w.Jobs {
			for i, s := range j.Steps {
				if !strings.HasPrefix(s.Uses, "actions/cache") || strings.HasPrefix(s.Uses, "actions/cache/save@") ||
					!strings.Contains(fmt.Sprint(s.With["path"]), "go/pkg/mod") {
					continue
				}
				if i == 0 || strings.TrimSpace(j.Steps[i-1].Run) != emptyModule || (j.Steps[i-1].If != "" && j.Steps[i-1].If != s.If) {
					out = append(out, fmt.Sprintf("%s %s: restores the Go module cache without the step `%s` just before it", file, id, emptyModule))
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// GitHub removes the oldest caches of a repository beyond 10 GB, and caches then push each other out. So every job that
// saves one is named here, with the MiB that all the copies of one run of main take (measured on 2026-12-26, after the
// Rust toolchain was left out of the paths). The sum is at most cacheBudget, which leaves room for the next generation.
// A new cache is added here only with what it saves in time: under a minute is no reason for one.
const cacheBudget = 8100 // MiB, 8.5 GB

var cacheSizes = map[string]int{
	"light.yaml code-go-checks":  500,  // about 1.3 minutes, a pull request
	"light.yaml code-go-tests":   1310, // two parts, 1 to 1.5 minutes each, a pull request
	"light.yaml code-rust":       1550, // about 4 minutes, a pull request
	"checks.yaml smokes":         950,  // about 3 minutes in each of smokes-browser, deny, smokes-certificate and Conformance, 1 in os-containers
	"checks.yaml release":        2325, // about 25 minutes of the release rehearsal, 7 of the candidate rehearsal
	"preview.yaml rust":          1020, // two legs, about 3 minutes each
	"preview.yaml build":         120,  // about 1 minute
	"advisories.yaml advisories": 60,   // the RustSec database, a checkout that is only brought up to date
	"checks.yaml site":           1,    // the answers of the link check
	"light.yaml site":            1,
}

// otherCaches is what the actions that the workflows use keep on their own: the Nix installer of setup-devbox, one copy for
// each processor.
const otherCaches = 100

func budgetProblems(ws map[string]cacheJobs, sizes map[string]int) []string {
	var out []string
	saving := map[string]bool{}
	for file, w := range ws {
		for id, j := range w.Jobs {
			for _, s := range j.Steps {
				if strings.HasPrefix(s.Uses, "actions/cache@") || strings.HasPrefix(s.Uses, "actions/cache/save@") ||
					s.Uses == "./.github/actions/build-cache/save" {
					saving[file+" "+id] = true
				}
			}
		}
	}
	total := otherCaches
	for job := range saving {
		if _, ok := sizes[job]; !ok {
			out = append(out, job+": saves a cache that has no size in cacheSizes")
		}
	}
	for job, size := range sizes {
		total += size
		if !saving[job] {
			out = append(out, job+": is in cacheSizes and saves no cache")
		}
	}
	if total > cacheBudget {
		out = append(out, fmt.Sprintf("the caches of main take %d MiB, more than %d", total, cacheBudget))
	}
	slices.Sort(out)
	return out
}

func allCaches(t *testing.T) (map[string]string, map[string]cacheJobs) {
	t.Helper()
	raws, ws := map[string]string{}, map[string]cacheJobs{}
	for f, raw := range workflowFiles(t) {
		raws[f], ws[f] = string(raw), parseCaches(t, string(raw))
	}
	return raws, ws
}

func TestTheModuleCacheIsEmptiedBeforeARestore(t *testing.T) {
	raws, ws := allCaches(t)
	if p := toolchainProblems(ws); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for _, f := range []string{"checks.yaml", "conformance.yaml", "candidate.yaml"} {
		doc := strings.Replace(raws[f], "run: "+emptyModule+"\n", "run: true\n", 1)
		if doc == raws[f] {
			t.Fatalf("%s: the fixture was not changed", f)
		}
		if p := toolchainProblems(map[string]cacheJobs{f: parseCaches(t, doc)}); len(p) != 1 {
			t.Errorf("%s without the step: problems %v, want one", f, p)
		}
	}
	action, err := os.ReadFile(filepath.Join("..", "..", ".github", "actions", "build-cache", "restore", "action.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	empties := strings.Index(string(action), `tools/ci/archive.sh clear "${paths[@]}"`)
	restores := strings.LastIndex(string(action), "uses: actions/cache/restore@")
	if empties < 0 || empties > restores {
		t.Error("the action build-cache/restore does not empty the paths before it restores GitHub's copy")
	}
}

func TestTheCachesOfMainFitTheirBudget(t *testing.T) {
	_, ws := allCaches(t)
	if p := budgetProblems(ws, cacheSizes); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct {
		job  string
		size int
		want string
	}{
		"a cache that grew":  {"checks.yaml release", 3000, "more than"},
		"a cache not listed": {"checks.yaml release", -1, "has no size"},
		"a size of nothing":  {"checks.yaml arm64", 1, "saves no cache"},
	} {
		sizes := maps.Clone(cacheSizes)
		sizes[c.job] = c.size
		if c.size < 0 {
			delete(sizes, c.job)
		}
		if p := budgetProblems(ws, sizes); !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: problems %v do not say %q", name, p, c.want)
		}
	}
}

type cacheJobs struct {
	Jobs map[string]struct {
		Steps []cacheStep `yaml:"steps"`
	} `yaml:"jobs"`
}

func parseCaches(t *testing.T, raw string) cacheJobs {
	t.Helper()
	var w cacheJobs
	if err := yaml.Unmarshal([]byte(raw), &w); err != nil {
		t.Fatal(err)
	}
	return w
}

// restored is the path and the key's name (the part before the runner's system) of the cache that a job restores, for each
// restore step of it.
func restored(w cacheJobs, job string) (out [][2]string) {
	for _, s := range w.Jobs[job].Steps {
		if strings.HasPrefix(s.Uses, "actions/cache/restore@") {
			name, _, _ := strings.Cut(fmt.Sprint(s.With["key"]), "-${{")
			out = append(out, [2]string{name, fmt.Sprint(s.With["path"])})
		}
	}
	return out
}

func cacheProblems(ws map[string]cacheJobs) []string {
	var out []string
	saved := map[string]string{} // the key's name, to the job that saves it
	paths := map[string]string{} // the key's name, to its paths
	for file, w := range ws {
		for id, j := range w.Jobs {
			job := file + " " + id
			for _, s := range j.Steps {
				switch {
				case strings.HasPrefix(s.Uses, "actions/cache@"):
					if p := strings.TrimSpace(fmt.Sprint(s.With["path"])); !slices.Contains(smallCaches, p) {
						out = append(out, fmt.Sprintf("%s: actions/cache saves %q on any ref: restore it, and save it on main", job, p))
					}
				case strings.HasPrefix(s.Uses, "actions/cache/save@"):
					if !strings.Contains(s.If, "github.ref == 'refs/heads/main' &&") || strings.Contains(s.If, "||") {
						out = append(out, fmt.Sprintf("%s: saves a cache outside main: %q", job, s.If))
					}
				}
			}
			saves := slices.ContainsFunc(j.Steps, func(s cacheStep) bool { return strings.HasPrefix(s.Uses, "actions/cache/save@") })
			for _, r := range restored(w, id) {
				if !saves {
					continue
				}
				if other, ok := saved[r[0]]; ok {
					out = append(out, fmt.Sprintf("%s and %s both save the cache %s", other, job, r[0]))
				}
				saved[r[0]], paths[r[0]] = job, r[1]
			}
		}
	}
	for file, w := range ws {
		for id := range w.Jobs {
			for _, r := range restored(w, id) {
				switch p, ok := paths[r[0]]; {
				case !ok:
					out = append(out, fmt.Sprintf("%s %s: restores the cache %s, which no job saves", file, id, r[0]))
				case p != r[1]:
					out = append(out, fmt.Sprintf("%s %s: the paths of the cache %s are not those of the job that saves it: GitHub would find nothing", file, id, r[0]))
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestOnlyMainSavesABuildCache(t *testing.T) {
	files := []string{"checks.yaml", "candidate.yaml", "conformance.yaml", "advisories.yaml"}
	raws := map[string]string{}
	ws := map[string]cacheJobs{}
	for _, f := range files {
		raws[f] = string(workflowFiles(t)[f])
		ws[f] = parseCaches(t, raws[f])
	}
	if p := cacheProblems(ws); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct{ file, from, to, want string }{
		"a save on any ref": {"checks.yaml", "if: ${{ github.ref == 'refs/heads/main' && steps.cache.outputs.cache-hit != 'true' }}", "if: ${{ steps.cache.outputs.cache-hit != 'true' }}", "outside main"},
		"actions/cache":     {"conformance.yaml", "actions/cache/restore@", "actions/cache@", "on any ref"},
		"other paths":       {"candidate.yaml", "            .cache/rqlite\n", "", "not those of the job"},
		"a cache of nobody": {"candidate.yaml", "key: release-${{", "key: install-${{", "which no job saves"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(raws[c.file], c.from, c.to, 1)
			if doc == raws[c.file] {
				t.Fatal("the fixture was not changed")
			}
			changed := map[string]cacheJobs{}
			for f, w := range ws {
				changed[f] = w
			}
			changed[c.file] = parseCaches(t, doc)
			if p := cacheProblems(changed); !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
}
