package workflows

import (
	"fmt"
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
	If   string         `yaml:"if"`
	With map[string]any `yaml:"with"`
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
