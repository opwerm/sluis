package workflows

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A job that runs a recipe which runs Yarn needs a devbox environment with Node and Yarn 4. Without them the recipe takes the
// Yarn that the runner happens to have, which refuses the project: the preview build stopped there when `release-build` began to
// build the pages of the console. The recipes are followed through their dependencies and the recipes and scripts they run.

var (
	recipeHead = regexp.MustCompile(`^@?([A-Za-z0-9_-]+)(?:\s[^:]*)?:(?:$|\s+(.*))$`)
	runsYarn   = regexp.MustCompile(`(?:^\s*@?|&&\s*|;\s*|\(\s*)(?:[A-Za-z_]+=\S*\s+)*yarn\s`)
	runsJust   = regexp.MustCompile(`(?:^|[\s;&(@])just\s+([^;|&<>)]+)`)
	devboxRun  = regexp.MustCompile(`devbox run(?:\s+-c\s+(\S+))?\s+--\s`)
	quoted     = regexp.MustCompile(`"[^"]*"|'[^']*'`)
)

// yarnScripts are the scripts that run Yarn, as a recipe or a step starts them.
var yarnScripts = []string{"deploy/local/local.sh up", "tests/deny/run.sh", "tests/e2e/console/run.sh"}

// code is a line of a shell script without its comment lines, its messages and what it quotes.
func code(line string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "echo ") {
		return ""
	}
	return quoted.ReplaceAllString(line, `""`)
}

func runsYarnScript(line string) bool {
	return slices.ContainsFunc(yarnScripts, func(s string) bool { return strings.Contains(line, s) })
}

// yarnRecipes is the set of the recipes of a Justfile that end up running Yarn.
func yarnRecipes(justfile string) map[string]bool {
	needs, calls := map[string]bool{}, map[string][]string{}
	name := ""
	for _, line := range strings.Split(justfile, "\n") {
		switch {
		case line == "" || line[0] == ' ' || line[0] == '\t':
			if name == "" {
				continue
			}
			l := code(line)
			needs[name] = needs[name] || runsYarn.MatchString(l) || runsYarnScript(l)
			for _, m := range runsJust.FindAllStringSubmatch(l, -1) {
				calls[name] = append(calls[name], strings.Fields(m[1])...)
			}
		default:
			name = ""
			if m := recipeHead.FindStringSubmatch(line); m != nil {
				name = m[1]
				calls[name] = strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(m[2]))
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for r, called := range calls {
			if !needs[r] && slices.ContainsFunc(called, func(c string) bool { return needs[c] }) {
				needs[r], changed = true, true
			}
		}
	}
	maps.DeleteFunc(needs, func(_ string, v bool) bool { return !v })
	return needs
}

// yarnProblems judges every step of every workflow. envs holds the packages of each devbox environment by its directory, "" for
// the full one. It returns the problems and the jobs that run Yarn.
func yarnProblems(files map[string][]byte, recipes map[string]bool, envs map[string]map[string]any) (problems, jobs []string) {
	for file, raw := range files {
		w, err := parse(raw)
		if err != nil {
			problems = append(problems, file+": "+err.Error())
			continue
		}
		for id, j := range w.Jobs {
			for _, s := range j.Steps {
				run, _ := s["run"].(string)
				for _, line := range strings.Split(strings.ReplaceAll(run, "\\\n", " "), "\n") {
					l := code(line)
					needs := runsYarnScript(l)
					for _, m := range runsJust.FindAllStringSubmatch(l, -1) {
						needs = needs || slices.ContainsFunc(strings.Fields(m[1]), func(r string) bool { return recipes[r] })
					}
					if !needs {
						continue
					}
					job := file + " " + id
					jobs = append(jobs, job)
					d := devboxRun.FindStringSubmatch(l)
					if d == nil {
						problems = append(problems, fmt.Sprintf("%s: %q runs Yarn outside devbox", job, strings.TrimSpace(line)))
						continue
					}
					for _, p := range []string{"nodejs", "yarn-berry"} {
						if _, ok := envs[d[1]][p]; !ok {
							problems = append(problems, fmt.Sprintf("%s: %q runs Yarn, and the environment %q has no %s", job, strings.TrimSpace(line), d[1], p))
						}
					}
				}
			}
		}
	}
	slices.Sort(problems)
	slices.Sort(jobs)
	return problems, slices.Compact(jobs)
}

func TestAJobThatRunsYarnHasIt(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(path string) []byte {
		b, err := os.ReadFile(filepath.Join(root, path)) //nolint:gosec // the repository's own files
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	dirs, err := filepath.Glob(filepath.Join(root, ".github", "devbox", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no devbox environment found: %v", err)
	}
	envs := map[string]map[string]any{}
	for _, d := range append(dirs, root) {
		rel, err := filepath.Rel(root, d)
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			Packages map[string]any `json:"packages"`
		}
		if err := json.Unmarshal(read(filepath.Join(rel, "devbox.json")), &env); err != nil {
			t.Fatal(err)
		}
		envs[filepath.ToSlash(rel)] = env.Packages
	}
	envs[""] = envs["."]

	recipes := yarnRecipes(string(read("Justfile")))
	for _, r := range []string{"console-install", "release-build", "preview-packages", "release-rehearsal", "local-deny", "local-up"} {
		if !recipes[r] {
			t.Errorf("the recipe %s is not seen to run Yarn", r)
		}
	}
	files := workflowFiles(t)
	problems, jobs := yarnProblems(files, recipes, envs)
	if len(problems) != 0 {
		t.Errorf("%s", strings.Join(problems, "\n"))
	}
	for _, j := range []string{"candidate.yaml build", "checks.yaml deny", "checks.yaml release", "checks.yaml smokes", "checks.yaml smokes-browser", "preview.yaml build"} {
		if !slices.Contains(jobs, j) {
			t.Errorf("the job %s is not seen to run Yarn: %v", j, jobs)
		}
	}

	// The rule bites: the environment of the preview build without Yarn.
	without := maps.Clone(envs)
	without[".github/devbox/packages"] = map[string]any{"nodejs": "1"}
	if p, _ := yarnProblems(files, recipes, without); len(p) != 1 || !strings.Contains(p[0], "preview.yaml build") || !strings.Contains(p[0], "no yarn-berry") {
		t.Errorf("an environment without yarn-berry: %v", p)
	}
}
