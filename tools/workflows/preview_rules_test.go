package workflows

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The rules of the workflow of the preview packages (preview.yaml): only a green push to main of this repository leaves packages that
// others take, a pull request rehearses the build and never does, and no job has a secret or writes anything.

// previewKept is the start of the name of the artifact that others take the packages from.
const previewKept = "preview-packages-"

func previewProblems(w candWF, raw string) []string {
	var out []string
	run, _ := w.On["workflow_run"].(map[string]any)
	if fmt.Sprint(run["workflows"]) != "[Light]" || fmt.Sprint(run["branches"]) != "[main]" || len(w.On) != 2 || w.On["pull_request"] == nil {
		out = append(out, fmt.Sprintf("triggers %v: want the CI of main (workflow_run) and the rehearsal of a pull request", w.On))
	}
	if p, ok := w.Permissions.(map[string]any); !ok || len(p) != 0 {
		out = append(out, "the workflow does not declare an empty `permissions: {}` at its top level")
	}
	for _, bad := range []string{"secrets.", "id-token", ": write", "actions/cache"} {
		if strings.Contains(stripComments(raw), bad) {
			out = append(out, fmt.Sprintf("the workflow mentions %q", bad))
		}
	}
	// These jobs run the code of the commit, so each asks for the same.
	for _, id := range []string{"previous", "rust", "build"} {
		for _, want := range []string{"workflow_run.conclusion == 'success'", "workflow_run.event == 'push'", "workflow_run.head_repository.full_name == github.repository"} {
			if !strings.Contains(w.Jobs[id].If, want) {
				out = append(out, fmt.Sprintf("the job %s does not ask for %s", id, want))
			}
		}
	}
	for _, line := range strings.Split(stripComments(raw), "\n") {
		if strings.Contains(line, "devbox run -c ") && strings.Contains(line, "go -C ") && !strings.Contains(line, `go -C "$PWD/`) {
			out = append(out, "`devbox run -c` runs in the environment's directory, so go -C needs an absolute path: "+strings.TrimSpace(line))
		}
	}
	keepers := 0
	for id, j := range w.Jobs {
		for _, s := range j.Steps {
			uses, _ := s["uses"].(string)
			if uses != "" && !pinned.MatchString(uses) {
				out = append(out, fmt.Sprintf("job %s uses %q, which is not pinned by a commit", id, uses))
			}
			with, _ := s["with"].(map[string]any)
			if strings.HasPrefix(uses, "actions/checkout@") && with["persist-credentials"] != false {
				out = append(out, fmt.Sprintf("job %s: a checkout does not set persist-credentials: false", id))
			}
			if !strings.HasPrefix(uses, "actions/upload-artifact@") {
				continue
			}
			if with["retention-days"] == nil {
				out = append(out, fmt.Sprintf("job %s: an upload sets no retention-days", id))
			}
			if name := fmt.Sprint(with["name"]); !strings.HasPrefix(name, previewKept) {
				continue
			}
			keepers++
			needs, _ := j.Needs.([]any)
			if j.If != "${{ github.event_name == 'workflow_run' }}" || !slices.Contains(needs, any("smoke")) {
				out = append(out, fmt.Sprintf("job %s keeps packages: it must need smoke and never run for a pull request", id))
			}
		}
	}
	if keepers != 1 {
		out = append(out, fmt.Sprintf("%d jobs keep packages, want one", keepers))
	}
	return out
}

func TestOnlyAGreenPushToMainLeavesPreviewPackages(t *testing.T) {
	raw := string(workflowFiles(t)["preview.yaml"])
	if p := previewProblems(parseCand(t, raw), raw); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"another branch":            {"    branches: [main]", "    branches: [main, dev]", "triggers"},
		"a permission at the top":   {"permissions: {}\n", "permissions: {contents: read}\n", "empty `permissions: {}`"},
		"a secret":                  {"${{ github.token }}", "${{ secrets.KEY }}", "secrets."},
		"a job that writes":         {"      actions: read", "      actions: write", ": write"},
		"a red run":                 {"github.event.workflow_run.conclusion == 'success' && ", "", "job previous does not ask for workflow_run.conclusion"},
		"a run of a pull request":   {"github.event.workflow_run.event == 'push' && ", "", "event == 'push'"},
		"a fork's main":             {" && github.event.workflow_run.head_repository.full_name == github.repository", "", "head_repository"},
		"a pull request that keeps": {"    if: ${{ github.event_name == 'workflow_run' }}\n", "", "keeps packages"},
		"packages nobody installed": {"needs: [build, smoke]", "needs: [build]", "keeps packages"},
		"a build that keeps":        {"name: preview-smoke-input", "name: preview-packages-x", "2 jobs keep packages"},
		"a relative go directory":   {`go -C "$PWD/tools/release/packages"`, "go -C tools/release/packages", "absolute path"},
		"an action that moves":      {"actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", "actions/download-artifact@v8", "not pinned"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(raw, c.from, c.to, 1)
			if doc == raw {
				t.Fatal("the fixture was not changed")
			}
			if p := previewProblems(parseCand(t, doc), doc); !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
}

// SLUIS_RUST_PREBUILT makes a build take executables it did not build (tools/release/cargo-auditable.sh): a release never sets it.
func TestOnlyThePreviewTakesPrebuiltExecutables(t *testing.T) {
	for name, raw := range workflowFiles(t) {
		if name != "preview.yaml" && strings.Contains(string(raw), "SLUIS_RUST_PREBUILT") {
			t.Errorf("%s sets SLUIS_RUST_PREBUILT", name)
		}
	}
}
