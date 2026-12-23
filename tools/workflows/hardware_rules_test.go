package workflows

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The rules of the hardware workflow (hardware.yaml): it hands code to a runner that is not GitHub's, a board with a card in it. So a
// person starts it and nothing else does, the board gets a one-time runner that the person names, the board runs the archive that was
// built and checked before and no checkout, and no job holds a secret or a write permission.

// boardRunner is the only way a workflow may name a runner that a person registered for one job.
const boardRunner = "${{ inputs.runner }}"

func hardwareProblems(w candWF, raw string) []string {
	var out []string
	if _, ok := w.On["workflow_dispatch"]; !ok || len(w.On) != 1 {
		out = append(out, "a trigger other than workflow_dispatch: only a person starts a test on the board")
	}
	if p, ok := w.Permissions.(map[string]any); !ok || len(p) != 0 {
		out = append(out, "the workflow does not declare an empty `permissions: {}` at its top level (REQ-SUPPLY-033)")
	}
	for _, bad := range []string{"secrets.", "github.token", "GITHUB_TOKEN", "GH_TOKEN", "id-token"} {
		if strings.Contains(stripComments(raw), bad) {
			out = append(out, fmt.Sprintf("the workflow mentions %q: it holds no token", bad))
		}
	}
	if !strings.Contains(raw, `"$GITHUB_REF" != refs/heads/main`) || !strings.Contains(raw, `^sluis-hw-[0-9a-f]{8}$`) {
		out = append(out, "the workflow does not check that it runs from main with a one-time label")
	}
	boards := 0
	for id, j := range w.Jobs {
		if g, ok := j.Permissions.(map[string]any); !ok || len(g) != 1 || g["contents"] != "read" {
			out = append(out, fmt.Sprintf("job %s has permissions other than contents: read", id))
		}
		on, _ := j.RunsOn.(string)
		board := on == boardRunner
		if board {
			boards++
			if j.Needs == nil {
				out = append(out, fmt.Sprintf("job %s runs on the board and needs no job: nothing checked the inputs", id))
			}
		} else if !slices.Contains(hostedRunners, on) {
			out = append(out, fmt.Sprintf("job %s runs on %q: neither a GitHub-hosted runner nor the board that was named", id, on))
		}
		for _, s := range j.Steps {
			uses, _ := s["uses"].(string)
			if uses != "" && !pinned.MatchString(uses) {
				out = append(out, fmt.Sprintf("job %s uses %s, which is not pinned by a commit", id, uses))
			}
			if board && strings.HasPrefix(uses, "actions/checkout@") {
				out = append(out, fmt.Sprintf("job %s checks out the repository on the board", id))
			}
		}
	}
	if boards != 1 {
		out = append(out, fmt.Sprintf("%d jobs run on the board, want one: its runner takes one job", boards))
	}
	return out
}

func TestTheHardwareWorkflowFollowsItsRules(t *testing.T) {
	raw := string(workflowFiles(t)["hardware.yaml"])
	if raw == "" {
		t.Fatal("there is no hardware.yaml")
	}
	for _, p := range hardwareProblems(parseCand(t, raw), raw) {
		t.Error(p)
	}
}

func TestNoOtherWorkflowRunsOnTheTestBoard(t *testing.T) {
	for name, raw := range workflowFiles(t) {
		if name == "hardware.yaml" {
			continue
		}
		text := stripComments(string(raw))
		if strings.Contains(text, "inputs.runner") || strings.Contains(text, "sluis-hw") || strings.Contains(text, "SLUIS_YUBIKEY_HARDWARE_RUN") {
			t.Errorf("%s names the runner of the test board: only hardware.yaml may", name)
		}
	}
}

func TestTheHardwareRulesBiteOnTheirFixtures(t *testing.T) {
	good := string(workflowFiles(t)["hardware.yaml"])
	for name, c := range map[string]struct{ old, change, want string }{
		"pull_request":   {"on:\n", "on:\n  pull_request:\n", "only a person starts"},
		"write":          {"permissions: {}\n", "permissions: write-all\n", "permissions: {}"},
		"job_write":      {"      contents: read\n", "      contents: write\n", "other than contents: read"},
		"token":          {"timeout-minutes: 20\n", "timeout-minutes: 20\n    env: {X: '${{ secrets.X }}'}\n", "holds no token"},
		"another_ref":    {`"$GITHUB_REF" != refs/heads/main`, `"$GITHUB_REF" != refs/heads/dev`, "from main"},
		"fixed_runner":   {boardRunner, "self-hosted", "neither a GitHub-hosted runner"},
		"two_board_jobs": {"runs-on: ubuntu-24.04-arm", "runs-on: " + boardRunner, "want one"},
		"unpinned":       {"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7", "not pinned"},
		"checkout":       {"actions/download-artifact@", "actions/checkout@", "checks out the repository"},
		"no_needs":       {"    needs: build\n", "", "nothing checked the inputs"},
	} {
		if !strings.Contains(good, c.old) {
			t.Fatalf("%s: hardware.yaml does not contain %q", name, c.old)
		}
		bad := strings.Replace(good, c.old, c.change, 1)
		if got := strings.Join(hardwareProblems(parseCand(t, bad), bad), "\n"); !strings.Contains(got, c.want) {
			t.Errorf("%s: want a problem with %q, got:\n%s", name, c.want, got)
		}
	}
}
