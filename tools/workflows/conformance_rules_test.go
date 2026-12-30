package workflows

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The OpenID conformance suite stops a merge, on every pull request: conformance.yaml is called by light.yaml with no
// condition, and the one required check, the job light, needs it to succeed. These tests hold that wiring.

type gateWorkflow struct {
	On          map[string]any `yaml:"on"`
	Concurrency any            `yaml:"concurrency"`
	Jobs        map[string]struct {
		If          string            `yaml:"if"`
		Needs       any               `yaml:"needs"`
		Uses        string            `yaml:"uses"`
		With        any               `yaml:"with"`
		Secrets     any               `yaml:"secrets"`
		Permissions map[string]string `yaml:"permissions"`
		Strategy    any               `yaml:"strategy"`
		Concurrency any               `yaml:"concurrency"`
		Continue    any               `yaml:"continue-on-error"`
		Steps       []struct {
			Run      string            `yaml:"run"`
			If       string            `yaml:"if"`
			Continue any               `yaml:"continue-on-error"`
			Env      map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// gateResults runs the script of the job light where every needed job ended as success, but `conformance` as given. The
// results are made from the workflow's own RESULTS expression, so a job that it does not read cannot fail the check.
func gateResults(t *testing.T, env map[string]string, script, conformance string) bool {
	t.Helper()
	results := env["RESULTS"]
	for _, job := range []string{"site", "v1", "workers", "console", "workflows", "rules", "changes", "conformance"} {
		end := "success"
		if job == "conformance" {
			end = conformance
		}
		results = strings.ReplaceAll(results, "${{ needs."+job+".result }}", end)
	}
	ran := []string{"true success", "true success", "true success", "true success"}
	return gatePasses(t, script, results, "pull_request", "false skipped", "false skipped", ran...)
}

// conformanceProblems are the rules: light.yaml is `light`, conformance.yaml is `called`.
func conformanceProblems(t *testing.T, light, called string) []string {
	t.Helper()
	var l, c gateWorkflow
	if err := yaml.Unmarshal([]byte(light), &l); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(called), &c); err != nil {
		t.Fatal(err)
	}
	var out []string

	// A filter of any kind would leave a pull request without the suite, and without the required check.
	if v, ok := l.On["pull_request"]; !ok || v != nil {
		out = append(out, fmt.Sprintf("light.yaml must run on every pull request, with no filter: %v", v))
	}
	push, _ := l.On["push"].(map[string]any)
	if len(push) != 1 || !slices.Equal(anyStrings(push["branches"]), []string{"main"}) {
		out = append(out, fmt.Sprintf("light.yaml must run on every push to main, with no filter: %v", push))
	}

	triggers := slices.Sorted(maps.Keys(c.On))
	if !slices.Equal(triggers, []string{"workflow_call", "workflow_dispatch"}) {
		out = append(out, fmt.Sprintf("conformance.yaml has the triggers %v, want workflow_call and workflow_dispatch alone: a trigger of its own runs the suite twice for a commit", triggers))
	}
	if c.Concurrency != nil {
		out = append(out, "conformance.yaml has a concurrency group: it can cancel or hold up the run that calls it")
	}
	suite := c.Jobs["conformance"]
	if len(c.Jobs) != 1 || suite.If != "" || suite.Needs != nil || suite.Continue != nil || suite.Concurrency != nil {
		out = append(out, "conformance.yaml must have the one job conformance, with no if, needs, continue-on-error or concurrency")
	}
	runs := false
	for _, s := range suite.Steps {
		runs = runs || strings.HasSuffix(strings.TrimSpace(s.Run), "-- just local-conformance") && s.If == "" && s.Continue == nil
	}
	if !runs {
		out = append(out, "the job conformance does not run `just local-conformance` with no condition")
	}

	call, ok := l.Jobs["conformance"]
	if !ok || call.Uses != "./.github/workflows/conformance.yaml" {
		out = append(out, "light.yaml has no job conformance that calls conformance.yaml")
	}
	if call.If != "" || call.Needs != nil || call.Continue != nil || call.Strategy != nil || call.Concurrency != nil {
		out = append(out, "light.yaml must run conformance always: no if, needs, continue-on-error, strategy or concurrency")
	}
	if call.Secrets != nil || call.With != nil || !maps.Equal(call.Permissions, map[string]string{"contents": "read"}) {
		out = append(out, "the call of conformance.yaml takes no secret and no input, and contents: read alone")
	}

	gate := l.Jobs["light"]
	if !slices.Contains(anyStrings(gate.Needs), "conformance") {
		out = append(out, "the job light does not need conformance")
	}
	if len(gate.Steps) != 1 || gate.Steps[0].If != "" || gate.Steps[0].Continue != nil || gate.Continue != nil {
		return append(out, "the job light must be one step, with no if and no continue-on-error")
	}
	env, script := gate.Steps[0].Env, gate.Steps[0].Run
	if !gateResults(t, env, script, "success") {
		out = append(out, "the job light fails when conformance succeeded")
	}
	for _, bad := range []string{"failure", "skipped", "cancelled"} {
		if gateResults(t, env, script, bad) {
			out = append(out, "the job light passes when conformance ended as "+bad)
		}
	}
	return out
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

func TestTheConformanceSuiteIsRequiredOnEveryPullRequest(t *testing.T) {
	files := workflowFiles(t)
	light, called := string(files["light.yaml"]), string(files["conformance.yaml"])
	if p := conformanceProblems(t, light, called); len(p) != 0 {
		t.Errorf("%v", p)
	}
	const step = "      - name: The suite, the plans, the table and the gate\n"
	for name, c := range map[string]struct {
		inCalled       bool
		from, to, want string
	}{
		"a path filter":          {false, "on:\n  pull_request:\n", "on:\n  pull_request:\n    paths-ignore: ['docs/**']\n", "every pull request"},
		"a filtered push":        {false, "    branches: [main]\n", "    branches: [main]\n    paths: ['actors/**']\n", "every push to main"},
		"not called":             {false, "uses: ./.github/workflows/conformance.yaml", "uses: ./.github/workflows/other.yaml", "no job conformance"},
		"a condition":            {false, "    name: conformance\n", "    name: conformance\n    if: ${{ github.event_name != 'pull_request' }}\n", "run conformance always"},
		"after another job":      {false, "    name: conformance\n", "    name: conformance\n    needs: changes\n", "run conformance always"},
		"secrets":                {false, "    name: conformance\n", "    name: conformance\n    secrets: inherit\n", "no secret"},
		"not needed":             {false, "advisories, conformance]", "advisories]", "does not need conformance"},
		"result not read":        {false, " ${{ needs.conformance.result }}", "", "passes when conformance ended as failure"},
		"result taken as given":  {false, "${{ needs.conformance.result }}", "success", "passes when conformance ended as cancelled"},
		"a pull request trigger": {true, "  workflow_call:\n", "  workflow_call:\n  pull_request:\n", "triggers"},
		"a push trigger":         {true, "  workflow_call:\n", "  workflow_call:\n  push:\n    branches: [main]\n", "triggers"},
		"a concurrency group":    {true, "permissions:\n  contents: read\n", "permissions:\n  contents: read\nconcurrency: conformance\n", "concurrency group"},
		"the suite is skippable": {true, step, "      - if: ${{ false }}\n        name: The suite\n", "local-conformance"},
		"a failure is ignored":   {true, "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    continue-on-error: true\n", "continue-on-error"},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := light, called
			if c.inCalled {
				b = strings.Replace(b, c.from, c.to, 1)
			} else {
				a = strings.Replace(a, c.from, c.to, 1)
			}
			if a == light && b == called {
				t.Fatal("the fixture was not changed")
			}
			if p := conformanceProblems(t, a, b); !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
}
