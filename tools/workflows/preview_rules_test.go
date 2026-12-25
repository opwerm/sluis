package workflows

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The rules of the workflows of the preview packages. preview.yaml: only a push to main leaves packages that others take, a pull request
// rehearses the build and never does, no job has a secret or writes anything, and nothing is stored twice. preview-publish.yaml: a build
// is signed only when the checks of its commit have passed too. The jobs that may delete artifacts (preview-tidy.yaml) run
// nothing of the repository and remove only the names written here.

// previewKept is the start of the name of the artifact that others take the packages from.
const previewKept = "preview-packages-"

const previewSmoke = "tools/release/preview-smoke.sh"

func previewProblems(w candWF, raw string) []string {
	var out []string
	push, _ := w.On["push"].(map[string]any)
	if fmt.Sprint(push["branches"]) != "[main]" || len(push) != 1 || len(w.On) != 3 || w.On["pull_request"] == nil || w.On["schedule"] == nil {
		out = append(out, fmt.Sprintf("triggers %v: want a push to main, the rehearsal of a pull request and the one of the night", w.On))
	}
	if p, ok := w.Permissions.(map[string]any); !ok || len(p) != 0 {
		out = append(out, "the workflow does not declare an empty `permissions: {}` at its top level")
	}
	for _, bad := range []string{"secrets.", "id-token", ": write", "build-cache"} {
		if strings.Contains(stripComments(raw), bad) {
			out = append(out, fmt.Sprintf("the workflow mentions %q", bad))
		}
	}
	for _, line := range strings.Split(stripComments(raw), "\n") {
		if strings.Contains(line, "devbox run -c ") && strings.Contains(line, "go -C ") && !strings.Contains(line, `go -C "$PWD/`) {
			out = append(out, "`devbox run -c` runs in the environment's directory, so go -C needs an absolute path: "+strings.TrimSpace(line))
		}
	}
	// A push is skipped only on the word of the job changes, and the long jobs, which all others need, ask it.
	asked := false
	for _, s := range w.Jobs["changes"].Steps {
		asked = asked || (s["id"] == "changed" && s["run"] == previewChanged && s["continue-on-error"] == nil)
	}
	if !asked || w.Jobs["changes"].If != "" {
		out = append(out, "the job changes does not ask preview-changed.sh")
	}
	for _, id := range []string{"previous", "rust"} {
		if j := w.Jobs[id]; j.Needs != "changes" || j.If != "${{ needs.changes.outputs.build == 'true' }}" {
			out = append(out, fmt.Sprintf("job %s does not build on the word of the job changes", id))
		}
	}
	keepers, named := 0, false
	for id, j := range w.Jobs {
		for _, s := range j.Steps {
			// The packages of the last release are stored once, in preview-previous.
			if with, _ := s["with"].(map[string]any); with["name"] == "preview-smoke-input" && strings.HasPrefix(fmt.Sprint(s["uses"]), "actions/upload-artifact@") && with["path"] != "dist/preview" {
				out = append(out, "preview-smoke-input holds more than the build of the commit")
			} else if id == "build" && with["name"] == "preview-previous" {
				out = append(out, "the job build takes preview-previous, and would store it twice")
			}
			// The smoke names the build under test: the highest version in the folder is not it (ADR 0087).
			if cmd, _ := s["run"].(string); id == "smoke" && strings.Contains(cmd, previewSmoke) {
				env, _ := s["env"].(map[string]any)
				named = strings.Contains(cmd, previewSmoke+` dist/preview "$VERSION"`) && env["VERSION"] == "${{ needs.build.outputs.version }}"
			}
			uses, _ := s["uses"].(string)
			if uses != "" && !pinned.MatchString(uses) {
				out = append(out, fmt.Sprintf("job %s uses %q, which is not pinned by a commit", id, uses))
			}
			with, _ := s["with"].(map[string]any)
			// The cache holds compiled third-party code, so main alone writes it, and the run of the night proves the build without it.
			if action, _, _ := strings.Cut(uses, "@"); strings.HasPrefix(action, "actions/cache") {
				cond := fmt.Sprint(s["if"])
				reads := action == "actions/cache/restore" && cond == "${{ github.event_name != 'schedule' }}" && with["restore-keys"] == nil
				saves := action == "actions/cache/save" && strings.HasPrefix(cond, "${{ github.event_name == 'push' && ") && !strings.Contains(cond, "||")
				if (id != "rust" && id != "build") || (!reads && !saves) {
					out = append(out, fmt.Sprintf("job %s: the cache step %s with the condition %q is not one of those allowed", id, action, cond))
				}
			}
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
			if j.If != "${{ github.event_name == 'push' }}" || !slices.Contains(needs, any("smoke")) {
				out = append(out, fmt.Sprintf("job %s keeps packages: it must need smoke and never run for a pull request", id))
			}
		}
	}
	if keepers != 1 {
		out = append(out, fmt.Sprintf("%d jobs keep packages, want one", keepers))
	}
	if !named {
		out = append(out, "the job smoke does not give preview-smoke.sh the version of the build under test")
	}
	return out
}

const previewChanged = `bash tools/release/preview-changed.sh >>"$GITHUB_OUTPUT"`

// The job that signs a preview build gets the preview key, so what else may run in it is a closed list.
const (
	previewPublish = "tools/release/preview-publish.sh repository"
	previewReady   = `tools/release/preview-ready.sh "$COMMIT" >>"$GITHUB_OUTPUT"`
)

func previewPublishProblems(w candWF, raw string) []string {
	var out []string
	run, _ := w.On["workflow_run"].(map[string]any)
	if fmt.Sprint(run["workflows"]) != "[Light Preview]" || fmt.Sprint(run["branches"]) != "[main]" || len(w.On) != 1 {
		out = append(out, fmt.Sprintf("triggers %v: want a run of Light and of Preview on main and nothing else", w.On))
	}
	if p, ok := w.Permissions.(map[string]any); !ok || len(p) != 0 {
		out = append(out, "the workflow does not declare an empty `permissions: {}` at its top level")
	}
	if strings.Contains(stripComments(raw), "secrets.") {
		out = append(out, "the workflow mentions a secret of GitHub")
	}
	ready, hasReady := w.Jobs["ready"]
	j, ok := w.Jobs["publish"]
	if !ok || !hasReady || len(w.Jobs) != 2 {
		return append(out, "want the two jobs ready and publish")
	}
	if got := fmt.Sprint(ready.Permissions); got != "map[actions:read contents:read]" {
		out = append(out, "the job ready has the permissions "+got)
	}
	for _, want := range []string{"workflow_run.conclusion == 'success'", "workflow_run.event == 'push'", "workflow_run.head_repository.full_name == github.repository"} {
		if !strings.Contains(ready.If, want) || strings.Contains(ready.If, "||") {
			out = append(out, fmt.Sprintf("the job ready does not ask for %s", want))
		}
	}
	asks := false
	for _, s := range ready.Steps {
		env, _ := s["env"].(map[string]any)
		asks = asks || (s["id"] == "ready" && s["run"] == previewReady && s["continue-on-error"] == nil && env["COMMIT"] == "${{ github.event.workflow_run.head_sha }}")
		if with, _ := s["with"].(map[string]any); with["ref"] != nil {
			out = append(out, "the job ready names a ref: its script is that of main")
		}
	}
	if !asks || !strings.Contains(stripComments(raw), "run: ${{ steps.ready.outputs.run }}") {
		out = append(out, "the job ready does not hand on the answer of preview-ready.sh for the commit")
	}
	if fmt.Sprint(j.Needs) != "ready" || j.If != "${{ needs.ready.outputs.run != '' }}" {
		out = append(out, "the job publish runs without the word of the job ready")
	}
	if got := fmt.Sprint(j.Permissions); got != "map[actions:read contents:read id-token:write]" {
		out = append(out, "the job has the permissions "+got)
	}
	for _, s := range j.Steps {
		uses, _ := s["uses"].(string)
		cmd, _ := s["run"].(string)
		action, _, _ := strings.Cut(uses, "@")
		with, _ := s["with"].(map[string]any)
		switch {
		case uses != "" && !pinned.MatchString(uses):
			out = append(out, fmt.Sprintf("the job uses %q, which is not pinned by a commit", uses))
		case action == "actions/checkout" && with["persist-credentials"] != false:
			out = append(out, "the checkout does not set persist-credentials: false")
		case action == "actions/checkout" && with["ref"] != nil:
			out = append(out, "the checkout names a ref: the scripts beside the key are those of main")
		case action == "actions/download-artifact" && with["run-id"] != "${{ needs.ready.outputs.run }}":
			out = append(out, "the artifact is not of the run that passed")
		case action != "actions/checkout" && action != "actions/download-artifact" && cmd != previewPublish:
			out = append(out, fmt.Sprintf("the job runs something else beside the key: %q%q", uses, cmd))
		}
	}
	return out
}

func TestOnlyTheTestedBuildOfMainIsSignedAsAPreview(t *testing.T) {
	raw := string(workflowFiles(t)["preview-publish.yaml"])
	if p := previewPublishProblems(parseCand(t, raw), raw); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"a pull request":                    {"on:\n", "on:\n  pull_request:\n", "triggers"},
		"another branch":                    {"    branches: [main]", "    branches: [main, dev]", "triggers"},
		"a secret":                          {"${{ github.token }}", "${{ secrets.KEY }}", "a secret"},
		"a wider permission":                {"      contents: read", "      contents: write", "permissions"},
		"a wider permission beside the key": {"      contents: read\n      # The artifact", "      contents: write\n      # The artifact", "permissions"},
		"without the checks":                {"workflows: [Light, Preview]", "workflows: [Preview]", "triggers"},
		"a build alone":                     {"    needs: ready\n    if: ${{ needs.ready.outputs.run != '' }}\n", "", "without the word"},
		"a build not asked about":           {"${{ needs.ready.outputs.run != '' }}", "${{ needs.ready.result == 'success' }}", "without the word"},
		"another question":                  {"run: tools/release/preview-ready.sh", "run: true || tools/release/preview-ready.sh", "answer of preview-ready.sh"},
		"another commit":                    {"COMMIT: ${{ github.event.workflow_run.head_sha }}", "COMMIT: ${{ github.sha }}", "answer of preview-ready.sh"},
		"a red run":                         {" && github.event.workflow_run.conclusion == 'success'", "", "conclusion"},
		"a rehearsal":                       {" && github.event.workflow_run.event == 'push'", "", "event"},
		"a fork's main":                     {" && github.event.workflow_run.head_repository.full_name == github.repository", "", "head_repository"},
		"the code of another ref":           {"          persist-credentials: false", "          persist-credentials: false\n          ref: dev", "names a ref"},
		"the artifact of any run":           {"run-id: ${{ needs.ready.outputs.run }}", "run-id: 7", "run that passed"},
		"a program beside the key":          {"run: " + previewPublish, "run: just publish", "something else beside the key"},
		"an action beside the key":          {"      - name: Sign and publish", "      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n      - name: Sign and publish", "something else beside the key"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(raw, c.from, c.to, 1)
			if doc == raw {
				t.Fatal("the fixture was not changed")
			}
			if p := previewPublishProblems(parseCand(t, doc), doc); !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("problems %v do not say %q", p, c.want)
			}
		})
	}
}

func TestOnlyAPushToMainLeavesPreviewPackages(t *testing.T) {
	raw := string(workflowFiles(t)["preview.yaml"])
	if p := previewProblems(parseCand(t, raw), raw); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"another branch":            {"    branches: [main]", "    branches: [main, dev]", "triggers"},
		"a permission at the top":   {"permissions: {}\n", "permissions: {contents: read}\n", "empty `permissions: {}`"},
		"a secret":                  {"${{ github.token }}", "${{ secrets.KEY }}", "secrets."},
		"a job that writes":         {"      actions: read", "      actions: write", ": write"},
		"a pull request that keeps": {"    if: ${{ github.event_name == 'push' }}\n", "", "keeps packages"},
		"packages nobody installed": {"needs: [build, smoke]", "needs: [build]", "keeps packages"},
		"a build that keeps":        {"name: preview-smoke-input", "name: preview-packages-x", "2 jobs keep packages"},
		"a relative go directory":   {`go -C "$PWD/tools/release/packages"`, "go -C tools/release/packages", "absolute path"},
		"a night with the cache":    {"        if: ${{ github.event_name != 'schedule' }}\n", "", "the cache step"},
		"a rehearsal that saves":    {"if: ${{ github.event_name == 'push' && steps.cache.outputs.cache-hit != 'true' }}\n        continue-on-error", "if: ${{ steps.cache.outputs.cache-hit != 'true' }}\n        continue-on-error", "the cache step"},
		"a cache of anything":       {"          key: preview-go-", "          restore-keys: preview-\n          key: preview-go-", "the cache step"},
		"an action that moves":      {"actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", "actions/download-artifact@v8", "not pinned"},
		"a smoke without a version": {`preview-smoke.sh dist/preview "$VERSION"`, "preview-smoke.sh dist/preview", "under test"},
		"a build nobody asked for":  {"    needs: changes\n    if: ${{ needs.changes.outputs.build == 'true' }}\n", "", "word of the job changes"},
		"another question":          {"run: bash tools/release/preview-changed.sh", "run: echo build=false", "does not ask"},
		"stored twice":              {"          path: dist/preview\n          compression-level: 0", "          path: dist\n          compression-level: 0", "more than the build"},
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

// A job that removes artifacts may delete any artifact of the repository, so all it runs is written here: no action, no checkout,
// and only the names and runs given. TestTheDeletingStepsRemoveOnlyTheNamedArtifacts runs the steps.
const (
	previewHandOver = `test("^preview-(previous|smoke-input|rust-[0-9]+)$")`
	previewDelete   = `gh api -X DELETE "repos/$GITHUB_REPOSITORY/actions/artifacts/$id"`
)

func previewDeleteProblems(id string, j candJob, env map[string]string, must ...string) []string {
	if got := fmt.Sprint(j.Permissions); got != "map[actions:write]" || len(j.Steps) != 1 {
		return []string{fmt.Sprintf("job %s: want one step with the permissions actions: write alone, not %s", id, got)}
	}
	var out []string
	if got, _ := j.Steps[0]["env"].(map[string]any); fmt.Sprint(got) != fmt.Sprint(env) {
		out = append(out, fmt.Sprintf("job %s: the step has the environment %v", id, got))
	}
	cmd, _ := j.Steps[0]["run"].(string)
	if j.Steps[0]["uses"] != nil || strings.Contains(cmd, "${{") || strings.Contains(cmd, "tools/") ||
		strings.Count(cmd, "DELETE") != 1 || !strings.Contains(cmd, previewDelete) {
		out = append(out, "job "+id+": the step runs something else")
	}
	for _, m := range must {
		if !strings.Contains(cmd, m) {
			out = append(out, fmt.Sprintf("job %s: the step removes more than it may: it lacks %q", id, m))
		}
	}
	return out
}

func previewTidyProblems(w candWF) []string {
	var out []string
	run, _ := w.On["workflow_run"].(map[string]any)
	if fmt.Sprint(run["workflows"]) != "[Preview]" || w.On["schedule"] == nil || len(w.On) != 2 {
		out = append(out, fmt.Sprintf("triggers %v: want a run of Preview and a schedule", w.On))
	}
	if p, ok := w.Permissions.(map[string]any); !ok || len(p) != 0 {
		out = append(out, "the workflow does not declare an empty `permissions: {}` at its top level")
	}
	if len(w.Jobs) != 3 {
		return append(out, "want the three jobs tidy, kept and leftovers")
	}
	token := map[string]string{"GH_TOKEN": "${{ github.token }}"} //nolint:gosec // an expression of the workflow, not a credential
	for id, c := range map[string]struct {
		cond, why string
		env       map[string]string
		must      []string
	}{
		"tidy": {"${{ github.event.workflow_run.conclusion == 'success' }}", "a run that failed loses the files its re-run needs",
			map[string]string{"GH_TOKEN": "${{ github.token }}", "RUN": "${{ github.event.workflow_run.id }}"}, //nolint:gosec // as above
			[]string{"/actions/runs/$RUN/artifacts", previewHandOver}},
		"kept": {"${{ github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push' && github.event.workflow_run.head_branch == 'main' }}",
			"the builds are thinned after something else than a build of main", token,
			[]string{`test("^preview-packages-[0-9]")`, `.workflow_run.head_branch == "main"`, "LC_ALL=C sort -r | tail -n +3 |"}},
		"leftovers": {"${{ github.event_name == 'schedule' }}", "the leftovers go outside the schedule", token,
			[]string{previewHandOver, "'3 hours ago'", `"$status" == completed`, `"$ended" < "$before"`, `== .github/workflows/preview.yaml ]] || continue`}},
	} {
		j, ok := w.Jobs[id]
		if !ok {
			out = append(out, "no job "+id)
			continue
		}
		if j.If != c.cond {
			out = append(out, c.why)
		}
		out = append(out, previewDeleteProblems(id, j, c.env, c.must...)...)
	}
	return out
}

func TestTheTidyJobsRemoveOnlyWhatNobodyWillRead(t *testing.T) {
	raw := string(workflowFiles(t)["preview-tidy.yaml"])
	if p := previewTidyProblems(parseCand(t, raw)); len(p) != 0 {
		t.Errorf("%v", p)
	}
	// Every name the pattern takes is one that preview.yaml uploads, and what others take is not among them.
	build := string(workflowFiles(t)["preview.yaml"])
	for _, name := range []string{"name: preview-previous\n", "name: preview-smoke-input\n", "name: preview-rust-${{ strategy.job-index }}\n"} {
		if !strings.Contains(build, name) {
			t.Errorf("preview.yaml has no artifact with the %q that the tidy job removes", strings.TrimSpace(name))
		}
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"another trigger":         {"on:\n", "on:\n  pull_request:\n", "triggers"},
		"a permission at the top": {"permissions: {}\n", "permissions: {contents: read}\n", "empty `permissions: {}`"},
		"a wider permission":      {"      actions: write", "      actions: write\n      contents: write", "permissions"},
		"a failed run":            {"    if: ${{ github.event.workflow_run.conclusion == 'success' }}\n", "", "re-run needs"},
		"a checkout":              {"    steps:\n", "    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n", "one step"},
		"text of the run":         {"          set -euo pipefail\n", "          echo '${{ github.event.workflow_run.head_branch }}'\n", "something else"},
		"every artifact":          {"actions/runs/$RUN/artifacts", "actions/artifacts", "more than it may"},
		"every name":              {`select(.name | ` + previewHandOver + `) | `, "", "more than it may"},
		"every kept build":        {"tail -n +3 |", "tail -n +1 |", "more than it may"},
		"another kind":            {`test("^preview-packages-[0-9]")`, `test("^preview-")`, "more than it may"},
		"thinned by a rehearsal":  {" && github.event.workflow_run.event == 'push' && github.event.workflow_run.head_branch == 'main'", "", "something else than a build of main"},
		"a running run":           {`"$status" == completed && `, "", "more than it may"},
		"no age":                  {`"$ended" < "$before" && `, "", "more than it may"},
		"another workflow's run":  {`== .github/workflows/preview.yaml ]] || continue`, `!= x ]] || continue`, "more than it may"},
		"a second removal":        {"          set -euo pipefail\n", "          gh api -X DELETE \"repos/$GITHUB_REPOSITORY/actions/caches\"\n", "something else"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(raw, c.from, c.to, 1)
			if doc == raw {
				t.Fatal("the fixture was not changed")
			}
			if p := previewTidyProblems(parseCand(t, doc)); !strings.Contains(strings.Join(p, "\n"), c.want) {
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
