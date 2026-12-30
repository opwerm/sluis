package workflows

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The rules of the native build (native.yaml). What it builds is packed into a release, a candidate and the preview packages, so it holds
// no token and no cache, and each of them takes the executables of its own call, at its own version, and cannot run before they are there.

const nativeWorkflow = "./.github/workflows/native.yaml"

func nativeProblems(w candWF, raw string) []string {
	var out []string
	if len(w.On) != 1 || w.On["workflow_call"] == nil {
		out = append(out, fmt.Sprintf("triggers %v: it is called, and starts by nothing else", w.On))
	}
	if p, ok := w.Permissions.(map[string]any); !ok || len(p) != 0 {
		out = append(out, "the workflow does not declare an empty `permissions: {}` at its top level")
	}
	for _, bad := range []string{"secrets", "github.token", "id-token", ": write", "self-hosted", "vars.", "actions/cache", "0.0.0-dev", "continue-on-error"} {
		if strings.Contains(stripComments(raw), bad) {
			out = append(out, fmt.Sprintf("the workflow mentions %q", bad))
		}
	}
	for _, want := range []string{
		"runs-on: ${{ matrix.arch == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-latest' }}\n",
		"container: ubuntu:22.04@sha256:",
		"      - run: deploy/boards/native-build.sh\n        env:\n          SLUIS_VERSION: ${{ inputs.version }}\n",
		"go test -count=1 -v -run '^TestNativeExecutablesStayWithinTheGlibcFloor$' ./tools/gen/units\n",
	} {
		if !strings.Contains(raw, want) {
			out = append(out, fmt.Sprintf("the workflow lacks %q", want))
		}
	}
	for id, j := range w.Jobs {
		if g, ok := j.Permissions.(map[string]any); !ok || len(g) != 1 || g["contents"] != "read" {
			out = append(out, fmt.Sprintf("job %s has the permissions %v, want contents: read alone", id, j.Permissions))
		}
		for _, s := range j.Steps {
			uses, _ := s["uses"].(string)
			with, _ := s["with"].(map[string]any)
			if uses != "" && !pinned.MatchString(uses) {
				out = append(out, fmt.Sprintf("job %s uses %q, which is not pinned by a commit", id, uses))
			}
			if strings.HasPrefix(uses, "actions/checkout@") && with["persist-credentials"] != false {
				out = append(out, fmt.Sprintf("job %s: a checkout does not set persist-credentials: false", id))
			}
			if strings.HasPrefix(uses, "actions/upload-artifact@") && (with["name"] != "${{ inputs.name }}-${{ matrix.arch }}" || with["retention-days"] == nil) {
				out = append(out, fmt.Sprintf("job %s uploads %v", id, with))
			}
		}
	}
	return out
}

func TestTheNativeWorkflowFollowsItsRules(t *testing.T) {
	raw := string(workflowFiles(t)["native.yaml"])
	if p := nativeProblems(parseCand(t, raw), raw); len(p) != 0 {
		t.Errorf("%v", p)
	}
	for name, c := range map[string]struct{ from, to, want string }{
		"a trigger of its own": {"  workflow_call:\n", "  push:\n  workflow_call:\n", "triggers"},
		"a version it chose":   {"          SLUIS_VERSION: ${{ inputs.version }}\n", "", "lacks"},
		"a cache":              {"      - run: deploy/boards/native-build.sh\n", "      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n      - run: deploy/boards/native-build.sh\n", "actions/cache"},
		"another userland":     {"ubuntu:22.04@sha256:", "ubuntu:26.04@sha256:", "lacks"},
		"a job that writes":    {"      contents: read", "      contents: write", "write"},
		"no floor":             {"^TestNativeExecutablesStayWithinTheGlibcFloor$", "^TestNothing$", "lacks"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(raw, c.from, c.to, 1)
			if doc == raw {
				t.Fatal("the fixture was not changed")
			}
			if p := strings.Join(nativeProblems(parseCand(t, doc), doc), "\n"); !strings.Contains(p, c.want) {
				t.Errorf("no problem with %q: %s", c.want, p)
			}
		})
	}
}

// Each job that runs GoReleaser needs the native build of its own workflow and unpacks what that call made where native-go.sh looks. The
// workflows run in one run (checks.yaml calls candidate.yaml), where the name of an artifact is one artifact: the names differ.
func TestEveryGoReleaserBuildTakesItsOwnNativeExecutables(t *testing.T) {
	names := map[string]string{}
	for _, c := range []struct{ file, build, native, version string }{
		{"checks.yaml", "release", "native-release", "0.1.0-alpha.0"},
		{"candidate.yaml", "build", "native", "${{ needs.scope.outputs.version }}"},
		{"preview.yaml", "build", "native", "${{ needs.changes.outputs.version }}"},
	} {
		w := parseCand(t, string(workflowFiles(t)[c.file]))
		for id, j := range w.Jobs {
			if j.Uses != nativeWorkflow {
				continue
			}
			name := fmt.Sprint(j.With["name"])
			if other, dup := names[name]; dup {
				t.Errorf("%s %s and %s both upload %s-<arch>", c.file, id, other, name)
			}
			names[name] = c.file + " " + id
		}
		n := w.Jobs[c.native]
		if n.Uses != nativeWorkflow || n.With["version"] != c.version {
			t.Errorf("%s: the job %s is %+v, want native.yaml at the version %s", c.file, c.native, n, c.version)
		}
		needs := []string{}
		switch v := w.Jobs[c.build].Needs.(type) {
		case string:
			needs = append(needs, v)
		case []any:
			for _, x := range v {
				needs = append(needs, fmt.Sprint(x))
			}
		}
		if !slices.Contains(needs, c.native) {
			t.Errorf("%s: the job %s needs %v and not %s", c.file, c.build, needs, c.native)
		}
		got := map[string]bool{}
		built := false
		for _, s := range w.Jobs[c.build].Steps {
			with, _ := s["with"].(map[string]any)
			if strings.HasPrefix(fmt.Sprint(s["uses"]), "actions/download-artifact@") && !built {
				got[fmt.Sprintf("%v %v", with["name"], with["path"])] = true
			}
			cmd := fmt.Sprint(s["run"])
			built = built || strings.Contains(cmd, "just release-") || strings.Contains(cmd, "just preview-packages")
		}
		if !built {
			t.Errorf("%s: the job %s runs no build", c.file, c.build)
		}
		for _, arch := range []string{"arm64", "amd64"} {
			if want := fmt.Sprintf("%v-%s dist/native/%s", n.With["name"], arch, arch); !got[want] {
				t.Errorf("%s: the job %s does not unpack %q before it builds: %v", c.file, c.build, want, got)
			}
		}
	}
	// The rehearsal's version is the one `just release-build` takes when no tag names one.
	just, err := readRepoFile("Justfile")
	if err != nil || !strings.Contains(just, "export GORELEASER_CURRENT_TAG=${GORELEASER_CURRENT_TAG:-v0.1.0-alpha.0}\n") {
		t.Errorf("the version of the rehearsal in the Justfile is not 0.1.0-alpha.0: %v", err)
	}
}
