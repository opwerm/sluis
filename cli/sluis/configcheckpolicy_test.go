package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/version"
)

// fakeStoreAndPolicy writes a store helper that passes a set and, beside it, a policy helper of the release v that
// prints out and exits with code. It checks the mapping of the CLI alone; the test below runs the real ones.
func fakeStoreAndPolicy(t *testing.T, v, out string, code int) string {
	t.Helper()
	store := fakeHelper(t, helperPass, 0)
	script := "#!/bin/sh\nif [ \"$1\" = version ]; then echo '{\"name\":\"policy\",\"version\":\"" + v + "\"}'; exit 0; fi\n" +
		"cat >/dev/null\ncat <<'EOF'\n" + out + "\nEOF\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(store), "policy"), []byte(script), 0o700); err != nil { //nolint:gosec // an executable test fixture
		t.Fatal(err)
	}
	return store
}

//nolint:gosec // G101: test fixtures, no credential
const (
	policyPass = `{"checks":[{"name":"policy","result":"ok","path":""}]}`
	policyFail = `{"checks":[{"name":"policy","result":"fail","path":"","rule":"a policy has no @id"}]}`
)

func TestConfigCheckSaysThatTheRulesWereNotChecked(t *testing.T) {
	ta := newTestApp(t)
	ta.os = "linux"
	// No policy beside the store helper.
	if got := ta.do("config", "check", t.TempDir(), "--bootstrap", "b.yaml", "--helper", fakeHelper(t, helperPass, 0)); got != cli.ExitOK {
		t.Fatalf("exit %d: %s", got, ta.err)
	}
	if want := "not-run policy: " + rulesNotCheckedNoHelp; !strings.Contains(ta.out.String(), want) {
		t.Errorf("stdout = %q, want %q", ta.out, want)
	}
	if want := rulesNotCheckedWarning + "\n"; ta.err.String() != want {
		t.Errorf("stderr = %q, want %q", ta.err, want)
	}
	// A set that store@'s rules refuse is not handed to policy.
	ta = newTestApp(t)
	ta.os = "linux"
	if got := ta.do("config", "check", t.TempDir(), "--bootstrap", "b.yaml", "--helper", fakeHelper(t, helperFail, 3)); got != cli.ExitRefused {
		t.Fatalf("exit %d: %s", got, ta.err)
	}
	if want := "not-run policy: " + rulesNotCheckedSet; !strings.Contains(ta.err.String(), want) {
		t.Errorf("stderr = %q, want %q", ta.err, want)
	}
	if strings.Contains(ta.err.String(), rulesNotCheckedWarning) {
		t.Errorf("stderr asks for an executable that was not looked for: %q", ta.err)
	}
}

func TestConfigCheckMapsThePolicyHelperToExitCodes(t *testing.T) {
	cases := []struct {
		name, release, out string
		code, want         int
		says               string
	}{
		{"policy takes the set", version.Version, policyPass, 0, cli.ExitOK, "ok policy"},
		{"policy refuses the set", version.Version, policyFail, 3, cli.ExitRefused, "fail policy: a policy has no @id"},
		{"the policy helper fails", version.Version, "", 1, cli.ExitFailed, "the policy helper failed"},
		{"a pass with a failed line is no verdict", version.Version, policyFail, 0, cli.ExitFailed, "no verdict"},
		{"a refusal with a passed line is no verdict", version.Version, policyPass, 3, cli.ExitFailed, "no verdict"},
		{"a policy of another release", "0.0.0-other", policyPass, 0, cli.ExitFailed, "the policy helper"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t)
			ta.os = "linux"
			h := fakeStoreAndPolicy(t, c.release, c.out, c.code)
			got := ta.do("config", "check", t.TempDir(), "--bootstrap", "b.yaml", "--helper", h)
			all := ta.out.String() + ta.err.String()
			if got != c.want || !strings.Contains(all, c.says) {
				t.Fatalf("exit %d, want %d and %q: %s", got, c.want, c.says, all)
			}
		})
	}
}

// TestConfigCheckRefusesWhatPolicyRefuses runs the real helpers on the local set: it passes with the rules checked, and
// a set that store@'s rules take and policy@ refuses is refused with policy@'s words.
//
// The local set declares the R2 target `example-cache`. A rule that names it passes; a `permit` that leaves the action
// open is refused only where a target exists, so its refusal also shows that the check reads the targets as policy@ does.
//
// verifies: REQ-POLICY-026
func TestConfigCheckRefusesWhatPolicyRefuses(t *testing.T) {
	if testing.Short() {
		t.Skip("SKIP: -short: the test builds the store and policy executables")
	}
	helper := storeHelper(t)

	docs, bootstrap := seedLocal(t, copyLocal(t))
	ta := newTestApp(t)
	if got := ta.do("config", "check", docs, "--bootstrap", bootstrap, "--helper", helper); got != cli.ExitOK {
		t.Fatalf("the local set: exit %d: %s %s", got, ta.out, ta.err)
	}
	if !strings.Contains(ta.out.String(), "\nok set\nok policy\n") {
		t.Errorf("stdout = %s", ta.out)
	}

	// A rule that names the action and the R2 target passes.
	good := copyLocal(t)
	appendTo(t, filepath.Join(good, "policy.cedar"), "\n@id(\"zz-mint\")\n"+
		"permit (principal is Workload, action == Action::\"credential.mint\", resource == MintTarget::\"example-cache\")\n"+
		"when { principal has cluster && principal.cluster == \"main\" };\n")
	docs, bootstrap = seedLocal(t, good)
	ta = newTestApp(t)
	if got := ta.do("config", "check", docs, "--bootstrap", bootstrap, "--helper", helper); got != cli.ExitOK {
		t.Fatalf("a rule for the R2 target: exit %d: %s %s", got, ta.out, ta.err)
	}
	if !strings.Contains(ta.out.String(), "\nok policy\n") {
		t.Errorf("a rule for the R2 target: stdout = %s", ta.out)
	}

	cases := []struct{ name, rule, says string }{
		{
			"an attribute that the schema does not have",
			"@id(\"zz-attr\")\npermit (principal is Person, action == Action::\"token.issue\", resource is Client)\nwhen { principal.shoe_size == 9 };",
			"does not fit the schema",
		},
		{
			"a type that the schema does not have",
			"@id(\"zz-type\")\npermit (principal is Robot, action == Action::\"token.issue\", resource is Client);",
			"Robot",
		},
		{"a rule with no @id", "permit (principal, action, resource);", "a policy has no @id"},
		{
			"a permit of everybody beside an R2 target",
			"@id(\"zz-open\") permit (principal, action, resource);",
			"zz-open: permits credential.mint without naming it",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := copyLocal(t)
			appendTo(t, filepath.Join(src, "policy.cedar"), "\n"+c.rule+"\n")
			docs, bootstrap := seedLocal(t, src)
			ta := newTestApp(t)
			got := ta.do("config", "check", docs, "--bootstrap", bootstrap, "--helper", helper)
			if got != cli.ExitRefused {
				t.Fatalf("exit %d, want %d: %s %s", got, cli.ExitRefused, ta.out, ta.err)
			}
			for _, want := range []string{"ok set\nfail policy: ", c.says} {
				if !strings.Contains(ta.err.String(), want) {
					t.Errorf("stderr does not say %q: %s", want, ta.err)
				}
			}
		})
	}
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, text...), 0o600); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
}
