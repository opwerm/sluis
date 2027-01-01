package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"sluis.id/kits/go/cli"
)

// policyCheckName is the name of the line of `config check` that says whether policy@ takes the access rules of the set.
const policyCheckName = "policy"

// What the line says when the rules were not checked. It is never left out: a pass of the other lines is no pass of the rules.
const (
	rulesNotCheckedSet    = "rules not checked: the set did not pass the checks above"
	rulesNotCheckedNoHelp = "rules not checked: there is no policy executable beside the store helper; install the policy actor " +
		"of this release, or run config check where it is installed"
	// rulesNotCheckedWarning goes to stderr when the policy executable is missing.
	rulesNotCheckedWarning = "sluis: warning: the access rules were not checked: install the policy actor of this release " +
		"beside the store executable"
)

// policyLine is the line `policy` of `config check`, with the exit code that goes with it. store@'s rules do not judge the
// Cedar rules against the schema; policy@ does, and refuses such a set at a reload (the set in force stays) and at a start
// (it does not start). So the set is judged by policy@'s own build too: store is asked for what it would serve policy@
// (`store check --validate DIR --policy-items`), and that goes to `policy check --items`. The executable is the policy
// beside the store helper in use, where the packages put it. Neither opens a socket or needs a key.
func (a *app) policyLine(ctx context.Context, dir, bootstrap, store string, checks []configCheck, code int) (configCheck, int, error) {
	line := configCheck{Name: policyCheckName, Result: "not-run", Rule: rulesNotCheckedSet}
	setPassed := slices.ContainsFunc(checks, func(c configCheck) bool { return c.Name == "set" && c.Result == "ok" })
	if code != cli.ExitOK || !setPassed {
		return line, code, nil
	}
	path := filepath.Join(filepath.Dir(store), "policy")
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		line.Rule = rulesNotCheckedNoHelp
		// Said on stderr too: in the log of a pipeline that passes, one not-run line among the checks is easy to miss.
		a.say(rulesNotCheckedWarning)
		return line, code, nil
	}
	if err := a.sameRelease(ctx, path, "policy"); err != nil {
		return line, code, err
	}
	items, itemsCode, _, err := a.runStore(ctx, "config check", dir, bootstrap, store, explainOutputMax, "", "--policy-items")
	if err != nil {
		return line, code, err
	}
	if itemsCode != cli.ExitOK {
		return line, code, errors.New("the store helper did not hand out the documents that policy reads, after it passed them")
	}
	return runPolicy(ctx, path, items)
}

// runPolicy gives the items to `policy check --items` and takes its one line. The exit code and the line must agree.
func runPolicy(ctx context.Context, path string, items []byte) (configCheck, int, error) {
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, "check", "--items", "--output", "json", "--log-level", "error")
	cmd.Stdin = bytes.NewReader(items)
	cmd.Stdout = &limited{w: &out, n: helperOutputMax}
	cmd.Stderr = &limited{w: &stderr, n: helperOutputMax}
	cmd.Env = []string{} // the helper reads nothing from the environment
	code := cli.ExitOK
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return configCheck{}, 0, fmt.Errorf("the policy helper %s did not run: %w", path, err)
		}
		code = exitErr.ExitCode()
	}
	if code != cli.ExitOK && code != cli.ExitRefused {
		return configCheck{}, 0, fmt.Errorf("the policy helper failed (exit %d): %s", code, lastLine(stderr.String()))
	}
	var answer struct {
		Checks []configCheck `json:"checks"`
	}
	want := map[int]string{cli.ExitOK: "ok", cli.ExitRefused: "fail"}[code]
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil || len(answer.Checks) != 1 ||
		answer.Checks[0].Name != policyCheckName || answer.Checks[0].Result != want {
		return configCheck{}, 0, fmt.Errorf("the policy helper %s exited %d and gave no verdict that says the same", path, code)
	}
	return answer.Checks[0], code, nil
}
