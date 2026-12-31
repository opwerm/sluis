package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"sluis.id/kits/go/cli"
)

// result is the end of a command. Its JSON form is the object of cli.md "JSON output": the members every command
// has, and the one object of the command (token, login or audit).
type result struct {
	Output   int        `json:"output"`
	Command  string     `json:"command"`
	ExitCode int        `json:"exit_code"`
	Outcome  string     `json:"outcome"`
	Reasons  []string   `json:"reasons,omitempty"`
	Error    string     `json:"error,omitempty"`
	Token    *tokenOut  `json:"token,omitempty"`
	Login    *loginOut  `json:"login,omitempty"`
	Logout   *logoutOut `json:"logout,omitempty"`
	Audit    *auditOut  `json:"audit,omitempty"`
	Node     *nodeOut   `json:"node,omitempty"`
	Revoke   *revokeOut `json:"revoke,omitempty"`
	// KV is the member of the `kv` commands.
	KV *kvOut `json:"kv,omitempty"`
	// Sessions is the member of the `sessions` commands.
	Sessions *sessionsOut `json:"sessions,omitempty"`
	// Persons is the member of the `persons` commands.
	Persons *personsOut `json:"persons,omitempty"`
	// Rotate is what `key rotate` reports.
	Rotate *rotateOut `json:"rotate,omitempty"`
	// Generations and Retire are what `key generations` and `key retire` report.
	Generations *generationsOut `json:"generations,omitempty"`
	Retire      *retireOut      `json:"retire,omitempty"`
	// ExecCredential, Kubeconfig and AWS are the documents of `kube`, `kubeconfig` and `aws`, which text output prints
	// alone.
	ExecCredential *execCredential `json:"exec_credential,omitempty"`
	Kubeconfig     string          `json:"kubeconfig,omitempty"`
	AWS            *awsCredential  `json:"aws,omitempty"`
	// Keys, Requests and Installed are the members of `key request` and `key install` (cli.md, "JSON output").
	Keys      []keyOut       `json:"keys,omitempty"`
	Requests  []requestOut   `json:"requests,omitempty"`
	Installed []installedOut `json:"installed,omitempty"`
	// Checks is the `checks` member of `config check`.
	Checks []configCheck `json:"checks,omitempty"`
	// Fields is the `fields` member of `config explain`.
	Fields []configField `json:"fields,omitempty"`

	// Text is what a person reads on standard output when the command is done.
	Text string `json:"-"`
	// TextWithError prints Text also when the command ends with an error.
	TextWithError bool `json:"-"`
}

// tokenOut is the `token` member of cli.md.
type tokenOut struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   string `json:"expires_at"`
	Audience    string `json:"audience"`
	Issuer      string `json:"issuer"`
}

// loginOut is what `sluis login` reports. It holds no token.
type loginOut struct {
	Issuer    string `json:"issuer"`
	ClientID  string `json:"client_id"`
	Subject   string `json:"subject,omitempty"`
	ExpiresAt string `json:"expires_at"`
}

// logoutOut is what `sluis logout` reports. Revoked is true when the issuer took the refresh token, and removed when the
// cache held a sign-in and no longer does. Issuer is empty when none was named and none was read.
type logoutOut struct {
	Issuer  string `json:"issuer,omitempty"`
	Revoked bool   `json:"revoked"`
	Removed bool   `json:"removed"`
}

// The exit codes of `doctor` and `key status` beyond the common ones (cli.md, "Exit codes"): a notice, an alert and a
// critical alert.
const (
	exitNotice   = 10
	exitAlert    = 11
	exitCritical = 12
)

// findingExit is the end of a command that did what it was asked and found something: the exit code is 10, 11 or 12 and
// the outcome stays `done` (cli.md, "JSON output").
type findingExit int

func (e findingExit) Error() string { return "finding with exit code " + strconv.Itoa(int(e)) }

// exitNotConfirmed is exit code 5 of cli.md: `sluis key revoke` delivered the declaration and could not confirm it.
const exitNotConfirmed = 5

// exitNotFinished is exit code 6 of cli.md: `sluis key rotate` made a generation, and one above it can take its place.
const exitNotFinished = 6

// finish maps the error of a command to its exit code and prints the end of it.
func (a *app) finish(res *result, err error, jsonOut bool) int {
	res.Output = 1
	// A finding is a notice, an alert or a critical alert: the command did its work, so the outcome stays done.
	var finding findingExit
	isFinding := errors.As(err, &finding)
	if isFinding {
		err = nil
	}
	switch {
	case isFinding:
		res.ExitCode, res.Outcome = int(finding), "done"
	case err == nil:
		res.ExitCode, res.Outcome = cli.ExitOK, "done"
	case errors.Is(err, cli.ErrUsage):
		res.ExitCode, res.Outcome, res.Error = cli.ExitUsage, "usage", err.Error()
	case errors.As(err, new(notConfirmedError)):
		// Exit 5 is not a refusal: the declaration was taken, and the check could not find the keys gone.
		res.ExitCode, res.Outcome, res.Error = exitNotConfirmed, "failed", err.Error()
	case errors.As(err, new(notFinishedError)):
		res.ExitCode, res.Outcome, res.Error = exitNotFinished, "failed", err.Error()
	case errors.As(err, new(*keyRefusedError)):
		// Exit 4: key@ or the card refused (cli.md).
		res.ExitCode, res.Outcome, res.Error = exitKeyRefused, "refused", err.Error()
		var re interface{ Reasons() []string }
		if errors.As(err, &re) {
			res.Reasons = re.Reasons()
		}
	case errors.Is(err, cli.ErrRefused):
		res.ExitCode, res.Outcome, res.Error = cli.ExitRefused, "refused", err.Error()
		var re interface{ Reasons() []string }
		if errors.As(err, &re) {
			res.Reasons = re.Reasons()
		}
	default:
		res.ExitCode, res.Outcome, res.Error = cli.ExitFailed, "failed", err.Error()
	}
	if jsonOut {
		b, _ := json.Marshal(res)
		_, _ = fmt.Fprintln(a.stdout, string(b))
		return res.ExitCode
	}
	if err != nil {
		if (res.ExitCode == exitNotConfirmed || res.TextWithError) && res.Text != "" {
			// The addresses and the verdict are the result; the error line below is for the person.
			_, _ = fmt.Fprintln(a.stdout, res.Text)
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis %s: %v\n", res.Command, err)
		return res.ExitCode
	}
	if res.Text != "" {
		_, _ = fmt.Fprintln(a.stdout, res.Text)
	}
	return res.ExitCode
}

// refusal is a refused result with the reasons of cli.md: the codes or paths of the checks that failed, never a value.
// It is the kit's Refused, with the reasons readable for the JSON object.
type refusal struct {
	error
	reasons []string
}

func refused(reasons ...string) error {
	return &refusal{error: cli.Refused(reasons...), reasons: reasons}
}

func (r *refusal) Unwrap() error     { return r.error }
func (r *refusal) Reasons() []string { return r.reasons }
