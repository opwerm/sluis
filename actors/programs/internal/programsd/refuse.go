package programsd

import (
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/kits/go/rpc"
)

// The words of a refusal: the reason of the Refusal detail of atoom.common.v1alpha1 (docs/integrations/program-keys.md). The
// list is closed. A word never names another program, and never says whether a key exists that the caller may not use. The
// listener adds two of its own before a call reaches this package: `token` (unauthenticated) and `keys` (unavailable).
const (
	// unavailable: the program waits and asks again.
	wordStarting = "starting" // the configuration was not read yet
	wordKeys     = "keys"     // the keys of the clusters are not loaded; the listener's own word too
	wordLocked   = "locked"   // the board's wrapping key does not answer: its card has no PIN yet, or is away
	wordStore    = "store"    // store@ does not answer, to this actor or to key@
	wordKey      = "key"      // key@ does not answer, or not with an answer this actor knows
	wordPolicy   = "policy"   // policy does not answer, or its rules are not loaded or older than ours
	wordWrap     = "wrap"     // the data key exists, and this board has no wrap of it yet
	wordRecord   = "record"   // the audit record could not be made durable

	// resource_exhausted: the program waits.
	wordRate = "rate"

	// permission_denied: final.
	wordRule = "rule" // this identity may not do this with every key of the call
	wordOpen = "open" // the value does not open at this address

	// invalid_argument: a mistake in the program.
	wordPurpose       = "purpose"
	wordScope         = "scope"
	wordAddress       = "address"
	wordItems         = "items"
	wordAuthorization = "authorization"
	wordMessage       = "message" // no message of the contract: it cannot be read, is too large, or came another way

	// unimplemented: a call of the contract that sluis does not serve.
	wordUnimplemented = "unimplemented"
)

// waits is the refusal of a call that a program makes again later. Whatever is not known to be a refusal is one of these, never
// permission_denied: a program stops for good when it is refused.
func waits(word string) *connect.Error { return refusal.New(connect.CodeUnavailable, word, "") }

// keyFailure is what a failure of key@ is to the program. Only one of its answers is final: the envelope does not open.
func keyFailure(err error) *connect.Error {
	reason, _ := refusal.Reason(err)
	switch connect.CodeOf(err) {
	case connect.CodePermissionDenied:
		if reason == "open" {
			return refusal.New(connect.CodePermissionDenied, wordOpen, "")
		}
	case connect.CodeUnavailable:
		switch reason {
		case "driver":
			return waits(wordLocked)
		case "store":
			return waits(wordStore)
		case "wrap":
			return waits(wordWrap)
		}
	}
	return waits(wordKey)
}

// policyFailure is what a failure of policy to decide is to the program.
func policyFailure(err error) *connect.Error {
	if reason, _ := refusal.Reason(err); connect.CodeOf(err) == connect.CodeUnavailable && reason == "keys" {
		return waits(wordKey) // it decided, and key@ did not seal the grant
	}
	return waits(wordPolicy)
}

// Limited log lines. Whoever reaches the port can make both kinds, so each is bounded.
const (
	logBurst  = 5
	logWindow = time.Minute
	logHourly = 60
	logTotal  = 600
)

// logLine is a line of the journal with a limit for each key: the text, and what it says beside it.
type logLine struct {
	text string
	args []any
}

func newLogLimiter() *rpc.Limiter {
	say := func(v any) {
		l := v.(logLine)
		slog.Warn(l.text, l.args...)
	}
	return rpc.NewLimiter(rpc.LimiterConfig{Burst: logBurst, Window: logWindow, Hourly: logHourly, Total: logTotal, Late: say}, say,
		func(v any, f rpc.Fold) {
			slog.Warn(v.(logLine).text+": not logged one by one", "count", f.Suppressed, "seconds", int(f.Window/time.Second), "mixed", f.Overflow)
		})
}

// causeOf is what the journal says of the error of a dependency: its code and its word. The text of an error may quote what the
// other side read.
func causeOf(err error) []any {
	if err == nil {
		return nil
	}
	out := []any{"code", connect.CodeOf(err).String()}
	if reason, ok := refusal.Reason(err); ok {
		return append(out, "reason", reason)
	}
	if ce, ok := errors.AsType[*connect.Error](err); ok {
		return append(out, "error", ce.Message())
	}
	return append(out, "error", err.Error())
}
