package programsd

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/kits/go/audit"

	"atoom.id/common/refusal"
)

// The actions of programs: metadata.event_code. A call that policy allowed is recorded under its own action, with the outcome.
// A caller with a good token whose call was refused before that is ActionDeny: this is the one to have an alert on.
const (
	ActionOpen = "program.open"
	ActionSeal = "program.seal"
	ActionDeny = "program.deny"
)

// OCSF's API Activity (6003). An open is a read; a seal and a denial name themselves.
const (
	classAPIActivity = 6003
	activityRead     = 2
	activityOther    = 99
)

// callerWorkload is src_endpoint.name of every record: the callers are programs outside sluis. Which one it was is in
// unmapped.sluis.workload.
const callerWorkload = "workload"

// operation is a call that uses keys.
type operation struct {
	method string // the Connect method
	action audit.Action
	asks   string // the action that policy decides on
	grants string // the operation that the grant allows at key@
	right  func(*configv2alpha1.ProgramIdentity) []string
}

var (
	opOpen = operation{
		method: "Open", asks: ActionOpen, grants: "open",
		action: audit.Action{Name: ActionOpen, ClassUID: classAPIActivity, ActivityID: activityRead},
		right:  (*configv2alpha1.ProgramIdentity).GetOpen,
	}
	opSeal = operation{
		method: "Seal", asks: ActionSeal, grants: "seal",
		action: audit.Action{Name: ActionSeal, ClassUID: classAPIActivity, ActivityID: activityOther, ActivityName: "Seal"},
		right:  (*configv2alpha1.ProgramIdentity).GetSeal,
	}
	actionDeny = audit.Action{Name: ActionDeny, ClassUID: classAPIActivity, ActivityID: activityOther, ActivityName: "Deny"}
)

// recordTime bounds one record. It does not end with the call: the caller may be gone, and the value was opened all the same.
const recordTime = 5 * time.Second

// identity is who asks, as its token said and the listener verified.
type identity struct {
	id                                 string // the SPIFFE ID
	cluster, namespace, serviceAccount string
	pod, podUID                        string
	proof                              string // the hash of the token's issuer and id
	source                             string // the address the connection came from
}

// is says whether an identity of a document is this one.
func (w identity) is(i *configv2alpha1.ProgramIdentity) bool {
	return i.GetCluster() == w.cluster && i.GetNamespace() == w.namespace && i.GetServiceAccount() == w.serviceAccount
}

// sourceOf is the address of a connection without its port, or "" when it is none.
func sourceOf(remote string) string {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().WithZone("").String()
}

// fact is one record: what happened to a call.
type fact struct {
	action audit.Action
	keys   []string // each once; none when the call named none that can be written down
	policy *audit.PolicyRef
	word   string // the word of the refusal; "" for a call that did what it was asked
	why    string // a denial: which rule
	silent uint64 // a denial over the limit: the refusals before it that were not recorded
}

// record makes a fact durable. It returns nil when the audit transport has it for good, and the refusal that the caller gets
// in place of its answer otherwise: nothing leaves this actor without its record, a denial neither.
func (s *Server) record(ctx context.Context, c *call, f fact) *connect.Error {
	workload := map[string]any{"id": c.who.id, "pod": c.who.pod, "pod_uid": c.who.podUID, "proof_sha384": c.who.proof}
	own := map[string]any{"workload": workload}
	if c.who.source != "" {
		own["source_address"] = c.who.source
	}
	if len(f.keys) > 0 {
		own["program_keys"] = f.keys
	}
	if f.why != "" {
		own["why"] = f.why
	}
	if f.silent > 0 {
		own["suppressed"] = int64(min(f.silent, 1<<53-1))
	}
	ev := audit.Event{
		Action: f.action, Status: audit.StatusSuccess, StatusCode: f.word, Policy: f.policy,
		Caller: callerWorkload, Operation: c.method, ProductObject: own,
	}
	if f.word != "" {
		ev.Status = audit.StatusFailure
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTime)
	defer cancel()
	if err := s.audit.EmitBlocking(ctx, ev); err != nil {
		s.lines.Note("record", logLine{"a call was not recorded, so it is not answered", append([]any{"action", f.action.Name}, causeOf(err)...)})
		return waits(wordRecord)
	}
	return nil
}

// deny records a refusal that is final for the call, and returns what the caller is told.
func (s *Server) deny(ctx context.Context, c *call, code connect.Code, word, path string, f fact) *connect.Error {
	f.action, f.word = actionDeny, word
	if err := s.record(ctx, c, f); err != nil {
		return err
	}
	slog.Info("refused", "workload", c.who.id, "method", c.method, "code", code.String(), "reason", word, "why", f.why)
	return refusal.New(code, word, path)
}

// decisionRef is the record's view of an answer of policy.
func decisionRef(d *policyv2alpha1.DecideResponse) *audit.PolicyRef {
	if d.GetDecisionId() == "" {
		return nil
	}
	ref := &audit.PolicyRef{DecisionID: d.GetDecisionId(), Digest: d.GetDigest(), Decision: audit.DecisionDenied}
	if d.GetDecision() == policyv2alpha1.Decision_ALLOW {
		ref.Decision = audit.DecisionAllowed
	}
	for _, r := range d.GetReasons() {
		ref.PolicyIDs = append(ref.PolicyIDs, r.GetPolicyId())
	}
	return ref
}

// once is the names in order, each one time.
func once(names []string) []string {
	out := slices.Clone(names)
	slices.Sort(out)
	return slices.Compact(out)
}
