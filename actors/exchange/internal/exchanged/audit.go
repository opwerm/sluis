package exchanged

import (
	"errors"
	"strings"
	"time"

	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/store"
)

// OCSF class 3002 is Authentication; a token grant, refresh or exchange is activity 99, which names itself (0030
// "The class mapping"). The table is code (0030 "The action table is code").
const classAuthentication = 3002

// The actions of exchange: metadata.event_code. Every exchange is one record: ActionToken when a token was issued and
// ActionRefused, with a closed reason, when none was (REQ-EXCH-009).
const (
	ActionToken   = "exchange.token"
	ActionRefused = "exchange.refused"
	// ActionKey is a key for a target, given to a program (ADR 0107).
	ActionKey = "exchange.key"
)

var (
	actionToken   = audit.Action{Name: ActionToken, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Token Exchange"}
	actionKey     = audit.Action{Name: ActionKey, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Credential Mint"}
	actionRefused = audit.Action{Name: ActionRefused, ClassUID: classAuthentication, ActivityID: 99, ActivityName: "Token Exchange"}
)

// subjectKind is the Kind of the pseudonym of a person (0029 "Pseudonyms"): the value is the person's id.
const subjectKind = "person"

// attempt is what the audit record of one request says, filled in as the request goes.
type attempt struct {
	// client is the client that presented credentials: a value of the shape of a client id, and how it
	// authenticated. The secret is never here. authenticated is set once the secret was right.
	client        string
	method        string
	authenticated bool

	audience string // only a value that has the shape of a client id
	tenant   string
	person   *Person
	subject  *Subject
	decision *decision

	// Only on the path of a front (ADR 0097): the agent, the scopes of the new token once they are known, and the ids
	// of policy's two answers.
	agent            string
	scopes           []string
	exchangeDecision string
	agentDecision    string

	// Only for a key (ADR 0107): the target, when the request named one that can exist, and the end of the key. The key is never here.
	key        bool
	target     string
	keyExpires time.Time
}

// decisionOf is the record's view of an answer of policy.
func decisionOf(v *policyv2alpha1.DecideResponse) *decision {
	d := &decision{id: v.GetDecisionId(), digest: v.GetDigest(), allowed: v.GetDecision() == policyv2alpha1.Decision_ALLOW}
	for _, rs := range v.GetReasons() {
		d.policies = append(d.policies, rs.GetPolicyId())
	}
	return d
}

// decision is the answer of policy, for the record of the action it gated.
type decision struct {
	id, digest string
	policies   []string
	allowed    bool
}

// reasonOf is the closed reason of a failure.
func reasonOf(err error) string {
	var r *refused
	var o *outage
	switch {
	case errors.As(err, &r):
		return r.reason
	case errors.As(err, &o):
		return "unavailable_" + o.reason
	}
	return "internal"
}

// event builds the audit event of an attempt and its outcome.
func (a *attempt) event(err error) audit.Event {
	ev := audit.Event{Action: actionToken, Status: audit.StatusSuccess, Tenant: a.tenant}
	if a.key {
		ev.Action = actionKey
	}
	if err != nil {
		ev.Action, ev.Status, ev.StatusCode = actionRefused, audit.StatusFailure, reasonOf(err)
	}
	if a.person != nil && a.tenant != "" {
		ev.Subject = &audit.Subject{Tenant: a.tenant, Kind: subjectKind, Value: a.person.ID}
	}
	if d := a.decision; d != nil {
		ev.Policy = &audit.PolicyRef{DecisionID: d.id, Digest: d.digest, PolicyIDs: d.policies, Decision: audit.DecisionDenied}
		if d.allowed {
			ev.Policy.Decision = audit.DecisionAllowed
		}
	}
	sluis := map[string]any{}
	token := map[string]any{}
	if a.audience != "" {
		token["audience"] = a.audience
	}
	// The client the subject token was issued to, beside the client that asked: they differ when a confidential
	// client exchanges a public client's token (confirmation C-3).
	if a.subject != nil {
		if id := audienceForRecord(a.subject.ClientID); id != "" {
			token["subject_client"] = id
		}
	}
	if a.exchangeDecision != "" {
		token["exchange_decision_id"] = a.exchangeDecision
	}
	if a.agentDecision != "" {
		token["agent_decision_id"] = a.agentDecision
	}
	if len(token) > 0 {
		sluis["token"] = token
	}
	if a.subject != nil && a.subject.K8s != nil {
		w := a.subject.K8s
		sluis["workload"] = map[string]any{"id": w.ID, "pod": w.Pod, "pod_uid": w.PodUID, "proof_sha384": w.Proof}
	}
	if a.target != "" {
		m := map[string]any{"target": a.target}
		if !a.keyExpires.IsZero() {
			m["expires_at"] = a.keyExpires.Unix()
		}
		sluis["key"] = m
	}
	if a.agent != "" {
		sluis["agent"] = a.agent
	}
	if len(a.scopes) > 0 {
		sluis["scopes"] = append([]string{}, a.scopes...)
	}
	if s := a.subject; s != nil && (s.ACR != nil || s.AMRPresent) {
		m := map[string]any{}
		if s.ACR != nil {
			m["acr"] = *s.ACR
		}
		if s.AMRPresent {
			m["amr"] = append([]string{}, s.AMR...)
		}
		sluis["assurance"] = m
	}
	if a.client != "" {
		sluis["client"] = map[string]any{"id": a.client, "method": a.method, "authenticated": a.authenticated}
	}
	if len(sluis) > 0 {
		ev.ProductObject = sluis
	}
	return ev
}

// audienceForRecord is the audience as the record may carry it. A request names whatever it likes, and a record
// takes only a value that has the shape of a client id: it cannot hold an e-mail address, a token or a long text
// (0030: a record never carries them).
func audienceForRecord(s string) string {
	if len(s) > 128 || strings.TrimSpace(s) != s || store.ValidateID(s) != nil {
		return ""
	}
	return s
}
