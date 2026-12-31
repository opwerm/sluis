package mintd

import (
	"context"
	"log/slog"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/kits/go/audit"
)

// ActionKey is the one action of the adapter: metadata.event_code. OCSF class 3002 is Authentication, and handing out a key is
// activity 99, which names itself.
const ActionKey = "cloudflare.key"

var actionKey = audit.Action{Name: ActionKey, ClassUID: 3002, ActivityID: 99, ActivityName: "Credential Mint"}

// audit records a key that is about to be given, or a refusal. A key is given only when its record was accepted. The record has
// the target, the account and the jurisdiction, the bucket, the prefixes, the rights, the parent key's name and the end, and
// never a part of the key, of its session token or of the parent's secret. Who asked is in the record of exchange with the
// same decision.
func (s *Service) audit(ctx context.Context, m *made, callErr error) error {
	ev := audit.Event{Action: actionKey, Status: audit.StatusSuccess}
	k := map[string]any{}
	if g := m.grant; g != nil {
		k["decision_id"], k["target"] = g.GetDecisionId(), g.GetMintTarget()
	}
	if r2 := m.target.GetR2(); r2 != nil {
		k["account"], k["jurisdiction"] = r2.GetAccount(), r2.GetJurisdiction()
		k["bucket"], k["access"], k["parent"] = r2.GetBucket(), r2.GetAccess(), r2.GetParent()
		if p := r2.GetPrefixes(); len(p) > 0 {
			k["prefixes"] = p
		}
	}
	for name, v := range k {
		if v == "" {
			delete(k, name) // an empty member is no member: the record of a refusal is not lost for one
		}
	}
	if callErr == nil {
		k["expires_at"] = m.key.expires.Unix()
	} else {
		ev.Status, ev.StatusCode = audit.StatusFailure, reasonOf(callErr)
	}
	if len(k) > 0 {
		ev.ProductObject = map[string]any{"key": k}
	}
	emit := s.opts.Audit.Emit
	if callErr == nil {
		emit = s.opts.Audit.EmitRequired
	}
	if err := emit(ctx, ev); err != nil {
		slog.Error("audit emit failed", "action", ActionKey)
		return refusal.New(connect.CodeUnavailable, reasonAudit, "")
	}
	return nil
}

// reasonOf is the reason word of a refusal.
func reasonOf(err error) string {
	if r, ok := refusal.Reason(err); ok {
		return r
	}
	return "internal"
}
