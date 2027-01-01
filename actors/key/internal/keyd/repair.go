package keyd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"atoom.id/common/refusal"

	"sluis.id/kits/go/audit"
)

// A kept fact that the transport first can take more than 13 days after it was made is refused by the emitter library
// (reason too_old), because the writer would quarantine it. key@ then makes it again as a repair (audit record 0050): a new
// message id and the time of now, the same action, outcome and members, and original_id with the id that was too old. That
// id is a UUIDv7, so it holds the time at which the fact was first made; the schema of the action has no other member for
// it. The repair is written to the file of the facts before it is sent, so a stop between the two leaves one fact, and a
// repair that is made again names the same original id.

// reasonTooOld is the reason of the emitter library's refusal of a message that is too old to be sent.
const reasonTooOld = "too_old"

// The alerts of the kept facts.
const (
	alertFactRepaired = "audit-fact-repaired" // a fact was too old and is sent as a repair
	alertFactUnsent   = "audit-fact-unsent"   // a fact is too old and cannot be made again: it stays in the file
)

// deliver sends a kept fact, with the lock held, as it is or, when it is too old, as a repair. It returns the id of the message
// that the file holds for the fact now, which is the one to drop when err is nil.
func (s *Server) deliver(ctx context.Context, f unsentFact) (string, error) {
	err := s.cfg.Auditor.Send(ctx, f.ID, f.Record)
	if reason, _ := refusal.Reason(err); reason != reasonTooOld {
		return f.ID, err
	}
	next, original, err := s.repair(ctx, f)
	if err == nil {
		err = s.replaceUnsent(f.ID, next)
	}
	if err != nil {
		if _, dup := s.reported.LoadOrStore("stuck:"+f.ID, struct{}{}); !dup {
			slog.Error("an audit fact is too old to be sent and cannot be made again: it stays in the file of the facts, and the audit log does not have it",
				"alert", alertFactUnsent, "id", f.ID, "file", unsentFile, "err", err)
		}
		return f.ID, fmt.Errorf("the fact is too old and cannot be made again: %w", err)
	}
	logRepair(next.ID, original)
	return next.ID, s.cfg.Auditor.Send(ctx, next.ID, next.Record)
}

func logRepair(id, original string) {
	slog.Warn("an audit fact was too old to be sent and is made again as a repair", "alert", alertFactRepaired, "id", id, "original_id", original)
}

// repair makes the repair of a kept fact from the bytes that the file holds, so that a file of an earlier release serves too.
func (s *Server) repair(ctx context.Context, f unsentFact) (next unsentFact, original string, err error) {
	ev, err := eventOf(f.Record)
	if err != nil {
		return unsentFact{}, "", err
	}
	if ev.OriginalID == "" { // a repair that grew too old keeps the id of the first message
		ev.OriginalID = f.ID
	}
	next = f
	next.ID, next.Record, err = s.cfg.Auditor.Prepare(ctx, ev)
	return next, ev.OriginalID, err
}

// replaceUnsent writes the file with the fact of the id replaced. On a failure the fact stays as it was.
func (s *Server) replaceUnsent(id string, next unsentFact) error {
	facts := slices.Clone(s.declarations.unsent)
	i := slices.IndexFunc(facts, func(f unsentFact) bool { return f.ID == id })
	if i < 0 {
		return errors.New("the fact is not kept")
	}
	facts[i] = next
	return s.saveUnsent(facts)
}

var errNotAFact = errors.New("the record is not the fact of a declaration")

// eventOf reads the fact of a declaration back from its record. Only that fact is ever kept, so any other record is refused.
func eventOf(record []byte) (Event, error) {
	v, err := audit.ParseJSON(record)
	if err != nil {
		return Event{}, errNotAFact
	}
	root, _ := v.(map[string]any)
	md, _ := root["metadata"].(map[string]any)
	unmapped, _ := root["unmapped"].(map[string]any)
	members, _ := unmapped["sluis"].(map[string]any)
	status, ok := root["status_id"].(int64)
	if md["event_code"] != ActionRevoke || members == nil || !ok {
		return Event{}, errNotAFact
	}
	ev := Event{Action: ActionRevoke, Failure: status == int64(audit.StatusFailure), Fields: members, Blocking: true, BestEffort: true}
	ev.Reason, _ = members["reason"].(string)
	ev.OriginalID, _ = members["original_id"].(string)
	// These two are the emitter's own members: it writes original_id from the event, and no kept fact carries a count of lost facts.
	delete(members, "original_id")
	delete(members, "lost")
	// The library takes a list of names as []string, which the parser does not make.
	for k, v := range members {
		if list, ok := v.([]any); ok {
			names := make([]string, len(list))
			for i := range list {
				if names[i], ok = list[i].(string); !ok {
					return Event{}, errNotAFact
				}
			}
			members[k] = names
		}
	}
	return ev, nil
}
