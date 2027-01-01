package keyd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"atoom.id/common/refusal"

	"sluis.id/kits/go/audit"
)

// A kept fact that the transport first can take more than 13 days after it was made is refused by the emitter library
// (reason too_old), because the writer would quarantine it. key@ then makes it again as a repair (audit record 0050): a new
// message id and the time of now, the same action, outcome and members, and original_id with the id that was too old. That
// id is a UUIDv7, so it holds the time at which the fact was first made; the schema of the action has no other member for
// it. A fact whose time is more than an hour ahead of the clock is made again in the same way; an id that is not earlier than
// the new one cannot be named, so such a fact has no original_id of it. The repair is written to the file of the facts before
// it is sent, so a stop between the two leaves one fact, and a repair that is made again names the same original id.
//
// Both go by the clock of the node, so a fact is made again only while the kernel holds that clock to be synchronised: until
// then the fact stays as it is.

// reasonTooOld is the reason of the emitter library's refusal of a message that is too old to be sent.
const reasonTooOld = "too_old"

// maxAhead is how far the time of a kept fact may be ahead of the clock of the node before the fact is made again.
const maxAhead = time.Hour

// The alerts of the kept facts.
const (
	alertFactRepaired = "audit-fact-repaired" // a fact is made again as a repair
	alertFactUnsent   = "audit-fact-unsent"   // a fact cannot be sent or made again: it stays in the file
)

var (
	errClockNotSynced = errors.New("the clock of this node is not synchronised")
	errOtherFact      = errors.New("the record does not have the id and the names of its line")
	errNotAFact       = errors.New("the record is not the fact of a declaration")
)

// deliver sends a kept fact, with the lock held, as it is or, when its time does not serve, as a repair. It returns the id of the
// message that the file holds for the fact now, which is the one to drop when err is nil.
func (s *Server) deliver(ctx context.Context, f unsentFact) (string, error) {
	// Only the fact of a declaration that is the one of its line is sent: any other record stays in the file.
	ev, err := eventOf(f.Record)
	if err == nil && !ofTheLine(ev, f) {
		err = errOtherFact
	}
	if err != nil {
		s.stuck(f.ID, err)
		return f.ID, err
	}
	synced := s.clockSynced()
	if !synced || !s.ahead(f.ID) {
		err := s.cfg.Auditor.Send(ctx, f.ID, f.Record)
		if reason, _ := refusal.Reason(err); reason != reasonTooOld {
			return f.ID, err
		}
	}
	var next unsentFact
	var original string
	err = errClockNotSynced
	if synced {
		if next, original, err = s.repair(ctx, f); err == nil {
			err = s.replaceUnsent(f.ID, next)
		}
	}
	if err != nil {
		s.stuck(f.ID, err)
		return f.ID, fmt.Errorf("the fact cannot be made again: %w", err)
	}
	logRepair(next.ID, original, f.ID)
	return next.ID, s.cfg.Auditor.Send(ctx, next.ID, next.Record)
}

// stuck says once for each fact that it stays in the file.
func (s *Server) stuck(id string, err error) {
	if _, dup := s.reported.LoadOrStore("stuck:"+id, struct{}{}); !dup {
		slog.Error("an audit fact cannot be sent as it is kept: it stays in the file of the facts, and the audit log does not have it",
			"alert", alertFactUnsent, "id", id, "file", unsentFile, "err", err)
	}
}

// ahead says whether the time of the message id is further ahead of the clock than maxAhead.
func (s *Server) ahead(id string) bool {
	at, ok := audit.ParseUUIDv7(id)
	return ok && at-s.now().UnixMilli() > maxAhead.Milliseconds()
}

// earlier says whether the id is one of a message made before now, which a repair may name.
func (s *Server) earlier(id string) bool {
	at, ok := audit.ParseUUIDv7(id)
	return ok && at < s.now().UnixMilli()
}

// logRepair says that the message replaced was made again as id. A repair that cannot name an original says which it replaced.
func logRepair(id, original, replaced string) {
	attrs := []any{"alert", alertFactRepaired, "id", id, "original_id", original}
	if original == "" {
		attrs = append(attrs, "replaced_id", replaced)
	}
	slog.Warn("the time of an audit fact did not serve, and it is made again as a repair", attrs...)
}

// repair makes the repair of a kept fact from the bytes that the file holds, so that a file of an earlier release serves too.
func (s *Server) repair(ctx context.Context, f unsentFact) (next unsentFact, original string, err error) {
	ev, err := eventOf(f.Record)
	if err != nil {
		return unsentFact{}, "", err
	}
	original = ev.OriginalID
	if original == "" { // a repair that is made again keeps the id of the first message
		original = f.ID
	}
	if !s.earlier(original) {
		original = ""
	}
	ev.MessageID, ev.OriginalID = "", original
	next = f
	next.ID, next.Record, err = s.cfg.Auditor.Prepare(ctx, ev)
	return next, original, err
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

// ofTheLine says whether the fact of a record is the one of its line in the file: the id of the line, and the keys and
// recipients that it names.
func ofTheLine(ev Event, f unsentFact) bool {
	kids, _ := ev.Fields["kids"].([]string)
	recipients, _ := ev.Fields["recipients"].([]string)
	return ev.MessageID == f.ID && slices.Equal(slices.Concat(kids, prefixed(stickyRecipient, recipients)), f.Names)
}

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
	ev.MessageID, _ = md["uid"].(string)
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
