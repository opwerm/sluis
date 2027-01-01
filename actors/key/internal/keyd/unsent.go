package keyd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"sluis.id/kits/go/audit"
)

// The audit fact of a declaration is not lost when key@ stops between the steps, or when the audit transport does not take it
// (REQ-KEYS-360). key@ makes the message of the fact before it takes the declaration, and keeps it in a file of its state directory until the
// transport has it. Every reload sends what is still there, unchanged and under the same message id: the writer of the audit log stores one id
// once, so a message that was sent already does no harm. One that is too old to be sent, or dated ahead of the clock, is made again as a repair, under a new id
// that names the old one (repair.go).
//
// The file is a help and never a condition. One that is missing, damaged or not key@'s own is logged and ignored, and one that cannot be
// written leaves the fact as it was before there was a file: it is sent once, and counted when it is lost. Nothing in store@ makes key@
// send a fact: only a declaration that this node took puts one here.

// unsentFile is the file of the facts in the state directory.
const unsentFile = "revocations.unsent"

// unsentHeader is the first line of the file.
const unsentHeader = "sluis key revocations unsent facts v1"

const (
	maxUnsent     = 16      // the facts that the file holds; one more is sent once, as without the file
	maxUnsentFile = 4 << 20 // far above what that many records can take
)

// unsentFact is the message of the fact of one declaration, as the emitter library made it.
type unsentFact struct {
	ID     string `json:"id"`
	Record []byte `json:"record"`
	// Names are the keys and recipients of the declaration, as in the sticky set. While one of them is not in the set, the declaration was
	// not taken.
	Names []string `json:"names"`
	// Document is the SHA-384 of the document and Source where it came from. A document of the config source that store@ stopped half way is
	// taken again at every reload: that is the same fact, and not one more.
	Document string `json:"document"`
	Source   string `json:"source"`
	// Written are the names whose items were written for this fact, and Pending those whose items are not there yet.
	Written []string `json:"written,omitempty"`
	Pending []string `json:"pending,omitempty"`
}

// keptFact is a fact that waits. One that is not fresh waited already, for an earlier delivery of the same document.
type keptFact struct {
	id    string // empty when the fact is not kept
	fresh bool
}

// keepFact makes the message of a fact and keeps it, before its declaration is taken. A fact that waits already for the same document and
// source stays as it is: the names are in the sticky set, or it is as good as a new one.
func (s *Server) keepFact(ctx context.Context, ev Event, names []string, document, source string) keptFact {
	d := &s.declarations
	if !s.saveState {
		return keptFact{}
	}
	if i := slices.IndexFunc(d.unsent, func(f unsentFact) bool {
		return f.Document == document && f.Source == source && slices.Equal(f.Names, names)
	}); i >= 0 {
		return keptFact{id: d.unsent[i].ID}
	}
	if len(d.unsent) >= maxUnsent {
		return keptFact{}
	}
	id, record, err := s.cfg.Auditor.Prepare(ctx, ev)
	if err == nil {
		err = s.saveUnsent(append(slices.Clone(d.unsent), unsentFact{ID: id, Record: record, Names: names, Document: document, Source: source}))
	}
	if err != nil {
		slog.Warn("the audit fact of a declaration cannot be kept: it is sent once, and lost if that fails", "err", err)
		return keptFact{}
	}
	return keptFact{id: id, fresh: true}
}

// dropFact forgets a kept fact.
func (s *Server) dropFact(id string) {
	d := &s.declarations
	left := slices.DeleteFunc(slices.Clone(d.unsent), func(f unsentFact) bool { return f.ID == id })
	if len(left) == len(d.unsent) {
		return
	}
	if err := s.saveUnsent(left); err != nil {
		// After a restart it may be sent again, and the writer knows it by its id.
		d.unsent = left
		slog.Warn("the file of the audit facts that wait cannot be written", "err", err)
	}
}

// sendFact sends the fact of a declaration that was taken, now that the tallies of its keys and recipients say what was written, under the id
// that was kept. One that the transport does not take stays kept. A fact that is not kept is sent once.
//
// One that waited already changes only when other items are pending than before, and then says of the whole document what was written for it.
func (s *Server) sendFact(ctx context.Context, kept keptFact, t, r tally, event func(t, r tally) Event) error {
	d := &s.declarations
	i := slices.IndexFunc(d.unsent, func(f unsentFact) bool { return kept.id != "" && f.ID == kept.id })
	if i < 0 {
		return s.auditBlocking(ctx, event(t, r))
	}
	f := d.unsent[i]
	t, r = t.claim(f.Written, ""), r.claim(f.Written, stickyRecipient)
	pending := slices.Concat(t.pending, prefixed(stickyRecipient, r.pending))
	if kept.fresh || !slices.Equal(f.Pending, pending) {
		ev := event(t, r)
		ev.MessageID, ev.Blocking = f.ID, true
		if old, err := eventOf(f.Record); err == nil && s.earlier(old.OriginalID) {
			ev.OriginalID = old.OriginalID // a fact that is a repair stays one
		}
		id, record, err := s.cfg.Auditor.Prepare(ctx, ev)
		repaired, keep := false, false
		if err != nil { // the id is too old for a record of now: the fact gets another one
			ev.MessageID = ""
			// A new id is dated by the clock, so without a synchronised one a fact that waited stays as it is, whether the clock
			// went back or ahead.
			if keep = !kept.fresh && !s.clockSynced(); keep {
				err = nil
			} else {
				id, record, err = s.cfg.Auditor.Prepare(ctx, ev)
				// A fact that waited past what the library sends is a repair of the message that it had (repair.go).
				if err == nil && ev.OriginalID == "" && tooOldFor(f.ID, id) {
					ev.OriginalID = f.ID
					id, record, err = s.cfg.Auditor.Prepare(ctx, ev)
					repaired = true
				}
			}
		}
		if err != nil {
			if kept.fresh {
				s.dropFact(f.ID)
			}
			return s.auditBlocking(ctx, ev)
		}
		if !keep {
			old := f.ID
			f.ID, f.Record, f.Written, f.Pending = id, record, slices.Concat(t.written, prefixed(stickyRecipient, r.written)), pending
			next := slices.Clone(d.unsent)
			next[i] = f
			if err := s.saveUnsent(next); err != nil {
				slog.Warn("the file of the audit facts that wait cannot be written", "err", err)
				if repaired { // a repair is not sent before the file holds it
					return err
				}
				d.unsent = next
			}
			if repaired {
				logRepair(id, ev.OriginalID, old)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	sent, err := s.deliver(ctx, f)
	if err != nil {
		slog.Error("the audit fact of a declaration was not taken by the transport: key@ keeps it and sends it again at the next reload", "err", err)
		return err
	}
	s.dropFact(sent)
	return nil
}

// tooOldFor says whether the message of the id old is too old to be sent at the time at which the id now was made.
func tooOldFor(old, now string) bool {
	was, ok1 := audit.ParseUUIDv7(old)
	is, ok2 := audit.ParseUUIDv7(now)
	return ok1 && ok2 && is-was > audit.OccurredAtMaxAge.Milliseconds()
}

// prefixed is the names as the sticky set has them.
func prefixed(prefix string, names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, prefix+n)
	}
	return out
}

// claim counts as written what an earlier delivery of the same document wrote. This one found it there, or could not ask for it.
func (t tally) claim(written []string, prefix string) tally {
	out := tally{written: slices.Clone(t.written)}
	split := func(names []string) (rest []string) {
		for _, n := range names {
			if slices.Contains(written, prefix+n) {
				out.written = append(out.written, n)
			} else {
				rest = append(rest, n)
			}
		}
		return rest
	}
	out.already, out.pending = split(t.already), split(t.pending)
	return out
}

// sendUnsent sends the facts that an earlier declaration left, with the lock held. What cannot be sent now stays for the next reload, and
// nothing here is an error for the caller.
func (s *Server) sendUnsent(ctx context.Context) {
	d := &s.declarations
	if len(d.unsent) == 0 {
		return
	}
	for _, f := range d.unsent {
		if slices.ContainsFunc(f.Names, func(n string) bool { return !d.isSticky(n) }) {
			slog.Warn("key@ stopped before it took a declaration: its audit fact is dropped, deliver the declaration again")
			s.dropFact(f.ID)
		}
	}
	if len(d.unsent) == 0 {
		return
	}
	// The fact says that the items were written. After a stop between the steps they may not be, so they are made sure of first.
	if !d.repaired {
		if err := s.repairRevocations(ctx); err != nil {
			slog.Warn("the audit fact of a declaration waits: KeyRevocation cannot be checked", "err", err)
			return
		}
		d.repaired = true
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	for _, f := range d.unsent {
		sent, err := s.deliver(ctx, f)
		if err != nil {
			if _, dup := s.reported.LoadOrStore("unsent:"+sent, struct{}{}); !dup {
				slog.Warn("the audit fact of a declaration still waits for the audit transport", "id", sent, "err", err)
			}
			continue
		}
		slog.Info("the audit fact of an earlier declaration was sent", "id", sent)
		s.dropFact(sent)
	}
}

// saveUnsent writes the file and takes the facts as those that wait. With none the file goes away.
func (s *Server) saveUnsent(facts []unsentFact) error {
	if len(facts) == 0 {
		if err := os.Remove(filepath.Join(s.cfg.StateDir, unsentFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s.declarations.unsent = nil
		return nil
	}
	var b strings.Builder
	b.WriteString(unsentHeader + "\n")
	enc := json.NewEncoder(&b)
	for _, f := range facts {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	if err := s.writeStateFile(unsentFile, b.String()); err != nil {
		return err
	}
	s.declarations.unsent = facts
	return nil
}

// restoreUnsent reads the file at the start. It never stops the start: a file that is not as key@ wrote it is ignored, and gets another name,
// so that the next fact that is kept does not write over what a person may still read in it.
func (s *Server) restoreUnsent() {
	s.declarations.mu.Lock()
	defer s.declarations.mu.Unlock()
	path := filepath.Join(s.cfg.StateDir, unsentFile)
	facts, err := readUnsent(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		aside := fmt.Sprintf("%s.damaged-%d", path, time.Now().UnixNano())
		if rerr := os.Rename(path, aside); rerr != nil {
			err = errors.Join(err, rerr)
			aside = path
		}
		slog.Error("the file of the audit facts that wait is ignored: the fact of an earlier declaration may be missing in the audit log. Look what it holds",
			"alert", alertFactUnsent,
			"file", aside, "err", err)
	default:
		s.declarations.unsent = facts
	}
}

// readUnsent reads the file: a regular file, key@'s own and 0600, or it is not taken. It is opened without following a link and without
// waiting, so that no kind of file can hold the start.
func readUnsent(path string) ([]unsentFact, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // key@'s own state directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o177 != 0 || !ownedBy(fi, os.Getuid()) {
		return nil, errors.New("not key@'s own regular file with mode 0600")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxUnsentFile+1))
	if err != nil {
		return nil, err
	}
	head, rest, ok := bytes.Cut(b, []byte("\n"))
	if !ok || string(head) != unsentHeader || len(b) > maxUnsentFile {
		return nil, errors.New("not a file of audit facts")
	}
	var facts []unsentFact
	for line := range bytes.Lines(rest) {
		var f unsentFact
		if err := json.Unmarshal(line, &f); err != nil || f.ID == "" || len(f.Record) == 0 || len(f.Names) == 0 || len(facts) == maxUnsent ||
			slices.ContainsFunc(f.Names, func(n string) bool { return !validSticky(n) }) {
			return nil, fmt.Errorf("not a file of audit facts: line %d", len(facts)+2)
		}
		facts = append(facts, f)
	}
	return facts, nil
}
