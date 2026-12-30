package sessiond

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/kits/go/store"
)

// The persons service (ADR 0099): an operator holds and releases a person, and reads who is held. The passkeys of a person are
// in persons_passkeys.go, and the list of people in persons_people.go. A call takes the steps of the sessions service (operator.go) in the same order: the token, policy about
// the account, then the person of the account. Root on the node makes the same calls on a socket of its own, without a token (root.go).
//
// A hold only tightens, so nothing about its audit record holds it back: the hold is written, and then recorded; a lost
// record is said in the answer. A release and a reading of the holds are recorded first, and fail without the record.

const (
	holdKind = "PersonHold"
	// holdSegment is the address segment of holdKind: a value is sealed for its address.
	holdSegment = "person-hold"

	// maxHoldReason bounds the reason of a hold, in bytes.
	maxHoldReason = 256
	// holdsShown bounds the holds of one answer, and holdsBytes their size: the answer must stay well under the size of a
	// message, which is 4 MiB on a socket, in its JSON form too.
	holdsShown = 1000
	holdsBytes = 3 << 19 // 1.5 MiB
	// holdTries is how often a hold is tried again when a release or another hold moves the item under it.
	holdTries = 3
	// holdRecordWait is how long the answer to a hold waits for its audit record.
	holdRecordWait = 5 * time.Second
)

// errHoldMoved says that the hold of a person was changed under this call every time it looked.
var errHoldMoved = errors.New("sessiond: the hold was changed while it was being written")

// validHoldReason says whether reason is text an operator can read back as it was typed: 1 to 256 bytes of UTF-8, not
// blank, with no control, format or invisible character.
func validHoldReason(reason string) bool {
	return len(reason) <= maxHoldReason && legible(reason)
}

// legible says whether text is UTF-8 that is not blank and has no control, format or invisible character.
func legible(text string) bool {
	if !utf8.ValidString(text) || strings.TrimSpace(text) == "" {
		return false
	}
	return strings.IndexFunc(text, func(r rune) bool {
		// U+2800 is the blank braille pattern, a symbol that shows nothing.
		return !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) || r == '⠀'
	}) < 0
}

// self refuses a call of an operator about themselves.
func (s *Service) self(ctx context.Context, c *operatorCall) error {
	return s.refused(ctx, c, connect.CodeFailedPrecondition, "self", reasonSelf)
}

// personButNotSelf is otherPerson for a call that an operator cannot make about themselves, whichever of their own accounts they
// name: first the accounts of their sign-in, then the person the account belongs to, which may be one they did not sign in
// with. Root on a node is no person: it has no account and no subject, so nobody is itself.
func (s *Service) personButNotSelf(ctx context.Context, c *operatorCall) (string, error) {
	if slices.Contains(c.ask.accounts, c.account) {
		return "", s.self(ctx, c)
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return "", err
	}
	if subject == c.operator {
		return "", s.self(ctx, c)
	}
	return subject, nil
}

// holdAsk is what the hold of a person needs from policy.
var holdAsk = operatorAsk{action: actionPersonHold, verbs: []string{"create", "update"}, ops: []string{"seal", "open"}, tighten: true}

// Hold holds another person: from the next request on they cannot sign in, refresh or exchange (held, sealed.go).
func (s *Service) Hold(ctx context.Context, req *connect.Request[personsv2alpha1.HoldRequest]) (*connect.Response[personsv2alpha1.HoldResponse], error) {
	return s.hold(ctx, req.Msg, s.asOperator(req.Header()))
}

// hold is Hold for a caller that enter lets in.
func (s *Service) hold(ctx context.Context, r *personsv2alpha1.HoldRequest, enter letIn) (*connect.Response[personsv2alpha1.HoldResponse], error) {
	c, err := enter(ctx, r.GetPerson(), holdAsk)
	if err != nil {
		return nil, err
	}
	if !validHoldReason(r.GetReason()) {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "reason", reasonRequest)
	}
	subject, err := s.personButNotSelf(ctx, c)
	if err != nil {
		return nil, err
	}
	already, missing, err := s.holdNow(ctx, c, subject, r.GetReason())
	if err != nil {
		return nil, err
	}
	out := connect.NewResponse(&personsv2alpha1.HoldResponse{AlreadyHeld: already, RecordMissing: missing})
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// holdNow places the hold of subject and records it. missing says that the record is missing or does not name everybody.
func (s *Service) holdNow(ctx context.Context, c *operatorCall, subject, reason string) (already, missing bool, err error) {
	already, err = s.placeHold(ctx, c, subject, &sessionv2alpha1.PersonHold{
		Account: c.account, Operator: c.operator, OperatorAccounts: c.ask.accounts, HeldAt: timestamppb.New(s.now()), Reason: reason,
		Node: c.node(),
	})
	if err != nil {
		_ = s.refused(ctx, c, connect.CodeUnavailable, "store", reasonIncomplete)
		return false, false, unavailable("store", err)
	}
	c.facts["already"] = already

	// The person is held now, whatever becomes of the record. It is made although the caller has gone away.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), holdRecordWait)
	defer cancel()
	missing = c.unnamed
	if err := s.opts.Audit.EmitBlockingBestEffort(rctx, s.event(audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts})); err != nil {
		slog.Error("audit emit failed", "action", c.action.Name)
		missing = true
	}
	return already, missing, nil
}

// placeHold creates the hold of subject. When there is one already it stays as it is, the first reason with it, and is
// written again: its version moves, so that a release that had read it before does not remove it.
func (s *Service) placeHold(ctx context.Context, c *operatorCall, subject string, h *sessionv2alpha1.PersonHold) (already bool, err error) {
	for range holdTries {
		err = s.sealed.createAll(ctx, c.tenant, c.v.grant, newSealed{kind: holdKind, id: subject, value: h})
		if !errors.Is(err, store.ErrExists) {
			return false, err
		}
		it, err := s.sealed.getItem(ctx, holdKind, c.tenant, subject)
		if errors.Is(err, store.ErrNotFound) {
			continue // released in between
		}
		if err != nil {
			return false, err
		}
		err = s.sealed.updateSealed(ctx, holdKind, c.tenant, subject, it.GetVersion(), it.GetValue(), c.v.grant)
		if !errors.Is(err, store.ErrVersion) {
			return err == nil, err
		}
	}
	return false, errHoldMoved
}

// Release releases a held person. The record is made before the hold is removed: without it the person stays held.
func (s *Service) Release(ctx context.Context, req *connect.Request[personsv2alpha1.ReleaseRequest]) (*connect.Response[personsv2alpha1.ReleaseResponse], error) {
	return s.release(ctx, req.Msg, s.asOperator(req.Header()))
}

// release is Release for a caller that enter lets in.
func (s *Service) release(ctx context.Context, r *personsv2alpha1.ReleaseRequest, enter letIn) (*connect.Response[personsv2alpha1.ReleaseResponse], error) {
	c, err := enter(ctx, r.GetPerson(),
		operatorAsk{action: actionPersonRelease, verbs: []string{"update", "delete"}, ops: []string{"open"}})
	if err != nil {
		return nil, err
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	// Somebody who is held must not release themselves with a token they still have.
	if subject == c.operator {
		return nil, s.self(ctx, c)
	}
	version, held, err := s.claimHold(ctx, c, subject)
	if err != nil {
		return nil, err
	}
	c.facts["not_held"] = !held
	record := audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}
	if err := s.record(ctx, record); err != nil {
		return nil, err
	}
	if held {
		if err := s.removeHold(ctx, c, subject, version); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(&personsv2alpha1.ReleaseResponse{NotHeld: !held}), nil
}

// claimHold reads the hold of subject and writes it again as it is, and returns the version of that write: the only one a
// release removes. A hold that is made, or made again, from here on moves the version, and stays.
func (s *Service) claimHold(ctx context.Context, c *operatorCall, subject string) (version uint64, held bool, err error) {
	// The listing first: a Get of an item that is not there is a refusal that store@ audits.
	if held, err = s.sealed.held(ctx, c.tenant, subject); err != nil {
		return 0, false, unavailable("store", err)
	}
	if !held {
		return 0, false, nil
	}
	it, err := s.sealed.getItem(ctx, holdKind, c.tenant, subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return 0, false, nil
	case err != nil:
		return 0, false, unavailable("store", err)
	}
	switch err := s.sealed.updateSealed(ctx, holdKind, c.tenant, subject, it.GetVersion(), it.GetValue(), c.v.grant); {
	case errors.Is(err, store.ErrVersion):
		return 0, false, s.refused(ctx, c, connect.CodeAborted, "hold", reasonChanged)
	case err != nil:
		return 0, false, unavailable("store", err)
	}
	return it.GetVersion() + 1, true, nil
}

// removeHold deletes the hold of subject at version, under a grant that is asked again when the record took long. Every
// way that it can fail writes a record beside the one that announced the release, and leaves the person held.
func (s *Service) removeHold(ctx context.Context, c *operatorCall, subject string, version uint64) error {
	v, err := s.operatorGrant(c)(ctx)
	switch {
	case errors.Is(err, errNoGrant):
		return s.refused(ctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
	case err != nil:
		return err
	}
	err = s.sealed.removeSealed(ctx, holdKind, c.tenant, subject, version, v.grant)
	if errors.Is(err, store.ErrVersion) {
		held, herr := s.sealed.held(ctx, c.tenant, subject)
		if herr == nil && !held {
			return nil // another release was first
		}
		return s.refused(ctx, c, connect.CodeAborted, "hold", reasonChanged)
	}
	if err != nil {
		_ = s.refused(ctx, c, connect.CodeUnavailable, "store", reasonIncomplete)
		return unavailable("store", err)
	}
	return nil
}

// openHolds opens the values of the items of a listing, as openPeople does the names. An entry that cannot be read is nil.
func (s *Service) openHolds(ctx context.Context, tenant string, items []*storev2alpha1.Item, grant []byte) ([]*sessionv2alpha1.PersonHold, error) {
	return openSealed(ctx, s.keys, holdSegment, tenant, items, grant, func() *sessionv2alpha1.PersonHold { return &sessionv2alpha1.PersonHold{} })
}

// ListHolds says who is held. The record is made before the answer.
func (s *Service) ListHolds(ctx context.Context, req *connect.Request[personsv2alpha1.ListHoldsRequest]) (*connect.Response[personsv2alpha1.ListHoldsResponse], error) {
	return s.listHolds(ctx, s.asOperator(req.Header()))
}

// listHolds is ListHolds for a caller that enter lets in.
func (s *Service) listHolds(ctx context.Context, enter letIn) (*connect.Response[personsv2alpha1.ListHoldsResponse], error) {
	c, err := enter(ctx, "", operatorAsk{action: actionPersonHolds, verbs: []string{"list"}, ops: []string{"open"}, everybody: true})
	if err != nil {
		return nil, err
	}
	items, more, err := s.sealed.firstSealed(ctx, holdKind, c.tenant, holdsShown)
	if err != nil {
		return nil, unavailable("store", err)
	}
	res := &personsv2alpha1.ListHoldsResponse{More: more}
	grant := s.operatorGrant(c)
	for batch := range slices.Chunk(items, openBatch) {
		v, err := grant(ctx)
		switch {
		case errors.Is(err, errNoGrant):
			return nil, s.refused(ctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
		case err != nil:
			return nil, err
		}
		opened, err := s.openHolds(ctx, c.tenant, batch, v.grant)
		if err != nil {
			return nil, unavailable("key", err)
		}
		for _, h := range opened {
			if h == nil {
				// Held all the same (held reads no value): counted, so that it is not taken for nobody.
				res.Unreadable++
				continue
			}
			res.Holds = append(res.Holds, &personsv2alpha1.HeldPerson{
				Person: h.GetAccount(), HeldBy: h.GetOperatorAccounts(), HeldByNode: h.GetNode(), HeldAt: h.GetHeldAt(), Reason: h.GetReason(),
			})
		}
	}
	sort.SliceStable(res.Holds, func(i, j int) bool {
		return res.Holds[i].GetHeldAt().AsTime().After(res.Holds[j].GetHeldAt().AsTime())
	})
	// The oldest are left out when the answer would be too large.
	size := 0
	for i, h := range res.Holds {
		if size += proto.Size(h); size > holdsBytes {
			res.Holds, res.More = res.Holds[:i], true
			break
		}
	}
	c.facts["listed"], c.facts["unreadable"] = int64(len(res.Holds)), int64(res.GetUnreadable())
	if err := s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	out := connect.NewResponse(res)
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}
