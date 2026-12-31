package sessiond

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	commonv1alpha1 "atoom.id/common/gen/atoom/common/v1alpha1"
	"atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/sealheader"
	"sluis.id/kits/go/store"
)

// The re-seal of the records of people after a new generation of a data key (ADR 0115). key@ seals what is written from then on
// under the newest generation; what was written before stays under the older one until it is written again, and that generation
// cannot be retired while anything needs it. session writes these records, so session seals them again, on an operator's ask,
// page by page, and a run can be stopped and repeated.
//
// The bytes that were sealed are sealed again as they are: nothing of a record is read into a message and written back, but for
// the subject of a passkey, which its index is made of. An item is written only while it is the one that was listed. What
// cannot be opened is left as it is and counted.

const (
	// rewrapPage and rewrapPageMax are the records of one call, so that it ends well within its deadline.
	rewrapPage    = 50
	rewrapPageMax = 100
)

// errRewrapToken says that store@ does not take the token of a page.
var errRewrapToken = errors.New("sessiond: the page token is not taken")

// personRecord is a kind of the records of people that session seals.
type personRecord struct {
	kind    string
	purpose string
	code    byte
}

// personRecords are every durable kind that session writes under a tenant's `data` or `credential` key, in the order of the
// pages. A kind that session starts to write has to be added here, or its values are lost when a generation is retired.
var personRecords = []personRecord{
	{holdKind, "data", sealheader.Data},
	{"Person", "data", sealheader.Data},
	{"UpstreamLink", "data", sealheader.Data},
	{nameKind, "data", sealheader.Data},
	{passkeyKind, purposeCredential, sealheader.Credential},
}

// rewrapped is what one call did with its page.
type rewrapped struct {
	seen, moved, changed, unreadable uint32
	// newest is the generation that key@ seals the page's key under, 0 when the page has no record.
	newest uint32
}

// Rewrap seals one page of the records of the people of the operator's tenant again under the newest generation of their key.
// The record of the call is made after the writes, with what was done, and also when the call stops in the middle.
func (s *Service) Rewrap(ctx context.Context, req *connect.Request[personsv2alpha1.RewrapRequest]) (*connect.Response[personsv2alpha1.RewrapResponse], error) {
	c, err := s.asOperator(req.Header())(ctx, "",
		operatorAsk{action: actionPersonRewrap, verbs: []string{"list", "update"}, ops: []string{"open", "seal"}, everybody: true})
	if err != nil {
		return nil, err
	}
	at, token, ok := rewrapToken(req.Msg.GetPageToken())
	if !ok {
		return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "page_token", reasonRequest)
	}
	size := int32(rewrapPageMax)
	switch n := req.Msg.GetPageSize(); {
	case n == 0:
		size = rewrapPage
	case n < rewrapPageMax:
		size = int32(n)
	}
	of := personRecords[at]
	var done rewrapped
	next, err := s.rewrapRecords(ctx, c, of, size, token, &done)

	c.facts["seen"], c.facts["rewrapped"] = int64(done.seen), int64(done.moved)
	c.facts["changed"], c.facts["unreadable"] = int64(done.changed), int64(done.unreadable)
	res := &personsv2alpha1.RewrapResponse{Seen: done.seen, Rewrapped: done.moved, Changed: done.changed, Unreadable: done.unreadable}
	if of.purpose == purposeCredential {
		res.CredentialGeneration = done.newest
		c.facts["credential_generation"] = int64(done.newest)
	} else {
		res.DataGeneration = done.newest
		c.facts["data_generation"] = int64(done.newest)
	}
	if done.unreadable > 0 {
		seg := mustSegment(of.kind)
		res.UnreadableKinds = []string{seg}
		// By kind and number: an id names a person.
		slog.Warn("records of people do not open and were not sealed again", "kind", seg, "count", done.unreadable)
	}
	if err != nil {
		// What was written stays written, and the record says how much that was.
		rctx, cancel := owed(ctx)
		defer cancel()
		switch {
		case errors.Is(err, errNoGrant):
			return nil, s.refused(rctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
		case errors.Is(err, errRewrapToken):
			// store@ takes its token no more.
			return nil, s.refused(rctx, c, connect.CodeInvalidArgument, "page_token", reasonRequest)
		}
		_ = s.refused(rctx, c, connect.CodeUnavailable, "rewrap", reasonIncomplete)
		return nil, unavailable("rewrap", err)
	}
	switch {
	case next != "":
		res.NextPageToken = strconv.Itoa(at) + "." + next
	case at+1 < len(personRecords):
		res.NextPageToken = strconv.Itoa(at+1) + "."
	}
	rctx, cancel := owed(ctx)
	defer cancel()
	if err := s.record(rctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	return noStoreResponse(res), nil
}

// rewrapToken reads a page token: the place of the kind in personRecords, a dot, and store@'s token within the kind.
func rewrapToken(token string) (at int, within string, ok bool) {
	if token == "" {
		return 0, "", true
	}
	head, within, ok := strings.Cut(token, ".")
	at, err := strconv.Atoi(head)
	if !ok || err != nil || at < 0 || at >= len(personRecords) {
		return 0, "", false
	}
	return at, within, true
}

// rewrapRecords works on one page of one kind and gives store@'s token of the next one. done counts also when it fails.
func (s *Service) rewrapRecords(ctx context.Context, c *operatorCall, of personRecord, size int32, token string, done *rewrapped) (string, error) {
	seg, err := segment(of.kind)
	if err != nil {
		return "", err
	}
	list, err := s.opts.Store.List(ctx, connect.NewRequest(&storev2alpha1.ListRequest{
		Kind: seg, Tenant: c.tenant, PageSize: size, PageToken: token, Consistency: storev2alpha1.Consistency_LINEARIZABLE,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeInvalidArgument && token != "" {
			return "", errRewrapToken
		}
		return "", err
	}
	items := list.Msg.GetItems()
	if len(items) == 0 {
		return list.Msg.GetNextPageToken(), nil
	}
	done.seen = uint32(len(items)) //nolint:gosec // a page
	at := func(id string) *typev2alpha1.Address {
		return &typev2alpha1.Address{Kind: seg, Tenant: c.tenant, Id: id}
	}
	grant := s.operatorGrant(c)

	// The generation that key@ seals under now is learnt from a seal whose envelope goes nowhere.
	probe, err := s.resealOne(ctx, grant, of, at(items[0].GetAddress().GetId()), nil)
	if err != nil {
		return "", err
	}
	newest, ok := sealheader.Generation(probe, of.code)
	if !ok {
		return "", refusal.New(connect.CodeInternal, "schema", "envelope")
	}
	done.newest = newest

	var older []*storev2alpha1.Item
	for _, it := range items {
		switch g, ok := sealheader.Generation(it.GetValue(), of.code); {
		case !ok:
			done.unreadable++
		case g < newest:
			older = append(older, it)
		}
	}
	for batch := range slices.Chunk(older, openBatch) {
		v, err := grant(ctx)
		if err != nil {
			return "", err
		}
		plain, err := s.keys.openBytes(ctx, of.purpose, at, v.grant, batch)
		if err != nil {
			return "", err
		}
		err = s.rewriteRecords(ctx, grant, of, at, newest, batch, plain, done)
		for _, p := range plain {
			clear(p)
		}
		if err != nil {
			return "", err
		}
	}
	return list.Msg.GetNextPageToken(), nil
}

// rewriteRecords seals the opened records of a batch again, one write each, so that one that moved stops no other. A nil
// plaintext is a record that did not open.
func (s *Service) rewriteRecords(ctx context.Context, grant granter, of personRecord, at func(string) *typev2alpha1.Address,
	newest uint32, items []*storev2alpha1.Item, plain [][]byte, done *rewrapped,
) error {
	for i, it := range items {
		if plain[i] == nil {
			done.unreadable++
			continue
		}
		id := it.GetAddress().GetId()
		var indexes []*commonv1alpha1.IndexEntry
		if of.kind == passkeyKind {
			r := &sessionv2alpha1.StaffPasskey{}
			if err := proto.Unmarshal(plain[i], r); err != nil || r.GetSubject() == "" {
				done.unreadable++
				continue
			}
			// store@ replaces the index set with what a write sends: without it no sign-in finds the passkey.
			var err error
			if indexes, err = s.passkeyIndexes(ctx, id, r.GetSubject()); err != nil {
				return err
			}
		}
		env, err := s.resealOne(ctx, grant, of, at(id), plain[i])
		if err != nil {
			return err
		}
		// A key@ that forgot the newest generation would leave the record where it was.
		if g, ok := sealheader.Generation(env, of.code); !ok || g < newest {
			return refusal.New(connect.CodeUnavailable, "key", "generation")
		}
		v, err := grant(ctx)
		if err != nil {
			return err
		}
		if of.kind == holdKind {
			// A hold that was released and set again is a new item at version 1, which the condition of the write below would take
			// for the listed one. So the hold is read again, and compared.
			same, err := s.sameHold(ctx, at(id), it)
			if err != nil {
				return err
			}
			if !same {
				done.changed++
				continue
			}
		}
		switch err := s.sealed.updateSealed(ctx, of.kind, at(id).GetTenant(), id, it.GetVersion(), env, v.grant, indexes...); {
		case errors.Is(err, store.ErrVersion), connect.CodeOf(err) == connect.CodeNotFound:
			done.changed++
		case err != nil:
			return err
		default:
			done.moved++
		}
	}
	return nil
}

// sameHold says whether the hold at a is still the listed one. A released one is listed no more, and is not asked for: a Get of
// an item that is not there is a refusal that store@ audits.
func (s *Service) sameHold(ctx context.Context, a *typev2alpha1.Address, listed *storev2alpha1.Item) (bool, error) {
	held, err := s.sealed.held(ctx, a.GetTenant(), a.GetId())
	if err != nil || !held {
		return false, err
	}
	now, err := s.sealed.getItem(ctx, holdKind, a.GetTenant(), a.GetId())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return now.GetVersion() == listed.GetVersion() && slices.Equal(now.GetValue(), listed.GetValue()), nil
}

// resealOne seals plaintext under the newest generation of the record's key, for its address.
func (s *Service) resealOne(ctx context.Context, grant granter, of personRecord, a *typev2alpha1.Address, plaintext []byte) ([]byte, error) {
	v, err := grant(ctx)
	if err != nil {
		return nil, err
	}
	res, err := s.keys.c.Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{Purpose: of.purpose, Address: a, Plaintext: plaintext, Grant: v.grant}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetEnvelope(), nil
}
