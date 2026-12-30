package sessiond

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// The people who have signed in, for an operator (ADR 0111). A person is known by their account and their subject. The name and
// the e-mail address are what an operator recognises them by: the upstream's words, sealed, written again at each sign-in there,
// and used for nothing else. They are in no log line and in no audit record.

const (
	nameKind = "PersonName"
	// nameSegment is the address segment of nameKind: a value is sealed for its address.
	nameSegment = "person-name"

	// maxShown bounds a name and an e-mail address, in bytes.
	maxShown = 256
	// peopleShown bounds the people of one answer, and peopleBytes their size, as holdsShown and holdsBytes do.
	peopleShown = 1000
	peopleBytes = holdsBytes
)

// shownText is what is kept of a name or an address of the upstream: nothing of one that an operator could not read as it is.
func shownText(v string) string {
	if v = strings.TrimSpace(v); len(v) > maxShown || !legible(v) {
		return ""
	}
	return v
}

// keepName keeps what the upstream says of the person at this sign-in, in place of what it said before, under the grant of the
// sign-in. It never fails the sign-in, which is good without it: a failure is logged, without the values, and leaves what was there.
func (s *Service) keepName(ctx context.Context, tenant, subject, account string, a *integrationv2alpha1.Assertion, grant []byte, now time.Time) {
	err := s.sealed.applySealed(ctx, nameKind, tenant, subject, &sessionv2alpha1.PersonName{
		Account: account, Name: shownText(a.GetName()), Email: shownText(a.GetEmail()), SeenAt: timestamppb.New(now),
	}, grant)
	if err != nil {
		slog.Warn("the name of a person was not kept", "code", connect.CodeOf(err).String())
	}
}

// accounted is a sealed value that names the account it is about. One with no account is not a value that session wrote.
type accounted interface {
	comparable
	proto.Message
	GetAccount() string
}

// openSealed opens the values of the items of a listing, at most openBatch of them, as openSignIns does: an entry that cannot be
// read is nil, and a batch that key@ refuses is opened one by one.
func openSealed[M accounted](ctx context.Context, k keys, seg, tenant string, items []*storev2alpha1.Item, grant []byte, empty func() M) ([]M, error) {
	var none M
	out := make([]M, len(items))
	batch := make([]flowItem, len(items))
	for i, it := range items {
		out[i] = empty()
		batch[i] = flowItem{id: it.GetAddress().GetId(), envelope: it.GetValue(), m: out[i]}
	}
	at := func(id string) *typev2alpha1.Address {
		return &typev2alpha1.Address{Kind: seg, Tenant: tenant, Id: id}
	}
	err := k.openAll(ctx, "data", at, grant, batch)
	switch {
	case errors.Is(err, errNotOurs):
		for i, it := range items {
			out[i] = empty()
			switch err := k.openData(ctx, seg, tenant, it.GetAddress().GetId(), it.GetValue(), out[i], grant); {
			case errors.Is(err, errNotOurs):
				out[i] = none
			case err != nil:
				return nil, err
			}
		}
	case err != nil:
		return nil, err
	}
	for i, m := range out {
		if m != none && m.GetAccount() == "" {
			out[i] = none
		}
	}
	return out, nil
}

// ListPeople says who has signed in. The record is made before the answer.
func (s *Service) ListPeople(ctx context.Context, req *connect.Request[personsv2alpha1.ListPeopleRequest]) (*connect.Response[personsv2alpha1.ListPeopleResponse], error) {
	c, err := s.asOperator(req.Header())(ctx, "",
		operatorAsk{action: actionPersonList, verbs: []string{"list"}, ops: []string{"open"}, everybody: true})
	if err != nil {
		return nil, err
	}
	names, more, err := s.sealed.firstSealed(ctx, nameKind, c.tenant, peopleShown)
	if err != nil {
		return nil, unavailable("store", err)
	}
	res := &personsv2alpha1.ListPeopleResponse{More: more}
	if res.Unnamed, err = s.unnamed(ctx, c.tenant, names, more); err != nil {
		return nil, err
	}
	// Every hold, and not the first ones: a held person who is shown as not held would mislead.
	holds, _, err := s.sealed.firstSealed(ctx, holdKind, c.tenant, math.MaxInt)
	if err != nil {
		return nil, unavailable("store", err)
	}
	held := make(map[string]bool, len(holds))
	for _, it := range holds {
		held[it.GetAddress().GetId()] = true
	}
	grant := s.operatorGrant(c)
	for batch := range slices.Chunk(names, openBatch) {
		v, err := grant(ctx)
		switch {
		case errors.Is(err, errNoGrant):
			return nil, s.refused(ctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
		case err != nil:
			return nil, err
		}
		opened, err := openSealed(ctx, s.keys, nameSegment, c.tenant, batch, v.grant, func() *sessionv2alpha1.PersonName { return &sessionv2alpha1.PersonName{} })
		if err != nil {
			return nil, unavailable("key", err)
		}
		for i, n := range opened {
			if n == nil {
				res.Unreadable++
				continue
			}
			res.People = append(res.People, &personsv2alpha1.KnownPerson{
				Person: n.GetAccount(), Name: n.GetName(), Email: n.GetEmail(), SeenAt: n.GetSeenAt(), Held: held[batch[i].GetAddress().GetId()],
			})
		}
	}
	slices.SortStableFunc(res.People, byName)
	size := 0
	for i, p := range res.People {
		if size += proto.Size(p); size > peopleBytes {
			res.People, res.More = res.People[:i], true
			break
		}
	}
	c.facts["listed"], c.facts["unnamed"], c.facts["unreadable"] = int64(len(res.People)), int64(res.GetUnnamed()), int64(res.GetUnreadable())
	if err := s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	out := connect.NewResponse(res)
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// byName orders people as a reader looks for them: by name whatever its case, those without one last.
func byName(a, b *personsv2alpha1.KnownPerson) int {
	if (a.GetName() == "") != (b.GetName() == "") {
		if a.GetName() == "" {
			return 1
		}
		return -1
	}
	return cmp.Or(
		strings.Compare(strings.ToLower(a.GetName()), strings.ToLower(b.GetName())),
		strings.Compare(a.GetEmail(), b.GetEmail()), strings.Compare(a.GetPerson(), b.GetPerson()))
}

// unnamed counts the people without a kept name: those who last signed in at the upstream before names were kept. Both listings
// are in the order of the ids, so with more names than are listed only the ids up to the last listed one are compared.
func (s *Service) unnamed(ctx context.Context, tenant string, names []*storev2alpha1.Item, more bool) (uint32, error) {
	people, _, err := s.sealed.firstSealed(ctx, "Person", tenant, math.MaxInt)
	if err != nil {
		return 0, unavailable("store", err)
	}
	named, last := make(map[string]bool, len(names)), ""
	for _, it := range names {
		last = it.GetAddress().GetId()
		named[last] = true
	}
	n := uint32(0)
	for _, it := range people {
		if id := it.GetAddress().GetId(); !named[id] && (!more || id <= last) {
			n++
		}
	}
	return n, nil
}
