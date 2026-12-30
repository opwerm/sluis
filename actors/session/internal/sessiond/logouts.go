package sessiond

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// The programs where a session of a person ended, and whether each was told (ADR 0108): the LogoutDelivery items of the person,
// for an operator or for root on the node. It takes the steps of every call about another person (operator.go), with the
// right and the record of a list of sign-ins (session.list).
//
// It reads what the outbox knows and waits for no program. The sid of a session is in no answer and in no record of it.

const (
	// logoutListPage and logoutListPages bound one reading of the person's items.
	logoutListPage  = 500
	logoutListPages = 10
	// logoutsShown is the most entries of an answer.
	logoutsShown = 1000
)

// logoutWords are the states of an item as an answer names them. The two lists are apart, so that a change of the stored
// words is no change of the contract.
var logoutWords = map[string]string{
	logoutPending: "not_reached",
	logoutDone:    "told",
	logoutUntold:  "no_address",
	logoutDead:    "given_up",
}

// ListLogouts says at which programs a session of another person ended in the last 24 hours, and whether each was told. The
// record is made before the answer.
func (s *Service) ListLogouts(ctx context.Context, req *connect.Request[sessionsv2alpha1.ListLogoutsRequest]) (*connect.Response[sessionsv2alpha1.ListLogoutsResponse], error) {
	return s.listLogouts(ctx, req.Msg, s.asOperator(req.Header()))
}

// listLogouts is ListLogouts for a caller that enter lets in.
func (s *Service) listLogouts(ctx context.Context, r *sessionsv2alpha1.ListLogoutsRequest, enter letIn) (*connect.Response[sessionsv2alpha1.ListLogoutsResponse], error) {
	c, err := enter(ctx, r.GetPerson(), operatorAsk{action: actionSessionList, verbs: []string{"get"}, ops: []string{"open"}})
	if err != nil {
		return nil, err
	}
	subject, err := s.otherPerson(ctx, c)
	if err != nil {
		return nil, err
	}
	res, err := s.logoutsOf(ctx, c.tenant, subject)
	if err != nil {
		return nil, err
	}
	c.facts["logouts_listed"] = int64(len(res.GetLogouts()))
	if err := s.record(ctx, audited{action: c.action, tenant: c.tenant, subject: c.subject, policy: c.v.ref(), sluis: c.facts}); err != nil {
		return nil, err
	}
	out := connect.NewResponse(res)
	out.Header().Set("Cache-Control", "no-store")
	return out, nil
}

// logoutsOf reads the items of the person in the tenant, the session that ended last first.
func (s *Service) logoutsOf(ctx context.Context, tenant, subject string) (*sessionsv2alpha1.ListLogoutsResponse, error) {
	index, err := s.sessionSubjectIndex(ctx, subject)
	if err != nil {
		return nil, err
	}
	now := s.now()
	res := &sessionsv2alpha1.ListLogoutsResponse{}
	token := ""
	for range logoutListPages {
		items, next, err := s.logoutItems(ctx, &storev2alpha1.ListRequest{
			Index: indexBySubject, IndexValue: index, PageSize: logoutListPage, PageToken: token,
			Consistency: storev2alpha1.Consistency_LINEARIZABLE,
		})
		if err != nil {
			return nil, unavailable("store", err)
		}
		for _, it := range items {
			v := it.v
			// The index finds an item and proves nothing. The kind has no tenant in its address, so the item says it.
			if !equal(string(v.GetPersonIndex()), string(index)) || v.GetTenant() != tenant || !now.Before(v.GetExpiresAt().AsTime()) {
				continue
			}
			word, known := logoutWords[v.GetState()]
			if !known {
				res.More = true // a newer version wrote it
				continue
			}
			e := &sessionsv2alpha1.Logout{
				Client: v.GetClientId(), State: word, Attempts: v.GetAttempts(), DecidedAt: v.GetDecidedAt(),
				EndedAt: timestamppb.New(v.GetExpiresAt().AsTime().Add(-logoutTTL)),
			}
			if v.GetState() == logoutPending {
				e.NextAttempt = v.GetNextAttempt()
			}
			res.Logouts = append(res.Logouts, e)
		}
		if token = next; token == "" {
			break
		}
	}
	slices.SortStableFunc(res.Logouts, func(a, b *sessionsv2alpha1.Logout) int {
		return cmp.Or(b.GetEndedAt().AsTime().Compare(a.GetEndedAt().AsTime()), strings.Compare(a.GetClient(), b.GetClient()))
	})
	if token != "" || len(res.Logouts) > logoutsShown {
		res.More = true
		res.Logouts = res.Logouts[:min(len(res.Logouts), logoutsShown)]
	}
	clients := s.clientNames(ctx)
	for _, l := range res.Logouts {
		l.Name = clients(l.GetClient()).GetDisplayName()
	}
	return res, nil
}
