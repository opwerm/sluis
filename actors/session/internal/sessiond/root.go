package sessiond

import (
	"context"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/kits/go/adminsocket"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// The admin socket of session (ADR 0105): root on the node holds a person, releases one, lists who is held, lists the passkeys of
// a person and removes one (ADR 0106), ends the sign-ins and agent sessions of a person, and reads which programs were told
// of such an end (ADR 0108), without a sign-in. It
// is the way in when the only operator's account is stolen, so the operator can be named as everybody else can. It is a socket of
// its own, mode 0600, that kits/go/adminsocket opens to root alone before it reads a request, and it exists only when Options name
// it.
//
// The calls are those of the persons service, and End and ListLogouts of the sessions service, with the same messages, steps,
// order of the record and answers. Only the way in differs: there is no token, a request that carries one is refused, and policy is
// asked the question of root on this node, which no policy file answers. Nothing else is served there, and a call on the
// socket of entry never comes here: rootCalls is mounted on the admin socket alone, and asRoot takes no call without the peer
// that the admin socket read.

const (
	// adminReadLimit bounds a request on the admin socket: an account and a reason, 256 bytes each.
	adminReadLimit = 16 << 10
	// callerAdmin is what a record calls the caller on an admin socket, as key.revoke does.
	callerAdmin = "admin"
	// maxNodeChars bounds the name of the node, as in the configuration of the nodes (kits/go/pinrelease).
	maxNodeChars = 64
)

// validNode says whether node is a name that policy and a record take.
func validNode(node string) bool {
	return len(node) <= maxNodeChars && store.ValidateID(node) == nil && !strings.ContainsAny(node, "/:")
}

// node is the node whose root makes the call, empty for an operator's.
func (c *operatorCall) node() string {
	if c.root == nil {
		return ""
	}
	return c.root.node
}

// asRoot lets root on the node in. The admin socket has let nobody else through, and says who its peer is.
func (s *Service) asRoot(h http.Header) letIn {
	return func(ctx context.Context, account string, a operatorAsk) (*operatorCall, error) {
		b, err := s.opts.Config.Boundary(ctx)
		if err != nil {
			return nil, unavailable("boundary", err)
		}
		c := &operatorCall{
			action: a.action, tenant: b.GetDefaultTenant(), account: account,
			facts: map[string]any{"caller": callerAdmin, "node": s.opts.Node},
			root: &rootQuestion{
				node: s.opts.Node, tenant: b.GetDefaultTenant(), action: a.action.Name, account: account, verbs: a.verbs, ops: a.ops,
			},
		}
		uid, ok := adminsocket.PeerOf(ctx)
		if !ok {
			return nil, s.refused(ctx, c, connect.CodePermissionDenied, "caller", reasonDenied)
		}
		c.facts["peer_uid"] = int64(uid)
		if !a.everybody {
			upstream, claim, ok := accountOf(account)
			if !ok {
				return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "person", reasonRequest)
			}
			c.upstream, c.claim = upstream, claim
			if err := s.pseudonym(ctx, c, "person_account", subjectAccount, account); err != nil {
				if !a.tighten {
					return nil, err
				}
				c.unnamed = true
			}
		}
		// A token says that a person asks. No person does here, so it is not read and the call is not carried out.
		if len(h.Values("Authorization")) > 0 {
			return nil, s.refused(ctx, c, connect.CodeInvalidArgument, "authorization", reasonRequest)
		}
		if err := s.askOperator(ctx, c); err != nil {
			return nil, err
		}
		if !c.v.allow {
			return nil, s.refused(ctx, c, connect.CodePermissionDenied, "rule", reasonDenied)
		}
		return c, nil
	}
}

// rootCalls are the calls of the admin socket.
type rootCalls struct{ s *Service }

// Hold holds a person, whoever they are.
func (r rootCalls) Hold(ctx context.Context, req *connect.Request[personsv2alpha1.HoldRequest]) (*connect.Response[personsv2alpha1.HoldResponse], error) {
	return r.s.hold(ctx, req.Msg, r.s.asRoot(req.Header()))
}

// Release releases a person.
func (r rootCalls) Release(ctx context.Context, req *connect.Request[personsv2alpha1.ReleaseRequest]) (*connect.Response[personsv2alpha1.ReleaseResponse], error) {
	return r.s.release(ctx, req.Msg, r.s.asRoot(req.Header()))
}

// ListHolds says who is held.
func (r rootCalls) ListHolds(ctx context.Context, req *connect.Request[personsv2alpha1.ListHoldsRequest]) (*connect.Response[personsv2alpha1.ListHoldsResponse], error) {
	return r.s.listHolds(ctx, r.s.asRoot(req.Header()))
}

// ListPeople is not served to root: names and addresses are for an operator who is signed in (ADR 0111), and `policy` would refuse it.
func (r rootCalls) ListPeople(context.Context, *connect.Request[personsv2alpha1.ListPeopleRequest]) (*connect.Response[personsv2alpha1.ListPeopleResponse], error) {
	return nil, refusal.New(connect.CodeUnimplemented, "method", "ListPeople")
}

// Rewrap is not served to root: the re-seal of the records of people is an operator's, who is signed in (ADR 0115).
func (r rootCalls) Rewrap(context.Context, *connect.Request[personsv2alpha1.RewrapRequest]) (*connect.Response[personsv2alpha1.RewrapResponse], error) {
	return nil, refusal.New(connect.CodeUnimplemented, "method", "Rewrap")
}

// ListPasskeys says which passkeys a person has.
func (r rootCalls) ListPasskeys(ctx context.Context, req *connect.Request[personsv2alpha1.ListPasskeysRequest]) (*connect.Response[personsv2alpha1.ListPasskeysResponse], error) {
	return r.s.listPasskeys(ctx, req.Msg, r.s.asRoot(req.Header()))
}

// RemovePasskey removes one passkey of a person, whoever they are.
func (r rootCalls) RemovePasskey(ctx context.Context, req *connect.Request[personsv2alpha1.RemovePasskeyRequest]) (*connect.Response[personsv2alpha1.RemovePasskeyResponse], error) {
	return r.s.removePasskey(ctx, req.Msg, r.s.asRoot(req.Header()))
}

// End ends every sign-in and agent session of a person.
func (r rootCalls) End(ctx context.Context, req *connect.Request[sessionsv2alpha1.EndRequest]) (*connect.Response[sessionsv2alpha1.EndResponse], error) {
	return r.s.end(ctx, req.Msg, r.s.asRoot(req.Header()))
}

// ListLogouts says which programs were told that a session of a person ended.
func (r rootCalls) ListLogouts(ctx context.Context, req *connect.Request[sessionsv2alpha1.ListLogoutsRequest]) (*connect.Response[sessionsv2alpha1.ListLogoutsResponse], error) {
	return r.s.listLogouts(ctx, req.Msg, r.s.asRoot(req.Header()))
}

// adminHandler is everything the admin socket serves. Of the sessions service it is End and ListLogouts: the list of sign-ins
// is not served, because its handle is sealed for an operator.
func (s *Service) adminHandler() http.Handler {
	// The end of sessions stops before the deadline of its call, so a call without one gets the default of every socket.
	opts := adminsocket.HandlerOptions(adminReadLimit, connect.WithInterceptors(rpc.DefaultDeadline(rpc.DefaultDeadlineValue)))
	mux := http.NewServeMux()
	path, h := personsv2alpha1connect.NewPersonsServiceHandler(rootCalls{s}, opts...)
	mux.Handle(path, h)
	mux.Handle(sessionsv2alpha1connect.SessionsServiceEndProcedure,
		connect.NewUnaryHandler(sessionsv2alpha1connect.SessionsServiceEndProcedure, rootCalls{s}.End, opts...))
	mux.Handle(sessionsv2alpha1connect.SessionsServiceListLogoutsProcedure,
		connect.NewUnaryHandler(sessionsv2alpha1connect.SessionsServiceListLogoutsProcedure, rootCalls{s}.ListLogouts, opts...))
	return mux
}

// serveAdmin serves the admin socket until ctx ends.
func (s *Service) serveAdmin(ctx context.Context) error {
	return adminsocket.Serve(ctx, s.opts.AdminSocket, s.adminAllow, s.adminHandler())
}
