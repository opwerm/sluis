//go:build sluis_test

package sessiond_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/emptypb"

	"sluis.id/actors/session/internal/sessiond"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/rpc"
)

// A caller of an ending who goes away, an operator who loses the right in the middle of one, and what the console may call.

// anotherGrant is long enough that the next delete of an ending asks policy again.
const anotherGrant = 40 * time.Second

// atDelete runs f at the nth delete of an item of kind, before the store makes it.
func (e *env) atDelete(kind string, nth int, f func()) {
	n := 0
	e.before(func(_ *fakeStore, ops []*storev2alpha1.Operation) {
		if slices.ContainsFunc(ops, func(o *storev2alpha1.Operation) bool {
			return o.GetVerb() == storev2alpha1.Verb_DELETE && o.GetAddress().GetKind() == kind
		}) {
			if n++; n == nth {
				f()
			}
		}
	})
}

// recordsAfter are the records of action after the first n of all.
func (e *env) recordsAfter(n int, action string) []map[string]any {
	e.t.Helper()
	var out []map[string]any
	for _, r := range e.records()[n:] {
		if md, _ := r["metadata"].(map[string]any); md["event_code"] == action {
			out = append(out, r)
		}
	}
	return out
}

// wantCounts is one record of an ending with these counts and this status.
func (e *env) wantCounts(after int, status string, signIns, chains, agents int) {
	e.t.Helper()
	got := e.recordsAfter(after, sessiond.ActionSessionEnd)
	if len(got) != 1 {
		e.t.Fatalf("%d records of the ending, want one", len(got))
	}
	facts := factsOf(got[0])
	for name, want := range map[string]int{"sessions_ended": signIns, "chains_ended": chains, "agent_sessions_ended": agents} {
		if n, ok := facts[name].(float64); !ok || int(n) != want {
			e.t.Errorf("%s = %v, want %d", name, facts[name], want)
		}
	}
	if got[0]["status_code"] != status {
		e.t.Errorf("the status is %v, want %s", got[0]["status_code"], status)
	}
}

// The caller goes away in the middle of an ending. What it ended is in one record, with the true counts, and the delete that had
// begun is one of them. Nothing ends after it.
//
// verifies: REQ-SUBJ-102
func TestAnEndingIsRecordedWhenItsCallerGoesAway(t *testing.T) {
	const copies = 60
	for name, tc := range map[string]struct {
		kind             string
		nth              int
		confirm          bool
		signIns, removed int
	}{
		"the console, at an application": {kind: "session-chain", nth: 10, confirm: true, signIns: 1, removed: 10},
		"the console, at the sign-in":    {kind: "browser-session", nth: 1, confirm: true, signIns: 1},
		"the command line, everything":   {kind: "session-chain", nth: 10, removed: 10},
		"the command line, at the last":  {kind: "browser-session", nth: 1, signIns: 1, removed: copies + 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			theirs, rt := c.another(otherWho)
			c.copiesOf("session-chain", sidOf(rt), "0", copies)
			handle := c.mustPrepareOne(false).GetHandle()
			line := operatorsOf(c.env).token
			chains, before := len(c.store.ids("session-chain", testTenant)), len(c.records())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.atDelete(tc.kind, tc.nth, cancel)
			var err error
			if tc.confirm {
				_, err = c.svc.ConfirmEnd(ctx, ask(c.token, &sessionv2alpha1.ConfirmEndRequest{Person: otherPerson, Handle: handle}))
			} else {
				_, err = c.svc.End(ctx, ask(line, &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
			}
			if err == nil {
				t.Error("an ending that was cut off is answered as a whole one")
			}
			if c.has(theirs.id()) != (tc.signIns == 0) || chains-len(c.store.ids("session-chain", testTenant)) != tc.removed {
				t.Errorf("the sign-in is there: %v, and %d applications ended", c.has(theirs.id()), chains-len(c.store.ids("session-chain", testTenant)))
			}
			if n := len(c.recordsAfter(before, sessiond.ActionChainEnd)); n != tc.removed {
				t.Errorf("%d records of an application, want %d", n, tc.removed)
			}
			c.wantCounts(before, "incomplete", tc.signIns, tc.removed, 0)
		})
	}
}

// Of two sign-ins with no application under them the second stays when the caller goes away at the first.
//
// verifies: REQ-SUBJ-102
func TestNoSignInEndsAfterItsCallerWentAway(t *testing.T) {
	c := newConsoles(t)
	for range 2 {
		_, rt := c.another(otherWho)
		c.store.remove("session-chain", testTenant, sidOf(rt))
	}
	line := operatorsOf(c.env).token
	signIns, before := len(c.store.ids("browser-session", testTenant)), len(c.records())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.atDelete("browser-session", 1, cancel)
	if _, err := c.svc.End(ctx, ask(line, &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true})); err == nil {
		t.Error("an ending that was cut off is answered as a whole one")
	}
	if n := signIns - len(c.store.ids("browser-session", testTenant)); n != 1 {
		t.Errorf("%d sign-ins ended, want one", n)
	}
	c.wantCounts(before, "incomplete", 1, 0, 0)
}

// An operator loses the right in the middle of an ending. What ended is in the answer, which says incomplete, and in one record
// with the denial. An ending that did nothing is refused, whichever delete of it was denied.
//
// verifies: REQ-SUBJ-102
func TestARightThatIsLostInTheMiddleOfAnEndingHidesNothing(t *testing.T) {
	type ended interface {
		GetIncomplete() bool
		GetSignInsEnded() uint32
		GetApplicationsEnded() uint32
	}
	calls := map[string]func(c *consoles, line, handle string) (ended, error){
		"the console": func(c *consoles, _, handle string) (ended, error) {
			return c.confirmEnd(otherPerson, handle)
		},
		"the command line": func(c *consoles, line, _ string) (ended, error) {
			res, err := c.sessions.End(context.Background(), ask(line, &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
			if err != nil {
				return nil, err
			}
			return res.Msg, nil
		},
	}
	for name, call := range calls {
		t.Run(name+", after one of two", func(t *testing.T) {
			c := newConsoles(t)
			c.another(otherWho)
			c.another(otherWho)
			line, handle := operatorsOf(c.env).token, c.mustPrepareEnd().GetHandle()
			before := len(c.records())
			var lost atomic.Bool
			c.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if lost.Load() && r.GetAction() == sessiond.ActionSessionEnd {
					return denyAll(r)
				}
				return denyHeld(r)
			}
			c.atDelete("browser-session", 1, func() {
				lost.Store(true)
				c.clk.advance(anotherGrant)
			})
			res, err := call(c, line, handle)
			if err != nil {
				t.Fatalf("refused after something had ended: %v", err)
			}
			if !res.GetIncomplete() || res.GetSignInsEnded() != 1 {
				t.Errorf("the answer is %v", res)
			}
			c.wantCounts(before, "denied", 1, int(res.GetApplicationsEnded()), 0)
			if r := c.text(sessiond.ActionSessionEnd); !strings.Contains(r, `"policy":{"uid":"d-no"`) {
				t.Errorf("the record does not name the denial: %s", r)
			}
		})
		t.Run(name+", before the first", func(t *testing.T) {
			c := newConsoles(t)
			c.another(otherWho)
			line, handle := operatorsOf(c.env).token, c.mustPrepareEnd().GetHandle()
			before := len(c.records())
			var asked atomic.Int64
			c.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				// The first question lets the operator in, and the next one is the grant of the first delete.
				if r.GetAction() == sessiond.ActionSessionEnd {
					if asked.Add(1) > 1 {
						return denyAll(r)
					}
					c.clk.advance(anotherGrant)
				}
				return denyHeld(r)
			}
			_, err := call(c, line, handle)
			wantRefusal(t, "an ending that did nothing", err, connect.CodePermissionDenied, "rule")
			if asked.Load() < 2 {
				t.Error("policy was not asked for a delete")
			}
			c.wantCounts(before, "denied", 0, 0, 0)
		})
	}
}

// The caller goes away while a hold is being placed. There is one record of it, whether the person is held by then or not.
//
// verifies: REQ-SUBJ-102
func TestAHoldIsRecordedWhenItsCallerGoesAway(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	shown, err := c.svc.PrepareHold(context.Background(), ask(c.token, &sessionv2alpha1.PrepareHoldRequest{Person: otherPerson, Reason: "a lost laptop"}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.before(func(_ *fakeStore, ops []*storev2alpha1.Operation) {
		if slices.ContainsFunc(ops, func(o *storev2alpha1.Operation) bool { return o.GetAddress().GetKind() == "person-hold" }) {
			cancel()
		}
	})
	before := len(c.records())
	if _, err := c.svc.ConfirmHold(ctx, ask(c.token, &sessionv2alpha1.ConfirmHoldRequest{Person: otherPerson, Handle: shown.Msg.GetHandle()})); err == nil {
		t.Error("a hold that was cut off is answered as a whole one")
	}
	if got := c.recordsAfter(before, sessiond.ActionPersonHold); len(got) != 1 || got[0]["status_code"] != "incomplete" {
		t.Errorf("%d records of the hold: %v", len(got), got)
	}
}

// One session ends for a sign-out of the console, for a program that revokes its token, for a refresh token that comes twice, and for
// a sign-in that ended while its code was redeemed. The caller goes away while the store deletes it: the session is gone, and its
// end has its record.
//
// verifies: REQ-SUBJ-102
func TestTheEndOfOneSessionIsRecordedWhenItsCallerGoesAway(t *testing.T) {
	for name, tc := range map[string]struct {
		// call prepares what is needed, and gives the call that ends one session and the record of its own that it makes ("" for none).
		call func(c *consoles) (do func(ctx context.Context), action string)
	}{
		"the console signs out": {func(c *consoles) (func(context.Context), string) {
			return func(ctx context.Context) {
				_, _ = c.svc.ConsoleSignOut(ctx, connect.NewRequest(&sessionv2alpha1.ConsoleSignOutRequest{Cookie: c.cookie}))
			}, sessiond.ActionSignout
		}},
		"a program revokes its token": {func(c *consoles) (func(context.Context), string) {
			_, rt := c.another(otherWho)
			return func(ctx context.Context) { _, _ = c.svc.Revoke(ctx, connect.NewRequest(revokeRequest(rt))) }, sessiond.ActionRevoke
		}},
		"a refresh token comes twice": {func(c *consoles) (func(context.Context), string) {
			_, rt := c.another(otherWho)
			if _, ok := c.refreshes(rt); !ok {
				c.t.Fatal("no rotation")
			}
			c.clk.advance(time.Hour)
			return func(ctx context.Context) { _, _ = c.svc.Token(ctx, connect.NewRequest(refreshRequest(rt))) }, ""
		}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			do, action := tc.call(c)
			chains, before := len(c.store.ids("session-chain", testTenant)), len(c.records())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.atDelete("session-chain", 1, cancel)
			do(ctx)
			c.wantOneEnd(ctx, chains, before)
			if action != "" && len(c.recordsAfter(before, action)) != 1 {
				t.Errorf("%d records of %s, want one", len(c.recordsAfter(before, action)), action)
			}
		})
	}
	t.Run("a sign-in ends while its code is redeemed", func(t *testing.T) {
		c := newConsoles(t)
		theirs, _ := c.another(otherWho)
		code, p := c.again(theirs.pageBrowser)
		chains, before := len(c.store.ids("session-chain", testTenant)), len(c.records())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.whileRedeeming(func() {
			c.store.remove("browser-session", testTenant, theirs.id())
			c.atDelete("session-chain", 1, cancel)
		})
		_, _ = c.svc.Token(ctx, connect.NewRequest(codeRequest(code, p)))
		c.wantOneEnd(ctx, chains+1, before)
	})
}

// wantOneEnd is one session less than there were, with one record of its end, and a caller who has gone.
func (e *env) wantOneEnd(caller context.Context, were, after int) {
	e.t.Helper()
	if caller.Err() == nil {
		e.t.Error("nothing was deleted")
	}
	if n := were - len(e.store.ids("session-chain", testTenant)); n != 1 {
		e.t.Errorf("%d sessions ended, want one", n)
	}
	if n := len(e.recordsAfter(after, sessiond.ActionChainEnd)); n != 1 {
		e.t.Errorf("%d records of the end, want one", n)
	}
}

// goneAfter is a store whose caller goes away as soon as a write is done.
type goneAfter struct {
	storev2alpha1connect.StoreServiceClient
	kind string
	gone context.CancelFunc
}

func (g goneAfter) Write(ctx context.Context, r *connect.Request[storev2alpha1.WriteRequest]) (*connect.Response[storev2alpha1.WriteResponse], error) {
	res, err := g.StoreServiceClient.Write(ctx, r)
	if err == nil && slices.ContainsFunc(r.Msg.GetOperations(), func(o *storev2alpha1.Operation) bool { return o.GetAddress().GetKind() == g.kind }) {
		g.gone()
	}
	return res, err
}

// The work is done and the caller goes away before it is recorded. The record is made: of a hold, and of a session that its client
// ended.
//
// verifies: REQ-SUBJ-102
func TestWhatIsDoneIsRecordedWhenItsCallerGoesAway(t *testing.T) {
	c := newConsoles(t)
	_, rt := c.another(otherWho)
	shown, err := c.svc.PrepareHold(context.Background(), ask(c.token, &sessionv2alpha1.PrepareHoldRequest{Person: otherPerson, Reason: "a lost laptop"}))
	if err != nil {
		t.Fatal(err)
	}
	// leaving is session, and a context that ends after a write of kind.
	leaving := func(kind string) (*sessiond.Service, context.Context) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		opts := c.opts
		opts.Store = goneAfter{StoreServiceClient: c.opts.Store, kind: kind, gone: cancel}
		s, err := sessiond.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		return s, ctx
	}

	before := len(c.records())
	s, ctx := leaving("session-chain")
	if _, err := s.Revoke(ctx, connect.NewRequest(revokeRequest(rt))); err != nil || ctx.Err() == nil {
		t.Errorf("Revoke: %v, and its caller has gone: %v", err, ctx.Err() != nil)
	}
	for _, action := range []string{sessiond.ActionChainEnd, sessiond.ActionRevoke} {
		if n := len(c.recordsAfter(before, action)); n != 1 {
			t.Errorf("%d records of %s, want one", n, action)
		}
	}

	s, ctx = leaving("person-hold")
	res, err := s.ConfirmHold(ctx, ask(c.token, &sessionv2alpha1.ConfirmHoldRequest{Person: otherPerson, Handle: shown.Msg.GetHandle()}))
	if err != nil || res.Msg.GetRecordMissing() || ctx.Err() == nil {
		t.Errorf("ConfirmHold: %v, %v, and its caller has gone: %v", res, err, ctx.Err() != nil)
	}
	if got := c.recordsAfter(before, sessiond.ActionPersonHold); len(got) != 1 || got[0]["status_id"] != float64(1) {
		t.Errorf("%d records of the hold: %v", len(got), got)
	}
}

// The console may make the calls of this list, and is refused every other one at the socket. The test goes over every procedure of
// every service that session serves there, so one that is new is refused until somebody puts it into both lists.
//
// verifies: REQ-SUBJ-103
func TestTheConsoleMakesOnlyTheCallsItNeeds(t *testing.T) {
	c := consoleEnv(t)
	may := map[string][]string{
		"sluis.session.v2alpha1.ConsoleService": {
			"ConsoleSignIn", "OperatorToken", "Operator", "ConsoleSignOut", "GetPerson", "PrepareEnd", "ConfirmEnd", "PrepareHold", "ConfirmHold",
			"PrepareRemovePasskey", "ConfirmRemovePasskey",
		},
		"sluis.sessions.v2alpha1.SessionsService": {"List", "ListLogouts"},
		"sluis.persons.v2alpha1.PersonsService":   {"ListPeople", "ListHolds", "ListPasskeys", "Release"},
	}
	ch, curl := rpc.Dial(c.socket)
	allowed, refused := 0, 0
	for _, h := range c.svc.Handlers(c.svc.ServerConfig(filepath.Join(t.TempDir(), "s"))) {
		service := strings.Trim(h.Path, "/")
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(service))
		if err != nil {
			t.Fatalf("%s: %v", service, err)
		}
		methods := d.(protoreflect.ServiceDescriptor).Methods()
		for i := range methods.Len() {
			name := string(methods.Get(i).Name())
			call := connect.NewClient[emptypb.Empty, emptypb.Empty](ch, curl+"/"+service+"/"+name, rpc.ClientOptions()...)
			_, err := call.CallUnary(context.Background(), connect.NewRequest(&emptypb.Empty{}))
			passed := connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "call_graph")
			if want := slices.Contains(may[service], name); passed != want {
				t.Errorf("%s/%s: the console may call it: %v, want %v (%v)", service, name, passed, want, err)
			}
			if passed {
				allowed++
			} else {
				refused++
			}
		}
	}
	if allowed != 17 || refused == 0 {
		t.Errorf("%d calls pass and %d do not", allowed, refused)
	}
}
