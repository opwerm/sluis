//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/session/internal/sessiond"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

func (c *consoles) prepareEnd(r *sessionv2alpha1.PrepareEndRequest) (*sessionv2alpha1.PrepareEndResponse, error) {
	res, err := c.console.PrepareEnd(context.Background(), ask(c.token, r))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// mustPrepareEnd prepares the end of everything of the other person.
func (c *consoles) mustPrepareEnd() *sessionv2alpha1.PrepareEndResponse {
	c.t.Helper()
	res, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, All: true})
	if err != nil {
		c.t.Fatalf("PrepareEnd: %v", err)
	}
	return res
}

func (c *consoles) confirmEnd(person, handle string) (*sessionv2alpha1.ConfirmEndResponse, error) {
	res, err := c.console.ConfirmEnd(context.Background(), ask(c.token, &sessionv2alpha1.ConfirmEndRequest{Person: person, Handle: handle}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (c *consoles) mustConfirmEnd(handle string) *sessionv2alpha1.ConfirmEndResponse {
	c.t.Helper()
	res, err := c.confirmEnd(otherPerson, handle)
	if err != nil {
		c.t.Fatalf("ConfirmEnd: %v", err)
	}
	return res
}

func (c *consoles) prepareHold(person, reason string) (*sessionv2alpha1.PrepareHoldResponse, error) {
	res, err := c.console.PrepareHold(context.Background(), ask(c.token, &sessionv2alpha1.PrepareHoldRequest{Person: person, Reason: reason}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (c *consoles) confirmHold(person, handle string) (*sessionv2alpha1.ConfirmHoldResponse, error) {
	res, err := c.console.ConfirmHold(context.Background(), ask(c.token, &sessionv2alpha1.ConfirmHoldRequest{Person: person, Handle: handle}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (c *consoles) prepareRemove(person, passkey string) (*sessionv2alpha1.PrepareRemovePasskeyResponse, error) {
	res, err := c.console.PrepareRemovePasskey(context.Background(), ask(c.token, &sessionv2alpha1.PrepareRemovePasskeyRequest{Person: person, Passkey: passkey}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (c *consoles) confirmRemove(person, handle string) (*sessionv2alpha1.ConfirmRemovePasskeyResponse, error) {
	res, err := c.console.ConfirmRemovePasskey(context.Background(), ask(c.token, &sessionv2alpha1.ConfirmRemovePasskeyRequest{Person: person, Handle: handle}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// The first step says what ends, how much and what stays, and ends nothing. The second ends that.
//
// verifies: REQ-SUBJ-093
func TestTheConsoleShowsWhatEndsAndThenEndsIt(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	first, rt1 := c.another(otherWho)
	second, rt2 := c.another(otherWho)
	agent, _ := c.seedAgent(second)

	shown := c.mustPrepareEnd()
	if len(shown.GetSignIns()) != 2 || len(shown.GetAgents()) != 1 || len(shown.GetApplications()) != 0 || shown.GetApplicationsEnd() != 2 ||
		shown.GetSignInsStay()+shown.GetAgentsStay()+shown.GetApplicationsStay() != 0 || shown.GetMore() {
		t.Fatalf("%v", shown)
	}
	if got := shown.GetExpiresAt().AsTime().Sub(c.clk.now()); got != 5*time.Minute {
		t.Errorf("the handle works for %v", got)
	}
	if s := shown.GetSignIns()[0]; s.GetApplications() != 1 || len(s.GetSignIn().GetApplications()) != 1 || s.GetSignIn().GetApplications()[0].GetClient() != testClient {
		t.Errorf("%v", s)
	}
	if a := shown.GetAgents()[0]; a.GetClient() != agentApp || a.GetResourceClient() != mailServer {
		t.Errorf("%v", a)
	}
	// It is a list of what a person has, and is recorded as one. No id of a session is in the answer.
	if f := factsOf(c.lastRecord(sessiond.ActionSessionList)); f["listed"] != float64(2) || f["agents_listed"] != float64(1) || f["person"] == nil {
		t.Errorf("%v", f)
	}
	raw := protojson.Format(shown)
	for _, id := range []string{first.id(), second.id(), sidOf(rt1), sidOf(rt2), agent} {
		if strings.Contains(raw, id) {
			t.Error("the answer holds the id of a session")
		}
	}
	if !c.has(first.id()) || !c.has(second.id()) || !c.hasChain(agent) || c.count(sessiond.ActionSessionEnd, "") != 0 {
		t.Fatal("the first step ended something")
	}

	done := c.mustConfirmEnd(shown.GetHandle())
	if done.GetSignInsEnded() != 2 || done.GetApplicationsEnded() != 2 || done.GetAgentSessionsEnded() != 1 || done.GetLeft() != 0 || done.GetIncomplete() ||
		done.GetApplicationsNotShown() != 0 {
		t.Errorf("%v", done)
	}
	if c.has(first.id()) || c.has(second.id()) || c.hasChain(agent) || c.hasChain(sidOf(rt1)) || c.hasChain(sidOf(rt2)) {
		t.Error("something is left")
	}
	r := c.lastRecord(sessiond.ActionSessionEnd)
	if f := factsOf(r); f["all"] != true || f["sessions_ended"] != float64(2) || f["chains_ended"] != float64(2) || f["agent_sessions_ended"] != float64(1) ||
		f["chains_not_shown"] != float64(0) || f["client"] != consoleClient || r["status_id"] != float64(1) || userOf(r) == "" {
		t.Errorf("record = %s", c.text(sessiond.ActionSessionEnd))
	}
	if s := c.text(sessiond.ActionSessionEnd); strings.Contains(s, otherWho) || strings.Contains(s, shown.GetHandle()) {
		t.Errorf("the record holds an account or the handle: %s", s)
	}
}

// One entry of a list: the numbers and the sealed list are those of `sluis sessions`.
//
// verifies: REQ-SUBJ-093
func TestTheConsoleEndsOneEntryOfAList(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	older, _ := c.another(otherWho)
	newer, _ := c.another(otherWho)
	agent, _ := c.seedAgent(newer)
	list := c.mustList(otherPerson).GetList()

	one, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 2, List: list})
	if err != nil || len(one.GetSignIns()) != 1 || len(one.GetAgents()) != 0 || one.GetApplicationsEnd() != 1 ||
		one.GetSignInsStay() != 1 || one.GetAgentsStay() != 1 || one.GetApplicationsStay() != 1 {
		t.Fatalf("%v %v", one, err)
	}
	if done := c.mustConfirmEnd(one.GetHandle()); done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 1 || done.GetAgentSessionsEnded() != 0 || done.GetLeft() != 0 {
		t.Errorf("%v", done)
	}
	if c.has(older.id()) || !c.has(newer.id()) || !c.hasChain(agent) {
		t.Error("not the second sign-in of the list ended")
	}

	a, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Agent: 1, List: list})
	if err != nil || len(a.GetAgents()) != 1 || len(a.GetSignIns()) != 0 || a.GetApplicationsEnd() != 0 || a.GetSignInsStay() != 1 || a.GetAgentsStay() != 0 {
		t.Fatalf("%v %v", a, err)
	}
	if done := c.mustConfirmEnd(a.GetHandle()); done.GetAgentSessionsEnded() != 1 || done.GetSignInsEnded() != 0 || c.hasChain(agent) || !c.has(newer.id()) {
		t.Errorf("%v", done)
	}

	for name, r := range map[string]*sessionv2alpha1.PrepareEndRequest{
		"nothing":            {},
		"all and a number":   {All: true, Session: 1, List: list},
		"two numbers":        {Session: 1, Agent: 1, List: list},
		"a number, no list":  {Session: 1},
		"a number not there": {Session: 9, List: list},
	} {
		r.Person = otherPerson
		if _, err := c.prepareEnd(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err = c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 2, List: list})
	wantRefusal(t, "one that has ended", err, connect.CodeNotFound, "session")
	_, err = c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 1, List: "none"})
	wantRefusal(t, "no list", err, connect.CodeFailedPrecondition, "list")
}

// mustPrepareOne prepares the end of the one sign-in, or with agent the one agent session, that a new list shows first.
func (c *consoles) mustPrepareOne(agent bool) *sessionv2alpha1.PrepareEndResponse {
	c.t.Helper()
	r := &sessionv2alpha1.PrepareEndRequest{Person: otherPerson, List: c.mustList(otherPerson).GetList(), Session: 1}
	if agent {
		r.Session, r.Agent = 0, 1
	}
	res, err := c.prepareEnd(r)
	if err != nil {
		c.t.Fatalf("PrepareEnd: %v", err)
	}
	return res
}

// oneMore signs the person in at an application in a browser that is signed in, as whoever has the browser can, and gives the
// refresh token.
func (c *consoles) oneMore(p *sessionsTab) string {
	c.t.Helper()
	code, params := c.again(p.pageBrowser)
	_, all := c.redeem(code, params)
	return all["refresh_token"].(string)
}

// copiesOf puts n more items like the one of the id, with the same indexes, under ids that begin with prefix. The calls that follow have
// no deadline: a server gives a call 30 seconds, and how much ends in them is a matter of the machine. TestTheConsoleSaysWhenTheTimeRanOut
// is about the time.
func (e *env) copiesOf(kind, id, prefix string, n int) {
	e.t.Helper()
	e.console, e.sessions = e.svc, e.svc
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	from := e.store.items[key(kind, testTenant, id)]
	for i := range n {
		it := *from
		it.indexes = maps.Clone(from.indexes)
		e.store.items[key(kind, testTenant, fmt.Sprintf("%s%0*d", prefix, len(id)-len(prefix), i))] = &it
	}
}

// What stands by itself and began after the first step does not end: a new sign-in with its application, and a new agent session.
// The answer says how much is left, and the two steps again end it.
//
// verifies: REQ-SUBJ-094
func TestWhatBeganBetweenTheStepsStays(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	goes, _ := c.another(otherWho)
	shown := c.mustPrepareEnd()
	fresh, rt := c.another(otherWho)
	agent, _ := c.seedAgent(fresh)

	done := c.mustConfirmEnd(shown.GetHandle())
	if done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 1 || done.GetApplicationsNotShown() != 0 || done.GetAgentSessionsEnded() != 0 ||
		done.GetLeft() != 3 || done.GetIncomplete() {
		t.Errorf("%v", done)
	}
	if c.has(goes.id()) || !c.has(fresh.id()) || !c.hasChain(sidOf(rt)) || !c.hasChain(agent) {
		t.Error("not exactly what was shown ended")
	}
	if done := c.mustConfirmEnd(c.mustPrepareEnd().GetHandle()); done.GetLeft() != 0 || done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 1 || done.GetAgentSessionsEnded() != 1 {
		t.Errorf("the two steps again: %v", done)
	}
}

// A sign-in that was shown ends whole. Whoever has the browser signs in at one more application between the two steps, and saves
// nothing with it: not the sign-in, and not the application. The answer and the record say that it had not been shown.
//
// verifies: REQ-SUBJ-094
func TestASignInEndsWithWhatBeganUnderItBetweenTheSteps(t *testing.T) {
	for name, prepare := range map[string]func(*consoles) *sessionv2alpha1.PrepareEndResponse{
		"everything":    (*consoles).mustPrepareEnd,
		"one of a list": func(c *consoles) *sessionv2alpha1.PrepareEndResponse { return c.mustPrepareOne(false) },
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			theirs, rt := c.another(otherWho)
			shown := prepare(c)
			c.clk.advance(time.Second)
			since := c.oneMore(theirs)
			done := c.mustConfirmEnd(shown.GetHandle())
			if done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 2 || done.GetApplicationsNotShown() != 1 || done.GetLeft() != 0 || done.GetIncomplete() {
				t.Errorf("%v", done)
			}
			if c.has(theirs.id()) || c.hasChain(sidOf(rt)) || c.hasChain(sidOf(since)) {
				t.Error("something of the sign-in is left")
			}
			if f := factsOf(c.lastRecord(sessiond.ActionSessionEnd)); f["chains_ended"] != float64(2) || f["chains_not_shown"] != float64(1) {
				t.Errorf("record = %v", f)
			}
		})
	}
}

// An agent session is not under a sign-in, also when its chain names the browser session it was approved in: it is ended by its
// own entry, and the first step says that it stays.
//
// verifies: REQ-SUBJ-094
func TestAnAgentSessionDoesNotEndWithASignIn(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	theirs, _ := c.another(otherWho)
	agent, _ := c.seedAgent(theirs)
	c.editChain(agent, func(s *sessionv2alpha1.SessionChain) { s.BrowserSession = theirs.id() })
	shown := c.mustPrepareOne(false)
	if shown.GetAgentsStay() != 1 || shown.GetSignIns()[0].GetApplications() != 1 {
		t.Errorf("%v", shown)
	}
	if done := c.mustConfirmEnd(shown.GetHandle()); done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 1 || done.GetAgentSessionsEnded() != 0 || done.GetIncomplete() {
		t.Errorf("%v", done)
	}
	if c.has(theirs.id()) || !c.hasChain(agent) {
		t.Error("the agent session ended, or the sign-in did not")
	}
}

// How many had not been shown is right also when a shown one ended or renewed meanwhile, when one began at the very moment of the
// first step, and when one that is past its limits, which nobody was told of, goes with the sign-in.
//
// verifies: REQ-SUBJ-094
func TestTheConsoleCountsWhatWasNotShown(t *testing.T) {
	for name, x := range map[string]struct {
		between         func(c *consoles, theirs *sessionsTab, rt string)
		ended, notShown uint32
	}{
		"nothing happened": {func(*consoles, *sessionsTab, string) {}, 2, 0},
		"one ended by itself and one began": {func(c *consoles, theirs *sessionsTab, rt string) {
			c.store.remove("session-chain", testTenant, sidOf(rt))
			c.clk.advance(time.Second)
			c.oneMore(theirs)
		}, 2, 1},
		"one renewed": {func(c *consoles, _ *sessionsTab, rt string) {
			c.clk.advance(time.Second)
			c.refreshed(rt)
		}, 2, 0},
		"one began and renewed": {func(c *consoles, theirs *sessionsTab, _ string) {
			c.clk.advance(time.Second)
			c.refreshed(c.oneMore(theirs))
		}, 3, 1},
		"one began at the same moment": {func(c *consoles, theirs *sessionsTab, _ string) { c.oneMore(theirs) }, 3, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			theirs, rt := c.another(otherWho)
			over := c.oneMore(theirs)
			c.editChain(sidOf(over), func(s *sessionv2alpha1.SessionChain) { s.EndsAt = timestamppb.New(c.clk.now()) })
			shown := c.mustPrepareEnd()
			if s := shown.GetSignIns()[0]; s.GetApplications() != 1 || shown.GetApplicationsEnd() != 1 {
				t.Fatalf("%v", shown)
			}
			x.between(c, theirs, rt)
			if done := c.mustConfirmEnd(shown.GetHandle()); done.GetApplicationsEnded() != x.ended || done.GetApplicationsNotShown() != x.notShown || done.GetLeft() != 0 {
				t.Errorf("%v", done)
			}
		})
	}
}

// A sign-in with more applications than one reading takes, 5000, is shown with "at least", and ends whole all the same. The handle
// does not grow with them.
//
// verifies: REQ-SUBJ-094
func TestASignInWithMoreApplicationsThanAReadingEnds(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	theirs, rt := c.another(otherWho)
	agent, _ := c.seedAgent(theirs)
	c.copiesOf("session-chain", sidOf(rt), "0", 501)
	shown := c.mustPrepareOne(false)
	if s := shown.GetSignIns(); len(s) != 1 || s[0].GetApplications() != 502 || len(s[0].GetSignIn().GetApplications()) != 1 || shown.GetApplicationsEnd() != 502 || shown.GetMore() {
		t.Fatalf("%v", shown)
	}
	if n := len(shown.GetHandle()); n > 1000 {
		t.Errorf("the handle has %d characters", n)
	}

	c.copiesOf("session-chain", sidOf(rt), "1", 4700)
	shown = c.mustPrepareOne(false)
	if s := shown.GetSignIns(); len(s) != 1 || s[0].GetApplications() != 5000 || !shown.GetMore() {
		t.Fatalf("%d sign-ins, more %v", len(shown.GetSignIns()), shown.GetMore())
	}
	done := c.mustConfirmEnd(shown.GetHandle())
	if done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 5202 || done.GetApplicationsNotShown() != 202 || done.GetLeft() != 0 || done.GetIncomplete() {
		t.Errorf("%v", done)
	}
	if ids := c.store.ids("session-chain", testTenant); len(ids) != 2 || !slices.Contains(ids, agent) || !slices.Contains(ids, c.sid()) || c.has(theirs.id()) {
		t.Errorf("%d chains are left", len(ids))
	}
}

// Every reading of the two steps sees what was written before it: a listing that is behind would show or end too little.
//
// verifies: REQ-SUBJ-094
func TestTheTwoStepsReadWhatIsThere(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	c.store.mu.Lock()
	c.store.lists = nil
	c.store.mu.Unlock()
	c.mustConfirmEnd(c.mustPrepareEnd().GetHandle())
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	kinds := map[string]int{}
	for _, l := range c.store.lists {
		if kinds[l.GetKind()]++; l.GetConsistency() != storev2alpha1.Consistency_LINEARIZABLE {
			t.Errorf("a listing of %s is %v", l.GetKind(), l.GetConsistency())
		}
	}
	if kinds["session-chain"] < 3 || kinds["browser-session"] < 2 {
		t.Errorf("%v", kinds)
	}
}

// restarted is session with another configuration, called without a socket.
func (c *consoles) restarted() *sessiond.Service {
	c.t.Helper()
	cfg, err := sessiond.NewConfig(c.opts.Store)
	if err != nil {
		c.t.Fatal(err)
	}
	opts := c.opts
	opts.Config = cfg
	s, err := sessiond.New(opts)
	if err != nil {
		c.t.Fatal(err)
	}
	return s
}

// hurried is a context whose deadline moves close while a call runs. It is always the same time ahead, so a slow machine neither
// reaches it nor comes nearer to it.
type hurried struct {
	context.Context
	left atomic.Int64
}

func (h *hurried) Deadline() (time.Time, bool) {
	return time.Now().Add(time.Duration(h.left.Load())), true
}

func (h *hurried) in(d time.Duration) { h.left.Store(int64(d)) }

// When the time of the call runs out, the sign-in is over already, so what is left under it is dead, and the answer says that not
// all has ended. The two steps for everything end the rest.
//
// verifies: REQ-SUBJ-094
func TestTheConsoleSaysWhenTheTimeRanOut(t *testing.T) {
	c := newConsoles(t)
	theirs, rt := c.another(otherWho)
	c.copiesOf("session-chain", sidOf(rt), "0", 60)
	confirm := func(ctx context.Context, handle string) *sessionv2alpha1.ConfirmEndResponse {
		t.Helper()
		res, err := c.restarted().ConfirmEnd(ctx, ask(c.token, &sessionv2alpha1.ConfirmEndRequest{Person: otherPerson, Handle: handle}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	ctx := &hurried{Context: context.Background()}
	ctx.in(2 * time.Second)
	if done := confirm(ctx, c.mustPrepareOne(false).GetHandle()); !done.GetIncomplete() || done.GetLeft() != 1 || done.GetSignInsEnded()+done.GetApplicationsEnded() != 0 || !c.has(theirs.id()) {
		t.Fatalf("no time at all: %v", done)
	}

	handle := c.mustPrepareOne(false).GetHandle()
	ctx.in(time.Minute)
	c.store.mu.Lock()
	c.store.beforeWrite = func(_ *fakeStore, ops []*storev2alpha1.Operation) {
		if slices.ContainsFunc(ops, func(o *storev2alpha1.Operation) bool {
			return o.GetVerb() == storev2alpha1.Verb_DELETE && o.GetAddress().GetKind() == "session-chain"
		}) {
			ctx.in(2 * time.Second)
		}
	}
	c.store.mu.Unlock()
	done := confirm(ctx, handle)
	if !done.GetIncomplete() || done.GetLeft() != 1 || done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() == 0 || done.GetApplicationsEnded() == 61 {
		t.Fatalf("%v", done)
	}
	if c.lastRecord(sessiond.ActionSessionEnd)["status_code"] != "incomplete" {
		t.Errorf("record = %s", c.text(sessiond.ActionSessionEnd))
	}
	if c.has(theirs.id()) || !c.hasChain(sidOf(rt)) {
		t.Fatal("the sign-in did not end first")
	}
	assertOAuth(t, c.env.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")

	c.store.mu.Lock()
	c.store.beforeWrite = nil
	c.store.mu.Unlock()
	if done := c.mustConfirmEnd(c.mustPrepareEnd().GetHandle()); done.GetLeft() != 0 || done.GetIncomplete() || len(c.store.ids("session-chain", testTenant)) != 1 {
		t.Errorf("the two steps again: %v", done)
	}
}

// An application that is being signed in while its sign-in ends is found by another reading, wherever its id stands in the index.
//
// verifies: REQ-SUBJ-094
func TestAnApplicationThatBeginsWhileItsSignInEndsIsFound(t *testing.T) {
	c := newConsoles(t)
	_, rt := c.another(otherWho)
	handle := c.mustPrepareEnd().GetHandle()
	late := strings.Repeat("0", 26)
	c.store.mu.Lock()
	from := *c.store.items[key("session-chain", testTenant, sidOf(rt))]
	c.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		for _, o := range ops {
			if o.GetVerb() == storev2alpha1.Verb_DELETE && o.GetAddress().GetId() == sidOf(rt) {
				s.items[key("session-chain", testTenant, late)] = &from
			}
		}
	}
	c.store.mu.Unlock()
	if done := c.mustConfirmEnd(handle); done.GetApplicationsEnded() != 2 || done.GetLeft() != 0 || done.GetIncomplete() || c.hasChain(late) {
		t.Errorf("%v", done)
	}
}

// A sign-in that does not open at the second step is left alone, and is never said to have ended. The others end.
//
// verifies: REQ-SUBJ-094
func TestASignInThatCannotBeReadIsNotSaidToHaveEnded(t *testing.T) {
	c := newConsoles(t)
	other, _ := c.another(otherWho)
	broken, _ := c.another(otherWho)
	one, all := c.mustPrepareOne(false), c.mustPrepareEnd()
	c.store.change("browser-session", testTenant, broken.id(), func(b []byte) []byte {
		b[len(b)-1] ^= 1
		return b
	})
	if done := c.mustConfirmEnd(one.GetHandle()); !done.GetIncomplete() || done.GetLeft() != 1 || done.GetSignInsEnded() != 0 {
		t.Errorf("one: %v", done)
	}
	if done := c.mustConfirmEnd(all.GetHandle()); !done.GetIncomplete() || done.GetSignInsEnded() != 1 || c.has(other.id()) || !c.has(broken.id()) {
		t.Errorf("all: %v", done)
	}
}

// One agent session, one sign-in, or an application that stands by itself is read by its own id, so a person with more than one
// reading takes, 5000 sessions and 1000 sign-ins, hides none of them.
//
// verifies: REQ-SUBJ-093
func TestOneTargetIsFoundPastTheBoundOfAReading(t *testing.T) {
	t.Run("an agent session", func(t *testing.T) {
		c := newConsoles(t)
		c.declareAgents("")
		theirs, _ := c.another(otherWho)
		agent, _ := c.seedAgent(theirs)
		list := c.mustList(otherPerson).GetList()
		before := c.mustPrepareOne(true)
		c.copiesOf("session-chain", agent, "0", 5000)
		after, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Agent: 1, List: list})
		if err != nil || len(after.GetAgents()) != 1 || after.GetAgentsStay() != 5000 || !after.GetMore() {
			t.Errorf("PrepareEnd: %d of %d, %v", len(after.GetAgents()), after.GetAgentsStay(), err)
		}
		if done := c.mustConfirmEnd(before.GetHandle()); done.GetAgentSessionsEnded() != 1 || done.GetLeft() != 0 || done.GetIncomplete() || c.hasChain(agent) {
			t.Errorf("%v", done)
		}
		if after != nil {
			if done := c.mustConfirmEnd(after.GetHandle()); done.GetAgentSessionsEnded() != 0 || done.GetLeft() != 0 || done.GetIncomplete() {
				t.Errorf("one that has ended: %v", done)
			}
		}
		_, err = c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Agent: 1, List: list})
		wantRefusal(t, "one that has ended", err, connect.CodeNotFound, "session")
	})
	t.Run("an application by itself", func(t *testing.T) {
		c := newConsoles(t)
		c.declareAgents("")
		theirs, rt := c.another(otherWho)
		agent, _ := c.seedAgent(theirs)
		c.store.remove("browser-session", testTenant, theirs.id())
		handle := c.mustPrepareEnd().GetHandle()
		c.copiesOf("session-chain", agent, "0", 5000)
		if done := c.mustConfirmEnd(handle); done.GetApplicationsEnded() != 1 || done.GetAgentSessionsEnded() != 1 || !done.GetIncomplete() || c.hasChain(sidOf(rt)) {
			t.Errorf("%v", done)
		}
	})
	t.Run("a sign-in", func(t *testing.T) {
		c := newConsoles(t)
		theirs, _ := c.another(otherWho)
		list := c.mustList(otherPerson).GetList()
		// They do not open, because each is sealed to its id, and they fill the index before this one.
		c.copiesOf("browser-session", theirs.id(), "!", 1000)
		one, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 1, List: list})
		if err != nil || len(one.GetSignIns()) != 1 || one.GetApplicationsEnd() != 1 || one.GetSignInsStay() != 0 || !one.GetMore() {
			t.Fatalf("PrepareEnd: %v %v", one, err)
		}
		if done := c.mustConfirmEnd(one.GetHandle()); done.GetSignInsEnded() != 1 || c.has(theirs.id()) {
			t.Errorf("%v", done)
		}
	})
}

// What ended by itself between the steps is no error, and is not counted as ended by this call.
//
// verifies: REQ-SUBJ-093
func TestWhatEndedBetweenTheStepsIsNotCounted(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	theirs, rt := c.another(otherWho)
	agent, _ := c.seedAgent(theirs)
	shown := c.mustPrepareEnd()
	c.store.remove("browser-session", testTenant, theirs.id())
	c.store.remove("session-chain", testTenant, sidOf(rt))
	c.store.remove("session-chain", testTenant, agent)
	if done := c.mustConfirmEnd(shown.GetHandle()); done.GetSignInsEnded()+done.GetApplicationsEnded()+done.GetAgentSessionsEnded()+done.GetLeft() != 0 || done.GetIncomplete() {
		t.Errorf("%v", done)
	}
}

// An application under no sign-in at all is shown by itself, and ends.
//
// verifies: REQ-SUBJ-093
func TestAnApplicationWithNoSignInIsShownAndEnds(t *testing.T) {
	c := newConsoles(t)
	theirs, rt := c.another(otherWho)
	c.store.remove("browser-session", testTenant, theirs.id())
	c.editChain(sidOf(rt), func(s *sessionv2alpha1.SessionChain) { s.BrowserSession = "" }) // as a chain that names no sign-in
	shown := c.mustPrepareEnd()
	if len(shown.GetSignIns()) != 0 || len(shown.GetApplications()) != 1 || shown.GetApplications()[0].GetClient() != testClient || shown.GetApplicationsEnd() != 1 {
		t.Fatalf("%v", shown)
	}
	if done := c.mustConfirmEnd(shown.GetHandle()); done.GetApplicationsEnded() != 1 || done.GetSignInsEnded() != 0 || done.GetLeft() != 0 || c.hasChain(sidOf(rt)) {
		t.Errorf("%v", done)
	}
}

// An application of that kind that the first step did not show stays as well.
//
// verifies: REQ-SUBJ-094
func TestAnApplicationWithNoSignInThatWasNotShownStays(t *testing.T) {
	c := newConsoles(t)
	alone := func() string {
		theirs, rt := c.another(otherWho)
		c.store.remove("browser-session", testTenant, theirs.id())
		return sidOf(rt)
	}
	goes := alone()
	shown := c.mustPrepareEnd()
	stays := alone()
	if done := c.mustConfirmEnd(shown.GetHandle()); done.GetApplicationsEnded() != 1 || done.GetLeft() != 1 || c.hasChain(goes) || !c.hasChain(stays) {
		t.Errorf("%v", done)
	}
}

// A person with more than one handle holds: the first step says how much stays, and the second ends what was shown and no more.
//
// verifies: REQ-SUBJ-094
func TestWhatDoesNotFitAHandleStaysAndIsCounted(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	theirs, _ := c.another(otherWho)
	agent, _ := c.seedAgent(theirs)
	c.copies(agent, 59)
	shown := c.mustPrepareEnd()
	if len(shown.GetAgents()) != 50 || shown.GetAgentsStay() != 10 {
		t.Fatalf("%d shown, %d stay", len(shown.GetAgents()), shown.GetAgentsStay())
	}
	if done := c.mustConfirmEnd(shown.GetHandle()); done.GetAgentSessionsEnded() != 50 || done.GetLeft() != 10 {
		t.Errorf("%v", done)
	}
}

// openHandle is what a handle holds.
func (c *consoles) openHandle(handle string) *sessionv2alpha1.Confirmation {
	c.t.Helper()
	id, enc, _ := strings.Cut(handle, ".")
	env, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		c.t.Fatal(err)
	}
	pt, err := c.key.openForTest("cookie", &typev2alpha1.Address{Kind: "console-confirmation", Id: id}, env)
	if err != nil {
		c.t.Fatal(err)
	}
	return protoOf(c.t, pt, &sessionv2alpha1.Confirmation{})
}

// A handle works once, for its operator, their sign-in, its person and its action, and for five minutes. Every other use is one
// and the same refusal, and ends nothing.
//
// verifies: REQ-SUBJ-095
func TestAHandleWorksOnceForItsOperatorAndPersonAndForFiveMinutes(t *testing.T) {
	const thirdWho = "sam"
	c := newConsoles(t)
	theirs, _ := c.another(otherWho)
	third, _ := c.another(thirdWho)
	handle := c.mustPrepareEnd().GetHandle()
	mine, myCookie := c.token, c.cookie

	refused := func(what, person, h, reason string) {
		t.Helper()
		n := c.count(sessiond.ActionSessionEnd, reason)
		_, err := c.confirmEnd(person, h)
		wantRefusal(t, what, err, connect.CodeFailedPrecondition, "handle")
		if c.count(sessiond.ActionSessionEnd, reason) != n+1 {
			t.Errorf("%s: the record has not the reason %s: %s", what, reason, c.text(sessiond.ActionSessionEnd))
		}
		if !c.has(theirs.id()) || !c.has(third.id()) {
			t.Fatalf("%s: something ended", what)
		}
	}
	with := func(f func(*sessionv2alpha1.Confirmation)) string {
		m := c.openHandle(handle)
		f(m)
		return c.sealedAs("console-confirmation", m)
	}

	refused("none", otherPerson, "", "confirmation")
	refused("no handle", otherPerson, "abc", "confirmation")
	refused("altered", otherPerson, altered(handle), "confirmation")
	refused("a list", otherPerson, c.mustList(otherPerson).GetList(), "confirmation")
	refused("another person", "workforce/"+thirdWho, handle, "confirmation")
	refused("another action", otherPerson, with(func(m *sessionv2alpha1.Confirmation) { m.Action = sessiond.ActionPersonHold }), "confirmation")
	refused("another tenant", otherPerson, with(func(m *sessionv2alpha1.Confirmation) { m.Tenant = "globex" }), "confirmation")
	refused("another operator, by the handle", otherPerson, with(func(m *sessionv2alpha1.Confirmation) { m.Operator = "somebody" }), "confirmation")
	refused("with no end", otherPerson, with(func(m *sessionv2alpha1.Confirmation) { m.ExpiresAt = nil }), "expired")

	// Another operator, and the same operator in another sign-in.
	c.enter("olive", 0)
	refused("another operator", otherPerson, handle, "confirmation")
	c.enter(operatorWho, 0)
	refused("another sign-in", otherPerson, handle, "confirmation")
	c.token, c.cookie = mine, myCookie

	// None of those has used it up. It ends at five minutes.
	c.clk.advance(c.openHandle(handle).GetExpiresAt().AsTime().Sub(c.clk.now()))
	c.token = c.mustToken(c.cookie)
	refused("after its end", otherPerson, handle, "expired")

	handle = c.mustPrepareEnd().GetHandle()
	c.clk.advance(5*time.Minute - time.Second)
	c.token = c.mustToken(c.cookie)
	if done := c.mustConfirmEnd(handle); done.GetSignInsEnded() != 1 || c.has(theirs.id()) || !c.has(third.id()) {
		t.Fatalf("the last second: %v", done)
	}

	// A second use, although there is something new to end.
	theirs, _ = c.another(otherWho)
	c.clk.advance(-2 * time.Second)
	refused("a second time", otherPerson, handle, "reuse")
}

// Of calls that bring one handle at the same moment, one does the work.
//
// verifies: REQ-SUBJ-095
func TestOneHandleOfManyCallsWorksOnce(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	handle := c.mustPrepareEnd().GetHandle()
	const calls = 8
	errs := make([]error, calls)
	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() { _, errs[i] = c.confirmEnd(otherPerson, handle) })
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
			continue
		}
		wantRefusal(t, "a later one", err, connect.CodeFailedPrecondition, "handle")
	}
	if won != 1 {
		t.Errorf("%d calls did the work", won)
	}
	if n := c.store.count("confirmation-use", ""); n != 1 {
		t.Errorf("%d marks", n)
	}
}

// The second step asks everything again: the handle carries no right.
//
// verifies: REQ-SUBJ-092, REQ-SUBJ-093
func TestTheSecondStepAsksAgain(t *testing.T) {
	c := newConsoles(t)
	theirs, _ := c.another(otherWho)
	handle := c.mustPrepareEnd().GetHandle()

	c.policy.decide = denyAction(sessiond.ActionSessionEnd)
	_, err := c.confirmEnd(otherPerson, handle)
	wantRefusal(t, "policy says no", err, connect.CodePermissionDenied, "rule")
	c.policy.decide = denyHeld

	sid := c.sid()
	was := c.chainOf(sid).GetAuthTime()
	c.editChain(sid, func(s *sessionv2alpha1.SessionChain) {
		s.AuthTime = timestamppb.New(c.clk.now().Add(-16 * time.Minute))
	})
	_, err = c.confirmEnd(otherPerson, handle)
	wantRefusal(t, "an old sign-in", err, connect.CodePermissionDenied, "step_up")
	c.editChain(sid, func(s *sessionv2alpha1.SessionChain) { s.AuthTime = was })

	// A mark that cannot be stored ends nothing.
	c.store.mu.Lock()
	c.store.failWrites = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	c.store.mu.Unlock()
	_, err = c.confirmEnd(otherPerson, handle)
	wantRefusal(t, "no store", err, connect.CodeUnavailable, "store")
	c.store.mu.Lock()
	c.store.failWrites = nil
	c.store.mu.Unlock()
	if !c.has(theirs.id()) {
		t.Fatal("something ended")
	}
	// None of the refusals has used the handle up.
	if done := c.mustConfirmEnd(handle); done.GetSignInsEnded() != 1 {
		t.Errorf("%v", done)
	}
}

// The first step shows a list of what a person has, so it needs the right to that as well, and is not answered without a record.
//
// verifies: REQ-SUBJ-093
func TestTheFirstStepNeedsTheRightToSeeWhatItShows(t *testing.T) {
	c := newConsoles(t)
	k := c.withPasskeys()
	_, id := c.addKey(k)
	for _, action := range []string{sessiond.ActionSessionEnd, sessiond.ActionSessionList} {
		c.policy.decide = denyAction(action)
		_, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, All: true})
		wantRefusal(t, "PrepareEnd without "+action, err, connect.CodePermissionDenied, "rule")
	}
	for _, action := range []string{sessiond.ActionPersonPasskeyRemove, sessiond.ActionPersonPasskeys} {
		c.policy.decide = denyAction(action)
		_, err := c.prepareRemove(otherPerson, id)
		wantRefusal(t, "PrepareRemovePasskey without "+action, err, connect.CodePermissionDenied, "rule")
	}
	c.policy.decide = denyHeld
	c.transport.mu.Lock()
	c.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	c.transport.mu.Unlock()
	_, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, All: true})
	wantRefusal(t, "PrepareEnd without a record", err, connect.CodeUnavailable, "audit")
	_, err = c.prepareRemove(otherPerson, id)
	wantRefusal(t, "PrepareRemovePasskey without a record", err, connect.CodeUnavailable, "audit")
}

// A hold takes the two steps, with the reason that the operator confirmed. It works once as well.
//
// verifies: REQ-SUBJ-093, REQ-SUBJ-095
func TestTheConsoleHoldsInTwoSteps(t *testing.T) {
	const reason = "a lost laptop"
	c := newConsoles(t)
	c.another(otherWho)
	c.another("sam")
	step, err := c.prepareHold(otherPerson, reason)
	if err != nil || step.GetHandle() == "" {
		t.Fatalf("%v %v", step, err)
	}
	if len(c.holds().GetHolds()) != 0 {
		t.Fatal("the first step held the person")
	}
	_, err = c.confirmHold("workforce/sam", step.GetHandle())
	wantRefusal(t, "another person", err, connect.CodeFailedPrecondition, "handle")
	_, err = c.confirmHold(otherPerson, c.mustPrepareEnd().GetHandle())
	wantRefusal(t, "the handle of an ending", err, connect.CodeFailedPrecondition, "handle")
	_, err = c.confirmEnd(otherPerson, step.GetHandle())
	wantRefusal(t, "an ending with the handle of a hold", err, connect.CodeFailedPrecondition, "handle")

	res, err := c.confirmHold(otherPerson, step.GetHandle())
	if err != nil || res.GetAlreadyHeld() || res.GetRecordMissing() {
		t.Fatalf("%v %v", res, err)
	}
	if h := c.held(); h.GetReason() != reason || h.GetPerson() != otherPerson {
		t.Errorf("%v", h)
	}
	// Releasing ends nothing, so it is one call. The handle does not hold the person again.
	if _, err := c.release(otherPerson); err != nil {
		t.Fatalf("Release: %v", err)
	}
	_, err = c.confirmHold(otherPerson, step.GetHandle())
	wantRefusal(t, "a second time", err, connect.CodeFailedPrecondition, "handle")
	if len(c.holds().GetHolds()) != 0 {
		t.Error("the handle held the person twice")
	}

	_, err = c.prepareHold(otherPerson, "")
	wantRefusal(t, "no reason", err, connect.CodeInvalidArgument, "reason")
	_, err = c.prepareHold("workforce/"+operatorWho, reason)
	wantRefusal(t, "the operator", err, connect.CodeFailedPrecondition, "self")
}

// withPasskeys turns passkeys on and makes the other person, whose subject it returns.
func (c *consoles) withPasskeys() string {
	c.t.Helper()
	subject := c.newPerson(otherWho)
	putPasskeyConfig(c.env, []string{passkeyOrigin})
	return subject
}

// verifies: REQ-SUBJ-093, REQ-SUBJ-095
func TestTheConsoleRemovesAPasskeyInTwoSteps(t *testing.T) {
	c := newConsoles(t)
	subject := c.withPasskeys()
	_, goes := c.addKey(subject)
	_, stays := c.addKey(subject)

	shown, err := c.prepareRemove(otherPerson, goes[:12])
	if err != nil || shown.GetPasskey().GetId() != goes || shown.GetPasskey().GetModel() == "" || shown.GetPasskeysStay() != 1 {
		t.Fatalf("%v %v", shown, err)
	}
	if ids := c.store.ids(passkeySegment, testTenant); len(ids) != 2 {
		t.Fatal("the first step removed something")
	}
	if f := factsOf(c.lastRecord(sessiond.ActionPersonPasskeys)); f["listed"] != float64(1) || f["person"] == nil {
		t.Errorf("%v", f)
	}
	done, err := c.confirmRemove(otherPerson, shown.GetHandle())
	if err != nil || done.GetPasskey() != goes || done.GetLeft() != 1 || done.GetIncomplete() {
		t.Fatalf("%v %v", done, err)
	}
	if ids := c.store.ids(passkeySegment, testTenant); !slices.Equal(ids, []string{stays}) {
		t.Errorf("left are %v", ids)
	}
	_, err = c.confirmRemove(otherPerson, shown.GetHandle())
	wantRefusal(t, "a second time", err, connect.CodeFailedPrecondition, "handle")

	// A passkey that went between the steps.
	shown, err = c.prepareRemove(otherPerson, stays)
	if err != nil {
		t.Fatal(err)
	}
	c.store.remove(passkeySegment, testTenant, stays)
	_, err = c.confirmRemove(otherPerson, shown.GetHandle())
	wantRefusal(t, "one that is gone", err, connect.CodeNotFound, "passkey")
	_, err = c.prepareRemove("workforce/"+operatorWho, stays)
	wantRefusal(t, "the operator's own", err, connect.CodeFailedPrecondition, "self")
}

// The answers with a handle or a token are kept by no cache.
//
// verifies: REQ-SUBJ-091, REQ-SUBJ-093
func TestTheAnswersOfTheConsoleAreNotCached(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	ctx := context.Background()
	token, err := c.console.OperatorToken(ctx, connect.NewRequest(&sessionv2alpha1.OperatorTokenRequest{Cookie: c.cookie}))
	if err != nil {
		t.Fatal(err)
	}
	end, err := c.console.PrepareEnd(ctx, ask(c.token, &sessionv2alpha1.PrepareEndRequest{Person: otherPerson, All: true}))
	if err != nil {
		t.Fatal(err)
	}
	hold, err := c.console.PrepareHold(ctx, ask(c.token, &sessionv2alpha1.PrepareHoldRequest{Person: otherPerson, Reason: "a lost laptop"}))
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]string{
		"OperatorToken": token.Header().Get("Cache-Control"), "PrepareEnd": end.Header().Get("Cache-Control"), "PrepareHold": hold.Header().Get("Cache-Control"),
	} {
		if h != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, h)
		}
	}
}
