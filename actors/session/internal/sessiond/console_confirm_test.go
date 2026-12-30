//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/session/internal/sessiond"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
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
	if s := shown.GetSignIns()[0]; len(s.GetApplications()) != 1 || s.GetApplications()[0].GetClient() != testClient {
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
	if done.GetSignInsEnded() != 2 || done.GetApplicationsEnded() != 2 || done.GetAgentSessionsEnded() != 1 || done.GetLeft() != 0 || done.GetIncomplete() {
		t.Errorf("%v", done)
	}
	if c.has(first.id()) || c.has(second.id()) || c.hasChain(agent) || c.hasChain(sidOf(rt1)) || c.hasChain(sidOf(rt2)) {
		t.Error("something is left")
	}
	r := c.lastRecord(sessiond.ActionSessionEnd)
	if f := factsOf(r); f["all"] != true || f["sessions_ended"] != float64(2) || f["chains_ended"] != float64(2) || f["agent_sessions_ended"] != float64(1) ||
		f["client"] != consoleClient || r["status_id"] != float64(1) || userOf(r) == "" {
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

// What began after the first step does not end: a new sign-in, a new agent session, and a shown sign-in under which an
// application was signed in since. The answer says how much is left, and the two steps again end it.
//
// verifies: REQ-SUBJ-094
func TestTheConsoleEndsNoMoreThanItShowed(t *testing.T) {
	c := newConsoles(t)
	c.declareAgents("")
	stays, rtStays := c.another(otherWho)
	goes, _ := c.another(otherWho)
	shown := c.mustPrepareEnd()

	code, params := c.again(stays.pageBrowser)
	_, all := c.redeem(code, params)
	since := sidOf(all["refresh_token"].(string))
	fresh, _ := c.another(otherWho)
	agent, _ := c.seedAgent(fresh)

	done := c.mustConfirmEnd(shown.GetHandle())
	// Left: two sign-ins, the agent session, and three applications (two under the first sign-in, one under the new one).
	if done.GetSignInsEnded() != 1 || done.GetApplicationsEnded() != 1 || done.GetAgentSessionsEnded() != 0 || done.GetLeft() != 6 || !done.GetIncomplete() {
		t.Errorf("%v", done)
	}
	if c.has(goes.id()) {
		t.Error("a sign-in that was shown is left")
	}
	if !c.has(stays.id()) || !c.hasChain(sidOf(rtStays)) || !c.hasChain(since) || !c.has(fresh.id()) || !c.hasChain(agent) {
		t.Error("something that was not shown ended")
	}
	if c.count(sessiond.ActionSessionEnd, "incomplete") != 1 {
		t.Errorf("record = %s", c.text(sessiond.ActionSessionEnd))
	}
	if done := c.mustConfirmEnd(c.mustPrepareEnd().GetHandle()); done.GetLeft() != 0 || done.GetSignInsEnded() != 2 || done.GetApplicationsEnded() != 3 || done.GetAgentSessionsEnded() != 1 {
		t.Errorf("the two steps again: %v", done)
	}
}

// The same for one entry of a list: the sign-in stays whole, and the answer says so.
//
// verifies: REQ-SUBJ-094
func TestOneSignInWithANewApplicationStaysWhole(t *testing.T) {
	c := newConsoles(t)
	theirs, rt := c.another(otherWho)
	list := c.mustList(otherPerson).GetList()
	shown, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 1, List: list})
	if err != nil {
		t.Fatal(err)
	}
	code, params := c.again(theirs.pageBrowser)
	c.redeem(code, params)
	if done := c.mustConfirmEnd(shown.GetHandle()); done.GetLeft() != 1 || !done.GetIncomplete() || done.GetSignInsEnded()+done.GetApplicationsEnded() != 0 {
		t.Errorf("%v", done)
	}
	if !c.has(theirs.id()) || !c.hasChain(sidOf(rt)) {
		t.Error("it ended")
	}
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

// An application whose sign-in is over still renews: it is shown by itself, and ends.
//
// verifies: REQ-SUBJ-093
func TestAnApplicationWithNoSignInIsShownAndEnds(t *testing.T) {
	c := newConsoles(t)
	theirs, rt := c.another(otherWho)
	c.store.remove("browser-session", testTenant, theirs.id())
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
