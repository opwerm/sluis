//go:build sluis_test

package sessiond_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	"sluis.id/actors/session/internal/sessiond"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// The end of a sign-in that was cut off, and two ends of one sign-in at the same time.

// before sets what runs before each write of the store, with its lock held.
func (e *env) before(f func(s *fakeStore, ops []*storev2alpha1.Operation)) {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	e.store.beforeWrite = f
}

// cutOff ends the sign-in that a new list shows first and lets the time run out after the first applications. It gives the list.
func (c *consoles) cutOff() string {
	c.t.Helper()
	list := c.mustList(otherPerson).GetList()
	one, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 1, List: list})
	if err != nil {
		c.t.Fatal(err)
	}
	ctx := &hurried{Context: context.Background()}
	ctx.in(time.Minute)
	c.before(func(_ *fakeStore, ops []*storev2alpha1.Operation) {
		if slices.ContainsFunc(ops, func(o *storev2alpha1.Operation) bool {
			return o.GetVerb() == storev2alpha1.Verb_DELETE && o.GetAddress().GetKind() == "session-chain"
		}) {
			ctx.in(2 * time.Second)
		}
	})
	defer c.before(nil)
	res, err := c.restarted().ConfirmEnd(ctx, ask(c.token, &sessionv2alpha1.ConfirmEndRequest{Person: otherPerson, Handle: one.GetHandle()}))
	if err != nil || !res.Msg.GetIncomplete() || res.Msg.GetSignInsEnded() != 1 {
		c.t.Fatalf("%v %v", res, err)
	}
	return list
}

// An ending that was cut off can be finished: a new list shows the sign-in as ended, with what is left under it and after the live
// ones, and its number takes the two steps again, as the number of the old list does. The command line ends it by its number too.
//
// verifies: REQ-SUBJ-098
func TestAnEndingThatWasCutOffIsListedAndCanBeFinished(t *testing.T) {
	const more = 700 // more than one handle names, so they do not fit a handle one by one
	for _, by := range []string{"the new list", "the old list", "the command line"} {
		t.Run(by, func(t *testing.T) {
			c := newConsoles(t)
			live, liveRT := c.another(otherWho)
			c.clk.advance(time.Second)
			theirs, rt := c.another(otherWho)
			c.copiesOf("session-chain", sidOf(rt), "0", more)
			old := c.cutOff()
			left := len(c.store.ids("session-chain", testTenant)) - 2 // the operator's own and the one of the live sign-in
			if c.has(theirs.id()) || left <= 500 || left >= more {
				t.Fatalf("the sign-in is there: %v, %d left", c.has(theirs.id()), left)
			}

			list := c.mustList(otherPerson)
			if len(list.GetSignIns()) != 2 || list.GetMore() {
				t.Fatalf("%v", list)
			}
			if s := list.GetSignIns()[0]; s.GetEnded() || s.GetApplicationSessions() != 1 || s.GetEndsAt() == nil {
				t.Errorf("the live one: %v", s)
			}
			if s := list.GetSignIns()[1]; !s.GetEnded() || int(s.GetApplicationSessions()) != left || len(s.GetApplications()) != 1 ||
				s.GetApplications()[0].GetClient() != testClient || s.GetStartedAt() == nil || s.GetEndsAt() != nil || s.GetProvedAt() != nil {
				t.Errorf("the ended one: %v", s)
			}
			if f := factsOf(c.lastRecord(sessiond.ActionSessionList)); f["listed"] != float64(2) {
				t.Errorf("%v", f)
			}

			others := 2
			r := &sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 2, List: list.GetList()}
			switch by {
			case "the command line":
				c.operators = operatorsOf(c.env)
				others++
				l := c.mustList(otherPerson)
				done, err := c.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 2, List: l.GetList()})
				if err != nil || done.GetSignInsEnded() != 0 || int(done.GetApplicationsEnded()) != left || done.GetAlreadyEnded() {
					t.Fatalf("%v %v", done, err)
				}
			case "the old list":
				r.Session, r.List = 1, old
				fallthrough
			default:
				p, err := c.prepareEnd(r)
				if err != nil || len(p.GetSignIns()) != 1 || !p.GetSignIns()[0].GetSignIn().GetEnded() || int(p.GetSignIns()[0].GetApplications()) != left ||
					int(p.GetApplicationsEnd()) != left || p.GetApplicationsStay() != 1 || p.GetSignInsStay() != 1 || p.GetMore() {
					t.Fatalf("%v %v", p, err)
				}
				done := c.mustConfirmEnd(p.GetHandle())
				if done.GetSignInsEnded() != 0 || int(done.GetApplicationsEnded()) != left || done.GetApplicationsNotShown() != 0 || done.GetLeft() != 0 || done.GetIncomplete() {
					t.Errorf("%v", done)
				}
				_, err = c.prepareEnd(r)
				wantRefusal(t, "nothing is left", err, connect.CodeNotFound, "session")
			}
			if !c.has(live.id()) || !c.hasChain(sidOf(liveRT)) || len(c.store.ids("session-chain", testTenant)) != others {
				t.Error("not what was left has ended")
			}
			if list := c.mustList(otherPerson); len(list.GetSignIns()) != 1 {
				t.Errorf("%v", list)
			}
		})
	}
}

// A sign-in is shown as ended only when it is gone. After a reading that is not whole each one is looked up, and one that began
// between the readings of the list is found by the second.
//
// verifies: REQ-SUBJ-098
func TestALiveSignInIsNeverShownAsEnded(t *testing.T) {
	t.Run("one that the reading did not reach", func(t *testing.T) {
		c := newConsoles(t)
		gone, _ := c.another(otherWho)
		theirs, _ := c.another(otherWho)
		// They do not open and fill the index before this one.
		c.copiesOf("browser-session", theirs.id(), "!", 1000)
		c.store.remove("browser-session", testTenant, gone.id())
		list := c.mustList(otherPerson)
		if len(list.GetSignIns()) != 1 || !list.GetSignIns()[0].GetEnded() || !list.GetMore() {
			t.Fatalf("%d, more %v", len(list.GetSignIns()), list.GetMore())
		}
		p, err := c.prepareEnd(&sessionv2alpha1.PrepareEndRequest{Person: otherPerson, Session: 1, List: list.GetList()})
		if err != nil {
			t.Fatal(err)
		}
		if c.mustConfirmEnd(p.GetHandle()); !c.has(theirs.id()) || len(c.store.ids("session-chain", testTenant)) != 2 {
			t.Error("the live sign-in ended")
		}
	})
	t.Run("one that began between the readings", func(t *testing.T) {
		c := newConsoles(t)
		theirs, rt := c.another(otherWho)
		bs, ch := key("browser-session", testTenant, theirs.id()), key("session-chain", testTenant, sidOf(rt))
		c.store.mu.Lock()
		session, chain := c.store.items[bs], c.store.items[ch]
		delete(c.store.items, bs)
		delete(c.store.items, ch)
		n := 0
		c.store.afterList = func(s *fakeStore) {
			if n++; n == 1 {
				s.items[bs], s.items[ch] = session, chain
			}
		}
		c.store.mu.Unlock()
		for _, s := range c.mustList(otherPerson).GetSignIns() {
			if s.GetEnded() {
				t.Errorf("%v", s)
			}
		}
		if n < 2 {
			t.Fatalf("%d readings", n)
		}
	})
}

// The list has room for 50 sign-ins, live and ended together, and says that there are more.
//
// verifies: REQ-SUBJ-098
func TestTheListOfEndedSignInsHasABound(t *testing.T) {
	c := newConsoles(t)
	_, rt := c.another(otherWho)
	sid := sidOf(rt)
	c.copiesOf("session-chain", sid, "0", 60)
	for i := range 60 {
		c.store.change("session-chain", testTenant, fmt.Sprintf("0%0*d", len(sid)-1, i), func(b []byte) []byte {
			m := protoOf(t, b, &sessionv2alpha1.SessionChain{})
			m.BrowserSession = fmt.Sprintf("gone%d", i)
			return mustMarshal(t, m)
		})
	}
	list := c.mustList(otherPerson)
	if n := len(list.GetSignIns()); n != 50 || !list.GetMore() || list.GetSignIns()[0].GetEnded() || !list.GetSignIns()[49].GetEnded() {
		t.Errorf("%d, more %v", n, list.GetMore())
	}
}

// Of two ends of one sign-in at the same time one says that it ended it. A sign-in that is used while it ends still ends.
//
// verifies: REQ-SUBJ-094
func TestOneSignInIsEndedOnce(t *testing.T) {
	ends := map[string]func(c *consoles) uint32{
		"the console": func(c *consoles) uint32 {
			return c.mustConfirmEnd(c.mustPrepareOne(false).GetHandle()).GetSignInsEnded()
		},
		"one": func(c *consoles) uint32 {
			c.operators = operatorsOf(c.env)
			done, err := c.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 1, List: c.mustList(otherPerson).GetList()})
			if err != nil {
				c.t.Fatal(err)
			}
			return done.GetSignInsEnded()
		},
		"all": func(c *consoles) uint32 {
			c.operators = operatorsOf(c.env)
			done, err := c.endAll(otherPerson)
			if err != nil {
				c.t.Fatal(err)
			}
			return done.GetSignInsEnded()
		},
	}
	for name, end := range ends {
		for what, w := range map[string]struct {
			do   func(s *fakeStore, a *typev2alpha1.Address, n int)
			want uint32
		}{
			"another call ends it first": {func(s *fakeStore, a *typev2alpha1.Address, _ int) {
				delete(s.items, key(a.GetKind(), a.GetTenant(), a.GetId()))
			}, 0},
			"it is used once": {func(s *fakeStore, a *typev2alpha1.Address, n int) {
				if n == 1 {
					s.touchLocked(a)
				}
			}, 1},
			"it is used all the time": {func(s *fakeStore, a *typev2alpha1.Address, _ int) { s.touchLocked(a) }, 1},
		} {
			t.Run(name+": "+what, func(t *testing.T) {
				c := newConsoles(t)
				theirs, _ := c.another(otherWho)
				n := 0
				c.before(func(s *fakeStore, ops []*storev2alpha1.Operation) {
					if deletesSession(ops) {
						n++
						w.do(s, ops[0].GetAddress(), n)
					}
				})
				if got := end(c); got != w.want || n == 0 || c.has(theirs.id()) {
					t.Errorf("sign_ins_ended %d, want %d; %d deletes, there: %v", got, w.want, n, c.has(theirs.id()))
				}
			})
		}
	}
}

// whileRedeeming runs end once, between the checks of a redemption and the write of its session. It gives how often it ran.
func (e *env) whileRedeeming(end func()) *int {
	n := 0
	e.before(func(s *fakeStore, ops []*storev2alpha1.Operation) {
		if n > 0 || !slices.ContainsFunc(ops, func(o *storev2alpha1.Operation) bool {
			return o.GetVerb() == storev2alpha1.Verb_CREATE && o.GetAddress().GetKind() == "session-chain"
		}) {
			return
		}
		n++
		s.mu.Unlock()
		defer s.mu.Lock()
		end()
	})
	return &n
}

// A sign-in that ends while a code of it is being redeemed ends the session that the redemption was making: the application, the
// device or the console gets the answer of a sign-in that has ended, and no token. The ending counts what it found, and a client
// that never heard of the session is owed no logout token of it.
//
// verifies: REQ-SESS-072
func TestASignInThatEndsDuringARedemptionLeavesNoApplication(t *testing.T) {
	signedOut := func(t *testing.T, e *env, ran *int) {
		t.Helper()
		if got := e.lastRecord("session.token")["status_code"]; *ran != 1 || got != "signed_out" {
			t.Errorf("the ending ran %d times, the record says %v", *ran, got)
		}
	}
	t.Run("the console ends it", func(t *testing.T) {
		c := newConsoles(t)
		theirs, _ := c.another(otherWho)
		handle := c.mustPrepareEnd().GetHandle()
		code, p := c.again(theirs.pageBrowser)
		var done *sessionv2alpha1.ConfirmEndResponse
		ran := c.whileRedeeming(func() { done = c.mustConfirmEnd(handle) })
		assertOAuth(t, c.env.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
		signedOut(t, c.env, ran)
		if done.GetApplicationsEnded() != 1 || done.GetLeft() != 0 || done.GetIncomplete() {
			t.Errorf("%v", done)
		}
		// The operator's own session is left, and the one application that the ending found is told.
		if ids := c.store.ids("session-chain", testTenant); !slices.Equal(ids, []string{c.sid()}) || len(c.notices()) != 1 {
			t.Errorf("sessions %v, notices %v", ids, c.notices())
		}
	})
	t.Run("the person signs out", func(t *testing.T) {
		e := newEnv(t, nil)
		browser, _ := e.signedInWithToken("alice")
		code, p := e.again(browser)
		browser.signOutPage()
		ran := e.whileRedeeming(func() { e.wantPage(browser.signOut(), http.StatusOK, "signed-out") })
		assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
		signedOut(t, e, ran)
		if n := e.store.count("session-chain", testTenant); n != 0 || len(e.notices()) != 1 {
			t.Errorf("%d sessions, notices %v", n, e.notices())
		}
		// The code is spent, and a replay finds nothing to end.
		assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
	})
	t.Run("a device that the person approved", func(t *testing.T) {
		e := pageEnv(t)
		p := e.signedIn()
		dc, uc := e.deviceCodes(testClient)
		e.wantPage(p.get(), http.StatusOK, "device-code")
		e.wantPage(p.lookup(uc), http.StatusOK, "device-confirm")
		e.wantPage(p.decide("approve"), http.StatusOK, "device-approved")
		p.signOutPage()
		ran := e.whileRedeeming(func() { e.wantPage(p.signOut(), http.StatusOK, "signed-out") })
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
		signedOut(t, e, ran)
		if n := e.store.count("session-chain", testTenant); n != 0 {
			t.Errorf("%d sessions", n)
		}
	})
	t.Run("a sign-in at the console", func(t *testing.T) {
		c := newConsoles(t)
		upstream, r, p := c.browser.ask(atConsole)
		code := location(t, r).Query().Get("code")
		if upstream || code == "" {
			t.Fatal("the session did not answer")
		}
		c.browser.signOutPage()
		ran := c.whileRedeeming(func() { c.wantPage(c.browser.signOut(), http.StatusOK, "signed-out") })
		cookie, err := c.redeemAtConsole(code, p)
		wantRefusal(t, "the sign-in", err, connect.CodePermissionDenied, "sign_in")
		signedOut(t, c.env, ran)
		if n := c.store.count("session-chain", testTenant); n != 0 || cookie != "" {
			t.Errorf("%d sessions, the cookie %q", n, cookie)
		}
	})
}

// A session that a sign-out did not reach is the second net: its first renewal is refused, ends it, and tells the application of the
// sign-out as the others were told.
//
// verifies: REQ-SESS-009
func TestAnApplicationThatASignOutMissedIsToldAtItsFirstRenewal(t *testing.T) {
	c := newConsoles(t)
	theirs, rt := c.another(otherWho)
	c.store.change("browser-session", testTenant, theirs.id(), nil)
	if !c.hasChain(sidOf(rt)) || slices.Contains(c.notices(), sidOf(rt)) {
		t.Fatal("the application is not left")
	}
	assertOAuth(t, c.env.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")
	if c.hasChain(sidOf(rt)) || !slices.Contains(c.notices(), sidOf(rt)) {
		t.Errorf("the chain is there: %v, notices %v", c.hasChain(sidOf(rt)), c.notices())
	}
}
