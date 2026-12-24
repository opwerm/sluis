package sessiond_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/opwerm/sluis/v2/actors/session/internal/sessiond"
	policyv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/type/v2alpha1"
)

// signOutPage is GET /signout of this browser.
func (p *pageBrowser) signOutPage() *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.SignOutPage(context.Background(), connect.NewRequest(&sessionv2alpha1.SignOutPageRequest{SessionCookie: p.session}))
	if err != nil {
		p.e.t.Fatalf("SignOutPage: %v", err)
	}
	return p.took(res.Msg)
}

// signOut is POST /signout with what the browser holds.
func (p *pageBrowser) signOut() *typev2alpha1.HttpReply {
	p.e.t.Helper()
	res, err := p.e.client.SignOut(context.Background(), connect.NewRequest(&sessionv2alpha1.SignOutRequest{
		Csrf: p.csrf, FormCookie: p.form, SessionCookie: p.session,
	}))
	if err != nil {
		p.e.t.Fatalf("SignOut: %v", err)
	}
	return p.took(res.Msg)
}

// again is a code that the browser's session answers, with no visit to the upstream.
func (e *env) again(p *pageBrowser) (string, authorizeParams) {
	e.t.Helper()
	upstream, r, params := p.ask()
	code := location(e.t, r).Query().Get("code")
	if upstream || code == "" {
		e.t.Fatalf("the session did not answer: %s", location(e.t, r))
	}
	return code, params
}

// setClass changes the class of a stored chain and nothing else of the item.
func (e *env) setClass(sid, class string) {
	e.t.Helper()
	e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
		c := protoOf(e.t, b, &sessionv2alpha1.SessionChain{})
		c.Class = class
		out, err := proto.Marshal(c)
		if err != nil {
			e.t.Fatal(err)
		}
		return out
	})
}

// change replaces the value of a stored item and keeps its index and version; a nil function removes the item.
func (f *fakeStore) change(kind, tenant, id string, to func([]byte) []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := key(kind, tenant, id)
	if to == nil {
		delete(f.items, k)
		return
	}
	f.items[k].value = to(f.items[k].value)
}

// signedInWithToken is a browser that signed in at the test client and redeemed the code, with the refresh token.
func (e *env) signedInWithToken(who string) (*pageBrowser, string) {
	e.t.Helper()
	e.says(who, acrMFA, 0)
	p := &pageBrowser{browser: &browser{e: e}}
	code, params := p.signIn()
	_, all := e.redeem(code, params)
	return p, all["refresh_token"].(string)
}

func (e *env) refreshes(token string) (next string, ok bool) {
	e.t.Helper()
	r := e.token(refreshRequest(token))
	if r.GetStatus() != http.StatusOK {
		assertOAuth(e.t, r, http.StatusBadRequest, "invalid_grant")
		return "", false
	}
	return body(e.t, r)["refresh_token"].(string), true
}

// Sign-out deletes the browser session, ends the chains under it and takes the cookie's entry: the refresh token is refused,
// the old cookie answers no authorization, and the audit log says so.
//
// verifies: REQ-SESS-057
func TestSignOutEndsTheBrowserSessionAndItsChains(t *testing.T) {
	e := newEnv(t, nil)
	p, first := e.signedInWithToken("alice")
	code, params := e.again(p) // a second chain of the same browser session
	_, all := e.redeem(code, params)
	second := all["refresh_token"].(string)
	// A rotation keeps the chain findable.
	first, ok := e.refreshes(first)
	if !ok {
		t.Fatal("the refresh before sign-out failed")
	}
	cookie, id := p.session, p.id()

	page := p.signOutPage()
	e.wantPage(page, http.StatusOK, "signout")
	e.wantPage(p.signOut(), http.StatusOK, "signed-out")

	if _, _, ok := e.store.raw("browser-session", testTenant, id); ok {
		t.Error("the browser session is still there")
	}
	if n := e.store.count("session-chain", testTenant); n != 0 {
		t.Errorf("%d chains are left", n)
	}
	if p.session != "" {
		t.Errorf("the cookie still holds %d entries", len(p.entries()))
	}
	for _, rt := range []string{first, second} {
		if _, ok := e.refreshes(rt); ok {
			t.Error("a refresh token of an ended chain is taken")
		}
	}
	// The old cookie, presented again, is no session.
	old := &browser{e: e, session: cookie}
	if upstream, r, _ := old.ask(); !upstream {
		t.Errorf("the old cookie was admitted: %s", location(t, r))
	}
	var seen bool
	for _, c := range e.eventCodes() {
		seen = seen || c == sessiond.ActionSignout
	}
	if !seen {
		t.Errorf("no %s in %v", sessiond.ActionSignout, e.eventCodes())
	}
}

// A sign-out ends what its own browser session began and nothing else: not another person's chains, not the person's sign-in
// in another browser, and not a chain that is no human session.
//
// verifies: REQ-SESS-057
func TestSignOutEndsNothingOfAnotherSession(t *testing.T) {
	e := newEnv(t, nil)
	alice, mine := e.signedInWithToken("alice")
	_, elsewhere := e.signedInWithToken("alice")
	bob, his := e.signedInWithToken("bob")

	// An agent chain under alice's browser session: no code makes one yet, so the class of a chain is changed in the store.
	code, params := e.again(alice)
	_, all := e.redeem(code, params)
	agent := all["refresh_token"].(string)
	sid, _, _ := strings.Cut(agent, ".")
	e.setClass(sid, "agent")

	alice.signOutPage()
	// Bob's form does not sign alice out, nor does alice's form with bob's session.
	bob.signOutPage()
	crossed := &pageBrowser{browser: &browser{e: e, session: alice.session}, form: bob.form, csrf: bob.csrf}
	e.wantPage(crossed.signOut(), http.StatusForbidden, "signout-restart")
	if _, ok := e.refreshes(mine); !ok {
		t.Fatal("another browser's form ended a session")
	}

	alice.signOutPage()
	e.wantPage(alice.signOut(), http.StatusOK, "signed-out")
	for name, rt := range map[string]string{"the other browser": elsewhere, "bob": his} {
		if _, ok := e.refreshes(rt); !ok {
			t.Errorf("%s was signed out", name)
		}
	}
	if _, _, ok := e.store.raw("session-chain", testTenant, sid); !ok {
		t.Error("the agent chain was ended")
	}
}

// A post is believed only with the form cookie and the token of the sign-out page, for the session the page was shown to.
func TestSignOutNeedsTheFormThatWasShown(t *testing.T) {
	for name, change := range map[string]func(*env, *pageBrowser){
		"no page":        func(_ *env, p *pageBrowser) { p.csrf, p.form = "", "" },
		"no token":       func(_ *env, p *pageBrowser) { p.csrf = "" },
		"another token":  func(_ *env, p *pageBrowser) { p.csrf += "x" },
		"no form cookie": func(_ *env, p *pageBrowser) { p.form = "" },
		"no session":     func(_ *env, p *pageBrowser) { p.session = "" },
		"an old form":    func(e *env, p *pageBrowser) { e.clk.advance(5 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			p, rt := e.signedInWithToken("alice")
			id := p.id()
			e.wantPage(p.signOutPage(), http.StatusOK, "signout")
			change(e, p)
			e.wantPage(p.signOut(), http.StatusForbidden, "signout-restart")
			if _, _, ok := e.store.raw("browser-session", testTenant, id); !ok {
				t.Error("the session was ended")
			}
			if _, ok := e.refreshes(rt); !ok {
				t.Error("the chain was ended")
			}
		})
	}
}

// The GET changes nothing, and a browser with no session gets no form.
func TestTheSignOutPageEndsNothing(t *testing.T) {
	e := newEnv(t, nil)
	none := &pageBrowser{browser: &browser{e: e}}
	e.wantPage(none.signOutPage(), http.StatusOK, "signout-none")
	if none.csrf != "" || none.form != "" {
		t.Error("a browser with no session got a form")
	}
	p, rt := e.signedInWithToken("alice")
	writes := len(e.store.writes)
	p.signOutPage()
	if len(e.store.writes) != writes {
		t.Error("the page wrote")
	}
	if _, ok := e.refreshes(rt); !ok {
		t.Error("the chain was ended")
	}
}

// A code that was issued before the sign-out and redeemed after it gives no tokens, and a chain that the sign-out did not
// reach is ended at its next refresh.
func TestASignedOutSessionBeginsAndRenewsNothing(t *testing.T) {
	t.Run("a code", func(t *testing.T) {
		e := newEnv(t, nil)
		p, _ := e.signedInWithToken("alice")
		code, params := e.again(p)
		p.signOutPage()
		e.wantPage(p.signOut(), http.StatusOK, "signed-out")
		assertOAuth(t, e.token(codeRequest(code, params)), http.StatusBadRequest, "invalid_grant")
		if n := e.store.count("session-chain", testTenant); n != 0 {
			t.Errorf("%d chains", n)
		}
	})
	t.Run("a chain that was missed", func(t *testing.T) {
		e := newEnv(t, nil)
		p, rt := e.signedInWithToken("alice")
		e.store.change("browser-session", testTenant, p.id(), nil)
		if _, ok := e.refreshes(rt); ok {
			t.Error("a chain without its browser session was renewed")
		}
		if n := e.store.count("session-chain", testTenant); n != 0 {
			t.Errorf("%d chains", n)
		}
	})
}

// Where policy gives no grant, as for a held person, nothing is deleted and the page does not say the sessions ended; the
// browser forgets the session all the same.
func TestSignOutWithoutAGrantSaysSo(t *testing.T) {
	e := newEnv(t, nil)
	p, _ := e.signedInWithToken("alice")
	id := p.id()
	p.signOutPage()
	e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
	}
	e.wantPage(p.signOut(), http.StatusServiceUnavailable, "signout-failed")
	if _, _, ok := e.store.raw("browser-session", testTenant, id); !ok {
		t.Error("the session was deleted without a grant")
	}
	if p.session != "" {
		t.Error("the cookie still holds the session")
	}
}

// A device that was approved in the browser session is signed out with it: the chain it redeemed is ended, and an approval
// that was not redeemed yet gives nothing.
//
// verifies: REQ-SESS-057
func TestSignOutEndsWhatADeviceWasApprovedFor(t *testing.T) {
	approve := func(e *env, p *pageBrowser) (deviceCode string) {
		e.t.Helper()
		dc, uc := e.deviceCodes(testClient)
		e.wantPage(p.get(), http.StatusOK, "device-code")
		e.wantPage(p.lookup(uc), http.StatusOK, "device-confirm")
		e.wantPage(p.decide("approve"), http.StatusOK, "device-approved")
		return dc
	}
	t.Run("redeemed", func(t *testing.T) {
		e := pageEnv(t)
		p := e.signedIn()
		r := e.poll(approve(e, p))
		if r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
		rt := body(t, r)["refresh_token"].(string)
		p.signOutPage()
		e.wantPage(p.signOut(), http.StatusOK, "signed-out")
		if _, ok := e.refreshes(rt); ok {
			t.Error("the device's refresh token is taken after sign-out")
		}
	})
	t.Run("not redeemed yet", func(t *testing.T) {
		e := pageEnv(t)
		p := e.signedIn()
		dc := approve(e, p)
		p.signOutPage()
		e.wantPage(p.signOut(), http.StatusOK, "signed-out")
		assertOAuth(t, e.poll(dc), http.StatusBadRequest, "invalid_grant")
		if n := e.store.count("session-chain", testTenant); n != 0 {
			t.Errorf("%d chains", n)
		}
	})
}
