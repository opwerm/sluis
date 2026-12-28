//go:build sluis_test

package sessiond_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	lifetimekit "sluis.id/kits/go/lifetime"
)

// The settings of agent sessions on the consent page (ADR 0100): who may be asked at all, the dates and the cap.

// leavers writes the declaration of the upstream anew. An empty one is none.
func (e *env) leavers(v string) {
	e.store.change("upstream", "", "workforce", func(b []byte) []byte {
		up := protoOf(e.t, b, &configv2alpha1.Upstream{})
		up.Leavers = v
		out, err := proto.Marshal(up)
		if err != nil {
			e.t.Fatal(err)
		}
		return out
	})
}

// refusedForLeavers holds that the answer sends the client access_denied, that no page was shown and that the record
// gives the reason.
func (e *env) refusedForLeavers(c *consentTab) {
	e.t.Helper()
	if c.pending != "" || c.page.GetStatus() != http.StatusFound || location(e.t, c.page).Query().Get("error") != "access_denied" {
		e.t.Fatalf("not refused: %d %v %s", c.page.GetStatus(), headerOf(c.page, "Location"), c.page.GetBody())
	}
	if rec := e.lastRecord("session.signin"); rec["status_id"] != float64(2) || rec["status_code"] != "leavers" {
		e.t.Errorf("the record: %v", rec)
	}
	if n := e.actionCount("session.consent_show"); n != 0 {
		e.t.Errorf("%d pages", n)
	}
}

// verifies: REQ-SESS-040
func TestAnAgentNeedsAnUpstreamThatDeclaresLeavers(t *testing.T) {
	// A value that this build does not know declares nothing: the loader refuses it, and session does not rely on that.
	for name, declared := range map[string]string{"none": "", "unknown": "scim"} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			e.leavers(declared)
			e.refusedForLeavers(e.show(&browser{e: e}))
			e.nothingMade(name)
		})
	}
}

// verifies: REQ-SESS-040
func TestASignedInBrowserIsHeldToTheUpstreamOfItsAccount(t *testing.T) {
	e := agentEnv(t)
	b := e.shown().browser
	e.leavers("")
	upstream, a := e.start(b, asked(scopeRead, rsURI))
	if upstream {
		t.Fatal("the session was not used")
	}
	if a.GetStatus() != http.StatusFound || location(t, a).Query().Get("error") != "access_denied" {
		t.Fatalf("not refused: %d %s", a.GetStatus(), a.GetBody())
	}
	if rec := e.lastRecord("session.authorize"); rec["status_code"] != "leavers" {
		t.Errorf("the record: %v", rec)
	}
}

// An upstream that is gone, or that cannot be read, is one whose declaration cannot be told.
//
// verifies: REQ-SESS-040
func TestAnUpstreamThatCannotBeToldGetsNoPage(t *testing.T) {
	for name, spoil := range map[string]func(e *env){
		"gone":       func(e *env) { e.store.remove("upstream", "", "workforce") },
		"unreadable": func(e *env) { e.store.putRaw("upstream", "", "workforce", []byte{0xff}) },
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			b := e.shown().browser
			spoil(e)
			p := newAuthorize()
			asked(scopeRead, rsURI)(p.req)
			p.req.SessionCookie = b.session
			res, err := e.client.Authorize(context.Background(), connect.NewRequest(p.req))
			if err == nil && strings.Contains(string(res.Msg.GetBody()), `name="pending"`) {
				t.Errorf("the page was shown: %s", res.Msg.GetBody())
			}
			if n := e.actionCount("session.consent_show"); n != 1 {
				t.Errorf("%d pages were recorded", n)
			}
		})
	}
}

// verifies: REQ-SESS-040
func TestAPasskeyDoesNotAllowAnAgentWithoutLeavers(t *testing.T) {
	e, k, _ := passkeyPerson(t, false)
	e.becomes("agent")
	e.resource(func(*configv2alpha1.InstallationClient) {})
	e.policy.grantNames = []string{testGroup, rsGroup}
	e.policy.decide = noAdmin
	e.clk.advance(time.Hour)
	pg := e.page(marked(asked("openid offline_access "+scopeRead, rsURI)))
	r := e.answer(pg, k.Get(pg.options))
	if got := goesTo(t, r).Query().Get("error"); got != "access_denied" {
		t.Errorf("error %q: %s", got, r.GetBody())
	}
	if rec := e.lastRecord("session.passkey_signin"); rec["status_code"] != "leavers" {
		t.Errorf("the record: %v", rec)
	}
}

// The declaration is read again at the answer of the page.
//
// verifies: REQ-SESS-040
func TestLeaversIsReadAgainAtTheAnswer(t *testing.T) {
	for name, change := range map[string]func(e *env){
		"the declaration is gone": func(e *env) { e.leavers("") },
		"the upstream is gone":    func(e *env) { e.store.remove("upstream", "", "workforce") },
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			tab := e.shown()
			change(e)
			if got := e.toClient(e.consent(tab.post("allow", scopeRead))).Get("error"); got != "access_denied" {
				t.Errorf("error %q", got)
			}
			if rec := e.lastRecord("session.consent_approve"); rec["status_id"] != float64(2) || rec["status_code"] != "leavers" {
				t.Errorf("the record: %v", rec)
			}
			e.nothingMade(name)
		})
	}
}

// lifetimes writes the installation's TokenLifetime anew, changed.
func (e *env) lifetimes(change func(*configv2alpha1.TokenLifetime)) {
	e.store.change("token-lifetime", "", "default", func(b []byte) []byte {
		t := protoOf(e.t, b, &configv2alpha1.TokenLifetime{})
		change(t)
		out, err := proto.Marshal(t)
		if err != nil {
			e.t.Fatal(err)
		}
		return out
	})
}

func TestThePageTakesItsDatesFromTheSettings(t *testing.T) {
	for _, c := range []struct {
		name        string
		session     time.Duration
		idle        time.Duration
		lasts       time.Duration
		unusedWords string
	}{
		{"unset", 0, 0, 30 * 24 * time.Hour, "14 days"},
		{"set", 7 * 24 * time.Hour, 48 * time.Hour, 7 * 24 * time.Hour, "2 days"},
		{"in hours", 36 * time.Hour, 90 * time.Minute, 36 * time.Hour, "90 minutes"},
		{"one day", 24 * time.Hour, 24 * time.Hour, 24 * time.Hour, "1 day"},
		// The loader refuses both: session cuts them too.
		{"above the maximum", 365 * 24 * time.Hour, 200 * 24 * time.Hour, 90 * 24 * time.Hour, "90 days"},
		{"unused longer than it lasts", 2 * 24 * time.Hour, 0, 2 * 24 * time.Hour, "2 days"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := agentEnv(t)
			e.lifetimes(func(l *configv2alpha1.TokenLifetime) {
				if c.session != 0 {
					l.AgentSessionAbsolute = durationpb.New(c.session)
				}
				if c.idle != 0 {
					l.AgentRefreshIdle = durationpb.New(c.idle)
				}
			})
			body := string(e.shown().page.GetBody())
			until := e.clk.now().Add(c.lasts).UTC().Format(time.RFC3339)
			if !strings.Contains(body, `datetime="`+until+`"`) || !strings.Contains(body, "does not use it for "+c.unusedWords+".") {
				t.Errorf("want %s and %s: %s", until, c.unusedWords, body)
			}
		})
	}
}

// Unset, the settings are the ones of kits/go/lifetime, which a test there holds to the file that store@ and signer are
// held to as well.
func TestTheUnsetAgentLifetimesAreTheSharedOnes(t *testing.T) {
	e := agentEnv(t)
	l, err := e.cfg.Lifetimes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if l.AgentAccessToken != lifetimekit.AgentAccess || l.AgentSession != lifetimekit.AgentSession || l.AgentIdle != lifetimekit.AgentIdle {
		t.Errorf("%+v", l)
	}
	e.lifetimes(func(t *configv2alpha1.TokenLifetime) {
		t.AgentAccessToken, t.AgentSessionAbsolute = durationpb.New(2*time.Hour), durationpb.New(10*time.Minute)
	})
	if l, err = e.cfg.Lifetimes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.AgentAccessToken != 10*time.Minute || l.AgentSession != 10*time.Minute || l.AgentIdle != 10*time.Minute {
		t.Errorf("%+v", l)
	}
}

// agentSessions is an environment in which the person holds n agent sessions of the agent client at the resource it asks
// for, changed by the test.
func agentSessions(t *testing.T, n int, mutate ...func(e *env, c *sessionv2alpha1.SessionChain)) *env {
	t.Helper()
	e := agentEnv(t)
	e.becomes("")
	p, _ := e.signedInWithToken("alice")
	e.declareAgents("")
	sid, _ := e.seedAgent(&sessionsTab{pageBrowser: p}, func(c *sessionv2alpha1.SessionChain) {
		c.ClientId, c.Resource, c.ResourceClient = testClient, rsURI, rsClient
		c.RefreshedAt = timestamppb.New(e.clk.now())
		for _, m := range mutate {
			m(e, c)
		}
	})
	e.copies(sid, n-1)
	e.becomes("agent")
	e.mfa("alice", 0)
	return e
}

func (e *env) capPage(c *consentTab) {
	e.t.Helper()
	e.wantPage(c.page, http.StatusForbidden, "agent-cap")
	body := string(c.page.GetBody())
	if c.pending != "" || len(headerOf(c.page, "Location")) != 0 || strings.Contains(body, "<form") || strings.Contains(body, "127.0.0.1") {
		e.t.Errorf("more than a page: %v %s", headerOf(c.page, "Location"), body)
	}
	if !strings.Contains(body, `href="`+testIssuer+`/sessions"`) || !strings.Contains(body, "Example agent") || !strings.Contains(body, rsURI) {
		e.t.Errorf("no link to the sign-ins: %s", body)
	}
	if c.session == "" {
		e.t.Error("the person is not signed in, and the page of the sign-ins needs it")
	}
	if rec := e.lastRecord("session.consent_show"); rec["status_id"] != float64(2) || rec["status_code"] != "session_cap" {
		e.t.Errorf("the record: %v", rec)
	}
}

// boundaryCap writes the cap of the boundary anew.
func (e *env) boundaryCap(n uint32) {
	e.store.change("boundary", "", "default", func(b []byte) []byte {
		v := protoOf(e.t, b, &configv2alpha1.Boundary{})
		v.AgentSessionsPerClient = n
		out, err := proto.Marshal(v)
		if err != nil {
			e.t.Fatal(err)
		}
		return out
	})
}

// This is the check before the page only: the one that holds under concurrent answers comes with the session.
//
// verifies: REQ-SESS-032
func TestAPersonAtTheCapGetsNoConsentPage(t *testing.T) {
	for _, c := range []struct {
		name string
		cap  uint32
		live int
		full bool
	}{
		{"under the default", 0, 4, false},
		{"at the default", 0, 5, true},
		{"under a set cap", 2, 1, false},
		{"at a set cap", 2, 2, true},
		{"under the maximum, set higher", 25, 19, false},
		{"at the maximum, set higher", 25, 20, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := agentSessions(t, c.live)
			e.boundaryCap(c.cap)
			tab := e.show(&browser{e: e})
			if c.full {
				e.capPage(tab)
				return
			}
			e.wantPage(tab.page, http.StatusOK, "agent-consent")
		})
	}
}

func TestWhatCountsTowardsTheCap(t *testing.T) {
	for _, c := range []struct {
		name   string
		full   bool
		mutate func(e *env, c *sessionv2alpha1.SessionChain)
	}{
		{"live", true, func(*env, *sessionv2alpha1.SessionChain) {}},
		{"never refreshed", true, func(_ *env, c *sessionv2alpha1.SessionChain) { c.RefreshedAt = nil }},
		{"used a moment before the limit", true, func(e *env, c *sessionv2alpha1.SessionChain) {
			c.RefreshedAt = timestamppb.New(e.clk.now().Add(-lifetimekit.AgentIdle + time.Second))
		}},
		{"unused", false, func(e *env, c *sessionv2alpha1.SessionChain) {
			c.RefreshedAt = timestamppb.New(e.clk.now().Add(-lifetimekit.AgentIdle))
		}},
		{"expired", false, func(e *env, c *sessionv2alpha1.SessionChain) { c.EndsAt = timestamppb.New(e.clk.now()) }},
		{"of another client", false, func(_ *env, c *sessionv2alpha1.SessionChain) { c.ClientId = agentApp }},
		{"at another resource of the same server", false, func(_ *env, c *sessionv2alpha1.SessionChain) { c.Resource = rsAdminURI }},
		{"at another server", false, func(_ *env, c *sessionv2alpha1.SessionChain) { c.Resource, c.ResourceClient = mailURI, mailServer }},
		{"a person's own", false, func(_ *env, c *sessionv2alpha1.SessionChain) { c.Class = "" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := agentSessions(t, 5, c.mutate)
			tab := e.show(&browser{e: e})
			if c.full {
				e.capPage(tab)
				return
			}
			e.wantPage(tab.page, http.StatusOK, "agent-consent")
		})
	}
}
