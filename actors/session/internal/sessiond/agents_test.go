//go:build sluis_test

package sessiond_test

import (
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
)

// These tests seed their agent sessions, with what a test needs of each: a chain of a sign-in is given the class, the
// client, the resource and the consent of one. A really issued one is in agent_token_test.go.

const (
	agentApp   = "agent-app"
	mailServer = "mail-server"
	mailURI    = "https://mail.example.test/mcp"
	readText   = "Read your mail"
	sendText   = `Send mail as you & delete <drafts>`
)

// declareAgents puts an agent client, which wants to be told of an end at logoutURI, and a resource client with two scopes.
func (e *env) declareAgents(logoutURI string) {
	e.store.put("installation-client", "", agentApp, &configv2alpha1.InstallationClient{
		Id: agentApp, Kind: "public", SessionClass: "agent", DisplayName: "Example assistant",
		Redirects: []string{"http://127.0.0.1/callback"}, BackchannelLogoutUri: logoutURI,
	})
	e.store.put("installation-client", "", mailServer, &configv2alpha1.InstallationClient{
		Id: mailServer, Kind: "exchange",
		Resources: []*configv2alpha1.ClientResource{{
			Uri: mailURI, DisplayName: "Example mail", Agents: true,
			Scopes: []*configv2alpha1.ResourceScope{{Name: "mail.read", Text: readText}, {Name: "mail.send", Text: sendText, Changes: true}},
		}},
	})
}

// seedAgent makes one more chain under the browser and turns it into an agent session. It returns the sid and the refresh
// token.
func (e *env) seedAgent(p *sessionsTab, mutate ...func(*sessionv2alpha1.SessionChain)) (sid, refresh string) {
	e.t.Helper()
	code, params := e.again(p.pageBrowser)
	_, all := e.redeem(code, params)
	refresh = all["refresh_token"].(string)
	sid, _, _ = strings.Cut(refresh, ".")
	e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
		c := protoOf(e.t, b, &sessionv2alpha1.SessionChain{})
		c.Class, c.ClientId, c.BrowserSession = "agent", agentApp, ""
		c.Resource, c.ResourceClient, c.Scope = mailURI, mailServer, "openid offline_access mail.read mail.send"
		c.EndsAt = timestamppb.New(e.clk.now().Add(30 * 24 * time.Hour))
		c.Consent = &sessionv2alpha1.AgentConsent{ConsentedAt: timestamppb.New(e.clk.now()), ChangingScopes: []string{"mail.send"}}
		for _, m := range mutate {
			m(c)
		}
		out, err := proto.Marshal(c)
		if err != nil {
			e.t.Fatal(err)
		}
		return out
	})
	return sid, refresh
}

// copies puts n more chains like the one of sid, of the same person.
func (e *env) copies(sid string, n int) {
	e.t.Helper()
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	from := e.store.items[key("session-chain", testTenant, sid)]
	for i := range n {
		c := *from
		c.indexes = maps.Clone(from.indexes)
		e.store.items[key("session-chain", testTenant, fmt.Sprintf("%026d", i))] = &c
	}
}

func (e *env) hasChain(sid string) bool {
	_, _, ok := e.store.raw("session-chain", testTenant, sid)
	return ok
}

// noSecretsOfAgents says that no audit record holds a scope, a text of one, the resource's URI or an account.
func (e *env) noSecretsOfAgents(accounts ...string) {
	e.t.Helper()
	all := string(mustJSON(e.records()))
	for _, v := range append([]string{"mail.read", "mail.send", readText, "mail.example.test"}, accounts...) {
		if strings.Contains(all, v) {
			e.t.Errorf("an audit record holds %q", v)
		}
	}
}

// The page lists each agent session with what the declarations say of it, marks what is not declared any more and what
// changes something, escapes it all, and holds no script and no id.
//
// verifies: REQ-SESS-034
func TestTheSessionsPageListsTheAgentSessions(t *testing.T) {
	e := newEnv(t, nil)
	e.declareAgents("")
	mine, _ := e.another("alice")

	r := mine.open()
	if page := string(r.GetBody()); !strings.Contains(page, `data-sluis-agents="none"`) || strings.Contains(page, `data-sluis-agent="true"`) {
		t.Fatalf("with no agent: %s", page)
	}

	older, _ := e.seedAgent(mine, func(c *sessionv2alpha1.SessionChain) {
		c.ClientId, c.Resource, c.Scope = "gone-app", "https://old.example.test/", "old.scope"
		c.Consent = nil
	})
	e.clk.advance(time.Hour)
	newer, _ := e.seedAgent(mine, func(c *sessionv2alpha1.SessionChain) { c.Scope += " mail.archive" })
	over, _ := e.seedAgent(mine, func(c *sessionv2alpha1.SessionChain) { c.EndsAt = timestamppb.New(e.clk.now()) })

	writes, records := len(e.store.writes), len(e.records())
	r = mine.open()
	e.wantPage(r, http.StatusOK, "sessions")
	page := string(r.GetBody())
	if len(e.store.writes) != writes || len(e.records()) != records {
		t.Error("looking wrote or was audited")
	}
	if n := strings.Count(page, `data-sluis-agent="true"`); n != 2 {
		t.Fatalf("%d agent sessions\n%s", n, page)
	}
	first := page[strings.Index(page, `data-sluis-agent="true"`):]
	first, second, _ := strings.Cut(first, "</li>")
	for _, want := range []string{
		"Example assistant</h3>", "<dd>Example mail</dd>", readText + "</dd>",
		`Send mail as you &amp; delete &lt;drafts&gt; <strong data-sluis-changes="true">(changes things)</strong>`,
		`mail.archive <em data-sluis-undeclared="true">(no longer declared)</em>`,
		`value="a0"`, "<dt>Since</dt>", "<dt>Last used</dt>", "<dt>Until</dt>", ">4 Dec 2026</time>",
	} {
		if !strings.Contains(first, want) {
			t.Errorf("the newer agent lacks %q\n%s", want, first)
		}
	}
	for _, not := range []string{"openid", "offline_access", "<drafts>", "<script"} {
		if strings.Contains(page, not) {
			t.Errorf("the page holds %q", not)
		}
	}
	const mark = ` <em data-sluis-undeclared="true">(no longer declared)</em>`
	for _, want := range []string{"gone-app" + mark, mailServer + mark, "old.scope" + mark, `value="a1"`} {
		if !strings.Contains(second, want) {
			t.Errorf("the older agent lacks %q\n%s", want, second)
		}
	}
	if !strings.Contains(page, "Signing out does not end an agent") {
		t.Error("the page does not say that signing out keeps agents")
	}
	for _, id := range []string{older, newer, over} {
		if strings.Contains(page, id) {
			t.Error("a sid stands in the page")
		}
	}
	// An agent session is no application of a sign-in.
	if strings.Contains(page, agentApp+", last renewed") {
		t.Error("an agent is listed as an application")
	}
}

// Signing this browser out, ending another sign-in and signing out everywhere keep the person's agent sessions.
//
// verifies: REQ-SESS-029
func TestSigningOutKeepsTheAgentSessions(t *testing.T) {
	for name, signOut := range map[string]func(e *env, mine, other *sessionsTab){
		"sign out": func(e *env, mine, _ *sessionsTab) {
			e.wantPage(mine.signOutPage(), http.StatusOK, "signout")
			e.wantPage(mine.signOut(), http.StatusOK, "signed-out")
		},
		"this browser on the page": func(e *env, mine, _ *sessionsTab) {
			mine.open()
			e.wantPage(mine.press("0"), http.StatusOK, "signed-out")
		},
		"another sign-in": func(e *env, mine, other *sessionsTab) {
			mine.open()
			e.wantPage(mine.press(mine.buttonFor(other)), http.StatusOK, "sessions")
		},
		"everywhere": func(e *env, mine, _ *sessionsTab) {
			mine.open()
			e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
		},
	} {
		t.Run(name, func(t *testing.T) {
			rp := newReceiver(t)
			e := newEnv(t, nil)
			e.declareAgents(rp.uri())
			mine, _ := e.another("alice")
			other, _ := e.another("alice")
			one, _ := e.seedAgent(mine)
			two, _ := e.seedAgent(other)
			signOut(e, mine, other)
			e.deliver()
			if !e.hasChain(one) || !e.hasChain(two) {
				t.Error("an agent session ended")
			}
			if len(rp.requests()) != 0 {
				t.Error("the agent was told of an end")
			}
		})
	}
}

// The person ends one agent session by its button: its chain is gone, so its refresh token is refused, the client is told,
// the other stays, and the record names the client and the number and nothing of what was allowed.
//
// verifies: REQ-SESS-030, REQ-SESS-034
func TestAPersonEndsAnAgentSession(t *testing.T) {
	rp := newReceiver(t)
	e := newEnv(t, nil)
	e.declareAgents(rp.uri())
	mine, rtMine := e.another("alice")
	stays, _ := e.seedAgent(mine)
	e.clk.advance(time.Second)
	goes, rtGoes := e.seedAgent(mine)

	mine.open()
	r := mine.press("a0")
	e.wantPage(r, http.StatusOK, "sessions")
	if page := string(r.GetBody()); !strings.Contains(page, `data-sluis-note="agent-ended"`) || strings.Count(page, `data-sluis-agent="true"`) != 1 {
		t.Errorf("%s", page)
	}
	if e.hasChain(goes) || !e.hasChain(stays) || !e.has(mine.id()) {
		t.Error("the wrong session ended")
	}
	if _, ok := e.refreshes(rtGoes); ok {
		t.Error("the refresh token of the ended agent is taken")
	}
	if _, ok := e.refreshes(rtMine); !ok {
		t.Error("the sign-in ended")
	}
	e.deliver()
	if got := len(rp.requests()); got != 1 {
		t.Errorf("%d logout tokens", got)
	}
	got := e.signoutRecords()
	if len(got) != 1 || !strings.Contains(got[0], `"agent_client":"agent-app"`) || !strings.Contains(got[0], `"agent_sessions_ended":1`) {
		t.Errorf("records %v", got)
	}
	if rec := e.lastRecord(sessiond.ActionChainEnd); factsOf(rec)["reason"] != "consent_revoked" {
		t.Errorf("%v", factsOf(rec))
	}
	e.noSecretsOfAgents("alice")

	for _, bad := range []string{"a", "a01", "a-1", "a7", "b0"} {
		mine.open()
		e.wantPage(mine.press(bad), http.StatusForbidden, "sessions-restart")
	}
	if !e.hasChain(stays) {
		t.Error("the other agent session ended")
	}
}

func TestEndingAnAgentSessionThatIsGone(t *testing.T) {
	e := newEnv(t, nil)
	e.declareAgents("")
	mine, _ := e.another("alice")
	sid, _ := e.seedAgent(mine)
	mine.open()
	e.store.change("session-chain", testTenant, sid, nil)
	r := mine.press("a0")
	e.wantPage(r, http.StatusOK, "sessions")
	if !strings.Contains(string(r.GetBody()), `data-sluis-note="agent-gone"`) {
		t.Errorf("%s", r.GetBody())
	}
}

// Another person's page lists none of the person's agent sessions, and a button ends nothing that is not the person's own
// when it is pressed, or not an agent session.
//
// verifies: REQ-SESS-034
func TestNobodyEndsAnotherPersonsAgent(t *testing.T) {
	e := newEnv(t, nil)
	e.declareAgents("")
	mine, _ := e.another("alice")
	bob, _ := e.another("bob")
	sid, _ := e.seedAgent(mine)
	if page := string(bob.open().GetBody()); strings.Contains(page, `data-sluis-agent="true"`) {
		t.Fatalf("bob sees it: %s", page)
	}
	e.wantPage(bob.press("a0"), http.StatusForbidden, "sessions-restart")

	for name, change := range map[string]func(*sessionv2alpha1.SessionChain){
		"another's now":  func(c *sessionv2alpha1.SessionChain) { c.Subject = "somebody-else" },
		"a person's own": func(c *sessionv2alpha1.SessionChain) { c.Class = "human" },
	} {
		e.clk.advance(time.Second) // so that the newest is the one of a0
		sid, _ := e.seedAgent(mine)
		mine.open()
		before, _, _ := e.store.raw("session-chain", testTenant, sid)
		e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
			c := protoOf(t, b, &sessionv2alpha1.SessionChain{})
			change(c)
			out, err := proto.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			return out
		})
		r := mine.press("a0")
		if !strings.Contains(string(r.GetBody()), `data-sluis-note="agent-not-ended"`) || !e.hasChain(sid) {
			t.Errorf("%s: %s", name, r.GetBody())
		}
		e.store.change("session-chain", testTenant, sid, func([]byte) []byte { return before })
	}
	if !e.hasChain(sid) {
		t.Error("the agent session ended")
	}
}

// A page and an operator's list hold at most 50 agent sessions and say that there are more; ending all ends every one.
//
// verifies: REQ-SESS-056
func TestManyAgentSessionsAreABoundedList(t *testing.T) {
	o := newOperators(t)
	o.declareAgents("")
	mine, _ := o.another(otherWho)
	sid, _ := o.seedAgent(mine)
	o.copies(sid, 120)

	r := mine.open()
	page := string(r.GetBody())
	if n := strings.Count(page, `data-sluis-agent="true"`); n != 50 || !strings.Contains(page, `data-sluis-more="agents"`) {
		t.Errorf("%d agent sessions", n)
	}
	// The sealed list stays below what entry takes of one value of a form.
	if len(mine.list) > 8*1024 {
		t.Errorf("the sealed list is %d bytes", len(mine.list))
	}
	res := o.mustList(otherPerson)
	if len(res.GetAgents()) != 50 || !res.GetMoreAgents() {
		t.Errorf("%d listed, more %v", len(res.GetAgents()), res.GetMoreAgents())
	}
	ended, err := o.endAll(otherPerson)
	if err != nil || ended.GetAgentSessionsEnded() != 121 || ended.GetIncomplete() {
		t.Fatalf("%v %v", ended, err)
	}
	if n := o.store.count("session-chain", testTenant); n != 1 { // the operator's own sign-in
		t.Errorf("%d chains are left", n)
	}
}

// A page with as many sign-ins and agent sessions as it shows still has a sealed list that entry takes as one value of a form.
func TestTheFullestPageFitsAForm(t *testing.T) {
	e := newEnv(t, nil)
	e.declareAgents("")
	mine, _ := e.another(otherWho)
	sid, _ := e.seedAgent(mine)
	e.copies(sid, 60)
	for range 52 {
		mine, _ = e.another(otherWho)
	}
	page := string(mine.open().GetBody())
	if !strings.Contains(page, `data-sluis-more="true"`) || !strings.Contains(page, `data-sluis-more="agents"`) {
		t.Fatal("the page is not full")
	}
	if n := strings.Count(page, `data-sluis-agent="true"`); n != 50 {
		t.Errorf("%d agent sessions", n)
	}
	if len(mine.list) > 8*1024 {
		t.Errorf("the sealed list is %d bytes", len(mine.list))
	}
}

// An operator lists the agent sessions apart from the sign-ins, ends one by its number, and ends all with --all.
//
// verifies: REQ-SESS-056
func TestAnOperatorListsAndEndsAgentSessions(t *testing.T) {
	rp := newReceiver(t)
	o := newOperators(t)
	o.declareAgents(rp.uri())
	mine, rtMine := o.another(otherWho)
	stays, rtStays := o.seedAgent(mine)
	o.clk.advance(time.Second)
	goes, _ := o.seedAgent(mine)

	res := o.mustList(otherPerson)
	if len(res.GetSignIns()) != 1 || len(res.GetSignIns()[0].GetApplications()) != 1 || len(res.GetAgents()) != 2 || res.GetMoreAgents() {
		t.Fatalf("%v", res)
	}
	a := res.GetAgents()[0]
	if a.GetClient() != agentApp || a.GetResourceClient() != mailServer || strings.Join(a.GetScopes(), " ") != "mail.read mail.send" ||
		strings.Join(a.GetChangingScopes(), " ") != "mail.send" || a.GetStartedAt() == nil || a.GetEndsAt() == nil || a.GetRefreshedAt() == nil {
		t.Errorf("%v", a)
	}

	for name, r := range map[string]*sessionsv2alpha1.EndRequest{
		"agent and session": {Person: otherPerson, List: res.GetList(), Agent: 1, Session: 1},
		"agent and all":     {Person: otherPerson, Agent: 1, All: true},
		"agent and no list": {Person: otherPerson, Agent: 1},
		"no such number":    {Person: otherPerson, List: res.GetList(), Agent: 3},
	} {
		if _, err := o.end(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	one := &sessionsv2alpha1.EndRequest{Person: otherPerson, List: res.GetList(), Agent: 1}
	ended, err := o.end(one)
	if err != nil || ended.GetAgentSessionsEnded() != 1 || ended.GetSignInsEnded() != 0 || ended.GetApplicationsEnded() != 0 {
		t.Fatalf("%v %v", ended, err)
	}
	if o.hasChain(goes) || !o.hasChain(stays) || !o.has(mine.id()) {
		t.Error("the wrong session ended")
	}
	facts := factsOf(o.lastRecord(sessiond.ActionSessionEnd))
	if facts["agent_client"] != agentApp || facts["agent_sessions_ended"] != float64(1) || facts["all"] != false {
		t.Errorf("%v", facts)
	}
	if ended, err = o.end(one); err != nil || !ended.GetAlreadyEnded() {
		t.Errorf("again: %v %v", ended, err)
	}
	if _, ok := o.refreshes(rtMine); !ok {
		t.Error("the sign-in ended")
	}

	ended, err = o.endAll(otherPerson)
	if err != nil || ended.GetSignInsEnded() != 1 || ended.GetAgentSessionsEnded() != 1 || ended.GetApplicationsEnded() != 1 {
		t.Fatalf("%v %v", ended, err)
	}
	if o.hasChain(stays) {
		t.Error("an agent session is left")
	}
	if _, ok := o.refreshes(rtStays); ok {
		t.Error("its refresh token is taken")
	}
	o.deliver()
	if got := len(rp.requests()); got != 2 {
		t.Errorf("%d logout tokens", got)
	}
	o.noSecretsOfAgents(otherPerson)
	if got := factsOf(o.lastRecord(sessiond.ActionSessionEnd))["agent_sessions_ended"]; got != float64(1) {
		t.Errorf("agent_sessions_ended = %v", got)
	}
	if got := factsOf(o.lastRecord(sessiond.ActionSessionList))["agents_listed"]; got != float64(2) {
		t.Errorf("agents_listed = %s", strconv.Quote(fmt.Sprint(got)))
	}
}

// A person with agent sessions and no sign-in is ended by --all as well.
func TestEndingAllEndsTheAgentOfAPersonWithNoSignIn(t *testing.T) {
	o := newOperators(t)
	o.declareAgents("")
	mine, _ := o.another(otherWho)
	sid, _ := o.seedAgent(mine)
	mine.open()
	o.wantPage(mine.press("0"), http.StatusOK, "signed-out")
	ended, err := o.endAll(otherPerson)
	if err != nil || ended.GetSignInsEnded() != 0 || ended.GetAgentSessionsEnded() != 1 || o.hasChain(sid) {
		t.Fatalf("%v %v", ended, err)
	}
}
