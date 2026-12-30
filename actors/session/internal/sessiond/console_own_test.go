//go:build sluis_test

package sessiond_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// What the console asks beside the token and the two steps: who the operator is, the end of their sign-in, one person, the names of
// programs, and how long a token works on.

const (
	opalName  = "Opal Ørsted"
	opalEmail = "opal@example.test"
)

func (c *consoles) operator(cookie string) (*sessionv2alpha1.OperatorResponse, error) {
	res, err := c.console.Operator(context.Background(), connect.NewRequest(&sessionv2alpha1.OperatorRequest{Cookie: cookie}))
	if err != nil {
		return nil, err
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		c.t.Error("who the operator is may be cached")
	}
	return res.Msg, nil
}

func (c *consoles) mustOperator() *sessionv2alpha1.OperatorResponse {
	c.t.Helper()
	res, err := c.operator(c.cookie)
	if err != nil {
		c.t.Fatalf("Operator: %v", err)
	}
	return res
}

func (c *consoles) signOut(cookie string) *sessionv2alpha1.ConsoleSignOutResponse {
	c.t.Helper()
	res, err := c.console.ConsoleSignOut(context.Background(), connect.NewRequest(&sessionv2alpha1.ConsoleSignOutRequest{Cookie: cookie}))
	if err != nil {
		c.t.Fatalf("ConsoleSignOut: %v", err)
	}
	return res.Msg
}

func (c *consoles) person(account string) (*personsv2alpha1.KnownPerson, error) {
	res, err := c.console.GetPerson(context.Background(), ask(c.token, &sessionv2alpha1.GetPersonRequest{Person: account}))
	if err != nil {
		return nil, err
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		c.t.Error("a person may be cached")
	}
	return res.Msg.GetPerson(), nil
}

func (c *consoles) mustPerson(account string) *personsv2alpha1.KnownPerson {
	c.t.Helper()
	p, err := c.person(account)
	if err != nil {
		c.t.Fatalf("GetPerson: %v", err)
	}
	return p
}

// keeps puts a name of the person subject, as a sign-in at the upstream does.
func (e *env) keeps(subject string, n *sessionv2alpha1.PersonName) {
	e.t.Helper()
	raw, err := e.key.sealForTest("data", &typev2alpha1.Address{Kind: "person-name", Tenant: testTenant, Id: subject}, n)
	if err != nil {
		e.t.Fatal(err)
	}
	e.store.putRaw("person-name", testTenant, subject, raw)
}

// ---- who the operator is ---------------------------------------------------------------------------------------------------

// The console learns who its operator is from the cookie: the accounts of the sign-in, the kept name, and the times that a page needs.
// It is a look at oneself: no record, and the name goes nowhere else.
//
// verifies: REQ-SUBJ-099, REQ-SUBJ-086
func TestTheConsoleSaysWhoTheOperatorIs(t *testing.T) {
	c := newConsoles(t)
	chain := c.chainOf(c.sid())
	c.keeps(chain.GetSubject(), &sessionv2alpha1.PersonName{Account: "workforce/" + operatorWho, Name: opalName, Email: opalEmail})
	c.clk.advance(20 * time.Minute)
	records, signed := len(c.records()), len(c.signer.requests())
	var res *sessionv2alpha1.OperatorResponse
	_, raw := logLines(t, func() { res = c.mustOperator() })

	auth, refreshed := chain.GetAuthTime().AsTime(), chain.GetRefreshedAt().AsTime()
	if !slices.Equal(res.GetAccounts(), []string{"workforce/" + operatorWho}) || res.GetName() != opalName || res.GetEmail() != opalEmail {
		t.Errorf("%v", res)
	}
	// It ends by the idle limit of 8 hours, which is shorter than the 12 of the sign-in; the 15 minutes have passed and are said all the same.
	if !res.GetProvedAt().AsTime().Equal(auth) || !res.GetFreshUntil().AsTime().Equal(auth.Add(15*time.Minute)) ||
		!res.GetEndsAt().AsTime().Equal(refreshed.Add(8*time.Hour)) {
		t.Errorf("proved %v, fresh until %v, ends %v", res.GetProvedAt().AsTime(), res.GetFreshUntil().AsTime(), res.GetEndsAt().AsTime())
	}
	if len(c.records()) != records || len(c.signer.requests()) != signed {
		t.Error("a look at oneself wrote a record or signed a token")
	}
	reqs := c.policy.requests()
	last := reqs[len(reqs)-1]
	if last.GetAction() != "token.issue" || last.GetClient().GetId() != consoleClient || !slices.Equal(last.GetGrantKeyOps(), []string{"open"}) || len(last.GetGrantStoreVerbs()) != 0 {
		t.Errorf("policy was asked %v", last)
	}
	for _, r := range reqs {
		raw += r.String()
	}
	if strings.Contains(raw, opalName) || strings.Contains(raw, opalEmail) {
		t.Error("a log line or a question to policy holds the name")
	}
	// The end is the one at which the cookie stops working.
	c.clk.advance(res.GetEndsAt().AsTime().Sub(c.clk.now()) - time.Second)
	c.mustOperator()
	c.clk.advance(time.Second)
	_, err := c.operator(c.cookie)
	wantRefusal(t, "at the end", err, connect.CodeUnauthenticated, "cookie")
}

// The end is that of the sign-in when it comes before the idle limit.
//
// verifies: REQ-SUBJ-099
func TestTheSignInAtTheConsoleEndsAtItsAbsoluteLimit(t *testing.T) {
	c := newConsoles(t)
	ends := c.clk.now().Add(time.Hour)
	c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.EndsAt = timestamppb.New(ends) })
	if got := c.mustOperator().GetEndsAt().AsTime(); !got.Equal(ends) {
		t.Errorf("ends %v, want %v", got, ends)
	}
}

// What is not known is left out: a name that nothing is kept of or that cannot be read, and a time that nobody stated or that cannot
// be right.
//
// verifies: REQ-SUBJ-099
func TestTheConsoleSaysNotMoreOfTheOperatorThanIsKnown(t *testing.T) {
	c := newConsoles(t)
	subject := c.chainOf(c.sid()).GetSubject()
	c.store.remove("person-name", testTenant, subject)
	if res := c.mustOperator(); res.GetName() != "" || res.GetEmail() != "" || len(res.GetAccounts()) != 1 {
		t.Errorf("with no name kept: %v", res)
	}
	c.store.putRaw("person-name", testTenant, subject, []byte{1})
	if res := c.mustOperator(); res.GetName() != "" || len(res.GetAccounts()) != 1 {
		t.Errorf("with one that cannot be read: %v", res)
	}
	c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.AuthTime = nil })
	if res := c.mustOperator(); res.ProvedAt != nil || res.FreshUntil != nil {
		t.Errorf("with no time: %v", res)
	}
	for ahead, fresh := range map[time.Duration]bool{10 * time.Second: true, 11 * time.Second: false} {
		c.editChain(c.sid(), func(s *sessionv2alpha1.SessionChain) { s.AuthTime = timestamppb.New(c.clk.now().Add(ahead)) })
		if res := c.mustOperator(); res.ProvedAt == nil || (res.FreshUntil != nil) != fresh {
			t.Errorf("%v ahead: %v", ahead, res)
		}
	}
}

// ---- the end of the sign-in at the console ----------------------------------------------------------------------------------

// Signing out of the console ends its own session and nothing else: the browser stays signed in at sluis, with its programs. The
// cookie and the token that is out stop working. It needs neither a new sign-in nor a second factor.
//
// verifies: REQ-SESS-073
func TestASignOutAtTheConsoleEndsItsSessionAlone(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	code, params := c.again(c.browser.pageBrowser)
	_, all := c.redeem(code, params)
	app := sidOf(all["refresh_token"].(string))
	sid := c.sid()
	c.editChain(sid, func(s *sessionv2alpha1.SessionChain) { s.Amr = []string{"pwd"} })
	c.clk.advance(3 * time.Hour)

	if res := c.signOut(c.cookie); res.GetNotEnded() {
		t.Fatal("not ended")
	}
	if c.hasChain(sid) || !c.hasChain(app) || !c.has(c.browser.id()) {
		t.Errorf("the console's session is there: %v, the other one: %v, the browser's sign-in: %v", c.hasChain(sid), c.hasChain(app), c.has(c.browser.id()))
	}
	if f := factsOf(c.lastRecord(sessiond.ActionSignout)); f["chains_ended"] != float64(1) || c.count(sessiond.ActionSignout, "") != 1 || userOf(c.lastRecord(sessiond.ActionSignout)) == "" {
		t.Errorf("record = %s", c.text(sessiond.ActionSignout))
	}
	if f := factsOf(c.lastRecord(sessiond.ActionChainEnd)); f["reason"] != "signed_out" || f["sid"] != sid {
		t.Errorf("record = %s", c.text(sessiond.ActionChainEnd))
	}
	if n := len(c.store.ids("logout-delivery", "")); n != 0 {
		t.Errorf("%d notices, and the console asked for the end itself", n)
	}
	_, err := c.tokenOf(c.cookie)
	wantRefusal(t, "the cookie", err, connect.CodeUnauthenticated, "cookie")
	c.fresh()
	_, err = c.list(otherPerson)
	wantRefusal(t, "a token that was out", err, connect.CodeUnauthenticated, "token")
	// Again it is ended already, and recorded once.
	if res := c.signOut(c.cookie); res.GetNotEnded() || c.count(sessiond.ActionSignout, "") != 1 {
		t.Errorf("a second time: %v", res)
	}
}

// A cookie that is none of this console, or that names another session, ends nothing, and is told nothing.
//
// verifies: REQ-SESS-073
func TestASignOutAtTheConsoleEndsNothingElse(t *testing.T) {
	c := newConsoles(t)
	claims := tokenClaimsOf(t, c.token)
	good := func() *sessionv2alpha1.ConsoleCookie {
		return &sessionv2alpha1.ConsoleCookie{
			ClientId: consoleClient, Host: "console.example.test", Tenant: testTenant, Sid: claims["sid"].(string), Subject: claims["sub"].(string),
		}
	}
	with := func(f func(*sessionv2alpha1.ConsoleCookie)) string {
		m := good()
		f(m)
		return c.sealedAs("console-cookie", m)
	}
	_, rt := c.another(operatorWho)
	_, unmarked := c.another(operatorWho)
	c.editChain(sidOf(unmarked), func(s *sessionv2alpha1.SessionChain) { s.ClientId = consoleClient })
	c.editChain(sidOf(rt), func(s *sessionv2alpha1.SessionChain) { s.Console = true }) // of a client that was the console before
	before := c.store.ids("session-chain", testTenant)
	for name, cookie := range map[string]string{
		"none":                       "",
		"altered":                    altered(c.cookie),
		"sealed for a list":          c.sealedAs("session-list", good()),
		"of another host":            with(func(m *sessionv2alpha1.ConsoleCookie) { m.Host = "other.example.test" }),
		"of another operator":        with(func(m *sessionv2alpha1.ConsoleCookie) { m.Subject = "somebody" }),
		"of a chain not there":       with(func(m *sessionv2alpha1.ConsoleCookie) { m.Sid = strings.Repeat("a", 26) }),
		"of another client's chain":  with(func(m *sessionv2alpha1.ConsoleCookie) { m.Sid = sidOf(rt) }),
		"of one not made at console": with(func(m *sessionv2alpha1.ConsoleCookie) { m.Sid = sidOf(unmarked) }),
	} {
		if res := c.signOut(cookie); res.GetNotEnded() {
			t.Errorf("%s: %v", name, res)
		}
		if got := c.store.ids("session-chain", testTenant); !slices.Equal(got, before) {
			t.Fatalf("%s: something ended", name)
		}
	}
	// The one that the others differ from does end it.
	if c.signOut(c.sealedAs("console-cookie", good())); c.hasChain(claims["sid"].(string)) {
		t.Error("the good one ends nothing")
	}
}

// An operator who is held signs out like anybody else. Where policy gives a held person no grant, which store@ needs for the end, the
// answer says that the sign-in is there, and the refusal is recorded; it gives no token.
//
// verifies: REQ-SESS-073
func TestAHeldOperatorSignsOutOfTheConsole(t *testing.T) {
	c := newConsoles(t)
	sid := c.sid()
	c.placeHoldOn(sid)
	if res := c.signOut(c.cookie); !res.GetNotEnded() || !c.hasChain(sid) {
		t.Errorf("with no grant: %v, the session is there: %v", res, c.hasChain(sid))
	}
	if c.count(sessiond.ActionSignout, "held") != 1 {
		t.Errorf("record = %s", c.text(sessiond.ActionSignout))
	}
	_, err := c.tokenOf(c.cookie)
	wantRefusal(t, "the cookie", err, connect.CodePermissionDenied, "rule")

	c.policy.decide = nil // allows everything, a held person too
	if res := c.signOut(c.cookie); res.GetNotEnded() || c.hasChain(sid) {
		t.Errorf("with a grant: %v, the session is there: %v", res, c.hasChain(sid))
	}
}

// ---- one person ------------------------------------------------------------------------------------------------------------

// One person by account is the entry of the list, with the right of the list, and recorded as a look at that person: the record names
// them by pseudonyms, and policy is asked about everybody and not told whom.
//
// verifies: REQ-SUBJ-100, REQ-SUBJ-086
func TestTheConsoleShowsOnePerson(t *testing.T) {
	c := newConsoles(t)
	c.another("quinn")
	subject := c.subjectOf(otherWho)
	seen := c.clk.now()
	c.keeps(subject, &sessionv2alpha1.PersonName{Account: otherPerson, Name: patName, Email: patEmail, SeenAt: timestamppb.New(seen)})
	// A look needs no fresh sign-in.
	c.clk.advance(time.Hour)
	c.token = c.mustToken(c.cookie)

	var p *personsv2alpha1.KnownPerson
	_, raw := logLines(t, func() { p = c.mustPerson(otherPerson) })
	if p.GetPerson() != otherPerson || p.GetName() != patName || p.GetEmail() != patEmail || !p.GetSeenAt().AsTime().Equal(seen) || p.GetHeld() {
		t.Errorf("%v", p)
	}
	r := c.lastRecord(sessiond.ActionPersonList)
	f := factsOf(r)
	if f["person_account"] == nil || f["person"] == nil || f["listed"] != float64(1) || f["unnamed"] != float64(0) || f["unreadable"] != float64(0) || userOf(r) == "" || r["policy"] == nil {
		t.Errorf("record = %s", c.text(sessiond.ActionPersonList))
	}
	reqs := c.policy.requests()
	last := reqs[len(reqs)-1]
	if last.GetAction() != "person.list" || last.GetResource().GetType() != "Boundary" {
		t.Errorf("policy was asked %v", last)
	}
	raw += last.String() + c.text(sessiond.ActionPersonList)
	for _, secret := range []string{patName, "Pérez", patEmail, otherPerson} {
		if strings.Contains(raw, secret) {
			t.Errorf("a log line, the record or a question to policy holds %q", secret)
		}
	}
	// A look at the whole list names nobody in its record.
	if _, err := c.persons.ListPeople(context.Background(), ask(c.token, &personsv2alpha1.ListPeopleRequest{})); err != nil {
		t.Fatal(err)
	}
	if f := factsOf(c.lastRecord(sessiond.ActionPersonList)); f["person_account"] != nil || f["person"] != nil {
		t.Errorf("the record of the list = %s", c.text(sessiond.ActionPersonList))
	}
	// The operator is a person like any other.
	if p := c.mustPerson("workforce/" + operatorWho); p.GetPerson() != "workforce/"+operatorWho {
		t.Errorf("%v", p)
	}
}

// Of somebody of whom nothing is kept, or whose entry cannot be read, the answer is the account, and whether they are held.
//
// verifies: REQ-SUBJ-100
func TestAPersonOfWhomNothingIsKeptIsTheirAccount(t *testing.T) {
	c := newConsoles(t)
	_, rt := c.another(otherWho)
	subject := c.chainOf(sidOf(rt)).GetSubject()
	c.keeps(subject, &sessionv2alpha1.PersonName{Account: otherPerson, Name: patName})
	for count, change := range map[string]func(){
		"unnamed":    func() { c.store.remove("person-name", testTenant, subject) },
		"unreadable": func() { c.store.putRaw("person-name", testTenant, subject, []byte{1}) },
	} {
		change()
		if p := c.mustPerson(otherPerson); p.GetPerson() != otherPerson || p.GetName() != "" || p.SeenAt != nil || p.GetHeld() {
			t.Errorf("%s: %v", count, p)
		}
		if f := factsOf(c.lastRecord(sessiond.ActionPersonList)); f[count] != float64(1) || f["listed"] != float64(0) {
			t.Errorf("%s: record = %s", count, c.text(sessiond.ActionPersonList))
		}
	}
	c.placeHoldOn(sidOf(rt))
	if p := c.mustPerson(otherPerson); !p.GetHeld() || p.GetPerson() != otherPerson {
		t.Errorf("held: %v", p)
	}
}

// Who may not read the list learns nothing of one person either, and not whether there is one. Only whoever may is told that nobody
// has the account. Nothing is answered without its record, and only the console may ask.
//
// verifies: REQ-SUBJ-100
func TestOnePersonIsShownOnlyByPolicyAndWithARecord(t *testing.T) {
	c := newConsoles(t)
	c.another(otherWho)
	const nobody = "workforce/nobody"

	_, err := c.person(nobody)
	wantRefusal(t, "nobody", err, connect.CodeNotFound, "person")
	for _, malformed := range []string{"", "workforce", "/pat", "workforce/", "workforce/" + strings.Repeat("a", 256)} {
		_, err = c.person(malformed)
		wantRefusal(t, "malformed", err, connect.CodeInvalidArgument, "person")
	}

	c.policy.decide = denyAction("person.list")
	for _, account := range []string{otherPerson, nobody} {
		_, err = c.person(account)
		wantRefusal(t, account+" without the right", err, connect.CodePermissionDenied, "rule")
		if f := factsOf(c.lastRecord(sessiond.ActionPersonList)); f["person_account"] == nil || f["person"] != nil {
			t.Errorf("record = %s", c.text(sessiond.ActionPersonList))
		}
	}
	c.policy.decide = denyHeld

	mine := c.token
	c.token = operatorsOf(c.env).token
	_, err = c.person(otherPerson)
	wantRefusal(t, "a token of the command line", err, connect.CodePermissionDenied, "client")
	c.token = mine

	c.transport.mu.Lock()
	c.transport.err = refusal.New(connect.CodeUnavailable, "transport", "down")
	c.transport.mu.Unlock()
	if p, err := c.person(otherPerson); err == nil {
		t.Errorf("answered without a record: %v", p)
	}
}

// ---- names -----------------------------------------------------------------------------------------------------------------

// named gives the test client a name, and declares the agents with theirs. The agent wants to be told of an end, so there is a notice
// for it.
func (e *env) named() {
	e.declareAgents("https://agent.example.com/logout")
	e.store.change("installation-client", "", testClient, func(b []byte) []byte {
		cl := protoOf(e.t, b, &configv2alpha1.InstallationClient{})
		cl.DisplayName = "Example notes"
		return mustMarshal(e.t, cl)
	})
}

// A list, the first step of an ending and the notices name the programs and say what an agent may do in the words of the configuration
// of now.
//
// verifies: REQ-SESS-074
func TestProgramsAndPermissionsHaveTheirNames(t *testing.T) {
	c := newConsoles(t)
	c.named()
	p, _ := c.another(otherWho)
	c.seedAgent(p, func(s *sessionv2alpha1.SessionChain) { s.Scope = "mail.send gone.scope mail.read" })
	check := func(what string, app *sessionsv2alpha1.Application, agent *sessionsv2alpha1.AgentSession) {
		t.Helper()
		if app.GetClient() != testClient || app.GetName() != "Example notes" {
			t.Errorf("%s: the application is %v", what, app)
		}
		if agent.GetName() != "Example assistant" || agent.GetResourceName() != "Example mail" ||
			!slices.Equal(agent.GetScopes(), []string{"mail.send", "gone.scope", "mail.read"}) || !slices.Equal(agent.GetScopeTexts(), []string{sendText, "", readText}) {
			t.Errorf("%s: the agent is %v", what, agent)
		}
	}
	l := c.mustList(otherPerson)
	check("List", l.GetSignIns()[0].GetApplications()[0], l.GetAgents()[0])
	shown := c.mustPrepareEnd()
	check("PrepareEnd", shown.GetSignIns()[0].GetSignIn().GetApplications()[0], shown.GetAgents()[0])
	c.mustConfirmEnd(shown.GetHandle())
	names := map[string]string{}
	for _, e := range c.mustLogouts(otherPerson).GetLogouts() {
		names[e.GetClient()] = e.GetName()
	}
	if len(names) != 2 || names[testClient] != "Example notes" || names[agentApp] != "Example assistant" {
		t.Errorf("the notices are of %v", names)
	}
}

// What the configuration does not say any more, or what cannot be read, has no name, and the list is answered all the same.
//
// verifies: REQ-SESS-074
func TestAListIsAnsweredWithoutTheNames(t *testing.T) {
	for name, lose := range map[string]func(*consoles){
		"not declared any more": func(c *consoles) {
			for _, id := range []string{testClient, agentApp, mailServer} {
				c.store.remove("installation-client", "", id)
			}
		},
		"not to be read": func(c *consoles) {
			c.store.mu.Lock()
			c.store.failGet = testClient
			c.store.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			c.named()
			p, _ := c.another(otherWho)
			c.seedAgent(p)
			lose(c)
			l := c.mustList(otherPerson)
			if len(l.GetSignIns()) != 1 || len(l.GetAgents()) != 1 {
				t.Fatalf("%v", l)
			}
			app, agent := l.GetSignIns()[0].GetApplications()[0], l.GetAgents()[0]
			if app.GetClient() != testClient || app.GetName() != "" || agent.GetClient() != agentApp || agent.GetName() != "" || agent.GetResourceName() != "" ||
				!slices.Equal(agent.GetScopeTexts(), []string{"", ""}) {
				t.Errorf("%v, %v", app, agent)
			}
		})
	}
}

// ---- how long a token works on ---------------------------------------------------------------------------------------------

// The first step says how long a token that is out already works at most: the longest of what ends, by the lifetimes of now, and never
// more than an hour.
//
// verifies: REQ-SESS-075
func TestTheFirstStepSaysHowLongATokenWorksOn(t *testing.T) {
	minutes := func(id, access, agent int) func(*options) {
		return func(o *options) {
			o.lifetime.IdToken, o.lifetime.AccessToken = durationpb.New(time.Duration(id)*time.Minute), durationpb.New(time.Duration(access)*time.Minute)
			o.lifetime.AgentAccessToken = durationpb.New(time.Duration(agent) * time.Minute)
		}
	}
	for name, x := range map[string]struct {
		change               func(*options)
		signIn, agent, whole time.Duration
	}{
		"the access token is the longest": {minutes(5, 20, 10), 20 * time.Minute, 10 * time.Minute, 20 * time.Minute},
		"the ID token is the longest":     {minutes(25, 20, 10), 25 * time.Minute, 10 * time.Minute, 25 * time.Minute},
		"the agent's is the longest":      {minutes(5, 20, 40), 20 * time.Minute, 40 * time.Minute, 40 * time.Minute},
		"more than an hour is an hour":    {minutes(5, 600, 10), time.Hour, 10 * time.Minute, time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			c := consoleEnv(t, x.change)
			c.enter(operatorWho, 0)
			c.comes(otherWho, patName, patEmail)
			if res := c.mustPrepareEnd(); len(res.GetSignIns()) != 1 || res.GetTokensWorkFor().AsDuration() != x.signIn {
				t.Errorf("a sign-in with no application: %v", res.GetTokensWorkFor().AsDuration())
			}
			p, _ := c.another(otherWho)
			c.seedAgent(p)
			if got := c.mustPrepareEnd().GetTokensWorkFor().AsDuration(); got != x.whole {
				t.Errorf("everything: %v, want %v", got, x.whole)
			}
			if got := c.mustPrepareOne(false).GetTokensWorkFor().AsDuration(); got != x.signIn {
				t.Errorf("one sign-in: %v, want %v", got, x.signIn)
			}
			if got := c.mustPrepareOne(true).GetTokensWorkFor().AsDuration(); got != x.agent {
				t.Errorf("one agent: %v, want %v", got, x.agent)
			}
			c.mustConfirmEnd(c.mustPrepareEnd().GetHandle())
			if res := c.mustPrepareEnd(); res.TokensWorkFor != nil {
				t.Errorf("nothing ends: %v", res.GetTokensWorkFor().AsDuration())
			}
		})
	}
}

// ---- the size of the list --------------------------------------------------------------------------------------------------

// A page gets the list as JSON in one reply of at most 1 MiB. 1000 people with the longest texts fit; when quotation marks double them,
// or many are held, the list says that there are more.
//
// verifies: REQ-SUBJ-101
func TestTheListOfPeopleFitsAReply(t *testing.T) {
	const reply = 1 << 20
	for name, x := range map[string]struct {
		letter    string
		held, all bool
	}{
		"the longest texts":            {"a", false, true},
		"what JSON escapes":            {`"`, false, false},
		"what JSON escapes, backslash": {`\`, false, false},
		"everybody is held":            {"a", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsoles(t)
			for _, id := range c.store.ids("person-name", testTenant) { // of those who signed in for this test
				c.store.remove("person-name", testTenant, id)
			}
			text := strings.Repeat(x.letter, 256)
			for i := range 1000 {
				id := "0" + strings.Repeat("a", 21) + string([]byte{byte('a' + i/676), byte('a' + i/26%26), byte('a' + i%26), 'a'})
				c.keeps(id, &sessionv2alpha1.PersonName{
					Account: "workforce/" + text[10:], Name: text, Email: text,
					SeenAt: timestamppb.New(c.clk.now().Add(time.Duration(i)*time.Second + 123456789)),
				})
				if x.held {
					c.store.putRaw("person-hold", testTenant, id, []byte{1})
				}
			}
			c.policy.decide = nil
			// With no deadline, however long the machine needs for 1000 names.
			res, err := c.svc.ListPeople(context.Background(), ask(c.token, &personsv2alpha1.ListPeopleRequest{}))
			if err != nil {
				t.Fatal(err)
			}
			b, err := protojson.Marshal(res.Msg)
			if err != nil {
				t.Fatal(err)
			}
			n := len(res.Msg.GetPeople())
			size := len(b) + 64*n
			if x.held {
				size += n << 10
			}
			t.Logf("%d people, %d bytes for a page", n, size)
			if size > reply || res.Msg.GetMore() == x.all || (n == 1000) != x.all || n == 0 {
				t.Errorf("%d people, %d bytes, more: %v", n, size, res.Msg.GetMore())
			}
			if f := factsOf(c.lastRecord(sessiond.ActionPersonList)); f["listed"] != float64(n) {
				t.Errorf("%d people, and the record says %v", n, f["listed"])
			}
		})
	}
}

// The other way round, a sign-out of the browser ends the session at the console too, as that of every program.
//
// verifies: REQ-SESS-073
func TestASignOutInTheBrowserEndsTheSessionAtTheConsole(t *testing.T) {
	c := newConsoles(t)
	c.browser.signOutPage()
	if r := c.browser.signOut(); r.GetStatus() != http.StatusOK && r.GetStatus() != http.StatusFound {
		t.Fatalf("sign-out: %d %s", r.GetStatus(), r.GetBody())
	}
	if res := c.signOut(c.cookie); res.GetNotEnded() {
		t.Error("the console is told that it did not end")
	}
	c.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) { return denyAll(r) }
	if res := c.signOut(c.cookie); res.GetNotEnded() {
		t.Error("and with a policy that refuses everything as well")
	}
}
