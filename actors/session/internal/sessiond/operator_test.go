//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/actors/session/internal/sessiond"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
)

const (
	operatorWho = "opal"
	otherWho    = "pat"
	otherPerson = "workforce/" + otherWho
)

// operators is an env with an operator who is signed in and the token they exchanged for the audience `sessions`.
type operators struct {
	*env
	browser *sessionsTab // the operator's own
	token   string
}

func newOperators(t *testing.T) *operators {
	t.Helper()
	return operatorsOf(newEnv(t, nil))
}

func operatorsOf(e *env) *operators {
	e.t.Helper()
	o := &operators{env: e}
	e.says(operatorWho, acrMFA, 0)
	p := &pageBrowser{browser: &browser{e: e}}
	code, params := p.signIn()
	_, all := e.redeem(code, params)
	o.browser = e.tab(p)
	o.token = e.resign(all["access_token"].(string), "at+jwt", func(c map[string]any) { c["aud"] = "sessions" })
	e.clk.advance(time.Second)
	return o
}

func ask[T any](token string, m *T) *connect.Request[T] {
	r := connect.NewRequest(m)
	if token != "" {
		r.Header().Set("Authorization", bearerOf(token))
	}
	return r
}

func (o *operators) list(person string) (*sessionsv2alpha1.ListResponse, error) {
	res, err := o.sessions.List(context.Background(), ask(o.token, &sessionsv2alpha1.ListRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (o *operators) mustList(person string) *sessionsv2alpha1.ListResponse {
	o.t.Helper()
	res, err := o.list(person)
	if err != nil {
		o.t.Fatalf("List: %v", err)
	}
	return res
}

func (o *operators) end(r *sessionsv2alpha1.EndRequest) (*sessionsv2alpha1.EndResponse, error) {
	res, err := o.sessions.End(context.Background(), ask(o.token, r))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (o *operators) endAll(person string) (*sessionsv2alpha1.EndResponse, error) {
	return o.end(&sessionsv2alpha1.EndRequest{Person: person, All: true})
}

// ownList is the sealed list of the operator's own page.
func (o *operators) ownList() string {
	o.browser.open()
	return o.browser.list
}

// refusalOf is the Connect code of a refusal and its closed word.
func refusalOf(t *testing.T, err error) (connect.Code, string) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("no refusal: %v", err)
	}
	word, _ := refusal.Reason(err)
	return ce.Code(), word
}

func (e *env) text(action string) string {
	e.t.Helper()
	b, err := json.Marshal(e.lastRecord(action))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func userOf(r map[string]any) string {
	u, _ := r["user"].(map[string]any)
	uid, _ := u["uid"].(string)
	return uid
}

func factsOf(r map[string]any) map[string]any {
	u, _ := r["unmapped"].(map[string]any)
	s, _ := u["sluis"].(map[string]any)
	return s
}

func denyAll(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
}

// verifies: REQ-SESS-006
func TestAnOperatorListsThePersonsSignIns(t *testing.T) {
	o := newOperators(t)
	first, _ := o.another(otherWho)
	second, _ := o.another(otherWho)

	res := o.mustList(otherPerson)
	if len(res.GetSignIns()) != 2 || res.GetList() == "" || res.GetMore() || res.GetMoreApplications() || res.GetUnreadable() {
		t.Fatalf("list = %v", res)
	}
	newer, older := res.GetSignIns()[0], res.GetSignIns()[1]
	if !newer.GetStartedAt().AsTime().After(older.GetStartedAt().AsTime()) {
		t.Errorf("not the newest first: %v", res)
	}
	for _, s := range res.GetSignIns() {
		if len(s.GetApplications()) != 1 || s.GetApplications()[0].GetClient() != testClient || s.GetPasskey() ||
			s.GetProvedAt() == nil || !s.GetEndsAt().AsTime().After(s.GetStartedAt().AsTime()) {
			t.Errorf("sign-in = %v", s)
		}
	}
	// No id of a session is in the answer.
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first.id(), second.id()} {
		if strings.Contains(string(raw), id) {
			t.Error("the answer holds the id of a session")
		}
	}

	// The record names the operator as its user and the other person by pseudonyms, never by a value.
	r := o.lastRecord(sessiond.ActionSessionList)
	facts := factsOf(r)
	if userOf(r) == "" || facts["person"] == nil || facts["person_account"] == nil || facts["person"] == userOf(r) ||
		facts["listed"] != float64(2) || r["status_id"] != float64(1) || r["policy"] == nil {
		t.Errorf("record = %s", o.text(sessiond.ActionSessionList))
	}
	if s := o.text(sessiond.ActionSessionList); strings.Contains(s, otherPerson) || strings.Contains(s, operatorWho) {
		t.Errorf("the record holds an account: %s", s)
	}
	reqs := o.policy.requests()
	last := reqs[len(reqs)-1]
	if last.GetAction() != "session.list" || last.GetResource().GetType() != "Account" || last.GetResource().GetId() != otherPerson ||
		!slices.Equal(last.GetPerson().GetAccounts(), []string{"workforce/" + operatorWho}) || last.GetContext().AuthAge == nil || last.GetClient() != nil {
		t.Errorf("policy was asked %v", last)
	}
}

// A read of another person's sign-ins that cannot be recorded is not answered.
//
// verifies: REQ-SESS-006
func TestAListThatCannotBeRecordedIsNotAnswered(t *testing.T) {
	o := newOperators(t)
	o.another(otherWho)
	o.transport.mu.Lock()
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	o.transport.mu.Unlock()
	res, err := o.list(otherPerson)
	if c, word := refusalOf(t, err); res != nil || c != connect.CodeUnavailable || word != "audit" {
		t.Errorf("%v %v %v", res, c, word)
	}
}

// verifies: REQ-SESS-056
func TestAnOperatorEndsOneSignInByTheNumberOfTheList(t *testing.T) {
	o := newOperators(t)
	first, rt1 := o.another(otherWho)
	second, rt2 := o.another(otherWho)
	list := o.mustList(otherPerson)

	// A sign-in that begins after the list takes the first place of a new list, and moves no number of this one.
	third, _ := o.another(otherWho)
	res, err := o.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 2, List: list.GetList()})
	if err != nil || res.GetSignInsEnded() != 1 || res.GetApplicationsEnded() != 1 || res.GetIncomplete() || res.GetAlreadyEnded() {
		t.Fatalf("End: %v %v", res, err)
	}
	if o.has(first.id()) || !o.has(second.id()) || !o.has(third.id()) {
		t.Error("another sign-in than the second of the two that were listed ended")
	}
	assertOAuth(t, o.env.token(refreshRequest(rt1)), http.StatusBadRequest, "invalid_grant")
	if _, ok := o.refreshes(rt2); !ok {
		t.Error("the other sign-in does not refresh")
	}
	// The next authorization request of the browser that was signed out asks for a sign-in.
	if upstream, r, _ := first.ask(); !upstream {
		t.Errorf("the ended browser was answered without a sign-in: %d %s", r.GetStatus(), r.GetBody())
	}
	if upstream, _, _ := second.ask(); upstream {
		t.Error("the browser that was not ended is asked to sign in")
	}

	again, err := o.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 2, List: list.GetList()})
	if err != nil || !again.GetAlreadyEnded() || again.GetSignInsEnded() != 0 {
		t.Errorf("a second time: %v %v", again, err)
	}
	r := o.lastRecord(sessiond.ActionSessionEnd)
	if facts := factsOf(r); userOf(r) == "" || facts["person"] == nil || facts["all"] != false {
		t.Errorf("record = %s", o.text(sessiond.ActionSessionEnd))
	}
}

// verifies: REQ-SESS-056
func TestANumberIsReadOnlyFromTheListItIsOf(t *testing.T) {
	o := newOperators(t)
	b, _ := o.another(otherWho)
	o.another("quinn")
	list := o.mustList(otherPerson)
	others := o.mustList("workforce/quinn")
	for name, r := range map[string]*sessionsv2alpha1.EndRequest{
		"no entry of the number":   {Person: otherPerson, Session: 2, List: list.GetList()},
		"a list of another person": {Person: otherPerson, Session: 1, List: others.GetList()},
		"no list of this service":  {Person: otherPerson, Session: 1, List: "abc.def"},
		"the list of the own page": {Person: otherPerson, Session: 1, List: o.ownList()},
		"altered":                  {Person: otherPerson, Session: 1, List: list.GetList() + "AAAA"},
	} {
		_, err := o.end(r)
		if c, word := refusalOf(t, err); c != connect.CodeFailedPrecondition || word != "list" {
			t.Errorf("%s: %v %v", name, c, word)
		}
	}
	for name, r := range map[string]*sessionsv2alpha1.EndRequest{
		"neither":         {Person: otherPerson},
		"both":            {Person: otherPerson, All: true, Session: 1, List: list.GetList()},
		"a number alone":  {Person: otherPerson, Session: 1},
		"a list alone":    {Person: otherPerson, List: list.GetList()},
		"all with a list": {Person: otherPerson, All: true, List: list.GetList()},
	} {
		_, err := o.end(r)
		if c, _ := refusalOf(t, err); c != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, c)
		}
	}
	if !o.has(b.id()) {
		t.Fatal("a refused call ended a sign-in")
	}
	// A list works for a short time.
	o.clk.advance(11 * time.Minute)
	o.token = o.resign(o.token, "at+jwt", func(c map[string]any) {
		c["iat"], c["nbf"], c["exp"] = o.clk.now().Unix(), o.clk.now().Unix(), o.clk.now().Add(time.Minute).Unix()
	})
	_, err := o.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 1, List: list.GetList()})
	if c, word := refusalOf(t, err); c != connect.CodeFailedPrecondition || word != "list" {
		t.Errorf("an old list: %v %v", c, word)
	}
}

// Ending everything ends the browser sessions and the chains, and tells the applications that registered a logout address.
//
// verifies: REQ-SESS-056
func TestAnOperatorEndsEverySignIn(t *testing.T) {
	rp := newReceiver(t)
	o := operatorsOf(backchannelEnv(t, rp.uri()))
	first, rt1 := o.another(otherWho)
	second, rt2 := o.another(otherWho)
	res, err := o.endAll(otherPerson)
	if err != nil || res.GetSignInsEnded() != 2 || res.GetApplicationsEnded() != 2 || res.GetIncomplete() {
		t.Fatalf("End: %v %v", res, err)
	}
	if o.has(first.id()) || o.has(second.id()) {
		t.Error("a sign-in is left")
	}
	assertOAuth(t, o.env.token(refreshRequest(rt1)), http.StatusBadRequest, "invalid_grant")
	assertOAuth(t, o.env.token(refreshRequest(rt2)), http.StatusBadRequest, "invalid_grant")
	o.deliver()
	if got := len(rp.requests()); got != 2 {
		t.Errorf("%d logout tokens", got)
	}
	r := o.lastRecord(sessiond.ActionSessionEnd)
	if facts := factsOf(r); facts["sessions_ended"] != float64(2) || facts["chains_ended"] != float64(2) || facts["all"] != true {
		t.Errorf("record = %s", o.text(sessiond.ActionSessionEnd))
	}
	// The operator's own sign-in is not the other person's.
	if !o.has(o.browser.id()) {
		t.Error("the operator was signed out")
	}
}

// The grant is the operator's and does not depend on the other person: one who is held, and one whom policy gives no
// client, are listed and ended like anybody.
//
// verifies: REQ-SESS-006, REQ-SESS-056
func TestAHeldPersonAndOneWithNoAccessCanBeEnded(t *testing.T) {
	for name, arrange := range map[string]func(o *operators, subject string){
		"held": func(o *operators, subject string) { o.store.putRaw("person-hold", testTenant, subject, []byte{1}) },
		"no access to any client": func(o *operators, _ string) {
			o.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if r.GetAction() == "token.issue" || r.GetAction() == "token.exchange" {
					return denyAll(r)
				}
				return nil, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOperators(t)
			before := o.store.ids("person", testTenant)
			b, rt := o.another(otherWho)
			var subject string
			for _, id := range o.store.ids("person", testTenant) {
				if !slices.Contains(before, id) {
					subject = id
				}
			}
			arrange(o, subject)
			if n := len(o.mustList(otherPerson).GetSignIns()); n != 1 {
				t.Fatalf("%d sign-ins", n)
			}
			res, err := o.endAll(otherPerson)
			if err != nil || res.GetSignInsEnded() != 1 || res.GetApplicationsEnded() != 1 {
				t.Fatalf("End: %v %v", res, err)
			}
			if o.has(b.id()) {
				t.Error("the sign-in is left")
			}
			assertOAuth(t, o.env.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")
		})
	}
}

// A caller whom policy does not allow learns nothing: the answer is the same for a person, for nobody and for a name of no
// upstream. Only an allowed one learns that there is nobody.
//
// verifies: REQ-SESS-006
func TestOnlyAnAllowedOperatorLearnsThatAnAccountIsNotKnown(t *testing.T) {
	o := newOperators(t)
	b, _ := o.another(otherWho)
	names := []string{otherPerson, "workforce/nobody", "elsewhere/pat", "Work.Force/pat"}
	for _, p := range names[1:] {
		_, err := o.list(p)
		if c, word := refusalOf(t, err); c != connect.CodeNotFound || word != "person" {
			t.Errorf("allowed list, %s: %v %v", p, c, word)
		}
		_, err = o.endAll(p)
		if c, word := refusalOf(t, err); c != connect.CodeNotFound || word != "person" {
			t.Errorf("allowed end, %s: %v %v", p, c, word)
		}
	}
	o.policy.decide = denyAll
	for _, p := range names {
		for action, call := range map[string]func() error{
			sessiond.ActionSessionList: func() error { _, err := o.list(p); return err },
			sessiond.ActionSessionEnd:  func() error { _, err := o.endAll(p); return err },
		} {
			if c, word := refusalOf(t, call()); c != connect.CodePermissionDenied || word != "rule" {
				t.Errorf("denied, %s: %v %v", p, c, word)
			}
			r := o.lastRecord(action)
			facts := factsOf(r)
			if r["status_code"] != "denied" || userOf(r) == "" || facts["person_account"] == nil || facts["person"] != nil || r["policy"] == nil {
				t.Errorf("record = %s", o.text(action))
			}
		}
	}
	if !o.has(b.id()) {
		t.Error("a denied call ended a sign-in")
	}
}

// verifies: REQ-SESS-006, REQ-SEC-038
func TestTheSessionsServiceTakesOnlyAPersonsTokenForItsAudience(t *testing.T) {
	o := newOperators(t)
	o.another(otherWho)
	good := o.token
	changed := func(edit func(map[string]any)) string { return o.resign(good, "at+jwt", edit) }
	asked := len(o.policy.requests())
	for name, tc := range map[string]struct{ token, reason string }{
		"no token":       {"", "bearer_token"},
		"the client's":   {changed(func(c map[string]any) { c["aud"] = c["client_id"] }), "token_client"},
		"another":        {changed(func(c map[string]any) { c["aud"] = "kv" }), "token_client"},
		"two audiences":  {changed(func(c map[string]any) { c["aud"] = []string{"sessions", "kv"} }), "bearer_token"},
		"an ID token":    {o.resign(good, "JWT", func(map[string]any) {}), "token_type"},
		"no sid":         {changed(func(c map[string]any) { delete(c, "sid") }), "bearer_token"},
		"expired":        {changed(func(c map[string]any) { c["exp"] = o.clk.now().Unix() }), "bearer_token"},
		"an agent's":     {changed(func(c map[string]any) { c["act"] = map[string]any{"sub": "agent"} }), "token_actor"},
		"an empty act":   {changed(func(c map[string]any) { c["act"] = nil }), "token_actor"},
		"a scope":        {changed(func(c map[string]any) { c["scope"] = "example.read" }), "token_actor"},
		"an empty scope": {changed(func(c map[string]any) { c["scope"] = nil }), "token_actor"},
		"a front's":      {changed(ofAServerInFront(t)), "token_client"},
		"another's sub":  {changed(func(c map[string]any) { c["sub"] = "somebody" }), "bearer_token"},
		"another client": {changed(func(c map[string]any) { c["client_id"] = "nobody" }), "token_client"},
	} {
		o.token = tc.token
		_, err := o.list(otherPerson)
		if c, word := refusalOf(t, err); c != connect.CodeUnauthenticated || word != "token" {
			t.Errorf("%s: %v %v", name, c, word)
		}
		if got := o.lastRecord(sessiond.ActionSessionList)["status_code"]; got != tc.reason {
			t.Errorf("%s: reason %v, want %s", name, got, tc.reason)
		}
		_, err = o.endAll(otherPerson)
		if c, _ := refusalOf(t, err); c != connect.CodeUnauthenticated {
			t.Errorf("%s: end %v", name, c)
		}
	}
	if n := len(o.policy.requests()); n != asked {
		t.Errorf("policy was asked %d times about a refused token", n-asked)
	}
	// The token of the service is none for the endpoint that was there before it.
	assertBearer(t, o.userinfo(bearerOf(good)), http.StatusUnauthorized, "invalid_token")

	// A sign-in of the operator that has ended takes its token with it.
	o.token = good
	o.browser.open()
	o.browser.press("everywhere")
	_, err := o.list(otherPerson)
	if c, _ := refusalOf(t, err); c != connect.CodeUnauthenticated {
		t.Errorf("after the operator signed out: %v", c)
	}
}

// A request with too little time left to answer in ends nothing more, and says so.
//
// verifies: REQ-SESS-056
func TestEndingAllSaysWhenNotEverythingEnded(t *testing.T) {
	o := newOperators(t)
	b, _ := o.another(otherWho)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := o.sessions.End(ctx, ask(o.token, &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
	if err != nil || !res.Msg.GetIncomplete() || !o.has(b.id()) {
		t.Fatalf("End: %v %v", res, err)
	}
	if r := o.lastRecord(sessiond.ActionSessionEnd); r["status_code"] != "incomplete" {
		t.Errorf("record = %s", o.text(sessiond.ActionSessionEnd))
	}
}
