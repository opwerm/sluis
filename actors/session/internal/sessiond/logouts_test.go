//go:build sluis_test

package sessiond_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// plainApp is a third client, which declares no logout address.
const plainApp = "plain-app"

// newTold is an operator in an installation with two clients that declare a logout address and one that declares none.
func newTold(t *testing.T, a, b string) *operators {
	t.Helper()
	return operatorsOf(backchannelEnv(t, a, func(o *options) {
		o.extra[0].BackchannelLogoutUri = b
		o.extra = append(o.extra, clientOf(plainApp))
	}))
}

// atEveryApp signs who in at the three clients, one after the other, in one browser. It returns the sids.
func (e *env) atEveryApp(who string) (*sessionsTab, []string) {
	e.t.Helper()
	p, rt := e.another(who)
	tokens := []string{rt}
	for _, client := range []string{silentApp, plainApp} {
		_, all := e.redeem(e.againAt(p.pageBrowser, client))
		tokens = append(tokens, all["refresh_token"].(string))
	}
	var sids []string
	for _, tok := range tokens {
		sid, _, _ := strings.Cut(tok, ".")
		sids = append(sids, sid)
	}
	return p, sids
}

func (o *operators) logouts(person string) (*sessionsv2alpha1.ListLogoutsResponse, error) {
	res, err := o.sessions.ListLogouts(context.Background(), ask(o.token, &sessionsv2alpha1.ListLogoutsRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (o *operators) mustLogouts(person string) *sessionsv2alpha1.ListLogoutsResponse {
	o.t.Helper()
	res, err := o.logouts(person)
	if err != nil {
		o.t.Fatalf("ListLogouts: %v", err)
	}
	return res
}

func (r *rootSide) logouts(person string) (*sessionsv2alpha1.ListLogoutsResponse, error) {
	res, err := r.sessions.ListLogouts(context.Background(), ask("", &sessionsv2alpha1.ListLogoutsRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// states are the entries of an answer as "client state attempts", sorted.
func states(res *sessionsv2alpha1.ListLogoutsResponse) []string {
	var out []string
	for _, l := range res.GetLogouts() {
		out = append(out, fmt.Sprintf("%s %s %d", l.GetClient(), l.GetState(), l.GetAttempts()))
	}
	slices.Sort(out)
	return out
}

func wantStates(t *testing.T, when string, res *sessionsv2alpha1.ListLogoutsResponse, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := states(res); !slices.Equal(got, want) {
		t.Errorf("%s: %v, want %v", when, got, want)
	}
}

// fresh gives the operator's token a new life at the time of now.
func (o *operators) fresh() {
	o.token = o.resign(o.token, "at+jwt", func(c map[string]any) {
		now := o.clk.now()
		c["iat"], c["nbf"], c["exp"] = now.Unix(), now.Unix(), now.Add(time.Minute).Unix()
	})
}

// A person has a session at three programs. One takes the notice, one is down and takes it later, and one declares no
// address. The operator sees all three from the end on, and what became of each.
//
// verifies: REQ-SESS-065, REQ-SESS-066, REQ-SESS-068, REQ-SESS-069
func TestAnOperatorSeesWhichProgramsWereTold(t *testing.T) {
	a, b := newReceiver(t), newReceiver(t)
	b.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}
	o := newTold(t, a.uri(), b.uri())
	_, sids := o.atEveryApp(otherWho)
	if got := o.mustLogouts(otherPerson); len(got.GetLogouts()) != 0 || got.GetMore() {
		t.Fatalf("before the end: %v", got)
	}
	var text string
	_, raw := logLines(t, func() {
		if _, err := o.endAll(otherPerson); err != nil {
			t.Fatal(err)
		}
		ended := o.clk.now()

		res := o.mustLogouts(otherPerson)
		wantStates(t, "after the end", res, testClient+" not_reached 0", silentApp+" not_reached 0", plainApp+" no_address 0")
		for _, l := range res.GetLogouts() {
			if !l.GetEndedAt().AsTime().Equal(ended) {
				t.Errorf("%s ended at %v", l.GetClient(), l.GetEndedAt().AsTime())
			}
			if none := l.GetState() == "no_address"; none != (l.GetDecidedAt() != nil) || none != (l.GetNextAttempt() == nil) {
				t.Errorf("the times of %v", l)
			}
		}

		o.clk.advance(time.Second)
		told := o.clk.now()
		o.deliver()
		res = o.mustLogouts(otherPerson)
		wantStates(t, "after the first attempts", res, testClient+" told 1", silentApp+" not_reached 1", plainApp+" no_address 0")
		var next time.Time
		for _, l := range res.GetLogouts() {
			switch l.GetClient() {
			case testClient:
				if !l.GetDecidedAt().AsTime().Equal(told) || l.GetNextAttempt() != nil {
					t.Errorf("told: %v", l)
				}
			case silentApp:
				if next = l.GetNextAttempt().AsTime(); !next.After(told) || l.GetDecidedAt() != nil {
					t.Errorf("not reached: %v", l)
				}
			}
		}

		o.clk.advance(next.Sub(o.clk.now()))
		o.deliver()
		res = o.mustLogouts(otherPerson)
		wantStates(t, "after the second attempt", res, testClient+" told 1", silentApp+" told 2", plainApp+" no_address 0")
		text += string(mustJSON(res))
	})
	for _, r := range o.records() {
		if md := r["metadata"].(map[string]any); md["event_code"] == sessiond.ActionSessionList {
			text += string(mustJSON(r))
		}
	}
	reqs := o.policy.requests()
	last := reqs[len(reqs)-1]
	if last.GetAction() != "session.list" || last.GetResource().GetId() != otherPerson || last.GetClient() != nil {
		t.Errorf("policy was asked %v", last)
	}
	subject := o.subjectOf(otherWho)
	for _, sid := range sids {
		if strings.Contains(text, sid) {
			t.Error("an answer or its record holds the sid of a session")
		}
	}
	for _, private := range []string{subject, otherPerson, otherWho + "@"} {
		if strings.Contains(text+raw, private) {
			t.Errorf("an answer, a record or the log holds %q", private)
		}
	}
	r := o.lastRecord(sessiond.ActionSessionList)
	facts := factsOf(r)
	if facts["logouts_listed"] != float64(3) || facts["listed"] != nil || facts["person"] == nil || facts["person_account"] == nil ||
		userOf(r) == "" || r["policy"] == nil || r["status_id"] != float64(1) {
		t.Errorf("record = %s", o.text(sessiond.ActionSessionList))
	}
}

// subjectOf is the subject of a person who has signed in, by the chain or the session that is left of them; it signs them in
// once more to have one.
func (o *operators) subjectOf(who string) string {
	o.t.Helper()
	_, rt := o.another(who)
	sid, _, _ := strings.Cut(rt, ".")
	b, _, _ := o.store.raw("session-chain", testTenant, sid)
	return protoOf(o.t, b, &sessionv2alpha1.SessionChain{}).GetSubject()
}

// A program that refuses the notice, and one that never answers, are given up; the list says so until the item ends.
//
// verifies: REQ-SESS-065, REQ-SESS-068
func TestAProgramThatIsGivenUpIsListedAsSuch(t *testing.T) {
	refuses, down := newReceiver(t), newReceiver(t)
	refuses.answer, down.answer = status(http.StatusBadRequest), status(http.StatusServiceUnavailable)
	o := newTold(t, refuses.uri(), down.uri())
	_, sids := o.atEveryApp(otherWho)
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	ended := o.clk.now()
	o.deliver()
	wantStates(t, "after a 400", o.mustLogouts(otherPerson),
		testClient+" given_up 1", silentApp+" not_reached 1", plainApp+" no_address 0")
	for o.notice(sids[1]).GetState() == "pending" {
		o.clk.advance(o.notice(sids[1]).GetNextAttempt().AsTime().Sub(o.clk.now()))
		o.deliver()
	}
	gave := o.clk.now()
	root := o.rootOn("node1", testerIsRoot) // the operator's own sign-in may be past its end by now
	res, err := root.logouts(otherPerson)
	if err != nil {
		t.Fatal(err)
	}
	wantStates(t, "after the last attempt", res, testClient+" given_up 1", silentApp+" given_up 20", plainApp+" no_address 0")
	for _, l := range res.GetLogouts() {
		if l.GetClient() == silentApp && (!l.GetDecidedAt().AsTime().Equal(gave) || l.GetNextAttempt() != nil) {
			t.Errorf("given up: %v", l)
		}
	}
	o.clk.advance(ended.Add(24*time.Hour - time.Second).Sub(o.clk.now()))
	if res, err = root.logouts(otherPerson); err != nil || len(res.GetLogouts()) != 3 {
		t.Errorf("in the last second: %v %v", res, err)
	}
	o.clk.advance(time.Second)
	if res, err = root.logouts(otherPerson); err != nil || len(res.GetLogouts()) != 0 {
		t.Errorf("after 24 hours: %v %v", res, err)
	}
}

// No state moves the end of an item, in the item or at store@: 24 hours after the end of the session it is gone.
//
// verifies: REQ-SESS-065
func TestNoStateMovesTheEndOfAnItem(t *testing.T) {
	for want, answer := range map[string]func(int, http.ResponseWriter, *http.Request){
		"done": nil, "dead": status(http.StatusBadRequest), "pending": status(http.StatusBadGateway), "untold": nil,
	} {
		t.Run(want, func(t *testing.T) {
			r := newReceiver(t)
			r.answer = answer
			e := backchannelEnv(t, r.uri())
			sid := e.signedOut()
			ends := e.clk.now().Add(24 * time.Hour)
			if want == "untold" {
				e.store.put("installation-client", "", testClient, clientOf(testClient))
			}
			e.clk.advance(time.Hour)
			e.deliver()
			item := e.notice(sid)
			e.store.mu.Lock()
			held := e.store.items[key(logoutKindName, "", sid)].expires
			e.store.mu.Unlock()
			if item.GetState() != want || !item.GetExpiresAt().AsTime().Equal(ends) || !held.Equal(ends) {
				t.Errorf("item %v, held until %v, want %v", item, held, ends)
			}
		})
	}
}

// The person's own sign-out leaves the same items, and an operator sees them.
//
// verifies: REQ-SESS-066
func TestThePersonsOwnSignOutIsListedToo(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	p, _ := o.atEveryApp(otherWho)
	p.signOutPage()
	o.wantPage(p.signOut(), http.StatusOK, "signed-out")
	o.deliver()
	wantStates(t, "after a sign-out", o.mustLogouts(otherPerson), testClient+" told 1", silentApp+" told 1", plainApp+" no_address 0")
}

// The item names the person by the keyed index of their browser sessions and by nothing else.
//
// verifies: REQ-SESS-067
func TestTheItemNamesThePersonByTheKeyedIndexAlone(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	p, sids := o.atEveryApp(otherWho)
	b, _, _ := o.store.raw("session-chain", testTenant, sids[0])
	subject := protoOf(t, b, &sessionv2alpha1.SessionChain{}).GetSubject()
	o.store.mu.Lock()
	index := bytes.Clone(o.store.items[key("browser-session", testTenant, p.id())].indexes["by_subject"])
	o.store.mu.Unlock()
	if len(index) != 32 {
		t.Fatalf("index %x", index)
	}
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for _, sid := range sids {
			item := o.notice(sid)
			if !bytes.Equal(item.GetPersonIndex(), index) || item.GetTenant() != testTenant {
				t.Errorf("%s: %v", when, item)
			}
			o.store.mu.Lock()
			held := o.store.items[key(logoutKindName, "", sid)]
			value, names, state := held.value, held.indexes["by_subject"], held.indexes["by_state"]
			o.store.mu.Unlock()
			if !bytes.Equal(names, index) || string(state) != item.GetState() || len(held.indexes) != 2 {
				t.Errorf("%s: indexes %v of %v", when, held.indexes, item)
			}
			// The random id of the session holds the three letters of the name by chance now and then.
			rest := bytes.ReplaceAll(value, []byte(sid), []byte("-"))
			for _, private := range []string{subject, otherPerson, otherWho} {
				if bytes.Contains(rest, []byte(private)) {
					t.Errorf("%s: the item holds %q", when, private)
				}
			}
		}
	}
	check("after the end")
	o.deliver()
	check("after the attempts")
}

// Only the items of the person are listed: not those of another person, nor one that lies under their index and names
// another, nor one of another tenant. An account that nobody has gets no list.
//
// verifies: REQ-SESS-068
func TestTheProgramsOfAnotherPersonAreNeverShown(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	_, sids := o.atEveryApp(otherWho)
	o.another("quinn")
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	if got := o.mustLogouts("workforce/quinn"); len(got.GetLogouts()) != 0 {
		t.Errorf("another person: %v", got)
	}
	_, err := o.logouts("workforce/nobody")
	if c, word := refusalOf(t, err); c != connect.CodeNotFound || word != "person" {
		t.Errorf("an account that nobody has: %v %v", c, word)
	}
	_, err = o.logouts("no-account")
	if c, word := refusalOf(t, err); c != connect.CodeInvalidArgument || word != "person" {
		t.Errorf("no account: %v %v", c, word)
	}
	change := func(sid string, to func(*sessionv2alpha1.LogoutDelivery)) {
		o.store.change(logoutKindName, "", sid, func(b []byte) []byte {
			v := protoOf(t, b, &sessionv2alpha1.LogoutDelivery{})
			to(v)
			return mustMarshal(t, v)
		})
	}
	change(sids[0], func(v *sessionv2alpha1.LogoutDelivery) { v.PersonIndex = bytes.Repeat([]byte{1}, 32) })
	change(sids[1], func(v *sessionv2alpha1.LogoutDelivery) { v.Tenant = "other" })
	wantStates(t, "with two that are not theirs", o.mustLogouts(otherPerson), plainApp+" no_address 0")
	// store@ may still hold an item for a moment after its end.
	change(sids[2], func(v *sessionv2alpha1.LogoutDelivery) { v.ExpiresAt = timestamppb.New(o.clk.now()) })
	wantStates(t, "with one that has expired", o.mustLogouts(otherPerson))
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An operator without the right gets the same answer for a person and for an account that nobody has. One whom policy
// allows, but who is held, is refused; and a list that cannot be recorded is not answered.
//
// verifies: REQ-SESS-068
func TestTheListOfToldProgramsNeedsTheRightToListSignIns(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	o.atEveryApp(otherWho)
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	o.policy.decide = denyAll
	for _, person := range []string{otherPerson, "workforce/nobody"} {
		res, err := o.logouts(person)
		if c, word := refusalOf(t, err); res != nil || c != connect.CodePermissionDenied || word != "rule" {
			t.Errorf("%s: %v %v %v", person, res, c, word)
		}
		if rec := o.lastRecord(sessiond.ActionSessionList); rec["status_id"] != float64(2) || factsOf(rec)["person"] != nil {
			t.Errorf("%s: record %s", person, o.text(sessiond.ActionSessionList))
		}
	}
	o.policy.decide = nil
	_, err := o.sessions.ListLogouts(context.Background(), ask("", &sessionsv2alpha1.ListLogoutsRequest{Person: otherPerson}))
	if c, word := refusalOf(t, err); c != connect.CodeUnauthenticated || word != "token" {
		t.Errorf("without a token: %v %v", c, word)
	}
	o.transport.mu.Lock()
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	o.transport.mu.Unlock()
	res, err := o.logouts(otherPerson)
	if c, word := refusalOf(t, err); res != nil || c != connect.CodeUnavailable || word != "audit" {
		t.Errorf("without the audit log: %v %v %v", res, c, word)
	}
}

// Root on a node reads the list without a sign-in, whatever the rules of the installation say. Its record names the node.
//
// verifies: REQ-SESS-068, REQ-SUBJ-075
func TestRootReadsWhichProgramsWereTold(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	o.atEveryApp(operatorWho)
	root := o.rootOn("node1", testerIsRoot)
	o.policy.decide = denyAll
	if _, err := root.endAll(operatorPerson); err != nil {
		t.Fatal(err)
	}
	o.deliver()
	res, err := root.logouts(operatorPerson)
	if err != nil {
		t.Fatal(err)
	}
	// The operator's own sign-in of the start is one more session at the test client.
	wantStates(t, "root", res, testClient+" told 1", testClient+" told 1", silentApp+" told 1", plainApp+" no_address 0")
	rec := o.lastRecord(sessiond.ActionSessionList)
	if f := factsOf(rec); f["caller"] != "admin" || f["node"] != "node1" || f["peer_uid"] == nil || f["logouts_listed"] != float64(4) || userOf(rec) != "unknown" {
		t.Errorf("record %s", o.text(sessiond.ActionSessionList))
	}
	reqs := o.policy.requests()
	if q := reqs[len(reqs)-1]; q.GetPrincipal().GetType() != "NodeRoot" || q.GetAction() != "session.list" {
		t.Errorf("policy was asked %v", q)
	}
}

// The answer is bounded: the sessions that ended last come first, and it says when there are more. A state that this version
// does not know is not shown as another.
//
// verifies: REQ-SESS-068
func TestTheListOfToldProgramsIsBoundedAndTheNewestComesFirst(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	_, sids := o.atEveryApp(otherWho)
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	first := o.notice(sids[2])
	o.store.mu.Lock()
	model := o.store.items[key(logoutKindName, "", sids[2])]
	put := func(n int, state string, ends time.Time) {
		v := proto.Clone(first).(*sessionv2alpha1.LogoutDelivery)
		v.Sid, v.State, v.ClientId, v.ExpiresAt = fmt.Sprintf("s%05d", n), state, fmt.Sprintf("app-%05d", n), timestamppb.New(ends)
		o.store.items[key(logoutKindName, "", v.GetSid())] = &storedItem{value: mustMarshal(t, v), version: 1, expires: ends, indexes: model.indexes}
	}
	put(0, "a-state-of-tomorrow", model.expires)
	o.store.mu.Unlock()
	res := o.mustLogouts(otherPerson)
	if len(res.GetLogouts()) != 3 || !res.GetMore() {
		t.Errorf("with a state that is not known: %d entries, more %v", len(res.GetLogouts()), res.GetMore())
	}
	o.store.mu.Lock()
	for n := range 1000 {
		put(n, "done", model.expires.Add(-time.Duration(n)*time.Second))
	}
	o.store.mu.Unlock()
	res = o.mustLogouts(otherPerson)
	if len(res.GetLogouts()) != 1000 || !res.GetMore() {
		t.Fatalf("%d entries, more %v", len(res.GetLogouts()), res.GetMore())
	}
	if !slices.IsSortedFunc(res.GetLogouts(), func(a, b *sessionsv2alpha1.Logout) int {
		return b.GetEndedAt().AsTime().Compare(a.GetEndedAt().AsTime())
	}) {
		t.Error("the newest is not first")
	}
	if last := res.GetLogouts()[999]; last.GetClient() != "app-00996" {
		t.Errorf("the last entry is %v", last)
	}
}

// An agent session is no session at a program: without an address it leaves no item. With one its program is told, as before.
//
// verifies: REQ-SESS-066
func TestAnAgentSessionLeavesNoItemWithoutAnAddress(t *testing.T) {
	for uri, want := range map[string][]string{
		"": {testClient + " no_address 0"}, "https://agent.example.com/logout": {agentApp + " not_reached 0", testClient + " no_address 0"},
	} {
		o := newOperators(t)
		o.declareAgents(uri)
		p, _ := o.another(otherWho)
		o.seedAgent(p)
		if _, err := o.endAll(otherPerson); err != nil {
			t.Fatal(err)
		}
		wantStates(t, "an agent with the address "+uri, o.mustLogouts(otherPerson), want...)
	}
}

// While the declaration cannot be read the item is pending, so that nobody with an address goes untold. The loop decides once
// it can read it.
//
// verifies: REQ-SESS-066
func TestAnItemWaitsForADeclarationThatCannotBeRead(t *testing.T) {
	r := newReceiver(t)
	e := backchannelEnv(t, r.uri())
	p, rt := e.signedInWithToken("alice")
	sid, _, _ := strings.Cut(rt, ".")
	e.redeem(e.againAt(p, silentApp))
	p.signOutPage()
	e.store.beforeWrite = func(s *fakeStore, _ []*storev2alpha1.Operation) {
		// After the sign-out has its grant, and before it reads the client of a notice.
		s.items[key("installation-client", "", testClient)] = &storedItem{value: []byte{0xff}, version: 1}
		s.items[key("installation-client", "", silentApp)] = &storedItem{value: []byte{0xff}, version: 1}
		s.beforeWrite = nil
	}
	e.wantPage(p.signOut(), http.StatusOK, "signed-out")
	if n := len(e.notices()); n != 2 {
		t.Fatalf("%d items", n)
	}
	e.deliver()
	owed := len(e.owed())
	if owed == 0 || len(r.requests()) != 0 {
		t.Fatalf("%d items wait, %d requests", owed, len(r.requests()))
	}
	e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
		Id: testClient, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, BackchannelLogoutUri: r.uri(),
	})
	e.store.put("installation-client", "", silentApp, clientOf(silentApp))
	e.deliver()
	if n := e.notice(sid); n.GetState() != "done" || len(e.owed()) != 0 {
		t.Errorf("item %v, %v wait", n, e.owed())
	}
}

// Without key@ the person cannot be named. The sign-in ends all the same and its program is told.
//
// verifies: REQ-SESS-066
func TestAnEndDoesNotWaitForTheNameOfThePerson(t *testing.T) {
	r := newReceiver(t)
	e := backchannelEnv(t, r.uri())
	code, p := e.signIn()
	id, _ := e.redeem(code, p)
	e.key.failLabel.Store("sluis-browser-session-subject-v1")
	assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
	sid := id["sid"].(string)
	if n := e.notice(sid); n.GetState() != "pending" || len(n.GetPersonIndex()) != 0 {
		t.Fatalf("item %v", n)
	}
	if e.hasChain(sid) {
		t.Fatal("the session lives")
	}
	e.deliver()
	if e.notice(sid).GetState() != "done" || len(r.requests()) != 1 {
		t.Errorf("item %v, %d requests", e.notice(sid), len(r.requests()))
	}
}

// An item that is done, untold or dead is never sent again, in a round and in a full pass, and nothing writes it.
//
// verifies: REQ-SESS-065, REQ-SESS-070
func TestAFinishedItemIsNeverSentAgain(t *testing.T) {
	a, b := newReceiver(t), newReceiver(t)
	b.answer = status(http.StatusBadRequest)
	o := newTold(t, a.uri(), b.uri())
	_, sids := o.atEveryApp(otherWho)
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	o.deliver()
	versions := func() (out []uint64) {
		for _, sid := range sids {
			_, v, _ := o.store.raw(logoutKindName, "", sid)
			out = append(out, v)
		}
		return out
	}
	before := versions()
	// The declarations change: the program without an address has one now. What ended before stays as it was.
	o.store.put("installation-client", "", plainApp, &configv2alpha1.InstallationClient{
		Id: plainApp, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, BackchannelLogoutUri: a.uri(),
	})
	for range 60 {
		o.clk.advance(7 * time.Minute)
		o.deliver()
	}
	if len(a.requests()) != 1 || len(b.requests()) != 1 || !slices.Equal(versions(), before) {
		t.Errorf("%d and %d requests, versions %v were %v", len(a.requests()), len(b.requests()), versions(), before)
	}
}

// logoutLists are the listings of the outbox by the sender loop, each by its index and value, "" for a full pass.
func (e *env) logoutLists() (out []string) {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	for _, l := range e.store.lists {
		if l.GetKind() == logoutKindName {
			out = append(out, strings.TrimSuffix(l.GetIndex()+"="+string(l.GetIndexValue()), "="))
		}
	}
	return out
}

// The loop reads what is pending, by the index, however many finished items wait to expire. It reads everything when it starts
// and every five minutes after that.
//
// verifies: REQ-SESS-070
func TestTheLoopReadsOnlyWhatIsPending(t *testing.T) {
	r := newReceiver(t)
	e := backchannelEnv(t, r.uri())
	for range 3 {
		e.signedOut()
	}
	e.deliver()
	if got := e.logoutLists(); !slices.Equal(got, []string{""}) {
		t.Fatalf("at the start: %v", got)
	}
	for range 119 { // 9 minutes and 55 seconds of rounds
		e.clk.advance(5 * time.Second)
		e.deliver()
	}
	full := 0
	for i, l := range e.logoutLists() {
		switch l {
		case "":
			full++
			if i%60 != 0 {
				t.Errorf("round %d is a full pass", i)
			}
		case "by_state=pending":
		default:
			t.Errorf("round %d reads %q", i, l)
		}
	}
	if full != 2 {
		t.Errorf("%d full passes in ten minutes", full)
	}
}

// oldItem puts an item as a version before the indexes wrote it.
func (e *env) oldItem(sid, client string) {
	now := e.clk.now()
	v := &sessionv2alpha1.LogoutDelivery{
		ClientId: client, Sid: sid, State: "pending", NextAttempt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(24 * time.Hour)),
	}
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	e.store.items[key(logoutKindName, "", sid)] = &storedItem{value: mustMarshal(e.t, v), version: 1, expires: now.Add(24 * time.Hour)}
}

// During an update a replica of the version before the indexes runs beside this one. What it wrote is found by a full pass and
// delivered, again and again until it is told.
//
// verifies: REQ-SESS-070
func TestAnItemOfAnOlderVersionIsDelivered(t *testing.T) {
	r := newReceiver(t)
	r.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}
	e := backchannelEnv(t, r.uri())
	e.deliver() // the start of the loop, with nothing there
	e.clk.advance(time.Second)
	e.oldItem("old-1", testClient)
	e.deliver()
	if len(r.requests()) != 0 {
		t.Fatal("a round by the index found an item without one")
	}
	e.clk.advance(5 * time.Minute)
	e.deliver()
	if n := e.notice("old-1"); len(r.requests()) != 1 || n.GetAttempts() != 1 || !slices.Equal(e.store.indexNames(logoutKindName, "", "old-1"), []string{"by_state"}) {
		t.Fatalf("%d requests, item %v, indexes %v", len(r.requests()), n, e.store.indexNames(logoutKindName, "", "old-1"))
	}
	e.clk.advance(12 * time.Second)
	e.deliver()
	if n := e.notice("old-1"); n.GetState() != "done" || len(r.requests()) != 2 {
		t.Errorf("%d requests, item %v", len(r.requests()), n)
	}

	// Known, and not due: the loop comes back for it when it is, and not at the next full pass.
	e.clk.advance(5 * time.Minute)
	e.oldItem("old-2", testClient)
	e.store.change(logoutKindName, "", "old-2", func(b []byte) []byte {
		v := protoOf(t, b, &sessionv2alpha1.LogoutDelivery{})
		v.NextAttempt = timestamppb.New(e.clk.now().Add(time.Minute))
		return mustMarshal(t, v)
	})
	e.deliver()
	e.clk.advance(time.Minute)
	e.deliver()
	if n := e.notice("old-2"); n.GetState() != "done" {
		t.Errorf("item %v", n)
	}
}

// The older version takes the indexes away from an item that it claims or gives up, and keeps the fields it does not know. An
// item that it claimed and left is sent by this version. One that it gave up gets its indexes back, so that the list shows it.
//
// verifies: REQ-SESS-065, REQ-SESS-070
func TestWhatAnOlderVersionTouchedIsFoundAgain(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	_, sids := o.atEveryApp(otherWho)
	o.deliver() // the full pass of the start
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	older := func(sid string, to func(*sessionv2alpha1.LogoutDelivery)) {
		o.store.change(logoutKindName, "", sid, func(b []byte) []byte {
			v := protoOf(t, b, &sessionv2alpha1.LogoutDelivery{})
			to(v)
			return mustMarshal(t, v)
		})
		o.store.mu.Lock()
		defer o.store.mu.Unlock()
		it := o.store.items[key(logoutKindName, "", sid)]
		it.indexes, it.version = nil, it.version+1
	}
	older(sids[0], func(v *sessionv2alpha1.LogoutDelivery) {
		v.Attempts, v.NextAttempt = 1, timestamppb.New(o.clk.now().Add(time.Minute))
	})
	older(sids[1], func(v *sessionv2alpha1.LogoutDelivery) { v.State, v.Attempts = "dead", 1 })
	wantStates(t, "touched by the older version", o.mustLogouts(otherPerson), plainApp+" no_address 0")

	o.clk.advance(5 * time.Minute)
	ends := o.notice(sids[1]).GetExpiresAt().AsTime()
	o.deliver()
	o.fresh()
	res := o.mustLogouts(otherPerson)
	wantStates(t, "after a full pass", res, testClient+" told 2", silentApp+" given_up 1", plainApp+" no_address 0")
	if len(r.requests()) != 1 || !o.notice(sids[1]).GetExpiresAt().AsTime().Equal(ends) {
		t.Errorf("%d requests, item %v", len(r.requests()), o.notice(sids[1]))
	}
	if strings.Contains(o.svc.Metrics(), "sluis_logout_dead_letter_total 1") {
		t.Error("what the older version gave up is counted a second time")
	}
}

// The call waits for no program: it answers while the receiver of an attempt hangs, and says what is known then.
//
// verifies: REQ-SESS-068
func TestTheListWaitsForNoProgram(t *testing.T) {
	r := newReceiver(t)
	arrived := make(chan struct{}, 4)
	held := hang(t)
	r.answer = func(n int, w http.ResponseWriter, req *http.Request) {
		arrived <- struct{}{}
		held(n, w, req)
	}
	o := newTold(t, r.uri(), "")
	o.another(otherWho)
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer func() { stop(); o.svc.LogoutsSent() }()
	o.svc.DispatchLogouts(ctx)
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was sent")
	}
	began := time.Now()
	wantStates(t, "during an attempt", o.mustLogouts(otherPerson), testClient+" not_reached 1")
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the call took %v", took)
	}
}

// The answer on the wire has the members of the contract and no other.
//
// verifies: REQ-SESS-069
func TestTheAnswerOnTheWireHoldsNoSid(t *testing.T) {
	r := newReceiver(t)
	o := newTold(t, r.uri(), r.uri())
	_, sids := o.atEveryApp(otherWho)
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	res, err := o.sessions.ListLogouts(context.Background(), ask(o.token, &sessionsv2alpha1.ListLogoutsRequest{Person: otherPerson}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", res.Header())
	}
	b, err := protojson.Marshal(res.Msg)
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Logouts []map[string]any }
	if err := json.Unmarshal(b, &got); err != nil || len(got.Logouts) != 3 {
		t.Fatalf("%v: %s", err, b)
	}
	for _, l := range got.Logouts {
		for member := range l {
			if !slices.Contains([]string{"client", "state", "attempts", "endedAt", "decidedAt", "nextAttempt"}, member) {
				t.Errorf("member %q", member)
			}
		}
	}
	for _, sid := range sids {
		if bytes.Contains(b, []byte(sid)) {
			t.Error("the answer holds a sid")
		}
	}
}
