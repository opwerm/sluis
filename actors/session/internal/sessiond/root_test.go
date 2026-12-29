//go:build sluis_test

package sessiond_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"sluis.id/actors/session/internal/sessiond"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/kits/go/rpc"
)

const operatorPerson = "workforce/" + operatorWho

// rootSide is root on one node: the calls of the admin socket of a session that runs there. Every node of an env shares its
// store.
type rootSide struct {
	t        *testing.T
	socket   string
	persons  personsv2alpha1connect.PersonsServiceClient
	sessions sessionsv2alpha1connect.SessionsServiceClient
}

// testerIsRoot lets the user who runs the tests stand for root.
func testerIsRoot(uid uint32) bool { return int(uid) == os.Getuid() }

func (e *env) rootOn(node string, allow func(uint32) bool) *rootSide {
	e.t.Helper()
	opts := e.opts
	opts.AdminSocket, opts.Node = filepath.Join(shortDir(e.t), "admin.sock"), node
	svc, err := sessiond.New(opts)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.ServeAdmin(ctx, allow) }()
	e.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			e.t.Errorf("ServeAdmin: %v", err)
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(opts.AdminSocket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			e.t.Fatal("the admin socket did not appear")
		}
	}
	hc, url := rpc.Dial(opts.AdminSocket)
	return &rootSide{
		t: e.t, socket: opts.AdminSocket,
		persons:  personsv2alpha1connect.NewPersonsServiceClient(hc, url, rpc.ClientOptions()...),
		sessions: sessionsv2alpha1connect.NewSessionsServiceClient(hc, url, rpc.ClientOptions()...),
	}
}

func (r *rootSide) hold(person, reason string) (*personsv2alpha1.HoldResponse, error) {
	res, err := r.persons.Hold(context.Background(), ask("", &personsv2alpha1.HoldRequest{Person: person, Reason: reason}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (r *rootSide) release(person string) (*personsv2alpha1.ReleaseResponse, error) {
	res, err := r.persons.Release(context.Background(), ask("", &personsv2alpha1.ReleaseRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (r *rootSide) holds() (*personsv2alpha1.ListHoldsResponse, error) {
	res, err := r.persons.ListHolds(context.Background(), ask("", &personsv2alpha1.ListHoldsRequest{}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (r *rootSide) mustHolds() []*personsv2alpha1.HeldPerson {
	r.t.Helper()
	res, err := r.holds()
	if err != nil {
		r.t.Fatalf("ListHolds: %v", err)
	}
	return res.GetHolds()
}

func (r *rootSide) endAll(person string) (*sessionsv2alpha1.EndResponse, error) {
	res, err := r.sessions.End(context.Background(), ask("", &sessionsv2alpha1.EndRequest{Person: person, All: true}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// signInAnswer is what the client gets when who signs in at the upstream with a new browser.
func (e *env) signInAnswer(who string) (code, oauthError string) {
	e.t.Helper()
	e.says(who, acrMFA, 0)
	b := &browser{e: e}
	upstream, a, _ := b.ask()
	if !upstream {
		e.t.Fatalf("a new browser was not sent to the upstream: %s", location(e.t, a))
	}
	q := location(e.t, b.back(a)).Query()
	return q.Get("code"), q.Get("error")
}

// The whole of record 0105: the only operator is shut out from a node, everywhere and with everything they had, and is let
// back in there. The rules of the installation refuse every question, and root is not asked about.
//
// verifies: REQ-SUBJ-076
func TestRootHoldsTheOnlyOperatorAndReleasesThem(t *testing.T) {
	rp := newReceiver(t)
	o := newHolders(t)
	o.declareAgents(rp.uri())
	tab, rt := o.another(operatorWho)
	agent, agentToken := o.seedAgent(tab)
	root := o.rootOn("node1", testerIsRoot)

	o.policy.decide = denyAll
	res, err := root.hold(operatorPerson, why)
	if err != nil || res.GetAlreadyHeld() || res.GetRecordMissing() {
		t.Fatalf("Hold: %v %v", res, err)
	}
	o.policy.decide = denyHeld

	// Their sign-ins, held but not yet ended, do nothing any more.
	if _, ok := o.refreshes(rt); ok {
		t.Error("the held operator refreshed")
	}
	if _, ok := o.refreshes(agentToken); ok {
		t.Error("the agent of the held operator refreshed")
	}
	for name, call := range map[string]func() error{
		"holds": func() error {
			_, err := o.persons.ListHolds(context.Background(), ask(o.token, &personsv2alpha1.ListHoldsRequest{}))
			return err
		},
		"release": func() error { _, err := o.release(operatorPerson); return err },
	} {
		if code, word := refusalOf(t, call()); code != connect.CodePermissionDenied || word != "rule" {
			t.Errorf("the held operator's own %s: %v %v", name, code, word)
		}
	}
	if code, oauth := o.signInAnswer(operatorWho); code != "" || oauth != "access_denied" {
		t.Errorf("a new sign-in: code %q, error %q", code, oauth)
	}
	// A step-up is a sign-in again.
	upstream, a, _ := tab.ask(prompting("login"))
	if !upstream {
		t.Fatalf("redirect %s", location(t, a))
	}
	if q := location(t, tab.back(a)).Query(); q.Get("code") != "" || q.Get("error") != "access_denied" {
		t.Errorf("the step-up: %v", q)
	}

	h := root.mustHolds()
	if len(h) != 1 || h[0].GetPerson() != operatorPerson || h[0].GetReason() != why || h[0].GetHeldByNode() != "node1" || len(h[0].GetHeldBy()) != 0 {
		t.Fatalf("holds: %v", h)
	}

	o.policy.decide = denyAll
	ended, err := root.endAll(operatorPerson)
	if err != nil || ended.GetSignInsEnded() == 0 || ended.GetAgentSessionsEnded() != 1 || ended.GetIncomplete() {
		t.Fatalf("End: %v %v", ended, err)
	}
	if o.hasChain(agent) || o.has(tab.id()) || o.store.count("browser-session", testTenant) != 0 || o.store.count("session-chain", testTenant) != 0 {
		t.Error("something of the operator is left")
	}

	done, err := root.release(operatorPerson)
	if err != nil || done.GetNotHeld() {
		t.Fatalf("Release: %v %v", done, err)
	}
	o.policy.decide = denyHeld
	if code, oauth := o.signInAnswer(operatorWho); code == "" {
		t.Errorf("a sign-in after the release: error %q", oauth)
	}
	if h := root.mustHolds(); len(h) != 0 {
		t.Errorf("holds: %v", h)
	}
	if done, err := root.release(operatorPerson); err != nil || !done.GetNotHeld() {
		t.Errorf("a second release: %v %v", done, err)
	}
}

// Every record of root names the node and no operator, the person by pseudonyms, and neither the account nor the reason.
//
// verifies: REQ-SUBJ-076
func TestTheRecordsNameRootOnTheNode(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	root := o.rootOn("node1", testerIsRoot)
	if _, err := root.hold(otherPerson, why); err != nil {
		t.Fatal(err)
	}
	if _, err := root.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	root.mustHolds()
	if _, err := root.release(otherPerson); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"person.hold", "session.end", "person.holds", "person.release"} {
		r := o.lastRecord(action)
		f := factsOf(r)
		if f["caller"] != "admin" || f["node"] != "node1" || f["peer_uid"] != float64(os.Getuid()) || f["client"] != nil || f["jti"] != nil {
			t.Errorf("%s: %v", action, f)
		}
		if userOf(r) != "unknown" {
			t.Errorf("%s names the user %q", action, userOf(r))
		}
		if action != "person.holds" && (f["person"] == nil || f["person_account"] == nil) {
			t.Errorf("%s does not name the person: %v", action, f)
		}
		if r["policy"] == nil {
			t.Errorf("%s names no decision", action)
		}
		for _, secret := range []string{why, otherPerson, "train"} {
			if strings.Contains(o.text(action), secret) {
				t.Errorf("%s holds %q", action, secret)
			}
		}
	}
}

// policy is asked the question of root for exactly the calls of the admin socket, and it holds nothing of a person who asks. An
// operator's token leads to an operator's question, whatever they ask, and never to root's.
//
// verifies: REQ-SUBJ-077
func TestAnOperatorsTokenNeverLeadsToTheQuestionOfRoot(t *testing.T) {
	o := newOperators(t)
	o.another(otherWho)
	before := len(o.policy.requests())
	o.mustHold(otherPerson, why)
	o.holds()
	if _, err := o.endAll(otherPerson); err != nil {
		t.Fatal(err)
	}
	if _, err := o.release(otherPerson); err != nil {
		t.Fatal(err)
	}
	reqs := o.policy.requests()[before:]
	if len(reqs) != 4 {
		t.Fatalf("%d questions", len(reqs))
	}
	for _, r := range reqs {
		if r.GetPrincipal().GetType() != "Person" || r.GetPerson().GetSubject() == "" {
			t.Errorf("an operator's question: %v", r)
		}
	}

	root := o.rootOn("node1", testerIsRoot)
	// Nor does their token make a call of root's: it is refused, policy is not asked and nobody is held.
	before = len(o.policy.requests())
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"person.hold": func() error {
			_, err := root.persons.Hold(ctx, ask(o.token, &personsv2alpha1.HoldRequest{Person: otherPerson, Reason: why}))
			return err
		},
		"person.release": func() error {
			_, err := root.persons.Release(ctx, ask(o.token, &personsv2alpha1.ReleaseRequest{Person: otherPerson}))
			return err
		},
		"person.holds": func() error {
			_, err := root.persons.ListHolds(ctx, ask(o.token, &personsv2alpha1.ListHoldsRequest{}))
			return err
		},
		"person.passkeys": func() error {
			_, err := root.persons.ListPasskeys(ctx, ask(o.token, &personsv2alpha1.ListPasskeysRequest{Person: otherPerson}))
			return err
		},
		"person.passkey_remove": func() error {
			_, err := root.persons.RemovePasskey(ctx, ask(o.token, &personsv2alpha1.RemovePasskeyRequest{Person: otherPerson, Passkey: "abcdefgh"}))
			return err
		},
		"session.end": func() error {
			_, err := root.sessions.End(ctx, ask(o.token, &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
			return err
		},
		"session.list": func() error {
			_, err := root.sessions.ListLogouts(ctx, ask(o.token, &sessionsv2alpha1.ListLogoutsRequest{Person: otherPerson}))
			return err
		},
	} {
		if code, word := refusalOf(t, call()); code != connect.CodeInvalidArgument || word != "authorization" {
			t.Errorf("%s with a token: %v %v", name, code, word)
		}
		if r := o.lastRecord(name); r["status_id"] != float64(2) || userOf(r) != "unknown" || factsOf(r)["node"] != "node1" {
			t.Errorf("%s with a token: record %s", name, o.text(name))
		}
	}
	// An empty header is a header.
	empty := connect.NewRequest(&personsv2alpha1.ListHoldsRequest{})
	empty.Header().Set("Authorization", "")
	if _, err := root.persons.ListHolds(ctx, empty); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("an empty Authorization header: %v", err)
	}
	if n := len(o.policy.requests()); n != before || o.store.count("person-hold", testTenant) != 0 {
		t.Fatalf("policy was asked %d times, %d holds", n-before, o.store.count("person-hold", testTenant))
	}

	if _, err := root.hold(otherPerson, why); err != nil {
		t.Fatal(err)
	}
	r := o.policy.requests()[before]
	if r.GetPrincipal().GetType() != "NodeRoot" || r.GetPrincipal().GetId() != "node1" || r.GetPerson() != nil || r.GetContext() != nil || r.GetClient() != nil {
		t.Errorf("root's question: %v", r)
	}
}

// The socket of entry has no way in for root: a call with no token is refused there as before, also about the holds.
//
// verifies: REQ-SUBJ-075
func TestTheOrdinarySocketHasNoWayInForRoot(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	o.rootOn("node1", testerIsRoot)
	before := len(o.policy.requests())
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"Hold": func() error {
			_, err := o.persons.Hold(ctx, ask("", &personsv2alpha1.HoldRequest{Person: otherPerson, Reason: why}))
			return err
		},
		"Release": func() error {
			_, err := o.persons.Release(ctx, ask("", &personsv2alpha1.ReleaseRequest{Person: otherPerson}))
			return err
		},
		"ListHolds": func() error {
			_, err := o.persons.ListHolds(ctx, ask("", &personsv2alpha1.ListHoldsRequest{}))
			return err
		},
		"ListPasskeys": func() error {
			_, err := o.persons.ListPasskeys(ctx, ask("", &personsv2alpha1.ListPasskeysRequest{Person: otherPerson}))
			return err
		},
		"RemovePasskey": func() error {
			_, err := o.persons.RemovePasskey(ctx, ask("", &personsv2alpha1.RemovePasskeyRequest{Person: otherPerson, Passkey: "abcdefgh"}))
			return err
		},
		"End": func() error {
			_, err := o.sessions.End(ctx, ask("", &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
			return err
		},
		"ListLogouts": func() error {
			_, err := o.sessions.ListLogouts(ctx, ask("", &sessionsv2alpha1.ListLogoutsRequest{Person: otherPerson}))
			return err
		},
	} {
		if code, word := refusalOf(t, call()); code != connect.CodeUnauthenticated || word != "token" {
			t.Errorf("%s: %v %v", name, code, word)
		}
	}
	if n := len(o.policy.requests()); n != before {
		t.Errorf("policy was asked %d times", n-before)
	}
}

// The admin socket serves the persons service, the end of a person's sessions and the list of the programs that were told. The
// list of a person's sign-ins, the sign-in service and every other path are not there, and End ends everything or nothing.
//
// verifies: REQ-SUBJ-075
func TestTheAdminSocketServesNothingElse(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	list := o.mustList(otherPerson).GetList()
	root := o.rootOn("node1", testerIsRoot)
	ctx := context.Background()
	if _, err := root.sessions.List(ctx, ask("", &sessionsv2alpha1.ListRequest{Person: otherPerson})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("List: %v", err)
	}
	hc, url := rpc.Dial(root.socket)
	for _, path := range []string{"/", "/metrics", "/sluis.session.v2alpha1.SessionService/Token", "/sluis.persons.v2alpha1.PersonsService/Other"} {
		r, err := http.NewRequest(http.MethodPost, url+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		res, err := hc.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	for name, r := range map[string]*sessionsv2alpha1.EndRequest{
		"nothing said": {Person: otherPerson},
		"a number":     {Person: otherPerson, Session: 1, List: list},
		"an agent":     {Person: otherPerson, Agent: 1, List: list},
		"all and more": {Person: otherPerson, All: true, List: list},
	} {
		_, err := root.sessions.End(ctx, ask("", r))
		if code, word := refusalOf(t, err); code != connect.CodeInvalidArgument || word != "session" {
			t.Errorf("%s: %v %v", name, code, word)
		}
	}
	if n := o.store.count("browser-session", testTenant); n != 2 {
		t.Errorf("%d sign-ins, want both", n)
	}
}

// The rule of the socket is root alone, and it is the rule of a session as it is built: the tests stand for root by their own.
//
// verifies: REQ-SUBJ-075
func TestAnOrdinaryUserIsRefusedOnTheAdminSocket(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test runs as root")
	}
	o := newHolders(t)
	o.another(otherWho)
	root := o.rootOn("node1", nil)
	before := len(o.records())
	if _, err := root.hold(otherPerson, why); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("Hold: %v", err)
	}
	if _, err := root.holds(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("ListHolds: %v", err)
	}
	if _, err := root.endAll(otherPerson); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("End: %v", err)
	}
	if n := len(o.records()); n != before || o.store.count("person-hold", testTenant) != 0 {
		t.Errorf("%d records, %d holds", n-before, o.store.count("person-hold", testTenant))
	}
}

// The calls of root need the peer that the admin socket read from the kernel. Served in any other way they refuse everybody, so a
// handler that is mounted in a wrong place opens nothing.
//
// verifies: REQ-SUBJ-075
func TestTheCallsOfRootNeedThePeerOfTheAdminSocket(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	opts := o.opts
	opts.AdminSocket, opts.Node = "/run/admin.sock", "node1"
	svc, err := sessiond.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(svc.AdminHandler())
	defer srv.Close()
	persons := personsv2alpha1connect.NewPersonsServiceClient(srv.Client(), srv.URL)
	sessions := sessionsv2alpha1connect.NewSessionsServiceClient(srv.Client(), srv.URL)
	before := len(o.policy.requests())
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"Hold": func() error {
			_, err := persons.Hold(ctx, ask("", &personsv2alpha1.HoldRequest{Person: otherPerson, Reason: why}))
			return err
		},
		"Release": func() error {
			_, err := persons.Release(ctx, ask("", &personsv2alpha1.ReleaseRequest{Person: otherPerson}))
			return err
		},
		"ListHolds": func() error {
			_, err := persons.ListHolds(ctx, ask("", &personsv2alpha1.ListHoldsRequest{}))
			return err
		},
		"ListPasskeys": func() error {
			_, err := persons.ListPasskeys(ctx, ask("", &personsv2alpha1.ListPasskeysRequest{Person: otherPerson}))
			return err
		},
		"RemovePasskey": func() error {
			_, err := persons.RemovePasskey(ctx, ask("", &personsv2alpha1.RemovePasskeyRequest{Person: otherPerson, Passkey: "abcdefgh"}))
			return err
		},
		"End": func() error {
			_, err := sessions.End(ctx, ask("", &sessionsv2alpha1.EndRequest{Person: otherPerson, All: true}))
			return err
		},
	} {
		if code, word := refusalOf(t, call()); code != connect.CodePermissionDenied || word != "caller" {
			t.Errorf("%s: %v %v", name, code, word)
		}
	}
	if n := len(o.policy.requests()); n != before || o.store.count("person-hold", testTenant) != 0 {
		t.Errorf("policy was asked %d times, %d holds", n-before, o.store.count("person-hold", testTenant))
	}
}

// verifies: REQ-SUBJ-076
func TestRootHoldsAlthoughItCannotBeRecordedAndReleasesOnlyWithARecord(t *testing.T) {
	o := newHolders(t)
	_, rt := o.another(otherWho)
	root := o.rootOn("node1", testerIsRoot)
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("spool"))

	res, err := root.hold(otherPerson, why)
	if err != nil || !res.GetRecordMissing() || res.GetAlreadyHeld() {
		t.Fatalf("Hold: %v %v", res, err)
	}
	_, err = root.release(otherPerson)
	if code, word := refusalOf(t, err); code != connect.CodeUnavailable || word != "audit" {
		t.Errorf("Release: %v %v", code, word)
	}
	_, err = root.holds()
	if code, _ := refusalOf(t, err); code != connect.CodeUnavailable {
		t.Errorf("ListHolds: %v", code)
	}
	o.transport.err = nil
	if _, ok := o.refreshes(rt); ok {
		t.Error("the person is not held")
	}
	if h := root.mustHolds(); len(h) != 1 {
		t.Errorf("holds: %v", h)
	}
}

func TestRootNamesAPersonAsAnOperatorDoes(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	root := o.rootOn("node1", testerIsRoot)
	for person, want := range map[string]struct {
		code connect.Code
		word string
	}{
		"workforce/nobody": {connect.CodeNotFound, "person"},
		"elsewhere/pat":    {connect.CodeNotFound, "person"},
		"pat":              {connect.CodeInvalidArgument, "person"},
		"":                 {connect.CodeInvalidArgument, "person"},
	} {
		_, err := root.hold(person, why)
		if code, word := refusalOf(t, err); code != want.code || word != want.word {
			t.Errorf("Hold %q: %v %v", person, code, word)
		}
		_, err = root.release(person)
		if code, _ := refusalOf(t, err); code != want.code {
			t.Errorf("Release %q: %v", person, code)
		}
		_, err = root.endAll(person)
		if code, _ := refusalOf(t, err); code != want.code {
			t.Errorf("End %q: %v", person, code)
		}
	}
	for _, reason := range []string{"", " ", "a\nb", strings.Repeat("a", 257)} {
		_, err := root.hold(otherPerson, reason)
		if code, word := refusalOf(t, err); code != connect.CodeInvalidArgument || word != "reason" {
			t.Errorf("reason %q: %v %v", reason, code, word)
		}
	}
	if n := o.store.count("person-hold", testTenant); n != 0 {
		t.Fatalf("%d holds", n)
	}
}

// A second hold changes nothing, whoever set the first one; and what root set, an operator sees and may release.
func TestTheHoldsOfRootAndOfAnOperatorAreOneList(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	o.another("kim")
	root := o.rootOn("node1", testerIsRoot)
	if _, err := root.hold(otherPerson, why); err != nil {
		t.Fatal(err)
	}
	if res := o.mustHold(otherPerson, "another reason"); !res.GetAlreadyHeld() {
		t.Errorf("an operator's second hold: %v", res)
	}
	if res, err := root.hold(otherPerson, "a third one"); err != nil || !res.GetAlreadyHeld() {
		t.Errorf("root's second hold: %v %v", res, err)
	}
	if h := o.held(); h.GetHeldByNode() != "node1" || h.GetReason() != why || len(h.GetHeldBy()) != 0 {
		t.Errorf("as an operator sees it: %v", h)
	}
	o.mustHold("workforce/kim", why)
	h := root.mustHolds()
	i := slices.IndexFunc(h, func(h *personsv2alpha1.HeldPerson) bool { return h.GetPerson() == "workforce/kim" })
	if len(h) != 2 || i < 0 || h[i].GetHeldByNode() != "" || !slices.Contains(h[i].GetHeldBy(), operatorPerson) {
		t.Errorf("holds: %v", h)
	}
	if _, err := o.release(otherPerson); err != nil {
		t.Errorf("an operator releases a person whom root held: %v", err)
	}
	if _, err := root.release("workforce/kim"); err != nil {
		t.Errorf("root releases a person whom an operator held: %v", err)
	}
	if h := root.mustHolds(); len(h) != 0 {
		t.Errorf("holds: %v", h)
	}
}

// The hold is in the shared store: two nodes that hold the person at once make one, both say that the person is held, and either
// node sees it and takes it away.
//
// verifies: REQ-SUBJ-076
func TestTwoNodesHoldAPersonAtOnce(t *testing.T) {
	o := newHolders(t)
	_, rt := o.another(operatorWho)
	nodes := []*rootSide{o.rootOn("node1", testerIsRoot), o.rootOn("node2", testerIsRoot)}
	res := make([]*personsv2alpha1.HoldResponse, len(nodes))
	errs := make([]error, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Go(func() { res[i], errs[i] = n.hold(operatorPerson, why) })
	}
	wg.Wait()
	already := 0
	for i := range nodes {
		if errs[i] != nil {
			t.Fatalf("node %d: %v", i+1, errs[i])
		}
		if res[i].GetAlreadyHeld() {
			already++
		}
	}
	if already != 1 || o.store.count("person-hold", testTenant) != 1 {
		t.Fatalf("%d of the two found the person held, %d holds", already, o.store.count("person-hold", testTenant))
	}
	if _, ok := o.refreshes(rt); ok {
		t.Error("not held")
	}
	for i, n := range nodes {
		if h := n.mustHolds(); len(h) != 1 {
			t.Errorf("node %d: %v", i+1, h)
		}
	}
	if done, err := nodes[1].release(operatorPerson); err != nil || done.GetNotHeld() {
		t.Fatalf("Release: %v %v", done, err)
	}
	if h := nodes[0].mustHolds(); len(h) != 0 {
		t.Errorf("node 1 after a release on node 2: %v", h)
	}
}

// When policy does not answer, root holds nobody: there is no grant to write with.
func TestRootWithoutPolicyHoldsNobody(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	opts := o.opts
	opts.Policy = noPolicy{}
	e := *o.env
	e.opts = opts
	root := e.rootOn("node1", testerIsRoot)
	if _, err := root.hold(otherPerson, why); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("Hold: %v", err)
	}
	if n := o.store.count("person-hold", testTenant); n != 0 {
		t.Fatalf("%d holds", n)
	}
}

type noPolicy struct{}

func (noPolicy) Decide(context.Context, *connect.Request[policyv2alpha1.DecideRequest]) (*connect.Response[policyv2alpha1.DecideResponse], error) {
	return nil, connect.NewError(connect.CodeUnavailable, errors.New("policy"))
}

func TestAnAdminSocketNeedsTheNameOfItsNode(t *testing.T) {
	e := newEnv(t, nil)
	for _, node := range []string{"", "Node1", "a/b", "a:b", "a b", strings.Repeat("a", 65)} {
		opts := e.opts
		opts.AdminSocket, opts.Node = "/run/admin.sock", node
		if _, err := sessiond.New(opts); err == nil {
			t.Errorf("node %q was taken", node)
		}
	}
	// Without the socket, the name is not asked for.
	if _, err := sessiond.New(e.opts); err != nil {
		t.Error(err)
	}
}

// serveSession runs session as Serve does, in dir, with an admin socket when node is set, and answers how it ended.
func serveSession(ctx context.Context, t *testing.T, e *env, dir, node string) <-chan error {
	t.Helper()
	opts := e.opts
	if node != "" {
		opts.AdminSocket, opts.Node = filepath.Join(dir, "admin.sock"), node
	}
	svc, err := sessiond.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	cfg := rpc.WithNameResolver(svc.ServerConfig(filepath.Join(dir, "session.sock")),
		func(uid uint32) (string, uint32, bool) { return "entry", 0, uid == self })
	done := make(chan error, 1)
	go func() { done <- svc.ServeWith(ctx, cfg) }()
	return done
}

// appears waits for a file.
func appears(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not appear", filepath.Base(path))
		}
	}
}

// Serve has the admin socket beside the listener when Options name it, to root alone, and no such socket when they do not.
//
// verifies: REQ-SUBJ-075
func TestServeHasTheAdminSocketOnlyWhenItIsNamed(t *testing.T) {
	e := newEnv(t, nil)
	for _, node := range []string{"node1", ""} {
		dir := shortDir(t)
		ctx, cancel := context.WithCancel(context.Background())
		done := serveSession(ctx, t, e, dir, node)
		appears(t, filepath.Join(dir, "session.sock"))
		admin := filepath.Join(dir, "admin.sock")
		if node != "" {
			appears(t, admin)
			if fi, err := os.Lstat(admin); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("the admin socket: %v %v", fi, err)
			}
			if os.Getuid() != 0 {
				hc, url := rpc.Dial(admin)
				_, err := personsv2alpha1connect.NewPersonsServiceClient(hc, url, rpc.ClientOptions()...).
					ListHolds(ctx, ask("", &personsv2alpha1.ListHoldsRequest{}))
				if connect.CodeOf(err) != connect.CodePermissionDenied {
					t.Errorf("an ordinary user: %v", err)
				}
			}
		} else if _, err := os.Lstat(admin); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("an admin socket that nobody named: %v", err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}
}

// A session whose admin socket cannot be served does not run on without it.
func TestServeEndsWhenTheAdminSocketCannotBeServed(t *testing.T) {
	e := newEnv(t, nil)
	dir := shortDir(t)
	if err := os.WriteFile(filepath.Join(dir, "admin.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	select {
	case err := <-serveSession(ctx, t, e, dir, "node1"):
		if err == nil || !strings.Contains(err.Error(), "is not a socket") {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session runs on without its admin socket")
	}
}
