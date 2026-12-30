//go:build sluis_test

package sessiond_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/refusal"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

const (
	patName  = "Pat Pérez"
	patEmail = "pat.perez@example.test"
)

// saysName is says with a name and an e-mail address.
func (e *env) saysName(who, name, email string) {
	e.says(who, acrMFA, 0)
	plain := e.upstream.completeFn
	e.upstream.completeFn = func(r *integrationv2alpha1.CompleteRequest) (*integrationv2alpha1.Assertion, error) {
		a, err := plain(r)
		if a != nil {
			a.Name, a.Email = name, email
		}
		return a, err
	}
}

// comes signs who in at the upstream with a browser of their own.
func (e *env) comes(who, name, email string) *browser {
	e.t.Helper()
	e.saysName(who, name, email)
	b := &browser{e: e}
	b.signIn()
	return b
}

// kept is what the store holds of the names, opened.
func (e *env) kept() []*sessionv2alpha1.PersonName {
	e.t.Helper()
	var out []*sessionv2alpha1.PersonName
	for _, id := range e.store.ids("person-name", testTenant) {
		raw, _, _ := e.store.raw("person-name", testTenant, id)
		pt, err := e.key.openForTest("data", &typev2alpha1.Address{Kind: "person-name", Tenant: testTenant, Id: id}, raw)
		if err != nil {
			e.t.Fatal(err)
		}
		n := &sessionv2alpha1.PersonName{}
		if err := proto.Unmarshal(pt, n); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func (e *env) onlyKept() *sessionv2alpha1.PersonName {
	e.t.Helper()
	k := e.kept()
	if len(k) != 1 {
		e.t.Fatalf("%d names, want 1", len(k))
	}
	return k[0]
}

func (o *operators) people() (*personsv2alpha1.ListPeopleResponse, error) {
	res, err := o.persons.ListPeople(context.Background(), ask(o.token, &personsv2alpha1.ListPeopleRequest{}))
	if err != nil {
		return nil, err
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		o.t.Error("the list may be cached")
	}
	return res.Msg, nil
}

func (o *operators) mustPeople() *personsv2alpha1.ListPeopleResponse {
	o.t.Helper()
	res, err := o.people()
	if err != nil {
		o.t.Fatalf("ListPeople: %v", err)
	}
	return res
}

func accountsOf(people []*personsv2alpha1.KnownPerson) []string {
	var out []string
	for _, p := range people {
		out = append(out, p.GetPerson())
	}
	return out
}

// verifies: REQ-SUBJ-084
func TestTheNameOfAPersonIsKeptSealed(t *testing.T) {
	e := newEnv(t, nil)
	e.comes(otherWho, patName, patEmail)
	n := e.onlyKept()
	if n.GetAccount() != otherPerson || n.GetName() != patName || n.GetEmail() != patEmail || !n.GetSeenAt().AsTime().Equal(e.clk.now()) {
		t.Fatalf("kept: %v", n)
	}
	if people := e.store.ids("person", testTenant); !slices.Equal(people, e.store.ids("person-name", testTenant)) {
		t.Fatal("the name is not under the subject of the person")
	}
	for _, kind := range []string{"person-name", "person", "upstream-link", "auth-code", "browser-session", "session-chain"} {
		for _, v := range e.store.values(kind) {
			if bytes.Contains(v, []byte(patName)) || bytes.Contains(v, []byte(patEmail)) {
				t.Errorf("an item of %s holds the name or the address in clear", kind)
			}
		}
	}
}

// verifies: REQ-SUBJ-085
func TestEachSignInAtTheUpstreamReplacesTheName(t *testing.T) {
	e := newEnv(t, nil)
	e.comes(otherWho, patName, patEmail)
	e.clk.advance(time.Hour)
	b := e.comes(otherWho, "Pat Novak", "")
	n := e.onlyKept()
	if n.GetName() != "Pat Novak" || n.GetEmail() != "" || !n.GetSeenAt().AsTime().Equal(e.clk.now()) {
		t.Fatalf("kept: %v", n)
	}

	// A browser that is signed in already gets its code without the upstream, and changes nothing.
	at := e.clk.now()
	e.clk.advance(time.Minute)
	if upstream, _, _ := b.ask(); upstream {
		t.Fatal("the upstream was asked")
	}
	if n := e.onlyKept(); !n.GetSeenAt().AsTime().Equal(at) {
		t.Fatalf("a sign-in without the upstream wrote the name: %v", n)
	}
}

// One name and one address on two accounts are two people, and each has an entry of their own.
//
// verifies: REQ-SUBJ-039
func TestTheSameNameAndAddressAreTwoPeople(t *testing.T) {
	e := newEnv(t, nil)
	e.comes(otherWho, patName, patEmail)
	e.comes("quinn", patName, patEmail)
	if n := e.store.count("person", testTenant); n != 2 {
		t.Fatalf("%d people, want 2", n)
	}
	k := e.kept()
	if len(k) != 2 || k[0].GetAccount() == k[1].GetAccount() {
		t.Fatalf("kept: %v", k)
	}
}

func TestWhatAnOperatorCouldNotReadIsNotKept(t *testing.T) {
	for name, v := range map[string]string{
		"a line break":        "Pat\nroot",
		"text turned around":  "Pat \u202etac",
		"a character unseen":  "Pat\u200bPat",
		"longer than 256":     strings.Repeat("a", 257),
		"nothing but a space": " ",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.comes(otherWho, v, v)
			if n := e.onlyKept(); n.GetName() != "" || n.GetEmail() != "" || n.GetAccount() != otherPerson {
				t.Fatalf("kept: %v", n)
			}
		})
	}
}

// A name that cannot be written does not keep anybody out, and the log line about it says neither the name nor who it is.
//
// verifies: REQ-SUBJ-086, REQ-SUBJ-087
func TestASignInDoesNotNeedTheName(t *testing.T) {
	e := newEnv(t, nil)
	e.store.beforeWrite = func(_ *fakeStore, ops []*storev2alpha1.Operation) {
		if ops[0].GetAddress().GetKind() == "person-name" {
			ops[0].Verb = storev2alpha1.Verb_UPDATE // refused: the item is not there
			ops[0].IfVersion = 9
		}
	}
	lines, raw := logLines(t, func() { e.comes(otherWho, patName, patEmail) })
	if len(e.kept()) != 0 {
		t.Fatal("the write was not refused")
	}
	if !strings.Contains(raw, "the name of a person was not kept") {
		t.Fatalf("the log does not say so: %v", lines)
	}
	for _, secret := range []string{patName, patEmail, otherPerson} {
		if strings.Contains(raw, secret) {
			t.Fatalf("the log holds %q", secret)
		}
	}
}

func TestNothingIsKeptOfSomebodyWhoIsRefused(t *testing.T) {
	e := newEnv(t, nil)
	e.policy.decide = denyAll
	e.saysName(otherWho, patName, patEmail)
	b := &browser{e: e}
	_, a, _ := b.ask()
	if q := location(t, b.back(a)).Query(); q.Get("error") != "access_denied" {
		t.Fatalf("not refused: %v", q)
	}
	if len(e.kept()) != 0 {
		t.Fatal("the name of a refused person was kept")
	}
}

// verifies: REQ-SUBJ-086, REQ-SUBJ-088
func TestAnOperatorListsThePeople(t *testing.T) {
	o := newHolders(t)
	var res *personsv2alpha1.ListPeopleResponse
	_, raw := logLines(t, func() {
		o.comes(otherWho, patName, patEmail)
		o.comes("quinn", "adam Quinn", "quinn@example.test")
		o.mustHold(otherPerson, why)
		res = o.mustPeople()
	})
	// By name whatever its case; the operator's upstream sent none, so they are last.
	want := []string{"workforce/quinn", otherPerson, "workforce/" + operatorWho}
	if got := accountsOf(res.GetPeople()); !slices.Equal(got, want) || res.GetMore() || res.GetUnnamed() != 0 || res.GetUnreadable() != 0 {
		t.Fatalf("people: %v", res)
	}
	if p := res.GetPeople()[1]; p.GetName() != patName || p.GetEmail() != patEmail || !p.GetHeld() || p.GetSeenAt() == nil {
		t.Fatalf("person: %v", p)
	}
	if res.GetPeople()[0].GetHeld() || res.GetPeople()[2].GetHeld() {
		t.Fatalf("held: %v", res)
	}
	if f := factsOf(o.lastRecord("person.list")); f["listed"] != float64(3) || f["unnamed"] != float64(0) || f["unreadable"] != float64(0) {
		t.Fatalf("record: %s", o.text("person.list"))
	}
	for _, b := range o.transport.records() {
		raw += string(b)
	}
	for _, r := range o.policy.requests() {
		raw += r.String()
	}
	for _, secret := range []string{patName, "Pérez", patEmail, "adam Quinn", "quinn@example.test"} {
		if strings.Contains(raw, secret) {
			t.Errorf("a log line, an audit record or a question to policy holds %q", secret)
		}
	}
}

func TestTheListOfPeopleSaysWhatItLeavesOut(t *testing.T) {
	o := newHolders(t)
	o.comes(otherWho, patName, patEmail)
	// Somebody whose last sign-in was before names were kept.
	o.store.putRaw("person", testTenant, strings.Repeat("b", 26), []byte{1})
	o.store.putRaw("person", testTenant, strings.Repeat("c", 26), []byte{1})
	o.store.putRaw("person-name", testTenant, strings.Repeat("c", 26), []byte{1})
	res := o.mustPeople()
	if len(res.GetPeople()) != 2 || res.GetUnnamed() != 1 || res.GetUnreadable() != 1 || res.GetMore() {
		t.Fatalf("people: %v", res)
	}
	for i := range 1000 {
		o.store.putRaw("person-name", testTenant, fmt.Sprintf("0%025d", i), []byte{1})
	}
	res = o.mustPeople()
	if !res.GetMore() || len(res.GetPeople())+int(res.GetUnreadable()) != 1000 {
		t.Fatalf("%d listed, %d unreadable, more %v", len(res.GetPeople()), res.GetUnreadable(), res.GetMore())
	}
}

// verifies: REQ-SUBJ-088
func TestThePeopleAreListedOnlyByPolicyAndWithARecord(t *testing.T) {
	o := newHolders(t)
	o.comes(otherWho, patName, patEmail)

	o.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		if r.GetAction() == "person.list" {
			return denyAll(r)
		}
		return nil, nil //nolint:nilnil // the fake's default answers
	}
	_, err := o.people()
	if code, word := refusalOf(t, err); code != connect.CodePermissionDenied || word != "rule" {
		t.Fatalf("denied: %v %v", code, word)
	}
	o.policy.decide = nil

	agent := o.resign(o.token, "at+jwt", func(c map[string]any) { c["act"] = map[string]any{"sub": "spiffe://example.test/agent"} })
	other := o.resign(o.token, "at+jwt", func(c map[string]any) { c["aud"] = "kv" })
	for name, token := range map[string]string{"none": "", "an agent's": agent, "for another audience": other} {
		_, err := o.persons.ListPeople(context.Background(), ask(token, &personsv2alpha1.ListPeopleRequest{}))
		if code, word := refusalOf(t, err); code != connect.CodeUnauthenticated || word != "token" {
			t.Errorf("a token that is %s: %v %v", name, code, word)
		}
	}

	o.transport.err = refusal.New(connect.CodeUnavailable, "transport", "down")
	if res, err := o.people(); err == nil {
		t.Fatalf("listed without a record: %v", res)
	}
}

// verifies: REQ-SUBJ-089
func TestRootOnANodeDoesNotGetThePeople(t *testing.T) {
	o := newHolders(t)
	o.comes(otherWho, patName, patEmail)
	root := o.rootOn("node1", testerIsRoot)
	before := len(o.policy.requests())
	_, err := root.persons.ListPeople(context.Background(), ask("", &personsv2alpha1.ListPeopleRequest{}))
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeUnimplemented {
		t.Fatalf("ListPeople: %v", err)
	}
	if len(o.policy.requests()) != before {
		t.Fatal("policy was asked")
	}
}
