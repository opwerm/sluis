//go:build sluis_test

package sessiond_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

const why = "laptop lost on the train"

// denyHeld is the rule of an installation that refuses a held person (`person-not-live` of the local one). session only
// tells policy the state.
func denyHeld(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	if r.GetPerson().GetState() != "held" {
		return nil, nil //nolint:nilnil // the fake's default answers
	}
	return denyAll(r)
}

// newHolders is newOperators under a policy that refuses a held person.
func newHolders(t *testing.T) *operators {
	t.Helper()
	o := newOperators(t)
	o.policy.decide = denyHeld
	return o
}

func (o *operators) hold(person, reason string) (*personsv2alpha1.HoldResponse, error) {
	res, err := o.persons.Hold(context.Background(), ask(o.token, &personsv2alpha1.HoldRequest{Person: person, Reason: reason}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (o *operators) mustHold(person, reason string) *personsv2alpha1.HoldResponse {
	o.t.Helper()
	res, err := o.hold(person, reason)
	if err != nil {
		o.t.Fatalf("Hold: %v", err)
	}
	return res
}

func (o *operators) release(person string) (*personsv2alpha1.ReleaseResponse, error) {
	res, err := o.persons.Release(context.Background(), ask(o.token, &personsv2alpha1.ReleaseRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (o *operators) holds() *personsv2alpha1.ListHoldsResponse {
	o.t.Helper()
	res, err := o.persons.ListHolds(context.Background(), ask(o.token, &personsv2alpha1.ListHoldsRequest{}))
	if err != nil {
		o.t.Fatalf("ListHolds: %v", err)
	}
	return res.Msg
}

// held is the one hold of the list, which must be alone in it.
func (o *operators) held() *personsv2alpha1.HeldPerson {
	o.t.Helper()
	res := o.holds()
	if len(res.GetHolds()) != 1 || res.GetMore() || res.GetUnreadable() != 0 {
		o.t.Fatalf("holds: %v", res)
	}
	return res.GetHolds()[0]
}

// verifies: REQ-SUBJ-043
func TestAHoldRefusesTheNextRequestAndAReleaseEndsIt(t *testing.T) {
	o := newHolders(t)
	_, rt := o.another(otherWho)

	res := o.mustHold(otherPerson, why)
	if res.GetAlreadyHeld() || res.GetRecordMissing() {
		t.Fatalf("Hold: %v", res)
	}
	if _, ok := o.refreshes(rt); ok {
		t.Fatal("a held person refreshed")
	}
	rec := o.text("person.hold")
	got := o.lastRecord("person.hold")
	if userOf(got) == "" || factsOf(got)["person"] == nil || factsOf(got)["person_account"] == nil || factsOf(got)["already"] != false {
		t.Fatalf("record: %s", rec)
	}
	// Neither the reason nor the account is in the log.
	for _, secret := range []string{why, otherPerson, "train"} {
		if strings.Contains(rec, secret) {
			t.Fatalf("the record holds %q: %s", secret, rec)
		}
	}
	h := o.held()
	if h.GetPerson() != otherPerson || h.GetReason() != why || !slices.Contains(h.GetHeldBy(), "workforce/"+operatorWho) || !h.GetHeldAt().AsTime().Equal(o.clk.now()) {
		t.Fatalf("holds: %v", h)
	}

	done, err := o.release(otherPerson)
	if err != nil || done.GetNotHeld() {
		t.Fatalf("Release: %v %v", done, err)
	}
	if len(o.holds().GetHolds()) != 0 {
		t.Fatal("still held")
	}
	// The sign-in was not ended by the hold, so it refreshes again.
	if _, ok := o.refreshes(rt); !ok {
		t.Fatal("a released person did not refresh")
	}
	if factsOf(o.lastRecord("person.release"))["not_held"] != false {
		t.Fatalf("record: %s", o.text("person.release"))
	}
	again, err := o.release(otherPerson)
	if err != nil || !again.GetNotHeld() {
		t.Fatalf("Release of a person who is not held: %v %v", again, err)
	}
}

func TestASecondHoldChangesNothing(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	o.mustHold(otherPerson, why)
	first := o.held()
	o.clk.advance(time.Second)

	res := o.mustHold(otherPerson, "another reason")
	if !res.GetAlreadyHeld() || res.GetRecordMissing() {
		t.Fatalf("Hold: %v", res)
	}
	if h := o.held(); h.GetReason() != why || !h.GetHeldAt().AsTime().Equal(first.GetHeldAt().AsTime()) {
		t.Fatalf("holds: %v", h)
	}
}

func TestAnOperatorCannotHoldOrReleaseThemselves(t *testing.T) {
	o := newHolders(t)
	// By the account they signed in with.
	_, err := o.hold("workforce/"+operatorWho, why)
	if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "self" {
		t.Fatalf("Hold: %v %v", code, word)
	}
	_, err = o.release("workforce/" + operatorWho)
	if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "self" {
		t.Fatalf("Release: %v %v", code, word)
	}
	if len(o.holds().GetHolds()) != 0 {
		t.Fatal("held")
	}
}

// An account of the operator that they did not sign in with is theirs all the same: the link says so.
func TestAnOperatorCannotHoldThemselvesByAnotherAccount(t *testing.T) {
	o := newHolders(t)
	operator := o.store.ids("person", testTenant)[0]
	first := o.store.ids("upstream-link", testTenant)
	o.another("second-account")
	for _, id := range o.store.ids("upstream-link", testTenant) {
		if slices.Contains(first, id) {
			continue
		}
		link, err := sealAsWinner(o.env, testTenant, id, operator)
		if err != nil {
			t.Fatal(err)
		}
		o.store.putRaw("upstream-link", testTenant, id, link)
	}
	_, err := o.hold("workforce/second-account", why)
	if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "self" {
		t.Fatalf("Hold: %v %v", code, word)
	}
	_, err = o.release("workforce/second-account")
	if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "self" {
		t.Fatalf("Release: %v %v", code, word)
	}
	if n := o.store.count("person-hold", testTenant); n != 0 {
		t.Fatalf("%d holds", n)
	}
}

func TestAHoldIsRefusedWithoutSayingWhetherThePersonExists(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)

	o.policy.decide = denyAll
	var texts []string
	for _, person := range []string{otherPerson, "workforce/nobody"} {
		_, err := o.hold(person, why)
		code, word := refusalOf(t, err)
		if code != connect.CodePermissionDenied || word != "rule" {
			t.Fatalf("%s: %v %v", person, code, word)
		}
		texts = append(texts, err.Error())
		_, err = o.release(person)
		if code, _ := refusalOf(t, err); code != connect.CodePermissionDenied {
			t.Fatalf("release %s: %v", person, code)
		}
	}
	if texts[0] != texts[1] {
		t.Fatalf("the denials differ: %v", texts)
	}
	_, err := o.persons.ListHolds(context.Background(), ask(o.token, &personsv2alpha1.ListHoldsRequest{}))
	if code, _ := refusalOf(t, err); code != connect.CodePermissionDenied {
		t.Fatalf("ListHolds: %v", code)
	}

	o.policy.decide = denyHeld
	_, err = o.hold("workforce/nobody", why)
	if code, word := refusalOf(t, err); code != connect.CodeNotFound || word != "person" {
		t.Fatalf("a person who never signed in: %v %v", code, word)
	}
}

func TestOnlyThePersonsOwnTokenMayHold(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	agent := o.resign(o.token, "at+jwt", func(c map[string]any) { c["act"] = map[string]any{"sub": "spiffe://example.test/agent"} })
	exchanged := o.resign(o.token, "at+jwt", ofAServerInFront(t))
	for _, token := range []string{"", agent, exchanged} {
		_, err := o.persons.Hold(context.Background(), ask(token, &personsv2alpha1.HoldRequest{Person: otherPerson, Reason: why}))
		if code, word := refusalOf(t, err); code != connect.CodeUnauthenticated || word != "token" {
			t.Fatalf("Hold: %v %v", code, word)
		}
		_, err = o.persons.ListPasskeys(context.Background(), ask(token, &personsv2alpha1.ListPasskeysRequest{Person: otherPerson}))
		if code, word := refusalOf(t, err); code != connect.CodeUnauthenticated || word != "token" {
			t.Fatalf("ListPasskeys: %v %v", code, word)
		}
		_, err = o.persons.RemovePasskey(context.Background(), ask(token, &personsv2alpha1.RemovePasskeyRequest{Person: otherPerson, Passkey: "abcdefgh"}))
		if code, word := refusalOf(t, err); code != connect.CodeUnauthenticated || word != "token" {
			t.Fatalf("RemovePasskey: %v %v", code, word)
		}
	}
	if len(o.holds().GetHolds()) != 0 {
		t.Fatal("held")
	}
}

// verifies: REQ-SUBJ-058
func TestTheReasonIsRequiredAndSealed(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	for name, reason := range map[string]string{
		"empty": "", "blank": "   ", "long": strings.Repeat("a", 257), "newline": "a\nb", "escape": "a\x1b[2J",
		"override": "a\u202eb", "zero width": "a\u200bb", "no-break space": "a\u00a0b", "variation": "a\ufe0f", "braille blank": "\u2800",
	} {
		_, err := o.hold(otherPerson, reason)
		if code, word := refusalOf(t, err); code != connect.CodeInvalidArgument || word != "reason" {
			t.Fatalf("%s: %v %v", name, code, word)
		}
	}
	longest := strings.Repeat("é", 128)
	o.mustHold(otherPerson, longest)
	if o.held().GetReason() != longest {
		t.Fatal("the reason came back changed")
	}
	for _, v := range o.store.values("person-hold") {
		if strings.Contains(string(v), "é") || strings.Contains(string(v), otherPerson) {
			t.Fatalf("stored in the clear: %q", v)
		}
	}
}

// verifies: REQ-SUBJ-043
func TestAHoldIsMadeAlthoughItCannotBeRecorded(t *testing.T) {
	o := newHolders(t)
	_, rt := o.another(otherWho)
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("spool"))

	res, err := o.hold(otherPerson, why)
	if err != nil || !res.GetRecordMissing() || res.GetAlreadyHeld() {
		t.Fatalf("Hold: %v %v", res, err)
	}
	o.transport.err = nil
	if _, ok := o.refreshes(rt); ok {
		t.Fatal("not held")
	}
}

func TestWithoutItsRecordAPersonStaysHeld(t *testing.T) {
	o := newHolders(t)
	_, rt := o.another(otherWho)
	o.mustHold(otherPerson, why)
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("spool"))

	_, err := o.release(otherPerson)
	if code, word := refusalOf(t, err); code != connect.CodeUnavailable || word != "audit" {
		t.Fatalf("Release: %v %v", code, word)
	}
	_, err = o.persons.ListHolds(context.Background(), ask(o.token, &personsv2alpha1.ListHoldsRequest{}))
	if code, _ := refusalOf(t, err); code != connect.CodeUnavailable {
		t.Fatalf("ListHolds: %v", code)
	}
	o.transport.err = nil
	if _, ok := o.refreshes(rt); ok {
		t.Fatal("released without its record")
	}
}

func TestAHoldMadeWhileAReleaseRunsStays(t *testing.T) {
	o := newHolders(t)
	_, rt := o.another(otherWho)
	o.mustHold(otherPerson, why)

	// Another operator's hold arrives between the release's claim of the hold and its delete.
	o.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		if op := ops[0]; op.GetAddress().GetKind() == "person-hold" && op.GetVerb() == storev2alpha1.Verb_DELETE {
			s.touchLocked(op.GetAddress())
		}
	}
	_, err := o.release(otherPerson)
	if code, word := refusalOf(t, err); code != connect.CodeAborted || word != "hold" {
		t.Fatalf("Release: %v %v", code, word)
	}
	o.store.beforeWrite = nil
	if _, ok := o.refreshes(rt); ok {
		t.Fatal("not held")
	}
	if got := o.lastRecord("person.release"); factsOf(got) == nil || got["status_code"] != "changed" {
		t.Fatalf("record: %s", o.text("person.release"))
	}
}

func TestAReadOfHoldsCountsWhatItCannotRead(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	o.mustHold(otherPerson, why)
	o.store.putRaw("person-hold", testTenant, strings.Repeat("a", 26), []byte{1})

	res := o.holds()
	if len(res.GetHolds()) != 1 || res.GetUnreadable() != 1 || res.GetMore() {
		t.Fatalf("holds: %v", res)
	}
	if f := factsOf(o.lastRecord("person.holds")); f["listed"] != float64(1) || f["unreadable"] != float64(1) {
		t.Fatalf("record: %s", o.text("person.holds"))
	}
}

func TestAPolicyThatCannotAnswerHoldsNobody(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	o.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("policy"))
	}
	if _, err := o.hold(otherPerson, why); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("Hold: %v", err)
	}
	o.policy.decide = denyHeld
	if len(o.holds().GetHolds()) != 0 {
		t.Fatal("held")
	}
}

// A token taken before the hold is good until it expires. Its holder does nothing with another person, and the rules of the
// installation are not asked: these allow everything.
//
// verifies: REQ-SUBJ-043
func TestAHeldOperatorDoesNothing(t *testing.T) {
	o := newOperators(t)
	before := o.store.ids("person", testTenant)
	o.another(otherWho)
	o.mustHold(otherPerson, why)
	list := o.mustList(otherPerson).GetList()
	var operator string
	for _, id := range before {
		operator = id
	}
	o.store.putRaw("person-hold", testTenant, operator, []byte{1})
	asked := len(o.policy.requests())

	calls := map[string]func() error{
		"session.list": func() error { _, err := o.list(otherPerson); return err },
		"session.end": func() error {
			_, err := o.end(&sessionsv2alpha1.EndRequest{Person: otherPerson, Session: 1, List: list})
			return err
		},
		"session.end all": func() error { _, err := o.endAll(otherPerson); return err },
		"person.hold":     func() error { _, err := o.hold(otherPerson, why); return err },
		"person.release":  func() error { _, err := o.release(otherPerson); return err },
		"person.holds": func() error {
			_, err := o.persons.ListHolds(context.Background(), ask(o.token, &personsv2alpha1.ListHoldsRequest{}))
			return err
		},
		"person.list":           func() error { _, err := o.people(); return err },
		"person.passkeys":       func() error { _, err := o.passkeys(otherPerson); return err },
		"person.passkey_remove": func() error { _, err := o.removePasskey(otherPerson, "abcdefgh"); return err },
		"person.rewrap":         func() error { _, err := o.rewrap(0, ""); return err },
	}
	for name, call := range calls {
		action, _, _ := strings.Cut(name, " ")
		code, word := refusalOf(t, call())
		if code != connect.CodePermissionDenied || word != "rule" {
			t.Fatalf("%s: %v %v", name, code, word)
		}
		if r := o.lastRecord(action); r["status_code"] != "held" || userOf(r) == "" {
			t.Fatalf("%s: record %s", name, o.text(action))
		}
	}
	if n := len(o.policy.requests()); n != asked {
		t.Fatalf("policy was asked %d times for a held operator", n-asked)
	}
	if n := o.store.count("person-hold", testTenant); n != 2 {
		t.Fatalf("%d holds", n)
	}
}

func TestTheHoldsAreTheNewestFirstAndBounded(t *testing.T) {
	o := newHolders(t)
	o.another(otherWho)
	o.another("quinn")
	o.mustHold(otherPerson, "first")
	o.clk.advance(time.Second)
	o.mustHold("workforce/quinn", "second")
	res := o.holds()
	if len(res.GetHolds()) != 2 || res.GetMore() || res.GetHolds()[0].GetReason() != "second" || res.GetHolds()[1].GetReason() != "first" {
		t.Fatalf("holds: %v", res)
	}

	// Past the bound of 1000 the answer says that there are more.
	for i := range 999 {
		o.store.putRaw("person-hold", testTenant, fmt.Sprintf("x%025d", i), []byte{1})
	}
	res = o.holds()
	if !res.GetMore() || len(res.GetHolds())+int(res.GetUnreadable()) != 1000 {
		t.Fatalf("holds: %d listed, %d unreadable, more %v", len(res.GetHolds()), res.GetUnreadable(), res.GetMore())
	}
}
