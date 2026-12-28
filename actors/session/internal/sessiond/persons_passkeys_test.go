//go:build sluis_test

package sessiond_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"sluis.id/actors/session/internal/sessiond"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

const passkeySegment = "staff-passkey"

// keyholders are an operator and another person who may have passkeys.
type keyholders struct {
	*operators
	operator string // the operator's subject
	other    string // the subject of otherPerson
}

func newKeyholders(t *testing.T) *keyholders {
	t.Helper()
	o := newHolders(t)
	k := &keyholders{operators: o, operator: o.store.ids("person", testTenant)[0]}
	k.other = o.newPerson(otherWho)
	putPasskeyConfig(o.env, []string{passkeyOrigin})
	return k
}

// newPerson signs who in for the first time and returns their subject.
func (o *operators) newPerson(who string) string {
	o.t.Helper()
	before := o.store.ids("person", testTenant)
	o.another(who)
	for _, id := range o.store.ids("person", testTenant) {
		if !slices.Contains(before, id) {
			return id
		}
	}
	o.t.Fatalf("%s is no new person", who)
	return ""
}

// addKey gives subject a new passkey and returns it with the id of its item.
func (e *env) addKey(subject string) (*softKey, string) {
	e.t.Helper()
	before := e.store.ids(passkeySegment, testTenant)
	k := newSoftKey(e.t, 32, false)
	k.aaguid = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	e.mustRegister(k, subject)
	e.clk.advance(time.Second)
	for _, id := range e.store.ids(passkeySegment, testTenant) {
		if !slices.Contains(before, id) {
			return k, id
		}
	}
	e.t.Fatal("no new passkey")
	return nil, ""
}

// copyKey puts the passkey `from` at the address `to` too, as subject's, under the index of `from`.
func (e *env) copyKey(from, to, subject string) {
	e.t.Helper()
	addr := func(id string) *typev2alpha1.Address {
		return &typev2alpha1.Address{Kind: passkeySegment, Tenant: testTenant, Id: id}
	}
	raw, _, _ := e.store.raw(passkeySegment, testTenant, from)
	plain, err := e.key.openForTest("credential", addr(from), raw)
	if err != nil {
		e.t.Fatal(err)
	}
	r := &sessiond.PasskeyRecord{}
	if err := proto.Unmarshal(plain, r); err != nil {
		e.t.Fatal(err)
	}
	r.Subject = subject
	sealed, err := e.key.sealForTest("credential", addr(to), r)
	if err != nil {
		e.t.Fatal(err)
	}
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	e.store.items[key(passkeySegment, testTenant, to)] = &storedItem{
		value: sealed, version: 1, indexes: e.store.items[key(passkeySegment, testTenant, from)].indexes,
	}
}

func (o *operators) passkeys(person string) (*personsv2alpha1.ListPasskeysResponse, error) {
	res, err := o.persons.ListPasskeys(context.Background(), ask(o.token, &personsv2alpha1.ListPasskeysRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (o *operators) removePasskey(person, passkey string) (*personsv2alpha1.RemovePasskeyResponse, error) {
	res, err := o.persons.RemovePasskey(context.Background(), ask(o.token, &personsv2alpha1.RemovePasskeyRequest{Person: person, Passkey: passkey}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (r *rootSide) passkeys(person string) (*personsv2alpha1.ListPasskeysResponse, error) {
	res, err := r.persons.ListPasskeys(context.Background(), ask("", &personsv2alpha1.ListPasskeysRequest{Person: person}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (r *rootSide) removePasskey(person, passkey string) (*personsv2alpha1.RemovePasskeyResponse, error) {
	res, err := r.persons.RemovePasskey(context.Background(), ask("", &personsv2alpha1.RemovePasskeyRequest{Person: person, Passkey: passkey}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func idsOf(l *personsv2alpha1.ListPasskeysResponse) []string {
	var out []string
	for _, p := range l.GetPasskeys() {
		out = append(out, p.GetId())
	}
	return out
}

// outcomes are the results of the records of an action, the oldest first: 1 is a success, 2 a failure.
func (e *env) outcomes(action string) []int {
	var out []int
	for _, r := range e.records() {
		if r["metadata"].(map[string]any)["event_code"] == action {
			out = append(out, int(r["status_id"].(float64)))
		}
	}
	return out
}

// verifies: REQ-SUBJ-078
func TestAnOperatorRemovesOnePasskeyOfAPerson(t *testing.T) {
	o := newKeyholders(t)
	stolen, stolenID := o.addKey(o.other)
	good, goodID := o.addKey(o.other)
	if _, err := o.assert(good); err != nil {
		t.Fatal(err)
	}

	list, err := o.passkeys(otherPerson)
	if err != nil || !slices.Equal(idsOf(list), []string{stolenID, goodID}) {
		t.Fatalf("ListPasskeys: %v %v", list, err)
	}
	first, second := list.GetPasskeys()[0], list.GetPasskeys()[1]
	if first.GetClass() != "hardware" || first.GetModel() != "01020304-0506-0708-090a-0b0c0d0e0f10" || first.GetLastUsedAt() != nil ||
		!first.GetAddedAt().AsTime().Before(second.GetAddedAt().AsTime()) || !second.GetLastUsedAt().AsTime().Equal(o.clk.now()) {
		t.Errorf("listed: %v", list)
	}
	if f := factsOf(o.lastRecord("person.passkeys")); f["listed"] != float64(2) || f["person"] == nil || f["person_account"] == nil {
		t.Errorf("record of the list: %v", f)
	}

	asked := len(o.policy.requests())
	res, err := o.removePasskey(otherPerson, stolenID)
	if err != nil || res.GetPasskey() != stolenID || res.GetIncomplete() || res.GetLeft() != 1 {
		t.Fatalf("RemovePasskey: %v %v", res, err)
	}
	if q := o.policy.requests()[asked]; q.GetAction() != "person.passkey_remove" || q.GetResource().GetId() != otherPerson {
		t.Errorf("the question: %v", q)
	}
	r := o.lastRecord("person.passkey_remove")
	if f := factsOf(r); f["passkey"] != stolenID || f["person"] == nil || f["person_account"] == nil || f["client"] == nil || userOf(r) == "" || r["status_id"] != float64(1) {
		t.Errorf("record: %s", o.text("person.passkey_remove"))
	}

	if _, err := o.assert(stolen); !errors.Is(err, sessiond.ErrPasskeyUnknown) {
		t.Errorf("the removed passkey: %v", err)
	}
	if _, err := o.assert(good); err != nil {
		t.Errorf("the other passkey: %v", err)
	}

	// The same command again finds nothing to remove, and removes nothing.
	_, err = o.removePasskey(otherPerson, stolenID)
	if code, word := refusalOf(t, err); code != connect.CodeNotFound || word != "passkey" {
		t.Errorf("a second removal: %v %v", code, word)
	}
	if ids := o.store.ids(passkeySegment, testTenant); !slices.Equal(ids, []string{goodID}) {
		t.Errorf("left: %v", ids)
	}
}

// A denial is the same for a person with passkeys, for one who has none and for nobody.
//
// verifies: REQ-SUBJ-078
func TestWithoutARuleNobodyReadsOrRemovesPasskeys(t *testing.T) {
	o := newKeyholders(t)
	_, id := o.addKey(o.other)
	o.policy.decide = denyAll
	for _, person := range []string{otherPerson, "workforce/nobody"} {
		_, err := o.passkeys(person)
		if code, word := refusalOf(t, err); code != connect.CodePermissionDenied || word != "rule" {
			t.Errorf("ListPasskeys %s: %v %v", person, code, word)
		}
		_, err = o.removePasskey(person, id)
		if code, word := refusalOf(t, err); code != connect.CodePermissionDenied || word != "rule" {
			t.Errorf("RemovePasskey %s: %v %v", person, code, word)
		}
	}
	if o.store.count(passkeySegment, testTenant) != 1 {
		t.Error("the passkey is gone")
	}

	o.policy.decide = denyHeld
	_, err := o.passkeys("workforce/nobody")
	if code, word := refusalOf(t, err); code != connect.CodeNotFound || word != "person" {
		t.Errorf("a person who never signed in: %v %v", code, word)
	}
}

// Whoever took an operator's token cannot remove the operator's own passkeys with it, by whichever account they name them. Root on
// a node can, because root is no person.
//
// verifies: REQ-SUBJ-080
func TestAnOperatorCannotRemoveAPasskeyOfTheirOwn(t *testing.T) {
	o := newKeyholders(t)
	first := o.store.ids("upstream-link", testTenant)
	o.newPerson("second-account")
	for _, id := range o.store.ids("upstream-link", testTenant) {
		if slices.Contains(first, id) {
			continue
		}
		link, err := sealAsWinner(o.env, testTenant, id, o.operator)
		if err != nil {
			t.Fatal(err)
		}
		o.store.putRaw("upstream-link", testTenant, id, link)
	}
	_, id := o.addKey(o.operator)
	for _, person := range []string{operatorPerson, "workforce/second-account"} {
		if list, err := o.passkeys(person); err != nil || !slices.Equal(idsOf(list), []string{id}) {
			t.Errorf("%s: the own passkeys: %v %v", person, list, err)
		}
		_, err := o.removePasskey(person, id)
		if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "self" {
			t.Errorf("%s: %v %v", person, code, word)
		}
	}
	if r := o.lastRecord("person.passkey_remove"); r["status_code"] != "self" || factsOf(r)["passkey"] != nil {
		t.Errorf("record: %v", r)
	}
	if o.store.count(passkeySegment, testTenant) != 1 {
		t.Fatal("the passkey is gone")
	}

	root := o.rootOn("node1", testerIsRoot)
	if res, err := root.removePasskey(operatorPerson, id); err != nil || res.GetPasskey() != id || res.GetLeft() != 0 {
		t.Errorf("root: %v %v", res, err)
	}
	if o.store.count(passkeySegment, testTenant) != 0 {
		t.Error("the passkey is still there")
	}

	// The account of the token is enough: the refusal does not wait for a link that says whose it is.
	for _, link := range first {
		o.store.remove("upstream-link", testTenant, link)
	}
	_, err := o.removePasskey(operatorPerson, id)
	if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "self" {
		t.Errorf("an account with no link: %v %v", code, word)
	}
}

// Only a passkey of the person who is named: by the index, and by what the item itself says.
//
// verifies: REQ-SUBJ-078
func TestAPasskeyOfAnotherPersonIsNotRemoved(t *testing.T) {
	o := newKeyholders(t)
	third := o.newPerson("quinn")
	_, thirdID := o.addKey(third)
	_, id := o.addKey(o.other)
	_, err := o.removePasskey(otherPerson, thirdID)
	if code, word := refusalOf(t, err); code != connect.CodeNotFound || word != "passkey" {
		t.Errorf("a passkey of somebody else: %v %v", code, word)
	}

	// An item that is found under this person's index and says that it is somebody else's.
	wrong := strings.Repeat("a", 52)
	o.copyKey(id, wrong, third)
	_, err = o.removePasskey(otherPerson, wrong)
	if code, _ := refusalOf(t, err); code != connect.CodeInternal {
		t.Errorf("a passkey under a wrong index: %v", code)
	}
	if n := o.store.count(passkeySegment, testTenant); n != 3 {
		t.Errorf("%d passkeys, want all three", n)
	}
	if got := o.outcomes("person.passkey_remove"); slices.Contains(got, 1) {
		t.Errorf("a removal is recorded: %v", got)
	}
}

// The beginning of an id names a passkey when it fits one. Nothing is guessed.
//
// verifies: REQ-SUBJ-078
func TestAShortIdNamesOnePasskeyOrNone(t *testing.T) {
	o := newKeyholders(t)
	k, id := o.addKey(o.other)
	twinA, twinB := "abcdefgh"+strings.Repeat("a", 44), "abcdefgh"+strings.Repeat("b", 44)
	o.copyKey(id, twinA, o.other)
	o.copyKey(id, twinB, o.other)

	_, err := o.removePasskey(otherPerson, "abcdefgh")
	if code, word := refusalOf(t, err); code != connect.CodeAborted || word != "passkey" {
		t.Errorf("two that fit: %v %v", code, word)
	}
	if r := o.lastRecord("person.passkey_remove"); r["status_code"] != "passkey_fits" || factsOf(r)["passkey"] != nil {
		t.Errorf("record: %v", r)
	}
	_, err = o.removePasskey(otherPerson, "zzzzzzzz")
	if code, word := refusalOf(t, err); code != connect.CodeNotFound || word != "passkey" {
		t.Errorf("none that fits: %v %v", code, word)
	}
	for name, passkey := range map[string]string{
		"empty": "", "seven characters": id[:7], "too long": id + "a", "upper case": strings.ToUpper(id), "a space": id[:8] + " ", "not base32": "aaaaaaa1",
		"the credential id": base64.RawURLEncoding.EncodeToString(k.id) + "=",
	} {
		_, err := o.removePasskey(otherPerson, passkey)
		if code, word := refusalOf(t, err); code != connect.CodeInvalidArgument || word != "passkey" {
			t.Errorf("%s: %v %v", name, code, word)
		}
	}
	if n := o.store.count(passkeySegment, testTenant); n != 3 {
		t.Fatalf("%d passkeys, want all three", n)
	}

	if res, err := o.removePasskey(otherPerson, "abcdefgha"); err != nil || res.GetPasskey() != twinA || res.GetLeft() != 2 {
		t.Errorf("one that fits: %v %v", res, err)
	}
	if ids := o.store.ids(passkeySegment, testTenant); slices.Contains(ids, twinA) || !slices.Contains(ids, twinB) || !slices.Contains(ids, id) {
		t.Errorf("left: %v", ids)
	}
}

// verifies: REQ-SUBJ-081
func TestWithoutItsRecordNoPasskeyIsRemoved(t *testing.T) {
	o := newKeyholders(t)
	k, id := o.addKey(o.other)
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("spool"))
	_, err := o.removePasskey(otherPerson, id)
	if code, word := refusalOf(t, err); code != connect.CodeUnavailable || word != "audit" {
		t.Errorf("RemovePasskey: %v %v", code, word)
	}
	_, err = o.passkeys(otherPerson)
	if code, word := refusalOf(t, err); code != connect.CodeUnavailable || word != "audit" {
		t.Errorf("ListPasskeys: %v %v", code, word)
	}
	o.transport.err = nil
	if _, err := o.assert(k); err != nil {
		t.Errorf("the passkey: %v", err)
	}
}

// A sign-in with the passkey between the reading and the delete moves the version of the item. The removal follows it.
//
// verifies: REQ-SUBJ-081
func TestARemovalFollowsAPasskeyThatIsUsedMeanwhile(t *testing.T) {
	o := newKeyholders(t)
	k, id := o.addKey(o.other)
	moves := 2
	o.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		if a := ops[0].GetAddress(); a.GetKind() == passkeySegment && moves > 0 {
			moves--
			s.touchLocked(a)
		}
	}
	res, err := o.removePasskey(otherPerson, id)
	if err != nil || res.GetIncomplete() || moves != 0 {
		t.Fatalf("RemovePasskey: %v %v", res, err)
	}
	if _, err := o.assert(k); !errors.Is(err, sessiond.ErrPasskeyUnknown) {
		t.Errorf("the removed passkey: %v", err)
	}
	if got := o.outcomes("person.passkey_remove"); !slices.Equal(got, []int{1}) {
		t.Errorf("records: %v", got)
	}
}

// A removal that is recorded and then cannot be made says so, in the answer and in a second record. The same call finishes it.
//
// verifies: REQ-SUBJ-081
func TestARemovalThatIsNotMadeSaysSoAndIsFinishedByTheSameCall(t *testing.T) {
	for name, stop := range map[string]func(s *fakeStore, a *typev2alpha1.Address){
		"the passkey never rests": func(s *fakeStore, a *typev2alpha1.Address) { s.touchLocked(a) },
		"the store fails":         func(s *fakeStore, _ *typev2alpha1.Address) { s.failLists = errors.New("down") },
	} {
		t.Run(name, func(t *testing.T) {
			o := newKeyholders(t)
			_, id := o.addKey(o.other)
			o.addKey(o.other)
			o.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
				if a := ops[0].GetAddress(); a.GetKind() == passkeySegment {
					s.touchLocked(a)
					stop(s, a)
				}
			}
			res, err := o.removePasskey(otherPerson, id)
			if err != nil || !res.GetIncomplete() || res.GetPasskey() != id {
				t.Fatalf("RemovePasskey: %v %v", res, err)
			}
			if o.store.count(passkeySegment, testTenant) != 2 {
				t.Fatal("a passkey is gone")
			}
			r := o.lastRecord("person.passkey_remove")
			if got := o.outcomes("person.passkey_remove"); !slices.Equal(got, []int{1, 2}) || r["status_code"] != "incomplete" || factsOf(r)["passkey"] != id {
				t.Errorf("records: %v, %v", got, r)
			}

			o.store.beforeWrite, o.store.failLists = nil, nil
			res, err = o.removePasskey(otherPerson, id)
			if err != nil || res.GetIncomplete() || res.GetLeft() != 1 {
				t.Errorf("the same call again: %v %v", res, err)
			}
			if ids := o.store.ids(passkeySegment, testTenant); slices.Contains(ids, id) || len(ids) != 1 {
				t.Errorf("left: %v", ids)
			}
		})
	}
}

// A sign-in that read the passkey before the removal writes the counter after it. It is refused, and it does not write the passkey
// back.
//
// verifies: REQ-SUBJ-078
func TestASignInAtTheSameMomentDoesNotBringAPasskeyBack(t *testing.T) {
	o := newKeyholders(t)
	k, id := o.addKey(o.other)
	raced := false
	o.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		if a := ops[0].GetAddress(); a.GetKind() == passkeySegment && ops[0].GetVerb() == storev2alpha1.Verb_UPDATE {
			raced = true
			delete(s.items, key(passkeySegment, testTenant, id)) // the removal, which commits between the two steps of the sign-in
		}
	}
	if _, err := o.assert(k); !errors.Is(err, sessiond.ErrPasskeyReplay) {
		t.Errorf("the sign-in: %v", err)
	}
	if !raced || o.store.count(passkeySegment, testTenant) != 0 {
		t.Errorf("raced %v, %d passkeys", raced, o.store.count(passkeySegment, testTenant))
	}
}

// What names the credential outside session is in no answer, no error, no record and no log line.
//
// verifies: REQ-SUBJ-082
func TestNothingOfTheCredentialLeavesSession(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	o := newKeyholders(t)
	_, id := o.addKey(o.other)
	rec := o.stored(o.other)[0]
	logged.Reset()
	before := len(o.records())

	list, err := o.passkeys(otherPerson)
	if err != nil {
		t.Fatal(err)
	}
	said := protojson.Format(list)
	_, err = o.removePasskey(otherPerson, "zzzzzzzz")
	said += err.Error()
	o.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) { s.touchLocked(ops[0].GetAddress()) }
	res, err := o.removePasskey(otherPerson, id)
	if err != nil || !res.GetIncomplete() {
		t.Fatalf("RemovePasskey: %v %v", res, err)
	}
	said += protojson.Format(res)
	o.store.beforeWrite = nil
	if res, err = o.removePasskey(otherPerson, id); err != nil {
		t.Fatal(err)
	}
	said += protojson.Format(res)
	records, err := json.Marshal(o.records()[before:])
	if err != nil {
		t.Fatal(err)
	}
	said += string(records) + logged.String()
	if !strings.Contains(said, id) {
		t.Fatal("the test reads nothing")
	}
	for name, secret := range map[string][]byte{
		"credential id": rec.GetCredentialId(), "public key": rec.GetPublicKey(), "user handle": rec.GetUserHandle(),
		"attestation object": rec.GetAttestationObject(),
	} {
		if len(secret) == 0 {
			t.Fatalf("the passkey has no %s", name)
		}
		for _, form := range []string{
			string(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret),
		} {
			if strings.Contains(said, strings.TrimRight(form, "=")) {
				t.Errorf("the %s is in what session says", name)
			}
		}
	}
	if strings.Contains(said, otherPerson) || strings.Contains(said, o.other) {
		t.Error("the person is named in the clear")
	}
}

// The limit is on the passkeys that a person has, not on those they ever had; and the last one can go.
//
// verifies: REQ-SUBJ-078
func TestTheLimitCountsAgainAfterARemoval(t *testing.T) {
	o := newKeyholders(t)
	var ids []string
	for range 10 {
		_, id := o.addKey(o.other)
		ids = append(ids, id)
	}
	if _, err := o.register(newSoftKey(t, 32, false), o.other); !errors.Is(err, sessiond.ErrPasskeyLimit) {
		t.Fatalf("an eleventh: %v", err)
	}
	if res, err := o.removePasskey(otherPerson, ids[0]); err != nil || res.GetLeft() != 9 {
		t.Fatalf("RemovePasskey: %v %v", res, err)
	}
	_, id := o.addKey(o.other)
	for i, id := range append(ids[1:], id) {
		if res, err := o.removePasskey(otherPerson, id); err != nil || int(res.GetLeft()) != 9-i {
			t.Fatalf("RemovePasskey: %v %v", res, err)
		}
	}
	if list, err := o.passkeys(otherPerson); err != nil || len(list.GetPasskeys()) != 0 {
		t.Errorf("ListPasskeys: %v %v", list, err)
	}
	k, _ := o.addKey(o.other)
	if _, err := o.assert(k); err != nil {
		t.Errorf("a new passkey after the last one was removed: %v", err)
	}
}

// Root names a person and a passkey as an operator does, and the records name root on the node.
//
// verifies: REQ-SUBJ-078, REQ-SUBJ-077
func TestRootListsAndRemovesPasskeys(t *testing.T) {
	o := newKeyholders(t)
	_, id := o.addKey(o.other)
	root := o.rootOn("node1", testerIsRoot)
	o.policy.decide = denyAll // the rules of the installation are not asked about root
	if list, err := root.passkeys(otherPerson); err != nil || !slices.Equal(idsOf(list), []string{id}) {
		t.Fatalf("ListPasskeys: %v %v", list, err)
	}
	if _, err := root.removePasskey("workforce/nobody", id); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("nobody: %v", err)
	}
	if res, err := root.removePasskey(otherPerson, id[:12]); err != nil || res.GetPasskey() != id {
		t.Fatalf("RemovePasskey: %v %v", res, err)
	}
	for _, action := range []string{"person.passkeys", "person.passkey_remove"} {
		r := o.lastRecord(action)
		if f := factsOf(r); f["caller"] != "admin" || f["node"] != "node1" || f["peer_uid"] == nil || f["client"] != nil || userOf(r) != "unknown" || f["person"] == nil {
			t.Errorf("%s: %s", action, o.text(action))
		}
	}
}
