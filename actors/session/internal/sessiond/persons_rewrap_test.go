//go:build sluis_test

package sessiond_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"

	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// personRecordKinds are the kinds in the order of a run.
var personRecordKinds = []string{"person-hold", "person", "upstream-link", "person-name", passkeySegment}

// operatorNamed is another operator of the same installation.
func operatorNamed(e *env, who string) *operators {
	e.t.Helper()
	o := &operators{env: e}
	e.says(who, acrMFA, 0)
	p := &pageBrowser{browser: &browser{e: e}}
	code, params := p.signIn()
	_, all := e.redeem(code, params)
	o.browser = e.tab(p)
	o.token = e.resign(all["access_token"].(string), "at+jwt", func(c map[string]any) { c["aud"] = "sessions" })
	e.clk.advance(time.Second)
	return o
}

// personKinds are the kinds of the records of people, with the purpose of the key that seals each.
var personKinds = map[string]string{
	"person-hold": "data", "person": "data", "upstream-link": "data", "person-name": "data", passkeySegment: "credential",
}

// heldWho is a third person, who is held in the tests of the re-seal.
const (
	heldWho    = "quinn"
	heldPerson = "workforce/" + heldWho
)

// sealedPeople are an operator, alice with a passkey that signs in, and quinn who is held.
type sealedPeople struct {
	*operators
	k     *softKey
	alice string
}

func newSealedPeople(t *testing.T) *sealedPeople {
	t.Helper()
	e, k, alice := passkeyPerson(t, false)
	o := operatorsOf(e)
	o.policy.decide = denyHeld
	o.another(heldWho)
	o.mustHold(heldPerson, why)
	return &sealedPeople{operators: o, k: k, alice: alice}
}

func (o *operators) rewrap(size uint32, token string) (*personsv2alpha1.RewrapResponse, error) {
	res, err := o.persons.Rewrap(context.Background(), ask(o.token, &personsv2alpha1.RewrapRequest{PageSize: size, PageToken: token}))
	if err != nil {
		return nil, err
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		o.t.Error("the answer may be cached")
	}
	return res.Msg, nil
}

// totals are the sums of a whole run.
type totals struct {
	pages, seen, moved, changed, unreadable uint32
	kinds                                   []string
	data, credential                        []uint32 // the generations that the pages named, without repeats
}

// rewrapAll goes through every page of a run.
func (o *operators) rewrapAll(size uint32) totals {
	o.t.Helper()
	var sum totals
	token := ""
	for range 200 {
		res, err := o.rewrap(size, token)
		if err != nil {
			o.t.Fatalf("Rewrap: %v", err)
		}
		sum.pages++
		sum.seen, sum.moved = sum.seen+res.GetSeen(), sum.moved+res.GetRewrapped()
		sum.changed, sum.unreadable = sum.changed+res.GetChanged(), sum.unreadable+res.GetUnreadable()
		sum.kinds = append(sum.kinds, res.GetUnreadableKinds()...)
		if g := res.GetDataGeneration(); g != 0 && !slices.Contains(sum.data, g) {
			sum.data = append(sum.data, g)
		}
		if g := res.GetCredentialGeneration(); g != 0 && !slices.Contains(sum.credential, g) {
			sum.credential = append(sum.credential, g)
		}
		if token = res.GetNextPageToken(); token == "" {
			return sum
		}
	}
	o.t.Fatal("the run does not end")
	return sum
}

// generationsOf are the generations of the stored values of a kind, without repeats.
func (e *env) generationsOf(kind string) []uint32 {
	var out []uint32
	for _, v := range e.store.values(kind) {
		if g := binary.BigEndian.Uint32(v[2:6]); !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// plaintexts are what the stored values of the records of people open to, by kind and id.
func (e *env) plaintexts() map[string][]byte {
	e.t.Helper()
	out := map[string][]byte{}
	for kind, purpose := range personKinds {
		for _, id := range e.store.ids(kind, testTenant) {
			raw, _, _ := e.store.raw(kind, testTenant, id)
			pt, err := e.key.openForTest(purpose, &typev2alpha1.Address{Kind: kind, Tenant: testTenant, Id: id}, raw)
			if err != nil {
				e.t.Fatalf("%s: %v", kind, err)
			}
			out[kind+"/"+id] = pt
		}
	}
	return out
}

// indexesOf are the indexes of every passkey.
func (e *env) indexesOf() map[string]map[string][]byte {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	out := map[string]map[string][]byte{}
	for k, it := range e.store.items {
		if strings.HasPrefix(k, passkeySegment+"\x00") {
			out[k] = it.indexes
		}
	}
	return out
}

func (e *env) rotateBoth() {
	e.key.rotate("data", testTenant)
	e.key.rotate("credential", testTenant)
}

// verifies: REQ-KEYS-096, REQ-SUBJ-104
func TestARewrapMovesEveryRecordOfPeople(t *testing.T) {
	for name, size := range map[string]uint32{"one record a page": 1, "the default page": 0} {
		t.Run(name, func(t *testing.T) {
			o := newSealedPeople(t)
			for kind := range personKinds {
				if o.store.count(kind, testTenant) == 0 {
					t.Fatalf("no record of %s", kind)
				}
			}
			o.rotateBoth()
			before, indexes, reason := o.plaintexts(), o.indexesOf(), o.held().GetReason()
			n := uint32(len(before)) //nolint:gosec // a handful of records of a test
			o.transport.mu.Lock()
			o.transport.msgs = nil
			o.transport.mu.Unlock()

			sum := o.rewrapAll(size)
			if sum.seen != n || sum.moved != n || sum.changed != 0 || sum.unreadable != 0 ||
				!slices.Equal(sum.data, []uint32{2}) || !slices.Equal(sum.credential, []uint32{2}) {
				t.Fatalf("%d records, run: %+v", n, sum)
			}
			for kind := range personKinds {
				if got := o.generationsOf(kind); !slices.Equal(got, []uint32{2}) {
					t.Errorf("%s: generations %v", kind, got)
				}
			}
			// The same records, with the same indexes and no lifetime.
			if !maps.EqualFunc(before, o.plaintexts(), bytes.Equal) {
				t.Error("a record changed")
			}
			if !maps.EqualFunc(indexes, o.indexesOf(), func(a, b map[string][]byte) bool { return maps.EqualFunc(a, b, bytes.Equal) }) {
				t.Error("the indexes changed")
			}
			o.store.mu.Lock()
			for k := range o.store.items {
				kind, _, _ := strings.Cut(k, "\x00")
				if _, ok := personKinds[kind]; ok && o.store.ttls[k] != 0 {
					t.Errorf("%s got a lifetime", kind)
				}
			}
			o.store.mu.Unlock()

			// A record for each page, with counts and nothing about a person.
			if got := o.outcomes("person.rewrap"); len(got) != int(sum.pages) || slices.Contains(got, 2) {
				t.Errorf("records %v of %d pages", got, sum.pages)
			}
			record := o.text("person.rewrap")
			for _, personal := range []string{"workforce/", heldWho, "alice", why, o.alice} {
				if strings.Contains(record, personal) {
					t.Errorf("the record holds %q: %s", personal, record)
				}
			}

			// A second run moves nothing.
			again := o.rewrapAll(size)
			if again.seen != n || again.moved != 0 || again.changed != 0 || again.unreadable != 0 {
				t.Fatalf("second run: %+v", again)
			}

			// The older generations are of no more use.
			o.key.retire("data", testTenant, 1)
			o.key.retire("credential", testTenant, 1)
			if h := o.held(); h.GetReason() != reason || h.GetPerson() != heldPerson {
				t.Errorf("hold: %v", h)
			}
			if _, err := o.list("workforce/alice"); err != nil {
				t.Errorf("the link of alice: %v", err)
			}
			if p := o.mustPeople(); p.GetUnreadable() != 0 {
				t.Errorf("people: %v", p)
			}
		})
	}
}

// The passkey is found by its credential and signs in after the move, with the older generation gone.
//
// verifies: REQ-KEYS-096, REQ-SUBJ-104
func TestAPasskeySignsInAfterTheRewrap(t *testing.T) {
	o := newSealedPeople(t)
	o.rotateBoth()
	o.rewrapAll(0)
	o.key.retire("data", testTenant, 1)
	o.key.retire("credential", testTenant, 1)

	p := marked()
	pg := o.page(p)
	back := goesTo(t, o.answer(pg, o.k.Get(pg.options)))
	if back.Query().Get("code") == "" || back.Query().Get("error") != "" {
		t.Fatalf("the client gets %v, records %q", back.Query(), o.signInRecords())
	}
}

// verifies: REQ-SUBJ-105
func TestAHeldPersonStaysHeldDuringARewrap(t *testing.T) {
	o := newSealedPeople(t)
	_, rt := o.another(otherWho)
	o.mustHold(otherPerson, why)
	o.rotateBoth()
	writes := 0
	o.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		writes++
		n := 0
		for k := range s.items {
			if strings.HasPrefix(k, "person-hold\x00") {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%d holds during the run", n)
		}
		for _, op := range ops {
			if op.GetVerb() != storev2alpha1.Verb_UPDATE {
				t.Errorf("the run makes a %v of %s", op.GetVerb(), op.GetAddress().GetKind())
			}
		}
	}
	o.rewrapAll(1)
	o.store.beforeWrite = nil
	if writes == 0 {
		t.Fatal("nothing was written")
	}
	if _, ok := o.refreshes(rt); ok {
		t.Fatal("a held person refreshed")
	}
}

// What somebody writes or removes while a page is worked on is not written over, and the next run takes what is there then.
//
// verifies: REQ-SUBJ-105
func TestARewrapWritesOverNothingThatChanged(t *testing.T) {
	seal := func(t *testing.T, o *sealedPeople, kind, id string) []byte {
		t.Helper()
		env, err := o.key.sealForTest(personKinds[kind], &typev2alpha1.Address{Kind: kind, Tenant: testTenant, Id: id},
			&sessionv2alpha1.PersonHold{Account: heldPerson, Reason: "the second reason"})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	for name, tc := range map[string]struct {
		kind string
		// onGet says that the change is made before the read that precedes the write of a hold, and not at the write.
		onGet  bool
		change func(t *testing.T, o *sealedPeople, k string, id string)
		kept   bool // the item is there afterwards, with the value that change wrote
	}{
		"a passkey is removed": {kind: passkeySegment, change: func(_ *testing.T, o *sealedPeople, k, _ string) {
			delete(o.store.items, k)
		}},
		"a name is written again": {kind: "person-name", kept: true, change: func(t *testing.T, o *sealedPeople, k, id string) {
			o.store.items[k].value, o.store.items[k].version = seal(t, o, "person-name", id), o.store.items[k].version+1
		}},
		"a hold is released and set again": {kind: "person-hold", onGet: true, kept: true, change: func(t *testing.T, o *sealedPeople, k, id string) {
			// A new item: its version is that of the listed one.
			o.store.items[k] = &storedItem{value: seal(t, o, "person-hold", id), version: 1}
		}},
		"a hold is set again": {kind: "person-hold", kept: true, change: func(_ *testing.T, o *sealedPeople, k, _ string) {
			o.store.items[k].version++
		}},
		"a hold is released": {kind: "person-hold", onGet: true, change: func(_ *testing.T, o *sealedPeople, k, _ string) {
			delete(o.store.items, k)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			o := newSealedPeople(t)
			o.rotateBoth()
			id := o.store.ids(tc.kind, testTenant)[0]
			k := key(tc.kind, testTenant, id)
			var want []byte
			done := false
			change := func() {
				if done {
					return
				}
				done = true
				tc.change(t, o, k, id)
				if tc.kept {
					want = o.store.items[k].value
				}
			}
			if tc.onGet {
				o.store.beforeGet = func(_ *fakeStore, a *typev2alpha1.Address) {
					if a.GetKind() == tc.kind && a.GetId() == id {
						change()
					}
				}
			} else {
				o.store.beforeWrite = func(_ *fakeStore, ops []*storev2alpha1.Operation) {
					if ops[0].GetAddress().GetKind() == tc.kind && ops[0].GetAddress().GetId() == id {
						change()
					}
				}
			}
			sum := o.rewrapAll(0)
			o.store.beforeGet, o.store.beforeWrite = nil, nil
			if !done || sum.changed != 1 {
				t.Fatalf("changed %v, run %+v", done, sum)
			}
			got, _, ok := o.store.raw(tc.kind, testTenant, id)
			if ok != tc.kept || !bytes.Equal(got, want) {
				t.Fatalf("after the run: there %v, the value of the change %v", ok, bytes.Equal(got, want))
			}
			if again := o.rewrapAll(0); again.changed != 0 || again.unreadable != 0 {
				t.Fatalf("second run: %+v", again)
			}
		})
	}
}

// verifies: REQ-SUBJ-105
func TestARewrapCountsWhatDoesNotOpenAndGoesOn(t *testing.T) {
	o := newSealedPeople(t)
	o.rotateBoth()
	n := uint32(len(o.plaintexts())) //nolint:gosec // a handful of records of a test
	// A name that is no envelope, a link whose envelope is another item's, and a passkey of a generation that is gone.
	o.store.putRaw("person-name", testTenant, "nobody", []byte{1})
	links := o.store.ids("upstream-link", testTenant)
	foreign, _, _ := o.store.raw("upstream-link", testTenant, links[0])
	o.store.putRaw("upstream-link", testTenant, "stranger", foreign)
	lost := append([]byte{1, 6, 0, 0, 0, 0}, make([]byte, 40)...)
	lost[5] = 1
	o.store.putRaw(passkeySegment, testTenant, "lost", lost)

	sum := o.rewrapAll(0)
	slices.Sort(sum.kinds)
	if sum.moved != n || sum.unreadable != 3 || !slices.Equal(sum.kinds, []string{"person-name", passkeySegment, "upstream-link"}) {
		t.Fatalf("%d records that open, run %+v", n, sum)
	}
	for _, at := range [][2]string{{"person-name", "nobody"}, {"upstream-link", "stranger"}, {passkeySegment, "lost"}} {
		if _, version, ok := o.store.raw(at[0], testTenant, at[1]); !ok || version != 1 {
			t.Errorf("%s was written: %d %v", at[0], version, ok)
		}
	}
	if strings.Contains(o.text("person.rewrap"), "stranger") {
		t.Error("the record names an item")
	}
}

// verifies: REQ-SUBJ-104
func TestARewrapNeverGoesBackAGeneration(t *testing.T) {
	o := newSealedPeople(t)
	o.rotateBoth()
	// key@ forgets the newest generation after the seal that told it.
	seals := 0
	o.key.onSeal = func() {
		if seals++; seals == 1 {
			return
		}
		o.key.mu.Lock()
		defer o.key.mu.Unlock()
		o.key.generations = nil
	}
	before := o.store.values("person-hold")
	_, err := o.rewrap(0, "")
	if code, word := refusalOf(t, err); code != connect.CodeUnavailable || word != "rewrap" {
		t.Fatalf("%v %v", code, word)
	}
	if !slices.EqualFunc(before, o.store.values("person-hold"), bytes.Equal) {
		t.Error("a record was written")
	}
	if r := o.lastRecord("person.rewrap"); r["status_code"] != "incomplete" || factsOf(r)["rewrapped"] != float64(0) {
		t.Errorf("record: %s", o.text("person.rewrap"))
	}
}

// verifies: REQ-SUBJ-106
func TestARewrapIsAnOperatorsWhomPolicyAllows(t *testing.T) {
	o := newSealedPeople(t)
	o.rotateBoth()
	// The values of a kind come in no order.
	sorted := func(kind string) [][]byte {
		v := o.store.values(kind)
		slices.SortFunc(v, bytes.Compare)
		return v
	}
	stored := func() [][]byte { return sorted("person") }
	refused := func(name string, code connect.Code, word string, err error) {
		t.Helper()
		if c, w := refusalOf(t, err); c != code || w != word {
			t.Errorf("%s: %v %v", name, c, w)
		}
	}
	asked := len(o.policy.requests())
	if _, err := o.rewrap(0, ""); err != nil {
		t.Fatal(err)
	}
	q := o.policy.requests()[asked]
	if q.GetAction() != "person.rewrap" || q.GetResource().GetType() != "Boundary" ||
		!slices.Equal(q.GetGrantStoreVerbs(), []string{"list", "update"}) || !slices.Equal(q.GetGrantKeyOps(), []string{"open", "seal"}) {
		t.Errorf("policy was asked %v", q)
	}
	before := stored()

	o.policy.decide = denyAction("person.rewrap")
	_, err := o.rewrap(0, "")
	refused("a policy without the rule", connect.CodePermissionDenied, "rule", err)
	o.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) { return nil, nil } //nolint:nilnil // allow

	token := o.token
	o.token = o.resign(token, "at+jwt", func(c map[string]any) { c["act"] = map[string]any{"sub": "spiffe://example.test/agent"} })
	_, err = o.rewrap(0, "")
	refused("an agent's token", connect.CodeUnauthenticated, "token", err)
	o.token = ""
	_, err = o.rewrap(0, "")
	refused("no token", connect.CodeUnauthenticated, "token", err)
	o.token = token

	for _, bad := range []string{"x", "1.", "9.", "-1.", "1", ".abc"} {
		_, err = o.rewrap(0, bad)
		refused("page token "+bad, connect.CodeInvalidArgument, "page_token", err)
	}

	root := o.rootOn("node-a", testerIsRoot)
	_, err = root.persons.Rewrap(context.Background(), ask("", &personsv2alpha1.RewrapRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("root: %v", err)
	}
	if !slices.EqualFunc(before, stored(), bytes.Equal) {
		t.Error("a refused call wrote")
	}

	// Without its record the answer is not given; what was written stays.
	first, err := o.rewrap(0, "")
	if err != nil {
		t.Fatal(err)
	}
	o.rotateBoth()
	o.transport.err = connect.NewError(connect.CodeUnavailable, errors.New("spool"))
	res, err := o.rewrap(0, first.GetNextPageToken())
	o.transport.err = nil
	if res != nil || connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("without a record: %v %v", res, err)
	}
	if got := o.generationsOf("person"); !slices.Equal(got, []uint32{3}) {
		t.Errorf("generations %v", got)
	}
}

// The token of a page says nothing about the records, and only the operator of the tenant that it was made for can use it.
//
// verifies: REQ-SUBJ-106
func TestARewrapPageTokenHidesWhereTheRunIs(t *testing.T) {
	o := newSealedPeople(t)
	o.another(otherWho)
	o.mustHold(otherPerson, why)
	o.rotateBoth()
	var ids []string
	for kind := range personKinds {
		ids = append(ids, o.store.ids(kind, testTenant)...)
	}
	// Every token of a run of one record a page.
	var tokens []string
	for token := ""; ; {
		res, err := o.rewrap(1, token)
		if err != nil {
			t.Fatal(err)
		}
		if token = res.GetNextPageToken(); token == "" {
			break
		}
		tokens = append(tokens, token)
	}
	if len(tokens) < len(personRecordKinds) {
		t.Fatalf("%d tokens", len(tokens))
	}
	for _, token := range tokens {
		_, enc, _ := strings.Cut(token, ".")
		raw, err := base64.RawURLEncoding.DecodeString(enc)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			if strings.Contains(token, id) || bytes.Contains(raw, []byte(id)) {
				t.Fatalf("the token %q holds the id %q", token, id)
			}
		}
	}

	refused := func(name, token string) {
		t.Helper()
		_, err := o.rewrap(1, token)
		if code, word := refusalOf(t, err); code != connect.CodeInvalidArgument || word != "page_token" {
			t.Errorf("%s: %v %v", name, code, word)
		}
	}
	id, enc, _ := strings.Cut(tokens[0], ".")
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	refused("altered", id+"."+base64.RawURLEncoding.EncodeToString(raw))
	refused("store@'s own token", "0."+ids[0])

	// What session would seal for somebody else, for another tenant, for a kind that there is not, or long ago.
	operator := tokenClaimsOf(t, o.token)["sub"].(string)
	made := func(edit func(*sessionv2alpha1.OperatorRewrapPage)) string {
		p := &sessionv2alpha1.OperatorRewrapPage{Operator: operator, Tenant: testTenant, ExpiresAt: timestampOf(o.clk.now().Add(time.Minute))}
		edit(p)
		env, err := o.key.sealForTest("cookie", &typev2alpha1.Address{Kind: "person-rewrap-page", Id: id}, p)
		if err != nil {
			t.Fatal(err)
		}
		return id + "." + base64.RawURLEncoding.EncodeToString(env)
	}
	if _, err := o.rewrap(1, made(func(*sessionv2alpha1.OperatorRewrapPage) {})); err != nil {
		t.Fatalf("the token as session makes it: %v", err)
	}
	refused("another tenant", made(func(p *sessionv2alpha1.OperatorRewrapPage) { p.Tenant = "other" }))
	refused("no such kind", made(func(p *sessionv2alpha1.OperatorRewrapPage) { p.Kind = 5 }))
	refused("too old", made(func(p *sessionv2alpha1.OperatorRewrapPage) { p.ExpiresAt = timestampOf(o.clk.now()) }))

	// Another operator, with a token of this one.
	o.token = operatorNamed(o.env, "olive").token
	refused("another operator", tokens[0])
}

// verifies: REQ-SUBJ-106
func TestARewrapRefusesAStoreTokenThatStoreTakesNoMore(t *testing.T) {
	o := newSealedPeople(t)
	o.another(otherWho)
	o.mustHold(otherPerson, why)
	o.rotateBoth()
	first, err := o.rewrap(1, "")
	if err != nil {
		t.Fatal(err)
	}
	o.store.failPages = refusal.New(connect.CodeInvalidArgument, "page_token", "")
	_, err = o.rewrap(1, first.GetNextPageToken())
	o.store.failPages = nil
	if code, word := refusalOf(t, err); code != connect.CodeInvalidArgument || word != "page_token" {
		t.Fatalf("%v %v", code, word)
	}
}

// verifies: REQ-KEYS-096
func TestARewrapPageHoldsAHundredRecordsAtMost(t *testing.T) {
	o := newOperators(t)
	for i := range 120 {
		o.store.putRaw("person-hold", testTenant, fmt.Sprintf("p%03d", i), []byte{1})
	}
	for asked, want := range map[uint32]uint32{0: 50, 7: 7, 100: 100, 1000: 100} {
		res, err := o.rewrap(asked, "")
		if err != nil {
			t.Fatal(err)
		}
		if res.GetSeen() != want {
			t.Errorf("page size %d: %d records", asked, res.GetSeen())
		}
	}
}

// A record keeps every index that it has, one that this version does not know too, and a passkey that has none gets them.
//
// verifies: REQ-SUBJ-104
func TestARewrapSendsTheIndexesOfARecordBack(t *testing.T) {
	o := newSealedPeople(t)
	o.store.newerIndexes = []string{"by_future"}
	passkey := o.store.ids(passkeySegment, testTenant)[0]
	made := maps.Clone(o.store.items[key(passkeySegment, testTenant, passkey)].indexes)
	marked := []string{key(passkeySegment, testTenant, passkey)}
	for _, kind := range []string{"person", "upstream-link", "person-hold", "person-name"} {
		marked = append(marked, key(kind, testTenant, o.store.ids(kind, testTenant)[0]))
	}
	for _, k := range marked {
		it := o.store.items[k]
		if it.indexes == nil {
			it.indexes = map[string][]byte{}
		}
		it.indexes["by_future"] = []byte("kept")
	}
	o.rotateBoth()
	o.rewrapAll(0)
	for _, k := range marked {
		if got := string(o.store.items[k].indexes["by_future"]); got != "kept" {
			t.Errorf("%q: the newer index is %q", k, got)
		}
	}

	o.store.items[key(passkeySegment, testTenant, passkey)].indexes = nil
	o.rotateBoth()
	o.rewrapAll(0)
	got := o.store.items[key(passkeySegment, testTenant, passkey)].indexes
	if len(made) == 0 || !maps.EqualFunc(made, got, bytes.Equal) {
		t.Errorf("a passkey without indexes got %v", got)
	}
}

// The console's token does not reach the re-seal.
//
// verifies: REQ-SUBJ-106
func TestARewrapTakesNoTokenOfTheConsole(t *testing.T) {
	c := newConsoles(t)
	_, err := c.persons.Rewrap(context.Background(), ask(c.token, &personsv2alpha1.RewrapRequest{}))
	if code, word := refusalOf(t, err); code != connect.CodeFailedPrecondition || word != "confirmation" {
		t.Errorf("%v %v", code, word)
	}
	if slices.ContainsFunc(c.store.lists, func(r *storev2alpha1.ListRequest) bool { return r.GetKind() == "person-name" }) {
		t.Error("a refused call read the records")
	}
}
