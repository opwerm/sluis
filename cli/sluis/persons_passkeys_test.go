package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	krefusal "atoom.id/common/refusal"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
)

var (
	idA = "abcdefgh2345" + strings.Repeat("a", 40)
	// idB has the same first 12 characters as idA, so neither is shown with 12.
	idB = "abcdefgh2345b" + strings.Repeat("c", 39)
)

// verifies: REQ-SUBJ-078
func TestPersonsPasskeysShowsWhatNamesAPasskey(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"passkeys":[`+
		`{"id":"`+idA+`","addedAt":"2026-01-02T03:04:05Z","lastUsedAt":"2026-02-03T04:05:06Z","class":"synced","model":"01020304-0506-0708-090a-0b0c0d0e0f10"},`+
		`{"id":"`+idB+`","addedAt":"2026-01-03T03:04:05Z","class":"hardware"},`+
		`{"id":"zyxwvuts7654`+strings.Repeat("d", 40)+`","addedAt":"2026-01-04T03:04:05Z","class":"odd\u001b[2J"}]}`
	calls := servePersons(f, &status, &answer)
	if code := ta.do("persons", "passkeys", "--person", "up/bob"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := "abcdefgh2345a  added 2026-01-02T03:04:05Z, last used 2026-02-03T04:05:06Z, class synced, model 01020304-0506-0708-090a-0b0c0d0e0f10\n" +
		"abcdefgh2345b  added 2026-01-03T03:04:05Z, never used, class hardware\n" +
		`zyxwvuts7654  added 2026-01-04T03:04:05Z, never used, class "odd\x1b[2J"` + "\n"
	if ta.out.String() != want || calls.methods[0] != "ListPasskeys" || calls.bodies[0]["person"] != "up/bob" {
		t.Fatalf("out = %q, sent %v %v", ta.out.String(), calls.methods, calls.bodies)
	}
	ta.out.Reset()
	if code := ta.do("persons", "passkeys", "--person", "up/bob", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	list := ta.object(t)["persons"].(map[string]any)["passkeys"].([]any)
	if first := list[0].(map[string]any); len(list) != 3 || first["id"] != idA || first["last_used_at"] != "2026-02-03T04:05:06Z" || first["class"] != "synced" {
		t.Fatalf("passkeys = %v", list)
	}

	answer = `{}`
	ta.out.Reset()
	if code := ta.do("persons", "passkeys", "--person", "up/bob"); code != 0 || ta.out.String() != "the person has no passkey\n" {
		t.Fatalf("exit = %d, out %q", code, ta.out.String())
	}
	ta.out.Reset()
	if code := ta.do("persons", "passkeys", "--person", "up/bob", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if list, ok := ta.object(t)["persons"].(map[string]any)["passkeys"].([]any); !ok || len(list) != 0 {
		t.Error("an empty list is not in the object")
	}
	status, answer = 404, `{}`
	ta.err.Reset()
	if code := ta.do("persons", "passkeys", "--person", "up/bob"); code != 1 || !strings.Contains(ta.err.String(), "no person by this account") {
		t.Errorf("exit = %d, stderr %q", code, ta.err.String())
	}
}

// The passkey first, then every sign-in, because one that was made with the passkey outlives it.
//
// verifies: REQ-SUBJ-078
func TestPersonsRemovePasskeyEndsTheSignIns(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"passkey":"`+idA+`","left":2}`
	calls := servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{"signInsEnded":2,"applicationsEnded":1}`
	ends := serveSessions(f, &sessionStatus, &sessionAnswer)
	remove := []string{"persons", "remove-passkey", "--person", "up/bob", "--passkey", "abcdefgh2345a"}

	if code := ta.do(remove...); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := "the passkey " + idA + " is removed; the person has 2 left\n" +
		"ended: 2 browser sign-ins, 1 sessions of applications and devices, 0 agent sessions\n" + noPrograms
	if ta.out.String() != want || calls.methods[0] != "RemovePasskey" || calls.bodies[0]["passkey"] != "abcdefgh2345a" ||
		len(ends.methods) != 1 || ends.bodies[0]["all"] != true || ends.bodies[0]["person"] != "up/bob" {
		t.Fatalf("out %q, sent %v %v, ends %v", ta.out.String(), calls.methods, calls.bodies, ends.bodies)
	}

	ta.out.Reset()
	if code := ta.do(append(remove, "--keep-sign-ins")...); code != 0 || len(ends.methods) != 1 || !strings.Contains(ta.out.String(), "were not ended") {
		t.Fatalf("--keep-sign-ins: exit = %d, out %q, ends %v", code, ta.out.String(), ends.methods)
	}

	answer = `{"passkey":"` + idA + `"}`
	ta.out.Reset()
	if code := ta.do(remove...); code != 0 || !strings.Contains(ta.out.String(), "none left: they sign in at the identity provider") {
		t.Fatalf("the last one: exit = %d, out %q", code, ta.out.String())
	}

	// The end of sign-ins is another right. Without it the passkey is removed all the same, and the answer says which was done.
	sessionStatus, sessionAnswer = http.StatusForbidden, `{"code":"permission_denied"}`
	ta.out.Reset()
	ta.err.Reset()
	if code := ta.do(append(remove, "--output", "json")...); code != 3 {
		t.Fatalf("exit = %d, out %q", code, ta.out.String())
	}
	o := ta.object(t)
	p := o["persons"].(map[string]any)
	if p["removed"] != true || p["passkey"] != idA || p["passkeys_left"] != float64(0) {
		t.Errorf("object = %v", o)
	}
	for _, want := range []string{"the passkey IS removed", "NOT all ended", `run sluis sessions end --person "up/bob" --all`, "not allowed"} {
		if !strings.Contains(o["error"].(string), want) {
			t.Errorf("the error lacks %q: %q", want, o["error"])
		}
	}
}

// A removal that is recorded and not made is an error, says what to do, and claims nothing.
//
// verifies: REQ-SUBJ-081
func TestPersonsRemovePasskeySaysThatItIsNotRemoved(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"passkey":"`+idA+`","incomplete":true,"left":1}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{}`
	ends := serveSessions(f, &sessionStatus, &sessionAnswer)
	if code := ta.do("persons", "remove-passkey", "--person", "up/bob", "--passkey", "abcdefgh", "--output", "json"); code != 1 {
		t.Fatalf("exit = %d, out %q", code, ta.out.String())
	}
	o := ta.object(t)
	p := o["persons"].(map[string]any)
	if p["removed"] != nil || p["passkeys_left"] != nil || !strings.Contains(o["error"].(string), "NOT removed") ||
		!strings.Contains(o["error"].(string), "run the same command again") || len(ends.methods) != 0 {
		t.Fatalf("object = %v, ends %v", o, ends.methods)
	}
}

// verifies: REQ-SUBJ-078, REQ-SUBJ-080
func TestPersonsRemovePasskeyArgumentsAndRefusals(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{}`
	calls := servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{}`
	ends := serveSessions(f, &sessionStatus, &sessionAnswer)
	for _, args := range [][]string{
		{"persons", "passkeys"},
		{"persons", "passkeys", "--person", "up/bob", "extra"},
		{"persons", "remove-passkey", "--person", "up/bob"},
		{"persons", "remove-passkey", "--passkey", "abcdefgh"},
		{"persons", "remove-passkey", "--person", "up/bob", "--passkey", "abcdefgh", "extra"},
	} {
		if code := ta.do(args...); code != 2 {
			t.Errorf("%v: exit = %d", args, code)
		}
	}
	if len(calls.methods) != 0 {
		t.Fatalf("a refused command called: %v", calls.methods)
	}
	for _, c := range []struct {
		status int
		body   string
		exit   int
		want   string
		unsure bool
	}{
		{400, `{"code":"failed_precondition","message":"SECRET"}`, 3, "root on a node can, with --local", false},
		{400, `{"code":"invalid_argument"}`, 3, "--passkey", false},
		{401, `{}`, 3, "sluis login", false},
		{403, `{}`, 3, "not allowed", false},
		{404, `{}`, 1, "no passkey with this id", false},
		{409, `{}`, 1, "more than one passkey", false},
		{503, `{"message":"SECRET"}`, 1, "cannot answer", true},
		{200, `not JSON`, 1, "not what the service gives", true},
	} {
		status, answer = c.status, c.body
		ta.err.Reset()
		if code := ta.do("persons", "remove-passkey", "--person", "up/bob", "--passkey", "abcdefgh"); code != c.exit {
			t.Errorf("%d %s: exit = %d", c.status, c.body, code)
		}
		got := ta.err.String()
		if !strings.Contains(got, c.want) || strings.Contains(got, "SECRET") || strings.Contains(got, "run sluis persons passkeys to see") != c.unsure {
			t.Errorf("%d %s: stderr = %q", c.status, c.body, got)
		}
	}
	if len(ends.methods) != 0 {
		t.Errorf("sign-ins were ended: %v", ends.methods)
	}
}

// verifies: REQ-SUBJ-080
func TestPersonsLocalRemovesAPasskeyWithoutASignIn(t *testing.T) {
	f := &fakeSession{
		passkeys: &personsv2alpha1.ListPasskeysResponse{Passkeys: []*personsv2alpha1.Passkey{
			{Id: idA, AddedAt: timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)), Class: "hardware"},
		}},
		removal: &personsv2alpha1.RemovePasskeyResponse{Passkey: idA},
		end:     &sessionsv2alpha1.EndResponse{SignInsEnded: 1},
	}
	ta, sock := onANode(t, f, anybody)
	if code := ta.do("persons", "passkeys", "--local", "--socket", sock, "--person", "up/alice"); code != 0 ||
		ta.out.String() != "abcdefgh2345  added 2026-01-02T03:04:05Z, never used, class hardware\n" {
		t.Fatalf("exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	remove := []string{"persons", "remove-passkey", "--local", "--socket", sock, "--person", "up/alice", "--passkey", "abcdefgh2345"}
	f.calls = nil
	if code := ta.do(remove...); code != 0 || strings.Join(f.calls, " ") != "RemovePasskey End ListLogouts" || !f.all || f.passkey != "abcdefgh2345" {
		t.Fatalf("exit = %d, stderr %q, sent %v", code, ta.err.String(), f.calls)
	}
	f.calls = nil
	if code := ta.do(append(remove, "--keep-sign-ins")...); code != 0 || strings.Join(f.calls, " ") != "RemovePasskey" {
		t.Fatalf("--keep-sign-ins: exit = %d, sent %v", code, f.calls)
	}
	if len(f.auth) != 0 {
		t.Fatal("--local sent an Authorization header")
	}

	f.endErr = krefusal.New(connect.CodeUnavailable, "audit", "")
	if code := ta.do(remove...); code != 1 || !strings.Contains(ta.err.String(), "the passkey IS removed") ||
		!strings.Contains(ta.err.String(), "sluis persons hold --local ends them") {
		t.Errorf("the end failed: exit = %d, stderr %q", code, ta.err.String())
	}
	for _, c := range []struct {
		err    error
		exit   int
		want   string
		unsure bool
	}{
		{krefusal.New(connect.CodePermissionDenied, "rule", ""), 3, "policy refused", false},
		{krefusal.New(connect.CodeInvalidArgument, "passkey", ""), 3, "--passkey", false},
		{krefusal.New(connect.CodeNotFound, "person", ""), 1, "no person", false},
		{krefusal.New(connect.CodeNotFound, "passkey", ""), 1, "no passkey with this id", false},
		{krefusal.New(connect.CodeAborted, "passkey", ""), 1, "more than one passkey", false},
		{krefusal.New(connect.CodeUnavailable, "audit", ""), 1, `"audit"`, true},
		{connect.NewError(connect.CodeInternal, errors.New("SECRET")), 1, "internal", true},
	} {
		f.err = c.err
		if code := ta.do(remove...); code != c.exit {
			t.Errorf("%v: exit = %d", c.err, code)
		}
		got := ta.err.String()
		if !strings.Contains(got, c.want) || strings.Contains(got, "SECRET") || strings.Contains(got, "run sluis persons passkeys --local to see") != c.unsure {
			t.Errorf("%v: stderr = %q", c.err, got)
		}
	}
}
