package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// servePersons gives the fake issuer a PersonsService that answers each call with status and body, and records the
// method and the request.
func servePersons(f *fakeIDP, status *int, answer *string) *kvCalls {
	calls := &kvCalls{}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.persons = func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		calls.mu.Lock()
		defer calls.mu.Unlock()
		calls.methods = append(calls.methods, strings.TrimPrefix(r.URL.Path, "/sluis.persons.v2alpha1.PersonsService/"))
		calls.auth = append(calls.auth, r.Header.Get("Authorization"))
		calls.bodies = append(calls.bodies, body)
		kvAnswer(w, *status, *answer)
	}
	return calls
}

// verifies: REQ-SUBJ-043
func TestPersonsHoldAndRelease(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{}`
	calls := servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{}`
	ends := serveSessions(f, &sessionStatus, &sessionAnswer)

	if code := ta.do("persons", "hold", "--person", "up/bob", "--reason", "a lost laptop"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if got := ta.out.String(); got != "the person is held\n" {
		t.Errorf("text = %q", got)
	}
	if calls.methods[0] != "Hold" || calls.auth[0] != "Bearer exchanged-for-sessions" ||
		calls.bodies[0]["person"] != "up/bob" || calls.bodies[0]["reason"] != "a lost laptop" {
		t.Errorf("sent %s %q %v", calls.methods[0], calls.auth[0], calls.bodies[0])
	}
	// A hold ends no sign-in by itself.
	if len(ends.methods) != 0 {
		t.Fatalf("hold ended sign-ins: %v", ends.methods)
	}
	answer = `{"alreadyHeld":true}`
	ta.out.Reset()
	if code := ta.do("persons", "hold", "--person", "up/bob", "--reason", "again"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "held already") {
		t.Errorf("text = %q", ta.out.String())
	}

	answer = `{}`
	ta.out.Reset()
	if code := ta.do("persons", "release", "--person", "up/bob"); code != 0 || ta.out.String() != "the person is released\n" {
		t.Fatalf("exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	answer = `{"notHeld":true}`
	ta.out.Reset()
	if code := ta.do("persons", "release", "--person", "up/bob"); code != 0 || ta.out.String() != "the person was not held\n" {
		t.Fatalf("exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
}

// verifies: REQ-SUBJ-043
func TestPersonsSaysThatAHoldIsInPlaceWithoutItsRecord(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"recordMissing":true}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{"signInsEnded":2,"applicationsEnded":1}`
	ends := serveSessions(f, &sessionStatus, &sessionAnswer)

	if code := ta.do("persons", "hold", "--person", "up/bob", "--reason", "r", "--output", "json"); code != 1 {
		t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
	}
	o := ta.object(t)
	p := o["persons"].(map[string]any)
	if p["held"] != true || p["record_missing"] != true || !strings.Contains(o["error"].(string), "the person IS held, but the audit record") {
		t.Fatalf("object = %v", o)
	}
	// The sign-ins are ended all the same, and the command still ends with an error.
	ta.out.Reset()
	ta.err.Reset()
	if code := ta.do("persons", "hold", "--person", "up/bob", "--reason", "r", "--end-sign-ins"); code != 1 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if len(ends.methods) != 1 || ends.bodies[0]["all"] != true || !strings.Contains(ta.err.String(), "audit record of the hold is missing") {
		t.Fatalf("ends %v %v, stderr %q", ends.methods, ends.bodies, ta.err.String())
	}
}

// verifies: REQ-SUBJ-043
func TestPersonsHoldEndsTheSignIns(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{"signInsEnded":2,"applicationsEnded":1}`
	ends := serveSessions(f, &sessionStatus, &sessionAnswer)
	hold := []string{"persons", "hold", "--person", "up/bob", "--reason", "r", "--end-sign-ins"}

	if code := ta.do(hold...); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := "the person is held\nended: 2 browser sign-ins, 1 sessions of applications and devices, 0 agent sessions\n"
	if ta.out.String() != want || len(ends.methods) != 1 || ends.methods[0] != "End" || ends.bodies[0]["person"] != "up/bob" {
		t.Fatalf("out %q, ends %v %v", ta.out.String(), ends.methods, ends.bodies)
	}

	// While some are left the call is made again, up to a bound.
	sessionAnswer = `{"signInsEnded":1,"incomplete":true}`
	ta.out.Reset()
	ta.err.Reset()
	if code := ta.do(append(hold, "--output", "json")...); code != 1 {
		t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
	}
	o := ta.object(t)
	p := o["persons"].(map[string]any)
	if len(ends.methods) != 1+endRounds || p["held"] != true || p["incomplete"] != true || p["sign_ins_ended"] != float64(endRounds) ||
		!strings.Contains(o["error"].(string), "the person IS held") || !strings.Contains(o["error"].(string), "NOT all ended") {
		t.Fatalf("%d calls, object = %v", len(ends.methods), o)
	}

	// A refusal to end leaves the hold, and says so.
	sessionStatus, sessionAnswer = http.StatusForbidden, `{"code":"permission_denied"}`
	ta.out.Reset()
	ta.err.Reset()
	if code := ta.do(hold...); code != 3 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	for _, want := range []string{"the person IS held", "NOT all ended", "not allowed"} {
		if !strings.Contains(ta.err.String(), want) {
			t.Errorf("stderr lacks %q: %q", want, ta.err.String())
		}
	}
}

// verifies: REQ-SUBJ-058
func TestPersonsHoldsShowsWhoByWhomAndWhy(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"holds":[{"person":"up/bob","heldBy":["up/alice"],"heldAt":"2026-01-02T03:04:05Z",`+
		`"reason":"a lost laptop"}],"more":true,"unreadable":2}`
	calls := servePersons(f, &status, &answer)

	if code := ta.do("persons", "holds"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := `"up/bob"  held since 2026-01-02T03:04:05Z by "up/alice": "a lost laptop"` + "\n" +
		"there are more holds than are listed\n2 holds cannot be read and are not listed; each still refuses its person\n"
	if ta.out.String() != want || calls.methods[0] != "ListHolds" {
		t.Fatalf("out = %q, %v", ta.out.String(), calls.methods)
	}
	ta.out.Reset()
	if code := ta.do("persons", "holds", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	p := ta.object(t)["persons"].(map[string]any)
	if p["more"] != true || p["unreadable"] != float64(2) || len(p["holds"].([]any)) != 1 {
		t.Fatalf("persons = %v", p)
	}
	// An answer larger than those of the other commands is read.
	answer = `{"holds":[{"person":"up/bob","reason":"` + strings.Repeat("x", maxBody+1) + `"}]}`
	ta.out.Reset()
	if code := ta.do("persons", "holds"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	answer = `{}`
	ta.out.Reset()
	if code := ta.do("persons", "holds"); code != 0 || ta.out.String() != "nobody is held\n" {
		t.Fatalf("exit = %d, out %q", code, ta.out.String())
	}
}

// verifies: REQ-SUBJ-043
func TestPersonsArgumentsAndRefusals(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{}`
	calls := servePersons(f, &status, &answer)
	for _, args := range [][]string{
		{"persons"},
		{"persons", "hold", "--person", "up/bob"},
		{"persons", "hold", "--reason", "r"},
		{"persons", "hold", "--person", "up/bob", "--reason", "r", "extra"},
		{"persons", "release"},
		{"persons", "release", "--person", "up/bob", "--reason", "r"},
		{"persons", "holds", "extra"},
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
		{400, `{"code":"failed_precondition","message":"SECRET"}`, 3, "yourself", false},
		{400, `{"code":"invalid_argument"}`, 3, "--reason", false},
		{401, `{}`, 3, "sluis login", false},
		{403, `{}`, 3, "not allowed", false},
		{404, `{}`, 1, "no person", false},
		{409, `{}`, 1, "changed", true},
		{503, `{"message":"SECRET"}`, 1, "cannot answer", true},
		{200, `not JSON`, 1, "not what the service gives", true},
	} {
		status, answer = c.status, c.body
		ta.err.Reset()
		if code := ta.do("persons", "hold", "--person", "up/bob", "--reason", "SECRET"); code != c.exit {
			t.Errorf("%d %s: exit = %d", c.status, c.body, code)
		}
		got := ta.err.String()
		if !strings.Contains(got, c.want) || strings.Contains(got, "SECRET") ||
			strings.Contains(got, "run sluis persons holds") != c.unsure {
			t.Errorf("%d %s: stderr = %q", c.status, c.body, got)
		}
	}
}
