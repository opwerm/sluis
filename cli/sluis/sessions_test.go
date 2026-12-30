package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
)

// noPrograms is what a command that ended something adds when no program had a session.
const noPrograms = "no session of this person ended at a program in the last 24 hours\n"

// serveSessions gives the fake issuer a SessionsService that answers each call with status and body, and records the
// method and the request. ListLogouts, the call that every end makes after it, has an answer of its own (f.logouts) and is not
// among the calls.
func serveSessions(f *fakeIDP, status *int, answer *string) *kvCalls {
	calls := &kvCalls{}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		calls.mu.Lock()
		defer calls.mu.Unlock()
		if r.URL.Path == sessionsv2alpha1connect.SessionsServiceListLogoutsProcedure {
			person, _ := body["person"].(string)
			listed, list := 200, `{}`
			f.mu.Lock()
			if f.logouts != nil {
				listed, list = f.logouts(f.logoutCalls, person)
			}
			f.logoutCalls++
			f.mu.Unlock()
			kvAnswer(w, listed, list)
			return
		}
		calls.methods = append(calls.methods, strings.TrimPrefix(r.URL.Path, "/sluis.sessions.v2alpha1.SessionsService/"))
		calls.auth = append(calls.auth, r.Header.Get("Authorization"))
		calls.bodies = append(calls.bodies, body)
		kvAnswer(w, *status, *answer)
	}
	return calls
}

const twoSignIns = `{"signIns":[{"startedAt":"2026-01-02T03:04:05Z","passkey":true,` +
	`"applications":[{"client":"app-a","refreshedAt":"2026-01-02T04:00:00Z"}]},{},` +
	`{"startedAt":"2026-01-01T03:04:05Z","ended":true,"applicationSessions":7}],"list":"SEALED-HANDLE","more":true}`

// verifies: REQ-SESS-006
func TestSessionsEndByNumberSendsTheHandleOfTheListThatWasShown(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, twoSignIns
	calls := serveSessions(f, &status, &answer)

	// Without a list there is nothing the number is of.
	if code := ta.do("sessions", "end", "--person", "up/bob", "--session", "2"); code != 3 || len(calls.methods) != 0 {
		t.Fatalf("exit = %d, calls %v, stderr %q", code, calls.methods, ta.err.String())
	}
	ta.out.Reset()
	ta.err.Reset()
	if code := ta.do("sessions", "list", "--person", "up/bob"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	text := ta.out.String()
	for _, want := range []string{"1  started 2026-01-02T03:04:05Z", "(passkey)", `"app-a" renewed`, "\n2  started", "more sign-ins",
		"3  started 2026-01-01T03:04:05Z, has ended; 7 sessions of applications and devices are left under it\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("list lacks %q: %s", want, text)
		}
	}
	if strings.Contains(text, "SEALED-HANDLE") || strings.Contains(text, "exchanged-for") {
		t.Errorf("list printed the handle or the token: %s", text)
	}
	if calls.auth[0] != "Bearer exchanged-for-sessions" || calls.bodies[0]["person"] != "up/bob" {
		t.Errorf("call = %q %v", calls.auth[0], calls.bodies[0])
	}
	files, err := filepath.Glob(filepath.Join(ta.cache, "sluis", "sessions", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("stored lists = %v %v", files, err)
	}
	if st, err := os.Stat(files[0]); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v %v", st, err)
	}

	// The list of one person gives no number for another.
	if code := ta.do("sessions", "end", "--person", "up/carol", "--session", "1"); code != 3 || len(calls.methods) != 1 {
		t.Fatalf("exit = %d, calls %v", code, calls.methods)
	}
	answer = `{"signInsEnded":1,"applicationsEnded":2}`
	ta.out.Reset()
	if code := ta.do("sessions", "end", "--person", "up/bob", "--session", "2"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if got := ta.out.String(); got != "ended: 1 browser sign-ins, 2 sessions of applications and devices, 0 agent sessions\n"+noPrograms {
		t.Errorf("text = %q", got)
	}
	sent := calls.bodies[1]
	if calls.methods[1] != "End" || sent["list"] != "SEALED-HANDLE" || sent["session"] != float64(2) || sent["all"] != nil {
		t.Errorf("sent %s %v", calls.methods[1], sent)
	}
	// --all sends neither, and forgets the list.
	if code := ta.do("sessions", "end", "--person", "up/bob", "--all"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	sent = calls.bodies[2]
	if sent["all"] != true || sent["list"] != nil || sent["session"] != nil {
		t.Errorf("sent %v", sent)
	}
	if code := ta.do("sessions", "end", "--person", "up/bob", "--session", "1"); code != 3 || len(calls.methods) != 3 {
		t.Fatalf("exit = %d, calls %v", code, calls.methods)
	}
}

// verifies: REQ-SESS-006, REQ-SESS-056
func TestSessionsSaysWhenNotEverythingEnded(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"signInsEnded":3,"incomplete":true}`
	serveSessions(f, &status, &answer)
	if code := ta.do("sessions", "end", "--person", "up/bob", "--all", "--output", "json"); code != 1 {
		t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
	}
	o := ta.object(t)
	s := o["sessions"].(map[string]any)
	if s["incomplete"] != true || s["sign_ins_ended"] != float64(3) || !strings.Contains(o["error"].(string), "not everything ended, run it again") {
		t.Fatalf("object = %v", o)
	}
}

// verifies: REQ-SESS-006
func TestSessionsArgumentsAndRefusals(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{}`
	calls := serveSessions(f, &status, &answer)
	for _, args := range [][]string{
		{"sessions"},
		{"sessions", "list"},
		{"sessions", "list", "--person", "up/bob", "extra"},
		{"sessions", "end", "--person", "up/bob"},
		{"sessions", "end", "--person", "up/bob", "--session", "1", "--all"},
		{"sessions", "end", "--person", "up/bob", "--session", "0"},
		{"sessions", "end", "--all"},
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
		reason string
	}{
		{400, `{"code":"failed_precondition","message":"SECRET-WORDS"}`, 3, "sessions.list_changed"},
		{400, `{"code":"invalid_argument"}`, 3, "sessions.invalid"},
		{401, `{"message":"SECRET-WORDS"}`, 3, "sessions.token"},
		{403, `{"message":"SECRET-WORDS"}`, 3, "sessions.denied"},
		{404, `{"message":"SECRET-WORDS"}`, 1, ""},
		{503, `{"message":"SECRET-WORDS"}`, 1, ""},
	} {
		status, answer = c.status, c.body
		ta.out.Reset()
		code := ta.do("sessions", "end", "--person", "up/bob", "--all", "--output", "json")
		o := ta.object(t)
		reasons, _ := o["reasons"].([]any)
		if code != c.exit || (c.reason != "" && !slices.Contains(reasons, any(c.reason))) {
			t.Errorf("%d: exit = %d, object %v", c.status, code, o)
		}
		if out := ta.out.String() + ta.err.String(); strings.Contains(out, "SECRET-WORDS") || strings.Contains(out, "exchanged-for") {
			t.Errorf("%d: printed the answer or the token: %s", c.status, out)
		}
	}
}

// The agent sessions are a list of their own with numbers of their own, and `end --agent` sends the number with the handle.
//
// verifies: REQ-SESS-056
func TestSessionsListsAndEndsAgentSessions(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"list":"SEALED-HANDLE","moreAgents":true,"agents":[{"client":"agent-app","resourceClient":"mail-server",`+
		`"scopes":["mail.read","mail.send"],"changingScopes":["mail.send"],"startedAt":"2026-01-02T03:04:05Z"}]}`
	calls := serveSessions(f, &status, &answer)
	if code := ta.do("sessions", "list", "--person", "up/bob"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	for _, want := range []string{
		"no browser sign-ins\n", "agent sessions (signing out does not end them):\n",
		`1  "agent-app" at "mail-server", allowed 2026-01-02T03:04:05Z`, `     "mail.read"` + "\n",
		`     "mail.send" (changes things)`, "not every agent session is listed",
	} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("list lacks %q: %s", want, ta.out.String())
		}
	}
	answer = `{"agentSessionsEnded":1}`
	ta.out.Reset()
	if code := ta.do("sessions", "end", "--person", "up/bob", "--agent", "1"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if got := ta.out.String(); got != "ended: 0 browser sign-ins, 0 sessions of applications and devices, 1 agent sessions\n" {
		t.Errorf("text = %q", got)
	}
	if sent := calls.bodies[1]; sent["list"] != "SEALED-HANDLE" || sent["agent"] != float64(1) || sent["all"] != nil || sent["session"] != nil {
		t.Errorf("sent %v", sent)
	}
	answer = `{"alreadyEnded":true}`
	ta.out.Reset()
	if code := ta.do("sessions", "end", "--person", "up/bob", "--agent", "1", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if s := ta.object(t)["sessions"].(map[string]any); s["already_ended"] != true {
		t.Errorf("object = %v", s)
	}
	for _, args := range [][]string{{"--agent", "1", "--all"}, {"--agent", "1", "--session", "1"}, {"--agent", "0"}} {
		if code := ta.do(append([]string{"sessions", "end", "--person", "up/bob"}, args...)...); code != 2 {
			t.Errorf("%v: exit = %d", args, code)
		}
	}
}
