package main

import (
	"context"
	"encoding/json"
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

// onAClock gives the app a clock that only its waits move. It returns the waits.
func onAClock(ta *testApp) *[]time.Duration {
	now, waits := time.Now(), &[]time.Duration{}
	ta.now = func() time.Time { return now }
	ta.sleep = func(ctx context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		now = now.Add(d)
		return ctx.Err()
	}
	return waits
}

// manyLogouts is a person with a program in each state, one of them with sessions in several states.
const manyLogouts = `{"logouts":[` +
	`{"client":"wiki","state":"told","attempts":1,"endedAt":"2026-01-02T03:00:00Z","decidedAt":"2026-01-02T03:00:05Z"},` +
	`{"client":"shop","state":"no_address","endedAt":"2026-01-02T03:00:00Z","decidedAt":"2026-01-02T03:00:00Z"},` +
	`{"client":"mail","state":"not_reached","attempts":2,"endedAt":"2026-01-02T03:00:00Z","nextAttempt":"2026-01-02T03:01:00Z"},` +
	`{"client":"mail","state":"not_reached","attempts":3,"endedAt":"2026-01-02T02:00:00Z","nextAttempt":"2026-01-02T03:03:00Z"},` +
	`{"client":"Paint\u001b[2J","state":"given_up","attempts":1,"endedAt":"2026-01-02T03:00:00Z","decidedAt":"2026-01-02T03:00:09Z"},` +
	`{"client":"wiki","state":"told","attempts":2,"endedAt":"2026-01-02T01:00:00Z","decidedAt":"2026-01-02T01:00:05Z"},` +
	`{"client":"chat","state":"told","attempts":1,"endedAt":"2026-01-02T03:00:00Z","decidedAt":"2026-01-02T03:00:05Z"},` +
	`{"client":"chat","state":"not_reached","endedAt":"2026-01-02T03:00:00Z","nextAttempt":"2026-01-02T03:00:00Z"},` +
	`{"client":"chat","state":"given_up","attempts":20,"endedAt":"2026-01-01T09:00:00Z","decidedAt":"2026-01-01T20:00:00Z"}],"more":true}`

const manyLogoutsText = `programs where a session of this person ended in the last 24 hours:
  "Paint\x1b[2J"  given up 2026-01-02T03:00:09Z, attempts 1: end the session at the program
  chat  given up 2026-01-01T20:00:00Z, attempts 20: end the session at the program (1 of 3 sessions)
  shop  no logout address: it was not told, and its session lives until its own limit
  mail  not reached yet: attempts 3, the next one at 2026-01-02T03:01:00Z (2 sessions)
  wiki  told 2026-01-02T03:00:05Z (2 sessions)
not every program is listed
`

// One line for each program, the worst state first, and nothing that the other side wrote can steer the terminal.
//
// verifies: REQ-SUBJ-083
func TestPersonsLogoutsShowsEachProgramOnce(t *testing.T) {
	f, ta := signedIn(t)
	waits := onAClock(ta)
	status, answer := 200, `{}`
	calls := serveSessions(f, &status, &answer)
	var asked string
	listed, list := 200, manyLogouts
	f.logouts = func(_ int, person string) (int, string) { asked = person; return listed, list }

	if code := ta.do("persons", "logouts", "--person", "up/bob"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if ta.out.String() != manyLogoutsText {
		t.Errorf("text =\n%s", ta.out.String())
	}
	// It lists and does nothing else, and it does not wait for a program.
	if asked != "up/bob" || f.logoutCalls != 1 || len(calls.methods) != 0 || len(*waits) != 0 {
		t.Errorf("asked for %q, %d times, other calls %v, waits %v", asked, f.logoutCalls, calls.methods, *waits)
	}

	if code := ta.do("persons", "logouts", "--person", "up/bob", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	p := ta.object(t)["persons"].(map[string]any)
	programs := p["programs"].([]any)
	got, _ := json.Marshal(programs[1])
	want := `{"attempts":20,"client":"chat","decided_at":"2026-01-01T20:00:00Z","ended_at":"2026-01-01T09:00:00Z",` +
		`"sessions":3,"sessions_in_state":1,"state":"given_up"}`
	if len(programs) != 5 || p["more_programs"] != true || p["person"] != "up/bob" || string(got) != want {
		t.Errorf("persons = %v\nchat = %s", p, got)
	}

	// No session ended: it says so, and the object has an empty list.
	list = `{}`
	if code := ta.do("persons", "logouts", "--person", "up/bob"); code != 0 || ta.out.String() != noPrograms {
		t.Errorf("exit = %d, out %q", code, ta.out.String())
	}
	if code := ta.do("persons", "logouts", "--person", "up/bob", "--output", "json"); code != 0 {
		t.Errorf("exit = %d", code)
	}
	if l, ok := ta.object(t)["persons"].(map[string]any)["programs"].([]any); !ok || len(l) != 0 {
		t.Errorf("an empty list is not in the object: %s", ta.out.String())
	}
	// A state of a newer service comes first, as a word that cannot be mistaken for "told".
	list = `{"logouts":[{"client":"a","state":"told"},{"client":"z","state":"Lost"}]}`
	if code := ta.do("persons", "logouts", "--person", "up/bob"); code != 0 ||
		!strings.Contains(ta.out.String(), "hours:\n  z  state \"Lost\", which this sluis does not know") {
		t.Errorf("exit = %d, out %q", code, ta.out.String())
	}
}

// The list is the work of this command, so here a refusal is an error.
//
// verifies: REQ-SUBJ-083
func TestPersonsLogoutsArgumentsAndRefusals(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{}`
	serveSessions(f, &status, &answer)
	for _, args := range [][]string{
		{"persons", "logouts"},
		{"persons", "logouts", "--person", "up/bob", "extra"},
		{"persons", "logouts", "--person", "up/bob", "--socket", "/x"},
	} {
		if code := ta.do(args...); code != 2 || f.logoutCalls != 0 {
			t.Errorf("%v: exit = %d, %d calls", args, code, f.logoutCalls)
		}
	}
	for _, c := range []struct {
		status int
		body   string
		exit   int
		want   string
	}{
		{400, `{"code":"invalid_argument","message":"SECRET"}`, 3, "check --person"},
		{401, `{}`, 3, "sluis login"},
		{403, `{"message":"SECRET"}`, 3, "does not let you list the sign-ins"},
		{404, `{}`, 1, "no person by this account"},
		{501, `{}`, 1, "does not serve"},
		{503, `{"message":"SECRET"}`, 1, "cannot answer"},
		{200, `not JSON`, 1, "not what the service gives"},
	} {
		f.logouts = func(int, string) (int, string) { return c.status, c.body }
		code := ta.do("persons", "logouts", "--person", "up/bob")
		if code != c.exit || !strings.Contains(ta.err.String(), c.want) || strings.Contains(ta.err.String(), "SECRET") || ta.out.Len() != 0 {
			t.Errorf("%d %s: exit = %d, out %q, stderr %q", c.status, c.body, code, ta.out.String(), ta.err.String())
		}
	}
}

// Every command that ends sign-ins shows the programs, asks again while one of them waits for its notice, and stops as soon as none
// does.
//
// verifies: REQ-SUBJ-083
func TestAnEndShowsWhichProgramsWereTold(t *testing.T) {
	for name, args := range map[string][]string{
		"persons hold":           {"persons", "hold", "--person", "up/bob", "--reason", "r"},
		"persons remove-passkey": {"persons", "remove-passkey", "--person", "up/bob", "--passkey", "abcdefgh"},
		"sessions end --all":     {"sessions", "end", "--person", "up/bob", "--all"},
		"sessions end --session": {"sessions", "end", "--person", "up/bob", "--session", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			f, ta := signedIn(t)
			waits := onAClock(ta)
			status, answer := 200, `{"passkey":"`+idA+`"}`
			servePersons(f, &status, &answer)
			sessionStatus, sessionAnswer := 200, twoSignIns
			serveSessions(f, &sessionStatus, &sessionAnswer)
			if code := ta.do("sessions", "list", "--person", "up/bob"); code != 0 {
				t.Fatal(ta.err.String())
			}
			sessionAnswer = `{"signInsEnded":1,"applicationsEnded":2}`
			f.logouts = func(n int, _ string) (int, string) {
				if n < 2 {
					return 200, `{"logouts":[{"client":"shop","state":"no_address"},{"client":"wiki","state":"not_reached"}]}`
				}
				return 200, `{"logouts":[{"client":"shop","state":"no_address"},{"client":"wiki","state":"told","decidedAt":"2026-01-02T03:00:05Z"}]}`
			}
			if code := ta.do(args...); code != 0 {
				t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
			}
			want := "agent sessions\nprograms where a session of this person ended in the last 24 hours:\n" +
				"  shop  no logout address: it was not told, and its session lives until its own limit\n  wiki  told 2026-01-02T03:00:05Z\n"
			if !strings.HasSuffix(ta.out.String(), want) || f.logoutCalls != 3 || len(*waits) != 2 || (*waits)[0] != time.Second {
				t.Errorf("out %q, %d calls, waits %v", ta.out.String(), f.logoutCalls, *waits)
			}
			if !strings.Contains(ta.err.String(), "it is done; waiting up to 10 seconds") {
				t.Errorf("stderr = %q", ta.err.String())
			}
		})
	}
}

// A program that is down holds nobody for longer than ten seconds: the command then names the one that shows the rest.
//
// verifies: REQ-SUBJ-083
func TestAnEndWaitsTenSecondsForTheProgramsAndNoLonger(t *testing.T) {
	f, ta := signedIn(t)
	waits := onAClock(ta)
	status, answer := 200, `{}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{"signInsEnded":1}`
	serveSessions(f, &sessionStatus, &sessionAnswer)
	f.logouts = func(int, string) (int, string) {
		return 200, `{"logouts":[{"client":"wiki","state":"not_reached","attempts":1,"nextAttempt":"2026-01-02T03:01:00Z"}]}`
	}
	hold := []string{"persons", "hold", "--person", "up/bob", "--reason", "r"}
	start := ta.now()
	if code := ta.do(hold...); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	if took := ta.now().Sub(start); took < toldWait-toldMost || took > toldWait || f.logoutCalls != len(*waits)+1 || f.logoutCalls != 5 {
		t.Errorf("it waited %s with %d calls", took, f.logoutCalls)
	}
	want := "  wiki  not reached yet: attempts 1, the next one at 2026-01-02T03:01:00Z\n" +
		`sluis goes on trying; this command shows the rest: sluis persons logouts --person "up/bob"` + "\n"
	if !strings.HasSuffix(ta.out.String(), want) {
		t.Errorf("out = %q", ta.out.String())
	}

	// With --output json there is one object and nothing beside it.
	if code := ta.do(append(hold, "--output", "json")...); code != 0 || ta.err.Len() != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	p := ta.object(t)["persons"].(map[string]any)
	if one := p["programs"].([]any)[0].(map[string]any); one["state"] != "not_reached" || p["held"] != true || p["sign_ins_ended"] != float64(1) {
		t.Errorf("persons = %v", p)
	}

	// An operator who stops the command while it waits still reads what was done.
	ctx, stop := context.WithCancel(context.Background())
	ta.sleep = func(ctx context.Context, _ time.Duration) error { stop(); return ctx.Err() }
	if code := ta.doCtx(ctx, hold...); code != 0 || !strings.HasPrefix(ta.out.String(), "the person is held\nended: 1") ||
		!strings.Contains(ta.out.String(), "wiki  not reached yet") {
		t.Errorf("stopped: exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
}

// silentWay is a service that never answers: it looks at the time that its caller gives it.
type silentWay struct {
	personsWay
	left time.Duration
}

func (s *silentWay) logouts(ctx context.Context, _ string) (*sessionsv2alpha1.ListLogoutsResponse, error) {
	if until, ok := ctx.Deadline(); ok {
		s.left = time.Until(until)
	}
	return nil, context.DeadlineExceeded
}

func (s *silentWay) logoutsCommand(string) string { return "THE COMMAND" }

// verifies: REQ-SUBJ-083
func TestAServiceThatDoesNotAnswerHoldsTheCommandNoLonger(t *testing.T) {
	ta, way := newTestApp(t), &silentWay{}
	text, out := ta.told(context.Background(), way, "up/bob")
	if way.left <= 0 || way.left > toldWait || out.ProgramsNotShown != "sluis did not answer in time" ||
		text != "which programs were told is not shown: sluis did not answer in time\nthis command shows it: THE COMMAND" {
		t.Fatalf("it may take %s, text %q, out %+v", way.left, text, out)
	}
}

// An operator may hold and end without the right to list sign-ins. Whatever is wrong with the list, what was done is said and the
// command ends as it did.
//
// verifies: REQ-SUBJ-083
func TestAListThatCannotBeHadChangesNothingOfWhatWasDone(t *testing.T) {
	f, ta := signedIn(t)
	onAClock(ta)
	status, answer := 200, `{}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{"signInsEnded":2}`
	serveSessions(f, &sessionStatus, &sessionAnswer)
	for _, c := range []struct {
		status int
		body   string
		why    string
	}{
		{http.StatusForbidden, `{"message":"SECRET"}`, "does not let you list the sign-ins of this person"},
		{http.StatusNotImplemented, `{}`, "does not serve"},
		{http.StatusServiceUnavailable, `{"message":"SECRET"}`, "cannot answer now"},
		{http.StatusTooManyRequests, `{}`, "too many requests"},
	} {
		f.logouts = func(int, string) (int, string) { return c.status, c.body }
		for _, args := range [][]string{
			{"persons", "hold", "--person", "up/bob", "--reason", "r"},
			{"sessions", "end", "--person", "up/bob", "--all"},
		} {
			code := ta.do(args...)
			got := ta.out.String()
			if code != 0 || !strings.Contains(got, "ended: 2 browser sign-ins") || !strings.Contains(got, "which programs were told is not shown") ||
				!strings.Contains(got, c.why) || !strings.Contains(got, `sluis persons logouts --person "up/bob"`) ||
				strings.Contains(got, "SECRET") || strings.Contains(got, "no session of this person") {
				t.Errorf("%d %v: exit = %d, out %q, stderr %q", c.status, args, code, got, ta.err.String())
			}
			if code := ta.do(append(args, "--output", "json")...); code != 0 {
				t.Errorf("%d %v: exit = %d", c.status, args, code)
			}
			o := ta.object(t)[args[0]].(map[string]any)
			if why, _ := o["programs_not_shown"].(string); !strings.Contains(why, c.why) || o["programs"] != nil || o["sign_ins_ended"] != float64(2) {
				t.Errorf("%d %v: object = %v", c.status, args, o)
			}
		}
	}

	// A list that was read once is shown when the next call fails.
	f.logoutCalls = 0
	f.logouts = func(n int, _ string) (int, string) {
		if n == 0 {
			return 200, `{"logouts":[{"client":"wiki","state":"not_reached"}]}`
		}
		return 503, `{}`
	}
	if code := ta.do("sessions", "end", "--person", "up/bob", "--all"); code != 0 ||
		!strings.Contains(ta.out.String(), "wiki  not reached yet: the first attempt is still to come\nsluis goes on trying") {
		t.Errorf("exit = %d, out %q", code, ta.out.String())
	}
}

// Nothing ended, so nothing is asked.
//
// verifies: REQ-SUBJ-083
func TestWithoutAnEndNoProgramIsAskedFor(t *testing.T) {
	f, ta := signedIn(t)
	onAClock(ta)
	status, answer := 200, `{"passkey":"`+idA+`"}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, twoSignIns
	serveSessions(f, &sessionStatus, &sessionAnswer)
	if code := ta.do("sessions", "list", "--person", "up/bob"); code != 0 {
		t.Fatal(ta.err.String())
	}
	sessionAnswer = `{"alreadyEnded":true}`
	for _, args := range [][]string{
		{"persons", "hold", "--person", "up/bob", "--reason", "r", "--keep-sign-ins"},
		{"persons", "remove-passkey", "--person", "up/bob", "--passkey", "abcdefgh", "--keep-sign-ins"},
		{"sessions", "end", "--person", "up/bob", "--session", "1"},
		{"sessions", "end", "--person", "up/bob", "--agent", "1"},
	} {
		if code := ta.do(args...); code != 0 || f.logoutCalls != 0 || strings.Contains(ta.out.String(), "program") {
			t.Errorf("%v: exit = %d, %d calls, out %q", args, code, f.logoutCalls, ta.out.String())
		}
	}
	// An agent session has no session at a program.
	sessionAnswer = `{"agentSessionsEnded":1}`
	if code := ta.do("sessions", "end", "--person", "up/bob", "--agent", "1"); code != 0 || f.logoutCalls != 0 {
		t.Errorf("--agent: exit = %d, %d calls", code, f.logoutCalls)
	}
	// An end that did not finish is an error of its own.
	sessionAnswer = `{"signInsEnded":1,"incomplete":true}`
	if code := ta.do("sessions", "end", "--person", "up/bob", "--all"); code != 1 || f.logoutCalls != 0 {
		t.Errorf("incomplete: exit = %d, %d calls", code, f.logoutCalls)
	}
}

// A hold without its record is an error, and the operator still reads where to go by hand.
//
// verifies: REQ-SUBJ-083
func TestAHoldWithoutItsRecordStillShowsThePrograms(t *testing.T) {
	f, ta := signedIn(t)
	status, answer := 200, `{"recordMissing":true}`
	servePersons(f, &status, &answer)
	sessionStatus, sessionAnswer := 200, `{"signInsEnded":1}`
	serveSessions(f, &sessionStatus, &sessionAnswer)
	f.logouts = func(int, string) (int, string) { return 200, `{"logouts":[{"client":"shop","state":"no_address"}]}` }
	code := ta.do("persons", "hold", "--person", "up/bob", "--reason", "r")
	if code != 1 || !strings.Contains(ta.err.String(), "audit record of the hold is missing") ||
		!strings.Contains(ta.out.String(), "ended: 1 browser sign-ins") || !strings.Contains(ta.out.String(), "shop  no logout address") {
		t.Fatalf("exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
}

// Root on a node reads the same, without a sign-in, and is told the command of its own form.
//
// verifies: REQ-SUBJ-083, REQ-SUBJ-075
func TestPersonsLocalShowsThePrograms(t *testing.T) {
	at := timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	f := &fakeSession{
		hold: &personsv2alpha1.HoldResponse{}, end: &sessionsv2alpha1.EndResponse{SignInsEnded: 1},
		logouts: &sessionsv2alpha1.ListLogoutsResponse{Logouts: []*sessionsv2alpha1.Logout{
			{Client: "shop", State: "told", DecidedAt: at}, {Client: "wiki", State: "not_reached", Attempts: 1, NextAttempt: at},
		}},
	}
	ta, sock := onANode(t, f, anybody)
	onAClock(ta)
	lines := "programs where a session of this person ended in the last 24 hours:\n" +
		"  wiki  not reached yet: attempts 1, the next one at 2026-01-02T03:04:05Z\n  shop  told 2026-01-02T03:04:05Z\n"
	list := []string{"persons", "logouts", "--local", "--socket", sock, "--person", "up/alice"}
	if code := ta.do(list...); code != 0 || ta.out.String() != lines || strings.Join(f.calls, " ") != "ListLogouts" || f.persons[0] != "up/alice" {
		t.Fatalf("exit = %d, out %q, stderr %q, sent %v", code, ta.out.String(), ta.err.String(), f.calls)
	}
	if code := ta.do("persons", "hold", "--local", "--socket", sock, "--person", "up/alice", "--reason", "r"); code != 0 ||
		!strings.HasSuffix(ta.out.String(), lines+"sluis goes on trying; this command shows the rest: sluis persons logouts --local --socket "+sock+
			` --person "up/alice"`+"\n") {
		t.Fatalf("exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	if got := (&personsRoot{socket: "s", boundary: "dev"}).logoutsCommand("up/alice"); got != `sluis persons logouts --local --boundary dev --person "up/alice"` {
		t.Errorf("command = %q", got)
	}
	if len(f.auth) != 0 {
		t.Error("--local sent an Authorization header")
	}

	// A policy@ of an older version does not let root read the list. The hold and the end stand.
	f.logoutsErr = krefusal.New(connect.CodePermissionDenied, "rule", "")
	if code := ta.do("persons", "hold", "--local", "--socket", sock, "--person", "up/alice", "--reason", "r"); code != 0 ||
		!strings.Contains(ta.out.String(), "the person is held\nended: 1") || !strings.Contains(ta.out.String(), "not shown: session or policy refused") {
		t.Fatalf("exit = %d, out %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
	if code := ta.do(list...); code != 3 {
		t.Errorf("exit = %d, stderr %q", code, ta.err.String())
	}
}
