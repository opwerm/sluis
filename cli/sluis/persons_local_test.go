package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	krefusal "atoom.id/common/refusal"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/kits/go/adminsocket"
)

// fakeSession is the admin socket of session: it keeps each call and answers with what a test sets.
type fakeSession struct {
	personsv2alpha1connect.UnimplementedPersonsServiceHandler
	sessionsv2alpha1connect.UnimplementedSessionsServiceHandler

	calls   []string
	persons []string
	auth    []string
	reason  string
	all     bool

	hold    *personsv2alpha1.HoldResponse
	release *personsv2alpha1.ReleaseResponse
	holds   *personsv2alpha1.ListHoldsResponse
	end     *sessionsv2alpha1.EndResponse
	err     error
	endErr  error

	passkeys *personsv2alpha1.ListPasskeysResponse
	removal  *personsv2alpha1.RemovePasskeyResponse
	passkey  string

	// logouts and logoutsErr are the answer of ListLogouts; nil is an empty list.
	logouts    *sessionsv2alpha1.ListLogoutsResponse
	logoutsErr error
}

func (f *fakeSession) saw(method, person string, h http.Header) {
	f.calls, f.persons = append(f.calls, method), append(f.persons, person)
	f.auth = append(f.auth, h.Values("Authorization")...)
}

func (f *fakeSession) Hold(_ context.Context, r *connect.Request[personsv2alpha1.HoldRequest]) (*connect.Response[personsv2alpha1.HoldResponse], error) {
	f.saw("Hold", r.Msg.GetPerson(), r.Header())
	f.reason = r.Msg.GetReason()
	return connect.NewResponse(f.hold), f.err
}

func (f *fakeSession) Release(_ context.Context, r *connect.Request[personsv2alpha1.ReleaseRequest]) (*connect.Response[personsv2alpha1.ReleaseResponse], error) {
	f.saw("Release", r.Msg.GetPerson(), r.Header())
	return connect.NewResponse(f.release), f.err
}

func (f *fakeSession) ListHolds(_ context.Context, r *connect.Request[personsv2alpha1.ListHoldsRequest]) (*connect.Response[personsv2alpha1.ListHoldsResponse], error) {
	f.saw("ListHolds", "", r.Header())
	return connect.NewResponse(f.holds), f.err
}

func (f *fakeSession) ListPasskeys(_ context.Context, r *connect.Request[personsv2alpha1.ListPasskeysRequest]) (*connect.Response[personsv2alpha1.ListPasskeysResponse], error) {
	f.saw("ListPasskeys", r.Msg.GetPerson(), r.Header())
	return connect.NewResponse(f.passkeys), f.err
}

func (f *fakeSession) RemovePasskey(_ context.Context, r *connect.Request[personsv2alpha1.RemovePasskeyRequest]) (*connect.Response[personsv2alpha1.RemovePasskeyResponse], error) {
	f.saw("RemovePasskey", r.Msg.GetPerson(), r.Header())
	f.passkey = r.Msg.GetPasskey()
	return connect.NewResponse(f.removal), f.err
}

func (f *fakeSession) End(_ context.Context, r *connect.Request[sessionsv2alpha1.EndRequest]) (*connect.Response[sessionsv2alpha1.EndResponse], error) {
	f.saw("End", r.Msg.GetPerson(), r.Header())
	f.all = r.Msg.GetAll()
	return connect.NewResponse(f.end), f.endErr
}

func (f *fakeSession) ListLogouts(_ context.Context, r *connect.Request[sessionsv2alpha1.ListLogoutsRequest]) (*connect.Response[sessionsv2alpha1.ListLogoutsResponse], error) {
	f.saw("ListLogouts", r.Msg.GetPerson(), r.Header())
	if f.logouts == nil {
		return connect.NewResponse(&sessionsv2alpha1.ListLogoutsResponse{}), f.logoutsErr
	}
	return connect.NewResponse(f.logouts), f.logoutsErr
}

// onANode is an app on a node whose session answers with f. The app has a sign-in in its cache; the test fails when the
// command looks for it, opens a browser or calls the network.
func onANode(t *testing.T, f *fakeSession, allow func(uint32) bool) (*testApp, string) {
	t.Helper()
	_, ta := signedIn(t)
	ta.hc = &http.Client{Transport: noNetwork{t}}
	ta.openBrowser = func(string) error { t.Error("--local opened a browser"); return nil }
	ta.getenv = func(k string) string { t.Errorf("--local read the environment variable %s", k); return "" }

	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	mux := http.NewServeMux()
	mux.Handle(personsv2alpha1connect.NewPersonsServiceHandler(f))
	mux.Handle(sessionsv2alpha1connect.NewSessionsServiceHandler(f))
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- adminsocket.Serve(ctx, sock, allow, mux) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	for {
		if c, err := net.Dial("unix", sock); err == nil { //nolint:noctx // a test
			_ = c.Close()
			return ta, sock
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("the admin socket ended: %v", err)
		default:
		}
	}
}

func anybody(uint32) bool { return true }

type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("--local called %s", r.URL)
	return nil, errors.New("no network")
}

// verifies: REQ-SUBJ-076
func TestPersonsLocalHoldsEndsAndReleasesWithoutASignIn(t *testing.T) {
	f := &fakeSession{
		hold: &personsv2alpha1.HoldResponse{}, release: &personsv2alpha1.ReleaseResponse{},
		end: &sessionsv2alpha1.EndResponse{SignInsEnded: 2, ApplicationsEnded: 1, AgentSessionsEnded: 3},
	}
	ta, sock := onANode(t, f, anybody)
	hold := []string{"persons", "hold", "--local", "--socket", sock, "--person", "up/alice", "--reason", "a stolen laptop"}

	if code := ta.do(hold...); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := "the person is held\nended: 2 browser sign-ins, 1 sessions of applications and devices, 3 agent sessions\n" + noPrograms
	if ta.out.String() != want || strings.Join(f.calls, " ") != "Hold End ListLogouts" || f.reason != "a stolen laptop" || !f.all ||
		f.persons[0] != "up/alice" || f.persons[1] != "up/alice" {
		t.Fatalf("out %q, sent %v %v", ta.out.String(), f.calls, f.persons)
	}

	// --keep-sign-ins only holds.
	f.calls = nil
	if code := ta.do(append(hold, "--keep-sign-ins")...); code != 0 || ta.out.String() != "the person is held\n" || strings.Join(f.calls, " ") != "Hold" {
		t.Fatalf("exit = %d, out %q, sent %v", code, ta.out.String(), f.calls)
	}

	f.calls = nil
	if code := ta.do("persons", "release", "--local", "--socket", sock, "--person", "up/alice"); code != 0 ||
		ta.out.String() != "the person is released\n" || strings.Join(f.calls, " ") != "Release" {
		t.Fatalf("exit = %d, out %q, stderr %q, sent %v", code, ta.out.String(), ta.err.String(), f.calls)
	}
	if len(f.auth) != 0 {
		t.Fatalf("--local sent an Authorization header")
	}
}

// verifies: REQ-SUBJ-076
func TestPersonsLocalListsTheHoldsOfRootAndOfOperators(t *testing.T) {
	at := timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	f := &fakeSession{holds: &personsv2alpha1.ListHoldsResponse{Holds: []*personsv2alpha1.HeldPerson{
		{Person: "up/alice", HeldByNode: "node1", HeldAt: at, Reason: "a stolen laptop"},
		{Person: "up/bob", HeldBy: []string{"up/carol"}, HeldAt: at, Reason: "left"},
	}}}
	ta, sock := onANode(t, f, anybody)
	if code := ta.do("persons", "holds", "--local", "--socket", sock); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	want := `"up/alice"  held since 2026-01-02T03:04:05Z by root on node "node1": "a stolen laptop"` + "\n" +
		`"up/bob"  held since 2026-01-02T03:04:05Z by "up/carol": "left"` + "\n"
	if ta.out.String() != want {
		t.Fatalf("out = %q", ta.out.String())
	}
	if code := ta.do("persons", "holds", "--local", "--socket", sock, "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	h := ta.object(t)["persons"].(map[string]any)["holds"].([]any)
	if first := h[0].(map[string]any); first["held_by_node"] != "node1" || first["held_by"] != nil {
		t.Fatalf("holds = %v", h)
	}
}

// verifies: REQ-SUBJ-076
func TestPersonsLocalSaysWhichOfTheTwoWasDone(t *testing.T) {
	f := &fakeSession{hold: &personsv2alpha1.HoldResponse{RecordMissing: true}, end: &sessionsv2alpha1.EndResponse{},
		endErr: krefusal.New(connect.CodeUnavailable, "audit", "")}
	ta, sock := onANode(t, f, anybody)
	hold := []string{"persons", "hold", "--local", "--socket", sock, "--person", "up/alice", "--reason", "SECRET", "--output", "json"}
	if code := ta.do(hold...); code != 1 {
		t.Fatalf("exit = %d, out %q", code, ta.out.String())
	}
	o := ta.object(t)
	said, _ := o["error"].(string)
	for _, want := range []string{"the person IS held", "audit record of the hold is missing", "NOT all ended", "run the same command again", `"audit"`} {
		if !strings.Contains(said, want) {
			t.Errorf("error lacks %q: %q", want, said)
		}
	}
	if o["persons"].(map[string]any)["held"] != true || strings.Contains(said, "SECRET") || strings.Contains(said, "sluis sessions end") {
		t.Fatalf("object = %v", o)
	}

	// While some are left the call is made again, up to a bound.
	f.hold, f.end, f.endErr, f.calls = &personsv2alpha1.HoldResponse{}, &sessionsv2alpha1.EndResponse{SignInsEnded: 1, Incomplete: true}, nil, nil
	if code := ta.do(hold...); code != 1 {
		t.Fatalf("exit = %d, out %q", code, ta.out.String())
	}
	p := ta.object(t)["persons"].(map[string]any)
	if len(f.calls) != 1+endRounds || p["incomplete"] != true || p["sign_ins_ended"] != float64(endRounds) {
		t.Fatalf("%d calls, persons = %v", len(f.calls), p)
	}
}

// verifies: REQ-SUBJ-076
func TestPersonsLocalNeverMixesWithASignIn(t *testing.T) {
	f := &fakeSession{hold: &personsv2alpha1.HoldResponse{}, end: &sessionsv2alpha1.EndResponse{}}
	ta, sock := onANode(t, f, anybody)
	who := []string{"--person", "up/alice", "--reason", "r"}
	for _, args := range [][]string{
		append([]string{"persons", "hold", "--local", "--socket", sock, "--issuer", "https://id.example"}, who...),
		{"persons", "release", "--local", "--socket", sock, "--issuer", "https://id.example", "--person", "up/alice"},
		{"persons", "holds", "--local", "--socket", sock, "--issuer", "https://id.example"},
		append([]string{"persons", "hold", "--socket", sock}, who...),
		{"persons", "holds", "--socket", sock},
		{"persons", "passkeys", "--socket", sock, "--person", "up/alice"},
		{"persons", "remove-passkey", "--local", "--socket", sock, "--issuer", "https://id.example", "--person", "up/alice", "--passkey", "abcdefgh"},
		{"persons", "remove-passkey", "--local", "--person", "up/alice", "--passkey", "abcdefgh"},
		{"persons", "hold", "--local", "--socket", sock, "--person", "up/alice"},
		// Without --socket the boundary names the socket.
		append([]string{"persons", "hold", "--local"}, who...),
		append([]string{"persons", "hold", "--local", "--boundary", "../key/dev"}, who...),
	} {
		if code := ta.do(args...); code != 2 {
			t.Errorf("%v: exit = %d, stderr %q", args, code, ta.err.String())
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("a refused command called: %v", f.calls)
	}
}

// verifies: REQ-SUBJ-075
func TestPersonsLocalFailuresSayWhatToDo(t *testing.T) {
	f := &fakeSession{}
	ta, sock := onANode(t, f, anybody)
	hold := func(sock string) []string {
		return []string{"persons", "hold", "--local", "--socket", sock, "--person", "up/alice", "--reason", "SECRET"}
	}
	for _, c := range []struct {
		err    error
		exit   int
		want   string
		unsure bool
	}{
		{krefusal.New(connect.CodePermissionDenied, "denied", ""), 3, "policy refused", false},
		{krefusal.New(connect.CodeInvalidArgument, "person", ""), 3, "--person", false},
		{krefusal.New(connect.CodeNotFound, "person", ""), 1, "no person", false},
		{krefusal.New(connect.CodeAborted, "hold", ""), 1, "changed", true},
		{krefusal.New(connect.CodeUnavailable, "store", ""), 1, `"store"`, true},
		{connect.NewError(connect.CodeInternal, errors.New("SECRET")), 1, "internal", true},
	} {
		f.err = c.err
		if code := ta.do(hold(sock)...); code != c.exit {
			t.Errorf("%v: exit = %d", c.err, code)
		}
		got := ta.err.String()
		if !strings.Contains(got, c.want) || strings.Contains(got, "SECRET") || strings.Contains(got, "run sluis persons holds --local") != c.unsure {
			t.Errorf("%v: stderr = %q", c.err, got)
		}
	}

	// No socket: this is not a node where session runs, or the boundary is another.
	if code := ta.do(hold(sock + "-none")...); code != 1 || !strings.Contains(ta.err.String(), "run it as root on a node where session runs") {
		t.Errorf("no socket: exit = %d, stderr %q", code, ta.err.String())
	}
	if code := ta.do("persons", "holds", "--local", "--boundary", "no-such-boundary"); code != 1 ||
		!strings.Contains(ta.err.String(), sessionRunPrefix+"/no-such-boundary/admin.sock") {
		t.Errorf("no socket of the boundary: exit = %d, stderr %q", code, ta.err.String())
	}
	// A session that stopped leaves its socket.
	stale := filepath.Join(filepath.Dir(sock), "stale.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if code := ta.do(hold(stale)...); code != 1 || !strings.Contains(ta.err.String(), "is it running on this node?") {
		t.Errorf("stale socket: exit = %d, stderr %q", code, ta.err.String())
	}
}

// verifies: REQ-SUBJ-075
func TestPersonsLocalTellsAnOrdinaryUserToBeRoot(t *testing.T) {
	f := &fakeSession{hold: &personsv2alpha1.HoldResponse{}}
	ta, sock := onANode(t, f, func(uint32) bool { return false })
	code := ta.do("persons", "hold", "--local", "--socket", sock, "--person", "up/alice", "--reason", "r")
	if code != 3 || !strings.Contains(ta.err.String(), "run it as root") || len(f.calls) != 0 {
		t.Fatalf("exit = %d, stderr %q, calls %v", code, ta.err.String(), f.calls)
	}
}
