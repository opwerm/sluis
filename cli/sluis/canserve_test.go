//go:build sluis_test

package main

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// probedEntry is entry's socket: it answers /healthz and /jwks and keeps the paths asked for.
type probedEntry struct {
	mu     sync.Mutex
	status int
	jwks   string
	paths  []string
}

func serveProbedEntry(t *testing.T, f *probedEntry) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "entry.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		if f.status != 0 {
			w.WriteHeader(f.status)
			return
		}
		if r.URL.Path == "/jwks" {
			_, _ = w.Write([]byte(f.jwks))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// hangingSocket accepts and never answers, as a hung actor does.
func hangingSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "hang.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return sock
}

// fakeRqlite is this node's rqlite: it answers the linearizable read, or says that there is no leader.
type fakeRqlite struct {
	mu       sync.Mutex
	noLeader bool
	hang     bool
	asked    []string
}

func serveRqlite(t *testing.T, f *fakeRqlite) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.asked = append(f.asked, r.Method+" "+r.URL.String())
		noLeader, hang := f.noLeader, f.hang
		f.mu.Unlock()
		switch {
		case hang:
			<-r.Context().Done()
		case noLeader:
			http.Error(w, "leader not found", http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte(`{"results":[{"columns":["1"],"values":[[1]]}]}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// canServeNode is a node on which everything is well, which a test then breaks in one place.
type canServeNode struct {
	card                         *fakeDriver
	key                          *fakeKeyStatus
	entry                        *probedEntry
	store                        *fakeRqlite
	cardSock, keySock, entrySock string
	outsideSock, storeURL        string
	outsideDialed                int
	down                         map[string]string
	unitErr, dialErr             error
	unitsHang                    bool
	budget                       time.Duration
}

func newCanServeNode(t *testing.T) *canServeNode {
	t.Helper()
	n := &canServeNode{
		card:  &fakeDriver{node: "node-a", retries: -1},
		key:   &fakeKeyStatus{resp: &keyv2alpha1.StatusResponse{Store: "yubikey-piv", Keys: []*keyv2alpha1.KeyStatus{{Purpose: "wrapping", KeyId: "kid-not-to-print"}}}},
		entry: &probedEntry{jwks: `{"keys":[{"kty":"EC"}]}`},
		down:  map[string]string{},
	}
	n.store = &fakeRqlite{}
	n.storeURL, n.outsideSock = serveRqlite(t, n.store), filepath.Join(t.TempDir(), "none.sock")
	n.cardSock, n.keySock, n.entrySock = serveDriver(t, n.card), serveKeyStatus(t, n.key), serveProbedEntry(t, n.entry)
	return n
}

func (n *canServeNode) run(t *testing.T, extra ...string) (*testApp, int) {
	t.Helper()
	ta := newTestApp(t)
	ta.seams = canServeSeams{
		budget: n.budget,
		unitStates: func(ctx context.Context, units []string) ([]string, error) {
			if n.unitsHang {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if n.unitErr != nil {
				return nil, n.unitErr
			}
			out := make([]string, len(units))
			for i, u := range units {
				out[i] = "active"
				if s, ok := n.down[u]; ok {
					out[i] = s
				}
			}
			return out, nil
		},
		dialEntry: func(ctx context.Context, socket, as string) (net.Conn, error) {
			want := "sluis-harness-forwarder-dev"
			if socket == n.outsideSock {
				want = "sluis-edge-connector-dev"
				n.outsideDialed++
			}
			if as != want {
				t.Errorf("%s is dialed as %q", socket, as)
			}
			if n.dialErr != nil {
				return nil, n.dialErr
			}
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	args := append([]string{"node", "can-serve", "node-a", "--boundary", "dev",
		"--socket", n.cardSock, "--key-socket", n.keySock, "--entry-socket", n.entrySock,
		"--outside-socket", n.outsideSock, "--rqlite-url", n.storeURL}, extra...)
	return ta, ta.do(args...)
}

// expect runs the command and holds its exit code and the words of its one line.
func (n *canServeNode) expect(t *testing.T, code int, words ...string) *testApp {
	t.Helper()
	ta, got := n.run(t)
	if got != code {
		t.Fatalf("exit %d, want %d; out %q; err %q", got, code, ta.out.String(), ta.err.String())
	}
	line := strings.TrimSuffix(ta.out.String(), "\n")
	if strings.Contains(line, "\n") {
		t.Fatalf("not one line: %q", line)
	}
	for _, w := range words {
		if !strings.Contains(line, w) {
			t.Fatalf("%q does not say %q", line, w)
		}
	}
	return ta
}

// verifies: REQ-OPS-149
func TestCanServeSaysYesWhenEveryPartAnswers(t *testing.T) {
	n := newCanServeNode(t)
	ta := n.expect(t, 0, "node node-a can serve sign-ins")
	if got := strings.Join(n.entry.paths, ","); got != "GET /healthz" {
		t.Fatalf("entry was asked %q: any other path is audited", got)
	}
	if strings.Contains(ta.out.String()+ta.err.String(), "kid-not-to-print") {
		t.Fatal("a key id is in the output")
	}
}

func TestCanServeFetchesTheKeySetOnlyWhenAsked(t *testing.T) {
	n := newCanServeNode(t)
	if ta, code := n.run(t, "--key-set"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	if !strings.Contains(strings.Join(n.entry.paths, ","), "GET /jwks") {
		t.Fatalf("asked %v", n.entry.paths)
	}
	n.entry.jwks = `{"keys":[]}`
	if ta, code := n.run(t, "--key-set"); code != 3 || !strings.Contains(ta.out.String(), "no key set") {
		t.Fatalf("an empty key set: exit %d; %s", code, ta.out.String())
	}
}

func TestCanServeSaysNoForEachFailingPart(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone.sock")
	for name, tc := range map[string]struct {
		spoil func(*canServeNode)
		word  string
	}{
		"locked":        {func(n *canServeNode) { n.card.locked = true }, "the node is locked"},
		"no leader":     {func(n *canServeNode) { n.store.noLeader = true }, "the store has no leader"},
		"key@ no store": {func(n *canServeNode) { n.key.err = connect.NewError(connect.CodeUnavailable, errors.New("store")) }, "cannot read the store"},
		"a unit down": {func(n *canServeNode) { n.down["sluis-session@dev.service"] = "failed" },
			"unit sluis-session@dev.service is \"failed\""},
		"no key@":     {func(n *canServeNode) { n.keySock = gone }, "key@"},
		"no driver":   {func(n *canServeNode) { n.cardSock = gone }, "card driver"},
		"entry fails": {func(n *canServeNode) { n.entry.status = 503 }, "status 503"},
		"no entry":    {func(n *canServeNode) { n.entrySock = gone }, "entry does not answer"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newCanServeNode(t)
			tc.spoil(n)
			n.expect(t, 3, "node node-a cannot serve sign-ins", tc.word)
		})
	}
}

func TestCanServeNeedsNoCardWhereTheKeysAreInSoftware(t *testing.T) {
	n := newCanServeNode(t)
	n.key.resp.Store = "software"
	n.cardSock = filepath.Join(t.TempDir(), "gone.sock")
	n.expect(t, 0, "can serve")
}

func TestCanServeSaysItCouldNotFindOut(t *testing.T) {
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("caller"))
	for name, br := range map[string]func(*canServeNode){
		"systemd":        func(n *canServeNode) { n.unitErr = errors.New("no systemctl") },
		"not root":       func(n *canServeNode) { n.key.err = denied },
		"cannot be them": func(n *canServeNode) { n.dialErr = errCannotBecome },
		"closed to us":   func(n *canServeNode) { n.dialErr = fs.ErrPermission },
		"another node":   func(n *canServeNode) { n.card.node = "node-b" },
	} {
		t.Run(name, func(t *testing.T) {
			n := newCanServeNode(t)
			br(n)
			n.expect(t, 1, "could not find out")
		})
	}
	// One part that says no outweighs one that could not be asked.
	n := newCanServeNode(t)
	n.unitErr, n.card.locked = errors.New("no systemctl"), true
	n.expect(t, 3, "locked")
}

func TestCanServeEndsInTimeWhenAPartHangs(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil func(*canServeNode, string)
		code  int
	}{
		"card driver": {func(n *canServeNode, s string) { n.cardSock = s }, 3},
		"key@":        {func(n *canServeNode, s string) { n.keySock = s }, 3},
		"entry":       {func(n *canServeNode, s string) { n.entrySock = s }, 3},
		"systemd":     {func(n *canServeNode, _ string) { n.unitsHang = true }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			n := newCanServeNode(t)
			n.budget = 300 * time.Millisecond
			tc.spoil(n, hangingSocket(t))
			began := time.Now()
			n.expect(t, tc.code)
			if d := time.Since(began); d > 3*time.Second {
				t.Fatalf("took %s with a budget of 300 ms", d)
			}
		})
	}
	if canServeBudget >= 5*time.Second {
		t.Fatalf("the budget %s leaves nothing of the 5 seconds", canServeBudget)
	}
}

func TestCanServeJSONNamesEachCheck(t *testing.T) {
	n := newCanServeNode(t)
	n.card.locked = true
	ta, code := n.run(t, "--output", "json")
	o := ta.object(t)
	reasons, _ := o["reasons"].([]any)
	checks, _ := o["checks"].([]any)
	if code != 3 || o["command"] != "node can-serve" || o["outcome"] != "refused" || len(reasons) != 1 || reasons[0] != "locked" || len(checks) != 5 {
		t.Fatalf("exit %d, object %v", code, o)
	}
}

func TestCanServeUsage(t *testing.T) {
	ta := newTestApp(t)
	for _, args := range [][]string{{"node", "can-serve", "--boundary", "dev"}, {"node", "can-serve", "n1"}} {
		if code := ta.do(args...); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
}

// Every unit the command asks about is one that the boards install.
func TestCanServeAsksForUnitsThatExist(t *testing.T) {
	index, err := os.ReadFile("../../deploy/boards/units/index.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range signInUnits {
		if !strings.Contains(string(index), "\n"+u+"@dev.service\t") {
			t.Errorf("%s is not a unit of deploy/boards/units/index.tsv", u)
		}
	}
}

// The driver of the card is asked for its status only: nothing is unlocked and no PIN is sent.
func TestCanServeSendsNoPIN(t *testing.T) {
	n := newCanServeNode(t)
	n.card.locked = true
	n.expect(t, 3)
	if n.card.attempts != 0 {
		t.Fatalf("%d unlock attempts", n.card.attempts)
	}
}

// A store@ that refuses a list writes an audit record, so key@ is not asked where that would happen.
//
// verifies: REQ-OPS-149
func TestCanServeDoesNotAskKeyWithoutALeader(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil func(*canServeNode)
		word  string
	}{
		"no leader":   {func(n *canServeNode) { n.store.noLeader = true }, "no leader"},
		"hung store":  {func(n *canServeNode) { n.store.hang, n.budget = true, 600*time.Millisecond }, "the store"},
		"no store":    {func(n *canServeNode) { n.storeURL = "http://127.0.0.1:1" }, "the store does not answer"},
		"a unit down": {func(n *canServeNode) { n.down["sluis-drv-store-rqlite-durable@dev.service"] = "failed" }, "unit"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newCanServeNode(t)
			tc.spoil(n)
			n.expect(t, 3, tc.word)
			n.key.mu.Lock()
			defer n.key.mu.Unlock()
			if n.key.calls != 0 {
				t.Fatalf("key@ was asked %d times", n.key.calls)
			}
		})
	}
	n := newCanServeNode(t)
	n.expect(t, 0)
	if got := strings.Join(n.store.asked, ","); got != "GET /db/query?level=linearizable&q=SELECT%201" {
		t.Fatalf("rqlite was asked %q", got)
	}
}

func TestCanServeChecksTheOutsideSocket(t *testing.T) {
	// It must be there when the caller says that the boundary has it.
	n := newCanServeNode(t)
	if ta, code := n.run(t, "--outside"); code != 3 || !strings.Contains(ta.out.String(), "outside socket") {
		t.Fatalf("a missing socket: exit %d; %s", code, ta.out.String())
	}
	// When it is there, it is checked without the flag too, by a connection and no request.
	f := &probedEntry{}
	n.outsideSock, n.outsideDialed = serveProbedEntry(t, f), 0
	n.expect(t, 0)
	if n.outsideDialed != 1 || len(f.paths) != 0 {
		t.Fatalf("dialed %d times, asked %v", n.outsideDialed, f.paths)
	}
	// A socket file that nobody listens on.
	n.outsideSock = filepath.Join(t.TempDir(), "stale.sock")
	if err := os.WriteFile(n.outsideSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n.expect(t, 3, "outside socket")
}

func TestRqliteURLIsThatOfTheDriversUnit(t *testing.T) {
	etc := t.TempDir()
	if got, err := rqliteURL(etc, "dev"); err != nil || got != rqliteURLOfUnit {
		t.Fatalf("%q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(etc, "rqlite-dev.env"), []byte("# a board\nSLUIS_RQLITE_URL=http://192.0.2.1:4001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := rqliteURL(etc, "dev"); err != nil || got != "http://192.0.2.1:4001" {
		t.Fatalf("%q, %v", got, err)
	}
	unit, err := os.ReadFile("../../deploy/boards/units/sluis-drv-store-rqlite-durable@.service")
	if err != nil || !strings.Contains(string(unit), "Environment="+rqliteURLKey+"="+rqliteURLOfUnit+"\n") {
		t.Fatalf("the default is not that of the unit: %v", err)
	}
}
