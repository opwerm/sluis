//go:build linux

package adminsocket

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func served(t *testing.T, allow func(uint32) bool, h http.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), Name)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, path, allow, h) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("the socket is still there: %v", err)
		}
	})
	for range 200 {
		if _, err := os.Lstat(path); err == nil {
			return path
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the socket did not appear")
	return ""
}

func dial(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}}
}

// untouched fails the test when the server reads a byte of the body.
type untouched struct{ t *testing.T }

func (u untouched) Read([]byte) (int, error) {
	u.t.Error("the body was read")
	return 0, io.EOF
}

// verifies: REQ-SUBJ-075
func TestAPeerOfAnotherUIDIsRefusedBeforeItsRequestIsRead(t *testing.T) {
	path := served(t, RootOnly, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a call of an ordinary user reached the handler")
	}))
	if os.Getuid() == 0 {
		t.Skip("the test runs as root")
	}
	// The headers promise a body that never comes: a guard that waited for it would not answer. It is larger than what net/http
	// throws away by itself after an answer.
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, err := c.Read(b)
	if err != nil || !strings.HasPrefix(string(b[:n]), "HTTP/1.1 403") {
		t.Fatalf("answer %q, %v", b[:n], err)
	}
}

func TestTheRuleOfTheSocketDecidesByTheUIDOfTheKernel(t *testing.T) {
	own := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	seen := false
	path := served(t, func(uid uint32) bool { return uid == own }, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		uid, ok := PeerOf(r.Context())
		seen = ok && uid == own
	}))
	res, err := dial(path).Get("http://a/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || !seen {
		t.Fatalf("status %d, the handler saw the peer: %v", res.StatusCode, seen)
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
}

func TestNobodyPassesWithoutARuleOrWithoutAPeer(t *testing.T) {
	h := guard(func(uint32) bool { return true }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached") }))
	r, err := http.NewRequest(http.MethodPost, "http://a/x", untouched{t})
	if err != nil {
		t.Fatal(err)
	}
	w := &recorder{h: http.Header{}}
	h.ServeHTTP(w, r)
	if w.code != http.StatusForbidden {
		t.Fatalf("a call with no peer: %d", w.code)
	}
	path := served(t, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached") }))
	res, err := dial(path).Get("http://a/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("a socket with no rule: %d", res.StatusCode)
	}
	if RootOnly(1000) || RootOnly(65534) || !RootOnly(0) {
		t.Fatal("RootOnly is not root only")
	}
}

type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

func TestOnlyAStaleSocketIsReplaced(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, link} {
		if ln, err := listen(p); err == nil {
			_ = ln.Close()
			t.Errorf("%s was replaced", p)
		}
	}
	path := filepath.Join(dir, Name)
	ln, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := listen(path); err == nil {
		_ = second.Close()
		t.Error("a live socket was replaced")
	}
	_ = ln.Close() // its file stays: a stale socket
	ln, err = listen(path)
	if err != nil {
		t.Fatalf("a stale socket was not replaced: %v", err)
	}
	_ = ln.Close()
}
