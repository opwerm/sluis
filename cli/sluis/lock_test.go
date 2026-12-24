package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// expired signs in and then moves the clock past the end of the access token, so that the next command has to refresh.
func expired(t *testing.T) (*fakeIDP, *testApp) {
	t.Helper()
	f, ta := signedIn(t)
	ta.now = func() time.Time { return time.Now().Add(time.Hour) }
	return f, ta
}

// sibling is another process of the same person: its own application and buffers, the same cache and clock.
func sibling(ta *testApp) *testApp {
	a := *ta.app
	s := &testApp{app: &a, out: &bytes.Buffer{}, err: &bytes.Buffer{}, cache: ta.cache}
	s.stdout, s.stderr = s.out, s.err
	return s
}

func signInFile(ta *testApp, f *fakeIDP) string {
	return cacheFile(filepath.Join(ta.cache, "sluis", "tokens"), f.srv.URL)
}

// hold takes the lock of the sign-in as another process would.
func hold(t *testing.T, ta *testApp, f *fakeIDP) func() {
	t.Helper()
	unlock, err := ta.lockSignIn(context.Background(), signInFile(ta, f))
	if err != nil {
		t.Fatal(err)
	}
	return unlock
}

func grants(f *fakeIDP, grant string) int {
	n := 0
	for _, r := range f.lastRequests() {
		if r.Get("grant_type") == grant {
			n++
		}
	}
	return n
}

// A refresh token is single use: of many commands that find the access token ended, one refreshes.
func TestParallelTokenAndKubeRefreshOnce(t *testing.T) {
	f, ta := expired(t)
	release := hold(t, ta, f)
	const n = 8
	apps := make([]*testApp, n)
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		apps[i] = sibling(ta)
		command := "token"
		if i%2 == 1 {
			command = "kube"
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = apps[i].run(context.Background(), []string{command, "--audience", "globex-app"})
		}()
	}
	// Each has read the ended token by now and waits for the lock.
	time.Sleep(200 * time.Millisecond)
	release()
	wg.Wait()
	for i := range n {
		if codes[i] != 0 || !strings.Contains(apps[i].out.String(), "exchanged-for-globex-app") {
			t.Errorf("command %d: exit = %d, stderr %q", i, codes[i], apps[i].err.String())
		}
	}
	if r, x := grants(f, "refresh_token"), grants(f, grantTokenExchange); r != 1 || x != 1 {
		t.Fatalf("%d refreshes and %d exchanges, want 1 and 1", r, x)
	}
}

func TestACachedTokenDoesNotWaitForTheLock(t *testing.T) {
	f, ta := signedIn(t)
	if code := ta.do("token", "--audience", "globex-app"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	defer hold(t, ta, f)()
	ta.lockWait = 50 * time.Millisecond
	if code := ta.do("token", "--audience", "globex-app"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
}

func TestTheWaitForTheLockHasALimit(t *testing.T) {
	f, ta := expired(t)
	release := hold(t, ta, f)
	defer release()
	ta.lockWait = 100 * time.Millisecond
	before := len(f.lastRequests())
	for _, args := range [][]string{{"token", "--audience", "globex-app"}, {"logout"}, {"logout", "--local"}} {
		if code := ta.do(args...); code != 1 || !strings.Contains(ta.err.String(), "holds the lock") || ta.out.Len() != 0 {
			t.Fatalf("%v: exit = %d, stdout %q, stderr %q", args, code, ta.out.String(), ta.err.String())
		}
	}
	// The identity token of the sign-in is checked against the clock, so the sign-in runs at the real time.
	signing := sibling(ta)
	signing.now = time.Now
	if code := login(t, signing, f); code != 1 || !strings.Contains(signing.err.String(), "holds the lock") {
		t.Fatalf("login: exit = %d, stderr %q", code, signing.err.String())
	}
	if len(f.revokeReqs) != 0 || grants(f, "refresh_token") != 0 || len(f.lastRequests()) != before+1 {
		t.Fatal("a command that did not get the lock used the refresh token")
	}
	if _, err := os.Stat(signInFile(ta, f)); err != nil {
		t.Fatalf("the sign-in is gone: %v", err)
	}

	// The context ends the wait too.
	ta.lockWait = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if code := ta.doCtx(ctx, "token", "--audience", "globex-app"); code != 1 || !strings.Contains(ta.err.String(), "deadline") {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
}

// A command that waited reads the cache again: a sign-in that ended meanwhile is not brought back.
func TestTheCacheIsReadAgainUnderTheLock(t *testing.T) {
	f, ta := expired(t)
	release := hold(t, ta, f)
	other := sibling(ta)
	done := make(chan int)
	go func() { done <- other.run(context.Background(), []string{"token", "--audience", "globex-app"}) }()
	time.Sleep(200 * time.Millisecond)
	if err := os.Remove(signInFile(ta, f)); err != nil {
		t.Fatal(err)
	}
	release()
	if code := <-done; code != 3 || !strings.Contains(other.err.String(), "cache.login") {
		t.Fatalf("exit = %d, stderr %q", code, other.err.String())
	}
	if grants(f, "refresh_token") != 0 {
		t.Fatal("the refresh token was used after the sign-in ended")
	}
	if _, err := os.Stat(signInFile(ta, f)); err == nil {
		t.Fatal("the sign-in is back")
	}
}

func TestALockFileThatIsNotAPrivateRegularFileIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		make   func(t *testing.T, path, other string)
		reason string
	}{
		"a symlink": {func(t *testing.T, path, other string) {
			if err := os.Symlink(other, path); err != nil {
				t.Fatal(err)
			}
		}, "cache.lock.type"},
		"a named pipe": {func(t *testing.T, path, _ string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "cache.lock.type"},
		"open to others": {func(t *testing.T, path, _ string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // the mode under test
				t.Fatal(err)
			}
		}, "cache.lock.mode"},
	} {
		t.Run(name, func(t *testing.T) {
			f, ta := expired(t)
			path := lockPath(signInFile(ta, f))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			other := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(other, []byte("kept"), 0o600); err != nil {
				t.Fatal(err)
			}
			c.make(t, path, other)
			if code := ta.do("token", "--audience", "globex-app", "--output", "json"); code != 3 || !strings.Contains(ta.out.String(), c.reason) {
				t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
			}
			if grants(f, "refresh_token") != 0 {
				t.Fatal("the token was refreshed without the lock")
			}
			if b, err := os.ReadFile(other); err != nil || string(b) != "kept" { //nolint:gosec // a file of the test
				t.Fatalf("the link's target: %q, %v", b, err)
			}
		})
	}
}
