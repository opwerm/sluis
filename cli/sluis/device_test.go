package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// deviceLogin signs in with --device on a clock that moves only when the CLI waits, and returns the waits.
func deviceLogin(t *testing.T, ta *testApp, f *fakeIDP, extra ...string) (code int, waits []time.Duration) {
	t.Helper()
	now := time.Now()
	ta.now = func() time.Time { return now }
	ta.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		now = now.Add(d)
		return nil
	}
	ta.openBrowser = func(string) error { t.Error("a browser was opened"); return nil }
	code = ta.do(append([]string{"login", "--device", "--issuer", f.srv.URL, "--client-id", "sluis-cli"}, extra...)...)
	return code, waits
}

func TestDeviceLoginPollsAtTheIntervalAndSlowsDownWhenTold(t *testing.T) {
	f := newFakeIDP(t)
	f.devicePolls = []string{"authorization_pending", "slow_down", "authorization_pending", "server_error", ""}
	ta := newTestApp(t)
	code, waits := deviceLogin(t, ta, f, "--output", "json")
	if code != 0 {
		t.Fatalf("exit = %d, stdout %q stderr %q", code, ta.out.String(), ta.err.String())
	}
	s := time.Second
	if want := []time.Duration{5 * s, 5 * s, 10 * s, 10 * s, 20 * s}; !slices.Equal(waits, want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
	if msg := ta.err.String(); !strings.Contains(msg, f.srv.URL+"/device\n") || !strings.Contains(msg, "BCDF-GHJK") || strings.Contains(msg, "user_code=") {
		t.Errorf("stderr = %q", msg)
	}
	o := ta.object(t)
	if o["login"].(map[string]any)["subject"] != "alice" {
		t.Errorf("object = %v", o)
	}
	for _, secret := range []string{"access-1", "refresh-1", "the-device-code"} {
		if strings.Contains(ta.out.String()+ta.err.String(), secret) {
			t.Errorf("%s was printed", secret)
		}
	}
	files, _ := os.ReadDir(filepath.Join(ta.cache, "sluis", "tokens"))
	if len(files) != 2 {
		t.Fatalf("%d files, want the cache file and its lock file", len(files))
	}
	for _, file := range files {
		if fi, _ := file.Info(); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode = %v, want 0600", file.Name(), fi.Mode().Perm())
		}
	}
}

func TestDeviceLoginStopsWhenRefusedOrWhenTheCodeEnds(t *testing.T) {
	for name, c := range map[string]struct {
		polls  []string
		answer map[string]any
		extra  []string
		exit   int
		waits  int
	}{
		"denied":                   {polls: []string{"access_denied"}, exit: 3, waits: 1},
		"expired":                  {polls: []string{"expired_token"}, exit: 3, waits: 1},
		"another error":            {polls: []string{"invalid_grant"}, exit: 3, waits: 1},
		"the life the issuer gave": {polls: slices.Repeat([]string{"authorization_pending"}, 9), answer: map[string]any{"expires_in": 12}, exit: 3, waits: 3},
		"--timeout":                {polls: slices.Repeat([]string{"authorization_pending"}, 9), extra: []string{"--timeout", "7s"}, exit: 3, waits: 2},
		"an address over http":     {answer: map[string]any{"verification_uri": "http://issuer.example/device"}, exit: 3},
		"a code with controls":     {answer: map[string]any{"user_code": "AB\x1b[2J"}, exit: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIDP(t)
			f.devicePolls, f.deviceAnswer = c.polls, c.answer
			ta := newTestApp(t)
			code, waits := deviceLogin(t, ta, f, c.extra...)
			if code != c.exit || len(waits) != c.waits {
				t.Errorf("exit = %d after %d waits, want %d after %d (%s)", code, len(waits), c.exit, c.waits, ta.err.String())
			}
			if strings.Contains(ta.err.String(), "\x1b") {
				t.Error("a control character reached the terminal")
			}
			if files, _ := os.ReadDir(filepath.Join(ta.cache, "sluis", "tokens")); len(files) != 0 {
				t.Error("a token was cached")
			}
		})
	}
	t.Run("an issuer without the grant", func(t *testing.T) {
		f := newFakeIDP(t)
		f.noDevice = true
		ta := newTestApp(t)
		if code, _ := deviceLogin(t, ta, f); code != 3 || len(f.deviceReqs) != 0 {
			t.Errorf("exit = %d", code)
		}
	})
}
