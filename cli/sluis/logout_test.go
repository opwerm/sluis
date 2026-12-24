package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cacheFiles are the names of the cache files of a test application: everything in the token directory but the lock
// files, which stay when a sign-in ends.
func cacheFiles(t *testing.T, ta *testApp) []string {
	t.Helper()
	all, err := filepath.Glob(filepath.Join(ta.cache, "sluis", "tokens", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(f string) bool { return strings.HasSuffix(f, ".lock") })
}

func signedIn(t *testing.T) (*fakeIDP, *testApp) {
	t.Helper()
	f := newFakeIDP(t)
	ta := newTestApp(t)
	if code := login(t, ta, f); code != 0 {
		t.Fatalf("login exit = %d, stderr %q", code, ta.err.String())
	}
	return f, ta
}

func TestLogoutEndsTheSessionAndRemovesTheTokens(t *testing.T) {
	f, ta := signedIn(t)
	if code := ta.do("logout", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
	}
	o := ta.object(t)["logout"].(map[string]any)
	if o["issuer"] != f.srv.URL || o["revoked"] != true || o["removed"] != true {
		t.Fatalf("logout = %v", o)
	}
	if strings.Contains(ta.out.String(), "refresh-1") || strings.Contains(ta.out.String(), "access-1") {
		t.Fatal("logout printed a token")
	}
	if len(f.revokeReqs) != 1 {
		t.Fatalf("%d revocation requests, want 1", len(f.revokeReqs))
	}
	r := f.revokeReqs[0]
	if r.Get("token") != "refresh-1" || r.Get("token_type_hint") != "refresh_token" || r.Get("client_id") != "sluis-cli" || r.Has("client_secret") {
		t.Fatalf("revocation request = %v", r)
	}
	if files := cacheFiles(t, ta); len(files) != 0 {
		t.Fatalf("the cache still holds %d files", len(files))
	}
	if code := ta.do("token", "--audience", "globex-app"); code != 3 {
		t.Fatalf("token after logout: exit = %d, want 3", code)
	}
	// Signing out twice is no error, and asks the issuer nothing.
	if code := ta.do("logout"); code != 0 || !strings.Contains(ta.out.String(), "not signed in") || len(f.revokeReqs) != 1 {
		t.Fatalf("second logout: exit = %d, stdout %q, %d requests", code, ta.out.String(), len(f.revokeReqs))
	}
}

func TestLogoutSaysHowLongATokenStaysValid(t *testing.T) {
	_, ta := signedIn(t)
	if code := ta.do("logout"); code != 0 || !strings.Contains(ta.out.String(), "stays valid until") {
		t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
	}
}

// The tokens stay when the issuer did not end the session: a file that is gone could not be used to try again, and the
// person would think the session closed.
func TestLogoutKeepsTheTokensWhenTheIssuerDoesNotEndTheSession(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(*fakeIDP)
		exit    int
		says    string
	}{
		"refused":             {func(f *fakeIDP) { f.revokeStatus = http.StatusUnauthorized }, 3, "logout.revoke"},
		"unavailable":         {func(f *fakeIDP) { f.revokeStatus = http.StatusServiceUnavailable }, 1, "revocation endpoint"},
		"unreachable":         {func(f *fakeIDP) { f.srv.Close() }, 1, "discovery"},
		"no endpoint":         {func(f *fakeIDP) { f.revocation = "-" }, 3, "discovery.revocation_endpoint"},
		"endpoint over http":  {func(f *fakeIDP) { f.revocation = "http://idp.example.com/revoke" }, 3, "discovery.revocation_endpoint"},
		"metadata of another": {func(f *fakeIDP) { f.issuerOverride = "https://other.example.com" }, 3, "discovery.issuer"},
	} {
		t.Run(name, func(t *testing.T) {
			f, ta := signedIn(t)
			c.breakIt(f)
			if code := ta.do("logout", "--output", "json"); code != c.exit || !strings.Contains(ta.out.String(), c.says) {
				t.Fatalf("exit = %d, want %d; stdout %q", code, c.exit, ta.out.String())
			}
			if strings.Contains(ta.out.String(), "SECRET-DETAIL") || strings.Contains(ta.out.String(), "refresh-1") {
				t.Fatalf("stdout = %q", ta.out.String())
			}
			if len(cacheFiles(t, ta)) != 1 {
				t.Fatal("the tokens are gone although the session is open")
			}
			// --local gives up on the issuer.
			n := len(f.revokeReqs)
			if code := ta.do("logout", "--local", "--output", "json"); code != 0 {
				t.Fatalf("--local: exit = %d", code)
			}
			if o := ta.object(t)["logout"].(map[string]any); o["revoked"] != false || o["removed"] != true {
				t.Fatalf("--local: logout = %v", o)
			}
			if len(cacheFiles(t, ta)) != 0 || len(f.revokeReqs) != n {
				t.Fatal("--local kept the file or asked the issuer")
			}
		})
	}
}

func TestLogoutAsAConfidentialClient(t *testing.T) {
	f := newFakeIDP(t)
	f.clientSecret = "s3cret"
	ta := newTestApp(t)
	ta.secretFd = func(int) io.Reader { return strings.NewReader("s3cret\n") }
	if code := login(t, ta, f, "--secret-fd", "3"); code != 0 {
		t.Fatalf("login exit = %d, stderr %q", code, ta.err.String())
	}
	if code := ta.do("logout", "--secret-fd", "3"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	// The secret goes in the header, so neither it nor client_id is in the form.
	if r := f.revokeReqs[0]; r.Has("client_id") || r.Has("client_secret") || r.Get("token") != "refresh-1" {
		t.Fatalf("revocation request = %v", r)
	}
}

func TestLogoutNamesOneOfTwoIssuers(t *testing.T) {
	f, ta := signedIn(t)
	g := newFakeIDP(t)
	if code := login(t, ta, g); code != 0 {
		t.Fatalf("login exit = %d", code)
	}
	if code := ta.do("logout"); code != 2 {
		t.Fatalf("no issuer named: exit = %d, want 2", code)
	}
	if code := ta.do("logout", "--issuer", g.srv.URL); code != 0 || len(g.revokeReqs) != 1 || len(f.revokeReqs) != 0 {
		t.Fatalf("exit = %d, requests %d and %d", code, len(g.revokeReqs), len(f.revokeReqs))
	}
	if len(cacheFiles(t, ta)) != 1 {
		t.Fatal("the other sign-in is gone")
	}
	if code := ta.do("logout", "--issuer", g.srv.URL, "--output", "json"); code != 0 {
		t.Fatalf("not signed in there: exit = %d", code)
	}
	if o := ta.object(t)["logout"].(map[string]any); o["revoked"] != false || o["removed"] != false {
		t.Fatalf("logout = %v", o)
	}
	if code := ta.do("logout", "extra"); code != 2 {
		t.Fatalf("an argument: exit = %d, want 2", code)
	}
}

// A file that others can read is refused, as by token, and --local still removes it.
func TestLogoutOfAFileOthersCanRead(t *testing.T) {
	f, ta := signedIn(t)
	file := cacheFiles(t, ta)[0]
	if err := os.Chmod(file, 0o644); err != nil { //nolint:gosec // the mode under test
		t.Fatal(err)
	}
	if code := ta.do("logout", "--output", "json"); code != 3 || !strings.Contains(ta.out.String(), "cache.mode") || len(f.revokeReqs) != 0 {
		t.Fatalf("exit = %d, stdout %q", code, ta.out.String())
	}
	if code := ta.do("logout", "--local"); code != 0 || len(cacheFiles(t, ta)) != 0 {
		t.Fatalf("--local: exit = %d, stderr %q", code, ta.err.String())
	}
}
