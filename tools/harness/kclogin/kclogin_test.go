package kclogin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// RFC 6238 appendix B: the SHA-1 secret "12345678901234567890", whose eight-digit codes end in the six digits here.
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for _, c := range []struct {
		unix int64
		want string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"},
	} {
		if got := TOTP(key, time.Unix(c.unix, 0)); got != c.want {
			t.Errorf("TOTP(%d) = %s, want %s", c.unix, got, c.want)
		}
	}
}

// fakeIDP is a login page, an OTP page and a redirect to the client, in the shape Keycloak's forms have.
func fakeIDP(t *testing.T, wantOTP func() string, otpFails *atomic.Int32) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("SSO"); err == nil && c.Value == "yes" {
			http.Redirect(w, r, "http://127.0.0.1:1/callback?code=c2", http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, `<form id="kc-form-login" action="`+srv.URL+`/login?a=1&amp;b=2" method="post">`+
			`<input type="hidden" name="credentialId" value=""/><input id="username" name="username"/><input type="password" name="password"/></form>`)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Query().Get("b") != "2" || r.PostForm.Get("username") != "alice" || r.PostForm.Get("password") != "pw" {
			http.Error(w, "bad", http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprint(w, `<form action="`+srv.URL+`/otp" method="post"><input type="hidden" name="session_code" value="s&amp;1"/><input name="otp"/></form>`)
	})
	mux.HandleFunc("/otp", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("session_code") != "s&1" {
			http.Error(w, "bad", http.StatusForbidden)
			return
		}
		if otpFails.Add(-1) >= 0 || r.PostForm.Get("otp") != wantOTP() {
			_, _ = fmt.Fprint(w, `<span class="kc-feedback-text">Invalid authenticator code.</span><form action="`+srv.URL+`/otp" method="post"><input type="hidden" name="session_code" value="s&amp;1"/><input name="otp"/></form>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SSO", Value: "yes", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "http://127.0.0.1:1/callback?code=c1", http.StatusFound)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func stopAtCallback(u *url.URL) bool { return u.Host == "127.0.0.1:1" }

func TestAuthorizeFillsThePasswordAndOTPForms(t *testing.T) {
	const authKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // the RFC 6238 key, base32
	now := time.Unix(1111111111, 0)
	var fails atomic.Int32
	idp := fakeIDP(t, func() string { return "050471" }, &fails)
	d := &Driver{Client: idp.Client(), Stop: stopAtCallback, Now: func() time.Time { return now }}
	u, err := d.Authorize(context.Background(), idp.URL+"/auth", Credentials{Username: "alice", Password: "pw", TOTPSecret: authKey})
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("code") != "c1" {
		t.Errorf("redirect = %s", u.Redacted())
	}
	// The second visit of the same browser is answered by the provider's session: no form, and no code is made.
	u, err = d.Authorize(context.Background(), idp.URL+"/auth", Credentials{})
	if err != nil || u.Query().Get("code") != "c2" {
		t.Errorf("second visit = %v, %v", u, err)
	}
}

func TestAuthorizeWaitsForTheNextStepAfterARefusedCode(t *testing.T) {
	const authKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	clock := time.Unix(1111111111, 0)
	var slept []time.Duration
	var fails atomic.Int32
	fails.Store(1) // the first code is refused, as a code already used in this step is
	idp := fakeIDP(t, func() string { return TOTP([]byte("12345678901234567890"), clock) }, &fails)
	d := &Driver{
		Client: idp.Client(), Stop: stopAtCallback, Now: func() time.Time { return clock },
		Sleep: func(_ context.Context, w time.Duration) error {
			slept = append(slept, w)
			clock = clock.Add(w)
			return nil
		},
	}
	if _, err := d.Authorize(context.Background(), idp.URL+"/auth", Credentials{Username: "alice", Password: "pw", TOTPSecret: authKey}); err != nil {
		t.Fatal(err)
	}
	if len(slept) != 1 || slept[0] <= 0 || slept[0] > Period*time.Second {
		t.Errorf("slept %v, want one wait of at most a step", slept)
	}
}

func TestAuthorizeRefusesWhatItCannotAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `<form action="/x"><input name="phone"/></form>`)
	}))
	defer srv.Close()
	d := &Driver{Client: srv.Client(), Stop: stopAtCallback}
	_, err := d.Authorize(context.Background(), srv.URL, Credentials{})
	if err == nil || !strings.Contains(err.Error(), "cannot give") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&Driver{}).Authorize(context.Background(), srv.URL, Credentials{}); err == nil {
		t.Error("a driver with no client signed in")
	}
}

// A person the provider already knows, asked to re-authenticate (prompt=login, or a max_age older than the session), gets
// a form with the password only: the user name is kept.
func TestAuthorizeAnswersTheReauthenticationForm(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `<span class="kc-feedback-text">Please re-authenticate to continue</span>`+
			`<form action="`+srv.URL+`/again" method="post"><input type="hidden" name="session_code" value="s1"/><input type="password" name="password"/></form>`)
	})
	mux.HandleFunc("/again", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("password") != "pw" || r.PostForm.Get("username") != "" || r.PostForm.Get("session_code") != "s1" {
			http.Error(w, "bad", http.StatusForbidden)
			return
		}
		http.Redirect(w, r, "http://127.0.0.1:1/callback?code=again", http.StatusFound)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	d := &Driver{Client: srv.Client(), Stop: stopAtCallback}
	u, err := d.Authorize(context.Background(), srv.URL+"/auth", Credentials{Username: "alice", Password: "pw"})
	if err != nil || u.Query().Get("code") != "again" {
		t.Fatalf("redirect = %v, %v", u, err)
	}
	if !d.Asked {
		t.Error("the re-authentication form did not count as asking the person")
	}
	// The next visit is answered without a form: the person is not asked, and the last visit's answer is not inherited.
	if _, err := d.Authorize(context.Background(), "http://127.0.0.1:1/callback?code=silent", Credentials{}); err != nil || d.Asked {
		t.Errorf("a silent visit: asked = %v, %v", d.Asked, err)
	}
}

// A second code for the same user is the code of the next step and is sent at once; a third waits for that step to begin
// on the provider's clock, and then sends the one after.
func TestCodeUsesTheNextStepAtOnceAndWaitsBeyondIt(t *testing.T) {
	const authKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	key := []byte("12345678901234567890")
	clock := time.Unix(1111111111, 0) // 1 s before the end of its step
	step := clock.Unix() / Period
	var slept []time.Duration
	d := &Driver{
		Now: func() time.Time { return clock },
		Sleep: func(_ context.Context, w time.Duration) error {
			slept = append(slept, w)
			clock = clock.Add(w)
			return nil
		},
	}
	code := func(retry bool) string {
		c, err := d.code(context.Background(), authKey, retry)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if got, want := code(false), TOTP(key, time.Unix(step*Period, 0)); got != want {
		t.Errorf("first code = %s, want the current step's %s", got, want)
	}
	if got, want := code(false), TOTP(key, time.Unix((step+1)*Period, 0)); got != want {
		t.Errorf("second code = %s, want the next step's %s", got, want)
	}
	if len(slept) != 0 {
		t.Fatalf("slept %v before the third code", slept)
	}
	if got, want := code(false), TOTP(key, time.Unix((step+2)*Period, 0)); got != want {
		t.Errorf("third code = %s, want the step after next, %s", got, want)
	}
	if len(slept) != 1 || clock.Unix() < (step+1)*Period || clock.Unix() >= (step+2)*Period {
		t.Errorf("slept %v, now %d: want one wait to the start of step %d", slept, clock.Unix(), step+1)
	}
}

// The form_post response mode ends the sign-in in a page that posts to the client, not in a redirect: the driver stops at
// the form whose action Stop accepts and hands over its fields, escaped as the page wrote them, unescaped.
func TestAuthorizeStopsAtAFormThatPostsToTheClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `<form method="post" action="http://127.0.0.1:1/callback?a=1&amp;b=2">`+
			`<input type="hidden" name="code" value="c&amp;1"><input type="hidden" name="state" value="&#34;st&#34;"></form>`)
	}))
	defer srv.Close()
	d := &Driver{Client: srv.Client(), Stop: stopAtCallback}
	u, err := d.Authorize(context.Background(), srv.URL, Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "127.0.0.1:1" || u.Query().Get("b") != "2" || u.Query().Has("code") {
		t.Errorf("url = %s", u.Redacted())
	}
	if d.Posted.Get("code") != "c&1" || d.Posted.Get("state") != `"st"` || len(d.Posted) != 2 {
		t.Errorf("posted = %v", d.Posted)
	}
	// A redirect leaves Posted empty, and the next visit does not inherit the last one.
	const authKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // the RFC 6238 key, base32
	idp := fakeIDP(t, func() string { return "050471" }, new(atomic.Int32))
	d = &Driver{Client: idp.Client(), Stop: stopAtCallback, Posted: url.Values{"code": {"old"}}, Now: func() time.Time { return time.Unix(1111111111, 0) }}
	if _, err := d.Authorize(context.Background(), idp.URL+"/auth", Credentials{Username: "alice", Password: "pw", TOTPSecret: authKey}); err != nil {
		t.Fatal(err)
	}
	if d.Posted != nil {
		t.Errorf("posted = %v after a redirect", d.Posted)
	}
}

// A browser that forgets the identity provider's cookies is a stranger to it again and meets the forms, and the driver keeps
// the page it last read, so that a caller can tell a page of the authorization server's own from a network failure.
func TestForgetCookiesMakesTheBrowserAStrangerAndLastIsThePageRead(t *testing.T) {
	const authKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	var fails atomic.Int32
	idp := fakeIDP(t, func() string { return "050471" }, &fails)
	d := &Driver{Client: idp.Client(), Stop: stopAtCallback, Now: func() time.Time { return time.Unix(1111111111, 0) }}
	if _, err := d.Authorize(context.Background(), idp.URL+"/auth", Credentials{Username: "alice", Password: "pw", TOTPSecret: authKey}); err != nil {
		t.Fatal(err)
	}
	// With the session the provider answers at once, and no page is an error.
	if u, err := d.Authorize(context.Background(), idp.URL+"/auth", Credentials{}); err != nil || u.Query().Get("code") != "c2" {
		t.Fatalf("with the session: %v, %v", u, err)
	}
	// A stranger meets the form, which this caller cannot answer (no credentials): the error comes with the page it stopped at.
	d.ForgetCookies("127.0.0.1")
	if _, err := d.Authorize(context.Background(), idp.URL+"/auth", Credentials{}); err == nil {
		t.Fatal("a stranger got in with no credentials")
	}
	if d.Last == nil || d.Last.Status != http.StatusForbidden || !strings.HasPrefix(d.Last.Host, "127.0.0.1:") {
		t.Fatalf("the last page is %+v", d.Last)
	}
	d.ForgetCookies("no-such-host") // nothing to forget, nothing fails
}

// A request that names the passkey level is answered with sluis's page that offers one: the driver takes the link to the identity
// provider, and a page without that link is an error and not a loop.
func TestAuthorizeTakesTheWayPastThePasskeyPage(t *testing.T) {
	const authKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // the RFC 6238 key, base32
	var fails atomic.Int32
	idp := fakeIDP(t, func() string { return "050471" }, &fails)
	link := `<p><a href="` + idp.URL + `/auth?x=1&amp;y=2" data-sluis-action="upstream">Continue with your organisation</a></p>`
	sluis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := `<body data-sluis-page="passkey-signin"><form method="post" action="/passkeys/signin"><input type="hidden" name="response" value=""></form>`
		if r.URL.Path == "/authorize" {
			page += link
		}
		_, _ = fmt.Fprint(w, page)
	}))
	t.Cleanup(sluis.Close)
	d := &Driver{Client: idp.Client(), Stop: stopAtCallback, Now: func() time.Time { return time.Unix(1111111111, 0) }}
	c := Credentials{Username: "alice", Password: "pw", TOTPSecret: authKey}
	u, err := d.Authorize(context.Background(), sluis.URL+"/authorize", c)
	if err != nil || u.Query().Get("code") != "c1" {
		t.Fatalf("Authorize = %v, %v; want the code c1", u, err)
	}
	if _, err := d.Authorize(context.Background(), sluis.URL+"/nolink", c); err == nil || !strings.Contains(err.Error(), "no way to the identity provider") {
		t.Fatalf("a page without the link: %v", err)
	}
}

// The forms of sluis carry data-sluis-action after action, and that is another attribute: the form posts to its action.
func TestAuthorizeReadsTheActionOfAFormAndNotItsDataAttributes(t *testing.T) {
	sluis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `<form method="post" action="/login/agent-consent" autocomplete="off" data-sluis-action="agent-consent">`+
			`<input type="hidden" name="pending" value="p1" data-sluis-value="other"></form>`)
	}))
	t.Cleanup(sluis.Close)
	d := &Driver{Client: sluis.Client(), Stop: func(u *url.URL) bool { return u.Path == "/login/agent-consent" }}
	u, err := d.Authorize(context.Background(), sluis.URL+"/authorize", Credentials{})
	if err != nil || u.Path != "/login/agent-consent" || d.Posted.Get("pending") != "p1" {
		t.Fatalf("Authorize = %v, %v with %v; want the form's action and its hidden field", u, err, d.Posted)
	}
}
