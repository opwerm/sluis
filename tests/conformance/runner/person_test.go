package main

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"sluis.id/tools/harness/kclogin"
)

func TestSubmitAddressIsFoundInThePageOfTheSuite(t *testing.T) {
	// The page as the suite renders it: the address is a JavaScript string with the slashes escaped.
	page := []byte(`var xhr = createxhr(); xhr.open('POST', "https:\/\/localhost.emobix.co.uk:8443\/test\/a\/sluis-basic\/implicit\/Ab1", true);`)
	m := submitRE.FindSubmatch(page)
	if m == nil {
		t.Fatal("the address is not found")
	}
	var got string
	if err := json.Unmarshal(m[1], &got); err != nil || got != "https://localhost.emobix.co.uk:8443/test/a/sluis-basic/implicit/Ab1" {
		t.Fatalf("the address is %q (%v)", got, err)
	}
	if submitRE.Match([]byte(`<p>no script here</p>`)) {
		t.Fatal("an address in a page with no script")
	}
}

// signOutInstallation is the end-session endpoint and the sign-out page of an installation, and the suite's address, on one
// server: asks is the page that the request gets, answer the page after the press. It records the press and the return.
type signOutInstallation struct {
	asks, answer string
	status       int // of the answer, 200 unless set
	pressed      url.Values
	fetchSite    string
	cookie       string
	returned     []string
}

const askingPage = `<!doctype html><html><body data-sluis-page="signout"><h1>Sign out</h1><form method="post" action="/signout">
<input type="hidden" name="csrf" value="a&amp;b"><button name="decision" value="sign_out">Sign out</button></form></body></html>`

func (s *signOutInstallation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Host == issuerHost && r.Method == http.MethodGet && r.URL.Path == "/end_session":
		http.SetCookie(w, &http.Cookie{Name: "__Host-sluis_form", Value: "sealed", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		_, _ = w.Write([]byte(s.asks))
	case r.Host == issuerHost && r.Method == http.MethodPost && r.URL.Path == "/signout":
		_ = r.ParseForm()
		s.pressed, s.fetchSite = r.PostForm, r.Header.Get("Sec-Fetch-Site")
		if c, err := r.Cookie("__Host-sluis_form"); err == nil {
			s.cookie = c.Value
		}
		if s.status != 0 {
			w.WriteHeader(s.status)
		}
		_, _ = w.Write([]byte(s.answer))
	case strings.HasPrefix(r.Host, suiteHost):
		s.returned = append(s.returned, r.URL.String())
	default:
		http.NotFound(w, r)
	}
}

func personAt(t *testing.T, h http.Handler) *person {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true // the names of the test are not in the server's certificate
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	return &person{hc: hc, plain: hc, drv: &kclogin.Driver{Client: hc}}
}

func TestSignOutPressesTheButtonAndFollowsTheReturnToTheSuite(t *testing.T) {
	back := "https://" + suiteHost + ":8443/test/a/sluis-rplogout/post_logout_redirect?state=a%26b"
	s := &signOutInstallation{asks: askingPage,
		answer: `<html><body data-sluis-page="continue"><p><a href="` + html.EscapeString(back) + `">Continue</a></p></body></html>`}
	returned, err := personAt(t, s).signOut(context.Background(), "https://"+issuerHost+"/end_session?id_token_hint=h&state=a%26b")
	if err != nil || !returned {
		t.Fatalf("returned %v: %v", returned, err)
	}
	if want := (url.Values{"csrf": {"a&b"}, "decision": {"sign_out"}}); !maps.EqualFunc(s.pressed, want, slices.Equal) {
		t.Errorf("the form that was posted: %v, want %v", s.pressed, want)
	}
	if s.fetchSite != "same-origin" || s.cookie != "sealed" {
		t.Errorf("the post says it is %q and has the form cookie %q", s.fetchSite, s.cookie)
	}
	if want := []string{"/test/a/sluis-rplogout/post_logout_redirect?state=a%26b"}; !slices.Equal(s.returned, want) {
		t.Errorf("the suite was asked for %v, want %v", s.returned, want)
	}
}

func TestSignOutThatStaysOnThePageDoesNotReturn(t *testing.T) {
	s := &signOutInstallation{asks: askingPage, answer: `<html><body data-sluis-page="signed-out"><h1>Signed out</h1></body></html>`}
	returned, err := personAt(t, s).signOut(context.Background(), "https://"+issuerHost+"/end_session")
	if err != nil || returned || len(s.returned) != 0 {
		t.Fatalf("returned %v to %v: %v", returned, s.returned, err)
	}
}

// Nothing but the two pages above is a sign-out, no address but the suite's is followed, and no error quotes the request,
// whose query holds an ID token.
func TestSignOutTakesNoOtherPageForASignOut(t *testing.T) {
	leaves := `<html><body data-sluis-page="continue"><a href="https://app.local.test/bye">Continue</a></body></html>`
	for name, s := range map[string]*signOutInstallation{
		"no session to end":        {asks: `<html><body data-sluis-page="signout-none"></body></html>`},
		"a page of no name":        {asks: `<html><body><form action="/signout"></form></body></html>`},
		"no form token":            {asks: `<html><body data-sluis-page="signout"></body></html>`},
		"the sign-out failed":      {asks: askingPage, answer: `<html><body data-sluis-page="signout-failed"></body></html>`, status: http.StatusServiceUnavailable},
		"the person is signed in":  {asks: askingPage, answer: `<html><body data-sluis-page="signout-declined"></body></html>`},
		"an address of someone":    {asks: askingPage, answer: leaves},
		"a way on with no address": {asks: askingPage, answer: `<html><body data-sluis-page="continue"></body></html>`},
	} {
		returned, err := personAt(t, s).signOut(context.Background(), "https://"+issuerHost+"/end_session?id_token_hint=TOKEN")
		if err == nil || returned || len(s.returned) != 0 {
			t.Errorf("%s: returned %v, error %v", name, returned, err)
			continue
		}
		if strings.Contains(err.Error(), "TOKEN") {
			t.Errorf("%s: the error quotes the request: %v", name, err)
		}
	}
	gone := personAt(t, http.NotFoundHandler())
	gone.hc.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no way") }
	if _, err := gone.signOut(context.Background(), "https://"+issuerHost+"/end_session?id_token_hint=TOKEN"); err == nil || strings.Contains(err.Error(), "TOKEN") {
		t.Errorf("an installation that does not answer: %v", err)
	}
}

func TestOnlyTheEndSessionEndpointOfTheInstallationIsASignOut(t *testing.T) {
	for target, want := range map[string]bool{
		"https://" + issuerHost + "/end_session?state=x":   true,
		"https://" + issuerHost + "/end_session":           true,
		"https://" + issuerHost + "/authorize?client_id=x": false,
		"https://" + suiteHost + ":8443/end_session":       false,
		"http://" + issuerHost + "/end_session":            false,
	} {
		if got := isSignOut(target); got != want {
			t.Errorf("%s: %v", target, got)
		}
	}
}

func TestTitleOfAnErrorPage(t *testing.T) {
	if got := title([]byte(`<html><head><title>T</title></head><body><h1>Sign-in could not continue</h1></body></html>`)); got != "Sign-in could not continue" {
		t.Fatalf("title: %q", got)
	}
}

// RFC 7636 appendix B: the S256 challenge of the verifier of the example.
func TestChallengeOfTheVerifierOfRFC7636(t *testing.T) {
	if got := challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge %s", got)
	}
}

func TestATokenAnswerIsJSONOnlyWithTheTypeAndNoStore(t *testing.T) {
	ok := &tokenAnswer{Status: 200, ContentType: "application/json; charset=utf-8", CacheCtl: "no-store", Body: map[string]any{"a": 1}}
	if !ok.isJSON() {
		t.Error("a JSON answer that is not cached is not JSON")
	}
	for name, a := range map[string]*tokenAnswer{
		"text/plain":   {ContentType: "text/plain", CacheCtl: "no-store", Body: map[string]any{}},
		"cacheable":    {ContentType: "application/json", CacheCtl: "max-age=60", Body: map[string]any{}},
		"not JSON":     {ContentType: "application/json", CacheCtl: "no-store"},
		"no type":      {CacheCtl: "no-store", Body: map[string]any{}},
		"no cache ctl": {ContentType: "application/json", Body: map[string]any{}},
	} {
		if a.isJSON() {
			t.Errorf("%s is taken for JSON that is not cached", name)
		}
	}
}
