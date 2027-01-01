package sessiond_test

import (
	"net/http"
	"testing"
	"time"
)

// From outside, an ID token with RS256 is signed for two grants at once and one a second after that. A refusal spends
// nothing: the code and the refresh token are good a moment later, and the same client gets its token at home meanwhile.
//
// verifies: REQ-SEC-061
func TestRS256FromOutsideIsBoundedAndSpendsNothing(t *testing.T) {
	e := newEnv(t, func(o *options) { o.client.SigningAlg = "RS256" })
	redeem := func(outside bool) (int32, map[string]any, func() int32) {
		code, p := e.signIn()
		req := codeRequest(code, p)
		req.Outside = outside
		r := e.token(req)
		again := func() int32 { return e.token(req).GetStatus() }
		return r.GetStatus(), body(t, r), again
	}
	var refresh string
	for range 2 {
		status, out, _ := redeem(true)
		if status != http.StatusOK {
			t.Fatalf("within the bound: %d %v", status, out)
		}
		refresh, _ = out["refresh_token"].(string)
	}
	signed := len(e.signer.requests())
	status, out, again := redeem(true)
	if status != http.StatusTooManyRequests || out["error"] != "temporarily_unavailable" {
		t.Fatalf("past the bound: %d %v", status, out)
	}
	if n := len(e.signer.requests()); n != signed {
		t.Errorf("%d tokens were signed for a refused request", n-signed)
	}
	req := refreshRequest(refresh)
	req.Outside = true
	r := e.token(req)
	if r.GetStatus() != http.StatusTooManyRequests || len(headerOf(r, "Retry-After")) != 1 {
		t.Fatalf("refresh past the bound: %d %s", r.GetStatus(), r.GetBody())
	}
	if status, out, _ := redeem(false); status != http.StatusOK {
		t.Fatalf("at home meanwhile: %d %v", status, out)
	}
	e.clk.advance(2 * time.Second)
	if status := again(); status != http.StatusOK {
		t.Errorf("the refused code a moment later: %d", status)
	}
	if r := e.token(req); r.GetStatus() != http.StatusOK {
		t.Errorf("the refused refresh token a moment later: %d %s", r.GetStatus(), r.GetBody())
	}
}

// verifies: REQ-SEC-061
func TestES384FromOutsideIsNotCountedBySession(t *testing.T) {
	e := newEnv(t, nil)
	for range 5 {
		code, p := e.signIn()
		req := codeRequest(code, p)
		req.Outside = true
		if r := e.token(req); r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
	}
}
