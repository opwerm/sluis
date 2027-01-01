//go:build sluis_test

package sessiond_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
)

// The bound on RS256 grants from outside is met before the signature, and the signature now comes before the write: a
// request that was admitted and then got no signature has taken its grant from the bound, and has spent nothing else.

// outsideRefresh is a refresh that came in on the socket of the edge connector.
func outsideRefresh(rt string) *sessionv2alpha1.TokenRequest {
	r := refreshRequest(rt)
	r.Outside = true
	return r
}

// failsToSign sends the request while the signer is broken: it gets no answer but the error.
func (e *env) failsToSign(r *sessionv2alpha1.TokenRequest) {
	e.t.Helper()
	e.signer.before = func(context.Context) error { return connect.NewError(connect.CodeUnavailable, errors.New("broken")) }
	defer func() { e.signer.before = nil }()
	if res, err := e.svc.Token(context.Background(), connect.NewRequest(r)); err == nil {
		e.t.Fatalf("answered %d %s", res.Msg.GetStatus(), res.Msg.GetBody())
	}
}

// verifies: REQ-SEC-061, REQ-SESS-077
func TestARefreshFromOutsideThatIsNotSignedTakesFromTheBoundAndKeepsItsToken(t *testing.T) {
	e := newEnv(t, func(o *options) { o.client.SigningAlg = "RS256" })
	first, _ := e.redeemed()
	req := outsideRefresh(first["refresh_token"].(string))
	// The bound has two grants at once.
	e.failsToSign(req)
	e.failsToSign(req)
	signed := len(e.signer.requests())
	r := e.token(req)
	if r.GetStatus() != http.StatusTooManyRequests || len(headerOf(r, "Retry-After")) != 1 {
		t.Fatalf("past the bound: %d %s", r.GetStatus(), r.GetBody())
	}
	if n := len(e.signer.requests()); n != signed {
		t.Errorf("%d tokens were signed for a refused request", n-signed)
	}
	e.clk.advance(2 * time.Second)
	if r := e.token(req); r.GetStatus() != http.StatusOK {
		t.Errorf("the refresh token a moment later: %d %s", r.GetStatus(), r.GetBody())
	}
}

// An agent gets no ID token, so the bound does not count its refreshes, whatever its client signs with.
//
// verifies: REQ-SEC-061
func TestAnAgentRefreshFromOutsideIsNotCounted(t *testing.T) {
	e := agentEnv(t)
	raw, _, _ := e.store.raw("installation-client", "", testClient)
	cl := protoOf(t, raw, &configv2alpha1.InstallationClient{})
	cl.SigningAlg = "RS256"
	e.store.put("installation-client", "", testClient, cl)
	_, code := e.allowed(scopeRead)
	rt := e.agentTokens(code)["refresh_token"].(string)
	for range 4 {
		r := e.token(outsideRefresh(rt))
		if r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
		rt = body(t, r)["refresh_token"].(string)
	}
}

// A caller from outside that gave up has taken its grant from the bound once: its next try finds the signing it left, and
// takes nothing.
//
// verifies: REQ-SEC-061, REQ-SESS-078
func TestARetryFromOutsideTakesNothingFromTheBoundForTheSigningItLeft(t *testing.T) {
	e := newEnv(t, func(o *options) { o.client.SigningAlg = "RS256" })
	rt, _ := e.liveChain()
	second, _ := e.liveChain()
	third, _ := e.liveChain()
	release, _ := e.holdSigning()
	ctx, leave := context.WithCancel(context.Background())
	a := e.ask(ctx, outsideRefresh(rt))
	until(t, e.svc, "it signs", waitingFor(1))
	leave()
	a.wait()
	release()
	until(t, e.svc, "its result is kept", func(held, _, abandoned int) bool { return held == 1 && abandoned == 0 })
	// The other of the two grants of the bound.
	if r := e.token(outsideRefresh(second)); r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
	if r := e.token(outsideRefresh(third)); r.GetStatus() != http.StatusTooManyRequests {
		t.Fatalf("the bound is not spent: %d %s", r.GetStatus(), r.GetBody())
	}
	signed := len(e.signer.requests())
	if r := e.token(outsideRefresh(rt)); r.GetStatus() != http.StatusOK {
		t.Fatalf("the next try: %d %s", r.GetStatus(), r.GetBody())
	}
	if n := len(e.signer.requests()); n != signed {
		t.Errorf("%d tokens were signed again", n-signed)
	}
}
