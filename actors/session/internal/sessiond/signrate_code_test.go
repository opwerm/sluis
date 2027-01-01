//go:build sluis_test

package sessiond_test

import (
	"net/http"
	"testing"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
)

// A code from outside meets the same bound before its signature, and is spent after it: the caller that was admitted and
// then got no signature keeps its code.

// boundedThenRedeemed takes the two grants of the bound with signings that fail, is refused past it with nothing signed
// and no session begun, and redeems the same code once the bound has room again.
func (e *env) boundedThenRedeemed(req *sessionv2alpha1.TokenRequest) {
	e.t.Helper()
	req.Outside = true
	e.failsToSign(req)
	e.failsToSign(req)
	signed := len(e.signer.requests())
	r := e.token(req)
	if r.GetStatus() != http.StatusTooManyRequests || len(headerOf(r, "Retry-After")) != 1 {
		e.t.Fatalf("past the bound: %d %s", r.GetStatus(), r.GetBody())
	}
	if n := len(e.signer.requests()); n != signed {
		e.t.Errorf("%d tokens were signed past the bound", n-signed)
	}
	if n := len(e.store.ids("session-chain", testTenant)); n != 0 {
		e.t.Fatalf("%d sessions for a caller that got no token", n)
	}
	e.clk.advance(2 * time.Second)
	if r := e.token(req); r.GetStatus() != http.StatusOK {
		e.t.Fatalf("the same code, later: %d %s", r.GetStatus(), r.GetBody())
	}
}

// verifies: REQ-SEC-061, REQ-SESS-081
func TestACodeFromOutsideThatIsNotSignedTakesFromTheBoundAndIsKept(t *testing.T) {
	t.Run("a person's code", func(t *testing.T) {
		e := newEnv(t, func(o *options) { o.client.SigningAlg = "RS256" })
		code, p := e.signIn()
		e.boundedThenRedeemed(codeRequest(code, p))
	})
	t.Run("a device code", func(t *testing.T) {
		e := newEnv(t, func(o *options) {
			o.client.SigningAlg, o.client.DeviceAuthorization = "RS256", true
		})
		deviceCode, userCode := e.deviceCodes(testClient)
		e.approve(userCode)
		e.boundedThenRedeemed(pollOf(testClient, deviceCode))
	})
}

// An agent gets no ID token, so nothing of its redemption is counted.
//
// verifies: REQ-SEC-061, REQ-SESS-081
func TestAnAgentCodeFromOutsideIsNotCounted(t *testing.T) {
	e := agentEnv(t)
	raw, _, _ := e.store.raw("installation-client", "", testClient)
	c := protoOf(t, raw, &configv2alpha1.InstallationClient{})
	c.SigningAlg = "RS256"
	e.store.put("installation-client", "", testClient, c)
	// One more than the bound has at once, with the clock still.
	for range 3 {
		_, code := e.allowed(scopeRead)
		req := agentCodeRequest(code)
		req.Outside = true
		if r := e.token(req); r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
	}
}
