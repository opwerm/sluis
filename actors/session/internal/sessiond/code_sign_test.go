//go:build sluis_test

package sessiond_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
)

// The grants that begin a session (a code, an agent's code, a device code) sign their tokens before the code is spent:
// the card can take long, and until the signature is there nothing has happened that a second try would find.

// giveUp sends the token request and leaves while its first signature is made.
func (e *env) giveUp(r *sessionv2alpha1.TokenRequest) {
	e.t.Helper()
	reached := make(chan struct{})
	var once sync.Once
	e.signer.hook(func(ctx context.Context) error {
		once.Do(func() { close(reached) })
		<-ctx.Done()
		return ctx.Err()
	})
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	a := e.ask(ctx, r)
	select {
	case <-reached:
	case <-a.done:
		e.t.Fatalf("answered without a signature: %v %d %v", a.err, a.status, a.body)
	}
	leave()
	a.wait()
	e.signer.hook(nil)
}

// whileSigning makes do happen once, during the first signature of the next request.
func (e *env) whileSigning(do func()) {
	var once sync.Once
	e.signer.hook(func(context.Context) error {
		once.Do(do)
		return nil
	})
}

// noSession sends the token request, which must be refused with this answer and audit reason, give no token and begin no
// session.
func (e *env) noSession(r *sessionv2alpha1.TokenRequest, answer, reason string) {
	e.t.Helper()
	res := e.token(r)
	if res.GetStatus() != http.StatusBadRequest {
		e.t.Fatalf("answered %d %s", res.GetStatus(), res.GetBody())
	}
	b := body(e.t, res)
	if b["error"] != answer || b["access_token"] != nil || b["refresh_token"] != nil {
		e.t.Errorf("answered %v, want %s and no token", b, answer)
	}
	if n := len(e.store.ids("session-chain", testTenant)); n != 0 {
		e.t.Errorf("%d sessions, want none", n)
	}
	if n := e.count("session.token", reason); n != 1 {
		e.t.Errorf("%d refusals for %s, want 1", n, reason)
	}
}

// oneSession sends the token request, which must be answered with tokens and leave one session.
func (e *env) oneSession(r *sessionv2alpha1.TokenRequest) {
	e.t.Helper()
	res := e.token(r)
	if res.GetStatus() != http.StatusOK {
		e.t.Fatalf("answered %d %s", res.GetStatus(), res.GetBody())
	}
	if b := body(e.t, res); b["access_token"] == nil || b["refresh_token"] == nil {
		e.t.Errorf("answered %v", b)
	}
	if n := len(e.store.ids("session-chain", testTenant)); n != 1 {
		e.t.Errorf("%d sessions, want 1", n)
	}
}

// A caller that gives up while its tokens are signed has spent nothing: the same code gives the tokens at the next try,
// once.
//
// verifies: REQ-SESS-081
func TestACodeGivenUpWhileItsTokensAreSignedCanBeSentAgain(t *testing.T) {
	e := newEnv(t, nil)
	code, p := e.signIn()
	e.giveUp(codeRequest(code, p))
	if n := len(e.store.ids("session-chain", testTenant)); n != 0 {
		t.Fatalf("%d sessions after a caller that got no token", n)
	}
	e.oneSession(codeRequest(code, p))
	// The code is still single use.
	assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
	if n := e.count("session.token", "reuse"); n != 1 {
		t.Errorf("%d refusals for reuse, want 1", n)
	}
}

// An agent's sign-in that is given up leaves no session that nobody holds, and so none that counts towards the limit of
// the person.
//
// verifies: REQ-SESS-081
func TestAnAgentSignInGivenUpLeavesNoSession(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	for range 3 {
		e.giveUp(agentCodeRequest(code))
		if n := len(e.store.ids("session-chain", testTenant)); n != 0 {
			t.Fatalf("%d sessions after a caller that got no token", n)
		}
	}
	e.oneSession(agentCodeRequest(code))
}

// verifies: REQ-SESS-081
func TestADeviceCodeGivenUpWhileItsTokensAreSignedCanBePolledAgain(t *testing.T) {
	e := deviceEnv(t)
	deviceCode, userCode := e.deviceCodes(testClient)
	e.approve(userCode)
	e.giveUp(pollOf(testClient, deviceCode))
	if n := len(e.store.ids("session-chain", testTenant)); n != 0 {
		t.Fatalf("%d sessions after a caller that got no token", n)
	}
	e.oneSession(pollOf(testClient, deviceCode))
}

// A code whose time, or whose session's, ends while the tokens are signed gives none.
//
// verifies: REQ-SESS-081
func TestACodeThatEndsWhileItsTokensAreSignedGivesNone(t *testing.T) {
	t.Run("the code", func(t *testing.T) {
		e := newEnv(t, nil)
		code, p := e.signIn()
		e.clk.advance(59 * time.Second)
		e.whileSigning(func() { e.clk.advance(2 * time.Second) })
		e.noSession(codeRequest(code, p), "invalid_grant", "code")
	})
	t.Run("an agent's code", func(t *testing.T) {
		e := agentEnv(t)
		_, code := e.allowed(scopeRead)
		e.clk.advance(59 * time.Second)
		e.whileSigning(func() { e.clk.advance(2 * time.Second) })
		e.noSession(agentCodeRequest(code), "invalid_grant", "code")
	})
	t.Run("a device code", func(t *testing.T) {
		e := deviceEnv(t)
		deviceCode, userCode := e.deviceCodes(testClient)
		e.approve(userCode)
		e.clk.advance(9*time.Minute - time.Second)
		e.whileSigning(func() { e.clk.advance(2 * time.Second) })
		e.noSession(pollOf(testClient, deviceCode), "expired_token", "expired")
	})
	t.Run("the session", func(t *testing.T) {
		e := deviceEnv(t)
		deviceCode, userCode := e.deviceCodes(testClient)
		a := e.approval()
		// The sign-in was all but 12 hours, the limit of a session, before.
		a.AuthenticatedAt = e.clk.now().Add(-12*time.Hour + time.Second)
		if err := e.svc.ApproveDevice(context.Background(), userCode, a); err != nil {
			t.Fatal(err)
		}
		e.whileSigning(func() { e.clk.advance(2 * time.Second) })
		e.noSession(pollOf(testClient, deviceCode), "invalid_grant", "expired")
	})
}

// Two redemptions of one code that sign at the same time: one begins the session and gets the tokens, the other is a
// replay, which ends it, as it does when the two come one after the other.
//
// verifies: REQ-SESS-081
func TestTwoRedemptionsOfOneCodeAtOnceBeginOneSession(t *testing.T) {
	for name, request := range map[string]func(t *testing.T) (*env, *sessionv2alpha1.TokenRequest){
		"a code": func(t *testing.T) (*env, *sessionv2alpha1.TokenRequest) {
			e := newEnv(t, nil)
			code, p := e.signIn()
			return e, codeRequest(code, p)
		},
		"an agent's code": func(t *testing.T) (*env, *sessionv2alpha1.TokenRequest) {
			e := agentEnv(t)
			_, code := e.allowed(scopeRead)
			return e, agentCodeRequest(code)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, r := request(t)
			var signing atomic.Int32
			both := make(chan struct{})
			e.signer.hook(func(context.Context) error {
				if signing.Add(1) == 2 {
					close(both)
				}
				select {
				case <-both:
				case <-time.After(5 * time.Second):
					t.Error("one redemption signed alone")
				}
				return nil
			})
			first, second := e.ask(context.Background(), r), e.ask(context.Background(), r)
			got := []int32{first.wait().status, second.wait().status}
			if got[0]+got[1] != http.StatusOK+http.StatusBadRequest {
				t.Fatalf("answered %v, want one with tokens and one refused", got)
			}
			if n := e.count("session.token", "reuse"); n != 1 {
				t.Errorf("%d refusals for reuse, want 1", n)
			}
			if n := len(e.store.ids("session-chain", testTenant)); n != 0 {
				t.Errorf("%d sessions, want none: the replay ends the one that began", n)
			}
		})
	}
}
