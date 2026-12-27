//go:build sluis_test

package sessiond_test

import (
	"net/http"
	"testing"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// The classes (ADR 0018, "The classes"): an agent client is refused at every step that would make or use a person's code or
// session chain, and gets its own only from the consent page (agent_token_test.go). A class that this build does not know is
// refused everywhere.

var notHuman = []string{"agent", "robot"}

// becomes changes the class of the test client, as a new configuration would.
func (e *env) becomes(class string) {
	e.store.put("installation-client", "", testClient, &configv2alpha1.InstallationClient{
		Id: testClient, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, Requires: []string{testGroup},
		DeviceAuthorization: true, SessionClass: class, DisplayName: "Example agent",
	})
}

func (e *env) made(kind string) int { return e.store.count(kind, testTenant) }

func refusedClient(t *testing.T, e *env, what string, status int32, raw []byte, action string) {
	t.Helper()
	if status != http.StatusBadRequest {
		t.Errorf("%s: status %d %s", what, status, raw)
	}
	if rec := e.lastRecord(action); rec["status_code"] != "session_class" {
		t.Errorf("%s: the record says %v", what, rec["status_code"])
	}
}

// An agent's request that names no resource ends before a page (consent_test.go has what a full one does); a class that
// this build does not know may not sign a person in at all.
func TestAnAgentClientGetsNoCode(t *testing.T) {
	refusal := map[string][2]string{"agent": {"invalid_target", "resource"}, "robot": {"unauthorized_client", "session_class"}}
	for _, class := range notHuman {
		t.Run(class, func(t *testing.T) {
			e := newEnv(t, nil)
			e.becomes(class)
			b := &browser{e: e}
			for _, prompt := range []string{"", "none", "login"} {
				p := newAuthorize()
				p.req.Prompt = prompt
				r := b.authorize(p.req)
				at := location(t, r)
				if at.Query().Get("error") != refusal[class][0] || at.Query().Get("code") != "" || at.Host == "idp.example.test" {
					t.Errorf("prompt %q: %s", prompt, at)
				}
				if len(headerOf(r, "Set-Cookie")) != 0 {
					t.Errorf("prompt %q: a cookie was set: %v", prompt, headerOf(r, "Set-Cookie"))
				}
			}
			if e.made("auth-code") != 0 || e.made("session-chain") != 0 {
				t.Errorf("%d codes, %d chains", e.made("auth-code"), e.made("session-chain"))
			}
			if rec := e.lastRecord("session.authorize"); rec["status_code"] != refusal[class][1] {
				t.Errorf("the record says %v", rec["status_code"])
			}
		})
	}
}

// A browser that signed in while the client was a person's does not answer for it any more.
func TestTheSessionOfABrowserDoesNotAnswerAnAgentClient(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	codes := e.made("auth-code")
	e.becomes("agent")
	at := location(t, b.authorize(newAuthorize().req))
	if at.Query().Get("error") != "invalid_target" || e.made("auth-code") != codes {
		t.Errorf("%s, %d codes", at, e.made("auth-code"))
	}
}

// A sign-in that was on its way when the client became an agent ends on the fixed page.
func TestASignInUnderWayEndsWhenItsClientBecomesAnAgent(t *testing.T) {
	e := newEnv(t, nil)
	b := &browser{e: e}
	upstream, a, _ := b.ask()
	if !upstream {
		t.Fatal("the upstream was not asked")
	}
	e.becomes("agent")
	r := b.back(a)
	if r.GetStatus() == http.StatusFound || e.made("auth-code") != 0 || e.made("browser-session") != 0 {
		t.Errorf("%d %v, %d codes, %d sessions", r.GetStatus(), headerOf(r, "Location"), e.made("auth-code"), e.made("browser-session"))
	}
}

func TestACodeOfAClientThatBecameAnAgentGivesNoToken(t *testing.T) {
	for _, class := range notHuman {
		t.Run(class, func(t *testing.T) {
			e := newEnv(t, nil)
			code, p := e.signIn()
			e.becomes(class)
			r := e.token(codeRequest(code, p))
			// An agent client may use the authorization_code grant, and finds no code: a person's is not the code of a consent.
			want := map[string][2]string{"agent": {"invalid_grant", "code"}, "robot": {"unauthorized_client", "session_class"}}[class]
			if body(t, r)["error"] != want[0] {
				t.Errorf("%s", r.GetBody())
			}
			if rec := e.lastRecord("session.token"); rec["status_code"] != want[1] || r.GetStatus() != http.StatusBadRequest {
				t.Errorf("%d, the record says %v", r.GetStatus(), rec["status_code"])
			}
			if e.made("session-chain") != 0 {
				t.Error("a chain began")
			}
		})
	}
}

// The chain of a person's sign-in does not go on: no refresh and no UserInfo. Its own client can still end it.
func TestAClientThatBecameAnAgentKeepsNoHumanChain(t *testing.T) {
	for _, class := range notHuman {
		t.Run(class, func(t *testing.T) {
			e := newEnv(t, nil)
			all, _ := e.redeemed()
			rt, at := all["refresh_token"].(string), all["access_token"].(string)
			e.becomes(class)

			_, before, _ := e.chain(sidOf(rt))
			r := e.token(refreshRequest(rt))
			// An agent client may use the refresh_token grant, and finds no session of its own: a person's is not one.
			want := map[string][2]string{"agent": {"invalid_grant", "refresh_token"}, "robot": {"unauthorized_client", "session_class"}}[class]
			if r.GetStatus() != http.StatusBadRequest || body(t, r)["error"] != want[0] {
				t.Errorf("%d %s", r.GetStatus(), r.GetBody())
			}
			if rec := e.lastRecord("session.refresh"); rec["status_code"] != want[1] {
				t.Errorf("the record says %v", rec["status_code"])
			}
			if _, after, ok := e.chain(sidOf(rt)); !ok || after != before {
				t.Errorf("the refused refresh wrote the chain: %v, %v and %v", ok, before, after)
			}
			if u := e.userinfo(bearerOf(at)); u.GetStatus() != http.StatusUnauthorized {
				t.Errorf("userinfo: %d %s", u.GetStatus(), u.GetBody())
			}
			if v := e.revoke(revokeRequest(rt)); v.GetStatus() != http.StatusOK || e.chainExists(sidOf(rt)) {
				t.Errorf("revoke: %d %s, the chain is there: %v", v.GetStatus(), v.GetBody(), e.chainExists(sidOf(rt)))
			}
		})
	}
}

func TestAnAgentClientGetsNoDeviceCode(t *testing.T) {
	for _, class := range notHuman {
		t.Run(class, func(t *testing.T) {
			e := newEnv(t, nil)
			// The loader refuses this pair; session does not lean on it.
			e.becomes(class)
			r := e.device(deviceRequest(testClient))
			if body(t, r)["error"] != "unauthorized_client" {
				t.Errorf("%s", r.GetBody())
			}
			refusedClient(t, e, "device", r.GetStatus(), r.GetBody(), "session.device_issue")
			if e.store.count("device-code", "") != 0 {
				t.Error("a device code was made")
			}
		})
	}
}

// A device code that waits when its client becomes an agent cannot be shown, approved or redeemed; one that was approved
// before cannot be redeemed.
func TestADeviceCodeOfAClientThatBecameAnAgentIsDead(t *testing.T) {
	e := pageEnv(t)
	p := e.signedIn()
	deviceCode, userCode := e.deviceCodes(testClient)
	approval := e.approval()
	e.becomes("agent")
	// The verification client is the same client here, so the page is off too. The approval itself refuses as well.
	if r := p.get(); r.GetStatus() == http.StatusOK {
		t.Errorf("the page answers: %s", r.GetBody())
	}
	if err := e.svc.ApproveDevice(t.Context(), userCode, approval); err == nil {
		t.Error("approved")
	}
	if got := e.deviceState(); got != "pending" {
		t.Errorf("the code is %s", got)
	}
	if body(t, e.poll(deviceCode))["error"] != "unauthorized_client" {
		t.Error("the poll was answered")
	}

	e.becomes("")
	if err := e.svc.ApproveDevice(t.Context(), userCode, approval); err != nil {
		t.Fatalf("approve: %v", err)
	}
	e.becomes("agent")
	e.clk.advance(time.Minute)
	if r := e.poll(deviceCode); body(t, r)["error"] != "unauthorized_client" || e.made("session-chain") != 0 {
		t.Errorf("%s, %d chains", r.GetBody(), e.made("session-chain"))
	}
}

// The page that approves is off for an agent client, and a code of an agent client is not shown on it.
func TestTheDevicePageDoesNotShowTheCodeOfAnAgentClient(t *testing.T) {
	const other = "example-agent"
	e := pageEnv(t)
	p := e.signedIn()
	put := func(class string) {
		e.store.put("installation-client", "", other, &configv2alpha1.InstallationClient{
			Id: other, Kind: "public", Requires: []string{testGroup}, DeviceAuthorization: true, SessionClass: class,
		})
	}
	put("")
	r := e.device(deviceRequest(other))
	userCode, _ := body(t, r)["user_code"].(string)
	if userCode == "" {
		t.Fatalf("no code: %s", r.GetBody())
	}
	put("agent")
	e.wantPage(p.lookup(userCode), http.StatusBadRequest, "device-no-code")
}

// A class that says "human" changes nothing.
func TestAClientThatSaysItIsHumanSignsAPersonIn(t *testing.T) {
	e := newEnv(t, nil)
	e.becomes("human")
	code, p := e.signIn()
	if r := e.token(codeRequest(code, p)); r.GetStatus() != http.StatusOK {
		t.Errorf("%d %s", r.GetStatus(), r.GetBody())
	}
}
