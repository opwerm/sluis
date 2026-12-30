//go:build sluis_test

package sessiond_test

import (
	"net/http"
	"testing"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

// The code of an agent and the end of the sign-in in which the person allowed it.

// agentOperators is an installation with an operator and an agent client, with the person signed in and able to allow the agent.
func agentOperators(t *testing.T) *operators {
	t.Helper()
	e := agentEnv(t)
	e.becomes("")
	o := operatorsOf(e)
	e.becomes("agent")
	e.mfa("alice", 0)
	return o
}

// endsOfTheSignIn are the ways in which the sign-in of the page ends.
var endsOfTheSignIn = map[string]func(o *operators, tab *consentTab){
	"signed out in the browser": func(o *operators, tab *consentTab) {
		tab.signOutPage()
		o.wantPage(tab.signOut(), http.StatusOK, "signed-out")
	},
	"signed out everywhere from another browser": func(o *operators, _ *consentTab) {
		other := o.tab(o.shown().pageBrowser)
		other.open()
		o.wantPage(other.press("everywhere"), http.StatusOK, "signed-out-everywhere")
	},
	"an operator ended everything": func(o *operators, _ *consentTab) {
		o.becomes("") // the operator signed in through the same client, as a person
		defer o.becomes("agent")
		if _, err := o.end(&sessionsv2alpha1.EndRequest{Person: "workforce/alice", All: true}); err != nil {
			o.t.Error(err)
		}
	},
	"an operator ended this sign-in": func(o *operators, _ *consentTab) {
		o.becomes("")
		defer o.becomes("agent")
		list, err := o.list("workforce/alice")
		if err != nil {
			o.t.Error(err)
			return
		}
		if _, err := o.end(&sessionsv2alpha1.EndRequest{Person: "workforce/alice", List: list.GetList(), Session: 1}); err != nil {
			o.t.Error(err)
		}
	},
}

// The code of an agent gives nothing once the sign-in in which it was allowed has ended, however it ended. The code is spent.
//
// verifies: REQ-SESS-071
func TestTheCodeOfAnAgentEndsWithTheSignInItWasAllowedIn(t *testing.T) {
	for name, end := range endsOfTheSignIn {
		t.Run(name, func(t *testing.T) {
			o := agentOperators(t)
			tab, code := o.allowed(scopeRead)
			end(o, tab)
			o.refusedRedemption(name, code, "invalid_grant", "signed_out")
			if ac, _ := o.agentCode(code); !ac.GetSpent() || ac.GetSessionId() != "" {
				t.Errorf("the code: %v", ac)
			}
		})
	}
}

// The end of another sign-in of the person leaves the code: it asks for the sign-in in which it was allowed and no other.
//
// verifies: REQ-SESS-071
func TestTheCodeOfAnAgentOutlivesAnotherSignIn(t *testing.T) {
	o := agentOperators(t)
	_, code := o.allowed(scopeRead)
	other := o.shown()
	other.signOutPage()
	o.wantPage(other.signOut(), http.StatusOK, "signed-out")
	o.agentTokens(code)
}

// A sign-in that ends while the code is being redeemed ends the session of the agent that the redemption was making, whether or
// not the ending saw it. The client gets no token and is owed no logout token of a session that it never heard of.
//
// verifies: REQ-SESS-071
func TestASignInThatEndsDuringTheRedemptionLeavesNoAgent(t *testing.T) {
	for name, end := range endsOfTheSignIn {
		t.Run(name, func(t *testing.T) {
			o := agentOperators(t)
			tab, code := o.allowed(scopeRead)
			raced, owed := false, 0
			o.before(func(s *fakeStore, ops []*storev2alpha1.Operation) {
				if raced || !isGateWrite(ops) {
					return
				}
				raced = true
				s.mu.Unlock()
				defer s.mu.Lock()
				end(o, tab)
				// With a logout address, a session of the agent that ended would be told.
				o.store.change("installation-client", "", testClient, func(b []byte) []byte {
					c := protoOf(t, b, &configv2alpha1.InstallationClient{})
					c.BackchannelLogoutUri = "https://agent.example.test/logout"
					return mustMarshal(t, c)
				})
				owed = o.store.count(logoutKindName, "")
			})
			r := o.env.token(agentCodeRequest(code))
			o.before(nil)
			if !raced || r.GetStatus() != http.StatusBadRequest || body(t, r)["error"] != "invalid_grant" {
				t.Errorf("raced %v: %d %s", raced, r.GetStatus(), r.GetBody())
			}
			if got := o.lastRecord("session.token")["status_code"]; got != "signed_out" {
				t.Errorf("the record says %v", got)
			}
			for _, sid := range o.store.ids("session-chain", testTenant) {
				if o.chainOf(sid).GetClass() == "agent" {
					t.Error("a session of the agent is left")
				}
			}
			if n := o.store.count(logoutKindName, ""); n != owed {
				t.Errorf("%d logout tokens are owed for it", n-owed)
			}
			if ac, _ := o.agentCode(code); !ac.GetSpent() {
				t.Error("the code is not spent")
			}
		})
	}
}
