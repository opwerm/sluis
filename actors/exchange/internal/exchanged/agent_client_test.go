//go:build sluis_test

package exchanged_test

import (
	"encoding/json"
	"testing"

	"sluis.id/actors/exchange/internal/exchanged"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
)

// No agent token is built (ADR 0018, "The classes"): an agent client neither asks for an exchange nor has its token
// exchanged, and a session that is not a person's own backs none. Policy allows every request here, so each refusal is
// exchange's own. A class that this build does not know is refused as an agent's is.
func TestAnAgentClientHasNoExchange(t *testing.T) {
	agent := func(id, kind, class string) *configv2alpha1.InstallationClient {
		c := &configv2alpha1.InstallationClient{Id: id, Kind: kind, SessionClass: class, DisplayName: "Example agent"}
		if kind == "public" {
			c.Profile = "native"
		}
		return c
	}
	own := func(e *env) *exchangev2alpha1.TokenExchangeRequest { return request(e.mint(subjectClaims(nil))) }
	confidential := func(e *env) *exchangev2alpha1.TokenExchangeRequest {
		return authed(e, func(r *exchangev2alpha1.TokenExchangeRequest) {
			r.Authorization = basicHeader("example-app", appSecret)
		})
	}
	for _, class := range []string{"agent", "robot"} {
		for _, c := range []struct {
			name  string
			setup func(*env)
			req   func(*env) *exchangev2alpha1.TokenExchangeRequest
			code  string
		}{
			{"the requester", func(e *env) {
				e.store.put("installation-client", "example-app", agent("example-app", "confidential", class))
			},
				confidential, "unauthorized_client"},
			{"the public client of its own token", func(e *env) { e.store.put("installation-client", "sluis-cli", agent("sluis-cli", "public", class)) },
				own, "invalid_request"},
			{"the client of the subject token", func(e *env) { e.store.put("installation-client", "sluis-cli", agent("sluis-cli", "public", class)) },
				confidential, "invalid_request"},
			{"the session of the subject token", func(e *env) { e.dir.err = exchanged.ErrSessionClass }, own, "invalid_request"},
		} {
			t.Run(class+": "+c.name, func(t *testing.T) {
				e := newEnv(t, envOptions{})
				c.setup(e)
				r := c.req(e)
				r.Audience = "machine-app"
				failure(t, e.exchange(r), c.code)
				if n := len(e.policy.requests()); n != 0 {
					t.Errorf("policy was asked %d times", n)
				}
				if n := len(e.signer.requests()); n != 0 {
					t.Errorf("a refused exchange reached the signer %d times", n)
				}
				if rec := e.lastRecord(); get(rec, "status_code") != "session_class" {
					t.Errorf("the record says %v", get(rec, "status_code"))
				}
			})
		}
	}
}

// The class `human`, written out, is the class of a client that says none.
func TestAClientThatSaysItIsHumanExchanges(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.store.put("installation-client", "sluis-cli", &configv2alpha1.InstallationClient{Id: "sluis-cli", Kind: "public", Profile: "native", SessionClass: "human"})
	r := request(e.mint(subjectClaims(nil)))
	r.Audience = "machine-app"
	if got := e.exchange(r); got.GetStatus() != 200 {
		t.Fatalf("refused: %s", got.GetBody())
	}
}

// A subject token of an agent session is refused whatever its claims hold and whatever its audience (ADR 0097): nothing
// exchanges one yet. Without the two claims the same token is exchanged.
func TestATokenOfAnAgentSessionIsNoSubject(t *testing.T) {
	act := map[string]any{"sub": "sluis-cli"}
	for name, over := range map[string]map[string]any{
		"act and scope":          {"act": act, "scope": "example.read"},
		"act alone":              {"act": act},
		"a nested act":           {"act": map[string]any{"sub": "a", "act": act}},
		"scope alone":            {"scope": "example.read"},
		"an empty scope":         {"scope": ""},
		"an act for a resource":  {"act": act, "scope": "example.read", "aud": "machine-app"},
		"an act of a null":       {"act": json.RawMessage("null")},
		"a scope that is a null": {"scope": json.RawMessage("null")},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			r := request(e.mint(subjectClaims(over)))
			r.Audience = "machine-app"
			failure(t, e.exchange(r), "invalid_request")
			if n := len(e.policy.requests()); n != 0 {
				t.Errorf("policy was asked %d times", n)
			}
			if n := len(e.signer.requests()); n != 0 {
				t.Errorf("a refused exchange reached the signer %d times", n)
			}
			if rec := e.lastRecord(); get(rec, "status_code") != "session_class" {
				t.Errorf("the record says %v", get(rec, "status_code"))
			}
		})
	}
	e := newEnv(t, envOptions{})
	r := request(e.mint(subjectClaims(nil)))
	r.Audience = "machine-app"
	if got := e.exchange(r); got.GetStatus() != 200 {
		t.Fatalf("the same token without the two claims: %s", got.GetBody())
	}
}
