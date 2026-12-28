//go:build sluis_test

package exchanged_test

import (
	"encoding/json"
	"maps"
	"os"
	"testing"

	"sluis.id/actors/exchange/internal/exchanged"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
)

// An agent client asks for no exchange itself and its token is not exchanged as a person's is (ADR 0018, "The
// classes"; a server in front exchanges it, agent_exchange_test.go), and a session that is not a person's own backs no
// exchange of a person's token. Policy allows every request here, so each refusal is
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

// The token that session really issues for an agent (tests/testdata/token/agent-token-vectors.json, which session's tests
// hold to a token of a redeemed code) is no subject, with the audience it has or with that of the command-line client.
func TestTheTokenSessionIssuesForAnAgentIsNoSubject(t *testing.T) {
	b, err := os.ReadFile("../../../../tests/testdata/token/agent-token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Claims map[string]any `json:"claims"`
		Cases  []struct {
			Scope string `json:"scope"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.Cases) == 0 || v.Claims["act"] == nil {
		t.Fatalf("vectors: %v %v", v, err)
	}
	for _, c := range v.Cases {
		for _, audience := range []any{v.Claims["aud"], "sluis-cli"} {
			e := newEnv(t, envOptions{})
			claims := subjectClaims(nil)
			maps.Copy(claims, v.Claims)
			claims["iss"], claims["scope"], claims["aud"] = testIssuer, c.Scope, audience
			r := request(e.mint(claims))
			r.Audience = "machine-app"
			failure(t, e.exchange(r), "invalid_request")
			if len(e.policy.requests()) != 0 || len(e.signer.requests()) != 0 {
				t.Errorf("%s %v: policy or signer was asked", c.Scope, audience)
			}
			if rec := e.lastRecord(); get(rec, "status_code") != "session_class" {
				t.Errorf("the record says %v", get(rec, "status_code"))
			}
		}
	}
}

// A subject token of an agent session is refused whatever its claims hold and whatever its audience, from every client
// that is not a server in front (ADR 0097). Without the two claims the same token is exchanged.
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
