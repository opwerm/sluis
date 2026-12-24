//go:build sluis_test

package exchanged_test

import (
	"testing"

	configv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/exchange/v2alpha1"
)

// An exchange gives a token for a resource client and for no client that signs people in (ADR 0051), whoever asks and
// whatever policy says: policy allows every request here. The answer and the calls are those of an audience that nobody
// declared, and the audit record alone says which of the two it was.
//
// verifies: REQ-EXCH-030, REQ-EXCH-003
func TestAnExchangeIsForAResourceClientAndNeverForASignInClient(t *testing.T) {
	redirects := []string{"https://app.example.com/callback"}
	clients := []struct {
		name   string
		client *configv2alpha1.InstallationClient
		target bool
	}{
		{"an exchange client", &configv2alpha1.InstallationClient{Kind: "exchange"}, true},
		{"a confidential client that signs nobody in", &configv2alpha1.InstallationClient{Kind: "confidential"}, true},
		{"a public client in a browser", &configv2alpha1.InstallationClient{Kind: "public", Profile: "browser", Redirects: redirects}, false},
		{"a public native client", &configv2alpha1.InstallationClient{Kind: "public", Profile: "native", Redirects: []string{"http://127.0.0.1/callback"}}, false},
		{"a public client that declares no redirect", &configv2alpha1.InstallationClient{Kind: "public"}, false},
		{"a confidential client with a redirect", &configv2alpha1.InstallationClient{Kind: "confidential", Redirects: redirects}, false},
		{"a confidential client with the device grant", &configv2alpha1.InstallationClient{Kind: "confidential", DeviceAuthorization: true}, false},
		// The loader refuses these two; the exchange does not lean on it.
		{"an exchange client with a redirect", &configv2alpha1.InstallationClient{Kind: "exchange", Redirects: redirects}, false},
		{"an exchange client with the device grant", &configv2alpha1.InstallationClient{Kind: "exchange", DeviceAuthorization: true}, false},
	}
	requesters := []struct {
		name string
		req  func(*env) *exchangev2alpha1.TokenExchangeRequest
	}{
		{"the public client of the subject token", func(e *env) *exchangev2alpha1.TokenExchangeRequest { return request(e.mint(subjectClaims(nil))) }},
		{"a confidential client", func(e *env) *exchangev2alpha1.TokenExchangeRequest {
			return authed(e, func(r *exchangev2alpha1.TokenExchangeRequest) {
				r.Authorization = basicHeader("example-app", appSecret)
			})
		}},
	}
	for _, who := range requesters {
		for _, c := range clients {
			t.Run(c.name+", asked for by "+who.name, func(t *testing.T) {
				e := newEnv(t, envOptions{})
				c.client.Id, c.client.Requires = "the-target", []string{"dev:example-app:user"}
				e.store.put("installation-client", "the-target", c.client)

				unknown := who.req(e)
				unknown.Audience = "no-such-client"
				nobody := e.exchange(unknown)
				failure(t, nobody, "invalid_target")

				req := who.req(e)
				req.Audience = "the-target"
				got := e.exchange(req)
				asked := e.policy.requests()
				if len(asked) != 2 {
					t.Fatalf("policy was asked %d times for two requests", len(asked))
				}
				if c.target {
					if got.GetStatus() != 200 {
						t.Fatalf("refused: %s", got.GetBody())
					}
					claims, _ := claimsOf(t, body(t, got)["access_token"].(string))
					if claims["aud"] != "the-target" || asked[1].GetClient().GetId() != "the-target" {
						t.Errorf("aud = %v, policy was asked about %q", claims["aud"], asked[1].GetClient().GetId())
					}
					return
				}
				failure(t, got, "invalid_target")
				if shape(got) != shape(nobody) {
					t.Errorf("the answer differs from an unknown client's:\n%s\nvs\n%s", shape(got), shape(nobody))
				}
				if a, b := asked[0].GetClient(), asked[1].GetClient(); a.GetId() != b.GetId() || a.GetKind() != b.GetKind() || len(b.GetRequires()) != 0 {
					t.Errorf("policy was asked about %v, and about %v for an unknown client", b, a)
				}
				if n := len(e.signer.requests()); n != 0 {
					t.Errorf("a refused exchange reached the signer %d times", n)
				}
				rec := e.lastRecord()
				if get(rec, "status_code") != "sign_in_client" || get(rec, "unmapped", "sluis", "token", "audience") != "the-target" {
					t.Errorf("the record says %v for %v", get(rec, "status_code"), get(rec, "unmapped", "sluis", "token", "audience"))
				}
			})
		}
	}
}
