//go:build sluis_test

package exchanged_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/clientauth"
)

// The client that exchanges with a signed assertion (private_key_jwt; RFC 7523 section 2.2). The checks of the
// assertion itself are the kit's (kits/go/clientauth); here it is what exchange does with it.

// keyedExchange is an env in which example-app declares a key, and signs an assertion of example-app with it.
func keyedExchange(t *testing.T) (*env, func(jti string) string) {
	t.Helper()
	e := newEnv(t, envOptions{})
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(jose.JSONWebKey{Key: &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	e.store.put("installation-client", "example-app", &configv2alpha1.InstallationClient{
		Id: "example-app", Kind: "confidential", Requires: []string{"dev:example-app:user"},
		Keys: []*configv2alpha1.ClientKey{{Kid: "k1", Kty: m["kty"], Crv: m["crv"], X: m["x"], Y: m["y"]}},
	})
	return e, func(jti string) string {
		claims, err := json.Marshal(map[string]any{
			"iss": "example-app", "sub": "example-app", "aud": testIssuer, "exp": t0.Unix() + 60, "jti": jti,
		})
		if err != nil {
			t.Fatal(err)
		}
		return signJWS(t, priv, jose.ES384, "k1", "JWT", claims)
	}
}

func assertedExchange(e *env, assertion string) *exchangev2alpha1.TokenExchangeRequest {
	return authed(e, func(r *exchangev2alpha1.TokenExchangeRequest) {
		r.ClientAssertionType, r.ClientAssertion = clientauth.AssertionType, assertion
	})
}

// unauthorized holds the answer to a client that did not authenticate.
func unauthorized(t *testing.T, r *typev2alpha1.HttpReply) {
	t.Helper()
	if r.GetStatus() != http.StatusUnauthorized || body(t, r)["error"] != "invalid_client" {
		t.Fatalf("%d %s, want 401 invalid_client", r.GetStatus(), r.GetBody())
	}
}

// A confidential client with a key exchanges with its assertion and not with its secret; a client without keys is
// refused an assertion, and an unknown client is refused with the same answer.
//
// verifies: REQ-CLIENT-058
func TestAClientWithKeysExchangesWithAnAssertionOnly(t *testing.T) {
	e, sign := keyedExchange(t)
	ok := e.exchange(assertedExchange(e, sign("a")))
	if ok.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", ok.GetStatus(), ok.GetBody())
	}
	client := get(e.lastRecord(), "unmapped", "sluis", "client").(map[string]any)
	if client["method"] != "private_key_jwt" || client["authenticated"] != true {
		t.Errorf("record: %v", client)
	}

	refused := e.exchange(authed(e, func(r *exchangev2alpha1.TokenExchangeRequest) {
		r.Authorization = basicHeader("example-app", appSecret)
	}))
	unauthorized(t, refused)

	// The same client declared without keys takes its secret and no assertion.
	without, signOther := keyedExchange(t)
	without.store.put("installation-client", "example-app", &configv2alpha1.InstallationClient{
		Id: "example-app", Kind: "confidential", Requires: []string{"dev:example-app:user"},
	})
	assertion := signOther("b")
	noKeys := without.exchange(assertedExchange(without, assertion))
	unauthorized(t, noKeys)
	if got := get(without.lastRecord(), "status_code"); got != "client_assertion" {
		t.Errorf("reason = %v", got)
	}
	without.store.put("installation-client", "example-app", &configv2alpha1.InstallationClient{Id: "example-app", Kind: "public"})
	public := without.exchange(assertedExchange(without, assertion))
	unauthorized(t, public)
	without.store.mu.Lock()
	delete(without.store.items, "installation-client//example-app")
	without.store.mu.Unlock()
	unknown := without.exchange(assertedExchange(without, assertion))
	unauthorized(t, unknown)
	for _, r := range [][]byte{noKeys.GetBody(), public.GetBody(), unknown.GetBody()} {
		if string(r) != string(refused.GetBody()) {
			t.Errorf("answers differ: %s / %s", r, refused.GetBody())
		}
	}
}

// An assertion is accepted once: not again, and not when session has taken it. The audit record says why, and no record
// holds the assertion.
//
// verifies: REQ-CLIENT-056
func TestAnAssertionIsExchangedOnce(t *testing.T) {
	e, sign := keyedExchange(t)
	a := sign("once")
	if r := e.exchange(assertedExchange(e, a)); r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
	mark := func(jti string) string {
		h := sha512.Sum384([]byte("example-app\x00" + jti))
		return "client-assertion/" + hex.EncodeToString(h[:])
	}
	if !e.store.has("replay-guard", mark("once")) {
		t.Error("no mark under the name that session uses too")
	}
	unauthorized(t, e.exchange(assertedExchange(e, a)))
	if got := get(e.lastRecord(), "status_code"); got != "client_assertion_replay" {
		t.Errorf("reason = %v", got)
	}

	e.store.mu.Lock()
	e.store.put("replay-guard", mark("taken"), &exchangev2alpha1.ReplayGuard{})
	e.store.mu.Unlock()
	unauthorized(t, e.exchange(assertedExchange(e, sign("taken"))))
	if got := get(e.lastRecord(), "status_code"); got != "client_assertion_replay" {
		t.Errorf("reason = %v", got)
	}
	recs, err := json.Marshal(e.transport.records(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split(a, ".") {
		if strings.Contains(string(recs), part) {
			t.Error("a record holds a part of the assertion")
		}
	}
}

// Two methods are an invalid request, and a store that does not answer is an outage, not a refusal of the client.
//
// verifies: REQ-CLIENT-056, REQ-CLIENT-058
func TestAnExchangeWithAnAssertionFailsClosed(t *testing.T) {
	e, sign := keyedExchange(t)
	both := assertedExchange(e, sign("x"))
	both.ClientSecret = appSecret
	failure(t, e.exchange(both), "invalid_request")

	req := assertedExchange(e, sign("y"))
	e.store.mu.Lock()
	e.store.fail = true
	e.store.mu.Unlock()
	if _, err := e.client.Token(t.Context(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("err = %v, want unavailable", err)
	}
}
