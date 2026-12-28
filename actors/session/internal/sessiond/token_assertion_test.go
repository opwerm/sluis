//go:build sluis_test

package sessiond_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/kits/go/clientauth"
)

// The confidential client that authenticates with a signed assertion (private_key_jwt; RFC 7523 section 2.2). The
// checks of the assertion itself are the kit's (kits/go/clientauth); here it is what session does with it.

const assertingClient = "conf-keyed"

var assertionSeq atomic.Int64

type clientKey struct {
	kid  string
	priv *ecdsa.PrivateKey
}

func newClientKey(t *testing.T, kid string) clientKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return clientKey{kid, priv}
}

func (k clientKey) declared(t *testing.T) *configv2alpha1.ClientKey {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKey{Key: &k.priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return &configv2alpha1.ClientKey{Kid: k.kid, Kty: m["kty"], Crv: m["crv"], X: m["x"], Y: m["y"]}
}

// assertion is a fresh assertion of client, valid for 60 seconds from the clock of the env.
func (k clientKey) assertion(e *env, client string) string {
	e.t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv},
		(&jose.SignerOptions{}).WithHeader("kid", k.kid))
	if err != nil {
		e.t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": client, "sub": client, "aud": testIssuer, "exp": e.clk.now().Add(time.Minute).Unix(),
		"jti": "jti-" + strconv.FormatInt(assertionSeq.Add(1), 10),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	jws, err := signer.Sign(claims)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// keyedEnv is confEnv plus a confidential client that declares a key, for which the secret source holds a secret all
// the same.
func keyedEnv(t *testing.T) (*env, clientKey) {
	t.Helper()
	k := newClientKey(t, "k1")
	e := newEnv(t, func(o *options) {
		o.extra = []*configv2alpha1.InstallationClient{
			{
				Id: assertingClient, Kind: "confidential", Redirects: []string{confRedirect}, Requires: []string{testGroup},
				Keys: []*configv2alpha1.ClientKey{k.declared(t)}, DeviceAuthorization: true,
			},
			{Id: confClient, Kind: "confidential", Redirects: []string{confRedirect}, Requires: []string{testGroup}},
		}
	})
	for _, id := range []string{assertingClient, confClient} {
		e.store.put("installation-client-secret", "", id, &configv2alpha1.InstallationClientSecret{Client: id, Secret: []byte(confSecret)})
	}
	return e, k
}

func asserting(r *sessionv2alpha1.TokenRequest, assertion string) *sessionv2alpha1.TokenRequest {
	r.ClientAssertionType, r.ClientAssertion = clientauth.AssertionType, assertion
	return r
}

func keyedCode(e *env) *sessionv2alpha1.TokenRequest {
	e.t.Helper()
	p := newAuthorize()
	p.req.ClientId, p.req.RedirectUri = assertingClient, confRedirect
	a := e.authorize(p.req)
	up := location(e.t, a)
	cb := e.callback(&sessionv2alpha1.CallbackRequest{
		Code: "upstream-code-" + up.Query().Get("state")[:8], State: up.Query().Get("state"),
		Iss: "https://idp.example.test/realms/test", Cookie: cookieValue(e.t, a),
	})
	return &sessionv2alpha1.TokenRequest{
		GrantType: "authorization_code", Code: location(e.t, cb).Query().Get("code"), RedirectUri: confRedirect,
		CodeVerifier: p.verifier, ClientId: assertingClient,
	}
}

func refreshOf(token string) *sessionv2alpha1.TokenRequest {
	return &sessionv2alpha1.TokenRequest{GrantType: "refresh_token", RefreshToken: token, ClientId: assertingClient}
}

// A client that declares a key redeems its code, refreshes, starts a device authorization and revokes with an
// assertion, and its secret authenticates it nowhere.
//
// verifies: REQ-CLIENT-058
func TestAClientWithKeysAuthenticatesWithAnAssertionOnly(t *testing.T) {
	e, k := keyedEnv(t)
	code := keyedCode(e)
	assertOAuth(t, e.token(withPost(code, confSecret)), http.StatusUnauthorized, "invalid_client")
	code.ClientSecret = ""
	assertOAuth(t, e.token(withBasic(code, assertingClient, confSecret)), http.StatusUnauthorized, "invalid_client")
	code.Authorization = ""
	assertOAuth(t, e.token(code), http.StatusUnauthorized, "invalid_client")

	// client_id is optional beside an assertion: its sub names the client.
	code.ClientId = ""
	r := e.token(asserting(code, k.assertion(e, assertingClient)))
	if r.GetStatus() != http.StatusOK {
		t.Fatalf("code: %d %s", r.GetStatus(), r.GetBody())
	}
	rec := e.lastRecord("session.token")
	client := rec["unmapped"].(map[string]any)["sluis"].(map[string]any)["client"].(map[string]any)
	if client["method"] != "private_key_jwt" || client["authenticated"] != true {
		t.Errorf("record: %v", client)
	}
	rt := body(t, r)["refresh_token"].(string)
	assertOAuth(t, e.token(withPost(refreshOf(rt), confSecret)), http.StatusUnauthorized, "invalid_client")
	r = e.token(asserting(refreshOf(rt), k.assertion(e, assertingClient)))
	if r.GetStatus() != http.StatusOK {
		t.Fatalf("refresh: %d %s", r.GetStatus(), r.GetBody())
	}
	rt = body(t, r)["refresh_token"].(string)

	device := deviceRequest(assertingClient)
	device.ClientSecret = confSecret
	assertOAuth(t, e.device(device), http.StatusUnauthorized, "invalid_client")
	device.ClientSecret = ""
	device.ClientAssertionType, device.ClientAssertion = clientauth.AssertionType, k.assertion(e, assertingClient)
	d := e.device(device)
	if d.GetStatus() != http.StatusOK {
		t.Fatalf("device authorization: %d %s", d.GetStatus(), d.GetBody())
	}
	poll := &sessionv2alpha1.TokenRequest{
		GrantType: "urn:ietf:params:oauth:grant-type:device_code", DeviceCode: body(t, d)["device_code"].(string),
		ClientId: assertingClient,
	}
	assertOAuth(t, e.token(asserting(poll, k.assertion(e, assertingClient))), http.StatusBadRequest, "authorization_pending")

	rev := &sessionv2alpha1.RevokeRequest{Token: rt, ClientId: assertingClient, ClientSecret: confSecret}
	assertOAuth(t, e.revoke(rev), http.StatusUnauthorized, "invalid_client")
	rev.ClientSecret, rev.ClientAssertionType, rev.ClientAssertion = "", clientauth.AssertionType, k.assertion(e, assertingClient)
	if r := e.revoke(rev); r.GetStatus() != http.StatusOK {
		t.Fatalf("revoke: %d %s", r.GetStatus(), r.GetBody())
	}
	assertOAuth(t, e.token(asserting(refreshOf(rt), k.assertion(e, assertingClient))), http.StatusBadRequest, "invalid_grant")
}

// An unknown client, a client without keys, a public client and a signature by another key get one answer and make the
// same reads; the reason is in the record alone, and no log line or record holds the assertion.
//
// verifies: REQ-CLIENT-054, REQ-CLIENT-058
func TestAssertionRefusalsLookAlike(t *testing.T) {
	e, k := keyedEnv(t)
	stranger := newClientKey(t, "k1")
	req := func(client string, signed clientKey) *sessionv2alpha1.TokenRequest {
		return asserting(&sessionv2alpha1.TokenRequest{GrantType: "refresh_token", RefreshToken: "none.none"},
			signed.assertion(e, client))
	}
	var bodies []string
	var reads []int
	var sent []string
	lines, raw := logLines(t, func() {
		for _, c := range []struct {
			name, client, reason string
			key                  clientKey
		}{
			{"an unknown client", "nobody-0123", "client", k},
			{"a client without keys", confClient, "client_assertion", k},
			{"a public client", testClient, "client_assertion", k},
			{"another key", assertingClient, "client_assertion", stranger},
		} {
			r := req(c.client, c.key)
			sent = append(sent, r.ClientAssertion)
			before := e.store.getsOf("installation-client")
			secrets := e.store.getsOf("installation-client-secret")
			got := e.token(r)
			assertOAuth(t, got, http.StatusUnauthorized, "invalid_client")
			bodies = append(bodies, string(got.GetBody()))
			reads = append(reads, e.store.getsOf("installation-client")-before)
			if n := e.store.getsOf("installation-client-secret") - secrets; n != 0 {
				t.Errorf("%s: %d reads of a secret", c.name, n)
			}
			if rec := e.lastRecord("session.refresh"); rec["status_code"] != c.reason {
				t.Errorf("%s: status_code = %v, want %s", c.name, rec["status_code"], c.reason)
			}
		}
	})
	if len(slices.Compact(bodies)) != 1 || len(slices.Compact(reads)) != 1 {
		t.Errorf("bodies %q, reads %v", bodies, reads)
	}
	if n := e.store.count("replay-guard", ""); n != 0 {
		t.Errorf("refused assertions left %d marks", n)
	}
	recs, err := json.Marshal(e.records())
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 {
		t.Fatal("no log line")
	}
	for _, a := range sent {
		for _, part := range strings.Split(a, ".") {
			if strings.Contains(raw+string(recs), part) {
				t.Errorf("a log line or a record holds a part of an assertion")
			}
		}
	}
}

// An assertion beside a secret or a header is an invalid request, and the assertion is not used up by it.
//
// verifies: REQ-CLIENT-058
func TestAnAssertionWithAnotherMethodIsAnInvalidRequest(t *testing.T) {
	e, k := keyedEnv(t)
	code := keyedCode(e)
	a := k.assertion(e, assertingClient)
	assertOAuth(t, e.token(asserting(withPost(code, confSecret), a)), http.StatusBadRequest, "invalid_request")
	code.ClientSecret = ""
	assertOAuth(t, e.token(asserting(withBasic(code, assertingClient, confSecret), a)), http.StatusBadRequest, "invalid_request")
	code.Authorization = ""
	if r := e.token(asserting(code, a)); r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
}

// An assertion is accepted once: not again, not at another replica, and not when exchange has taken it.
//
// verifies: REQ-CLIENT-056
func TestAnAssertionIsNotAcceptedTwice(t *testing.T) {
	e, k := keyedEnv(t)
	code := keyedCode(e)
	a := k.assertion(e, assertingClient)
	first := e.token(asserting(code, a))
	if first.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", first.GetStatus(), first.GetBody())
	}
	rt := body(t, first)["refresh_token"].(string)
	assertOAuth(t, e.token(asserting(refreshOf(rt), a)), http.StatusUnauthorized, "invalid_client")
	if rec := e.lastRecord("session.refresh"); rec["status_code"] != "client_assertion_replay" {
		t.Errorf("status_code = %v", rec["status_code"])
	}
	second, err := sessiond.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	res, err := second.Token(context.Background(), connect.NewRequest(asserting(refreshOf(rt), a)))
	if err != nil {
		t.Fatal(err)
	}
	assertOAuth(t, res.Msg, http.StatusUnauthorized, "invalid_client")

	// exchange has marked the next one.
	a = k.assertion(e, assertingClient)
	claims, err := jose.ParseSignedCompact(a, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ JTI string }
	if err := json.Unmarshal(claims.UnsafePayloadWithoutVerification(), &c); err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum384([]byte(assertingClient + "\x00" + c.JTI))
	e.store.put("replay-guard", "", "client-assertion/"+hex.EncodeToString(h[:]), &exchangev2alpha1.ReplayGuard{})
	assertOAuth(t, e.token(asserting(refreshOf(rt), a)), http.StatusUnauthorized, "invalid_client")

	// None of it rotated the refresh token or ended the chain.
	if r := e.token(asserting(refreshOf(rt), k.assertion(e, assertingClient))); r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
}

// A store that cannot take the mark is an outage: no token, and no invalid_client that would tell the client its key
// is wrong.
//
// verifies: REQ-CLIENT-056
func TestAStoreThatCannotTakeTheMarkIsAnOutage(t *testing.T) {
	e, k := keyedEnv(t)
	code := keyedCode(e)
	a := k.assertion(e, assertingClient)
	e.store.mu.Lock()
	e.store.failWrites = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	e.store.mu.Unlock()
	_, err := e.client.Token(context.Background(), connect.NewRequest(asserting(code, a)))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("err = %v", err)
	}
	e.store.mu.Lock()
	e.store.failWrites = nil
	e.store.mu.Unlock()
	if r := e.token(asserting(code, a)); r.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
}

// A resource client that declares a key is a server in front at the exchange and nothing else: its assertion, which
// the exchange takes, authenticates it at none of this actor's endpoints (ADR 0097).
//
// verifies: REQ-EXCH-033
func TestTheKeyOfAServerInFrontOpensNoEndpointOfSession(t *testing.T) {
	const front = "front-keyed"
	k := newClientKey(t, "k1")
	e := newEnv(t, func(o *options) {
		o.extra = []*configv2alpha1.InstallationClient{{
			Id: front, Kind: "exchange", Keys: []*configv2alpha1.ClientKey{k.declared(t)}, Requires: []string{testGroup},
			Redirects: []string{confRedirect}, DeviceAuthorization: true,
		}}
	})
	e.store.put("installation-client-secret", "", front, &configv2alpha1.InstallationClientSecret{Client: front, Secret: []byte(confSecret)})

	for _, grant := range []*sessionv2alpha1.TokenRequest{
		{GrantType: "authorization_code", Code: "none.none", RedirectUri: confRedirect, CodeVerifier: newAuthorize().verifier},
		{GrantType: "refresh_token", RefreshToken: "none.none"},
		{GrantType: "urn:ietf:params:oauth:grant-type:device_code", DeviceCode: "none.none"},
	} {
		grant.ClientId = front
		assertOAuth(t, e.token(asserting(grant, k.assertion(e, front))), http.StatusUnauthorized, "invalid_client")
		grant.ClientAssertionType, grant.ClientAssertion = "", ""
		assertOAuth(t, e.token(withPost(grant, confSecret)), http.StatusUnauthorized, "invalid_client")
	}
	rev := &sessionv2alpha1.RevokeRequest{
		Token: "none.none", ClientId: front, ClientAssertionType: clientauth.AssertionType,
		ClientAssertion: k.assertion(e, front),
	}
	assertOAuth(t, e.revoke(rev), http.StatusUnauthorized, "invalid_client")
	device := deviceRequest(front)
	device.ClientAssertionType, device.ClientAssertion = clientauth.AssertionType, k.assertion(e, front)
	assertOAuth(t, e.device(device), http.StatusUnauthorized, "invalid_client")
	if n := e.store.count("replay-guard", ""); n != 0 {
		t.Errorf("refused assertions left %d marks", n)
	}
}

// A spent code presented with an assertion that does not authenticate is evidence of its sender only: the chain that
// the code made goes on (ADR 0021, "A spent code").
//
// verifies: REQ-CLIENT-056
func TestASpentCodeWithABadAssertionEndsNothing(t *testing.T) {
	e, k := keyedEnv(t)
	code := keyedCode(e)
	a := k.assertion(e, assertingClient)
	first := e.token(asserting(code, a))
	rt := body(t, first)["refresh_token"].(string)
	stranger := newClientKey(t, "k1")
	for _, bad := range []string{a, stranger.assertion(e, assertingClient)} {
		assertOAuth(t, e.token(asserting(code, bad)), http.StatusUnauthorized, "invalid_client")
	}
	if r := e.token(asserting(refreshOf(rt), k.assertion(e, assertingClient))); r.GetStatus() != http.StatusOK {
		t.Fatalf("the chain ended: %d %s", r.GetStatus(), r.GetBody())
	}
}
