//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	configv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "github.com/opwerm/sluis/v2/gen/go/sluis/type/v2alpha1"
)

// codeRequest is the token request of the CLI for a code.
func codeRequest(code string, p authorizeParams) *sessionv2alpha1.TokenRequest {
	return &sessionv2alpha1.TokenRequest{
		GrantType: "authorization_code", Code: code, RedirectUri: p.req.GetRedirectUri(),
		CodeVerifier: p.verifier, ClientId: p.req.GetClientId(),
	}
}

// body decodes a JSON body.
func body(t *testing.T, r *typev2alpha1.HttpReply) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.GetBody(), &m); err != nil {
		t.Fatalf("body %q: %v", r.GetBody(), err)
	}
	return m
}

// tokenClaims reads a token of the fake signer: the type and the claims.
func tokenClaims(t *testing.T, token string) (typ string, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := json.Unmarshal(dec(parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	var header struct {
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(dec(parts[0]), &header); err != nil {
		t.Fatal(err)
	}
	return header.Typ, claims
}

func num(m map[string]any, k string) int64 {
	f, _ := m[k].(float64)
	return int64(f)
}

// redeemed signs in and redeems the code; it returns the answer, ready for a test of the tokens.
func (e *env) redeemed() (map[string]any, authorizeParams) {
	e.t.Helper()
	code, p := e.signIn()
	r := e.token(codeRequest(code, p))
	if r.GetStatus() != http.StatusOK {
		e.t.Fatalf("token: %d %s", r.GetStatus(), r.GetBody())
	}
	return body(e.t, r), p
}

// verifies: REQ-SESS-017, REQ-AUTHN-033, REQ-TOKEN-023, REQ-TOKEN-010, REQ-TOKEN-027, REQ-TOKEN-013, REQ-TOKEN-030, REQ-TOKEN-016
func TestTokenCodeGrantIssuesTheTokens(t *testing.T) {
	e := newEnv(t, nil)
	code, p := e.signIn()
	r := e.token(codeRequest(code, p))

	if r.GetStatus() != http.StatusOK {
		t.Fatalf("status %d: %s", r.GetStatus(), r.GetBody())
	}
	if ct := headerOf(r, "Content-Type"); len(ct) != 1 || ct[0] != "application/json" {
		t.Errorf("Content-Type = %v", ct)
	}
	if cc, pr := headerOf(r, "Cache-Control"), headerOf(r, "Pragma"); len(cc) != 1 || cc[0] != "no-store" || len(pr) != 1 || pr[0] != "no-cache" {
		t.Errorf("Cache-Control %v Pragma %v (RFC 6749 section 5.1)", cc, pr)
	}
	b := body(t, r)
	if b["token_type"] != "Bearer" || b["scope"] != "openid" || num(b, "expires_in") != 600 {
		t.Errorf("response = %v", b)
	}
	person := e.store.ids("person", testTenant)[0]

	// The ID token (OpenID Connect Core section 2): the client is the audience, the nonce is the client's own, and the
	// acr is absent because the upstream said none, though the methods show a second factor (0031).
	typ, id := tokenClaims(t, b["id_token"].(string))
	if typ != "JWT" {
		t.Errorf("ID token typ = %q", typ)
	}
	if id["iss"] != testIssuer || id["aud"] != testClient || id["nonce"] != "client-nonce-1" {
		t.Errorf("ID token = %v", id)
	}
	if _, has := id["acr"]; has {
		t.Errorf("an acr was made up: %v", id["acr"])
	}
	if amr, _ := id["amr"].([]any); len(amr) != 3 || amr[2] != "mfa" {
		t.Errorf("amr = %v", id["amr"])
	}
	if num(id, "auth_time") != e.clk.now().Add(-30*time.Second).Unix() {
		t.Errorf("auth_time = %v", id["auth_time"])
	}
	if num(id, "exp")-num(id, "iat") != 600 || num(id, "iat") != e.clk.now().Unix() {
		t.Errorf("iat %v exp %v", id["iat"], id["exp"])
	}
	if g, _ := id["groups"].([]any); len(g) != 1 || g[0] != testGroup {
		t.Errorf("groups = %v", id["groups"])
	}
	// sub is the person's own subject (ADR 0019), and nothing of the upstream account.
	sub, _ := id["sub"].(string)
	if sub != person || strings.Contains(sub, "alice") {
		t.Errorf("sub = %q, want the person's own id %q", sub, person)
	}
	if len(sub) != 26 {
		t.Errorf("sub %q is not 128 bits of base32", sub)
	}

	// The access token (RFC 9068 section 2.2): typ at+jwt, jti, client_id, the same sub and sid, and no nonce.
	typ, at := tokenClaims(t, b["access_token"].(string))
	if typ != "at+jwt" {
		t.Errorf("access token typ = %q", typ)
	}
	for _, k := range []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "sid"} {
		if at[k] == nil {
			t.Errorf("access token lacks %s", k)
		}
	}
	if at["sub"] != sub || at["sid"] != id["sid"] || at["client_id"] != testClient {
		t.Errorf("access token = %v", at)
	}
	if _, has := at["nonce"]; has {
		t.Error("an access token carries a nonce")
	}

	// The refresh token names the chain, and the chain holds a hash of its secret and nothing else of it.
	rt := b["refresh_token"].(string)
	sid, secret, _ := strings.Cut(rt, ".")
	if sid != id["sid"] || len(secret) != 43 {
		t.Fatalf("refresh token %q", rt)
	}
	raw, _, ok := e.store.raw("session-chain", testTenant, sid)
	if !ok {
		t.Fatal("no session chain")
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "alice") {
		t.Error("the chain holds the secret or the account in the clear")
	}
	chain := protoOf(t, raw, &sessionv2alpha1.SessionChain{})
	if len(chain.GetRefreshHash()) != 48 || chain.GetClass() != "human" || chain.GetSubject() != person || chain.GetClientId() != testClient {
		t.Errorf("chain = %v", chain)
	}
	if ttl := e.store.ttls[key("session-chain", testTenant, sid)]; ttl != 12*time.Hour {
		t.Errorf("chain ttl = %v, want the absolute limit", ttl)
	}

	// The code is spent, not deleted, so a replay can be told from a code that never existed.
	raw, _, _ = e.store.raw("auth-code", testTenant, sha384hex(code))
	if ac := protoOf(t, raw, &sessionv2alpha1.AuthCode{}); !ac.GetSpent() || ac.GetSessionId() != sid {
		t.Errorf("AuthCode = %v", ac)
	}

	// Policy decided again with the person's own subject, for the verbs this step needs.
	reqs := e.policy.requests()
	last := reqs[len(reqs)-1]
	if last.GetPerson().GetSubject() != person || last.GetPerson().GetAccounts()[0] != "workforce/alice" ||
		strings.Join(last.GetGrantStoreVerbs(), ",") != "update,create" || strings.Join(last.GetGrantKeyOps(), ",") != "seal" {
		t.Errorf("decision = %v", last)
	}
	// What was signed is what the signer is allowed to sign: types JWT and at+jwt, one per token.
	sr := e.signer.requests()
	if len(sr) != 2 || sr[0].GetTyp() != "JWT" || sr[1].GetTyp() != "at+jwt" {
		t.Errorf("signer requests = %v", sr)
	}
}

func TestTokenIsAudited(t *testing.T) {
	e := newEnv(t, nil)
	b, _ := e.redeemed()
	codes := e.eventCodes()
	if strings.Join(codes, ",") != "session.authorize,session.signin,session.token" {
		t.Fatalf("records = %v", codes)
	}
	raw := string(mustJSON(e.records()[2]))
	for _, secret := range []string{b["access_token"].(string), b["id_token"].(string), b["refresh_token"].(string), "alice", "client-nonce", "client-state"} {
		if strings.Contains(raw, secret) {
			t.Errorf("the record holds a secret: %.20s", secret)
		}
	}
	if !strings.Contains(raw, `"d-2"`) {
		t.Errorf("the record does not name the decision: %s", raw)
	}
}

func TestTokenCodeWorksOnce(t *testing.T) {
	e := newEnv(t, nil)
	code, p := e.signIn()
	first := e.token(codeRequest(code, p))
	if first.GetStatus() != http.StatusOK {
		t.Fatalf("first: %s", first.GetBody())
	}
	rt := body(t, first)["refresh_token"].(string)

	second := e.token(codeRequest(code, p))
	assertOAuth(t, second, http.StatusBadRequest, "invalid_grant")
	// A replayed code revokes what it issued: the refresh token of the first redemption is dead.
	assertOAuth(t, e.token(&sessionv2alpha1.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, ClientId: testClient}),
		http.StatusBadRequest, "invalid_grant")
	if n := e.store.count("session-chain", testTenant); n != 0 {
		t.Errorf("%d chains survive a replayed code", n)
	}
	var reuse bool
	for _, c := range e.eventCodes() {
		if c == "session.chain.end" {
			reuse = true
		}
	}
	if !reuse {
		t.Error("the end of the chain is not recorded")
	}
}

func TestTokenConcurrentRedemptionsMakeOneSession(t *testing.T) {
	e := newEnv(t, nil)
	code, p := e.signIn()
	var wg sync.WaitGroup
	results := make([]int32, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.client.Token(context.Background(), connect.NewRequest(codeRequest(code, p)))
			if err != nil {
				return
			}
			results[i] = res.Msg.GetStatus()
		}()
	}
	wg.Wait()
	ok := 0
	for _, s := range results {
		if s == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d of 8 redemptions succeeded: %v", ok, results)
	}
}

func assertOAuth(t *testing.T, r *typev2alpha1.HttpReply, status int32, code string) map[string]any {
	t.Helper()
	if r.GetStatus() != status {
		t.Fatalf("status %d (%s), want %d %s", r.GetStatus(), r.GetBody(), status, code)
	}
	b := body(t, r)
	if b["error"] != code {
		t.Fatalf("error = %v, want %s", b["error"], code)
	}
	if ct := headerOf(r, "Content-Type"); len(ct) != 1 || ct[0] != "application/json" {
		t.Errorf("Content-Type = %v", ct)
	}
	if cc := headerOf(r, "Cache-Control"); len(cc) != 1 || cc[0] != "no-store" {
		t.Errorf("Cache-Control = %v", cc)
	}
	if (status == http.StatusUnauthorized) != (len(headerOf(r, "WWW-Authenticate")) == 1) {
		t.Errorf("WWW-Authenticate = %v for %d", headerOf(r, "WWW-Authenticate"), status)
	}
	return b
}

func TestTokenChecksThePKCEVerifierTheClientAndTheRedirect(t *testing.T) {
	e := newEnv(t, func(o *options) {
		o.extra = []*configv2alpha1.InstallationClient{{Id: "other-app", Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}}}
	})
	code, p := e.signIn()
	cases := map[string]func(*sessionv2alpha1.TokenRequest){
		"wrong verifier":        func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = strings.Repeat("v", 43) },
		"verifier of the plain": func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = p.req.GetCodeChallenge() },
		"another client":        func(r *sessionv2alpha1.TokenRequest) { r.ClientId = "other-app" },
		"another redirect":      func(r *sessionv2alpha1.TokenRequest) { r.RedirectUri = "http://127.0.0.1:1/callback" },
		"another code":          func(r *sessionv2alpha1.TokenRequest) { r.Code = code + "x" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			req := codeRequest(code, p)
			edit(req)
			assertOAuth(t, e.token(req), http.StatusBadRequest, "invalid_grant")
		})
	}
	// None of those spent the code: the right request still works.
	if r := e.token(codeRequest(code, p)); r.GetStatus() != http.StatusOK {
		t.Fatalf("the code was spent by a refused request: %s", r.GetBody())
	}
}

func TestTokenCodeExpires(t *testing.T) {
	e := newEnv(t, nil)
	code, p := e.signIn()
	e.clk.advance(61 * time.Second)
	assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
	if len(e.signer.requests()) != 0 {
		t.Error("a token was signed for an expired code")
	}
}

// Every refusal of the token endpoint is JSON with an OAuth error code, never cached, and has status 400, or 401 with
// WWW-Authenticate for invalid_client (RFC 6749 section 5.2); a refused request spends nothing.
//
// verifies: REQ-TOKEN-028
func TestTokenRefusesWhatItDoesNotServe(t *testing.T) {
	e := newEnv(t, func(o *options) {
		o.extra = []*configv2alpha1.InstallationClient{{Id: "confidential-app", Kind: "confidential", Redirects: []string{"https://app.example.com/cb"}}}
	})
	code, p := e.signIn()
	type c struct {
		edit   func(*sessionv2alpha1.TokenRequest)
		status int32
		code   string
	}
	cases := map[string]c{
		"unknown client":                      {func(r *sessionv2alpha1.TokenRequest) { r.ClientId = "nobody" }, 401, "invalid_client"},
		"no client":                           {func(r *sessionv2alpha1.TokenRequest) { r.ClientId = "" }, 401, "invalid_client"},
		"confidential client":                 {func(r *sessionv2alpha1.TokenRequest) { r.ClientId = "confidential-app" }, 401, "invalid_client"},
		"REQ-CLIENT-001/public with a secret": {func(r *sessionv2alpha1.TokenRequest) { r.ClientSecret = "x" }, 401, "invalid_client"},
		"REQ-CLIENT-001/public with basic":    {func(r *sessionv2alpha1.TokenRequest) { r.Authorization = "Basic c2x1aXMtY2xpOng=" }, 401, "invalid_client"},
		"no code":                             {func(r *sessionv2alpha1.TokenRequest) { r.Code = "" }, 400, "invalid_request"},
		"no verifier":                         {func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = "" }, 400, "invalid_request"},
		"short verifier":                      {func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = "short" }, 400, "invalid_request"},
		"verifier with space":                 {func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = strings.Repeat("a b", 20) }, 400, "invalid_request"},
		"no redirect":                         {func(r *sessionv2alpha1.TokenRequest) { r.RedirectUri = "" }, 400, "invalid_request"},
		"code with a control":                 {func(r *sessionv2alpha1.TokenRequest) { r.Code = "a\nb" }, 400, "invalid_request"},
		"unsupported grant":                   {func(r *sessionv2alpha1.TokenRequest) { r.GrantType = "password" }, 400, "unsupported_grant_type"},
		"no grant":                            {func(r *sessionv2alpha1.TokenRequest) { r.GrantType = "" }, 400, "unsupported_grant_type"},
		"token exchange":                      {func(r *sessionv2alpha1.TokenRequest) { r.GrantType = "urn:ietf:params:oauth:grant-type:token-exchange" }, 400, "unsupported_grant_type"},
	}
	var bodies []string
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := codeRequest(code, p)
			tc.edit(req)
			r := e.token(req)
			assertOAuth(t, r, tc.status, tc.code)
			if tc.code == "invalid_client" {
				bodies = append(bodies, string(r.GetBody()))
			}
			if strings.Contains(string(r.GetBody()), "nobody") || strings.Contains(string(r.GetBody()), "confidential") {
				t.Error("the answer repeats the request")
			}
		})
	}
	// An unknown client and a client session does not serve look the same.
	for _, b := range bodies {
		if b != bodies[0] {
			t.Errorf("invalid_client bodies differ: %q vs %q", b, bodies[0])
		}
	}
	if r := e.token(codeRequest(code, p)); r.GetStatus() != http.StatusOK {
		t.Fatalf("a refused request spent the code: %s", r.GetBody())
	}
}

func TestTokenPolicyDenies(t *testing.T) {
	deny := func(annotations map[string]string) func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
			// The sign-in (the first question) is allowed; the code exchange is not.
			if isSignInQuestion(r) {
				return allowAll(r), nil
			}
			return &policyv2alpha1.DecideResponse{
				Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-deny", Digest: "digest-1",
				Reasons: []*policyv2alpha1.Reason{{PolicyId: "example-app-fresh-mfa", Annotations: annotations}},
			}, nil
		}
	}
	t.Run("a plain denial", func(t *testing.T) {
		e := newEnv(t, nil)
		e.policy.decide = deny(nil)
		code, p := e.signIn()
		b := assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
		if len(b) != 2 {
			t.Errorf("members = %v", b)
		}
		if len(e.signer.requests()) != 0 || e.store.count("session-chain", testTenant) != 0 {
			t.Error("something was issued for a denial")
		}
	})
	t.Run("a step-up", func(t *testing.T) {
		e := newEnv(t, nil)
		e.policy.decide = deny(map[string]string{"step_up": "acr_values=urn:example:acr:mfa max_age=900 redirect=evil"})
		code, p := e.signIn()
		b := assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "insufficient_user_authentication")
		if b["acr_values"] != "urn:example:acr:mfa" || b["max_age"] != "900" || len(b) != 4 {
			t.Errorf("answer = %v", b)
		}
		// The denial did not spend the code, but a client has to sign in again for the step-up; nothing was issued.
		if e.store.count("session-chain", testTenant) != 0 {
			t.Error("a chain was made")
		}
	})
	t.Run("a held person", func(t *testing.T) {
		e := newEnv(t, nil)
		code, p := e.signIn()
		e.store.putRaw("person-hold", testTenant, e.store.ids("person", testTenant)[0], []byte{1})
		var state string
		e.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
			state = r.GetPerson().GetState()
			return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-held", Digest: "digest-1"}, nil
		}
		assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
		if state != "held" {
			t.Errorf("policy was told the state %q", state)
		}
	})
}

// The audience of an ID token is the client alone: a single string, the client of the request, whatever else the
// request names. A resource indicator is not a parameter of the sign-in or the code exchange (entry refuses it, see
// the entry tests), and the audience is built from the client of the request, never from a request parameter.
//
// verifies: REQ-TOKEN-004
func TestTheAudienceOfAnIDTokenIsTheClientAlone(t *testing.T) {
	e := newEnv(t, nil)
	first, _ := e.redeemed()
	_, id := tokenClaims(t, first["id_token"].(string))
	if id["aud"] != testClient {
		t.Fatalf("aud = %#v, want the client %q alone", id["aud"], testClient)
	}
	if _, resource := id["resource"]; resource {
		t.Error("the ID token carries a resource")
	}
}

// No scope releases personal data yet: an ID token and an access token for openid, profile and email carry no name, no
// e-mail address and nothing of the upstream's claims. This is the negative half of the claim-release matrix and a
// tripwire without a tag: the requirement on releasing personal data only when a scope asks is proved when the
// allow-list that releases the claims under profile and email exists, and the positive rows must then be added here.
func TestNoScopeReleasesPersonalDataYet(t *testing.T) {
	personal := []string{"name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "picture",
		"email", "email_verified", "phone_number", "address", "birthdate", "locale", "zoneinfo", "updated_at", "profile", "website", "gender"}
	for _, scope := range []string{"openid", "openid profile", "openid email", "openid profile email"} {
		t.Run(scope, func(t *testing.T) {
			e := newEnv(t, nil)
			p := newAuthorize()
			p.req.Scope = scope
			a := e.authorize(p.req)
			up := location(t, a)
			cb := e.callback(&sessionv2alpha1.CallbackRequest{Code: "c-scope-0001", State: up.Query().Get("state"), Cookie: cookieValue(t, a)})
			code := location(t, cb).Query().Get("code")
			if code == "" {
				t.Fatalf("no code: %s", location(t, cb))
			}
			tr := e.token(codeRequest(code, p))
			if tr.GetStatus() != http.StatusOK {
				t.Fatalf("token: %d %s", tr.GetStatus(), tr.GetBody())
			}
			for _, name := range []string{"id_token", "access_token"} {
				_, claims := tokenClaims(t, body(t, tr)[name].(string))
				for _, k := range personal {
					if _, ok := claims[k]; ok {
						t.Errorf("%s carries %s under %q", name, k, scope)
					}
				}
				if raw, _ := json.Marshal(claims); strings.Contains(string(raw), "alice") {
					t.Errorf("%s holds the upstream's subject under %q: %s", name, scope, raw)
				}
			}
		})
	}
}

// A machine grant is not served: client_credentials answers unsupported_grant_type and issues nothing, a refresh token
// included. This is a tripwire and carries no tag: the requirement on refresh tokens for machine grants is proved when
// the client-credentials grant or the workload exchange exists, and this test must then give way to a test of it.
func TestClientCredentialsIsNotServedAndIssuesNoRefreshToken(t *testing.T) {
	e := newEnv(t, nil)
	r := e.token(&sessionv2alpha1.TokenRequest{GrantType: "client_credentials", ClientId: testClient})
	b := assertOAuth(t, r, http.StatusBadRequest, "unsupported_grant_type")
	if _, ok := b["refresh_token"]; ok || strings.Contains(string(r.GetBody()), "refresh_token") {
		t.Errorf("a refresh token for a machine grant: %s", r.GetBody())
	}
	if e.store.count("session-chain", testTenant) != 0 {
		t.Error("a chain was made for a machine grant")
	}
}

func allowAll(r *policyv2alpha1.DecideRequest) *policyv2alpha1.DecideResponse {
	verbs, ops := grantCaps(r)
	g := fakeGrant{id: "d-x", tenant: r.GetTenant(), verbs: verbs, ops: ops, expires: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)}
	return &policyv2alpha1.DecideResponse{
		Decision: policyv2alpha1.Decision_ALLOW, DecisionId: "d-x", Digest: "digest-1", GrantNames: []string{testGroup}, SealedGrant: []byte(g.encode()),
	}
}

// A token whose fact the transport refuses is not issued, and the fact is not a lost one: it is not counted
// (REQ-AUDIT-015, REQ-AUDIT-186).
//
// verifies: REQ-AUDIT-015
func TestTokenDependenciesDownFailClosed(t *testing.T) {
	cases := map[string]func(*env){
		"policy": func(e *env) {
			e.policy.decide = func(r *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if isSignInQuestion(r) {
					return allowAll(r), nil
				}
				return nil, connect.NewError(connect.CodeUnavailable, nil)
			}
		},
		"signer": func(e *env) { e.signer.err = connect.NewError(connect.CodeUnavailable, nil) },
		"audit":  func(e *env) { e.transport.err = connect.NewError(connect.CodeUnavailable, nil) },
	}
	for name, down := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			code, p := e.signIn()
			down(e)
			res, err := e.client.Token(context.Background(), connect.NewRequest(codeRequest(code, p)))
			if err == nil {
				t.Fatalf("answered %d %s", res.Msg.GetStatus(), res.Msg.GetBody())
			}
			if connect.CodeOf(err) != connect.CodeUnavailable {
				t.Errorf("code = %v", connect.CodeOf(err))
			}
			if n := e.audit.Lost(); n != 0 {
				t.Errorf("a fact whose operation failed was counted as lost (%d)", n)
			}
		})
	}
}

// verifies: REQ-TOKEN-037
func TestTokenLifetimes(t *testing.T) {
	t.Run("the client's ttl_cap shortens", func(t *testing.T) {
		e := newEnv(t, func(o *options) { o.client.TtlCap = durationpb.New(2 * time.Minute) })
		b, _ := e.redeemed()
		_, at := tokenClaims(t, b["access_token"].(string))
		if num(at, "exp")-num(at, "iat") != 120 || num(b, "expires_in") != 120 {
			t.Errorf("exp-iat = %d, expires_in %d", num(at, "exp")-num(at, "iat"), num(b, "expires_in"))
		}
	})
	t.Run("the end of the session shortens", func(t *testing.T) {
		e := newEnv(t, func(o *options) { o.lifetime.HumanSessionAbsolute = durationpb.New(5 * time.Minute) })
		b, _ := e.redeemed()
		_, at := tokenClaims(t, b["access_token"].(string))
		if got := num(at, "exp") - num(at, "iat"); got != 300 {
			t.Errorf("exp-iat = %d, want the chain's 300", got)
		}
	})
	t.Run("the built-in maximum caps a longer setting", func(t *testing.T) {
		e := newEnv(t, func(o *options) {
			o.lifetime.IdToken, o.lifetime.AccessToken = durationpb.New(9*time.Hour), durationpb.New(9*time.Hour)
		})
		b, _ := e.redeemed()
		_, at := tokenClaims(t, b["access_token"].(string))
		if got := num(at, "exp") - num(at, "iat"); got != 3600 {
			t.Errorf("exp-iat = %d, want 3600", got)
		}
	})
}

// The sub of a token is the person's own subject, the id of the Person item, whatever the tenant and the client, and it is
// the same every time the person signs in (ADR 0019, "Assigning a subject").
func TestSubjectIsThePersonsOwn(t *testing.T) {
	sub := func(e *env) (string, string) {
		b, _ := e.redeemed()
		_, id := tokenClaims(t, b["id_token"].(string))
		return id["sub"].(string), e.store.ids("person", testTenant)[0]
	}
	e := newEnv(t, nil)
	s1, person := sub(e)
	if s1 != person {
		t.Fatalf("sub %q is not the person's own id %q", s1, person)
	}
	e.clk.advance(time.Second)
	s2, _ := sub(e)
	if s1 != s2 {
		t.Errorf("sub changed: %q then %q", s1, s2)
	}
}

// Grants on two things are held; the client requires one of them. Neither token (sign-in or refresh) names a grant of
// the other thing, another scope or another role's thing, and a client that requires nothing gets no groups at all.
// verifies: REQ-TOKEN-033
func TestTokenGroupsAreNarrowedToTheAudience(t *testing.T) {
	held := []string{"dev:example-app:admin", "dev:example-app:user", "dev:other-app:admin", "all:example-app:user", "prod:example-app:admin"}
	want := []string{"dev:example-app:admin", "dev:example-app:user"}
	groupsOf := func(token string) []string {
		_, c := tokenClaims(t, token)
		g, _ := c["groups"].([]any)
		var out []string
		for _, x := range g {
			out = append(out, x.(string))
		}
		return out
	}
	same := func(got []string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	e := newEnv(t, func(o *options) { o.client.Requires = []string{"dev:example-app:user"} })
	e.policy.grantNames = held
	b, _ := e.redeemed()
	for _, tok := range []string{"id_token", "access_token"} {
		if g := groupsOf(b[tok].(string)); !same(g) {
			t.Errorf("%s groups = %v, want %v (the pair dev:example-app, in any role, and nothing else)", tok, g, want)
		}
	}
	// A refresh decides again and narrows again: the held set grows by a grant of another scope on the same app, which stays out.
	e.policy.grantNames = append([]string{"zzz:example-app:user"}, held...)
	e.clk.advance(time.Minute)
	r := e.token(refreshRequest(b["refresh_token"].(string)))
	if r.GetStatus() != http.StatusOK {
		t.Fatalf("refresh: %d %s", r.GetStatus(), r.GetBody())
	}
	rb := body(t, r)
	for _, tok := range []string{"id_token", "access_token"} {
		if g := groupsOf(rb[tok].(string)); !same(g) {
			t.Errorf("refreshed %s groups = %v, want %v", tok, g, want)
		}
	}

	// A client that requires another thing gets that thing's grants only: the same held set, a different token.
	e = newEnv(t, func(o *options) { o.client.Requires = []string{"dev:other-app:admin"} })
	e.policy.grantNames = held
	b, _ = e.redeemed()
	for _, tok := range []string{"id_token", "access_token"} {
		if g := groupsOf(b[tok].(string)); len(g) != 1 || g[0] != "dev:other-app:admin" {
			t.Errorf("%s groups = %v, want only dev:other-app:admin", tok, g)
		}
	}

	// A client that requires nothing gets no groups claim at all.
	e = newEnv(t, func(o *options) { o.client.Requires = nil })
	e.policy.grantNames = held
	b, _ = e.redeemed()
	for _, tok := range []string{"id_token", "access_token"} {
		_, c := tokenClaims(t, b[tok].(string))
		if _, has := c["groups"]; has {
			t.Errorf("%s groups = %v", tok, c["groups"])
		}
	}
}

// The client's groups override adds the things it names, in every scope and role, to the pairs of its requires, and its
// delimiter writes each name of the claim without the colon, in the ID token and the access token, at sign-in and at
// a refresh. The rule is the one exchange applies (kits/go/groupsclaim), held to the shared vectors.
// verifies: REQ-TOKEN-046, REQ-TOKEN-047
func TestTokenGroupsFollowTheOverrideAndTheDelimiterOfTheClient(t *testing.T) {
	held := []string{"dev:example-app:admin", "dev:example-app:user", "dev:example-wiki:viewer", "prod:example-wiki:admin", "dev:example-ci:user"}
	groupsOf := func(token string) string {
		_, c := tokenClaims(t, token)
		g, _ := c["groups"].([]any)
		var out []string
		for _, x := range g {
			out = append(out, x.(string))
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		name      string
		things    []string
		delimiter string
		want      string
	}{
		{"neither", nil, "", "dev:example-app:admin,dev:example-app:user"},
		{"the override", []string{"example-wiki"}, "", "dev:example-app:admin,dev:example-app:user,dev:example-wiki:viewer,prod:example-wiki:admin"},
		{"the delimiter", nil, ".", "dev.example-app.admin,dev.example-app.user"},
		{"both", []string{"example-wiki"}, "/", "dev/example-app/admin,dev/example-app/user,dev/example-wiki/viewer,prod/example-wiki/admin"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, func(o *options) {
				o.client.Requires = []string{"dev:example-app:user"}
				o.client.Groups, o.client.GroupsDelimiter = c.things, c.delimiter
			})
			e.policy.grantNames = held
			b, _ := e.redeemed()
			for _, tok := range []string{"id_token", "access_token"} {
				if got := groupsOf(b[tok].(string)); got != c.want {
					t.Errorf("%s groups = %s, want %s", tok, got, c.want)
				}
			}
			e.clk.advance(time.Minute)
			r := e.token(refreshRequest(b["refresh_token"].(string)))
			if r.GetStatus() != http.StatusOK {
				t.Fatalf("refresh: %d %s", r.GetStatus(), r.GetBody())
			}
			rb := body(t, r)
			for _, tok := range []string{"id_token", "access_token"} {
				if got := groupsOf(rb[tok].(string)); got != c.want {
					t.Errorf("refreshed %s groups = %s, want %s", tok, got, c.want)
				}
			}
		})
	}
}

func TestTokenLosingRedemptionEndsTheWinnersChain(t *testing.T) {
	// Another instance redeems the code between this one's read and its write: this one's conditional update aborts,
	// it finds the code spent, and it ends the chain the winner made. The winner's chain exists by then because the
	// code is spent and the chain is created in one write.
	e := newEnv(t, nil)
	code, p := e.signIn()
	id := sha384hex(code)
	const winner = "winnerwinnerwinnerwinner26"
	var once sync.Once
	e.store.beforeWrite = func(s *fakeStore, _ []*storev2alpha1.Operation) {
		once.Do(func() {
			k := key("auth-code", testTenant, id)
			ac := protoOf(t, s.items[k].value, &sessionv2alpha1.AuthCode{})
			ac.Spent, ac.SessionId = true, winner
			ac.SealedFacts = nil
			raw, _ := proto.Marshal(ac)
			s.items[k] = &storedItem{value: raw, version: s.items[k].version + 1}
			facts, err := e.key.sealForTest("chain", &typev2alpha1.Address{Kind: "session-chain", Tenant: testTenant, Id: winner}, &sessionv2alpha1.SignInFacts{Accounts: []string{"workforce/alice"}})
			if err != nil {
				panic(err)
			}
			chain, _ := proto.Marshal(&sessionv2alpha1.SessionChain{Subject: ac.GetSubject(), ClientId: testClient, Class: "human", SealedFacts: facts})
			s.items[key("session-chain", testTenant, winner)] = &storedItem{value: chain, version: 1}
		})
	}
	assertOAuth(t, e.token(codeRequest(code, p)), http.StatusBadRequest, "invalid_grant")
	if _, _, ok := e.store.raw("session-chain", testTenant, winner); ok {
		t.Fatal("the winner's chain survives the losing redemption")
	}
	if n := e.store.count("session-chain", testTenant); n != 0 {
		t.Errorf("%d chains", n)
	}
}

func TestTokenSpendAndChainAreOneWrite(t *testing.T) {
	e := newEnv(t, nil)
	code, p := e.signIn()
	before := len(e.store.writes)
	if r := e.token(codeRequest(code, p)); r.GetStatus() != http.StatusOK {
		t.Fatalf("token: %s", r.GetBody())
	}
	writes := e.store.writes[before:]
	if len(writes) != 1 || len(writes[0]) != 2 {
		t.Fatalf("%d writes for the redemption, want one batch of two", len(writes))
	}
	if writes[0][0].GetAddress().GetKind() != "auth-code" || writes[0][1].GetAddress().GetKind() != "session-chain" {
		t.Errorf("batch = %v", writes[0])
	}
}

// The ID token's sub is the person's own id, which is the sub exchange gives the person (ADR 0019, ADR 0020).
// verifies: REQ-TOKEN-032, REQ-SUBJ-072
func TestSubIsThePersonsOwnID(t *testing.T) {
	e := newEnv(t, nil)
	b, _ := e.redeemed()
	_, id := tokenClaims(t, b["id_token"].(string))
	if person := e.store.ids("person", testTenant)[0]; id["sub"] != person {
		t.Errorf("sub = %v, want the person's id %s", id["sub"], person)
	}
}

// REQ-KEYS-082: the chain carries the sign-in facts once (0006, "Data keys"), sealed under the chain key of the chain's
// tenant. Session opens that copy at a refresh, and exchange would open it with the same tenant and address.
// verifies: REQ-KEYS-082
func TestChainFactsAreSealedOnceUnderTheTenantsChainKey(t *testing.T) {
	e := newEnv(t, nil)
	b, _ := e.redeemed()
	rt := b["refresh_token"].(string)
	sid, _, _ := strings.Cut(rt, ".")

	e.store.mu.Lock()
	it := e.store.items[key("session-chain", testTenant, sid)]
	e.store.mu.Unlock()
	if it == nil {
		t.Fatal("no chain")
	}
	var chain sessionv2alpha1.SessionChain
	if err := proto.Unmarshal(it.value, &chain); err != nil {
		t.Fatal(err)
	}
	if len(chain.GetSealedFacts()) == 0 {
		t.Fatal("the chain holds no sealed facts")
	}
	// What exchange would open: the chain purpose at the address of the chain in its tenant.
	addr := &typev2alpha1.Address{Kind: "session-chain", Tenant: testTenant, Id: sid}
	pt, err := e.key.openForTest("chain", addr, chain.GetSealedFacts())
	if err != nil {
		t.Fatalf("the chain facts do not open under the tenant's chain key: %v", err)
	}
	var facts sessionv2alpha1.SignInFacts
	if err := proto.Unmarshal(pt, &facts); err != nil || len(facts.GetAccounts()) == 0 {
		t.Fatalf("facts = %v, %v", &facts, err)
	}
	// The cookie key does not open them, nor does another tenant's chain key.
	if _, err := e.key.openForTest("cookie", &typev2alpha1.Address{Kind: "session-chain", Id: sid}, chain.GetSealedFacts()); err == nil {
		t.Error("the cookie key opened the chain facts")
	}
	if _, err := e.key.openForTest("chain", &typev2alpha1.Address{Kind: "session-chain", Tenant: "globex", Id: sid}, chain.GetSealedFacts()); err == nil {
		t.Error("another tenant's chain key opened the chain facts")
	}

	// A refresh opens the facts under the chain key, never under the cookie key, and seals nothing again.
	e.key.reset()
	e.clk.advance(time.Hour)
	if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK {
		t.Fatalf("refresh: %s", r.GetBody())
	}
	calls := e.key.called()
	if !slices.Contains(calls, "open chain") {
		t.Errorf("a refresh did not open the chain key: %v", calls)
	}
	if slices.Contains(calls, "seal chain") {
		t.Errorf("a refresh sealed the chain facts again: %v", calls)
	}
	if slices.Contains(calls, "open cookie") {
		t.Errorf("a refresh opened the chain facts under the cookie key: %v", calls)
	}
}
