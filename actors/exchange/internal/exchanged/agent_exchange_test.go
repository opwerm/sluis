//go:build sluis_test

package exchanged_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/clientauth"
)

// The exchange a server in front of another makes for an agent (ADR 0097, "The second server"). The token is the claim
// set session issues (tests/testdata/token/agent-token-vectors.json, which session's tests hold to a really issued
// token), the session chain is one as session writes it, and the directory is the StoreDirectory that reads it. Policy
// and signer are fakes.

const (
	agentID    = "sluis-cli"      // the agent of the vectors
	frontID    = "example-db"     // the server in front, the vectors' resource client
	behindID   = "example-behind" // the server behind it
	frontURI   = "https://db.example.test/"
	behindURI  = "https://behind.example.test/"
	readScope  = "example.read"
	writeScope = "example.write"
)

type agentWorld struct {
	*env
	t    *testing.T
	keys map[string]*ecdsa.PrivateKey
	jti  int
}

func clientKey(t *testing.T) (*ecdsa.PrivateKey, *configv2alpha1.ClientKey) {
	t.Helper()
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
	return priv, &configv2alpha1.ClientKey{Kid: "k1", Kty: m["kty"], Crv: m["crv"], X: m["x"], Y: m["y"]}
}

func agentsResource(uri string) *configv2alpha1.ClientResource {
	return &configv2alpha1.ClientResource{Uri: uri, Agents: true, Scopes: []*configv2alpha1.ResourceScope{
		{Name: readScope, Text: "Read the example data"},
		{Name: writeScope, Text: "Change the example data", Changes: true},
	}}
}

// server declares a resource client with a key of its own.
func (w *agentWorld) server(id, uri string) {
	priv, key := clientKey(w.t)
	w.keys[id] = priv
	w.declare(&configv2alpha1.InstallationClient{
		Id: id, Kind: "exchange", Requires: []string{"dev:example-app:user"},
		Keys: []*configv2alpha1.ClientKey{key}, Resources: []*configv2alpha1.ClientResource{agentsResource(uri)},
	})
}

func (w *agentWorld) declare(c *configv2alpha1.InstallationClient) {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	w.store.put("installation-client", c.GetId(), c)
}

// redeclare changes the declaration of a client.
func (w *agentWorld) redeclare(id string, change func(*configv2alpha1.InstallationClient)) {
	w.t.Helper()
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	c := &configv2alpha1.InstallationClient{}
	if err := proto.Unmarshal(w.store.items["installation-client//"+id].GetValue(), c); err != nil {
		w.t.Fatal(err)
	}
	change(c)
	w.store.put("installation-client", id, c)
}

// atTenant keeps an item under the tenant, as the kinds of session are kept.
func (w *agentWorld) atTenant(kind, id string, m proto.Message) {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	w.store.put(kind, id, m)
	it := w.store.items[kind+"//"+id]
	it.Address = &typev2alpha1.Address{Kind: kind, Tenant: testTenant, Id: id}
	delete(w.store.items, kind+"//"+id)
	w.store.items[kind+"/"+testTenant+"/"+id] = it
}

func (w *agentWorld) remove(kind, id string) {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	delete(w.store.items, kind+"/"+testTenant+"/"+id)
}

// chain writes the session chain of the agent as session does, changed by change.
func (w *agentWorld) chain(change func(*sessionv2alpha1.SessionChain)) {
	c := &sessionv2alpha1.SessionChain{
		Subject: dirSubject, ClientId: agentID, Class: "agent", Scope: readScope + " " + writeScope,
		EndsAt: timestamppb.New(t0.Add(24 * time.Hour)), RefreshedAt: timestamppb.New(t0.Add(-5 * time.Minute)),
		SealedFacts: []byte("envelope"), Resource: frontURI, ResourceClient: frontID,
		Consent: &sessionv2alpha1.AgentConsent{ConsentedAt: timestamppb.New(t0.Add(-time.Hour)), ChangingScopes: []string{writeScope}},
	}
	if change != nil {
		change(c)
	}
	w.atTenant("session-chain", dirSID, c)
}

func newAgentWorld(t *testing.T, o envOptions) *agentWorld {
	t.Helper()
	o.stored = true
	w := &agentWorld{env: newEnv(t, o), t: t, keys: map[string]*ecdsa.PrivateKey{}}
	facts, err := proto.Marshal(&sessionv2alpha1.SignInFacts{Accounts: []string{"workforce/u-1001"}})
	if err != nil {
		t.Fatal(err)
	}
	w.key.facts = facts
	w.declare(&configv2alpha1.InstallationClient{Id: agentID, Kind: "public", Profile: "native", SessionClass: "agent", DisplayName: "Example agent"})
	w.server(frontID, frontURI)
	w.server(behindID, behindURI)
	w.atTenant("person", dirSubject, &configv2alpha1.InstallationClient{})
	w.chain(nil)
	return w
}

// token is an agent's token as session issues it, with the claims of over in place of its own.
func (w *agentWorld) token(over map[string]any) string {
	w.t.Helper()
	b, err := os.ReadFile("../../../../tests/testdata/token/agent-token-vectors.json")
	if err != nil {
		w.t.Fatal(err)
	}
	var v struct {
		AgentClient    string         `json:"agent_client"`
		ResourceClient string         `json:"resource_client"`
		Claims         map[string]any `json:"claims"`
	}
	if err := json.Unmarshal(b, &v); err != nil || v.AgentClient != agentID || v.ResourceClient != frontID {
		w.t.Fatalf("vectors: %+v %v", v, err)
	}
	claims := maps.Clone(v.Claims)
	maps.Copy(claims, map[string]any{
		"iss": testIssuer, "sub": dirSubject, "sid": dirSID, "jti": "j-agent", "scope": readScope + " " + writeScope,
		"iat": t0.Add(-5 * time.Minute).Unix(), "exp": t0.Add(25 * time.Minute).Unix(), "auth_time": t0.Add(-time.Hour).Unix(),
		"acr": "urn:example:acr:mfa",
	})
	for k, x := range over {
		if x == nil {
			delete(claims, k)
		} else {
			claims[k] = x
		}
	}
	return w.mint(claims)
}

// assertion is a new client assertion of a server.
func (w *agentWorld) assertion(id string) string {
	w.t.Helper()
	w.jti++
	claims, err := json.Marshal(map[string]any{
		"iss": id, "sub": id, "aud": testIssuer, "exp": t0.Unix() + 60, "jti": "a" + strconv.Itoa(w.jti),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return signJWS(w.t, w.keys[id], jose.ES384, "k1", "JWT", claims)
}

// asks is the request of a server for a token for audience, with the subject token.
func (w *agentWorld) asks(server, subject, audience string) *exchangev2alpha1.TokenExchangeRequest {
	return &exchangev2alpha1.TokenExchangeRequest{
		GrantType: grantType, SubjectToken: subject, SubjectTokenType: accessType, Audience: audience,
		ClientAssertionType: clientauth.AssertionType, ClientAssertion: w.assertion(server),
	}
}

func (w *agentWorld) run(change func(*exchangev2alpha1.TokenExchangeRequest)) *typev2alpha1.HttpReply {
	w.t.Helper()
	r := w.asks(frontID, w.token(nil), behindID)
	if change != nil {
		change(r)
	}
	return w.exchange(r)
}

// refused holds a reply to the OAuth error and the audit record to the reason, and that nothing was signed.
func (w *agentWorld) refused(r *typev2alpha1.HttpReply, code, reason string) {
	w.t.Helper()
	failure(w.t, r, code)
	rec := w.lastRecord()
	if got := get(rec, "status_code"); got != reason {
		w.t.Errorf("the record says %v, want %s", got, reason)
	}
	if n := len(w.signer.requests()); n != 0 {
		w.t.Errorf("a refused exchange reached the signer %d times", n)
	}
}

func (w *agentWorld) granted(r *typev2alpha1.HttpReply) (reply, claims map[string]any) {
	w.t.Helper()
	if r.GetStatus() != http.StatusOK {
		w.t.Fatalf("%d %s (%v)", r.GetStatus(), r.GetBody(), get(w.lastRecord(), "status_code"))
	}
	reply = body(w.t, r)
	claims, typ := claimsOf(w.t, reply["access_token"].(string))
	if typ != "at+jwt" {
		w.t.Errorf("typ %q", typ)
	}
	return reply, claims
}

// The token a front gets: the claims, the reply, the two questions to policy and the record.
//
// verifies: REQ-EXCH-033, REQ-EXCH-034, REQ-EXCH-035, REQ-EXCH-036, REQ-EXCH-037, REQ-EXCH-038
func TestAServerInFrontExchangesAnAgentsToken(t *testing.T) {
	w := newAgentWorld(t, envOptions{})
	subject := w.token(nil)
	reply, claims := w.granted(w.exchange(w.asks(frontID, subject, behindID)))

	jti, _ := claims["jti"].(string)
	if jti == "" || jti == "j-agent" {
		t.Errorf("jti %q", jti)
	}
	delete(claims, "jti")
	want := map[string]any{
		"iss": testIssuer, "sub": dirSubject, "aud": behindID, "client_id": frontID, "act": map[string]any{"sub": agentID},
		"scope": readScope + " " + writeScope, "sid": dirSID, "auth_time": t0.Add(-time.Hour).Unix(), "acr": "urn:example:acr:mfa",
		"amr": []string{"pwd", "mfa"}, "groups": []string{"dev:example-app:user"},
		"iat": t0.Unix(), "exp": t0.Unix() + 300,
	}
	got, _ := json.Marshal(claims)
	expected, _ := json.Marshal(want)
	if string(got) != string(expected) {
		t.Errorf("claims\n got %s\nwant %s", got, expected)
	}
	if reply["expires_in"] != float64(300) || reply["scope"] != readScope+" "+writeScope || reply["token_type"] != "Bearer" || reply["refresh_token"] != nil {
		t.Errorf("reply %v", reply)
	}

	reqs := w.policy.requests()
	if len(reqs) != 2 || reqs[0].GetAction() != "token.exchange" || reqs[1].GetAction() != "token.exchange_agent" {
		t.Fatalf("policy was asked %v", reqs)
	}
	for _, q := range reqs {
		if q.GetResource().GetId() != behindID || q.GetRequester().GetId() != frontID || q.GetRequester().GetKind() != "exchange" ||
			q.GetPrincipal().GetId() != dirSubject || q.GetPerson().GetState() != "live" || q.GetContext().GetAcr() != "urn:example:acr:mfa" {
			t.Errorf("question %v", q)
		}
	}

	rec := w.lastRecord()
	sluis, _ := get(rec, "unmapped", "sluis").(map[string]any)
	if get(rec, "metadata", "event_code") != "exchange.token" || sluis["agent"] != agentID ||
		get(sluis, "token", "audience") != behindID || get(sluis, "token", "subject_client") != agentID ||
		get(sluis, "client", "id") != frontID || get(sluis, "client", "method") != "private_key_jwt" ||
		get(sluis, "token", "exchange_decision_id") == nil || get(sluis, "token", "agent_decision_id") == nil {
		t.Errorf("record %v", rec)
	}
	if scopes, _ := json.Marshal(sluis["scopes"]); string(scopes) != `["example.read","example.write"]` {
		t.Errorf("scopes %s", scopes)
	}
	all, _ := json.Marshal(w.transport.records(t))
	for _, secret := range []string{frontURI, behindURI, strings.Split(subject, ".")[1], strings.Split(reply["access_token"].(string), ".")[2]} {
		if strings.Contains(string(all), secret) {
			t.Errorf("a record holds %q", secret)
		}
	}
}

// The token of a front is the one of the shared vectors, which session's and kv's tests refuse.
//
// verifies: REQ-EXCH-038
func TestTheTokenOfAFrontIsTheOneOfTheVectors(t *testing.T) {
	b, err := os.ReadFile("../../../../tests/testdata/token/agent-token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Exchanged map[string]any `json:"exchanged"`
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Exchanged["act"] == nil {
		t.Fatalf("vectors: %v %v", v, err)
	}
	w := newAgentWorld(t, envOptions{})
	form := w.asks(frontID, w.token(nil), behindID)
	form.Scope = readScope
	_, claims := w.granted(w.exchange(form))
	// What differs from token to token and from session to session is not in the vectors.
	for _, name := range []string{"sub", "sid", "jti", "iat", "exp", "auth_time", "acr"} {
		delete(claims, name)
	}
	v.Exchanged["iss"] = testIssuer
	got, _ := json.Marshal(claims)
	want, _ := json.Marshal(v.Exchanged)
	if string(got) != string(want) {
		t.Errorf("claims\n got %s\nwant %s", got, want)
	}
}

// The token lives for the shortest of every limit.
//
// verifies: REQ-EXCH-038
func TestTheLifetimeOfAFrontsToken(t *testing.T) {
	lifetimes := func(l *configv2alpha1.TokenLifetime) func(*agentWorld) {
		return func(w *agentWorld) {
			w.store.mu.Lock()
			defer w.store.mu.Unlock()
			w.store.put("token-lifetime", "default", l)
		}
	}
	for _, c := range []struct {
		name  string
		setup func(*agentWorld)
		over  map[string]any
		want  float64
	}{
		{"300 seconds", func(*agentWorld) {}, nil, 300},
		{"the subject token ends first", func(*agentWorld) {}, map[string]any{"exp": t0.Unix() + 100}, 100},
		{"the session ends first", func(w *agentWorld) {
			w.chain(func(c *sessionv2alpha1.SessionChain) { c.EndsAt = timestamppb.New(t0.Add(50 * time.Second)) })
		}, nil, 50},
		{"the ttl_cap of the behind", func(w *agentWorld) {
			w.redeclare(behindID, func(c *configv2alpha1.InstallationClient) { c.TtlCap = durationpb.New(60 * time.Second) })
		}, nil, 60},
		{"the ttl_cap of a resource used", func(w *agentWorld) {
			w.redeclare(behindID, func(c *configv2alpha1.InstallationClient) { c.Resources[0].TtlCap = durationpb.New(40 * time.Second) })
		}, nil, 40},
		{"the issuer's access lifetime", lifetimes(&configv2alpha1.TokenLifetime{AccessToken: durationpb.New(30 * time.Second)}), nil, 30},
		{"the lifetime of an agent's access token", lifetimes(&configv2alpha1.TokenLifetime{AgentAccessToken: durationpb.New(20 * time.Second)}), nil, 20},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newAgentWorld(t, envOptions{})
			c.setup(w)
			reply, claims := w.granted(w.exchange(w.asks(frontID, w.token(c.over), behindID)))
			if reply["expires_in"] != c.want || claims["exp"].(float64)-claims["iat"].(float64) != c.want {
				t.Errorf("expires_in %v, claims %v, want %v", reply["expires_in"], claims["exp"], c.want)
			}
		})
	}
}

// The token a front got is exchanged by nobody: not by the behind, which is its audience and a server with a key, not by
// the front, and not without credentials.
//
// verifies: REQ-EXCH-034
func TestTheTokenOfAFrontIsNotExchangedAgain(t *testing.T) {
	w := newAgentWorld(t, envOptions{})
	w.server("example-third", "https://third.example.test/")
	reply, _ := w.granted(w.run(nil))
	token := reply["access_token"].(string)
	signed := len(w.signer.requests())
	for name, c := range map[string]struct{ server, reason string }{
		"the behind": {behindID, "delegation"},
		"the front":  {frontID, "delegation"},
	} {
		r := w.exchange(w.asks(c.server, token, "example-third"))
		failure(t, r, "invalid_request")
		if got := get(w.lastRecord(), "status_code"); got != c.reason {
			t.Errorf("%s: %v", name, got)
		}
	}
	bare := &exchangev2alpha1.TokenExchangeRequest{GrantType: grantType, SubjectToken: token, SubjectTokenType: accessType, Audience: "example-third", ClientId: agentID}
	failure(t, w.exchange(bare), "invalid_request")
	if got := get(w.lastRecord(), "status_code"); got != "session_class" {
		t.Errorf("without credentials: %v", got)
	}
	if len(w.signer.requests()) != signed {
		t.Error("signed again")
	}
}

// Who may ask, and with what: the front with its key, for a token that is its own.
//
// verifies: REQ-EXCH-033, REQ-EXCH-034
func TestOnlyTheFrontWithItsKeyExchangesAnAgentsToken(t *testing.T) {
	t.Run("another server in front", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		w.server("example-other", "https://other.example.test/")
		w.refused(w.exchange(w.asks("example-other", w.token(nil), behindID)), "invalid_request", "front")
	})
	t.Run("the front for itself", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		w.refused(w.exchange(w.asks(frontID, w.token(nil), frontID)), "invalid_target", "front_audience")
	})
	t.Run("a secret", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		w.store.put("installation-client-secret", frontID, &configv2alpha1.InstallationClientSecret{Client: frontID, Secret: []byte("example-secret")})
		unauthorized(t, w.run(func(r *exchangev2alpha1.TokenExchangeRequest) {
			r.ClientAssertionType, r.ClientAssertion = "", ""
			r.Authorization = basicHeader(frontID, "example-secret")
		}))
	})
	t.Run("a front that declares no key", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		w.redeclare(frontID, func(c *configv2alpha1.InstallationClient) { c.Keys = nil })
		unauthorized(t, w.run(nil))
	})
	t.Run("an assertion twice", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		r := w.asks(frontID, w.token(nil), behindID)
		w.granted(w.exchange(r))
		unauthorized(t, w.exchange(r))
		if got := get(w.lastRecord(), "status_code"); got != "client_assertion_replay" {
			t.Errorf("reason %v", got)
		}
	})
	t.Run("no credentials", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		for _, id := range []string{"", agentID, frontID} {
			w.refused(w.run(func(r *exchangev2alpha1.TokenExchangeRequest) {
				r.ClientAssertionType, r.ClientAssertion, r.ClientId = "", "", id
			}), "invalid_request", "session_class")
		}
		if len(w.policy.requests()) != 0 {
			t.Error("policy was asked")
		}
	})
	t.Run("a confidential client", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		// A confidential client that is the audience of the token, so that only its kind keeps it out.
		w.refused(w.exchange(authed(w.env, func(r *exchangev2alpha1.TokenExchangeRequest) {
			r.Authorization = basicHeader("example-app", appSecret)
			r.SubjectToken, r.Audience = w.token(map[string]any{"aud": "example-app"}), behindID
		})), "invalid_request", "session_class")
		rec := w.lastRecord()
		if get(rec, "unmapped", "sluis", "agent") != nil || get(rec, "unmapped", "sluis", "token", "subject_client") != nil {
			t.Errorf("the record of a refusal that is today's says more: %v", rec)
		}
	})
	t.Run("a person's token", func(t *testing.T) {
		w := newAgentWorld(t, envOptions{})
		person := w.mint(subjectClaims(map[string]any{"client_id": "native-app", "aud": "native-app"}))
		w.refused(w.exchange(w.asks(frontID, person, behindID)), "unauthorized_client", "client_kind")
		// A token that names the front as its own client is refused before that: a resource client's token is no subject.
		own := w.mint(subjectClaims(map[string]any{"aud": frontID, "client_id": frontID}))
		w.refused(w.exchange(w.asks(frontID, own, behindID)), "invalid_request", "client_kind")
		if len(w.policy.requests()) != 0 || len(w.signer.requests()) != 0 {
			t.Error("policy or signer was asked")
		}
	})
}

// The token is held to the shape of the one session issues to an agent.
//
// verifies: REQ-EXCH-034
func TestTheShapeOfAnAgentsToken(t *testing.T) {
	act := map[string]any{"sub": agentID}
	for name, c := range map[string]struct {
		over   map[string]any
		reason string
	}{
		"no act":                     {map[string]any{"act": nil}, "claims"},
		"no scope":                   {map[string]any{"scope": nil}, "claims"},
		"an act of a null":           {map[string]any{"act": json.RawMessage("null")}, "delegation"},
		"an act that is a word":      {map[string]any{"act": "sluis-cli"}, "delegation"},
		"an act of two members":      {map[string]any{"act": map[string]any{"sub": agentID, "client_id": agentID}}, "delegation"},
		"a nested act":               {map[string]any{"act": map[string]any{"sub": agentID, "act": act}}, "delegation"},
		"an act of another member":   {map[string]any{"act": map[string]any{"client_id": agentID}}, "delegation"},
		"an act of another client":   {map[string]any{"act": map[string]any{"sub": "native-app"}}, "delegation"},
		"a client that is not act's": {map[string]any{"client_id": "native-app"}, "delegation"},
		"no client":                  {map[string]any{"client_id": nil, "act": map[string]any{"sub": ""}}, "delegation"},
		"an empty scope":             {map[string]any{"scope": ""}, "claims"},
		"two spaces in the scope":    {map[string]any{"scope": "example.read  example.write"}, "claims"},
		"a scope twice":              {map[string]any{"scope": "example.read example.read"}, "claims"},
		"a scope that is a list":     {map[string]any{"scope": []string{readScope}}, "claims"},
		"no sid":                     {map[string]any{"sid": nil}, "claims"},
		"no jti":                     {map[string]any{"jti": nil}, "claims"},
		"no sub":                     {map[string]any{"sub": nil}, "claims"},
		"two audiences":              {map[string]any{"aud": []string{frontID, behindID}}, "front"},
		"expired":                    {map[string]any{"exp": t0.Unix() - 1}, "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t, envOptions{})
			w.refused(w.exchange(w.asks(frontID, w.token(c.over), behindID)), "invalid_request", c.reason)
			if len(w.policy.requests()) != 0 {
				t.Error("policy was asked")
			}
		})
	}
}

// The session of the agent is alive, its consent stands, and its person is there and not held.
//
// verifies: REQ-EXCH-035
func TestTheSessionBehindAnAgentsToken(t *testing.T) {
	chain := func(f func(*sessionv2alpha1.SessionChain)) func(*agentWorld) {
		return func(w *agentWorld) { w.chain(f) }
	}
	for name, c := range map[string]struct {
		setup  func(*agentWorld)
		reason string
	}{
		"ended":   {func(w *agentWorld) { w.remove("session-chain", dirSID) }, "session_ended"},
		"expired": {chain(func(c *sessionv2alpha1.SessionChain) { c.EndsAt = timestamppb.New(t0) }), "session_ended"},
		"no end":  {chain(func(c *sessionv2alpha1.SessionChain) { c.EndsAt = nil }), "session_ended"},
		"idled out": {chain(func(c *sessionv2alpha1.SessionChain) {
			c.RefreshedAt = timestamppb.New(t0.Add(-15 * 24 * time.Hour))
		}), "session_ended"},
		"no refresh time":        {chain(func(c *sessionv2alpha1.SessionChain) { c.RefreshedAt = nil }), "session_ended"},
		"a person's chain":       {chain(func(c *sessionv2alpha1.SessionChain) { c.Class = "human" }), "session_class"},
		"a chain of no class":    {chain(func(c *sessionv2alpha1.SessionChain) { c.Class = "" }), "session_class"},
		"another agent's chain":  {chain(func(c *sessionv2alpha1.SessionChain) { c.ClientId = "native-app" }), "person"},
		"another front's chain":  {chain(func(c *sessionv2alpha1.SessionChain) { c.ResourceClient = behindID }), "consent"},
		"no resource":            {chain(func(c *sessionv2alpha1.SessionChain) { c.Resource = "" }), "consent"},
		"no consent":             {chain(func(c *sessionv2alpha1.SessionChain) { c.Consent = nil }), "consent"},
		"consent with no time":   {chain(func(c *sessionv2alpha1.SessionChain) { c.Consent.ConsentedAt = nil }), "consent"},
		"a scope not allowed":    {chain(func(c *sessionv2alpha1.SessionChain) { c.Scope = readScope }), "consent"},
		"another person's chain": {chain(func(c *sessionv2alpha1.SessionChain) { c.Subject = "someoneelsesomeoneelse26" }), "person"},
		"no person":              {func(w *agentWorld) { w.remove("person", dirSubject) }, "person"},
		// The chain is of a person who exists, and the token names another.
		"the chain of a known other": {func(w *agentWorld) {
			const other = "someoneelsesomeoneelse26"
			w.atTenant("person", other, &configv2alpha1.InstallationClient{})
			w.chain(func(c *sessionv2alpha1.SessionChain) { c.Subject = other })
		}, "person"},
		"held": {func(w *agentWorld) {
			w.atTenant("person-hold", dirSubject, &configv2alpha1.InstallationClient{})
		}, "held"},
		"the resource is gone from the front": {func(w *agentWorld) {
			w.redeclare(frontID, func(c *configv2alpha1.InstallationClient) { c.Resources[0].Uri = "https://moved.example.test/" })
		}, "consent"},
		"the resource takes no agents now": {func(w *agentWorld) {
			w.redeclare(frontID, func(c *configv2alpha1.InstallationClient) { c.Resources[0].Agents = false })
		}, "consent"},
		"the agent is not declared": {func(w *agentWorld) {
			w.store.mu.Lock()
			defer w.store.mu.Unlock()
			delete(w.store.items, "installation-client//"+agentID)
		}, "client"},
		"the agent is no agent now": {func(w *agentWorld) {
			w.redeclare(agentID, func(c *configv2alpha1.InstallationClient) { c.SessionClass = "" })
		}, "session_class"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t, envOptions{})
			c.setup(w)
			w.refused(w.run(nil), "invalid_request", c.reason)
			if len(w.policy.requests()) != 0 {
				t.Error("policy was asked")
			}
		})
	}
}

// The scopes of the new token.
//
// verifies: REQ-EXCH-037
func TestTheScopesOfAFrontsToken(t *testing.T) {
	behind := func(f func(*configv2alpha1.ClientResource)) func(*agentWorld) {
		return func(w *agentWorld) {
			w.redeclare(behindID, func(c *configv2alpha1.InstallationClient) { f(c.Resources[0]) })
		}
	}
	front := func(f func(*configv2alpha1.ClientResource)) func(*agentWorld) {
		return func(w *agentWorld) {
			w.redeclare(frontID, func(c *configv2alpha1.InstallationClient) { f(c.Resources[0]) })
		}
	}
	// without makes policy refuse whatever requires the grant.
	without := func(grant string) func(*agentWorld) {
		return func(w *agentWorld) {
			ok := allow("dev:example-app:user")
			w.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				res, err := ok(q)
				if slices.Contains(q.GetClient().GetRequires(), grant) {
					res.Decision = policyv2alpha1.Decision_DENY
				}
				return res, err
			}
		}
	}
	both := readScope + " " + writeScope
	for name, c := range map[string]struct {
		setup []func(*agentWorld)
		ask   string
		want  string // empty: invalid_scope
	}{
		"all":                          {want: both},
		"a narrower request":           {ask: writeScope, want: writeScope},
		"in the order of the token":    {ask: writeScope + " " + readScope, want: both},
		"a wider request":              {ask: readScope + " example.admin"},
		"a request of spaces":          {ask: " "},
		"unknown at the behind":        {setup: []func(*agentWorld){behind(func(r *configv2alpha1.ClientResource) { r.Scopes = r.Scopes[:1] })}, want: readScope},
		"none at the behind":           {setup: []func(*agentWorld){behind(func(r *configv2alpha1.ClientResource) { r.Scopes = nil })}},
		"gone at the front":            {setup: []func(*agentWorld){front(func(r *configv2alpha1.ClientResource) { r.Scopes = r.Scopes[1:] })}, want: writeScope},
		"newly changing behind":        {setup: []func(*agentWorld){behind(func(r *configv2alpha1.ClientResource) { r.Scopes[0].Changes = true })}, want: writeScope},
		"newly changing at front":      {setup: []func(*agentWorld){front(func(r *configv2alpha1.ClientResource) { r.Scopes[0].Changes = true })}, want: writeScope},
		"not told of the change":       {setup: []func(*agentWorld){func(w *agentWorld) { w.chain(func(c *sessionv2alpha1.SessionChain) { c.Consent.ChangingScopes = nil }) }}, want: readScope},
		"the scope's requires lost":    {setup: []func(*agentWorld){behind(func(r *configv2alpha1.ClientResource) { r.Scopes[1].Requires = []string{"dev:example-app:admin"} }), without("dev:example-app:admin")}, want: readScope},
		"the scope's requires held":    {setup: []func(*agentWorld){behind(func(r *configv2alpha1.ClientResource) { r.Scopes[1].Requires = []string{"dev:example-app:admin"} })}, want: both},
		"the resource's requires lost": {setup: []func(*agentWorld){behind(func(r *configv2alpha1.ClientResource) { r.Requires = []string{"dev:example-app:admin"} }), without("dev:example-app:admin")}},
		"one of two resources refuses": {setup: []func(*agentWorld){func(w *agentWorld) {
			w.redeclare(behindID, func(c *configv2alpha1.InstallationClient) {
				second := agentsResource("https://behind.example.test/second")
				second.Scopes = second.Scopes[:1]
				second.Requires = []string{"dev:example-app:admin"}
				c.Resources = append(c.Resources, second)
			})
		}, without("dev:example-app:admin")}, want: writeScope},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t, envOptions{})
			for _, f := range c.setup {
				f(w)
			}
			r := w.run(func(r *exchangev2alpha1.TokenExchangeRequest) { r.Scope = c.ask })
			if c.want == "" {
				w.refused(r, "invalid_scope", "scope")
				return
			}
			reply, claims := w.granted(r)
			if reply["scope"] != c.want || claims["scope"] != c.want {
				t.Errorf("scope %v / %v, want %q", reply["scope"], claims["scope"], c.want)
			}
		})
	}
}

// A scope a request asks for is checked against the token before the audience is read, so the answer says nothing of it.
//
// verifies: REQ-EXCH-037
func TestAWiderScopeIsRefusedWhateverTheAudience(t *testing.T) {
	w := newAgentWorld(t, envOptions{})
	for _, audience := range []string{behindID, "no-such-client"} {
		w.refused(w.exchange(func() *exchangev2alpha1.TokenExchangeRequest {
			r := w.asks(frontID, w.token(nil), audience)
			r.Scope = "example.admin"
			return r
		}()), "invalid_scope", "scope")
	}
}

// What is asked for as audience is a resource client that takes agents, and policy names the pair. Every refusal that
// depends on the audience is one answer, after the same calls.
//
// verifies: REQ-EXCH-036
func TestTheBehindOfAFront(t *testing.T) {
	deny := func(action string) func(*agentWorld) {
		return func(w *agentWorld) {
			ok := allow("dev:example-app:user")
			w.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				res, err := ok(q)
				if q.GetAction() == action {
					res.Decision, res.DecisionId = policyv2alpha1.Decision_DENY, "denied-"+action
				}
				return res, err
			}
		}
	}
	var answer string
	for _, c := range []struct {
		name     string
		audience string
		setup    func(*agentWorld)
		reason   string
	}{
		{"unknown", "no-such-client", nil, "audience"},
		{"a sign-in client", "native-app", nil, "sign_in_client"},
		{"a confidential client", "example-app", nil, "no_agents"},
		{"a resource client with no resource", "machine-app", nil, "no_agents"},
		{"a resource client whose resource takes no agents", behindID, func(w *agentWorld) {
			w.redeclare(behindID, func(c *configv2alpha1.InstallationClient) { c.Resources[0].Agents = false })
		}, "no_agents"},
		{"no rule for the pair", behindID, deny("token.exchange_agent"), "policy_agent"},
		{"the person may not", behindID, deny("token.exchange"), "policy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newAgentWorld(t, envOptions{})
			if c.setup != nil {
				c.setup(w)
			}
			r := w.exchange(w.asks(frontID, w.token(nil), c.audience))
			w.refused(r, "invalid_target", c.reason)
			if n := len(w.policy.requests()); n != 2 {
				t.Errorf("policy was asked %d times", n)
			}
			if answer == "" {
				answer = string(r.GetBody())
			}
			if string(r.GetBody()) != answer {
				t.Errorf("answer %s, want %s", r.GetBody(), answer)
			}
			// The record names the decision that refused.
			if denied := map[string]string{"policy_agent": "denied-token.exchange_agent", "policy": "denied-token.exchange"}[c.reason]; denied != "" && get(w.lastRecord(), "policy", "uid") != denied {
				t.Errorf("record %v", w.lastRecord())
			}
		})
	}
}

// A dependency that does not answer ends in no token.
//
// verifies: REQ-EXCH-035, REQ-EXCH-036
func TestAFrontGetsNoTokenWithoutADependency(t *testing.T) {
	down := func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, context.DeadlineExceeded)
	}
	for name, c := range map[string]func(*agentWorld){
		"policy": func(w *agentWorld) { w.policy.decide = down },
		"policy on the scope": func(w *agentWorld) {
			w.redeclare(behindID, func(c *configv2alpha1.InstallationClient) {
				c.Resources[0].Requires = []string{"dev:example-app:admin"}
			})
			ok := allow("dev:example-app:user")
			w.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if slices.Contains(q.GetClient().GetRequires(), "dev:example-app:admin") {
					return down(q)
				}
				return ok(q)
			}
		},
		"store@": func(w *agentWorld) { w.store.fail = true },
		"key@":   func(w *agentWorld) { w.key.openDown = true },
		"signer": func(w *agentWorld) { w.signer.fail = true },
		"audit":  func(w *agentWorld) { w.transport.fail = true },
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t, envOptions{})
			r := w.asks(frontID, w.token(nil), behindID)
			c(w)
			res, err := w.client.Token(context.Background(), connect.NewRequest(r))
			if connect.CodeOf(err) != connect.CodeUnavailable {
				t.Errorf("%v %v", res, err)
			}
		})
	}
}

// What a front may not send is refused as for every other caller.
//
// verifies: REQ-EXCH-034
func TestAFrontSendsNoActorTokenAndNoResource(t *testing.T) {
	w := newAgentWorld(t, envOptions{})
	w.refused(w.run(func(r *exchangev2alpha1.TokenExchangeRequest) { r.ActorToken, r.ActorTokenType = "x", accessType }), "invalid_request", "actor_token")
	w.refused(w.run(func(r *exchangev2alpha1.TokenExchangeRequest) { r.Resource = behindURI }), "invalid_target", "resource")
	w.refused(w.run(func(r *exchangev2alpha1.TokenExchangeRequest) { r.Scope = strings.Repeat("a", 2000) }), "invalid_scope", "scope")
}
