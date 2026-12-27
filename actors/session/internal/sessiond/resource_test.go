//go:build sluis_test

package sessiond_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
)

const (
	rsClient   = "example-db"
	rsURI      = "https://db.example.test/"
	rsAdminURI = "https://db.example.test/admin"
	rsGroup    = "dev:other-app:user"
	rsAdmin    = "prod:example-app:admin"
)

// resourceClient is a resource client with two resources; the second requires a grant of its own.
func resourceClient() *configv2alpha1.InstallationClient {
	return &configv2alpha1.InstallationClient{
		Id: rsClient, Kind: "exchange", Requires: []string{rsGroup},
		Resources: []*configv2alpha1.ClientResource{
			{Uri: rsURI, DisplayName: "Example database"},
			{Uri: rsAdminURI, DisplayName: "Example database, production", Requires: []string{rsAdmin}},
		},
	}
}

// resourceEnv is an installation with the resource client, and a person who holds a grant of each of the two clients.
func resourceEnv(t *testing.T, mutate func(o *options, rs *configv2alpha1.InstallationClient)) *env {
	t.Helper()
	e := newEnv(t, func(o *options) {
		o.client.DeviceAuthorization = true
		rs := resourceClient()
		o.extra = []*configv2alpha1.InstallationClient{rs}
		if mutate != nil {
			mutate(o, rs)
		}
	})
	e.policy.grantNames = []string{testGroup, rsGroup}
	return e
}

// authorizeFor is an authorization request that names these resources.
func authorizeFor(resources ...string) authorizeParams {
	p := newAuthorize()
	p.req.Resource = resources
	return p
}

// signInFor runs authorize and callback for a resource and returns the code.
func (e *env) signInFor(resources ...string) (string, authorizeParams) {
	e.t.Helper()
	b := &browser{e: e}
	return b.signIn(func(r *sessionv2alpha1.AuthorizeRequest) { r.Resource = resources })
}

// tokensFor signs in for a resource and redeems the code.
func (e *env) tokensFor(resources ...string) map[string]any {
	e.t.Helper()
	code, p := e.signInFor(resources...)
	_, all := e.redeem(code, p)
	return all
}

func claimsOf(t *testing.T, all map[string]any, name string) map[string]any {
	t.Helper()
	_, c := tokenClaims(t, all[name].(string))
	return c
}

func groupsClaimed(c map[string]any) []string {
	g, _ := c["groups"].([]any)
	var out []string
	for _, x := range g {
		out = append(out, x.(string))
	}
	return out
}

func (e *env) refreshFor(rt string, resources ...string) map[string]any {
	e.t.Helper()
	r := refreshRequest(rt)
	r.Resource = resources
	a := e.token(r)
	if a.GetStatus() != http.StatusOK {
		e.t.Fatalf("refresh: %d %s", a.GetStatus(), a.GetBody())
	}
	return body(e.t, a)
}

// The access token of a resource is for the resource client and names the client that asked; its groups are narrowed to
// the resource client as at an exchange. The ID token is what it is without a resource, and no claim of either holds the
// URI. A refresh issues the same pair, with the parameter left out or repeated.
//
// verifies: REQ-CLIENT-024, REQ-TOKEN-005, REQ-TOKEN-004, REQ-ISO-029
func TestAResourceTokenIsForTheResourceClient(t *testing.T) {
	e := resourceEnv(t, nil)
	check := func(step string, all map[string]any) {
		t.Helper()
		at, id := claimsOf(t, all, "access_token"), claimsOf(t, all, "id_token")
		if at["aud"] != rsClient || at["client_id"] != testClient {
			t.Errorf("%s: aud %#v, client_id %#v", step, at["aud"], at["client_id"])
		}
		if id["aud"] != testClient {
			t.Errorf("%s: the ID token's aud is %#v", step, id["aud"])
		}
		if got := groupsClaimed(at); !slices.Equal(got, []string{rsGroup}) {
			t.Errorf("%s: the access token's groups are %v", step, got)
		}
		if got := groupsClaimed(id); !slices.Equal(got, []string{testGroup, rsGroup}) && !slices.Equal(got, []string{testGroup}) {
			t.Errorf("%s: the ID token's groups are %v", step, got)
		}
		for _, c := range []map[string]any{at, id} {
			if strings.Contains(string(mustJSON(c)), "db.example.test") {
				t.Errorf("%s: a claim holds the URI: %v", step, c)
			}
		}
	}
	first := e.tokensFor(rsURI)
	check("code", first)

	chains := e.store.ids("session-chain", testTenant)
	raw, _, _ := e.store.raw("session-chain", testTenant, chains[0])
	chain := protoOf(t, raw, &sessionv2alpha1.SessionChain{})
	if chain.GetResource() != rsURI || chain.GetResourceClient() != rsClient {
		t.Errorf("the chain records %q and %q", chain.GetResource(), chain.GetResourceClient())
	}

	second := e.refreshFor(first["refresh_token"].(string))
	check("refresh", second)
	check("refresh with the parameter", e.refreshFor(second["refresh_token"].(string), rsURI))

	for _, action := range []string{"session.token", "session.refresh"} {
		rec := string(mustJSON(e.lastRecord(action)))
		if !strings.Contains(rec, rsClient) || strings.Contains(rec, "db.example.test") {
			t.Errorf("%s names the audience and never the URI: %s", action, rec)
		}
	}
}

// Without a resource nothing changes: the access token is for the client itself.
func TestASignInWithoutAResourceHasTheClientAsItsAudience(t *testing.T) {
	e := resourceEnv(t, nil)
	all := e.tokensFor()
	if at := claimsOf(t, all, "access_token"); at["aud"] != testClient {
		t.Errorf("aud = %#v", at["aud"])
	}
	for _, q := range e.policy.requests() {
		if q.GetAction() != "token.issue" {
			t.Errorf("policy was asked %s", q.GetAction())
		}
	}
}

// The access token lives for the shortest of the issuer's lifetime and the caps of the asking client, the resource
// client and the resource. The ID token is not held by the caps of the resource.
//
// verifies: REQ-TOKEN-051
func TestTheLifetimeOfAResourceTokenIsTheShortest(t *testing.T) {
	minutes := func(n int) *durationpb.Duration {
		if n == 0 {
			return nil
		}
		return durationpb.New(time.Duration(n) * time.Minute)
	}
	for _, c := range []struct {
		name                             string
		client, rsClient, resource, want int
		id                               int
	}{
		{"the issuer's", 0, 0, 0, 10, 10},
		{"the asking client's", 4, 6, 7, 4, 4},
		{"the resource client's", 8, 5, 6, 5, 8},
		{"the resource's", 8, 7, 3, 3, 8},
		{"a cap above the lifetime adds nothing", 0, 30, 45, 10, 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := resourceEnv(t, func(o *options, rs *configv2alpha1.InstallationClient) {
				o.client.TtlCap, rs.TtlCap, rs.Resources[0].TtlCap = minutes(c.client), minutes(c.rsClient), minutes(c.resource)
			})
			all := e.tokensFor(rsURI)
			lives := func(claims map[string]any) int64 { return (num(claims, "exp") - num(claims, "iat")) / 60 }
			if got := lives(claimsOf(t, all, "access_token")); got != int64(c.want) {
				t.Errorf("the access token lives %d minutes, want %d", got, c.want)
			}
			if got := lives(claimsOf(t, all, "id_token")); got != int64(c.id) {
				t.Errorf("the ID token lives %d minutes, want %d", got, c.id)
			}
			if got := all["expires_in"].(float64); got != float64(c.want*60) {
				t.Errorf("expires_in = %v", got)
			}
			next := e.refreshFor(all["refresh_token"].(string))
			if got := lives(claimsOf(t, next, "access_token")); got != int64(c.want) {
				t.Errorf("after a refresh it lives %d minutes, want %d", got, c.want)
			}
		})
	}
}

// badResources are the values that name no one declared resource.
var badResources = map[string][]string{
	"several":             {rsURI, rsAdminURI},
	"the same one twice":  {rsURI, rsURI},
	"empty":               {""},
	"relative":            {"/db"},
	"a fragment":          {rsURI + "#x"},
	"not declared":        {"https://other.example.test/"},
	"not byte for byte":   {"https://db.example.test"},
	"another letter case": {"https://DB.example.test/"},
	"a client's id":       {rsClient},
	"too long":            {rsURI + strings.Repeat("a", 300)},
}

// An authorization request that does not name one declared resource goes back to the client with invalid_target, with
// no cookie and nothing sent upstream; a device authorization is answered so.
//
// verifies: REQ-TOKEN-021, REQ-CLIENT-024
func TestAResourceThatIsNotDeclaredIsInvalidTarget(t *testing.T) {
	e := resourceEnv(t, nil)
	for name, values := range badResources {
		t.Run(name, func(t *testing.T) {
			r := e.authorize(authorizeFor(values...).req)
			u := location(t, r)
			if u.Host == "idp.example.test" || u.Query().Get("error") != "invalid_target" || u.Query().Get("code") != "" {
				t.Fatalf("redirect %s", u)
			}
			if cookieValue(t, r) != "" {
				t.Error("a sign-in cookie was set")
			}
			d := deviceRequest(testClient)
			d.Resource = values
			assertOAuth(t, e.device(d), http.StatusBadRequest, "invalid_target")
		})
	}
	if n := len(e.store.ids("device-code", "")); n != 0 {
		t.Errorf("%d device authorizations were stored", n)
	}
}

// Only a client of the kind exchange declares resources: another kind's list, which store@ refuses at load, names none.
func TestOnlyAResourceClientDeclaresAResource(t *testing.T) {
	e := resourceEnv(t, func(_ *options, rs *configv2alpha1.InstallationClient) { rs.Kind = "public" })
	u := location(t, e.authorize(authorizeFor(rsURI).req))
	if u.Query().Get("error") != "invalid_target" {
		t.Fatalf("redirect %s", u)
	}
}

// At the token endpoint the parameter is left out or is the one of the code and of the chain. Anything else is
// invalid_target, and it spends neither the code nor the refresh token.
//
// verifies: REQ-TOKEN-021, REQ-CLIENT-025
func TestTheTokenRequestMayNotChangeTheResource(t *testing.T) {
	e := resourceEnv(t, nil)
	wrong := [][]string{{rsAdminURI}, {""}, {rsURI, rsURI}, {rsURI, rsAdminURI}, {"https://other.example.test/"}}

	code, p := e.signInFor(rsURI)
	for _, values := range wrong {
		r := codeRequest(code, p)
		r.Resource = values
		assertOAuth(t, e.token(r), http.StatusBadRequest, "invalid_target")
	}
	r := codeRequest(code, p)
	r.Resource = []string{rsURI}
	answer := e.token(r)
	if answer.GetStatus() != http.StatusOK {
		t.Fatalf("the code with its resource: %s", answer.GetBody())
	}
	rt := body(t, answer)["refresh_token"].(string)
	for _, values := range wrong {
		q := refreshRequest(rt)
		q.Resource = values
		assertOAuth(t, e.token(q), http.StatusBadRequest, "invalid_target")
	}
	e.refreshFor(rt)

	// A sign-in without a resource gets none later.
	code, p = e.signInFor()
	r = codeRequest(code, p)
	r.Resource = []string{rsURI}
	assertOAuth(t, e.token(r), http.StatusBadRequest, "invalid_target")
	_, all := e.redeem(code, p)
	q := refreshRequest(all["refresh_token"].(string))
	q.Resource = []string{rsURI}
	assertOAuth(t, e.token(q), http.StatusBadRequest, "invalid_target")
}

// Every refresh checks the declaration, the entitlement and policy again. A refusal ends no chain: the same refresh
// token is served again once the cause is gone.
//
// verifies: REQ-CLIENT-025
func TestARefreshChecksTheResourceAgain(t *testing.T) {
	e := resourceEnv(t, nil)
	rt := e.tokensFor(rsURI)["refresh_token"].(string)
	declare := func(c *configv2alpha1.InstallationClient) {
		e.store.put("installation-client", "", c.GetId(), c)
		e.clk.advance(2 * time.Minute) // past what session keeps of the configuration
	}

	removed := resourceClient()
	removed.Resources = nil
	declare(removed)
	assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_target")

	// The URI declared by another client is another audience than the one the person signed in to.
	moved := resourceClient()
	moved.Id = "other-db"
	declare(moved)
	assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_target")
	moved.Resources = nil
	declare(moved)
	declare(resourceClient())

	e.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		if q.GetClient().GetId() == rsClient {
			return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
		}
		return allowAll(q), nil
	}
	b := assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")
	if strings.Contains(string(mustJSON(b)), rsClient) {
		t.Errorf("the answer names the resource client: %v", b)
	}
	if rec := string(mustJSON(e.lastRecord("session.refresh"))); !strings.Contains(rec, "resource_denied") {
		t.Errorf("the record lacks the reason: %s", rec)
	}

	e.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		if q.GetClient().GetId() == rsClient {
			return stepUp(q)
		}
		return allowAll(q), nil
	}
	assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "insufficient_user_authentication")

	e.policy.decide = nil
	all := e.refreshFor(rt)
	if at := claimsOf(t, all, "access_token"); at["aud"] != rsClient {
		t.Errorf("aud = %#v", at["aud"])
	}
}

// policy is asked about the client that asks as for any token, then about the pair as at an exchange: the resource
// client with what it requires, and with what the resource requires, each with the asking client as the requester.
func TestPolicyDecidesOnThePair(t *testing.T) {
	e := resourceEnv(t, nil)
	e.policy.grantNames = []string{testGroup, rsGroup, rsAdmin}
	code, p := e.signInFor(rsAdminURI)
	before := len(e.policy.requests())
	e.redeem(code, p)
	got := e.policy.requests()[before:]
	want := []struct {
		action, client, requester string
		requires                  []string
	}{
		{"token.issue", testClient, "", []string{testGroup}},
		{"token.exchange", rsClient, testClient, []string{rsGroup}},
		{"token.exchange", rsClient, testClient, []string{rsAdmin}},
	}
	if len(got) != len(want) {
		t.Fatalf("%d questions, want %d: %v", len(got), len(want), got)
	}
	for i, w := range want {
		q := got[i]
		if q.GetAction() != w.action || q.GetClient().GetId() != w.client || q.GetResource().GetId() != w.client ||
			q.GetRequester().GetId() != w.requester || !slices.Equal(q.GetClient().GetRequires(), w.requires) {
			t.Errorf("question %d = %v", i, q)
		}
		if i > 0 && (len(q.GetGrantStoreVerbs()) != 0 || len(q.GetGrantKeyOps()) != 0) {
			t.Errorf("question %d asks for a grant: %v", i, q)
		}
	}
}

// A person who is not allowed the resource gets no code, and the client is told what it is told for any refusal; the
// reason is in the record.
//
// verifies: REQ-CLIENT-024
func TestAPersonWithoutTheEntitlementGetsNoCode(t *testing.T) {
	for name, denied := range map[string]func(*policyv2alpha1.DecideRequest) bool{
		"the resource client": func(q *policyv2alpha1.DecideRequest) bool { return q.GetClient().GetId() == rsClient },
		"the resource": func(q *policyv2alpha1.DecideRequest) bool {
			return slices.Contains(q.GetClient().GetRequires(), rsAdmin)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := resourceEnv(t, nil)
			e.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				if denied(q) {
					return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1"}, nil
				}
				return allowAll(q), nil
			}
			b := &browser{e: e}
			_, a, _ := b.ask(func(r *sessionv2alpha1.AuthorizeRequest) { r.Resource = []string{rsAdminURI} })
			u := location(t, b.back(a))
			if u.Query().Get("error") != "access_denied" || u.Query().Get("code") != "" {
				t.Fatalf("redirect %s", u)
			}
			if d := u.Query().Get("error_description"); strings.Contains(d, "resource") || strings.Contains(d, rsClient) {
				t.Errorf("the description tells why: %q", d)
			}
			if rec := string(mustJSON(e.lastRecord("session.signin"))); !strings.Contains(rec, "resource_denied") {
				t.Errorf("the record lacks the reason: %s", rec)
			}
		})
	}
}

// A browser that is signed in is admitted for a resource without the upstream, with prompt=none too, and the gates
// apply: a step-up rule on the resource client refuses the silent request and sends the other one upstream.
func TestSingleSignOnWithAResource(t *testing.T) {
	e := resourceEnv(t, nil)
	b := &browser{e: e}
	b.signIn()
	ask := func(prompt string) (bool, map[string]string, authorizeParams) {
		t.Helper()
		up, r, p := b.ask(func(r *sessionv2alpha1.AuthorizeRequest) { r.Resource, r.Prompt = []string{rsURI}, prompt })
		q := location(t, r).Query()
		return up, map[string]string{"code": q.Get("code"), "error": q.Get("error")}, p
	}
	for _, prompt := range []string{"", "none"} {
		up, q, p := ask(prompt)
		if up || q["code"] == "" {
			t.Fatalf("prompt %q: upstream %v, %v", prompt, up, q)
		}
		_, all := e.redeem(q["code"], p)
		if at := claimsOf(t, all, "access_token"); at["aud"] != rsClient {
			t.Errorf("aud = %#v", at["aud"])
		}
	}
	e.policy.decide = func(q *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		if q.GetClient().GetId() == rsClient {
			return stepUp(q)
		}
		return allowAll(q), nil
	}
	if up, q, _ := ask("none"); up || q["code"] != "" || q["error"] != "login_required" {
		t.Errorf("prompt=none: upstream %v, %v", up, q)
	}
	if up, _, _ := ask(""); !up {
		t.Error("a step-up on the resource client did not ask the upstream")
	}
}

// A device that names a resource shows it to the person who approves, and gets a token for the resource client.
func TestADeviceFlowWithAResource(t *testing.T) {
	e := resourceEnv(t, func(o *options, _ *configv2alpha1.InstallationClient) {
		o.boundary.DeviceVerificationClient = testClient
	})
	e.mfa("alice", 30*time.Second)
	req := deviceRequest(testClient)
	req.Resource = []string{rsURI}
	a := body(t, e.device(req))
	dcode, ucode := a["device_code"].(string), a["user_code"].(string)
	p := e.signedIn()
	r := p.lookup(ucode)
	e.wantPage(r, http.StatusOK, "device-confirm")
	if want := `data-sluis-field="resource">Example database (` + rsURI + `)<`; !strings.Contains(string(r.GetBody()), want) {
		t.Errorf("the page lacks %q: %s", want, r.GetBody())
	}
	e.wantPage(p.decide("approve"), http.StatusOK, "device-approved")

	wrong := pollOf(testClient, dcode)
	wrong.Resource = []string{rsAdminURI}
	assertOAuth(t, e.token(wrong), http.StatusBadRequest, "invalid_target")
	e.clk.advance(10 * time.Second)
	res := e.poll(dcode)
	if res.GetStatus() != http.StatusOK {
		t.Fatalf("%d %s", res.GetStatus(), res.GetBody())
	}
	all := body(t, res)
	if at := claimsOf(t, all, "access_token"); at["aud"] != rsClient || at["client_id"] != testClient {
		t.Errorf("aud %#v, client_id %#v", at["aud"], at["client_id"])
	}
}

// A device whose resource is not declared any more cannot be approved.
func TestADeviceWhoseResourceIsGoneIsNotShown(t *testing.T) {
	e := resourceEnv(t, func(o *options, _ *configv2alpha1.InstallationClient) {
		o.boundary.DeviceVerificationClient = testClient
	})
	e.mfa("alice", 30*time.Second)
	req := deviceRequest(testClient)
	req.Resource = []string{rsURI}
	ucode := body(t, e.device(req))["user_code"].(string)
	p := e.signedIn()
	removed := resourceClient()
	removed.Resources = nil
	e.store.put("installation-client", "", removed.GetId(), removed)
	e.clk.advance(2 * time.Minute)
	r := p.lookup(ucode)
	if strings.Contains(string(r.GetBody()), `value="approve"`) {
		t.Errorf("the device can be approved: %s", r.GetBody())
	}
}

// An access token of a resource is for the resource client: UserInfo, which serves a client its own token, refuses it.
func TestUserInfoRefusesAResourceToken(t *testing.T) {
	e := resourceEnv(t, nil)
	at := e.tokensFor(rsURI)["access_token"].(string)
	assertBearer(t, e.userinfo(bearerOf(at)), http.StatusUnauthorized, "invalid_token")
}

// Its chain is revoked by the client that asked, like any other.
func TestAResourceChainIsRevokedByItsClient(t *testing.T) {
	e := resourceEnv(t, nil)
	rt := e.tokensFor(rsURI)["refresh_token"].(string)
	res, err := e.client.Revoke(context.Background(), connect.NewRequest(&sessionv2alpha1.RevokeRequest{Token: rt, ClientId: testClient}))
	if err != nil || res.Msg.GetStatus() != http.StatusOK {
		t.Fatalf("revoke: %v %s", err, res.Msg.GetBody())
	}
	assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")
}
