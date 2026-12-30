//go:build sluis_test

package sessiond_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
)

const bothScopes = scopeRead + " " + scopeWrite

// agentCodeDomainForTest is the domain of the id of an agent's code, written out so that a change of it is seen.
const agentCodeDomainForTest = "sluis-agent-code:"

func agentCodeIDForTest(code string) string { return secretIDForTest(agentCodeDomainForTest + code) }

func agentCodeRequest(code string) *sessionv2alpha1.TokenRequest {
	return &sessionv2alpha1.TokenRequest{
		GrantType: "authorization_code", Code: code, RedirectUri: testRedirect,
		CodeVerifier: newAuthorize().verifier, ClientId: testClient,
	}
}

// allowed is a consent page that was shown and allowed, and the code it gave.
func (e *env) allowed(chosen ...string) (*consentTab, string) {
	e.t.Helper()
	tab := e.shown()
	return tab, e.codeOf(e.consent(tab.post("allow", chosen...)))
}

// agentTokens redeems the code, which must succeed.
func (e *env) agentTokens(code string) map[string]any {
	e.t.Helper()
	r := e.token(agentCodeRequest(code))
	if r.GetStatus() != http.StatusOK {
		e.t.Fatalf("the redemption: %d %s, %v", r.GetStatus(), r.GetBody(), e.lastRecord("session.token")["status_code"])
	}
	return body(e.t, r)
}

// refusedRedemption redeems the code, which must be refused with this answer and this reason, and make no chain.
func (e *env) refusedRedemption(what, code, oauth, reason string) {
	e.t.Helper()
	chains := e.made("session-chain")
	r := e.token(agentCodeRequest(code))
	if r.GetStatus() != http.StatusBadRequest || body(e.t, r)["error"] != oauth {
		e.t.Errorf("%s: %d %s", what, r.GetStatus(), r.GetBody())
	}
	if got := e.lastRecord("session.token")["status_code"]; got != reason {
		e.t.Errorf("%s: the record says %v, want %s", what, got, reason)
	}
	if e.made("session-chain") != chains {
		e.t.Errorf("%s: a chain began", what)
	}
}

func (e *env) agentCode(code string) (*sessionv2alpha1.AuthCode, uint64) {
	e.t.Helper()
	b, version, ok := e.store.raw("auth-code", testTenant, agentCodeIDForTest(code))
	if !ok {
		e.t.Fatal("the code is not there")
	}
	return protoOf(e.t, b, &sessionv2alpha1.AuthCode{}), version
}

func (e *env) chainOf(sid string) *sessionv2alpha1.SessionChain {
	e.t.Helper()
	b, _, ok := e.store.raw("session-chain", testTenant, sid)
	if !ok {
		e.t.Fatal("the chain is not there")
	}
	return protoOf(e.t, b, &sessionv2alpha1.SessionChain{})
}

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", token)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Allow writes a code that holds the consent, and the agent redeems it for an access token that says it is an agent's, a
// refresh token and no ID token, although openid was asked. The chain is of the class agent, counts from the consent and is
// not under the browser session.
//
// verifies: REQ-SESS-012, REQ-SESS-023, REQ-SESS-025
func TestTheFirstTokenOfAnAgentSession(t *testing.T) {
	e := agentEnv(t)
	tab := e.shown()
	e.clk.advance(30 * time.Second)
	consented := e.clk.now()
	code := e.codeOf(e.consent(tab.post("allow", scopeRead, scopeWrite)))

	ac, _ := e.agentCode(code)
	if ac.GetClientId() != testClient || ac.GetScope() != bothScopes || ac.GetNonce() != "" ||
		!slices.Equal(e.store.ids("browser-session", testTenant), []string{ac.GetBrowserSession()}) ||
		ac.GetResource() != rsURI || ac.GetResourceClient() != rsClient || ac.GetCodeChallenge() == "" || ac.GetSpent() ||
		!ac.GetConsent().GetConsentedAt().AsTime().Equal(consented) || !slices.Equal(ac.GetConsent().GetChangingScopes(), []string{scopeWrite}) ||
		!ac.GetExpiresAt().AsTime().Equal(consented.Add(time.Minute)) {
		t.Errorf("the code: %v", ac)
	}
	codeKey := key("auth-code", testTenant, agentCodeIDForTest(code))
	if got := e.store.ttls[codeKey]; got != 6*time.Minute {
		t.Errorf("the code is kept %v", got)
	}

	e.clk.advance(10 * time.Second)
	signed := len(e.signer.requests())
	all := e.agentTokens(code)
	got := slices.Sorted(maps.Keys(all))
	if want := []string{"access_token", "expires_in", "refresh_token", "scope", "token_type"}; !slices.Equal(got, want) {
		t.Errorf("the response holds %v", got)
	}
	if all["token_type"] != "Bearer" || all["scope"] != bothScopes || all["expires_in"] != float64(300) {
		t.Errorf("%v", all)
	}
	reqs := e.signer.requests()
	if len(reqs) != signed+1 || reqs[signed].GetTyp() != "at+jwt" {
		t.Fatalf("%d tokens signed", len(reqs)-signed)
	}
	claims := jwtClaims(t, all["access_token"].(string))
	sid := sidOf(all["refresh_token"].(string))
	act, _ := claims["act"].(map[string]any)
	if claims["aud"] != rsClient || claims["client_id"] != testClient || claims["sid"] != sid || claims["scope"] != bothScopes ||
		len(act) != 1 || act["sub"] != testClient || claims["sub"] != ac.GetSubject() {
		t.Errorf("claims %v", claims)
	}

	c := e.chainOf(sid)
	if c.GetClass() != "agent" || c.GetBrowserSession() != "" || c.GetClientId() != testClient || c.GetSubject() != ac.GetSubject() ||
		c.GetScope() != bothScopes || c.GetResource() != rsURI || c.GetResourceClient() != rsClient ||
		!c.GetStartedAt().AsTime().Equal(consented) || !c.GetEndsAt().AsTime().Equal(consented.Add(30*24*time.Hour)) ||
		!proto.Equal(c.GetConsent(), ac.GetConsent()) || len(c.GetRefreshHash()) == 0 || len(c.GetSealedFacts()) == 0 {
		t.Errorf("the chain: %v", c)
	}
	if ix := e.store.indexNames("session-chain", testTenant, sid); !slices.Contains(ix, "by_subject") {
		t.Errorf("indexes %v", ix)
	}

	spent, _ := e.agentCode(code)
	if !spent.GetSpent() || spent.GetSessionId() != sid {
		t.Errorf("the code: %v", spent)
	}
	if got := e.store.ttls[codeKey]; got != 6*time.Minute {
		t.Errorf("the spent code is kept %v", got)
	}

	gates := e.store.ids("agent-session-gate", testTenant)
	if len(gates) != 1 {
		t.Fatalf("gates %v", gates)
	}
	gate, _, _ := e.store.raw("agent-session-gate", testTenant, gates[0])
	if protoOf(t, gate, &sessionv2alpha1.AgentSessionGate{}).GetSid() != sid || strings.Contains(gates[0], ac.GetSubject()) ||
		strings.Contains(string(gate), ac.GetSubject()) || strings.Contains(string(gate), testClient) {
		t.Errorf("the gate %s: %q", gates[0], gate)
	}
	if got := e.store.ttls[key("agent-session-gate", testTenant, gates[0])]; got != 90*24*time.Hour {
		t.Errorf("the gate is kept %v", got)
	}

	rec := e.lastRecord("session.token")
	facts := factsOf(rec)
	audience, _ := facts["token"].(map[string]any)
	scopes, _ := facts["scopes"].([]any)
	if rec["status_id"] != float64(1) || facts["client_id"] != testClient || audience["audience"] != rsClient || len(scopes) != 2 {
		t.Errorf("the record: %v", rec)
	}
	for _, not := range []string{rsURI, code, all["access_token"].(string), all["refresh_token"].(string), newAuthorize().verifier} {
		if strings.Contains(recordText(rec), not) {
			t.Errorf("the record holds %q: %v", not, rec)
		}
	}
}

// One page gives one code: a second Allow gets the page that says to start again, before and after the code was redeemed,
// and leaves the first code as it was.
//
// verifies: REQ-SESS-012
func TestAPageIsAllowedOnce(t *testing.T) {
	e := agentEnv(t)
	tab, code := e.allowed(scopeRead)
	_, version := e.agentCode(code)
	again := func(what string) {
		t.Helper()
		r := e.consent(tab.post("allow", scopeRead, scopeWrite))
		e.wantPage(r, http.StatusForbidden, "agent-restart")
		if got := e.lastRecord("session.consent_approve")["status_code"]; got != "reuse" {
			t.Errorf("%s: the record says %v", what, got)
		}
	}
	again("at once")
	if ac, v := e.agentCode(code); v != version || ac.GetScope() != scopeRead || e.made("auth-code") != 1 {
		t.Errorf("the code changed: %d %v", v, ac)
	}
	e.agentTokens(code)
	_, version = e.agentCode(code)
	again("after the redemption")
	if ac, v := e.agentCode(code); v != version || !ac.GetSpent() || e.made("session-chain") != 1 {
		t.Errorf("the code changed: %d %v", v, ac)
	}
}

// The code is redeemed within a minute, although its item is kept longer.
func TestAnAgentCodeLastsAMinute(t *testing.T) {
	for after, ok := range map[time.Duration]bool{59 * time.Second: true, time.Minute: false, 3 * time.Minute: false} {
		e := agentEnv(t)
		_, code := e.allowed(scopeRead)
		e.clk.advance(after)
		e.agentCode(code)
		if ok {
			e.agentTokens(code)
			continue
		}
		e.refusedRedemption(after.String(), code, "invalid_grant", "code")
	}
}

// Everything the yes rested on is read again at the redemption. A refusal spends the code, except where policy refuses the
// person the client, which leaves no grant to write with.
//
// verifies: REQ-SESS-040
func TestTheRedemptionReadsEverythingAgain(t *testing.T) {
	scopes := func(e *env, change func([]*configv2alpha1.ResourceScope) []*configv2alpha1.ResourceScope) {
		e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes = change(rs.Resources[0].Scopes) })
	}
	for name, c := range map[string]struct {
		change        func(e *env, ac *sessionv2alpha1.AuthCode)
		oauth, reason string
		left          bool
	}{
		"a hold": {change: func(e *env, ac *sessionv2alpha1.AuthCode) {
			e.store.putRaw("person-hold", testTenant, ac.GetSubject(), []byte{1})
		}, oauth: "invalid_grant", reason: "held"},
		"policy refuses the client": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			e.policy.decide = denyAll
		}, oauth: "invalid_grant", reason: "denied", left: true},
		"policy refuses the resource": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Requires = []string{rsAdmin} })
		}, oauth: "invalid_grant", reason: "resource_denied"},
		"leavers": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			e.store.change("upstream", "", "workforce", func(b []byte) []byte {
				u := protoOf(e.t, b, &configv2alpha1.Upstream{})
				u.Leavers = ""
				out, _ := proto.Marshal(u)
				return out
			})
		}, oauth: "invalid_grant", reason: "leavers"},
		"the resource is gone": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources = rs.Resources[1:] })
		}, oauth: "invalid_target", reason: "resource"},
		"the resource takes no agents": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Agents = false })
		}, oauth: "invalid_target", reason: "resource"},
		"the resource is another client's": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			rs := resourceClient()
			agentResource(rs)
			rs.Id = "another-db"
			e.store.put("installation-client", "", rsClient, &configv2alpha1.InstallationClient{Id: rsClient, Kind: "exchange"})
			e.store.put("installation-client", "", rs.Id, rs)
		}, oauth: "invalid_target", reason: "resource"},
		"a scope is gone": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			scopes(e, func(s []*configv2alpha1.ResourceScope) []*configv2alpha1.ResourceScope { return s[:1] })
		}, oauth: "invalid_grant", reason: "scope"},
		"a scope is lost": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			scopes(e, func(s []*configv2alpha1.ResourceScope) []*configv2alpha1.ResourceScope {
				s[0].Requires = []string{rsAdmin}
				return s
			})
		}, oauth: "invalid_grant", reason: "scope"},
		"a scope changes something now": {change: func(e *env, _ *sessionv2alpha1.AuthCode) {
			scopes(e, func(s []*configv2alpha1.ResourceScope) []*configv2alpha1.ResourceScope {
				s[0].Changes = true
				return s
			})
		}, oauth: "invalid_grant", reason: "scope"},
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, code := e.allowed(scopeRead, scopeWrite)
			ac, _ := e.agentCode(code)
			c.change(e, ac)
			e.refusedRedemption(name, code, c.oauth, c.reason)
			if got, _ := e.agentCode(code); got.GetSpent() == c.left {
				t.Errorf("spent: %v", got.GetSpent())
			}
		})
	}
}

// A scope that was marked and changes nothing any more is still the person's yes.
func TestAScopeThatChangesNothingAnyMoreIsGiven(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead, scopeWrite)
	e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes[1].Changes = false })
	if got := e.agentTokens(code)["expires_in"]; got != float64(600) {
		t.Errorf("expires_in %v", got)
	}
}

// The class of the client and the kind of the code go together: a person's client redeems no code of a consent, and an
// agent client redeems a code only with all that a consent puts into it.
func TestTheClassAndTheCodeGoTogether(t *testing.T) {
	t.Run("the client is a person's now", func(t *testing.T) {
		e := agentEnv(t)
		_, code := e.allowed(scopeRead)
		e.becomes("")
		e.refusedRedemption("person", code, "invalid_grant", "code")
	})
	t.Run("the client is of a class nobody knows", func(t *testing.T) {
		e := agentEnv(t)
		_, code := e.allowed(scopeRead)
		e.becomes("robot")
		e.refusedRedemption("robot", code, "unauthorized_client", "session_class")
	})
	t.Run("the client is gone", func(t *testing.T) {
		e := agentEnv(t)
		_, code := e.allowed(scopeRead)
		e.store.remove("installation-client", "", testClient)
		if r := e.token(agentCodeRequest(code)); r.GetStatus() == http.StatusOK || e.made("session-chain") != 0 {
			t.Errorf("%d %s", r.GetStatus(), r.GetBody())
		}
	})
	for name, strip := range map[string]func(*sessionv2alpha1.AuthCode){
		"no consent":      func(ac *sessionv2alpha1.AuthCode) { ac.Consent = nil },
		"no expiry":       func(ac *sessionv2alpha1.AuthCode) { ac.ExpiresAt = nil },
		"no challenge":    func(ac *sessionv2alpha1.AuthCode) { ac.CodeChallenge = "" },
		"no consent time": func(ac *sessionv2alpha1.AuthCode) { ac.Consent.ConsentedAt = nil },
		"no resource":     func(ac *sessionv2alpha1.AuthCode) { ac.Resource = "" },
		"no scope":        func(ac *sessionv2alpha1.AuthCode) { ac.Scope = "" },
		"no sign-in":      func(ac *sessionv2alpha1.AuthCode) { ac.BrowserSession = "" },
		"an old consent": func(ac *sessionv2alpha1.AuthCode) {
			ac.Consent.ConsentedAt = timestamppb.New(ac.GetConsent().GetConsentedAt().AsTime().Add(-31 * 24 * time.Hour))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, code := e.allowed(scopeRead)
			e.store.change("auth-code", testTenant, agentCodeIDForTest(code), func(b []byte) []byte {
				ac := protoOf(e.t, b, &sessionv2alpha1.AuthCode{})
				strip(ac)
				out, _ := proto.Marshal(ac)
				return out
			})
			r := e.token(agentCodeRequest(code))
			if r.GetStatus() != http.StatusBadRequest || e.made("session-chain") != 0 {
				t.Errorf("%d %s", r.GetStatus(), r.GetBody())
			}
		})
	}
}

// PKCE is always required, and a wrong verifier spends nothing.
func TestAnAgentProvesThatItStartedTheRequest(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	for name, change := range map[string]func(*sessionv2alpha1.TokenRequest){
		"a wrong verifier": func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = strings.Repeat("x", 50) },
		"no verifier":      func(r *sessionv2alpha1.TokenRequest) { r.CodeVerifier = "" },
		"another redirect": func(r *sessionv2alpha1.TokenRequest) { r.RedirectUri = "http://127.0.0.1:1/callback" },
		"another resource": func(r *sessionv2alpha1.TokenRequest) { r.Resource = []string{rsAdminURI} },
	} {
		r := agentCodeRequest(code)
		change(r)
		if got := e.token(r); got.GetStatus() != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, got.GetStatus(), got.GetBody())
		}
		if ac, _ := e.agentCode(code); ac.GetSpent() || e.made("session-chain") != 0 {
			t.Fatalf("%s: spent", name)
		}
	}
	e.agentTokens(code)
}

// A code that is presented a second time ends the session it made.
func TestAReplayedAgentCodeEndsItsSession(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	sid := sidOf(e.agentTokens(code)["refresh_token"].(string))
	r := e.token(agentCodeRequest(code))
	if body(t, r)["error"] != "invalid_grant" || e.hasChain(sid) {
		t.Errorf("%s, the chain is there: %v", r.GetBody(), e.hasChain(sid))
	}
	if got := e.lastRecord("session.token")["status_code"]; got != "reuse" {
		t.Errorf("the record says %v", got)
	}
}

// An agent client has the authorization_code and the refresh_token grant (agent_refresh_test.go), and the other grants are not
// for it. A refused one leaves the session, and the client can end it at the revocation endpoint.
func TestAnAgentClientHasNoOtherGrant(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	all := e.agentTokens(code)
	rt := all["refresh_token"].(string)
	for name, r := range map[string]*sessionv2alpha1.TokenRequest{
		"device":   pollOf(testClient, "anything"),
		"exchange": {GrantType: "urn:ietf:params:oauth:grant-type:token-exchange", ClientId: testClient},
	} {
		got := e.token(r)
		if got.GetStatus() != http.StatusBadRequest || got.GetBody() == nil || !strings.Contains(string(got.GetBody()), "unauthorized_client") && !strings.Contains(string(got.GetBody()), "unsupported_grant_type") {
			t.Errorf("%s: %d %s", name, got.GetStatus(), got.GetBody())
		}
	}
	if !e.hasChain(sidOf(rt)) {
		t.Fatal("the chain is gone")
	}
	if u := e.userinfo(bearerOf(all["access_token"].(string))); u.GetStatus() != http.StatusUnauthorized {
		t.Errorf("userinfo: %d %s", u.GetStatus(), u.GetBody())
	}
	if v := e.revoke(revokeRequest(rt)); v.GetStatus() != http.StatusOK || e.hasChain(sidOf(rt)) {
		t.Errorf("revoke: %d %s", v.GetStatus(), v.GetBody())
	}
}

// The API of the operators refuses the token of an agent session, of a person who is an operator too.
func TestTheSessionsServiceRefusesAnAgentsToken(t *testing.T) {
	e := agentEnv(t)
	e.becomes("")
	o := operatorsOf(e)
	e.becomes("agent")
	e.mfa("alice", 0)
	_, code := e.allowed(scopeRead)
	token := e.agentTokens(code)["access_token"].(string)
	for _, class := range []string{"agent", ""} {
		e.becomes(class)
		_, err := o.sessions.List(context.Background(), ask(token, &sessionsv2alpha1.ListRequest{Person: "workforce/alice"}))
		if code := connect.CodeOf(err); err == nil || code != connect.CodeUnauthenticated && code != connect.CodePermissionDenied {
			t.Errorf("class %q: %v", class, err)
		}
	}
}

// Signing out, in one browser or everywhere, does not end an agent session. The person's page and the operators' list show
// the session that was really issued, and each can end it.
func TestAnIssuedAgentSessionIsListedAndEnded(t *testing.T) {
	e := agentEnv(t)
	e.becomes("")
	o := operatorsOf(e)
	e.becomes("agent")
	e.mfa("alice", 0)
	issue := func() (*sessionsTab, string) {
		tab, code := e.allowed(scopeRead, scopeWrite)
		return e.tab(tab.pageBrowser), sidOf(e.agentTokens(code)["refresh_token"].(string))
	}

	mine, sid := issue()
	page := string(mine.open().GetBody())
	if strings.Count(page, `data-sluis-agent="true"`) != 1 || !strings.Contains(page, textWrite) {
		t.Fatalf("%s", page)
	}
	e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
	if !e.hasChain(sid) {
		t.Fatal("signing out everywhere ended the agent")
	}

	e.clk.advance(time.Minute)
	e.mfa("alice", 0)
	again, second := issue()
	again.signOutPage()
	e.wantPage(again.signOut(), http.StatusOK, "signed-out")
	if !e.hasChain(second) || !e.hasChain(sid) {
		t.Fatal("signing out ended the agent")
	}

	e.clk.advance(time.Minute)
	e.mfa("alice", 0)
	shown := e.shown()
	e.wantPage(e.tab(shown.pageBrowser).open(), http.StatusOK, "sessions")
	e.wantPage(e.tab(shown.pageBrowser).press("a0"), http.StatusForbidden, "sessions-restart")
	person := e.tab(shown.pageBrowser)
	person.open()
	e.wantPage(person.press("a0"), http.StatusOK, "sessions")
	if e.hasChain(second) || !e.hasChain(sid) {
		t.Fatal("the newest was not ended")
	}

	e.becomes("")
	res := o.mustList("workforce/alice")
	if len(res.GetAgents()) != 1 || res.GetAgents()[0].GetClient() != testClient || res.GetAgents()[0].GetResourceClient() != rsClient ||
		!slices.Equal(res.GetAgents()[0].GetScopes(), []string{scopeRead, scopeWrite}) {
		t.Fatalf("%v", res.GetAgents())
	}
	ended, err := o.end(&sessionsv2alpha1.EndRequest{Person: "workforce/alice", List: res.GetList(), Agent: 1})
	if err != nil || ended.GetAgentSessionsEnded() != 1 || e.hasChain(sid) {
		t.Errorf("%v %v", ended, err)
	}
}

// cappedAgentEnv is an agent installation that allows one agent session of a person and a client at each resource.
func cappedAgentEnv(t *testing.T) *env {
	t.Helper()
	e := resourceEnv(t, func(o *options, rs *configv2alpha1.InstallationClient) {
		takesAgents(o, rs)
		o.boundary.AgentSessionsPerClient = 1
	})
	e.becomes("agent")
	e.policy.decide = noAdmin
	e.mfa("alice", 30*time.Second)
	return e
}

// The cap holds where the session is made: of two consents that were both given while there was none, one gets a session.
//
// verifies: REQ-SESS-032
func TestTheCapIsHeldAtTheRedemption(t *testing.T) {
	e := cappedAgentEnv(t)
	_, one := e.allowed(scopeRead)
	_, two := e.allowed(scopeRead)
	sid := sidOf(e.agentTokens(one)["refresh_token"].(string))
	e.refusedRedemption("past the cap", two, "invalid_grant", "session_cap")
	if ac, _ := e.agentCode(two); !ac.GetSpent() || ac.GetSessionId() != "" {
		t.Errorf("the refused code: %v", ac)
	}
	if !e.hasChain(sid) {
		t.Error("the first session is gone")
	}
}

// The session of another server is not counted where the session is made: with a cap of one, the client gets one at each.
//
// verifies: REQ-SESS-032
func TestTheCapAtTheRedemptionCountsOneResource(t *testing.T) {
	e := cappedAgentEnv(t)
	_, one := e.allowed(scopeRead)
	_, two := e.allowed(scopeRead)
	elsewhere := sidOf(e.agentTokens(one)["refresh_token"].(string))
	e.store.change("session-chain", testTenant, elsewhere, func(b []byte) []byte {
		c := protoOf(t, b, &sessionv2alpha1.SessionChain{})
		c.Resource, c.ResourceClient = mailURI, mailServer
		out, err := proto.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
	here := sidOf(e.agentTokens(two)["refresh_token"].(string))
	if here == elsewhere || !e.hasChain(here) || !e.hasChain(elsewhere) {
		t.Errorf("the sessions: %s and %s", elsewhere, here)
	}
}

// An ended session and one that was unused for too long do not count.
func TestEndedAndIdleSessionsDoNotCount(t *testing.T) {
	for name, after := range map[string]func(e *env, sid string){
		"ended": func(e *env, sid string) {
			e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
				c := protoOf(e.t, b, &sessionv2alpha1.SessionChain{})
				c.EndsAt = timestamppb.New(e.clk.now())
				out, _ := proto.Marshal(c)
				return out
			})
		},
		"idle": func(e *env, _ string) { e.clk.advance(15 * 24 * time.Hour) },
		"gone": func(e *env, sid string) { e.store.change("session-chain", testTenant, sid, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			e := cappedAgentEnv(t)
			_, code := e.allowed(scopeRead)
			sid := sidOf(e.agentTokens(code)["refresh_token"].(string))
			after(e, sid)
			e.mfa("alice", 0)
			_, next := e.allowed(scopeRead)
			e.agentTokens(next)
		})
	}
}

// isGateWrite says whether the batch makes an agent session.
func isGateWrite(ops []*storev2alpha1.Operation) bool {
	return slices.ContainsFunc(ops, func(op *storev2alpha1.Operation) bool { return op.GetAddress().GetKind() == "agent-session-gate" })
}

// Two redemptions at once cannot both pass the cap: the second runs whole between the count and the write of the first,
// whose write is then refused for the version of the gate. It counts again and finds the session of the other. Both orders,
// with no gate and with one.
func TestTwoRedemptionsAtOnceCannotBothPassTheCap(t *testing.T) {
	for _, firstPaused := range []bool{true, false} {
		for _, gateBefore := range []bool{false, true} {
			e := cappedAgentEnv(t)
			if gateBefore {
				_, code := e.allowed(scopeRead)
				e.store.change("session-chain", testTenant, sidOf(e.agentTokens(code)["refresh_token"].(string)), nil)
				if len(e.store.ids("agent-session-gate", testTenant)) != 1 {
					t.Fatal("no gate")
				}
			}
			_, one := e.allowed(scopeRead)
			_, two := e.allowed(scopeRead)
			paused, other := one, two
			if !firstPaused {
				paused, other = two, one
			}
			raced, status := false, int32(0)
			e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
				if raced || !isGateWrite(ops) {
					return
				}
				raced = true
				s.mu.Unlock()
				defer s.mu.Lock()
				res, err := e.client.Token(context.Background(), connect.NewRequest(agentCodeRequest(other)))
				if err != nil {
					t.Error(err)
					return
				}
				status = res.Msg.GetStatus()
			}
			r := e.token(agentCodeRequest(paused))
			e.store.beforeWrite = nil
			if !raced || status != http.StatusOK || r.GetStatus() != http.StatusBadRequest || e.made("session-chain") != 1 {
				t.Errorf("paused first %v, gate %v: the other %d, the paused %d %s, %d chains", firstPaused, gateBefore, status,
					r.GetStatus(), r.GetBody(), e.made("session-chain"))
			}
			if got := e.lastRecord("session.token")["status_code"]; got != "session_cap" {
				t.Errorf("the record says %v", got)
			}
		}
	}
}

// A gate that moves under every try fails closed: no chain, no token, and the code is not spent.
func TestAGateThatKeepsMovingFailsClosed(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	tries := 0
	e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		for _, op := range ops {
			a := op.GetAddress()
			if a.GetKind() != "agent-session-gate" {
				continue
			}
			tries++
			k := key(a.GetKind(), a.GetTenant(), a.GetId())
			if _, ok := s.items[k]; !ok {
				s.items[k] = &storedItem{version: 1}
				continue
			}
			s.touchLocked(a)
		}
	}
	res, err := e.client.Token(context.Background(), connect.NewRequest(agentCodeRequest(code)))
	e.store.beforeWrite = nil
	if err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("%v %v", res, err)
	}
	if ac, _ := e.agentCode(code); tries != 3 || ac.GetSpent() || e.made("session-chain") != 0 {
		t.Errorf("%d tries, spent %v, %d chains", tries, ac.GetSpent(), e.made("session-chain"))
	}
}

// Two redemptions of one code at once: one of them is the replay of the other, and no session is left.
func TestOneAgentCodeRedeemedTwiceAtOnce(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	raced, status := false, int32(0)
	e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
		if raced || !isGateWrite(ops) {
			return
		}
		raced = true
		s.mu.Unlock()
		defer s.mu.Lock()
		res, err := e.client.Token(context.Background(), connect.NewRequest(agentCodeRequest(code)))
		if err != nil {
			t.Error(err)
			return
		}
		status = res.Msg.GetStatus()
	}
	r := e.token(agentCodeRequest(code))
	e.store.beforeWrite = nil
	if status != http.StatusOK || r.GetStatus() != http.StatusBadRequest || e.made("session-chain") != 0 {
		t.Errorf("the other %d, this %d %s, %d chains", status, r.GetStatus(), r.GetBody(), e.made("session-chain"))
	}
}

// A token that cannot be recorded, or signed, is not given.
func TestAnAgentTokenThatCannotBeRecordedIsNotGiven(t *testing.T) {
	for name, broken := range map[string]func(e *env){
		"the log":    func(e *env) { e.transport.err = errors.New("no log") },
		"the signer": func(e *env) { e.signer.err = errors.New("no signer") },
	} {
		e := agentEnv(t)
		_, code := e.allowed(scopeRead)
		broken(e)
		if res, err := e.client.Token(context.Background(), connect.NewRequest(agentCodeRequest(code))); err == nil {
			t.Errorf("%s: answered %d %s", name, res.Msg.GetStatus(), res.Msg.GetBody())
		}
	}
}

// agentVectors is tests/testdata/token/agent-token-vectors.json: what session asks signer to sign for an agent, which the
// tests of signer, of exchange and of kv read as well.
type agentVectors struct {
	Issuer         string         `json:"issuer"`
	AgentClient    string         `json:"agent_client"`
	ResourceClient string         `json:"resource_client"`
	Claims         map[string]any `json:"claims"`
	Exchanged      map[string]any `json:"exchanged"`
	PerToken       []string       `json:"per_token"`
	Cases          []struct {
		Name                 string `json:"name"`
		Scope                string `json:"scope"`
		AccessToken          int    `json:"access_token"`
		AgentAccessToken     int    `json:"agent_access_token"`
		ClientTTLCap         int    `json:"client_ttl_cap"`
		ResourceClientTTLCap int    `json:"resource_client_ttl_cap"`
		ResourceTTLCap       int    `json:"resource_ttl_cap"`
		Lifetime             int    `json:"lifetime"`
		SignerCap            int    `json:"signer_cap"`
	} `json:"cases"`
}

// ofAServerInFront gives claims the form of the token that exchange issues to a server in front for the server behind
// it (the exchanged claims of the shared vectors): `act`, `scope`, another `client_id` than the actor, and its audience.
func ofAServerInFront(t *testing.T) func(map[string]any) {
	t.Helper()
	x := loadAgentVectors(t).Exchanged
	if x["act"] == nil || x["client_id"] == nil {
		t.Fatalf("vectors: %v", x)
	}
	return func(c map[string]any) {
		for _, name := range []string{"aud", "client_id", "act", "scope"} {
			c[name] = x[name]
		}
	}
}

func loadAgentVectors(t *testing.T) agentVectors {
	t.Helper()
	b, err := os.ReadFile("../../../../tests/testdata/token/agent-token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v agentVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The lifetime of an agent's access token is the shortest of every limit, never more than what signer allows, and the
// claims are those of the shared vectors.
func TestTheLifetimeAndTheClaimsOfAnAgentToken(t *testing.T) {
	v := loadAgentVectors(t)
	seconds := func(n int) *durationpb.Duration {
		if n == 0 {
			return nil
		}
		return durationpb.New(time.Duration(n) * time.Second)
	}
	if v.Issuer != testIssuer || v.AgentClient != testClient || v.ResourceClient != rsClient {
		t.Fatalf("the vectors are of other names: %+v", v)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			e := agentEnv(t)
			e.store.put("token-lifetime", "", "default", &configv2alpha1.TokenLifetime{
				AccessToken: seconds(c.AccessToken), AgentAccessToken: seconds(c.AgentAccessToken),
				HumanSessionAbsolute: durationpb.New(12 * time.Hour), RefreshIdle: durationpb.New(8 * time.Hour),
			})
			e.store.change("installation-client", "", testClient, func(b []byte) []byte {
				cl := protoOf(e.t, b, &configv2alpha1.InstallationClient{})
				cl.TtlCap = seconds(c.ClientTTLCap)
				out, _ := proto.Marshal(cl)
				return out
			})
			e.resource(func(rs *configv2alpha1.InstallationClient) {
				rs.TtlCap, rs.Resources[0].TtlCap = seconds(c.ResourceClientTTLCap), seconds(c.ResourceTTLCap)
			})
			check := func(what string, all map[string]any) {
				t.Helper()
				claims := jwtClaims(t, all["access_token"].(string))
				iat, _ := claims["iat"].(float64)
				exp, _ := claims["exp"].(float64)
				if all["expires_in"] != float64(c.Lifetime) || int(exp-iat) != c.Lifetime || c.Lifetime > c.SignerCap {
					t.Errorf("%s: lifetime %v (%v), want %d within %d", what, all["expires_in"], exp-iat, c.Lifetime, c.SignerCap)
				}
				want := maps.Clone(v.Claims)
				want["scope"] = c.Scope
				for _, name := range v.PerToken {
					if _, ok := claims[name]; !ok {
						t.Errorf("%s: no claim %s", what, name)
					}
					delete(claims, name)
				}
				got, _ := json.Marshal(claims)
				expected, _ := json.Marshal(want)
				if string(got) != string(expected) {
					t.Errorf("%s: claims\n got %s\nwant %s", what, got, expected)
				}
			}
			_, code := e.allowed(strings.Fields(c.Scope)...)
			first := e.agentTokens(code)
			check("the first token", first)
			e.clk.advance(time.Hour)
			check("the token of a refresh", e.refreshed(first["refresh_token"].(string)))
		})
	}
}

// A session that has less left than a token would live gets a token that ends with it.
func TestAnAgentTokenEndsWithItsSession(t *testing.T) {
	e := agentEnv(t)
	_, code := e.allowed(scopeRead)
	e.store.change("auth-code", testTenant, agentCodeIDForTest(code), func(b []byte) []byte {
		ac := protoOf(e.t, b, &sessionv2alpha1.AuthCode{})
		ac.Consent.ConsentedAt = timestamppb.New(e.clk.now().Add(-30*24*time.Hour + 42*time.Second))
		out, _ := proto.Marshal(ac)
		return out
	})
	if got := e.agentTokens(code)["expires_in"]; got != float64(42) {
		t.Errorf("expires_in %v", got)
	}
}
