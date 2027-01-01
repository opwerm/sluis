//go:build sluis_test

package sessiond_test

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	sessionsv2alpha1 "sluis.id/gen/go/sluis/sessions/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
)

// The refresh of an agent session (ADR 0100, ADR 0097, ADR 0018 "Agent sessions"). Every session here was really issued: the
// consent page, Allow, the redemption of the code, and then its refresh token.

const day = 24 * time.Hour

// issued is a new agent session with these scopes: the browser that allowed it, the sid and the refresh token.
func (e *env) issued(chosen ...string) (tab *consentTab, sid, rt string) {
	e.t.Helper()
	tab, code := e.allowed(chosen...)
	rt = e.agentTokens(code)["refresh_token"].(string)
	return tab, sidOf(rt), rt
}

// asksScope is a refresh whose request has the scope parameter.
func asksScope(rt string, scope ...string) *sessionv2alpha1.TokenRequest {
	r := refreshRequest(rt)
	r.Scope = strings.Join(scope, " ")
	return r
}

// refreshed is a refresh that must succeed.
func (e *env) refreshed(rt string, scope ...string) map[string]any {
	e.t.Helper()
	r := e.token(asksScope(rt, scope...))
	if r.GetStatus() != http.StatusOK {
		e.t.Fatalf("the refresh: %d %s, %v", r.GetStatus(), r.GetBody(), e.lastRecord("session.refresh")["status_code"])
	}
	return body(e.t, r)
}

func (e *env) writes() int {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	return len(e.store.writes)
}

// refusedRefresh is a refresh that must be refused with this answer and this reason, and that changes nothing: no write, no
// token signed and no end of a session.
func (e *env) refusedRefresh(what string, req *sessionv2alpha1.TokenRequest, oauth, reason string) {
	e.t.Helper()
	sid := sidOf(req.GetRefreshToken())
	before, version, _ := e.store.raw("session-chain", testTenant, sid)
	writes, signed, ends := e.writes(), len(e.signer.requests()), e.count("session.chain.end", "")
	r := e.token(req)
	if r.GetStatus() != http.StatusBadRequest || body(e.t, r)["error"] != oauth {
		e.t.Errorf("%s: %d %s, want %s", what, r.GetStatus(), r.GetBody(), oauth)
	}
	rec := e.lastRecord("session.refresh")
	if rec["status_id"] != float64(2) || rec["status_code"] != reason {
		e.t.Errorf("%s: the record says %v, want %s", what, rec["status_code"], reason)
	}
	after, now, ok := e.store.raw("session-chain", testTenant, sid)
	if !ok || now != version || string(after) != string(before) || e.writes() != writes {
		e.t.Errorf("%s: the session changed: there %v, version %d and %d, %d writes", what, ok, version, now, e.writes()-writes)
	}
	if len(e.signer.requests()) != signed || e.count("session.chain.end", "") != ends {
		e.t.Errorf("%s: a token was signed or an end was recorded", what)
	}
}

// goneRefresh is a refresh of a session that is not there: it is refused, and the session is not made again.
func (e *env) goneRefresh(what, rt string) {
	e.t.Helper()
	signed := len(e.signer.requests())
	r := e.token(refreshRequest(rt))
	if r.GetStatus() != http.StatusBadRequest || body(e.t, r)["error"] != "invalid_grant" {
		e.t.Errorf("%s: %d %s", what, r.GetStatus(), r.GetBody())
	}
	if e.hasChain(sidOf(rt)) || len(e.signer.requests()) != signed {
		e.t.Errorf("%s: the session is there: %v, %d tokens signed", what, e.hasChain(sidOf(rt)), len(e.signer.requests())-signed)
	}
}

func scopesOf(rec map[string]any) []string {
	var out []string
	l, _ := factsOf(rec)["scopes"].([]any)
	for _, s := range l {
		out = append(out, s.(string))
	}
	return out
}

// A refresh gives an access token that says it is an agent's, with the scopes, and a new refresh token, and no ID token
// although openid was asked at the start. The session keeps its consent, its scopes and its end. The record names the agent
// client, the audience and the scopes, and holds neither the resource nor a token.
//
// verifies: REQ-SESS-023, REQ-SESS-025
func TestAnAgentRenewsItsToken(t *testing.T) {
	e := agentEnv(t)
	_, sid, rt := e.issued(scopeRead, scopeWrite)
	before, version, _ := e.chain(sid)
	e.clk.advance(time.Hour)

	all := e.refreshed(rt)
	if got, want := slices.Sorted(maps.Keys(all)), []string{"access_token", "expires_in", "refresh_token", "scope", "token_type"}; !slices.Equal(got, want) {
		t.Errorf("the response holds %v", got)
	}
	next := all["refresh_token"].(string)
	if all["token_type"] != "Bearer" || all["scope"] != bothScopes || all["expires_in"] != float64(300) || next == rt || sidOf(next) != sid {
		t.Errorf("%v", all)
	}
	claims := jwtClaims(t, all["access_token"].(string))
	act, _ := claims["act"].(map[string]any)
	if claims["aud"] != rsClient || claims["client_id"] != testClient || claims["sid"] != sid || claims["scope"] != bothScopes ||
		len(act) != 1 || act["sub"] != testClient || claims["sub"] != before.GetSubject() || num(claims, "exp")-num(claims, "iat") != 300 {
		t.Errorf("claims %v", claims)
	}
	reqs := e.signer.requests()
	if got := reqs[len(reqs)-1].GetTyp(); got != "at+jwt" {
		t.Errorf("typ %s", got)
	}

	after, moved, _ := e.chain(sid)
	want := proto.Clone(before).(*sessionv2alpha1.SessionChain)
	want.Generation, want.RefreshHash, want.RefreshedAt = 1, after.GetRefreshHash(), timestamppb.New(e.clk.now())
	if moved != version+1 || !proto.Equal(after, want) || string(after.GetRefreshHash()) == string(before.GetRefreshHash()) {
		t.Errorf("the chain at %d (was %d)\n got %v\nwant %v", moved, version, after, want)
	}
	if ix := e.store.indexNames("session-chain", testTenant, sid); !slices.Contains(ix, "by_subject") {
		t.Errorf("indexes %v", ix)
	}

	rec := e.lastRecord("session.refresh")
	facts := factsOf(rec)
	audience, _ := facts["token"].(map[string]any)
	_, replay := facts["replay"]
	if rec["status_id"] != float64(1) || facts["client_id"] != testClient || audience["audience"] != rsClient || facts["sid"] != sid ||
		!slices.Equal(scopesOf(rec), []string{scopeRead, scopeWrite}) || replay {
		t.Errorf("the record: %v", rec)
	}
	for _, not := range []string{rsURI, rt, next, all["access_token"].(string)} {
		if strings.Contains(recordText(rec), not) {
			t.Errorf("the record holds %q: %v", not, rec)
		}
	}
}

// The resource parameter may be repeated at the refresh, and may not name another resource.
func TestAnAgentRefreshStaysAtItsResource(t *testing.T) {
	e := agentEnv(t)
	_, _, rt := e.issued(scopeRead)
	other := refreshRequest(rt)
	other.Resource = []string{rsAdminURI}
	e.refusedRefresh("another resource", other, "invalid_target", "resource")
	same := refreshRequest(rt)
	same.Resource = []string{rsURI}
	if r := e.token(same); r.GetStatus() != http.StatusOK {
		t.Errorf("%d %s", r.GetStatus(), r.GetBody())
	}
}

// Ten refreshes one after the other: each gives a new token, and the session does not grow and keeps its end.
func TestTenRefreshesOfAnAgent(t *testing.T) {
	e := agentEnv(t)
	_, sid, rt := e.issued(scopeRead)
	begun := e.chainOf(sid)
	seen := map[string]bool{rt: true}
	for i := range 10 {
		e.clk.advance(time.Hour)
		rt = e.refreshed(rt)["refresh_token"].(string)
		if seen[rt] {
			t.Fatalf("refresh %d gave an old token", i)
		}
		seen[rt] = true
	}
	c := e.chainOf(sid)
	if c.GetGeneration() != 10 || !proto.Equal(c.GetEndsAt(), begun.GetEndsAt()) || !proto.Equal(c.GetStartedAt(), begun.GetStartedAt()) ||
		!proto.Equal(c.GetConsent(), begun.GetConsent()) || c.GetScope() != begun.GetScope() {
		t.Errorf("the chain: %v", c)
	}
	if n := e.made("session-chain"); n != 1 {
		t.Errorf("%d chains", n)
	}
}

// The pause: an agent that did not refresh for 14 days is over, one second earlier it is not, and each rotation starts the
// pause again. The setting of the installation is read at the refresh.
func TestAnAgentThatPausesTooLongIsOver(t *testing.T) {
	e := agentEnv(t)
	_, sid, rt := e.issued(scopeRead)
	e.clk.advance(14*day - time.Second)
	rt = e.refreshed(rt)["refresh_token"].(string)
	e.clk.advance(14 * day)
	if !e.hasChain(sid) {
		t.Fatal("the store dropped the session, so the limit of session is not what is tested")
	}
	e.goneRefresh("after 14 days", rt)
	if got := e.lastRecord("session.refresh")["status_code"]; got != "expired" || e.count("session.chain.end", "") != 1 {
		t.Errorf("the record says %v, %d ends", got, e.count("session.chain.end", ""))
	}
	if end := factsOf(e.lastRecord("session.chain.end")); end["reason"] != "expired" || end["sid"] != sid {
		t.Errorf("the end: %v", end)
	}

	e = agentEnv(t)
	_, _, rt = e.issued(scopeRead)
	e.lifetimes(func(l *configv2alpha1.TokenLifetime) { l.AgentRefreshIdle = durationpb.New(day) })
	e.clk.advance(day)
	e.goneRefresh("after the pause of the setting", rt)
}

// The end: 30 days after the consent the session is over although the agent refreshed every day, and the last tokens live no
// longer than the session.
//
// verifies: REQ-SESS-031, REQ-SESS-023
func TestAnAgentSessionEndsWithItsConsentHoweverOftenItRefreshes(t *testing.T) {
	e := agentEnv(t)
	e.clk.advance(700 * time.Millisecond) // the end is not at a whole second, and the times of a token are
	tab := e.shown()
	consented := e.clk.now()
	code := e.codeOf(e.consent(tab.post("allow", scopeRead)))
	e.clk.advance(50 * time.Second)
	rt := e.agentTokens(code)["refresh_token"].(string)
	sid := sidOf(rt)
	ends := consented.Add(30 * day)
	for e.clk.now().Add(day).Before(ends) {
		e.clk.advance(day)
		rt = e.refreshed(rt)["refresh_token"].(string)
		if got := e.store.ttls[key("session-chain", testTenant, sid)]; got != ends.Sub(e.clk.now()) || !e.chainOf(sid).GetEndsAt().AsTime().Equal(ends) {
			t.Fatalf("the session is kept %v and ends at %v", got, e.chainOf(sid).GetEndsAt().AsTime())
		}
	}
	e.clk.advance(ends.Add(-42 * time.Second).Sub(e.clk.now()))
	all := e.refreshed(rt)
	rt = all["refresh_token"].(string)
	if all["expires_in"] != float64(42) {
		t.Errorf("expires_in %v, want the 42 seconds that are left", all["expires_in"])
	}

	// Less than a second is left: no token can be made, and that is found before the rotation.
	e.clk.advance(41*time.Second + 500*time.Millisecond)
	e.refusedRefresh("half a second before the end", refreshRequest(rt), "invalid_grant", "expired")

	// The store would drop the session at its end. Kept, it is session that ends it.
	raw, _, _ := e.store.raw("session-chain", testTenant, sid)
	e.store.putRaw("session-chain", testTenant, sid, raw)
	e.clk.advance(500 * time.Millisecond)
	if !e.clk.now().Equal(ends) || !e.hasChain(sid) {
		t.Fatalf("it is %v, the end is %v", e.clk.now(), ends)
	}
	e.goneRefresh("at the end", rt)
	if got := factsOf(e.lastRecord("session.chain.end"))["reason"]; got != "expired" {
		t.Errorf("the end says %v", got)
	}
}

// A request may ask for a part of the scopes, and the session keeps them all: the next refresh gives all of them again. A
// scope that the person never allowed is refused, also one that the resource declares or that was asked at the start.
//
// verifies: REQ-SESS-023
func TestAnAgentAsksForAPartOfItsScopes(t *testing.T) {
	e := agentEnv(t)
	e.policy.decide = nil // the person holds the administrator's scope too
	_, sid, rt := e.issued(scopeRead, scopeWrite)
	for what, scope := range map[string]string{
		"declared and not allowed": scopeAdmin, "with an allowed one": scopeRead + " " + scopeAdmin, "openid": "openid",
		"offline_access": "offline_access " + scopeRead, "unknown": "example.other",
	} {
		e.refusedRefresh(what, asksScope(rt, scope), "invalid_scope", "scope")
	}

	all := e.refreshed(rt, scopeRead)
	if all["scope"] != scopeRead || all["expires_in"] != float64(600) || jwtClaims(t, all["access_token"].(string))["scope"] != scopeRead {
		t.Errorf("narrower: %v", all)
	}
	if got := scopesOf(e.lastRecord("session.refresh")); !slices.Equal(got, []string{scopeRead}) {
		t.Errorf("the record holds %v", got)
	}
	if got := e.chainOf(sid).GetScope(); got != bothScopes {
		t.Errorf("the chain holds %q", got)
	}
	all = e.refreshed(all["refresh_token"].(string))
	if all["scope"] != bothScopes || all["expires_in"] != float64(300) {
		t.Errorf("full again: %v", all)
	}
	// The order is that of the consent, and a scope named twice is given once.
	if all = e.refreshed(all["refresh_token"].(string), scopeWrite, scopeRead, scopeWrite); all["scope"] != bothScopes {
		t.Errorf("in another order: %v", all["scope"])
	}
}

// scopeChange is a way in which a scope that the person allowed does not stand any more.
type scopeChange struct {
	change func(e *env, scope int)
	// undo brings the scope back.
	undo func(e *env)
}

func scopeChanges() map[string]scopeChange {
	back := func(e *env) { e.resource(func(*configv2alpha1.InstallationClient) {}) }
	scopeOf := func(change func(rs *configv2alpha1.InstallationClient, i int)) func(e *env, i int) {
		return func(e *env, i int) { e.resource(func(rs *configv2alpha1.InstallationClient) { change(rs, i) }) }
	}
	return map[string]scopeChange{
		"lost": {scopeOf(func(rs *configv2alpha1.InstallationClient, i int) {
			rs.Resources[0].Scopes[i].Requires = []string{rsAdmin}
		}), back},
		"removed": {scopeOf(func(rs *configv2alpha1.InstallationClient, i int) {
			rs.Resources[0].Scopes = slices.Delete(rs.Resources[0].Scopes, i, i+1)
		}), back},
		"changes something now": {scopeOf(func(rs *configv2alpha1.InstallationClient, i int) {
			rs.Resources[0].Scopes[i].Changes = true
		}), back},
	}
}

// A scope that the person lost, that the resource does not declare any more, or that changes something now and did not when
// the person allowed it, is left out of the token. The others go on, and the scope is back when it stands again.
//
// verifies: REQ-SESS-064, REQ-CIAM-005
func TestAScopeThatDoesNotStandIsLeftOutAndComesBack(t *testing.T) {
	for name, c := range scopeChanges() {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, sid, rt := e.issued(scopeRead, scopeWrite)
			c.change(e, 0)
			all := e.refreshed(rt)
			if all["scope"] != scopeWrite || jwtClaims(t, all["access_token"].(string))["scope"] != scopeWrite {
				t.Errorf("without it: %v", all)
			}
			if got := scopesOf(e.lastRecord("session.refresh")); !slices.Equal(got, []string{scopeWrite}) {
				t.Errorf("the record holds %v", got)
			}
			if ch := e.chainOf(sid); ch.GetScope() != bothScopes || !slices.Equal(ch.GetConsent().GetChangingScopes(), []string{scopeWrite}) {
				t.Errorf("the chain: %v", ch)
			}
			rt = all["refresh_token"].(string)
			e.refusedRefresh("the scope alone", asksScope(rt, scopeRead), "invalid_scope", "scope")
			c.undo(e)
			if all = e.refreshed(rt); all["scope"] != bothScopes {
				t.Errorf("back again: %v", all["scope"])
			}
		})
	}
}

// When nothing is left the refresh is refused with invalid_scope, ends nothing and rotates nothing: the same token works
// when a scope stands again.
//
// verifies: REQ-SESS-064, REQ-CIAM-005
func TestAnAgentWithNoScopeLeftKeepsItsToken(t *testing.T) {
	for name, c := range scopeChanges() {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, _, rt := e.issued(scopeRead)
			c.change(e, 0)
			for range 3 {
				e.refusedRefresh(name, refreshRequest(rt), "invalid_scope", "scope")
			}
			c.undo(e)
			if all := e.refreshed(rt); all["scope"] != scopeRead {
				t.Errorf("%v", all["scope"])
			}
		})
	}
}

// The right of the person is read at every refresh: a scope whose grant they lose is gone at the next one.
//
// verifies: REQ-SESS-064
func TestAnAgentLosesWhatThePersonLoses(t *testing.T) {
	e := agentEnv(t)
	e.policy.decide = nil
	_, _, rt := e.issued(scopeRead, scopeAdmin)
	all := e.refreshed(rt)
	if all["scope"] != scopeRead+" "+scopeAdmin {
		t.Fatalf("%v", all["scope"])
	}
	e.policy.decide = noAdmin
	all = e.refreshed(all["refresh_token"].(string))
	if all["scope"] != scopeRead || jwtClaims(t, all["access_token"].(string))["scope"] != scopeRead {
		t.Errorf("%v", all["scope"])
	}
	e.policy.decide = nil
	if all = e.refreshed(all["refresh_token"].(string)); all["scope"] != scopeRead+" "+scopeAdmin {
		t.Errorf("%v", all["scope"])
	}
}

// A scope that the person was told changes something, and that does not any more, is still theirs to give, and the token then
// lives as long as one that reads.
func TestAScopeThatStopsChangingIsStillGivenAtARefresh(t *testing.T) {
	e := agentEnv(t)
	_, _, rt := e.issued(scopeRead, scopeWrite)
	e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes[1].Changes = false })
	if all := e.refreshed(rt); all["scope"] != bothScopes || all["expires_in"] != float64(600) {
		t.Errorf("%v", all)
	}
}

// Everything the consent rests on is read again at every refresh. A refusal ends nothing and rotates nothing, so the same
// token works when the reason is gone.
//
// verifies: REQ-CIAM-005, REQ-SESS-023
func TestARefreshReadsWhatTheConsentRestsOn(t *testing.T) {
	stepUp := func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return &policyv2alpha1.DecideResponse{
			Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-no", Digest: "digest-1",
			Reasons: []*policyv2alpha1.Reason{{PolicyId: "fresh-mfa", Annotations: map[string]string{"step_up": "max_age=900"}}},
		}, nil
	}
	allowedAgain := func(e *env, _ string) { e.policy.decide = noAdmin }
	declaredAgain := func(e *env, _ string) { e.resource(func(*configv2alpha1.InstallationClient) {}) }
	for name, c := range map[string]struct {
		change, undo  func(e *env, subject string)
		oauth, reason string
	}{
		"a hold": {
			func(e *env, subject string) { e.store.putRaw("person-hold", testTenant, subject, []byte{1}) },
			func(e *env, subject string) { e.store.remove("person-hold", testTenant, subject) },
			"invalid_grant", "held",
		},
		"policy refuses the client":     {func(e *env, _ string) { e.policy.decide = denyAll }, allowedAgain, "invalid_grant", "denied"},
		"policy wants a fresh sign-in":  {func(e *env, _ string) { e.policy.decide = stepUp }, allowedAgain, "invalid_grant", "step_up"},
		"the upstream declares nothing": {func(e *env, _ string) { e.leavers("") }, func(e *env, _ string) { e.leavers("operator-hold") }, "invalid_grant", "leavers"},
		"the upstream declares what is not known": {
			func(e *env, _ string) { e.leavers("scim") }, func(e *env, _ string) { e.leavers("operator-hold") }, "invalid_grant", "leavers",
		},
		"policy refuses the resource": {
			func(e *env, _ string) {
				e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Requires = []string{rsAdmin} })
			}, declaredAgain, "invalid_grant", "resource_denied",
		},
		"policy refuses the resource client": {
			func(e *env, _ string) {
				e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Requires = []string{rsAdmin} })
			}, declaredAgain, "invalid_grant", "resource_denied",
		},
		"the resource is gone": {
			func(e *env, _ string) {
				e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources = rs.Resources[1:] })
			}, declaredAgain, "invalid_target", "resource",
		},
		"the resource takes no agents": {
			func(e *env, _ string) {
				e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Agents = false })
			}, declaredAgain, "invalid_target", "resource",
		},
		"the resource is another client's": {
			func(e *env, _ string) {
				rs := resourceClient()
				agentResource(rs)
				rs.Id = "another-db"
				e.store.put("installation-client", "", rsClient, &configv2alpha1.InstallationClient{Id: rsClient, Kind: "exchange"})
				e.store.put("installation-client", "", rs.Id, rs)
			},
			func(e *env, subject string) {
				e.store.remove("installation-client", "", "another-db")
				declaredAgain(e, subject)
			}, "invalid_target", "resource",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, sid, rt := e.issued(scopeRead, scopeWrite)
			subject := e.chainOf(sid).GetSubject()
			c.change(e, subject)
			for range 2 {
				e.refusedRefresh(name, refreshRequest(rt), c.oauth, c.reason)
				e.clk.advance(time.Hour)
			}
			c.undo(e, subject)
			if all := e.refreshed(rt); all["scope"] != bothScopes {
				t.Errorf("after it: %v", all["scope"])
			}
		})
	}
}

// The class of the client and that of the session go together, whichever of the two changed, and a refusal ends nothing.
//
// verifies: REQ-SESS-025, REQ-SESS-023
func TestTheClassOfTheClientAndOfTheSessionGoTogether(t *testing.T) {
	for class, want := range map[string][2]string{
		"": {"invalid_grant", "refresh_token"}, "human": {"invalid_grant", "refresh_token"}, "robot": {"unauthorized_client", "session_class"},
	} {
		t.Run("the client of an agent session becomes "+class, func(t *testing.T) {
			e := agentEnv(t)
			_, _, rt := e.issued(scopeRead)
			e.becomes(class)
			e.refusedRefresh(class, refreshRequest(rt), want[0], want[1])
			e.becomes("agent")
			e.refreshed(rt)
		})
	}
	t.Run("the client of a person's session becomes an agent", func(t *testing.T) {
		e := agentEnv(t)
		e.becomes("")
		all, _ := e.redeemed()
		rt := all["refresh_token"].(string)
		e.becomes("agent")
		e.refusedRefresh("agent", refreshRequest(rt), "invalid_grant", "refresh_token")
		e.becomes("")
		if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK || body(t, r)["id_token"] == nil {
			t.Errorf("%d %s", r.GetStatus(), r.GetBody())
		}
	})
	t.Run("the client is gone", func(t *testing.T) {
		e := agentEnv(t)
		_, sid, rt := e.issued(scopeRead)
		e.store.remove("installation-client", "", testClient)
		if r := e.token(refreshRequest(rt)); r.GetStatus() == http.StatusOK || !e.hasChain(sid) {
			t.Errorf("%d %s", r.GetStatus(), r.GetBody())
		}
	})
}

// The refresh token of one client is none of another one's, whatever the classes of the two.
func TestARefreshTokenOfAnotherClientIsRefused(t *testing.T) {
	const other = "other-app"
	for _, class := range []string{"", "agent"} {
		e := agentEnv(t)
		_, _, rt := e.issued(scopeRead)
		e.store.put("installation-client", "", other, &configv2alpha1.InstallationClient{
			Id: other, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, SessionClass: class, DisplayName: "Another agent",
		})
		r := refreshRequest(rt)
		r.ClientId = other
		e.refusedRefresh("class "+class, r, "invalid_grant", "refresh_token")
		e.refreshed(rt)
	}
}

// A chain is refreshed for an agent only with all that a redemption puts into one.
//
// verifies: REQ-SESS-023
func TestAnAgentSessionWithoutItsConsentIsNotRefreshed(t *testing.T) {
	for name, strip := range map[string]func(*sessionv2alpha1.SessionChain){
		"no class":           func(c *sessionv2alpha1.SessionChain) { c.Class = "" },
		"a person's":         func(c *sessionv2alpha1.SessionChain) { c.Class = "human" },
		"an unknown class":   func(c *sessionv2alpha1.SessionChain) { c.Class = "robot" },
		"no consent":         func(c *sessionv2alpha1.SessionChain) { c.Consent = nil },
		"no consent time":    func(c *sessionv2alpha1.SessionChain) { c.Consent.ConsentedAt = nil },
		"no resource":        func(c *sessionv2alpha1.SessionChain) { c.Resource = "" },
		"no resource client": func(c *sessionv2alpha1.SessionChain) { c.ResourceClient = "" },
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, sid, rt := e.issued(scopeRead)
			e.store.change("session-chain", testTenant, sid, func(b []byte) []byte {
				c := protoOf(e.t, b, &sessionv2alpha1.SessionChain{})
				strip(c)
				out, _ := proto.Marshal(c)
				return out
			})
			e.refusedRefresh(name, refreshRequest(rt), "invalid_grant", "refresh_token")
		})
	}
}

// Signing out, in one browser or everywhere, does not matter to an agent: its next refresh works.
func TestAnAgentRefreshesAfterThePersonSignedOut(t *testing.T) {
	e := agentEnv(t)
	tab, _, rt := e.issued(scopeRead)
	tab.signOutPage()
	e.wantPage(tab.signOut(), http.StatusOK, "signed-out")
	if e.made("browser-session") != 0 {
		t.Fatal("the browser is signed in")
	}
	rt = e.refreshed(rt)["refresh_token"].(string)

	e.clk.advance(time.Minute)
	e.mfa("alice", 0)
	mine := e.tab(e.shown().pageBrowser)
	mine.open()
	e.wantPage(mine.press("everywhere"), http.StatusOK, "signed-out-everywhere")
	if e.made("browser-session") != 0 {
		t.Fatal("a browser is signed in")
	}
	e.refreshed(rt)
}

// The person ends it on their page, or an operator does, and the refresh is refused from then on, also for a token that was
// replaced a moment ago.
//
// verifies: REQ-CIAM-013
func TestAnEndedAgentSessionIsNotRefreshed(t *testing.T) {
	for name, end := range map[string]func(e *env, o *operators, tab *consentTab){
		"by the person": func(e *env, _ *operators, tab *consentTab) {
			mine := e.tab(tab.pageBrowser)
			mine.open()
			e.wantPage(mine.press("a0"), http.StatusOK, "sessions")
		},
		"by an operator": func(e *env, o *operators, _ *consentTab) {
			e.becomes("")
			defer e.becomes("agent")
			list := o.mustList("workforce/alice")
			if res, err := o.end(&sessionsv2alpha1.EndRequest{Person: "workforce/alice", List: list.GetList(), Agent: 1}); err != nil || res.GetAgentSessionsEnded() != 1 {
				e.t.Errorf("%v %v", res, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			e.becomes("")
			o := operatorsOf(e)
			e.becomes("agent")
			e.mfa("alice", 0)
			tab, sid, spent := e.issued(scopeRead)
			rt := e.refreshed(spent)["refresh_token"].(string)
			end(e, o, tab)
			if e.hasChain(sid) {
				t.Fatal("the session was not ended")
			}
			e.goneRefresh("the current token", rt)
			e.goneRefresh("the one before", spent)
		})
	}
}

// The rotation is the one of a person's session: the token that was just replaced is answered with the same successor for 30
// seconds, and after that it ends the session.
func TestTheReplacedTokenOfAnAgent(t *testing.T) {
	e := agentEnv(t)
	_, sid, rt := e.issued(scopeRead, scopeWrite)
	next := e.refreshed(rt)["refresh_token"].(string)
	_, version, _ := e.chain(sid)

	e.clk.advance(testGrace - time.Second)
	again := e.refreshed(rt, scopeRead)
	if again["refresh_token"] != next || again["scope"] != scopeRead || again["id_token"] != nil {
		t.Errorf("within the grace: %v", again)
	}
	if facts := factsOf(e.lastRecord("session.refresh")); facts["replay"] != true || facts["client_id"] != testClient {
		t.Errorf("the record: %v", facts)
	}
	if _, now, _ := e.chain(sid); now != version {
		t.Errorf("the retry wrote the chain: %d and %d", version, now)
	}

	e.clk.advance(2 * time.Second)
	e.goneRefresh("after the grace", rt)
	if got := e.lastRecord("session.refresh")["status_code"]; got != "reuse" || e.count("session.chain.end", "") != 1 {
		t.Errorf("the record says %v, %d ends", got, e.count("session.chain.end", ""))
	}
	e.goneRefresh("the successor", next)
}

// What a refresh is refused for is asked of a retry within the grace too.
func TestARetryOfAnAgentIsRefusedAsARefreshIs(t *testing.T) {
	e := agentEnv(t)
	_, sid, rt := e.issued(scopeRead)
	e.refreshed(rt)
	subject := e.chainOf(sid).GetSubject()
	e.store.putRaw("person-hold", testTenant, subject, []byte{1})
	e.refusedRefresh("held", refreshRequest(rt), "invalid_grant", "held")
	e.store.remove("person-hold", testTenant, subject)
	e.resource(func(rs *configv2alpha1.InstallationClient) { rs.Resources[0].Scopes[0].Requires = []string{rsAdmin} })
	e.refusedRefresh("no scope", refreshRequest(rt), "invalid_scope", "scope")
	e.resource(func(*configv2alpha1.InstallationClient) {})
	e.refreshed(rt)
}

// Requests with one token that arrive together are answered with one successor, and one of them rotates.
func TestTwoRefreshesOfAnAgentAtOnce(t *testing.T) {
	const requests = 6
	e := agentEnv(t)
	_, sid, rt := e.issued(scopeRead)
	_, before, _ := e.chain(sid)
	replicas := []*sessiond.Service{e.svc, e.replica()}
	var arrived, done sync.WaitGroup
	arrived.Add(requests)
	release := make(chan struct{})
	e.key.macHook = func(label string) {
		if label == successorLabel {
			arrived.Done()
			<-release
		}
	}
	tokens := make([]string, requests)
	for i := range tokens {
		done.Go(func() {
			if _, b := tokenAt(t, replicas[i%2], rt); b != nil && b["scope"] == scopeRead && b["id_token"] == nil {
				tokens[i], _ = b["refresh_token"].(string)
			}
		})
	}
	arrived.Wait()
	close(release)
	done.Wait()
	e.key.macHook = nil
	for i, tk := range tokens {
		if tk == "" || tk != tokens[0] {
			t.Fatalf("answer %d is %q, the first %q", i, tk, tokens[0])
		}
	}
	if c, version, ok := e.chain(sid); !ok || version != before+1 || c.GetGeneration() != 1 {
		t.Errorf("there %v, version %d (was %d), generation %d", ok, version, before, c.GetGeneration())
	}
	if granted, replays := e.grants(); granted != requests || replays != requests-1 {
		t.Errorf("%d granted, %d of them replays", granted, replays)
	}
}

// updatesChain says whether the batch rotates a chain.
func updatesChain(ops []*storev2alpha1.Operation) bool {
	return slices.ContainsFunc(ops, func(op *storev2alpha1.Operation) bool {
		return op.GetVerb() == storev2alpha1.Verb_UPDATE && op.GetAddress().GetKind() == "session-chain"
	})
}

// The person or an operator ends the session after a refresh read it and before it writes: the write fails, no token leaves
// (the ones that were signed for it are dropped) and the session is not made again.
//
// verifies: REQ-CIAM-013
func TestAnAgentSessionThatEndsWhileItRefreshes(t *testing.T) {
	for name, by := range map[string]func(e *env, o *operators, mine *sessionsTab){
		"by the person": func(_ *env, _ *operators, mine *sessionsTab) { mine.press("a0") },
		"by an operator": func(e *env, o *operators, _ *sessionsTab) {
			e.becomes("")
			defer e.becomes("agent")
			if _, err := o.endAll("workforce/alice"); err != nil {
				e.t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			e.becomes("")
			o := operatorsOf(e)
			e.becomes("agent")
			e.mfa("alice", 0)
			tab, sid, rt := e.issued(scopeRead)
			mine := e.tab(tab.pageBrowser)
			mine.open()
			raced := false
			e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
				if raced || !updatesChain(ops) {
					return
				}
				raced = true
				s.mu.Unlock()
				defer s.mu.Lock()
				by(e, o, mine)
				if e.hasChain(sid) {
					t.Error("the session was not ended")
				}
			}
			r := e.token(refreshRequest(rt))
			if b := body(t, r); r.GetStatus() != http.StatusBadRequest || b["error"] != "invalid_grant" || b["access_token"] != nil || b["refresh_token"] != nil {
				t.Errorf("%d %s", r.GetStatus(), r.GetBody())
			}
			if e.hasChain(sid) {
				t.Error("the session is there")
			}
			e.store.beforeWrite = nil
			if !raced {
				t.Fatal("the refresh did not write")
			}
			if granted, _ := e.grants(); granted != 0 {
				t.Errorf("%d refreshes granted", granted)
			}
		})
	}
}

// A retry within the grace writes nothing, so no conditional write tells it that the session ended meanwhile: it looks once
// more before the token is made. The same holds for a refresh that lost the race to its twin.
//
// verifies: REQ-CIAM-013
func TestAnAgentSessionThatEndsWhileItIsRetried(t *testing.T) {
	// endAt ends the session at the read of it with this number.
	endAt := func(e *env, sid string, read int) *int {
		n := new(int)
		e.store.beforeGet = func(s *fakeStore, a *typev2alpha1.Address) {
			if a.GetKind() != "session-chain" || a.GetId() != sid {
				return
			}
			if *n++; *n == read {
				delete(s.items, key("session-chain", testTenant, sid))
			}
		}
		return n
	}
	t.Run("a retry", func(t *testing.T) {
		e := agentEnv(t)
		_, sid, rt := e.issued(scopeRead)
		e.refreshed(rt)
		reads := endAt(e, sid, 2)
		e.goneRefresh("a retry", rt)
		if *reads != 2 {
			t.Errorf("%d reads", *reads)
		}
	})
	t.Run("the twin of a refresh", func(t *testing.T) {
		e := agentEnv(t)
		_, sid, rt := e.issued(scopeRead)
		var reads *int
		e.store.beforeWrite = func(s *fakeStore, ops []*storev2alpha1.Operation) {
			if reads != nil || !updatesChain(ops) {
				return
			}
			reads = new(int)
			s.mu.Unlock()
			defer s.mu.Lock()
			if status, _ := tokenAt(t, e.replica(), rt); status != http.StatusOK {
				t.Errorf("the twin: %d", status)
			}
			reads = endAt(e, sid, 2)
		}
		r := e.token(refreshRequest(rt))
		if r.GetStatus() != http.StatusBadRequest || body(t, r)["error"] != "invalid_grant" || e.hasChain(sid) || *reads != 2 {
			t.Errorf("%d %s, %d reads", r.GetStatus(), r.GetBody(), *reads)
		}
	})
}

// A refresh that cannot be recorded, or whose token cannot be signed, gives no token, and the same refresh token works
// afterwards. The record comes after the rotation, so the token is then answered as a retry; the signature comes before it,
// so nothing was spent and the token is rotated as a first time.
func TestAnAgentRefreshThatCannotBeRecordedGivesNoToken(t *testing.T) {
	for name, c := range map[string]struct {
		broken func(e *env, err error)
		replay bool
	}{
		"the log":    {func(e *env, err error) { e.transport.err = err }, true},
		"the signer": {func(e *env, err error) { e.signer.err = err }, false},
	} {
		broken := c.broken
		t.Run(name, func(t *testing.T) {
			e := agentEnv(t)
			_, _, rt := e.issued(scopeRead)
			broken(e, errors.New("broken"))
			if res, err := e.client.Token(context.Background(), connect.NewRequest(refreshRequest(rt))); err == nil {
				t.Errorf("answered %d %s", res.Msg.GetStatus(), res.Msg.GetBody())
			}
			broken(e, nil)
			e.refreshed(rt)
			if facts := factsOf(e.lastRecord("session.refresh")); (facts["replay"] == true) != c.replay {
				t.Errorf("the record: %v", facts)
			}
		})
	}
}

// The token of a refresh is refused where a first token is: at UserInfo and at the API of the operators, for a person who is
// an operator too. That exchange and kv refuse it is held by the shared vectors (TestTheLifetimeAndTheClaimsOfAnAgentToken).
func TestARefreshedAgentTokenIsRefusedElsewhere(t *testing.T) {
	e := agentEnv(t)
	e.becomes("")
	o := operatorsOf(e)
	e.becomes("agent")
	e.mfa("alice", 0)
	_, _, rt := e.issued(scopeRead)
	token := e.refreshed(rt)["access_token"].(string)
	for _, class := range []string{"agent", ""} {
		e.becomes(class)
		if u := e.userinfo(bearerOf(token)); u.GetStatus() != http.StatusUnauthorized {
			t.Errorf("class %q: userinfo %d %s", class, u.GetStatus(), u.GetBody())
		}
		_, err := o.sessions.List(context.Background(), ask(token, &sessionsv2alpha1.ListRequest{Person: "workforce/alice"}))
		if code := connect.CodeOf(err); err == nil || code != connect.CodeUnauthenticated && code != connect.CodePermissionDenied {
			t.Errorf("class %q: %v", class, err)
		}
	}
}
