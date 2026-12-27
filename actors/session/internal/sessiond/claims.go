package sessiond

import (
	"encoding/json"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/groupsclaim"
	lifetimekit "sluis.id/kits/go/lifetime"
)

// claims is the input of a token's claim set (0020 "The claims of a token"). The set is fixed: signer refuses a claim
// outside it, and the table below is where session says which ones it fills.
type claims struct {
	issuer, audience, subject, sid string
	issuedAt, expires              time.Time
	assure                         assurance
	groups                         []string
	nonce                          string // ID token only
	jti, clientID                  string // access token only
	// actor and scope are the act.sub and the scope of the access token of an agent session (0097); actor is empty on every
	// other token, which then has neither claim.
	actor, scope string
}

// idToken is the claim set of an ID token: iss, sub, aud, exp, iat, the nonce when the client sent one,
// auth_time, acr and amr as the upstream said them (absent stays absent), sid and groups.
func (c claims) idToken() ([]byte, error) {
	m := c.common()
	if c.nonce != "" {
		m["nonce"] = c.nonce
	}
	return json.Marshal(m)
}

// logoutEvent is the one member of the events claim of a logout token (OpenID Connect Back-Channel Logout 1.0 section 2.4).
const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// logoutClaims is the claim set of a logout token (section 2.4, REQ-SESS-009, REQ-SESS-053): iss, aud, iat, exp, jti, sid
// and events, and no other. It has no nonce and no sub: the sid names the session, and the token names no person.
func logoutClaims(issuer, audience, sid, jti string, now time.Time) ([]byte, error) {
	return json.Marshal(map[string]any{
		"iss": issuer, "aud": audience, "iat": now.Unix(), "exp": now.Add(logoutTokenLifetime).Unix(),
		"jti": jti, "sid": sid, "events": map[string]any{logoutEvent: map[string]any{}},
	})
}

// accessToken is the claim set of an access token (RFC 9068 section 2.2): the common ones plus jti and
// client_id.
func (c claims) accessToken() ([]byte, error) {
	m := c.common()
	m["jti"] = c.jti
	m["client_id"] = c.clientID
	if c.actor != "" {
		m["act"] = map[string]any{"sub": c.actor}
		m["scope"] = c.scope
	}
	return json.Marshal(m)
}

func (c claims) common() map[string]any {
	m := map[string]any{
		"iss": c.issuer, "sub": c.subject, "aud": c.audience,
		"iat": c.issuedAt.Unix(), "exp": c.expires.Unix(),
		"sid": c.sid,
	}
	if c.assure.hasAuthTime {
		m["auth_time"] = c.assure.authTime.Unix()
	}
	if c.assure.acr != nil {
		m["acr"] = *c.assure.acr
	}
	if len(c.assure.amr) > 0 {
		m["amr"] = c.assure.amr
	}
	if len(c.groups) > 0 {
		m["groups"] = c.groups
	}
	return m
}

// groupsOf is the groups claim of a token for the client (0020): the held grant names whose <scope>:<thing> pair appears
// among the pairs of the client's requires, and those of the things its groups override names, written with the client's
// delimiter. Narrowing never changes what requires admits: admission was decided on the full set. The rule is the one
// exchange applies (kits/go/groupsclaim). The result is sorted and has no repeats; it is empty, never nil.
func groupsOf(held []string, c *configv2alpha1.InstallationClient) []string {
	return groupsclaim.For(held, groupsclaim.Audience{Requires: c.GetRequires(), Things: c.GetGroups(), Delimiter: c.GetGroupsDelimiter()})
}

// expiry is the exp of a token: the earliest of the issuer's lifetime for the type, the client's ttl_cap and the end
// of the session chain that backs it (0020 "Lifetimes"). zero ttlCap means the client sets none; more are the caps of the
// resource client and of the resource, for an access token of a resource. ok is false when the
// token would not live a second. The rule is the one exchange applies (kits/go/lifetime).
func expiry(now time.Time, lifetime, ttlCap time.Duration, chainEnd time.Time, more ...time.Duration) (exp time.Time, ok bool) {
	_, e, ok := lifetimekit.Expiry(now, lifetimekit.Limits{Issuer: lifetime, Caps: append([]time.Duration{ttlCap}, more...), Ends: []time.Time{chainEnd}})
	return time.Unix(e, 0), ok
}
