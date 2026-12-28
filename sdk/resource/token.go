package resource

// The reader of the Authorization header and of an access token.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// maxToken is the longest access token that is read, in bytes.
	maxToken = 8192
	// skew is the leeway for the clocks of the two sides on exp, iat and nbf.
	skew = 30 * time.Second
	// maxLife is the longest an access token may say it lives.
	maxLife = time.Hour
	// maxScopes and maxScope bound the scopes of a token, as sluis signs them.
	maxScopes = 16
	maxScope  = 64
	// maxName bounds a kid.
	maxName = 256
	// maxNumber is the largest number that JSON carries exactly.
	maxNumber = 1<<53 - 1
)

// Reason says why a request was not let through. The words are a closed list, for a log or a meter. A reason is never a
// token or the value of a claim, and it is not told to the caller.
type Reason string

// The reasons.
const (
	ReasonNoToken     Reason = "no_token"           // no bearer token was sent
	ReasonHeader      Reason = "header"             // two Authorization headers, or a malformed one
	ReasonSize        Reason = "size"               // the token is too long
	ReasonForm        Reason = "form"               // not a compact JWS of JSON objects
	ReasonAlgorithm   Reason = "algorithm"          // not ES384
	ReasonType        Reason = "type"               // typ is not at+jwt
	ReasonKey         Reason = "key"                // no kid, or one that the issuer does not have
	ReasonSignature   Reason = "signature"          // the signature does not verify
	ReasonIssuer      Reason = "issuer"             // iss is not the issuer
	ReasonAudience    Reason = "audience"           // aud is not this endpoint's client, alone
	ReasonExpired     Reason = "expired"            // exp has passed
	ReasonNotYet      Reason = "not_yet"            // iat or nbf is in the future
	ReasonLifetime    Reason = "lifetime"           // the token lives longer than one hour
	ReasonClaims      Reason = "claims"             // a claim is missing or of the wrong type
	ReasonAct         Reason = "act"                // act is not one sub, or stands without scope
	ReasonScopeForm   Reason = "scope"              // scope is malformed
	ReasonSession     Reason = "session"            // an agent's token with no sid
	ReasonPerson      Reason = "person"             // a person's own token, where only an agent's is taken
	ReasonFront       Reason = "front"              // not from whom the endpoint takes an agent's token
	ReasonScope       Reason = "insufficient_scope" // a scope that the endpoint requires is missing
	ReasonUnavailable Reason = "unavailable"        // the keys of the issuer cannot be had
)

// bearer reads the token of the Authorization header values of one request. A request with no bearer token has the
// reason [ReasonNoToken]; two headers or a malformed one have [ReasonHeader].
func bearer(values []string) (string, Reason) {
	switch {
	case len(values) == 0:
		return "", ReasonNoToken
	case len(values) > 1:
		return "", ReasonHeader
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		if len(scheme) > len("Bearer") && strings.EqualFold(scheme[:len("Bearer")], "Bearer") {
			return "", ReasonHeader
		}
		return "", ReasonNoToken
	}
	if len(token) > maxToken {
		return "", ReasonSize
	}
	if !token68(token) {
		return "", ReasonHeader
	}
	return token, ""
}

// token68 is the form of a bearer token (RFC 6750 section 2.1).
func token68(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && strings.IndexByte("-._~+/", c) < 0 {
			return false
		}
	}
	return true
}

// signed is a token whose form and header hold, with its signature not yet checked.
type signed struct {
	jws *jose.JSONWebSignature
	kid string
}

// refusedMembers are the header members that would let a token name its own key or change what is signed.
var refusedMembers = []string{"jwk", "jku", "x5u", "x5c", "crit", "b64"}

// readToken holds the form and the header of an access token: a compact JWS with one signature, ES384, typ at+jwt and a
// kid.
func readToken(raw string) (signed, Reason) {
	var s signed
	if len(raw) > maxToken {
		return s, ReasonSize
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return s, ReasonForm
	}
	var decoded [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.Strict().DecodeString(p)
		// The decoder passes over a line break, which a compact JWS does not have.
		if err != nil || len(b) == 0 || strings.ContainsAny(p, "\r\n") {
			return s, ReasonForm
		}
		decoded[i] = b
	}
	head, ok := object(decoded[0])
	if !ok {
		return s, ReasonForm
	}
	if alg, _ := text(head, "alg"); alg != string(jose.ES384) {
		return s, ReasonAlgorithm
	}
	if typ, _ := text(head, "typ"); typ != "at+jwt" {
		return s, ReasonType
	}
	for _, m := range refusedMembers {
		if _, has := head[m]; has {
			return s, ReasonForm
		}
	}
	kid, _ := text(head, "kid")
	if kid == "" || len(kid) > maxName {
		return s, ReasonKey
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES384})
	if err != nil || len(jws.Signatures) != 1 {
		return s, ReasonForm
	}
	return signed{jws: jws, kid: kid}, ""
}

// verify checks a token for an endpoint and returns who calls.
func (s *Server) verify(ctx context.Context, e *Endpoint, raw string) (Caller, Reason) {
	t, reason := readToken(raw)
	if reason != "" {
		return Caller{}, reason
	}
	key, reason := s.keys.key(ctx, t.kid)
	if reason != "" {
		return Caller{}, reason
	}
	payload, err := t.jws.Verify(key)
	if err != nil {
		return Caller{}, ReasonSignature
	}
	c, reason := readClaims(payload, s.issuer.issuer, e.ClientID, s.keys.now())
	if reason != "" {
		return Caller{}, reason
	}
	switch {
	case c.Agent == "":
		if !e.AllowPerson {
			return Caller{}, ReasonPerson
		}
	case len(e.Fronts) == 0:
		if c.Client != c.Agent {
			return Caller{}, ReasonFront
		}
	default:
		if c.Client == c.Agent || !slices.Contains(e.Fronts, c.Client) {
			return Caller{}, ReasonFront
		}
	}
	// A person's own token has no scope, so none is asked of it.
	if c.Agent != "" {
		for _, want := range e.Required {
			if !slices.Contains(c.Scopes, want) {
				return Caller{}, ReasonScope
			}
		}
	}
	return c, ""
}

// readClaims holds the claims of a token whose signature has been checked. A claim that is not named here is ignored.
func readClaims(payload []byte, issuer, audience string, now time.Time) (Caller, Reason) {
	var c Caller
	no := func(r Reason) (Caller, Reason) { return Caller{}, r }
	m, ok := object(payload)
	if !ok {
		return no(ReasonForm)
	}
	if iss, _ := text(m, "iss"); iss != issuer {
		return no(ReasonIssuer)
	}
	if aud, ok := text(m, "aud"); !ok || aud != audience {
		return no(ReasonAudience)
	}
	var jti string
	for name, into := range map[string]*string{"sub": &c.Person, "jti": &jti, "client_id": &c.Client} {
		v, _ := text(m, name)
		if v == "" {
			return no(ReasonClaims)
		}
		*into = v
	}
	exp, ok := number(m, "exp")
	if !ok {
		return no(ReasonClaims)
	}
	iat, ok := number(m, "iat")
	if !ok {
		return no(ReasonClaims)
	}
	c.Expires = time.Unix(exp, 0)
	if !now.Before(c.Expires.Add(skew)) {
		return no(ReasonExpired)
	}
	latest := now.Add(skew)
	if time.Unix(iat, 0).After(latest) {
		return no(ReasonNotYet)
	}
	if _, has := m["nbf"]; has {
		nbf, ok := number(m, "nbf")
		if !ok {
			return no(ReasonClaims)
		}
		if time.Unix(nbf, 0).After(latest) {
			return no(ReasonNotYet)
		}
	}
	if exp <= iat || exp-iat > int64(maxLife/time.Second) {
		return no(ReasonLifetime)
	}
	for name, into := range map[string]*string{"sid": &c.Session, "acr": &c.ACR} {
		if _, has := m[name]; has {
			v, ok := text(m, name)
			if !ok {
				return no(ReasonClaims)
			}
			*into = v
		}
	}
	for name, into := range map[string]*[]string{"groups": &c.Groups, "amr": &c.AMR} {
		if _, has := m[name]; has {
			v, ok := texts(m, name)
			if !ok {
				return no(ReasonClaims)
			}
			*into = v
		}
	}
	if _, has := m["auth_time"]; has {
		at, ok := number(m, "auth_time")
		if !ok {
			return no(ReasonClaims)
		}
		c.AuthTime = time.Unix(at, 0)
	}

	act, acted := m["act"]
	_, scoped := m["scope"]
	if acted != scoped {
		return no(ReasonAct)
	}
	if !acted {
		return c, ""
	}
	a, ok := object(act)
	if !ok || len(a) != 1 {
		return no(ReasonAct)
	}
	if c.Agent, _ = text(a, "sub"); c.Agent == "" {
		return no(ReasonAct)
	}
	scope, _ := text(m, "scope")
	if c.Scopes, ok = scopesOf(scope); !ok {
		return no(ReasonScopeForm)
	}
	if c.Session == "" {
		return no(ReasonSession)
	}
	return c, ""
}

// number is a member that is a whole number that is not negative.
func number(m map[string]json.RawMessage, name string) (int64, bool) {
	n, err := strconv.ParseInt(string(m[name]), 10, 64)
	return n, err == nil && n >= 0 && n <= maxNumber
}

// texts is a member that is an array of strings.
func texts(m map[string]json.RawMessage, name string) ([]string, bool) {
	var raw []json.RawMessage
	if v := m[name]; len(v) == 0 || v[0] != '[' || json.Unmarshal(v, &raw) != nil {
		return nil, false
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := text(map[string]json.RawMessage{name: v}, name)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// scopesOf reads a scope claim: names with one space between two, at least one, at most 16 and none twice.
func scopesOf(scope string) ([]string, bool) {
	names := strings.Split(scope, " ")
	return names, scopeNames(names)
}

// scopeNames holds the names of at most 16 scopes, each well formed and none twice.
func scopeNames(names []string) bool {
	if len(names) > maxScopes {
		return false
	}
	for i, n := range names {
		if !scopeName(n) || slices.Contains(names[:i], n) {
			return false
		}
	}
	return true
}

// scopeName is at most 64 bytes of lower-case letters, digits, ".", "-", "_" and ":".
func scopeName(n string) bool {
	if n == "" || len(n) > maxScope {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte(".-_:", c) < 0 {
			return false
		}
	}
	return true
}
