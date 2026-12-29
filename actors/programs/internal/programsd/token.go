package programsd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"

	"atoom.id/socket"
	"sluis.id/kits/go/k8stoken"
)

// algorithms are the signatures a cluster may make: what the API server signs with.
var algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}

// refusedHeaders are the members of a JOSE header that name or carry a key, or change how the token is read (RFC 7515 section
// 4.1). The API server sends none of them. A token with one is refused before its signature is looked at.
var refusedHeaders = []string{"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256", "crit", "b64"}

// A tokenFault is why a token was refused: a fixed word for the journal. The caller is told `token` for each of them.
type tokenFault string

func (f tokenFault) Error() string { return string(f) }

const (
	faultMissing   tokenFault = "missing"
	faultMalformed tokenFault = "malformed"
	faultSize      tokenFault = "size"
	faultHeader    tokenFault = "header"
	faultAlgorithm tokenFault = "algorithm"
	faultKid       tokenFault = "kid"
	faultIssuer    tokenFault = "issuer"
	faultSignature tokenFault = "signature"
	faultClaims    tokenFault = "claims"
	faultNotBound  tokenFault = "not_bound"
	faultExpired   tokenFault = "expired"
	faultLife      tokenFault = "life"
	faultAudience  tokenFault = "audience"
	// faultKeys is not about the token: nobody can be known now. The listener answers it with unavailable / keys.
	faultKeys tokenFault = socket.DetailKeys
)

// Authenticator says which workload shows a token (ADR 0110, "Who asks"). It is the authenticator of the listener, so it runs
// before a message is read. It opens no connection: the keys of the clusters come from the configuration.
type Authenticator struct {
	cfg     *Config
	now     func() time.Time
	unknown k8stoken.UnknownKeys
}

// Authenticate is the hook of atoom's listener.
func (a *Authenticator) Authenticate(ctx context.Context, h http.Header, _ *tls.ConnectionState) (socket.Workload, error) {
	raw, err := bearer(h)
	if err != nil {
		return socket.Workload{}, err
	}
	tok, err := parseToken(raw)
	if err != nil {
		return socket.Workload{}, err
	}
	trust, err := a.cfg.trusted(ctx)
	if err != nil {
		slog.Debug("the clusters cannot be read", causeOf(err)...)
		return socket.Workload{}, faultKeys
	}
	w, err := a.verify(tok, trust)
	if err != nil {
		return socket.Workload{}, err
	}
	return socket.Workload{
		Issuer: tok.issuer, Cluster: w.Cluster, Namespace: w.Namespace, ServiceAccount: w.ServiceAccount,
		Pod: w.Pod, PodUID: w.PodUID,
		TokenID: w.Proof, // the hash of the issuer and the jti, never the jti
	}, nil
}

// bearer is the one token of a request (RFC 6750 section 2.1).
func bearer(h http.Header) (string, error) {
	v := h.Values("Authorization")
	switch {
	case len(v) == 0:
		return "", faultMissing
	case len(v) > 1:
		return "", faultMalformed
	}
	scheme, token, ok := strings.Cut(v[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", faultMalformed
	}
	return token, nil
}

// token is a token that was read and not verified. Nothing of it is believed but by verify.
type token struct {
	jws       *jose.JSONWebSignature
	algorithm string
	kid       string
	issuer    string // picks the keys, and only the keys
}

// parseToken reads a compact JWS strictly: one way to write each token, one meaning for each member.
func parseToken(raw string) (*token, error) {
	if len(raw) > k8stoken.MaxToken {
		return nil, faultSize
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, faultMalformed
	}
	var decoded [3][]byte
	for i, p := range parts {
		b, ok := base64url(p)
		if !ok {
			return nil, faultMalformed
		}
		decoded[i] = b
	}
	header, ok := object(decoded[0])
	if !ok {
		return nil, faultMalformed
	}
	for name := range header {
		for _, bad := range refusedHeaders {
			if strings.EqualFold(name, bad) {
				return nil, faultHeader
			}
		}
	}
	t := token{algorithm: text(header["alg"]), kid: text(header["kid"])}
	if t.algorithm != string(jose.RS256) && t.algorithm != string(jose.ES256) {
		return nil, faultAlgorithm
	}
	if t.kid == "" {
		return nil, faultKid
	}
	payload, ok := object(decoded[1])
	if !ok {
		return nil, faultMalformed
	}
	if t.issuer = text(payload["iss"]); t.issuer == "" {
		return nil, faultClaims
	}
	jws, err := jose.ParseSignedCompact(raw, algorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, faultMalformed
	}
	// The library reads the header by itself. It must have read what was checked here.
	if h := jws.Signatures[0].Protected; h.Algorithm != t.algorithm || h.KeyID != t.kid {
		return nil, faultMalformed
	}
	t.jws = jws
	return &t, nil
}

// base64url decodes base64url without padding, and takes only the one text that the octets have. The decoder of the standard
// library skips line breaks, so the alphabet is checked first.
func base64url(s string) ([]byte, bool) {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil
}

// object reads a JSON object: UTF-8, no member twice, nothing after it.
func object(b []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(b) || !k8stoken.Plain(b) {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// text is a JSON string, and "" for anything else.
func text(raw json.RawMessage) string {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return ""
	}
	return *s
}

// verify checks a token against the clusters that are trusted, and says whose it is.
func (a *Authenticator) verify(t *token, trust *trusted) (*k8stoken.Workload, error) {
	c := trust.clusters[t.issuer]
	if c == nil {
		return nil, faultIssuer
	}
	payload, err := c.verify(t)
	if err != nil {
		if kid, silent, ok := a.unknown.Warn(t.issuer, c.declared, t.kid, a.now()); ok {
			slog.Warn("a token names a key that its cluster does not have in ProgramTrust", "cluster", c.name, "kid", kid, "not_logged", silent)
		}
		return nil, err
	}
	w, aud, err := k8stoken.Read(payload, k8stoken.Issuer{Issuer: t.issuer, Cluster: c.name, TrustDomain: trust.domain})
	switch {
	case errors.Is(err, k8stoken.ErrNotBound):
		return nil, faultNotBound
	case err != nil:
		return nil, faultClaims
	}
	m, ok := object(payload)
	if !ok {
		return nil, faultClaims
	}
	exp, iat, nbf, ok := times(m)
	if !ok || iat == nil {
		return nil, faultClaims
	}
	issued, expires, err := k8stoken.Times(exp, iat, nbf, a.now())
	switch {
	case errors.Is(err, k8stoken.ErrExpired):
		return nil, faultExpired
	case err != nil:
		return nil, faultClaims
	case !k8stoken.ShortLived(issued, expires):
		return nil, faultLife
	case !k8stoken.OnlyAudience(aud, trust.audience):
		return nil, faultAudience
	}
	return w, nil
}

// verify checks the signature with the one key that the token names, of exactly this cluster, and returns what was signed.
func (c *cluster) verify(t *token) ([]byte, error) {
	known := false
	for _, k := range c.keys.Key(t.kid) {
		known = true
		if !k8stoken.Signs(k) || k.Algorithm != "" && k.Algorithm != t.algorithm {
			continue
		}
		// ES256 is P-256 (RFC 7518 section 3.4). The library checks the length of the signature and not the curve.
		if ec, ok := k.Key.(*ecdsa.PublicKey); ok && ec.Curve != elliptic.P256() {
			continue
		}
		if payload, err := t.jws.Verify(k); err == nil {
			return payload, nil
		}
	}
	if !known {
		return nil, faultKid
	}
	return nil, faultSignature
}

// times reads the times of a token. A claim that is not there is nil, and one that is no whole number refuses the token.
func times(m map[string]json.RawMessage) (exp, iat, nbf *int64, ok bool) {
	for _, c := range []struct {
		name string
		to   **int64
	}{{"exp", &exp}, {"iat", &iat}, {"nbf", &nbf}} {
		raw, there := m[c.name]
		if !there {
			continue
		}
		n, whole := k8stoken.Seconds(raw)
		if !whole {
			return nil, nil, nil, false
		}
		*c.to = &n
	}
	return exp, iat, nbf, true
}
