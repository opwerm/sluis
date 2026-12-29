// Package k8stoken holds the checks of a projected Kubernetes ServiceAccount token that every door of sluis makes, so that
// two doors cannot come to read one token in two ways: exchange (ADR 0109) and programs (ADR 0110) use them.
//
// It decides nothing alone. The caller parses the token, chooses the trust entry and says in what order the checks run,
// because the record of a refusal differs. The keys come from the configuration: nothing here opens a connection.
package k8stoken

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-jose/go-jose/v4"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/subject"
)

const (
	// MaxToken bounds a token. One of the API server is about 1 KiB.
	MaxToken = 16 << 10

	// MaxLife is the longest life of a token, from iat to exp (ADR 0109). The token may be shown more than once, so its
	// life bounds what a copy is worth. An hour is what the kubelet asks for by default.
	MaxLife = time.Hour

	// Skew is the leeway for the clocks of the two sides, on iat and nbf. exp has none: a token that has expired is over.
	Skew = 30 * time.Second

	// maxKeys bounds a key set of an issuer.
	maxKeys = 32

	// minRSABits is the smallest RSA key an issuer may sign with.
	minRSABits = 2048

	// quiet is how long the log says nothing more about an issuer after a line about a key it does not hold.
	quiet = 30 * time.Second
)

// The checks a verified token can fail here. The text is the closed reason of the audit record.
var (
	ErrClaims   = errors.New("claims")    // a claim is missing, malformed or in conflict with another
	ErrExpired  = errors.New("expired")   // the token is over
	ErrNotBound = errors.New("not_bound") // it names no pod, or has no jti
)

// Issuer is the trust entry of a cluster: who signs its tokens, and what the configuration calls it.
type Issuer struct {
	Issuer      string
	Cluster     string
	TrustDomain string // of the boundary: the first part of a workload's ID
}

// Workload is the verified identity of a program in a Kubernetes cluster: the claims of its projected ServiceAccount
// token, and the name of the cluster, which the trust entry gives (ADR 0109).
type Workload struct {
	// ID is the SPIFFE ID, `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<name>` (ADR 0022).
	ID             string
	Cluster        string
	Namespace      string
	ServiceAccount string
	// Pod and PodUID name the pod that the token is bound to. They are for the audit record: the pod is not part of who the
	// workload is.
	Pod, PodUID string
	// Proof is the SHA-384 of the issuer and the jti in lower-case hexadecimal: two uses of one token have the same one, and
	// it gives neither away.
	Proof string
}

// object is an object that a token names.
type object struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// uid is the form of a pod's UID that a record takes. The API server makes a UUID.
var uid = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// objectName says whether a name is one that the API server gives an object: a DNS subdomain (RFC 1123), at most 253
// characters. A name beyond it would fit neither the workload's ID nor the audit record, and the record would be lost.
func objectName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// Read reads who the workload of a verified token is, and its `aud`. The error is ErrClaims or ErrNotBound; one that a
// name of the configuration caused wraps its cause too.
func Read(payload []byte, iss Issuer) (*Workload, json.RawMessage, error) {
	var m struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		JTI string          `json:"jti"`
		K8s struct {
			Namespace      string `json:"namespace"`
			Pod            object `json:"pod"`
			ServiceAccount object `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}
	if json.Unmarshal(payload, &m) != nil || m.Iss != iss.Issuer {
		return nil, nil, ErrClaims
	}
	k := m.K8s
	// The API server writes the same names in `sub`. A token whose two halves disagree is not one of its tokens.
	if !objectName(k.Namespace) || !objectName(k.ServiceAccount.Name) ||
		m.Sub != "system:serviceaccount:"+k.Namespace+":"+k.ServiceAccount.Name {
		return nil, nil, ErrClaims
	}
	id, err := subject.ServiceAccountID(iss.TrustDomain, iss.Cluster, k.Namespace, k.ServiceAccount.Name)
	if err != nil {
		// The loader refuses an entry without a cluster and a boundary without a trust domain, so what is left is a name of
		// dots, which no Kubernetes object has.
		return nil, nil, &nameError{err}
	}
	// A record needs the pod and the jti, so a token without them is refused with no workload in its record.
	if k.Pod.Name == "" || k.Pod.UID == "" || m.JTI == "" {
		return nil, nil, ErrNotBound
	}
	if !objectName(k.Pod.Name) || !uid.MatchString(k.Pod.UID) {
		return nil, nil, ErrClaims
	}
	h := sha512.New384()
	h.Write([]byte(m.Iss))
	h.Write([]byte{0})
	h.Write([]byte(m.JTI))
	return &Workload{
		ID: id, Cluster: iss.Cluster, Namespace: k.Namespace, ServiceAccount: k.ServiceAccount.Name,
		Pod: k.Pod.Name, PodUID: k.Pod.UID, Proof: hex.EncodeToString(h.Sum(nil)),
	}, m.Aud, nil
}

// nameError is ErrClaims for a workload that has no name: the cause is for the log of the door.
type nameError struct{ cause error }

func (e *nameError) Error() string   { return ErrClaims.Error() }
func (e *nameError) Unwrap() []error { return []error{ErrClaims, e.cause} }

// NoName returns why a workload has no name, when that is what Read refused, and nil otherwise.
func NoName(err error) error {
	if e, ok := errors.AsType[*nameError](err); ok {
		return e.cause
	}
	return nil
}

// Seconds reads a NumericDate (RFC 7519 section 2) that is a whole number and not negative.
func Seconds(raw json.RawMessage) (int64, bool) {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return n, err == nil && n >= 0
}

// Times checks the times of a token against the clock. A claim that is not there is nil: exp is required, and issued is
// the zero time without iat. The error is ErrClaims or ErrExpired.
func Times(exp, iat, nbf *int64, now time.Time) (issued, expires time.Time, err error) {
	if exp == nil {
		return issued, expires, ErrClaims
	}
	expires = time.Unix(*exp, 0)
	if !expires.After(now) {
		return issued, expires, ErrExpired
	}
	if iat != nil {
		issued = time.Unix(*iat, 0)
		if issued.After(now.Add(Skew)) {
			return issued, expires, ErrClaims
		}
	}
	if nbf != nil && time.Unix(*nbf, 0).After(now.Add(Skew)) {
		return issued, expires, ErrClaims
	}
	return issued, expires, nil
}

// ShortLived says whether a token says since when it is valid, and lives for MaxLife at most.
func ShortLived(issued, expires time.Time) bool {
	return !issued.IsZero() && expires.Sub(issued) <= MaxLife
}

// Plain says whether no object of a JSON value has two members whose names differ in nothing but case, or in nothing at
// all. RFC 7519 section 4 lets a reader refuse a claim that is there twice, and Go would take the last one.
func Plain(value []byte) bool {
	d := json.NewDecoder(bytes.NewReader(value))
	return plainValue(d, 0)
}

// maxDepth is how deep the claims of a proof may be nested. The API server and GitHub nest three.
const maxDepth = 16

func plainValue(d *json.Decoder, depth int) bool {
	t, err := d.Token()
	if err != nil || depth > maxDepth {
		return false
	}
	open, ok := t.(json.Delim)
	if !ok {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		if open == '{' {
			t, err := d.Token()
			name, ok := t.(string)
			if err != nil || !ok {
				return false
			}
			// encoding/json finds a member by strings.EqualFold.
			name = foldName(name)
			if seen[name] {
				return false
			}
			seen[name] = true
		}
		if !plainValue(d, depth+1) {
			return false
		}
	}
	_, err = d.Token() // the closing delimiter
	return err == nil
}

// foldName gives names that strings.EqualFold holds equal the same form: each rune becomes the smallest of its fold orbit.
func foldName(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
}

// OnlyAudience says whether an `aud`, a string or an array (RFC 7519 section 4.1.3), is exactly one accepted audience. A
// token for a second audience can be shown there too, and whoever receives it there could use it here.
func OnlyAudience(aud json.RawMessage, accepted ...string) bool {
	in := func(s string) bool {
		for _, a := range accepted {
			if a == s {
				return true
			}
		}
		return false
	}
	var one string
	if json.Unmarshal(aud, &one) == nil {
		return in(one)
	}
	var many []string
	return json.Unmarshal(aud, &many) == nil && len(many) == 1 && in(many[0])
}

// DeclaredKeys is the key set that a trust entry holds (ADR 0109). The loader has checked each key; ParseSet is the reader
// of a fetched set, so both are held to the same rules.
func DeclaredKeys(keys []*configv2alpha1.TrustedKey) (*jose.JSONWebKeySet, error) {
	type jwk struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		N   string `json:"n,omitempty"`
		E   string `json:"e,omitempty"`
		Crv string `json:"crv,omitempty"`
		X   string `json:"x,omitempty"`
		Y   string `json:"y,omitempty"`
		Alg string `json:"alg,omitempty"`
		Use string `json:"use,omitempty"`
	}
	set := struct {
		Keys []jwk `json:"keys"`
	}{}
	for _, k := range keys {
		set.Keys = append(set.Keys, jwk{
			Kid: k.GetKid(), Kty: k.GetKty(), N: k.GetN(), E: k.GetE(), Crv: k.GetCrv(), X: k.GetX(), Y: k.GetY(),
			Alg: k.GetAlg(), Use: k.GetUse(),
		})
	}
	doc, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return ParseSet(doc)
}

// ParseSet reads a JWK Set (RFC 7517 section 5): public keys only, at most maxKeys.
func ParseSet(b []byte) (*jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, errors.New("not a JWK Set")
	}
	if len(set.Keys) == 0 || len(set.Keys) > maxKeys {
		return nil, errors.New("no key, or too many")
	}
	out := set.Keys[:0]
	for _, k := range set.Keys {
		if k.Valid() && k.IsPublic() {
			out = append(out, k)
		}
	}
	set.Keys = out
	if len(set.Keys) == 0 {
		return nil, errors.New("no usable key")
	}
	return &set, nil
}

// Signs says whether a key may verify a signature of a token: it is not declared for another use, and an RSA key is long
// enough.
func Signs(k jose.JSONWebKey) bool {
	if k.Use != "" && k.Use != "sig" {
		return false
	}
	rk, ok := k.Key.(*rsa.PublicKey)
	return !ok || rk.N.BitLen() >= minRSABits
}

// UnknownKeys bounds the warnings about a key id that a trust entry does not hold: the issuer has a new key, and its
// tokens are refused until the configuration holds it (ADR 0109). Such a token did not verify, so anybody can send one.
// The zero value is ready.
type UnknownKeys struct {
	mu   sync.Mutex
	last map[string]unknownKey // issuer
}

type unknownKey struct {
	at     time.Time
	silent int // the tokens since then that were not logged
}

// Warn says whether to log that a token of the issuer named kid, with the text for the log and the number of tokens left
// out since the last line. It is false for a key id that the entry holds, for none, and within the quiet time of the
// issuer. The caller asks only for an issuer of the configuration, so the map stays as small as that.
func (u *UnknownKeys) Warn(issuer string, keys []*configv2alpha1.TrustedKey, kid string, now time.Time) (text string, silent int, ok bool) {
	if len(keys) == 0 || kid == "" {
		return "", 0, false
	}
	for _, k := range keys {
		if k.GetKid() == kid {
			return "", 0, false
		}
	}
	if len(kid) > 128 {
		kid = "(longer than 128 characters)"
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.last == nil {
		u.last = map[string]unknownKey{}
	}
	l, seen := u.last[issuer]
	if seen && now.Sub(l.at) < quiet {
		l.silent++
		u.last[issuer] = l
		return "", 0, false
	}
	u.last[issuer] = unknownKey{at: now}
	return kid, l.silent, true
}
