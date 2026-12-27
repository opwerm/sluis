package clientauth

// private_key_jwt (RFC 7523 section 2.2; OpenID Connect Core section 9): a confidential client signs a short-lived
// assertion with a private key whose public half stands in its declaration. This file is the one implementation that
// every actor that authenticates a client uses (session and exchange): the checks of the assertion, and the mark that
// lets it be used once over all of them. The signature is checked by go-jose.
//
// The assertion is a credential. It is never logged, returned in an error or kept after the call.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	exchangev2alpha1 "sluis.id/gen/go/sluis/exchange/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/store"
)

// PrivateKeyJWT is the method of a client that authenticates with a signed assertion.
const PrivateKeyJWT Method = "private_key_jwt"

const (
	// AssertionType is the one client_assertion_type that is accepted (RFC 7523 section 2.2).
	AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	// MaxAssertion bounds a client assertion in bytes. One signed with P-384 is well under 1 KiB.
	MaxAssertion = 4096
	// MaxAssertionLifetime is the longest an assertion may live (REQ-CLIENT-055).
	MaxAssertionLifetime = 60 * time.Second
	// Skew is the leeway for the clocks of the two sides, on iat, nbf and the furthest exp that is accepted. An exp
	// that has passed has none, as for a subject token of the exchange: an assertion that has expired is over.
	Skew = 30 * time.Second
	// maxJTI bounds the jti of an assertion, in bytes.
	maxJTI = 128

	// assertionIDs is the first part of a ReplayGuard id of the mark of a client assertion. It stands where an actor's own
	// name does otherwise: store@ lets the actors that authenticate clients create, and only create, the ids under it.
	assertionIDs = "client-assertion"
)

// Why says why an assertion was refused: a closed word for the log and the audit record, never for the client.
type Why string

// The reasons. Empty is accepted.
const (
	WhyForm      Why = "form"       // not a compact JWS whose header and claims are JSON objects
	WhyHeader    Why = "header"     // a header member that is refused
	WhyAlgorithm Why = "algorithm"  // not ES256 or ES384, or not the key's
	WhyKey       Why = "key"        // no kid, or no declared key of that kid
	WhySignature Why = "signature"  // the signature does not verify
	WhySubject   Why = "iss_sub"    // iss or sub is not the client
	WhyAudience  Why = "audience"   // aud is not the issuer, alone
	WhyExpired   Why = "expired"    // no exp, or it has passed
	WhyLifetime  Why = "lifetime"   // lives longer than the most allowed
	WhyNotYet    Why = "not_before" // nbf or iat is in the future
	WhyJTI       Why = "jti"        // no jti, or one of a wrong length
	WhyReplay    Why = "replay"     // the jti has been used
)

// refusedMembers are the header members that would let an assertion choose its own key or change what is signed.
var refusedMembers = []string{"jwk", "jku", "x5u", "x5c", "crit", "b64"}

// Assertion is what an accepted assertion says.
type Assertion struct {
	JTI     string
	Expires time.Time
}

// dummies stand in for the key of a client or a kid that has none, so that a signature is checked all the same. They
// are made per process and their private halves are dropped.
type dummies struct{ p256, p384 *ecdsa.PublicKey }

func newDummies() (dummies, error) {
	a, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return dummies{}, fmt.Errorf("clientauth: random source: %w", err)
	}
	b, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return dummies{}, fmt.Errorf("clientauth: random source: %w", err)
	}
	return dummies{p256: &a.PublicKey, p384: &b.PublicKey}, nil
}

// Assertions checks client assertions.
type Assertions struct {
	guard *store.Client[*exchangev2alpha1.ReplayGuard]
	now   func() time.Time
	dummy dummies
}

// NewAssertions returns a checker that keeps its marks in the store. now is the clock.
func NewAssertions(c storev2alpha1connect.StoreServiceClient, now func() time.Time) (*Assertions, error) {
	if now == nil {
		return nil, errors.New("clientauth: assertions need a clock")
	}
	guard, err := store.New(c, "ReplayGuard", func() *exchangev2alpha1.ReplayGuard { return &exchangev2alpha1.ReplayGuard{} })
	if err != nil {
		return nil, err
	}
	d, err := newDummies()
	if err != nil {
		return nil, err
	}
	return &Assertions{guard: guard, now: now, dummy: d}, nil
}

// Authenticate checks the assertion of the credentials against the keys the client declares (none for a client that
// is unknown or has no keys) and the boundary's issuer, and then marks it used. An empty why with a nil error is an
// accepted assertion; a why is a refusal; an error is a store that cannot answer, and the caller fails closed.
//
// The mark is made after every other check, so that nobody but the holder of a declared key can fill the store, and
// before anything is done for the client. It has one id over every actor and replica, and the store creates an id once,
// so of any number of requests with one assertion exactly one is accepted.
func (a *Assertions) Authenticate(ctx context.Context, c Credentials, issuer string, keys []*configv2alpha1.ClientKey) (Why, error) {
	now := a.now()
	got, why := verifyAssertion(c.Assertion, c.ClientID, issuer, keys, now, a.dummy)
	if why != "" {
		return why, nil
	}
	_, err := a.guard.Create(ctx, "", replayID(c.ClientID, got.JTI), &exchangev2alpha1.ReplayGuard{SeenAt: timestamppb.New(now)},
		store.WithTTL(got.Expires.Sub(now)+Skew))
	switch {
	case errors.Is(err, store.ErrExists):
		return WhyReplay, nil
	case err != nil:
		return "", err
	}
	return "", nil
}

// replayID is the id of the mark: the hash of the client and the jti, so that the store shows neither.
func replayID(clientID, jti string) string {
	h := sha512.Sum384([]byte(clientID + "\x00" + jti))
	return assertionIDs + "/" + hex.EncodeToString(h[:])
}

// publicKey reads a declared key. The config check refused every other shape at load; a key that is not one all the
// same is no key.
func publicKey(k *configv2alpha1.ClientKey) (*ecdsa.PublicKey, bool) {
	raw, err := json.Marshal(map[string]string{"kty": k.GetKty(), "crv": k.GetCrv(), "x": k.GetX(), "y": k.GetY()})
	if err != nil {
		return nil, false
	}
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(raw); err != nil {
		return nil, false
	}
	pub, ok := jwk.Key.(*ecdsa.PublicKey)
	return pub, ok
}

// object decodes one base64url part of a compact JWS that must be a JSON object.
func object(part string) (map[string]json.RawMessage, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil {
		return nil, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// text is the member of that exact name when it is a JSON string.
func text(m map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := m[name]
	if !ok {
		return "", false
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", false
	}
	return *s, true
}

// date is the member of that name when it is a NumericDate (RFC 7519 section 2). present is false when the claim is
// not there at all.
func date(m map[string]json.RawMessage, name string) (t time.Time, present, ok bool) {
	raw, present := m[name]
	if !present {
		return time.Time{}, false, false
	}
	var f *float64
	// The bound keeps the conversion to a time exact: it is the year 5138.
	if err := json.Unmarshal(raw, &f); err != nil || f == nil || *f <= 0 || *f > 1e11 {
		return time.Time{}, true, false
	}
	sec := int64(*f)
	return time.Unix(sec, int64((*f-float64(sec))*1e9)), true, true
}

// subjectOf is the sub of an assertion that has not been verified: it says only whose keys to verify it with.
func subjectOf(raw string) (string, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", false
	}
	claims, ok := object(parts[1])
	if !ok {
		return "", false
	}
	sub, ok := text(claims, "sub")
	return sub, ok && sub != ""
}

// audienceIs says whether aud is the issuer alone: the string, or an array of exactly that one value. An assertion
// made out to the token endpoint, or to the issuer and someone else, is not accepted.
func audienceIs(m map[string]json.RawMessage, issuer string) bool {
	if issuer == "" {
		return false
	}
	if s, ok := text(m, "aud"); ok {
		return s == issuer
	}
	var many []string
	if err := json.Unmarshal(m["aud"], &many); err != nil {
		return false
	}
	return len(many) == 1 && many[0] == issuer
}

// verifyAssertion checks everything of an assertion that needs no store: the header, the signature with a key that the
// client declares, and the claims (RFC 7523 section 3).
func verifyAssertion(raw, clientID, issuer string, keys []*configv2alpha1.ClientKey, now time.Time, d dummies) (Assertion, Why) {
	parts := strings.Split(raw, ".")
	if len(raw) > MaxAssertion || len(parts) != 3 {
		return Assertion{}, WhyForm
	}
	header, ok := object(parts[0])
	if !ok {
		return Assertion{}, WhyForm
	}
	for _, name := range refusedMembers {
		if _, there := header[name]; there {
			return Assertion{}, WhyHeader
		}
	}
	var (
		alg   jose.SignatureAlgorithm
		curve elliptic.Curve
		key   *ecdsa.PublicKey
	)
	switch name, _ := text(header, "alg"); jose.SignatureAlgorithm(name) {
	case jose.ES256:
		alg, curve, key = jose.ES256, elliptic.P256(), d.p256
	case jose.ES384:
		alg, curve, key = jose.ES384, elliptic.P384(), d.p384
	default:
		return Assertion{}, WhyAlgorithm
	}
	// The key is looked up by kid in this client's own declaration and nowhere else. When there is none, the dummy
	// is verified against, so that the work is the same.
	kid, _ := text(header, "kid")
	why := WhyKey
	for _, k := range keys {
		if kid == "" || k.GetKid() != kid {
			continue
		}
		pub, ok := publicKey(k)
		switch {
		case !ok:
		case pub.Curve != curve || (k.GetAlg() != "" && k.GetAlg() != string(alg)):
			why = WhyAlgorithm
		default:
			key, why = pub, ""
		}
		break
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return Assertion{}, WhyForm
	}
	payload, err := jws.Verify(key)
	switch {
	case why != "":
		return Assertion{}, why
	case err != nil:
		return Assertion{}, WhySignature
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil || claims == nil {
		return Assertion{}, WhyForm
	}
	iss, _ := text(claims, "iss")
	sub, _ := text(claims, "sub")
	if clientID == "" || iss != clientID || sub != clientID {
		return Assertion{}, WhySubject
	}
	if !audienceIs(claims, issuer) {
		return Assertion{}, WhyAudience
	}
	exp, _, ok := date(claims, "exp")
	switch {
	case !ok || !exp.After(now):
		return Assertion{}, WhyExpired
	case exp.After(now.Add(MaxAssertionLifetime + Skew)):
		return Assertion{}, WhyLifetime
	}
	if nbf, present, ok := date(claims, "nbf"); present && (!ok || nbf.After(now.Add(Skew))) {
		return Assertion{}, WhyNotYet
	}
	if iat, present, ok := date(claims, "iat"); present {
		switch {
		case !ok || iat.After(now.Add(Skew)):
			return Assertion{}, WhyNotYet
		case exp.Sub(iat) > MaxAssertionLifetime:
			return Assertion{}, WhyLifetime
		}
	}
	jti, _ := text(claims, "jti")
	if jti == "" || len(jti) > maxJTI {
		return Assertion{}, WhyJTI
	}
	return Assertion{JTI: jti, Expires: exp}, ""
}
