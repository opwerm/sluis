package clientauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
)

const testIssuer = "https://sluis.example.test"

var testNow = time.Unix(1_900_000_000, 0)

// signerKey is a key pair made for this run.
type signerKey struct {
	kid  string
	priv *ecdsa.PrivateKey
}

func newKey(t *testing.T, kid string, curve elliptic.Curve) signerKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signerKey{kid, priv}
}

func (k signerKey) declared(t *testing.T) *configv2alpha1.ClientKey {
	t.Helper()
	point, err := k.priv.PublicKey.Bytes() // 0x04, x, y
	if err != nil {
		t.Fatal(err)
	}
	n := (len(point) - 1) / 2
	return &configv2alpha1.ClientKey{
		Kid: k.kid, Kty: "EC", Crv: k.priv.Curve.Params().Name,
		X: b64(point[1 : 1+n]), Y: b64(point[1+n:]),
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func part(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64(raw)
}

// es signs the input with the key, with the hash of the key's curve (RFC 7518 section 3.4).
func es(t *testing.T, k *ecdsa.PrivateKey, input string) string {
	t.Helper()
	var digest []byte
	if k.Curve == elliptic.P384() {
		d := sha512.Sum384([]byte(input))
		digest = d[:]
	} else {
		d := sha256.Sum256([]byte(input))
		digest = d[:]
	}
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		t.Fatal(err)
	}
	n := (k.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*n)
	r.FillBytes(sig[:n])
	s.FillBytes(sig[n:])
	return b64(sig)
}

var jtis atomic.Int64

func freshJTI() string { return "jti-" + strconv.FormatInt(jtis.Add(1), 10) }

// makeAssertion is the assertion of client app, with the members laid over the usual header and claims.
func makeAssertion(t *testing.T, k signerKey, client string, now time.Time, header, claims map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": "ES256", "kid": k.kid}
	if k.priv.Curve == elliptic.P384() {
		h["alg"] = "ES384"
	}
	c := map[string]any{"iss": client, "sub": client, "aud": testIssuer, "exp": now.Unix() + 60, "jti": freshJTI()}
	for _, o := range []struct{ into, over map[string]any }{{h, header}, {c, claims}} {
		for name, v := range o.over {
			if v == nil {
				delete(o.into, name)
				continue
			}
			o.into[name] = v
		}
	}
	input := part(t, h) + "." + part(t, c)
	return input + "." + es(t, k.priv, input)
}

// TestAssertionVectors holds the kit to kits/conformance/token/assertion-vectors.json.
//
// verifies: REQ-CLIENT-054, REQ-CLIENT-055, REQ-CLIENT-058
func TestAssertionVectors(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/token/assertion-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Client, Issuer string
		Cases          []struct {
			Name, Signer, Why string
			Header, Claims    map[string]any
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Issuer != testIssuer || len(v.Cases) < 40 {
		t.Fatalf("issuer %q, %d cases", v.Issuer, len(v.Cases))
	}
	k1, k2, stranger := newKey(t, "k1", elliptic.P256()), newKey(t, "k2", elliptic.P384()), newKey(t, "k1", elliptic.P256())
	keys := []*configv2alpha1.ClientKey{k1.declared(t), k2.declared(t)}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	d, err := newDummies()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			h := map[string]any{"alg": "ES256", "kid": "k1"}
			claims := map[string]any{"iss": v.Client, "sub": v.Client, "aud": v.Issuer, "exp": float64(60), "jti": freshJTI()}
			maps.Copy(h, c.Header)
			maps.Copy(claims, c.Claims)
			for _, m := range []map[string]any{h, claims} {
				maps.DeleteFunc(m, func(_ string, v any) bool { return v == nil })
			}
			for _, name := range []string{"exp", "nbf", "iat"} {
				if offset, ok := claims[name].(float64); ok {
					claims[name] = testNow.Unix() + int64(offset)
				}
			}
			input := part(t, h) + "." + part(t, claims)
			var sig string
			switch c.Signer {
			case "", "k1":
				sig = es(t, k1.priv, input)
			case "k2":
				sig = es(t, k2.priv, input)
			case "stranger":
				sig = es(t, stranger.priv, input)
			case "none":
			case "hmac":
				declared, err := json.Marshal(k1.declared(t))
				if err != nil {
					t.Fatal(err)
				}
				m := hmac.New(sha256.New, declared)
				m.Write([]byte(input))
				sig = b64(m.Sum(nil))
			case "rsa":
				digest := sha256.Sum256([]byte(input))
				s, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
				if err != nil {
					t.Fatal(err)
				}
				sig = b64(s)
			default:
				t.Fatalf("unknown signer %q", c.Signer)
			}
			_, why := verifyAssertion(input+"."+sig, v.Client, v.Issuer, keys, testNow, d)
			if string(why) != c.Why {
				t.Errorf("why = %q, want %q", why, c.Why)
			}
		})
	}
}

// The same kid at two clients names two keys: an assertion is checked against its own client's only.
//
// verifies: REQ-CLIENT-054
func TestAKeyIsLookedUpInTheClientsOwnDeclarationOnly(t *testing.T) {
	mine, theirs := newKey(t, "shared-kid", elliptic.P256()), newKey(t, "shared-kid", elliptic.P256())
	d, err := newDummies()
	if err != nil {
		t.Fatal(err)
	}
	raw := makeAssertion(t, theirs, "app", testNow, nil, nil)
	for _, c := range []struct {
		name string
		keys []*configv2alpha1.ClientKey
		why  Why
	}{
		{"the other client's key", []*configv2alpha1.ClientKey{mine.declared(t)}, WhySignature},
		{"no keys", nil, WhyKey},
		{"its own key", []*configv2alpha1.ClientKey{theirs.declared(t)}, ""},
	} {
		if _, why := verifyAssertion(raw, "app", testIssuer, c.keys, testNow, d); why != c.why {
			t.Errorf("%s: why = %q, want %q", c.name, why, c.why)
		}
	}
	// A declared key that is no key, and an alg member that says another curve's, are not used.
	broken := mine.declared(t)
	broken.Y = broken.X
	if _, why := verifyAssertion(makeAssertion(t, mine, "app", testNow, nil, nil), "app", testIssuer,
		[]*configv2alpha1.ClientKey{broken}, testNow, d); why != WhyKey {
		t.Errorf("a point off the curve: %q", why)
	}
	wrongAlg := mine.declared(t)
	wrongAlg.Alg = "ES384"
	if _, why := verifyAssertion(makeAssertion(t, mine, "app", testNow, nil, nil), "app", testIssuer,
		[]*configv2alpha1.ClientKey{wrongAlg}, testNow, d); why != WhyAlgorithm {
		t.Errorf("a key that says another alg: %q", why)
	}
}

func TestWhatIsNoCompactJWSIsRefused(t *testing.T) {
	d, err := newDummies()
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t, "k1", elliptic.P256())
	keys := []*configv2alpha1.ClientKey{k.declared(t)}
	good := makeAssertion(t, k, "app", testNow, nil, nil)
	for name, raw := range map[string]string{
		"empty": "", "one part": "abc", "four parts": good + ".x", "a header that is no JSON": "!." + good,
		"a header that is an array": part(t, []int{1}) + ".e30.x",
		"too long":                  good + strings.Repeat("A", MaxAssertion),
		"the JSON serialization":    `{"protected":"e30","payload":"e30","signature":"x"}`,
	} {
		if _, why := verifyAssertion(raw, "app", testIssuer, keys, testNow, d); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, why := verifyAssertion(good, "app", "", keys, testNow, d); why != WhyAudience {
		t.Errorf("a boundary with no issuer: %q", why)
	}
}

// Parse reads an assertion as one method among the three.
//
// verifies: REQ-CLIENT-058
func TestParseReadsAnAssertionAsItsOwnMethod(t *testing.T) {
	k := newKey(t, "k1", elliptic.P256())
	a := makeAssertion(t, k, "app", testNow, nil, nil)
	long := a + strings.Repeat("A", MaxAssertion)
	for _, c := range []struct {
		name                                  string
		authorization, id, secret, kind, what string
		err                                   error
	}{
		{name: "an assertion", kind: AssertionType, what: a},
		{name: "with its client_id", id: "app", kind: AssertionType, what: a},
		{name: "with another client_id", id: "other", kind: AssertionType, what: a, err: ErrMalformed},
		{name: "another type", kind: "urn:ietf:params:oauth:client-assertion-type:saml2-bearer", what: a, err: ErrMalformed},
		{name: "no type", what: a, err: ErrMalformed},
		{name: "a type and no assertion", id: "app", kind: AssertionType, err: ErrMalformed},
		{name: "not a JWS", kind: AssertionType, what: "abc", err: ErrMalformed},
		{name: "no sub", kind: AssertionType, what: "e30.e30.c2ln", err: ErrMalformed},
		{name: "too long", kind: AssertionType, what: long, err: ErrMalformed},
		{name: "and a secret", id: "app", secret: "s", kind: AssertionType, what: a, err: ErrBothMethods},
		{name: "and a header", authorization: basic("app", "s"), kind: AssertionType, what: a, err: ErrBothMethods},
		{name: "its type and a secret", id: "app", secret: "s", kind: AssertionType, err: ErrBothMethods},
	} {
		got, present, err := Parse(c.authorization, c.id, c.secret, c.kind, c.what)
		if !present || !errors.Is(err, c.err) {
			t.Errorf("%s: present %v, err %v, want %v", c.name, present, err, c.err)
		}
		if err == nil && (got.ClientID != "app" || got.Method != PrivateKeyJWT || got.Assertion != c.what || got.Secret != "") {
			t.Errorf("%s: %q %q", c.name, got.ClientID, got.Method)
		}
		if err != nil && c.what != "" && strings.Contains(err.Error(), c.what) {
			t.Errorf("%s: the error shows the assertion", c.name)
		}
	}
}

// memStore is the one call of store@ that the marks need: a conditional create.
type memStore struct {
	storev2alpha1connect.StoreServiceClient
	mu    sync.Mutex
	items map[string]time.Duration // the TTL of each
	down  error
}

func (m *memStore) Write(_ context.Context, r *connect.Request[storev2alpha1.WriteRequest]) (*connect.Response[storev2alpha1.WriteResponse], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down != nil {
		return nil, m.down
	}
	op := r.Msg.GetOperations()[0]
	id := op.GetAddress().GetId()
	if _, ok := m.items[id]; ok || op.GetVerb() != storev2alpha1.Verb_CREATE {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("exists"))
	}
	if m.items == nil {
		m.items = map[string]time.Duration{}
	}
	m.items[id] = op.GetTtl().AsDuration()
	return connect.NewResponse(&storev2alpha1.WriteResponse{Items: []*storev2alpha1.Item{
		{Address: op.GetAddress(), Version: 1, Value: op.GetValue()},
	}}), nil
}

func checker(t *testing.T, st *memStore) *Assertions {
	t.Helper()
	a, err := NewAssertions(st, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func asserted(t *testing.T, a *Assertions, raw string, keys ...*configv2alpha1.ClientKey) (Why, error) {
	t.Helper()
	c, _, err := Parse("", "", "", AssertionType, raw)
	if err != nil {
		t.Fatal(err)
	}
	return a.Authenticate(context.Background(), c, testIssuer, keys)
}

// An assertion is accepted once: by one checker and no other. session and exchange use the same checker, and the store has one
// name for the mark, so two replicas and two actors are the same case.
//
// verifies: REQ-CLIENT-056
func TestAnAssertionIsAcceptedOnce(t *testing.T) {
	k := newKey(t, "k1", elliptic.P256())
	st := &memStore{}
	first, second := checker(t, st), checker(t, st)
	raw := makeAssertion(t, k, "app", testNow, nil, nil)
	if why, err := asserted(t, first, raw, k.declared(t)); why != "" || err != nil {
		t.Fatalf("first: %q, %v", why, err)
	}
	for _, a := range []*Assertions{first, second} {
		if why, err := asserted(t, a, raw, k.declared(t)); why != WhyReplay || err != nil {
			t.Errorf("again: %q, %v", why, err)
		}
	}
	for id, ttl := range st.items {
		// The mark outlives the assertion: it expires 60 s from now.
		if ttl != MaxAssertionLifetime+Skew {
			t.Errorf("%s: TTL %v", id, ttl)
		}
		if !strings.HasPrefix(id, "client-assertion/") || strings.Contains(id, "app") || strings.Contains(id, "jti-") {
			t.Errorf("the id %q is of another name, or shows the client or the jti", id)
		}
	}
	// The same jti of two clients is two assertions.
	st = &memStore{}
	a := checker(t, st)
	for _, client := range []string{"app", "other"} {
		raw := makeAssertion(t, k, client, testNow, nil, map[string]any{"jti": "same"})
		if why, err := asserted(t, a, raw, k.declared(t)); why != "" || err != nil {
			t.Errorf("%s: %q, %v", client, why, err)
		}
	}
}

// Of two requests with one assertion at the same time, exactly one is accepted.
//
// verifies: REQ-CLIENT-056
func TestOfTwoAtTheSameTimeOneIsAccepted(t *testing.T) {
	k := newKey(t, "k1", elliptic.P256())
	for range 50 {
		st := &memStore{}
		raw := makeAssertion(t, k, "app", testNow, nil, nil)
		var accepted atomic.Int64
		var wg sync.WaitGroup
		for range 2 {
			a := checker(t, st)
			keys := k.declared(t)
			wg.Go(func() {
				c, _, _ := Parse("", "", "", AssertionType, raw)
				if why, err := a.Authenticate(context.Background(), c, testIssuer, []*configv2alpha1.ClientKey{keys}); why == "" && err == nil {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		if n := accepted.Load(); n != 1 {
			t.Fatalf("%d accepted", n)
		}
	}
}

// A store that cannot answer is an error, never an acceptance and never a refusal of the client; a refused assertion
// writes nothing.
//
// verifies: REQ-CLIENT-056
func TestTheStoreOfTheMarks(t *testing.T) {
	k := newKey(t, "k1", elliptic.P256())
	down := connect.NewError(connect.CodeUnavailable, errors.New("down"))
	why, err := asserted(t, checker(t, &memStore{down: down}), makeAssertion(t, k, "app", testNow, nil, nil), k.declared(t))
	if err == nil || why != "" {
		t.Errorf("%q, %v", why, err)
	}
	st := &memStore{}
	a := checker(t, st)
	stranger := newKey(t, "k1", elliptic.P256())
	for name, raw := range map[string]string{
		"a bad signature": makeAssertion(t, stranger, "app", testNow, nil, nil),
		"a wrong aud":     makeAssertion(t, k, "app", testNow, nil, map[string]any{"aud": testIssuer + "/token"}),
		"expired":         makeAssertion(t, k, "app", testNow, nil, map[string]any{"exp": testNow.Unix()}),
	} {
		if why, err := asserted(t, a, raw, k.declared(t)); why == "" || err != nil {
			t.Errorf("%s: %q, %v", name, why, err)
		}
	}
	if len(st.items) != 0 {
		t.Errorf("a refused assertion left %d marks", len(st.items))
	}
}

// A client changes its key without a gap: with both declared each signs, and a key that is removed signs no more.
//
// verifies: REQ-CLIENT-058
func TestAKeyChangeWithTwoKeys(t *testing.T) {
	old, next := newKey(t, "2026-a", elliptic.P256()), newKey(t, "2026-b", elliptic.P384())
	a := checker(t, &memStore{})
	both := []*configv2alpha1.ClientKey{old.declared(t), next.declared(t)}
	for _, k := range []signerKey{old, next} {
		if why, err := asserted(t, a, makeAssertion(t, k, "app", testNow, nil, nil), both...); why != "" || err != nil {
			t.Errorf("%s: %q, %v", k.kid, why, err)
		}
	}
	if why, _ := asserted(t, a, makeAssertion(t, old, "app", testNow, nil, nil), next.declared(t)); why != WhyKey {
		t.Errorf("a removed key: %q", why)
	}
}

func TestNewAssertionsNeedsAClock(t *testing.T) {
	if _, err := NewAssertions(&memStore{}, nil); err == nil {
		t.Error("accepted without a clock")
	}
}
