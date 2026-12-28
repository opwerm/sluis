package resource

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"sluis.id/sdk/resource/resourcetest"
)

const (
	readID    = "example-reader"
	writeID   = "example-writer"
	readURI   = "https://mcp.example.org/read"
	writeURI  = "https://mcp.example.org/write"
	behindID  = "example-behind"
	scopeRead = "example.read"
	scopeEdit = "example.write"
)

// clock is a clock that a test moves. It starts now, so that it agrees with what reads the real one.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Now().Truncate(time.Second)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func endpoints() []Endpoint {
	return []Endpoint{
		{Resource: readURI, ClientID: readID, Name: "Example reader", Scopes: []string{scopeRead}, Required: []string{scopeRead}},
		{Resource: writeURI, ClientID: writeID, Name: "Example writer", Scopes: []string{scopeRead, scopeEdit}, Required: []string{scopeEdit}},
	}
}

// reasons records what the hook was told.
type reasons struct {
	mu  sync.Mutex
	all []Refusal
}

func (r *reasons) hook(_ context.Context, x Refusal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all = append(r.all, x)
}

func (r *reasons) last() Reason {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.all) == 0 {
		return ""
	}
	return r.all[len(r.all)-1].Reason
}

type rig struct {
	issuer *resourcetest.Issuer
	server *Server
	clock  *clock
	why    *reasons
}

func newRig(t *testing.T, edit func(*Config)) *rig {
	t.Helper()
	r := &rig{clock: newClock(), why: &reasons{}}
	r.issuer = resourcetest.New(resourcetest.Options{Now: r.clock.now})
	t.Cleanup(r.issuer.Close)
	cfg := Config{Issuer: r.issuer.URL(), Endpoints: endpoints(), Refused: r.why.hook, LoopbackHTTP: true}
	if edit != nil {
		edit(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.keys.now = r.clock.now
	r.server = s
	return r
}

// call sends one request through Protect with these Authorization values and returns the answer and the context that
// the handler got, nil when it was not reached.
func call(t *testing.T, s *Server, id string, auth ...string) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	var got *http.Request
	h, err := s.Protect(id, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r }))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.org/x", nil)
	for _, a := range auth {
		req.Header.Add("Authorization", a)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w, got
}

// ctxOf is the context of a request that the endpoint took.
func ctxOf(t *testing.T, s *Server, id, token string) context.Context {
	t.Helper()
	w, r := call(t, s, id, "Bearer "+token)
	if r == nil {
		t.Fatalf("the token was not taken: %d", w.Code)
	}
	return r.Context()
}

func ecKey(t testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signRaw signs a payload with a header as given, so that a test can make what no issuer makes.
func signRaw(t testing.TB, key crypto.Signer, header, payload string) string {
	t.Helper()
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("not an ECDSA key")
	}
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
	// go-jose writes its own header, so the signature of the given bytes is made here (RFC 7518 section 3.4).
	digest := sha512.Sum384([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	size := (k.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])
	return input + "." + base64.RawURLEncoding.EncodeToString(out)
}

// stub is an issuer that answers what a test says.
type stub struct {
	server *httptest.Server

	mu      sync.Mutex
	key     *ecdsa.PrivateKey
	kid     string
	counts  map[string]int
	control string                                                         // Cache-Control of the key set
	age     string                                                         // Age of the key set
	answer  func(path string, w http.ResponseWriter, r *http.Request) bool // true when it answered
}

func newStub(t testing.TB) *stub {
	t.Helper()
	s := &stub{key: ecKey(t, elliptic.P384()), kid: "k1", counts: map[string]int{}, control: "public, max-age=300"}
	s.server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.server.Close)
	return s
}

func (s *stub) url() string { return s.server.URL }

func (s *stub) count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[path]
}

func (s *stub) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *stub) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.counts[r.URL.Path]++
	answer, key, kid, control, age := s.answer, s.key, s.kid, s.control, s.age
	s.mu.Unlock()
	if answer != nil && answer(r.URL.Path, w, r) {
		return
	}
	u := s.url()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, map[string]string{"issuer": u, "jwks_uri": u + "/jwks", "token_endpoint": u + "/token"})
	case "/jwks":
		if control != "" {
			w.Header().Set("Cache-Control", control)
		}
		if age != "" {
			w.Header().Set("Age", age)
		}
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: kid, Use: "sig", Algorithm: "ES384"}}})
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w io.Writer, v any) { _ = json.NewEncoder(w).Encode(v) }

// claimsFor are the claims of an agent's token that the endpoint takes.
func claimsFor(issuer, audience string, now time.Time) map[string]any {
	return map[string]any{
		"iss": issuer, "aud": audience, "sub": "person-1", "jti": "j-1", "client_id": "example-agent",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "sid": "s-1",
		"act": map[string]any{"sub": "example-agent"}, "scope": scopeRead,
	}
}

const goodHeader = `{"alg":"ES384","kid":"k1","typ":"at+jwt"}`

func marshal(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
