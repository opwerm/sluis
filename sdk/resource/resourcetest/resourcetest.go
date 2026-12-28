// Package resourcetest is a sluis issuer in the process, for the tests of a program that uses
// [sluis.id/sdk/resource]: discovery, keys and the exchange of a server in front, and tokens of each kind.
//
// It is for tests only. A program that is no test binary panics at start when it links this package.
//
// The issuer listens with http on 127.0.0.1, so the configuration under test sets LoopbackHTTP.
package resourcetest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func init() {
	if !testing.Testing() {
		panic("sluis.id/sdk/resource/resourcetest is for tests only: it signs any token it is asked for")
	}
}

// Wrong is the one way in which a token is made wrong.
type Wrong string

// The ways. Empty makes a right token.
const (
	WrongAlgorithm  Wrong = "algorithm"         // signed with ES256
	WrongType       Wrong = "type"              // typ JWT
	UnknownKey      Wrong = "unknown key"       // a kid and a key that the issuer does not publish
	WrongSignature  Wrong = "signature"         // the published kid, another key
	WrongIssuer     Wrong = "issuer"            // another iss
	WrongAudience   Wrong = "audience"          // another aud
	AudienceList    Wrong = "audience list"     // aud is an array
	Expired         Wrong = "expired"           // exp a minute ago
	TooLong         Wrong = "lifetime"          // lives more than an hour
	NotYet          Wrong = "not yet"           // nbf in two minutes
	NoSubject       Wrong = "no sub"            // no sub
	NoID            Wrong = "no jti"            // no jti
	NoClient        Wrong = "no client_id"      // no client_id
	NoSession       Wrong = "no sid"            // no sid
	NestedAct       Wrong = "nested act"        // act with a second member
	ActWithoutScope Wrong = "act without scope" // no scope
	ScopeWithoutAct Wrong = "scope without act" // no act
)

// Token is what a token says. An empty Agent makes a person's own token, without act and scope.
type Token struct {
	Audience, Person, Agent, Client, Session string
	Scopes, Groups                           []string
	// Lifetime is five minutes when zero.
	Lifetime time.Duration
	Wrong    Wrong
}

// Calls counts the requests that the issuer got.
type Calls struct{ Discovery, Keys, Exchange int }

// Options of an [Issuer].
type Options struct {
	// Now is the clock of the issuer. Nil is time.Now.
	Now func() time.Time
}

// Issuer is a sluis issuer in the process.
type Issuer struct {
	server *httptest.Server
	now    func() time.Time

	mu     sync.Mutex
	key    *ecdsa.PrivateKey
	kid    string
	keys   int
	down   bool
	refuse string
	calls  Calls
	fronts map[string]front
	seen   map[string]bool // the jti of the assertions that were used
}

type front struct {
	kid    string
	public crypto.PublicKey
}

// New starts an issuer. Close it when the test ends.
func New(o Options) *Issuer {
	i := &Issuer{now: o.Now, fronts: map[string]front{}, seen: map[string]bool{}}
	if i.now == nil {
		i.now = time.Now
	}
	i.Rotate()
	i.server = httptest.NewServer(http.HandlerFunc(i.serve))
	return i
}

// URL is the issuer.
func (i *Issuer) URL() string { return i.server.URL }

// Client is an HTTP client for the issuer.
func (i *Issuer) Client() *http.Client { return i.server.Client() }

// Close ends the issuer.
func (i *Issuer) Close() { i.server.Close() }

// Rotate makes a new signing key with a new kid. The key before it is published no more.
func (i *Issuer) Rotate() {
	key := newKey(elliptic.P384())
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys++
	i.key, i.kid = key, fmt.Sprintf("test-%d", i.keys)
}

// SetDown switches the issuer off: every request is answered 503.
func (i *Issuer) SetDown(down bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.down = down
}

// Refuse makes every exchange be refused with this OAuth error code. Empty stops it.
func (i *Issuer) Refuse(code string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.refuse = code
}

// Calls counts the requests so far.
func (i *Issuer) Calls() Calls {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.calls
}

// Front declares the public key of a server in front, as the keys of its client.
func (i *Issuer) Front(clientID, kid string, public crypto.PublicKey) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.fronts[clientID] = front{kid: kid, public: public}
}

// Agent is the token of an agent session for this audience, straight from the agent.
func (i *Issuer) Agent(audience string, scopes ...string) string {
	return i.Sign(Token{Audience: audience, Person: "person-1", Agent: "example-agent", Client: "example-agent", Session: "session-1", Scopes: scopes})
}

// Person is a person's own token for this audience.
func (i *Issuer) Person(audience string) string {
	return i.Sign(Token{Audience: audience, Person: "person-1", Client: "example-cli", Session: "session-2"})
}

// FromFront is the token that the exchange gives a server in front for the server behind.
func (i *Issuer) FromFront(front, audience string, scopes ...string) string {
	return i.Sign(Token{Audience: audience, Person: "person-1", Agent: "example-agent", Client: front, Session: "session-1", Scopes: scopes})
}

// Sign makes the token that t says.
func (i *Issuer) Sign(t Token) string {
	i.mu.Lock()
	key, kid := i.key, i.kid
	i.mu.Unlock()
	now := i.now()
	life := t.Lifetime
	if life == 0 {
		life = 5 * time.Minute
	}
	c := map[string]any{
		"iss": i.URL(), "aud": t.Audience, "sub": t.Person, "client_id": t.Client, "jti": random(),
		"iat": now.Unix(), "exp": now.Add(life).Unix(),
	}
	if t.Session != "" {
		c["sid"] = t.Session
	}
	if t.Groups != nil {
		c["groups"] = t.Groups
	}
	if t.Agent != "" {
		c["act"] = map[string]any{"sub": t.Agent}
		c["scope"] = strings.Join(t.Scopes, " ")
	}
	alg, typ := jose.ES384, "at+jwt"
	switch t.Wrong {
	case WrongAlgorithm:
		alg, key = jose.ES256, newKey(elliptic.P256())
	case WrongType:
		typ = "JWT"
	case UnknownKey:
		key, kid = newKey(elliptic.P384()), "unknown"
	case WrongSignature:
		key = newKey(elliptic.P384())
	case WrongIssuer:
		c["iss"] = "https://other.example.test"
	case WrongAudience:
		c["aud"] = t.Audience + "-other"
	case AudienceList:
		c["aud"] = []string{t.Audience}
	case Expired:
		c["iat"], c["exp"] = now.Add(-10*time.Minute).Unix(), now.Add(-time.Minute).Unix()
	case TooLong:
		c["exp"] = now.Add(time.Hour + time.Second).Unix()
	case NotYet:
		c["nbf"] = now.Add(2 * time.Minute).Unix()
	case NoSubject:
		delete(c, "sub")
	case NoID:
		delete(c, "jti")
	case NoClient:
		delete(c, "client_id")
	case NoSession:
		delete(c, "sid")
	case NestedAct:
		c["act"] = map[string]any{"sub": t.Agent, "act": map[string]any{"sub": "other"}}
	case ActWithoutScope:
		delete(c, "scope")
	case ScopeWithoutAct:
		delete(c, "act")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", kid).WithType(jose.ContentType(typ)))
	if err != nil {
		panic(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	jws, err := signer.Sign(b)
	if err != nil {
		panic(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return out
}

func newKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func random() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refusal(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	if code == "invalid_client" {
		status = http.StatusUnauthorized
	}
	reply(w, status, map[string]string{"error": code})
}

func (i *Issuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		i.calls.Discovery++
	case "/jwks":
		i.calls.Keys++
	case "/token":
		i.calls.Exchange++
	default:
		http.NotFound(w, r)
		return
	}
	if i.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		u := i.server.URL
		reply(w, http.StatusOK, map[string]string{"issuer": u, "jwks_uri": u + "/jwks", "token_endpoint": u + "/token"})
	case "/jwks":
		w.Header().Set("Cache-Control", "public, max-age=300")
		reply(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: i.kid, Use: "sig", Algorithm: "ES384"}}})
	case "/token":
		i.exchange(w, r)
	}
}

// claims reads a compact JWS that the key signed.
func claims(token string, key any) (string, map[string]any, bool) {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.ES384})
	if err != nil || len(jws.Signatures) != 1 {
		return "", nil, false
	}
	b, err := jws.Verify(key)
	var c map[string]any
	if err != nil || json.Unmarshal(b, &c) != nil {
		return "", nil, false
	}
	return jws.Signatures[0].Header.KeyID, c, true
}

// client authenticates the server in front by its assertion. The lock is held.
func (i *Issuer) client(assertion string) (string, bool) {
	now := float64(i.now().Unix())
	// The iss names the client whose key then has to verify the assertion.
	parsed, err := jose.ParseSignedCompact(assertion, []jose.SignatureAlgorithm{jose.ES256, jose.ES384})
	var named struct {
		Iss string `json:"iss"`
	}
	if err != nil || json.Unmarshal(parsed.UnsafePayloadWithoutVerification(), &named) != nil {
		return "", false
	}
	f, declared := i.fronts[named.Iss]
	if !declared {
		return "", false
	}
	kid, c, ok := claims(assertion, f.public)
	exp, _ := c["exp"].(float64)
	iat, _ := c["iat"].(float64)
	jti, _ := c["jti"].(string)
	if !ok || kid != f.kid || c["sub"] != named.Iss || c["aud"] != i.server.URL ||
		exp <= now || exp-iat > 60 || iat > now+30 || jti == "" || i.seen[jti] {
		return "", false
	}
	i.seen[jti] = true
	return named.Iss, true
}

// exchange is the exchange of a server in front, as far as a program that uses the library can tell. The lock is held.
func (i *Issuer) exchange(w http.ResponseWriter, r *http.Request) {
	const accessToken = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // the name of a token type, not a token
	if r.ParseForm() != nil || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
		r.PostForm.Get("subject_token_type") != accessToken ||
		r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		refusal(w, "invalid_request")
		return
	}
	id, ok := i.client(r.PostForm.Get("client_assertion"))
	if !ok {
		refusal(w, "invalid_client")
		return
	}
	if i.refuse != "" {
		refusal(w, i.refuse)
		return
	}
	_, c, ok := claims(r.PostForm.Get("subject_token"), &i.key.PublicKey)
	now := i.now()
	exp, _ := c["exp"].(float64)
	act, _ := c["act"].(map[string]any)
	switch {
	case !ok || c["aud"] != id || exp <= float64(now.Unix()):
		refusal(w, "invalid_request")
		return
	case act == nil:
		refusal(w, "unauthorized_client")
		return
	case c["client_id"] != act["sub"]:
		refusal(w, "invalid_request")
		return
	}
	audience := r.PostForm.Get("audience")
	if audience == "" || audience == id {
		refusal(w, "invalid_target")
		return
	}
	held, _ := c["scope"].(string)
	scopes := strings.Fields(held)
	if asked := r.PostForm.Get("scope"); asked != "" {
		for _, s := range strings.Fields(asked) {
			if !slices.Contains(scopes, s) {
				refusal(w, "invalid_scope")
				return
			}
		}
		scopes = strings.Fields(asked)
	}
	life := min(int64(300), int64(exp)-now.Unix())
	c["client_id"], c["aud"], c["scope"], c["jti"] = id, audience, strings.Join(scopes, " "), random()
	c["iat"], c["exp"] = now.Unix(), now.Unix()+life
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: i.key},
		(&jose.SignerOptions{}).WithHeader("kid", i.kid).WithType("at+jwt"))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	b, err := json.Marshal(c)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	jws, err := signer.Sign(b)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"access_token": token, "issued_token_type": accessToken, "token_type": "Bearer", "expires_in": life, "scope": c["scope"],
	})
}
