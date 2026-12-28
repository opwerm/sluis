package resource

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"sluis.id/sdk/resource/resourcetest"
)

// sent records what goes to the token endpoint, and may change the answer.
type sent struct {
	base http.RoundTripper

	mu     sync.Mutex
	forms  []url.Values
	answer func(form url.Values) (*http.Response, error) // nil: the issuer answers
	edit   func(map[string]any)                          // changes a 200 answer
}

func (s *sent) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != "/token" {
		return s.base.RoundTrip(r)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(b))
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(strings.NewReader(string(b)))
	s.mu.Lock()
	s.forms = append(s.forms, form)
	answer, edit := s.answer, s.edit
	s.mu.Unlock()
	if answer != nil {
		return answer(form)
	}
	res, err := s.base.RoundTrip(r)
	if err != nil || edit == nil || res.StatusCode != http.StatusOK {
		return res, err
	}
	var m map[string]any
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
		return nil, err
	}
	_ = res.Body.Close()
	edit(m)
	out, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	res.Body, res.ContentLength = io.NopCloser(strings.NewReader(string(out))), int64(len(out))
	return res, nil
}

func (s *sent) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.forms)
}

func (s *sent) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func answered(status int, body string) func(url.Values) (*http.Response, error) {
	return func(url.Values) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
}

type frontRig struct {
	*rig
	x    *Exchanger
	key  *ecdsa.PrivateKey
	wire *sent
}

// newFront is the reader endpoint as a server in front, with a key that the issuer knows.
func newFront(t *testing.T, edit func(*ExchangerConfig)) *frontRig {
	t.Helper()
	r := newRig(t, nil)
	f := &frontRig{rig: r, key: ecKey(t, elliptic.P384()), wire: &sent{base: r.issuer.Client().Transport}}
	if f.wire.base == nil {
		f.wire.base = http.DefaultTransport
	}
	r.issuer.Front(readID, "front-1", &f.key.PublicKey)
	cfg := ExchangerConfig{Issuer: r.issuer.URL(), ClientID: readID, Key: f.key, KeyID: "front-1", LoopbackHTTP: true,
		HTTPClient: &http.Client{Transport: f.wire}}
	if edit != nil {
		edit(&cfg)
	}
	x, err := NewExchanger(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(x.Close)
	x.now = r.clock.now
	f.x = x
	return f
}

func (f *frontRig) source(t *testing.T, audience string, scopes ...string) *Source {
	t.Helper()
	s, err := f.x.Source(audience, scopes...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// agent is a context of an agent's request at the front, with the token that it sent.
func (f *frontRig) agent(t *testing.T, scopes ...string) (context.Context, string) {
	t.Helper()
	tok := f.issuer.Agent(readID, append([]string{scopeRead}, scopes...)...)
	return ctxOf(t, f.server, readID, tok), tok
}

func wantToken(t *testing.T, s *Source, ctx context.Context) string { //nolint:revive // t first, as a test helper has it
	t.Helper()
	tok, err := s.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func wantRefused(t *testing.T, err error, code string) {
	t.Helper()
	var refused *RefusedError
	if !errors.As(err, &refused) || refused.Code != code {
		t.Errorf("got %v, want a refusal %s", err, code)
	}
}

func wantUnavailable(t *testing.T, err error) {
	t.Helper()
	var away *UnavailableError
	if !errors.As(err, &away) {
		t.Errorf("got %v, want unavailable", err)
	}
}

// The request is the exchange of a server in front, and the server behind takes the new token.
//
// verifies: REQ-EXCH-040
func TestExchange(t *testing.T) {
	f := newFront(t, nil)
	ctx, subject := f.agent(t, scopeEdit)
	tok := wantToken(t, f.source(t, behindID), ctx)

	form := f.wire.forms[0]
	for k, v := range map[string]string{
		"grant_type": grantExchange, "subject_token": subject, "subject_token_type": accessToken, "audience": behindID,
		"client_assertion_type": assertionType,
	} {
		if form.Get(k) != v {
			t.Errorf("%s is %q", k, form.Get(k))
		}
	}
	if form.Has("scope") || form.Has("actor_token") || form.Has("resource") || form.Has("client_secret") {
		t.Errorf("the form holds more: %v", form)
	}

	behind, err := New(Config{Issuer: f.issuer.URL(), LoopbackHTTP: true, Endpoints: []Endpoint{{
		Resource: "https://behind.example.org/", ClientID: behindID, Name: "Behind", Scopes: []string{scopeRead, scopeEdit}, Fronts: []string{readID}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer behind.Close()
	behind.keys.now = f.clock.now
	c, _ := CallerFrom(ctxOf(t, behind, behindID, tok))
	if c.Client != readID || c.Agent != "example-agent" || c.Person != "person-1" || !slices.Equal(c.Scopes, []string{scopeRead, scopeEdit}) {
		t.Errorf("behind: %+v", c)
	}

	// Fewer scopes.
	narrow := f.source(t, behindID, scopeEdit)
	c, _ = CallerFrom(ctxOf(t, behind, behindID, wantToken(t, narrow, ctx)))
	if !slices.Equal(c.Scopes, []string{scopeEdit}) || f.wire.forms[1].Get("scope") != scopeEdit {
		t.Errorf("narrowed: %v", c.Scopes)
	}
}

// Each assertion is new, names the front and the issuer and lives at most 60 seconds.
//
// verifies: REQ-EXCH-040
func TestTheAssertion(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		key := ecKey(t, curve)
		f := newFront(t, func(c *ExchangerConfig) { c.Key = key })
		f.issuer.Front(readID, "front-1", &key.PublicKey)
		ctx, _ := f.agent(t)
		wantToken(t, f.source(t, behindID), ctx)
		wantToken(t, f.source(t, "example-behind-2"), ctx)
		seen := map[string]bool{}
		for _, form := range f.wire.forms {
			jws, err := jose.ParseSignedCompact(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256, jose.ES384})
			if err != nil {
				t.Fatal(err)
			}
			b, err := jws.Verify(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			var c struct {
				Iss, Sub, Aud, Jti string
				Iat, Exp           int64
			}
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			want := "ES384"
			if curve == elliptic.P256() {
				want = "ES256"
			}
			h := jws.Signatures[0].Protected
			if c.Iss != readID || c.Sub != readID || c.Aud != f.issuer.URL() || h.KeyID != "front-1" || h.Algorithm != want ||
				c.Iat != f.clock.now().Unix() || c.Exp-c.Iat <= 0 || c.Exp-c.Iat > 60 || len(c.Jti) < 16 || seen[c.Jti] {
				t.Errorf("assertion %+v %+v", c, h)
			}
			seen[c.Jti] = true
		}
		if len(seen) != 2 {
			t.Errorf("%d assertions", len(seen))
		}
	}
}

// A token is kept per incoming token, audience and scopes, and renewed shortly before its end.
//
// verifies: REQ-EXCH-041
func TestTheTokenIsKeptAndRenewed(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	// The incoming token outlives several exchanged ones.
	long := f.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent", Client: "example-agent",
		Session: "s", Scopes: []string{scopeRead}, Lifetime: 30 * time.Minute})
	ctx := ctxOf(t, f.server, readID, long)
	first := wantToken(t, s, ctx)
	f.clock.add(269 * time.Second)
	if wantToken(t, s, ctx) != first || f.wire.count() != 1 {
		t.Errorf("not kept: %d requests", f.wire.count())
	}
	f.clock.add(time.Second)
	if wantToken(t, s, ctx) == first || f.wire.count() != 2 {
		t.Errorf("not renewed 30 seconds before its end: %d requests", f.wire.count())
	}
	// Another incoming token, another audience and other scopes are each an exchange of their own.
	other, _ := f.agent(t, scopeEdit)
	wantToken(t, s, other)
	wantToken(t, f.source(t, "example-behind-2"), other)
	wantToken(t, f.source(t, behindID, scopeRead), other)
	if f.wire.count() != 5 {
		t.Errorf("%d requests, want 5", f.wire.count())
	}
	wantToken(t, f.source(t, behindID, scopeRead), other)
	if f.wire.count() != 5 {
		t.Errorf("%d requests after a repeat", f.wire.count())
	}
}

// What is kept is bounded.
//
// verifies: REQ-EXCH-041
func TestTheCacheIsBounded(t *testing.T) {
	f := newFront(t, func(c *ExchangerConfig) { c.CacheSize = 2 })
	ctx := ctxOf(t, f.server, readID, f.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent",
		Client: "example-agent", Session: "s", Scopes: []string{scopeRead}, Lifetime: 30 * time.Minute}))
	for _, aud := range []string{"a", "b", "c", "d"} {
		wantToken(t, f.source(t, aud), ctx)
		f.clock.add(time.Second)
	}
	if len(f.x.cache) != 2 {
		t.Errorf("%d kept", len(f.x.cache))
	}
	// The one that ends soonest went first.
	n := f.wire.count()
	wantToken(t, f.source(t, "d"), ctx)
	wantToken(t, f.source(t, "c"), ctx)
	if f.wire.count() != n {
		t.Error("the newest were not kept")
	}
}

// A token is never given past its end, nor past the end of the incoming one.
//
// verifies: REQ-EXCH-041
func TestNeverPastTheEnd(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	short := f.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent", Client: "example-agent",
		Session: "s", Scopes: []string{scopeRead}, Lifetime: time.Minute})
	ctx := ctxOf(t, f.server, readID, short)
	// The issuer's answer says more than the incoming token has left.
	f.wire.edit = func(m map[string]any) { m["expires_in"] = 300 }
	wantToken(t, s, ctx)
	for _, k := range f.x.cache {
		if k.expires.After(f.clock.now().Add(time.Minute)) {
			t.Errorf("kept until %s past the incoming token", k.expires.Sub(f.clock.now()))
		}
	}
	f.clock.add(time.Minute)
	n := f.wire.count()
	_, err := s.Token(ctx)
	wantRefused(t, err, "invalid_request")
	if f.wire.count() != n {
		t.Error("an ended token was sent")
	}

	// The exchanged token ends before the incoming one: after its end it is not given, also when sluis is away.
	g := newFront(t, nil)
	gs := g.source(t, behindID)
	long := g.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent", Client: "example-agent",
		Session: "s", Scopes: []string{scopeRead}, Lifetime: 30 * time.Minute})
	gctx := ctxOf(t, g.server, readID, long)
	g.wire.edit = func(m map[string]any) { m["expires_in"] = 100 }
	wantToken(t, gs, gctx)
	g.wire.set(func() { g.wire.answer = answered(503, "") })
	g.clock.add(99 * time.Second)
	wantToken(t, gs, gctx)
	g.clock.add(time.Second)
	_, err = gs.Token(gctx)
	wantUnavailable(t, err)

	// An answer that arrives after the end of its own token gives none.
	late := newFront(t, nil)
	late.wire.edit = func(m map[string]any) {
		m["expires_in"] = 1
		late.clock.add(2 * time.Second)
	}
	lctx, _ := late.agent(t)
	_, err = late.source(t, behindID).Token(lctx)
	wantUnavailable(t, err)
}

// Many calls at once make one exchange, which is not cancelled because the first caller went away.
//
// verifies: REQ-EXCH-041
func TestManyCallsMakeOneExchange(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	ctx, _ := f.agent(t)
	arrived, release := make(chan struct{}, 100), make(chan struct{})
	base := f.wire.base
	f.wire.base = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/token" {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		return base.RoundTrip(r)
	})

	gone, leave := context.WithCancel(ctx)
	first := make(chan error)
	go func() { _, err := s.Token(gone); first <- err }()
	<-arrived
	leave()
	err := <-first
	wantUnavailable(t, err)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that left: %v", err)
	}

	const n = 20
	var waiting, done sync.WaitGroup
	waiting.Add(n)
	got := make(chan string, n)
	for range n {
		done.Add(1)
		go func() {
			defer done.Done()
			tok, err := s.Token(&waited{Context: ctx, at: &waiting})
			if err != nil {
				t.Error(err)
			}
			got <- tok
		}()
	}
	waiting.Wait()
	close(release)
	done.Wait()
	one := <-got
	for range n - 1 {
		if <-got != one {
			t.Error("two tokens")
		}
	}
	if f.wire.count() != 1 {
		t.Errorf("%d exchanges", f.wire.count())
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// An exchange is bounded in time, and Close ends what is in progress.
//
// verifies: REQ-EXCH-041
func TestAnExchangeIsBoundedAndCloseEndsIt(t *testing.T) {
	hang := func(f *frontRig) chan struct{} {
		arrived := make(chan struct{}, 10)
		base := f.wire.base
		f.wire.base = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/token" {
				return base.RoundTrip(r)
			}
			arrived <- struct{}{}
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		return arrived
	}
	f := newFront(t, nil)
	hang(f)
	ctx, _ := f.agent(t)
	f.x.wait = 200 * time.Millisecond
	_, err := f.source(t, behindID).Token(ctx)
	wantUnavailable(t, err)

	g := newFront(t, nil)
	arrived := hang(g)
	gctx, _ := g.agent(t)
	s := g.source(t, behindID)
	result := make(chan error)
	go func() { _, err := s.Token(gctx); result <- err }()
	<-arrived
	g.x.Close() // returns only when the exchange has ended
	wantUnavailable(t, <-result)
	_, err = s.Token(gctx)
	wantUnavailable(t, err)
}

// A refusal is typed, takes the place of a kept token, is answered again for a few seconds only and is not retried.
//
// verifies: REQ-EXCH-042
func TestARefusal(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	long := f.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent", Client: "example-agent",
		Session: "s", Scopes: []string{scopeRead}, Lifetime: 30 * time.Minute})
	ctx := ctxOf(t, f.server, readID, long)
	wantToken(t, s, ctx)
	f.issuer.Refuse("invalid_target")
	f.clock.add(280 * time.Second) // within the renewal
	_, err := s.Token(ctx)
	wantRefused(t, err, "invalid_target")
	for range 3 {
		_, err = s.Token(ctx)
		wantRefused(t, err, "invalid_target")
	}
	if f.wire.count() != 2 {
		t.Errorf("%d requests", f.wire.count())
	}
	f.issuer.Refuse("")
	f.clock.add(keepRefusal - time.Second)
	_, err = s.Token(ctx)
	wantRefused(t, err, "invalid_target")
	f.clock.add(time.Second)
	wantToken(t, s, ctx)

	// A refused assertion is a refusal too.
	g := newFront(t, func(c *ExchangerConfig) { c.KeyID = "another" })
	gctx, _ := g.agent(t)
	_, err = g.source(t, behindID).Token(gctx)
	wantRefused(t, err, "invalid_client")
}

// What is no answer is unavailable: nothing is kept of it and nothing is retried in the call.
//
// verifies: REQ-EXCH-042
func TestUnavailable(t *testing.T) {
	for name, answer := range map[string]func(url.Values) (*http.Response, error){
		"500":                  answered(500, `{"error":"server_error"}`),
		"503":                  answered(503, `{"error":"invalid_target"}`),
		"429":                  answered(429, `{"error":"invalid_request"}`),
		"a redirect":           answered(307, ""),
		"404":                  answered(404, `{"error":"invalid_request"}`),
		"400 with no error":    answered(400, `{}`),
		"400 with a page":      answered(400, "<html>"),
		"400 with odd error":   answered(400, `{"error":"Some Text!"}`),
		"400 server_error":     answered(400, `{"error":"server_error"}`),
		"200 with a page":      answered(200, "<html>"),
		"200 with nothing":     answered(200, `{}`),
		"200 that is too long": answered(200, `{"x":"`+strings.Repeat("a", maxAnswer)+`"}`),
		"no connection":        func(url.Values) (*http.Response, error) { return nil, errors.New("refused") },
	} {
		f := newFront(t, nil)
		f.wire.answer = answer
		s := f.source(t, behindID)
		ctx, subject := f.agent(t)
		_, err := s.Token(ctx)
		wantUnavailable(t, err)
		if f.wire.count() != 1 || len(f.x.cache) != 0 {
			t.Errorf("%s: %d requests, %d kept", name, f.wire.count(), len(f.x.cache))
		}
		noToken(t, subject, err)
	}
	f := newFront(t, nil)
	f.issuer.SetDown(true)
	s := f.source(t, behindID)
	f.issuer.SetDown(false)
	ctx, _ := f.agent(t)
	f.issuer.SetDown(true)
	_, err := s.Token(ctx)
	wantUnavailable(t, err)
}

// The answer is checked: the type, a lifetime over zero and at most 300 seconds, and no wider scope than asked.
//
// verifies: REQ-EXCH-042
func TestTheAnswerIsChecked(t *testing.T) {
	for name, tc := range map[string]struct {
		scopes []string
		edit   func(map[string]any)
	}{
		"token_type":         {edit: func(m map[string]any) { m["token_type"] = "DPoP" }},
		"no token_type":      {edit: func(m map[string]any) { delete(m, "token_type") }},
		"issued_token_type":  {edit: func(m map[string]any) { m["issued_token_type"] = "urn:ietf:params:oauth:token-type:jwt" }},
		"no access_token":    {edit: func(m map[string]any) { delete(m, "access_token") }},
		"a token with space": {edit: func(m map[string]any) { m["access_token"] = "a b" }},
		"no expires_in":      {edit: func(m map[string]any) { delete(m, "expires_in") }},
		"expires_in 0":       {edit: func(m map[string]any) { m["expires_in"] = 0 }},
		"expires_in 301":     {edit: func(m map[string]any) { m["expires_in"] = 301 }},
		"expires_in text":    {edit: func(m map[string]any) { m["expires_in"] = "300" }},
		"no scope":           {edit: func(m map[string]any) { delete(m, "scope") }},
		"a scope not held":   {edit: func(m map[string]any) { m["scope"] = "example.read example.other" }},
		"a scope not asked":  {scopes: []string{scopeRead}, edit: func(m map[string]any) { m["scope"] = "example.read example.write" }},
	} {
		f := newFront(t, nil)
		f.wire.edit = tc.edit
		ctx, _ := f.agent(t, scopeEdit)
		tok, err := f.source(t, behindID, tc.scopes...).Token(ctx)
		if tok != "" {
			t.Errorf("%s: a token was given", name)
		}
		wantUnavailable(t, err)
	}
}

// With sluis away a kept token that is still valid is used, and the renewal is not repeated at every call.
//
// verifies: REQ-EXCH-042
func TestAKeptTokenIsUsedWhileSluisIsAway(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	long := f.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent", Client: "example-agent",
		Session: "s", Scopes: []string{scopeRead}, Lifetime: 30 * time.Minute})
	ctx := ctxOf(t, f.server, readID, long)
	first := wantToken(t, s, ctx)
	f.issuer.SetDown(true)
	f.clock.add(280 * time.Second)
	for range 3 {
		if wantToken(t, s, ctx) != first {
			t.Error("another token")
		}
	}
	if f.wire.count() != 2 {
		t.Errorf("%d requests", f.wire.count())
	}
	f.clock.add(retryWait)
	wantToken(t, s, ctx)
	if f.wire.count() != 3 {
		t.Errorf("%d requests after the wait", f.wire.count())
	}
}

// Without a caller, or for one that sluis would refuse, nothing is sent and no other identity is used.
//
// verifies: REQ-EXCH-040
func TestWhatIsNeverSent(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	if tok, err := s.Token(t.Context()); !errors.Is(err, ErrNoCaller) || tok != "" {
		t.Errorf("no caller: %v", err)
	}

	person := newRig(t, func(c *Config) { c.Endpoints[0].AllowPerson, c.Issuer = true, f.issuer.URL() })
	person.server.keys.now = f.clock.now
	_, err := s.Token(ctxOf(t, person.server, readID, f.issuer.Person(readID)))
	wantRefused(t, err, "unauthorized_client")

	behind := newRig(t, func(c *Config) { c.Endpoints[0].Fronts, c.Issuer = []string{"example-front"}, f.issuer.URL() })
	behind.server.keys.now = f.clock.now
	_, err = s.Token(ctxOf(t, behind.server, readID, f.issuer.FromFront("example-front", readID, scopeRead)))
	wantRefused(t, err, "invalid_request")

	// The caller of the other endpoint is not this front's.
	_, err = s.Token(ctxOf(t, f.server, writeID, f.issuer.Agent(writeID, scopeEdit)))
	wantRefused(t, err, "invalid_request")

	ctx, _ := f.agent(t)
	_, err = f.source(t, behindID, scopeEdit).Token(ctx)
	wantRefused(t, err, "invalid_scope")

	if f.wire.count() != 0 {
		t.Errorf("%d requests were sent", f.wire.count())
	}

	for name, src := range map[string]func() (*Source, error){
		"no audience": func() (*Source, error) { return f.x.Source("") },
		"itself":      func() (*Source, error) { return f.x.Source(readID) },
		"bad scope":   func() (*Source, error) { return f.x.Source(behindID, "A") },
		"scope twice": func() (*Source, error) { return f.x.Source(behindID, scopeRead, scopeRead) },
	} {
		if _, err := src(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The token endpoint must be on the issuer's origin.
//
// verifies: REQ-EXCH-040
func TestTheTokenEndpointIsTheIssuers(t *testing.T) {
	f := newFront(t, nil)
	other := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other++ }))
	defer elsewhere.Close()
	base := f.wire.base
	f.wire.base = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != discoveryPath {
			return base.RoundTrip(r)
		}
		u := f.issuer.URL()
		return answered(200, `{"issuer":"`+u+`","jwks_uri":"`+u+`/jwks","token_endpoint":"`+elsewhere.URL+`/token"}`)(nil)
	})
	ctx, _ := f.agent(t)
	_, err := f.source(t, behindID).Token(ctx)
	wantUnavailable(t, err)
	if other != 0 || f.wire.count() != 0 {
		t.Error("the assertion and the token went to another origin")
	}
}

// The transport sets the token for one origin and refuses every other before anything is sent.
//
// verifies: REQ-EXCH-043
func TestTheTransport(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	ctx, subject := f.agent(t)

	var mu sync.Mutex
	var seen []string
	var strangers int
	stranger := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { strangers++ }))
	defer stranger.Close()
	behind := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, stranger.URL+"/x", http.StatusTemporaryRedirect)
		case "/here":
			http.Redirect(w, r, "/there", http.StatusTemporaryRedirect)
		}
	}))
	defer behind.Close()
	rt, err := s.Transport(behind.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: rt}
	do := func(ctx context.Context, address string, edit func(*http.Request)) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader("body"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Basic abc")
		if edit != nil {
			edit(req)
		}
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		return req, err
	}

	req, err := do(ctx, behind.URL+"/here", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := wantToken(t, s, ctx)
	if len(seen) != 2 || seen[0] != "Bearer "+want || seen[1] != "Bearer "+want {
		t.Errorf("behind got %d requests", len(seen))
	}
	if req.Header.Get("Authorization") != "Basic abc" {
		t.Error("the given request was changed")
	}

	// A request that was made by hand has no header map.
	bare := (&http.Request{Method: http.MethodGet, URL: req.URL}).WithContext(ctx)
	res, err := rt.RoundTrip(bare)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if bare.Header != nil || seen[len(seen)-1] != "Bearer "+want {
		t.Error("a request without a header map was changed, or went without the token")
	}

	if _, err := do(ctx, behind.URL+"/away", nil); !errors.Is(err, ErrOrigin) {
		t.Errorf("a redirect to another origin: %v", err)
	}
	u, err := url.Parse(behind.URL)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		address string
		edit    func(*http.Request)
	}{
		"another port":   {stranger.URL, nil},
		"another scheme": {"https://" + u.Host, nil},
		"another name":   {"http://localhost:" + u.Port(), nil},
		"another Host":   {behind.URL, func(r *http.Request) { r.Host = "other.example.org" }},
		"user info":      {"http://a:b@" + u.Host, nil},
	} {
		if _, err := do(ctx, tc.address, tc.edit); !errors.Is(err, ErrOrigin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// No caller: an error, and nothing is sent.
	before := len(seen)
	if _, err := do(t.Context(), behind.URL, nil); !errors.Is(err, ErrNoCaller) {
		t.Errorf("no caller: %v", err)
	}
	if strangers != 0 || len(seen) != before+0 {
		t.Errorf("%d requests to a stranger, %d behind", strangers, len(seen)-before)
	}

	for _, bad := range []string{"", "behind.example.org", "http://behind.example.org", "https://behind.example.org/api",
		"https://behind.example.org?x", "https://a@behind.example.org"} {
		if _, err := s.Transport(bad, nil); err == nil {
			t.Errorf("the origin %q was accepted", bad)
		}
	}
	noToken(t, subject, f.x, s, rt, ctx, client)
	noToken(t, want, f.x, s, rt, ctx)
}

// No printed form of the exchanger shows a token it keeps.
//
// verifies: REQ-CLIENT-064
func TestTheExchangerShowsNothing(t *testing.T) {
	f := newFront(t, nil)
	s := f.source(t, behindID)
	ctx, subject := f.agent(t)
	tok := wantToken(t, s, ctx)
	sum := sha256.Sum256([]byte(subject))
	k := f.x.cache[exchangeKey{subject: sum, audience: behindID}]
	noToken(t, tok, f.x, *k, k, s)
	noToken(t, subject, f.x, *k, k, s)
}

// The key of a server in front is read from a PKCS#8 file, and an error says nothing of what is in it.
//
// verifies: REQ-EXCH-040
func TestReadKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	block := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	pkcs8 := func(curve elliptic.Curve) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(ecKey(t, curve))
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		k, err := ReadKey(write("good", block("PRIVATE KEY", pkcs8(curve))))
		if err != nil || k.Public().(*ecdsa.PublicKey).Curve != curve {
			t.Errorf("%v", err)
		}
	}
	sec1, err := x509.MarshalECPrivateKey(ecKey(t, elliptic.P384()))
	if err != nil {
		t.Fatal(err)
	}
	good := block("PRIVATE KEY", pkcs8(elliptic.P384()))
	const secret = "c2VjcmV0LXRoaW5n" //nolint:gosec // a marker, not a credential
	for name, b := range map[string][]byte{
		"empty":       nil,
		"text":        []byte(secret),
		"SEC1":        block("EC PRIVATE KEY", sec1),
		"not DER":     block("PRIVATE KEY", []byte(secret)),
		"P-521":       block("PRIVATE KEY", pkcs8(elliptic.P521())),
		"two blocks":  append(slices.Clone(good), good...),
		"text before": append([]byte(secret+"\n"), good...),
		"text after":  append(slices.Clone(good), secret...),
		"too long":    append(slices.Clone(good), strings.Repeat("\n", maxKeyFile)...),
	} {
		p := write("bad", b)
		k, err := ReadKey(p)
		if err == nil || k != nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret[:8]) || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadKey(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
}
