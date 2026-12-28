package resource

import (
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A configuration that is not whole is refused at construction with a sentence that names the field.
//
// verifies: REQ-CLIENT-061
func TestNewRefusesAHalfFilledConfiguration(t *testing.T) {
	good := func() Config { return Config{Issuer: "https://sluis.example.org", Endpoints: endpoints()} }
	if s, err := New(good()); err != nil {
		t.Fatal(err)
	} else {
		s.Close()
	}
	one := func(f func(e *Endpoint)) func(*Config) {
		return func(c *Config) { c.Endpoints = c.Endpoints[:1]; f(&c.Endpoints[0]) }
	}
	for name, tc := range map[string]struct {
		edit  func(*Config)
		field string
	}{
		"no issuer":               {func(c *Config) { c.Issuer = "" }, "Issuer"},
		"http issuer":             {func(c *Config) { c.Issuer = "http://sluis.example.org" }, "Issuer"},
		"loopback not allowed":    {func(c *Config) { c.Issuer = "http://127.0.0.1:8080" }, "Issuer"},
		"loopback ipv6 not set":   {func(c *Config) { c.Issuer = "http://[::1]:8080" }, "Issuer"},
		"localhost by name":       {func(c *Config) { c.Issuer, c.LoopbackHTTP = "http://localhost:8080", true }, "Issuer"},
		"other address with http": {func(c *Config) { c.Issuer, c.LoopbackHTTP = "http://127.0.0.2", true }, "Issuer"},
		"issuer with a query":     {func(c *Config) { c.Issuer = "https://sluis.example.org?a=1" }, "Issuer"},
		"issuer with a fragment":  {func(c *Config) { c.Issuer = "https://sluis.example.org#" }, "Issuer"},
		"issuer with a user":      {func(c *Config) { c.Issuer = "https://a@sluis.example.org" }, "Issuer"},
		"issuer with no host":     {func(c *Config) { c.Issuer = "https:///x" }, "Issuer"},
		"no endpoints":            {func(c *Config) { c.Endpoints = nil }, "Endpoints"},
		"no resource":             {one(func(e *Endpoint) { e.Resource = "" }), "Resource"},
		"http resource":           {one(func(e *Endpoint) { e.Resource = "http://mcp.example.org" }), "Resource"},
		"resource with a query":   {one(func(e *Endpoint) { e.Resource = readURI + "?x=1" }), "Resource"},
		"resource with a quote":   {one(func(e *Endpoint) { e.Resource = readURI + "\"" }), "Resource"},
		"resource with a brace":   {one(func(e *Endpoint) { e.Resource = readURI + "/{id}" }), "Resource"},
		"resource with percent":   {one(func(e *Endpoint) { e.Resource = readURI + "%2f" }), "Resource"},
		"resource with dots":      {one(func(e *Endpoint) { e.Resource = readURI + "/../x" }), "Resource"},
		"resource too long":       {one(func(e *Endpoint) { e.Resource = readURI + strings.Repeat("a", 256) }), "Resource"},
		"no client id":            {one(func(e *Endpoint) { e.ClientID = "" }), "ClientID"},
		"client id with a space":  {one(func(e *Endpoint) { e.ClientID = "a b" }), "ClientID"},
		"no name":                 {one(func(e *Endpoint) { e.Name = "" }), "Name"},
		"name with a control":     {one(func(e *Endpoint) { e.Name = "a\nb" }), "Name"},
		"bad scope":               {one(func(e *Endpoint) { e.Scopes = []string{"A"} }), "Scopes"},
		"scope twice":             {one(func(e *Endpoint) { e.Scopes = []string{scopeRead, scopeRead} }), "Scopes"},
		"bad required":            {one(func(e *Endpoint) { e.Required = []string{"a b"} }), "Required"},
		"required not advertised": {one(func(e *Endpoint) { e.Required = []string{"example.other"} }), "Required"},
		"empty front":             {one(func(e *Endpoint) { e.Fronts = []string{""} }), "Fronts"},
		"itself as front":         {one(func(e *Endpoint) { e.Fronts = []string{readID} }), "Fronts"},
		"front twice":             {one(func(e *Endpoint) { e.Fronts = []string{"a", "a"} }), "Fronts"},
		"person and fronts": {one(func(e *Endpoint) { e.Fronts, e.AllowPerson = []string{"a"}, true }),
			"AllowPerson"},
		"same client id":     {func(c *Config) { c.Endpoints[1].ClientID = readID }, "ClientID"},
		"same resource":      {func(c *Config) { c.Endpoints[1].Resource = readURI }, "Resource"},
		"same metadata path": {func(c *Config) { c.Endpoints[1].Resource = "https://other.example.org/read" }, "Resource"},
	} {
		cfg := good()
		tc.edit(&cfg)
		s, err := New(cfg)
		if err == nil {
			s.Close()
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: %q does not name %s", name, err, tc.field)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:1", "http://[::1]:1", "https://sluis.example.org/a"} {
		cfg := good()
		cfg.Issuer, cfg.LoopbackHTTP = ok, true
		s, err := New(cfg)
		if err != nil {
			t.Errorf("%s: %v", ok, err)
			continue
		}
		s.Close()
	}
}

// verifies: REQ-CLIENT-061
func TestNewExchangerRefusesAHalfFilledConfiguration(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := func() ExchangerConfig {
		return ExchangerConfig{Issuer: "https://sluis.example.org", ClientID: readID, Key: ecKey(t, elliptic.P384()), KeyID: "k"}
	}
	if x, err := NewExchanger(good()); err != nil {
		t.Fatal(err)
	} else {
		x.Close()
	}
	for name, tc := range map[string]struct {
		edit  func(*ExchangerConfig)
		field string
	}{
		"issuer":       {func(c *ExchangerConfig) { c.Issuer = "" }, "Issuer"},
		"client id":    {func(c *ExchangerConfig) { c.ClientID = "" }, "ClientID"},
		"no key":       {func(c *ExchangerConfig) { c.Key = nil }, "Key"},
		"ed25519":      {func(c *ExchangerConfig) { c.Key = crypto.Signer(edKey) }, "Key"},
		"P-521":        {func(c *ExchangerConfig) { c.Key = ecKey(t, elliptic.P521()) }, "Key"},
		"no key id":    {func(c *ExchangerConfig) { c.KeyID = "" }, "KeyID"},
		"cache below0": {func(c *ExchangerConfig) { c.CacheSize = -1 }, "CacheSize"},
	} {
		cfg := good()
		tc.edit(&cfg)
		x, err := NewExchanger(cfg)
		if err == nil {
			x.Close()
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: %q does not name %s", name, err, tc.field)
		}
	}
}

// A redirect is never followed, an answer over the limit is no answer, and every request is bounded in time.
//
// verifies: REQ-CLIENT-066
func TestRequestsAreBoundedAndFollowNoRedirect(t *testing.T) {
	followed := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed++ }))
	defer elsewhere.Close()
	release := make(chan struct{})
	for name, answer := range map[string]func(path string, w http.ResponseWriter, r *http.Request) bool{
		"a redirected discovery": func(_ string, w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, elsewhere.URL, http.StatusFound)
			return true
		},
		"a redirected key set": func(p string, w http.ResponseWriter, r *http.Request) bool {
			if p != "/jwks" {
				return false
			}
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
			return true
		},
		"a long discovery": func(p string, w http.ResponseWriter, r *http.Request) bool {
			if p == "/jwks" {
				return false
			}
			_, _ = w.Write([]byte(`{"issuer":"http://` + r.Host + `","jwks_uri":"http://` + r.Host + `/jwks","x":"` + //nolint:gosec // a test server
				strings.Repeat("a", maxAnswer) + `"}`))
			return true
		},
		"no answer": func(string, http.ResponseWriter, *http.Request) bool { <-release; return true },
	} {
		st := newStub(t)
		st.answer = answer
		s, err := New(Config{Issuer: st.url(), Endpoints: endpoints(), LoopbackHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		s.keys.wait = 200 * time.Millisecond
		if _, reason := s.keys.key(t.Context(), "k1"); reason != ReasonUnavailable {
			t.Errorf("%s: reason %q, want unavailable", name, reason)
		}
		if name == "no answer" {
			close(release)
		}
		s.Close()
	}
	if followed != 0 {
		t.Errorf("a redirect was followed %d times", followed)
	}
}

// The HTTP client of the caller is used, for instance one with a CA of its own, and is not changed. No redirect is
// followed whatever it says, and no cookie is kept.
//
// verifies: REQ-CLIENT-066
func TestTheGivenClientIsUsedAndNotChanged(t *testing.T) {
	st := newStub(t)
	tls := httptest.NewTLSServer(http.HandlerFunc(st.serve))
	defer tls.Close()
	st.server.URL = tls.URL // the documents name the TLS address
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	given := tls.Client()
	given.Jar = jar
	s, err := New(Config{Issuer: tls.URL, Endpoints: endpoints(), HTTPClient: given})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, reason := s.keys.key(t.Context(), "k1"); reason != "" {
		t.Fatalf("with the CA of the client: %q", reason)
	}
	if given.CheckRedirect != nil || given.Jar != jar {
		t.Error("the given client was changed")
	}
	if s.issuer.http.Jar != nil || s.issuer.http.CheckRedirect == nil {
		t.Error("the client that is used keeps cookies or follows redirects")
	}
	other, err := New(Config{Issuer: tls.URL, Endpoints: endpoints()})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, reason := other.keys.key(t.Context(), "k1"); reason != ReasonUnavailable {
		t.Errorf("without the CA: %q", reason)
	}
}
