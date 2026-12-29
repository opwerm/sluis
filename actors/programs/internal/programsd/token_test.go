//go:build sluis_test

package programsd

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	"sluis.id/kits/go/k8stoken"
)

const goodHeader = `{"alg":"RS256","kid":"shared"}`

// withClaims is a token of photos/photos whose claims a function changed.
func withClaims(change func(members)) string {
	c := claimsOf("photos/photos", time.Now())
	change(c)
	return signToken([]byte(goodHeader), jsonOf(c), testKeys().home)
}

func withHeader(header string) string {
	return signToken([]byte(header), jsonOf(claimsOf("photos/photos", time.Now())), testKeys().home)
}

func podOf(c members) members { return c["kubernetes.io"].(members)["pod"].(members) }

// verifies: REQ-KEYS-311
//
// Every fault of a token has one answer, unauthenticated with the word `token`, and never a hint which check it failed. The
// journal has the reason. No such call reaches the handler, and none is recorded: whoever reaches the port could fill the log.
func TestATokenWithAFaultIsRefused(t *testing.T) {
	k := testKeys()
	now := time.Now()
	hour := int64(3600)
	good := claimsOf("photos/photos", now)
	header := func(more string) string { return withHeader(`{"alg":"RS256","kid":"shared",` + more + `}`) }
	raw := func(payload string) string { return signToken([]byte(goodHeader), []byte(payload), k.home) }
	mac := func(alg string) string {
		text := b64([]byte(`{"alg":"`+alg+`","kid":"shared"}`)) + "." + b64(jsonOf(good))
		h := hmac.New(sha256.New, k.home.N.Bytes())
		h.Write([]byte(text))
		return text + "." + b64(h.Sum(nil))
	}
	parts := strings.Split(tokenOf("photos/photos"), ".")
	doubled := func(claim string) string {
		return raw(strings.TrimSuffix(string(jsonOf(good)), "}") + "," + claim + "}")
	}

	e := newEnv(t)
	for name, tc := range map[string]struct{ token, why string }{
		// Which key, and who says so.
		"jku":                             {header(`"jku":"https://keys.other.test/jwks"`), "header"},
		"jwk":                             {header(`"jwk":{"kty":"RSA","n":"` + b64(k.home.N.Bytes()) + `","e":"AQAB"}`), "header"},
		"x5u":                             {header(`"x5u":"https://keys.other.test/cert"`), "header"},
		"x5c":                             {header(`"x5c":["AAAA"]`), "header"},
		"crit":                            {header(`"crit":["exp"]`), "header"},
		"b64":                             {header(`"b64":false`), "header"},
		"JKU in upper case":               {header(`"JKU":"https://keys.other.test/jwks"`), "header"},
		"no kid":                          {withHeader(`{"alg":"RS256"}`), "kid"},
		"an empty kid":                    {withHeader(`{"alg":"RS256","kid":""}`), "kid"},
		"a kid that is a number":          {withHeader(`{"alg":"RS256","kid":7}`), "kid"},
		"a kid that nobody has":           {withHeader(`{"alg":"RS256","kid":"nobody"}`), "kid"},
		"a kid of another cluster":        {signToken([]byte(`{"alg":"RS256","kid":"away-only"}`), jsonOf(good), k.away), "kid"},
		"a key that nobody declared":      {signToken([]byte(goodHeader), jsonOf(good), k.stranger), "signature"},
		"the other cluster's key":         {signToken([]byte(goodHeader), jsonOf(good), k.away), "signature"},
		"the other cluster as the issuer": {withClaims(func(c members) { c["iss"] = awayIssuer }), "signature"},
		"an issuer that nobody declared":  {withClaims(func(c members) { c["iss"] = "https://kubernetes.other.local.test" }), "issuer"},
		"no issuer":                       {withClaims(func(c members) { delete(c, "iss") }), "claims"},

		// The algorithm.
		"none":                         {b64([]byte(`{"alg":"none","kid":"shared"}`)) + "." + b64(jsonOf(good)) + ".", "malformed"},
		"none with a signature":        {withHeader(`{"alg":"none","kid":"shared"}`), "algorithm"},
		"HS256 with the public key":    {mac("HS256"), "algorithm"},
		"no algorithm":                 {withHeader(`{"kid":"shared"}`), "algorithm"},
		"RS384":                        {withHeader(`{"alg":"RS384","kid":"shared"}`), "algorithm"},
		"PS256":                        {withHeader(`{"alg":"PS256","kid":"shared"}`), "algorithm"},
		"ES384":                        {signToken([]byte(`{"alg":"ES384","kid":"home-384"}`), jsonOf(good), k.home384), "algorithm"},
		"ES256 with a P-384 key":       {signToken([]byte(`{"alg":"ES256","kid":"home-384"}`), jsonOf(good), k.home384), "signature"},
		"ES256 for an RSA key":         {signToken([]byte(`{"alg":"ES256","kid":"shared"}`), jsonOf(good), k.homeEC), "signature"},
		"RS256 for an EC key":          {signToken([]byte(`{"alg":"RS256","kid":"home-ec"}`), jsonOf(good), k.home), "signature"},
		"an algorithm in another case": {withHeader(`{"alg":"rs256","kid":"shared"}`), "algorithm"},

		// The text.
		"longer than the bound":   {withClaims(func(c members) { c["x"] = strings.Repeat("x", k8stoken.MaxToken) }), "size"},
		"two parts":               {parts[0] + "." + parts[1], "malformed"},
		"four parts":              {strings.Join(parts, ".") + ".x", "malformed"},
		"padding":                 {parts[0] + "=." + parts[1] + "." + parts[2], "malformed"},
		"the other base64":        {parts[0] + "." + parts[1] + "." + parts[2][:10] + "+" + parts[2][11:], "malformed"},
		"another signature":       {parts[0] + "." + parts[1] + "." + b64(make([]byte, 256)), "signature"},
		"no JSON":                 {signToken([]byte(goodHeader), []byte("photos"), k.home), "malformed"},
		"an array":                {raw(`[]`), "malformed"},
		"text after the object":   {raw(string(jsonOf(good)) + "{}"), "malformed"},
		"a header member twice":   {withHeader(`{"alg":"RS256","kid":"nobody","kid":"shared"}`), "malformed"},
		"an audience twice":       {doubled(`"aud":"` + testAudience + `"`), "malformed"},
		"an expiry twice":         {doubled(`"exp":99999999999`), "malformed"},
		"a claim in another case": {doubled(`"Sub":"system:serviceaccount:photos:photos-keeper"`), "malformed"},
		"no UTF-8":                {raw(strings.TrimSuffix(string(jsonOf(good)), "}") + ",\"x\":\"\xff\"}"), "malformed"},

		// The times.
		"no iat":                    {withClaims(func(c members) { delete(c, "iat") }), "claims"},
		"iat is null":               {withClaims(func(c members) { c["iat"] = nil }), "claims"},
		"iat is a text":             {withClaims(func(c members) { c["iat"] = "1" }), "claims"},
		"iat in the future":         {withClaims(func(c members) { c["iat"] = now.Unix() + 60; delete(c, "nbf") }), "claims"},
		"no expiry":                 {withClaims(func(c members) { delete(c, "exp") }), "claims"},
		"expired":                   {withClaims(func(c members) { c["exp"] = now.Unix() - 1; c["iat"] = now.Unix() - 600; c["nbf"] = now.Unix() - 600 }), "expired"},
		"longer than an hour":       {withClaims(func(c members) { c["exp"] = c["iat"].(int64) + hour + 1 }), "life"},
		"not valid yet":             {withClaims(func(c members) { c["nbf"] = now.Unix() + 60 }), "claims"},
		"an expiry with a fraction": {withClaims(func(c members) { c["exp"] = float64(now.Unix()) + 60.5 }), "claims"},

		// For whom, and from whom.
		"a second audience":              {withClaims(func(c members) { c["aud"] = []string{testAudience, "https://other.test"} }), "audience"},
		"the audience twice in the list": {withClaims(func(c members) { c["aud"] = []string{testAudience, testAudience} }), "audience"},
		"another audience":               {withClaims(func(c members) { c["aud"] = "https://kubernetes.default.svc" }), "audience"},
		"no audience":                    {withClaims(func(c members) { delete(c, "aud") }), "audience"},
		"no pod":                         {withClaims(func(c members) { delete(c["kubernetes.io"].(members), "pod") }), "not_bound"},
		"a pod without a uid":            {withClaims(func(c members) { delete(podOf(c), "uid") }), "not_bound"},
		"a pod without a name":           {withClaims(func(c members) { delete(podOf(c), "name") }), "not_bound"},
		"no jti":                         {withClaims(func(c members) { delete(c, "jti") }), "not_bound"},
		"a pod with a strange name":      {withClaims(func(c members) { podOf(c)["name"] = "photos 0" }), "claims"},
		"a subject of another account":   {withClaims(func(c members) { c["sub"] = "system:serviceaccount:photos:photos-keeper" }), "claims"},
		"no Kubernetes claims":           {withClaims(func(c members) { delete(c, "kubernetes.io") }), "claims"},
	} {
		// The listener limits the refusals of an address, so the authenticator is asked by itself here, and over the wire below.
		_, err := e.server.auth.Authenticate(t.Context(), http.Header{"Authorization": {"Bearer " + tc.token}}, nil)
		if err == nil || err.Error() != tc.why {
			t.Errorf("%s: %v, want %q", name, err, tc.why)
		}
	}
	for name, h := range map[string]http.Header{
		"no header":      {},
		"two headers":    {"Authorization": {"Bearer " + tokenOf("photos/photos"), "Bearer " + tokenOf("photos/photos")}},
		"another scheme": {"Authorization": {"Basic " + tokenOf("photos/photos")}},
		"no token":       {"Authorization": {"Bearer "}},
	} {
		if _, err := e.server.auth.Authenticate(t.Context(), h, nil); err == nil {
			t.Errorf("%s is a good caller", name)
		}
	}

	for _, token := range []string{withClaims(func(c members) { c["aud"] = "https://other.test" }), "not-a-token", mac("HS256"), header(`"jku":"https://keys.other.test/jwks"`)} {
		_, err := open(e.with(token), item("photos.index", album, []byte("x")))
		told(t, err, connect.CodeUnauthenticated, "token")
	}
	if n := len(e.transport.records(t)); n != 0 {
		t.Errorf("%d records of callers that nobody knows", n)
	}
	if log := e.log.String(); !strings.Contains(log, "a caller was not let in") || !strings.Contains(log, "why=audience") || strings.Contains(log, "jku") {
		t.Errorf("the journal is %s", log)
	}
}

// A good token of each kind of key is let in: RS256, ES256 on P-256, one text as the audience, and a life of one hour.
func TestAGoodTokenIsLetIn(t *testing.T) {
	e := newEnv(t)
	k := testKeys()
	away := claimsOf("photos/photos", time.Now())
	away["iss"] = awayIssuer
	for name, tc := range map[string]struct{ token, id string }{
		"RS256":                 {tokenOf("photos/photos"), "home"},
		"ES256":                 {signToken([]byte(`{"alg":"ES256","kid":"home-ec","typ":"JWT"}`), jsonOf(claimsOf("photos/photos", time.Now())), k.homeEC), "home"},
		"the audience as text":  {withClaims(func(c members) { c["aud"] = testAudience }), "home"},
		"an hour":               {withClaims(func(c members) { c["exp"] = c["iat"].(int64) + 3600 }), "home"},
		"iat within the leeway": {withClaims(func(c members) { c["iat"] = time.Now().Unix() + 20 }), "home"},
		"the other cluster":     {signToken([]byte(goodHeader), jsonOf(away), k.away), "away"},
	} {
		w, err := e.server.auth.Authenticate(t.Context(), http.Header{"Authorization": {"Bearer " + tc.token}}, nil)
		if err != nil || w.Cluster != tc.id || w.ServiceAccount != "photos" || w.Pod != "photos-0" || len(w.TokenID) != 96 {
			t.Errorf("%s: %+v, %v", name, w, err)
		}
	}
	// The same names in another cluster are another workload, with no right here.
	_, err := open(e.with(signToken([]byte(goodHeader), jsonOf(away), k.away)), item("photos.index", album, []byte("x")))
	told(t, err, connect.CodePermissionDenied, "rule")
	if r := e.transport.records(t); len(r) != 1 || r[0].Unmapped.Sluis.Workload.ID != "spiffe://"+testDomain+"/k8s/away/ns/photos/sa/photos" {
		t.Errorf("the records are %+v", r)
	}
}

// verifies: REQ-KEYS-314, REQ-KEYS-327
//
// While the clusters cannot be known a good token is not refused: the program hears unavailable with the word `keys`, waits, and
// goes on when they are there. A token that is wrong in itself is refused all the same.
func TestWithoutTheClustersACallerWaits(t *testing.T) {
	for name, tc := range map[string]struct{ breaks, mends func(*env) }{
		"store@ is away": {func(e *env) { e.store.down(true) }, func(e *env) { e.store.down(false) }},
		"no ProgramTrust": {func(e *env) { e.store.set("program-trust", "default", nil) },
			func(e *env) { e.store.set("program-trust", "default", testTrust()) }},
		"a cluster that cannot be used": {func(e *env) {
			d := testTrust()
			d.Issuers[1].Keys = nil
			e.store.set("program-trust", "default", d)
		}, func(e *env) { e.store.set("program-trust", "default", testTrust()) }},
		"the boundary is no longer for development": {func(e *env) {
			e.store.set("boundary", "default", &configv2alpha1.Boundary{Environment: "production", TrustDomain: testDomain})
		}, func(e *env) {
			e.store.set("boundary", "default", &configv2alpha1.Boundary{Environment: "development", TrustDomain: testDomain})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			tc.breaks(e)
			c := e.as("photos/photos-keeper")
			_, err := seal(c, "photos.index", album, []byte("x"))
			told(t, err, connect.CodeUnavailable, "keys")
			_, err = seal(e.with(withHeader(`{"alg":"none","kid":"shared"}`)), "photos.index", album, []byte("x"))
			told(t, err, connect.CodeUnauthenticated, "token")
			tc.mends(e)
			e.later(trustRetry)
			if _, err := seal(c, "photos.index", album, []byte("x")); err != nil {
				t.Errorf("after the configuration came: %v", err)
			}
		})
	}
}

// verifies: REQ-KEYS-312
//
// The keys of a cluster are in the configuration and nowhere else: a token with a key that is not there makes no request to the
// issuer, which would serve it here.
func TestTheKeysOfAClusterAreNotFetched(t *testing.T) {
	asked := make(chan string, 10)
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.URL.Path
		_, _ = w.Write(jsonOf(members{"issuer": "x", "jwks_uri": "http://" + r.Host + "/keys"}))
	}))
	t.Cleanup(issuer.Close)
	e := newEnv(t)
	d := testTrust()
	d.Issuers[0].Issuer = issuer.URL
	e.store.set("program-trust", "default", d)
	c := claimsOf("photos/photos", time.Now())
	c["iss"] = issuer.URL
	_, err := open(e.with(signToken([]byte(`{"alg":"RS256","kid":"new"}`), jsonOf(c), testKeys().stranger)), item("photos.index", album, []byte("x")))
	told(t, err, connect.CodeUnauthenticated, "token")
	select {
	case path := <-asked:
		t.Errorf("the issuer was asked for %s", path)
	case <-time.After(100 * time.Millisecond):
	}
	if !strings.Contains(e.log.String(), "a key that its cluster does not have in ProgramTrust") {
		t.Error("the journal does not say that the cluster has a new key")
	}
}

// The clusters are read once in five seconds however many calls come, and a key that is taken out of them stops after that.
func TestTheClustersAreReadWithALimit(t *testing.T) {
	e := newEnv(t)
	c := e.as("photos/photos")
	for range 5 {
		_, err := open(c, item("photos.index", album, []byte("no envelope")))
		told(t, err, connect.CodePermissionDenied, "open")
	}
	e.store.mu.Lock()
	lists := e.store.lists["program-trust"]
	e.store.mu.Unlock()
	if lists != 1 {
		t.Errorf("the clusters were read %d times", lists)
	}
	d := testTrust()
	d.Issuers[0].Keys = d.Issuers[0].Keys[1:]
	e.store.set("program-trust", "default", d)
	e.later(trustTTL)
	_, err := open(c, item("photos.index", album, []byte("no envelope")))
	told(t, err, connect.CodeUnauthenticated, "token")
}

// verifies: REQ-KEYS-314
//
// The ProgramKeys are not loaded yet, which is not that they give no right.
func TestWithoutTheProgramsACallerWaits(t *testing.T) {
	e := newEnv(t)
	c := e.as("photos/photos")
	if _, err := e.config.trusted(t.Context()); err != nil { // the clusters are known
		t.Fatal(err)
	}
	e.store.down(true)
	_, err := open(c, item("photos.index", album, []byte("x")))
	told(t, err, connect.CodeUnavailable, "starting")
	e.store.down(false)
	_, err = open(c, item("photos.index", album, []byte("x")))
	told(t, err, connect.CodePermissionDenied, "open")
	e.store.down(true)
	_, err = open(c, item("photos.index", album, []byte("x")))
	told(t, err, connect.CodeUnavailable, "store")
}

// FuzzParseToken: no text makes the parser panic, and what it takes has one reading: the parts are the only text of their
// octets, the header has none of the refused members, and the algorithm is one of the two.
func FuzzParseToken(f *testing.F) {
	good := tokenOf("photos/photos")
	parts := strings.Split(good, ".")
	for _, s := range []string{"", ".", "..", "...", good, good + "=", good + "\n", parts[0] + "." + parts[1] + ".",
		withHeader(`{"alg":"RS256","kid":"shared","crit":[]}`), withHeader(`{"alg":"none","kid":"x"}`),
		withHeader(`{"alg":"RS256","alg":"none","kid":"x"}`), signToken([]byte(goodHeader), []byte(`{"iss":"x","iss":"y"}`), testKeys().home)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tok, err := parseToken(raw)
		if err != nil {
			if tok != nil {
				t.Error("a token beside an error")
			}
			var fault tokenFault
			if fault, _ = err.(tokenFault); fault == "" { //nolint:errorlint // the parser returns the word itself
				t.Errorf("%v is no word", err)
			}
			return
		}
		p := strings.Split(raw, ".")
		if len(p) != 3 || len(raw) > k8stoken.MaxToken {
			t.Fatalf("taken: %q", raw)
		}
		var header map[string]json.RawMessage
		for i, part := range p {
			b, ok := base64url(part)
			if !ok || b64(b) != part {
				t.Fatalf("part %d has a second text: %q", i, part)
			}
			if i == 0 && json.Unmarshal(b, &header) != nil {
				t.Fatalf("the header is no JSON: %q", b)
			}
		}
		for name := range header {
			for _, bad := range refusedHeaders {
				if strings.EqualFold(name, bad) {
					t.Errorf("a header with %q was taken", name)
				}
			}
		}
		if tok.algorithm != "RS256" && tok.algorithm != "ES256" || tok.kid == "" || tok.issuer == "" {
			t.Errorf("taken: %+v", tok)
		}
	})
}

// Whoever has no token reaches nothing, by any way.
func TestWithoutATokenNothingIsReached(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/", "/atoom.seal.v1alpha1.SealService/Capabilities", "/atoom.seal.v1alpha1.SealService/Open", "/metrics"} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodOptions} {
			req, err := http.NewRequest(method, e.url()+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := e.raw().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			// The contract is POST alone; the listener refuses the rest before it looks for a token.
			if want := map[bool]int{true: http.StatusUnauthorized, false: http.StatusMethodNotAllowed}[method == http.MethodPost]; res.StatusCode != want {
				t.Errorf("%s %s: %s %s", method, path, res.Status, b)
			}
		}
	}
	if n := len(e.transport.records(t)); n != 0 {
		t.Errorf("%d records", n)
	}
}
