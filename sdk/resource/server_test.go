package resource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"sluis.id/sdk/resource/resourcetest"
)

// An endpoint is closed by default: the token of an agent session, straight from the agent, and nothing else.
//
// verifies: REQ-CLIENT-062
func TestAnEndpointTakesOnlyWhatItSays(t *testing.T) {
	r := newRig(t, nil)
	front := r.issuer.FromFront("example-front", readID, scopeRead)
	person := r.issuer.Person(readID)
	for name, tc := range map[string]struct {
		token  string
		status int
		why    Reason
	}{
		"an agent":                        {r.issuer.Agent(readID, scopeRead), 200, ""},
		"a person":                        {person, 401, ReasonPerson},
		"a server in front":               {front, 401, ReasonFront},
		"the other endpoint's":            {r.issuer.Agent(writeID, scopeRead, scopeEdit), 401, ReasonAudience},
		"without the required scope":      {r.issuer.Agent(readID, scopeEdit), 403, ReasonScope},
		"with the scope and another":      {r.issuer.Agent(readID, scopeRead, scopeEdit), 200, ""},
		"an agent token of nobody we had": {r.issuer.Agent("example-other", scopeRead), 401, ReasonAudience},
	} {
		w, got := call(t, r.server, readID, "Bearer "+tc.token)
		if w.Code != tc.status || (got != nil) != (tc.status == 200) {
			t.Errorf("%s: %d, reached %v", name, w.Code, got != nil)
		}
		if tc.why != "" && r.why.last() != tc.why {
			t.Errorf("%s: reason %q, want %q", name, r.why.last(), tc.why)
		}
	}
	// Neither endpoint takes the other's token.
	if _, got := call(t, r.server, writeID, "Bearer "+r.issuer.Agent(readID, scopeRead, scopeEdit)); got != nil {
		t.Error("the writer took the reader's token")
	}

	person2 := newRig(t, func(c *Config) { c.Endpoints[1].AllowPerson = true })
	w, got := call(t, person2.server, writeID, "Bearer "+person2.issuer.Person(writeID))
	if got == nil {
		t.Fatalf("a person was refused where the endpoint allows them: %d", w.Code)
	}
	if c, _ := CallerFrom(got.Context()); c.Agent != "" || c.Scopes != nil {
		t.Errorf("a person's caller: %+v", c)
	}
	// Required is not asked of a person, and Require is.
	var missing *ScopeError
	if err := Require(got.Context(), scopeEdit); !errors.As(err, &missing) {
		t.Errorf("Require of a person: %v", err)
	}
	if _, got := call(t, person2.server, readID, "Bearer "+person2.issuer.Person(readID)); got != nil {
		t.Error("the endpoint that does not allow a person took one")
	}
	// An agent is held to the same rules where a person is allowed.
	if w, got := call(t, person2.server, writeID, "Bearer "+person2.issuer.Agent(writeID, scopeRead)); got != nil || w.Code != 403 {
		t.Errorf("an agent without the scope at an endpoint for persons: %d", w.Code)
	}
}

// With Fronts an endpoint takes the token of those servers and nothing else.
//
// verifies: REQ-CLIENT-062
func TestAnEndpointBehindTakesItsFrontsOnly(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Endpoints[0].Fronts = []string{"example-front", "example-front-2"} })
	for name, tc := range map[string]struct {
		token string
		why   Reason
	}{
		"a front":                        {r.issuer.FromFront("example-front", readID, scopeRead), ""},
		"the other front":                {r.issuer.FromFront("example-front-2", readID, scopeRead), ""},
		"straight from the agent":        {r.issuer.Agent(readID, scopeRead), ReasonFront},
		"a front that is not listed":     {r.issuer.FromFront("example-stranger", readID, scopeRead), ReasonFront},
		"a person":                       {r.issuer.Person(readID), ReasonPerson},
		"an agent that is a listed name": {r.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-front", Client: "example-front", Session: "s", Scopes: []string{scopeRead}}), ReasonFront},
	} {
		_, got := call(t, r.server, readID, "Bearer "+tc.token)
		if (got != nil) != (tc.why == "") || tc.why != "" && r.why.last() != tc.why {
			t.Errorf("%s: reached %v, reason %q", name, got != nil, r.why.last())
		}
	}
}

// Each way in which the test issuer makes a token wrong is refused with its reason.
//
// verifies: REQ-TOKEN-059
func TestAWrongTokenIsRefused(t *testing.T) {
	r := newRig(t, nil)
	for wrong, why := range map[resourcetest.Wrong]Reason{
		resourcetest.WrongAlgorithm:  ReasonAlgorithm,
		resourcetest.WrongType:       ReasonType,
		resourcetest.UnknownKey:      ReasonKey,
		resourcetest.WrongSignature:  ReasonSignature,
		resourcetest.WrongIssuer:     ReasonIssuer,
		resourcetest.WrongAudience:   ReasonAudience,
		resourcetest.AudienceList:    ReasonAudience,
		resourcetest.Expired:         ReasonExpired,
		resourcetest.TooLong:         ReasonLifetime,
		resourcetest.NotYet:          ReasonNotYet,
		resourcetest.NoSubject:       ReasonClaims,
		resourcetest.NoID:            ReasonClaims,
		resourcetest.NoClient:        ReasonClaims,
		resourcetest.NoSession:       ReasonSession,
		resourcetest.NestedAct:       ReasonAct,
		resourcetest.ActWithoutScope: ReasonAct,
		resourcetest.ScopeWithoutAct: ReasonAct,
	} {
		tok := r.issuer.Sign(resourcetest.Token{Audience: readID, Person: "p", Agent: "example-agent", Client: "example-agent", Session: "s", Scopes: []string{scopeRead}, Wrong: wrong})
		w, got := call(t, r.server, readID, "Bearer "+tok)
		if got != nil || w.Code != 401 || r.why.last() != why {
			t.Errorf("%s: %d reason %q, want %q", wrong, w.Code, r.why.last(), why)
		}
	}
}

// Only one Authorization header with a bearer token is read; a query and a form are not.
//
// verifies: REQ-TOKEN-059
func TestOnlyOneAuthorizationHeaderIsRead(t *testing.T) {
	r := newRig(t, nil)
	tok := r.issuer.Agent(readID, scopeRead)
	for name, tc := range map[string]struct {
		auth []string
		why  Reason
		sent bool
	}{
		"none":                 {nil, ReasonNoToken, false},
		"basic":                {[]string{"Basic YTpi"}, ReasonNoToken, false},
		"two":                  {[]string{"Bearer " + tok, "Bearer " + tok}, ReasonHeader, true},
		"two, one basic":       {[]string{"Basic YTpi", "Bearer " + tok}, ReasonHeader, true},
		"no token":             {[]string{"Bearer"}, ReasonHeader, true},
		"empty token":          {[]string{"Bearer "}, ReasonHeader, true},
		"two spaces":           {[]string{"Bearer  " + tok}, ReasonHeader, true},
		"a tab":                {[]string{"Bearer\t" + tok}, ReasonHeader, true},
		"joined":               {[]string{"Bearer " + tok + ", Bearer " + tok}, ReasonHeader, true},
		"a trailing word":      {[]string{"Bearer " + tok + " x"}, ReasonHeader, true},
		"too long":             {[]string{"Bearer " + strings.Repeat("a", maxToken+1)}, ReasonSize, true},
		"not a token":          {[]string{"Bearer abc"}, ReasonForm, true},
		"lower case is bearer": {[]string{"bearer " + tok}, "", true},
	} {
		r.why.all = nil
		w, got := call(t, r.server, readID, tc.auth...)
		if (got != nil) != (tc.why == "") || r.why.last() != tc.why {
			t.Errorf("%s: %d reason %q, want %q", name, w.Code, r.why.last(), tc.why)
		}
		if tc.why != "" && strings.Contains(w.Header().Get("WWW-Authenticate"), "invalid_token") != tc.sent {
			t.Errorf("%s: %q", name, w.Header().Get("WWW-Authenticate"))
		}
	}
	h, err := r.server.Protect(readID, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached") }))
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "https://mcp.example.org/x?access_token="+tok, nil),
		httptest.NewRequest(http.MethodPost, "https://mcp.example.org/x", strings.NewReader("access_token="+tok)),
	} {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 401 || r.why.last() != ReasonNoToken {
			t.Errorf("a token outside the header: %d %q", w.Code, r.why.last())
		}
	}
}

// The answers say what a client needs and nothing about why.
//
// verifies: REQ-CLIENT-063
func TestTheAnswersToARefusedRequest(t *testing.T) {
	r := newRig(t, nil)
	const meta = `resource_metadata="https://mcp.example.org/.well-known/oauth-protected-resource/read"`
	check := func(name string, w *httptest.ResponseRecorder, status int, challenge, retry string) {
		t.Helper()
		if w.Code != status || w.Header().Get("WWW-Authenticate") != challenge || w.Header().Get("Retry-After") != retry {
			t.Errorf("%s: %d %q retry %q", name, w.Code, w.Header().Get("WWW-Authenticate"), w.Header().Get("Retry-After"))
		}
		if b := w.Body.String(); b != http.StatusText(status)+"\n" {
			t.Errorf("%s: the body says %q", name, b)
		}
	}
	w, _ := call(t, r.server, readID)
	check("no token", w, 401, "Bearer "+meta, "")
	w, _ = call(t, r.server, readID, "Bearer "+r.issuer.Person(readID))
	check("a refused token", w, 401, `Bearer error="invalid_token", `+meta, "")
	w, _ = call(t, r.server, readID, "Bearer "+r.issuer.Agent(readID, scopeEdit))
	check("a missing scope", w, 403, `Bearer error="insufficient_scope", scope="example.read", `+meta, "")

	down := newRig(t, nil)
	tok := down.issuer.Agent(readID, scopeRead)
	down.issuer.SetDown(true)
	w, got := call(t, down.server, readID, "Bearer "+tok)
	check("sluis down", w, 503, "", "5")
	if got != nil || down.why.last() != ReasonUnavailable {
		t.Errorf("sluis down: reached %v, reason %q", got != nil, down.why.last())
	}
	if r.why.all[0].Endpoint != readID {
		t.Errorf("the hook got %+v", r.why.all[0])
	}
	for _, x := range r.why.all {
		if strings.Contains(string(x.Reason), ".") || strings.Contains(string(x.Reason), "person-1") {
			t.Errorf("a reason holds a value: %q", x.Reason)
		}
	}
	if _, err := r.server.Protect("nobody", http.NotFoundHandler()); err == nil {
		t.Error("an unknown endpoint")
	}
	if _, err := r.server.Protect(readID, nil); err == nil {
		t.Error("a nil handler")
	}
	r.server.Close()
	if w, got := call(t, r.server, readID, "Bearer "+r.issuer.Agent(readID, scopeRead)); got != nil || w.Code != 503 {
		t.Errorf("after Close: %d", w.Code)
	}
}

// A tool asks for a scope and gets a typed error.
//
// verifies: REQ-CLIENT-063
func TestRequire(t *testing.T) {
	r := newRig(t, nil)
	ctx := ctxOf(t, r.server, readID, r.issuer.Agent(readID, scopeRead))
	if err := Require(ctx, scopeRead); err != nil {
		t.Error(err)
	}
	var missing *ScopeError
	if err := Require(ctx, scopeRead, scopeEdit); !errors.As(err, &missing) || len(missing.Scopes) != 2 {
		t.Errorf("%v", err)
	}
	if err := Require(t.Context(), scopeRead); !errors.Is(err, ErrNoCaller) {
		t.Errorf("without a caller: %v", err)
	}
}

// The handler gets who calls, and no token: not in the caller, not in the header, not in any printed form.
//
// verifies: REQ-CLIENT-064
func TestTheCallerHoldsNoToken(t *testing.T) {
	r := newRig(t, nil)
	tok := r.issuer.Sign(resourcetest.Token{Audience: readID, Person: "person-1", Agent: "example-agent", Client: "example-agent",
		Session: "session-1", Scopes: []string{scopeRead}, Groups: []string{"dev:example-app:user"}})
	_, got := call(t, r.server, readID, "Bearer "+tok)
	if got == nil {
		t.Fatal("refused")
	}
	if got.Header.Get("Authorization") != "" {
		t.Error("the handler got the Authorization header")
	}
	c, ok := CallerFrom(got.Context())
	want := Caller{Person: "person-1", Agent: "example-agent", Client: "example-agent", Session: "session-1",
		Scopes: []string{scopeRead}, Groups: []string{"dev:example-app:user"}, Expires: c.Expires}
	if !ok || !reflect.DeepEqual(c, want) || !c.Expires.Equal(r.clock.now().Add(5*60*1e9)) {
		t.Errorf("caller %+v", c)
	}
	// A change to the copy changes nothing.
	c.Scopes[0] = scopeEdit
	if err := Require(got.Context(), scopeEdit); err == nil {
		t.Error("the caller of the context was changed")
	}
	if _, ok := CallerFrom(context.Background()); ok {
		t.Error("a caller from nowhere")
	}
	noToken(t, tok, c, &c, got.Context(), r.server, got)
}

// noToken holds that no printed, logged or encoded form of the values shows the token or a part of it.
func noToken(t *testing.T, token string, values ...any) {
	t.Helper()
	parts := []string{token}
	if split := strings.Split(token, "."); len(split) == 3 {
		parts = append(parts, split[1], split[2])
	}
	for _, v := range values {
		var out bytes.Buffer
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			fmt.Fprintf(&out, verb, v)
		}
		if b, err := json.Marshal(v); err == nil {
			out.Write(b)
		}
		slog.New(slog.NewTextHandler(&out, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "v", v)
		for _, p := range parts {
			if strings.Contains(out.String(), p) {
				t.Errorf("a form of %T shows the token", v)
			}
		}
	}
}

// The metadata of RFC 9728: at the path inserted before the path of the resource, without sign-in, GET and HEAD.
//
// verifies: REQ-CLIENT-012
func TestMetadata(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Endpoints = append(c.Endpoints,
			Endpoint{Resource: "https://root.example.org/", ClientID: "example-root", Name: "Root"},
			Endpoint{Resource: "https://slash.example.org/a/", ClientID: "example-slash", Name: "Slash"})
	})
	mux := http.NewServeMux()
	for id, path := range map[string]string{
		readID:          "/.well-known/oauth-protected-resource/read",
		writeID:         "/.well-known/oauth-protected-resource/write",
		"example-root":  "/.well-known/oauth-protected-resource",
		"example-slash": "/.well-known/oauth-protected-resource/a/",
	} {
		got, h, err := r.server.Metadata(id)
		if err != nil || got != path {
			t.Fatalf("%s: %q %v", id, got, err)
		}
		mux.Handle(got, h)
	}
	ts := httptest.NewServer(mux)
	defer ts.Close()
	do := func(method, path string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	res, body := do(http.MethodGet, "/.well-known/oauth-protected-resource/write")
	want := `{"resource":"https://mcp.example.org/write","authorization_servers":["` + r.issuer.URL() + `"],` +
		`"scopes_supported":["example.read","example.write"],"bearer_methods_supported":["header"],"resource_name":"Example writer"}`
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || body != want {
		t.Errorf("GET: %d %s", res.StatusCode, body)
	}
	if res, body := do(http.MethodHead, "/.well-known/oauth-protected-resource/write"); res.StatusCode != http.StatusOK || body != "" || res.ContentLength != int64(len(want)) {
		t.Errorf("HEAD: %d %q %d", res.StatusCode, body, res.ContentLength)
	}
	if res, _ := do(http.MethodPost, "/.well-known/oauth-protected-resource/write"); res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: %d", res.StatusCode)
	}
	if _, body := do(http.MethodGet, "/.well-known/oauth-protected-resource"); strings.Contains(body, "scopes_supported") {
		t.Errorf("an endpoint without scopes: %s", body)
	}
	if res, _ := do(http.MethodGet, "/.well-known/oauth-protected-resource/a/b"); res.StatusCode != http.StatusNotFound {
		t.Errorf("below the path: %d", res.StatusCode)
	}
	if _, _, err := r.server.Metadata("nobody"); err == nil {
		t.Error("an unknown endpoint")
	}
}
