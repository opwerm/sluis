// Package envoy_test is the smoke of deploy/envoy/mcp.yaml, the standard Envoy in front of an MCP server that checks no
// token: `just envoy-smoke`.
//
// It reads the file itself and replaces only addresses, ports and the issuer, starts the pinned Envoy image with Docker on
// the host's network, and stands in for the issuer (resourcetest, behind TLS 1.3 with a CA made for the run), the MCP
// server and the data store. It needs Docker on Linux. The ordinary `go test ./...` skips it: SLUIS_ENVOY_SMOKE=1 asks
// for it, and then a missing Docker is a failure.
package envoy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sluis.id/sdk/resource/resourcetest"
)

// The image of every platform, pinned by digest and moved by hand: envoyproxy/envoy:distroless-v1.39.6.
const image = "envoyproxy/envoy@sha256:1cac8b3a2f72d5a0918f54d7b49e68aae0b0ba325c2d50c8a9a3fff7a4d1f994"

const (
	configFile = "../../../deploy/envoy/mcp.yaml"
	secretFile = "../../../deploy/envoy/store-token.yaml" //nolint:gosec // the name of a file, not a token
	publicURL  = "https://mcp.example.org"
	ping       = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
)

const platform = "linux/" + runtime.GOARCH

// requireDocker skips the test unless it is asked for, and fails it when it is asked for and Docker does not answer.
func requireDocker(t *testing.T) {
	t.Helper()
	if os.Getenv("SLUIS_ENVOY_SMOKE") != "1" {
		t.Skip("SKIP: SLUIS_ENVOY_SMOKE is not 1; `just envoy-smoke` runs this test, which needs Docker")
	}
	if out, err := docker(t, time.Minute, "version"); err != nil {
		t.Fatalf("docker does not answer: %v\n%s", err, out)
	}
	// The variant of this machine: a local image store may hold another one under the same digest.
	if out, err := docker(t, 5*time.Minute, "pull", "--quiet", "--platform", platform, image); err != nil {
		t.Fatalf("pull %s: %v\n%s", image, err, out)
	}
}

func docker(t *testing.T, limit time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // the test's own arguments
	return string(out), err
}

type replacement struct {
	old, new string
	count    int
}

// render is the file with the replacements. Each has to match exactly as often as it says, so that a changed file cannot
// be tested without them.
func render(t *testing.T, replacements []replacement) string {
	t.Helper()
	b, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, r := range replacements {
		if n := strings.Count(s, r.old); n != r.count {
			t.Fatalf("%s holds %q %d times, not %d", configFile, r.old, n, r.count)
		}
		s = strings.ReplaceAll(s, r.old, r.new)
	}
	return s
}

// write makes a file that the container's user can read.
func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // test keys and test tokens only
		t.Fatal(err)
	}
	return path
}

func absolute(t *testing.T, path string) string {
	t.Helper()
	a, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestTheFileLoads loads the file as it is, and without its optional parts.
func TestTheFileLoads(t *testing.T) {
	requireDocker(t)
	validate := func(t *testing.T, args ...string) {
		t.Helper()
		all := append([]string{"run", "--rm", "--platform", platform, "--network", "none"}, args...)
		all = append(all, "--entrypoint", "envoy", image, "--mode", "validate", "-c", "/etc/envoy/mcp.yaml")
		if out, err := docker(t, time.Minute, all...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	t.Run("as it is", func(t *testing.T) {
		validate(t, "-v", absolute(t, configFile)+":/etc/envoy/mcp.yaml:ro", "-v", absolute(t, secretFile)+":/etc/envoy/store-token.yaml:ro")
	})
	t.Run("without the way out", func(t *testing.T) {
		optional := regexp.MustCompile(`(?ms)^ *# optional: the way out, begin.*?# optional: the way out, end\n`)
		s := render(t, nil)
		if n := len(optional.FindAllString(s, -1)); n != 3 {
			t.Fatalf("%d optional parts, not 3", n)
		}
		f := write(t, filepath.Join(t.TempDir(), "mcp.yaml"), optional.ReplaceAllString(s, ""))
		validate(t, "-v", f+":/etc/envoy/mcp.yaml:ro")
	})
}

// recorder keeps the requests that reached a stand-in.
type recorder struct {
	mu   sync.Mutex
	seen []*http.Request
}

func (r *recorder) add(q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, q.Clone(context.Background()))
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

func (r *recorder) all() []*http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type rig struct {
	issuer        *resourcetest.Issuer
	server, store recorder
	token         volume
	listen, out   string
	admin         string
	serverHost    string
	log           syncBuffer
}

// start runs Envoy with the file. The issuer is already as the test wants it at the start.
func start(t *testing.T, issuer *resourcetest.Issuer) *rig {
	t.Helper()
	r := &rig{issuer: issuer}
	dir := t.TempDir()
	ca, certificate := authority(t, "sluis.example.org", "store.example.org")

	iu, err := url.Parse(issuer.URL())
	if err != nil {
		t.Fatal(err)
	}
	front := secureServer(t, certificate, httputil.NewSingleHostReverseProxy(iu))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.server.add(q)
		_, _ = fmt.Fprintf(w, "%s %s", q.URL.Path, q.URL.RawQuery) //nolint:gosec // an echo to the test itself
	}))
	t.Cleanup(server.Close)
	r.serverHost = "127.0.0.1:" + portOf(t, server.URL)
	store := secureServer(t, certificate, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.store.add(q)
		_, _ = io.WriteString(w, strings.Join(q.Header.Values("Authorization"), "|")) //nolint:gosec // an echo to the test itself
	}))

	r.token = volume{dir: filepath.Join(dir, "token")}
	if err := os.Mkdir(r.token.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.token.dir, 0o755); err != nil { //nolint:gosec // the container's user reads it
		t.Fatal(err)
	}
	first := "one"
	r.token.put(t, &first)

	ports := freePorts(t, 3)
	listen, out, admin := ports[0], ports[1], ports[2]
	r.listen, r.out, r.admin = "http://127.0.0.1:"+listen, "http://127.0.0.1:"+out, "http://127.0.0.1:"+admin
	config := write(t, filepath.Join(dir, "mcp.yaml"), render(t, []replacement{
		{"address: 127.0.0.1, port_value: 9901", "address: 127.0.0.1, port_value: " + admin, 1},
		{"address: 0.0.0.0, port_value: 8080", "address: 127.0.0.1, port_value: " + listen, 1},
		{"address: 127.0.0.1, port_value: 8001", "address: 127.0.0.1, port_value: " + out, 1},
		{"address: 127.0.0.1, port_value: 8000", "address: 127.0.0.1, port_value: " + portOf(t, server.URL), 1},
		{`"127.0.0.1:8000"`, `"127.0.0.1:` + portOf(t, server.URL) + `"`, 1},
		{"https://sluis.example.org", issuer.URL(), 3},
		{"address: sluis.example.org, port_value: 443", "address: 127.0.0.1, port_value: " + portOf(t, front.URL), 1},
		{"address: store.example.org, port_value: 443", "address: 127.0.0.1, port_value: " + portOf(t, store.URL), 1},
	}))
	roots := write(t, filepath.Join(dir, "ca.pem"), string(ca))

	name := "sluis-envoy-smoke-" + listen
	cmd := exec.Command("docker", "run", "--rm", "--platform", platform, "--name", name, "--network", "host", //nolint:gosec // the test's own arguments
		"-v", config+":/etc/envoy/mcp.yaml:ro",
		"-v", absolute(t, secretFile)+":/etc/envoy/store-token.yaml:ro",
		"-v", r.token.dir+":/var/run/secrets/store:ro",
		"-v", roots+":/etc/ssl/certs/ca-certificates.crt:ro",
		"--entrypoint", "envoy", image, "-c", "/etc/envoy/mcp.yaml",
		"-l", "warning", "--concurrency", "2", "--base-id", listen, "--file-flush-interval-msec", "50")
	cmd.Stdout, cmd.Stderr = &r.log, &r.log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(gone)
	}()
	t.Cleanup(func() {
		_, _ = docker(t, time.Minute, "stop", "-t", "2", name)
		<-gone
		if t.Failed() {
			t.Log(r.log.String())
		}
	})
	eventually(t, "Envoy is ready", func() bool {
		select {
		case <-gone:
			t.Fatalf("envoy ended:\n%s", r.log.String())
		default:
		}
		return r.ready()
	})
	return r
}

func (r *rig) ready() bool {
	res, err := http.Get(r.admin + "/ready")
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode == http.StatusOK
}

// stat is a counter of Envoy. The counter has to exist: the documentation names it.
func (r *rig) stat(t *testing.T, name string) int {
	t.Helper()
	res, err := http.Get(r.admin + "/stats?filter=" + url.QueryEscape("^"+regexp.QuoteMeta(name)+"$"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	_, value, found := strings.Cut(strings.TrimSpace(string(b)), ": ")
	n, err := strconv.Atoi(value)
	if !found || err != nil {
		t.Fatalf("no counter %s: %q", name, b)
	}
	return n
}

type answer struct {
	status int
	header http.Header
	body   string
}

// call sends a request. A header is name, value; Content-Type replaces the usual one.
func call(t *testing.T, method, target, token, body string, header ...string) answer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	q, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
	}
	q.Header.Set("Content-Type", "application/json")
	for n := 0; n+1 < len(header); n += 2 {
		if header[n] == "Content-Type" {
			q.Header.Set(header[n], header[n+1])
		} else {
			q.Header.Add(header[n], header[n+1])
		}
	}
	// No redirect is followed: an answer is judged as it is.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{res.StatusCode, res.Header, string(b)}
}

func (r *rig) post(t *testing.T, token, body string, header ...string) answer {
	t.Helper()
	return call(t, http.MethodPost, r.listen+"/db", token, body, header...)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 15 s: %s", what)
		}
	}
}

// TestEnvoy is one Envoy with both listeners.
func TestEnvoy(t *testing.T) {
	requireDocker(t)
	issuer := resourcetest.New(resourcetest.Options{})
	t.Cleanup(issuer.Close)
	r := start(t, issuer)
	good := issuer.Agent("example-db", "example.read")
	eventually(t, "the keys are fetched", func() bool { return r.post(t, good, ping).status == http.StatusOK })

	t.Run("a good token", func(t *testing.T) {
		before := r.server.count()
		if a := call(t, http.MethodPost, r.listen+"/db/x?a=1", good, ping); a.status != 200 || a.body != "/mcp/x a=1" {
			t.Errorf("under the endpoint: %d %q", a.status, a.body)
		}
		if a := r.post(t, good, ping); a.status != 200 || a.body != "/mcp " {
			t.Errorf("the endpoint: %d %q", a.status, a.body)
		}
		if a := call(t, http.MethodGet, r.listen+"/db", good, ""); a.status != 200 {
			t.Errorf("GET: %d", a.status)
		}
		// With a second Authorization header the server sees neither.
		r.post(t, good, ping, "Authorization", "Basic c2VjcmV0")
		r.post(t, "", ping, "Authorization", "Basic c2VjcmV0", "Authorization", "Bearer "+good)
		if r.server.count() < before+3 {
			t.Fatal("the server was not reached")
		}
		for _, q := range r.server.all() {
			if v := q.Header.Values("Authorization"); len(v) != 0 {
				t.Errorf("the server saw %d Authorization headers", len(v))
			}
			if q.Host != r.serverHost {
				t.Errorf("host %q, not %q", q.Host, r.serverHost)
			}
		}
	})

	// 401 is what the signature, the issuer, the audience or the time fail; 403 is what a rule of the route refuses.
	refused := func(t *testing.T, name, token string, status int) {
		t.Helper()
		before := r.server.count()
		a := r.post(t, token, ping)
		header := `Bearer resource_metadata="`
		if status == 403 {
			header = `Bearer error="insufficient_scope", `
		}
		if h := a.header.Values("Www-Authenticate"); a.status != status || len(h) != 1 || !strings.HasPrefix(h[0], header) {
			t.Errorf("%s: %d %q, not %d", name, a.status, h, status)
		}
		if r.server.count() != before {
			t.Errorf("%s: reached the server", name)
		}
	}

	t.Run("wrong tokens", func(t *testing.T) {
		base := resourcetest.Token{Audience: "example-db", Person: "person-1", Agent: "example-agent", Client: "example-agent", Session: "session-1", Scopes: []string{"example.read"}}
		for wrong, status := range map[resourcetest.Wrong]int{
			resourcetest.WrongAlgorithm: 401, resourcetest.UnknownKey: 401, resourcetest.WrongSignature: 401,
			resourcetest.WrongIssuer: 401, resourcetest.WrongAudience: 401, resourcetest.Expired: 401,
			resourcetest.TooLong: 401, resourcetest.NotYet: 401,
			resourcetest.WrongType: 403, resourcetest.AudienceList: 403, resourcetest.NoSubject: 403, resourcetest.NoID: 403,
			resourcetest.NoClient: 403, resourcetest.NoSession: 403, resourcetest.NestedAct: 403,
			resourcetest.ActWithoutScope: 403, resourcetest.ScopeWithoutAct: 403,
		} {
			token := base
			token.Wrong = wrong
			refused(t, string(wrong), issuer.Sign(token), status)
		}
		refused(t, "a person's token", issuer.Person("example-db"), 403)
		refused(t, "the token of a server in front", issuer.FromFront("example-front", "example-db", "example.read"), 403)
		refused(t, "not a token", "abc", 401)
		refused(t, "another scope", issuer.Agent("example-db", "example.write"), 403)
		refused(t, "longer scope names", issuer.Agent("example-db", "example.readx", "xexample.read"), 403)
		// A scope among others is a whole word.
		if a := r.post(t, issuer.Agent("example-db", "example.a", "example.read", "example.z"), ping); a.status != 200 {
			t.Errorf("the scope among others: %d", a.status)
		}
		if n := r.stat(t, "http.mcp.jwt_authn.denied"); n == 0 {
			t.Error("jwt_authn.denied did not count")
		}
		if n := r.stat(t, "http.mcp.rbac.denied"); n == 0 {
			t.Error("rbac.denied did not count")
		}
	})

	t.Run("no token and the metadata", func(t *testing.T) {
		a := r.post(t, "", ping)
		want := `Bearer resource_metadata="` + publicURL + `/.well-known/oauth-protected-resource/db", scope="example.read"`
		if h := a.header.Values("Www-Authenticate"); a.status != 401 || len(h) != 1 || h[0] != want {
			t.Errorf("no token: %d %q", a.status, h)
		}
		a = call(t, http.MethodGet, r.listen+"/.well-known/oauth-protected-resource/db", "", "")
		var m struct {
			Resource string   `json:"resource"`
			Servers  []string `json:"authorization_servers"`
			Methods  []string `json:"bearer_methods_supported"`
			Scopes   []string `json:"scopes_supported"`
		}
		if err := json.Unmarshal([]byte(a.body), &m); err != nil {
			t.Fatalf("metadata: %d %q: %v", a.status, a.body, err)
		}
		if a.status != 200 || a.header.Get("Content-Type") != "application/json" || m.Resource != publicURL+"/db" ||
			!slices.Equal(m.Servers, []string{issuer.URL()}) || !slices.Equal(m.Methods, []string{"header"}) || !slices.Equal(m.Scopes, []string{"example.read"}) {
			t.Errorf("metadata: %d %s %q", a.status, a.header.Get("Content-Type"), a.body)
		}
	})

	t.Run("bodies", func(t *testing.T) {
		const call1 = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}}`
		for _, c := range []struct {
			name, body, contentType string
			status                  int
		}{
			{"a batch", "[" + call1 + "]", "application/json", 403},
			{"not JSON", "x", "application/json", 403},
			{"another content type", call1, "text/plain", 403},
			{"empty", "", "application/json", 403},
			{"an answer to the server", `{"jsonrpc":"2.0","id":4,"result":{}}`, "application/json", 200},
			{"a charset", call1, "application/json; charset=utf-8", 200},
			{"too long", strings.Repeat("x", 5<<20), "application/json", 413},
		} {
			before := r.server.count()
			a := r.post(t, good, c.body, "Content-Type", c.contentType)
			if a.status != c.status || (r.server.count() > before) != (c.status == 200) {
				t.Errorf("%s: %d, reached %v", c.name, a.status, r.server.count() > before)
			}
		}
	})

	t.Run("paths outside", func(t *testing.T) {
		for _, path := range []string{"/", "/mcp", "/dbx", "/other", "/db/../mcp", "/db%2f..%2fmcp", "/.well-known/oauth-protected-resource"} {
			for _, token := range []string{"", good} {
				before := r.server.count()
				if a := call(t, http.MethodGet, r.listen+path, token, ""); a.status == 200 || r.server.count() != before {
					t.Errorf("%s (token %v): %d, reached %v", path, token != "", a.status, r.server.count() != before)
				}
			}
		}
	})

	t.Run("the audit line", func(t *testing.T) {
		token := issuer.Agent("example-db", "example.read")
		a := call(t, http.MethodPost, r.listen+"/db?q=SECRETQUERY", token,
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_row","arguments":{"key":"SECRETARGUMENT"}}}`)
		if a.status != 200 {
			t.Fatalf("status %d", a.status)
		}
		var line map[string]any
		eventually(t, "the line is written", func() bool {
			for _, l := range strings.Split(r.log.String(), "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(l), &m) == nil && m["tool"] == "read_row" {
					line = m
					return true
				}
			}
			return false
		})
		for field, want := range map[string]any{
			"audit": "mcp", "status": float64(200), "resource": "example-db", "person": "person-1", "agent": "example-agent",
			"client": "example-agent", "method": "tools/call", "http": "POST", "path": "/db",
		} {
			if line[field] != want {
				t.Errorf("%s is %v, not %v", field, line[field], want)
			}
		}
		log := r.log.String()
		secrets := append([]string{"SECRETQUERY", "SECRETARGUMENT"}, strings.Split(token, ".")...)
		for _, s := range secrets {
			if strings.Contains(log, s) {
				t.Errorf("the log holds %.12q", s)
			}
		}
	})

	t.Run("the way out", func(t *testing.T) { wayOut(t, r) })
}

func wayOut(t *testing.T, r *rig) {
	ask := func() answer {
		return call(t, http.MethodGet, r.out+"/api", "", "", "Authorization", "Bearer from-the-server")
	}
	sends := func(token string) {
		t.Helper()
		eventually(t, "the store gets "+token, func() bool { a := ask(); return a.status == 200 && a.body == "Bearer "+token })
	}
	sends("one")
	if seen := r.store.all(); seen[len(seen)-1].Host != "store.example.org" {
		t.Errorf("host %q", seen[len(seen)-1].Host)
	}
	two := "two"
	r.token.put(t, &two)
	sends("two")

	empty := ""
	r.token.put(t, &empty)
	eventually(t, "an empty file gives 503", func() bool { return ask().status == 503 })
	before := r.store.count()
	if a := ask(); a.status != 503 || r.store.count() != before {
		t.Errorf("empty file: %d, reached the store %v", a.status, r.store.count() != before)
	}
	if !r.ready() {
		t.Error("/ready shows the empty token file: the documentation says that it does not")
	}
	if n := r.stat(t, "http.out.credential_injector.failed"); n == 0 {
		t.Error("credential_injector.failed did not count")
	}

	three := "three"
	r.token.put(t, &three)
	sends("three")

	// A missing file leaves the old token in use, and only the counter says so.
	failed := r.stat(t, "sds.store-token.key_rotation_failed")
	r.token.put(t, nil)
	eventually(t, "the missing file is counted", func() bool { return r.stat(t, "sds.store-token.key_rotation_failed") > failed })
	if a := ask(); a.status != 200 || a.body != "Bearer three" {
		t.Errorf("missing file: %d %q", a.status, a.body)
	}
}

// TestKeysMissing starts Envoy while the issuer does not answer.
func TestKeysMissing(t *testing.T) {
	requireDocker(t)
	issuer := resourcetest.New(resourcetest.Options{})
	t.Cleanup(issuer.Close)
	issuer.SetDown(true)
	r := start(t, issuer)
	good := issuer.Agent("example-db", "example.read")

	a := r.post(t, good, ping)
	if a.status != 503 || a.header.Get("Retry-After") != "5" {
		t.Errorf("without keys: %d, retry-after %q", a.status, a.header.Get("Retry-After"))
	}
	if h := a.header.Values("Www-Authenticate"); len(h) != 1 || strings.Contains(h[0], "error=") {
		t.Errorf("without keys the answer blames the token: %q", h)
	}
	if r.server.count() != 0 {
		t.Error("the server was reached without keys")
	}
	if !r.ready() {
		t.Error("/ready shows the missing keys: the documentation says that it does not")
	}
	if n := r.stat(t, "http.mcp.jwt_authn.jwks_fetch_failed"); n == 0 {
		t.Error("jwks_fetch_failed did not count")
	}
	issuer.SetDown(false)
	eventually(t, "the keys come", func() bool { return r.post(t, good, ping).status == 200 })
}

// volume is a mounted token as Kubernetes renews it: a new folder, and the link "..data" moved over to it.
type volume struct {
	dir string
	n   int
}

// put replaces the folder. A nil token leaves the file out.
func (v *volume) put(t *testing.T, token *string) {
	t.Helper()
	v.n++
	name := fmt.Sprintf("..v%d", v.n)
	next := filepath.Join(v.dir, name)
	data := filepath.Join(v.dir, "..data")
	old, _ := os.Readlink(data)
	if err := os.Mkdir(next, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(next, 0o755); err != nil { //nolint:gosec // the container's user reads it
		t.Fatal(err)
	}
	if token != nil {
		write(t, filepath.Join(next, "token"), *token)
	}
	tmp := filepath.Join(v.dir, "..data_tmp")
	if err := os.Symlink(name, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, data); err != nil {
		t.Fatal(err)
	}
	if old == "" {
		if err := os.Symlink("..data/token", filepath.Join(v.dir, "token")); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.RemoveAll(filepath.Join(v.dir, old)); err != nil {
		t.Fatal(err)
	}
}

// freePorts are n ports that were free a moment ago, all different.
func freePorts(t *testing.T, n int) []string {
	t.Helper()
	ports := make([]string, n)
	for i := range ports {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		ports[i] = strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

func portOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

// secureServer speaks TLS 1.3 only, so that a client that offers less fails.
func secureServer(t *testing.T, certificate tls.Certificate, handler http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// authority is a CA of the run and one certificate of it for the names, both with P-384 keys.
func authority(t *testing.T, names ...string) ([]byte, tls.Certificate) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, leafKey := newKey(), newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "envoy smoke CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: names,
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}
