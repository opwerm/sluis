//go:build sluis_test

package sessiond_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	"sluis.id/actors/session/internal/sessiond"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	integrationv2alpha1connectpkg "sluis.id/gen/go/sluis/integration/v2alpha1/integrationv2alpha1connect"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	"sluis.id/gen/go/sluis/session/v2alpha1/sessionv2alpha1connect"
	"sluis.id/gen/go/sluis/sessions/v2alpha1/sessionsv2alpha1connect"
	"sluis.id/gen/go/sluis/signer/v2alpha1/signerv2alpha1connect"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/version"
)

const (
	testBoundary = "dev"
	testTenant   = "acme"
	testIssuer   = "https://sluis.dev.local.test"
	testClient   = "sluis-cli"
	testRedirect = "http://127.0.0.1:43210/callback"
	testGroup    = "dev:example-app:user"
)

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func timestampOf(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serve serves a handler on a socket as the registry actor `callee` and stops it with the test. The test process has
// one uid; the resolver names it `who` for the server, so the call-graph check sees that caller.
func serve(t *testing.T, socket, callee, who string, h rpc.Handler) {
	t.Helper()
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	cfg := rpc.WithNameResolver(rpc.ServerConfig{
		Actor: callee, Socket: socket, Allow: func(rpc.Peer, string) bool { return true },
	}, func(uid uint32) (string, uint32, bool) { return who, 0, uid == self })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(ctx, cfg, h) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(socket); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket %s did not appear", socket)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// env is session, served on a Unix socket as the registry runs it, with its dependencies as fake Connect services on
// sockets of their own. The test is entry: it calls session through the generated client.
type env struct {
	t         *testing.T
	clk       *clock
	svc       *sessiond.Service
	opts      sessiond.Options // what a second replica, or a restarted one, is made from
	client    sessionv2alpha1connect.SessionServiceClient
	sessions  sessionsv2alpha1connect.SessionsServiceClient
	persons   personsv2alpha1connect.PersonsServiceClient
	console   sessionv2alpha1connect.ConsoleServiceClient
	store     *fakeStore
	key       *fakeKey
	policy    *fakePolicy
	signer    *fakeSigner
	upstream  *fakeUpstream
	transport *fakeTransport
	cfg       *sessiond.Config
	audit     *audit.Emitter
	socket    string // of session, where the caller is options.caller
}

// options change an env before it starts.
type options struct {
	boundary *configv2alpha1.Boundary
	client   *configv2alpha1.InstallationClient
	extra    []*configv2alpha1.InstallationClient
	lifetime *configv2alpha1.TokenLifetime
	upstream *configv2alpha1.Upstream
	caller   string // the registry name session sees as its caller; default "entry"
}

func newEnv(t *testing.T, mutate func(*options)) *env {
	t.Helper()
	o := options{
		boundary: &configv2alpha1.Boundary{Name: testBoundary, Environment: "development", Issuer: testIssuer, DefaultTenant: testTenant},
		client: &configv2alpha1.InstallationClient{
			Id: testClient, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}, Requires: []string{testGroup},
		},
		lifetime: &configv2alpha1.TokenLifetime{
			IdToken: durationpb.New(10 * time.Minute), AccessToken: durationpb.New(10 * time.Minute),
			HumanSessionAbsolute: durationpb.New(12 * time.Hour), RefreshIdle: durationpb.New(8 * time.Hour),
		},
		upstream: &configv2alpha1.Upstream{
			Name: "workforce", Kind: "oidc", Issuer: "https://idp.example.test/realms/test", ClientId: "sluis-local", SubjectClaim: "preferred_username",
		},
		caller: "entry",
	}
	if mutate != nil {
		mutate(&o)
	}
	dir := shortDir(t)
	clk := &clock{t: time.Date(2026, 11, 4, 9, 0, 0, 0, time.UTC)}
	e := &env{t: t, clk: clk}
	e.policy = &fakePolicy{clk: clk, grantNames: []string{testGroup}}
	e.store = &fakeStore{clk: clk, policy: e.policy, items: map[string]*storedItem{}}
	e.key = &fakeKey{clk: clk, policy: e.policy}
	e.signer = &fakeSigner{}
	e.upstream = &fakeUpstream{clk: clk}
	e.transport = &fakeTransport{}

	e.store.put("boundary", "", "default", o.boundary)
	e.store.put("installation-client", "", o.client.GetId(), o.client)
	for _, c := range o.extra {
		e.store.put("installation-client", "", c.GetId(), c)
	}
	e.store.put("token-lifetime", "", "default", o.lifetime)
	e.store.put("upstream", "", o.upstream.GetName(), o.upstream)

	sock := func(n string) string { return filepath.Join(dir, n+".sock") }
	path, h := storev2alpha1connect.NewStoreServiceHandler(e.store)
	serve(t, sock("store"), "store", "session", rpc.Handler{Path: path, H: h})
	path, h = keyv2alpha1connect.NewKeyServiceHandler(e.key)
	serve(t, sock("key"), "key", "session", rpc.Handler{Path: path, H: h})
	path, h = policyv2alpha1connect.NewPolicyServiceHandler(e.policy)
	serve(t, sock("policy"), "policy", "session", rpc.Handler{Path: path, H: h})
	path, h = signerv2alpha1connect.NewSignerServiceHandler(e.signer)
	serve(t, sock("signer"), "signer", "session", rpc.Handler{Path: path, H: h})
	path, h = integrationv2alpha1connectpkg.NewUpstreamServiceHandler(e.upstream)
	serve(t, sock("up"), "adapter-upstream-oidc", "session", rpc.Handler{Path: path, H: h})
	path, h = transportv1alpha1connect.NewTransportServiceHandler(e.transport)
	serve(t, sock("emit"), "driver-writer-spool", "session", rpc.Handler{Path: path, H: h})

	dial := func(n string) (connect.HTTPClient, string) { return rpc.Dial(sock(n)) }
	sh, surl := dial("store")
	st := storev2alpha1connect.NewStoreServiceClient(sh, surl, rpc.ClientOptions()...)
	cfg, err := sessiond.NewConfig(st)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg = cfg
	kh, kurl := dial("key")
	keys := keyv2alpha1connect.NewKeyServiceClient(kh, kurl, rpc.ClientOptions()...)
	ph, purl := dial("policy")
	gh, gurl := dial("signer")
	uh, uurl := dial("up")
	th, turl := dial("emit")
	em, err := audit.New(audit.Config{
		Actor: sessiond.Actor, Boundary: testBoundary, Release: version.Version, Now: clk.now,
		Transport: transportv1alpha1connect.NewTransportServiceClient(th, turl, rpc.ClientOptions()...),
		Keys:      keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.audit = em
	e.opts = sessiond.Options{
		Boundary: testBoundary, Config: cfg, Store: st, Keys: keys,
		Policy:   policyv2alpha1connect.NewPolicyServiceClient(ph, purl, rpc.ClientOptions()...),
		Signer:   signerv2alpha1connect.NewSignerServiceClient(gh, gurl, rpc.ClientOptions()...),
		Upstream: integrationv2alpha1connectpkg.NewUpstreamServiceClient(uh, uurl, rpc.ClientOptions()...),
		Audit:    em, Now: clk.now,
	}
	svc, err := sessiond.New(e.opts)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	// session's own socket: the call-graph check of the kit is the one the product uses, and the caller is entry.
	own := sock("session")
	e.socket = own
	serveOwn(t, svc, own, o.caller)
	ch, curl := rpc.Dial(own)
	e.console = sessionv2alpha1connect.NewConsoleServiceClient(ch, curl, rpc.ClientOptions()...)
	if o.caller == "console" {
		// The socket lets the console make a few calls only. A test signs people in and works as an operator of the command line too,
		// and that is entry.
		second := sock("entry")
		serveOwn(t, svc, second, "entry")
		ch, curl = rpc.Dial(second)
	}
	e.client = sessionv2alpha1connect.NewSessionServiceClient(ch, curl, rpc.ClientOptions()...)
	e.sessions = sessionsv2alpha1connect.NewSessionsServiceClient(ch, curl, rpc.ClientOptions()...)
	e.persons = personsv2alpha1connect.NewPersonsServiceClient(ch, curl, rpc.ClientOptions()...)
	return e
}

// serveOwn serves svc on socket as the registry runs it, to a caller of the registry name caller, and stops it with the test.
func serveOwn(t *testing.T, svc *sessiond.Service, socket, caller string) {
	t.Helper()
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	cfg := rpc.WithNameResolver(svc.ServerConfig(socket), func(uid uint32) (string, uint32, bool) { return caller, 0, uid == self })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(ctx, cfg, svc.Handlers(cfg)...) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(socket); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("session's socket did not appear")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---- what entry does ---------------------------------------------------------------------------------------------

// authorizeParams is a valid authorization request of the CLI, with the PKCE pair.
type authorizeParams struct {
	req      *sessionv2alpha1.AuthorizeRequest
	verifier string
}

func newAuthorize() authorizeParams {
	v := "client-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	return authorizeParams{verifier: v, req: &sessionv2alpha1.AuthorizeRequest{
		ResponseType: "code", ClientId: testClient, RedirectUri: testRedirect, Scope: "openid",
		State: "client-state-1", Nonce: "client-nonce-1", CodeChallenge: s256(v), CodeChallengeMethod: "S256",
	}}
}

func (e *env) authorize(r *sessionv2alpha1.AuthorizeRequest) *typev2alpha1.HttpReply {
	e.t.Helper()
	res, err := e.client.Authorize(context.Background(), connect.NewRequest(r))
	if err != nil {
		e.t.Fatalf("Authorize: %v", err)
	}
	return res.Msg
}

func (e *env) callback(r *sessionv2alpha1.CallbackRequest) *typev2alpha1.HttpReply {
	e.t.Helper()
	res, err := e.client.Callback(context.Background(), connect.NewRequest(r))
	if err != nil {
		e.t.Fatalf("Callback: %v", err)
	}
	return res.Msg
}

func (e *env) token(r *sessionv2alpha1.TokenRequest) *typev2alpha1.HttpReply {
	e.t.Helper()
	res, err := e.client.Token(context.Background(), connect.NewRequest(r))
	if err != nil {
		e.t.Fatalf("Token: %v", err)
	}
	return res.Msg
}

func headerOf(r *typev2alpha1.HttpReply, name string) []string {
	var out []string
	for _, h := range r.GetHeaders() {
		if strings.EqualFold(h.GetName(), name) {
			out = append(out, h.GetValue())
		}
	}
	return out
}

// location parses the Location of a redirect.
func location(t *testing.T, r *typev2alpha1.HttpReply) *url.URL {
	t.Helper()
	if r.GetStatus() != http.StatusFound {
		t.Fatalf("status %d, want 302 (body %q)", r.GetStatus(), r.GetBody())
	}
	l := headerOf(r, "Location")
	if len(l) != 1 {
		t.Fatalf("%d Location headers", len(l))
	}
	u, err := url.Parse(l[0])
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// cookieValue is the value of the sign-in cookie a reply sets, "" when it sets none or clears it.
func cookieValue(t *testing.T, r *typev2alpha1.HttpReply) string {
	t.Helper()
	for _, c := range headerOf(r, "Set-Cookie") {
		name, rest, _ := strings.Cut(c, "=")
		if name != sessiond.SigninCookie {
			continue
		}
		v, _, _ := strings.Cut(rest, ";")
		return v
	}
	return ""
}

// signIn runs authorize and callback like a browser and entry do, and returns the code and the client's state.
func (e *env) signIn() (code string, p authorizeParams) {
	e.t.Helper()
	p = newAuthorize()
	a := e.authorize(p.req)
	up := location(e.t, a)
	cb := e.callback(&sessionv2alpha1.CallbackRequest{
		Code: "upstream-code-" + up.Query().Get("state")[:8], State: up.Query().Get("state"),
		Iss: "https://idp.example.test/realms/test", Cookie: cookieValue(e.t, a),
	})
	back := location(e.t, cb)
	code = back.Query().Get("code")
	if code == "" {
		e.t.Fatalf("no code in %s", back.String())
	}
	return code, p
}

// records parses the audit records.
func (e *env) records() []map[string]any {
	e.t.Helper()
	var out []map[string]any
	for _, b := range e.transport.records() {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func (e *env) eventCodes() []string {
	var out []string
	for _, r := range e.records() {
		md, _ := r["metadata"].(map[string]any)
		out = append(out, md["event_code"].(string))
	}
	return out
}

func secretIDForTest(s string) string {
	sum := sha512.Sum384([]byte(s))
	return hex.EncodeToString(sum[:])
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func protoOf[T proto.Message](t *testing.T, b []byte, m T) T {
	t.Helper()
	if err := proto.Unmarshal(b, m); err != nil {
		t.Fatal(err)
	}
	return m
}

// sealAsWinner seals the UpstreamLink that a racing first sign-in wrote: of the issuer and the claim of the default
// assertion unless the test names others.
func sealAsWinner(e *env, tenant, id, subject string, issuerAndClaim ...string) ([]byte, error) {
	l := &sessionv2alpha1.UpstreamLink{Subject: subject, Issuer: "https://idp.example.test/realms/test", SubjectClaim: "preferred_username"}
	if len(issuerAndClaim) == 2 {
		l.Issuer, l.SubjectClaim = issuerAndClaim[0], issuerAndClaim[1]
	}
	return e.key.sealForTest("data", &typev2alpha1.Address{Kind: "upstream-link", Tenant: tenant, Id: id}, l)
}

func clientOf(id string) *configv2alpha1.InstallationClient {
	return &configv2alpha1.InstallationClient{Id: id, Kind: "public", Redirects: []string{"http://127.0.0.1/callback"}}
}
