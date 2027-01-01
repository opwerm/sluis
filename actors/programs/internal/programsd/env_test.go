//go:build sluis_test

package programsd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"atoom.id/common/refusal"
	"atoom.id/socket"
	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/rpc"
)

const (
	testBoundary = "dev"
	testDomain   = "dev.local.test"
	testAudience = "https://keys.dev.local.test"
	homeIssuer   = "https://kubernetes.home.local.test"
	awayIssuer   = "https://kubernetes.away.local.test"
	testDecision = "0192a000-0000-7000-8000-000000000001"

	photosID = "spiffe://" + testDomain + "/k8s/home/ns/photos/sa/photos"
	keeperID = "spiffe://" + testDomain + "/k8s/home/ns/photos/sa/photos-keeper"
)

// The keys of the test clusters, made once. home has one of each kind; away's kid is the same text as home's RSA key.
var testKeys = sync.OnceValue(func() (k struct {
	home, away, stranger *rsa.PrivateKey
	homeEC               *ecdsa.PrivateKey
	home384              *ecdsa.PrivateKey
}) {
	must := func(k *rsa.PrivateKey, err error) *rsa.PrivateKey {
		if err != nil {
			panic(err)
		}
		return k
	}
	k.home, k.away, k.stranger = must(rsa.GenerateKey(rand.Reader, 2048)), must(rsa.GenerateKey(rand.Reader, 2048)), must(rsa.GenerateKey(rand.Reader, 2048))
	k.homeEC, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k.home384, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return k
})

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaKey(kid string, k *rsa.PrivateKey) *configv2alpha1.TrustedKey {
	return &configv2alpha1.TrustedKey{Kid: kid, Kty: "RSA", N: b64(k.N.Bytes()), E: b64(big.NewInt(int64(k.E)).Bytes()), Alg: "RS256", Use: "sig"}
}

func ecKey(kid, alg string, k *ecdsa.PrivateKey) *configv2alpha1.TrustedKey {
	point, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	half := len(point) / 2
	return &configv2alpha1.TrustedKey{Kid: kid, Kty: "EC", Crv: k.Params().Name, X: b64(point[1 : 1+half]), Y: b64(point[1+half:]), Alg: alg, Use: "sig"}
}

// testTrust is two clusters with keys of their own. "shared" is a kid that both have.
func testTrust() *configv2alpha1.ProgramTrust {
	k := testKeys()
	return &configv2alpha1.ProgramTrust{Audience: testAudience, Issuers: []*configv2alpha1.ProgramIssuer{
		{Issuer: homeIssuer, Cluster: "home", Keys: []*configv2alpha1.TrustedKey{rsaKey("shared", k.home), ecKey("home-ec", "ES256", k.homeEC), ecKey("home-384", "", k.home384)}},
		{Issuer: awayIssuer, Cluster: "away", Keys: []*configv2alpha1.TrustedKey{rsaKey("shared", k.away), rsaKey("away-only", k.away)}},
	}}
}

// testPrograms are the documents of the local installation's example, and a program of somebody else.
func testPrograms() map[string]*configv2alpha1.ProgramKeys {
	return map[string]*configv2alpha1.ProgramKeys{
		"photos": {Keys: []string{"root", "index"}, Identities: []*configv2alpha1.ProgramIdentity{
			{Cluster: "home", Namespace: "photos", ServiceAccount: "photos", Open: []string{"root", "index"}},
			{Cluster: "home", Namespace: "photos", ServiceAccount: "photos-keeper", Open: []string{"index"}, Seal: []string{"root", "index"}},
		}},
		"albums": {Keys: []string{"root"}, Identities: []*configv2alpha1.ProgramIdentity{
			{Cluster: "home", Namespace: "albums", ServiceAccount: "albums", Open: []string{"root"}, Seal: []string{"root"}},
		}},
	}
}

// ---- tokens --------------------------------------------------------------------------------------------------------

type members = map[string]any

// claimsOf are the claims that the API server puts in a token of a pod.
func claimsOf(serviceAccount string, now time.Time) members {
	namespace, name, _ := strings.Cut(serviceAccount, "/")
	return members{
		"iss": homeIssuer, "aud": []string{testAudience}, "sub": "system:serviceaccount:" + namespace + ":" + name,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": "6f1c0de2-" + rand.Text()[:8],
		"kubernetes.io": members{
			"namespace": namespace, "serviceaccount": members{"name": name, "uid": "b7a1c0de-0000-4000-8000-000000000001"},
			"pod": members{"name": name + "-0", "uid": "5f3c2d1e-0000-4000-8000-000000000001"},
		},
	}
}

func jsonOf(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// signToken makes a compact JWS of a header and a payload as they are, so a test can write what no library would.
func signToken(header, payload []byte, key crypto.Signer) string {
	text := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(text))
	var sig []byte
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case *ecdsa.PrivateKey:
		var r, s *big.Int
		if r, s, err = ecdsa.Sign(rand.Reader, k, digest[:]); err == nil {
			size := (k.Params().BitSize + 7) / 8
			sig = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
		}
	}
	if err != nil {
		panic(err)
	}
	return text + "." + b64(sig)
}

// tokenOf is a good token of a ServiceAccount of the cluster home.
func tokenOf(serviceAccount string) string {
	return signToken([]byte(`{"alg":"RS256","kid":"shared"}`), jsonOf(claimsOf(serviceAccount, time.Now())), testKeys().home)
}

// ---- the actors that programs asks ---------------------------------------------------------------------------------

func shortDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "p")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serveAs serves the handlers of the registry actor `callee` on a socket, for the caller programs and no other: the call graph
// of the registry decides, as in an installation.
func serveAs(t testing.TB, socketPath, callee string, handler func(...connect.HandlerOption) rpc.Handler) {
	t.Helper()
	self := uint32(os.Getuid())           //nolint:gosec // G115: a uid is not negative
	var allow func(rpc.Peer, string) bool // the call graph
	if callee == "key" {
		allow = rpc.ExactCaller(Actor) // key@ has a socket for each caller
	}
	cfg := rpc.WithNameResolver(rpc.ServerConfig{Actor: callee, Socket: socketPath, Allow: allow},
		func(uid uint32) (string, uint32, bool) { return Actor, 0, uid == self })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(ctx, cfg, handler(rpc.HandlerOptions(cfg)...)) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if _, err := os.Stat(socketPath); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the socket of %s did not appear", callee)
		}
	}
}

// fakeStore serves the config kinds as store@ does: a List of a kind, a Get of an item, not_found/absent.
type fakeStore struct {
	storev2alpha1connect.UnimplementedStoreServiceHandler
	mu    sync.Mutex
	items map[string]map[string]proto.Message // kind, id
	fail  bool
	lists map[string]int
	slow  time.Duration // how long it takes to answer
}

func (f *fakeStore) set(kind, id string, m proto.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.items[kind] == nil {
		f.items[kind] = map[string]proto.Message{}
	}
	if m == nil {
		delete(f.items[kind], id)
		return
	}
	f.items[kind][id] = m
}

func (f *fakeStore) down(is bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = is
}

func itemOf(kind, id string, m proto.Message) *storev2alpha1.Item {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return &storev2alpha1.Item{Address: &typev2alpha1.Address{Kind: kind, Id: id}, Version: 1, Value: b}
}

func (f *fakeStore) Get(_ context.Context, req *connect.Request[storev2alpha1.GetRequest]) (*connect.Response[storev2alpha1.GetResponse], error) {
	time.Sleep(f.slow)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, refusal.New(connect.CodeUnavailable, "config", "")
	}
	a := req.Msg.GetAddress()
	m := f.items[a.GetKind()][a.GetId()]
	if m == nil {
		return nil, refusal.New(connect.CodeNotFound, "absent", "address")
	}
	return connect.NewResponse(&storev2alpha1.GetResponse{Item: itemOf(a.GetKind(), a.GetId(), m)}), nil
}

func (f *fakeStore) List(_ context.Context, req *connect.Request[storev2alpha1.ListRequest]) (*connect.Response[storev2alpha1.ListResponse], error) {
	time.Sleep(f.slow)
	f.mu.Lock()
	defer f.mu.Unlock()
	kind := req.Msg.GetKind()
	f.lists[kind]++
	if f.fail {
		return nil, refusal.New(connect.CodeUnavailable, "config", "")
	}
	out := &storev2alpha1.ListResponse{}
	for _, id := range slices.Sorted(maps.Keys(f.items[kind])) {
		out.Items = append(out.Items, itemOf(kind, id, f.items[kind][id]))
	}
	return connect.NewResponse(out), nil
}

// fakePolicy answers what policy answers, from the documents it was given (`has`): one question for all keys, all or none.
type fakePolicy struct {
	policyv2alpha1connect.UnimplementedPolicyServiceHandler
	mu    sync.Mutex
	has   map[string]*configv2alpha1.ProgramKeys
	reqs  []*policyv2alpha1.DecideRequest
	other func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) // answers in its place
}

func (f *fakePolicy) answers(other func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.other = other
}

func (f *fakePolicy) requests() []*policyv2alpha1.DecideRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func workloadIDOf(w *policyv2alpha1.WorkloadFacts) string {
	return "spiffe://" + testDomain + "/k8s/" + w.GetCluster() + "/ns/" + w.GetNamespace() + "/sa/" + w.GetServiceAccount()
}

func denied(w *policyv2alpha1.WorkloadFacts, ids ...string) *policyv2alpha1.DecideResponse {
	d := &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, Digest: "digest-1", DecisionId: testDecision, WorkloadId: workloadIDOf(w)}
	for _, id := range ids {
		d.Reasons = append(d.Reasons, &policyv2alpha1.Reason{PolicyId: id})
	}
	return d
}

func allowedAs(w *policyv2alpha1.WorkloadFacts, grant string) *policyv2alpha1.DecideResponse {
	return &policyv2alpha1.DecideResponse{
		Decision: policyv2alpha1.Decision_ALLOW, Digest: "digest-1", DecisionId: testDecision, WorkloadId: workloadIDOf(w), SealedGrant: []byte(grant),
		Reasons: []*policyv2alpha1.Reason{{PolicyId: "builtin-program-key"}},
	}
}

func (f *fakePolicy) Decide(_ context.Context, req *connect.Request[policyv2alpha1.DecideRequest]) (*connect.Response[policyv2alpha1.DecideResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := proto.CloneOf(req.Msg)
	f.reqs = append(f.reqs, m)
	if f.other != nil {
		res, err := f.other(m)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(res), nil
	}
	op := opOpen
	if m.GetAction() == ActionSeal {
		op = opSeal
	}
	w := m.GetWorkload()
	who := identity{cluster: w.GetCluster(), namespace: w.GetNamespace(), serviceAccount: w.GetServiceAccount()}
	for _, k := range m.GetProgramKeys() {
		program, key, _ := splitScope(k)
		if !programs(f.has).gives(program, key, who, op) {
			return connect.NewResponse(denied(w, unlistedPolicy)), nil
		}
	}
	return connect.NewResponse(allowedAs(w, "grant:"+strings.Join(m.GetGrantKeyOps(), "+")+":"+strings.Join(m.GetProgramKeys(), ","))), nil
}

// fakeKey seals into a table: an envelope is a number, and opens at its address alone. It takes the grant for the operation and
// the keys that fakePolicy wrote in it, and answers as key@ does.
type fakeKey struct {
	keyv2alpha1connect.UnimplementedKeyServiceHandler
	mu     sync.Mutex
	sealed []*keyv2alpha1.SealRequest
	opens  int
	fails  error
	short  bool        // Open answers one value too few
	hold   chan any    // Open waits for it
	inside chan string // says that Open waits
}

func (f *fakeKey) failWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fails = err
}

func (f *fakeKey) counts() (seals, opens int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sealed), f.opens
}

func (f *fakeKey) granted(grant []byte, op string, address *typev2alpha1.Address) bool {
	parts := strings.SplitN(string(grant), ":", 3)
	i := strings.LastIndex(address.GetId(), ".")
	return len(parts) == 3 && parts[0] == "grant" && parts[1] == op && i > 0 && slices.Contains(strings.Split(parts[2], ","), address.GetId()[:i])
}

func (f *fakeKey) Seal(_ context.Context, req *connect.Request[keyv2alpha1.SealRequest]) (*connect.Response[keyv2alpha1.SealResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := req.Msg
	if f.fails != nil {
		return nil, f.fails
	}
	if !f.granted(m.GetGrant(), "seal", m.GetAddress()) {
		return nil, refusal.New(connect.CodePermissionDenied, "grant", "grant")
	}
	f.sealed = append(f.sealed, proto.CloneOf(m))
	return connect.NewResponse(&keyv2alpha1.SealResponse{Envelope: binary.BigEndian.AppendUint32([]byte("envelope "), uint32(len(f.sealed)))}), nil //nolint:gosec // G115: a handful
}

func (f *fakeKey) Open(_ context.Context, req *connect.Request[keyv2alpha1.OpenRequest]) (*connect.Response[keyv2alpha1.OpenResponse], error) {
	if f.hold != nil {
		select {
		case f.inside <- "open":
		default:
		}
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	if f.fails != nil {
		return nil, f.fails
	}
	out := &keyv2alpha1.OpenResponse{}
	for _, it := range req.Msg.GetItems() {
		if !f.granted(req.Msg.GetGrant(), "open", it.GetAddress()) {
			return nil, refusal.New(connect.CodePermissionDenied, "grant", "grant")
		}
		i, ok := bytes.CutPrefix(it.GetEnvelope(), []byte("envelope "))
		if !ok || len(i) != 4 || int(binary.BigEndian.Uint32(i)) > len(f.sealed) || binary.BigEndian.Uint32(i) == 0 {
			return nil, refusal.New(connect.CodePermissionDenied, "open", "items.envelope")
		}
		was := f.sealed[binary.BigEndian.Uint32(i)-1]
		if was.GetPurpose() != it.GetPurpose() || !proto.Equal(was.GetAddress(), it.GetAddress()) {
			return nil, refusal.New(connect.CodePermissionDenied, "open", "items.envelope")
		}
		out.Plaintexts = append(out.Plaintexts, was.GetPlaintext())
	}
	if f.short {
		out.Plaintexts = out.Plaintexts[1:]
	}
	return connect.NewResponse(out), nil
}

// fakeTransport is the audit writer. A message counts when Emit answered.
type fakeTransport struct {
	transportv1alpha1connect.UnimplementedTransportServiceHandler
	mu   sync.Mutex
	msgs [][]byte
	fail bool
}

func (f *fakeTransport) down(is bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = is
}

func (f *fakeTransport) Emit(_ context.Context, req *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, refusal.New(connect.CodeUnavailable, "spool", "")
	}
	f.msgs = append(f.msgs, req.Msg.GetMessage().GetPayload())
	return connect.NewResponse(&transportv1alpha1.EmitResponse{}), nil
}

// auditRecord is what the tests read of a record.
type auditRecord struct {
	StatusID   int    `json:"status_id"`
	StatusCode string `json:"status_code"`
	Metadata   struct {
		EventCode string `json:"event_code"`
	} `json:"metadata"`
	API struct {
		Operation string `json:"operation"`
	} `json:"api"`
	Unmapped struct {
		Sluis struct {
			Workload struct {
				ID     string `json:"id"`
				Pod    string `json:"pod"`
				PodUID string `json:"pod_uid"`
				Proof  string `json:"proof_sha384"`
			} `json:"workload"`
			Source     string   `json:"source_address"`
			Keys       []string `json:"program_keys"`
			Why        string   `json:"why"`
			Suppressed int      `json:"suppressed"`
		} `json:"sluis"`
	} `json:"unmapped"`
	raw string
}

func (f *fakeTransport) records(t testing.TB) []auditRecord {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]auditRecord, 0, len(f.msgs))
	for _, m := range f.msgs {
		r := auditRecord{raw: string(m)}
		if err := json.Unmarshal(m, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// ---- the server ----------------------------------------------------------------------------------------------------

// journal collects the log of a test.
type journal struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (j *journal) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.Write(b)
}

// takes makes it the log of the process until the test ends.
func (j *journal) takes(t testing.TB) {
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(j, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.b.String()
}

type env struct {
	t         testing.TB
	dir       string
	store     *fakeStore
	policy    *fakePolicy
	key       *fakeKey
	transport *fakeTransport
	server    *Server
	config    *Config
	listen    Listen // of the running server, with its real port
	log       *journal

	mu    sync.Mutex
	ahead time.Duration // how far the actor's clock is moved on
	stood time.Time     // where the actor's clock stands; zero: it runs
}

func (e *env) now() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stood.IsZero() {
		return time.Now().Add(e.ahead)
	}
	return e.stood.Add(e.ahead)
}

// stand stops the actor's clock: from here on only later moves it, so a test can expect exact seconds however slow the machine
// is. Make the tokens of the test first: their times are of the running clock.
func (e *env) stand() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stood = time.Now()
}

// later moves the actor's clock on.
func (e *env) later(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ahead += d
}

// certificate writes a CA and a certificate for 127.0.0.1 that it signed.
func certificate(t testing.TB, dir string, from, to time.Time) (ca, cert, key string) {
	t.Helper()
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fatal := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatal(err)
	own, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatal(err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, caKey.Public(), caKey)
	fatal(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: from, NotAfter: to, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"keys.dev.local.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, own.Public(), caKey)
	fatal(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(own)
	fatal(err)
	return write("ca.crt", "CERTIFICATE", rootDER), write("tls.crt", "CERTIFICATE", leafDER), write("tls.key", "PRIVATE KEY", keyDER)
}

// newActors starts what programs asks, and makes a server over it that does not listen yet.
func newActors(t testing.TB) *env {
	t.Helper()
	e := &env{
		t: t, dir: shortDir(t), log: &journal{},
		store:     &fakeStore{items: map[string]map[string]proto.Message{}, lists: map[string]int{}},
		policy:    &fakePolicy{has: testPrograms()},
		key:       &fakeKey{},
		transport: &fakeTransport{},
	}
	e.log.takes(t)
	e.store.set("boundary", "default", &configv2alpha1.Boundary{Environment: "development", TrustDomain: testDomain})
	e.store.set("program-trust", "default", testTrust())
	for name, d := range testPrograms() {
		e.store.set("program-keys", name, d)
	}
	at := func(name string) string { return filepath.Join(e.dir, name) }
	serveAs(t, at("store"), "store", func(o ...connect.HandlerOption) rpc.Handler {
		p, h := storev2alpha1connect.NewStoreServiceHandler(e.store, o...)
		return rpc.Handler{Path: p, H: h}
	})
	serveAs(t, at("policy"), "policy", func(o ...connect.HandlerOption) rpc.Handler {
		p, h := policyv2alpha1connect.NewPolicyServiceHandler(e.policy, o...)
		return rpc.Handler{Path: p, H: h}
	})
	serveAs(t, at("key"), "key", func(o ...connect.HandlerOption) rpc.Handler {
		p, h := keyv2alpha1connect.NewKeyServiceHandler(e.key, o...)
		return rpc.Handler{Path: p, H: h}
	})
	serveAs(t, at("emit"), "transport", func(o ...connect.HandlerOption) rpc.Handler {
		p, h := transportv1alpha1connect.NewTransportServiceHandler(e.transport, o...)
		return rpc.Handler{Path: p, H: h}
	})
	e.wire(at("store"), at("policy"), at("key"), at("emit"))
	_, e.listen.CertFile, e.listen.KeyFile = certificate(t, e.dir, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	e.listen.Address, e.listen.OpenPort = "127.0.0.1:0", true
	return e
}

// wire makes the server over the sockets.
func (e *env) wire(storeSocket, policySocket, keySocket, emitSocket string) {
	e.t.Helper()
	sh, surl := rpc.Dial(storeSocket)
	var err error
	if e.config, err = NewConfig(storev2alpha1connect.NewStoreServiceClient(sh, surl, rpc.ClientOptions()...), e.now); err != nil {
		e.t.Fatal(err)
	}
	th, turl := rpc.Dial(emitSocket)
	em, err := audit.New(audit.Config{Actor: Actor, Boundary: testBoundary, Release: "0.0.0-test", Transport: transportv1alpha1connect.NewTransportServiceClient(th, turl, rpc.ClientOptions()...)})
	if err != nil {
		e.t.Fatal(err)
	}
	ph, purl := rpc.Dial(policySocket)
	kh, kurl := rpc.Dial(keySocket)
	if e.server, err = New(Options{
		Config: e.config, Audit: em, Now: e.now,
		Policy: policyv2alpha1connect.NewPolicyServiceClient(ph, purl, rpc.ClientOptions()...),
		Keys:   keyv2alpha1connect.NewKeyServiceClient(kh, kurl, rpc.ClientOptions()...),
	}); err != nil {
		e.t.Fatal(err)
	}
}

// start serves on a free port, over TLS, with the listener of the product.
func (e *env) start() {
	e.t.Helper()
	port, err := e.listen.open(activation{})
	if err != nil {
		e.t.Fatal(err)
	}
	bound, err := e.server.listen(e.listen, port)
	if err != nil {
		e.t.Fatal(err)
	}
	e.listen.Address = bound.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- bound.Serve(ctx, "/", e.server.Handler()) }()
	e.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			e.t.Errorf("Serve: %v", err)
		}
	})
}

func newEnv(t testing.TB) *env {
	t.Helper()
	e := newActors(t)
	e.start()
	return e
}

// http is a client that trusts the test CA and sends the token.
func (e *env) http(token string) *http.Client {
	e.t.Helper()
	file := filepath.Join(e.dir, "token-"+rand.Text()[:8])
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		e.t.Fatal(err)
	}
	c, err := socket.DialTLS(socket.DialConfig{Address: e.listen.Address, CAFile: filepath.Join(e.dir, "ca.crt"), TokenFile: file})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(c.CloseIdleConnections)
	return c
}

// raw is a client that sends no token by itself.
func (e *env) raw() *http.Client {
	e.t.Helper()
	pool := x509.NewCertPool()
	b, err := os.ReadFile(filepath.Join(e.dir, "ca.crt"))
	if err != nil || !pool.AppendCertsFromPEM(b) {
		e.t.Fatal("no CA", err)
	}
	c := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, DisableCompression: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}}
	e.t.Cleanup(c.CloseIdleConnections)
	return c
}

func (e *env) url() string { return "https://" + e.listen.Address }

// as is atoom's own generated client, for a ServiceAccount of the cluster home.
func (e *env) as(serviceAccount string, o ...connect.ClientOption) sealv1alpha1connect.SealServiceClient {
	return e.with(tokenOf(serviceAccount), o...)
}

func (e *env) with(token string, o ...connect.ClientOption) sealv1alpha1connect.SealServiceClient {
	return sealv1alpha1connect.NewSealServiceClient(e.http(token), "https://seal", o...)
}

type sealClient = sealv1alpha1connect.SealServiceClient

func seal(c sealClient, scope string, address []string, value []byte) ([]byte, error) {
	res, err := c.Seal(context.Background(), connect.NewRequest(&sealv1alpha1.SealRequest{Purpose: "program", Scope: scope, Address: address, Plaintext: value}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetEnvelope(), nil
}

func item(scope string, address []string, envelope []byte) *sealv1alpha1.OpenItem {
	return &sealv1alpha1.OpenItem{Purpose: "program", Scope: scope, Address: address, Envelope: envelope}
}

func open(c sealClient, items ...*sealv1alpha1.OpenItem) ([][]byte, error) {
	res, err := c.Open(context.Background(), connect.NewRequest(&sealv1alpha1.OpenRequest{Items: items}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetPlaintexts(), nil
}

// told fails the test unless the error is this refusal.
func told(t testing.TB, err error, code connect.Code, word string) {
	t.Helper()
	got, _ := refusal.Reason(err)
	if err == nil || connect.CodeOf(err) != code || got != word {
		t.Errorf("the answer is %v with the word %q, want %v with %q", err, got, code, word)
	}
}
