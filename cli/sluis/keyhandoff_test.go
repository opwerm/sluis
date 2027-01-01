//go:build sluis_test

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/handoff"
)

// fakeHandoff is key@'s hand-off side: it holds one software key, signs a CertificationRequestInfo only after the same
// check key@ makes (handoff.CheckInfo), and records what it is asked to install. key@'s own tests are in
// actors/key/internal/keyd; this stands for it so that the command is tested end to end over the Connect protocol.
type fakeHandoff struct {
	keyv2alpha1connect.UnimplementedKeyHandoffServiceHandler
	key       *ecdsa.PrivateKey
	store     string
	refuseIns error
	badSig    bool
	attest    [][]byte
	mu        sync.Mutex
	installed []*keyv2alpha1.InstallRequest
}

func (f *fakeHandoff) spki() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	return b
}

func (f *fakeHandoff) Prepare(context.Context, *connect.Request[keyv2alpha1.PrepareRequest]) (*connect.Response[keyv2alpha1.PrepareResponse], error) {
	return connect.NewResponse(&keyv2alpha1.PrepareResponse{SpkiDer: f.spki(), Store: f.store, Attestation: f.attest}), nil
}

func (f *fakeHandoff) SignRequest(_ context.Context, req *connect.Request[keyv2alpha1.SignRequestRequest]) (*connect.Response[keyv2alpha1.SignRequestResponse], error) {
	if err := handoff.CheckInfo(req.Msg.GetInfo(), f.spki()); err != nil {
		return nil, krefusal.New(connect.CodeInvalidArgument, "content", "info")
	}
	d := sha512.Sum384(req.Msg.GetInfo())
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, d[:])
	if err != nil {
		return nil, err
	}
	if f.badSig {
		sig[len(sig)-1] ^= 1
	}
	return connect.NewResponse(&keyv2alpha1.SignRequestResponse{SignatureDer: sig}), nil
}

func (f *fakeHandoff) Install(_ context.Context, req *connect.Request[keyv2alpha1.InstallRequest]) (*connect.Response[keyv2alpha1.InstallResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuseIns != nil {
		return nil, f.refuseIns
	}
	f.installed = append(f.installed, req.Msg)
	return connect.NewResponse(&keyv2alpha1.InstallResponse{Id: "x509-intermediate/test", Audited: true}), nil
}

func (f *fakeHandoff) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.installed)
}

func serveHandoff(t *testing.T, f *fakeHandoff) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(keyv2alpha1connect.NewKeyHandoffServiceHandler(f))
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: mux, Protocols: &p, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func newFakeHandoff(t *testing.T) *fakeHandoff {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeHandoff{key: k, store: "software"}
}

var reqNames = []string{"--trust-domain", "dev.example.org", "--dns-zone", "dev.example.org", "--dns-zone", "dev.example.internal"}

func doRequest(ta *testApp, sock, out string, extra ...string) int {
	args := append([]string{"key", "request", "--boundary", "dev", "--socket", sock, "--out", out, "--stem", "dev-x509-intermediate"}, reqNames...)
	return ta.do(append(args, extra...)...)
}

// verifies: REQ-PKI-028
// verifies: REQ-PKI-045
// verifies: REQ-PKI-046
// `sluis key request` writes a PKCS#10 request and the proof of where the key lives, which pass the certifier's checks 1
// to 5; the request carries critical name constraints that permit the boundary's names and exclude every IP range; it
// prints the key's fingerprint and the files, in text and in the JSON object of cli.md.
func TestKeyRequestWritesTheRequestAndTheProof(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	out := filepath.Join(t.TempDir(), "req")
	if code := doRequest(ta, sock, out, "--output", "json"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	o := ta.object(t)
	fp := fingerprint(f.spki())
	keys := o["keys"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["fingerprint"] != fp || keys[0].(map[string]any)["store"] != "software" || keys[0].(map[string]any)["purpose"] != "x509-intermediate" {
		t.Fatalf("keys = %v", keys)
	}
	reqs := o["requests"].([]any)
	if len(reqs) != 1 || reqs[0].(map[string]any)["stem"] != "dev-x509-intermediate" || len(reqs[0].(map[string]any)["files"].([]any)) != 2 {
		t.Fatalf("requests = %v", reqs)
	}
	csrPEM := mustReadFile(t, filepath.Join(out, "dev-x509-intermediate.csr.pem"))
	proof := mustReadFile(t, filepath.Join(out, "dev-x509-intermediate.proof.json"))
	csr, _, err := handoff.CheckRequest(csrPEM, proof)
	if err != nil {
		t.Fatalf("the files fail the certifier's checks: %v", err)
	}
	// The name constraints, read by a real parser from a certificate that carries the request's extensions.
	root := mustCA(t)
	from := time.Now()
	cert, err := x509.ParseCertificate(issueFor(t, root, csrPEM, from, handoff.CertificateExpiry(from)))
	if err != nil {
		t.Fatal(err)
	}
	if !cert.PermittedDNSDomainsCritical || strings.Join(cert.PermittedDNSDomains, ",") != "dev.example.org,dev.example.internal" ||
		len(cert.PermittedURIDomains) != 1 || cert.PermittedURIDomains[0] != "dev.example.org" {
		t.Errorf("name constraints: critical %v, DNS %v, URI %v", cert.PermittedDNSDomainsCritical, cert.PermittedDNSDomains, cert.PermittedURIDomains)
	}
	if len(cert.PermittedIPRanges) != 0 || len(cert.ExcludedIPRanges) != 2 {
		t.Errorf("IP ranges: permitted %v, excluded %v", cert.PermittedIPRanges, cert.ExcludedIPRanges)
	}
	if csr.Subject.CommonName != "sluis dev intermediate" {
		t.Errorf("subject = %v", csr.Subject)
	}
	// The extended key usage that the contract requires of every intermediate: serverAuth and clientAuth, in that order, not
	// critical (maintainer decision E1 A), in the request and so in the certificate.
	if len(cert.ExtKeyUsage) != 2 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || cert.ExtKeyUsage[1] != x509.ExtKeyUsageClientAuth {
		t.Errorf("extended key usage = %v", cert.ExtKeyUsage)
	}
	for _, e := range cert.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) && e.Critical {
			t.Error("the extended key usage is critical")
		}
	}
	// Text output names the fingerprint, and a second run does not replace the request.
	if code := doRequest(ta, sock, filepath.Join(t.TempDir(), "req2")); code != 0 || !strings.Contains(ta.out.String(), fp) {
		t.Fatalf("exit %d, out %q", code, ta.out.String())
	}
	if code := doRequest(ta, sock, out); code != 1 {
		t.Fatalf("a second request into the same directory: exit %d", code)
	}
	if after := mustReadFile(t, filepath.Join(out, "dev-x509-intermediate.csr.pem")); string(after) != string(csrPEM) {
		t.Fatal("the request was replaced without --replace")
	}
	if code := doRequest(ta, sock, out, "--replace"); code != 0 {
		t.Fatalf("--replace: exit %d; %s", code, ta.err.String())
	}
}

// With ranges declared, they are permitted and nothing is excluded.
func TestKeyRequestWithDeclaredRanges(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	out := t.TempDir()
	if code := doRequest(ta, sock, out, "--ip-range", "10.20.0.0/16", "--ip-range", "2001:db8::/32"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	from := time.Now()
	cert, err := x509.ParseCertificate(issueFor(t, mustCA(t), mustReadFile(t, filepath.Join(out, "dev-x509-intermediate.csr.pem")), from, handoff.CertificateExpiry(from)))
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.PermittedIPRanges) != 2 || len(cert.ExcludedIPRanges) != 0 {
		t.Errorf("permitted %v, excluded %v", cert.PermittedIPRanges, cert.ExcludedIPRanges)
	}
}

// A range in a wrong form, and ranges with no name, are usage errors before key@ is asked: no server listens on the
// socket, so a command that asked it would exit 1.
func TestKeyRequestRefusesRangesBeforeAskingForAKey(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	name := []string{"--dns-zone", "example.org"}
	for label, tc := range map[string]struct {
		args []string
		want string
	}{
		"ranges and no name": {[]string{"--ip-range", "192.0.2.0/24"}, "IP ranges alone are refused"},
		"host bits":          {append([]string{"--ip-range", "192.0.2.7/24"}, name...), "bits set beyond"},
		"IPv6 host bits":     {append([]string{"--ip-range", "2001:db8::1/32"}, name...), "bits set beyond"},
		"IPv4 written as IPv6": {
			append([]string{"--ip-range", "::ffff:192.0.2.0/120"}, name...), "written as IPv4",
		},
		"a range twice": {append([]string{"--ip-range", "2001:db8::/32", "--ip-range", "2001:DB8::/32"}, name...), "named twice"},
		"no prefix":     {append([]string{"--ip-range", "192.0.2.0"}, name...), "not a prefix"},
	} {
		t.Run(label, func(t *testing.T) {
			ta := newTestApp(t)
			args := append([]string{"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir()}, tc.args...)
			if code := ta.do(args...); code != 2 {
				t.Fatalf("exit %d, want 2; %s", code, ta.err.String())
			}
			if !strings.Contains(ta.err.String(), tc.want) {
				t.Errorf("the error %q does not say %q", ta.err.String(), tc.want)
			}
		})
	}
}

func TestKeyRequestUsage(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	for name, args := range map[string][]string{
		"no boundary":                     {"key", "request", "--socket", sock, "--out", t.TempDir(), "--trust-domain", "dev.example.org"},
		"no names":                        {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir()},
		"another purpose":                 {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--trust-domain", "d.example.org", "--purpose", "ssh-user"},
		"a bad range":                     {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--ip-range", "198.51.100.7/8"},
		"an argument":                     {"key", "request", "extra", "--boundary", "dev", "--socket", sock, "--trust-domain", "d.example.org"},
		"an upper-case dn":                {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--dns-zone", "Dev.Example.org"},
		"a numeric last label":            {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--dns-zone", "dev.example.123"},
		"a hyphen at the edge of a label": {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--trust-domain", "-dev.example.org"},
		"a common name of 65 characters":  {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--trust-domain", "d.example.org", "--common-name", strings.Repeat("n", 65)},
		"a common name with two spaces":   {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--trust-domain", "d.example.org", "--common-name", "sluis  dev"},
		"a common name that is not ASCII": {"key", "request", "--boundary", "dev", "--socket", sock, "--out", t.TempDir(), "--trust-domain", "d.example.org", "--common-name", "sluis d\u00e9v"},
	} {
		if code := ta.do(args...); code != 2 {
			t.Errorf("%s: exit %d, want 2; %s", name, code, ta.err.String())
		}
	}
}

// With the CA bundle the host holds, a request for the name of a root in it is refused before key@ signs anything: the contract's
// certifier refuses it, and a name that a verifier takes for the root's is the reason.
func TestKeyRequestRefusesTheNameOfARootOfTheBundle(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	root := mustCA(t)
	bundle := filepath.Join(t.TempDir(), "ca-bundle.pem")
	writeFile(t, bundle, append([]byte("# trust-sequence: 7\n"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.der})...))
	for name, cn := range map[string]string{"the name": "Example Root (TEST ONLY)", "in capitals, with a run of spaces": "EXAMPLE   ROOT (TEST ONLY)"} {
		out := t.TempDir()
		if code := doRequest(ta, sock, out, "--ca-bundle", bundle, "--common-name", cn); code != 2 {
			t.Errorf("%s: exit %d, want 2; %s", name, code, ta.err.String())
		}
		if entries, _ := os.ReadDir(out); len(entries) != 0 {
			t.Errorf("%s: %d files were written", name, len(entries))
		}
	}
	if code := doRequest(ta, sock, t.TempDir(), "--ca-bundle", bundle); code != 0 {
		t.Errorf("a name of its own with the bundle: exit %d; %s", code, ta.err.String())
	}
}

// key@'s refusal is exit 4 with its reason, and a request that key@ does not answer is a failure.
func TestKeyRequestWhenKeyRefusesOrIsAway(t *testing.T) {
	ta := newTestApp(t)
	if code := doRequest(ta, filepath.Join(t.TempDir(), "none.sock"), t.TempDir()); code != 1 {
		t.Errorf("no key@: exit %d", code)
	}
	f := newFakeHandoff(t)
	f.store = "unknown"
	sock := serveHandoff(t, f)
	out := t.TempDir()
	if code := doRequest(ta, sock, out); code == 0 {
		t.Error("a store the contract has no word for was requested")
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("a failed request left %d files", len(entries))
	}
}

// A request that fails the certifier's checks is never written, and a request whose proof cannot be written leaves no
// request behind.
func TestKeyRequestWritesNothingItCannotStandBehind(t *testing.T) {
	f := newFakeHandoff(t)
	f.badSig = true
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	out := t.TempDir()
	if code := doRequest(ta, sock, out); code != 1 {
		t.Fatalf("a bad signature: exit %d", code)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("%d files were written", len(entries))
	}
	f.badSig = false
	if err := os.Mkdir(filepath.Join(out, "dev-x509-intermediate.proof.json"), 0o755); err != nil { //nolint:gosec // the test's own directory
		t.Fatal(err)
	}
	if code := doRequest(ta, sock, out); code != 1 {
		t.Fatalf("a proof that cannot be written: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(out, "dev-x509-intermediate.csr.pem")); err == nil {
		t.Error("the request was left without its proof")
	}
}

// answer is what a test ca returns for the request `key request` wrote.
type answerSet struct {
	dir, req string
	root     *caRoot
	bundle   string
}

type caRoot struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

func mustCA(t *testing.T) *caRoot {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root (TEST ONLY)"},
		NotBefore: time.Now().AddDate(-5, 0, 0), NotAfter: time.Now().AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &caRoot{k, c, der}
}

func mustReadFile(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// issueFor is what a floor CA does for the request: the subject, the key and the requested extensions with their
// criticality, for the given span.
func issueFor(t *testing.T, root *caRoot, csrPEM []byte, nb, na time.Time) []byte {
	t.Helper()
	blk, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.ParsePKIXPublicKey(csr.RawSubjectPublicKeyInfo)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), RawSubject: csr.RawSubject, NotBefore: nb, NotAfter: na, ExtraExtensions: csr.Extensions}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, pub, root.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// newAnswers runs `key request` and lays an answer out as ritueel would: the certificate (and the result file unless
// floor), the CA bundle, and the request directory.
func newAnswers(t *testing.T, ta *testApp, _ *fakeHandoff, sock string, floor bool) *answerSet {
	t.Helper()
	s := &answerSet{dir: t.TempDir(), req: t.TempDir(), root: mustCA(t)}
	if code := doRequest(ta, sock, s.req); code != 0 {
		t.Fatalf("key request: exit %d; %s", code, ta.err.String())
	}
	s.bundle = filepath.Join(t.TempDir(), "ca-bundle.pem")
	if err := os.WriteFile(s.bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.root.der}), 0o600); err != nil {
		t.Fatal(err)
	}
	from := time.Now().Add(-time.Minute)
	s.write(t, ta, floor, from, handoff.CertificateExpiry(from), nil)
	return s
}

// write lays the answer out; mutate may change the result file's members.
func (s *answerSet) write(t *testing.T, _ *testApp, floor bool, nb, na time.Time, mutate func(map[string]any)) {
	t.Helper()
	csrPEM := mustReadFile(t, filepath.Join(s.req, "dev-x509-intermediate.csr.pem"))
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issueFor(t, s.root, csrPEM, nb, na)})
	writeFile(t, filepath.Join(s.dir, "dev-x509-intermediate.cert.pem"), certPEM)
	resPath := filepath.Join(s.dir, "dev-x509-intermediate.result.json")
	if floor {
		_ = os.Remove(resPath)
		return
	}
	blk, _ := pem.Decode(csrPEM)
	m := map[string]any{
		"handoff": 1, "type": "x509-intermediate", "request_sha256": handoff.RequestDigest(blk.Bytes), "outcome": "issued",
		"artifacts":  []map[string]string{{"name": "dev-x509-intermediate.cert.pem", "sha256": fileDigest(certPEM)}},
		"valid_from": nb.UTC().Format("2006-01-02T15:04:05Z"), "valid_until": na.UTC().Format("2006-01-02T15:04:05Z"),
		"issuer": rootPin(s.root), "trust_sequence": 7,
	}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	writeFile(t, resPath, b)
}

func rootPin(r *caRoot) string { return handoff.SPKIPin(r.cert) }

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s *answerSet) install(ta *testApp, sock string, extra ...string) int {
	args := append([]string{"key", "install", s.dir, "--boundary", "dev", "--socket", sock, "--requests", s.req, "--ca-bundle", s.bundle}, extra...)
	return ta.do(args...)
}

// verifies: REQ-PKI-029, REQ-PKI-055
// An answer that passes the requester's checks is handed to key@ as a chain of the certificate and the root that issued it
// (so that the key set's x5c ends at a root, REQ-PKI-034), with its trust sequence; the output names each stem and the
// checks that did not run.
func TestKeyInstallHandsAGoodAnswerToKeyAt(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	s := newAnswers(t, ta, f, sock, false)
	if code := s.install(ta, sock, "--output", "json"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	if f.count() != 1 {
		t.Fatalf("key@ was asked %d times", f.count())
	}
	got := f.installed[0]
	cert, err := x509.ParseCertificate(got.GetChain()[0])
	if err != nil || len(got.GetChain()) != 2 || !bytes.Equal(got.GetChain()[1], s.root.der) || got.GetTrustSequence() != 7 || got.GetPurpose() != "x509-intermediate" || cert.Subject.CommonName != "sluis dev intermediate" {
		t.Fatalf("install = %v, %v", got, err)
	}
	inst := ta.object(t)["installed"].([]any)[0].(map[string]any)
	if inst["stem"] != "dev-x509-intermediate" || inst["outcome"] != "installed" {
		t.Fatalf("installed = %v", inst)
	}
	// No root list is held: the trust sequence cannot be checked and the output says so.
	if nr, _ := inst["not_run"].([]any); len(nr) != 1 || nr[0] != "trust_sequence" {
		t.Errorf("not_run = %v", inst["not_run"])
	}
}

// On the floor, with no result file, the answer installs and the output lists everything the floor cannot check.
func TestKeyInstallOnTheFloorSaysWhatItDidNotRun(t *testing.T) {
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	s := newAnswers(t, ta, f, sock, true)
	if code := s.install(ta, sock); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	if f.count() != 1 || f.installed[0].GetTrustSequence() != 0 {
		t.Fatalf("installs = %d", f.count())
	}
	for _, w := range []string{"version", "request_sha256", "trust_sequence", "result_digests", "certifier_store_evidence_key"} {
		if !strings.Contains(ta.out.String(), w) {
			t.Errorf("the output does not say that %s did not run:\n%s", w, ta.out.String())
		}
	}
}

// verifies: REQ-PKI-029
// verifies: REQ-PKI-030
// verifies: REQ-PKI-032
// An answer that fails a check installs nothing, exits 3 and names the contract's code: a certificate for another key, a
// chain to a root that is not installed, an unknown version, a validity above the maximum, one that ended, and an answer
// the certifier refused.
func TestKeyInstallRefusesAndChangesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		code   string
		mutate func(s *answerSet, ta *testApp, t *testing.T)
	}{
		"another key": {"key-mismatch", func(s *answerSet, _ *testApp, t *testing.T) {
			other := newFakeHandoff(t)
			osock := serveHandoff(t, other)
			ta2 := newTestApp(t)
			dir := t.TempDir()
			if code := doRequest(ta2, osock, dir); code != 0 {
				t.Fatal("request")
			}
			// A certificate for the other key, with a result file that names the right request.
			csr := mustReadFile(t, filepath.Join(dir, "dev-x509-intermediate.csr.pem"))
			from := time.Now().Add(-time.Minute)
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issueFor(t, s.root, csr, from, handoff.CertificateExpiry(from))})
			writeFile(t, filepath.Join(s.dir, "dev-x509-intermediate.cert.pem"), certPEM)
			writeFile(t, filepath.Join(s.dir, "dev-x509-intermediate.result.json"), mustReadFile(t, filepath.Join(s.dir, "dev-x509-intermediate.result.json")))
		}},
		"a root that is not installed": {"issuer", func(s *answerSet, _ *testApp, t *testing.T) {
			other := mustCA(t)
			writeFile(t, s.bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.der}))
		}},
		"an unknown version": {"version-unsupported", func(s *answerSet, ta *testApp, t *testing.T) {
			from := time.Now().Add(-time.Minute)
			s.write(t, ta, false, from, handoff.CertificateExpiry(from), func(m map[string]any) { m["handoff"] = 2 })
		}},
		"two years": {"validity", func(s *answerSet, ta *testApp, t *testing.T) {
			s.write(t, ta, false, time.Now().Add(-time.Minute), time.Now().AddDate(2, 0, 0), nil)
		}},
		"ended": {"validity", func(s *answerSet, ta *testApp, t *testing.T) {
			from := time.Now().AddDate(-2, 0, 0)
			s.write(t, ta, false, from, handoff.CertificateExpiry(from), nil)
		}},
		"the certifier refused": {"policy", func(s *answerSet, _ *testApp, t *testing.T) {
			_ = os.Remove(filepath.Join(s.dir, "dev-x509-intermediate.cert.pem"))
			csr, _ := pem.Decode(mustReadFile(t, filepath.Join(s.req, "dev-x509-intermediate.csr.pem")))
			writeFile(t, filepath.Join(s.dir, "dev-x509-intermediate.result.json"),
				[]byte(fmt.Sprintf(`{"handoff":1,"type":"x509-intermediate","request_sha256":%q,"outcome":"refused","reasons":["policy"]}`, handoff.RequestDigest(csr.Bytes))))
		}},
		"the request of another key": {"request-mismatch", func(s *answerSet, ta *testApp, t *testing.T) {
			from := time.Now().Add(-time.Minute)
			s.write(t, ta, false, from, handoff.CertificateExpiry(from), func(m map[string]any) {
				m["request_sha256"] = handoff.RequestDigest([]byte("another"))
			})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHandoff(t)
			sock := serveHandoff(t, f)
			ta := newTestApp(t)
			s := newAnswers(t, ta, f, sock, false)
			tc.mutate(s, ta, t)
			if code := s.install(ta, sock, "--output", "json"); code != 3 {
				t.Fatalf("exit %d, want 3; out %s; err %s", code, ta.out.String(), ta.err.String())
			}
			if f.count() != 0 {
				t.Fatal("key@ was asked to install a refused answer")
			}
			o := ta.object(t)
			if o["outcome"] != "refused" {
				t.Errorf("outcome = %v", o["outcome"])
			}
			reasons, _ := o["reasons"].([]any)
			if len(reasons) != 1 || reasons[0] != tc.code {
				t.Errorf("reasons = %v, want [%s]", reasons, tc.code)
			}
		})
	}
}

// key@'s refusal of the install is exit 4 with its reason; no answer and no request are failures.
func TestKeyInstallWhenKeyRefusesOrThereIsNothingToInstall(t *testing.T) {
	f := newFakeHandoff(t)
	f.refuseIns = krefusal.New(connect.CodeInvalidArgument, "key-mismatch", "chain[0]")
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	s := newAnswers(t, ta, f, sock, false)
	if code := s.install(ta, sock, "--output", "json"); code != 4 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	o := ta.object(t)
	if o["outcome"] != "refused" || o["exit_code"] != float64(4) {
		t.Errorf("object = %v", o)
	}
	// No answer in the directory.
	empty := &answerSet{dir: t.TempDir(), req: s.req, bundle: s.bundle}
	if code := empty.install(ta, sock); code != 1 {
		t.Errorf("no answer: exit %d", code)
	}
	// No request.
	none := &answerSet{dir: s.dir, req: t.TempDir(), bundle: s.bundle}
	if code := none.install(ta, sock); code != 1 {
		t.Errorf("no request: exit %d", code)
	}
	// Usage.
	for name, args := range map[string][]string{
		"no bundle":   {"key", "install", s.dir, "--boundary", "dev", "--socket", sock},
		"no boundary": {"key", "install", s.dir, "--socket", sock, "--ca-bundle", s.bundle},
		"no dir":      {"key", "install", "--boundary", "dev", "--socket", sock, "--ca-bundle", s.bundle},
		"pin only":    {"key", "install", s.dir, "--boundary", "dev", "--socket", sock, "--ca-bundle", s.bundle, "--root-pin", strings.Repeat("a", 64)},
	} {
		if code := ta.do(args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}

// bundleOfList rewrites the CA bundle as ritueel writes one for a list: the sequence of the list in a first line, then the
// certificate of its root.
func (s *answerSet) bundleOfList(t *testing.T, seq int) {
	t.Helper()
	writeFile(t, s.bundle, append([]byte(fmt.Sprintf("# trust-sequence: %d\n", seq)), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.root.der})...))
}

// writeRootList signs a root list of the one test root, at the sequence, as that root would (ES384, detached JWS in the
// general serialisation), and returns the path of root-list.json; root-list.jws is beside it.
func writeRootList(t *testing.T, root *caRoot, seq int) string {
	t.Helper()
	signed := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	list := fmt.Sprintf(`{"expires_at":"%s","roots":[{"label":"A","openpgp_fingerprint":"%s","x509_spki_sha256":"%s"}],"sequence":%d,"signed_at":"%s","version":1}`,
		handoff.RootListExpiry(signed).Format("2006-01-02T15:04:05Z"), strings.Repeat("a", 40), rootPin(root), seq, signed.Format("2006-01-02T15:04:05Z"))
	hdr, _ := json.Marshal(map[string]any{"alg": "ES384", "kid": rootPin(root), "typ": "root-list+json", "x5c": []string{base64.StdEncoding.EncodeToString(root.der)}})
	prot := base64.RawURLEncoding.EncodeToString(hdr)
	d := sha512.Sum384([]byte(prot + "." + base64.RawURLEncoding.EncodeToString([]byte(list))))
	r, s, err := ecdsa.Sign(rand.Reader, root.key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	jws := fmt.Sprintf(`{"signatures":[{"protected":%q,"signature":%q}]}`, prot, base64.RawURLEncoding.EncodeToString(sig))
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "root-list.json"), []byte(list))
	writeFile(t, filepath.Join(dir, "root-list.jws"), []byte(jws))
	return filepath.Join(dir, "root-list.json")
}

// verifies: REQ-PKI-050
// verifies: REQ-PKI-029
// With a signed root list held, an answer whose trust sequence is above the list's is refused and nothing is installed; at
// or below it installs, and the trust sequence is reported as checked. A bundle certificate that the list does not pin is
// no anchor.
func TestKeyInstallChecksTheTrustSequenceAgainstTheRootList(t *testing.T) {
	for _, tc := range []struct {
		name      string
		listSeq   int
		code      int
		reason    string
		installed int
	}{
		{"above the list", 6, 3, "issuer", 0},
		{"at the list", 7, 0, "", 1},
		{"below the list", 9, 0, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeHandoff(t)
			sock := serveHandoff(t, f)
			ta := newTestApp(t)
			s := newAnswers(t, ta, f, sock, false)
			list := writeRootList(t, s.root, tc.listSeq)
			s.bundleOfList(t, tc.listSeq)
			code := s.install(ta, sock, "--root-list", list, "--root-pin", rootPin(s.root), "--output", "json")
			if code != tc.code || f.count() != tc.installed {
				t.Fatalf("exit %d, installs %d; %s", code, f.count(), ta.out.String())
			}
			o := ta.object(t)
			if tc.reason != "" {
				if r, _ := o["reasons"].([]any); len(r) != 1 || r[0] != tc.reason {
					t.Errorf("reasons = %v", o["reasons"])
				}
				return
			}
			if nr := o["installed"].([]any)[0].(map[string]any)["not_run"]; nr != nil {
				t.Errorf("not_run = %v: the list was read against a pin and the sequence was checked", nr)
			}
		})
	}
	// A list that pins another root: the bundle's certificate is no anchor.
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	s := newAnswers(t, ta, f, sock, false)
	other := mustCA(t)
	list := writeRootList(t, other, 7)
	if code := s.install(ta, sock, "--root-list", list, "--root-pin", rootPin(other)); code != 3 || f.count() != 0 {
		t.Fatalf("a list that does not pin the anchor: exit %d, installs %d", code, f.count())
	}
	// The lowest sequence given with the pin: a list below it is a rollback, one at it is taken; it is for a list read against a pin.
	list = writeRootList(t, s.root, 7)
	s.bundleOfList(t, 7)
	if code := s.install(ta, sock, "--root-list", list, "--root-pin", rootPin(s.root), "--min-sequence", "8", "--output", "json"); code != 3 || f.count() != 0 {
		t.Fatalf("a list below the lowest sequence: exit %d, installs %d", code, f.count())
	}
	if r, _ := ta.object(t)["reasons"].([]any); len(r) == 0 || r[0] != "rollback" {
		t.Errorf("reasons = %v", ta.object(t)["reasons"])
	}
	if code := s.install(ta, sock, "--root-list", list, "--root-pin", rootPin(s.root), "--min-sequence", "7"); code != 0 {
		t.Fatalf("a list at the lowest sequence: exit %d", code)
	}
	if code := s.install(ta, sock, "--min-sequence", "7"); code != 2 {
		t.Errorf("a lowest sequence with no list: exit %d, want 2", code)
	}
	// A bundle that is not the bundle of the list is refused with its own code: no first line, another sequence.
	writeFile(t, s.bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.root.der}))
	if code := s.install(ta, sock, "--root-list", list, "--root-pin", rootPin(s.root), "--output", "json"); code != 3 {
		t.Fatalf("a bundle with no first line: exit %d", code)
	}
	if r, _ := ta.object(t)["reasons"].([]any); len(r) == 0 || r[0] != "ca-bundle-mismatch" {
		t.Errorf("reasons = %v", ta.object(t)["reasons"])
	}
	s.bundleOfList(t, 8)
	if code := s.install(ta, sock, "--root-list", list, "--root-pin", rootPin(s.root)); code != 3 {
		t.Errorf("a bundle of another sequence: exit %d", code)
	}
	s.bundleOfList(t, 7)
	// A root list read with no pin says that it did not weigh its signers. The fake counts every install of the test, so the
	// refusal is judged against the count before this call.
	list = writeRootList(t, s.root, 7)
	s.bundleOfList(t, 7)
	before := f.count()
	if code := s.install(ta, sock, "--root-list", list); code != 2 || f.count() != before {
		t.Fatalf("a root list with no pin: exit %d, installs %d (before %d)", code, f.count(), before)
	}
	if code := s.install(ta, sock, "--root-list", list, "--accept-unanchored-list", "--output", "json"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.out.String())
	}
	nr := ta.object(t)["installed"].([]any)[0].(map[string]any)["not_run"].([]any)
	if len(nr) != 2 || nr[0] != "trust_sequence" || nr[1] != "root_list_signers" {
		t.Errorf("not_run = %v: an unanchored list weighs neither its signers nor the trust sequence", nr)
	}
	// The opt-out is for a list with no pin, and a pin is for a list.
	for name, extra := range map[string][]string{
		"a pin and the opt-out": {"--root-list", list, "--root-pin", rootPin(s.root), "--accept-unanchored-list"},
		"the opt-out alone":     {"--accept-unanchored-list"},
	} {
		if code := s.install(ta, sock, extra...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}

// An answer that cannot be read is a failure and is never taken for an answer on the floor: a result file that is a
// symbolic link, or is above the size cap, or a certificate file that is a directory, installs nothing and exits 3; a CA
// bundle that is a symbolic link installs nothing and exits 1.
func TestKeyInstallReadsWithoutFollowingLinksAndFailsOnWhatItCannotRead(t *testing.T) {
	for name, tc := range map[string]func(s *answerSet, t *testing.T){
		"a result file that is a symbolic link": func(s *answerSet, t *testing.T) {
			res := filepath.Join(s.dir, "dev-x509-intermediate.result.json")
			moved := filepath.Join(t.TempDir(), "r.json")
			if err := os.Rename(res, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, res); err != nil {
				t.Fatal(err)
			}
		},
		"a result file above the cap": func(s *answerSet, t *testing.T) {
			writeFile(t, filepath.Join(s.dir, "dev-x509-intermediate.result.json"), make([]byte, maxAnswerFile+1))
		},
		"a result file that is a directory": func(s *answerSet, t *testing.T) {
			res := filepath.Join(s.dir, "dev-x509-intermediate.result.json")
			_ = os.Remove(res)
			if err := os.Mkdir(res, 0o755); err != nil { //nolint:gosec // the test's own directory
				t.Fatal(err)
			}
		},
		"a certificate file that is a directory": func(s *answerSet, t *testing.T) {
			c := filepath.Join(s.dir, "dev-x509-intermediate.cert.pem")
			_ = os.Remove(c)
			if err := os.Mkdir(c, 0o755); err != nil { //nolint:gosec // the test's own directory
				t.Fatal(err)
			}
		},
		"a CA bundle that is a symbolic link": func(s *answerSet, t *testing.T) {
			moved := filepath.Join(t.TempDir(), "b.pem")
			if err := os.Rename(s.bundle, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, s.bundle); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHandoff(t)
			sock := serveHandoff(t, f)
			ta := newTestApp(t)
			s := newAnswers(t, ta, f, sock, false)
			tc(s, t)
			want := 3
			if name == "a CA bundle that is a symbolic link" {
				want = 1
			}
			if code := s.install(ta, sock); code != want || f.count() != 0 {
				t.Fatalf("exit %d, installs %d; %s", code, f.count(), ta.err.String())
			}
		})
	}
}

// The install forwards --replace to key@, and only then.
func TestKeyInstallForwardsReplace(t *testing.T) {
	for _, replace := range []bool{false, true} {
		f := newFakeHandoff(t)
		sock := serveHandoff(t, f)
		ta := newTestApp(t)
		s := newAnswers(t, ta, f, sock, false)
		var extra []string
		if replace {
			extra = []string{"--replace"}
		}
		if code := s.install(ta, sock, extra...); code != 0 || f.count() != 1 || f.installed[0].GetReplace() != replace {
			t.Fatalf("replace %v: exit %d, installs %d", replace, code, f.count())
		}
	}
}

// A key on a card brings the attestation of its slot into the proof, and a malformed one is refused before anything is
// written.
func TestKeyRequestOnACardCarriesTheAttestation(t *testing.T) {
	f := newFakeHandoff(t)
	f.store = "piv"
	ca := mustCA(t)
	f.attest = [][]byte{ca.der, ca.der}
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	out := t.TempDir()
	if code := doRequest(ta, sock, out); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	proof, err := handoff.ParseProof(mustReadFile(t, filepath.Join(out, "dev-x509-intermediate.proof.json")))
	if err != nil || proof.Store != "piv" || len(proof.Attestation) != 2 {
		t.Fatalf("proof = %+v, %v", proof, err)
	}
	f.attest = [][]byte{{1, 2, 3}, {4, 5, 6}}
	bad := t.TempDir()
	if code := doRequest(ta, sock, bad, "--output", "json"); code != 3 {
		t.Fatalf("a malformed attestation: exit %d", code)
	}
	if entries, _ := os.ReadDir(bad); len(entries) != 0 {
		t.Errorf("%d files were written", len(entries))
	}
}

// Where the file system has no hard links, the request is still written, and still never replaces a file.
func TestKeyRequestWhereThereAreNoHardLinks(t *testing.T) {
	old := linkFile
	linkFile = func(_, _ string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	t.Cleanup(func() { linkFile = old })
	f := newFakeHandoff(t)
	sock := serveHandoff(t, f)
	ta := newTestApp(t)
	out := t.TempDir()
	if code := doRequest(ta, sock, out); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	csrPath := filepath.Join(out, "dev-x509-intermediate.csr.pem")
	first := mustReadFile(t, csrPath)
	if _, _, err := handoff.CheckRequest(first, mustReadFile(t, filepath.Join(out, "dev-x509-intermediate.proof.json"))); err != nil {
		t.Fatal(err)
	}
	if code := doRequest(ta, sock, out); code != 1 {
		t.Fatalf("a second request: exit %d", code)
	}
	if string(mustReadFile(t, csrPath)) != string(first) {
		t.Fatal("a request was replaced without --replace")
	}
	if entries, _ := os.ReadDir(out); len(entries) != 2 {
		t.Errorf("%d files in the directory, want 2", len(entries))
	}
}
