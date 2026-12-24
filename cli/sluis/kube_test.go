package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func withEnv(ta *testApp, name, value string) {
	before := ta.getenv
	ta.getenv = func(k string) string {
		if k == name {
			return value
		}
		return before(k)
	}
}

func TestKubePrintsAnExecCredential(t *testing.T) {
	_, ta := signedIn(t)
	at := time.Now().UTC().Truncate(time.Second)
	ta.now = func() time.Time { return at }
	withEnv(ta, "KUBERNETES_EXEC_INFO", `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","spec":{"interactive":false}}`)
	if code := ta.do("kube", "--audience", "globex-app"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	// The exchanged token of the fake lasts 120 s, and the credential ends 30 s before it.
	want := `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"expirationTimestamp":"` +
		at.Add(90*time.Second).Format(time.RFC3339) + `","token":"exchanged-for-globex-app"}}` + "\n"
	if ta.out.String() != want || ta.err.Len() != 0 {
		t.Fatalf("stdout = %q, stderr %q, want %q", ta.out.String(), ta.err.String(), want)
	}
	if code := ta.do("kube", "--audience", "globex-app", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	o := ta.object(t)
	if o["command"] != "kube" || o["exec_credential"].(map[string]any)["kind"] != "ExecCredential" {
		t.Fatalf("object = %v", o)
	}
}

func TestKubeRefusals(t *testing.T) {
	f, ta := signedIn(t)
	for name, info := range map[string]string{
		"another version": `{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential"}`,
		"no version":      `{}`,
		"not JSON":        `v1`,
	} {
		other := sibling(ta)
		withEnv(other, "KUBERNETES_EXEC_INFO", info)
		before := len(f.lastRequests())
		if code := other.do("kube", "--audience", "globex-app"); code != 2 || other.out.Len() != 0 ||
			!strings.Contains(other.err.String(), "KUBERNETES_EXEC_INFO") || len(f.lastRequests()) != before {
			t.Errorf("%s: exit = %d, stdout %q, stderr %q", name, code, other.out.String(), other.err.String())
		}
	}
	if code := ta.do("kube"); code != 2 {
		t.Fatalf("no audience: exit = %d", code)
	}
	if code := ta.do("kube", "--audience", "globex-app", "extra"); code != 2 {
		t.Fatalf("an argument: exit = %d", code)
	}
	// Nothing signed in, and an audience the issuer refuses: exit 3 and nothing on standard output.
	if code := newTestApp(t).do("kube", "--audience", "globex-app"); code != 3 {
		t.Fatalf("not signed in: exit = %d", code)
	}
	if code := ta.do("kube", "--audience", "unknown"); code != 3 || ta.out.Len() != 0 || strings.Contains(ta.err.String(), "SECRET-DETAIL") {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, ta.out.String(), ta.err.String())
	}
}

// testPEM is a self-signed certificate and its private key.
func testPEM(t *testing.T) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.pem")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKubeconfigRunsSluisKube(t *testing.T) {
	cert, _ := testPEM(t)
	ta := newTestApp(t)
	code := ta.do("kubeconfig", "--audience", "k8s:prod", "--server", "https://k8s.example.com:6443",
		"--certificate-authority", writeTemp(t, append([]byte("a comment\n"), cert...)), "--name", "prod", "--issuer", "https://sluis.example.com")
	if code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, ta.err.String())
	}
	var got, want map[string]any
	if err := yaml.Unmarshal(ta.out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(`
apiVersion: v1
kind: Config
current-context: prod
clusters:
  - name: prod
    cluster:
      server: https://k8s.example.com:6443
      certificate-authority-data: `+base64.StdEncoding.EncodeToString(cert)+`
users:
  - name: prod
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: sluis
        args: [kube, --audience, "k8s:prod", --issuer, https://sluis.example.com]
        interactiveMode: Never
        provideClusterInfo: false
        installHint: "Install sluis, put it on PATH and run `+"`sluis login`"+`."
contexts:
  - name: prod
    context: {cluster: prod, user: prod}
`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("kubeconfig = %s", ta.out.String())
	}
	if _, err := os.Stat(filepath.Join(ta.cache, "sluis")); err == nil {
		t.Fatal("kubeconfig wrote in the configuration directory")
	}

	// The defaults: the audience is the name, the system's roots, no issuer; --boundary is passed on.
	if code := ta.do("kubeconfig", "--audience", "k8s:prod", "--server", "https://k8s.example.com", "--boundary", "dev", "--output", "json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	o := ta.object(t)
	doc := o["kubeconfig"].(string)
	if strings.Contains(doc, "certificate-authority") || strings.Contains(doc, "--issuer") || !strings.Contains(doc, "current-context: k8s:prod") ||
		!strings.Contains(doc, "--boundary") {
		t.Fatalf("kubeconfig = %s", doc)
	}
	var back map[string]any
	if err := yaml.Unmarshal([]byte(doc), &back); err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(back); err != nil {
		t.Fatal(err)
	}
}

func TestKubeconfigRefusals(t *testing.T) {
	cert, key := testPEM(t)
	with := func(extra ...string) []string {
		return append([]string{"kubeconfig", "--audience", "k8s:prod", "--server", "https://k8s.example.com"}, extra...)
	}
	for name, c := range map[string]struct {
		args []string
		exit int
	}{
		"no audience":        {[]string{"kubeconfig", "--server", "https://k8s.example.com"}, 2},
		"no server":          {[]string{"kubeconfig", "--audience", "k8s:prod"}, 2},
		"server over http":   {[]string{"kubeconfig", "--audience", "k8s:prod", "--server", "http://127.0.0.1:6443"}, 2},
		"server with a user": {[]string{"kubeconfig", "--audience", "k8s:prod", "--server", "https://a:b@k8s.example.com"}, 2},
		"issuer over http":   {with("--issuer", "http://sluis.example.com"), 2},
		"no CA file":         {with("--certificate-authority", filepath.Join(t.TempDir(), "none")), 1},
		"CA not PEM":         {with("--certificate-authority", writeTemp(t, []byte("text"))), 3},
		"CA with a key":      {with("--certificate-authority", writeTemp(t, append(cert, key...))), 3},
	} {
		ta := newTestApp(t)
		if code := ta.do(c.args...); code != c.exit || ta.out.Len() != 0 || strings.Contains(ta.err.String(), "PRIVATE") {
			t.Errorf("%s: exit = %d, want %d; stdout %q stderr %q", name, code, c.exit, ta.out.String(), ta.err.String())
		}
	}
}
