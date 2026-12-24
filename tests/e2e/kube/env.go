package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The public names of the local installation (docs/runtimes/local.md), and the two audiences of this smoke, which
// tests/installations/local/config/installation-client.json declares.
const (
	localHost    = "sluis.dev.local.test"
	kubeAudience = "k8s:local"
	awsAudience  = "aws:local:deployer"
)

// Another installation is named as for the person smoke (docs/standards/conformance.md, "Another installation"):
// SLUIS_E2E_HOST, SLUIS_E2E_FRONT and SLUIS_E2E_CA. It is "remote" when the host is not the local one.
var (
	host   = envOr("SLUIS_E2E_HOST", localHost)
	issuer = "https://" + host
	remote = host != localHost
)

// config is what the run takes from its surroundings. None of it is in the repository.
type config struct {
	root    string // the repository
	project string // the Compose project (COMPOSE_PROJECT_NAME, default sluis-local)
	front   string // the address and port of the forwarder: the local one's loopback port (SLUIS_LOCAL_PORT, default 8443)
	caFile  string // the harness CA
	caPEM   []byte
	pool    *x509.CertPool
	cli     string // the sluis executable of the build
	secrets string // the file with the identity provider's users' secrets
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func loadConfig() (*config, error) {
	root, err := repoRoot()
	if err != nil {
		return nil, err
	}
	c := &config{
		root: root, project: envOr("COMPOSE_PROJECT_NAME", "sluis-local"),
		front:  envOr("SLUIS_E2E_FRONT", net.JoinHostPort("127.0.0.1", envOr("SLUIS_LOCAL_PORT", "8443"))),
		caFile: envOr("SLUIS_E2E_CA", envOr("SSL_CERT_FILE", filepath.Join(root, ".cache", "local", "ca", "ca.pem"))),
		cli:    filepath.Join(root, "dist", "local", "bin", "cli", "sluis"),
	}
	c.caFile, err = filepath.Abs(c.caFile)
	if err != nil {
		return nil, err
	}
	c.secrets = os.Getenv("SLUIS_KEYCLOAK_SECRETS")
	if c.secrets == "" && os.Getenv("SLUIS_BUILD_DIR") != "" {
		c.secrets = filepath.Join(os.Getenv("SLUIS_BUILD_DIR"), "keycloak-secrets.env")
	}
	if c.secrets == "" {
		return nil, errors.New("SLUIS_KEYCLOAK_SECRETS (or SLUIS_BUILD_DIR) does not name the identity provider's secrets file")
	}
	c.caPEM, err = os.ReadFile(c.caFile)
	if err != nil {
		return nil, fmt.Errorf("the harness CA: %w", err)
	}
	c.pool = x509.NewCertPool()
	if !c.pool.AppendCertsFromPEM(c.caPEM) {
		return nil, errors.New("the harness CA file holds no certificate")
	}
	if _, err := os.Stat(c.cli); err != nil {
		return nil, fmt.Errorf("%s is missing; run `just local-up` first", c.cli)
	}
	return c, nil
}

// repoRoot is the directory with the Justfile, found from the working directory.
func repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for d := wd; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "Justfile")); err == nil {
			return d, nil
		}
		if d == filepath.Dir(d) {
			return "", errors.New("no Justfile above the working directory; run it from the repository")
		}
	}
}

// httpClient sends the installation's host name to the forwarder's address, as `curl --resolve` would, and checks
// the certificate against the name and the harness CA alone.
func (c *config) httpClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: c.pool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				if h, _, err := net.SplitHostPort(addr); err == nil && h == host {
					addr = c.front
				}
				return d.DialContext(ctx, network, addr)
			},
		},
	}
}

// proxy is a CONNECT proxy that serves one name: the installation's host, whatever the port, is the forwarder. The CLI
// is the product's executable with no flag for it, and Go's HTTP client sends https requests through HTTPS_PROXY, so
// this is how the CLI reaches a `.test` name that no hosts file maps.
type proxy struct {
	ln    net.Listener
	front string
}

func startProxy(front string) (*proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &proxy{ln: ln, front: front}
	go func() { _ = http.Serve(ln, p) }() //nolint:gosec // a loopback proxy of a test, closed with the run
	return p, nil
}

func (p *proxy) url() string { return "http://" + p.ln.Addr().String() }
func (p *proxy) close()      { _ = p.ln.Close() }

// ServeHTTP answers CONNECT for the installation's host and refuses everything else.
func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, _, err := net.SplitHostPort(r.Host)
	if r.Method != http.MethodConnect || err != nil || h != host {
		http.Error(w, "this proxy serves the installation's host only", http.StatusForbidden)
		return
	}
	up, err := net.DialTimeout("tcp", p.front, 10*time.Second)
	if err != nil {
		http.Error(w, "the forwarder is not reachable", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = brw.Flush()
	go func() { _, _ = io.Copy(up, brw); _ = up.Close() }()
	go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
}

// secretsOf reads the named variables from the secrets file inside this process. The file is never printed, and a
// missing name is reported by name only.
func secretsOf(path string, names ...string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // the recipe names the harness's secrets file
	if err != nil {
		return nil, fmt.Errorf("the secrets file: %w", err)
	}
	defer func() { _ = f.Close() }()
	all := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && !strings.HasPrefix(k, "#") {
			all[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	out := map[string]string{}
	for _, n := range names {
		if all[n] == "" {
			return nil, fmt.Errorf("the secrets file has no %s", n)
		}
		out[n] = all[n]
	}
	return out, nil
}
