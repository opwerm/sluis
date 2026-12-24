package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The images of the cluster, pinned by digest like every other image of the repository. The three are of one
// Kubernetes release; etcd is the version that release ships with.
const (
	imageEtcd      = "registry.k8s.io/etcd@sha256:60a30b5d81b2217555e2cfb9537f655b7ba97220b99c39ee2e162a7127225890"           // 3.6.6-0
	imageAPIServer = "registry.k8s.io/kube-apiserver@sha256:32abf8e4e2ae679b35c719a04902c2ae1a98a5b8648ac034a4672e39660f8a73" // v1.35.9
	imageKubectl   = "registry.k8s.io/kubectl@sha256:436cbaa8a019152063d638f412cf9d73ec29e56061529d28cbc231c6ab1b37a4"        // v1.35.9
)

// cluster is the run's Kubernetes API server: two containers on the installation's network and the keys made for them.
type cluster struct {
	cfg *config
	// etcd owns the network namespace, which the API server joins: etcd listens on the loopback of that namespace only,
	// so nothing else on the installation's network can read or write it.
	etcd, apiserver, kubectlBox string

	url    string // https://127.0.0.1:<published port>
	caFile string // the CA of the API server's certificate
	admin  *http.Client
	plain  *http.Client // trusts the CA and presents no certificate
}

func newCluster(cfg *config) *cluster {
	p := cfg.project + "-kube-"
	return &cluster{cfg: cfg, etcd: p + "etcd", apiserver: p + "apiserver", kubectlBox: p + "kubectl"}
}

func docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // the arguments are built here
	cmd.WaitDelay = 5 * time.Second
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, cut(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// remove removes the containers this run made, with their anonymous volumes. It runs also after Ctrl-C, so it takes no
// context of the run.
func (c *cluster) remove() {
	for _, name := range []string{c.apiserver, c.etcd, c.kubectlBox} {
		_ = exec.Command("docker", "rm", "-f", "-v", name).Run() //nolint:gosec // a name made here
	}
}

// diagnose prints the end of the API server's log after a failure. The API server logs no token.
func (c *cluster) diagnose() {
	out, err := exec.Command("docker", "logs", "--tail", "25", c.apiserver).CombinedOutput() //nolint:gosec // a name made here
	if err == nil {
		fmt.Fprintf(os.Stderr, "the end of the API server's log:\n%s\n", out)
	}
}

// forwarder returns the address of the installation's forwarder on the project's network, after checking that it serves
// the issuer's host on port 443 there. Another installation's forwarder is the address of SLUIS_E2E_FRONT: the API server
// asks for the issuer's URL, so it must serve port 443.
func (c *cluster) forwarder(ctx context.Context) (string, error) {
	if remote {
		ip, port, err := net.SplitHostPort(c.cfg.front)
		if err != nil || net.ParseIP(ip) == nil || port != "443" {
			return "", errors.New("SLUIS_E2E_FRONT is not an IP address and port 443")
		}
		return ip, nil
	}
	id, err := docker(ctx, "ps", "-q", "--filter", "label=com.docker.compose.project="+c.cfg.project,
		"--filter", "label=com.docker.compose.service=forwarder")
	if err != nil {
		return "", err
	}
	if id == "" || strings.Contains(id, "\n") {
		return "", fmt.Errorf("the project %s has no one running forwarder; run `just local-up` first", c.cfg.project)
	}
	if _, err := docker(ctx, "exec", id, "wget", "-q", "--no-check-certificate", "-O", "/dev/null", issuer+"/healthz"); err != nil {
		return "", fmt.Errorf("the forwarder does not serve %s on port 443 (deploy/local/Caddyfile; run `just local-up` again): %w", host, err)
	}
	ip, err := docker(ctx, "inspect", "-f", `{{(index .NetworkSettings.Networks "`+c.cfg.project+`_default").IPAddress}}`, id)
	if err != nil {
		return "", err
	}
	if net.ParseIP(ip) == nil {
		return "", errors.New("the forwarder has no address on the project's network")
	}
	return ip, nil
}

// fetchKubectl takes the kubectl binary out of its pinned image into dir, so that no kubectl of the machine is used.
func (c *cluster) fetchKubectl(ctx context.Context, dir string) (string, error) {
	_ = exec.Command("docker", "rm", "-f", c.kubectlBox).Run() //nolint:gosec // a leftover of a run that was killed
	if _, err := docker(ctx, "create", "--name", c.kubectlBox, imageKubectl); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "kubectl")
	if _, err := docker(ctx, "cp", c.kubectlBox+":/bin/kubectl", path); err != nil {
		return "", err
	}
	_, err := docker(ctx, "rm", c.kubectlBox)
	return path, err
}

// material is the certificates and keys of a run.
type material struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return k, pemBlock("EC PRIVATE KEY", der), nil
}

func template(serial int64, name pkix.Name) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: name,
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
}

func newMaterial() (*material, error) {
	key, _, err := newKey()
	if err != nil {
		return nil, err
	}
	t := template(1, pkix.Name{CommonName: "kube smoke CA"})
	t.IsCA, t.BasicConstraintsValid, t.KeyUsage = true, true, x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &material{caCert: cert, caKey: key, caPEM: pemBlock("CERTIFICATE", der)}, nil
}

func (m *material) issue(t *x509.Certificate) (certPEM, keyPEM []byte, err error) {
	key, keyPEM, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, t, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return nil, nil, err
	}
	return pemBlock("CERTIFICATE", der), keyPEM, nil
}

// authenticationConfig is the API server's AuthenticationConfiguration (JSON, which is YAML): the issuer, the
// audience, the username from `sub` and the groups from `groups`. Both prefixes are empty, because RBAC binds the group
// names as the policy spells them (docs/integrations/kubernetes.md).
func authenticationConfig(issuerCA []byte) ([]byte, error) {
	return json.Marshal(map[string]any{
		"apiVersion": "apiserver.config.k8s.io/v1",
		"kind":       "AuthenticationConfiguration",
		"jwt": []any{map[string]any{
			"issuer": map[string]any{
				"url": issuer, "audiences": []string{kubeAudience}, "certificateAuthority": string(issuerCA),
			},
			"claimMappings": map[string]any{
				"username": map[string]any{"claim": "sub", "prefix": ""},
				"groups":   map[string]any{"claim": "groups", "prefix": ""},
			},
		}},
	})
}

// start makes the keys, starts etcd and the API server, and waits until the API server is ready.
func (c *cluster) start(ctx context.Context, work string) error {
	front, err := c.forwarder(ctx)
	if err != nil {
		return err
	}
	m, err := newMaterial()
	if err != nil {
		return err
	}
	serving := template(2, pkix.Name{CommonName: "kube-apiserver"})
	serving.IPAddresses, serving.ExtKeyUsage = []net.IP{net.IPv4(127, 0, 0, 1)}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	servingCert, servingKey, err := m.issue(serving)
	if err != nil {
		return err
	}
	// The administrator of the run, for the RBAC objects alone: anonymous access is off.
	admin := template(3, pkix.Name{CommonName: "kube-smoke-admin", Organization: []string{"system:masters"}})
	admin.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	adminCert, adminKey, err := m.issue(admin)
	if err != nil {
		return err
	}
	sa, saKey, err := newKey()
	if err != nil {
		return err
	}
	saPub, err := x509.MarshalPKIXPublicKey(&sa.PublicKey)
	if err != nil {
		return err
	}
	authn, err := authenticationConfig(c.cfg.caPEM)
	if err != nil {
		return err
	}
	// The directory is mounted into the container, whose user is not this one. The work directory above it is 0700, so
	// nobody else on the machine reaches the keys.
	dir := filepath.Join(work, "pki")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // see above
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // see above, whatever the umask
		return err
	}
	for name, content := range map[string][]byte{
		"ca.pem": m.caPEM, "serving.pem": servingCert, "serving.key": servingKey,
		"sa.key": saKey, "sa.pub": pemBlock("PUBLIC KEY", saPub), "authn.yaml": authn,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o644); err != nil { //nolint:gosec // see above
			return err
		}
		if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // see above, whatever the umask
			return err
		}
	}
	c.caFile = filepath.Join(dir, "ca.pem")

	c.remove() // leftovers of a run that was killed
	network := c.cfg.project + "_default"
	if remote {
		network = "bridge" // Docker's own: no project runs here
	}
	// The API server fetches discovery from the issuer's URL itself: the name is the forwarder, inside this network
	// namespace only. The API server's port is published on the loopback address of the machine, on a free port.
	if _, err := docker(ctx, "run", "-d", "--name", c.etcd, "--network", network, "--add-host", host+":"+front,
		"-p", "127.0.0.1::6443", imageEtcd, "etcd", "--data-dir", "/var/lib/etcd",
		"--listen-client-urls", "http://127.0.0.1:2379", "--advertise-client-urls", "http://127.0.0.1:2379",
		"--listen-peer-urls", "http://127.0.0.1:2380"); err != nil {
		return err
	}
	if _, err := docker(ctx, "run", "-d", "--name", c.apiserver, "--network", "container:"+c.etcd, "-v", dir+":/pki:ro",
		imageAPIServer, "kube-apiserver",
		"--etcd-servers=http://127.0.0.1:2379", "--secure-port=6443",
		"--tls-cert-file=/pki/serving.pem", "--tls-private-key-file=/pki/serving.key", "--client-ca-file=/pki/ca.pem",
		"--service-account-issuer=https://kubernetes.default.svc",
		"--service-account-key-file=/pki/sa.pub", "--service-account-signing-key-file=/pki/sa.key",
		"--anonymous-auth=false", "--authorization-mode=RBAC", "--authentication-config=/pki/authn.yaml"); err != nil {
		return err
	}
	published, err := docker(ctx, "port", c.etcd, "6443/tcp")
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(strings.SplitN(published, "\n", 2)[0])
	if err != nil {
		return fmt.Errorf("the published port %q: %w", published, err)
	}
	c.url = "https://127.0.0.1:" + port

	pool := x509.NewCertPool()
	pool.AddCert(m.caCert)
	pair, err := tls.X509KeyPair(adminCert, adminKey)
	if err != nil {
		return err
	}
	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs, MinVersion: tls.VersionTLS12},
		}}
	}
	c.admin, c.plain = client(pair), client()

	deadline := time.Now().Add(2 * time.Minute)
	for {
		status, _, err := c.call(ctx, c.admin, http.MethodGet, "/readyz", "", "")
		if err == nil && status == http.StatusOK {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("the API server is not ready after 2m (status %d)", status), err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// call sends one request to the API server and returns the status and the body.
func (c *cluster) call(ctx context.Context, hc *http.Client, method, path, bearer, body string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.url+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := hc.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	return res.StatusCode, string(b), nil
}

// bindRead lets the group list namespaces, and nothing else.
func (c *cluster) bindRead(ctx context.Context, group string) error {
	const name = "kube-smoke-namespaces"
	objects := []struct {
		path string
		body map[string]any
	}{
		{"/apis/rbac.authorization.k8s.io/v1/clusterroles", map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": name},
			"rules": []any{map[string]any{"apiGroups": []string{""}, "resources": []string{"namespaces"}, "verbs": []string{"get", "list"}}},
		}},
		{"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": name},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name},
			"subjects": []any{map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": group}},
		}},
	}
	for _, o := range objects {
		b, err := json.Marshal(o.body)
		if err != nil {
			return err
		}
		status, answer, err := c.call(ctx, c.admin, http.MethodPost, o.path, "", string(b))
		if err != nil {
			return err
		}
		if status != http.StatusCreated {
			return fmt.Errorf("%s answered %d: %s", o.path, status, cut(answer))
		}
	}
	return nil
}
