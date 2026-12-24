package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/opwerm/sluis/v2/tools/harness/kclogin"
)

// run is one run of the smoke: the CLI's home, the proxy to the forwarder, and the cluster.
type run struct {
	cfg     *config
	hc      *http.Client
	proxy   *proxy
	work    string // the temporary directory of the run, mode 0700
	home    string // HOME and XDG_CONFIG_HOME of the CLI and of kubectl
	kubectl string // the kubectl binary taken from its pinned image
	conf    string // the file `sluis kubeconfig` printed
	cluster *cluster

	subject string   // the sub of the k8s:local token
	groups  []string // its groups
}

func newRun(cfg *config) (*run, error) {
	px, err := startProxy(cfg.front())
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "kube-smoke-")
	if err != nil {
		px.close()
		return nil, err
	}
	home := filepath.Join(work, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		px.close()
		_ = os.RemoveAll(work)
		return nil, err
	}
	return &run{cfg: cfg, hc: cfg.httpClient(), proxy: px, work: work, home: home, cluster: newCluster(cfg)}, nil
}

func (r *run) close() {
	r.cluster.remove()
	r.proxy.close()
	_ = os.RemoveAll(r.work)
}

// env is the environment of a person's workstation: the harness CA, the proxy to the forwarder, a home of its own for
// the token cache, and the build's sluis on PATH, which is where the kubeconfig's command is looked for. No variable
// of the caller's own, KUBECONFIG among them, is passed on.
func (r *run) env(extra ...string) []string {
	return append([]string{
		"PATH=" + filepath.Dir(r.cfg.cli) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + r.home, "XDG_CONFIG_HOME=" + r.home, "SSL_CERT_FILE=" + r.cfg.caFile,
		"HTTPS_PROXY=" + r.proxy.url(), "NO_PROXY=127.0.0.1,localhost",
	}, extra...)
}

// output is the end of a command.
type output struct {
	code           int
	stdout, stderr string
}

func (r *run) command(ctx context.Context, name string, env []string, args ...string) (output, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // the CLI of this build, or kubectl of the pinned image
	cmd.Env, cmd.WaitDelay = env, 5*time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	o := output{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ctx.Err() == nil:
		o.code = ee.ExitCode()
	default:
		return o, err
	}
	return o, nil
}

// sluis runs the CLI and expects exit 0. The standard output is returned and never printed here: it may be a token.
func (r *run) sluis(ctx context.Context, args ...string) (string, error) {
	o, err := r.command(ctx, r.cfg.cli, r.env(), args...)
	if err != nil {
		return "", err
	}
	if o.code != 0 {
		return "", fmt.Errorf("sluis %s: exit %d: %s", args[0], o.code, cut(o.stderr))
	}
	return strings.TrimSpace(o.stdout), nil
}

func cut(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		return "..." + s[len(s)-2000:]
	}
	return s
}

// signIn runs `sluis login` and fills in the identity provider's forms for alice, where a browser and an authenticator
// would.
func (r *run) signIn(ctx context.Context) error {
	sec, err := secretsOf(r.cfg.secrets, "ALICE_PASSWORD", "ALICE_TOTP_BASE32")
	if err != nil {
		return err
	}
	driver := &kclogin.Driver{Client: r.hc, Stop: func(x *url.URL) bool { return x.Hostname() == "127.0.0.1" && x.Port() != "8180" }}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.cfg.cli, "login", "--issuer", issuer, "--no-browser", "--timeout", "2m") //nolint:gosec // the CLI of this build
	cmd.Env, cmd.WaitDelay = r.env(), 5*time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	urls := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(errPipe)
		sent := false
		for sc.Scan() {
			if l := sc.Text(); !sent && strings.HasPrefix(l, "https://") {
				urls <- l
				sent = true
			} else {
				stderr.WriteString(l + "\n")
			}
		}
		if !sent {
			close(urls)
		}
	}()
	fail := func(err error) error {
		_ = cmd.Process.Kill()
		<-done
		_ = cmd.Wait()
		return err
	}
	var authURL string
	select {
	case authURL = <-urls:
	case <-time.After(30 * time.Second):
		return fail(errors.New("sluis login printed no sign-in URL"))
	}
	if authURL == "" {
		return fail(fmt.Errorf("sluis login printed no sign-in URL: %s", cut(stderr.String())))
	}
	back, err := driver.Authorize(ctx, authURL, kclogin.Credentials{
		Username: "alice", Password: sec["ALICE_PASSWORD"], TOTPSecret: sec["ALICE_TOTP_BASE32"],
	})
	if err != nil {
		return fail(err)
	}
	res, err := r.hc.Get(back.String())
	if err != nil {
		return fail(errors.New("the CLI's loopback redirect did not answer")) // the URL holds the code
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	_ = res.Body.Close()
	<-done
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("sluis login: %w: %s", err, cut(stderr.String()))
	}
	fmt.Println(strings.TrimSpace(stdout.String()))
	return nil
}

// claims returns the claims of a compact JWS. The signature is never decoded or shown.
func claims(token string) (map[string]any, error) {
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return nil, errors.New("the token is not a compact JWS")
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return nil, errors.New("the token is not base64url")
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil, errors.New("the token is not JSON")
	}
	return m, nil
}

// cacheFile is the one file of the CLI's token cache.
func (r *run) cacheFile() (string, error) {
	files, _ := filepath.Glob(filepath.Join(r.home, "sluis", "tokens", "*.json"))
	if len(files) != 1 {
		return "", fmt.Errorf("the CLI's token cache holds %d files, want 1", len(files))
	}
	return files[0], nil
}

// endAccessToken makes the cached access token look ended and drops the exchanged tokens, so that the next command has
// to refresh with the single-use refresh token and exchange again. It returns the refresh token the cache holds now.
func (r *run) endAccessToken() (string, error) {
	path, err := r.cacheFile()
	if err != nil {
		return "", err
	}
	set, err := readCache(path)
	if err != nil {
		return "", err
	}
	set["expires_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	delete(set, "exchanged")
	b, err := json.Marshal(set)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return "", err
	}
	rt, _ := set["refresh_token"].(string)
	if rt == "" {
		return "", errors.New("the cache holds no refresh token")
	}
	return rt, nil
}

func readCache(path string) (map[string]any, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the cache file of this run
	if err != nil {
		return nil, err
	}
	var set map[string]any
	if json.Unmarshal(b, &set) != nil {
		return nil, errors.New("the token cache file is not JSON")
	}
	return set, nil
}
