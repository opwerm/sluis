package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/opwerm/sluis/v2/kits/go/cli"
)

// defaultClientID is the client the CLI signs in as unless --client-id names another. The installation declares the
// client (an InstallationClient, ADR 0021); until the CLI reads that declaration, the flag names it.
const defaultClientID = "sluis-cli"

// browserTimeout is how long a sign-in waits for the browser unless --timeout says otherwise.
const browserTimeout = 5 * time.Minute

type loginFlags struct {
	issuer, clientID string
	noBrowser        bool
	device           bool
	secretFd         int
	timeout          time.Duration
}

func (f *loginFlags) add(fs *flag.FlagSet) {
	fs.StringVar(&f.issuer, "issuer", "", "the issuer URL; from the cache when signed in before")
	fs.StringVar(&f.clientID, "client-id", defaultClientID, "the client the CLI signs in as")
	fs.BoolVar(&f.noBrowser, "no-browser", false, "print the sign-in URL and do not open a browser")
	fs.IntVar(&f.secretFd, "secret-fd", -1, "read the client secret from this descriptor, for an issuer that registers the CLI as a confidential client")
	fs.BoolVar(&f.device, "device", false, "sign in without a browser on this machine: print an address and a code (RFC 8628)")
	fs.DurationVar(&f.timeout, "timeout", 0, "how long to wait; by default 5m for the browser, and with --device as long as the code lives")
}

// readSecret reads the client secret from the descriptor, or returns "" when none is named.
func (a *app) readSecret(fd int) (string, error) {
	if fd < 0 {
		return "", nil
	}
	r := a.secretFd(fd)
	if r == nil {
		return "", cli.Usage(errors.New("--secret-fd: not an open descriptor"))
	}
	b, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return "", fmt.Errorf("--secret-fd: %w", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func (a *app) loginCommand() command {
	var f loginFlags
	return command{
		name:  "login",
		flags: f.add,
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) > 0 {
				return cli.Usage(errors.New("login takes no argument"))
			}
			return a.login(ctx, f, res)
		},
	}
}

// login signs in by the browser on this machine, or with --device by a browser anywhere (device.go).
func (a *app) login(ctx context.Context, f loginFlags, res *result) error {
	issuer := f.issuer
	if issuer == "" {
		_, s, err := a.loadSet("")
		if err != nil {
			return err
		}
		issuer = s.Issuer
	}
	secret, err := a.readSecret(f.secretFd)
	if err != nil {
		return err
	}
	dir, err := a.cacheDir()
	if err != nil {
		return err
	}
	prov, err := discover(ctx, a.hc, issuer)
	if err != nil {
		return err
	}
	c := &client{hc: a.hc, id: f.clientID, secret: secret, endpoint: prov.TokenEndpoint}
	if f.device {
		if prov.DeviceAuthorizationEndpoint == "" {
			return refused("login.device_not_served")
		}
		tr, err := a.deviceTokens(ctx, prov, c, f.timeout)
		if err != nil {
			return err
		}
		// A device sign-in sends no authorization request, so its identity token has no nonce (RFC 8628 section 3.5).
		return a.keepSignIn(ctx, dir, prov, f.clientID, tr, "", res)
	}
	return a.loginByBrowser(ctx, f, dir, prov, c, res)
}

// loginByBrowser is the authorization code flow with PKCE S256 and a loopback redirect (RFC 6749 section 4.1; RFC 7636;
// RFC 8252 section 7.3).
func (a *app) loginByBrowser(ctx context.Context, f loginFlags, dir string, prov *provider, c *client, res *result) error {
	k, err := newPKCE()
	if err != nil {
		return err
	}
	state, err := randomString(24)
	if err != nil {
		return err
	}
	nonce, err := randomString(24)
	if err != nil {
		return err
	}

	// RFC 8252 section 7.3: a loopback redirect on the IP literal, with a port the operating system picks.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("loopback listener: %w", err)
	}
	redirect := fmt.Sprintf("http://%s/callback", ln.Addr().String())
	cb := make(chan callback, 1)
	srv := &http.Server{Handler: callbackHandler(state, cb), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	target, err := authURL(prov, f.clientID, redirect, state, nonce, k)
	if err != nil {
		return err
	}
	opened := false
	if !f.noBrowser {
		opened = a.openBrowser(target) == nil
	}
	if !opened {
		_, _ = fmt.Fprintf(a.stderr, "Open this URL in a browser to sign in:\n%s\n", target)
	}

	timeout := f.timeout
	if timeout == 0 {
		timeout = browserTimeout
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var got callback
	select {
	case got = <-cb:
	case <-wait.Done():
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("timed out waiting for the browser")
	}
	if got.errCode != "" {
		return refused("login." + got.errCode)
	}

	tr, err := c.post(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {got.code},
		"redirect_uri":  {redirect},
		"code_verifier": {k.verifier},
	})
	if err != nil {
		return tokenError(err, "login.token")
	}
	return a.keepSignIn(ctx, dir, prov, f.clientID, tr, nonce, res)
}

// keepSignIn verifies the identity token of a sign-in and writes its tokens to the cache: the one way both sign-ins end.
func (a *app) keepSignIn(ctx context.Context, dir string, prov *provider, clientID string, tr *tokenResponse, nonce string, res *result) error {
	issuer := prov.Issuer
	if tr.IDToken == "" {
		return refused("login.id_token")
	}
	sub, err := verifyIDToken(ctx, a.hc, prov.JWKSURI, tr.IDToken, issuer, clientID, nonce, a.now())
	if err != nil {
		return err
	}
	set := &tokenSet{
		Issuer:        issuer,
		ClientID:      clientID,
		TokenEndpoint: prov.TokenEndpoint,
		Subject:       sub,
		AccessToken:   tr.AccessToken,
		RefreshToken:  tr.RefreshToken,
		ExpiresAt:     a.now().Add(time.Duration(tr.ExpiresIn) * time.Second).UTC(),
	}
	// The lock is taken for the write alone, not while the person is at the browser.
	unlock, err := a.lockSignIn(ctx, cacheFile(dir, issuer))
	if err != nil {
		return err
	}
	defer unlock()
	if err := writeSet(dir, set); err != nil {
		return fmt.Errorf("token cache: %w", err)
	}
	res.Login = &loginOut{Issuer: issuer, ClientID: clientID, Subject: sub, ExpiresAt: set.ExpiresAt.Format(time.RFC3339)}
	res.Text = fmt.Sprintf("signed in at %s as %s; the access token is valid until %s", issuer, sub, res.Login.ExpiresAt)
	return nil
}

// tokenError maps an error of the token endpoint: a refusal of the issuer is exit 3, anything else exit 1. The
// reason never carries the issuer's error code, so an unknown and a refused audience look the same.
func tokenError(err error, reason string) error {
	var oe *oauthError
	if errors.As(err, &oe) && oe.status >= 400 && oe.status < 500 {
		return refused(reason)
	}
	return err
}

// callback is what the browser brought back to the loopback redirect.
type callback struct{ code, errCode string }

// callbackHandler takes the first request to /callback that carries the state, and ignores the rest (RFC 6749
// section 10.12: a redirect without the expected state is not ours).
func callbackHandler(state string, out chan<- callback) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "unexpected state", http.StatusBadRequest)
			return
		}
		cb := callback{code: q.Get("code")}
		if e := q.Get("error"); e != "" {
			cb.errCode = "error"
			if validErrorCode(e) {
				cb.errCode = e
			}
		} else if cb.code == "" {
			http.Error(w, "no code", http.StatusBadRequest)
			return
		}
		select {
		case out <- cb:
		default:
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if cb.errCode != "" {
			_, _ = io.WriteString(w, "Sign-in was not completed. You can close this window.\n")
			return
		}
		_, _ = io.WriteString(w, "Signed in to sluis. You can close this window.\n")
	})
	return mux
}
