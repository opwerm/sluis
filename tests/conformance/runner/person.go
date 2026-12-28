package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"sluis.id/tools/harness/kclogin"
)

// The names the runner knows, none of them a real host: the installation's issuer, which the harness reaches through the
// forwarder's loopback port, and the suite's own address, which is the redirect of every client of the plans.
const suiteHost = "localhost.emobix.co.uk"

// issuerHost is SLUIS_E2E_HOST, another installation's name (tests/conformance/run.sh), else the local one's.
var issuerHost = cmp.Or(os.Getenv("SLUIS_E2E_HOST"), "sluis.dev.local.test")

// person is the one who signs in when a module asks for a visit: the harness's driver of the identity provider's forms (alice,
// with her password and her one-time code), in a browser that keeps its cookies for as long as the runner says. A module
// that must meet an installation that has never seen the browser asks for a stranger (forget); the others share one browser,
// as one person does who runs a plan, so the browser session of sluis answers the later modules, and the identity provider's
// own session answers what sluis sends on.
type person struct {
	hc    *http.Client // the browser's own client: the issuer by way of the forwarder, the suite by way of its port
	plain *http.Client // the same without cookies, for what the browser delivers to the suite
	drv   *kclogin.Driver
	creds kclogin.Credentials
	trace func(string)
}

// newPerson reads alice's secrets from the file the identity provider's start script made, inside this process; they go
// into the Credentials and nowhere else, and nothing the person does prints them.
func newPerson(caFile, secrets, forwarder, suiteAddr string, trace func(string)) (*person, error) {
	pem, err := os.ReadFile(caFile) //nolint:gosec // the harness CA, named by the caller
	if err != nil {
		return nil, fmt.Errorf("the harness CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the harness CA file holds no certificate")
	}
	sec, err := readSecrets(secrets, "ALICE_PASSWORD", "ALICE_TOTP_BASE32")
	if err != nil {
		return nil, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		if h, _, err := net.SplitHostPort(addr); err == nil {
			switch h {
			case issuerHost:
				addr = forwarder
			case suiteHost:
				addr = suiteAddr
			}
		}
		return d.DialContext(ctx, network, addr)
	}
	tr := &http.Transport{
		DialContext: dial,
		// The issuer is checked against the harness CA and its name. The suite's address is a container of this run behind a
		// certificate that its image made for itself, which no one could check against anything; it is the only name that is
		// not checked, and only a redirect lands there.
		DialTLSContext:  nil,
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.ServerName == suiteHost {
			return nil
		}
		opts := x509.VerifyOptions{DNSName: cs.ServerName, Roots: pool, Intermediates: x509.NewCertPool()}
		for _, c := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(opts)
		return err
	}
	// VerifyConnection runs after the standard check, which would fail the suite's certificate: so the standard check is
	// switched off, and VerifyConnection does both jobs.
	tr.TLSClientConfig.InsecureSkipVerify = true
	hc := &http.Client{Timeout: 60 * time.Second, Transport: tr}
	p := &person{hc: hc, plain: hc, trace: trace,
		creds: kclogin.Credentials{Username: "alice", Password: sec["ALICE_PASSWORD"], TOTPSecret: sec["ALICE_TOTP_BASE32"]}}
	p.drv = &kclogin.Driver{Client: hc, Stop: func(u *url.URL) bool { return u.Hostname() == suiteHost }, Trace: trace}
	return p, nil
}

// forget makes the browser a stranger to the installation: no cookie of the identity provider's remains, and none of sluis's,
// whose session cookie would admit the browser without the identity provider.
func (p *person) forget() {
	p.drv.ForgetCookies("127.0.0.1")
	p.drv.ForgetCookies(issuerHost)
}

// visit follows an address the suite asked a person to visit, signing in where the forms ask, and delivers the answer
// to the suite as the browser would: a request to the redirect, or the post of the form when the response mode is form_post.
// It returns what the person saw if it was not the redirect.
func (p *person) visit(ctx context.Context, target string) (seen string, err error) {
	back, err := p.drv.Authorize(ctx, target, p.creds)
	if err != nil {
		if pg := p.drv.Last; pg != nil && pg.Host != "" && pg.Status >= 400 {
			return fmt.Sprintf("%s answered %d: %s", pg.Host, pg.Status, title(pg.Body)), err
		}
		return "", err
	}
	var res *http.Response
	if posted := p.drv.Posted; posted != nil {
		res, err = p.plain.PostForm(back.String(), posted)
	} else {
		var req *http.Request
		if req, err = http.NewRequestWithContext(ctx, http.MethodGet, back.String(), http.NoBody); err != nil {
			return "", err
		}
		res, err = p.plain.Do(req)
	}
	if err != nil {
		return "", fmt.Errorf("the redirect to the suite: %w", err)
	}
	page, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	// The suite answers its redirect with a page whose script posts the URL fragment (the hash, "#" and what follows, or
	// nothing) to an address of its own, because a server never sees a fragment; the test goes on when that arrives. A browser
	// runs the script; the person does what it does.
	m := submitRE.FindSubmatch(page)
	if m == nil {
		return "", fmt.Errorf("the suite's answer to the redirect (status %d) names no address to post the fragment to", res.StatusCode)
	}
	hash := ""
	if back.Fragment != "" {
		hash = "#" + back.Fragment
	}
	var submit string
	if err := json.Unmarshal(m[1], &submit); err != nil || !strings.HasPrefix(submit, "https://"+suiteHost+":") {
		return "", errors.New("the address that the suite's page posts the fragment to is not one of the suite's own")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, submit, strings.NewReader(hash))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "text/plain")
	res, err = p.plain.Do(req)
	if err != nil {
		return "", fmt.Errorf("the fragment to the suite: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	if res.StatusCode/100 != 2 {
		return "", fmt.Errorf("the suite did not accept the fragment: status %d", res.StatusCode)
	}
	return "", nil
}

// isSignOut says whether an address the suite asks a person to visit is the installation's end-session endpoint, which
// answers with a page that asks the person first, and not with a sign-in.
func isSignOut(target string) bool {
	u, err := url.Parse(target)
	return err == nil && u.Scheme == "https" && u.Hostname() == issuerHost && u.Path == "/end_session"
}

// signOut follows a request to end the session as the person does in the same browser: it reads the page that asks
// ("signout"), presses "Sign out", and goes where the answer sends the browser. returned says whether that was the suite:
// sluis sends the person on only to a registered address, by a page that a browser follows by itself ("continue"). With no
// such address the person stays on the page "signed-out". Any other page, or an address that is not the suite's, is an
// error: nothing here is taken for a sign-out that was not one.
func (p *person) signOut(ctx context.Context, target string) (returned bool, err error) {
	hc := *p.hc
	hc.Jar = p.drv.Jar()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	asked, err := p.read(ctx, &hc, target, nil)
	if err != nil {
		return false, err
	}
	if m := marker(asked); m != "signout" {
		return false, fmt.Errorf("the end-session endpoint shows the page %q, not the one that asks the person", m)
	}
	csrf := csrfRE.FindSubmatch(asked)
	if csrf == nil {
		return false, errors.New("the page that asks the person has no form token")
	}
	answer, err := p.read(ctx, &hc, "https://"+issuerHost+"/signout",
		url.Values{"csrf": {html.UnescapeString(string(csrf[1]))}, "decision": {"sign_out"}})
	if err != nil {
		return false, err
	}
	switch m := marker(answer); m {
	case "signed-out":
		return false, nil
	case "continue":
	default:
		return false, fmt.Errorf("the answer to the sign-out is the page %q", m)
	}
	link := linkRE.FindSubmatch(answer)
	if link == nil {
		return false, errors.New("the page that sends the person on names no address")
	}
	back, err := url.Parse(html.UnescapeString(string(link[1])))
	if err != nil || back.Scheme != "https" || back.Hostname() != suiteHost {
		return false, errors.New("the sign-out sends the person to an address that is not the suite's")
	}
	if _, err := p.read(ctx, p.plain, back.String(), nil); err != nil {
		return false, fmt.Errorf("the return to the suite: %w", err)
	}
	return true, nil
}

// read asks for a page, or posts a form as the page of the same origin does, and returns its body. An answer other than 200
// is an error that carries the heading of the page and no address: the query of one holds an ID token.
func (p *person) read(ctx context.Context, hc *http.Client, target string, form url.Values) ([]byte, error) {
	method, body := http.MethodGet, io.Reader(http.NoBody)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, errors.New("not an address")
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	at := req.URL.Host + req.URL.Path
	res, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s %s: %w", method, at, err)
	}
	defer func() { _ = res.Body.Close() }()
	page, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, at, err)
	}
	if p.trace != nil {
		p.trace(fmt.Sprintf("%s %s %d %q", method, at, res.StatusCode, marker(page)))
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s answered %d: %s", method, at, res.StatusCode, title(page))
	}
	return page, nil
}

var (
	// markerRE is the name that every page of sluis has for a program that reads it.
	markerRE = regexp.MustCompile(`\sdata-sluis-page="([a-z0-9-]+)"`)
	csrfRE   = regexp.MustCompile(`\sname="csrf" value="([^"]+)"`)
	linkRE   = regexp.MustCompile(`<a href="([^"]+)"`)
)

// marker is the name of a page of sluis, empty for another page.
func marker(page []byte) string {
	if m := markerRE.FindSubmatch(page); m != nil {
		return string(m[1])
	}
	return ""
}

// submitRE finds the address that the suite's page posts the fragment to: xhr.open('POST', "<address>", true), with the
// address as a JavaScript string literal, in which the page escapes the slashes.
var submitRE = regexp.MustCompile(`xhr\.open\('POST',\s*("(?:[^"\\]|\\.)*")`)

// title is the heading of a page, for a note: the first line of text between the first pair of h1 tags, else the title tag.
func title(page []byte) string {
	s := string(page)
	for _, tag := range []string{"h1", "title"} {
		if i := strings.Index(s, "<"+tag+">"); i >= 0 {
			if j := strings.Index(s[i:], "</"+tag+">"); j > 0 {
				return strings.TrimSpace(s[i+len(tag)+2 : i+j])
			}
		}
	}
	return "(no heading)"
}

// readSecrets reads the named variables from the secrets file inside this process. A missing name is reported by name only.
func readSecrets(path string, names ...string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // the harness's secrets file, named by the caller
	if err != nil {
		return nil, fmt.Errorf("the secrets file: %w", err)
	}
	defer func() { _ = f.Close() }()
	all := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
			all[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	out := map[string]string{}
	for _, n := range names {
		v, ok := all[n]
		if !ok || v == "" {
			return nil, fmt.Errorf("the secrets file has no %s", n)
		}
		out[n] = v
	}
	return out, nil
}
