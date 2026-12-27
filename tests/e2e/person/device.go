package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	userCodeRE = regexp.MustCompile(`^[A-Z]{4}-[A-Z]{4}$`)
	csrfRE     = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
)

// browse is one request of the person's browser to a page of sluis, with the cookies of the sign-ins it has done: a GET with
// no form, and otherwise a post as the page's own form makes it. It does not follow a redirect.
func (s *session) browse(ctx context.Context, target string, form url.Values) (*http.Response, string, error) {
	hc := *s.hc
	hc.Jar = s.driver.Jar()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	method, body := http.MethodGet, io.Reader(nil)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, "", err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res, string(b), err
}

// page opens a page of sluis that needs a signed-in browser: a redirect is the sign-in, which the identity provider's
// forms end back at the page.
func (s *session) page(ctx context.Context, target string) (string, error) {
	res, body, err := s.browse(ctx, target, nil)
	if err != nil {
		return "", err
	}
	if res.StatusCode == http.StatusFound {
		stop := s.driver.Stop
		s.driver.Stop = func(x *url.URL) bool { return x.String() == target }
		_, err := s.driver.Authorize(ctx, res.Header.Get("Location"), s.creds)
		s.driver.Stop = stop
		if err != nil {
			return "", err
		}
		if res, body, err = s.browse(ctx, target, nil); err != nil {
			return "", err
		}
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the page answered %d", res.StatusCode)
	}
	return body, nil
}

// submit posts the form of a page, with its token and fields, and holds the answer to its marker.
func (s *session) submit(ctx context.Context, shown, target string, fields url.Values, marker string) (string, error) {
	m := csrfRE.FindStringSubmatch(shown)
	if m == nil {
		return "", errors.New("the page has no form token")
	}
	fields.Set("csrf", html.UnescapeString(m[1]))
	res, body, err := s.browse(ctx, target, fields)
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `data-sluis-page="`+marker+`"`) {
		return "", fmt.Errorf("the post answered %d, not the page %s", res.StatusCode, marker)
	}
	return body, nil
}

// deviceLogin runs `sluis login --device`, and approves it on the page as the person: the address and the code that the CLI
// prints are all that passes between the two.
func (s *session) deviceLogin(ctx context.Context) error {
	cmd := s.cliCmd(ctx, "login", "--device", "--issuer", issuer)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	shown := make(chan [2]string, 1)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		sc := bufio.NewScanner(errPipe)
		var address string
		for sc.Scan() {
			switch l := sc.Text(); {
			case strings.HasPrefix(l, "https://"):
				address = l
			case userCodeRE.MatchString(l):
				shown <- [2]string{address, l}
			default:
				stderr.WriteString(l + "\n")
			}
		}
		close(shown)
	}()
	var address, code string
	select {
	case v := <-shown:
		address, code = v[0], v[1]
	case <-time.After(30 * time.Second):
	}
	if address == "" || code == "" {
		return errors.New("sluis login --device printed no address and code")
	}
	entry, err := s.page(ctx, address)
	if err != nil {
		return fmt.Errorf("the approval page: %w", err)
	}
	confirm, err := s.submit(ctx, entry, address, url.Values{"user_code": {code}}, "device-confirm")
	if err != nil {
		return err
	}
	if _, err := s.submit(ctx, confirm, address+"/decision", url.Values{"decision": {"approve"}}, "device-approved"); err != nil {
		return err
	}
	<-drained
	done = true
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("%w: %s", err, firstLine(stderr.String()))
	}
	fmt.Println("cli:           " + strings.TrimSpace(stdout.String()))
	return nil
}

// signOut signs the browser out as an application asks for it (OpenID Connect RP-Initiated Logout 1.0): the person confirms
// on sluis's page and is sent back with the state, and an address that the application did not register is never used. It
// holds the CLI's session, which the device login made in that browser session, to be over: the refresh token in the CLI's
// cache is refused.
func (s *session) signOut(ctx context.Context) error {
	files, _ := filepath.Glob(filepath.Join(s.home, "sluis", "tokens", "*.json"))
	if len(files) != 1 {
		return fmt.Errorf("the CLI's token cache holds %d files, want 1", len(files))
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		return err
	}
	var set struct {
		RefreshToken  string `json:"refresh_token"`
		TokenEndpoint string `json:"token_endpoint"`
	}
	if json.Unmarshal(b, &set) != nil || set.RefreshToken == "" {
		return errors.New("the CLI's token cache holds no refresh token")
	}
	ask := func(back string) (string, error) {
		q := url.Values{"client_id": {signInApp}, "post_logout_redirect_uri": {back}, "state": {"e2e-state"}, "unknown": {"1"}}
		page, err := s.page(ctx, issuer+"/end_session?"+q.Encode())
		if err != nil {
			return "", fmt.Errorf("the sign-out page: %w", err)
		}
		return page, nil
	}
	const back = "https://app.local.test/signed-out"
	page, err := ask(back + "/elsewhere")
	if err != nil {
		return err
	}
	stayed, err := s.submit(ctx, page, issuer+"/signout", url.Values{"decision": {"stay"}}, "signout-declined")
	if err != nil {
		return err
	}
	if strings.Contains(page+stayed, "elsewhere") {
		return errors.New("a page names an address that the application did not register")
	}
	if page, err = ask(back); err != nil {
		return err
	}
	done, err := s.submit(ctx, page, issuer+"/signout", url.Values{"decision": {"sign_out"}}, "continue")
	if err != nil {
		return err
	}
	if want := back + "?state=e2e-state"; !strings.Contains(html.UnescapeString(done), `href="`+want+`"`) {
		return errors.New("the page after the sign-out does not lead back to the application with its state")
	}
	st, body, err := s.post(ctx, set.TokenEndpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {set.RefreshToken}, "client_id": {cliID}})
	if err != nil {
		return err
	}
	if st != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		return fmt.Errorf("the refresh token answered %d after the sign-out of the browser, want 400 invalid_grant", st)
	}
	fmt.Println("the browser is signed out, and the device's refresh token is refused")
	return nil
}
