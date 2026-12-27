// Package kclogin drives the browser sign-in of the test identity provider (Keycloak, docs/runtimes/local.md,
// "Sign-in") without a browser: it follows the redirects of an authorization request by hand, fills in the user name
// and password form and the one-time-password form, and computes the code from the user's secret (RFC 6238). It is a
// test harness, never part of a product binary, and it holds no secret of its own: the caller passes them in.
//
// It stops at the first redirect whose target the caller owns (`Stop`), usually the loopback redirect of the command-line
// tool, and returns that request's URL, so the caller can hand it to the tool exactly as a browser would.
package kclogin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 sets HMAC-SHA1 as the default of TOTP, and the identity provider's authenticators use it
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Credentials are what the identity provider asks of a user.
type Credentials struct {
	Username, Password string
	// TOTPSecret is the key of the authenticator, in base32 as an authenticator app takes it (RFC 4648 section 6).
	TOTPSecret string
}

// Driver signs a user in at the identity provider.
type Driver struct {
	// Client sends the requests. Its jar is replaced by the driver's; its CheckRedirect is replaced too.
	Client *http.Client
	// Stop says whether a redirect target is the end of the sign-in: the request is not sent, and its URL is returned.
	Stop func(*url.URL) bool
	// Trace, if set, is told each hop as "METHOD host/path status [names of the query parameters]": no value, no body,
	// no cookie.
	Trace func(string)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Sleep waits; nil means time.Sleep honouring ctx. Tests replace it.
	Sleep func(context.Context, time.Duration) error

	// Posted is what the last Authorize ended with when the end of the sign-in was an auto-submitting form (the form_post
	// response mode) and not a redirect: the hidden fields a browser would post to the URL Authorize returned, which is the
	// form's action. It is nil after a redirect.
	Posted url.Values

	// Last is the last page the driver read, with the host that sent it and its status: what the driver was looking at when
	// Authorize ended, so a caller that got an error can tell a page of the relying party's own, such as an error page the
	// authorization server shows, from a failure of the network. It is nil when no page was read.
	Last *Page

	// Asked says whether the last Authorize met a form that asks for the password: the person was asked to sign in, and not
	// answered silently by a session the identity provider already had.
	Asked bool

	jar *jar

	mu       sync.Mutex
	lastStep int64 // the step of the last code this driver made
}

// Page is a page the driver read. Body is the first mebibyte of it.
type Page struct {
	Host   string
	Status int
	Body   []byte
}

// maxHops bounds the redirects and forms of one sign-in.
const maxHops = 20

var (
	// An attribute starts after white space: a word boundary would take `data-sluis-action` for `action` too.
	formRE   = regexp.MustCompile(`(?is)<form\b[^>]*?\saction="([^"]+)"`)
	hiddenRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrRE   = regexp.MustCompile(`(?is)\s(type|name|value)\s*=\s*"([^"]*)"`)
	// upstreamRE is the link of sluis's passkey page to the identity provider.
	upstreamRE = regexp.MustCompile(`(?is)<a\b[^>]*\bhref="([^"]+)"[^>]*\bdata-sluis-action="upstream"`)
	errRE      = regexp.MustCompile(`(?is)kc-feedback-text[^>]*>([^<]*)`)
)

// Authorize follows authURL until a redirect reaches Stop, signing in with c where the identity provider asks. It
// returns the URL of the redirect that Stop accepted; or, when the sign-in ends in a page whose form posts to such a URL
// (the form_post response mode), that URL, with the form's fields in Posted. A cookie jar lives as long as the Driver, so a second call is a
// second visit of the same browser: the identity provider's own session answers it without a form.
func (d *Driver) Authorize(ctx context.Context, authURL string, c Credentials) (*url.URL, error) {
	if d.Client == nil || d.Stop == nil {
		return nil, errors.New("kclogin: a Client and a Stop are required")
	}
	d.Posted = nil
	d.Last = nil
	d.Asked = false
	if d.jar == nil {
		d.jar = &jar{m: map[string]map[string]string{}}
	}
	hc := *d.Client
	hc.Jar = d.jar
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	next, method, form := authURL, http.MethodGet, url.Values(nil)
	for range maxHops {
		u, err := url.Parse(next)
		if err != nil {
			return nil, fmt.Errorf("kclogin: a redirect that is not a URL")
		}
		if d.Stop(u) {
			return u, nil
		}
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, next, body)
		if err != nil {
			return nil, err
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("kclogin: %s %s: %w", method, u.Host, err)
		}
		page, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
		d.Last = &Page{Host: u.Host, Status: res.StatusCode, Body: page}
		if d.Trace != nil {
			names := make([]string, 0, len(u.Query()))
			for n := range u.Query() {
				names = append(names, n)
			}
			sort.Strings(names)
			d.Trace(fmt.Sprintf("%s %s%s %d %v", method, u.Host, u.Path, res.StatusCode, names))
		}

		if loc := res.Header.Get("Location"); res.StatusCode >= 300 && res.StatusCode < 400 && loc != "" {
			t, err := u.Parse(loc)
			if err != nil {
				return nil, errors.New("kclogin: a Location that is not a URL")
			}
			next, method, form = t.String(), http.MethodGet, nil
			continue
		}
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("kclogin: %s answered %d%s", u.Host, res.StatusCode, feedback(page))
		}
		// sluis's own page that offers a passkey (docs/decisions/0017, "Passkeys"), which a request whose acr_values name the
		// passkey level gets: this person has none in reach and takes the page's link to the identity provider.
		if bytes.Contains(page, []byte(`data-sluis-page="passkey-signin"`)) {
			link := upstreamRE.FindSubmatch(page)
			if link == nil {
				return nil, fmt.Errorf("kclogin: %s offers a passkey and no way to the identity provider", u.Host)
			}
			t, err := u.Parse(html.UnescapeString(string(link[1])))
			if err != nil {
				return nil, errors.New("kclogin: a link to the identity provider that is not a URL")
			}
			next, method, form = t.String(), http.MethodGet, nil
			continue
		}
		// A form of the identity provider: the user name and password, or the one-time password.
		action := formRE.FindSubmatch(page)
		if action == nil {
			return nil, fmt.Errorf("kclogin: %s answered a page that is not a form%s", u.Host, feedback(page))
		}
		target, err := u.Parse(html.UnescapeString(string(action[1])))
		if err != nil {
			return nil, errors.New("kclogin: a form action that is not a URL")
		}
		fields := hidden(page)
		if d.Stop(target) {
			// The answer of the form_post response mode: a page whose form a browser submits by itself, to the client.
			d.Posted = fields
			return target, nil
		}
		d.Asked = d.Asked || hasInput(page, "password")
		switch {
		case hasInput(page, "username"):
			fields.Set("username", c.Username)
			fields.Set("password", c.Password)
		case hasInput(page, "password"):
			// The re-authentication of a person the identity provider already knows (prompt=login, or a max_age that
			// the session is older than): the user name is kept, and only the password is asked again.
			fields.Set("password", c.Password)
		case hasInput(page, "otp"):
			code, err := d.code(ctx, c.TOTPSecret, feedback(page) != "")
			if err != nil {
				return nil, err
			}
			fields.Set("otp", code)
			fields.Set("login", "Sign In")
		default:
			return nil, fmt.Errorf("kclogin: a form that asks for something this driver cannot give%s", feedback(page))
		}
		next, method, form = target.String(), http.MethodPost, fields
	}
	return nil, errors.New("kclogin: too many redirects and forms")
}

// Jar is the cookie jar of the browser this driver is: a caller that goes on as the same browser, to a page the sign-in
// ended at, sends its requests with it.
func (d *Driver) Jar() http.CookieJar {
	if d.jar == nil {
		d.jar = &jar{m: map[string]map[string]string{}}
	}
	return d.jar
}

// ForgetCookies drops the cookies of one host from the driver's jar: the browser is a stranger to that host again, and a
// session it held there is gone. The one-time-password steps already used are kept, so the next code is a new one.
func (d *Driver) ForgetCookies(host string) {
	if d.jar == nil {
		return
	}
	d.jar.mu.Lock()
	defer d.jar.mu.Unlock()
	delete(d.jar.m, host)
}

// code is the one-time password to send. The identity provider takes a code once, so a second code for the same user
// is the one of the next 30 second step (RFC 6238 section 5.2: a validator accepts the codes of the steps next to the
// current one, to allow for clocks, and Keycloak's default policy looks one step ahead), sent at once. A code of a step
// further ahead is waited for. After a refusal (retry), the provider did not take that code, so the next try waits for
// the real step that follows the one it used.
func (d *Driver) code(ctx context.Context, secret string, retry bool) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(strings.ReplaceAll(secret, " ", ""), "=")))
	if err != nil || len(key) == 0 {
		return "", errors.New("kclogin: the TOTP secret is not base32")
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	t := now()
	step := t.Unix() / Period
	use := step
	if d.lastStep >= use {
		use = d.lastStep + 1
	}
	// A code of the current or the next step is sent at once; one further ahead waits until it is the next step. After a
	// refusal the provider may not look ahead, so the step to use must have begun.
	wait := time.Duration(0)
	if retry {
		wait = time.Duration(use*Period-t.Unix()) * time.Second
	} else if use > step+1 {
		wait = time.Duration((use-1)*Period-t.Unix()) * time.Second
	}
	if wait > 0 {
		sleep := d.Sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if err := sleep(ctx, wait); err != nil {
			return "", err
		}
	}
	d.lastStep = use
	return TOTP(key, time.Unix(use*Period, 0)), nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Period is the step of a TOTP in seconds (RFC 6238 section 4.1).
const Period = 30

// TOTP is the six-digit time-based one-time password of RFC 6238 with HMAC-SHA1 (the default of section 1.2), from the
// dynamic truncation of RFC 4226 section 5.3.
func TOTP(key []byte, t time.Time) string {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(t.Unix()/Period)) //nolint:gosec // a time after 1970
	m := hmac.New(sha1.New, key)
	m.Write(c[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// hasInput says whether the page has an input of that name.
func hasInput(page []byte, name string) bool {
	for _, in := range hiddenRE.FindAll(page, -1) {
		if attrs(in)["name"] == name {
			return true
		}
	}
	return false
}

// hidden returns the hidden inputs of the page's form: what a browser would send besides what the user typed.
func hidden(page []byte) url.Values {
	v := url.Values{}
	for _, in := range hiddenRE.FindAll(page, -1) {
		a := attrs(in)
		if strings.EqualFold(a["type"], "hidden") && a["name"] != "" {
			v.Set(a["name"], html.UnescapeString(a["value"]))
		}
	}
	return v
}

func attrs(tag []byte) map[string]string {
	out := map[string]string{}
	for _, m := range attrRE.FindAllSubmatch(tag, -1) {
		out[strings.ToLower(string(m[1]))] = string(m[2])
	}
	return out
}

// feedback is the identity provider's own message on a page, as " (message)", or "" when it has none. It is text the
// provider wrote about the form, never a value the user typed.
func feedback(page []byte) string {
	m := errRE.FindSubmatch(page)
	if m == nil {
		return ""
	}
	t := strings.TrimSpace(html.UnescapeString(string(m[1])))
	if t == "" {
		return ""
	}
	return " (" + t + ")"
}

// jar is the cookie jar of a browser that trusts the loopback: the identity provider's cookies are Secure, and the
// test reaches it over plain HTTP on 127.0.0.1, which a browser treats as a secure context and net/http's jar does not.
// It keys cookies by host, name and value only; path and expiry are not modelled, which a sign-in does not need.
type jar struct {
	mu sync.Mutex
	m  map[string]map[string]string
}

func (j *jar) SetCookies(u *url.URL, cs []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	h := u.Hostname()
	if j.m[h] == nil {
		j.m[h] = map[string]string{}
	}
	for _, c := range cs {
		if c.MaxAge < 0 || c.Value == "" {
			delete(j.m[h], c.Name)
			continue
		}
		j.m[h][c.Name] = c.Value
	}
}

func (j *jar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []*http.Cookie
	for n, v := range j.m[u.Hostname()] {
		out = append(out, &http.Cookie{Name: n, Value: v, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	return out
}
