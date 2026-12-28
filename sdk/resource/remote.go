package resource

// What both halves of the package ask sluis: the discovery document, and every request with its limits.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// maxAnswer is the most bytes of an answer of sluis that are read. A longer answer is no answer.
	maxAnswer = 64 << 10
	// answerWait is the longest one request to sluis takes, its body included.
	answerWait = 10 * time.Second

	discoveryPath = "/.well-known/openid-configuration"
)

// issuerClient makes the requests to one issuer.
type issuerClient struct {
	issuer   string
	origin   string
	loopback bool
	http     *http.Client
	own      *http.Transport // the transport that this package made and closes, or nil
}

// newIssuerClient checks the issuer and builds the HTTP client: the given one, or one of its own, that follows no
// redirect and keeps no cookie. The given client is not changed.
func newIssuerClient(issuer string, given *http.Client, loopback bool) (*issuerClient, error) {
	u, err := checkURL("Issuer", issuer, loopback)
	if err != nil {
		return nil, err
	}
	c := &issuerClient{issuer: issuer, origin: originOf(u), loopback: loopback}
	hc := http.Client{}
	if given != nil {
		hc = *given
	}
	if hc.Transport == nil {
		c.own = newTransport()
		hc.Transport = c.own
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	hc.Jar = nil
	c.http = &hc
	return c, nil
}

func newTransport() *http.Transport {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		return t.Clone()
	}
	return &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: answerWait, IdleConnTimeout: 90 * time.Second}
}

func (c *issuerClient) close() {
	if c.own != nil {
		c.own.CloseIdleConnections()
	}
}

// do sends one request and reads the whole answer, within the limits of size and time.
func (c *issuerClient) do(ctx context.Context, wait time.Duration, method, target string, form url.Values) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(b) > maxAnswer {
		return 0, nil, nil, errors.New("the answer is too long")
	}
	return res.StatusCode, res.Header, b, nil
}

// discovered is what this package reads of the discovery document.
type discovered struct {
	jwks, token string
}

// discover reads the discovery document. Its issuer must be the configured one, and an address that is used must be on
// the issuer's own origin.
func (c *issuerClient) discover(ctx context.Context, wait time.Duration) (discovered, error) {
	var d discovered
	status, _, b, err := c.do(ctx, wait, http.MethodGet, strings.TrimSuffix(c.issuer, "/")+discoveryPath, nil)
	if err != nil {
		return d, fmt.Errorf("discovery: %w", err)
	}
	if status != http.StatusOK {
		return d, fmt.Errorf("discovery answered %d", status)
	}
	m, ok := object(b)
	if !ok {
		return d, errors.New("discovery is not a JSON object")
	}
	if iss, _ := text(m, "issuer"); iss != c.issuer {
		return d, errors.New("discovery names another issuer")
	}
	d.jwks, _ = text(m, "jwks_uri")
	d.token, _ = text(m, "token_endpoint")
	return d, nil
}

// onIssuer says whether an address is on the issuer's origin, with no user information and no fragment.
func (c *issuerClient) onIssuer(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Opaque == "" && u.User == nil && u.Fragment == "" && originOf(u) == c.origin
}

// originOf is the scheme, host and port of a URL, in one form.
func originOf(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// checkURL holds that a configured address is an absolute https URL, or with loopback an http URL on 127.0.0.1 or
// [::1], with a host and no user information, query or fragment.
func checkURL(field, raw string, loopback bool) (*url.URL, error) {
	bad := func(why string) (*url.URL, error) { return nil, fmt.Errorf("resource: %s %s", field, why) }
	if raw == "" {
		return bad("is empty")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] >= 0x7f || strings.IndexByte("\"\\<>{}`^|", raw[i]) >= 0 {
			return bad("holds a character that an address does not have")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" {
		return bad("is not an absolute URL with a host")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"):
	default:
		return bad("must use https")
	}
	if u.User != nil {
		return bad("must hold no user information")
	}
	if strings.ContainsAny(raw, "?#") {
		return bad("must have no query and no fragment")
	}
	return u, nil
}

// object reads one JSON object and nothing after it. A member that stands twice is refused, so that two readers cannot
// read two things.
func object(b []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(b) || !json.Valid(b) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		name, ok := t.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, twice := m[name]; twice {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		m[name] = v
	}
	return m, true
}

// text is a member that is a JSON string.
func text(m map[string]json.RawMessage, name string) (string, bool) {
	v := m[name]
	if len(v) == 0 || v[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", false
	}
	return s, true
}
