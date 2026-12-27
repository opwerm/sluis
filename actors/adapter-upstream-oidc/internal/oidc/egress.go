package oidc

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"sluis.id/kits/go/egress"
)

// blockedError marks a refusal of the egress policy.
type blockedError struct{ why string }

func (e *blockedError) Error() string { return "egress refused: " + e.why }

// CheckURL is the floor of the URLs the adapter calls (kits/go/egress).
func CheckURL(raw string, development bool) (*url.URL, error) {
	return egress.CheckURL(raw, development)
}

// Authority is the host and port of a URL, with the default port of its scheme made explicit, in lower case. An
// Upstream declares one authority (its issuer's), and every call of the adapter for it must go there.
func Authority(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return strings.ToLower(net.JoinHostPort(u.Hostname(), port))
}

// blockedAddress says whether a resolved address is outside what the adapter may reach: the strict policy of the kit
// (REQ-FED-008).
func blockedAddress(ip netip.Addr, development bool) bool {
	return egress.Policy{Development: development}.Blocked(ip)
}

// newHTTPClient returns a client whose dialer checks the address after the name is resolved, on every connection
// attempt, and that does not follow a redirect (it would carry a body, or a code, elsewhere) and does not read the
// proxy variables of the environment.
func newHTTPClient(development bool) *http.Client {
	policy := egress.Policy{Development: development}
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if policy.Control(network, address, c) != nil {
				return &blockedError{"address"}
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           d.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       60 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
