package resource

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// ErrOrigin is the error of a request for another origin than the one of the transport. Nothing was sent.
var ErrOrigin = errors.New("resource: the request is not for the origin of this transport")

// Transport is an [http.RoundTripper] for one origin, "https://host" or "https://host:port": it sets the Authorization
// header to the token of the source, for the caller of the request's context, and hands the request to base. A request
// for any other origin, a redirect included, is refused with [ErrOrigin] before anything is sent. The request it is
// given is not changed. A nil base is a transport of the exchanger's own.
func (s *Source) Transport(origin string, base http.RoundTripper) (http.RoundTripper, error) {
	u, err := checkURL("the origin", origin, s.x.issuer.loopback)
	if err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("resource: the origin has a path")
	}
	if base == nil {
		base = s.x.own
	}
	return &transport{source: s, origin: originOf(u), base: base}, nil
}

type transport struct {
	source *Source
	origin string
	base   http.RoundTripper
}

// Format prints the transport as its origin, whatever the verb.
func (t *transport) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "resource.Transport(%s)", t.origin)
}

// sameOrigin says whether a request goes to the origin, by its URL and by its Host.
func (t *transport) sameOrigin(r *http.Request) bool {
	if r.URL == nil || r.URL.Opaque != "" || r.URL.User != nil || originOf(r.URL) != t.origin {
		return false
	}
	return r.Host == "" || originOf(&url.URL{Scheme: r.URL.Scheme, Host: r.Host}) == t.origin
}

// RoundTrip sends the request with the caller's exchanged token.
func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	refuse := func(err error) (*http.Response, error) {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	if !t.sameOrigin(r) {
		return refuse(ErrOrigin)
	}
	token, err := t.source.Token(r.Context())
	if err != nil {
		return refuse(err)
	}
	out := r.Clone(r.Context())
	if out.Header == nil {
		out.Header = http.Header{}
	}
	out.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(out)
}
