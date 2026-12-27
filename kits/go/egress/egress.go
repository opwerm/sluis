// Package egress is the guard of the outbound calls of a Go actor: which URL may be called, and which address a name may
// resolve to. The check of the address runs on the address the dialer is about to connect to, after the name is resolved, so
// a name that answers one address to a check and another to the connection has nothing to gain.
//
// The default Policy is the strict one, for a URL that an outside party has a say in: it reaches public addresses only.
// A Policy with AllowPrivate is for a URL that only the operator's configuration names (a client's back-channel logout
// URI, ADR 0060): an installation at home has its applications on private addresses.
package egress

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// ErrRefused marks a refusal of the guard.
var ErrRefused = errors.New("egress refused")

// CheckURL accepts an https URL, or, in a development boundary only, an http URL on a loopback IP literal, 127.0.0.1
// or [::1] (decision D-11; RFC 8252 section 7.3 names the literals and section 8.3 advises against the name
// localhost). It is the floor in code: a development difference is configuration, checked here against the
// boundary's environment, and no flag turns it off. The trust roots are the system's.
func CheckURL(raw string, development bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return nil, errors.New("not an absolute URL without credentials or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !development {
			return nil, errors.New("an http URL is accepted only in a development boundary")
		}
		// The two literals of RFC 8252 section 7.3 and ADR 0011 (REQ-SEC-037), as store@'s floor takes them: not
		// another address of 127.0.0.0/8 and not ::ffff:127.0.0.1, which a loopback test on the address would let by.
		if h := u.Hostname(); h != "127.0.0.1" && h != "::1" {
			return nil, errors.New("an http URL is accepted only on a loopback IP literal")
		}
	default:
		return nil, errors.New("not an https URL")
	}
	return u, nil
}

// Policy says which resolved addresses a call may connect to.
type Policy struct {
	// Development is a development boundary: loopback is reachable.
	Development bool
	// AllowPrivate reaches private and shared address space (RFC 1918, RFC 4193, RFC 6598, RFC 2544). Link-local,
	// multicast, unspecified and broadcast addresses and the metadata services of clouds stay refused.
	AllowPrivate bool
}

var (
	// cgnat is 100.64.0.0/10 (RFC 6598), which IsPrivate does not cover.
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	// benchmark is 198.18.0.0/15 (RFC 2544).
	benchmark = netip.MustParsePrefix("198.18.0.0/15")
	// thisNetwork is 0.0.0.0/8 (RFC 791): "this host on this network".
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	// nat64 is the well-known prefix of RFC 6052: its last four bytes are an IPv4 address.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")

	// metadata are the metadata and credential services of clouds that are not link-local addresses, so that AllowPrivate
	// would otherwise reach them.
	metadata = []netip.Addr{
		netip.MustParseAddr("fd00:ec2::254"),   // AWS instance metadata over IPv6
		netip.MustParseAddr("fd00:ec2::23"),    // AWS pod identity over IPv6
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud instance metadata
	}
)

// Blocked says whether a resolved address is outside what the policy may reach.
func (p Policy) Blocked(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	switch {
	case ip.IsLoopback():
		return !p.Development
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(), ip.IsInterfaceLocalMulticast(), ip.IsMulticast(),
		ip.IsUnspecified(), thisNetwork.Contains(ip), ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return true
	}
	if !p.AllowPrivate {
		return ip.IsPrivate() || cgnat.Contains(ip) || benchmark.Contains(ip)
	}
	for _, m := range metadata {
		if ip.WithZone("") == m {
			return true
		}
	}
	return false
}

// Control is the Control hook of a net.Dialer: it refuses a connection to a blocked address before it is made.
func (p Policy) Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrRefused
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || p.Blocked(ip) {
		return ErrRefused
	}
	return nil
}

// Dialer is a net.Dialer that checks every address it connects to.
func (p Policy) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: p.Control}
}
