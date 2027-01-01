//go:build sluis_test

package programsd

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
)

// quietConn is a connection of which only the address and the end count.
type quietConn struct {
	net.Conn
	from   *net.TCPAddr
	closed atomic.Bool
}

func (c *quietConn) RemoteAddr() net.Addr { return c.from }
func (c *quietConn) Close() error {
	c.closed.Store(true)
	return nil
}

// caller gives a new connection of the host 192.0.2.<n>.
func caller(n byte, port uint16) *quietConn {
	return &quietConn{from: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, n}), port))}
}

// verifies: REQ-KEYS-372
//
// No more than connectionsInAll connections have a place, and no more than connectionsOfOne of one address. A connection that
// finds none is closed, and a place comes back once.
func TestNoMoreThanSoManyConnectionsHaveAPlace(t *testing.T) {
	c := newConnections()
	take := func(n byte, port uint16) (*quietConn, *counted, string) {
		q := caller(n, port)
		in := c.add(q)
		return q, in, c.accept(in.name)
	}
	var first *counted
	for n := range byte(2) {
		for i := range uint16(connectionsOfOne) {
			_, in, over := take(n, 1000+i)
			if over != "" {
				t.Fatalf("connection %d of address %d is over %q", i, n, over)
			}
			if first == nil {
				first = in
			}
		}
	}
	if q, _, over := take(0, 1); over != "source" || !q.closed.Load() {
		t.Errorf("one more of a full address: %q, closed: %t", over, q.closed.Load())
	}
	if q, _, over := take(2, 1); over != "all" || !q.closed.Load() {
		t.Errorf("one more of all: %q, closed: %t", over, q.closed.Load())
	}
	if over := c.accept(first.name); over != "" {
		t.Errorf("a second call on a connection with a place: %q", over)
	}
	_ = first.Close()
	_ = first.Close()
	if _, _, over := take(2, 2); over != "" {
		t.Errorf("no place came back: %q", over)
	}
	if _, _, over := take(2, 3); over != "all" {
		t.Errorf("two places came back: %q", over)
	}
	if c.placed != connectionsInAll || len(c.open) != connectionsInAll {
		t.Errorf("%d places, %d open", c.placed, len(c.open))
	}
	for _, o := range c.open {
		_ = o.Close()
	}
	if c.placed != 0 || len(c.open) != 0 || len(c.ofOne) != 0 {
		t.Errorf("after the last one: %d places, %d open, %d addresses", c.placed, len(c.open), len(c.ofOne))
	}
}

// A connection without a call has no place. The port of a caller that went without a word is used again: the new connection takes
// over from the old one.
func TestAPortOfACallerComesBack(t *testing.T) {
	c := newConnections()
	before := c.add(caller(1, 1))
	if c.placed != 0 {
		t.Errorf("%d places", c.placed)
	}
	c.accept(before.name)
	now := c.add(caller(1, 1))
	c.accept(now.name)
	_ = before.Close()
	if c.placed != 1 || len(c.open) != 1 {
		t.Errorf("%d places, %d open", c.placed, len(c.open))
	}
	_ = now.Close()
}

// Over the real listener: connectionsOfOne connections of one address are served, one more is not, and what it asked for is not
// done. When one of them is closed, its place is free.
func TestTheNextConnectionOfOneAddressIsNotServed(t *testing.T) {
	e := newEnv(t)
	var programs []sealClient
	for i := range connectionsOfOne {
		c := e.as("photos/photos-keeper")
		programs = append(programs, c)
		if _, err := seal(c, "photos.index", album, []byte("x")); err != nil && !exhausted(err) {
			t.Fatalf("program %d: %v", i, err)
		}
	}
	if _, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("x")); err == nil || exhausted(err) {
		t.Errorf("the connection after the last place: %v", err)
	}
	e.server.lines.Close()
	if log := e.log.String(); !strings.Contains(log, "too many are open") || !strings.Contains(log, "limit=source") {
		t.Errorf("the journal is %s", log)
	}
	if _, err := seal(programs[0], "photos.index", album, []byte("x")); err != nil && !exhausted(err) {
		t.Errorf("a connection with a place: %v", err)
	}
}

// ends says whether the actor closes a connection within a time.
func ends(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	var late net.Error
	return err != nil && (!errors.As(err, &late) || !late.Timeout())
}

// verifies: REQ-KEYS-377
//
// A connection on which nothing is said is closed after the ten seconds that it has.
func TestAConnectionWithoutATokenIsClosed(t *testing.T) {
	e := newEnv(t)
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", e.listen.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck // a test
	start := time.Now()
	if !ends(c, acceptTimeout+5*time.Second) || time.Since(start) < acceptTimeout-time.Second {
		t.Errorf("after %s", time.Since(start))
	}
}

// exhausted says that a call was over the limit of its identity, which is a limit of its own: the connection was served.
func exhausted(err error) bool { return connect.CodeOf(err) == connect.CodeResourceExhausted }
