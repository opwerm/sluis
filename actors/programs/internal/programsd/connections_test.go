//go:build sluis_test

package programsd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/socket"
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

// sa is the n-th ServiceAccount.
func sa(n int) account { return account{"home", "photos", "p" + strconv.Itoa(n)} }

// place gives the connection its place, or closes it, as the listener's rule does.
func place(c *connections, name string, who account) string {
	over, unserved := c.accept(name, who)
	if unserved != nil {
		_ = unserved.Close()
	}
	return over
}

// verifies: REQ-KEYS-372
//
// No more than connectionsInAll connections have a place, no more than connectionsOfOne of one address, and no more than
// connectionsOfIdentity of one ServiceAccount. A connection that finds none is closed, and a place comes back once.
func TestNoMoreThanSoManyConnectionsHaveAPlace(t *testing.T) {
	c := newConnections()
	take := func(n byte, port uint16, who account) (*quietConn, *counted, string) {
		q := caller(n, port)
		in := c.add(q)
		return q, in, place(c, in.name, who)
	}
	var first *counted
	for n := range byte(2) {
		for i := range uint16(connectionsOfOne) {
			_, in, over := take(n, 1000+i, sa(int(n)*10+int(i)/connectionsOfIdentity))
			if over != "" {
				t.Fatalf("connection %d of address %d is over %q", i, n, over)
			}
			if first == nil {
				first = in
			}
		}
	}
	if q, _, over := take(3, 1, sa(0)); over != "identity" || !q.closed.Load() {
		t.Errorf("one more of a ServiceAccount, from another address: %q, closed: %t", over, q.closed.Load())
	}
	if q, _, over := take(0, 1, sa(99)); over != "source" || !q.closed.Load() {
		t.Errorf("one more of a full address: %q, closed: %t", over, q.closed.Load())
	}
	if q, _, over := take(2, 1, sa(99)); over != "all" || !q.closed.Load() {
		t.Errorf("one more of all: %q, closed: %t", over, q.closed.Load())
	}
	if over := place(c, first.name, sa(0)); over != "" {
		t.Errorf("a second call on a connection with a place: %q", over)
	}
	_ = first.Close()
	_ = first.Close()
	if _, _, over := take(2, 2, sa(0)); over != "" {
		t.Errorf("no place came back: %q", over)
	}
	if _, _, over := take(2, 3, sa(99)); over != "all" {
		t.Errorf("two places came back: %q", over)
	}
	if c.placed != connectionsInAll || len(c.open) != connectionsInAll {
		t.Errorf("%d places, %d open", c.placed, len(c.open))
	}
	for _, o := range c.open {
		_ = o.Close()
	}
	if c.placed != 0 || len(c.open) != 0 || len(c.ofOne) != 0 || len(c.of) != 0 {
		t.Errorf("after the last one: %d places, %d open, %d addresses, %d ServiceAccounts", c.placed, len(c.open), len(c.ofOne), len(c.of))
	}
}

// verifies: REQ-KEYS-372
//
// The addresses of one /64 of IPv6 count as one address, and an IPv4 address written as IPv6 is the IPv4 address.
func TestWhatCountsAsOneAddress(t *testing.T) {
	c := newConnections()
	n := 0
	take := func(address string) string {
		n++
		q := &quietConn{from: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), uint16(1000+n)))} //nolint:gosec // G115: a few
		return place(c, c.add(q).name, sa(n/connectionsOfIdentity))
	}
	for i := range connectionsOfOne {
		if over := take(fmt.Sprintf("2001:db8:1:2::%x", i+1)); over != "" {
			t.Fatalf("connection %d: %q", i, over)
		}
	}
	if over := take("2001:db8:1:2:ffff::1"); over != "source" {
		t.Errorf("another host of the same /64: %q", over)
	}
	if over := take("2001:db8:1:3::1"); over != "" {
		t.Errorf("a host of the next /64: %q", over)
	}
	c = newConnections() // all the places are free again
	for i := range connectionsOfOne - 1 {
		if over := take("::ffff:192.0.2.1"); over != "" {
			t.Fatalf("mapped connection %d: %q", i, over)
		}
	}
	if over := take("192.0.2.1"); over != "" {
		t.Errorf("the last of the address: %q", over)
	}
	if over := take("192.0.2.1"); over != "source" {
		t.Errorf("one more of the address: %q", over)
	}
	if over := take("::ffff:192.0.2.2"); over != "" {
		t.Errorf("another mapped address: %q", over)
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
	place(c, before.name, sa(0))
	now := c.add(caller(1, 1))
	place(c, now.name, sa(0))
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
		c := e.as("photos/p" + strconv.Itoa(i/connectionsOfIdentity))
		programs = append(programs, c)
		if err := capabilities(t, c); !answered(err) {
			t.Fatalf("program %d: %v", i, err)
		}
	}
	if err := capabilities(t, e.as("photos/photos-keeper")); answered(err) {
		t.Errorf("the connection after the last place: %v", err)
	}
	if records := e.refusedPlaces(); len(records) != 1 || records[0].Unmapped.Sluis.Why != "connections_address" {
		t.Errorf("the records are %+v", records)
	}
	e.server.lines.Close()
	if log := e.log.String(); !strings.Contains(log, "too many are open") || !strings.Contains(log, "limit=source") {
		t.Errorf("the journal is %s", log)
	}
	if err := capabilities(t, programs[0]); !answered(err) {
		t.Errorf("a connection with a place: %v", err)
	}
}

// refusedPlaces are the records of connections that found no place.
func (e *env) refusedPlaces() []auditRecord {
	var out []auditRecord
	for _, r := range e.transport.records(e.t) {
		if r.Metadata.EventCode == ActionDeny && r.StatusCode == wordRate {
			out = append(out, r)
		}
	}
	return out
}

// verifies: REQ-KEYS-316, REQ-KEYS-372
//
// One ServiceAccount has connectionsOfIdentity places. Its next connection is closed and its call does nothing, and another program
// behind the same address is still answered. The first such refusal of a minute is recorded, before the connection is closed.
func TestOneServiceAccountHasSoManyPlaces(t *testing.T) {
	e := newEnv(t)
	keeper := func() error {
		_, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("x"))
		return err
	}
	var held []sealClient
	for i := range connectionsOfIdentity {
		c := e.as("photos/photos-keeper")
		held = append(held, c)
		if _, err := seal(c, "photos.index", album, []byte("x")); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	if err := keeper(); err == nil || answered(err) {
		t.Errorf("the connection after the last place: %v", err)
	}
	if seals, _ := e.key.counts(); seals != connectionsOfIdentity {
		t.Errorf("%d values were sealed", seals)
	}
	records := e.refusedPlaces()
	if len(records) != 1 || records[0].Unmapped.Sluis.Why != "connections" || records[0].Unmapped.Sluis.Workload.ID != keeperID ||
		records[0].API.Operation != "Seal" || records[0].Unmapped.Sluis.Source != "127.0.0.1" {
		t.Fatalf("the records are %+v", records)
	}
	if err := capabilities(t, e.as("albums/albums")); err != nil {
		t.Errorf("another program behind the same address: %v", err)
	}
	if _, err := seal(held[0], "photos.index", album, []byte("x")); err != nil {
		t.Errorf("a connection with a place: %v", err)
	}

	_ = keeper()
	if n := len(e.refusedPlaces()); n != 1 {
		t.Errorf("%d records within a minute", n)
	}
	e.later(time.Minute)
	_ = keeper()
	if records := e.refusedPlaces(); len(records) != 2 || records[1].Unmapped.Sluis.Suppressed != 1 {
		t.Errorf("a minute later the records are %+v", records)
	}
	e.server.lines.Close()
	if log := e.log.String(); !strings.Contains(log, "limit=identity") {
		t.Errorf("the journal is %s", log)
	}
}

// verifies: REQ-KEYS-316, REQ-KEYS-372
//
// With the writer down a connection without a place is not recorded. With the writer back the next one is, within the same
// minute, and counts the one that was lost.
func TestARefusedPlaceIsRecordedWhenTheWriterIsBack(t *testing.T) {
	e := newEnv(t)
	from := socket.Caller{Kind: socket.CallerWorkload, Remote: "192.0.2.1:1000", Workload: socket.Workload{
		Cluster: "home", Namespace: "photos", ServiceAccount: "photos", Pod: "photos-0", PodUID: "5f3c2d1e-0000-4000-8000-000000000001",
		TokenID: strings.Repeat("a", 96),
	}}
	e.transport.down(true)
	e.server.refusedAPlace(from, "", "all")
	e.transport.down(false)
	if records := e.refusedPlaces(); len(records) != 0 {
		t.Fatalf("with the writer down: %+v", records)
	}
	e.server.refusedAPlace(from, "", "all")
	records := e.refusedPlaces()
	if len(records) != 1 || records[0].Unmapped.Sluis.Why != "connections_all" || records[0].Unmapped.Sluis.Suppressed != 1 {
		t.Errorf("the records are %+v\n%s", records, e.log)
	}
}

// capabilities is a call that needs no key.
func capabilities(t *testing.T, c sealClient) error {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err := c.Capabilities(ctx, connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
	return err
}

// answered says that the actor answered the call, if only with a refusal of the identity or of its limits.
func answered(err error) bool {
	return err == nil || connect.CodeOf(err) == connect.CodePermissionDenied || connect.CodeOf(err) == connect.CodeResourceExhausted
}

// verifies: REQ-KEYS-377
//
// The time in which the token of a connection is checked does not count against the time that it has to be accepted: with a store
// whose reads take longer than that together, the call is answered all the same.
func TestTheTimeOfTheCheckDoesNotCount(t *testing.T) {
	e := newActors(t)
	e.server.accept = 500 * time.Millisecond
	e.store.slow = 700 * time.Millisecond
	e.start()
	if err := capabilities(t, e.as("albums/albums")); err != nil {
		t.Errorf("%v\n%s", err, e.log)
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
