package egress_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"sluis.id/kits/go/egress"
)

// verifies: REQ-SEC-037
func TestBlockedByPolicy(t *testing.T) {
	always := []string{
		"169.254.169.254", "169.254.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "fe80::1", "fe80::1%eth0", "224.0.0.1",
		"239.1.2.3", "ff02::1", "ff05::2", "0.0.0.0", "0.1.2.3", "::", "255.255.255.255", "fd00:ec2::254", "fd00:ec2::23",
		"100.100.100.200",
	}
	private := []string{"10.1.2.3", "172.16.0.1", "192.168.1.5", "::ffff:10.0.0.1", "fd12:3456::1", "100.64.0.1", "198.18.0.1"}
	loopback := []string{"127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"}
	public := []string{"192.0.2.1", "203.0.113.7", "2001:db8::1"}

	check := func(p egress.Policy, ips []string, want bool) {
		t.Helper()
		for _, s := range ips {
			if got := p.Blocked(netip.MustParseAddr(s)); got != want {
				t.Errorf("%+v.Blocked(%s) = %v, want %v", p, s, got, want)
			}
		}
	}
	for _, dev := range []bool{false, true} {
		open := egress.Policy{Development: dev, AllowPrivate: true}
		check(open, private, false)
		check(open, public, false)
		check(open, loopback, !dev)
		// The strict policy, as the upstream adapter and exchange use it.
		strict := egress.Policy{Development: dev}
		check(strict, private, true)
		check(strict, public, false)
		check(strict, loopback, !dev)
		check(strict, always, true)
		check(open, always, true)
	}
}

// verifies: REQ-SEC-037
func TestCheckURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://app.example.com/bcl": true, "http://127.0.0.1:8080/bcl": true, "http://[::1]/bcl": true,
		"http://app.example.com/bcl": false, "http://localhost/bcl": false, "https://u@app.example.com/": false,
		"https://app.example.com/#f": false, "ftp://app.example.com/": false, "/bcl": false,
	} {
		if _, err := egress.CheckURL(raw, true); (err == nil) != want {
			t.Errorf("CheckURL(%q, development) error = %v, want ok=%v", raw, err, want)
		}
	}
	if _, err := egress.CheckURL("http://127.0.0.1/bcl", false); err == nil {
		t.Error("http was accepted outside development")
	}
}

// fakeResolver answers every A question with the address that next returns, and every other question with no records.
func fakeResolver(t *testing.T, next func() netip.Addr) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			// The question is the name, then type and class, two bytes each, after the header of twelve.
			end := 12
			for end < len(q) && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5
			if end > len(q) {
				continue
			}
			isA := binary.BigEndian.Uint16(q[end-4:]) == 1
			res := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end]...)
			if isA {
				res[7] = 1
				a4 := next().As4()
				res = append(res, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
				res = append(res, a4[:]...)
			}
			_, _ = pc.WriteTo(res, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

// A name is checked by the address the dialer connects to: a name that resolves to a refused address is refused, and one
// that changes its address between two connections is checked again at the second.
//
// verifies: REQ-SEC-037
func TestTheAddressThatANameResolvesToIsChecked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var lookups atomic.Int32
	answers := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")}
	d := egress.Policy{Development: true, AllowPrivate: true}.Dialer(5 * time.Second)
	d.Resolver = fakeResolver(t, func() netip.Addr {
		return answers[min(int(lookups.Add(1))-1, len(answers)-1)]
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort("receiver.test.", port))
	if err != nil {
		t.Fatalf("an allowed address: %v", err)
	}
	_ = c.Close()
	_, err = d.DialContext(ctx, "tcp4", net.JoinHostPort("receiver.test.", port))
	if !errors.Is(err, egress.ErrRefused) {
		t.Fatalf("the address changed to the metadata service: %v", err)
	}
	// The same name under the strict policy of a production boundary: loopback is refused.
	strict := egress.Policy{}.Dialer(5 * time.Second)
	strict.Resolver = fakeResolver(t, func() netip.Addr { return netip.MustParseAddr("127.0.0.1") })
	if _, err := strict.DialContext(ctx, "tcp4", net.JoinHostPort("receiver.test.", port)); !errors.Is(err, egress.ErrRefused) {
		t.Fatalf("loopback by a name outside development: %v", err)
	}
}
