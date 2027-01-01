//go:build sluis_test

package rpc_test

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"sluis.id/kits/go/rpc"
)

func TestASocketHasItsLimits(t *testing.T) {
	rec := newRecorder()
	socket, _ := start(t, rpc.WithNameResolver(rpc.ServerConfig{Actor: "policy", Boundary: "dev"}, asSelf("exchange", 0)), rec)
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck // a test
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// The preface of HTTP/2 and an empty SETTINGS; the server's first frame is its SETTINGS.
	if _, err := c.Write(append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 9)
	if _, err := io.ReadFull(c, head); err != nil || head[3] != 4 {
		t.Fatalf("%x, %v", head, err)
	}
	body := make([]byte, int(head[0])<<16|int(head[1])<<8|int(head[2]))
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	got := map[uint16]uint32{}
	for ; len(body) >= 6; body = body[6:] {
		got[binary.BigEndian.Uint16(body)] = binary.BigEndian.Uint32(body[2:])
	}
	const streams, frame = 3, 5 // the identifiers of RFC 9113 section 6.5.2
	if got[streams] != 250 || got[frame] != 16<<10 {
		t.Errorf("the server says %v", got)
	}
}
