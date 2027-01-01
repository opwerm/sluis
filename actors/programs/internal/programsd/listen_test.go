//go:build sluis_test

package programsd

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
)

// serverSettings opens an HTTP/2 connection and reads what the server says first: its SETTINGS, and how far it raises the window
// of the connection.
func serverSettings(t *testing.T, c net.Conn) (settings map[uint16]uint32, window uint32) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	settings, window = map[uint16]uint32{}, 65535
	head := make([]byte, 9)
	for {
		if _, err := io.ReadFull(c, head); err != nil {
			t.Fatalf("after %v: %v", settings, err)
		}
		body := make([]byte, int(head[0])<<16|int(head[1])<<8|int(head[2]))
		if _, err := io.ReadFull(c, body); err != nil {
			t.Fatal(err)
		}
		switch {
		case head[3] == 4 && head[4] == 0: // SETTINGS, not its acknowledgement
			for ; len(body) >= 6; body = body[6:] {
				settings[binary.BigEndian.Uint16(body)] = binary.BigEndian.Uint32(body[2:])
			}
		case head[3] == 8 && binary.BigEndian.Uint32(head[5:]) == 0: // WINDOW_UPDATE of the connection
			return settings, window + binary.BigEndian.Uint32(body)
		}
	}
}

// verifies: REQ-KEYS-377
func TestThePortHasItsLimits(t *testing.T) {
	e := newEnv(t)
	conf := e.raw().Transport.(*http.Transport).TLSClientConfig.Clone()
	conf.NextProtos = []string{"h2"}
	d := tls.Dialer{Config: conf}
	c, err := d.DialContext(t.Context(), "tcp", e.listen.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck // a test
	got, window := serverSettings(t, c)
	const streams, initialWindow, frame = 3, 4, 5 // the identifiers of RFC 9113 section 6.5.2
	if got[streams] != 16 || got[initialWindow] != 256<<10 || got[frame] != 16<<10 || window != 256<<10 {
		t.Errorf("the server says %v and a window of %d for the connection", got, window)
	}

	set := tlsConfig(e.listen, e.server.auth, e.server.lines)
	if set.AnswerTimeout != 30*time.Second || set.MaxUnaccepted != 32 || set.AcceptTimeout != 10*time.Second {
		t.Errorf("an answer has %s, %d connections without an accepted token have a place, for %s", set.AnswerTimeout, set.MaxUnaccepted, set.AcceptTimeout)
	}
}

// Sixteen calls of two programs are open at once on one connection.
func TestOneConnectionCarriesItsCallsAtOnce(t *testing.T) {
	e := newEnv(t)
	sealed := map[string]*sealv1alpha1.OpenItem{}
	for program, scope := range map[string]string{"photos/photos-keeper": "photos.root", "albums/albums": "albums.root"} {
		env, err := seal(e.as(program), scope, album, []byte("x"))
		if err != nil {
			t.Fatalf("%v\n%s", err, e.log)
		}
		sealed[scope] = item(scope, album, env)
	}
	calls := []struct{ account, scope string }{{"photos/photos", "photos.root"}, {"albums/albums", "albums.root"}}
	raw := e.raw()
	var dials atomic.Int32
	raw.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	openAs := func(i int) error {
		call := calls[i%2]
		req := connect.NewRequest(&sealv1alpha1.OpenRequest{Items: []*sealv1alpha1.OpenItem{sealed[call.scope]}})
		req.Header().Set("Authorization", "Bearer "+tokenOf(call.account))
		_, err := sealv1alpha1connect.NewSealServiceClient(raw, e.url()).Open(t.Context(), req)
		return err
	}
	if err := openAs(0); err != nil { // the connection that the others share
		t.Fatalf("%v\n%s", err, e.log)
	}

	const atOnce = 16
	e.key.hold, e.key.inside = make(chan any), make(chan string, atOnce)
	var wg sync.WaitGroup
	errs := make(chan error, atOnce)
	for i := range atOnce {
		wg.Go(func() { errs <- openAs(i) })
	}
	for i := range atOnce {
		select {
		case <-e.key.inside:
		case <-time.After(10 * time.Second):
			t.Fatalf("%d calls are open at once\n%s", i, e.log)
		}
	}
	close(e.key.hold)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// More programs than have a place at once come at the same moment, each on a connection of its own, and all are answered.
func TestManyProgramsAtOnceAreAnswered(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	errs := make(chan error, 2*maxUnaccepted)
	for range 2 * maxUnaccepted {
		c := e.as("photos/photos")
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			_, err := c.Capabilities(ctx, connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
			// One identity has a limit of its own of calls at once and in a minute: it is not the point here.
			if connect.CodeOf(err) == connect.CodeResourceExhausted {
				err = nil
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}
