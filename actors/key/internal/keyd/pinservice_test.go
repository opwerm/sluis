//go:build sluis_test

package keyd

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	pinreleasev1alpha1 "atoom.id/key/gen/atoom/key/pinrelease/v1alpha1"
	"atoom.id/key/gen/atoom/key/pinrelease/v1alpha1/pinreleasev1alpha1connect"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/rpc"
)

// The PIN release service of the card driver, seen from key@: the socket beside the key-store one, a driver that does not
// mount the service, and a driver that cannot be reached.

// releaseAt is a client of the PIN release on a socket.
func releaseAt(socket string) pinreleasev1alpha1connect.PinReleaseServiceClient {
	hc, url := rpc.Dial(socket)
	return pinreleasev1alpha1connect.NewPinReleaseServiceClient(hc, url, rpc.ClientOptions()...)
}

// unmounted is a client of a driver that listens and does not mount the service.
func unmounted(t *testing.T) pinreleasev1alpha1connect.PinReleaseServiceClient {
	t.Helper()
	socket := filepath.Join(shortDir(t), "u.sock")
	serveFake(t, socket, "/", http.NotFoundHandler())
	return releaseAt(socket)
}

// missing is a client of a socket that is not there.
func missing(t *testing.T) pinreleasev1alpha1connect.PinReleaseServiceClient {
	t.Helper()
	return releaseAt(filepath.Join(shortDir(t), "none.sock"))
}

// detailed answers "unimplemented" with a refusal detail, which is a driver that has the service and refuses.
type detailed struct {
	pinreleasev1alpha1connect.UnimplementedPinReleaseServiceHandler
}

func (detailed) Begin(context.Context, *connect.Request[pinreleasev1alpha1.BeginRequest]) (*connect.Response[pinreleasev1alpha1.BeginResponse], error) {
	return nil, refusal.New(connect.CodeUnimplemented, "no_pin", "")
}

// verifies: REQ-KEYS-115
// The PIN release is on the socket beside the key-store socket of the driver.
func TestKeyDialsThePINReleaseBesideTheKeyStoreSocket(t *testing.T) {
	e, bs := boards(t, []string{"board-a", "board-b"}, nil)
	if got := spin.ReleaseSocket(bs[0].n.srv.cfg.DriverSocket); filepath.Dir(got) != filepath.Dir(bs[0].n.srv.cfg.DriverSocket) {
		t.Fatalf("the release socket is %s", got)
	} else if _, err := os.Stat(got); err != nil {
		t.Fatal(err)
	}
	id, _ := request(t, e, bs[1], testBoundary, e.clock.now())
	release(t, bs[0])
	if !answered(e, id) {
		t.Fatalf("not answered over the socket; refusals %v", refusedWhy(bs[0].n))
	}
}

// verifies: REQ-KEYS-115
// A driver that does not mount the service has no PIN: there is nothing to do. It is no error and no refusal, and both
// loops end and do not ask again.
func TestADriverWithoutThePINReleaseIsNothingToDo(t *testing.T) {
	e, bs := boards(t, []string{"board-a", "board-b"}, nil)
	client := unmounted(t)
	for _, b := range bs {
		b.n.srv.release = client
	}
	id, _ := request(t, e, bs[1], testBoundary, e.clock.now())
	pass, err := bs[0].n.srv.ReleasePins(context.Background())
	if err != nil || !pass.NoService {
		t.Fatalf("pass %+v, %v; want NoService and no error", pass, err)
	}
	if err := bs[1].n.srv.RequestPin(context.Background()); !errors.Is(err, errNoReleaseService) {
		t.Fatalf("RequestPin = %v, want errNoReleaseService", err)
	}
	for _, loop := range []func(context.Context){bs[0].n.srv.releaseLoop, bs[1].n.srv.requestLoop} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		loop(ctx)
		if ctx.Err() != nil {
			t.Fatal("a loop did not end for a driver without the service")
		}
		cancel()
	}
	if answered(e, id) || len(refusedWhy(bs[0].n)) != 0 || len(refusedWhy(bs[1].n)) != 0 {
		t.Fatalf("answered %t, refusals %v %v", answered(e, id), refusedWhy(bs[0].n), refusedWhy(bs[1].n))
	}
}

// verifies: REQ-KEYS-115
// A card driver whose release socket is missing, or that answers "unimplemented" with a refusal detail, is a failure that
// is reported: it is not taken for a driver that has no PIN.
func TestACardDriverThatCannotReleaseIsReported(t *testing.T) {
	socket := filepath.Join(shortDir(t), "d.sock")
	path, h := pinreleasev1alpha1connect.NewPinReleaseServiceHandler(detailed{})
	serveFake(t, socket, path, h)
	for name, client := range map[string]pinreleasev1alpha1connect.PinReleaseServiceClient{
		"a missing socket":              missing(t),
		"unimplemented with its reason": releaseAt(socket),
	} {
		t.Run(name, func(t *testing.T) {
			_, bs := boards(t, []string{"board-a", "board-b"}, nil)
			bs[1].n.srv.release = client
			err := bs[1].n.srv.RequestPin(context.Background())
			if err == nil || errors.Is(err, errNoReleaseService) || errors.Is(err, ErrUnlocked) || errors.Is(err, ErrPINRefused) {
				t.Fatalf("RequestPin = %v, want a failure", err)
			}
		})
	}
	t.Run("a missing socket, in a releasing pass", func(t *testing.T) {
		e, bs := boards(t, []string{"board-a", "board-b"}, nil)
		bs[0].n.srv.release = missing(t)
		id, _ := request(t, e, bs[1], testBoundary, e.clock.now())
		pass, err := bs[0].n.srv.ReleasePins(context.Background())
		if err == nil || pass.NoService || answered(e, id) {
			t.Fatalf("pass %+v, %v; want a failure", pass, err)
		}
	})
}

// lost is a driver that sent the released PIN to its card and got no answer: Finish fails with the reason "card", and the
// next Begin refuses, because the driver has stopped the release.
type lost struct {
	pinreleasev1alpha1connect.UnimplementedPinReleaseServiceHandler
	d       *fakeDriver
	stopped bool
}

func (l *lost) Begin(ctx context.Context, req *connect.Request[pinreleasev1alpha1.BeginRequest]) (*connect.Response[pinreleasev1alpha1.BeginResponse], error) {
	if l.stopped {
		return nil, refusal.New(connect.CodeFailedPrecondition, "pin_refused", "")
	}
	return l.d.Begin(ctx, req)
}

func (l *lost) Finish(context.Context, *connect.Request[pinreleasev1alpha1.FinishRequest]) (*connect.Response[pinreleasev1alpha1.FinishResponse], error) {
	l.stopped = true
	return nil, refusal.New(connect.CodeUnavailable, "card", "")
}

// verifies: REQ-KEYS-115
// A released PIN that was sent to the card and got no answer stops the release, and key@ shows it as it shows a refused
// PIN: its next request ends with ErrPINRefused, and the request loop ends.
func TestAPINSentWithNoAnswerIsShownAsARefusedPIN(t *testing.T) {
	_, bs := boards(t, []string{"board-a", "board-b"}, nil)
	socket := filepath.Join(shortDir(t), "l.sock")
	path, h := pinreleasev1alpha1connect.NewPinReleaseServiceHandler(&lost{d: bs[1].d})
	serveFake(t, socket, path, h)
	bs[1].n.srv.release = releaseAt(socket)
	bs[0].n.start()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first := bs[1].n.srv.RequestPin(ctx)
	if first == nil || errors.Is(first, ErrPINRefused) {
		t.Fatalf("the request whose PIN got no answer = %v", first)
	}
	if err := bs[1].n.srv.RequestPin(ctx); !errors.Is(err, ErrPINRefused) {
		t.Fatalf("the next request = %v, want ErrPINRefused", err)
	}
	wantWhy(t, bs[1].n, "driver-card")
}
