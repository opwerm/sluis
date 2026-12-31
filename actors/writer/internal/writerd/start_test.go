//go:build sluis_test

package writerd

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	blobv1alpha1connect "atoom.id/blob/gen/atoom/blob/v1alpha1/blobv1alpha1connect"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/rpc"
)

// After a restart of the computer the writer may start before store@ and its blob driver have made their sockets. It
// waits for them, a limited time, instead of ending at once.

// serveLate serves on a socket that did not exist when the writer started.
func serveLate(t *testing.T, name, socket string, register func() (string, http.Handler)) {
	t.Helper()
	cfg := rpc.WithNameResolver(rpc.ServerConfig{
		Actor: name, Boundary: testBoundary, Socket: socket,
		Allow: func(rpc.Peer, string) bool { return true },
	}, asSelf())
	path, h := register()
	startServer(t, cfg, path, h)
}

func TestStartWaitsForASocketThatComesLate(t *testing.T) {
	for name, late := range map[string]func(e *env, socket string) (func(), func()){
		"store": func(e *env, socket string) (func(), func()) {
			return func() { e.cfg.StoreSocket = socket }, func() {
				serveLate(t, "store", socket, func() (string, http.Handler) { return storev2alpha1connect.NewStoreServiceHandler(e.store) })
			}
		},
		"blob": func(e *env, socket string) (func(), func()) {
			return func() { e.cfg.BlobSocket = socket }, func() {
				serveLate(t, "blob", socket, func() (string, http.Handler) { return blobv1alpha1connect.NewBlobServiceHandler(e.blob) })
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			point, serve := late(e, filepath.Join(shortDir(t), "late.sock"))
			point()
			r := e.start()
			time.Sleep(time.Second)
			select {
			case <-r.finished:
				t.Fatalf("the writer ended before the socket was there: %v", r.err)
			default:
			}
			serve()
			wait(t, "the writer to open the transport stream", func() bool {
				e.tr.mu.Lock()
				defer e.tr.mu.Unlock()
				return e.tr.busy
			})
			if err := r.stop(t); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStartGivesUpOnASocketThatNeverComes(t *testing.T) {
	e := newEnv(t)
	e.cfg.StoreSocket = filepath.Join(shortDir(t), "never.sock")
	e.cfg.StartWait = 600 * time.Millisecond
	began := time.Now()
	r := e.start()
	err := r.result(t)
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("the writer ended with %v, want the old error, unavailable", err)
	}
	if d := time.Since(began); d < e.cfg.StartWait {
		t.Errorf("it gave up after %s, before its limit of %s", d, e.cfg.StartWait)
	}
}
