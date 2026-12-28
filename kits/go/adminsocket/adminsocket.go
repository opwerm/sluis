// Package adminsocket serves the admin socket of an actor: a Unix socket that takes a call from root on the node and from nobody
// else (ADR 0062, ADR 0105). It is not part of the actor call graph: the caller is a person with a shell on the node, whom the
// registry has no name for, so the socket of kits/go/rpc cannot name it. The peer is checked from the transport (SO_PEERCRED),
// once for a connection, and a call of any other peer is refused before its body is read.
//
// key@ serves its declaration, handoff, status and rotation calls on one, and session the hold of a person.
package adminsocket

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/codec"
)

// Name is the file name of an admin socket, in the run directory of its actor.
const Name = "admin.sock"

// reasonCaller is the reason a refused call is logged with.
const reasonCaller = "caller"

// HandlerOptions are the options of a handler of an admin socket: the read limit, and atoom's JSON codec, so that the error of a
// request that cannot be read holds no value of it (atoom.id/common/codec).
func HandlerOptions(readMax int, more ...connect.HandlerOption) []connect.HandlerOption {
	return codec.HandlerOptions(append([]connect.HandlerOption{connect.WithReadMaxBytes(readMax)}, more...)...)
}

// Serve serves h on the socket at path until ctx ends, to a peer whose uid allow takes. A nil allow takes nobody.
func Serve(ctx context.Context, path string, allow func(uid uint32) bool, h http.Handler) error {
	ln, err := listen(path)
	if err != nil {
		return err
	}
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true) // h2c, as every other socket of sluis (kits/go/rpc)
	srv := &http.Server{
		Handler:           guard(allow, h),
		Protocols:         &protocols,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(c context.Context, conn net.Conn) context.Context {
			uid, ok := peerUID(conn)
			return context.WithValue(c, peerKey{}, peer{uid: uid, ok: ok})
		},
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	defer func() { _ = os.Remove(path) }()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("the admin socket: %w", err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	return nil
}

type (
	peerKey struct{}
	peer    struct {
		uid uint32
		ok  bool
	}
)

// PeerOf is the uid of the peer of an admin call, from the transport.
func PeerOf(ctx context.Context) (uint32, bool) {
	p, ok := ctx.Value(peerKey{}).(peer)
	return p.uid, ok && p.ok
}

// RootOnly is the rule of an admin socket: only root.
func RootOnly(uid uint32) bool { return uid == 0 }

// guard refuses a call whose peer allow does not take, before the request body is read.
func guard(allow func(uint32) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := PeerOf(r.Context())
		if !ok || allow == nil || !allow(uid) {
			slog.Info("admin call refused", "reason", reasonCaller, "uid", uid, "path", r.URL.Path)
			// 403 is permission_denied in the Connect protocol; the body is not read.
			http.Error(w, "", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// listen makes the socket: a stale file is replaced, a symlink, another kind of file or a live socket is refused. The socket is
// made under a temporary name, given its mode and renamed, so that it is never reachable with a wider mode.
func listen(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("admin socket path %q exists and is not a socket", path)
		}
		if c, derr := net.DialTimeout("unix", path, time.Second); derr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("admin socket %q is in use", path)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("remove the stale admin socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("admin socket path %q: %w", path, err)
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmp := path + ".tmp-" + hex.EncodeToString(rnd[:])
	ln, err := net.Listen("unix", tmp)
	if err != nil {
		return nil, fmt.Errorf("listen on the admin socket: %w", err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("chmod the admin socket: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("place the admin socket: %w", err)
	}
	return ln, nil
}
