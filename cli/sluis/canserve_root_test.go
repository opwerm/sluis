//go:build sluis_test && linux

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The server must see the caller that dialAs names, and this process must stay root. Only root can run it, as in a user
// namespace with a range of uids (`unshare --map-root-user --map-auto`).
func TestDialAsChangesOnlyTheConnectingThread(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir, err := os.MkdirTemp("", "d")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o751); err != nil { //nolint:gosec // the mode of entry's directory
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	const id = 1
	if err := os.Chown(sock, -1, id); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o660); err != nil { //nolint:gosec // the mode of entry's socket
		t.Fatal(err)
	}
	// A group that only the supplementary groups of this process have opens no socket for the connecting thread.
	// The groups are not put back: a change of the whole process fails once a thread has taken other ids.
	if err := syscall.Setgroups([]int{2}); err != nil {
		t.Skipf("the groups cannot be set here: %v", err)
	}
	other := filepath.Join(dir, "other")
	ln2, err := net.Listen("unix", other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln2.Close() })
	if err := os.Chown(other, -1, 2); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(other, 0o660); err != nil { //nolint:gosec // the mode of entry's socket
		t.Fatal(err)
	}
	if c, err := dialAs(context.Background(), other, id, id); err == nil {
		_ = c.Close()
		t.Fatal("a supplementary group of root went with the connection")
	}
	seen := make(chan *syscall.Ucred, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			seen <- nil
			return
		}
		defer func() { _ = c.Close() }()
		raw, _ := c.(*net.UnixConn).SyscallConn()
		var cred *syscall.Ucred
		_ = raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
		seen <- cred
	}()
	c, err := dialAs(context.Background(), sock, id, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if cred := <-seen; cred == nil || cred.Uid != id || cred.Gid != id {
		t.Fatalf("the server saw %+v, want uid and gid %d", cred, id)
	}
	for range 50 {
		if os.Geteuid() != 0 || os.Getegid() != 0 {
			t.Fatalf("the process is now %d:%d", os.Geteuid(), os.Getegid())
		}
	}
}
