package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
)

// dialAs connects to the socket with the effective uid and gid given, which only root may do. The kernel records the
// credentials of the THREAD that connects, so one thread changes its own (a raw call; syscall.Setresuid would change the
// whole process), connects and ends: the goroutine never unlocks it, so no other code runs with those credentials.
func dialAs(ctx context.Context, socket string, uid, gid int) (net.Conn, error) {
	type dialed struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialed, 1)
	go func() {
		runtime.LockOSThread()
		c, err := connectAs(socket, uid, gid)
		ch <- dialed{c, err}
	}()
	select {
	case d := <-ch:
		return d.conn, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// connectAs changes the credentials of the calling thread, for good, and connects.
func connectAs(socket string, uid, gid int) (net.Conn, error) {
	keep := ^uintptr(0) // -1: leave that id as it is
	if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESGID, keep, uintptr(gid), keep); e != 0 {
		return nil, fmt.Errorf("%w: %w", errCannotBecome, e)
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESUID, keep, uintptr(uid), keep); e != 0 {
		return nil, fmt.Errorf("%w: %w", errCannotBecome, e)
	}
	// Non-blocking: a listener whose queue is full answers EAGAIN at once instead of holding the thread.
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), socket)
	defer func() { _ = f.Close() }() // FileConn holds its own copy
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: socket}); err != nil {
		return nil, fmt.Errorf("connect %s: %w", socket, err)
	}
	return net.FileConn(f)
}
