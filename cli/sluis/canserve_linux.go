package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
)

// dialAs connects to the socket as the uid and gid given, which only root may do. The kernel records the credentials of
// the THREAD that connects, so one thread changes its own (raw calls; syscall.Setresuid would change the whole process):
// it drops its supplementary groups and takes the effective ids. The real and saved ids stay 0, so the thread could go
// back to root; it does not, it only connects. The goroutine never unlocks the thread, so Go runs nothing else on it: the
// thread ends with the goroutine, or, if it is the main thread, stays parked.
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
	// First, while the thread still may: no supplementary group of root goes with the connection.
	if _, _, e := syscall.RawSyscall(syscall.SYS_SETGROUPS, 0, 0, 0); e != 0 {
		return nil, fmt.Errorf("%w: %w", errCannotBecome, e)
	}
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
