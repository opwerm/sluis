//go:build sluis_test

package programsd

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
)

// listenOn listens as systemd does: with TCP, and not with the Multipath TCP that Go takes by itself.
func listenOn(t testing.TB, network, address string) net.Listener {
	t.Helper()
	var c net.ListenConfig
	c.SetMultipathTCP(false)
	l, err := c.Listen(t.Context(), network, address)
	if err != nil {
		t.Skipf("no %s on this host: %v", address, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// fileOf is a copy of the open file of a socket.
func fileOf(t testing.TB, s any) *os.File {
	t.Helper()
	f, err := s.(interface{ File() (*os.File, error) }).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// handed is what systemd says when it hands f over to this process.
func handed(t testing.TB, f *os.File) activation {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	syscall.CloseOnExec(fd) // so that no process of another test keeps the port
	return activation{pid: strconv.Itoa(os.Getpid()), sockets: "1", names: portName, first: fd}
}

// without makes the test process one that can open no socket, as far as the actor asks.
func without(t testing.TB, network func() error) {
	old := noNetwork
	noNetwork = network
	t.Cleanup(func() { noNetwork = old })
}

// verifies: REQ-KEYS-371
//
// The port from systemd is taken when it is one listening TCP socket on the address of the operator, over IPv4 and IPv6.
func TestAPortFromSystemdIsTaken(t *testing.T) {
	for _, tc := range []struct{ network, address, says string }{
		{"tcp4", "127.0.0.1:0", ""},
		{"tcp6", "[::1]:0", ""},
		{"tcp4", "127.0.0.1:0", "[::ffff:127.0.0.1]:%s"},
	} {
		l := listenOn(t, tc.network, tc.address)
		at := l.Addr().String()
		if tc.says != "" {
			at = strings.ReplaceAll(tc.says, "%s", strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
		}
		a := handed(t, fileOf(t, l))
		got, err := handedOver(a, at)
		if err != nil {
			t.Errorf("%s as %q: %v", tc.address, at, err)
			continue
		}
		if got.Addr().String() != l.Addr().String() {
			t.Errorf("%s: it took %s", l.Addr(), got.Addr())
		}
		if _, err := syscall.GetsockoptInt(a.first, syscall.SOL_SOCKET, syscall.SO_TYPE); err == nil {
			t.Error("the open file of systemd is left open")
		}
		_ = got.Close()
	}
}

// verifies: REQ-KEYS-371
//
// Everything else is refused, with a text that says what is wrong.
func TestAnythingElseFromSystemdIsRefused(t *testing.T) {
	l := listenOn(t, "tcp4", "127.0.0.1:0")
	good, at := fileOf(t, l), l.Addr().String()
	every := listenOn(t, "tcp4", "0.0.0.0:0")
	words := func(change func(*activation)) activation {
		a := handed(t, good)
		fd := a.first
		t.Cleanup(func() { _ = syscall.Close(fd) })
		change(&a)
		return a
	}
	socketOf := func(domain, kind, protocol int) *os.File {
		fd, err := syscall.Socket(domain, kind, protocol)
		if err != nil {
			t.Fatal(err)
		}
		f := os.NewFile(uintptr(fd), "")
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	unix, err := net.Listen("unix", filepath.Join(shortDir(t), "x")) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close() })
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	conn, err := net.Dial("tcp4", at) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	file, err := os.Create(filepath.Join(t.TempDir(), "file"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)

	for name, tc := range map[string]struct {
		a         activation
		at, wants string
	}{
		"nothing":                 {activation{first: 3}, at, "handed over no port"},
		"no pid":                  {words(func(a *activation) { a.pid = "" }), at, "for another process"},
		"another process":         {words(func(a *activation) { a.pid = strconv.Itoa(os.Getppid()) }), at, "for another process"},
		"no count":                {words(func(a *activation) { a.sockets = "" }), at, "LISTEN_FDS"},
		"none":                    {words(func(a *activation) { a.sockets = "0" }), at, "LISTEN_FDS"},
		"two":                     {words(func(a *activation) { a.sockets, a.names = "2", portName+":"+portName }), at, "first empties ListenStream="},
		"no number":               {words(func(a *activation) { a.sockets = "one" }), at, "LISTEN_FDS"},
		"no name":                 {words(func(a *activation) { a.names = "" }), at, "LISTEN_FDNAMES"},
		"another name":            {words(func(a *activation) { a.names = "unknown" }), at, "LISTEN_FDNAMES"},
		"a closed file":           {words(func(a *activation) { a.first = 1 << 20 }), at, "no socket"},
		"a file":                  {handed(t, file), at, "no socket"},
		"a Unix socket":           {handed(t, fileOf(t, unix)), at, "no Internet socket"},
		"UDP":                     {handed(t, fileOf(t, udp)), at, "no TCP socket"},
		"a connection":            {handed(t, fileOf(t, conn)), at, "does not listen"},
		"a socket of nobody":      {handed(t, socketOf(syscall.AF_INET, syscall.SOCK_STREAM, 0)), at, "does not listen"},
		"another port":            {handed(t, good), "127.0.0.1:1", "ListenStream="},
		"another address":         {handed(t, good), "127.0.0.2:" + port, "ListenStream="},
		"every address, not one":  {handed(t, fileOf(t, every)), at, "ListenStream="},
		"every address, IPv4":     {handed(t, fileOf(t, every)), every.Addr().String(), "is every address"},
		"every address, IPv6":     {handed(t, good), "[::]:" + port, "is every address"},
		"every address, mapped":   {handed(t, good), "[::ffff:0.0.0.0]:" + port, "is every address"},
		"every address, by empty": {handed(t, good), ":" + port, "is not an IP address"},
		"a name for the address":  {handed(t, good), "localhost:" + port, "is not an IP address"},
		"no port":                 {handed(t, good), "127.0.0.1", "is not an IP address"},
		"port 0":                  {handed(t, good), "127.0.0.1:0", "is not an IP address"},
		"no address":              {handed(t, good), "", "is not an IP address"},
	} {
		got, err := handedOver(tc.a, tc.at)
		if err == nil {
			_ = got.Close()
		}
		if err == nil || !strings.Contains(err.Error(), tc.wants) {
			t.Errorf("%s: %v, want %q", name, err, tc.wants)
		}
	}
}

// The words of systemd are read once, and nothing that this process starts sees them.
func TestTheWordsOfSystemdAreTakenOut(t *testing.T) {
	t.Setenv("LISTEN_PID", "7")
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "programs")
	t.Setenv("LISTEN_PIDFDID", "9")
	if a := fromSystemd(); a != (activation{"7", "1", "programs", 3}) {
		t.Errorf("%+v", a)
	}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID"} {
		if _, there := os.LookupEnv(name); there {
			t.Errorf("%s is still there", name)
		}
	}
	if a := fromSystemd(); a.any() {
		t.Errorf("a second time: %+v", a)
	}
}

// verifies: REQ-KEYS-375
//
// Over a port from systemd the actor serves only when it cannot open a connection itself. This test process can.
func TestAPortFromSystemdNeedsAProcessWithoutANetwork(t *testing.T) {
	l := listenOn(t, "tcp4", "127.0.0.1:0")
	where := Listen{Address: l.Addr().String()}
	if p, err := where.open(handed(t, fileOf(t, l))); err == nil || !strings.Contains(err.Error(), "can open a network connection") {
		t.Errorf("%v, %v", p, err)
	}
	without(t, func() error { return nil })
	p, err := where.open(handed(t, fileOf(t, l)))
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
}

// verifies: REQ-KEYS-375
//
// A unit with PrivateNetwork=no can still open no Internet socket, and is refused for the network that it sees.
func TestAProcessThatSeesANetworkIsRefused(t *testing.T) {
	const (
		header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
		route  = "eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
		lo6    = "00000000000000000000000000000001 01 80 10 80       lo\n"
		eth6   = "fe800000000000000000000000000011 02 40 20 80     eth0\n"
	)
	for name, tc := range map[string]struct {
		route, inet6 string
		refused      bool
	}{
		"loopback alone":           {header, lo6, false},
		"nothing of IPv6":          {header, "", false},
		"a kernel without IPv6":    {header, "-", false},
		"a route of IPv4":          {header + route, lo6, true},
		"an address of IPv6":       {header, lo6 + eth6, true},
		"IPv4, a kernel without 6": {header + route, "-", true},
	} {
		dir := t.TempDir()
		write := func(file, text string) {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("route", tc.route)
		if tc.inet6 != "-" {
			write("if_inet6", tc.inet6)
		}
		err := hasNoNetwork(dir)
		if (err != nil) != tc.refused || (tc.refused && !strings.Contains(err.Error(), "interface eth0")) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := hasNoNetwork(t.TempDir()); err == nil {
		t.Error("with nothing to read it serves")
	}
}

// verifies: REQ-KEYS-373
//
// The actor opens a port itself only when it is told to, and never beside one from systemd.
func TestThePortIsOpenedHereOnlyWhenAskedFor(t *testing.T) {
	where := Listen{Address: "127.0.0.1:0"}
	if p, err := where.open(activation{}); err == nil {
		t.Errorf("it opened %s", p.Addr())
	}
	where.OpenPort = true
	if p, err := where.open(activation{sockets: "1"}); err == nil || !strings.Contains(err.Error(), "--open-port") {
		t.Errorf("beside a port from systemd: %v, %v", p, err)
	}
	p, err := where.open(activation{})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
}

// ---- a process of its own, with the port as systemd hands it over ----------------------------------------------------

const childDir = "SLUIS_PROGRAMS_CHILD"

// TestChild is the actor in the process that startChild starts. It is no test by itself.
func TestChild(t *testing.T) {
	dir := os.Getenv(childDir)
	if dir == "" {
		t.Skip("startChild runs this")
	}
	if os.Getenv(childDir+"_NETWORK") == "" {
		noNetwork = func() error { return nil }
	}
	e := &env{t: t, dir: dir, log: &journal{}}
	e.log.takes(t)
	at := func(p string) string { return filepath.Join(dir, p) }
	e.wire(at("store"), at("policy"), at("key"), at("emit"))
	ctx, stop := context.WithCancel(t.Context())
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin) // until the test ends the actor
		stop()
	}()
	if err := e.server.Run(ctx, Listen{Address: os.Getenv(childDir + "_LISTEN"), CertFile: at("tls.crt"), KeyFile: at("tls.key")}); err != nil {
		t.Fatal(err)
	}
}

// startChild runs the actor over the actors of e. It returns its process, and what ends it, with its output and its error.
func startChild(t *testing.T, e *env, f *os.File, address string, more ...string) (pid int, end func() (string, error)) {
	t.Helper()
	// The shell knows the id of the process that it becomes, as systemd does.
	c := exec.CommandContext(t.Context(), "/bin/sh", "-c", `LISTEN_PID=$$ exec "$0" "$@"`, os.Args[0], "-test.run=^TestChild$", "-test.v") //nolint:gosec // this test binary
	c.Env = append(os.Environ(), childDir+"="+e.dir, childDir+"_LISTEN="+address, "LISTEN_FDS=1", "LISTEN_FDNAMES="+portName)
	c.Env = append(c.Env, more...)
	c.ExtraFiles = []*os.File{f}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	in, err := c.StdinPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	return c.Process.Pid, func() (string, error) {
		_ = in.Close()
		err := c.Wait()
		return out.String(), err
	}
}

// verifies: REQ-KEYS-371, REQ-KEYS-375
//
// A process that gets the port as systemd hands it over serves. When it ends the port stays open: a call that comes while nobody is
// there is answered by the next process.
func TestTheActorServesThePortFromSystemd(t *testing.T) {
	e := newActors(t)
	l := listenOn(t, "tcp4", "127.0.0.1:0")
	e.listen.Address = l.Addr().String()
	f := fileOf(t, l)
	keeper := e.as("photos/photos-keeper")

	_, end := startChild(t, e, f, e.listen.Address)
	if _, err := seal(keeper, "photos.index", album, []byte("x")); err != nil {
		t.Errorf("the first process: %v", err)
	}
	if out, err := end(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	answer := make(chan error, 1)
	go func() {
		_, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("x"))
		answer <- err
	}()
	select {
	case err := <-answer:
		t.Errorf("nobody is there, and the call ended with %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	_, end = startChild(t, e, f, e.listen.Address)
	if err := <-answer; err != nil {
		t.Errorf("a call between two processes: %v", err)
	}
	if out, err := end(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}

	// A process with a network, and one that is told another address, do not serve.
	_, end = startChild(t, e, f, e.listen.Address, childDir+"_NETWORK=1")
	if out, err := end(); err == nil || !strings.Contains(out, "can open a network connection") {
		t.Errorf("with a network: %v\n%s", err, out)
	}
	_, end = startChild(t, e, f, "192.0.2.11:8443")
	if out, err := end(); err == nil || !strings.Contains(out, "SLUIS_PROGRAMS_LISTEN is 192.0.2.11:8443") {
		t.Errorf("another address: %v\n%s", err, out)
	}
}

// verifies: REQ-KEYS-374
//
// The files of the certificate are read again while the actor runs on a port from systemd: no network and no restart is needed.
func TestTheCertificateIsReadAgain(t *testing.T) {
	e := newActors(t)
	without(t, func() error { return nil })
	l := listenOn(t, "tcp4", "127.0.0.1:0")
	e.listen.Address, e.listen.OpenPort = l.Addr().String(), false
	port, err := e.listen.open(handed(t, fileOf(t, l)))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := e.server.listen(e.listen, port)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- bound.Serve(ctx, "/", e.server.Handler()) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	if _, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("x")); err != nil {
		t.Fatal(err)
	}
	// New files in their places, of a new authority, as a renewal makes them.
	dir := shortDir(t)
	certificate(t, dir, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(e.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// A handshake that fails makes the listener look at once, so the test does not wait for the next time.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		_, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("x"))
		if err == nil {
			break
		}
		if connect.CodeOf(err) != connect.CodeUnavailable || time.Now().After(deadline) {
			t.Fatalf("after the renewal: %v", err)
		}
	}
}
