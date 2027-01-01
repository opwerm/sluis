package programsd

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
)

// portName is the name that the socket unit gives the port, FileDescriptorName= (tools/gen/units).
const portName = "programs"

// activation is what systemd says to a process about the sockets that it hands over, sd_listen_fds(3). The sockets are the open
// files from first on.
type activation struct {
	pid, sockets, names string
	first               int
}

// fromSystemd takes the words of systemd out of the environment, so that nothing that this process starts takes them for its own.
func fromSystemd() activation {
	a := activation{pid: os.Getenv("LISTEN_PID"), sockets: os.Getenv("LISTEN_FDS"), names: os.Getenv("LISTEN_FDNAMES"), first: 3}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID"} {
		_ = os.Unsetenv(name)
	}
	return a
}

// any says whether systemd handed something over, to this process or another.
func (a activation) any() bool { return a.pid != "" || a.sockets != "" || a.names != "" }

// one says whether it is one socket with the name of the port, for this process.
func (a activation) one() error {
	if !a.any() {
		return errors.New("systemd handed over no port: start sluis-programs@<boundary>.socket, which opens it (docs/runtimes/bare-metal.md, \"The port of programs\")")
	}
	if a.pid != strconv.Itoa(os.Getpid()) {
		return fmt.Errorf("LISTEN_PID is %q: what systemd handed over is for another process", a.pid)
	}
	if n, err := strconv.Atoi(a.sockets); err != nil || n != 1 {
		return fmt.Errorf("LISTEN_FDS is %q, and programs takes one port: a drop-in of the socket unit first empties ListenStream= and then sets it once", a.sockets)
	}
	if a.names != portName {
		return fmt.Errorf("LISTEN_FDNAMES is %q, and the port of programs has the name %q", a.names, portName)
	}
	return nil
}

// address reads an address of the operator. It is an IP address with a port: this process has no network, so it can resolve no
// name. It is one address and never all of them: a host gets networks that the operator did not think of.
func address(s string) (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil || a.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("the address %q is not an IP address with a port, such as 192.0.2.11:8443 or [2001:db8::11]:8443", s)
	}
	if a = plain(a); a.Addr().IsUnspecified() {
		return netip.AddrPort{}, fmt.Errorf("the address %q is every address of the host: name the one on the network of the programs, such as 192.0.2.11:8443", s)
	}
	return a, nil
}

// plain writes an IPv4 address in IPv6 as the IPv4 address that it is.
func plain(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }

// handedOver takes the port that systemd opened. It takes one listening TCP socket on the address of the operator, and refuses
// everything else: what is wrong here is a mistake in a unit, and a service on another address than the operator thinks is worse
// than none.
func handedOver(a activation, want string) (net.Listener, error) {
	at, err := address(want)
	if err != nil {
		return nil, err
	}
	if err := a.one(); err != nil {
		return nil, err
	}
	if err := listeningTCP(a.first); err != nil {
		return nil, fmt.Errorf("what systemd handed over is not the port of programs: %w", err)
	}
	f := os.NewFile(uintptr(a.first), portName)
	l, err := net.FileListener(f) // a copy
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("the port that systemd handed over cannot be used: %w", err)
	}
	got, ok := l.Addr().(*net.TCPAddr)
	if !ok || plain(got.AddrPort()) != at {
		_ = l.Close()
		return nil, fmt.Errorf("systemd opened %s, and SLUIS_PROGRAMS_LISTEN is %s: ListenStream= in the drop-in of the socket unit says the same address", l.Addr(), at)
	}
	return l, nil
}

// open is the port of the actor: the one that systemd hands over, or, with OpenPort, one of its own.
func (l Listen) open(a activation) (net.Listener, error) {
	if !l.OpenPort {
		p, err := handedOver(a, l.Address)
		if err != nil {
			return nil, err
		}
		if err := noNetwork(); err != nil {
			_ = p.Close()
			return nil, err
		}
		return p, nil
	}
	if a.any() {
		return nil, errors.New("--open-port opens the port, and systemd handed one over too: leave out the one or the other")
	}
	return net.Listen("tcp", l.Address) //nolint:noctx // it opens at once
}

// noNetwork says whether this process is kept from the network, as its unit promises (RestrictAddressFamilies=AF_UNIX and
// PrivateNetwork=yes). A flaw in it could otherwise send an opened key to anybody, so without both it does not serve. A test sets it.
var noNetwork = keptFromTheNetwork
