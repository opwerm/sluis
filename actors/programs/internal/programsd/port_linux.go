package programsd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// listeningTCP says whether an open file is a TCP socket that listens, over IPv4 or IPv6. From here on no program that this process
// starts inherits it.
func listeningTCP(fd int) error {
	syscall.CloseOnExec(fd)
	option := func(o int) int {
		v, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, o)
		if err != nil {
			return -1
		}
		return v
	}
	if _, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE); err != nil {
		return fmt.Errorf("it is no socket (%w)", err)
	}
	if d := option(syscall.SO_DOMAIN); d != syscall.AF_INET && d != syscall.AF_INET6 {
		return errors.New("it is no Internet socket")
	}
	if option(syscall.SO_TYPE) != syscall.SOCK_STREAM || option(syscall.SO_PROTOCOL) != syscall.IPPROTO_TCP {
		return errors.New("it is no TCP socket")
	}
	if option(syscall.SO_ACCEPTCONN) != 1 {
		return errors.New("it does not listen: the socket unit has Accept=no")
	}
	return nil
}

// keptFromTheNetwork holds both: no Internet socket can be opened, and there is no network that one would reach.
func keptFromTheNetwork() error {
	if err := cannotOpenASocket(); err != nil {
		return err
	}
	return hasNoNetwork("/proc/self/net")
}

// hasNoNetwork reads the routes of IPv4 and the addresses of IPv6 of the network namespace of this process. With
// PrivateNetwork=yes there is loopback alone, which has no route in the first file and its own address in the second. An interface
// that is only there and has neither reaches nothing: a kernel puts some tunnel interfaces in every namespace. It reads files, and
// no netlink, which RestrictAddressFamilies=AF_UNIX forbids.
func hasNoNetwork(dir string) error {
	routes, err := os.ReadFile(filepath.Join(dir, "route")) //nolint:gosec // G304: /proc/self/net, or the directory of a test
	if err != nil {
		return fmt.Errorf("programs cannot tell whether it has a network, so it does not serve: %w", err)
	}
	addresses, err := os.ReadFile(filepath.Join(dir, "if_inet6")) //nolint:gosec // G304: as above
	// A kernel without IPv6 has no such file.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("programs cannot tell whether it has a network, so it does not serve: %w", err)
	}
	var out []string
	for i, line := range strings.Split(string(routes), "\n") {
		if f := strings.Fields(line); i > 0 && len(f) > 0 && f[0] != "lo" { // the first line names the columns
			out = append(out, f[0])
		}
	}
	for _, line := range strings.Split(string(addresses), "\n") {
		if f := strings.Fields(line); len(f) == 6 && f[5] != "lo" {
			out = append(out, f[5])
		}
	}
	if len(out) > 0 {
		return fmt.Errorf("this process has a network (interface %s), and programs serves a port from systemd only without one: its unit has PrivateNetwork=yes, so look for a drop-in that takes it away", out[0])
	}
	return nil
}

// cannotOpenASocket tries to open a socket of IPv4 and of IPv6. EAFNOSUPPORT is the answer under RestrictAddressFamilies=AF_UNIX.
func cannotOpenASocket() error {
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		if !errors.Is(err, syscall.EAFNOSUPPORT) {
			return errors.New("this process can open a network connection, and programs serves a port from systemd only without a network: its unit has RestrictAddressFamilies=AF_UNIX and PrivateNetwork=yes, so look for a drop-in that takes them away")
		}
	}
	return nil
}
