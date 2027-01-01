package programsd

import (
	"errors"
	"fmt"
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
