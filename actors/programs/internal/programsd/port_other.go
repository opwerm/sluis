//go:build !linux

package programsd

import "errors"

// A port from systemd is there on Linux only.
var errLinuxOnly = errors.New("systemd hands a port over on Linux only")

func listeningTCP(int) error { return errLinuxOnly }

func keptFromTheNetwork() error { return errLinuxOnly }
