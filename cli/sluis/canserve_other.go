//go:build !linux

package main

import (
	"context"
	"net"
)

// dialAs needs the credentials of a Linux thread; nodes run Linux.
func dialAs(context.Context, string, int, int) (net.Conn, error) { return nil, errCannotBecome }
