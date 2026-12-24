//go:build sluis_test

package keyd

import (
	"os"
	"path/filepath"

	"sluis.id/v2/kits/go/rpc"
)

// withTestCallers lets a test of another package run key@ as an ordinary user: with SLUIS_TEST_CALLER_BY_SOCKET=1 the test's own
// uid stands on each socket for the one caller that the socket belongs to, <run-dir>/<caller>/key.sock, and for root on the admin
// socket. It exists only in a build with the tag sluis_test, as the name-resolver seam of the rpc kit does, so a normal build
// cannot rename its callers.
func withTestCallers(s *Server) {
	if os.Getenv("SLUIS_TEST_CALLER_BY_SOCKET") != "1" {
		return
	}
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	s.serverConfig = func(cfg rpc.ServerConfig) rpc.ServerConfig {
		caller := filepath.Base(filepath.Dir(cfg.Socket))
		return rpc.WithNameResolver(cfg, func(uid uint32) (string, uint32, bool) { return caller, 0, uid == self })
	}
	s.adminAllow = func(uid uint32) bool { return uid == self }
}
