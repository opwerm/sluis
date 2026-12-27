// Command key is key@: it holds a boundary's keys, and seals, opens, signs and makes keyed hashes for the actors
// of its boundary (ADR 0006).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"strings"

	"sluis.id/actors/key/internal/keyd"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/hardened"
)

// flags holds the flags of key@ beyond the common ones.
type flags struct {
	runDir, storeSocket, driverSocket, transportSocket, node, configDir, stateDir string
	wraps, lockMemory                                                             bool
}

func (f *flags) add(fs *flag.FlagSet) {
	fs.StringVar(&f.runDir, "run-dir", "", "the directory with one subdirectory per caller, /run/sluis/key/<boundary>")
	fs.StringVar(&f.storeSocket, "store-socket", "", "the socket of store@, /run/sluis/store/<boundary>.sock")
	fs.StringVar(&f.driverSocket, "driver-socket", "", "the socket of the key-store driver, <run-dir>/driver/key-store.sock")
	fs.StringVar(&f.transportSocket, "transport-socket", "", "the emit socket of the audit transport, /run/sluis/audit/<boundary>/emit.sock")
	fs.StringVar(&f.configDir, "config-dir", "", "the boundary's config directory, /etc/sluis/config/<boundary>, read-only to key@: it reads the plain KeyPlan, Boundary and key revocation declaration there, and trusts the source it reads, not store@ (no configuration is signed)")
	fs.StringVar(&f.stateDir, "state-dir", "", "key@'s own durable state, /var/lib/sluis-state/<boundary>/key: the set of the keys it has seen revoked and the file of its node's pair, kept across restarts")
	fs.StringVar(&f.node, "node", "", "the recipient label base of this node: node-1 locally, the board's short name on a board")
	fs.BoolVar(&f.wraps, "wraps", false, "check only: also look at the data key wraps of every tenant, and fail while a data key lacks one for a listed recipient")
	fs.BoolVar(&f.lockMemory, "lock-memory", false, "serve only: harden the process before a key is opened: no core file, no debugging by its own user, and its memory never in swap; serve does not start when the host does not allow it. The units of a board give it")
}

// hardenFn is the seam of the hardening step, so that a test does not harden the test process.
var hardenFn = hardened.Process

func (f *flags) server(c cli.Flags) (*keyd.Server, error) {
	var missing []string
	for name, v := range map[string]string{
		"boundary": c.Boundary, "run-dir": f.runDir, "store-socket": f.storeSocket,
		"driver-socket": f.driverSocket, "transport-socket": f.transportSocket, "node": f.node, "config-dir": f.configDir, "state-dir": f.stateDir,
	} {
		if v == "" {
			missing = append(missing, "--"+name)
		}
	}
	if len(missing) > 0 {
		return nil, cli.Usage(fmt.Errorf("required: %s", strings.Join(missing, ", ")))
	}
	a, err := newEmitter(c.Boundary, f.transportSocket)
	if err != nil {
		return nil, cli.Usage(err)
	}
	s, err := keyd.New(keyd.Config{
		Boundary: c.Boundary, RunDir: f.runDir, StoreSocket: f.storeSocket,
		DriverSocket: f.driverSocket, TransportSocket: f.transportSocket, Node: f.node, ConfigDir: f.configDir, StateDir: f.stateDir,
		Auditor: a, CheckWraps: f.wraps,
	})
	if err != nil {
		return nil, cli.Usage(err)
	}
	return s, nil
}

func main() {
	var f flags
	cli.Main("key", commands(&f), f.add)
}

func commands(f *flags) cli.Commands {
	return cli.Commands{
		Serve: func(ctx context.Context, c cli.Flags) error {
			s, err := f.server(c)
			if err != nil {
				return err
			}
			// The flags are valid and no key has been opened: Run opens the first one.
			if f.lockMemory {
				hardenedCtx, stop, err := hardenFn(ctx)
				if err != nil {
					return err
				}
				defer stop()
				ctx = hardenedCtx
			}
			return s.Run(ctx)
		},
		Check: func(ctx context.Context, c cli.Flags) error {
			s, err := f.server(c)
			if err != nil {
				return err
			}
			if err := s.Check(ctx); err != nil {
				slog.Error("check failed", "err", err)
				return cli.Refused(err.Error())
			}
			return nil
		},
	}
}
