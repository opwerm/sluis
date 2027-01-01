// Command programs seals and opens values for programs outside sluis, under keys that sluis keeps for them (ADR 0093, ADR
// 0110). It serves atoom's seal contract over TLS to Kubernetes workloads.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"path/filepath"

	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	"sluis.id/actors/programs/internal/programsd"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/hardened"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/version"
)

// flags holds the flags beyond the common ones. A socket that is left empty takes the layout of the plan.
type flags struct {
	storeSocket, transportSocket, keySocket, policySocket string
	listen                                                programsd.Listen
	lockMemory                                            bool
}

func (f *flags) add(fs *flag.FlagSet) {
	fs.StringVar(&f.storeSocket, "store-socket", "", "the socket of store@ (default /run/sluis/store/<boundary>.sock)")
	fs.StringVar(&f.transportSocket, "transport-socket", "", "the emit socket of the audit transport (default /run/sluis/audit/<boundary>/emit.sock)")
	fs.StringVar(&f.keySocket, "key-socket", "", "the socket of key@ for this actor (default /run/sluis/key/<boundary>/programs/key.sock)")
	fs.StringVar(&f.policySocket, "policy-socket", "", "the socket of policy (default /run/sluis/policy/<boundary>.sock)")
	fs.StringVar(&f.listen.Address, "listen", "", "the TCP address to serve programs on: an IP address and a port, such as 192.0.2.11:8443. systemd opens the port and hands it over, and serve starts only when it is on this address (ADR 0110)")
	fs.BoolVar(&f.listen.OpenPort, "open-port", false, "for tests without systemd: open the port of --listen here. The process then has a network of its own")
	fs.StringVar(&f.listen.CertFile, "tls-cert", "", "the PEM file of the server certificate with its chain, read again while the actor runs")
	fs.StringVar(&f.listen.KeyFile, "tls-key", "", "the PEM file of the key of the certificate, read again with it")
	fs.BoolVar(&f.lockMemory, "lock-memory", false, "serve only: harden the process before anything is opened: no core file, no debugging by its own user, and its memory never in swap; serve does not start when the host does not allow it. The units of a board give it")
}

// hardenFn is the seam of the hardening step, so that a test does not harden the test process.
var hardenFn = hardened.Process

func (f *flags) server(c cli.Flags) (*programsd.Server, error) {
	if c.Boundary == "" {
		return nil, cli.Usage(errors.New("required: --boundary"))
	}
	if f.listen.Missing() {
		return nil, cli.Usage(errors.New("required: --listen, --tls-cert and --tls-key"))
	}
	orDefault := func(v, def string) string {
		if v != "" {
			return v
		}
		return def
	}
	sh, surl := rpc.Dial(orDefault(f.storeSocket, filepath.Join("/run/sluis/store", c.Boundary+".sock")))
	cfg, err := programsd.NewConfig(storev2alpha1connect.NewStoreServiceClient(sh, surl, rpc.ClientOptions()...), nil)
	if err != nil {
		return nil, err
	}
	// No client of key@: no record of programs names a person, so none needs a pseudonym.
	th, turl := rpc.Dial(orDefault(f.transportSocket, filepath.Join("/run/sluis/audit", c.Boundary, "emit.sock")))
	em, err := audit.New(audit.Config{
		Actor: programsd.Actor, Boundary: c.Boundary, Release: version.Version,
		Transport: transportv1alpha1connect.NewTransportServiceClient(th, turl, rpc.ClientOptions()...),
	})
	if err != nil {
		return nil, cli.Usage(err)
	}
	ph, purl := rpc.Dial(orDefault(f.policySocket, filepath.Join("/run/sluis/policy", c.Boundary+".sock")))
	kh, kurl := rpc.Dial(orDefault(f.keySocket, filepath.Join("/run/sluis/key", c.Boundary, programsd.Actor, "key.sock")))
	return programsd.New(programsd.Options{
		Config: cfg, Audit: em,
		Policy: policyv2alpha1connect.NewPolicyServiceClient(ph, purl, rpc.ClientOptions()...),
		Keys:   keyv2alpha1connect.NewKeyServiceClient(kh, kurl, rpc.ClientOptions()...),
	})
}

func main() {
	var f flags
	cli.Main(programsd.Actor, commands(&f), f.add)
}

func commands(f *flags) cli.Commands {
	return cli.Commands{
		Serve: func(ctx context.Context, c cli.Flags) error {
			// First of all: from here on no opened value can reach a core file or the swap.
			if f.lockMemory {
				hardenedCtx, stop, err := hardenFn(ctx)
				if err != nil {
					return err
				}
				defer stop()
				ctx = hardenedCtx
			}
			if c.Socket != "" {
				return cli.Usage(fmt.Errorf("%s serves no Unix socket", programsd.Actor))
			}
			s, err := f.server(c)
			if err != nil {
				return err
			}
			return s.Run(ctx, f.listen)
		},
		Check: func(ctx context.Context, c cli.Flags) error {
			s, err := f.server(c)
			if err != nil {
				return err
			}
			if bad := s.Check(ctx, f.listen); len(bad) > 0 {
				slog.Error("check failed", "paths", bad)
				return cli.Refused(bad...)
			}
			return nil
		},
	}
}
