// Command yubikey-piv is the card key driver of key@: the key-store port over the keys of a board's YubiKey, through
// piv-go and pcsc-lite (ADR 0006, 0012, 0013). It holds the card exclusively and starts locked: it has no PIN until
// an administrator delivers it on the local admin socket with `sluis node unlock`.
//
//	yubikey-piv serve --socket PATH --admin-socket PATH --node NAME --environment development|staging|production
//	              --config-dir PATH --state-dir PATH [--reader NAME] [--serial N] [--socket-gid GID]
//	yubikey-piv check [--reader NAME] [--serial N]
//	yubikey-piv version
//
// The executable that talks to a card is built natively with the tag atoom_card and CGO_ENABLED=1 (`just
// build-arm64-native`). A build without the tag has the same commands and refuses to open a card.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"atoom.id/common/harden"
	"atoom.id/key/yubikeypiv"

	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
)

// This is the host of the card key driver: sluis's sockets with peer credentials, the registry owner, the command line, the peers'
// keys of a PIN release (keyplan.go) and the rule that allows one (allow.go). The PIN release is served on a socket of its own,
// pinrelease.ReleaseSocket of --socket, with the same owner, group, mode and peer check: only key@ connects to either. The driver
// itself, its handler and its logic, is the library
// atoom.id/key/yubikeypiv; the executable that talks to a card is built natively with the tag atoom_card. The host declares
// the purposes the driver serves: pinrelease.CardPurposes, the purposes of atoom's purpose.Reference() that a card of sluis serves (the
// ten rows of version 1, ADR 0006), each in its default slot, and the PIN release domains the cards of sluis were made with
// (pinrelease.Domains). Since atoom 0.7.0 the driver knows no environment (atoom's record 0021): the host maps sluis's environment to
// the driver's switch, development to AllowFactoryDefaults. Since atoom 0.19.0 the library's Run does not harden the process: serve does
// it (hardenProcess, atoom's record 0049) as soon as the flags are checked, which needs no I/O, and before the KeyPlan in the config directory
// is read and before any socket, file or card is opened, so the process is closed to dumps, free of debug endpoints and locked out of swap before
// the card is opened or a PIN is delivered.

// name is the registry name of the driver's user; its owner is key.
const name = "driver-key-yubikey-piv"

// owner returns the actor that owns the driver: key. The driver's socket serves nobody else.
func owner() string {
	o, _ := registry.DriverOwner(name)
	return o
}

// The environments a host of sluis names (ADR 0006, ADR 0011).
const (
	development = "development"
	staging     = "staging"
	production  = "production"
)

// floor checks the environment: a usage error for a value that is not one. This driver runs in every environment.
func floor(environment string) error {
	switch environment {
	case development, staging, production:
		return nil
	}
	return cli.Usage(errors.New("--environment must be development, staging or production"))
}

// peerName names the caller of a call for the journal.
func peerName(ctx context.Context) string {
	if p, ok := rpc.PeerFromContext(ctx); ok {
		return p.Name
	}
	return ""
}

// keyServerConfig is the socket of the key-store service: mode 0600 for the driver's user alone, and only the owner may call.
func keyServerConfig(boundary, socket string) rpc.ServerConfig {
	return rpc.ServerConfig{
		Actor:    name,
		Boundary: boundary,
		Socket:   socket,
		Mode:     0o600,
		Allow:    rpc.OwnerOnly(owner()),
	}
}

// releaseServerConfig is the socket of the PIN release service: beside the key-store socket, and with its owner, group, mode and
// peer check.
func releaseServerConfig(key rpc.ServerConfig) rpc.ServerConfig {
	key.Socket = pinrelease.ReleaseSocket(key.Socket)
	return key
}

// refused turns what the library refuses into the exit status of a refusal; a missing serial is a usage error.
func refused(err error) error {
	var pe *yubikeypiv.Problems
	switch {
	case errors.As(err, &pe):
		return cli.Refused(pe.List...)
	case errors.Is(err, yubikeypiv.ErrSerial):
		return cli.Usage(errors.New("--serial is required outside development: the driver is bound to one card"))
	}
	return err
}

func main() {
	cli.Main("yubikey-piv", cli.Commands{Serve: serve, Check: check}, flags)
}

// readerHelp is the text of --reader, as the library's own command says it: the driver connects to this reader only, and
// refuses to choose among several. Without it, the only reader there is gets opened.
const readerHelp = "the exact PC/SC reader name of the card; required when there is more than one reader (the refusal lists them), and the only reader the driver connects to"

// runDriver and checkCardFn are the seams of the two calls that open a card: a test replaces them to see the options that
// reach the library, which chooses the reader. Nothing else replaces them.
var (
	runDriver   = yubikeypiv.Run
	checkCardFn = yubikeypiv.Check
)

func flags(fs *flag.FlagSet) {
	fs.String("environment", "", "development, staging or production (required); only development makes a key with the factory management key")
	fs.String("node", "", "the node whose card this is (required for serve)")
	fs.String("admin-socket", "", "the absolute path of the local admin socket that takes the PIN (required for serve); root only")
	fs.Uint("serial", 0, "the serial number of the card the driver is bound to; required outside development (in development, none means the only card, and two cards are refused)")
	fs.String("reader", "", readerHelp)
	fs.String("config-dir", "", "the boundary's config directory (required for serve), mounted read-only: the driver reads the KeyPlan of a PIN release from it, as key@ does")
	fs.String("state-dir", "", "the driver's own state directory, mode 0700 (required for serve)")
	fs.Uint("socket-gid", 0, "open the socket (mode 0660) to this group, which the owner joins; 0 keeps mode 0600 for the driver's user alone")
}

func value(f cli.Flags, name string) string {
	if fl := f.Extra.Lookup(name); fl != nil {
		return fl.Value.String()
	}
	return ""
}

func serial(f cli.Flags) (uint32, error) {
	s := value(f, "serial")
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, cli.Usage(errors.New("--serial is not a serial number"))
	}
	return uint32(n), nil
}

// hardenProcess hardens the process before the card or the PIN is touched (atoom's record 0049). Since atoom 0.19.0 the library's Run
// no longer does it: it is a call of the host. The steps are non-dumpable, no core file, no heap profile or debug endpoint, and the
// memory out of swap (locked, or a host with no swap that a watcher keeps checking). A step that fails refuses the start. When the
// watcher finds swap on a host that runs without the lock, it cancels the returned context, which has Run wipe the PIN and close the
// card, and the process exits with harden.ExitCodeSwapLoss.
func hardenProcess(ctx context.Context) (context.Context, context.CancelFunc, error) {
	report, err := harden.Process()
	if err != nil {
		return nil, nil, fmt.Errorf("the process cannot be hardened, so the driver does not start: %w", err)
	}
	slog.Info("process hardened", "steps", report.String())
	ctx, stop := context.WithCancel(ctx)
	harden.OnSwapLoss(func(reason error) {
		slog.Error("swap found while running without a memory lock, stopping", "err", reason)
		stop()
		time.Sleep(swapLossGrace)
	})
	return ctx, stop, nil
}

// swapLossGrace is how long the swap-loss hook lets Run wipe the PIN and close the card; harden gives a hook a few seconds and then exits.
const swapLossGrace = 2 * time.Second

// hardenFn is the seam of the hardening step: serve calls it once the flags are valid, and a test replaces it so that a host that
// does not allow the memory lock can still reach what follows.
var hardenFn = hardenProcess

// keyServerFn and adminAllowed are the seams of the two peer checks, for the test against a real card (realcard_test.go): it runs as an
// ordinary user, which is neither the user of key@ nor root. Nothing else replaces them.
var (
	keyServerFn = keyServerConfig
	// The administrator of a node is root, reached through sudo.
	adminAllowed = func(uid uint32) bool { return uid == 0 }
)

func serve(ctx context.Context, f cli.Flags) error {
	env := value(f, "environment")
	if env == "" {
		return cli.Usage(errors.New("--environment is required"))
	}
	// The environment is checked before anything is opened: no socket, no card.
	if err := floor(env); err != nil {
		return err
	}
	if f.Socket == "" {
		return cli.Usage(errors.New("--socket is required"))
	}
	adminSocket, node := value(f, "admin-socket"), value(f, "node")
	if adminSocket == "" {
		return cli.Usage(errors.New("--admin-socket is required"))
	}
	if node == "" {
		return cli.Usage(errors.New("--node is required"))
	}
	// The PIN release reads the KeyPlan itself from the boundary's config directory, which it reads and never writes (ADR 0006,
	// "Touch and PIN"); the state directory is the library's own.
	configDir, stateDir := value(f, "config-dir"), value(f, "state-dir")
	if configDir == "" || stateDir == "" {
		return cli.Usage(errors.New("--config-dir and --state-dir are required"))
	}
	sn, err := serial(f)
	if err != nil {
		return err
	}
	// The driver is bound to one card outside development, so that a genuine YubiKey that is not the board's cannot be
	// adopted because its attestations match the slot map.
	if env != development && sn == 0 {
		return cli.Usage(errors.New("--serial is required outside development"))
	}
	cfg := keyServerFn(f.Boundary, f.Socket)
	// The owner is another uid: a group that only the owner joins may connect. OwnerOnly still decides who may call.
	if gid := value(f, "socket-gid"); gid != "0" && gid != "" {
		n, err := strconv.ParseUint(gid, 10, 32)
		if err != nil {
			return cli.Usage(errors.New("--socket-gid is not a group number"))
		}
		cfg.Mode, cfg.GID = 0o660, uint32(n)
	}
	// Every flag is valid, and nothing has been read or opened. Harden now, before the KeyPlan in the config directory is read and
	// before any socket, file, state directory or card is opened (atoom's record 0049). A usage error above never reaches this
	// step, so it does not depend on what the host allows.
	ctx, stop, err := hardenFn(ctx)
	if err != nil {
		return err
	}
	defer stop()
	// Root alone delivers the PIN (adminAllowed): the socket is mode 0600 and the driver checks the peer's uid again before
	// it reads the PIN.
	admin := yubikeypiv.AdminConfig{Socket: adminSocket, Allow: adminAllowed}
	// The peers' keys of a PIN release are read here, from the config directory; nothing that key@ passes names them.
	peers, err := newPlanKeys(configDir, cfg.Boundary)
	if err != nil {
		return err
	}
	releaseCfg := releaseServerConfig(cfg)
	host := yubikeypiv.Host{
		HandlerOptions: rpc.HandlerOptions(cfg),
		Serve: func(ctx context.Context, path string, h http.Handler) error {
			return rpc.Serve(ctx, cfg, rpc.Handler{Path: path, H: h})
		},
		ServeRelease: func(ctx context.Context, path string, h http.Handler) error {
			return rpc.Serve(ctx, releaseCfg, rpc.Handler{Path: path, H: h})
		},
	}
	opts := yubikeypiv.Options{AllowFactoryDefaults: env == development, PinReleaseDomains: pinrelease.Domains, Purposes: pinrelease.CardPurposes(), Node: node, Boundary: cfg.Boundary, Serial: sn, Reader: value(f, "reader"), PeerKeys: peers, Allow: newReleaseRule(time.Now).Allow, StateDir: stateDir, Caller: peerName}
	return refused(runDriver(ctx, opts, host, admin))
}

// check opens the card, applies the firmware floor and verifies the attestation of every key it holds. It
// writes nothing. The card is exclusive, so it cannot run beside a driver that serves.
func check(_ context.Context, f cli.Flags) error {
	env := value(f, "environment")
	if env == "" {
		env = staging // check never makes a key; the environment only has to be a real one
	}
	if err := floor(env); err != nil {
		return err
	}
	sn, err := serial(f)
	if err != nil {
		return err
	}
	if env != development && sn == 0 {
		return cli.Usage(errors.New("--serial is required outside development"))
	}
	return refused(checkCardFn(yubikeypiv.Options{AllowFactoryDefaults: env == development, PinReleaseDomains: pinrelease.Domains, Purposes: pinrelease.CardPurposes(), Serial: sn, Reader: value(f, "reader")}))
}
