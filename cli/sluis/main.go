// Command sluis is the command-line tool of sluis (docs/reference/cli.md). This build has login, token, logout,
// kube, kubeconfig, aws, the kv commands, sessions list and end, persons hold, release, holds, passkeys, remove-passkey,
// logouts and rewrap, audit verify, config check and explain, doctor, node unlock, status and can-serve, key request, install, status, revoke, rotate,
// generations and retire, and
// version; the rest of the tree belongs to later milestones.
//
// The commands follow the conventions of kits/go/cli: the exit codes 0 done, 1 failed, 2 usage and 3 refused, and
// the global flags --boundary, --output and --log-level. The kit's Run knows only serve, check, version and
// conformance, so this executable dispatches its own commands and hands version to the kit.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sluis.id/kits/go/cli"
)

// app holds what a command needs from its surroundings. Tests replace the fields; main uses the defaults.
type app struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	hc             *http.Client
	openBrowser    func(url string) error
	now            func() time.Time
	// sleep is the wait between two polls: of a device sign-in, or of the programs that are told of an end; nil is a timer.
	sleep func(ctx context.Context, d time.Duration) error
	// stdin is where a PIN is read from when no descriptor is named.
	stdin io.Reader
	// terminal says whether stdin is a terminal; nil looks at it.
	terminal func() bool
	// secretFd opens the descriptor named by --secret-fd (cli.md, "Conventions").
	secretFd func(fd int) io.Reader
	// boundary is the --boundary flag of the running command.
	boundary string
	// hostname is what `key request` names its files by; nil is os.Hostname.
	hostname func() (string, error)
	// jsonOut is true when the running command prints the one JSON object of cli.md.
	jsonOut bool
	// selfPath is where this executable is, for the store helper beside it; nil is os.Executable.
	selfPath func() (string, error)
	// os is the operating system the command acts as on; empty is runtime.GOOS.
	os string
	// version is the release this executable belongs to; empty is kits/go/version.
	version string
	// confirmEvery is the time between two rounds of the confirmation of `key revoke`; zero is the default.
	confirmEvery time.Duration
	// host is what `doctor` reads of the machine; nil is the real one.
	host *host
	// stateRoot is where the units keep their state, and askBackup asks exporter@ of a boundary for a run; both are seams of the tests,
	// and empty and nil are the real ones.
	stateRoot string
	askBackup func(ctx context.Context, boundary string) error
	// lockWait is how long a command waits for the lock of a sign-in; zero is the default.
	lockWait time.Duration
	// seams are what a test of `node can-serve` replaces; all zero is the real machine.
	seams canServeSeams
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	a := &app{
		stdout:      os.Stdout,
		stderr:      os.Stderr,
		getenv:      os.Getenv,
		hc:          newHTTPClient(),
		openBrowser: openBrowser,
		now:         time.Now,
		secretFd:    func(fd int) io.Reader { return os.NewFile(uintptr(fd), "secret") },
		stdin:       os.Stdin,
	}
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// command is one command of the tree. flags adds its own flags to the set; run does the work and fills res.
type command struct {
	name  string
	flags func(fs *flag.FlagSet)
	run   func(ctx context.Context, positional []string, res *result) error
}

const usageText = `usage: sluis <command> [flags]

commands:
  login                    sign in at an OpenID Connect issuer
  login --device           sign in from a machine with no browser: print an address and a code to enter there
  token --audience ID      print an access token for an audience
  logout                   end the session at the issuer and remove its tokens from the cache (--local: only remove them)
  kube --audience ID       print the token of an audience as a Kubernetes ExecCredential (the kubeconfig runs this)
  kubeconfig               print a kubeconfig that runs sluis kube (--audience, --server, --certificate-authority, --name)
  aws                      print AWS credentials of a role for credential_process (--audience, --role-arn, --region,
                           --duration, --sts-endpoint)
  kv get STORE PATH        print a secret of a key-value store (--version N)
  kv put STORE PATH        write the next version from standard input or --file, one JSON object (--cas N)
  kv list STORE [FOLDER]   print the names directly below a folder
  kv metadata STORE PATH   print the version table and the settings of a secret; change a setting with --if-match ETAG (--max-versions N,
                           --cas-required true|false, --delete-version-after DURATION, --custom NAME=VALUE, --no-custom)
  kv delete STORE PATH     hide versions (--versions N,N); their values are kept and can be brought back
  kv undelete STORE PATH   bring hidden versions back (--versions N,N)
  kv destroy STORE PATH    remove versions for good (--versions N,N), or the whole secret (--secret --if-match ETAG)
  kv rewrap STORE          seal every value of a store under the newest generation of its key (--generation N)
  sessions list            print the sign-ins and agents of another person (--person UPSTREAM/VALUE)
  sessions end             end one of them or all (--person UPSTREAM/VALUE, and --session N or --agent N
                           of the last list, or --all)
  persons hold             hold a person: no sign-in, refresh or exchange; then end their sign-ins (--person UPSTREAM/VALUE,
                           --reason TEXT; --keep-sign-ins: only hold)
  persons release          take the hold of a person away (--person UPSTREAM/VALUE)
  persons holds            list who is held, by whom, since when and why
  persons passkeys         list the passkeys of a person (--person UPSTREAM/VALUE)
  persons remove-passkey   remove one passkey of a person, then end their sign-ins (--person UPSTREAM/VALUE, --passkey ID;
                           --keep-sign-ins: only remove)
  persons logouts          list the programs where a session of a person ended in the last 24 hours, and whether
                           each was told (--person UPSTREAM/VALUE)
                           every persons command above with --local --boundary NAME: as root on a node where session
                           runs, without a sign-in
  persons rewrap           seal the records of people again after a new generation of their data key
                           (--data-generation N, --credential-generation N)
  audit verify DIR         check a tiled audit log offline
  config check DIR         validate the bootstrap file and the signed config documents in DIR offline,
                           with store@'s own rules (runs the store executable; Linux only)
  config explain DIR       print what each setting of the bootstrap file and the documents in DIR resolves to,
                           and its layer, version and source (--field PATH limits it)
  doctor                   check the host before a key is made on it: kernel, random numbers, systemd and the clock (read only)
  node unlock NODE         give the locked card driver of this node its PIN (standard input or --secret-fd)
  node status NODE         say whether the card driver of this node holds its PIN: locked or unlocked (no PIN is read)
  node can-serve NODE      say whether this node can serve sign-ins now: exit 0 yes, 3 no, 1 could not find out (read only;
                           root; --key-set also fetches the key set, which entry audits)
  key request              make the request of the boundary's intermediate (--dns-zone, --leaf-needs-ip, --out) for root custody
  key install DIR          check the answers in DIR (--ca-bundle, --root-list) and hand one certificate to key@, for the key of --boundary on this node
  key status               list the keys key@ holds on this node with their store, fingerprint and certificate expiry; exit 10, 11 or 12
                           for a notice (60 days), an alert (30) or a critical alert (14 days or expired)
  key revoke               write a key revocation declaration (--kid, --reason), or deliver a signed one to key@
                           on this node (--declaration FILE), then check that the keys left the key
                           sets (--issuer, --entry-socket, --wait; exit 5 when not confirmed); --check only looks again.
                           --node NODE withdraws a stolen or lost board from a board that is left: its keys and its pair
  key rotate               make a new generation of one data key through key@ on this node (--store NAME, --program-key NAME or
                           --purpose PURPOSE with --tenant NAME; --generation N); the older values stay readable
  key generations          list the generations of one data key, when each can be retired and what to do (the same flags)
  key retire               delete one old generation of a data key for good (--generation N; --dry-run, --values-moved,
                           --compromised, --confirm-generation N where there is no terminal)
  version                  print the version

flags:
  --boundary NAME     the boundary a command acts on
  --output text|json  text by default
  --log-level LEVEL   debug, info, warn or error (default info)
  --no-color          no colour in text output
`

func (a *app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(a.stderr, usageText)
		return cli.ExitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(a.stdout, usageText)
		return cli.ExitOK
	case "version":
		return cli.Run(ctx, "sluis", cli.Commands{}, nil, args, a.stdout, a.stderr)
	case "doctor":
		return a.exec(ctx, a.doctorCommand(), args[1:])
	case "login":
		return a.exec(ctx, a.loginCommand(), args[1:])
	case "token":
		return a.exec(ctx, a.tokenCommand(), args[1:])
	case "logout":
		return a.exec(ctx, a.logoutCommand(), args[1:])
	case "kube":
		return a.exec(ctx, a.kubeCommand(), args[1:])
	case "kubeconfig":
		return a.exec(ctx, a.kubeconfigCommand(), args[1:])
	case "aws":
		return a.exec(ctx, a.awsCommand(), args[1:])
	case "kv":
		if len(args) > 1 {
			switch args[1] {
			case "get":
				return a.exec(ctx, a.kvGetCommand(), args[2:])
			case "put":
				return a.exec(ctx, a.kvPutCommand(), args[2:])
			case "list":
				return a.exec(ctx, a.kvListCommand(), args[2:])
			case "metadata":
				return a.exec(ctx, a.kvMetadataCommand(), args[2:])
			case "delete":
				return a.exec(ctx, a.kvDeleteCommand(), args[2:])
			case "undelete":
				return a.exec(ctx, a.kvUndeleteCommand(), args[2:])
			case "destroy":
				return a.exec(ctx, a.kvDestroyCommand(), args[2:])
			case "rewrap":
				return a.exec(ctx, a.kvRewrapCommand(), args[2:])
			}
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: kv: expected the command get, put, list, metadata, delete, undelete, destroy or rewrap\n\n%s", usageText)
		return cli.ExitUsage
	case "sessions":
		if len(args) > 1 && args[1] == "list" {
			return a.exec(ctx, a.sessionsListCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "end" {
			return a.exec(ctx, a.sessionsEndCommand(), args[2:])
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: sessions: expected the command list or end\n\n%s", usageText)
		return cli.ExitUsage
	case "persons":
		if len(args) > 1 {
			switch args[1] {
			case "hold":
				return a.exec(ctx, a.personsHoldCommand(), args[2:])
			case "release":
				return a.exec(ctx, a.personsReleaseCommand(), args[2:])
			case "holds":
				return a.exec(ctx, a.personsHoldsCommand(), args[2:])
			case "passkeys":
				return a.exec(ctx, a.personsPasskeysCommand(), args[2:])
			case "remove-passkey":
				return a.exec(ctx, a.personsRemovePasskeyCommand(), args[2:])
			case "logouts":
				return a.exec(ctx, a.personsLogoutsCommand(), args[2:])
			case "rewrap":
				return a.exec(ctx, a.personsRewrapCommand(), args[2:])
			}
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: persons: expected the command hold, release, holds, passkeys, remove-passkey, logouts or rewrap\n\n%s", usageText)
		return cli.ExitUsage
	case "audit":
		if len(args) > 1 && args[1] == "verify" {
			return a.exec(ctx, a.auditVerifyCommand(), args[2:])
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: audit: expected the command verify\n\n%s", usageText)
		return cli.ExitUsage
	case "config":
		if len(args) > 1 && args[1] == "check" {
			return a.exec(ctx, a.configCheckCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "explain" {
			return a.exec(ctx, a.configExplainCommand(), args[2:])
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: config: expected the command check or explain\n\n%s", usageText)
		return cli.ExitUsage
	case "node":
		if len(args) > 1 && args[1] == "unlock" {
			return a.exec(ctx, a.unlockCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "status" {
			return a.exec(ctx, a.statusCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "can-serve" {
			return a.exec(ctx, a.canServeCommand(), args[2:])
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: node: expected the command unlock, status or can-serve\n\n%s", usageText)
		return cli.ExitUsage
	case "key":
		if len(args) > 1 && args[1] == "revoke" {
			return a.exec(ctx, a.revokeCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "request" {
			return a.exec(ctx, a.requestCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "install" {
			return a.exec(ctx, a.installCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "status" {
			return a.exec(ctx, a.keyStatusCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "rotate" {
			return a.exec(ctx, a.keyRotateCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "generations" {
			return a.exec(ctx, a.keyGenerationsCommand(), args[2:])
		}
		if len(args) > 1 && args[1] == "retire" {
			return a.exec(ctx, a.keyRetireCommand(), args[2:])
		}
		_, _ = fmt.Fprintf(a.stderr, "sluis: key: expected the command request, install, status, revoke, rotate, generations or retire\n\n%s", usageText)
		return cli.ExitUsage
	default:
		_, _ = fmt.Fprintf(a.stderr, "sluis: unknown command %q\n\n%s", args[0], usageText)
		return cli.ExitUsage
	}
}

// globals are the global flags of cli.md.
type globals struct {
	boundary, output, logLevel string
	noColor                    bool
}

// exec parses the flags of a command, runs it and prints its end: text, or the one JSON object of cli.md.
func (a *app) exec(ctx context.Context, c command, args []string) int {
	fs := flag.NewFlagSet("sluis "+c.name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var g globals
	fs.StringVar(&g.boundary, "boundary", "", "the boundary the command acts on")
	fs.StringVar(&g.output, "output", "text", "text or json")
	fs.StringVar(&g.logLevel, "log-level", "info", "log level: debug, info, warn or error")
	fs.BoolVar(&g.noColor, "no-color", false, "no colour in text output")
	if c.flags != nil {
		c.flags(fs)
	}
	positional, err := parseInterspersed(fs, args)
	res := &result{Command: c.name}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cli.ExitOK
		}
		// Arguments so broken that --output cannot be read print no object (cli.md, "JSON output").
		return a.finish(res, cli.Usage(err), g.output == "json")
	}
	jsonOut := false
	switch g.output {
	case "text":
	case "json":
		jsonOut = true
	default:
		return a.finish(res, cli.Usage(errors.New("--output must be text or json")), false)
	}
	level, ok := parseLevel(g.logLevel)
	if !ok {
		return a.finish(res, cli.Usage(errors.New("--log-level must be debug, info, warn or error")), jsonOut)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(a.stderr, &slog.HandlerOptions{Level: level})))
	a.boundary = g.boundary
	a.jsonOut = jsonOut
	return a.finish(res, c.run(ctx, positional, res), jsonOut)
}

// parseInterspersed parses flags that may follow a positional argument, as in `sluis audit verify DIR --key K`.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

func parseLevel(s string) (slog.Level, bool) {
	var l slog.Level
	switch strings.ToLower(s) {
	case "debug":
		l = slog.LevelDebug
	case "info", "":
		l = slog.LevelInfo
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		return 0, false
	}
	return l, true
}
