package main

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"sluis.id/kits/go/registry"
)

// The layout the units assume. The binaries sit under BinDir exactly where `just build-arm64` puts them under dist/arm64
// (actors/<name>, drivers/<owner>/<driver>), PLAN.md "Board deployment".
const (
	// BinDir is the install directory of the packages (ADR 0013), and the boards' deploy puts the same tree there, so one unit
	// file serves both. A file below /usr/libexec has its SELinux label from the policy (bin_t) and needs no restorecon.
	BinDir = "/usr/libexec/sluis"
	// StateRoot holds the state of the units. It is not /var/lib/rqlite, which is the rqlite package's.
	StateRoot = "/var/lib/sluis-state"
	// LoadRoot is where the deploy puts the files that LoadCredentialEncrypted= reads (systemd credentials, encrypted on the board
	// with its own host key, so that a reflash, which makes a new key, is followed by a deploy that encrypts them again).
	LoadRoot = "/etc/sluis/credentials"
	// DriversDir holds every driver's executable. The platform starts a driver (its own unit, beside its owner); an
	// actor's unit makes this tree noexec, and the places the actor can write (listed in actorUnit), so no actor can
	// start a driver or a copy of one from them (REQ-ISO-104).
	DriversDir = BinDir + "/drivers"
	// UIDsFile is the uid plan of a boundary as a file of variables (SLUIS_UID_<NAME>=<uid>, uids.env here): a unit that has to
	// name a number of the boundary's uid block (a socket's group: the uid of the driver, the forwarder, the reader) reads it
	// as ${SLUIS_UID_<NAME>}, so that the unit files are the same for every boundary and only the files of the boundary
	// (this one, sysusers.d and tmpfiles.d) differ. %i is the boundary.
	UIDsFile = "/etc/sluis/uids-%i.env"

	// maxName is the longest user name that systemd-sysusers accepts (31 characters).
	maxName = 31
)

// Options say what to generate.
type Options struct {
	Boundary string // the boundary whose users and directories are generated; instances are sluis-<actor>@<boundary>
	UIDBlock uint32 // the uid block of the boundary (REQ-ISO-072)
}

// Unit is one generated service, with the facts the deploy needs to place it.
type Unit struct {
	Name     string // the template: sluis-session@.service; sluis-drv-store-rqlite-durable@.service for a port of a driver
	Instance string // the instance of the boundary: sluis-session@dev.service
	Kind     string // actor | driver | socket (the port of an actor, with the binary and the user of its service)
	Binary   string // below BinDir and dist/arm64: actors/session, drivers/key/software
	Registry string // the registry name: session, driver-key-software
	Port     string // a driver with more than one unit: the port that this unit serves (durable); otherwise empty
	User     string // the user of the instance: sluis-session-dev
	UID      uint32
	// Package is the package that holds the unit's executable, unit file, user and directories (packageOf); its sysusers.d and
	// tmpfiles.d files are <Package>.sysusers and <Package>.tmpfiles. Empty for a harness piece that is in no package.
	Package string
	Order   int // the start order: drivers, data, keys, audit, work
	// Needs are the registry names whose user and directory must exist before this unit can start: the
	// groups it joins. The deploy installs them even when their own binary is not built yet.
	Needs []string
	// Joins are the registry names whose groups the unit joins (SupplementaryGroups=); a subset of Needs.
	Joins []string
	// Front is the front of a further instance of entry: "audit" (ADR 0028) or "console" (ADR 0111). It is empty for every other
	// unit.
	Front string
	// Driver is, for an actor, the alternative driver it starts instead of the default one of its owner's drivers (the
	// card driver for key@ on a board with a card); empty for the default.
	Driver string // (the S3 blob driver for exporter@ likewise)
}

// A driver the generator knows how to run. A driver of the registry that has no row here is "pending" until
// the package that builds it adds one: nothing is guessed about a command line that does not exist yet.
type driverSpec struct {
	Language string // Go or Rust, for the memory ceiling of the Go ones
	Network  bool   // the driver reaches the network (an engine); every other unit has AF_UNIX only
	// Instead names the driver of the same owner that this one replaces where it is chosen (the card driver for the software
	// key driver, the S3 blob driver for the folder one): the owner's unit starts the first by default, and a whole unit of the
	// owner (variantUnit) switches it to this one. The two serve the same socket, so a board runs one of them. An alternative
	// is not in the owner's Requires= or groups.
	Instead string
	// Units are the processes of the driver. Most drivers are one process; the rqlite driver serves one port per process
	// (--namespace), so it is two units of one binary and one user.
	Units []driverProc
}

// driverProc is one process of a driver.
type driverProc struct {
	Port   string // "" for the only unit of a driver; otherwise the unit is named for the port (sluis-drv-store-rqlite-durable)
	Socket string // the port's socket, below Dir (PLAN.md "Socket layout")
	// Dir is where the socket is made, with %i for the boundary; empty is /run/sluis/<owner>/%i. The spool makes both of
	// its sockets in /run/sluis/audit/%i, where every emitter looks for emit.sock.
	Dir string
	// DirMode is the mode of Dir when the owner's tmpfiles entry makes it: 1770, closed to every user but the owner and
	// the owner's drivers, unless the callers of the socket have to pass through it.
	DirMode string
	// SocketFlag is the flag that names the socket: --socket, or --socket-dir for the spool, which makes two sockets.
	SocketFlag string
	Args       []string // the driver's own flags; %STATE% is its state directory
	State      bool     // the driver has a state directory, below StateRoot, given to --state-dir or --root
	// Environment and EnvironmentFile are for a value that differs per board and that no flag may carry in the repository.
	Environment     []string
	EnvironmentFile string
	After           []string // units outside the generator that this one starts after
	Requires        []string // units outside the generator that this one needs (and starts after: list them in After too)
	// Exists is a path without which the unit is skipped, not failed (ConditionPathExists=), %WRITERSTATE% as in Args: the unit
	// that reads another driver's directory has nothing to serve on a host that has no such driver.
	Exists string
	// LockMemory gives the unit LimitMEMLOCK=infinity: the process hardens itself (atoom's common/harden, record 0049) and locks
	// its memory out of swap, which a host that has swap allows only with a limit of that size or CAP_IPC_LOCK, and the unit has no
	// capability. The card driver holds the PIN.
	LockMemory bool
	// RuntimeDirectory is a directory below /run that systemd makes for the unit's user, mode 0700, and removes with it:
	// the card driver's admin socket. %i is the boundary. A unit with one sees the /run of the host (harden).
	RuntimeDirectory string
	// ReadOnly are paths the process reads and never writes (ReadOnlyPaths=): the card driver reads the boundary's config
	// directory, for the KeyPlan of a PIN release.
	ReadOnly []string
	// ExtraGroups are groups of the unit's own that no registry name stands for (%i is the boundary): the card driver joins
	// the one that opens the card service to it alone.
	ExtraGroups []string
	// Credentials are systemd credentials the unit loads: name -> source file below LoadRoot/<boundary>/<stem>/.
	Credentials []string
	// StateMode is the mode of the state directory when it is not 0700: the blob directory of the writer's driver is 0750,
	// because the read-only driver of the indexer and the reader reads it through the group.
	StateMode string
	// Public is a second directory below StateRoot/<boundary>, named by %PUBLIC% in Args and of the same mode as the state
	// directory: the documents a directory destination publishes, which a file server of another user reads.
	Public string
	// Socket2 is a second socket for another caller, below the same directory: its file name, the flag that names it, the
	// flag that gives it its group, and the registry name of the caller, whose group (its uid) the socket is given to. The
	// driver joins that group to give the socket away.
	Socket2, Flag2, GidFlag2, Caller2 string
	// Joins are registry names whose groups the unit joins besides its owner's: the writer's driver, whose files the
	// read-only driver reads, and the caller of the second socket.
	Joins []string
}

var drivers = map[string]driverSpec{
	// drivers/key/software: serve --socket --state-dir --environment. The floor of the environment is in the driver.
	"driver-key-software": {
		Language: "Go",
		Units: []driverProc{{
			Socket: keyDriverSocket, State: true,
			Args: []string{"--state-dir", "%STATE%", "--environment", "development"},
		}},
	},
	// drivers/key/yubikey-piv: serve --socket --admin-socket --node --environment --config-dir --state-dir --serial
	// [--socket-gid]. The card driver of a board (ADR 0006), the alternative to the software driver: same socket, same
	// owner. It needs the card service; its admin socket, the only way the PIN reaches it, is in a directory of its own
	// that only it and root enter. The unit passes --serial from a file the deploy writes (EnvironmentFile below): the
	// driver is bound to the board's card. It passes --reader from the same file; without a name there the argument is
	// empty, and the driver opens the only reader there is. It reads the KeyPlan of a PIN release itself, as a plain document, from the
	// boundary's config directory that key@ reads too and that it has read-only. It serves the PIN release on a second socket,
	// pin-release.sock beside the key-store one (pinrelease.ReleaseSocket): no flag names it, it is in the same directory of
	// keyDriverSocket, and it gets the same group, mode and peer check.
	"driver-key-yubikey-piv": {
		Language: "Go", Instead: "driver-key-software",
		Units: []driverProc{{
			Socket: keyDriverSocket, State: true,
			Args: []string{
				"--environment", "development", "--node", "%H",
				"--admin-socket", "/run/sluis-drv-key-yubikey-piv-%i/admin.sock",
				"--config-dir", configDir, "--state-dir", "%STATE%",
				"--reader", "${SLUIS_CARD_READER}",
				"--serial", "${SLUIS_CARD_SERIAL}",
			},
			ReadOnly: []string{configDir},
			// The serial of the board's card binds the driver to it; the deploy writes it from the environment of the run
			// (SLUIS_BOARD_CARD_SERIALS) and no serial is in the repository. A unit without the file does not start.
			EnvironmentFile: "/etc/sluis/yubikey-piv-%i.env",
			ExtraGroups:     []string{pcscGroup},
			Requires:        []string{"pcscd.socket"}, After: []string{"pcscd.socket", "systemd-resolved.service"},
			RuntimeDirectory: "sluis-drv-key-yubikey-piv-%i",
			// The driver hardens its process first thing (atoom 0.19.0, record 0049) and locks its memory out of swap.
			LockMemory: true,
		}},
	},
	// drivers/writer/fs: serve --socket --root [--socket-gid].
	"driver-writer-fs": {
		Language: "Rust",
		Units:    []driverProc{{Socket: "blob.sock", State: true, StateMode: "0750", Args: []string{"--root", "%STATE%"}}},
	},
	// drivers/writer/spool: serve --socket-dir --root [--socket-gid]. It makes emit.sock (every emitting actor) and
	// receive.sock (the writer) in one directory, 0660 for the spool's group, which the emitters and the writer join.
	"driver-writer-spool": {
		Language: "Rust",
		Units: []driverProc{{
			Socket: "emit.sock", Dir: "/run/sluis/audit/%i", DirMode: "1771", SocketFlag: "--socket-dir", State: true,
			Args: []string{"--root", "%STATE%"},
		}},
	},
	// drivers/indexer/fs: serve --socket --reader-socket --root [--socket-gid --reader-socket-gid]. The read-only driver of the
	// indexer (blob.sock) and the reader (blob-ro.sock): the directory of driver-writer-fs, read through that driver's group.
	"driver-indexer-fs": {
		Language: "Rust",
		Units: []driverProc{{
			Socket:  "blob.sock",
			Args:    []string{"--root", "%WRITERSTATE%"},
			Socket2: "blob-ro.sock", Flag2: "--reader-socket", GidFlag2: "--reader-socket-gid", Caller2: "reader",
			Joins:   []string{"driver-writer-fs", "reader"},
			DirMode: "1771",
		}},
	},
	// drivers/indexer/sqlite: serve --socket --ro-socket --state-dir [--socket-gid --ro-socket-gid]. The index: index.sock for
	// the indexer, index-ro.sock for the reader, which passes through the directory (1771) to it.
	"driver-indexer-sqlite": {
		Language: "Rust",
		Units: []driverProc{{
			Socket: "index.sock", State: true,
			Args:    []string{"--state-dir", "%STATE%"},
			Socket2: "index-ro.sock", Flag2: "--ro-socket", GidFlag2: "--ro-socket-gid", Caller2: "reader",
			Joins:   []string{"reader"},
			DirMode: "1771",
		}},
	},
	// drivers/exporter/dir: serve --socket --root --state-dir [--socket-gid]. The destination of exporter@ that a file
	// server serves: the documents go to the public directory (0755, public material), the driver's records to its state
	// directory, whose own subdirectories are closed (0700).
	"driver-exporter-dir": {
		Language: "Rust",
		Units: []driverProc{{
			Socket: "directory.sock", State: true, StateMode: "0755", Public: "exporter-public",
			Args: []string{"--root", "%PUBLIC%", "--state-dir", "%STATE%"},
		}},
	},
	// drivers/exporter/fs: serve --socket --root [--socket-gid] [--read-only]. The blob stores of exporter@'s jobs, one process
	// and one socket each: the backups (write once, the driver's own directory, 0700), the copy of the audit log (the same,
	// another directory) and the source of that copy (--read-only, the directory of driver-writer-fs, read through that driver's
	// group). The generator knows no configuration for a driver, so exporter's unit requires all three as it requires the
	// directory driver, and they are idle until a backup plan asks for them.
	"driver-exporter-fs": {
		Language: "Rust",
		Units: []driverProc{
			{Socket: "blob.sock", State: true, Args: []string{"--root", "%STATE%"}},
			{Port: "copy", Socket: "log-copy.sock", State: true, Args: []string{"--root", "%STATE%"}},
			{
				Port: "log", Socket: "log-source.sock", Args: []string{"--root", "%WRITERSTATE%", "--read-only"},
				Joins: []string{writerDriver}, After: []string{"sluis-drv-writer-fs@%i.service"}, Exists: "%WRITERSTATE%",
			},
		},
	},
	// drivers/exporter/s3: serve --socket --bucket --region [--prefix] [--socket-gid]. The same port in a bucket of S3, the
	// alternative to the folder driver: same sockets, same owner, and no state of its own. Two processes, one for the backups
	// and one for the copy of the audit log, each with a bucket of its own to name. They alone of exporter@'s pieces have the
	// node's cloud certificate, as systemd credentials: one identity for a node, so both load the same files. A bucket is in a
	// file that the operator writes, and the AWS config file beside them names the credential_process that reads the
	// certificate from $CREDENTIALS_DIRECTORY (the SDK starts it with sh, as a child in the unit's sandbox). No access key is
	// in a file or a flag, and the instance metadata service is not asked.
	"driver-exporter-s3": {
		Language: "Go", Network: true, Instead: "driver-exporter-fs",
		Units: []driverProc{
			s3Unit("", "blob.sock", "backup-s3", "SLUIS_BACKUP"),
			s3Unit("copy", "log-copy.sock", "log-copy-s3", "SLUIS_LOG_COPY"),
		},
	},
	// drivers/store/rqlite: serve --socket --rqlite-url --namespace durable|temp. One process per port. The engine's URL is
	// the board's own and differs per board, so the repository carries the loopback default of bare-metal.md ("Engines")
	// and the deploy may override it in /etc/sluis/rqlite-<boundary>.env.
	"driver-store-rqlite": {
		Language: "Rust", Network: true,
		Units: []driverProc{
			rqliteUnit("durable"),
			rqliteUnit("temp"),
		},
	},
	// drivers/store/file: serve --socket --dir [--socket-gid]. The plain config documents the harness put on the board.
	"driver-store-file": {
		Language: "Rust",
		Units:    []driverProc{{Socket: "config-source.sock", Args: []string{"--dir", "/etc/sluis/config/%i"}}},
	},
	// drivers/store/credential: serve --socket [--dir] [--socket-gid]. The directory is $CREDENTIALS_DIRECTORY, which
	// systemd makes for the LoadCredentialEncrypted= lines. The names are those of tests/installations/local/install.yaml, the
	// secrets of the items of the skeleton's config documents, under the names the source derives (ADR 0066: `<segment>--<id>` of
	// the secret kind).
	"driver-store-credential": {
		Language: "Rust",
		Units: []driverProc{{
			Socket: "secret-source.sock", Credentials: []string{"installation-client-secret--dev", "installation-client-secret--example-app", "upstream-secret--workforce"},
		}},
	},
}

// s3Unit is one process of the S3 blob driver. file is the stem of its environment file, and vars the prefix of the variables
// there; the AWS config file and the certificate are the node's, the same for every process.
func s3Unit(port, socket, file, vars string) driverProc {
	return driverProc{
		Port: port, Socket: socket,
		Args:            []string{"--bucket", "${" + vars + "_BUCKET}", "--region", "${" + vars + "_REGION}", "--prefix", "${" + vars + "_PREFIX}"},
		EnvironmentFile: "/etc/sluis/" + file + "-%i.env",
		Environment: []string{
			"AWS_CONFIG_FILE=/etc/sluis/backup-s3-%i.aws",
			"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
			"AWS_EC2_METADATA_DISABLED=true",
		},
		Credentials: []string{"backup-s3.crt", "backup-s3.key"},
	}
}

// rqliteUnit is one rqlite store driver. SLUIS_RQLITE_URL here is only the default: the board's own address is written to
// /etc/sluis/rqlite-%i.env by deploy/boards/boards.sh (the EnvironmentFile below wins), because `just boards-rqlite` makes rqlited
// bind the address of the board and not the loopback address. A deploy with no seed writes no such file and the unit then points at
// the loopback address, where nothing listens on a board; that is why this default is not the address of any board.
func rqliteUnit(port string) driverProc {
	return driverProc{
		Port: port, Socket: port + ".sock",
		Args:            []string{"--rqlite-url", "${SLUIS_RQLITE_URL}", "--namespace", port},
		Environment:     []string{"SLUIS_RQLITE_URL=http://127.0.0.1:4001"},
		EnvironmentFile: "-/etc/sluis/rqlite-%i.env",
		After:           []string{"rqlited.service"},
	}
}

// pendingDrivers are the drivers of the registry that no package has built yet. A driver that is in neither
// this list nor `drivers` fails the generator, so a new driver cannot be forgotten.
var pendingDrivers = []string{}

// actorSpec is what an actor's command line has beyond `serve --boundary B --socket S`. An actor that is not here
// takes only those; the package that builds an actor adds its row when it needs more.
type actorSpec struct {
	NoSocket bool // the actor has no --socket (key@ serves one socket per caller below --run-dir)
	// Args are the actor's own flags; %i is the boundary, %H the host's name.
	Args []string
	// IdentityArgs follow Args on the command line of the actor's own unit, and no other front of the same executable has them.
	IdentityArgs []string
	// Credentials are systemd credentials the unit loads: the source file is LoadRoot/<boundary>/<stem>/<name>.
	Credentials []string
	// Joins are registry names whose group the unit joins although the call graph does not say so.
	Joins []string
	// OtherFront are actors that the call graph lets this one call and that another unit of the same executable calls: the unit does not
	// join their groups. The registry has one row for entry, and its fronts share the row.
	OtherFront []string
	// State gives the actor a state directory of its own below StateRoot, 0700, named by the --state-dir in Args. It
	// is for what the actor must remember across a restart (key@'s sticky set of revoked keys) and is no other unit's.
	State bool
	// ReadOnly are paths the unit reads and never writes: ReadOnlyPaths= says so in the unit, whatever the unit's write set is.
	ReadOnly []string
	// LockMemory is LockMemory of driverProc, for an actor: LimitMEMLOCK=infinity in the unit, and --lock-memory on its command line.
	LockMemory bool
	// AdminDir gives the actor a run directory of the boundary, /run/sluis/<actor>/<boundary>, 0700, for its admin socket. The
	// socket reads the uid of its peer from the kernel, so the unit has no PrivateUsers=: with it, root would be "nobody".
	AdminDir bool
	// Exists and EnvironmentFile are those of driverProc: a file without which the unit is skipped, not failed, and the file whose
	// variables the Args name.
	Exists, EnvironmentFile string
	// Port gives the actor a TCP port that systemd opens and hands over: a socket unit beside the service, which itself has no
	// network (ADR 0110). Only programs has one.
	Port *portSpec
}

// portSpec is the port of an actor, in its socket unit.
type portSpec struct {
	// Name is what the actor looks for in LISTEN_FDNAMES.
	Name string
	// Default is the address until the operator gives another one in a drop-in: one that no other host reaches. systemd reads no
	// file of variables for ListenStream=, and does not load a socket unit without one.
	Default string
	// Backlog is how many connections wait while the actor starts: no more than it takes.
	Backlog int
}

// programsFile holds the address and the certificate of programs on a board; without it neither its port nor the actor is there.
const programsFile = "/etc/sluis/programs-%i.env"

// configDir is the boundary's config directory on a board: the plain documents of the config source, which the file driver of
// store@ serves and key@ and the card driver read themselves. Root makes it; no unit may write it.
const configDir = "/etc/sluis/config/%i"

// forwarder is the registry name of the edge's reverse proxy, the only caller of entry's listener. It is a harness piece,
// not an actor: it has a uid and a group (the generator makes them) and no unit here.
const forwarder = "harness-forwarder"

// connector is the registry name of the edge's tunnel client, the only caller of the identity front's second listener,
// <boundary>-outside.sock, which entry makes when the Boundary declares edge: cloudflare (ADR 0061). As the forwarder it has
// a uid and a group and no unit here, and it is not part of sluis.
const connector = "edge-connector"

var actorSpecs = map[string]actorSpec{
	// actors/key: the flags of actors/key/main.go. The run directory and the per-caller directories below it are made by
	// the platform (tmpfiles); the driver's socket is <run-dir>/driver/key-store.sock; --node is the board's short name.
	// --config-dir is the boundary's config directory, the one the file driver of store@ serves: key@ reads its KeyPlan, its
	// Boundary and the key revocation declaration from it itself, as plain documents (REQ-KEYS-075). No configuration is
	// signed: the path is the trust, so key@ has the directory read-only (ReadOnly below; ProtectSystem=strict makes /etc
	// read-only for the unit anyway) and store@'s user has no write access to it. It holds the opened data keys and the ML-KEM half
	// of its node's pair in memory (record 0101), so its memory is locked.
	"key": {NoSocket: true, State: true, LockMemory: true, ReadOnly: []string{configDir}, Args: []string{
		"--config-dir", configDir,
		"--state-dir", StateRoot + "/%i/key",
		"--run-dir", "/run/sluis/key/%i",
		"--store-socket", "/run/sluis/store/%i.sock",
		"--driver-socket", "/run/sluis/key/%i/" + keyDriverSocket,
		"--transport-socket", "/run/sluis/audit/%i/emit.sock",
		"--node", "%H",
		"--lock-memory",
	}},
	// actors/store: the bootstrap file is required; the sockets of key@ and of the audit transport have the defaults, which
	// are those of PLAN.md "Socket layout", and the destinations are in the bootstrap file.
	"store": {Args: []string{"--bootstrap", "/etc/sluis/bootstrap.d/%i.yaml"}},
	// actors/policy: the sockets of store@, key@ and the audit transport have the defaults of the plan, and the listener is
	// /run/sluis/policy/<boundary>.sock in policy's own group, which its callers join. It has no network.
	"policy": {},
	// actors/writer: a client only (the audit transport's receive.sock, the blob driver, store@, key@, policy), so it serves
	// no socket; every socket has the default of the plan. --instance is the node's name in the entries it stamps.
	"writer": {NoSocket: true, Args: []string{"--instance", "%H"}},
	// actors/indexer: a client only (the blob and the index drivers, store@, key@, policy), so it serves no socket. The verifier
	// key of each log it follows is a file <log id>.vkey in /etc/sluis/vkeys/<boundary>, which the deploy writes from the key
	// the writer logs at its start (a public key; the directory is root's, 0755).
	"indexer": {NoSocket: true, Args: []string{"--verifier-key-dir", "/etc/sluis/vkeys/%i"}},
	// actors/exporter: a client only (store@, the audit transport, the drivers it owns), so it serves no socket. The
	// file of ExportDestination items is the operator's: with none, it has no destination and publishes nothing. The
	// documents of a bucket and its edge come with the bucket driver. Its state directory holds the working files of the
	// backup job, which never holds an archive in memory.
	"exporter": {NoSocket: true, State: true, Args: []string{"--state-dir", StateRoot + "/%i/exporter"}},
	// actors/ca: a client only (store@, key@, the audit transport), so it serves no socket. In the first working version it makes
	// the token certificate and nothing is asked of it: the service other actors call comes with the profiles that need it.
	"ca": {NoSocket: true},
	// actors/programs: it serves TLS on a port from systemd and no Unix socket. An installation turns it on with a file that names the
	// address and the certificate, for no value of them is right for every board; with no such file both units are skipped, so a board
	// that keeps no key for a program opens no port. The actor compares the address of the port with the one of the file. The
	// certificate and its key are files that the actor reads again when they change, so they are no systemd credentials, which are read
	// once. Opened values pass through its memory, so that is locked. The backlog is connectionsInAll of actors/programs.
	"programs": {NoSocket: true, LockMemory: true, Port: &portSpec{Name: "programs", Default: "127.0.0.1:8443", Backlog: 128}, Exists: programsFile, EnvironmentFile: programsFile, Args: []string{
		"--listen", "${SLUIS_PROGRAMS_LISTEN}",
		"--tls-cert", "${SLUIS_PROGRAMS_CERT}",
		"--tls-key", "${SLUIS_PROGRAMS_KEY}",
		"--lock-memory",
	}},
	// actors/signer: the sockets of store@, key@ and the audit transport have the defaults of the plan; --node is the board's
	// short name, which keeps each board's token-signing key its own. The listener is the default group, signer's own,
	// which session and exchange join.
	"signer": {Args: []string{"--node", "%H"}},
	// actors/session: the listener is the default. The admin socket is for root on the node alone (ADR 0105), in a directory that
	// is session's own; the other actors have the listener's directory and not that one. --node is the board's name in the holds and
	// the records of what root did there.
	"session": {AdminDir: true, Args: []string{"--admin-socket", "/run/sluis/session/%i/admin.sock", "--node", "%H"}},
	// actors/entry: the listener is /run/sluis/entry/<boundary>.sock (the default of --socket here), 0660 for the
	// forwarder's group, which entry joins to be allowed to give the socket to it; --run-dir has the default /run/sluis.
	// The console is called by the front of its own host (consoleFront), so the identity front cannot open its socket. The
	// identity front alone has a second listener, for the edge connector's group, when the Boundary declares the edge.
	"entry": {
		Args:         []string{"--socket-gid", uidRef(forwarder)},
		IdentityArgs: []string{"--outside-socket-gid", uidRef(connector)},
		Joins:        []string{forwarder, connector},
		OtherFront:   []string{"console"},
	},
	// actors/adapter-upstream-oidc: the sockets of store@, the transport and key@ have the defaults of the plan. It holds
	// no credential: the client secret of an Upstream is the secret kind UpstreamSecret, which store@ serves to it from
	// the secret source (REQ-ISO-106), so the unit has no LoadCredential=.
	"adapter-upstream-oidc": {},
	// actors/adapter-cloudflare: as the other adapter. The parent keys of its targets are the secret kind MinterSecret, which
	// store@ serves to it, and it calls nobody outside.
	"adapter-cloudflare": {},
}

// writerDriver is the driver whose directory the read-only blob driver reads.
const writerDriver = "driver-writer-fs"

// pcscGroup is the group of the card service's socket (%i is the boundary). Only the card driver joins it; the key-store
// socket has the driver's own group, which key@ joins, so key@ cannot reach the card service through it.
const pcscGroup = "sluis-pcsc-%i"

// keyDriverSocket is the key-store driver's socket below key@'s run directory (actors/key/main.go).
const keyDriverSocket = "driver/key-store.sock"

// A file of the output, by name below the output directory.
type File struct {
	Name string
	Body string
}

const header = "# Generated by tools/gen/units from the registries (docs/architecture/*.yaml, tools/gen/registry/uids.yaml).\n" +
	"# Do not edit: run `just units-gen`.\n"

// Generate returns every file for the boundary. Two kinds:
//
//   - the units, one template per service (sluis-<x>@.service): the same bytes for every boundary, so a package ships them
//     as they are. A number of the boundary's uid block is not in them but in uids.env (UIDsFile).
//   - the files of the boundary: per package its sysusers.d and tmpfiles.d file, <package>.sysusers and <package>.tmpfiles, with
//     the users, groups and directories of the package's units; sluis.tmpfiles (the base directories); uids.env; the card
//     variant's files; and index.tsv, which the deploy reads. A package reads only its own file (the postinst of a package
//     that ran another's failed the install of the first: a name that another package makes was not there yet), so no file
//     names a user or group that its own package does not make, with the one exception of the groups of the callers a unit
//     joins, which are the callee's (TestEveryNameInAPackagesFilesIsItsOwn).
func Generate(o Options) ([]File, error) {
	if o.Boundary != "dev" {
		// The software key driver is started with --environment development; no other boundary is generated.
		return nil, fmt.Errorf("boundary %q: only the dev boundary is generated", o.Boundary)
	}
	units, err := plan(o)
	if err != nil {
		return nil, err
	}
	var files []File
	pkgs := &packageFiles{}
	pkgs.add(BasePackage, "", baseTmpfiles(o)) // the base directories come first in the file of the package `sluis`
	made := map[string]bool{}                  // the users made: one user can run more than one unit (the two ports of the rqlite driver)
	texts := make([]string, len(units))        // the unit files, for the groups each joins
	for i, u := range units {
		svc, sys, tmp, err := render(o, u)
		if err != nil {
			return nil, err
		}
		stem := unitStem(u.Registry)
		files = append(files, File{u.Name, svc})
		texts[i] = svc
		if !made[stem] {
			made[stem] = true
			pkgs.add(filesStem(u.Registry), sys, tmp)
		}
	}
	// The node agent has no unit yet, but key@ has a directory for it as one of its callers: its user must exist. The
	// forwarder is the harness's and the connector the edge's, each in no package: a socket of entry belongs to its group.
	for _, name := range []string{"sluis-node", forwarder, connector} {
		uid, ok := registry.UID(name, o.UIDBlock)
		if !ok {
			return nil, fmt.Errorf("%s has no uid in block %d", name, o.UIDBlock)
		}
		if name == "sluis-node" {
			if a, ok := registry.ActorByName(name); !ok || a.Family != "platform" {
				continue
			}
		}
		piece := Unit{Registry: name, Package: packageOf(name), User: userOf(name, o.Boundary), UID: uid}
		pkgs.add(filesStem(name), sysusersFor(o, piece), "")
	}
	// Every package declares the groups its units join (decision 25-D), after the users and groups it owns.
	for i, u := range units {
		if err := pkgs.declareJoined(filesStem(u.Registry), u.Name, texts[i], o.Boundary); err != nil {
			return nil, err
		}
	}
	files = append(files, pkgs.files()...)
	uids, err := uidsFile(o)
	if err != nil {
		return nil, err
	}
	files = append(files, File{UIDsFileName, uids}, File{"index.tsv", index(units)})
	card, err := cardFiles(o, units)
	if err != nil {
		return nil, err
	}
	files = append(files, card...)
	s3Exporter, err := variantUnit(o, units, "driver-exporter-s3")
	if err != nil {
		return nil, err
	}
	files = append(files, File{S3ExporterUnitFile, s3Exporter})
	return files, nil
}

// BasePackage is the package of the command-line tool, the one every other package needs: it makes the directories that all
// of them are below (/run/sluis, the state root).
const BasePackage = "sluis"

// S3ExporterUnitFile is the unit of exporter@ that requires the S3 blob driver instead of the folder one; the boards' deploy
// installs it in place of sluis-exporter@.service where SLUIS_BOARDS_BACKUP_DRIVER=s3 (deploy/boards/boards.sh).
const S3ExporterUnitFile = "sluis-exporter@.service.s3"

// UIDsFileName is the name of the boundary's uid plan among the generated files; the deploy installs it as UIDsFile.
const UIDsFileName = "uids.env"

// packageFiles collects the lines of the sysusers.d and tmpfiles.d files of the packages, in the order of the units.
type packageFiles struct {
	order []string // the stems, in the order they were first seen
	sys   map[string][]string
	tmp   map[string][]string
	// joined are the groups declared in a package's file that another package owns (declareJoined); own caches the groups
	// that the files make themselves, taken before the first of those is added.
	joined map[string][]string
	own    map[string]string
}

// add puts the users and directories of one unit in the files of its package. A harness piece that is in no package
// (the forwarder) has a file of its own, named for it.
func (p *packageFiles) add(pkg, sys, tmp string) {
	if p.sys == nil {
		p.sys, p.tmp, p.joined = map[string][]string{}, map[string][]string{}, map[string][]string{}
	}
	if _, seen := p.sys[pkg]; !seen {
		p.order = append(p.order, pkg)
	}
	p.sys[pkg] = appendNew(p.sys[pkg], sys)
	p.tmp[pkg] = appendNew(p.tmp[pkg], tmp)
}

// appendNew appends the lines of text that the list does not hold yet.
func appendNew(list []string, text string) []string {
	for _, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if l != "" && !slices.Contains(list, l) {
			list = append(list, l)
		}
	}
	return list
}

// joinedHeader is the comment above the groups a package declares and does not own.
const joinedHeader = "# groups that this package's units join and other packages own: declared here with the same number (decision 25-D)"

// declareJoined adds to the file of a package a "g NAME GID" line for every group that its unit (the file text) names in
// SupplementaryGroups=, except the groups the file already makes. The number is the one of the line that makes the group in
// its owner's package, so every declaration of a group is the same text (decision 25-D). It fails for a group that no
// package owns: a unit that joins it would not start (216/GROUP).
func (p *packageFiles) declareJoined(pkg, unit, text, boundary string) error {
	for _, line := range strings.Split(text, "\n") {
		v, ok := strings.CutPrefix(line, "SupplementaryGroups=")
		if !ok {
			continue
		}
		for _, g := range strings.Fields(v) {
			g = strings.ReplaceAll(g, "%i", boundary)
			if _, own := sysusersMade(p.sys[pkg])[g]; own {
				continue
			}
			gid, ok := p.owned()[g]
			if !ok {
				return fmt.Errorf("%s joins the group %s, which no package makes", unit, g)
			}
			if !slices.Contains(p.joined[pkg], g) {
				if len(p.joined[pkg]) == 0 {
					p.sys[pkg] = append(p.sys[pkg], joinedHeader)
				}
				p.joined[pkg] = append(p.joined[pkg], g)
			}
			p.sys[pkg] = appendNew(p.sys[pkg], fmt.Sprintf("g %s %s\n", g, gid))
		}
	}
	return nil
}

// owned are the groups the files make before any joined group is added: the name of a group, and of the group of a user ("u
// NAME UID" makes the group NAME with the number UID), with the number as the line writes it ("-" is a number of the host's choosing).
func (p *packageFiles) owned() map[string]string {
	if p.own == nil {
		p.own = map[string]string{}
		for _, lines := range p.sys {
			for n, gid := range sysusersMade(lines) {
				p.own[n] = gid
			}
		}
	}
	return p.own
}

// sysusersMade are the groups a list of sysusers.d lines makes, by name, with the number as written.
func sysusersMade(lines []string) map[string]string {
	out := map[string]string{}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 3 && (f[0] == "u" || f[0] == "g") {
			out[f[1]] = f[2]
		}
	}
	return out
}

func (p *packageFiles) files() []File {
	var out []File
	for _, pkg := range p.order {
		out = append(out, File{pkg + ".sysusers", header + strings.Join(p.sys[pkg], "\n") + "\n"})
		if len(p.tmp[pkg]) > 0 {
			out = append(out, File{pkg + ".tmpfiles", header + strings.Join(p.tmp[pkg], "\n") + "\n"})
		}
	}
	return out
}

// plan lists the units: the drivers that have a row, then the actors by family.
func plan(o Options) ([]Unit, error) {
	var out []Unit
	known := map[string]bool{}
	for _, n := range pendingDrivers {
		known[n] = true
	}
	for n := range drivers {
		known[n] = true
	}
	for _, a := range registry.Actors() {
		if a.Family == "platform" {
			continue // the node agent is per node, not per boundary, and has no consumer yet
		}
		u, err := unit(o, a.Name, "actor", "actors/"+a.Name, orderOf(a.Family))
		if err != nil {
			return nil, err
		}
		out = append(out, u)
		if actorSpecs[a.Name].Port != nil {
			// The row after the service's, by name: the deploy stops in the reverse order, so the port goes first, and no
			// connection starts the service again. The service requires the port, so its start opens it.
			s := u
			s.Kind, s.Name, s.Instance = "socket", unitStem(a.Name)+"@.socket", unitStem(a.Name)+"@"+o.Boundary+".socket"
			out = append(out, s)
		}
	}
	// The drivers come from the uid list through the owner table; the registry has no other list of them.
	for _, d := range knownDriverNames() {
		if !known[d] {
			return nil, fmt.Errorf("the registry has the driver %s but the generator knows neither a row for it nor a pending entry", d)
		}
		if _, ok := drivers[d]; !ok {
			continue
		}
		owner, drv, err := splitDriver(d)
		if err != nil {
			return nil, err
		}
		for _, du := range drivers[d].Units {
			u, err := unit(o, d, "driver", "drivers/"+owner+"/"+drv, 0)
			if err != nil {
				return nil, err
			}
			u.Port = du.Port
			u.Name = driverTemplate(d, du.Port)
			u.Instance = strings.TrimSuffix(u.Name, "@.service") + "@" + o.Boundary + ".service"
			u.Needs = append(u.Needs, du.Joins...)
			slices.Sort(u.Needs)
			u.Needs = slices.Compact(u.Needs)
			out = append(out, u)
		}
	}
	for n := range known {
		if !slices.Contains(knownDriverNames(), n) {
			return nil, fmt.Errorf("the generator names the driver %s, which the registry does not have", n)
		}
	}
	front, err := auditFront(o)
	if err != nil {
		return nil, err
	}
	out = append(out, front)
	if front, err = consoleFront(o); err != nil {
		return nil, err
	}
	out = append(out, front)
	slices.SortStableFunc(out, func(a, b Unit) int {
		if a.Order != b.Order {
			return a.Order - b.Order
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// auditFront is the second instance of entry, the audit front of ADR 0028: the same executable with `--front audit`, in
// the same user, with a listener beside entry's (<boundary>-audit.sock) and the reader as the one actor it calls. The
// registry gives entry no edge to the reader, so its groups are listed here and not derived from the call graph.
func auditFront(o Options) (Unit, error) {
	u, err := unit(o, "entry", "actor", "actors/entry", orderOf("work"))
	if err != nil {
		return Unit{}, err
	}
	u.Name = "sluis-entry-audit@.service"
	u.Instance = "sluis-entry-audit@" + o.Boundary + ".service"
	u.Front = "audit"
	u.Joins = []string{"driver-writer-spool", "reader", forwarder}
	slices.Sort(u.Joins)
	u.Needs = slices.Clone(u.Joins)
	return u, nil
}

// consoleBundle is the directory of the console's pages on a host. It is root's, and entry reads it once at the start.
const consoleBundle = "/usr/share/sluis/console"

// consoleFront is the third instance of entry, the front of the console's host (ADR 0111): the same executable with `--front
// console`, in the same user, with a listener beside entry's (<boundary>-console.sock) and the console as the one actor it calls.
// It limits calls, as the identity front does, so it reaches store@ and entry's own directory of key@. systemd skips it on a host
// that has no pages.
func consoleFront(o Options) (Unit, error) {
	u, err := unit(o, "entry", "actor", "actors/entry", orderOf("work"))
	if err != nil {
		return Unit{}, err
	}
	u.Name = "sluis-entry-console@.service"
	u.Instance = "sluis-entry-console@" + o.Boundary + ".service"
	u.Front = "console"
	u.Joins = []string{"console", "driver-writer-spool", "store", forwarder}
	slices.Sort(u.Joins)
	u.Needs = append(slices.Clone(u.Joins), "key")
	slices.Sort(u.Needs)
	return u, nil
}

// orderOf is the start order of PLAN.md: drivers (0), then store@ and the other data actors, key@, the audit pieces and
// last the work actors.
func orderOf(family string) int {
	switch family {
	case "data":
		return 1
	case "keys":
		return 2
	case "audit":
		return 3
	}
	return 4
}

func unit(o Options, regName, kind, binary string, order int) (Unit, error) {
	uid, ok := registry.UID(regName, o.UIDBlock)
	if !ok {
		return Unit{}, fmt.Errorf("%s has no uid in block %d", regName, o.UIDBlock)
	}
	stem := unitStem(regName)
	u := Unit{
		Name: stem + "@.service", Instance: stem + "@" + o.Boundary + ".service", Kind: kind, Binary: binary,
		Registry: regName, Package: packageOf(regName), User: userOf(regName, o.Boundary), UID: uid, Order: order,
	}
	u.Joins = groupsOf(regName, kind)
	if kind == "actor" {
		u.Joins = append(u.Joins, actorSpecs[regName].Joins...)
		u.Joins = slices.DeleteFunc(u.Joins, func(n string) bool { return slices.Contains(actorSpecs[regName].OtherFront, n) })
		slices.Sort(u.Joins)
	}
	u.Needs = slices.Clone(u.Joins)
	slices.Sort(u.Needs)
	u.Needs = slices.Compact(u.Needs)
	if len(u.User) > maxName {
		return Unit{}, fmt.Errorf("the user %s has %d characters, systemd-sysusers takes at most %d", u.User, len(u.User), maxName)
	}
	return u, nil
}

// unitStem: actor "session" is sluis-session; driver "driver-key-software" is sluis-drv-key-software. The driver
// users carry "drv", not "driver", so that the longest name still fits the 31 characters of a user name.
func unitStem(regName string) string {
	if strings.HasPrefix(regName, "sluis-") {
		return regName // the platform piece sluis-node is already named for sluis
	}
	if d, ok := strings.CutPrefix(regName, "driver-"); ok {
		return "sluis-drv-" + d
	}
	return "sluis-" + regName
}

// driverTemplate is the template of one unit of a driver: the stem of its user, then the port when the driver has more
// than one unit.
func driverTemplate(regName, port string) string {
	if port == "" {
		return unitStem(regName) + "@.service"
	}
	return unitStem(regName) + "-" + port + "@.service"
}

// driverInstances are the instances (at %i) of the units of the drivers an actor owns. An alternative driver (Instead)
// is left out, unless chosen, and then it takes the place of the units of the replaced driver whose sockets it serves: a
// unit of that driver with another socket stays.
func driverInstances(owner, chosen string) []string {
	var out []string
	for _, d := range knownDriverNames() {
		if ow, _ := registry.DriverOwner(d); ow != owner {
			continue
		}
		if drivers[d].Instead != "" && d != chosen {
			continue
		}
		for _, du := range drivers[d].Units {
			if replaced(d, du, chosen) {
				continue
			}
			out = append(out, strings.TrimSuffix(driverTemplate(d, du.Port), "@.service")+"@%i.service")
		}
	}
	return out
}

// replaced says whether the chosen alternative serves the socket of this unit of the driver d, in its place.
func replaced(d string, du driverProc, chosen string) bool {
	return chosen != "" && d == drivers[chosen].Instead &&
		slices.ContainsFunc(drivers[chosen].Units, func(c driverProc) bool { return c.Socket == du.Socket })
}

// packageOf is the package that holds a registry name's executable, unit, user and directories (ADR 0013, "Host packages
// follow the foundation and the modules"; docs/distribution/packages.md): the foundation (store, key, exporter) one package
// each; a driver a package of its own, named for the registry name (sluis-driver-key-software); the audit module in two
// (the writer and the witness; the indexer and the reader); the console; kv; programs; quota; the adapter for Cloudflare, an add-on; the node agent; policy and entry, which are the foundation's
// too, in `sluis` (BasePackage: owner decision of 2026-11-08), and with entry the audit front and the console front, its further instances, which run
// the same executable; and the rest, the work actors with the other first-party adapters, in sluis-identity.
//
// The forwarder is the harness's and is in none, and entry joins its group (sluis-harness-forwarder-%i) to give its socket to it:
// on a host that has only packages, nothing makes that group, so entry does not start. Which package makes it is for the packages
// work to decide, tracked in #1223; TestTheForwardersGroupIsMadeByNoPackage records the gap.
func packageOf(regName string) string {
	switch regName {
	case "policy", "entry":
		return BasePackage
	case "store", "key", "exporter", "console", "kv", "programs", "quota", "adapter-cloudflare", "sluis-node":
		return "sluis-" + strings.TrimPrefix(regName, "sluis-")
	case "writer", "witness":
		return "sluis-audit-writer"
	case "indexer", "reader":
		return "sluis-audit-search"
	case forwarder, connector:
		return ""
	}
	if strings.HasPrefix(regName, "driver-") {
		return "sluis-" + regName
	}
	return "sluis-identity"
}

// filesStem is the stem of the sysusers.d file that makes a registry name's user: its package, or for a harness piece its own
// name.
func filesStem(regName string) string {
	if pkg := packageOf(regName); pkg != "" {
		return pkg
	}
	return unitStem(regName)
}

func userOf(regName, boundary string) string { return unitStem(regName) + "-" + boundary }

// knownDriverNames are the drivers of the uid list, in its order.
func knownDriverNames() []string {
	var out []string
	for i := uint32(0); ; i++ {
		n, _, ok := registry.NameForUID(61000 + i)
		if !ok {
			return out
		}
		if strings.HasPrefix(n, "driver-") {
			out = append(out, n)
		}
	}
}

func splitDriver(regName string) (owner, drv string, err error) {
	owner, ok := registry.DriverOwner(regName)
	if !ok {
		return "", "", fmt.Errorf("%s has no owner in the registry", regName)
	}
	drv, ok = strings.CutPrefix(regName, "driver-"+owner+"-")
	if !ok || drv == "" {
		return "", "", fmt.Errorf("%s does not start with driver-%s-", regName, owner)
	}
	return owner, drv, nil
}

// groupsOf are the registry names whose groups a unit joins, sorted. An actor joins the group of every actor it may
// call (the callee's socket is 0660 for the callee's group), of the drivers it owns (their sockets are open to
// their owner alone) and, when it emits audit records, of the spool driver, the callee "transport". A driver joins
// its owner's group, to create its socket in the owner's directory.
func groupsOf(regName, kind string) []string {
	if kind == "driver" {
		owner, _ := registry.DriverOwner(regName)
		return []string{owner}
	}
	out := callees(regName)
	for _, d := range knownDriverNames() {
		if ow, _ := registry.DriverOwner(d); ow == regName {
			if spec, ok := drivers[d]; ok && spec.Instead == "" {
				out = append(out, d)
			}
		}
	}
	if a, ok := registry.ActorByName(regName); ok && slices.Contains(a.Ports, "audit-emit") {
		if _, ok := drivers["driver-writer-spool"]; ok {
			out = append(out, "driver-writer-spool")
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// callees are the actors an actor may call: one for every actor it may call (the call graph of the registry).
func callees(caller string) []string {
	var out []string
	for _, a := range registry.Actors() {
		if a.Family != "platform" && a.Name != caller && registry.MayCall(caller, a.Name) {
			out = append(out, a.Name)
		}
	}
	slices.Sort(out)
	return out
}

func render(o Options, u Unit) (svc, sysusers, tmpfiles string, err error) {
	switch u.Kind {
	case "driver":
		return driverUnit(o, u)
	case "socket":
		return socketUnit(u), "", "", nil
	}
	return actorUnit(o, u)
}

// socketUnit is the port of an actor, which systemd opens and hands over. FreeBind= lets it open before the address is on an
// interface, so a board whose network comes up late has its port. A stop of it closes the port and, by Requires= there, stops the
// service, which has a copy of it; a restart of the service leaves it open, and what connects meanwhile waits.
func socketUnit(u Unit) string {
	spec := actorSpecs[u.Registry]
	b := &unitText{}
	b.line("[Unit]")
	b.line("Description=The port of sluis %s (%%i)", u.Registry)
	b.line("Documentation=https://sluis.id/runtimes/bare-metal/")
	if spec.Exists != "" {
		b.line("ConditionPathExists=%s", spec.Exists)
	}
	b.noStartLimit() // a start of the service starts it too, and that one has none
	b.blank()
	b.line("[Socket]")
	b.line("# The address of the board comes in a drop-in: first an empty ListenStream=, which takes this one away, then the address")
	b.line("ListenStream=%s", spec.Port.Default)
	b.line("FileDescriptorName=%s", spec.Port.Name)
	b.line("FreeBind=yes")
	b.line("Backlog=%d", spec.Port.Backlog)
	// The list of the service does not count for a socket that it was given (systemd.resource-control(5)), and a process can close
	// a connection that it was given and connect the same socket to another host. So the port has a list of its own. It is empty
	// here: with the loopback addresses in it, such a process would reach every service that the board keeps to itself.
	b.line("# The port talks with nobody until the drop-in names the hosts of the callers (IPAddressAllow=), in both directions. Never add an")
	b.line("# address of the board itself, also not localhost: the program could then reach the services of the board")
	b.line("IPAddressDeny=any")
	b.blank()
	b.line("[Install]")
	b.line("WantedBy=sockets.target")
	return header + b.String()
}

func actorUnit(o Options, u Unit) (svc, sysusers, tmpfiles string, err error) {
	a, ok := registry.ActorByName(u.Registry)
	if !ok {
		return "", "", "", fmt.Errorf("%s is not an actor", u.Registry)
	}
	b := &unitText{}
	b.line("[Unit]")
	if u.Front != "" {
		b.line("Description=sluis %s %s front (%%i)", a.Name, u.Front)
	} else {
		b.line("Description=sluis %s (%%i)", a.Name)
	}
	b.line("Documentation=https://sluis.id/runtimes/bare-metal/")
	owned := driverInstances(a.Name, u.Driver) // the drivers this actor owns, which start first
	if u.Front != "" {
		owned = nil // the identity front's unit starts them
	}
	if len(owned) > 0 {
		b.line("Requires=%s", strings.Join(owned, " "))
		b.line("After=%s", strings.Join(owned, " "))
	}
	spec := actorSpecs[a.Name]
	if spec.Port != nil {
		b.line("Requires=%s@%%i.socket", unitStem(a.Name))
		b.line("After=%s@%%i.socket", unitStem(a.Name))
	}
	if spec.Exists != "" {
		b.line("ConditionPathExists=%s", spec.Exists)
	}
	if u.Front == "console" {
		b.line("ConditionPathExists=%s/index.html", consoleBundle)
	}
	b.noStartLimit()
	b.blank()
	b.line("[Service]")
	b.line("Type=simple")
	b.line("User=sluis-%s-%%i", a.Name)
	b.line("Group=sluis-%s-%%i", a.Name)
	var groups []string
	for _, n := range u.Joins {
		groups = append(groups, unitStem(n)+"-%i")
	}
	if u.Front != "audit" && isKeyCaller(a.Name) {
		// The group of the actor's own directory of key@, which no other unit joins. The audit front has no key.
		groups = append(groups, keyCallerGroup(a.Name, "%i"))
	}
	if len(groups) > 0 {
		b.line("SupplementaryGroups=%s", strings.Join(groups, " "))
	}
	exec := fmt.Sprintf("%s/%s serve --boundary %%i", BinDir, u.Binary)
	if u.Front != "" {
		exec += fmt.Sprintf(" --front %s --socket /run/sluis/%s/%%i-%s.sock", u.Front, a.Name, u.Front)
	}
	if u.Front == "console" {
		exec += " --bundle " + consoleBundle
	}
	// The socket of a front is named above.
	if u.Front == "" && !spec.NoSocket {
		exec += fmt.Sprintf(" --socket /run/sluis/%s/%%i.sock", a.Name)
	}
	args := slices.Clone(spec.Args)
	if u.Front == "" {
		args = append(args, spec.IdentityArgs...)
	}
	if len(args) > 0 {
		exec += " " + strings.Join(args, " ")
	}
	b.line("ExecStart=%s", exec)
	b.restartPolicy(u.Name, "/run/sluis/"+a.Name)
	if strings.Contains(exec, uidRefPrefix) {
		b.line("EnvironmentFile=%s", UIDsFile)
	}
	if spec.EnvironmentFile != "" {
		b.line("EnvironmentFile=%s", spec.EnvironmentFile)
	}
	if a.Language == "Go" {
		b.line("Environment=GOMEMLIMIT=24MiB")
	}
	for _, c := range spec.Credentials {
		b.line("LoadCredentialEncrypted=%s:%s/%%i/%s/%s", c, LoadRoot, unitStem(a.Name), c)
	}
	if spec.State {
		b.line("StateDirectory=%s", strings.TrimPrefix(fmt.Sprintf("%s/%%i/%s", StateRoot, a.Name), "/var/lib/"))
		b.line("StateDirectoryMode=0700")
	}
	if spec.LockMemory {
		b.line("LimitMEMLOCK=infinity")
	}
	b.blank()
	// What an actor may not execute: the drivers' tree, and the places it can write that are listed here (its run
	// directory, its state directory, the private /tmp and /var/tmp, and /dev/shm), so that a copy of a driver put
	// there cannot run either.
	noExec := []string{DriversDir, "/run/sluis/" + a.Name, "/tmp", "/var/tmp", "/dev/shm"}
	if spec.State {
		noExec = append(noExec, fmt.Sprintf("%s/%%i/%s", StateRoot, a.Name))
	}
	if err := b.memory(u.Name); err != nil {
		return "", "", "", err
	}
	b.blank()
	b.harden(len(a.Egress) == 0, false, noExec, a.Name == "writer" || a.Name == "key")
	b.line("ReadWritePaths=/run/sluis/%s", a.Name)
	for _, p := range spec.ReadOnly {
		b.line("ReadOnlyPaths=%s", p)
	}
	b.blank()
	b.line("[Install]")
	b.line("WantedBy=multi-user.target")

	// The actor's directory is its own. Its socket is 0660 for its group, which its callers join; every user may pass
	// through the directory (x for others), and only the socket's bits decide who connects. A holder with drivers also
	// has the directory of the boundary, open to the group of its drivers alone (the sticky bit keeps one driver from
	// removing another's socket).
	sysusers = sysusersFor(o, u)
	tmp := fmt.Sprintf("d /run/sluis/%s 0751 %s %s -\n", a.Name, u.User, u.User)
	if spec.AdminDir {
		tmp += fmt.Sprintf("d /run/sluis/%s/%s 0700 %s %s -\n", a.Name, o.Boundary, u.User, u.User)
	}
	if dirs := driverDirs(a.Name, o.Boundary); len(dirs) > 0 {
		g := driversGroup(a.Name, o.Boundary)
		if len(g) > maxName {
			return "", "", "", fmt.Errorf("the group %s has %d characters, at most %d", g, len(g), maxName)
		}
		sysusers += fmt.Sprintf("g %s -\n", g) // a system group with a number of the host's choosing
		made := map[string]bool{"/run/sluis": true, "/run/sluis/" + a.Name: true}
		for _, d := range dirs {
			// The parents first: key@'s run directory holds the driver's directory and one directory per caller (below),
			// and key@ refuses a run directory that group or world can write to; the audit directory is the writer's too.
			if parent := path.Dir(d.Path); !made[parent] {
				made[parent] = true
				tmp += fmt.Sprintf("d %s 0751 %s %s -\n", parent, u.User, u.User)
			}
			made[d.Path] = true
			tmp += fmt.Sprintf("d %s %s %s %s -\n", d.Path, d.Mode, u.User, g)
		}
	}
	if a.Name == "key" {
		// One directory per caller of key@ (ADR 0006, "Exclusive card access"): a group of the caller's own, which only
		// the caller's unit joins, not writable by group or world, setgid so that the caller's socket gets that group and
		// only the caller connects. The caller's own group would open the directory to the callers of that caller. The
		// groups are made by this package's sysusers file, so that no file names a group another package makes.
		groups, err := keyCallerGroups(o)
		if err != nil {
			return "", "", "", err
		}
		sysusers += groups
		for _, c := range registry.CallersOf("key") {
			tmp += fmt.Sprintf("d /run/sluis/key/%s/%s 2750 %s %s -\n", o.Boundary, c, u.User, keyCallerGroup(c, o.Boundary))
		}
	}
	return header + b.String(), sysusers, tmp, nil
}

// driversGroup is the group that holds the drivers of an owner: the group of its directory of the boundary.
func driversGroup(owner, boundary string) string { return "sluis-" + owner + "-drv-" + boundary }

// dir is a directory below /run/sluis that the owner's tmpfiles entry makes for the sockets of its drivers.
type dir struct{ Path, Mode string }

// driverDirs are the directories of the boundary in which the drivers of an owner create their sockets, in the order of
// the drivers, each once; empty when the owner has no driver with a row.
func driverDirs(owner, boundary string) []dir {
	var out []dir
	for _, d := range knownDriverNames() {
		if ow, _ := registry.DriverOwner(d); ow != owner {
			continue
		}
		for _, du := range drivers[d].Units {
			p, mode := du.socketDir(owner, boundary), du.dirMode()
			if !slices.ContainsFunc(out, func(x dir) bool { return x.Path == p }) {
				out = append(out, dir{p, mode})
			}
		}
	}
	return out
}

// socketPath is the socket of the unit, with the boundary in place of %i's value: below Dir, or below the owner's
// directory of the boundary.
func (du driverProc) socketPath(owner, boundary string) string {
	base := "/run/sluis/" + owner + "/" + boundary
	if du.Dir != "" {
		base = strings.ReplaceAll(du.Dir, "%i", boundary)
	}
	return base + "/" + du.Socket
}

// socketDir is the directory that holds the socket, which the owner's tmpfiles entry makes.
func (du driverProc) socketDir(owner, boundary string) string {
	return path.Dir(du.socketPath(owner, boundary))
}

func (du driverProc) dirMode() string {
	if du.DirMode != "" {
		return du.DirMode
	}
	return "1770"
}

func driverUnit(o Options, u Unit) (svc, sysusers, tmpfiles string, err error) {
	spec := drivers[u.Registry]
	i := slices.IndexFunc(spec.Units, func(x driverProc) bool { return x.Port == u.Port })
	if i < 0 {
		return "", "", "", fmt.Errorf("%s has no unit for the port %q", u.Registry, u.Port)
	}
	du := spec.Units[i]
	owner, _, err := splitDriver(u.Registry)
	if err != nil {
		return "", "", "", err
	}
	if _, ok := registry.ActorByName(owner); !ok {
		return "", "", "", fmt.Errorf("the owner %s of %s is not an actor", owner, u.Registry)
	}
	stem := unitStem(u.Registry)
	socketDir := du.socketDir(owner, "%i")
	socket := du.socketPath(owner, "%i")
	if du.SocketFlag == "--socket-dir" {
		socket = socketDir
	}
	socketFlag := "--socket"
	if du.SocketFlag != "" {
		socketFlag = du.SocketFlag
	}
	desc := strings.TrimPrefix(u.Registry, "driver-")
	if du.Port != "" {
		desc += " " + du.Port
	}
	b := &unitText{}
	b.line("[Unit]")
	b.line("Description=sluis driver %s (%%i)", desc)
	b.line("Documentation=https://sluis.id/runtimes/bare-metal/")
	if len(du.Requires) > 0 {
		b.line("Requires=%s", strings.Join(du.Requires, " "))
	}
	if len(du.After) > 0 {
		b.line("After=%s", strings.Join(du.After, " "))
	}
	// The directory of the writer's driver, which a read-only driver serves.
	writerState := fmt.Sprintf("%s/%%i/%s", StateRoot, strings.TrimPrefix(unitStem(writerDriver), "sluis-"))
	if du.Exists != "" {
		b.line("ConditionPathExists=%s", strings.ReplaceAll(du.Exists, "%WRITERSTATE%", writerState))
	}
	b.noStartLimit()
	b.blank()
	b.line("[Service]")
	b.line("Type=simple")
	b.line("User=%s-%%i", stem)
	b.line("Group=%s-%%i", stem)
	// The directory of the boundary below the owner's directory is open to the owner and to the group of the owner's
	// drivers alone: the driver creates its socket there. The socket's own group is the driver's (--socket-gid).
	groups := []string{driversGroup(owner, "%i")}
	for _, n := range du.Joins {
		groups = append(groups, unitStem(n)+"-%i")
	}
	groups = append(groups, du.ExtraGroups...)
	b.line("SupplementaryGroups=%s", strings.Join(groups, " "))
	state, public := "", ""
	if du.State {
		state = fmt.Sprintf("%s/%%i/%s", StateRoot, strings.TrimPrefix(stem, "sluis-"))
		if du.Port != "" {
			state += "-" + du.Port // each process of a driver has a directory of its own
		}
		dirs := strings.TrimPrefix(state, "/var/lib/")
		if du.Public != "" {
			public = fmt.Sprintf("%s/%%i/%s", StateRoot, du.Public)
			dirs += " " + strings.TrimPrefix(public, "/var/lib/")
		}
		b.line("StateDirectory=%s", dirs)
		mode := "0700"
		if du.StateMode != "" {
			mode = du.StateMode
		}
		b.line("StateDirectoryMode=%s", mode)
	}
	if du.RuntimeDirectory != "" {
		b.line("RuntimeDirectory=%s", du.RuntimeDirectory)
		b.line("RuntimeDirectoryMode=0700")
	}
	args := make([]string, 0, len(du.Args)+4)
	for _, a := range du.Args {
		a = strings.ReplaceAll(strings.ReplaceAll(a, "%STATE%", state), "%WRITERSTATE%", writerState)
		args = append(args, strings.ReplaceAll(a, "%PUBLIC%", public))
	}
	if du.Socket2 != "" {
		if _, ok := registry.ActorByName(du.Caller2); !ok {
			return "", "", "", fmt.Errorf("%s: the caller %s of the second socket is not an actor", u.Registry, du.Caller2)
		}
		args = append(args, du.Flag2, socketDir+"/"+du.Socket2, du.GidFlag2, uidRef(du.Caller2))
	}
	// The driver's socket is 0600 for its own user by default; --socket-gid opens it (0660) to the driver's own group,
	// whose number is its uid (sysusers.d makes the group of a user with the same number), and only the owner joins
	// that group. The driver still answers the owner's uid alone (the OwnerOnly check of the kit). The number is the
	// boundary's, so the unit names it by variable (UIDsFile).
	args = append(args, "--socket-gid", uidRef(u.Registry))
	b.line("ExecStart=%s/%s serve --boundary %%i %s %s %s", BinDir, u.Binary, socketFlag, socket, strings.Join(args, " "))
	b.restartPolicy(u.Name, socketDir)
	b.line("EnvironmentFile=%s", UIDsFile)
	if spec.Language == "Go" {
		b.line("Environment=GOMEMLIMIT=24MiB")
	}
	for _, e := range du.Environment {
		b.line("Environment=%s", e)
	}
	if du.EnvironmentFile != "" {
		b.line("EnvironmentFile=%s", du.EnvironmentFile)
	}
	for _, c := range du.Credentials {
		b.line("LoadCredentialEncrypted=%s:%s/%%i/%s/%s", c, LoadRoot, stem, c)
	}
	if du.LockMemory {
		b.line("LimitMEMLOCK=infinity")
	}
	b.blank()
	if err := b.memory(u.Name); err != nil {
		return "", "", "", err
	}
	b.blank()
	b.harden(!spec.Network, du.RuntimeDirectory != "", nil, false)
	b.line("ReadWritePaths=%s", socketDir)
	for _, p := range du.ReadOnly {
		b.line("ReadOnlyPaths=%s", p)
	}
	// No [Install]: a driver package installs no unit an operator can enable (REQ-SUPPLY-028), and the owner's unit Requires= the
	// driver, so starting the owner starts it. The boards' deploy wants the drivers it deploys at boot beside the owner
	// (systemctl add-wants), which is its own, not a file of the package.
	// The driver's directory is made by its owner's tmpfiles entry. The groups of the unit's own that no registry name stands
	// for (the card service's) are made with its user, in the driver's package: nothing else joins them.
	sys := sysusersFor(o, u)
	for _, g := range du.ExtraGroups {
		sys += fmt.Sprintf("g %s -\n", strings.ReplaceAll(g, "%i", o.Boundary)) // a system group with no member: the unit names it
	}
	return header + b.String(), sys, "", nil
}

// harden is the hardening of PLAN.md section 6 and ADR 0003. readsClock is the one exception, for the units that read the
// kernel clock's state (the writer, and key@). Without egress a unit has no network at all.
//
// Every unit carries SocketBindDeny=any, which asks systemd to deny a bind of a TCP or UDP port (REQ-ISO-095). The Unix sockets of the
// platform are not affected, and neither is a connection out, so an adapter with egress still connects. A port that systemd hands
// over (actorSpec.Port) is bound by systemd, so no unit needs an exception. noExec are the
// paths the unit may not execute anything from (REQ-ISO-104). The leading "-" makes a path that does not exist on a
// board no error. A driver's own unit names none: it is the one the platform starts.
//
// KeyringMode=private is what systemd does for a system service that says nothing; the unit says it so that the baseline is all in
// the file. RemoveIPC=yes removes what a user left in System V and POSIX IPC when the last unit of that user stops: nothing of the
// platform uses either. IPAddressDeny=any is a second lock on a unit that has no network; a unit with egress has none yet, because
// what it may reach differs per installation. The baseline that a unit must keep, and the exposure score it may not pass, are in
// exposure_test.go, written down apart from this function so that a line dropped here fails there.
//
// The lock on the network does not cover the Unix sockets of the host: a process without a network can still ask the resolver of the
// host for a name, and the name itself carries data out, and it can talk to the services on D-Bus (REQ-ISO-124). So a unit without a
// network has an empty /run with /run/sluis bound in, read-only. That is a list of what is there and not of what is not: a directory
// that some service makes after the unit started is not there either. /run/sluis is made at boot by tmpfiles.d and stays, so a socket
// that another unit makes in it later is there; ReadWritePaths= opens the unit's own directory in it. No unit needs more of /run:
// systemd connects the output to the journal before, binds the credentials in after, and no unit is Type=notify. hostRun is the
// exception, for a unit that needs a directory of /run that is not ours: the one of the card service can be removed and made again
// while the driver runs, and a bind would keep the old one. In that unit, and in one with a network, which needs the resolver, the
// ways out are shut one by one, for the directories that are there when it starts.
func (b *unitText) harden(noNetwork, hostRun bool, noExec []string, readsClock bool) {
	b.line("# Hardening (ADR 0003)")
	b.line("NoNewPrivileges=yes")
	b.line("CapabilityBoundingSet=")
	b.line("AmbientCapabilities=")
	b.line("ProtectSystem=strict")
	b.line("ProtectHome=yes")
	b.line("PrivateTmp=yes")
	b.line("PrivateDevices=yes")
	b.line("ProtectKernelTunables=yes")
	b.line("ProtectKernelModules=yes")
	b.line("ProtectKernelLogs=yes")
	b.line("ProtectControlGroups=yes")
	if readsClock {
		// The unit asks the kernel how well its clock is disciplined (adjtimex with no mode, which changes nothing): the writer
		// for its seal entry, key@ before it writes or counts from the time of making of a data key. ProtectClock=yes would deny
		// the call; with the empty capability set above the unit still cannot set the clock.
		b.line("# The unit reads the state of the kernel clock (adjtimex, no mode); it has no capability to set it")
		b.line("ProtectClock=no")
	} else {
		b.line("ProtectClock=yes")
	}
	b.line("ProtectHostname=yes")
	b.line("ProtectProc=invisible")
	b.line("ProcSubset=pid")
	b.line("RestrictSUIDSGID=yes")
	b.line("RestrictRealtime=yes")
	b.line("RestrictNamespaces=yes")
	b.line("LockPersonality=yes")
	b.line("MemoryDenyWriteExecute=yes")
	b.line("SystemCallArchitectures=native")
	if readsClock {
		b.line("SystemCallFilter=@system-service adjtimex")
	} else {
		b.line("SystemCallFilter=@system-service")
	}
	b.line("SystemCallErrorNumber=EPERM")
	b.line("UMask=0077")
	b.line("KeyringMode=private")
	b.line("RemoveIPC=yes")
	if noNetwork {
		b.line("PrivateNetwork=yes")
		b.line("RestrictAddressFamilies=AF_UNIX")
		b.line("IPAddressDeny=any")
	} else {
		b.line("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
	}
	b.line("SocketBindDeny=any")
	switch {
	case !noNetwork:
		b.line("InaccessiblePaths=-/run/dbus -/run/nscd")
	case hostRun:
		b.line("InaccessiblePaths=-/run/systemd/resolve -/run/dbus -/run/nscd")
	default:
		b.line("TemporaryFileSystem=/run:ro")
		b.line("BindReadOnlyPaths=/run/sluis")
	}
	if len(noExec) > 0 {
		b.line("NoExecPaths=-%s", strings.Join(noExec, " -"))
	}
}

// noStartLimit is the start limit of every unit of the platform: none. An actor dials the sockets of the actors it calls when
// it starts, and systemd does not order the actors among themselves, so it may fail a few times while a peer comes up. And on
// a card board an actor that signs or opens a key when it starts fails for as long as the board is locked, which is until a
// person (or a peer) gives the PIN: minutes, or a night. Any limit would put such an actor out for good ("start-limit-hit",
// state failed), and nothing starts it again after the unlock. A driver has the same: its owner Requires= it, a package
// upgrade or a deploy restarts it with its neighbours in turn, and a driver that systemd has given up on takes its owner
// down with it (REQ-DEPLOY-044). It is the deploy's wait (settle_units) and `boards-status` that say a unit that does not
// stay up, not systemd giving up on it.
func (b *unitText) noStartLimit() { b.line("StartLimitIntervalSec=0") }

// RestartFileEnv is the variable that names the file in which a program counts its failures in a row (kits/go/cli and
// kits/rust/sluis-kit cli, over atoom's socket/restart), which is how its restarts back off.
const RestartFileEnv = "SLUIS_RESTART_FILE"

// restartPolicy restarts a unit on failure, flat, every two seconds, and leaves the back-off to the program (owner decision 24 A,
// 2026-11-09). A flat restart every two seconds would write about 200 MB of journal a day for a unit that loops all night and
// push out the lines an operator reads, so a program that is about to exit with a failure sleeps first, 2, 4, 8, 16, 30, 30 ...
// seconds. The unit does not ask systemd for it: RestartSteps= and RestartMaxDelaySec= are systemd 254's, the floor is 252
// (Amazon Linux 2023, ADR 0013), and one package serves both, so a unit that named them would restart every 2 s for ever on
// 252, and its `systemd-analyze verify` would warn. What the unit gives the program is the file that holds its count, per
// instance and per unit, in a directory the unit already writes (dir: its run directory, or its driver's socket directory),
// so the unit's write set is the same as without it: a RuntimeDirectory= would be one more path the unit writes (REQ-ISO-094),
// and an actor has none today. The directory is under /run, so the count does not outlive a boot. It is what a unit with no
// start limit needs.
func (b *unitText) restartPolicy(template, dir string) {
	b.line("Restart=on-failure")
	b.line("RestartSec=2s")
	b.line("Environment=%s=%s/restarts-%s-%%i", RestartFileEnv, dir, strings.TrimSuffix(template, "@.service"))
}

// uidRefPrefix starts a reference to a uid of the boundary's plan in a command line.
const uidRefPrefix = "${SLUIS_UID_"

// uidRef is how a unit names the uid of a registry name without naming the boundary: the number is in the boundary's own
// file (UIDsFile, written by uidsFile), and the unit is the same for every boundary.
func uidRef(regName string) string { return uidRefPrefix + uidVar(regName) + "}" }

// uidVar is the name of the variable of a registry name, without the prefix: driver-key-software is DRIVER_KEY_SOFTWARE.
func uidVar(regName string) string {
	return strings.ToUpper(strings.ReplaceAll(regName, "-", "_"))
}

// uidsFile is the uid plan of the boundary, one variable per name of the uid list.
func uidsFile(o Options) (string, error) {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("# The uids of the boundary's block (REQ-ISO-072). The units read them as ${SLUIS_UID_<NAME>}; see UIDsFile in tools/gen/units.\n")
	for i := uint32(0); ; i++ {
		n, _, ok := registry.NameForUID(61000 + i)
		if !ok {
			return b.String(), nil
		}
		uid, ok := registry.UID(n, o.UIDBlock)
		if !ok {
			return "", fmt.Errorf("%s has no uid in block %d", n, o.UIDBlock)
		}
		fmt.Fprintf(&b, "SLUIS_UID_%s=%d\n", uidVar(n), uid)
	}
}

// sysusersFor is the user of a unit; "u name uid" also makes the group of the same name and number. The user has no home and no
// shell. The groups of key@'s caller directories are not here: key@ makes the directories, so its package makes the groups
// (keyCallerGroups).
func sysusersFor(o Options, u Unit) string {
	return fmt.Sprintf("u %s %s \"sluis %s (%s)\" - /usr/sbin/nologin\n", u.User, strconv.FormatUint(uint64(u.UID), 10), strings.TrimPrefix(u.Registry, "driver-"), o.Boundary)
}

// keyCallerGroups are the groups of key@'s directories of its callers, one for each caller of the registry, with the number of
// the uid plan (registry.KeyCallerGID), the same as in Compose. They are key@'s: its tmpfiles entries name them and its package
// is the one that is always there when a caller's unit joins one. A caller's package makes none (ADR 0013: a module depends on
// the foundation and on no other module, so a caller's package cannot be the one that another package's files need). Only the
// caller's unit joins its group (SupplementaryGroups=); sysusers makes no member.
func keyCallerGroups(o Options) (string, error) {
	type group struct {
		name string
		gid  uint32
	}
	var groups []group
	for _, c := range registry.CallersOf("key") {
		g := keyCallerGroup(c, o.Boundary)
		if len(g) > maxName {
			return "", fmt.Errorf("the group %s has %d characters, at most %d", g, len(g), maxName)
		}
		gid, ok := registry.KeyCallerGID(c, o.UIDBlock)
		if !ok {
			return "", fmt.Errorf("%s has no group for its directory of key@ in block %d", c, o.UIDBlock)
		}
		groups = append(groups, group{g, gid})
	}
	slices.SortFunc(groups, func(a, b group) int { return int(a.gid) - int(b.gid) })
	out := "# the groups of the directories of key@'s callers: key@ makes the directories, so key@ owns the groups\n"
	for _, g := range groups {
		out += fmt.Sprintf("g %s %d\n", g.name, g.gid)
	}
	return out, nil
}

// isKeyCaller says whether the registry name is a caller of key@, which has a directory of its own below key@'s.
func isKeyCaller(regName string) bool { return slices.Contains(registry.CallersOf("key"), regName) }

// keyCallerGroup is the group of a caller's directory of key@ (registry.KeyCallerGroup): sluis-keyc-<ordinal>-<boundary>.
func keyCallerGroup(caller, boundary string) string {
	g, ok := registry.KeyCallerGroup(caller, boundary)
	if !ok {
		panic("not a caller of key@: " + caller)
	}
	return g
}

func baseTmpfiles(o Options) string {
	return "d /run/sluis 0755 root root -\n" +
		fmt.Sprintf("d %s 0755 root root -\n", StateRoot) +
		fmt.Sprintf("d %s/%s 0755 root root -\n", StateRoot, o.Boundary)
}

// index is the table the deploy reads, in start order: instance, template, kind, binary, user, uid, the package of the unit and the
// stems of the other sysusers.d files whose users and groups it needs (the package of an owner of a driver, of a callee, of the
// caller groups of key@; a harness piece's own name). The deploy installs the files of the package and of those stems.
func index(units []Unit) string {
	var b strings.Builder
	b.WriteString("# instance\ttemplate\tkind\tbinary\tuser\tuid\tpackage\tneeds\n")
	for _, u := range units {
		var stems []string
		for _, n := range u.Needs {
			if st := filesStem(n); st != u.Package {
				stems = append(stems, st)
			}
		}
		slices.Sort(stems)
		stems = slices.Compact(stems)
		needs := "-"
		if len(stems) > 0 {
			needs = strings.Join(stems, ",")
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", u.Instance, u.Name, u.Kind, u.Binary, u.User, u.UID, u.Package, needs)
	}
	return b.String()
}

type unitText struct{ strings.Builder }

func (b *unitText) line(format string, args ...any) { _, _ = fmt.Fprintf(b, format+"\n", args...) }
func (b *unitText) blank()                          { _, _ = b.WriteString("\n") }

// The files of a board that runs the card driver instead of the software one. The deploy installs them only then
// (boards.sh, SLUIS_BOARDS_KEY_DRIVER=yubikey-piv), and the package of the card driver has them where nothing reads them, for a board
// to link (tools/release/pkgs, native.go; docs/runtimes/bare-metal.md, "The card driver"):
//
//	CardKeyUnitFile  /etc/systemd/system/sluis-key@.service (in place of the template of the default key@ unit)
//	PcscdSocketFile  /etc/systemd/system/pcscd.socket.d/10-sluis.conf
//	PolkitRulesFile  /etc/polkit-1/rules.d/49-sluis-pcsc.rules
const (
	CardKeyUnitFile = "sluis-key@.service.card"
	PcscdSocketFile = "pcscd-socket.dropin"
	PolkitRulesFile = "pcsc-polkit.rules"
)

// variantUnit is the unit of the owner of the alternative driver reg: it requires reg instead of the units of the driver reg
// replaces whose sockets reg serves, and joins reg's group; the replaced driver's group stays where a unit of it stays. A
// drop-in cannot take a Requires= away in systemd 249, so the whole unit is the variant.
func variantUnit(o Options, units []Unit, reg string) (string, error) {
	spec := drivers[reg]
	owner, _, err := splitDriver(reg)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(units, func(u Unit) bool { return u.Registry == owner && u.Kind == "actor" })
	if i < 0 {
		return "", fmt.Errorf("the owner %s of %s has no unit", owner, reg)
	}
	u := units[i]
	u.Driver = reg
	u.Joins = slices.Clone(u.Joins)
	keeps := slices.ContainsFunc(drivers[spec.Instead].Units, func(du driverProc) bool { return !replaced(spec.Instead, du, reg) })
	if j := slices.Index(u.Joins, spec.Instead); j >= 0 {
		if keeps {
			u.Joins = append(u.Joins, reg)
		} else {
			u.Joins[j] = reg
		}
	}
	slices.Sort(u.Joins)
	svc, _, _, err := actorUnit(o, u)
	return svc, err
}

// cardFiles makes the files of the card driver's board: the key@ unit that starts after the card driver and joins its
// group in place of the software driver's (a drop-in cannot take a Requires= away in systemd 249, so the whole unit
// is the variant), and the two files that let nobody but the card driver (and root) reach the card service
// (ADR 0006, "Exclusive card access").
func cardFiles(o Options, units []Unit) ([]File, error) {
	const reg = "driver-key-yubikey-piv"
	spec, ok := drivers[reg]
	if !ok || spec.Instead == "" {
		return nil, nil
	}
	svc, err := variantUnit(o, units, reg)
	if err != nil {
		return nil, err
	}

	user := userOf(reg, o.Boundary)
	sock := "# Generated by tools/gen/units. In use only on a board that chose the card driver: `just boards-deploy` with\n" +
		"# SLUIS_BOARDS_KEY_DRIVER=yubikey-piv installs it, and a board with the packages links it (docs/runtimes/bare-metal.md).\n" +
		"# The card service takes connections from the card driver's group and from root, and from nobody else.\n" +
		"# The stock socket is mode 0666 and the Ubuntu 22.04 build of pcscd has no polkit, so this is the control there.\n" +
		"# The group is the card driver's alone: key@ joins the driver's own group for the key-store socket, not this one.\n" +
		"[Socket]\nSocketMode=0660\nSocketUser=root\nSocketGroup=" + strings.ReplaceAll(pcscGroup, "%i", o.Boundary) + "\n"
	rules := "// Generated by tools/gen/units. In use only on a board that chose the card driver: `just boards-deploy` with\n" +
		"// SLUIS_BOARDS_KEY_DRIVER=yubikey-piv installs it, and a board with the packages links it (docs/runtimes/bare-metal.md),\n" +
		"// both only where pcscd is built with polkit (it ships org.debian.pcsc-lite.policy).\n" +
		"// Only the card driver's user and root reach the card service and the cards (ADR 0006, \"Exclusive card access\").\n" +
		"polkit.addRule(function(action, subject) {\n" +
		"    if (action.id == \"org.debian.pcsc-lite.access_pcsc\" || action.id == \"org.debian.pcsc-lite.access_card\") {\n" +
		"        return (subject.user == \"root\" || subject.user == \"" + user + "\") ? polkit.Result.YES : polkit.Result.NO;\n" +
		"    }\n" +
		"});\n"
	return []File{{CardKeyUnitFile, svc}, {PcscdSocketFile, sock}, {PolkitRulesFile, rules}}, nil
}
