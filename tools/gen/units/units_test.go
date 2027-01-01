package main

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/registry"
)

var dev = Options{Boundary: "dev", UIDBlock: 0}

func generate(t *testing.T) map[string]string {
	t.Helper()
	files, err := Generate(dev)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		if _, dup := out[f.Name]; dup {
			t.Fatalf("%s is generated twice", f.Name)
		}
		out[f.Name] = f.Body
	}
	return out
}

// The committed units are the golden files: they equal what the generator makes from the registries, and nothing
// else is in the directory. Run `just units-gen` after a registry changes.
func TestGolden(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "deploy", "boards", "units")
	want := generate(t)
	if len(want) < 20 {
		t.Fatalf("the generator made %d files: an empty sweep checks nothing", len(want))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Name()] = true
		body, ok := want[e.Name()]
		if !ok {
			t.Errorf("%s is committed but not generated: run `just units-gen`", e.Name())
			continue
		}
		got, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- the committed units
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != body {
			t.Errorf("%s differs from the generator's output: run `just units-gen`\n--- want\n%s\n--- got\n%s", e.Name(), body, got)
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("%s is generated but not committed: run `just units-gen`", name)
		}
	}
}

// verifies: REQ-DEPLOY-012
func TestEveryActorHasAUnitWithItsRegistryUID(t *testing.T) {
	files := generate(t)
	n := 0
	for _, a := range registry.Actors() {
		if a.Family == "platform" {
			continue
		}
		n++
		svc, ok := files["sluis-"+a.Name+"@.service"]
		if !ok {
			t.Errorf("no unit for the actor %s", a.Name)
			continue
		}
		uid, ok := registry.UID(a.Name, dev.UIDBlock)
		if !ok {
			t.Fatalf("no uid for %s", a.Name)
		}
		sys := files[packageOf(a.Name)+".sysusers"]
		wantLine := "u sluis-" + a.Name + "-dev " + itoa(uid) + " "
		if !strings.Contains(sys, wantLine) {
			t.Errorf("%s: sysusers has no %q:\n%s", a.Name, wantLine, sys)
		}
		if !strings.Contains(svc, "\nUser=sluis-"+a.Name+"-%i\n") {
			t.Errorf("%s: wrong User=", a.Name)
		}
	}
	if n < 15 {
		t.Fatalf("only %d actors checked", n)
	}
}

func itoa(u uint32) string { return strconv.FormatUint(uint64(u), 10) }

// 0003: every unit has the hardening, a unit with no egress has no network, and only a Go unit has a memory
// ceiling (0012).
func TestHardeningAndNetwork(t *testing.T) {
	must := []string{
		"NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "SystemCallFilter=@system-service",
		"RestrictAddressFamilies=AF_UNIX", "PrivateTmp=yes", "ProtectHome=yes", "LockPersonality=yes",
	}
	files := generate(t)
	units := 0
	for name, body := range files {
		if !strings.HasSuffix(name, "@.service") {
			continue
		}
		units++
		for _, m := range must {
			if !strings.Contains(body, m) {
				t.Errorf("%s lacks %q", name, m)
			}
		}
		if regexp.MustCompile(`(?m)^LoadCredential=`).MatchString(body) {
			t.Errorf("%s uses plain LoadCredential=: a credential is encrypted on the board (systemd 250 and later)", name)
		}
	}
	if units < 15 {
		t.Fatalf("only %d units checked", units)
	}
	for _, a := range registry.Actors() {
		if a.Family == "platform" {
			continue
		}
		body := files["sluis-"+a.Name+"@.service"]
		noNet := strings.Contains(body, "\nPrivateNetwork=yes\n")
		if noNet != (len(a.Egress) == 0) {
			t.Errorf("%s: egress %v but PrivateNetwork=%t", a.Name, a.Egress, noNet)
		}
		if noNet && !strings.Contains(body, "\nRestrictAddressFamilies=AF_UNIX\n") {
			t.Errorf("%s: no network but more than AF_UNIX", a.Name)
		}
		if !noNet && !strings.Contains(body, "AF_UNIX AF_INET AF_INET6") {
			t.Errorf("%s: has egress but no inet family", a.Name)
		}
		if goMem := strings.Contains(body, "GOMEMLIMIT=24MiB"); goMem != (a.Language == "Go") {
			t.Errorf("%s (%s): GOMEMLIMIT=%t", a.Name, a.Language, goMem)
		}
	}
	// PLAN.md names these three explicitly.
	for _, n := range []string{"entry", "policy", "signer"} {
		if !strings.Contains(files["sluis-"+n+"@.service"], "\nPrivateNetwork=yes\n") {
			t.Errorf("%s has a network", n)
		}
	}
}

var (
	socketBindDeny = regexp.MustCompile(`(?m)^SocketBindDeny=any$`)
	noExecPaths    = regexp.MustCompile(`(?m)^NoExecPaths=(.*)$`)
	execStart      = regexp.MustCompile(`(?m)^ExecStart=(\S+)`)
)

// No unit of a board may bind a TCP or UDP port: SocketBindDeny=any is in every actor and every driver unit, and it
// leaves the Unix sockets and the connections out (the address families) alone. A port scan of a board needs a board;
// this holds the directive that makes the scan come out empty. The port of programs is bound by systemd, and its unit has no
// exception.
//
// verifies: REQ-ISO-095
func TestNoUnitMayBindAPort(t *testing.T) {
	units := 0
	for name, body := range generate(t) {
		if !strings.HasSuffix(name, "@.service") {
			continue
		}
		units++
		if !socketBindDeny.MatchString(body) {
			t.Errorf("%s lacks SocketBindDeny=any", name)
		}
		// Only the directive for TCP and UDP binds is claimed: a unit with egress still has the inet families to connect out.
		if strings.Contains(body, "\nSocketBindAllow=") {
			t.Errorf("%s allows a bind", name)
		}
	}
	if units < 15 {
		t.Fatalf("only %d units checked", units)
	}
}

// An actor may not execute a driver: its unit makes the drivers' tree and the places it can write noexec, and its own
// executable is under neither. The platform starts each driver as a unit of its own, which names no noexec path, so that
// its own executable runs.
//
// verifies: REQ-ISO-104
func TestNoActorMayExecADriver(t *testing.T) {
	files := generate(t)
	actors, drivers := 0, 0
	required := map[string]bool{} // the units that an actor's unit Requires=, so that the platform starts them with it
	for _, body := range files {
		if m := regexp.MustCompile(`(?m)^Requires=(.*)$`).FindStringSubmatch(body); m != nil {
			for _, u := range strings.Fields(m[1]) {
				required[u] = true
			}
		}
	}
	for name, body := range files {
		if !strings.HasSuffix(name, "@.service") {
			continue
		}
		if strings.HasPrefix(name, "sluis-drv-") && !required[strings.TrimSuffix(name, "@.service")+"@%i.service"] {
			t.Errorf("no unit requires %s: the platform starts every driver beside its owner", name)
		}
		exec := execStart.FindStringSubmatch(body)
		if exec == nil {
			t.Errorf("%s has no ExecStart", name)
			continue
		}
		m := noExecPaths.FindStringSubmatch(body)
		isDriver := strings.HasPrefix(name, "sluis-drv-")
		if isDriver {
			drivers++
			if !strings.HasPrefix(exec[1], DriversDir+"/") {
				t.Errorf("%s: a driver runs %s, not from %s", name, exec[1], DriversDir)
			}
			if m != nil {
				t.Errorf("%s names noexec paths %q: the platform starts it from them", name, m[1])
			}
			continue
		}
		actors++
		if strings.HasPrefix(exec[1], DriversDir+"/") {
			t.Errorf("%s runs a driver executable %s", name, exec[1])
		}
		if m == nil {
			t.Errorf("%s lacks NoExecPaths", name)
			continue
		}
		paths := strings.Fields(m[1])
		for _, want := range []string{"-" + DriversDir, "-/tmp", "-/var/tmp", "-/dev/shm"} {
			if !slices.Contains(paths, want) {
				t.Errorf("%s: NoExecPaths %q lacks %s", name, m[1], want)
			}
		}
		// The actor's own executable and its run directory: the executable is not under a noexec path, and the run
		// directory, which it may write to, is.
		rw := regexp.MustCompile(`(?m)^ReadWritePaths=(\S+)`).FindStringSubmatch(body)
		if rw == nil || !slices.Contains(paths, "-"+rw[1]) {
			t.Errorf("%s: its writable directory is not in NoExecPaths %q", name, m[1])
		}
		for _, p := range paths {
			if strings.HasPrefix(exec[1], strings.TrimPrefix(p, "-")+"/") {
				t.Errorf("%s: its executable %s is under the noexec path %s", name, exec[1], p)
			}
		}
		if strings.Contains(body, "\nStateDirectory=") {
			sd := regexp.MustCompile(`(?m)^StateDirectory=(\S+)`).FindStringSubmatch(body)
			if sd == nil || !slices.Contains(paths, "-/var/lib/"+sd[1]) {
				t.Errorf("%s: its state directory is not in NoExecPaths %q", name, m[1])
			}
		}
	}
	if actors < 15 || drivers < 7 {
		t.Fatalf("only %d actor and %d driver units checked", actors, drivers)
	}
}

// The entry actor's file system is read-only but for its own directory of sockets and a private tmp: ProtectSystem=strict
// makes the whole tree read-only, and the one path written back is the directory in which entry makes its sockets. It
// has no state directory and no bind path.
//
// verifies: REQ-ISO-094
func TestEntryRunsOnAReadOnlyFileSystem(t *testing.T) {
	for _, name := range []string{"sluis-entry@.service", "sluis-entry-audit@.service", "sluis-entry-console@.service"} {
		unit, ok := generate(t)[name]
		if !ok {
			t.Fatalf("no %s", name)
		}
		for _, want := range []string{"\nProtectSystem=strict\n", "\nProtectHome=yes\n", "\nPrivateTmp=yes\n"} {
			if !strings.Contains(unit, want) {
				t.Errorf("%s lacks %q:\n%s", name, want, unit)
			}
		}
		var writable []string
		for _, l := range strings.Split(unit, "\n") {
			for _, key := range []string{"ReadWritePaths=", "ReadWriteDirectories=", "BindPaths=", "StateDirectory=", "CacheDirectory=", "LogsDirectory=", "RuntimeDirectory="} {
				if strings.HasPrefix(l, key) {
					writable = append(writable, l)
				}
			}
		}
		if len(writable) != 1 || writable[0] != "ReadWritePaths=/run/sluis/entry" {
			t.Errorf("%s writes beyond its socket directory: %v", name, writable)
		}
	}
}

// A caller joins the group of every callee of the registry, and no other. The one exception is the console, which another front of entry
// calls (TestTheConsoleFrontIsSkippedWithoutThePages).
func TestCallGraphBecomesGroups(t *testing.T) {
	files := generate(t)
	for _, a := range registry.Actors() {
		if a.Family == "platform" {
			continue
		}
		body := files["sluis-"+a.Name+"@.service"]
		for _, c := range registry.Actors() {
			if c.Family == "platform" || c.Name == a.Name {
				continue
			}
			joins := strings.Contains(body, " sluis-"+c.Name+"-%i") || strings.Contains(body, "=sluis-"+c.Name+"-%i")
			want := registry.MayCall(a.Name, c.Name) && (a.Name != "entry" || c.Name != "console")
			if joins != want {
				t.Errorf("%s -> %s: joins=%t, want %t (the registry says MayCall=%t)", a.Name, c.Name, joins, want, registry.MayCall(a.Name, c.Name))
			}
		}
	}
	// entry reaches session but not policy (entry's registry row), and session reaches policy.
	if !strings.Contains(files["sluis-entry@.service"], "sluis-session-%i") || strings.Contains(files["sluis-entry@.service"], "sluis-policy-%i") {
		t.Error("entry's groups do not follow the registry")
	}
}

func TestDriverUnits(t *testing.T) {
	files := generate(t)
	key := files["sluis-drv-key-software@.service"]
	for _, want := range []string{
		"User=sluis-drv-key-software-%i",
		"SupplementaryGroups=sluis-key-drv-%i",
		"ExecStart=/usr/libexec/sluis/drivers/key/software serve --boundary %i --socket /run/sluis/key/%i/driver/key-store.sock --state-dir /var/lib/sluis-state/%i/drv-key-software --environment development --socket-gid ${SLUIS_UID_DRIVER_KEY_SOFTWARE}",
		"StateDirectoryMode=0700",
		"\nPrivateNetwork=yes\n",
		"ReadWritePaths=/run/sluis/key/%i/driver",
	} {
		if !strings.Contains(key, want) {
			t.Errorf("the key driver lacks %q:\n%s", want, key)
		}
	}
	fs := files["sluis-drv-writer-fs@.service"]
	if strings.Contains(files["sluis-drv-key-software@.service"], "ExecStartPost") {
		t.Error("a driver unit needs no helper after start: the kit opens the socket")
	}
	if !strings.Contains(fs, "--socket /run/sluis/writer/%i/blob.sock --root /var/lib/sluis-state/%i/drv-writer-fs --socket-gid ${SLUIS_UID_DRIVER_WRITER_FS}") || strings.Contains(fs, "GOMEMLIMIT") {
		t.Errorf("the fs driver unit is wrong:\n%s", fs)
	}
	// The owner starts after its drivers and joins their groups; the directory of the boundary is open to the
	// drivers' group.
	k := files["sluis-key@.service"]
	if !strings.Contains(k, "Requires=sluis-drv-key-software@%i.service") || !strings.Contains(k, "sluis-drv-key-software-%i") {
		t.Errorf("key does not wait for, or join, its driver:\n%s", k)
	}
	if !strings.Contains(files["sluis-key.tmpfiles"], "d /run/sluis/key/dev/driver 1770 sluis-key-dev sluis-key-drv-dev -") {
		t.Errorf("the driver directory is wrong:\n%s", files["sluis-key.tmpfiles"])
	}
	if !strings.Contains(files["sluis-key.sysusers"], "g sluis-key-drv-dev -") {
		t.Errorf("the drivers' group is missing:\n%s", files["sluis-key.sysusers"])
	}
}

// The flags of key@ are those of actors/key/main.go, and the platform makes the directories key@ checks: the run
// directory and one directory per caller of the registry, open to that caller's group alone.
//
// verifies: REQ-KEYS-294
func TestKeyUnitMatchesTheKeyActor(t *testing.T) {
	files := generate(t)
	svc := files["sluis-key@.service"]
	want := "ExecStart=/usr/libexec/sluis/actors/key serve --boundary %i --config-dir /etc/sluis/config/%i --state-dir /var/lib/sluis-state/%i/key --run-dir /run/sluis/key/%i " +
		"--store-socket /run/sluis/store/%i.sock --driver-socket /run/sluis/key/%i/driver/key-store.sock " +
		"--transport-socket /run/sluis/audit/%i/emit.sock --node %H --lock-memory\n"
	if !strings.Contains(svc, want) {
		t.Errorf("key's ExecStart is not the flags of actors/key:\n%s", svc)
	}
	if strings.Contains(svc, "--socket ") {
		t.Error("key@ has no --socket: it serves one socket per caller")
	}
	// key@ keeps the set of the keys it saw revoked in a state directory of its own, 0700, so that a restart does not forget it.
	// It holds opened keys, so its memory is locked, for which the unit needs the limit (--lock-memory does not start without it).
	for _, line := range []string{"StateDirectory=sluis-state/%i/key", "StateDirectoryMode=0700", "LimitMEMLOCK=infinity"} {
		if !strings.Contains(svc, line+"\n") {
			t.Errorf("key@ has no %s:\n%s", line, svc)
		}
	}
	tmp := files["sluis-key.tmpfiles"]
	callers := registry.CallersOf("key")
	if len(callers) < 10 {
		t.Fatalf("only %d callers of key", len(callers))
	}
	for _, c := range callers {
		// The directory has a group of the caller's own (REQ-KEYS-044), not the caller's group, which the callers of the
		// caller join to reach its socket.
		group := keyCallerGroup(c, "dev")
		line := "d /run/sluis/key/dev/" + c + " 2750 sluis-key-dev " + group + " -\n"
		if !strings.Contains(tmp, line) {
			t.Errorf("no directory for the caller %s: want %q", c, line)
		}
		// The group is made by key@'s sysusers file, the callee's, with the number of the uid plan, the same as in Compose.
		// The caller's own package declares it too, with the same line, because the caller's unit joins it and key@'s package
		// may not be installed (decision 25-D); no other file has it.
		gid, ok := registry.KeyCallerGID(c, 0)
		if !ok {
			t.Fatalf("%s has no group for its directory of key@", c)
		}
		for name, body := range files {
			if !strings.HasSuffix(name, ".sysusers") {
				continue
			}
			makes := strings.Contains(body, fmt.Sprintf("g %s %d\n", group, gid))
			if own := name == "sluis-key.sysusers" || (name == filesStem(c)+".sysusers" && files[unitStem(c)+"@.service"] != ""); makes != own {
				t.Errorf("%s declares the group %s %d: %t, want %t", name, group, gid, makes, own)
			}
		}
		// Only the caller's own unit joins it, and for entry its console front, which limits calls with entry's key; the audit front
		// of entry has no key and does not.
		for name, body := range files {
			if !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".service.card") {
				continue
			}
			joins := strings.Contains(body, " "+strings.TrimSuffix(group, "dev")+"%i") ||
				strings.Contains(body, "="+strings.TrimSuffix(group, "dev")+"%i")
			if own := name == unitStem(c)+"@.service" || c == "entry" && name == "sluis-entry-console@.service"; joins != own {
				t.Errorf("%s joins the group of key@'s directory of %s: %t, want %t", name, c, joins, own)
			}
		}
	}
	if !strings.Contains(tmp, "d /run/sluis/key/dev 0751 sluis-key-dev sluis-key-dev -") {
		t.Errorf("the run directory is wrong:\n%s", tmp)
	}
	// A caller's unit joins a group that key@'s package makes, so the deploy of the caller installs key@'s sysusers file.
	for _, l := range strings.Split(files["index.tsv"], "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 8 || strings.HasPrefix(l, "#") {
			continue
		}
		for _, c := range callers {
			if f[1] == unitStem(c)+"@.service" && f[0] != "sluis-entry-audit@dev.service" && !slices.Contains(strings.Split(f[7], ","), "sluis-key") && f[6] != "sluis-key" {
				t.Errorf("%s joins a group of key@'s but its row does not need the file of key@: %v", f[0], f)
			}
		}
	}
}

// session has its admin socket in a directory of the boundary that is its own, and knows the name of its node. The socket
// reads the uid of its peer from the kernel, so a unit with an admin socket keeps the host's users: in a user namespace of its
// own (PrivateUsers=) every root would be "nobody", and the socket would refuse the only caller it is for.
//
// verifies: REQ-SUBJ-075
func TestSessionServesItsAdminSocketInADirectoryOfItsOwn(t *testing.T) {
	files := generate(t)
	svc := files["sluis-session@.service"]
	want := "ExecStart=/usr/libexec/sluis/actors/session serve --boundary %i --socket /run/sluis/session/%i.sock " +
		"--admin-socket /run/sluis/session/%i/admin.sock --node %H\n"
	if !strings.Contains(svc, want) {
		t.Errorf("session's ExecStart has no admin socket:\n%s", svc)
	}
	if want := "d /run/sluis/session/dev 0700 sluis-session-dev sluis-session-dev -\n"; !strings.Contains(files["sluis-identity.tmpfiles"], want) {
		t.Errorf("no directory for the admin socket: want %q in\n%s", want, files["sluis-identity.tmpfiles"])
	}
	for _, line := range []string{"ReadWritePaths=/run/sluis/session\n", "RestrictAddressFamilies=AF_UNIX"} {
		if !strings.Contains(svc, line) {
			t.Errorf("session cannot make its admin socket: no %q", line)
		}
	}
	for _, name := range []string{"sluis-session@.service", "sluis-key@.service", "sluis-key@.service.card"} {
		if files[name] == "" || strings.Contains(files[name], "PrivateUsers=") {
			t.Errorf("%s hides the uid of root from its admin socket", name)
		}
	}
	// No other unit is given the socket.
	for name, body := range files {
		if name != "sluis-session@.service" && strings.Contains(body, "/run/sluis/session/%i/") {
			t.Errorf("%s names the directory of session's admin socket", name)
		}
	}
}

// The index lists the drivers first, then store, key, the audit pieces and the work actors, with a pinned uid
// that no other unit has.
func TestIndex(t *testing.T) {
	idx := generate(t)["index.tsv"]
	var rows [][]string
	for _, l := range strings.Split(strings.TrimSpace(idx), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 8 {
			t.Fatalf("row %q has %d columns", l, len(f))
		}
		rows = append(rows, f)
	}
	if len(rows) < 15 {
		t.Fatalf("only %d rows", len(rows))
	}
	pos := func(instance string) int {
		for i, r := range rows {
			if r[0] == instance {
				return i
			}
		}
		t.Fatalf("%s is not in the index", instance)
		return -1
	}
	order := []string{"sluis-drv-key-software@dev.service", "sluis-store@dev.service", "sluis-key@dev.service", "sluis-writer@dev.service", "sluis-session@dev.service"}
	for i := 1; i < len(order); i++ {
		if pos(order[i-1]) >= pos(order[i]) {
			t.Errorf("%s must start before %s", order[i-1], order[i])
		}
	}
	// A uid belongs to one user; a driver with a unit per port has one user and so one uid in more than one row.
	uids := map[string]string{}
	for _, r := range rows {
		if other, dup := uids[r[5]]; dup && other != r[4] {
			t.Errorf("uid %s is the user %s and %s", r[5], other, r[4])
		}
		uids[r[5]] = r[4]
		suffix := "@.service"
		if r[2] == "socket" {
			suffix = "@.socket"
		}
		if !strings.HasSuffix(r[1], suffix) || r[0] != strings.TrimSuffix(r[1], suffix)+strings.Replace(suffix, "@", "@dev", 1) {
			t.Errorf("row %v: instance and template disagree", r)
		}
	}
	// The deploy stops in the reverse order: the port before the service, so that no connection starts it again.
	if pos("sluis-programs@dev.socket") != pos("sluis-programs@dev.service")+1 {
		t.Error("the port of programs is not the row after its service")
	}
}

// A driver of the registry that the generator neither runs nor lists as pending is an error, so a new driver
// cannot be forgotten; so is a pending name the registry does not have.
func TestDriversAreAccountedFor(t *testing.T) {
	var all []string
	all = append(all, knownDriverNames()...)
	if len(all) < 7 {
		t.Fatalf("only %d drivers in the registry", len(all))
	}
	for _, d := range all {
		_, run := drivers[d]
		if run == slices.Contains(pendingDrivers, d) {
			t.Errorf("%s must be in exactly one of drivers and pendingDrivers", d)
		}
	}
	// A driver with neither a row nor a pending entry is refused, so that a new driver cannot be forgotten.
	saved, row := pendingDrivers, drivers["driver-indexer-fs"]
	t.Cleanup(func() { pendingDrivers, drivers["driver-indexer-fs"] = saved, row })
	delete(drivers, "driver-indexer-fs")
	if _, err := Generate(dev); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Errorf("a forgotten driver was not refused: %v", err)
	}
	drivers["driver-indexer-fs"] = row
	pendingDrivers = append(slices.Clone(saved), "driver-nobody-x")
	if _, err := Generate(dev); err == nil || !strings.Contains(err.Error(), "does not have") {
		t.Errorf("an unknown pending driver was not refused: %v", err)
	}
}

// The console front of entry (ADR 0111) is skipped on a host without the pages. It reaches the console, and store@ and key@ for its
// limits, and nothing of the person: not session, exchange or the reader. The console itself reads its client from store@ and calls
// session. It reaches neither key@ nor the audit spool.
func TestTheConsoleFrontIsSkippedWithoutThePages(t *testing.T) {
	files := generate(t)
	front, console := files["sluis-entry-console@.service"], files["sluis-console@.service"]
	for _, w := range []string{
		"\nConditionPathExists=/usr/share/sluis/console/index.html\n", "\nUser=sluis-entry-%i\n",
		" --front console --socket /run/sluis/entry/%i-console.sock --bundle /usr/share/sluis/console --socket-gid ${SLUIS_UID_HARNESS_FORWARDER}\n",
		"\nSupplementaryGroups=sluis-console-%i sluis-drv-writer-spool-%i sluis-harness-forwarder-%i sluis-store-%i sluis-keyc-000-%i\n",
		"\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n",
	} {
		if !strings.Contains(front, w) {
			t.Errorf("the console front lacks %q:\n%s", w, front)
		}
	}
	if !strings.Contains(console, "\nSupplementaryGroups=sluis-session-%i sluis-store-%i\n") {
		t.Errorf("the console joins other groups:\n%s", console)
	}
	// The identity front has the same user, so nothing but the group keeps it from the console's socket.
	if people := files["sluis-entry@.service"]; people == "" || strings.Contains(people, "sluis-console") {
		t.Errorf("the identity front joins the console's group, or is not there:\n%s", people)
	}
	if !strings.Contains(files["index.tsv"], "sluis-entry-console@dev.service") {
		t.Error("the index has no row for the console front")
	}
}

// The search path (WP-26): the indexer follows the log with a verifier key the deploy wrote; its drivers give the index and
// the blob a socket each for the indexer and the reader; the reader reads the writer's directory through the group of the
// writer's driver; and the audit front is a second instance of entry that calls the reader alone.
//
// verifies: REQ-AUDIT-077
func TestSearchPath(t *testing.T) {
	files := generate(t)
	for name, want := range map[string][]string{
		"sluis-indexer@.service": {
			"ExecStart=/usr/libexec/sluis/actors/indexer serve --boundary %i --verifier-key-dir /etc/sluis/vkeys/%i\n",
			"sluis-drv-indexer-fs-%i", "sluis-drv-indexer-sqlite-%i",
		},
		"sluis-drv-indexer-sqlite@.service": {
			"ExecStart=/usr/libexec/sluis/drivers/indexer/sqlite serve --boundary %i --socket /run/sluis/indexer/%i/index.sock --state-dir /var/lib/sluis-state/%i/drv-indexer-sqlite --ro-socket /run/sluis/indexer/%i/index-ro.sock --ro-socket-gid ${SLUIS_UID_READER} --socket-gid ${SLUIS_UID_DRIVER_INDEXER_SQLITE}",
			"SupplementaryGroups=sluis-indexer-drv-%i sluis-reader-%i\n", "StateDirectoryMode=0700\n",
		},
		"sluis-drv-indexer-fs@.service": {
			"--root /var/lib/sluis-state/%i/drv-writer-fs --reader-socket /run/sluis/indexer/%i/blob-ro.sock --reader-socket-gid ${SLUIS_UID_READER} --socket-gid ${SLUIS_UID_DRIVER_INDEXER_FS}",
			"SupplementaryGroups=sluis-indexer-drv-%i sluis-drv-writer-fs-%i sluis-reader-%i\n",
		},
		// The writer's directory is readable by its group, and by nobody else.
		"sluis-drv-writer-fs@.service": {"StateDirectoryMode=0750\n"},
		"sluis-entry-audit@.service": {
			"User=sluis-entry-%i\n", "--front audit --socket /run/sluis/entry/%i-audit.sock --socket-gid ${SLUIS_UID_HARNESS_FORWARDER}",
			"SupplementaryGroups=sluis-drv-writer-spool-%i sluis-harness-forwarder-%i sluis-reader-%i\n",
			"\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n",
		},
	} {
		got, ok := files[name]
		if !ok {
			t.Errorf("no %s", name)
			continue
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s lacks %q:\n%s", name, w, got)
			}
		}
	}
	// The directory the reader passes through to the sockets is open to others for x only.
	if !strings.Contains(files["sluis-audit-search.tmpfiles"], "d /run/sluis/indexer/dev 1771 ") {
		t.Errorf("the indexer's directory of sockets is not 1771:\n%s", files["sluis-audit-search.tmpfiles"])
	}
	if !strings.Contains(files["index.tsv"], "sluis-entry-audit@dev.service") {
		t.Error("the index has no row for the audit front")
	}
}

// The generated units load a credential encrypted, and never with the plain line.
//
// verifies: REQ-DEPLOY-027
func TestCredentialsUseLoadCredentialEncrypted(t *testing.T) {
	saved := drivers["driver-key-software"]
	t.Cleanup(func() { drivers["driver-key-software"] = saved })
	spec := saved
	spec.Units = slices.Clone(saved.Units)
	spec.Units[0].Credentials = []string{"pin"}
	drivers["driver-key-software"] = spec
	body := generate(t)["sluis-drv-key-software@.service"]
	if !strings.Contains(body, "\nLoadCredentialEncrypted=pin:/etc/sluis/credentials/%i/sluis-drv-key-software/pin\n") {
		t.Errorf("no LoadCredentialEncrypted=:\n%s", body)
	}
}

func TestRefusals(t *testing.T) {
	if _, err := Generate(Options{Boundary: "prod"}); err == nil {
		t.Error("a boundary other than dev was generated")
	}
	if _, err := Generate(Options{Boundary: "dev", UIDBlock: 1 << 31}); err == nil {
		t.Error("a uid block with no valid uid was generated")
	}
}

// The repository is public: a generated file names no host, address or board.
func TestNoRunTimeFacts(t *testing.T) {
	for name, body := range generate(t) {
		for _, bad := range []string{"192.168.", "core1", "core2", "core3", "msa2", "haarlem"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

func TestDeterministic(t *testing.T) {
	a, b := generate(t), generate(t)
	for k, v := range a {
		if b[k] != v {
			t.Errorf("%s differs between two runs", k)
		}
	}
}

// Every flag of an ExecStart is one that the unit's binary defines: a flag is looked for, quoted, in the Go and Rust sources
// of the binary's directory, except the two that the kits give to every executable. A flag that a package renames, or
// that a row invented, fails here and not on a board.
//
// The flags that an atoom library defines for the host that mounts it are not in that directory: the rqlite driver's settings are
// atoom's (`atoom_store_rqlite::config::flags`, pinned by release). A test of the host, `the_unit_flags_are_the_flags_of_the_binary` in
// drivers/store/rqlite/tests/driver.rs, runs `rqlite serve --help` and holds the binary to every flag listed here.
func TestEveryFlagIsDefinedByItsBinary(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	kit := map[string]bool{"boundary": true, "socket": true}
	libraryFlags := map[string][]string{
		"drivers/store/rqlite": {"rqlite-url", "namespace", "sweep-interval", "changelog-retention", "basic-auth-file"},
	}
	n := 0
	for name, body := range generate(t) {
		if !strings.HasSuffix(name, "@.service") {
			continue
		}
		var exec string
		for _, l := range strings.Split(body, "\n") {
			if v, ok := strings.CutPrefix(l, "ExecStart="); ok {
				exec = v
			}
		}
		fields := strings.Fields(exec)
		bin := strings.TrimPrefix(fields[0], BinDir+"/")
		dir := filepath.Join(root, bin)
		if _, err := os.Stat(dir); err != nil {
			continue // the executable is not built yet: its unit is the generic one, with no flag of its own
		}
		var src strings.Builder
		tree := os.DirFS(dir)
		err := fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".rs")) && !strings.HasSuffix(p, "_test.go") {
				b, rerr := fs.ReadFile(tree, p)
				if rerr != nil {
					return rerr
				}
				src.Write(b)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fields[1:] {
			flag, ok := strings.CutPrefix(f, "--")
			if !ok || kit[flag] {
				continue
			}
			n++
			if slices.Contains(libraryFlags[bin], flag) {
				continue
			}
			if !strings.Contains(src.String(), `"`+flag+`"`) {
				t.Errorf("%s: %s is not a flag of %s", name, f, bin)
			}
		}
	}
	if n < 15 {
		t.Fatalf("only %d flags checked: an empty sweep checks nothing", n)
	}
}

// The store's drivers: one process per port, the sockets of the bootstrap file, and --socket-gid wherever the binary takes it.
func TestStoreDrivers(t *testing.T) {
	files := generate(t)
	owner := files["sluis-store@.service"]
	for _, d := range []string{"rqlite-durable", "rqlite-temp", "file", "credential"} {
		if !strings.Contains(owner, "sluis-drv-store-"+d+"@%i.service") {
			t.Errorf("store@ does not wait for the driver %s:\n%s", d, owner)
		}
	}
	for _, g := range []string{"sluis-drv-store-rqlite-%i", "sluis-drv-store-file-%i", "sluis-drv-store-credential-%i", "sluis-drv-writer-spool-%i"} {
		if !strings.Contains(owner, g) {
			t.Errorf("store@ does not join %s", g)
		}
	}
	for port, want := range map[string]string{"durable": "durable.sock", "temp": "temp.sock"} {
		body := files["sluis-drv-store-rqlite-"+port+"@.service"]
		for _, w := range []string{
			"User=sluis-drv-store-rqlite-%i\n",
			"--socket /run/sluis/store/%i/" + want + " --rqlite-url ${SLUIS_RQLITE_URL} --namespace " + port + " --socket-gid ${SLUIS_UID_DRIVER_STORE_RQLITE}\n",
			"EnvironmentFile=-/etc/sluis/rqlite-%i.env\n",
			"AF_UNIX AF_INET AF_INET6",
		} {
			if !strings.Contains(body, w) {
				t.Errorf("rqlite %s lacks %q:\n%s", port, w, body)
			}
		}
		if strings.Contains(body, "PrivateNetwork") {
			t.Errorf("rqlite %s: the engine needs the network:\n%s", port, body)
		}
	}
	file := files["sluis-drv-store-file@.service"]
	if !strings.Contains(file, "--socket /run/sluis/store/%i/config-source.sock --dir /etc/sluis/config/%i --socket-gid ${SLUIS_UID_DRIVER_STORE_FILE}\n") {
		t.Errorf("the file driver is wrong:\n%s", file)
	}
	cred := files["sluis-drv-store-credential@.service"]
	if !strings.Contains(cred, "--socket /run/sluis/store/%i/secret-source.sock --socket-gid ${SLUIS_UID_DRIVER_STORE_CREDENTIAL}\n") ||
		!strings.Contains(cred, "\nLoadCredentialEncrypted=installation-client-secret--dev:/etc/sluis/credentials/%i/sluis-drv-store-credential/installation-client-secret--dev\n") {
		t.Errorf("the credential driver is wrong:\n%s", cred)
	}
	if !strings.Contains(files["sluis-store.tmpfiles"], "d /run/sluis/store/dev 1770 sluis-store-dev sluis-store-drv-dev -\n") {
		t.Errorf("store's driver directory is wrong:\n%s", files["sluis-store.tmpfiles"])
	}
	// Two units of one driver have one user, once.
	if strings.Count(files["index.tsv"], "\tsluis-drv-store-rqlite-dev\t61020\t") != 2 {
		t.Errorf("the rqlite driver is not two rows of one user:\n%s", files["index.tsv"])
	}
	if !strings.Contains(files["sluis-store@.service"], "--bootstrap /etc/sluis/bootstrap.d/%i.yaml") {
		t.Error("store@ has no bootstrap file")
	}
}

// PLAN.md "Socket layout": the spool makes emit.sock and receive.sock in /run/sluis/audit/<boundary>. Every emitting actor
// joins the spool's group to reach emit.sock, the writer joins it to reach receive.sock, and the directory is open to pass
// through for everyone.
func TestSpoolReachability(t *testing.T) {
	files := generate(t)
	spool := files["sluis-drv-writer-spool@.service"]
	if !strings.Contains(spool, "serve --boundary %i --socket-dir /run/sluis/audit/%i --root /var/lib/sluis-state/%i/drv-writer-spool --socket-gid ${SLUIS_UID_DRIVER_WRITER_SPOOL}\n") ||
		!strings.Contains(spool, "SupplementaryGroups=sluis-writer-drv-%i\n") || !strings.Contains(spool, "\nPrivateNetwork=yes\n") ||
		!strings.Contains(spool, "ReadWritePaths=/run/sluis/audit/%i\n") {
		t.Errorf("the spool unit is wrong:\n%s", spool)
	}
	tmp := files["sluis-audit-writer.tmpfiles"]
	for _, w := range []string{"d /run/sluis/audit 0751 sluis-writer-dev sluis-writer-dev -\n", "d /run/sluis/audit/dev 1771 sluis-writer-dev sluis-writer-drv-dev -\n"} {
		if !strings.Contains(tmp, w) {
			t.Errorf("the writer's tmpfiles lack %q:\n%s", w, tmp)
		}
	}
	w := files["sluis-writer@.service"]
	if !strings.Contains(w, "sluis-drv-writer-spool-%i") || !strings.Contains(w, "sluis-drv-writer-fs-%i") {
		t.Errorf("the writer does not join the groups of its drivers:\n%s", w)
	}
	n := 0
	for _, a := range registry.Actors() {
		if a.Family == "platform" || !slices.Contains(a.Ports, "audit-emit") {
			continue
		}
		n++
		if !strings.Contains(files["sluis-"+a.Name+"@.service"], "sluis-drv-writer-spool-%i") {
			t.Errorf("%s emits audit records but does not join the spool's group", a.Name)
		}
	}
	if n < 15 {
		t.Fatalf("only %d emitting actors", n)
	}
}

// entry's listener is the forwarder's: entry joins the forwarder's group to give the socket to it, the socket's group is
// the forwarder's uid, and entry has no network.
// verifies: REQ-DEPLOY-011
func TestEntryListenerBelongsToTheForwarder(t *testing.T) {
	files := generate(t)
	uid, ok := registry.UID("harness-forwarder", dev.UIDBlock)
	if !ok {
		t.Fatal("no uid for the forwarder")
	}
	e := files["sluis-entry@.service"]
	for _, w := range []string{
		"ExecStart=/usr/libexec/sluis/actors/entry serve --boundary %i --socket /run/sluis/entry/%i.sock --socket-gid ${SLUIS_UID_HARNESS_FORWARDER} --outside-socket-gid ${SLUIS_UID_EDGE_CONNECTOR}\n",
		" sluis-harness-forwarder-%i ",
		" sluis-edge-connector-%i ",
		"\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n",
	} {
		if !strings.Contains(e, w) {
			t.Errorf("entry lacks %q:\n%s", w, e)
		}
	}
	if !strings.Contains(files["sluis-harness-forwarder.sysusers"], "u sluis-harness-forwarder-dev "+itoa(uid)+" ") {
		t.Errorf("the forwarder's group is not made:\n%s", files["sluis-harness-forwarder.sysusers"])
	}
	if !strings.Contains(files["index.tsv"], "sluis-harness-forwarder") {
		t.Error("the index does not say that entry needs the forwarder's group")
	}
	// The second listener is the identity front's alone: no other front is told to make one.
	for _, front := range []string{"sluis-entry-audit@.service", "sluis-entry-console@.service"} {
		if strings.Contains(files[front], "--outside-socket-gid") || strings.Contains(files[front], "edge-connector") {
			t.Errorf("%s has a part of the edge's listener:\n%s", front, files[front])
		}
	}
}

// verifies: REQ-ISO-106
// The adapter reaches the upstream: no PrivateNetwork, a Go memory ceiling, and no credential of its own: its client
// secret is the UpstreamSecret that store@ serves, so the unit loads none.
func TestUpstreamAdapter(t *testing.T) {
	a := generate(t)["sluis-adapter-upstream-oidc@.service"]
	for _, w := range []string{"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n", "Environment=GOMEMLIMIT=24MiB\n"} {
		if !strings.Contains(a, w) {
			t.Errorf("the adapter lacks %q:\n%s", w, a)
		}
	}
	for _, w := range []string{"PrivateNetwork", "LoadCredential", "SetCredential", "CREDENTIALS_DIRECTORY"} {
		if strings.Contains(a, w) {
			t.Errorf("the adapter has %s:\n%s", w, a)
		}
	}
}

// Every driver of a row gets the hardening, and only the engine's has a network.
func TestDriverHardeningAndNetwork(t *testing.T) {
	files := generate(t)
	n := 0
	for d, spec := range drivers {
		for _, du := range spec.Units {
			n++
			body := files[driverTemplate(d, du.Port)]
			if body == "" {
				t.Errorf("no unit for %s %q", d, du.Port)
				continue
			}
			for _, m := range []string{"NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=\n", "SystemCallFilter=@system-service"} {
				if !strings.Contains(body, m) {
					t.Errorf("%s lacks %q", d, m)
				}
			}
			if noNet := strings.Contains(body, "\nPrivateNetwork=yes\n"); noNet == spec.Network {
				t.Errorf("%s: Network=%t but PrivateNetwork=%t", d, spec.Network, noNet)
			}
			if goMem := strings.Contains(body, "GOMEMLIMIT=24MiB"); goMem != (spec.Language == "Go") {
				t.Errorf("%s (%s): GOMEMLIMIT=%t", d, spec.Language, goMem)
			}
		}
	}
	if n < 7 {
		t.Fatalf("only %d driver units", n)
	}
}

// policy takes no flag beyond the common ones: its sockets are the plan's, its group is its own and no egress is allowed.
func TestPolicyUnit(t *testing.T) {
	p := generate(t)["sluis-policy@.service"]
	for _, w := range []string{
		"ExecStart=/usr/libexec/sluis/actors/policy serve --boundary %i --socket /run/sluis/policy/%i.sock\n",
		"\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n", "sluis-drv-writer-spool-%i", "sluis-key-%i", "sluis-store-%i",
	} {
		if !strings.Contains(p, w) {
			t.Errorf("policy lacks %q:\n%s", w, p)
		}
	}
	if _, err := os.Stat(filepath.Join("..", "..", "..", "actors", "policy")); err != nil {
		t.Errorf("policy has a row but no binary directory: %v", err)
	}
}

// The card driver is an alternative to the software driver of key@: the same socket, one of the two on a board. The
// default key@ unit stays on the software driver, and a whole key@ unit switches it (boards.sh, SLUIS_BOARDS_KEY_DRIVER).
// The socket's group comes from the socket drop-in alone: nothing runs as root to repair it.
//
// verifies: REQ-DEPLOY-030
func TestCardDriver(t *testing.T) {
	files := generate(t)
	card := files["sluis-drv-key-yubikey-piv@.service"]
	soft := files["sluis-drv-key-software@.service"]
	if card == "" || soft == "" {
		t.Fatal("a driver unit is missing")
	}
	socket := func(unit string) string {
		for _, f := range strings.Fields(unit) {
			if strings.HasSuffix(f, "/key-store.sock") {
				return f
			}
		}
		return ""
	}
	if socket(card) == "" || socket(card) != socket(soft) {
		t.Errorf("the card driver serves %q and the software driver %q: they must be the same socket", socket(card), socket(soft))
	}
	for _, want := range []string{
		"Requires=pcscd.socket", "After=pcscd.socket",
		"User=sluis-drv-key-yubikey-piv-%i", "RuntimeDirectory=sluis-drv-key-yubikey-piv-%i", "RuntimeDirectoryMode=0700",
		"--admin-socket /run/sluis-drv-key-yubikey-piv-%i/admin.sock", "--node %H", "--environment development",
		// The driver reads the KeyPlan of a PIN release itself, from the boundary's config directory, read-only.
		"--config-dir /etc/sluis/config/%i", "ReadOnlyPaths=/etc/sluis/config/%i", "--state-dir /var/lib/sluis-state/%i/drv-key-yubikey-piv",
		"StateDirectory=sluis-state/%i/drv-key-yubikey-piv", "StateDirectoryMode=0700",
		"PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "MemoryDenyWriteExecute=yes", "NoNewPrivileges=yes",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("the card driver unit lacks %q", want)
		}
	}
	// The PIN release is on a second socket that no flag names, beside the key-store one: the driver may write that directory,
	// key@ is told the key-store socket, and both sides derive the other from it.
	release := pinrelease.ReleaseSocket(socket(card))
	if dir := path.Dir(release); dir != path.Dir(socket(card)) || !strings.Contains(card, "ReadWritePaths="+dir+"\n") {
		t.Errorf("the card driver cannot make %s:\n%s", release, card)
	}
	if k := files[CardKeyUnitFile]; socket(k) != socket(card) {
		t.Errorf("the card key@ unit is told %q, the driver serves %q", socket(k), socket(card))
	}
	// The admin socket is in a directory of its own and not in key@'s.
	if strings.Contains(card, "ReadWritePaths=/run/sluis-drv") {
		t.Error("the admin socket directory is a ReadWritePaths of the driver: systemd makes it writable already")
	}

	// The default key@ unit does not know the card driver.
	key := files["sluis-key@.service"]
	if strings.Contains(key, "yubikey-piv") {
		t.Error("the default key@ unit mentions the card driver")
	}
	if !strings.Contains(key, "Requires=sluis-drv-key-software@%i.service") {
		t.Error("the default key@ unit does not require the software driver")
	}

	// The key@ unit of a board with a card names the card driver where the default names the software driver: in Requires,
	// After and the groups, and nowhere else. (A drop-in cannot take a Requires= away in systemd 249, so it is a whole unit.)
	variant := files[CardKeyUnitFile]
	if variant == "" {
		t.Fatal("no key@ unit for the card variant")
	}
	if strings.Contains(variant, "key-software") {
		t.Errorf("the card key@ unit still names the software driver:\n%s", variant)
	}
	for _, want := range []string{"Requires=sluis-drv-key-yubikey-piv@%i.service", "After=sluis-drv-key-yubikey-piv@%i.service", "sluis-drv-key-yubikey-piv-%i"} {
		if !strings.Contains(variant, want) {
			t.Errorf("the card key@ unit lacks %q:\n%s", want, variant)
		}
	}
	// Everything else is the default unit's: with the driver renamed in the default, the two are the same unit.
	renamed := strings.NewReplacer("sluis-drv-key-software", "sluis-drv-key-yubikey-piv").Replace(key)
	if sortedGroups(renamed) != sortedGroups(variant) {
		t.Errorf("the card key@ unit differs from the default beyond the driver:\n--- default, driver renamed\n%s\n--- card\n%s", renamed, variant)
	}

	// The card service is closed to everyone but the card driver's group and root, and so is polkit's card access.
	if sock := files[PcscdSocketFile]; !strings.Contains(sock, "SocketMode=0660") || !strings.Contains(sock, "SocketGroup=sluis-pcsc-dev") {
		t.Errorf("the pcscd socket drop-in:\n%s", sock)
	}
	for name, body := range files {
		if strings.Contains(body, "ExecStartPre=") && strings.Contains(body, "pcscd") {
			t.Errorf("%s runs a command before pcscd as a privileged user; the socket's directory is made by tmpfiles instead", name)
		}
	}
	rules := files[PolkitRulesFile]
	if !strings.Contains(rules, `(subject.user == "root" || subject.user == "sluis-drv-key-yubikey-piv-dev") ? polkit.Result.YES : polkit.Result.NO`) ||
		!strings.Contains(rules, "org.debian.pcsc-lite.access_pcsc") || !strings.Contains(rules, "org.debian.pcsc-lite.access_card") {
		t.Errorf("the polkit rules:\n%s", rules)
	}
}

// The card driver's user and group exist for the sockets: it is in the index with the owner's group as a need.
func TestCardDriverIndex(t *testing.T) {
	files := generate(t)
	var row []string
	for _, l := range strings.Split(files["index.tsv"], "\n") {
		if strings.HasPrefix(l, "sluis-drv-key-yubikey-piv@dev.service") {
			row = strings.Split(l, "\t")
		}
	}
	if len(row) != 8 || row[3] != "drivers/key/yubikey-piv" || row[4] != "sluis-drv-key-yubikey-piv-dev" || row[6] != "sluis-driver-key-yubikey-piv" || row[7] != "sluis-key" {
		t.Fatalf("the index row of the card driver: %q", row)
	}
	// The user is the registry's uid for the driver.
	uid, ok := registry.UID("driver-key-yubikey-piv", 0)
	if !ok || row[5] != itoa(uid) {
		t.Fatalf("the uid is %s, the registry says %d", row[5], uid)
	}
	if !strings.Contains(files["sluis-driver-key-yubikey-piv.sysusers"], "u sluis-drv-key-yubikey-piv-dev "+itoa(uid)) {
		t.Fatalf("the sysusers line:\n%s", files["sluis-driver-key-yubikey-piv.sysusers"])
	}
}

// sortedGroups is a unit with the words of its SupplementaryGroups= line sorted, so that two units compare equal when they
// join the same groups in another order.
func sortedGroups(unit string) string {
	lines := strings.Split(unit, "\n")
	for i, l := range lines {
		if v, ok := strings.CutPrefix(l, "SupplementaryGroups="); ok {
			w := strings.Fields(v)
			slices.Sort(w)
			lines[i] = "SupplementaryGroups=" + strings.Join(w, " ")
		}
	}
	return strings.Join(lines, "\n")
}

// The card service is opened to one group, and only the card driver is in it. The key-store socket has the driver's own
// group, which key@ joins; if the card service had that group too, key@ could talk to the card while the driver restarts
// (the card keeps its login) and sign with a PIN-once key, or burn PIN attempts. No other uid gets the card service's group.
// verifies: REQ-ISO-061
func TestOnlyTheCardDriverGetsThePcscGroup(t *testing.T) {
	files := generate(t)
	group := ""
	for _, l := range strings.Split(files[PcscdSocketFile], "\n") {
		if v, ok := strings.CutPrefix(l, "SocketGroup="); ok {
			group = v
		}
	}
	if group == "" {
		t.Fatal("the pcscd socket drop-in names no group")
	}
	driverUser := "sluis-drv-key-yubikey-piv-dev"
	if group == driverUser {
		t.Fatalf("the card service's group is the card driver's own group %s, which key@ joins for the key-store socket", group)
	}
	boundaryGroup := strings.Replace(group, "-dev", "-%i", 1)
	holders := 0
	n := 0
	for name, body := range files {
		for _, l := range strings.Split(body, "\n") {
			if v, ok := strings.CutPrefix(l, "SupplementaryGroups="); ok && slices.Contains(strings.Fields(v), boundaryGroup) {
				holders++
				if name != "sluis-drv-key-yubikey-piv@.service" {
					t.Errorf("%s joins the card service's group %s", name, boundaryGroup)
				}
			}
			// Membership by sysusers (m user group), and a user whose primary group it is.
			if strings.HasPrefix(l, "m ") && strings.Contains(l, group) {
				t.Errorf("%s makes a member of %s: %q", name, group, l)
			}
			if strings.HasPrefix(l, "u ") && strings.Contains(l, group) {
				t.Errorf("%s makes a user with the group %s: %q", name, group, l)
			}
			if strings.HasPrefix(l, "g "+group) {
				n++
			}
		}
	}
	if holders != 1 {
		t.Errorf("%d units join %s, want the card driver's alone", holders, boundaryGroup)
	}
	if n != 1 {
		t.Errorf("%d sysusers lines make the group %s, want one", n, group)
	}
	// The key@ units, the default and the card variant, hold the driver's group and not the card service's.
	for _, f := range []string{"sluis-key@.service", CardKeyUnitFile} {
		if strings.Contains(files[f], boundaryGroup) {
			t.Errorf("%s holds the card service's group", f)
		}
	}
	if !strings.Contains(files[CardKeyUnitFile], "sluis-drv-key-yubikey-piv-%i") {
		t.Error("the card key@ unit does not hold the driver's group, so it cannot reach the key-store socket")
	}
}

// The driver is bound to the board's card: the serial comes from a file the deploy writes, not from the repository.
func TestCardDriverIsBoundToTheBoardsCard(t *testing.T) {
	unit := generate(t)["sluis-drv-key-yubikey-piv@.service"]
	for _, want := range []string{"--reader ${SLUIS_CARD_READER} ", "--serial ${SLUIS_CARD_SERIAL}", "EnvironmentFile=/etc/sluis/yubikey-piv-%i.env"} {
		if !strings.Contains(unit, want) {
			t.Errorf("the card driver unit lacks %q", want)
		}
	}
	if strings.Contains(unit, "EnvironmentFile=-") {
		t.Error("the serial file is optional: a driver without it would adopt any card")
	}
}

// verifies: REQ-DEPLOY-044
// A card board is locked until a person or a peer gives the PIN, and an actor that signs or opens a key when it starts
// fails and restarts until then. A start limit would put it out for good ("start-limit-hit", state failed) and nothing
// would start it after the unlock, so no actor has one; and every actor is restarted, or it would stay down at its first
// failure. A driver has none either: its owner Requires= it, and a driver that systemd gave up on ("start request repeated
// too quickly", after two restarts in a few seconds by a package upgrade or a deploy) takes its owner down with it. A unit
// with no limit backs its restarts off, so that a loop does not fill the journal.
func TestUnitsAreRestartedWithoutAStartLimit(t *testing.T) {
	files := generate(t)
	limit := regexp.MustCompile(`(?m)^StartLimitIntervalSec=0$`)
	actors, drivers := 0, 0
	for name, body := range files {
		if !strings.HasSuffix(name, "@.service") && name != CardKeyUnitFile && name != S3ExporterUnitFile {
			continue
		}
		if strings.HasPrefix(name, "sluis-drv-") {
			drivers++
		} else {
			actors++
		}
		if !limit.MatchString(body) {
			t.Errorf("%s has a start limit: a locked board, or two restarts in a row, would end it failed for good", name)
		}
		if strings.Contains(body, "StartLimitBurst=") {
			t.Errorf("%s names a burst, which has no meaning without a limit", name)
		}
		if !strings.Contains(body, "\nRestart=on-failure\n") || !strings.Contains(body, "\nRestartSec=2s\n") {
			t.Errorf("%s is not restarted on failure, from 2 s", name)
		}
		// The back-off is the program's (atoom's socket/restart, through kits/go/cli and kits/rust/sluis-kit cli), not systemd's: the unit names the file
		// that holds its count, in a directory it writes already. And it never names the keys of systemd 254 (below).
		m := regexp.MustCompile(`(?m)^Environment=` + RestartFileEnv + `=(\S+)$`).FindStringSubmatch(body)
		rw := regexp.MustCompile(`(?m)^ReadWritePaths=(\S+)$`).FindStringSubmatch(body)
		switch {
		case m == nil:
			t.Errorf("%s names no file for the restart count", name)
		case rw == nil:
			t.Errorf("%s has no ReadWritePaths", name)
		case path.Dir(m[1]) != rw[1]:
			t.Errorf("%s keeps its restart count in %s, which is not the directory it writes (%s)", name, path.Dir(m[1]), rw[1])
		case !strings.HasSuffix(m[1], "-%i") || !strings.Contains(path.Base(m[1]), strings.SplitN(name, "@", 2)[0]):
			t.Errorf("%s: the restart file %s is not per instance and per unit", name, m[1])
		}
	}
	// Every actor of the registry and every driver of the generator is among them.
	want := 0
	for _, a := range registry.Actors() {
		if a.Family != "platform" {
			want++
		}
	}
	want++ // the audit front of entry
	want++ // the console front of entry
	want++ // the card variant of key@
	want++ // the S3 variant of exporter@
	if actors != want {
		t.Errorf("%d actor units checked, want %d", actors, want)
	}
	if drivers < 11 {
		t.Fatalf("only %d driver units checked", drivers)
	}
	if !strings.Contains(files["sluis-entry-audit@.service"], "StartLimitIntervalSec=0") {
		t.Error("the audit front of entry has a start limit")
	}
}

// verifies: REQ-DEPLOY-052
//
// systemd 252 (Amazon Linux 2023) ignores RestartSteps= and RestartMaxDelaySec= with a warning, and one package serves it and the
// systemd that knows them, so no generated file names either: the back-off is the program's (owner decision 24 A, REQ-DEPLOY-044).
func TestNoGeneratedFileCarriesTheKeysOfSystemd254(t *testing.T) {
	files := generate(t)
	units := 0
	for name, body := range files {
		if strings.Contains(name, ".service") {
			units++
		}
		for _, key := range []string{"RestartSteps", "RestartMaxDelaySec"} {
			if strings.Contains(body, key) {
				t.Errorf("%s names %s, which systemd 252 does not know", name, key)
			}
		}
	}
	if units < 30 {
		t.Fatalf("only %d units checked", units)
	}
	// The committed files too: the deploy and the packages take them from the tree.
	err := filepath.WalkDir("../../../deploy/boards/units", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // the committed units
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "RestartSteps") || strings.Contains(string(b), "RestartMaxDelaySec") {
			t.Errorf("%s names a key of systemd 254", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// writeSet is every path a unit may write: the paths of its ReadWritePaths=, StateDirectory= and RuntimeDirectory= lines,
// as the absolute paths systemd makes of them.
func writeSet(body string) []string {
	var out []string
	for _, l := range strings.Split(body, "\n") {
		switch {
		case strings.HasPrefix(l, "ReadWritePaths="):
			out = append(out, strings.Fields(strings.TrimPrefix(l, "ReadWritePaths="))...)
		case strings.HasPrefix(l, "StateDirectory="):
			out = append(out, "/var/lib/"+strings.TrimPrefix(l, "StateDirectory="))
		case strings.HasPrefix(l, "RuntimeDirectory="):
			out = append(out, "/run/"+strings.TrimPrefix(l, "RuntimeDirectory="))
		}
	}
	return out
}

// No configuration is signed, so the path the plain documents travel is the trust: key@ and the card driver read the boundary's
// config directory, and nothing may write it. The test says it of the generated units: key@ and the card driver (the default and
// the card variant of key@) name it as read-only and take it as a flag, under a hardening that makes /etc read-only; no unit's
// write set (ReadWritePaths, StateDirectory, RuntimeDirectory) reaches /etc, and so store@, its drivers and every actor have no
// write access to it; and no tmpfiles entry makes or owns anything under /etc/sluis. What a unit cannot show, the owner and mode of
// the directory on a board (root, not store@'s user), is checked on a board.
//
// verifies: REQ-KEYS-075
func TestTheConfigDirectoryIsReadOnlyToKeyAndTheCardDriverAndWrittenByNoUnit(t *testing.T) {
	files := generate(t)
	const dir = "/etc/sluis/config/%i"
	readers := map[string]string{
		"sluis-key@.service":                 "--config-dir " + dir,
		CardKeyUnitFile:                      "--config-dir " + dir,
		"sluis-drv-key-yubikey-piv@.service": "--config-dir " + dir,
	}
	for name, flag := range readers {
		body := files[name]
		if body == "" {
			t.Fatalf("%s is not generated", name)
		}
		for _, want := range []string{flag, "ReadOnlyPaths=" + dir + "\n", "ProtectSystem=strict\n"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		if strings.Contains(body, "--bootstrap") {
			t.Errorf("%s still reads the bootstrap file: key@ and the card driver verify no signature, so they pin no publisher", name)
		}
	}
	// The default key@ unit names no card driver, and the software driver reads no configuration.
	if strings.Contains(files["sluis-drv-key-software@.service"], "/etc/sluis/config") {
		t.Error("the software key driver reads the config directory")
	}

	// Nobody writes it: no unit's write set is /etc or anything under it, and every unit that has a write set runs with
	// ProtectSystem=strict, which keeps the rest of the file system, /etc included, read-only.
	n := 0
	for name, body := range files {
		if !strings.HasSuffix(name, ".service") && name != CardKeyUnitFile && name != S3ExporterUnitFile {
			continue
		}
		n++
		for _, p := range writeSet(body) {
			if p == "/etc" || strings.HasPrefix(p, "/etc/") || p == "/" {
				t.Errorf("%s may write %s: the config directory is under it", name, p)
			}
		}
		if !strings.Contains(body, "\nProtectSystem=strict\n") {
			t.Errorf("%s does not run with ProtectSystem=strict", name)
		}
	}
	if n < 30 {
		t.Fatalf("only %d units checked", n)
	}
	// store@'s own unit and the file driver that serves the directory have a write set that is their run directories alone.
	for _, name := range []string{"sluis-store@.service", "sluis-drv-store-file@.service"} {
		set := writeSet(files[name])
		if len(set) != 1 || !strings.HasPrefix(set[0], "/run/sluis/store") {
			t.Errorf("%s may write %v, want its own run directory alone", name, set)
		}
	}
	// The file driver reads the directory it is given, and the unit does not give it write access to it.
	if !strings.Contains(files["sluis-drv-store-file@.service"], "--dir "+dir+" ") {
		t.Errorf("the file driver does not serve the config directory:\n%s", files["sluis-drv-store-file@.service"])
	}
	// No tmpfiles entry makes, owns or changes anything of /etc/sluis: the platform's directories are under /run and /var/lib,
	// and the config directory is the root's, made by the deploy.
	for name, body := range files {
		if !strings.HasSuffix(name, ".tmpfiles") {
			continue
		}
		for _, l := range strings.Split(body, "\n") {
			if strings.Contains(l, "/etc/") {
				t.Errorf("%s: %q makes or changes something under /etc", name, l)
			}
		}
	}
}

// The port of programs is opened by systemd and by nothing else: one socket unit, on an address that no other host reaches until the
// operator gives one, on the same condition as the service. The service requires it, so a stop of the port stops the service, and
// it has no network of its own.
//
// verifies: REQ-KEYS-328, REQ-KEYS-375, REQ-KEYS-376
func TestSystemdOpensThePortOfPrograms(t *testing.T) {
	files := generate(t)
	var sockets []string
	for name := range files {
		if strings.HasSuffix(name, ".socket") {
			sockets = append(sockets, name)
		}
	}
	if !slices.Equal(sockets, []string{"sluis-programs@.socket"}) {
		t.Errorf("the socket units are %v", sockets)
	}
	body := files["sluis-programs@.socket"]
	want := map[string][]string{
		"ListenStream":       {"127.0.0.1:8443"},
		"FileDescriptorName": {"programs"}, // portName of actors/programs
		"FreeBind":           {"yes"},
		"Backlog":            {"128"}, // connectionsInAll of actors/programs
		"IPAddressDeny":      {"any"}, // and nothing is allowed: neither loopback nor an address of the board
	}
	if got := directives(section(body, "Socket")); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the port is %v, want %v", got, want)
	}
	if got := directives(section(body, "Unit"))["ConditionPathExists"]; !slices.Equal(got, []string{programsFile}) {
		t.Errorf("the port has the condition %v", got)
	}
	if got := directives(section(body, "Install"))["WantedBy"]; !slices.Equal(got, []string{"sockets.target"}) {
		t.Errorf("the port is wanted by %v", got)
	}
	service := files["sluis-programs@.service"]
	for _, key := range []string{"Requires", "After"} {
		if got := directives(section(service, "Unit"))[key]; !slices.Equal(got, []string{"sluis-programs@%i.socket"}) {
			t.Errorf("the service has %s=%v", key, got)
		}
	}
	for _, w := range []string{"\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n", "\nIPAddressDeny=any\n", "\nSocketBindDeny=any\n"} {
		if !strings.Contains(service, w) {
			t.Errorf("the service lacks %q", w)
		}
	}
	if strings.Contains(service, "--open-port") {
		t.Error("the service opens a port itself")
	}
}

// programs opens a port, so its unit is one that does nothing on a board that did not ask for it: without the file of the address
// and the certificate it is skipped, and it neither fails nor restarts. The file gives values and no command line: each is one
// argument whatever it holds. The process hardens its memory, and it is the last thing its command line says.
//
// verifies: REQ-KEYS-328
func TestProgramsStartsOnlyWhereItIsConfigured(t *testing.T) {
	body := generate(t)["sluis-programs@.service"]
	for _, w := range []string{
		"\nConditionPathExists=/etc/sluis/programs-%i.env\n",
		"\nEnvironmentFile=/etc/sluis/programs-%i.env\n",
		"\nExecStart=/usr/libexec/sluis/actors/programs serve --boundary %i --listen ${SLUIS_PROGRAMS_LISTEN}" +
			" --tls-cert ${SLUIS_PROGRAMS_CERT} --tls-key ${SLUIS_PROGRAMS_KEY} --lock-memory\n",
		"\nLimitMEMLOCK=infinity\n",
		"\nMemorySwapMax=0\n",
		"\nRestart=on-failure\n",
		"\nStartLimitIntervalSec=0\n",
	} {
		if !strings.Contains(body, w) {
			t.Errorf("the unit lacks %q", w)
		}
	}
	if strings.Contains(body, "EnvironmentFile=-") {
		t.Error("a missing file is not an error of the unit")
	}
	for _, w := range []string{"Credential", "sluis-exchange", "sluis-session", "sluis-entry"} {
		if strings.Contains(body, w) {
			t.Errorf("the unit has %q", w)
		}
	}
}
