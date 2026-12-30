package main

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sluis.id/kits/go/registry"
)

func generate(t *testing.T) map[string]string {
	t.Helper()
	files, err := Generate(Options{Boundary: "dev", UIDBlock: 0})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		out[f.Name] = f.Body
	}
	return out
}

// TestCommittedFilesAreWhatTheGeneratorMakes is the golden test: the Compose file and the init script in deploy/local are
// exactly the output. `just compose-gen` rewrites them.
func TestCommittedFilesAreWhatTheGeneratorMakes(t *testing.T) {
	for name, want := range generate(t) {
		got, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "local", name)) //nolint:gosec // the repository's own generated files
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("deploy/local/%s differs from the generator's output: run `just compose-gen`", name)
		}
	}
}

// services splits the Compose file into its services, by the two-space indent of the top-level key.
func services(t *testing.T, compose string) map[string]string {
	t.Helper()
	out := map[string]string{}
	in := false
	var name string
	for _, l := range strings.Split(compose, "\n") {
		switch {
		case l == "services:":
			in = true
		case l == "volumes:":
			in = false
		case in && regexp.MustCompile(`^  [a-z][a-z0-9-]*:$`).MatchString(l):
			name = strings.TrimSuffix(strings.TrimSpace(l), ":")
			out[name] = ""
		case in && name != "":
			out[name] += l + "\n"
		}
	}
	return out
}

func TestEveryServiceRunsAsItsPinnedUID(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	want := map[string]string{
		"store": "store", "key": "key", "signer": "signer", "entry": "entry", "kv": "kv", "writer": "writer",
		"adapter-upstream-oidc": "adapter-upstream-oidc", "forwarder": "harness-forwarder",
		"drv-key-software": "driver-key-software", "drv-writer-fs": "driver-writer-fs", "drv-writer-spool": "driver-writer-spool",
		"drv-store-file": "driver-store-file", "drv-store-credential": "driver-store-credential",
		"drv-store-rqlite-durable": "driver-store-rqlite", "drv-store-rqlite-temp": "driver-store-rqlite",
	}
	for svc, reg := range want {
		uid, ok := registry.UID(reg, 0)
		if !ok {
			t.Fatalf("%s has no uid", reg)
		}
		if !strings.Contains(svcs[svc], fmt.Sprintf("user: \"%d:%d\"", uid, uid)) {
			t.Errorf("%s does not run as %d", svc, uid)
		}
	}
	// Nothing runs as root but init, which makes the volumes.
	for name, body := range svcs {
		if name != "init" && !strings.Contains(body, "    user: ") {
			t.Errorf("%s has no user", name)
		}
	}
}

// TestAServiceMountsOnlyTheSocketDirectoriesOfItsCalls: a service sees a run directory only when the call graph lets it call
// the actor, key@ has one directory per caller and a caller sees its own alone.
func TestAServiceMountsOnlyTheSocketDirectoriesOfItsCalls(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	runMount := regexp.MustCompile(`- run-([a-z-]+):/run/sluis/`)
	for caller, body := range svcs {
		if _, ok := registry.ActorByName(caller); !ok {
			continue
		}
		for _, m := range runMount.FindAllStringSubmatch(body, -1) {
			callee := m[1]
			if callee == caller || callee == "store" && slices.Contains(registry.CallersOf("store"), caller) {
				continue
			}
			if !registry.MayCall(caller, callee) {
				t.Errorf("%s mounts the socket directory of %s, which it may not call", caller, callee)
			}
		}
	}
	keyDirs := regexp.MustCompile(`- key-([a-z-]+):/run/sluis/key/dev/`)
	for svc, body := range svcs {
		got := map[string]bool{}
		for _, m := range keyDirs.FindAllStringSubmatch(body, -1) {
			if m[1] != "driver" { // the key-store driver's directory, not a caller's
				got[m[1]] = true
			}
		}
		switch svc {
		case "key":
			for _, c := range registry.CallersOf("key") {
				if !got[c] {
					t.Errorf("key@ has no directory for its caller %s", c)
				}
			}
		case "init":
		case "entry-console": // entry's executable and uid: it limits calls with entry's own key, as the identity front does
			if len(got) != 1 || !got["entry"] {
				t.Errorf("%s mounts the key directories %v, want entry's alone", svc, got)
			}
		default:
			if len(got) > 1 || len(got) == 1 && !got[svc] {
				t.Errorf("%s mounts the key directories %v, which are other callers'", svc, got)
			}
		}
	}
}

func TestOnlyTheAdapterHasANetworkAndOnlyTheForwarderPublishesAPort(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	for name, body := range svcs {
		bridge := !strings.Contains(body, "network_mode:")
		switch name {
		case "forwarder", "idp-loopback":
			// the forwarder publishes; the sidecar owns the namespace the adapter joins
			if !bridge {
				t.Errorf("%s has no network", name)
			}
		default:
			if bridge {
				t.Errorf("%s is on the default network", name)
			}
		}
		if strings.Contains(body, "ports:") != (name == "forwarder") {
			t.Errorf("%s: ports published: %v", name, strings.Contains(body, "ports:"))
		}
	}
	if !strings.Contains(svcs["adapter-upstream-oidc"], "network_mode: service:idp-loopback") {
		t.Error("the adapter does not share the sidecar's namespace (decision D-11)")
	}
	// The ports are published on the loopback address only.
	if !strings.Contains(svcs["forwarder"], `"127.0.0.1:${SLUIS_LOCAL_PORT:-8443}:8443"`) {
		t.Error("the forwarder's port is not on the loopback address")
	}
}

func TestNothingLocalIsWrittenIntoTheFiles(t *testing.T) {
	for name, body := range generate(t) {
		for _, bad := range []string{"192.168.", "core1", "msa2", "BEGIN ", "SLUIS_LOCAL_CLIENT_SECRET"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

func TestEveryImageOfSluisIsBuiltOnceAndThirdPartyImagesArePinnedByDigest(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	built := map[string]int{}
	for name, body := range svcs {
		if name == "init" {
			continue
		}
		image := regexp.MustCompile(`image: (\S+)`).FindStringSubmatch(body)[1]
		if strings.HasPrefix(image, "sluis-local/") {
			if strings.Contains(body, "    build:") {
				built[image]++
			}
		} else if !strings.Contains(image, "@sha256:") {
			t.Errorf("%s: %s is not pinned by digest", name, image)
		}
	}
	for image, n := range built {
		if n != 1 {
			t.Errorf("%s is built %d times", image, n)
		}
	}
	if len(built) < 10 {
		t.Errorf("only %d images are built", len(built))
	}
}

func TestOnlyTheDevBoundaryIsGenerated(t *testing.T) {
	if _, err := Generate(Options{Boundary: "prod"}); err == nil {
		t.Fatal("a boundary other than dev was generated")
	}
}

// The search path (WP-26): who reaches the reader, which volumes are read-only, and who writes what. The audit front is
// its own service, a second instance of entry with its own socket (the topology of REQ-AUDIT-077).
//
// verifies: REQ-AUDIT-077
func TestSearchPath(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	has := func(svc, line string) bool { return strings.Contains(svcs[svc], line) }
	// Only the audit front's entry mounts the reader's socket directory, and read-only.
	for name, body := range svcs {
		if strings.Contains(body, "run-reader:/run/sluis/reader") && name != "reader" && name != "entry-audit" {
			t.Errorf("%s mounts the reader's socket directory", name)
		}
	}
	if !has("entry-audit", "run-reader:/run/sluis/reader:ro") || !has("entry-audit", `"--front", "audit"`) {
		t.Errorf("the audit front is not entry with --front audit and the reader's socket:\n%s", svcs["entry-audit"])
	}
	if has("entry-audit", "run-store") || has("entry-audit", "run-session") {
		t.Errorf("the audit front mounts what it does not call:\n%s", svcs["entry-audit"])
	}
	// The reader reads the indexer's sockets and never writes them; the blob driver of the writer is not its to reach.
	if !has("reader", "drv-indexer:/run/sluis/indexer/dev:ro") || has("reader", "drv-writer") {
		t.Errorf("the reader's mounts:\n%s", svcs["reader"])
	}
	// The read-only blob drivers mount the writer's directory read-only, and nobody else mounts it but the writer's driver.
	for _, ro := range []string{"drv-indexer-fs", "drv-exporter-fs-log"} {
		if !has(ro, "state-blob:/var/lib/sluis-state/dev/drv-writer-fs:ro") {
			t.Errorf("the blob directory is not mounted read-only in %s:\n%s", ro, svcs[ro])
		}
	}
	if !has("drv-exporter-fs-log", `"--read-only"`) || !has("drv-exporter-fs-copy", "state-log-copy:") {
		t.Errorf("the audit log copy's drivers:\n%s%s", svcs["drv-exporter-fs-log"], svcs["drv-exporter-fs-copy"])
	}
	for name, body := range svcs {
		if strings.Contains(body, "state-blob:") && name != "drv-writer-fs" && name != "drv-indexer-fs" && name != "drv-exporter-fs-log" && name != "init" {
			t.Errorf("%s mounts the blob directory", name)
		}
	}
	// The indexer is the only reader of the verifier keys, and no one but init writes them.
	for name, body := range svcs {
		if strings.Contains(body, "vkeys:") && name != "indexer" && name != "init" {
			t.Errorf("%s mounts the verifier keys", name)
		}
	}
	if !has("indexer", "vkeys:/etc/sluis/vkeys:ro") {
		t.Errorf("the indexer does not read the verifier keys read-only:\n%s", svcs["indexer"])
	}
}

// The entry actor's container has a read-only root file system, a private tmpfs, and no volume it can write but the
// directory in which it makes its sockets (every front).
//
// verifies: REQ-ISO-094
func TestEntryRunsOnAReadOnlyFileSystem(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	for _, name := range []string{"entry", "entry-audit", "entry-console"} {
		body := svcs[name]
		if !strings.Contains(body, "\n    read_only: true\n") || !strings.Contains(body, `tmpfs: ["/tmp"]`) {
			t.Errorf("%s is not read-only with a tmpfs for /tmp:\n%s", name, body)
		}
		for _, l := range strings.Split(body, "\n") {
			l = strings.TrimSpace(l)
			if !strings.HasPrefix(l, "- ") || !strings.Contains(l, ":/") {
				continue
			}
			if !strings.HasSuffix(l, ":ro") && !strings.HasPrefix(l, "- run-entry:/run/sluis/entry") {
				t.Errorf("%s may write %s", name, l)
			}
		}
	}
}

// The local installation's rqlite listens for its client API on the loopback address. This is a tripwire without a tag:
// the requirement is about boards, where the client API is not on loopback yet, and the row stays partial until the
// generated board units set the address too.
func TestRqliteClientAPIIsOnLoopbackInCompose(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	var found bool
	for name, body := range svcs {
		if !strings.Contains(body, "/rqlited") {
			continue
		}
		found = true
		if !strings.Contains(body, `"-http-addr", "127.0.0.1:4001"`) {
			t.Errorf("%s does not bind the client API to loopback:\n%s", name, body)
		}
	}
	if !found {
		t.Fatal("no rqlite service in the Compose file")
	}
}

// TestOnlyStoreReadsTheBootstrapFile: the bootstrap file is read-only to the one actor that reads it, store@. key@ reads
// no bootstrap file: it verifies no signature, so it pins no publisher. Nobody else has the volume, and nobody can write
// to it.
func TestOnlyStoreReadsTheBootstrapFile(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	for name, body := range svcs {
		has := strings.Contains(body, "bootstrap:/etc/sluis/bootstrap.d")
		want := name == "store"
		if has != want {
			t.Errorf("%s mounts the bootstrap file = %v, want %v", name, has, want)
		}
		if has && !strings.Contains(body, "bootstrap:/etc/sluis/bootstrap.d:ro") {
			t.Errorf("%s mounts the bootstrap file writable", name)
		}
	}
	if strings.Contains(svcs["key"], "--bootstrap") {
		t.Error("key@ is told of a bootstrap file")
	}
}

// TestTheConfigVolumeIsReadOnlyToEveryReaderAndWrittenByNoService: no configuration is signed, so the path of the plain
// documents is the trust (REQ-KEYS-075). The config volume is mounted by key@ and by the file driver of store@ and by nobody
// else; every one of them has it read-only, at the directory the flag names; and no service mounts it writable. Only the
// init service, which makes every volume and seeds the documents as root, writes it. What the compose file cannot show, that
// store@'s uid cannot write the directory, is its owner and mode (root, 0755), which init sets and this test reads back.
func TestTheConfigVolumeIsReadOnlyToEveryReaderAndWrittenByNoService(t *testing.T) {
	files := generate(t)
	svcs := services(t, files["compose.yaml"])
	for name, body := range svcs {
		if name == "init" {
			continue
		}
		has := strings.Contains(body, "- config:")
		want := name == "key" || name == "drv-store-file"
		if has != want {
			t.Errorf("%s mounts the config volume = %v, want %v", name, has, want)
		}
		if has && !strings.Contains(body, "- config:/etc/sluis/config/dev:ro\n") {
			t.Errorf("%s does not mount the config volume read-only at /etc/sluis/config/dev:\n%s", name, body)
		}
	}
	if strings.Contains(svcs["store"], "- config:") {
		t.Error("store@ mounts the config volume itself: it reads the documents through its file driver")
	}
	if !strings.Contains(svcs["key"], `"--config-dir", "/etc/sluis/config/dev"`) {
		t.Error("key@ is not told where the config directory is")
	}
	if strings.Contains(svcs["key"], "--bootstrap") {
		t.Error("key@ is told of a bootstrap file")
	}
	// init makes the volume as root's, closed to every other user's writes, and no service has another owner for it.
	if !strings.Contains(files["init.sh"], "\ndir /v/config 0 0 0755\n") {
		t.Errorf("init does not make the config volume 0:0 0755:\n%s", files["init.sh"])
	}
}

// TestOnlyKeyMountsItsStateVolume: key@ keeps the set of the keys it saw revoked in a volume of its own, read-write, that no other
// service mounts, and that store@ in particular cannot reach (REQ-KEYS-110).
func TestOnlyKeyMountsItsStateVolume(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	for name, body := range svcs {
		if name == "init" {
			continue // init makes every volume with its owner and mode, and exits
		}
		has := strings.Contains(body, "state-key:")
		if has != (name == "key") {
			t.Errorf("%s mounts state-key = %v", name, has)
		}
	}
	if !strings.Contains(svcs["key"], "- state-key:/var/lib/sluis-state/dev/key\n") {
		t.Errorf("key@ has no read-write state volume:\n%s", svcs["key"])
	}
	if !strings.Contains(svcs["key"], `"--state-dir", "/var/lib/sluis-state/dev/key"`) {
		t.Error("key@ is not told where its state is")
	}
}

// session's admin socket is in a directory that init gives to session, and session alone can write there: its callers mount the
// volume read-only.
//
// verifies: REQ-SUBJ-075
func TestSessionHasADirectoryForItsAdminSocket(t *testing.T) {
	files := generate(t)
	svcs := services(t, files["compose.yaml"])
	if !strings.Contains(svcs["session"], `"--admin-socket", "/run/sluis/session/dev/admin.sock", "--node", "node-1"`) {
		t.Errorf("session has no admin socket:\n%s", svcs["session"])
	}
	if !strings.Contains(files["init.sh"], "dir /v/run-session/dev 61001 61001 0751\n") {
		t.Error("init makes no directory for the admin socket of session")
	}
	for name, body := range svcs {
		if name == "init" || name == "session" || !strings.Contains(body, "run-session:") {
			continue
		}
		if !strings.Contains(body, "- run-session:/run/sluis/session:ro\n") {
			t.Errorf("%s can write where session has its sockets", name)
		}
	}
}

// TestAKeyDirectoryOpensToItsCallerAlone: each caller's directory of key@ has a group of its own
// (registry.KeyCallerGID), and the caller is the only service that joins that group. The caller's own group would not
// do: the callers of that caller join it to reach its socket (REQ-KEYS-044; the deny matrix shows it on the project).
func TestAKeyDirectoryOpensToItsCallerAlone(t *testing.T) {
	files := generate(t)
	svcs := services(t, files["compose.yaml"])
	groupAdd := regexp.MustCompile(`(?m)^    group_add:\n((?:      - "\d+"\n)+)`)
	members := map[string][]string{} // gid -> the services that join it
	for svc, body := range svcs {
		m := groupAdd.FindStringSubmatch(body)
		if m == nil {
			continue
		}
		for _, l := range strings.Split(strings.TrimSpace(m[1]), "\n") {
			g := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "-")), `"`)
			members[g] = append(members[g], svc)
		}
	}
	key, _ := registry.UID("key", 0)
	for _, c := range registry.CallersOf("key") {
		g, ok := registry.KeyCallerGID(c, 0)
		if !ok {
			t.Fatalf("%s has no group for its directory of key@", c)
		}
		line := fmt.Sprintf("dir /v/key-%s %d %d 2750\n", c, key, g)
		if !strings.Contains(files["init.sh"], line) {
			t.Errorf("init.sh does not make key@'s directory of %s with its own group: want %q", c, line)
		}
		got := members[fmt.Sprint(g)]
		if c == "entry" {
			// The console front is entry too, with its uid, and limits calls with entry's own key.
			got = slices.DeleteFunc(got, func(s string) bool { return s == "entry-console" })
		}
		_, runs := svcs[c]
		switch {
		case runs && !slices.Equal(got, []string{c}):
			t.Errorf("the group %d of key@'s directory of %s is joined by %v, want [%s] alone", g, c, got, c)
		case !runs && len(got) != 0:
			t.Errorf("the group %d of key@'s directory of %s, which does not run here, is joined by %v", g, c, got)
		}
	}
}

// TestTheConsoleFrontReachesTheConsoleAndNothingOfThePerson: the front of the console's host reaches the console, and store@ and
// key@ for the limits. It has the pages read-only, and no socket of session, exchange, kv or the reader. The console alone reaches
// session (ADR 0111).
func TestTheConsoleFrontReachesTheConsoleAndNothingOfThePerson(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	front := svcs["entry-console"]
	for _, w := range []string{`"--front", "console"`, `"--socket", "/run/sluis/entry/dev-console.sock"`, `"--bundle", "/usr/share/sluis/console"`,
		`test: ["CMD", "/sluis", "check", "--boundary", "dev", "--front", "console"`,
		"run-console:/run/sluis/console:ro", "run-store:/run/sluis/store:ro", "key-entry:/run/sluis/key/dev/entry:ro", ":/usr/share/sluis/console:ro", "network_mode: none"} {
		if !strings.Contains(front, w) {
			t.Errorf("the console front lacks %s:\n%s", w, front)
		}
	}
	for _, w := range []string{"run-session", "run-exchange", "run-kv", "run-reader", "run-adapter"} {
		if strings.Contains(front, w) {
			t.Errorf("the console front has %s", w)
		}
	}
	for _, w := range []string{"run-exchange", "run-policy", "run-reader", "run-signer", "run-adapter", "/run/sluis/key", "/run/sluis/audit"} {
		if strings.Contains(svcs["console"], w) {
			t.Errorf("the console has %s, which it does not call", w)
		}
	}
	// The front of the people runs as the same user as the console's front, and does not have the console's socket.
	if people := svcs["entry"]; people == "" || strings.Contains(people, "run-console") {
		t.Errorf("the identity front has the console's socket, or is not there:\n%s", people)
	}
	if !strings.Contains(svcs["console"], "run-session:/run/sluis/session:ro") {
		t.Error("the console does not reach session")
	}
}

// TestAuditFrontHostIsASiblingOnItsOwnSocket reads the forwarder's config of the local installation: the audit front has
// its own site block, a host that is a sibling of the boundary's (the same parent name, neither a child of it nor a path
// on it), and its own entry socket, which is not the identity front's.
//
// verifies: REQ-AUDIT-077, REQ-AUDIT-085
func TestAuditFrontHostIsASiblingOnItsOwnSocket(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "local", "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	site := regexp.MustCompile(`(?m)^(\S+) \{$`)
	hosts := map[string]string{}
	var order []string
	text := string(raw)
	for _, m := range site.FindAllStringSubmatchIndex(text, -1) {
		addr := text[m[2]:m[3]]
		if !strings.HasPrefix(addr, "https://") {
			continue
		}
		end := strings.Index(text[m[1]:], "\n}")
		hosts[addr] = text[m[1] : m[1]+end]
		order = append(order, addr)
	}
	if len(order) != 3 {
		t.Fatalf("the forwarder has %d site blocks, want the boundary's, the audit front's and the console's: %v", len(order), order)
	}
	idHost, auditHost := "https://sluis.dev.local.test:8443", "https://sluis-audit.dev.local.test:8443"
	consoleHost := "https://sluis-console.dev.local.test:8443"
	for _, h := range []string{idHost, auditHost, consoleHost} {
		if _, ok := hosts[h]; !ok {
			t.Fatalf("no site block for %s in %v", h, order)
		}
		if strings.Contains(h[len("https://"):], "/") {
			t.Errorf("%s is a path", h)
		}
	}
	// A sibling: the first label differs and the parent name is the same, so the audit host is neither a child of the
	// boundary's host nor a path on it.
	label := func(h string) (string, string) {
		name, _, _ := strings.Cut(strings.TrimPrefix(h, "https://"), ":")
		first, parent, _ := strings.Cut(name, ".")
		return first, parent
	}
	_, idParent := label(idHost)
	_, auditParent := label(auditHost)
	if idParent != auditParent || idParent == "" {
		t.Errorf("the hosts are not siblings: %q and %q", idParent, auditParent)
	}
	if strings.HasSuffix(strings.TrimPrefix(auditHost, "https://"), "."+strings.TrimPrefix(idHost, "https://")) {
		t.Error("the audit host is a child of the boundary's host")
	}
	// No path matcher: every block forwards the whole host to one Unix socket, and the two sockets differ.
	sock := regexp.MustCompile(`reverse_proxy unix//(\S+)`)
	got := map[string]string{}
	for h, body := range hosts {
		if strings.Contains(body, "handle_path") || strings.Contains(body, "handle /") || strings.Contains(body, "route /") {
			t.Errorf("%s has a path matcher:\n%s", h, body)
		}
		m := sock.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s forwards to no Unix socket:\n%s", h, body)
		}
		got[h] = m[1]
	}
	if !strings.HasSuffix(got[consoleHost], "-console.sock") {
		t.Errorf("the console's host goes to %q, not to its own front", got[consoleHost])
	}
	if got[idHost] == got[auditHost] || !strings.HasSuffix(got[auditHost], "-audit.sock") {
		t.Errorf("the sockets are %q and %q: the audit front must have its own", got[idHost], got[auditHost])
	}
}

// releaseImages are the names of the images of the release (deploy/release/images.yaml, generated by tools/gen/release).
func releaseImages(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "release", "images.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^  - name: ([a-z0-9-]+)$`).FindAllStringSubmatch(string(raw), -1) {
		out[m[1]] = true
	}
	if len(out) < 10 {
		t.Fatalf("%d images in images.yaml: the sweep looks empty", len(out))
	}
	return out
}

// TestTheReleaseOverrideRunsTheImagesOfTheRelease: compose.release.yaml gives every service that runs a sluis executable the
// image of the release that holds it, drops its build, and runs the executable at the install path of the image; it says
// nothing of any other service, and every image it names is one the release builds. This is the Compose side of "the local
// installation starts from the published images".
func TestTheReleaseOverrideRunsTheImagesOfTheRelease(t *testing.T) {
	files := generate(t)
	base := services(t, files["compose.yaml"])
	over := services(t, files["compose.release.yaml"])
	images := releaseImages(t)
	used := map[string]bool{}
	sluisServices := 0
	for name, body := range base {
		if !strings.Contains(body, "image: sluis-local/") {
			if _, has := over[name]; has {
				t.Errorf("%s runs a third-party image and the override changes it", name)
			}
			continue
		}
		sluisServices++
		o, has := over[name]
		if !has {
			t.Errorf("%s runs an image built from the tree and the override does not replace it", name)
			continue
		}
		m := regexp.MustCompile(`image: \$\{SLUIS_IMAGE_([A-Za-z0-9_]+):-\$\{SLUIS_IMAGE_PREFIX:-ghcr.io/opwerm/sluis\}/([a-z0-9-]+):\$\{SLUIS_LOCAL_VERSION:-unset\}\}`).FindStringSubmatch(o)
		if m == nil {
			t.Errorf("%s: no image of the release in %q", name, o)
			continue
		}
		image := m[2]
		used[image] = true
		if !images[image] {
			t.Errorf("%s runs %s, which the release does not build", name, image)
		}
		if strings.ReplaceAll(image, "-", "_") != m[1] {
			t.Errorf("%s: the pin variable SLUIS_IMAGE_%s is not named after the image %s", name, m[1], image)
		}
		if !strings.Contains(o, "build: !reset null") {
			t.Errorf("%s: the override leaves the build in", name)
		}
		if strings.Contains(o, "/sluis\"") {
			t.Errorf("%s: the override still runs /sluis", name)
		}
		if !regexp.MustCompile(`entrypoint: \["/usr/libexec/sluis/(actors/[a-z-]+|drivers/[a-z]+/[a-z-]+|vendor/rqlited)"`).MatchString(o) {
			t.Errorf("%s: the entrypoint is not an install path of the release: %s", name, o)
		}
		// A service with a health check runs it with the executable of the image, with the arguments of the base file.
		if strings.Contains(body, "healthcheck:") {
			want := regexp.MustCompile(`"/sluis", "check"(, [^\]]*)\]`).FindStringSubmatch(body)
			if want != nil && !strings.Contains(o, `"check"`+want[1]+"]") {
				t.Errorf("%s: the health check of the override does not carry the arguments of the base file", name)
			}
		}
		// A service that the base file does not build is pulled, never "never".
		if strings.Contains(body, "pull_policy: never") && !strings.Contains(o, "pull_policy: missing") {
			t.Errorf("%s: pull_policy never stays in the release override", name)
		}
	}
	if sluisServices < 15 {
		t.Fatalf("%d services run a sluis image: the sweep looks empty", sluisServices)
	}
	// Every image of the release that a service needs is built, and the engine's is among them.
	if !used["vendor-rqlite"] || !used["actor-store"] || !used["driver-key-software"] {
		t.Errorf("the override uses %v", used)
	}
}

// TestTheSourceFileIsUntouchedByTheReleaseMode: compose.yaml still builds from the tree and runs /sluis, so that the deny
// matrix and the smokes of CI, which judge the code of a pull request, are not affected by the release mode.
func TestTheSourceFileIsUntouchedByTheReleaseMode(t *testing.T) {
	body := generate(t)["compose.yaml"]
	for _, bad := range []string{"SLUIS_LOCAL_VERSION", "SLUIS_IMAGE_PREFIX", "ghcr.io", "usr/libexec"} {
		if strings.Contains(body, bad) {
			t.Errorf("compose.yaml mentions %s: the release mode belongs to compose.release.yaml", bad)
		}
	}
	if !strings.Contains(body, "dockerfile: ../../../deploy/local/Dockerfile\n") || !strings.Contains(body, `"/sluis", "check"`) {
		t.Error("compose.yaml no longer builds from the tree and runs /sluis")
	}
}

// The front of the console reads its pages once, at its start, from a directory that no file of the tree holds: what starts the
// project builds them first. Without them Docker makes an empty directory, `up --wait` calls the front healthy, because it has no
// health check, and the front ends and is started again for ever.
func TestWhatStartsTheProjectBuildsThePagesFirst(t *testing.T) {
	for script, step := range map[string]struct{ pages, up string }{
		"deploy/local/local.sh": {pages: "\n\tpages\n", up: "\n\timages\n"},
		"tests/deny/run.sh":     {pages: `yarn build "$SLUIS_CONSOLE_BUNDLE"`, up: `"${compose[@]}" up `},
	} {
		body, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(script)))
		if err != nil {
			t.Fatal(err)
		}
		pages, up := strings.Index(string(body), step.pages), strings.Index(string(body), step.up)
		if pages < 0 || up < 0 || pages > up {
			t.Errorf("%s does not build the pages of the console before it starts the project", script)
		}
	}
}

// releasePins runs release_pins of deploy/local/local.sh over a release-images.txt with the given image names, in the
// repository root, and returns its output and whether it succeeded.
func releasePins(t *testing.T, names []string) (string, bool) {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	script, err := os.ReadFile(filepath.Join(root, "deploy", "local", "local.sh")) //nolint:gosec // the repository's own script
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nrelease_pins\(\) \{\n.*?\n\}\n`).Find(script)
	if m == nil {
		t.Fatal("deploy/local/local.sh has no function release_pins")
	}
	var list strings.Builder
	for _, n := range names {
		fmt.Fprintf(&list, "ghcr.io/opwerm/sluis/%s:2.0.0-alpha.1@sha256:%064d\n", n, 7)
	}
	f := filepath.Join(t.TempDir(), "release-images.txt")
	if err := os.WriteFile(f, []byte(list.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", string(m)+"\nrelease_pins\n") //nolint:gosec // the function of this repository's own script
	cmd.Dir = abs
	cmd.Env = append(os.Environ(), "SLUIS_RELEASE_IMAGES="+f)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// TestAReleaseRunWithADigestListPinsEveryImageOrFails: with SLUIS_RELEASE_IMAGES the project runs every image by digest. A list
// that misses one is refused with its name, because the unset variable would fall back to a tag without a word. An image of the
// release that the project does not run may be missing.
func TestAReleaseRunWithADigestListPinsEveryImageOrFails(t *testing.T) {
	override, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "local", "compose.release.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	all := slices.Sorted(maps.Keys(releaseImages(t)))
	if out, ok := releasePins(t, all); !ok {
		t.Fatalf("a list of every image was refused: %s", out)
	}
	runs := 0
	for i, n := range all {
		variable := "SLUIS_IMAGE_" + strings.ReplaceAll(n, "-", "_")
		used := regexp.MustCompile(variable + `\b`).Match(override)
		out, ok := releasePins(t, slices.Concat(all[:i], all[i+1:]))
		switch {
		case !used && !ok:
			t.Errorf("a list without %s, which the project does not run, was refused: %s", n, out)
		case used && (ok || !strings.Contains(out, "does not pin "+variable+";")):
			t.Errorf("a list that misses %s was accepted, or refused without its name: %v %s", n, ok, out)
		}
		if used {
			runs++
		}
	}
	if runs < 10 {
		t.Fatalf("the project runs %d images of the release: the sweep looks empty", runs)
	}
	if out, ok := releasePins(t, nil); ok {
		t.Fatalf("an empty list was accepted: %s", out)
	}
}

// releaseConfig runs release_version and release_catalogue of deploy/local/local.sh in the repository root with the given
// environment, into a file, and returns the output, the file's text and whether it succeeded.
func releaseConfig(t *testing.T, env ...string) (string, string, bool) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "deploy", "local", "local.sh")) //nolint:gosec // the repository's own script
	if err != nil {
		t.Fatal(err)
	}
	var fns strings.Builder
	for _, name := range []string{"release_version", "release_catalogue"} {
		m := regexp.MustCompile(`(?s)\n` + name + `\(\) \{\n.*?\n\}\n`).Find(script)
		if m == nil {
			t.Fatalf("deploy/local/local.sh has no function %s", name)
		}
		fns.Write(m)
	}
	dest := filepath.Join(t.TempDir(), "audit-catalogue.json")
	cmd := exec.Command("bash", "-c", fns.String()+"\nrelease_catalogue "+dest+"\n") //nolint:gosec // functions of this repository's own script
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	body, _ := os.ReadFile(dest) //nolint:gosec // a test file
	return string(out), string(body), err == nil
}

// The config copy that the local run signs holds the release's catalogue in place of the checkout's, and nothing else of the
// copy changes: config_source copies the sources with cp (which follows the relative symlink grant-vocabulary.yaml) and then
// puts the catalogue at its path.
// verifies: REQ-AUDIT-147
func TestTheConfigSourceTakesTheReleaseCatalogueOnlyInAReleaseRun(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "local", "local.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nconfig_source\(\) \{\n.*?\n\}\n`).Find(script)
	if m == nil {
		t.Fatal("no function config_source")
	}
	fn := string(m)
	if !strings.Contains(fn, `if [ "$images_mode" = release ]; then`) || !strings.Contains(fn, `release_catalogue "$state/config/audit-catalogue.json"`) {
		t.Error("config_source does not put the release's catalogue in the copy in a release run")
	}
	if strings.Index(fn, "release_catalogue") < strings.Index(fn, "cp tests/installations/local/config/*") {
		t.Error("the release's catalogue is put in the copy before the sources are copied over it")
	}
	if strings.Contains(string(script), "-audit-release") {
		t.Error("local.sh still passes the interim -audit-release flag")
	}
}

// TestAReleaseRunSignsTheCataloguePublishedWithTheRelease: the local installation from published images signs the release's
// audit catalogue, not the one of the checkout (release 0.0.0), because the writer refuses the records of a release newer than
// its catalogue. It refuses to start without one, and with one for another release.
// verifies: REQ-AUDIT-147
func TestAReleaseRunSignsTheCataloguePublishedWithTheRelease(t *testing.T) {
	dir := t.TempDir()
	write := func(name, release string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("{\n  \"default\": {\n    \"release\": \""+release+"\",\n    \"actions\": [\n      \"key.start\"\n    ]\n  }\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", "2.0.0-alpha.1")
	old := write("old.json", "0.0.0")
	out, body, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+good, "SLUIS_LOCAL_VERSION=2.0.0-alpha.1")
	if !ok || !strings.Contains(body, `"release": "2.0.0-alpha.1"`) {
		t.Fatalf("the release's catalogue was refused or not put at its path: %s", out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_LOCAL_VERSION=2.0.0-alpha.1"); ok || !strings.Contains(out, "needs SLUIS_RELEASE_CATALOGUE") {
		t.Fatalf("a release run without a catalogue was accepted: %v %s", ok, out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+old, "SLUIS_LOCAL_VERSION=2.0.0-alpha.1"); ok || !strings.Contains(out, "is for the release '0.0.0'") {
		t.Fatalf("the catalogue of another release was accepted: %v %s", ok, out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+filepath.Join(dir, "none.json"), "SLUIS_LOCAL_VERSION=2.0.0-alpha.1"); ok {
		t.Fatalf("a missing catalogue was accepted: %s", out)
	}
	// The YAML catalogue of a release before ADR 0066 is not the JSON payload the state block reads.
	yamlCat := filepath.Join(dir, "old-format.yaml")
	if err := os.WriteFile(yamlCat, []byte("default:\n  release: 2.0.0-alpha.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+yamlCat, "SLUIS_LOCAL_VERSION=2.0.0-alpha.1"); ok || !strings.Contains(out, "not the JSON document") {
		t.Fatalf("a YAML catalogue was accepted: %v %s", ok, out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+good); ok || !strings.Contains(out, "set SLUIS_LOCAL_VERSION") {
		t.Fatalf("an unknown version was accepted: %v %s", ok, out)
	}
	// The version is the one of the images that run: the pinned ones when there are some.
	pin := func(name, version string) string {
		return "SLUIS_IMAGE_" + name + "=ghcr.io/opwerm/sluis/" + name + ":" + version + "@sha256:" + strings.Repeat("a", 64)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+good, pin("actor_signer", "2.0.0-alpha.1"), pin("actor_key", "2.0.0-alpha.1")); !ok {
		t.Fatalf("the version from the pinned images was refused: %s", out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+good, "SLUIS_LOCAL_VERSION=2.0.0-alpha.1", pin("actor_signer", "2.0.0-alpha.2")); ok || !strings.Contains(out, "but the pinned images are 2.0.0-alpha.2") {
		t.Fatalf("a catalogue for alpha.1 was accepted for pinned images of alpha.2: %v %s", ok, out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+good, pin("actor_signer", "2.0.0-alpha.1"), pin("actor_key", "2.0.0-alpha.2")); ok || !strings.Contains(out, "two versions") {
		t.Fatalf("pinned images of two versions were accepted: %v %s", ok, out)
	}
	if out, _, ok := releaseConfig(t, "SLUIS_RELEASE_CATALOGUE="+good, "SLUIS_IMAGE_PREFIX=ghcr.io/x/y", "SLUIS_LOCAL_VERSION=2.0.0-alpha.1"); !ok {
		t.Fatalf("the image prefix was taken for a pinned image: %s", out)
	}
}

// TestOnlyTheAddOnRunsUnderTheCertificateProfile: the core installs and runs without an add-on (ADR 0044), and the core leaves the
// token certificate off (decision X1 A), so ca, which makes it, is in the profile `certificate` and every other service runs
// without a profile. A `docker compose up` that names no profile starts the core.
func TestOnlyTheAddOnRunsUnderTheCertificateProfile(t *testing.T) {
	svcs := services(t, generate(t)["compose.yaml"])
	if _, ok := svcs["ca"]; !ok {
		t.Fatal("the project has no ca")
	}
	for name, body := range svcs {
		got := strings.Contains(body, "    profiles: ")
		want := name == "ca"
		if got != want {
			t.Errorf("%s: profile %v, want %v", name, got, want)
		}
	}
	if !strings.Contains(svcs["ca"], `    profiles: ["certificate"]`) {
		t.Errorf("ca is not in the profile certificate:\n%s", svcs["ca"])
	}
	// No service of the core waits for ca, or the core could not start without it.
	for name, body := range svcs {
		if name != "ca" && strings.Contains(body, "      ca: { condition:") {
			t.Errorf("%s depends on ca", name)
		}
	}
}
