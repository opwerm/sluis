//go:build sluis_test

package keyd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// forgedPlan is a plan that a compromised store@ wants key@ to use: it lists the thief's pair beside the node's own.
func (e *testEnv) forgedPlan(thief *wrap.PairPrivate, own *wrap.PairPublic) *configv2alpha1.KeyPlan {
	plan := proto.Clone(defaultPlan()).(*configv2alpha1.KeyPlan)
	plan.Recipients = []string{own.Label(), thief.Public().Label()}
	plan.NodeKeys = [][]byte{own.Bytes()}
	plan.RecoveryKeys = [][]byte{thief.Public().Bytes()}
	return plan
}

// verifies: REQ-KEYS-110
// A KeyPlan that is not a plain document of the config source does not start key@: a signed document, a payload the schema refuses,
// a source with no document. The decoded item that store@ serves says the same as a forgery, and is not read: the thief gets no wrap.
func TestARefusedKeyPlanOfTheSourceStopsTheStart(t *testing.T) {
	thief := recoveryPair(t)
	for name, c := range map[string]struct {
		doc  func(e *testEnv, n *node) []byte // nil removes the document
		want string
	}{
		"a signed document (a JWS) whose payload lists the thief": {
			func(e *testEnv, n *node) []byte {
				return jwsLooking(planPayload(t, e.forgedPlan(thief, n.pair())))
			}, "the document is signed, not plain"},
		"a payload that has a key the schema does not": {
			func(*testEnv, *node) []byte {
				return []byte(`{"default":{"cache_ttl":"15m","recipients":[],"extra":1}}`)
			}, "unknown key"},
		"a document that is not a mapping": {
			func(*testEnv, *node) []byte { return []byte("recipients: [x]") }, "unknown key"},
		"a document that is not YAML": {
			func(*testEnv, *node) []byte { return []byte("a: [b") }, "not YAML"},
		"no document": {
			func(*testEnv, *node) []byte { return nil }, "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			n := e.newNode(nodeOpts{})
			if doc := c.doc(e, n); doc == nil {
				e.dropSource(planFile)
			} else {
				e.putSource(planFile, doc)
			}
			// The decoded item of a compromised store@ says the same, and is no more trusted.
			e.store.put("key-plan", "", "default", e.forgedPlan(thief, n.pair()))

			err := n.srv.Init(context.Background())
			if err == nil || !strings.Contains(err.Error(), "keyplan/default: the KeyPlan of the config source is refused") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Init = %v, want a refusal of the KeyPlan of the source that says %q", err, c.want)
			}
			// The wrapping key is the one the test itself made to learn its id; no other key is made for a refused plan.
			if len(n.driver.keys) != 1 || n.driver.keys["wrapping"] == nil {
				t.Fatalf("the driver holds %d keys after a refused KeyPlan, want only the test's wrapping key", len(n.driver.keys))
			}
			if got := e.wrapRecipients(); len(got) != 0 {
				t.Fatalf("wraps = %v after a refused start", got)
			}
			if err := n.srv.Check(context.Background()); err == nil {
				t.Fatal("the check command accepts a refused KeyPlan")
			}
		})
	}
}

func refusals(n *node) []Event {
	var out []Event
	for _, ev := range n.audit.all() {
		if ev.Action == ActionRefuse && ev.Reason == reasonKeyPlan {
			out = append(out, ev)
		}
	}
	return out
}

// verifies: REQ-KEYS-110
// A KeyPlan of the source that is refused after the start is refused as a change: key@ keeps the list it holds, makes the next data
// key for it only, and audits the refusal once. When the good document comes back, key@ follows it with no new refusal.
func TestARefusedKeyPlanAfterTheStartKeepsTheHeldOne(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	thief := recoveryPair(t)
	good := e.source(planFile)
	e.putSource(planFile, jwsLooking(planPayload(t, e.forgedPlan(thief, a.pair()))))

	e.cookieEnvelope(a, "s1") // a new data key: its wraps go to the held list
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.cookieEnvelope(a, "s2")
	got := e.wrapRecipients()
	if got[thief.Public().Label()] != 0 || got[a.srv.pairLabel] == 0 || len(got) != 1 {
		t.Fatalf("wrap recipients = %v, want this node only", got)
	}
	r := refusals(a)
	if len(r) != 1 || !r[0].Failure || r[0].Fields["op"] != "keyplan" || r[0].Fields["keeps_the_verified_one"] != true ||
		!strings.Contains(r[0].Fields["why"].(string), "signed, not plain") {
		t.Fatalf("audited refusals = %+v, want one that says the document is signed and the held plan stays", r)
	}
	// The thief's wraps never appear in anything the fact says.
	if strings.Contains(r[0].Fields["why"].(string), thief.Public().Label()) {
		t.Fatal("the audit fact repeats the thief's key")
	}
	// The good document comes back: key@ follows it, with no new refusal.
	e.putSource(planFile, good)
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(refusals(a)) != 1 {
		t.Fatalf("%d refusals audited after the good document came back, want still 1", len(refusals(a)))
	}
}

// verifies: REQ-KEYS-110
// A bad KeyPlan is refused and the held one is kept, whatever the way it is bad, and the same bad document is audited once: a
// payload the schema refuses, a document that cannot be read, a document over the bound.
func TestABadKeyPlanIsRefusedAndTheHeldOneKept(t *testing.T) {
	for name, c := range map[string]struct {
		doc  []byte // nil removes the document
		want string
	}{
		"an unknown key":            {[]byte(`{"default":{"cache_ttl":"15m","recipients":[],"extra":1}}`), "default.<key>: unknown key"},
		"no default item":           {[]byte(`{"other":{"cache_ttl":"15m"}}`), "<key>: unknown key"},
		"two items":                 {[]byte(`{"default":{"cache_ttl":"15m"},"other":{}}`), "<key>: unknown key"},
		"cache_ttl is missing":      {[]byte(`{"default":{"recipients":[]}}`), "default.cache_ttl: required"},
		"cache_ttl is ISO 8601":     {[]byte(`{"default":{"cache_ttl":"PT15M"}}`), "default.cache_ttl: not in the form the schema requires"},
		"cache_ttl has compounds":   {[]byte(`{"default":{"cache_ttl":"1h30m"}}`), "default.cache_ttl: not in the form the schema requires"},
		"a recipient is a number":   {[]byte(`{"default":{"cache_ttl":"15m","recipients":[1]}}`), "default.recipients[0]: must be a string"},
		"a duplicate key":           {[]byte(`{"default":{"cache_ttl":"15m","cache_ttl":"10m"}}`), "duplicate key"},
		"an anchor":                 {[]byte("default: &a\n  cache_ttl: 15m\n"), "anchors, aliases and tags"},
		"a document over the bound": {[]byte("# " + strings.Repeat("x", 3<<20) + "\n"), "larger than the bound"},
		"no document":               {nil, "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{name: "node-1"})
			held := a.srv.plan.last.sha384
			if c.doc == nil {
				e.dropSource(planFile)
			} else {
				e.putSource(planFile, c.doc)
			}
			for range 3 { // the same document, three times: one fact
				if err := a.srv.Rewrap(context.Background()); err != nil {
					t.Fatalf("Rewrap with a bad KeyPlan in the source: %v", err)
				}
			}
			r := refusals(a)
			if len(r) != 1 || r[0].Fields["keeps_the_verified_one"] != true || !strings.Contains(r[0].Fields["why"].(string), c.want) {
				t.Fatalf("audited refusals = %+v, want one that says %q and keeps the held plan", r, c.want)
			}
			if a.srv.plan.last.sha384 != held {
				t.Fatal("the held KeyPlan changed for a document that was refused")
			}
		})
	}
}

// verifies: REQ-KEYS-110
// key@ never asks store@ for a KeyPlan or a Boundary: not at the start, not at a reload. store@ keeps serving the call, and key@ does
// not make it.
func TestKeyDoesNotAskStoreForTheConfigKindsItReads(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	e.cookieEnvelope(a, "s1")
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.store.signedCallCount(); n != 0 {
		t.Fatalf("key@ called GetSignedConfig %d times, want none", n)
	}
}

// verifies: REQ-KEYS-110
// No document has a seq, so there is no rollback floor (the owner accepted the loss): an older KeyPlan in the source is taken like any
// other, and the list it holds is in force from then on; key@ audits no refusal and keeps no mark.
func TestAnOlderKeyPlanOfTheSourceIsTakenLikeAnyOther(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	older := e.source(planFile) // lists node-1 only
	o := recoveryPair(t)
	e.listRecovery(o) // lists node-1 and o
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := a.srv.plan.last.sha384; got == sha384Hex(older) {
		t.Fatal("the newer list is not the one in force")
	}

	// The source goes back to the older document, and the next data key is made for its list alone.
	e.putSource(planFile, older)
	e.cookieEnvelope(a, "s1")
	got := e.wrapRecipients()
	if got[o.Public().Label()] != 0 || got[a.srv.pairLabel] == 0 || len(got) != 1 {
		t.Fatalf("wrap recipients = %v, want this node only: the older list is in force", got)
	}
	if a.srv.plan.last.sha384 != sha384Hex(older) {
		t.Fatal("the older document of the source is not the one held")
	}
	if r := refusals(a); len(r) != 0 {
		t.Fatalf("audited refusals = %+v, want none: an older document is not a refusal", r)
	}
	entries, err := os.ReadDir(a.srv.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range entries {
		if strings.HasSuffix(f.Name(), ".mark") {
			t.Fatalf("%s: key@ keeps no mark of a highest document", f.Name())
		}
	}
}

// verifies: REQ-KEYS-110
// A restart reads the source again and keeps nothing of the plan: the document in the source at the restart is the one in force,
// whatever it was before, and the state directory holds no plan mark.
func TestARestartTakesTheKeyPlanOfTheSource(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	d := newFakeDriver("software")
	a := e.startedNode(nodeOpts{name: "node-1", driver: d, stateDir: state})
	older := e.source(planFile)
	e.listRecovery(recoveryPair(t))
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.stop()

	e.putSource(planFile, older)
	b := e.newNode(nodeOpts{name: "node-1", driver: d, stateDir: state, unlisted: true})
	if err := b.srv.Init(context.Background()); err != nil {
		t.Fatalf("Init with the older document in the source: %v", err)
	}
	if got := b.srv.plan.last.sha384; got != sha384Hex(older) {
		t.Fatalf("held plan %s, want the document of the source (%s)", got, sha384Hex(older))
	}
	for _, name := range []string{"keyplan.mark", "boundary.mark", "keyrevocation.mark"} {
		if _, err := os.Lstat(filepath.Join(state, name)); !os.IsNotExist(err) {
			t.Fatalf("%s: key@ keeps no mark (%v)", name, err)
		}
	}
}

// verifies: REQ-KEYS-282
// A state directory that is missing, open to others or not a directory, and a sticky set of revoked keys that is damaged, linked,
// open to others or that cannot be saved, stop the start with the cause. A revocation whose sticky set cannot be saved is not taken.
func TestBadStateStopsTheStart(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"a sticky set that is not a sticky set": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, stickyFile), []byte("seq banana\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a sticky set with a reason that is not one": func(t *testing.T, dir string) {
			text := stickyHeader + "\n" + strings.Repeat("a", 43) + " nonsense 1 0\n"
			if err := os.WriteFile(filepath.Join(dir, stickyFile), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a state directory open to the group": func(t *testing.T, dir string) {
			if err := os.Chmod(dir, 0o770); err != nil { //nolint:gosec // a path in the test's temporary directory
				t.Fatal(err)
			}
		},
		"a state directory that is missing": func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			state := shortDir(t)
			n := e.newNode(nodeOpts{stateDir: state})
			damage(t, state)
			if err := n.srv.Init(context.Background()); err == nil {
				t.Fatal("started with a damaged sticky set or a bad state directory")
			}
			if len(n.driver.keys) != 1 { // the wrapping key the test made to learn its id
				t.Fatalf("the driver holds %d keys after a refused start", len(n.driver.keys))
			}
		})
	}
	t.Run("a sticky set with wider bits than 0600", func(t *testing.T) {
		e := newTestEnv(t, "development")
		state := shortDir(t)
		n := e.newNode(nodeOpts{stateDir: state})
		path := filepath.Join(state, stickyFile)
		if err := os.WriteFile(path, []byte(stickyHeader+"\n"), 0o644); err != nil { //nolint:gosec // the point of the test: a file that is too open
			t.Fatal(err)
		}
		if err := n.srv.Init(context.Background()); err == nil || !strings.Contains(err.Error(), "not key@'s own regular file with mode 0600") {
			t.Fatalf("Init = %v, want a refusal of a sticky set with mode 0644", err)
		}
	})
	t.Run("a sticky set that is a link", func(t *testing.T) {
		e := newTestEnv(t, "development")
		state := shortDir(t)
		n := e.newNode(nodeOpts{stateDir: state})
		target := filepath.Join(shortDir(t), "elsewhere")
		if err := os.WriteFile(target, []byte(stickyHeader+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(state, stickyFile)); err != nil {
			t.Fatal(err)
		}
		if err := n.srv.Init(context.Background()); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("Init = %v, want a refusal of a linked sticky set", err)
		}
	})
	t.Run("a sticky set that is read again after a restart", func(t *testing.T) {
		e := newTestEnv(t, "development")
		state := shortDir(t)
		kid := strings.Repeat("a", 43)
		text := stickyText(map[string]stickyEntry{kid: {reason: "compromise", fromSource: true}})
		if err := os.WriteFile(filepath.Join(state, stickyFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		n := e.newNode(nodeOpts{stateDir: state})
		if err := n.srv.Init(context.Background()); err != nil {
			t.Fatalf("Init with a sticky set of key@'s own: %v", err)
		}
		if !n.srv.declarations.isSticky(kid) {
			t.Fatal("the key in the sticky set is not held as revoked")
		}
	})
}

// A state directory or a file of another owner is not key@'s own and is refused; the owner is read from the file.
func TestOwnershipOfStateIsChecked(t *testing.T) {
	dir := shortDir(t)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ownedBy(fi, os.Getuid()) {
		t.Fatal("a directory this process made is not owned by its uid")
	}
	if ownedBy(fi, os.Getuid()+1) {
		t.Fatal("a directory is owned by a uid that is not its owner's")
	}
	if err := checkStateDir(dir); err != nil {
		t.Fatalf("own directory: %v", err)
	}
}

// key@ does not start without a config directory that is there: with none named, with one that is not there, with a file in its place;
// and with one that is, it does, and reads nothing yet.
func TestKeyDoesNotStartWithoutAConfigDirectory(t *testing.T) {
	e := newTestEnv(t, "development")
	base := Config{Boundary: testBoundary, RunDir: shortDir(t), StoreSocket: e.sock, DriverSocket: "/nonexistent/d.sock", Node: "node-1", StateDir: shortDir(t), Auditor: &recorder{}}
	if _, err := New(base); err == nil {
		t.Fatal("started with no config directory named")
	}
	missing := base
	missing.ConfigDir = e.configDir + ".missing"
	if _, err := New(missing); err == nil {
		t.Fatal("started with a config directory that is not there")
	}
	file := base
	file.ConfigDir = filepath.Join(e.configDir, planFile)
	if _, err := New(file); err == nil {
		t.Fatal("started with a file for a config directory")
	}
	ok := base
	ok.ConfigDir = e.configDir
	if _, err := New(ok); err != nil {
		t.Fatalf("New with the config directory: %v", err)
	}
}
