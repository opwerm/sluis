//go:build sluis_test

package keyd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// asEnvironment is the Boundary of the env with another environment.
func (e *testEnv) asEnvironment(env string) *configv2alpha1.Boundary {
	b := proto.Clone(e.boundary).(*configv2alpha1.Boundary)
	b.Environment = env
	return b
}

// verifies: REQ-KEYS-111
// The floor of the software key driver reads the environment of the Boundary that key@ read from the source. A compromised store@
// that serves "development" as a decoded item, while the source says "production", does not relax it: the source decides, and the
// software driver is refused in production.
func TestEnvironmentFlippedByTheStoreIsIgnored(t *testing.T) {
	e := newTestEnv(t, "production") // the source: production
	n := e.newNode(nodeOpts{})       // the driver is the software one
	// The decoded item of a compromised store@, the way key@ used to read it, says development.
	e.store.put("boundary", "", "default", e.asEnvironment("development"))
	err := n.srv.Init(context.Background())
	if err == nil || !strings.Contains(err.Error(), errSoftwareInProduction) {
		t.Fatalf("Init = %v, want the refusal of the software driver in production", err)
	}
	// The environment is set only after the floor passes: a refused start leaves it unset, and the driver made no key
	// beyond the wrapping key the test made to learn its own id.
	if got := n.srv.environment; got != "" {
		t.Fatalf("the environment %q was taken from a start that was refused", got)
	}
	if len(n.driver.keys) != 1 || n.driver.keys["wrapping"] == nil {
		t.Fatalf("the driver holds %d keys after a refused start", len(n.driver.keys))
	}
}

// verifies: REQ-KEYS-111
// A Boundary that is not a plain document of the source (a signed one, a payload the schema refuses, none at all) stops the start
// with the cause, and the floor is not applied to a value key@ did not accept.
func TestARefusedBoundaryStopsTheStart(t *testing.T) {
	for name, c := range map[string]struct {
		doc  func(e *testEnv) []byte // nil removes the document
		want string
	}{
		"a signed document (a JWS) that says development": {
			func(e *testEnv) []byte { return jwsLooking(boundaryPayload(t, e.asEnvironment("development"))) },
			"the document is signed, not plain"},
		"a KeyPlan served as the Boundary": {
			func(e *testEnv) []byte { return e.source(planFile) },
			"unknown key"},
		"a document that is not a Boundary": {
			func(*testEnv) []byte { return []byte("environment: development") },
			"unknown key"},
		"a document that is not YAML": {
			func(*testEnv) []byte { return []byte("a: [b") },
			"not YAML"},
		"no document": {
			func(*testEnv) []byte { return nil },
			"cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "production")
			n := e.newNode(nodeOpts{})
			if doc := c.doc(e); doc == nil {
				e.dropSource(boundaryFile)
			} else {
				e.putSource(boundaryFile, doc)
			}
			err := n.srv.Init(context.Background())
			if err == nil || !strings.Contains(err.Error(), "boundary/default: the Boundary of the config source is refused") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Init = %v, want a refusal of the Boundary of the source that says %q", err, c.want)
			}
			if strings.Contains(err.Error(), errSoftwareInProduction) {
				t.Fatalf("the floor was applied to a Boundary that was not accepted: %v", err)
			}
			if err := n.srv.Check(context.Background()); err == nil {
				t.Fatal("the check command accepts a refused Boundary")
			}
		})
	}
}

// verifies: REQ-KEYS-111
// A Boundary whose payload is not a Boundary is refused by place; a good one starts, and key@ saves no mark of it.
func TestBoundaryPayloadAndNoMark(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{})
	e.putSource(boundaryFile, []byte(`{"default":{"name":"dev","kind":"environment","level":"L2","environment":"prod","issuer":"https://x.test"}}`))
	if err := n.srv.Init(context.Background()); err == nil || !strings.Contains(err.Error(), "default.environment") {
		t.Fatalf("Init = %v, want a refusal by place", err)
	}

	state := shortDir(t)
	good := e.newNode(nodeOpts{stateDir: state})
	e.putBoundary(e.boundary)
	if err := good.srv.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(state, "boundary.mark")); !os.IsNotExist(err) {
		t.Fatalf("key@ saved a mark of the Boundary (%v)", err)
	}
}

// verifies: REQ-KEYS-111
// A Boundary that the source changes into a refused document, in a running process, is refused: the held Boundary stays, and the
// refusal is audited once. After a restart, with the refused document still in the source, key@ does not start.
func TestARefusedBoundaryAfterTheStartKeepsTheHeldOne(t *testing.T) {
	e := newTestEnv(t, "development")
	e.putBoundary(e.asEnvironment("staging"))
	state := shortDir(t)
	d := newFakeDriver("software")
	a := e.startedNode(nodeOpts{name: "node-1", driver: d, stateDir: state})

	// The source now holds a signed document that says development, in a running process.
	bad := jwsLooking(boundaryPayload(t, e.asEnvironment("development")))
	e.putSource(boundaryFile, bad)
	for range 2 { // the same document twice: one fact
		b, _, err := a.srv.loadConfig(context.Background())
		if err != nil || b.GetEnvironment() != "staging" {
			t.Fatalf("loadConfig with a refused Boundary = %v, %v; want the held staging Boundary", b.GetEnvironment(), err)
		}
	}
	var refused []Event
	for _, ev := range a.audit.all() {
		if ev.Action == ActionRefuse && ev.Reason == reasonBoundary {
			refused = append(refused, ev)
		}
	}
	if len(refused) != 1 || refused[0].Fields["keeps_the_verified_one"] != true || refused[0].Fields["document_sha384"] != sha384Hex(bad) {
		t.Fatalf("audited refusals of the Boundary = %+v, want one that keeps the held Boundary and names the digest", refused)
	}
	a.stop()

	// After a restart: nothing is held, so the refusal stops the start.
	c := e.newNode(nodeOpts{name: "node-1", driver: d, stateDir: state, unlisted: true})
	if err := c.srv.Init(context.Background()); err == nil || !strings.Contains(err.Error(), "the Boundary of the config source is refused") {
		t.Fatalf("Init with a refused Boundary in the source = %v", err)
	}
	// A good document starts it again.
	e.putBoundary(e.asEnvironment("staging"))
	if err := e.newNode(nodeOpts{name: "node-1", driver: d, stateDir: state, unlisted: true}).srv.Init(context.Background()); err != nil {
		t.Fatalf("Init with the good Boundary: %v", err)
	}
}

// verifies: REQ-KEYS-111
// The start fact names the digest of the Boundary and of the KeyPlan key@ read, and no seq: no document has one.
func TestStartFactNamesBothDocuments(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	for _, ev := range n.audit.all() {
		if ev.Action != ActionStart {
			continue
		}
		for k, want := range map[string]string{"keyplan_sha384": sha384Hex(e.source(planFile)), "boundary_sha384": sha384Hex(e.source(boundaryFile))} {
			if ev.Fields[k] != want {
				t.Fatalf("the start fact has %s = %v, want %s: %v", k, ev.Fields[k], want, ev.Fields)
			}
		}
		for _, k := range []string{"keyplan_seq", "boundary_seq"} {
			if _, ok := ev.Fields[k]; ok {
				t.Fatalf("the start fact still has %s: %v", k, ev.Fields)
			}
		}
		return
	}
	t.Fatal("no start fact")
}

// otherNamed is the Boundary of the environment under another name.
func (e *testEnv) otherNamed(name string) *configv2alpha1.Boundary {
	b := proto.Clone(e.boundary).(*configv2alpha1.Boundary)
	b.Name = name
	return b
}

// namesBoth reports whether err names the boundary of the document and the one key@ serves.
func namesBoth(err error, document, serves string) bool {
	return err != nil && strings.Contains(err.Error(), `"`+document+`"`) && strings.Contains(err.Error(), `"`+serves+`"`) &&
		strings.Contains(err.Error(), "--boundary")
}

// verifies: REQ-KEYS-385
// A Boundary that names another boundary than the one key@ serves stops the start and the check: no key is made, and no wrap
// is written.
func TestABoundaryOfAnotherNameStopsTheStart(t *testing.T) {
	e := newTestEnv(t, "development")
	d := newFakeDriver("software")
	n := e.newNode(nodeOpts{driver: d})
	e.putBoundary(e.otherNamed("prod-example"))
	made := func() int {
		d.mu.Lock()
		defer d.mu.Unlock()
		return len(d.keys) + len(d.rsaKeys)
	}
	before := made() // the test's own: a node is listed by the key it has
	err := n.srv.Init(context.Background())
	if !namesBoth(err, "prod-example", testBoundary) {
		t.Fatalf("Init = %v, want a refusal that names both boundaries and the remedy", err)
	}
	if err := n.srv.Check(context.Background()); !namesBoth(err, "prod-example", testBoundary) {
		t.Fatalf("Check = %v, want the same refusal", err)
	}
	if after := made(); after != before {
		t.Fatalf("keys were made: %d", after-before)
	}
}

// verifies: REQ-KEYS-385
// A Boundary that the source renames in a running process is refused like any other bad document: the held one stays, and
// the refusal is audited once.
func TestABoundaryRenamedAfterTheStartKeepsTheHeldOne(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	e.putBoundary(e.otherNamed("prod-example"))
	for range 2 {
		b, _, err := a.srv.loadConfig(context.Background())
		if err != nil || b.GetName() != testBoundary {
			t.Fatalf("loadConfig = %q, %v; want the held Boundary", b.GetName(), err)
		}
	}
	refused := 0
	for _, ev := range a.audit.all() {
		if ev.Action == ActionRefuse && ev.Reason == reasonBoundary {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("audited refusals of the Boundary = %d, want 1", refused)
	}
}
