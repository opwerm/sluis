//go:build sluis_test

package programsd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/rpc"
)

// The tests here run over the real policy, key@ and store@, which the rig of kv's end-to-end tests starts: actors/kv/tests/programs.rs
// makes the rig and runs them, one after the other, with the directory of the rig in rigDir. By themselves they have nothing to
// talk to, so without it they are skipped; programs.rs fails when one of them did not run.
const rigDir = "SLUIS_PROGRAMS_RIG"

// newRig is an env over the rig, with key@ of one of its nodes ("" or "2").
func newRig(t *testing.T, node string) *env {
	t.Helper()
	dir := os.Getenv(rigDir)
	if dir == "" {
		t.Skip("actors/kv/tests/programs.rs runs this test")
	}
	e := &env{t: t, dir: shortDir(t), log: &journal{}}
	e.log.takes(t)
	at := func(p string) string { return filepath.Join(dir, p) }
	e.wire(at("s/programs.sock"), at("policy-programs.sock"), at("k"+node+"/programs/key.sock"), at("programs-emit.sock"))
	_, e.listen.CertFile, e.listen.KeyFile = certificate(t, e.dir, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	e.listen.Address, e.listen.OpenPort = "127.0.0.1:0", true
	if bad := e.server.Check(t.Context(), e.listen); len(bad) != 0 {
		t.Fatalf("the check says %v", bad)
	}
	e.start()
	return e
}

// rigToken is a token of the cluster of the rig, for the audience of its ProgramTrust.
func rigToken(t *testing.T, serviceAccount string) string {
	t.Helper()
	der, err := os.ReadFile(filepath.Join(os.Getenv(rigDir), "cluster-key.der")) //nolint:gosec // G703: the directory the Rust test made
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	return signToken([]byte(`{"alg":"ES256","kid":"rig"}`), jsonOf(claimsOf(serviceAccount, time.Now())), key.(*ecdsa.PrivateKey))
}

// sealedFile is where the first test leaves its envelopes for the next.
func sealedFile() string { return filepath.Join(os.Getenv(rigDir), "sealed.json") }

// verifies: REQ-KEYS-310
//
// Before the first seal there is no key. An open does not make one, and a seal that is refused does not either: programs.rs looks
// for a wrap after it.
func TestRigAnOpenMakesNoKey(t *testing.T) {
	e := newRig(t, "")
	_, err := open(e.with(rigToken(t, "photos/photos")), item("photos.root", album, []byte("no envelope")))
	told(t, err, connect.CodePermissionDenied, "open")
	_, err = seal(e.with(rigToken(t, "photos/photos")), "photos.root", album, []byte("x"))
	told(t, err, connect.CodePermissionDenied, "rule")
}

// The keeper seals under two keys, the server opens both in one call, and everything that part of sluis is to refuse is refused
// by the real one: another address, a key without the right, another cluster's account.
func TestRigSealsAndOpens(t *testing.T) {
	e := newRig(t, "")
	keeper, server := e.with(rigToken(t, "photos/photos-keeper")), e.with(rigToken(t, "photos/photos"))
	values := map[string][]byte{"photos.root": []byte("the root value"), "photos.index": []byte("the index value")}
	sealed := map[string][]byte{}
	for scope, v := range values {
		env, err := seal(keeper, scope, album, v)
		if err != nil {
			t.Fatalf("%s: %v\n%s", scope, err, e.log)
		}
		if env[1] != envelopeCode || bytes.Contains(env, v) {
			t.Errorf("%s: the envelope is %x", scope, env)
		}
		sealed[scope] = env
	}
	root, index := item("photos.root", album, sealed["photos.root"]), item("photos.index", album, sealed["photos.index"])
	got, err := open(server, root, index)
	if err != nil || !bytes.Equal(got[0], values["photos.root"]) || !bytes.Equal(got[1], values["photos.index"]) {
		t.Fatalf("opened %q, %v", got, err)
	}
	if got, err = open(keeper, index); err != nil || !bytes.Equal(got[0], values["photos.index"]) {
		t.Errorf("the keeper opened %q, %v", got, err)
	}
	_, err = open(keeper, index, root)
	told(t, err, connect.CodePermissionDenied, "rule")
	_, err = seal(server, "photos.root", album, []byte("x"))
	told(t, err, connect.CodePermissionDenied, "rule")
	_, err = seal(e.with(rigToken(t, "photos/other")), "photos.root", album, []byte("x"))
	told(t, err, connect.CodePermissionDenied, "rule")
	for name, it := range map[string]struct {
		scope   string
		address []string
		env     []byte
	}{
		"another key":           {"photos.root", album, sealed["photos.index"]},
		"parts split elsewhere": {"photos.index", []string{"albu", "m7"}, sealed["photos.index"]},
		"another part":          {"photos.index", []string{"album", "8"}, sealed["photos.index"]},
		"a changed octet":       {"photos.index", album, append(slices.Clone(sealed["photos.index"][:len(sealed["photos.index"])-1]), sealed["photos.index"][len(sealed["photos.index"])-1]^1)},
		"no envelope":           {"photos.index", album, []byte("x")},
		"an empty envelope":     {"photos.index", album, nil},
	} {
		_, err := open(server, item(it.scope, it.address, it.env))
		if told(t, err, connect.CodePermissionDenied, "open"); t.Failed() {
			t.Fatal(name)
		}
	}
	// The largest address and the largest batch, through every limit of the real actors.
	big := slices.Repeat([]string{string(bytes.Repeat([]byte("a"), 1024))}, 16)
	env, err := seal(keeper, "photos.index", big, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(server, item("photos.index", big, env)); err != nil {
		t.Error(err)
	}
	if got, err := open(server, slices.Repeat([]*sealv1alpha1.OpenItem{root, index}, 32)...); err != nil || len(got) != 64 {
		t.Errorf("64 values: %d, %v", len(got), err)
	}
	b, err := json.Marshal(sealed)
	if err == nil {
		err = os.WriteFile(sealedFile(), b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// verifies: REQ-KEYS-307
//
// kv and programs cannot use each other's keys: key@ takes a purpose only from the actor it belongs to, whatever the grant says. The
// grant here is a real one of policy for the very key.
func TestRigKeepsKvAndProgramsApart(t *testing.T) {
	e := newRig(t, "")
	d, err := e.server.policy.Decide(t.Context(), connect.NewRequest(&policyv2alpha1.DecideRequest{
		Action: ActionSeal, Workload: &policyv2alpha1.WorkloadFacts{Cluster: "home", Namespace: "photos", ServiceAccount: "photos-keeper"},
		ProgramKeys: []string{"photos.index"}, GrantKeyOps: []string{"seal"},
	}))
	if err != nil || d.Msg.GetDecision() != policyv2alpha1.Decision_ALLOW {
		t.Fatalf("%v, %v", d, err)
	}
	h, url := rpc.Dial(filepath.Join(os.Getenv(rigDir), "k/kv/key.sock"))
	kv := keyv2alpha1connect.NewKeyServiceClient(h, url, rpc.ClientOptions()...)
	mine := &keyv2alpha1.SealRequest{
		Purpose: purposeProgram, Address: &typev2alpha1.Address{Kind: kindProgram, Id: addressID("photos.index", album)},
		Plaintext: []byte("x"), Grant: d.Msg.GetSealedGrant(),
	}
	_, err = kv.Seal(t.Context(), connect.NewRequest(mine))
	told(t, err, connect.CodePermissionDenied, "rule")
	_, err = e.server.keys.Seal(t.Context(), connect.NewRequest(&keyv2alpha1.SealRequest{
		Purpose: "secret", Address: &typev2alpha1.Address{Kind: "kv-secret", Id: "dev." + addressHash(album)}, Plaintext: []byte("x"), Grant: d.Msg.GetSealedGrant(),
	}))
	told(t, err, connect.CodePermissionDenied, "rule")
	if _, err := e.server.keys.Seal(t.Context(), connect.NewRequest(mine)); err != nil {
		t.Errorf("the same call by programs: %v, so the refusals above prove nothing", err)
	}
}

// openOnTheSecondNode opens what the first test sealed on the first node.
func openOnTheSecondNode(t *testing.T) error {
	e := newRig(t, "2")
	b, err := os.ReadFile(sealedFile())
	if err != nil {
		t.Fatal(err)
	}
	var sealed map[string][]byte
	if err := json.Unmarshal(b, &sealed); err != nil {
		t.Fatal(err)
	}
	_, err = open(e.with(rigToken(t, "photos/photos")), item("photos.root", album, sealed["photos.root"]), item("photos.index", album, sealed["photos.index"]))
	return err
}

// verifies: REQ-KEYS-315
//
// A board that has no wrap of the key yet makes the program wait, and opens the value when the wrap is there.
func TestRigWaitsForTheWrap(t *testing.T) {
	told(t, openOnTheSecondNode(t), connect.CodeUnavailable, "wrap")
}

func TestRigOpensWithTheWrap(t *testing.T) {
	if err := openOnTheSecondNode(t); err != nil {
		t.Error(err)
	}
}
