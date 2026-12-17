//go:build sluis_test

package keyd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	keyv2alpha1 "github.com/truvity/sluis/v2/gen/go/sluis/key/v2alpha1"
	"github.com/truvity/sluis/v2/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	signerv2alpha1 "github.com/truvity/sluis/v2/gen/go/sluis/signer/v2alpha1"
	"github.com/truvity/sluis/v2/kits/go/rpc"
)

// declarationPayload is the payload of a declaration, as the ceremony publishes it.
func declarationPayload(boundary, reason string, kids ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "boundary: %s\nkids:\n", boundary)
	for _, k := range kids {
		fmt.Fprintf(&b, "  - %s\n", k)
	}
	fmt.Fprintf(&b, "reason: %s\n", reason)
	return []byte(b.String())
}

// emptyDeclaration is a declaration of the source that names no key: how the list of the source is emptied.
func emptyDeclaration() []byte {
	return []byte("boundary: " + testBoundary + "\nkids: []\nreason: drill\n")
}

// declare is a plain declaration of the test's boundary. No signature is made: none is expected.
func (e *testEnv) declare(reason string, kids ...string) []byte {
	e.t.Helper()
	return declarationPayload(testBoundary, reason, kids...)
}

// putDeclaration publishes a declaration into the config source, as the delivery does.
func (e *testEnv) putDeclaration(reason string, kids ...string) {
	e.t.Helper()
	e.putSource(declarationFile, e.declare(reason, kids...))
}

// reload is a reload of the key revocation declaration of the source.
func (n *node) reload() error { return n.srv.ReloadRevocations(context.Background()) }

// admin is a client of the node's admin socket.
func (n *node) admin() keyv2alpha1connect.KeyAdminServiceClient {
	hc, url := rpc.Dial(filepath.Join(n.runDir, adminSocketName))
	return keyv2alpha1connect.NewKeyAdminServiceClient(hc, url, rpc.ClientOptions()...)
}

func (n *node) revoke(doc []byte) (*keyv2alpha1.RevokeResponse, error) {
	res, err := n.admin().Revoke(context.Background(), connect.NewRequest(&keyv2alpha1.RevokeRequest{Declaration: doc}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// revocations returns the KeyRevocation items of the store, by id.
func (e *testEnv) revocationItems() map[string]*keyv2alpha1.KeyRevocation {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	out := map[string]*keyv2alpha1.KeyRevocation{}
	for _, it := range e.store.items {
		if it.GetAddress().GetKind() != "key-revocation" {
			continue
		}
		v := &keyv2alpha1.KeyRevocation{}
		if err := proto.Unmarshal(it.GetValue(), v); err != nil {
			e.t.Fatal(err)
		}
		out[it.GetAddress().GetId()] = v
	}
	return out
}

// dropRevocationItem deletes the KeyRevocation item of a key from the store, as a store@ that lost it.
func (e *testEnv) dropRevocationItem(kid string) {
	e.t.Helper()
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	k := itemKey(addr("key-revocation", "", revocationID(targetKid, kid)))
	if e.store.items[k] == nil {
		e.t.Fatalf("no KeyRevocation item for %s", kid)
	}
	delete(e.store.items, k)
}

// refusedAdmin checks a refusal of the admin socket and its audit fact, and that nothing was written.
func (n *node) refusedAdmin(t *testing.T, err error, code connect.Code, reason, path string) {
	t.Helper()
	before := len(n.e.revocationItems())
	n.refusal(t, err, code, reason, path)
	if got := len(n.e.revocationItems()); got != before {
		t.Fatalf("a refused declaration wrote %d items", got-before)
	}
}

// facts are the audit facts of an action that the node's recorder holds.
func (n *node) facts(action string) []Event {
	var out []Event
	for _, ev := range n.audit.all() {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

// verifies: REQ-KEYS-087
// verifies: REQ-KEYS-108
// verifies: REQ-SEC-034
// A plain declaration revokes exactly the keys it names: one KeyRevocation item each, with the reason, and the revoked keys sign
// nothing more. One audit fact names the keys, the reason and where the declaration came from. A later declaration that names a
// revoked key again writes nothing new for it.
func TestADeclarationRevokesTheKeysItNames(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	tokenIn, logIn := signContent(t, n, "token-signing"), signContent(t, n, "audit-log")

	res, err := n.revoke(e.declare("compromise", token))
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(res.GetKeys()) != 1 || res.GetKeys()[0].GetKid() != token || res.GetKeys()[0].GetAlready() || !res.GetAudited() {
		t.Fatalf("Revoke = %v", res)
	}
	items := e.revocationItems()
	it := items[revocationID(targetKid, token)]
	if len(items) != 1 || it.GetTargetKind() != targetKid || it.GetTarget() != token || it.GetReasonCode() != "compromise" ||
		!it.GetRevokedAt().AsTime().Equal(e.clock.now()) {
		t.Fatalf("items = %v", items)
	}
	// And it is found by its index, the one entry a reader asks by (signer asks for its own kid at every token).
	e.store.mu.Lock()
	var indexed []string
	for _, stored := range e.store.items {
		if stored.GetAddress().GetKind() == "key-revocation" {
			for _, ix := range stored.GetIndexes() {
				indexed = append(indexed, ix.GetName()+"="+string(ix.GetValue()))
			}
		}
	}
	e.store.mu.Unlock()
	if !slices.Equal(indexed, []string{"by_target=kid/" + token}) {
		t.Fatalf("the index entries of the item = %v", indexed)
	}
	// The item is dated at the declaration and holds nothing else: no later effective time, no pre-publication or
	// retention period (REQ-KEYS-087). The key is refused at once, with the clock where it was.
	populated := 0
	it.ProtoReflect().Range(func(protoreflect.FieldDescriptor, protoreflect.Value) bool { populated++; return true })
	if populated != 4 {
		t.Fatalf("the item has %d fields set, want the four of a plain revocation: %v", populated, it)
	}
	n.refusal(t, n.signFor("token-signing", tokenIn), connect.CodePermissionDenied, reasonRevoked, targetKid)
	if err := n.signFor("audit-log", logIn); err != nil {
		t.Fatalf("a key the declaration did not name stopped signing: %v", err)
	}
	facts := n.facts(ActionRevoke)
	if len(facts) != 1 {
		t.Fatalf("%d revocation facts, want 1", len(facts))
	}
	f := facts[0].Fields
	if !slices.Equal(f["kids"].([]string), []string{token}) || f["reason"] != "compromise" || f["source"] != sourceAdmin || facts[0].Reason != "compromise" {
		t.Fatalf("the fact = %v", f)
	}
	for _, gone := range []string{"seq", "operator"} {
		if _, ok := f[gone]; ok {
			t.Fatalf("the fact still has %s: %v", gone, f)
		}
	}

	// The next declaration names both: the token key is already revoked and only the log key is new.
	res, err = n.revoke(e.declare("drill", token, logKey))
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !res.GetKeys()[0].GetAlready() || res.GetKeys()[1].GetAlready() {
		t.Fatalf("Revoke = %v", res)
	}
	if got := e.revocationItems()[revocationID(targetKid, token)].GetReasonCode(); got != "compromise" {
		t.Fatalf("the first revocation was changed: reason %q", got)
	}
	n.refusal(t, n.signFor("audit-log", logIn), connect.CodePermissionDenied, reasonRevoked, targetKid)
}

// verifies: REQ-KEYS-108
// A document that is not a plain declaration is refused and writes nothing: a signed one (a JWS, however it is made) is refused as
// not plain, and a payload that is not a declaration is refused by its place. The same declaration, plain, is still taken.
func TestASignedOrMalformedDeclarationIsRefused(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token := n.srv.keys["token-signing"].keyID

	good := e.declare("compromise", token)
	for name, doc := range map[string][]byte{
		"a signed declaration":            jwsLooking(good),
		"a signed document that is empty": []byte(`{"payload":"","signatures":[]}`),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := n.revoke(doc)
			n.refusedAdmin(t, err, connect.CodePermissionDenied, reasonDeclaration, "declaration")
		})
	}
	for name, doc := range map[string][]byte{
		"a document that is not YAML": []byte("kids: [a"),
		"a list":                      []byte("- a\n"),
		"a field that is not one":     append(slices.Clone(good), []byte("operator: someone\n")...),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := n.revoke(doc)
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("Revoke = %v, want invalid_argument", err)
			}
			if len(e.revocationItems()) != 0 {
				t.Fatal("a refused declaration wrote an item")
			}
		})
	}
	if err := n.signFor("token-signing", signContent(t, n, "token-signing")); err != nil {
		t.Fatalf("a refused declaration stopped the key: %v", err)
	}
	// The good one is still taken.
	if _, err := n.revoke(good); err != nil {
		t.Fatalf("the plain declaration: %v", err)
	}
}

// verifies: REQ-KEYS-112
// There is no seq: a declaration is taken whenever it comes, in any order. The same one again is a retry that writes nothing that
// exists, and a different one under any history is taken as it is. The keys it names are in force, in the process and after a
// restart, because the sticky set is kept in the state directory.
func TestADeclarationIsTakenWhateverCameBefore(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	n := e.startedNode(nodeOpts{stateDir: state})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	first := e.declare("suspicion", token)
	if _, err := n.revoke(first); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	res, err := n.revoke(first)
	if err != nil || !res.GetKeys()[0].GetAlready() {
		t.Fatalf("the same declaration again is a retry that writes nothing new: %v, %v", res, err)
	}
	// Another declaration after it, with no number that says it is later: taken.
	if _, err := n.revoke(e.declare("suspicion", logKey)); err != nil {
		t.Fatalf("a second declaration: %v", err)
	}

	// After a restart on the same state the keys are still revoked, from the state alone: store@ lost the items.
	n.stop()
	e.dropRevocationItem(token)
	e.dropRevocationItem(logKey)
	m := e.startedNode(nodeOpts{stateDir: state, driver: n.driver})
	m.refusal(t, m.signFor("token-signing", signContent(t, m, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
	m.refusal(t, m.signFor("audit-log", signContent(t, m, "audit-log")), connect.CodePermissionDenied, reasonRevoked, targetKid)
}

// verifies: REQ-KEYS-112
// A store@ that fails part way leaves the declaration taken in part: key@ refuses it as "partial", names the keys still pending in
// the detail, and the audit fact says so. Both keys are in the sticky set already, so neither signs, and delivering the same
// declaration again, also after a restart, completes it.
func TestADeclarationStoppedHalfWayIsCompletedByARetry(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	n := e.startedNode(nodeOpts{stateDir: state})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	decl := e.declare("compromise", token, logKey)
	e.store.mu.Lock()
	e.store.writesLeft = 1 // the first item is written, then store@ is down
	e.store.mu.Unlock()
	_, err := n.revoke(decl)
	wantRefusal(t, err, connect.CodeUnavailable, reasonPartial)
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("not a Connect error: %v", err)
	}
	var detail *keyv2alpha1.RevokeResponse
	for _, d := range ce.Details() {
		if v, derr := d.Value(); derr == nil {
			if m, ok := v.(*keyv2alpha1.RevokeResponse); ok {
				detail = m
			}
		}
	}
	if len(detail.GetKeys()) != 2 || detail.GetKeys()[0].GetPending() || !detail.GetKeys()[1].GetPending() {
		t.Fatalf("the detail = %v", detail)
	}
	if len(e.revocationItems()) != 1 {
		t.Fatalf("%d items, want the first only", len(e.revocationItems()))
	}
	var partial bool
	for _, ev := range n.audit.all() {
		if ev.Action == ActionRevoke && ev.Failure && ev.Fields["partial"] == true && slices.Equal(ev.Fields["pending"].([]string), []string{logKey}) {
			partial = true
		}
	}
	if !partial {
		t.Fatal("no audit fact of the partial declaration")
	}
	// The key whose item is pending is revoked in key@ all the same: the sticky set was saved before the first item.
	n.refusal(t, n.signFor("audit-log", signContent(t, n, "audit-log")), connect.CodePermissionDenied, reasonRevoked, targetKid)

	// store@ is back and key@ restarted: key@ itself writes the item that lacks, from its own record, before any retry, and the same
	// declaration delivered again finds both keys revoked.
	e.store.mu.Lock()
	e.store.failWrites = false
	e.store.mu.Unlock()
	n.stop()
	m := e.startedNode(nodeOpts{stateDir: state, driver: n.driver})
	if len(e.revocationItems()) != 2 {
		t.Fatalf("%d items after the restart, want the missing one written from the sticky set", len(e.revocationItems()))
	}
	res, err := m.revoke(decl)
	if err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if !res.GetKeys()[0].GetAlready() || !res.GetKeys()[1].GetAlready() || res.GetKeys()[1].GetPending() || len(e.revocationItems()) != 2 {
		t.Fatalf("the retry = %v", res)
	}
}

// verifies: REQ-KEYS-113
// verifies: REQ-KEYS-092
// Every kid of a declaration must be a key that key@ knows: a signing key it holds, or a token key of any node in
// the SigningRing. One unknown kid refuses the whole declaration, so a typo is never written as a revocation that
// stops nothing; a wrapping key is not a signing key. Another node's token key is revoked from this node, and that
// node's key@ refuses to sign with it.
func TestEveryKidOfADeclarationMustBeKnown(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{name: "node-1"})
	token := n.srv.keys["token-signing"].keyID
	for name, kids := range map[string][]string{
		"a typo":          {token, "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		"another's token": {token, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"},
	} {
		_, err := n.revoke(e.declare("compromise", kids...))
		t.Run(name, func(t *testing.T) {
			n.refusedAdmin(t, err, connect.CodeFailedPrecondition, reasonUnknownKid, "kids[1]")
		})
	}
	if n.srv.declarations.isSticky(token) {
		t.Fatal("a refused declaration made a key sticky")
	}

	// node-2's token key is in the ring: node-1 takes a declaration for it.
	o := e.startedNode(nodeOpts{name: "node-2"})
	oIn := signContent(t, o, "token-signing")
	otherToken := o.srv.keys["token-signing"].keyID
	e.store.put("signing-ring", "", "default", &signerv2alpha1.SigningRing{Keys: []*signerv2alpha1.SigningKey{
		{KeyId: token, Node: "node-1"}, {KeyId: otherToken, Node: "node-2"},
	}})
	if _, err := n.revoke(e.declare("lost-board", otherToken)); err != nil {
		t.Fatalf("another node's key: %v", err)
	}
	o.refusal(t, o.signFor("token-signing", oIn), connect.CodePermissionDenied, reasonRevoked, targetKid)
	if err := n.signFor("token-signing", signContent(t, n, "token-signing")); err != nil {
		t.Fatalf("node-1's key stopped: %v", err)
	}

	// A ring that cannot be read is "unavailable", not "unknown", and only when a kid is not the node's own.
	e.store.mu.Lock()
	e.store.failKind = "signing-ring"
	e.store.mu.Unlock()
	_, err := n.revoke(e.declare("compromise", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"))
	n.refusedAdmin(t, err, connect.CodeUnavailable, reasonStore, "")
	if _, err := n.revoke(e.declare("compromise", n.srv.keys["audit-log"].keyID)); err != nil {
		t.Fatalf("the node's own key while the ring is down: %v", err)
	}
}

// verifies: REQ-KEYS-090
// verifies: REQ-KEYS-092
// A node whose key@ is down does not decide whether its token key leaves: another node takes the declaration for it. Node
// B takes a declaration for the key of node A while A's key@ is stopped (a compromised or dead board); the item exists
// after it, and when A's key@ comes back it refuses to sign with the key and cannot write it away.
func TestAnotherNodeRevokesTheKeyOfANodeWhoseKeyIsDown(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-a"})
	aKey := a.srv.keys["token-signing"].keyID
	aIn := signContent(t, a, "token-signing")
	b := e.startedNode(nodeOpts{name: "node-b"})
	e.store.put("signing-ring", "", "default", &signerv2alpha1.SigningRing{Keys: []*signerv2alpha1.SigningKey{
		{KeyId: aKey, Node: "node-a", State: "active"}, {KeyId: b.srv.keys["token-signing"].keyID, Node: "node-b", State: "active"},
	}})
	a.stop()
	signs := a.driver.signs.Load()

	res, err := b.revoke(e.declare("lost-board", aKey))
	if err != nil {
		t.Fatalf("node B could not revoke the key of node A while A is down: %v", err)
	}
	if len(res.GetKeys()) != 1 || res.GetKeys()[0].GetKid() != aKey || res.GetKeys()[0].GetAlready() || !res.GetAudited() {
		t.Fatalf("Revoke = %v", res)
	}
	it, ok := e.revocationItems()[revocationID(targetKid, aKey)]
	if !ok || it.GetTarget() != aKey || it.GetReasonCode() != "lost-board" {
		t.Fatalf("the item of node A's key is %v", e.revocationItems())
	}
	// A's key@ was not asked, and node B's own key goes on.
	if a.driver.signs.Load() != signs {
		t.Fatal("the stopped node signed")
	}
	if err := b.signFor("token-signing", signContent(t, b, "token-signing")); err != nil {
		t.Fatalf("node B's key stopped: %v", err)
	}
	// A comes back: its key signs nothing more, and the item is create-only for it as for everyone (REQ-KEYS-091 holds
	// that in store@; here key@ finds the key listed).
	a2 := e.startedNode(nodeOpts{name: "node-a", driver: a.driver})
	a2.refusal(t, a2.signFor("token-signing", aIn), connect.CodePermissionDenied, reasonRevoked, targetKid)
}

// verifies: REQ-KEYS-108
// A declaration for another boundary, and a payload that is not a declaration, are refused by their place, and a signed one is refused as not
// plain.
func TestADeclarationOfAnotherBoundaryOrShapeIsRefused(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token := n.srv.keys["token-signing"].keyID
	_, err := n.revoke(jwsLooking(e.declare("compromise", token)))
	n.refusedAdmin(t, err, connect.CodePermissionDenied, reasonDeclaration, "declaration")
	_, err = n.revoke(declarationPayload(testBoundary+"-other", "compromise", token))
	n.refusedAdmin(t, err, connect.CodePermissionDenied, reasonOtherBoundary, "boundary")
	for path, payload := range map[string]string{
		"reason":   string(declarationPayload(testBoundary, "because", token)),
		"kids[1]":  string(declarationPayload(testBoundary, "drill", token, token)),
		"kids":     "boundary: " + testBoundary + "\nkids: []\nreason: drill\n",
		"purpose":  string(declarationPayload(testBoundary, "drill", token)) + "purpose: token-signing\n",
		"boundary": "kids: [" + token + "]\nreason: drill\n",
	} {
		_, err := n.revoke([]byte(payload))
		t.Run(path, func(t *testing.T) { n.refusedAdmin(t, err, connect.CodeInvalidArgument, reasonSchema, path) })
	}
}

// verifies: REQ-KEYS-108
// The admin socket serves root only: another user is refused from the transport before the declaration is read.
func TestTheAdminSocketRefusesAnotherUser(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{})
	n.srv.adminAllow = func(uint32) bool { return false }
	n.start()
	_, err := n.revoke(e.declare("compromise", n.srv.keys["token-signing"].keyID))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Revoke by another user = %v, want permission_denied", err)
	}
	if len(e.revocationItems()) != 0 {
		t.Fatal("a refused caller wrote an item")
	}
}

// verifies: REQ-KEYS-113
// A key that a KeyCertificate of a signing purpose certifies is known; a wrapping certificate does not make a key
// known. A declaration with allow_unknown revokes keys that no source knows, and the audit fact and the answer mark
// them unknown; without it they are refused.
func TestAllowUnknownRevokesKeysNoSourceKnows(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	certified := newSPKIKid(t)
	e.store.put("key-certificate", "", "x509/"+strings.ToLower(certified.kid[:8]), &keyv2alpha1.KeyCertificate{Purpose: "x509", SpkiDer: certified.spki})
	wrapping := newSPKIKid(t)
	e.store.put("key-certificate", "", "wrapping/"+strings.ToLower(wrapping.kid[:8]), &keyv2alpha1.KeyCertificate{Purpose: "wrapping", SpkiDer: wrapping.spki})
	if _, err := n.revoke(e.declare("compromise", certified.kid)); err != nil {
		t.Fatalf("a certified key: %v", err)
	}
	_, err := n.revoke(e.declare("compromise", wrapping.kid))
	n.refusedAdmin(t, err, connect.CodeFailedPrecondition, reasonWrappingKey, "kids[0]")

	lost := "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	token := n.srv.keys["token-signing"].keyID
	payload := string(declarationPayload(testBoundary, "lost-board", token, lost)) + "allow_unknown: true\n"
	res, err := n.revoke([]byte(payload))
	if err != nil {
		t.Fatalf("allow_unknown: %v", err)
	}
	if res.GetKeys()[0].GetUnknown() || !res.GetKeys()[1].GetUnknown() {
		t.Fatalf("Revoke = %v", res)
	}
	if e.revocationItems()[revocationID(targetKid, lost)].GetReasonCode() != "lost-board" {
		t.Fatal("the unknown key was not written")
	}
	var marked bool
	for _, ev := range n.audit.all() {
		if ev.Action == ActionRevoke && slices.Equal(ev.Fields["unknown"].([]string), []string{lost}) {
			marked = true
		}
	}
	if !marked {
		t.Fatal("the audit fact does not mark the unknown key")
	}
	bad := string(declarationPayload(testBoundary, "drill", token)) + "allow_unknown: yes\n"
	_, err = n.revoke([]byte(bad))
	n.refusedAdmin(t, err, connect.CodeInvalidArgument, reasonSchema, "allow_unknown")
}

// verifies: REQ-SEC-034, REQ-AUDIT-015, REQ-AUDIT-187
// The audit fact names the node that took the declaration and the uid that delivered it. When the fact cannot be
// made durable the keys are still revoked, and the answer says the fact is missing.
func TestTheRevocationFactNamesTheNodeAndTheCaller(t *testing.T) {
	e := newTestEnv(t, "development")
	rec := &recorder{}
	n := e.startedNode(nodeOpts{name: "node-7", audit: rec})
	token := n.srv.keys["token-signing"].keyID
	if _, err := n.revoke(e.declare("drill", token)); err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	for _, ev := range rec.all() {
		if ev.Action == ActionRevoke {
			f = ev.Fields
		}
	}
	if f["node"] != "node-7" || f["peer_uid"] != int64(os.Getuid()) || f["source"] != sourceAdmin {
		t.Fatalf("the fact = %v", f)
	}
	// The revocation stands whatever the audit transport does, so its fact is lost when the transport refuses it and
	// the emitter must count it (REQ-AUDIT-187): the event asks for the best-effort variant of the blocking emit.
	for _, ev := range rec.all() {
		if ev.Action == ActionRevoke && (!ev.Blocking || !ev.BestEffort) {
			t.Fatalf("the revocation fact is blocking %v, best effort %v; want both", ev.Blocking, ev.BestEffort)
		}
	}

	rec.mu.Lock()
	rec.failing = true
	rec.mu.Unlock()
	logKey := n.srv.keys["audit-log"].keyID
	res, err := n.revoke(e.declare("drill", logKey))
	if err != nil || res.GetAudited() {
		t.Fatalf("Revoke with the audit transport down = %v, %v; want audited false", res, err)
	}
	if _, ok := e.revocationItems()[revocationID(targetKid, logKey)]; !ok {
		t.Fatal("the key is not revoked when the audit fact fails")
	}
}

// The admin socket's own rule, root only, refuses this test's user through a real Unix socket and SO_PEERCRED.
func TestTheAdminSocketServesRootOnly(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("SKIP: the test runs as root, which the rule allows; it needs another user")
	}
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{})
	n.srv.adminAllow = rootOnly
	n.start()
	_, err := n.revoke(e.declare("compromise", n.srv.keys["token-signing"].keyID))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Revoke as uid %d = %v, want permission_denied", os.Getuid(), err)
	}
	if len(e.revocationItems()) != 0 {
		t.Fatal("a refused caller wrote an item")
	}
}

type spkiKid struct {
	spki []byte
	kid  string
}

// newSPKIKid makes a P-384 public key and its RFC 7638 thumbprint.
func newSPKIKid(t *testing.T) spkiKid {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	id, err := spkiThumbprint(der)
	if err != nil {
		t.Fatal(err)
	}
	return spkiKid{spki: der, kid: id}
}

// verifies: REQ-KEYS-113
// A wrapping key is never revoked by a declaration of signing keys, with or without allow_unknown: this node's own,
// another recipient of the KeyPlan and one that a wrapping KeyCertificate certifies are refused with their own reason,
// and nothing is written.
func TestAWrappingKeyIsRefusedEvenWithAllowUnknown(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{name: "node-1"})
	o := e.startedNode(nodeOpts{name: "node-2"}) // lists its wrapping key as a recipient of the KeyPlan
	certified := newSPKIKid(t)
	e.store.put("key-certificate", "", "wrapping/"+strings.ToLower(certified.kid[:8]), &keyv2alpha1.KeyCertificate{Purpose: "wrapping", SpkiDer: certified.spki})
	token := n.srv.keys["token-signing"].keyID
	for name, kid := range map[string]string{
		"this node's":   n.srv.wrappingID,
		"a recipient's": o.srv.wrappingID,
		"a certified":   certified.kid,
	} {
		for _, allow := range []bool{false, true} {
			payload := string(declarationPayload(testBoundary, "lost-board", token, kid))
			if allow {
				payload += "allow_unknown: true\n"
			}
			_, err := n.revoke([]byte(payload))
			t.Run(fmt.Sprintf("%s, allow_unknown %t", name, allow), func(t *testing.T) {
				n.refusedAdmin(t, err, connect.CodeFailedPrecondition, reasonWrappingKey, "kids[1]")
			})
		}
	}
}

// verifies: REQ-KEYS-112
// A retry does not ask again whether a key it already revoked is known: a token key that left the ring after the first
// delivery wrote it does not turn the retry into unknown-kid, and the retry completes the rest. A new declaration for
// that key is refused as unknown only for a key key@ never saw revoked.
func TestARetryKeepsTheKeysItAlreadyRevoked(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{name: "node-1"})
	o := e.startedNode(nodeOpts{name: "node-2"})
	other, logKey := o.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	e.store.put("signing-ring", "", "default", &signerv2alpha1.SigningRing{Keys: []*signerv2alpha1.SigningKey{{KeyId: other, Node: "node-2"}}})
	decl := e.declare("compromise", other, logKey)
	e.store.mu.Lock()
	e.store.writesLeft = 1 // the ring key is written, then store@ is down
	e.store.mu.Unlock()
	_, err := n.revoke(decl)
	wantRefusal(t, err, connect.CodeUnavailable, reasonPartial)

	// The ring key leaves the ring, and store@ is back.
	e.store.mu.Lock()
	e.store.failWrites = false
	e.store.mu.Unlock()
	e.store.put("signing-ring", "", "default", &signerv2alpha1.SigningRing{})
	res, err := n.revoke(decl)
	if err != nil {
		t.Fatalf("the retry after the key left the ring: %v", err)
	}
	if !res.GetKeys()[0].GetAlready() || res.GetKeys()[0].GetUnknown() || res.GetKeys()[1].GetAlready() || len(e.revocationItems()) != 2 {
		t.Fatalf("the retry = %v", res)
	}
	// A key that key@ never saw revoked and that no source knows is refused as unknown.
	_, err = n.revoke(e.declare("compromise", "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	n.refusedAdmin(t, err, connect.CodeFailedPrecondition, reasonUnknownKid, "kids[0]")
}

// verifies: REQ-SEC-036
// A declaration that revokes keys raises the alert of key@: an error line with the closed word, the keys it revoked now, the
// reason and the source. A retry that finds the keys revoked already revokes nothing and raises none; a declaration that names an old
// and a new key names only the new one. The alert stands when the audit transport is down.
func TestARevocationRaisesTheAlertThatNamesTheKeysTheReasonAndTheSource(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	rec := &recorder{}
	n := e.startedNode(nodeOpts{name: "node-3", audit: rec})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	alerts := func() []string {
		var out []string
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, "alert=key-revoked") {
				out = append(out, l)
			}
		}
		return out
	}
	if len(alerts()) != 0 {
		t.Fatal("an alert before any revocation")
	}
	rec.mu.Lock()
	rec.failing = true // the audit transport is down: the alert is the log's, and does not wait for the fact
	rec.mu.Unlock()
	doc := e.declare("compromise", token)
	if _, err := n.revoke(doc); err != nil {
		t.Fatal(err)
	}
	got := alerts()
	if len(got) != 1 {
		t.Fatalf("%d alerts, want 1:\n%s", len(got), logs.String())
	}
	for _, want := range []string{"level=ERROR", token, "reason=compromise", "source=admin", "node=node-3", "audited=false"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("the alert lacks %q: %s", want, got[0])
		}
	}
	if strings.Contains(got[0], logKey) {
		t.Errorf("the alert names a key the declaration did not revoke: %s", got[0])
	}
	// The same declaration again revokes nothing new: no second alert.
	if _, err := n.revoke(doc); err != nil {
		t.Fatal(err)
	}
	if len(alerts()) != 1 {
		t.Fatalf("a retry raised an alert:\n%s", logs.String())
	}
	// A declaration of an old and a new key alerts for the new one alone.
	if _, err := n.revoke(e.declare("drill", token, logKey)); err != nil {
		t.Fatal(err)
	}
	got = alerts()
	if len(got) != 2 || strings.Contains(got[1], "kids=\"["+token) || !strings.Contains(got[1], logKey) || !strings.Contains(got[1], "reason=drill") {
		t.Fatalf("alerts = %v", got)
	}
}

// verifies: REQ-SEC-036
// A declared compromise that wrote nothing, because store@ is down and every key is pending, raises the alert too: someone
// declared a compromise and it has not landed. The alert names the keys that are pending, not as revoked, and says how many
// are pending. A retry that completes it raises the alert for the keys it wrote, and one more retry (all revoked already) none.
func TestADeclarationThatWroteNothingRaisesTheAlertForTheKeysThatArePending(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	alerts := func() []string {
		var out []string
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, "alert=key-revoked") {
				out = append(out, l)
			}
		}
		return out
	}
	e.store.mu.Lock()
	e.store.failWrites = true
	e.store.mu.Unlock()
	doc := e.declare("compromise", token, logKey)
	_, err := n.revoke(doc)
	wantRefusal(t, err, connect.CodeUnavailable, reasonPartial)
	if len(e.revocationItems()) != 0 {
		t.Fatal("an item was written with store@ down")
	}
	got := alerts()
	if len(got) != 1 {
		t.Fatalf("%d alerts for a declaration that wrote nothing, want 1:\n%s", len(got), logs.String())
	}
	for _, want := range []string{"level=ERROR", "reason=compromise", "source=admin", "pending=2", "pending_kids=\"[" + token, logKey, "kids=[]"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("the alert lacks %q: %s", want, got[0])
		}
	}
	// store@ is back: the same declaration completes and alerts for what it wrote.
	e.store.mu.Lock()
	e.store.failWrites = false
	e.store.mu.Unlock()
	if _, err := n.revoke(doc); err != nil {
		t.Fatal(err)
	}
	got = alerts()
	if len(got) != 2 || !strings.Contains(got[1], "pending=0") || !strings.Contains(got[1], "kids=\"["+token) {
		t.Fatalf("alerts = %v", got)
	}
	if _, err := n.revoke(doc); err != nil {
		t.Fatal(err)
	}
	if len(alerts()) != 2 {
		t.Fatalf("a retry of keys revoked already raised an alert:\n%s", logs.String())
	}
}

// ---- the key revocation declaration of the config source ----

// verifies: REQ-KEYS-108
// verifies: REQ-SEC-034
// The declaration that the ceremony publishes into the config source revokes the keys it names, as one that is delivered on the
// admin socket does: an item each, the keys sign nothing more, and one fact says the declaration came from the config source. The
// same document at the next reload is not taken again, and a key that it newly names is.
func TestTheDeclarationOfTheSourceRevokesTheKeysItNames(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{name: "node-5"})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	if err := n.reload(); err != nil {
		t.Fatalf("a reload with no declaration in the source: %v", err)
	}
	if len(e.revocationItems()) != 0 || len(n.facts(ActionRevoke)) != 0 {
		t.Fatal("a source with no declaration revoked something")
	}

	e.putDeclaration("compromise", token)
	if err := n.reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if it := e.revocationItems()[revocationID(targetKid, token)]; it.GetReasonCode() != "compromise" || len(e.revocationItems()) != 1 {
		t.Fatalf("items = %v", e.revocationItems())
	}
	n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
	if err := n.signFor("audit-log", signContent(t, n, "audit-log")); err != nil {
		t.Fatalf("a key the declaration did not name stopped signing: %v", err)
	}
	facts := n.facts(ActionRevoke)
	if len(facts) != 1 || facts[0].Fields["source"] != sourceConfig || facts[0].Fields["node"] != "node-5" || facts[0].Fields["peer_uid"] != int64(0) ||
		facts[0].Fields["document_sha384"] != sha384Hex(e.source(declarationFile)) {
		t.Fatalf("the facts of the revocation = %+v", facts)
	}

	// The same document again: no new fact, no new item.
	for range 2 {
		if err := n.reload(); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.facts(ActionRevoke)) != 1 {
		t.Fatalf("the same document was taken again: %d facts", len(n.facts(ActionRevoke)))
	}
	// A key that the document newly names is taken, and the one before it is already revoked.
	e.putDeclaration("drill", token, logKey)
	if err := n.reload(); err != nil {
		t.Fatal(err)
	}
	if got := len(e.revocationItems()); got != 2 {
		t.Fatalf("%d items after the second document, want 2", got)
	}
	n.refusal(t, n.signFor("audit-log", signContent(t, n, "audit-log")), connect.CodePermissionDenied, reasonRevoked, targetKid)
	if it := e.revocationItems()[revocationID(targetKid, token)]; it.GetReasonCode() != "compromise" {
		t.Fatalf("the first revocation was changed: %q", it.GetReasonCode())
	}
}

// verifies: REQ-KEYS-108
// key@ follows the source on its own: with a reload period, a declaration that lands in the source revokes its keys with no call.
func TestTheSourceIsFollowedOnItsOwn(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{reloadEvery: 20 * time.Millisecond})
	token := n.srv.keys["token-signing"].keyID
	e.putDeclaration("compromise", token)
	for i := 0; ; i++ {
		if _, ok := e.revocationItems()[revocationID(targetKid, token)]; ok {
			break
		}
		if i > 500 {
			t.Fatal("the declaration of the source was not followed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
}

// verifies: REQ-KEYS-108
// A declaration that is in the source when key@ starts is taken by the start: the key is revoked before the first Sign.
func TestADeclarationInTheSourceAtTheStartIsTaken(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	first := e.startedNode(nodeOpts{stateDir: state})
	token := first.srv.keys["token-signing"].keyID
	first.stop()

	e.putDeclaration("lost-board", token)
	n := e.startedNode(nodeOpts{stateDir: state, driver: first.driver})
	if _, ok := e.revocationItems()[revocationID(targetKid, token)]; !ok {
		t.Fatal("the declaration of the source was not taken at the start")
	}
	n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
}

// verifies: REQ-KEYS-282
// A revocation is sticky: once key@ has seen a key revoked, it stays revoked when the entry disappears from the source, whether the
// list is emptied or the document is gone, and also when store@ has lost the item. A reload writes the item again.
func TestARevocationStaysWhenTheEntryDisappearsFromTheSource(t *testing.T) {
	for name, remove := range map[string]func(e *testEnv){
		"the list is emptied":     func(e *testEnv) { e.putSource(declarationFile, emptyDeclaration()) },
		"the document is removed": func(e *testEnv) { e.dropSource(declarationFile) },
		"the key is dropped, with another named": func(e *testEnv) {
			e.putDeclaration("drill", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			n := e.startedNode(nodeOpts{})
			token := n.srv.keys["token-signing"].keyID
			e.putDeclaration("compromise", token)
			if err := n.reload(); err != nil {
				t.Fatal(err)
			}
			n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)

			// The entry disappears, and store@ has lost the item as well: only key@'s own record holds the key.
			remove(e)
			e.dropRevocationItem(token)
			// The key is revoked at once, before any reload has looked at the source.
			n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
			// The reload may refuse the document (the other key is unknown to key@), and it never loosens the key.
			_ = n.reload()
			n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
			if !n.srv.declarations.isSticky(token) {
				t.Fatal("the key left the sticky set")
			}
		})
	}
	t.Run("and the item is written again", func(t *testing.T) {
		e := newTestEnv(t, "development")
		n := e.startedNode(nodeOpts{})
		token := n.srv.keys["token-signing"].keyID
		e.putDeclaration("compromise", token)
		if err := n.reload(); err != nil {
			t.Fatal(err)
		}
		e.putSource(declarationFile, emptyDeclaration())
		e.dropRevocationItem(token)
		if err := n.reload(); err != nil {
			t.Fatal(err)
		}
		if it, ok := e.revocationItems()[revocationID(targetKid, token)]; !ok || it.GetReasonCode() != "compromise" {
			t.Fatalf("the KeyRevocation item was not written again: %v", e.revocationItems())
		}
	})
}

// verifies: REQ-KEYS-282
// The sticky set is key@'s own record in its state directory: a restart, with the entry gone from the source and the item gone from
// store@, still refuses the key.
func TestAStickyRevocationSurvivesARestartAndAChangeOfTheSource(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	a := e.startedNode(nodeOpts{stateDir: state})
	token := a.srv.keys["token-signing"].keyID
	e.putDeclaration("suspicion", token)
	if err := a.reload(); err != nil {
		t.Fatal(err)
	}
	a.stop()

	raw, err := os.ReadFile(filepath.Join(state, stickyFile)) //nolint:gosec // a path in the test's temporary directory
	if err != nil {
		t.Fatalf("the sticky set was not saved: %v", err)
	}
	m, err := parseSticky(raw)
	if err != nil || m[token].reason != "suspicion" || !m[token].fromSource || m[token].removed {
		t.Fatalf("the sticky set = %v, %v", m, err)
	}
	if fi, err := os.Stat(filepath.Join(state, stickyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the sticky set's mode = %v, %v; want 0600", fi, err)
	}

	e.dropSource(declarationFile)
	e.dropRevocationItem(token)
	b := e.startedNode(nodeOpts{stateDir: state, driver: a.driver})
	b.refusal(t, b.signFor("token-signing", signContent(t, b, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
	if _, ok := e.revocationItems()[revocationID(targetKid, token)]; !ok {
		t.Fatal("the restart did not write the KeyRevocation item that store@ had lost")
	}
}

// verifies: REQ-KEYS-283
// A key that the source stops naming after key@ saw it revoked is reported: one audit fact (action key.revocation.removed, the key,
// the reason, the node and the digest of the document) and one count of sluis_key_revocation_removed_total, for each removal and no
// more. Three reloads of the same bare document are one report; the report is made once also across a restart (it is in the state);
// the key named again and removed again is a second removal; two keys removed together are two.
func TestARemovedEntryIsReportedOncePerRemoval(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	a := e.startedNode(nodeOpts{name: "node-9", stateDir: state})
	token, logKey := a.srv.keys["token-signing"].keyID, a.srv.keys["audit-log"].keyID
	count := func(n *node) uint64 { return n.srv.metrics.revocationRemoved.Load() }

	e.putDeclaration("compromise", token, logKey)
	if err := a.reload(); err != nil {
		t.Fatal(err)
	}
	if got := len(a.facts(ActionRevocationRemoved)); got != 0 || count(a) != 0 {
		t.Fatalf("a removal reported with nothing removed: %d facts, count %d", got, count(a))
	}

	// One key is taken out of the list.
	e.putDeclaration("compromise", logKey)
	for range 3 {
		if err := a.reload(); err != nil {
			t.Fatal(err)
		}
	}
	facts := a.facts(ActionRevocationRemoved)
	if len(facts) != 1 || count(a) != 1 {
		t.Fatalf("%d facts and count %d after one removal, want 1 and 1", len(facts), count(a))
	}
	f := facts[0]
	if !f.Failure || f.Reason != reasonRevocationRemoved || f.Fields["kid"] != token || f.Fields["reason"] != "compromise" ||
		f.Fields["node"] != "node-9" || f.Fields["document_sha384"] != sha384Hex(e.source(declarationFile)) {
		t.Fatalf("the fact = %+v", f)
	}
	// The key id is in the fact and not in the metric: the counter has no label.
	if text := a.srv.metrics.text(); !strings.Contains(text, metricRevocationRemoved+" 1\n") || strings.Contains(text, "{") || strings.Contains(text, token) {
		t.Fatalf("the metric text = %q", text)
	}

	// A restart does not report it again: the removal is in the state.
	a.stop()
	b := e.startedNode(nodeOpts{name: "node-9", stateDir: state, driver: a.driver})
	if err := b.reload(); err != nil {
		t.Fatal(err)
	}
	if got := len(b.facts(ActionRevocationRemoved)); got != 0 || count(b) != 0 {
		t.Fatalf("a restart reported the same removal again: %d facts, count %d", got, count(b))
	}

	// The key is named again, then removed again: a second removal.
	e.putDeclaration("compromise", token, logKey)
	if err := b.reload(); err != nil {
		t.Fatal(err)
	}
	if len(b.facts(ActionRevocationRemoved)) != 0 {
		t.Fatal("a key that is named again was reported as removed")
	}
	e.putDeclaration("compromise", logKey)
	if err := b.reload(); err != nil {
		t.Fatal(err)
	}
	if got := len(b.facts(ActionRevocationRemoved)); got != 1 || count(b) != 1 {
		t.Fatalf("%d facts and count %d for the second removal, want 1 and 1", got, count(b))
	}

	// Both keys named, then removed together: one fact each, and the count goes up by one for each.
	e.putDeclaration("compromise", token, logKey)
	if err := b.reload(); err != nil {
		t.Fatal(err)
	}
	e.putSource(declarationFile, emptyDeclaration())
	if err := b.reload(); err != nil {
		t.Fatal(err)
	}
	last := b.facts(ActionRevocationRemoved)
	if len(last) != 3 || count(b) != 3 {
		t.Fatalf("%d facts and count %d after the last removal, want 3 and 3", len(last), count(b))
	}
	got := []any{last[1].Fields["kid"], last[2].Fields["kid"]}
	if (got[0] != token || got[1] != logKey) && (got[0] != logKey || got[1] != token) {
		t.Fatalf("the last two facts name %v, want both keys", got)
	}
	// And nothing more at the next reload.
	if err := b.reload(); err != nil {
		t.Fatal(err)
	}
	if len(b.facts(ActionRevocationRemoved)) != 3 || count(b) != 3 {
		t.Fatal("a removal was reported again")
	}
}

// verifies: REQ-KEYS-282, REQ-KEYS-283
// A key that only the admin socket revoked was never in the source, so its absence from the source is no removal: no fact and no
// count. It is sticky all the same, and a restart keeps it.
func TestAKeyRevokedOnTheAdminSocketIsNotARemovalWhenTheSourceLacksIt(t *testing.T) {
	e := newTestEnv(t, "development")
	state := shortDir(t)
	n := e.startedNode(nodeOpts{stateDir: state})
	token := n.srv.keys["token-signing"].keyID
	if _, err := n.revoke(e.declare("drill", token)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := n.reload(); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.facts(ActionRevocationRemoved)) != 0 || n.srv.metrics.revocationRemoved.Load() != 0 {
		t.Fatal("a key that the source never named was reported as removed from it")
	}
	n.stop()
	m := e.startedNode(nodeOpts{stateDir: state, driver: n.driver})
	m.refusal(t, m.signFor("token-signing", signContent(t, m, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
	raw, err := os.ReadFile(filepath.Join(state, stickyFile)) //nolint:gosec // a path in the test's temporary directory
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := parseSticky(raw); err != nil || parsed[token].fromSource {
		t.Fatalf("the sticky set = %v, %v; want the key, not from the source", parsed, err)
	}
}

// verifies: REQ-KEYS-283
// The counter is read on the admin socket, which is root only: a scrape gets the Prometheus text with the count, and the metric
// has no label.
func TestTheRemovalCounterIsScrapedOnTheAdminSocket(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token := n.srv.keys["token-signing"].keyID
	e.putDeclaration("compromise", token)
	if err := n.reload(); err != nil {
		t.Fatal(err)
	}
	e.putSource(declarationFile, emptyDeclaration())
	if err := n.reload(); err != nil {
		t.Fatal(err)
	}
	hc, url := rpc.Dial(filepath.Join(n.runDir, adminSocketName))
	req, err := http.NewRequest(http.MethodGet, url+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("scrape = %d, %v", res.StatusCode, err)
	}
	text := string(body)
	if !strings.Contains(text, "# TYPE "+metricRevocationRemoved+" counter\n") || !strings.Contains(text, "\n"+metricRevocationRemoved+" 1\n") {
		t.Fatalf("the scrape = %q", text)
	}
	if strings.Contains(text, "{") || strings.Contains(text, token) {
		t.Fatalf("the scrape carries a label or a key id: %q", text)
	}
}

// verifies: REQ-KEYS-108
// A declaration of the source that is signed (a JWS) is refused as not plain: nothing is revoked, the keys key@ holds stay, the
// refusal is audited once however often it is reloaded, and a signed document is not a removal either.
func TestASignedDeclarationInTheSourceIsRefusedAsNotPlain(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	e.putDeclaration("compromise", token)
	if err := n.reload(); err != nil {
		t.Fatal(err)
	}

	signed := jwsLooking(e.declare("compromise", token, logKey))
	e.putSource(declarationFile, signed)
	for range 3 {
		if err := n.reload(); err == nil || !strings.Contains(err.Error(), "signed, not plain") {
			t.Fatalf("reload of a signed document = %v, want a refusal that says it is not plain", err)
		}
	}
	var refused []Event
	for _, ev := range n.facts(ActionRefuse) {
		if ev.Reason == reasonRevocationList {
			refused = append(refused, ev)
		}
	}
	if len(refused) != 1 || !refused[0].Failure || refused[0].Fields["op"] != "revocation-list" ||
		!strings.Contains(refused[0].Fields["why"].(string), "signed, not plain") || refused[0].Fields["document_sha384"] != sha384Hex(signed) {
		t.Fatalf("audited refusals of the revocation list = %+v, want one that says the document is signed, not plain", refused)
	}
	// Nothing in it was taken: the key it newly names is not revoked, the one key@ had stays, and no removal is reported.
	if _, ok := e.revocationItems()[revocationID(targetKid, logKey)]; ok || n.srv.declarations.isSticky(logKey) {
		t.Fatal("a key named in a signed document was revoked")
	}
	n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
	if err := n.signFor("audit-log", signContent(t, n, "audit-log")); err != nil {
		t.Fatalf("a signed document stopped a key: %v", err)
	}
	if len(n.facts(ActionRevocationRemoved)) != 0 {
		t.Fatal("a refused document was reported as a removal")
	}
}

// verifies: REQ-KEYS-108, REQ-KEYS-282
// A declaration of the source that is refused for another reason (not the strict profile, another boundary, a kid no source knows)
// is audited once and changes nothing: the keys key@ holds stay revoked, and a bad edit never loosens them. A document that cannot
// be read (a directory in its place) is no verdict: an error, no fact, no change.
func TestABadDeclarationInTheSourceChangesNothing(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token := n.srv.keys["token-signing"].keyID
	e.putDeclaration("compromise", token)
	if err := n.reload(); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string][]byte{
		"a payload that is not YAML":  []byte("kids: [a"),
		"another boundary":            declarationPayload(testBoundary+"-other", "compromise", token),
		"a kid no source knows":       declarationPayload(testBoundary, "compromise", "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		"a field that is not a field": append(declarationPayload(testBoundary, "compromise", token), []byte("seq: 7\n")...),
	} {
		t.Run(name, func(t *testing.T) {
			before := len(n.facts(ActionRefuse))
			e.putSource(declarationFile, doc)
			for range 2 {
				if err := n.reload(); err == nil {
					t.Fatal("a bad declaration was taken")
				}
			}
			if got := len(n.facts(ActionRefuse)) - before; got != 1 {
				t.Fatalf("%d refusals audited for one bad document, want 1", got)
			}
			if !n.srv.declarations.isSticky(token) || len(n.facts(ActionRevocationRemoved)) != 0 {
				t.Fatal("a bad document changed the keys key@ holds")
			}
			n.refusal(t, n.signFor("token-signing", signContent(t, n, "token-signing")), connect.CodePermissionDenied, reasonRevoked, targetKid)
		})
	}

	t.Run("a document that cannot be read", func(t *testing.T) {
		if err := os.Remove(filepath.Join(e.configDir, declarationFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(e.configDir, declarationFile), 0o700); err != nil {
			t.Fatal(err)
		}
		before := len(n.audit.all())
		if err := n.reload(); err == nil {
			t.Fatal("a document that cannot be read was taken for an empty one")
		}
		if len(n.audit.all()) != before || len(n.facts(ActionRevocationRemoved)) != 0 || !n.srv.declarations.isSticky(token) {
			t.Fatal("a document that cannot be read was taken for a verdict")
		}
	})
}

// key@ never asks store@ to verify or serve the declaration: the document is read from the source alone.
func TestTheDeclarationIsNotTakenFromStore(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	token := n.srv.keys["token-signing"].keyID
	e.putDeclaration("compromise", token)
	if err := n.reload(); err != nil {
		t.Fatal(err)
	}
	if n := e.store.signedCallCount(); n != 0 {
		t.Fatalf("key@ called GetSignedConfig %d times, want none", n)
	}
}
