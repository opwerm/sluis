//go:build sluis_test

package keyd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// verifies: REQ-KEYS-301
// A wrap that is copied to another address does not open there. key@ makes a data key of a tenant (a chain key) and the
// store holds its wrap. The same bytes are then put, as a flaw that lets an actor write to the store would put them,
// under the id of another tenant, under another purpose with the purpose field changed to match, and under the
// boundary: in each place key@ finds a wrap addressed to itself, tries to open it and fails, and no value is sealed or
// opened under it. The wrap at its own address still opens, which shows the refusals are about the address.
func TestAWrapCopiedToAnotherAddressDoesNotOpen(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	grant := n.grant("session", []string{"acme"}, []string{"seal"}, time.Minute)
	env, err := seal1(n.client("session"), "chain", "session-chain", "acme", vecID, []byte("facts"), grant)
	if err != nil {
		t.Fatal(err)
	}
	w := ownWrapOf(t, e, "acme", "chain", n.srv.pairLabel)
	id := wrapID(keyRef{purpose: "chain", generation: 1}, n.srv.pairLabel, n.srv.pairLabel)

	// To another tenant, same purpose and id.
	key := bytes.Repeat([]byte{1}, wrap.DataKeyLen)
	item := func(ref keyRef) { e.setWrap(ref, keyItemFor(t, n.srv, ref, key)) } // a copied wrap has the item of a key beside it
	item(keyRef{tenant: "globex", purpose: "chain", generation: 1})
	e.store.put("data-key-wrap", "globex", id, w)
	_, err = seal1(n.client("session"), "chain", "session-chain", "globex", vecID, []byte("facts"), nil)
	if err == nil || connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("Seal under a wrap copied to another tenant: %v, want a refusal (internal/wrap)", err)
	}
	// Another purpose: the id and the purpose field are rewritten, as an actor that writes the store could.
	moved := proto.Clone(w).(*keyv2alpha1.DataKeyWrap)
	moved.Purpose = "credential"
	item(keyRef{tenant: "acme", purpose: "credential", generation: 1})
	e.store.put("data-key-wrap", "acme", wrapID(keyRef{purpose: "credential", generation: 1}, n.srv.pairLabel, n.srv.pairLabel), moved)
	_, err = seal1(n.client("session"), "credential", "staff-passkey", "acme", vecID, []byte("x"), nil)
	if err == nil || connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("Seal under a wrap copied to another purpose: %v, want a refusal", err)
	}
	// To the boundary, as the cookie key.
	asCookie := proto.Clone(w).(*keyv2alpha1.DataKeyWrap)
	asCookie.Purpose = "cookie"
	item(keyRef{purpose: "cookie", generation: 1})
	e.store.put("data-key-wrap", "", wrapID(keyRef{purpose: "cookie", generation: 1}, n.srv.pairLabel, n.srv.pairLabel), asCookie)
	_, err = seal1(n.client("session"), "cookie", "cookie", "", vecID, []byte("x"), nil)
	if err == nil || connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("Seal under a wrap copied to the boundary: %v, want a refusal", err)
	}
	// None of the three made a second key beside the copy: the wraps in the store are the three put there by the test,
	// the chain key key@ made, and the boundary's grant key that the grant for it made.
	if got := e.store.wrapCount(); got != 5 {
		t.Fatalf("%d wraps in the store, want 5", got)
	}
	// Control: at its own address the wrap opens, after the cache is dropped so the wrap is read again.
	n.srv.cache.wipeAll()
	pt, err := open1(n.client("session"), "chain", "session-chain", "acme", vecID, env, nil)
	if err != nil || !strings.Contains(string(pt), "facts") {
		t.Fatalf("the wrap at its own address does not open: %q, %v", pt, err)
	}
}
