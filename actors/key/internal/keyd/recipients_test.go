//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"sluis.id/actors/key/internal/envelope"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
)

func mustMarshal(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// The thumbprint vectors are committed in testdata: RFC 7638, section 3.1, which pins the procedure, and a P-384
// key whose thumbprint was computed outside Go. The thumbprint names the P-384 half of a node's pair: in its certificate,
// its pair file and a revocation.
func TestThumbprintVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/thumbprint-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name       string `json:"name"`
			SPKI       string `json:"spki_der_base64"`
			Canonical  string `json:"canonical"`
			Thumbprint string `json:"thumbprint"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 2 {
		t.Fatalf("%d vectors, want the RFC example and a P-384 key", len(f.Vectors))
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			if got := thumbprintOf(v.Canonical); got != v.Thumbprint {
				t.Fatalf("thumbprintOf = %s, want %s", got, v.Thumbprint)
			}
			if !spin.IsThumbprint(v.Thumbprint) {
				t.Fatalf("%s is not taken for a thumbprint", v.Thumbprint)
			}
			if v.SPKI == "" {
				return
			}
			der, err := base64.StdEncoding.DecodeString(v.SPKI)
			if err != nil {
				t.Fatal(err)
			}
			got, err := spkiThumbprint(der)
			if err != nil || got != v.Thumbprint {
				t.Fatalf("spkiThumbprint = %s, %v; want %s", got, err, v.Thumbprint)
			}
		})
	}
}

// outsider is a P-384 key that is not a node of the installation: a certificate for it can only come from the store.
type outsider struct {
	spki  []byte
	id    string // its thumbprint
	label string // the label of its certificate
}

func newOutsider(t *testing.T) outsider {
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
	return outsider{spki: der, id: id, label: recipientLabel(id)}
}

// inject puts a KeyCertificate into the store as store@ itself could: key@ did not write it.
func (e *testEnv) inject(o outsider) {
	e.store.put("key-certificate", "", certPrefix+o.label, &keyv2alpha1.KeyCertificate{
		Purpose: wrappingPurpose, Recipient: o.label, SpkiDer: o.spki,
	})
}

// wrapRecipients lists the recipients that hold a wrap of the boundary's keys.
func (e *testEnv) wrapRecipients() map[string]int {
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	out := map[string]int{}
	for _, it := range e.store.items {
		if it.GetAddress().GetKind() != "data-key-wrap" {
			continue
		}
		w := &keyv2alpha1.DataKeyWrap{}
		if err := proto.Unmarshal(it.GetValue(), w); err != nil {
			panic(err)
		}
		out[w.GetRecipient()]++
	}
	return out
}

func (e *testEnv) cookieEnvelope(n *node, id string) []byte {
	e.t.Helper()
	env, err := seal1(n.client("session"), "cookie", "cookie", "", id, []byte("a cookie"), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return env
}

// verifies: REQ-KEYS-075
// A KeyCertificate that store@ makes up for a key the KeyPlan does not list is never used: its key gets no wrap,
// not from a new data key and not from a rewrap pass, and the refusal is audited once.
func TestUnlistedCertificateIsNeverUsed(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	evil := newOutsider(t)
	e.inject(evil)

	e.cookieEnvelope(a, "s1")
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.cookieEnvelope(a, "s2")
	got := e.wrapRecipients()
	if got[a.srv.pairLabel] == 0 || len(got) != 1 {
		t.Fatalf("wrap recipients = %v, want this node only", got)
	}
	var refused int
	for _, ev := range a.audit.all() {
		if ev.Action == ActionRefuse && ev.Reason == reasonRecipient && ev.Fields["what"] == "certificate-not-listed" {
			refused++
			if ev.Fields["recipient"] != evil.id || ev.Fields["path"] != certPrefix+evil.label {
				t.Fatalf("the refusal names %v", ev.Fields)
			}
			if !ev.Failure {
				t.Fatal("the refusal is not a failure fact")
			}
		}
	}
	if refused != 1 {
		t.Fatalf("%d refusals audited, want 1 (the same finding is not audited at every pass)", refused)
	}
}

// verifies: REQ-KEYS-075
// A certificate that store@ swaps for a listed node's own, with the attacker's key under the listed node's label, changes
// nothing: the key of a recipient comes from the KeyPlan. The listed node gets a wrap that it opens, and the swap is reported.
func TestSwappedCertificateKeyIsNotUsed(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	honest := e.startedNode(nodeOpts{name: "node-2"})
	evil := newOutsider(t)
	e.store.put("key-certificate", "", certPrefix+honest.srv.recipient, &keyv2alpha1.KeyCertificate{
		Purpose: wrappingPurpose, Recipient: honest.srv.recipient, SpkiDer: evil.spki,
	})
	env := e.cookieEnvelope(a, "s1")
	if got := e.wrapRecipients(); len(got) != 2 || got[a.srv.pairLabel] != 1 || got[honest.srv.pairLabel] != 1 {
		t.Fatalf("wrap recipients = %v, want the two nodes", got)
	}
	if pt, err := open1(honest.client("session"), "cookie", "cookie", "", "s1", env, nil); err != nil || string(pt) != "a cookie" {
		t.Fatalf("the listed node does not open the value: %q, %v", pt, err)
	}
	reported := 0
	for _, ev := range a.facts(ActionRefuse) {
		if ev.Fields["what"] == "certificate-not-listed" && ev.Fields["recipient"] == evil.id {
			reported++
		}
	}
	if reported != 1 {
		t.Errorf("the swapped certificate was reported %d times, want once", reported)
	}
}

// verifies: REQ-KEYS-075
// A listed key is used: every data key is wrapped for it, and its holder opens the wrap.
func TestListedKeyIsUsed(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	o := recoveryPair(t)
	e.listRecovery(o)

	env := e.cookieEnvelope(a, "s1")
	got := e.wrapRecipients()
	if got[o.Public().Label()] != 1 || got[a.srv.pairLabel] != 1 {
		t.Fatalf("wrap recipients = %v, want one wrap each for the node and the listed key", got)
	}
	// The holder of the listed key opens the wrap and the key opens the value.
	pt, err := envelope.Open(openAsHolder(t, e, o, "", "cookie"), env, envelope.Address{Boundary: testBoundary, Tenant: envelope.NoTenant, Kind: "cookie", ID: "s1"})
	if err != nil || string(pt) != "a cookie" {
		t.Fatalf("the listed key opens the value: %q, %v", pt, err)
	}
}

// A change of the list is followed by the rewrap pass: a key listed after the data keys were made gets a wrap of
// each of them, and a second pass writes nothing.
func TestPlanChangeIsRewrapped(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{name: "node-1"})
	e.cookieEnvelope(a, "s1")
	o := recoveryPair(t)
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.wrapRecipients()) != 1 {
		t.Fatal("wrapped for a key that is not listed")
	}
	e.listRecovery(o) // the reviewed commit
	if err := a.srv.Rewrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.wrapRecipients(); got[o.Public().Label()] != got[a.srv.pairLabel] || got[a.srv.pairLabel] == 0 {
		t.Fatalf("wrap recipients = %v after the change, want as many for the new key as for the node", got)
	}
	n := e.store.wrapWriteCount()
	if err := a.srv.Rewrap(context.Background()); err != nil || e.store.wrapWriteCount() != n {
		t.Fatalf("a second pass wrote wraps (%v)", err)
	}
}

// A node whose pair the KeyPlan does not list makes no data key (it could not open it again) and says so in the
// check, which still passes: it is how a node joins. Once it is listed it works. The check prints the public halves that a
// commit lists.
func TestUnlistedNodeMakesNoKey(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{name: "node-1", unlisted: true})
	var out bytes.Buffer
	n.srv.cfg.Out = &out
	_, err := seal1(n.client("session"), "cookie", "cookie", "", "s1", []byte("x"), nil)
	wantRefusal(t, err, connect.CodeUnavailable, "wrap")
	if got := e.wrapRecipients(); len(got) != 0 {
		t.Fatalf("wraps were written: %v", got)
	}
	if err := n.srv.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	printed := func(name string) []byte {
		t.Helper()
		_, v, _ := strings.Cut(out.String(), name+": ")
		v, _, _ = strings.Cut(v, "\n")
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(b) == 0 {
			t.Fatalf("the %s of check: %v\n%s", name, err, out.String())
		}
		return b
	}
	if !strings.Contains(out.String(), "wrapping key id: "+n.srv.wrappingID+"\n") || !strings.Contains(out.String(), "pair listed: false\n") {
		t.Fatalf("check printed %q", out.String())
	}
	if id, err := spkiThumbprint(printed("wrapping public key")); err != nil || id != n.srv.wrappingID {
		t.Fatalf("the printed public key has the id %q (%v), want %q", id, err, n.srv.wrappingID)
	}
	if !bytes.Equal(printed("pair public key"), n.srv.pair.Public().Bytes()) {
		t.Fatal("the printed pair is not the one of the node")
	}
	e.listNodes(n.pair())
	if _, err := seal1(n.client("session"), "cookie", "cookie", "", "s1", []byte("x"), nil); err != nil {
		t.Fatalf("after the node was listed: %v", err)
	}
}

// The check before the wrapping key exists reports that and passes; it makes no key.
func TestCheckBeforeTheKeyExists(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{unlisted: true})
	var out bytes.Buffer
	n.srv.cfg.Out = &out
	if err := n.srv.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "wrapping key id: none yet") || len(n.driver.keys) != 0 {
		t.Fatalf("check printed %q and the driver made %d keys", out.String(), len(n.driver.keys))
	}
}

// verifies: REQ-KEYS-302
// A list that does not name pairs, or that names one twice, stops key@ at start, before the driver makes a key.
func TestMalformedRecipientsStopTheStart(t *testing.T) {
	good := recoveryPair(t).Public().Label()
	thumb := newOutsider(t).id
	for name, c := range map[string]struct {
		list []string
		want string
	}{
		// The schema of the KeyPlan answers first, by the form of an id and by a repeat (REQ-DATA-038).
		"no label":  {[]string{"node-1-abcdefghijklmnop"}, "default.recipients[0]: not in the form the schema requires"},
		"a repeat":  {[]string{good, good}, "default.recipients: items are not unique"},
		"too short": {[]string{good[:40]}, "default.recipients[0]: not in the form the schema requires"},
		// The schema still takes the older form, and key@'s own check says what to do.
		"a thumbprint": {[]string{thumb}, "recipients[0] is the thumbprint of a P-384 key alone, which this release does not take: list the label of a pair"},
		// A label with no pair in the plan has no key.
		"a label without its pair": {[]string{good}, "recipients[0] "},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			n := e.newNode(nodeOpts{unlisted: true})
			plan := defaultPlan()
			plan.Recipients = c.list
			e.putPlan(plan)
			err := n.srv.Init(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Init = %v, want a refusal that says %q", err, c.want)
			}
			if len(n.driver.keys) != 0 {
				t.Fatal("the driver made keys for a refused KeyPlan")
			}
		})
	}
}
