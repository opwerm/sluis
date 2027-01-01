//go:build sluis_test

package keyd

// The wraps of a KeyPlan (ADR 0101): a node and a recovery pair, two nodes and a recovery pair, erasure, a lost pair file, a
// key store that fails, the wraps of the older form that this release leaves alone, and that the seed of a pair is said
// nowhere. The recovery pair is made in software by each test.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// recoveryPair is a backup recovery key that is a pair, held outside the installation.
func recoveryPair(t *testing.T) *wrap.PairPrivate {
	t.Helper()
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, wrap.PairSeedSize)
	_, _ = rand.Read(seed)
	p, err := wrap.NewPairPrivate(seed, k.PublicKey(), wrap.SoftwareAgree(k))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// putPairs publishes a KeyPlan of pairs: the nodes by the pair each of them holds, and the recovery pairs.
func (e *testEnv) putPairs(recovery []*wrap.PairPrivate, nodes ...*node) {
	e.t.Helper()
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.Recipients, plan.NodeKeys, plan.RecoveryKeys = nil, nil, nil
	for _, n := range nodes {
		plan.Recipients = append(plan.Recipients, n.srv.pairLabel)
		plan.NodeKeys = append(plan.NodeKeys, n.srv.pair.Public().Bytes())
	}
	for _, r := range recovery {
		plan.Recipients = append(plan.Recipients, r.Public().Label())
		plan.RecoveryKeys = append(plan.RecoveryKeys, r.Public().Bytes())
	}
	e.putPlan(plan)
}

type storedWrap struct {
	at  string // the address in the fake store
	ref keyRef
	w   *keyv2alpha1.DataKeyWrap
}

func (e *testEnv) stored() []storedWrap {
	e.t.Helper()
	var out []storedWrap
	for at, raw := range e.wraps() {
		w := &keyv2alpha1.DataKeyWrap{}
		if err := proto.Unmarshal([]byte(raw), w); err != nil {
			e.t.Fatal(err)
		}
		parts := strings.SplitN(at, "|", 3)
		ref, of, ok := parseWrapID(parts[2])
		if !ok || of != (ends{w.GetRecipient(), w.GetMaker()}) {
			e.t.Fatalf("the wrap at %s is not for the recipient of its address", at)
		}
		ref.tenant = parts[0]
		out = append(out, storedWrap{at, ref, w})
	}
	return out
}

// forms is, for each key, the form of its wrap for each recipient label.
func (e *testEnv) forms() map[keyRef]map[string]string {
	e.t.Helper()
	out := map[keyRef]map[string]string{}
	for _, s := range e.stored() {
		if out[s.ref] == nil {
			out[s.ref] = map[string]string{}
		}
		out[s.ref][s.w.GetRecipient()] = s.w.GetForm()
	}
	return out
}

// drop deletes the wraps that the test says, and returns how many there were.
func (e *testEnv) drop(which func(storedWrap) bool) int {
	e.t.Helper()
	n := 0
	for _, s := range e.stored() {
		if which(s) {
			e.store.mu.Lock()
			delete(e.store.items, s.at)
			e.store.mu.Unlock()
			n++
		}
	}
	return n
}

// olderWrap is a wrap as an older release left it for this node: under the label of its P-384 key, with no form, the 97
// octets of a point and the 40 octets of an AES key wrap. Nothing in this release opens one, so what it holds is no key.
func olderWrap(t *testing.T, n *node, ref keyRef) *keyv2alpha1.DataKeyWrap {
	t.Helper()
	point, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &keyv2alpha1.DataKeyWrap{Purpose: ref.purpose, Generation: ref.generation, Recipient: n.srv.recipient,
		EphemeralPublic: point.PublicKey().Bytes(), WrappedKey: bytes.Repeat([]byte{7}, 40)}
}

// opened is the data keys that the holder of a pair opens from its pair wraps.
func (e *testEnv) opened(n *node, p *wrap.PairPrivate) map[keyRef]string {
	e.t.Helper()
	out := map[keyRef]string{}
	for _, s := range e.stored() {
		if s.w.GetRecipient() != p.Public().Label() {
			continue
		}
		if s.w.GetForm() != wrap.PairForm {
			e.t.Fatalf("a wrap under a pair's label has the form %q", s.w.GetForm())
		}
		key, err := openStored(n.srv.wrapContext(s.ref, p.Public().Label()), p, s.w)
		if err != nil {
			e.t.Fatal(err)
		}
		out[s.ref] = string(key)
	}
	return out
}

// sealed is one value of each kind of key: of a tenant, of the boundary and of a KV store.
type sealed struct{ tenant, cookie, kv []byte }

func sealThree(t *testing.T, n *node, tenant string) sealed {
	t.Helper()
	g := n.grant("session", []string{tenant}, sealOpen, time.Minute)
	v, err := seal1(n.client("session"), "data", "person", tenant, vecID, []byte("value of "+tenant), g)
	if err != nil {
		t.Fatal(err)
	}
	kv := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	k, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), kv)
	if err != nil {
		t.Fatal(err)
	}
	return sealed{tenant: v, cookie: n.e.cookieEnvelope(n, "s1"), kv: k}
}

func openThree(t *testing.T, n *node, tenant string, s sealed, when string) {
	t.Helper()
	g := n.grant("session", []string{tenant}, sealOpen, time.Minute)
	if pt, err := open1(n.client("session"), "data", "person", tenant, vecID, s.tenant, g); err != nil || string(pt) != "value of "+tenant {
		t.Errorf("%s: the tenant's value: %q, %v", when, pt, err)
	}
	if pt, err := open1(n.client("session"), "cookie", "cookie", "", "s1", s.cookie, nil); err != nil || string(pt) != "a cookie" {
		t.Errorf("%s: the boundary's value: %q, %v", when, pt, err)
	}
	kv := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	if pt, err := open1(n.client("kv"), "secret", "kv-version", "", kvOne, s.kv, kv); err != nil || string(pt) != "v" {
		t.Errorf("%s: the KV store's value: %q, %v", when, pt, err)
	}
}

func checkOf(t *testing.T, n *node) (string, error) {
	t.Helper()
	var out bytes.Buffer
	n.srv.cfg.Out, n.srv.cfg.CheckWraps = &out, true
	err := n.srv.Check(context.Background())
	return out.String(), err
}

func runPass(t *testing.T, n *node) {
	t.Helper()
	if err := n.srv.Rewrap(context.Background()); err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
}

// A recovery pair that is listed after the first keys were made: the pass adds its wraps, the check counts them, and a node
// that starts anew opens every value from its own.
func TestANodeAndARecoveryPair(t *testing.T) {
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	before := sealThree(t, a, "acme")
	recovery := recoveryPair(t)
	e.putPairs([]*wrap.PairPrivate{recovery}, a)
	mine, theirs := a.srv.pairLabel, recovery.Public().Label()

	out, err := checkOf(t, a)
	// Four keys: of the tenant, of the cookie boundary, of the KV store and the one that seals grants.
	if err == nil || !strings.Contains(out, "data keys without a wrap for a listed recipient: 4\n") {
		t.Errorf("check before the pass: %v\n%s", err, out)
	}
	runPass(t, a)
	forms := e.forms()
	if len(forms) != 4 {
		t.Fatalf("%d keys", len(forms))
	}
	for ref, f := range forms {
		if len(f) != 2 || f[mine] != wrap.PairForm || f[theirs] != wrap.PairForm {
			t.Fatalf("%+v: %v", ref, f)
		}
	}
	keys := e.opened(a, recovery)
	if len(keys) != 4 {
		t.Fatalf("the recovery pair opens %d of 4 keys", len(keys))
	}
	for ref, k := range e.opened(a, a.srv.pair) {
		if keys[ref] != k {
			t.Fatalf("%+v: the two wraps hold different keys", ref)
		}
	}
	out, err = checkOf(t, a)
	for _, want := range []string{
		"wrapping key id: " + a.srv.wrappingID + "\n", "pair label: " + mine + "\n", "pair listed: true\n", "recipients listed: 2\n",
		"recovery recipients: 1\n", "recovery recipient id: " + theirs + "\n", "data keys without a wrap for a listed recipient: 0\n",
		"wraps of a form that this release does not open: 0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check does not say %q:\n%s", want, out)
		}
	}
	if err != nil {
		t.Errorf("check after the pass: %v", err)
	}

	b := a.restarted()
	openThree(t, b, "acme", before, "from the wraps")
	// A new key is made with a wrap for each of them.
	sealThree(t, b, "globex")
	for ref, f := range e.forms() {
		if len(f) != 2 || f[mine] != wrap.PairForm || f[theirs] != wrap.PairForm {
			t.Fatalf("%+v: %v", ref, f)
		}
	}
	if _, err := b.rotate("team", 0); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if f := e.forms()[keyRef{purpose: "secret", generation: 2, store: "team"}]; len(f) != 2 || f[mine] != wrap.PairForm {
		t.Fatalf("the new generation: %v", f)
	}
	for _, ev := range b.audit.all() {
		if ev.Action == ActionWrapWrite && ev.Fields["recipient"] != mine && ev.Fields["recipient"] != theirs {
			t.Errorf("a wrap's fact names %v", ev.Fields["recipient"])
		}
	}
}

// The wraps that an older release left beside those for pairs do no harm: key@ opens none, copies none and deletes none, also
// with remove_unlisted_wraps, says once that they are there, and the check counts them on a line of their own and passes.
//
// verifies: REQ-KEYS-304, REQ-KEYS-305
func TestOlderWrapsBesidePairWrapsAreLeftAlone(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	values := sealThree(t, a, "acme")
	older := map[string]string{}
	for ref := range e.forms() {
		w := olderWrap(t, a, ref)
		e.setWrap(ref, w)
		older[ref.tenant+"|data-key-wrap|"+storedID(ref, w)] = string(mustMarshal(w))
	}
	recovery := recoveryPair(t)
	e.putPairs([]*wrap.PairPrivate{recovery}, a)
	e.putPlan(removing(e.plan))
	again := a.restarted()
	for range 3 {
		runPass(t, again)
		e.clock.advance(DefaultRewrapWalkEvery)
	}
	have := e.wraps()
	for at, w := range older {
		if have[at] != w {
			t.Errorf("the older wrap at %s was changed or deleted", at)
		}
	}
	if len(older) != 4 || len(have) != 3*len(older) {
		t.Errorf("%d wraps, want %d older ones and two for pairs of each key", len(have), len(older))
	}
	openThree(t, again, "acme", values, "beside the older wraps")
	if got := len(e.opened(again, recovery)); got != 4 {
		t.Errorf("the recovery pair opens %d of 4 keys", got)
	}
	out, err := checkOf(t, again)
	if err != nil || !strings.Contains(out, "wraps of a form that this release does not open: 4\n") ||
		!strings.Contains(out, "data keys without a wrap for a listed recipient: 0\n") || !strings.Contains(out, "wraps for or by unlisted pairs: 0\n") {
		t.Errorf("check: %v\n%s", err, out)
	}
	if n := strings.Count(logs.String(), "data key wraps of a form that this release does not open"); n != 1 {
		t.Errorf("the log says %d times that older wraps are there, want once", n)
	}
	if got := again.refusals(); len(got) != 0 {
		t.Errorf("facts of refusals: %+v", got)
	}
}

// A data key that has only wraps of the older form is lost to this release, and nothing pretends otherwise: every use is
// refused, no second key of the name is made, the start and the passes go on for the other keys, and the check fails.
//
// verifies: REQ-KEYS-304, REQ-KEYS-305
func TestADataKeyWithOnlyOlderWrapsIsRefusedAndNotMadeAgain(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	a := e.startedNode(nodeOpts{})
	values := sealThree(t, a, "acme")
	lost := map[keyRef]bool{acme: true, {purpose: "cookie", generation: 1}: true, {purpose: secretPurpose, generation: 1, store: "team"}: true}
	e.drop(func(s storedWrap) bool { return lost[s.ref] })
	for ref := range lost {
		e.setWrap(ref, olderWrap(t, a, ref))
	}
	// A recipient that every key lacks, so that the pass has work, and the switch, so that it could delete.
	recovery := recoveryPair(t)
	e.putPairs([]*wrap.PairPrivate{recovery}, a)
	e.putPlan(removing(e.plan))
	n := a.restarted() // it starts

	ecdhs, before := n.driver.ecdhs.Load(), e.wraps()
	g := n.grant("session", []string{"acme", "globex"}, sealOpen, time.Minute)
	kv := n.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	for _, c := range []struct {
		what string
		call func() error
	}{
		{"open for the tenant", func() error {
			_, err := open1(n.client("session"), "data", "person", "acme", vecID, values.tenant, g)
			return err
		}},
		{"seal for the tenant", func() error {
			_, err := seal1(n.client("session"), "data", "person", "acme", vecID, []byte("x"), g)
			return err
		}},
		{"open for the boundary", func() error {
			_, err := open1(n.client("session"), "cookie", "cookie", "", "s1", values.cookie, nil)
			return err
		}},
		{"seal for the boundary", func() error {
			_, err := seal1(n.client("session"), "cookie", "cookie", "", "s2", []byte("x"), nil)
			return err
		}},
		{"open for the KV store", func() error {
			_, err := open1(n.client("kv"), "secret", "kv-version", "", kvOne, values.kv, kv)
			return err
		}},
		{"seal for the KV store", func() error {
			_, err := seal1(n.client("kv"), "secret", "kv-version", "", kvOne, []byte("x"), kv)
			return err
		}},
	} {
		wantRefusalNamed(t, c.what, c.call(), connect.CodeUnavailable, reasonWrap)
	}
	// The key that seals grants still has its wrap for this node, which is opened once.
	if got := n.driver.ecdhs.Load() - ecdhs; got > 2 {
		t.Errorf("%d key agreements, want none for an older wrap", got)
	}
	for at, w := range e.wraps() {
		if before[at] != w {
			t.Errorf("a wrap was written at %s", at)
		}
	}

	// Another key goes on: it is made, and the pass gives it what it lacks.
	if _, err := seal1(n.client("session"), "data", "person", "globex", vecID, []byte("x"), g); err != nil {
		t.Fatalf("another tenant: %v", err)
	}
	for range 2 {
		runPass(t, n)
	}
	for ref, f := range e.forms() {
		switch {
		case lost[ref]:
			if form, ok := f[n.srv.recipient]; len(f) != 1 || !ok || form != "" {
				t.Errorf("%+v: %v, want its older wrap alone", ref, f)
			}
		case len(f) != 2 || f[n.srv.pairLabel] != wrap.PairForm || f[recovery.Public().Label()] != wrap.PairForm:
			t.Errorf("%+v: %v, want two wraps for pairs", ref, f)
		}
	}

	out, err := checkOf(t, n)
	if err == nil || !strings.Contains(err.Error(), "3 data keys have no wrap that this release opens: open them with the release that made their wraps") ||
		!strings.Contains(out, "data keys without a wrap for a listed recipient: 3\n") || !strings.Contains(out, "wraps of a form that this release does not open: 3\n") {
		t.Errorf("check: %v\n%s", err, out)
	}
	if got := strings.Count(logs.String(), "data key wraps of a form that this release does not open"); got != 1 {
		t.Errorf("the log says %d times that older wraps are there, want once", got)
	}
}

func TestTwoNodesAndARecoveryPair(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	recovery := recoveryPair(t)
	e.putPairs([]*wrap.PairPrivate{recovery}, a, b)

	fromA, fromB := sealThree(t, a, "acme"), sealThree(t, b, "globex")
	openThree(t, b, "acme", fromA, "made by the other node")
	g := a.grant("session", []string{"globex"}, sealOpen, time.Minute)
	if _, err := open1(a.client("session"), "data", "person", "globex", vecID, fromB.tenant, g); err != nil {
		t.Errorf("made by the second node: %v", err)
	}
	keys := e.opened(a, recovery)
	// Five keys: two of tenants, and the three that both nodes use.
	if len(keys) != 5 || len(e.stored()) != 15 {
		t.Fatalf("the recovery pair opens %d of 5 keys, %d wraps", len(keys), len(e.stored()))
	}
	for _, n := range []*node{a, b} {
		for ref, k := range e.opened(n, n.srv.pair) {
			if keys[ref] != k {
				t.Fatalf("%+v: two wraps hold different keys", ref)
			}
		}
	}

	// A correct plan gives no certificate that is not listed: the nodes' certificates are compared by their P-384 halves.
	runPass(t, a)
	evil := newOutsider(t)
	if strings.Contains(logs.String(), "certificate-not-listed") {
		t.Fatal("a certificate of a node of the plan is reported")
	}
	// One that the plan does not hold is reported, and gets nothing.
	e.inject(evil)
	runPass(t, a)
	if !strings.Contains(logs.String(), "certificate-not-listed") || e.wrapRecipients()[evil.label] != 0 {
		t.Error("a certificate of the store was not reported, or was used")
	}

	// One write that fails leaves no wrap for a part of the recipients.
	before := len(e.stored())
	e.store.mu.Lock()
	e.store.failWrites = true
	e.store.mu.Unlock()
	g = a.grant("session", []string{"initech"}, sealOpen, time.Minute)
	_, err := seal1(a.client("session"), "data", "person", "initech", vecID, []byte("v"), g)
	wantRefusal(t, err, connect.CodeUnavailable, reasonStore)
	third := recoveryPair(t)
	e.putPairs([]*wrap.PairPrivate{recovery, third}, a, b)
	if err := a.srv.Rewrap(context.Background()); err == nil {
		t.Error("a pass whose writes fail has no error")
	}
	if len(e.stored()) != before || e.wrapRecipients()[third.Public().Label()] != 0 {
		t.Fatalf("%d wraps, before %d", len(e.stored()), before)
	}
}

// A key leaves the cache when no wrap that this node opens is left: an older wrap does not keep it there.
func TestErasureDropsTheKeyFromTheCache(t *testing.T) {
	for name, c := range map[string]struct{ older, pair bool }{
		"the wrap is there": {pair: true}, "the wrap is gone": {}, "only an older wrap is left": {older: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			sealThree(t, a, "acme")
			if !c.pair {
				e.drop(func(s storedWrap) bool { return s.ref == acme })
			}
			if c.older {
				e.setWrap(acme, olderWrap(t, a, acme))
			}
			if a.srv.cache.get(acme) == nil {
				t.Fatal("the key is not in the cache")
			}
			runPass(t, a)
			if got := a.srv.cache.get(acme) != nil; got != c.pair {
				t.Fatalf("in the cache: %v", got)
			}
		})
	}
}

func TestALostPairFile(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	e.putPairs(nil, a, b)
	values := sealThree(t, a, "acme")
	runPass(t, b) // the other node has a wrap of its own of each key, and does not depend on this one
	lost := a.srv.pairLabel
	a.stop()
	if err := os.Remove(pairPath(a)); err != nil {
		t.Fatal(err)
	}

	// The card is kept: the node starts with a new pair, which the plan does not list.
	again := a.restarted()
	fresh := again.srv.pairLabel
	if fresh == lost {
		t.Fatal("the same pair")
	}
	if got := logs.String(); !strings.Contains(got, "planned_pair_label="+lost) || !strings.Contains(got, "pair_label="+fresh) {
		t.Errorf("no warning with both labels:\n%s", got)
	}
	// It opens no pair wrap, and makes no data key.
	if _, err := open1(again.client("session"), "cookie", "cookie", "", "s1", values.cookie, nil); err == nil {
		t.Error("a pair wrap was opened without its pair")
	}
	_, err := again.rotate("team", 0)
	wantRefusal(t, err, connect.CodeFailedPrecondition, reasonRecipient)
	out, _ := checkOf(t, again)
	for _, want := range []string{"pair label: " + fresh + "\n", "pair listed: false\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("check does not say %q:\n%s", want, out)
		}
	}

	// The new pair is listed, and the other node gives it its wraps.
	e.putPairs(nil, again, b)
	runPass(t, b)
	openThree(t, again, "acme", values, "with the new pair")
}

// A key that another node makes between this node's read of its own wrap and the listing is opened, and not made twice.
func TestAKeyMadeBetweenTheReadAndTheListing(t *testing.T) {
	e := newTestEnv(t, "development")
	a, b := e.startedNode(nodeOpts{name: "node-1"}), e.startedNode(nodeOpts{name: "node-2"})
	var ran, racing atomic.Bool
	var theirs []byte
	e.store.mu.Lock()
	e.store.beforeList = func(kind string) bool {
		if kind != "data-key-wrap" || racing.Swap(true) {
			return false
		}
		theirs = e.cookieEnvelope(a, "theirs")
		ran.Store(true)
		return true
	}
	e.store.mu.Unlock()
	e.cookieEnvelope(b, "s1")
	if !ran.Load() {
		t.Fatal("nothing was made between the read and the listing")
	}
	if _, err := open1(b.client("session"), "cookie", "cookie", "", "theirs", theirs, nil); err != nil {
		t.Error(err)
	}
}

// badDriver answers an ECDH with a secret of another length than P-384 gives, once it is told to.
type badDriver struct {
	keyv1alpha1connect.KeyStoreServiceClient
	short atomic.Bool
}

func (d *badDriver) Ecdh(ctx context.Context, req *connect.Request[keyv1alpha1.EcdhRequest]) (*connect.Response[keyv1alpha1.EcdhResponse], error) {
	res, err := d.KeyStoreServiceClient.Ecdh(ctx, req)
	if err == nil && d.short.Load() {
		res.Msg.SharedSecret = res.Msg.GetSharedSecret()[:47]
	}
	return res, err
}

func TestAKeyStoreThatFailsAPairWrap(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.newNode(nodeOpts{})
	bad := &badDriver{KeyStoreServiceClient: n.srv.driver}
	n.srv.driver = bad
	n.start()
	e.putPairs(nil, n)
	cookie := e.cookieEnvelope(n, "s1")
	open := func() error {
		n.srv.cache.wipeAll()
		_, err := open1(n.client("session"), "cookie", "cookie", "", "s1", cookie, nil)
		return err
	}
	if err := open(); err != nil {
		t.Fatal(err)
	}
	n.driver.mu.Lock()
	n.driver.locked = true // silent: it refuses
	n.driver.mu.Unlock()
	wantRefusal(t, open(), connect.CodeUnavailable, reasonDriver)
	n.driver.mu.Lock()
	n.driver.locked = false
	n.driver.mu.Unlock()
	bad.short.Store(true)
	wantRefusal(t, open(), connect.CodeUnavailable, reasonDriver)
	bad.short.Store(false)
	// The limit holds for the read of the wrap too, which a busy machine makes slow: only the driver may run out of it.
	n.srv.openTimeoutOverride = time.Second
	n.driver.ecdhHold.Store(int64(3 * time.Second))
	wantRefusal(t, open(), connect.CodeUnavailable, reasonDriver)
	n.driver.ecdhHold.Store(0)
	n.srv.openTimeoutOverride = 0
	if err := open(); err != nil {
		t.Fatal(err)
	}

	// A wrap that was changed is told apart from a key store that does not answer.
	ref := keyRef{purpose: "cookie", generation: 1}
	w := ownWrapOf(t, e, "", "cookie", n.srv.pairLabel)
	w.WrappedKey[0] ^= 1
	if _, err := n.srv.unwrap(context.Background(), ref, n.srv.pairLabel, n.srv.pair.Public(), w); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Errorf("a changed wrap: %v", err)
	}
}

// The revocation of the label of this node's own pair stops its PIN release, whether the plan lists that pair or not.
func TestARevocationOfTheOwnPairStopsTheNode(t *testing.T) {
	e, bs := boards(t, []string{"board-a", "board-b"}, nil)
	plan, labels := asPairPlan(t, e.plan)
	e.putPlan(plan)
	own := bs[1].n.srv.pairLabel
	if own == "" || own == labels["board-b"] {
		t.Fatalf("own pair %q, planned %q", own, labels["board-b"])
	}
	if why, err := bs[1].n.srv.selfRevoked(context.Background(), nil); err != nil || why != "" {
		t.Fatalf("before the revocation: %q, %v", why, err)
	}
	e.revoke(targetRecipient, own)
	if why, err := bs[1].n.srv.selfRevoked(context.Background(), nil); err != nil || why != "self-revoked" {
		t.Errorf("%q, %v, want self-revoked", why, err)
	}
}

// The seed of the ML-KEM half is in its file and nowhere else: not in a log, an audit fact, the check's output, the store,
// what crosses to the driver or an error.
func TestTheSeedOfAPairIsSaidNowhere(t *testing.T) {
	logs := captureLog(t)
	e := newTestEnv(t, "development")
	n, spy := e.spiedNode("node-1")
	e.putPairs([]*wrap.PairPrivate{recoveryPair(t)}, n)
	values := sealThree(t, n, "acme")
	runPass(t, n)
	again := n.restarted()
	openThree(t, again, "acme", values, "again")
	out, err := checkOf(t, again)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.Split(string(readFileT(t, pairPath(n))), "\n")[2])
	if err != nil || len(seed) != wrap.PairSeedSize {
		t.Fatalf("%d bytes, %v", len(seed), err)
	}
	sinks := map[string][]byte{
		"logs":        []byte(logs.String()),
		"check":       []byte(out),
		"store":       storeBytes(e),
		"audit":       auditBytes(t, n),
		"audit again": auditBytes(t, again),
		"driver":      trafficBytes(spy),
	}
	for name, data := range sinks {
		if len(data) == 0 {
			t.Fatalf("%s is empty: a sweep over nothing proves nothing", name)
		}
	}
	if hits := scan(sinks, seed); len(hits) != 0 {
		t.Errorf("the seed is in %v", hits)
	}
	// Each half of the seed too.
	for _, half := range [][]byte{seed[:32], seed[32:]} {
		if hits := scan(sinks, half); len(hits) != 0 {
			t.Errorf("half of the seed is in %v", hits)
		}
	}
	starts := 0
	for _, ev := range slices.Concat(n.audit.all(), again.audit.all()) {
		if ev.Action == ActionStart {
			starts++
			if ev.Fields["pair"] != again.srv.pairLabel {
				t.Errorf("the start's fact names the pair %v", ev.Fields["pair"])
			}
		}
	}
	if starts != 2 || !strings.Contains(logs.String(), "pair_label="+again.srv.pairLabel) {
		t.Errorf("%d start facts, or the ready line does not name the pair", starts)
	}
}
