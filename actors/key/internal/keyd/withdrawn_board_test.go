//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// revokeAnyway delivers a declaration with the flag that lets data keys go.
func (n *node) revokeAnyway(t *testing.T, doc []byte) {
	t.Helper()
	if _, err := n.admin().Revoke(context.Background(), connect.NewRequest(&keyv2alpha1.RevokeRequest{Declaration: doc, EvenIfKeysAreLost: true})); err != nil {
		t.Fatalf("the withdrawal: %v", err)
	}
}

// describeAfter asks about a node and waits for a walk.
func (n *node) describeAfter(t *testing.T, name string, seconds uint32) *keyv2alpha1.DescribeNodeResponse {
	t.Helper()
	res, err := n.admin().DescribeNode(context.Background(), connect.NewRequest(&keyv2alpha1.DescribeNodeRequest{Node: name, WaitSeconds: seconds}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

func (n *node) lock(locked bool) {
	n.driver.mu.Lock()
	defer n.driver.mu.Unlock()
	n.driver.locked = locked
}

// made says whether the store has a wrap of a data key by one node for a recipient.
func (e *testEnv) made(ref keyRef, recipient, maker string) bool {
	return slices.ContainsFunc(e.stored(), func(s storedWrap) bool {
		return s.ref == ref && s.w.GetRecipient() == recipient && s.w.GetMaker() == maker
	})
}

// The store has a withdrawal of the healthy boards that nobody declared. That stops neither the command nor the document of the config
// source, and the answer about the stolen board names those that only the store says are withdrawn.
//
// verifies: REQ-KEYS-349, REQ-KEYS-351
func TestAnUndeclaredItemStopsNoWithdrawal(t *testing.T) {
	for _, by := range []string{"the command", "the document of the source"} {
		for _, boards := range []int{2, 3} {
			t.Run(fmt.Sprintf("%s, %d boards", by, boards), func(t *testing.T) {
				m := newThreeNodes(t)
				undeclared := []*node{m.a}
				if boards == 2 {
					m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a, m.c)
				} else {
					undeclared = append(undeclared, m.b)
				}
				for _, n := range undeclared {
					m.e.revoke(targetRecipient, n.srv.pairLabel)
				}
				d, err := m.a.describe(m.gone)
				if err != nil || len(d.GetLeft()) != boards-1 || len(d.GetOnlyStored()) != boards-1 {
					t.Fatalf("DescribeNode: left %v, only stored %v, %v", d.GetLeft(), d.GetOnlyStored(), err)
				}
				if by == "the command" {
					m.revoke(t, m.a)
				} else {
					m.e.putSource(declarationFile, withdrawal([]string{m.gone}))
					if err := m.a.reload(); err != nil {
						t.Fatal(err)
					}
				}
				if !m.a.srv.declarations.withdrew(m.gone) {
					t.Error("the stolen board is not withdrawn")
				}
			})
		}
	}
}

// The recipients of a document of the config source are refused: its signing keys are taken all the same, once, and the refusal is
// reported once. When the reason is gone the recipients are taken too.
//
// verifies: REQ-KEYS-357
func TestTheKeysOfADocumentWhoseRecipientsAreRefusedAreTaken(t *testing.T) {
	for reason, recipients := range map[string]func(m threeNodes) []string{
		reasonLastBoard:         func(m threeNodes) []string { return []string{m.a.srv.pairLabel, m.gone} },
		reasonRecoveryRecipient: func(m threeNodes) []string { return []string{m.gone, m.recovery.Public().Label()} },
	} {
		t.Run(reason, func(t *testing.T) {
			m := newThreeNodes(t)
			m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a, m.c)
			kid := m.c.srv.keys["audit-log"].keyID
			m.e.putSource(declarationFile, append(withdrawal(recipients(m), kid), "allow_unknown: true\n"...))
			for range 3 {
				if err := m.a.reload(); err == nil || !strings.Contains(err.Error(), reason) {
					t.Fatalf("the reload: %v, want %s", err, reason)
				}
			}
			if d := &m.a.srv.declarations; !d.isSticky(kid) || d.withdrew(m.gone) || len(d.stickyMap()) != 1 {
				t.Errorf("the sticky set is %v, want the signing key alone", d.stickyMap())
			}
			if items := m.e.revocationItems(); len(items) != 1 || items[revocationID(targetKid, kid)] == nil {
				t.Errorf("the items are %v", items)
			}
			refusals := slices.DeleteFunc(m.a.facts(ActionRefuse), func(ev Event) bool { return ev.Fields["op"] != "revocation-list" })
			if len(refusals) != 1 || len(m.a.facts(ActionRevoke)) != 1 {
				t.Errorf("%d refusals and %d revocations are in the audit log, want one of each", len(refusals), len(m.a.facts(ActionRevoke)))
			}
			validateAudit(t, m.a.audit.all())
			if reason != reasonLastBoard {
				return
			}
			m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.a, m.b, m.c)
			if err := m.a.reload(); err != nil || !m.a.srv.declarations.withdrew(m.gone) {
				t.Errorf("with a board that is left: withdrawn %t, %v", m.a.srv.declarations.withdrew(m.gone), err)
			}
		})
	}
}

// What is lost with a board: a data key that no recipient that is left could open. One that only the stolen board holds counts, also when
// nobody else has a wrap at all. One that another board holds does not, although a third has only the stolen board's wrap.
//
// verifies: REQ-KEYS-349
func TestWhichKeysAreCountedAsLost(t *testing.T) {
	m := newThreeNodes(t)
	m.e.putPairs(nil, m.c)
	if _, err := m.c.use(acme); err != nil {
		t.Fatal(err)
	}
	m.e.putPairs(nil, m.a, m.b, m.c) // a and b join, and c has not wrapped for them yet
	held := keyRef{tenant: "held", purpose: "data", generation: 1}
	if _, err := m.b.use(held); err != nil {
		t.Fatal(err)
	}
	key, err := m.c.use(held)
	if err != nil {
		t.Fatal(err)
	}
	m.e.drop(func(s storedWrap) bool { return s.ref == held && s.w.GetRecipient() == m.a.srv.pairLabel })
	m.e.setWrap(held, sealedBy(t, m.a, held, m.c.srv.pair, key))

	d, err := m.a.describe(m.gone)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{keyItemID(acme) + " of the tenant acme"}; d.GetKeysLost() != 1 || !slices.Equal(d.GetLost(), want) || !d.GetMayFall() {
		t.Errorf("the keys that would be lost = %d %v, want %v, and that the number may fall", d.GetKeysLost(), d.GetLost(), want)
	}
	_, err = m.a.revoke(withdrawal([]string{m.gone}))
	m.a.refusedAdmin(t, err, connect.CodeFailedPrecondition, reasonKeysLost, "recipients")
}

// The stolen board made the key of a tenant that this board has not used, and its last walk just ended: the next is an hour away. The
// question about the board starts one at once and waits for it.
//
// verifies: REQ-KEYS-356
func TestAQuestionAboutANodeWaitsForAWalk(t *testing.T) {
	idle := keyRef{tenant: "globex", purpose: "data", generation: 1}
	setUp := func(t *testing.T) threeNodes {
		m := newThreeNodes(t)
		m.settle(t)
		m.e.clock.advance(time.Minute)
		if _, err := m.c.use(idle); err != nil {
			t.Fatal(err)
		}
		runPass(t, m.a)
		if d := m.a.describeAfter(t, m.gone, 0); d.GetKeysLost() != 1 || !d.GetMayFall() {
			t.Fatalf("without a walk: %d keys, may fall %t", d.GetKeysLost(), d.GetMayFall())
		}
		return m
	}
	t.Run("it ends", func(t *testing.T) {
		m := setUp(t)
		if d := m.a.describeAfter(t, m.gone, 60); d.GetKeysLost() != 0 || d.GetMayFall() {
			t.Errorf("after the walk: %d keys, may fall %t", d.GetKeysLost(), d.GetMayFall())
		}
		if !m.e.made(idle, m.a.srv.pairLabel, m.a.srv.pairLabel) {
			t.Error("this node made no wrap of its own")
		}
		m.revoke(t, m.a)
	})
	t.Run("the key store does not answer", func(t *testing.T) {
		m := setUp(t)
		m.a.lock(true)
		if d := m.a.describeAfter(t, m.gone, 1); d.GetKeysLost() != 1 || !d.GetMayFall() {
			t.Errorf("with a locked card: %d keys, may fall %t", d.GetKeysLost(), d.GetMayFall())
		}
		// The passes that come anyway go on with the walk.
		m.a.lock(false)
		runPass(t, m.a)
		runPass(t, m.a)
		if d := m.a.describeAfter(t, m.gone, 0); d.GetKeysLost() != 0 {
			t.Errorf("after the next passes: %d keys", d.GetKeysLost())
		}
	})
	t.Run("a pass is at work", func(t *testing.T) {
		m := setUp(t)
		m.a.srv.rewrapMu.Lock()
		defer m.a.srv.rewrapMu.Unlock()
		if d := m.a.describeAfter(t, m.gone, 1); d.GetKeysLost() != 1 || !d.GetMayFall() {
			t.Errorf("behind another pass: %d keys, may fall %t", d.GetKeysLost(), d.GetMayFall())
		}
	})
}

// After a restart a board looks again at the keys of many tenants of which it has its own wrap. The keys of which it has none come before
// them in the walk, also when their tenants come after: those are what a withdrawal would lose. The others are looked at too.
//
// verifies: REQ-KEYS-356
func TestTheKeysWithoutAnOwnWrapComeFirst(t *testing.T) {
	const settled = 12
	last := keyRef{tenant: "zz", purpose: "data", generation: 1}
	// The one that comes first does not open here: it uses opens of the pass all the same, and the walk goes on for the others.
	for _, spoiled := range []bool{false, true} {
		t.Run(fmt.Sprintf("spoiled %t", spoiled), func(t *testing.T) {
			m := newThreeNodes(t)
			for i := range settled {
				if _, err := m.a.use(keyRef{tenant: fmt.Sprintf("t-%03d", i), purpose: "data", generation: 1}); err != nil {
					t.Fatal(err)
				}
			}
			m.settle(t)
			m.a = m.a.restarted()
			// The server is at work: its passes read the limit and what they have looked at with this lock held.
			m.a.srv.rewrapMu.Lock()
			opens := 4
			if spoiled {
				opens = len(m.e.keysOfWraps(t)) - len(m.a.srv.checked) // enough for all the others
			}
			m.a.srv.cfg.RewrapOpens = opens
			m.a.srv.rewrapMu.Unlock()
			if _, err := m.c.use(last); err != nil {
				t.Fatal(err)
			}
			if d := m.a.describeAfter(t, m.gone, 0); d.GetKeysLost() != 1 {
				t.Fatalf("before the walk %d keys would be lost, want 1", d.GetKeysLost())
			}
			if spoiled {
				m.spoil(t, last, m.a.srv.pairLabel, m.gone)
			}
			_ = m.a.srv.Rewrap(context.Background()) // it says so when a key does not open
			if d := m.a.describeAfter(t, m.gone, 0); d.GetKeysLost() != 0 && !spoiled {
				t.Errorf("after one pass %d keys would be lost", d.GetKeysLost())
			}
			if !m.a.srv.walk.on {
				t.Error("the walk ended before it looked at the other keys")
			}
			for range 2 * (settled + len(m.e.keysOfWraps(t))) / opens {
				runPass(t, m.a)
			}
			if m.a.srv.walk.on {
				t.Error("the walk does not come to its end")
			}
		})
	}
}

// A board has a data key in use that has no wrap for it but the one of the stolen board. After the withdrawal it writes its own from the
// key that it holds, and opens after a restart what it sealed meanwhile.
//
// verifies: REQ-KEYS-355
func TestAKeyInUseIsSavedWhenItsMakerIsWithdrawn(t *testing.T) {
	for _, c := range []struct {
		ref  keyRef
		here bool // the board takes the declaration itself, and else learns of it from the store
	}{{acme, true}, {teamKey(1), true}, {acme, false}, {teamKey(1), false}} {
		ref := c.ref
		t.Run(fmt.Sprintf("%s, declared here %t", ref.purpose, c.here), func(t *testing.T) {
			m := newThreeNodes(t)
			want, err := m.c.use(ref)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.a.use(ref); err != nil {
				t.Fatal(err)
			}
			forGone := m.forGone(ref)
			if c.here {
				m.a.revokeAnyway(t, withdrawal([]string{m.gone})) // and no pass follows
			} else {
				m.b.revokeAnyway(t, withdrawal([]string{m.gone}))
				runPass(t, m.a)
			}
			if ref != acme {
				if g, err := sealTeam(t, m.a); err != nil || g != 1 {
					t.Errorf("a seal after the pass: generation %d, %v", g, err)
				}
			}
			for _, to := range m.labels(m.a, m.b) {
				if !m.e.made(ref, to, m.a.srv.pairLabel) {
					t.Errorf("no wrap for %s was made", to)
				}
			}
			if len(m.forGone(ref)) != len(forGone) {
				t.Error("the stolen board got a wrap")
			}
			for _, n := range []*node{m.a.restarted(), m.b} {
				if got, err := n.use(ref); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s: the same key %t, %v", n.srv.cfg.Node, bytes.Equal(got, want), err)
				}
			}
		})
	}
}

// The key in use cannot be saved, for the card does not answer. Nothing is sealed under it, of any kind: after a restart it would not open.
// What was sealed before opens as long as the key is held. When the card is back the key is saved, and serves again.
//
// verifies: REQ-KEYS-355
func TestNothingIsSealedUnderAKeyThatIsNotSaved(t *testing.T) {
	m := newThreeNodes(t)
	sealThree(t, m.c, "acme")
	grant := m.a.grant("session", []string{"acme"}, sealOpen, time.Minute)
	storeGrant := m.a.storeGrant("kv", []string{"team"}, sealOpen, time.Minute)
	seals := map[string]func() ([]byte, error){
		"a tenant's value": func() ([]byte, error) {
			return seal1(m.a.client("session"), "data", "person", "acme", vecID, []byte("v"), grant)
		},
		"the value of a store": func() ([]byte, error) {
			return seal1(m.a.client("kv"), "secret", "kv-version", "", kvOne, []byte("v"), storeGrant)
		},
		"a cookie": func() ([]byte, error) {
			return seal1(m.a.client("session"), "cookie", "cookie", "", "s1", []byte("v"), nil)
		},
		"a grant": func() ([]byte, error) {
			g := grantProto("session", []string{"acme"}, m.e.clock.now(), time.Minute)
			res, err := m.a.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
			if err != nil {
				return nil, err
			}
			return res.Msg.GetSealedGrant(), nil
		},
		"a MAC": func() ([]byte, error) {
			res, err := m.a.client("session").Mac(context.Background(), connect.NewRequest(&keyv2alpha1.MacRequest{Purpose: "mac", Label: "l", Input: []byte("x")}))
			if err != nil {
				return nil, err
			}
			return res.Msg.GetMac(), nil
		},
	}
	if _, err := m.c.use(keyRef{purpose: "mac", generation: sealGeneration}); err != nil {
		t.Fatal(err) // the others are made by sealThree
	}
	var before []byte
	for what, seal := range seals {
		env, err := seal()
		if err != nil {
			t.Fatalf("%s before the withdrawal: %v", what, err)
		}
		if what == "a tenant's value" {
			before = env
		}
	}
	m.a.lock(true)
	m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
	for _, when := range []string{"as soon as the board takes the withdrawal", "after a pass"} {
		for what, seal := range seals {
			_, err := seal()
			if reason, _ := refusal.Reason(err); connect.CodeOf(err) != connect.CodeUnavailable || reason != reasonWrap {
				t.Errorf("%s: %s with a key that is not saved: %v", when, what, err)
			}
		}
		_ = m.a.srv.Rewrap(context.Background()) // it stops at the first key that the card does not answer for
	}
	if pt, err := open1(m.a.client("session"), "data", "person", "acme", vecID, before, grant); err != nil || string(pt) != "v" {
		t.Errorf("what was sealed before: %q, %v", pt, err)
	}
	m.a.lock(false)
	runPass(t, m.a)
	sealedAfter := map[string][]byte{}
	for what, seal := range seals {
		env, err := seal()
		if err != nil {
			t.Errorf("%s with the card back: %v", what, err)
		}
		sealedAfter[what] = env
	}
	m.a = m.a.restarted()
	if pt, err := open1(m.a.client("session"), "data", "person", "acme", vecID, sealedAfter["a tenant's value"], sealedAfter["a grant"]); err != nil || string(pt) != "v" {
		t.Errorf("after a restart: %q, %v", pt, err)
	}
}

// A key in use that was erased meanwhile, or whose item names another key, is not written: neither comes back from a cache.
//
// verifies: REQ-KEYS-355
func TestOnlyTheKeyThatTheItemNamesIsSaved(t *testing.T) {
	for _, how := range []string{"erased", "another key"} {
		m := newThreeNodes(t)
		if _, err := m.c.use(acme); err != nil {
			t.Fatal(err)
		}
		if _, err := m.a.use(acme); err != nil {
			t.Fatal(err)
		}
		if how == "erased" {
			m.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() != m.a.srv.pairLabel })
			m.e.dropItem(keyItemID(acme), "acme")
		} else {
			m.e.change(t, acme, keyItemID(acme), func(w *keyv2alpha1.DataKeyWrap) { w.Check[0] ^= 1 })
		}
		before := len(m.e.wraps())
		m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
		_ = m.a.srv.Rewrap(context.Background())
		if len(m.e.wraps()) != before {
			t.Errorf("%s: a wrap was written", how)
		}
	}
}

// dropItem deletes the item of a data key itself.
func (e *testEnv) dropItem(id, tenant string) {
	e.t.Helper()
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	at := tenant + "|data-key-wrap|" + id
	if e.store.items[at] == nil {
		e.t.Fatalf("no item %s", at)
	}
	delete(e.store.items, at)
}

// The store has an undeclared withdrawal of a board whose restore is under way. The board writes nothing while the item is there, so the restore is
// not finished by it: the board still opens the wraps of the recovery pair when the item is gone.
//
// verifies: REQ-KEYS-332
func TestAnUndeclaredWithdrawalEndsNoRestore(t *testing.T) {
	r := newRestored(t)
	label := r.recovery.Public().Label()
	var kept []storedWrap
	for _, s := range r.e.stored() {
		kept = append(kept, s)
		forItself := proto.CloneOf(s.w) // as a real restore leaves it too
		forItself.Recipient = label
		r.e.setWrap(s.ref, forItself)
	}
	// Somebody hides the wraps for the board as well, so that a walk finds none that is left to do.
	r.e.drop(func(s storedWrap) bool { return s.w.GetRecipient() == r.n.srv.pairLabel })
	r.e.revoke(targetRecipient, r.n.srv.pairLabel)
	r.n.setRestoreMaker(t, label)
	r.n = r.n.restarted()
	for range 3 {
		_ = r.n.srv.Rewrap(context.Background())
		r.e.clock.advance(DefaultRewrapWalkEvery + time.Minute)
	}
	if r.n.srv.restoreMaker() != label {
		t.Fatal("the restore ended while the board was withdrawn")
	}
	r.e.dropWithdrawal(r.n.srv.pairLabel)
	for _, s := range kept {
		r.e.setWrap(s.ref, s.w)
	}
	for range 3 {
		_ = r.n.srv.Rewrap(context.Background())
		r.e.clock.advance(DefaultRewrapWalkEvery + time.Minute)
	}
	openThree(t, r.n, "acme", r.values, "without the item")
}

// The document of the source was reviewed, so it withdraws the board although data keys are lost with it. The log says how many.
//
// verifies: REQ-KEYS-349
func TestTheSourceSaysHowManyKeysAreLost(t *testing.T) {
	m := newThreeNodes(t)
	if _, err := m.c.use(acme); err != nil {
		t.Fatal(err)
	}
	m.e.putSource(declarationFile, withdrawal([]string{m.gone}))
	logs := captureLog(t)
	if err := m.a.reload(); err != nil || !m.a.srv.declarations.withdrew(m.gone) {
		t.Fatalf("withdrawn %t, %v", m.a.srv.declarations.withdrew(m.gone), err)
	}
	if out := logs.String(); !strings.Contains(out, "data_keys=1") || !strings.Contains(out, "for_a_recovery_key=1") {
		t.Errorf("the log does not say the numbers:\n%s", out)
	}
}

// Of the data keys that would be lost, a restore can bring back those with a wrap for a recovery key of the plan. The stolen board can make
// a key without one, and a plan can list no recovery key.
//
// verifies: REQ-KEYS-349
func TestDescribeNodeTellsWhichLostKeysARestoreCanBringBack(t *testing.T) {
	stray := recoveryPair(t)
	forRecovery := func(m threeNodes, s storedWrap) bool { return s.w.GetRecipient() == m.recovery.Public().Label() }
	for _, c := range []struct {
		name        string
		change      func(m threeNodes)
		recoverable uint32
	}{
		{"as the node made them", func(threeNodes) {}, 2},
		{"one has no wrap for the recovery key", func(m threeNodes) {
			m.e.drop(func(s storedWrap) bool { return s.ref == acme && forRecovery(m, s) })
		}, 1},
		{"one has it from a pair that the plan does not list", func(m threeNodes) {
			m.e.drop(func(s storedWrap) bool { return s.ref == acme && forRecovery(m, s) })
			w := sealedBy(t, m.a, acme, stray, make([]byte, wrap.DataKeyLen))
			w.Recipient = m.recovery.Public().Label()
			m.e.setWrap(acme, w)
		}, 1},
		{"no recovery key in the plan", func(m threeNodes) { m.e.putPairs(nil, m.a, m.b, m.c) }, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newThreeNodes(t)
			for _, ref := range []keyRef{acme, {tenant: "globex", purpose: "data", generation: 1}} {
				if _, err := m.c.use(ref); err != nil {
					t.Fatal(err)
				}
			}
			c.change(m)
			d, err := m.a.describe(m.gone)
			if err != nil || d.GetKeysLost() != 2 || d.GetKeysRecoverable() != c.recoverable {
				t.Errorf("%d keys lost, %d with a wrap for the recovery key, %v; want 2 and %d", d.GetKeysLost(), d.GetKeysRecoverable(), err, c.recoverable)
			}
		})
	}
}

// A store that does not list the data keys is not the same as one that holds none to be lost: the answer says that nothing was counted,
// for every listing that the count makes, and the withdrawal itself is refused unless the caller accepts that.
//
// verifies: REQ-KEYS-365
func TestDescribeNodeSaysThatTheKeysCouldNotBeCounted(t *testing.T) {
	for name, fail := range map[string]func(f *fakeStore){
		"the tenants": func(f *fakeStore) { f.failTenants = true },
		"the wraps":   func(f *fakeStore) { f.failKind = "data-key-wrap" },
	} {
		t.Run(name, func(t *testing.T) {
			m := newThreeNodes(t)
			m.settle(t)
			fail(m.e.store)
			for _, wait := range []uint32{0, 1} {
				d := m.a.describeAfter(t, m.gone, wait)
				if !d.GetKeysUncounted() || d.GetKeysLost() != 0 || d.GetMayFall() || d.GetRecipient() != m.gone {
					t.Fatalf("wait %d: DescribeNode = %v", wait, d)
				}
			}
			_, err := m.a.revoke(withdrawal([]string{m.gone}))
			wantRefusal(t, err, connect.CodeUnavailable, reasonStore)
			m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
			m.e.store.failTenants, m.e.store.failKind = false, ""
			if d := m.a.describeAfter(t, m.gone, 0); d.GetKeysUncounted() {
				t.Fatalf("DescribeNode with the store back = %v", d)
			}
		})
	}
}
