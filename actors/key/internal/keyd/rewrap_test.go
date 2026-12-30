//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// idleTenants is an installation whose data keys of two tenants were made before key@ restarted, so that the key@
// that runs has used neither: what a rewrap pass knows about them is what the store lists.
type idleTenants struct {
	e    *testEnv
	node *node
	envs map[string][]byte // a sealed value of each tenant
}

func newIdleTenants(t *testing.T, o nodeOpts) idleTenants {
	t.Helper()
	e := newTestEnv(t, "development")
	o.name = "node-1"
	a := e.startedNode(o)
	out := idleTenants{e: e, envs: map[string][]byte{}}
	grant := a.grant("session", []string{"acme", "globex"}, []string{"seal", "open"}, time.Minute)
	for _, tenant := range []string{"acme", "globex"} {
		env, err := seal1(a.client("session"), "data", "person", tenant, vecID, []byte("value of "+tenant), grant)
		if err != nil {
			t.Fatal(err)
		}
		out.envs[tenant] = env
	}
	a.stop()
	o.driver, o.stateDir = a.driver, a.srv.cfg.StateDir
	out.node = e.startedNode(o)
	return out
}

func (i idleTenants) rewrap(t *testing.T) {
	t.Helper()
	if err := i.node.srv.Rewrap(context.Background()); err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
}

// opens says that the holder of a new recipient's key opens the value of a tenant.
func (i idleTenants) opens(t *testing.T, o *wrap.PairPrivate, tenant string) {
	t.Helper()
	addr := envelope.Address{Boundary: testBoundary, Tenant: tenant, Kind: "person", ID: vecID}
	pt, err := envelope.Open(openAsHolder(t, i.e, o, tenant, "data"), i.envs[tenant], addr)
	if err != nil || string(pt) != "value of "+tenant {
		t.Errorf("%s does not open with the new recipient's key: %q, %v", tenant, pt, err)
	}
}

// check runs the check command and returns what it printed and its answer.
func (i idleTenants) check(t *testing.T, wraps bool) (string, error) {
	t.Helper()
	var out bytes.Buffer
	i.node.srv.cfg.Out, i.node.srv.cfg.CheckWraps = &out, wraps
	err := i.node.srv.Check(context.Background())
	return out.String(), err
}

// verifies: REQ-KEYS-052, REQ-KEYS-055
// A board and a recovery key that are listed after key@ started get a wrap of the data keys of tenants that nothing has
// used since: the board opens them through its key@, the recovery key from its wraps, and no sealed value and no wrap
// that was there changes.
func TestRewrapReachesATenantThatNothingUsed(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	before := i.e.wrapsSnapshot()
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	board := i.e.startedNode(nodeOpts{name: "node-3"})
	i.e.store.mu.Lock()
	i.e.store.tenantPage = 1 // the list of tenants is walked over its pages
	i.e.store.mu.Unlock()

	i.rewrap(t)

	for key, got := range i.e.keysOfWraps(t) {
		if len(got) != 3 || !got[recovery.Public().Label()] || !got[board.srv.pairLabel] {
			t.Errorf("%s has wraps for %v, want both boards and the recovery recipient", key, got)
		}
	}
	after := i.e.wrapsSnapshot()
	for id, w := range before {
		if !bytes.Equal(after[id], w) {
			t.Errorf("the wrap %s changed", id)
		}
	}
	grant := board.grant("session", []string{"acme", "globex"}, []string{"seal", "open"}, time.Minute)
	for tenant, env := range i.envs {
		pt, err := open1(board.client("session"), "data", "person", tenant, vecID, env, grant)
		if err != nil || string(pt) != "value of "+tenant {
			t.Errorf("the new board opens %s: %q, %v", tenant, pt, err)
		}
		i.opens(t, recovery, tenant)
	}
}

// verifies: REQ-KEYS-291
// A pass over a complete wrap set opens no data key and writes nothing.
func TestRewrapOfACompleteSetOpensNoKey(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	i.e.listRecovery(recoveryPair(t))
	i.rewrap(t)

	ecdhs, writes, wraps := i.node.driver.ecdhs.Load(), i.e.store.wrapWriteCount(), i.e.wrapsSnapshot()
	i.rewrap(t)
	i.rewrap(t)
	if got := i.node.driver.ecdhs.Load(); got != ecdhs {
		t.Errorf("a complete set cost %d unwraps", got-ecdhs)
	}
	if got := i.e.store.wrapWriteCount(); got != writes {
		t.Errorf("a complete set cost %d writes", got-writes)
	}
	if !maps.EqualFunc(wraps, i.e.wrapsSnapshot(), bytes.Equal) {
		t.Error("the wraps changed")
	}
}

// verifies: REQ-KEYS-290
// A tenant that is erased while a pass is at its key, after the pass listed its wraps, gets no wrap back: not from that
// pass and not from the next. The other tenant gets its wrap.
func TestRewrapDoesNotBringBackAnErasedTenant(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	erased := 0
	i.e.store.mu.Lock()
	i.e.store.beforeWrite = func(tenant string) bool {
		if tenant != "acme" {
			return false
		}
		erased = i.e.store.eraseWraps("acme")
		return true
	}
	i.e.store.mu.Unlock()

	i.rewrap(t)
	i.rewrap(t)

	if erased == 0 {
		t.Fatal("the pass did not come to the tenant")
	}
	for key := range i.e.keysOfWraps(t) {
		if strings.HasPrefix(key, "acme") {
			t.Errorf("%s has a wrap again", key)
		}
	}
	i.opens(t, recovery, "globex")
}

// A pass opens at most its number of keys, and the next one goes on after it, so that every tenant is reached.
//
// verifies: REQ-KEYS-291
func TestRewrapGoesOnAtTheNextPass(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{rewrapOpens: 1})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	keys := len(i.e.keysOfWraps(t))
	ecdhs := i.node.driver.ecdhs.Load()
	lacking := func() (n int) {
		for _, got := range i.e.keysOfWraps(t) {
			if !got[recovery.Public().Label()] {
				n++
			}
		}
		return n
	}
	// The pass of the start has no part here: it ran before the recovery key was listed.
	for pass := 1; pass <= keys; pass++ {
		i.rewrap(t)
		if got := lacking(); got != keys-pass {
			t.Fatalf("after pass %d, %d keys lack the wrap, want %d", pass, got, keys-pass)
		}
	}
	// Each is opened, with two agreements, and gets one wrap, with one.
	if got := i.node.driver.ecdhs.Load() - ecdhs; got != int64(3*keys) {
		t.Errorf("%d keys cost %d agreements", keys, got)
	}
}

// An interrupted pass is finished by the next one, and a key that does not open fails its tenant and no other.
func TestRewrapSurvivesAFailureAndAnInterruption(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)

	ctx, cancel := context.WithCancel(context.Background())
	i.e.store.mu.Lock()
	i.e.store.beforeWrite = func(string) bool { cancel(); return true }
	i.e.store.mu.Unlock()
	if err := i.node.srv.Rewrap(ctx); err == nil {
		t.Fatal("an interrupted pass said it was complete")
	}

	broken := ownWrapOf(t, i.e, "acme", "data", i.node.srv.pairLabel)
	good := broken.GetWrappedKey()
	broken.WrappedKey = append(bytes.Clone(good[:len(good)-1]), good[len(good)-1]^1)
	i.e.setWrap(acme, broken)
	// Should the interrupted pass have come as far as this tenant, its wrap goes, so that the broken key is met.
	i.e.store.mu.Lock()
	delete(i.e.store.items, "acme|data-key-wrap|"+wrapID(acme, recovery.Public().Label(), i.node.srv.pairLabel))
	i.e.store.mu.Unlock()

	err := i.node.srv.Rewrap(context.Background())
	if err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Fatalf("want the failure of the broken key, got %v", err)
	}
	i.opens(t, recovery, "globex")

	broken.WrappedKey = good
	i.e.setWrap(acme, broken)
	i.rewrap(t)
	i.opens(t, recovery, "acme")
}

// lacking is the number of data keys that have no wrap for the recipient.
func (i idleTenants) lacking(t *testing.T, o *wrap.PairPrivate) (n int) {
	t.Helper()
	for _, got := range i.e.keysOfWraps(t) {
		if !got[o.Public().Label()] {
			n++
		}
	}
	return n
}

// dropWrap deletes the wrap of a tenant's data key for a recipient, which leaves a key that a pass has to write to.
func (i idleTenants) dropWrap(tenant string, o *wrap.PairPrivate) {
	i.e.store.mu.Lock()
	defer i.e.store.mu.Unlock()
	delete(i.e.store.items, tenant+"|data-key-wrap|"+wrapID(acme, o.Public().Label(), i.node.srv.pairLabel))
}

// Every tenant is walked at the start, then only when the recipient list changes or an hour after the last walk; the
// passes in between visit the tenants that the process knows.
func TestRewrapWalksEveryTenantHourlyAndWhenTheListChanges(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	i.rewrap(t)

	i.dropWrap("globex", recovery) // acme is the default tenant, which every pass visits
	i.rewrap(t)
	i.e.clock.advance(DefaultRewrapWalkEvery - time.Second)
	i.rewrap(t)
	if got := i.lacking(t, recovery); got != 1 {
		t.Fatalf("within the hour a pass reached a tenant that nothing used: %d keys lack the wrap, want 1", got)
	}
	i.e.clock.advance(time.Second)
	i.rewrap(t)
	if got := i.lacking(t, recovery); got != 0 {
		t.Fatalf("after an hour %d keys lack the wrap", got)
	}

	second := recoveryPair(t)
	i.e.listRecovery(second) // the plan now lists a second recovery key
	i.rewrap(t)
	if got := i.lacking(t, second); got != 0 {
		t.Errorf("after a change of the list %d keys lack the wrap of the new recipient", got)
	}
}

// More keys that do not open than a pass opens do not hold up the rest: each is tried once in a walk, and the check
// counts them.
//
// verifies: REQ-KEYS-291
func TestRewrapKeysThatDoNotOpenDoNotHoldUpTheRest(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	whole := len(i.e.keysOfWraps(t))
	const broken = DefaultRewrapOpens + 1
	own := ownWrapOf(t, i.e, "acme", "data", i.node.srv.pairLabel)
	for gen := uint32(2); gen < 2+broken; gen++ {
		// A wrap that was moved to the address of another generation does not open there.
		w := proto.Clone(own).(*keyv2alpha1.DataKeyWrap)
		w.Generation = gen
		ref := keyRef{tenant: "acme", purpose: "data", generation: gen}
		i.e.setWrap(ref, w)
		i.e.setWrap(ref, keyItemFor(t, i.node.srv, ref, bytes.Repeat([]byte{1}, wrap.DataKeyLen)))
	}
	ecdhs := i.node.driver.ecdhs.Load()

	// The broken keys and the real ones together are more than one pass opens and fewer than two do.
	for range 2 {
		_ = i.node.srv.Rewrap(context.Background())
	}
	if got := i.lacking(t, recovery); got != broken {
		t.Fatalf("after two passes %d keys lack the wrap, want the %d that do not open", got, broken)
	}
	i.opens(t, recovery, "globex")
	i.rewrap(t)
	// A key that does not open costs the two agreements of one open; the others get a wrap too. Three more are the one trial of this
	// node's own pair in the walk.
	if got := i.node.driver.ecdhs.Load() - ecdhs; got != int64(3*whole+2*broken+3) {
		t.Errorf("%d keys cost %d agreements in three passes", whole+broken, got)
	}
	out, err := i.check(t, true)
	if err == nil || !strings.Contains(out, "data keys without a wrap for a listed recipient: "+fmtAny(broken)+"\n") {
		t.Errorf("the check does not count the keys that do not open: %q, %v", out, err)
	}
}

// A driver that does not answer (a locked card) is asked for one key a pass, and the keys get their wraps once it does,
// without the wait for the next walk.
func TestRewrapGoesOnAfterTheDriverIsBack(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	keys := len(i.e.keysOfWraps(t))
	lock := func(v bool) {
		i.node.driver.mu.Lock()
		defer i.node.driver.mu.Unlock()
		i.node.driver.locked = v
	}
	lock(true)
	err := i.node.srv.Rewrap(context.Background())
	if err == nil || strings.Count(err.Error(), "tenant ") != 1 {
		t.Fatalf("want one failure from a locked driver, got %v", err)
	}
	if got := i.lacking(t, recovery); got != keys {
		t.Fatalf("a locked driver left %d keys without the wrap, want %d", got, keys)
	}
	lock(false)
	i.rewrap(t)
	i.rewrap(t)
	if got := i.lacking(t, recovery); got != 0 {
		t.Errorf("%d keys lack the wrap after the driver is back", got)
	}
}

// When the tenants cannot be listed, the pass says so and still does the tenants it knows.
func TestRewrapWithoutTheListOfTenants(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	recovery := recoveryPair(t)
	i.e.listRecovery(recovery)
	i.e.store.mu.Lock()
	i.e.store.failTenants = true
	i.e.store.mu.Unlock()
	err := i.node.srv.Rewrap(context.Background())
	if err == nil || !strings.Contains(err.Error(), "tenants cannot be listed") {
		t.Fatalf("want the failure of the list, got %v", err)
	}
	for key, got := range i.e.keysOfWraps(t) {
		if strings.HasPrefix(key, "|") && !got[recovery.Public().Label()] {
			t.Errorf("the boundary's key %s was left out", key)
		}
	}
	if _, err := i.check(t, true); err == nil || !strings.Contains(err.Error(), "cannot be listed") {
		t.Errorf("the check passed without the list of tenants: %v", err)
	}
}

// verifies: REQ-KEYS-291
// The opens of a pass are apart by the gap, which leaves the card to the requests.
func TestRewrapPacesItsOpens(t *testing.T) {
	const gap = 50 * time.Millisecond
	i := newIdleTenants(t, nodeOpts{rewrapGap: gap})
	i.e.listRecovery(recoveryPair(t))
	keys := len(i.e.keysOfWraps(t))
	start := time.Now()
	i.rewrap(t)
	if took, least := time.Since(start), time.Duration(keys-1)*gap; took < least {
		t.Errorf("%d keys were opened in %s, want at least %s", keys, took, least)
	}
}

// verifies: REQ-KEYS-292
// `check --wraps` counts the data keys of every tenant that lack a wrap for a listed recipient, names no tenant, and
// fails while there is one. Without the flag the check says that it did not look.
func TestCheckCountsTheWrapsOfEveryTenant(t *testing.T) {
	i := newIdleTenants(t, nodeOpts{})
	keys := len(i.e.keysOfWraps(t))
	i.e.listRecovery(recoveryPair(t))

	out, err := i.check(t, true)
	if err == nil {
		t.Fatalf("the check passed with %d keys without the wrap:\n%s", keys, out)
	}
	for _, s := range []string{out, err.Error()} {
		if strings.Contains(s, "acme") || strings.Contains(s, "globex") {
			t.Errorf("the check names a tenant: %s", s)
		}
	}
	for _, line := range []string{
		"data keys: " + fmtAny(keys) + "\n", "data keys without a wrap for a listed recipient: " + fmtAny(keys) + "\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("check printed %q, without %q", out, line)
		}
	}

	out, err = i.check(t, false)
	if err != nil || !strings.Contains(out, "data key wraps: not looked at") {
		t.Errorf("the check without the flag: %q, %v", out, err)
	}

	i.rewrap(t)
	out, err = i.check(t, true)
	if err != nil || !strings.Contains(out, "data keys without a wrap for a listed recipient: 0\n") {
		t.Errorf("the check after the pass: %q, %v", out, err)
	}
}
