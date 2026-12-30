//go:build sluis_test

package keyd

// A restore for a new node: its data keys come as wraps by a recovery pair, which key@ opens only while the operator says so on the
// node itself, and never longer than it needs them.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
)

// sealedBy is a wrap of the key for the node by the pair.
func sealedBy(t *testing.T, n *node, ref keyRef, by *wrap.PairPrivate, key []byte) *keyv2alpha1.DataKeyWrap {
	t.Helper()
	w := wrapBy(t, n, ref, by, by.Public().Label(), wrap.PairForm, key)
	if err := n.srv.setCheck(ref, key, wrapItem{ID: storedID(ref, w), Wrap: w}); err != nil {
		t.Fatal(err)
	}
	return w
}

// While the wraps of one tenant cannot be listed, or a data key has no wrap for the node, or the plan does not list the pair, nobody
// knows that the node made every wrap itself: the file stays.
func TestTheRestoreDoesNotEndTooEarly(t *testing.T) {
	r := newRestored(t)
	r.n.setRestoreMaker(t, r.recovery.Public().Label())
	r.n = r.n.restarted()
	r.e.store.mu.Lock()
	r.e.store.failListOf = "acme"
	r.e.store.mu.Unlock()
	for range 4 {
		_ = r.n.srv.Rewrap(context.Background())
		r.e.clock.advance(DefaultRewrapWalkEvery)
	}
	if r.n.srv.restoreMaker() == "" {
		t.Fatal("the restore ended with a tenant that cannot be listed")
	}
	r.e.store.mu.Lock()
	r.e.store.failListOf = ""
	r.e.store.mu.Unlock()
	closed := keyRef{tenant: "acme", purpose: "data", generation: 7}
	r.e.setWrap(closed, keyItemFor(t, r.n.srv, closed, bytes.Repeat([]byte{1}, wrap.DataKeyLen)))
	w := sealedBy(t, r.n, closed, recoveryPair(t), bytes.Repeat([]byte{1}, wrap.DataKeyLen))
	r.e.setWrap(closed, w)
	for range 4 {
		_ = r.n.srv.Rewrap(context.Background())
		r.e.clock.advance(DefaultRewrapWalkEvery)
	}
	if r.n.srv.restoreMaker() == "" {
		t.Fatal("the restore ended with a data key that has no wrap for the node")
	}
	r.e.drop(func(s storedWrap) bool { return s.ref == closed })
	for range 2 {
		runPass(t, r.n)
		r.e.clock.advance(DefaultRewrapWalkEvery)
	}
	if r.n.srv.restoreMaker() != "" {
		t.Error("the restore did not end")
	}

	other := newRestored(t)
	other.n.setRestoreMaker(t, recoveryPair(t).Public().Label())
	other.n = other.n.restarted()
	for range 2 {
		_ = other.n.srv.Rewrap(context.Background())
		other.e.clock.advance(DefaultRewrapWalkEvery)
	}
	if other.n.srv.restoreMaker() == "" {
		t.Error("the restore ended with the name of a pair that the plan does not list")
	}
}

func (n *node) restoreFile() string { return filepath.Join(n.srv.cfg.StateDir, restoreMakerFile) }

func (n *node) setRestoreMaker(t *testing.T, label string) {
	t.Helper()
	if err := os.WriteFile(n.restoreFile(), []byte(label+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// restored is a new node in the place of a lost one, with the store as `store restore` leaves it: no wrap for or by the lost node, and
// one by the recovery pair for the new node. The node runs without the file.
type restored struct {
	e        *testEnv
	n        *node
	recovery *wrap.PairPrivate
	values   sealed
}

func newRestored(t *testing.T) restored {
	t.Helper()
	r := restored{e: newTestEnv(t, "development"), recovery: recoveryPair(t)}
	r.e.listRecovery(r.recovery)
	lost := r.e.startedNode(nodeOpts{name: "node-1"})
	r.values = sealThree(t, lost, "acme")
	keys := r.e.opened(lost, r.recovery)
	if len(keys) != changedKeys {
		t.Fatalf("%d keys, want %d", len(keys), changedKeys)
	}
	lost.stop()
	r.n = r.e.startedNode(nodeOpts{name: "node-2"})
	r.e.putPairs([]*wrap.PairPrivate{r.recovery}, r.n)
	r.e.drop(func(s storedWrap) bool { return s.w.GetForm() == wrap.PairForm })
	for ref, key := range keys {
		r.e.setWrap(ref, sealedBy(t, r.n, ref, r.recovery, []byte(key)))
	}
	return r
}

// verifies: REQ-KEYS-332
func TestARestoredNodeMakesItsOwnWraps(t *testing.T) {
	r := newRestored(t)
	label := r.recovery.Public().Label()

	// Without the file nothing by the recovery pair is opened, and no key is made beside it.
	before := r.e.wraps()
	r.n = r.n.restarted()
	for _, ref := range []keyRef{acme, {purpose: "cookie", generation: 1}, {purpose: secretPurpose, generation: 1, store: "team"}} {
		if _, err := r.n.use(ref); !errors.Is(err, errNotWrapped) {
			t.Fatalf("%s without the file: %v", keyItemID(ref), err)
		}
	}
	runPass(t, r.n)
	if got := r.e.wraps(); len(got) != len(before) {
		t.Fatalf("%d wraps without the file, before %d", len(got), len(before))
	}
	if out, err := checkOf(t, r.n); err == nil || strings.Contains(out, "restore not finished") {
		t.Errorf("the check without the file: %v\n%s", err, out)
	}

	r.n.setRestoreMaker(t, label)
	r.n = r.n.restarted()
	openThree(t, r.n, "acme", r.values, "with the file")
	if out, _ := checkOf(t, r.n); !strings.Contains(out, "restore not finished: wraps by "+label+" are opened too\n") {
		t.Errorf("the check with the file says\n%s", out)
	}
	for _, ev := range r.n.audit.all() {
		if ev.Action == ActionStart && ev.Fields["restore_maker"] != label {
			t.Errorf("the fact of the start: %+v", ev.Fields)
		}
	}
	passes := 0
	for ; passes < 6 && r.n.srv.restoreMaker() != ""; passes++ {
		if _, err := os.Stat(r.n.restoreFile()); err != nil {
			t.Fatalf("the file is gone before the restore is finished: %v", err)
		}
		runPass(t, r.n)
	}
	if _, err := os.Stat(r.n.restoreFile()); !errors.Is(err, os.ErrNotExist) || r.n.srv.restoreMaker() != "" {
		t.Fatalf("after %d passes the restore is not finished: %v", passes, err)
	}
	for _, s := range r.e.stored() {
		if by := s.w.GetMaker(); by != r.n.srv.pairLabel {
			t.Errorf("%s: a wrap by %s is left", keyItemID(s.ref), by)
		}
	}
	removed := 0
	for _, ev := range r.n.facts(ActionWrapRemove) {
		if ev.Fields["maker"] == label && ev.Fields["recipient"] == r.n.srv.pairLabel {
			removed++
		}
	}
	if removed != changedKeys {
		t.Errorf("%d facts of removed wraps by the recovery pair, want %d", removed, changedKeys)
	}
	if got := r.e.opened(r.n, r.recovery); len(got) != changedKeys {
		t.Errorf("the recovery pair opens %d of %d keys", len(got), changedKeys)
	}
	if out, err := checkOf(t, r.n); err != nil || strings.Contains(out, "restore not finished") {
		t.Errorf("the check after it: %v\n%s", err, out)
	}
	openThree(t, r.n.restarted(), "acme", r.values, "after the restore")
}

// After the restore no wrap by the recovery pair is opened any more, at once and without a restart.
func TestNoWrapByTheRecoveryPairIsOpenedAfterTheRestore(t *testing.T) {
	r := newRestored(t)
	r.n.setRestoreMaker(t, r.recovery.Public().Label())
	r.n = r.n.restarted()
	for range 4 {
		runPass(t, r.n)
	}
	r.e.drop(func(s storedWrap) bool { return s.ref == acme })
	r.e.setWrap(acme, sealedBy(t, r.n, acme, r.recovery, bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)))
	r.n.srv.cache.wipeAll()
	if _, err := r.n.use(acme); !errors.Is(err, errNotWrapped) {
		t.Errorf("a wrap by the recovery pair after the restore: %v", err)
	}
}

// During the restore only the pair that the file names is opened, and it stands under the rules of every maker: two keys stop the use
// of both, and the file stays.
func TestTheRestoreOpensOnePairAlone(t *testing.T) {
	r := newRestored(t)
	second := recoveryPair(t)
	r.e.putPairs([]*wrap.PairPrivate{r.recovery, second}, r.n)
	another := bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)
	r.e.setWrap(acme, sealedBy(t, r.n, acme, second, another))
	r.n.setRestoreMaker(t, r.recovery.Public().Label())
	r.n = r.n.restarted()
	if key, err := r.n.use(acme); err != nil || bytes.Equal(key, another) {
		t.Fatalf("beside a wrap by another recovery pair: its key %t, %v", bytes.Equal(key, another), err)
	}
	runPass(t, r.n) // makes the node's own
	r.e.setWrap(acme, sealedBy(t, r.n, acme, r.recovery, another))
	r.n.srv.cache.wipeAll()
	if key, err := r.n.use(acme); err != nil || bytes.Equal(key, another) {
		t.Errorf("beside a wrap by the pair that holds another key: that one %t, %v", bytes.Equal(key, another), err)
	}
	for range 3 {
		runPass(t, r.n)
	}
	if facts := r.n.refusals(); len(facts) != 1 || facts[0].Fields["what"] != whatNotAsMade || r.n.srv.restoreMaker() != "" {
		t.Errorf("after the passes: the restore is on: %q, the facts %+v", r.n.srv.restoreMaker(), facts)
	}
}

// The pair must be a recovery pair of the KeyPlan. Its label alone opens nothing, and does not stop the start.
func TestTheRestoreMakerIsOfThePlan(t *testing.T) {
	r := newRestored(t)
	unlisted := recoveryPair(t)
	for _, s := range r.e.stored() {
		if s.w.GetForm() != wrap.PairForm {
			continue
		}
		r.e.setWrap(s.ref, sealedBy(t, r.n, s.ref, unlisted, bytes.Repeat([]byte{0x66}, wrap.DataKeyLen)))
	}
	r.e.drop(func(s storedWrap) bool { return s.w.GetMaker() == r.recovery.Public().Label() })
	r.n.setRestoreMaker(t, unlisted.Public().Label())
	r.n = r.n.restarted()
	if _, err := r.n.use(acme); !errors.Is(err, errNotWrapped) {
		t.Errorf("a wrap by a pair that the plan does not list: %v", err)
	}
	if out, err := checkOf(t, r.n); err == nil || !strings.Contains(err.Error(), "restore-maker names a pair that recovery_keys") {
		t.Errorf("check: %v\n%s", err, out)
	}
}

// key@ starts only on a file of its own user or root that no other user can write and that holds one label.
func TestTheRestoreMakerFile(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	n.stop()
	label := recoveryPair(t).Public().Label()
	path := n.restoreFile()
	for name, c := range map[string]struct {
		make func() error
		why  string
	}{
		"empty":            {func() error { return os.WriteFile(path, nil, 0o600) }, "does not hold the label"},
		"no newline":       {func() error { return os.WriteFile(path, []byte(label), 0o600) }, "does not hold the label"},
		"two labels":       {func() error { return os.WriteFile(path, []byte(label+"\n"+label+"\n"), 0o600) }, "does not hold the label"},
		"no label":         {func() error { return os.WriteFile(path, []byte("node-1\n"), 0o600) }, "does not hold the label"},
		"long":             {func() error { return os.WriteFile(path, bytes.Repeat([]byte("a"), 1<<20), 0o600) }, "does not hold the label"},
		"a folder":         {func() error { return os.Mkdir(path, 0o700) }, "is not a regular file"},
		"a pipe":           {func() error { return syscall.Mkfifo(path, 0o600) }, "is not a regular file"},
		"a link":           {func() error { return os.Symlink("/dev/null", path) }, "is a link"},
		"writable by all":  {func() error { return errors.Join(os.WriteFile(path, []byte(label+"\n"), 0o600), os.Chmod(path, 0o622)) }, "can be written by"}, //nolint:gosec // the mode that is refused
		"writable by some": {func() error { return errors.Join(os.WriteFile(path, []byte(label+"\n"), 0o600), os.Chmod(path, 0o660)) }, "can be written by"}, //nolint:gosec // the mode that is refused
	} {
		if err := c.make(); err != nil {
			t.Fatal(name, err)
		}
		if err := n.startError(); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", name, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// Another user than key@'s and root's; and root's own file, which others can read.
	if err := errors.Join(os.WriteFile(path, []byte(label+"\n"), 0o600), os.Chmod(path, 0o644)); err != nil { //nolint:gosec // others may read it
		t.Fatal(err)
	}
	if _, err := readRestoreMaker(n.srv.cfg.StateDir, os.Getuid()+1); err == nil || !strings.Contains(err.Error(), "is not owned by") {
		t.Errorf("another owner: %v", err)
	}
	if got, err := readRestoreMaker(n.srv.cfg.StateDir, os.Getuid()); err != nil || got != label {
		t.Errorf("a good file: %q, %v", got, err)
	}
}
