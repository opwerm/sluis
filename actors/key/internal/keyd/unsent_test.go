//go:build sluis_test

package keyd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// revokeFacts are the facts of declarations that arrived.
func (r *recorder) revokeFacts() []Event {
	return slices.DeleteFunc(r.all(), func(ev Event) bool { return ev.Action != ActionRevoke })
}

// copyState is a copy of a state directory: what a process that is killed now leaves.
func copyState(t *testing.T, from string) string {
	t.Helper()
	to := shortDir(t)
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(to)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range ents { // CopyFS makes the files with the bits of the umask
		if err := os.Chmod(filepath.Join(to, f.Name()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func mustReload(t *testing.T, n *node) {
	t.Helper()
	if err := n.reload(); err != nil {
		t.Fatalf("the reload: %v", err)
	}
}

func hasUnsent(t *testing.T, dir string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(dir, unsentFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// key@ is killed at each step of a withdrawal and starts again on what it left. The fact of the withdrawal arrives once, under the id it was
// kept with, and only when the withdrawal stands and its items are there. A kill after the send repeats the same message, which the writer
// knows by its id.
//
// verifies: REQ-KEYS-360, REQ-SEC-034
func TestTheFactOfAWithdrawalIsSentAfterACrash(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		at   string // the last step before the kill: the second Prepare comes after the items, the Send after the last save
		undo func(t *testing.T, m threeNodes, state, kid string)
		want int
	}{
		{"before it is taken", "prepare", func(t *testing.T, m threeNodes, state, kid string) {
			if err := os.Remove(filepath.Join(state, stickyFile)); err != nil {
				t.Fatal(err)
			}
			m.e.dropRevocationItem(kid)
			m.e.dropWithdrawal(m.gone)
		}, 0},
		{"before the items", "prepare", func(_ *testing.T, m threeNodes, _, kid string) {
			m.e.dropRevocationItem(kid)
			m.e.dropWithdrawal(m.gone)
		}, 1},
		{"after the items", "prepare", nil, 1},
		{"before the send", "send", nil, 1},
		{"after the send", "send", nil, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := newThreeNodes(t)
			kid := m.c.srv.keys["audit-log"].keyID
			var state string
			m.a.audit.step = func(name string) {
				if name == c.at {
					state = copyState(t, m.a.srv.cfg.StateDir) // the last one stands
				}
			}
			if _, err := m.a.revoke(append(withdrawal([]string{m.gone}, kid), "allow_unknown: true\n"...)); err != nil {
				t.Fatal(err)
			}
			first := m.a.audit.revokeFacts()
			if len(first) != 1 || first[0].MessageID == "" || !first[0].Blocking || !first[0].BestEffort || hasUnsent(t, m.a.srv.cfg.StateDir) {
				t.Fatalf("without a crash: %v", first)
			}
			m.a.stop()
			if c.undo != nil {
				c.undo(t, m, state, kid)
			}

			rec := &recorder{}
			rec.step = func(name string) {
				if items := m.e.revocationItems(); name == "send" && (items[revocationID(targetKid, kid)] == nil || items[revocationID(targetRecipient, m.gone)] == nil) {
					t.Error("the fact is sent while an item of its declaration is missing")
				}
			}
			n := m.e.startedNode(nodeOpts{name: "node-1", driver: m.a.driver, stateDir: state, audit: rec})
			mustReload(t, n)
			got := rec.revokeFacts()
			if len(got) != c.want || hasUnsent(t, state) {
				t.Fatalf("after the start %d facts arrived, want %d; the file is there: %t", len(got), c.want, hasUnsent(t, state))
			}
			if c.want == 0 {
				if n.srv.declarations.isSticky(kid) {
					t.Error("the declaration was taken")
				}
				return
			}
			if got[0].MessageID != first[0].MessageID {
				t.Errorf("the id is %s, want %s", got[0].MessageID, first[0].MessageID)
			}
			if fmt.Sprint(got[0].Fields) != fmt.Sprint(first[0].Fields) {
				t.Errorf("the fact is %v, want %v", got[0].Fields, first[0].Fields)
			}
		})
	}
}

// A declaration of the config source is taken again at every start, which is a fact of its own that says "retry". The one that was lost comes
// before it.
//
// verifies: REQ-KEYS-360
func TestTheLostFactOfTheSourceComesBeforeTheRetry(t *testing.T) {
	e := newTestEnv(t, "development")
	rec := &recorder{}
	n := e.startedNode(nodeOpts{audit: rec})
	rec.fail(true)
	e.putDeclaration("compromise", n.srv.keys["token-signing"].keyID)
	mustReload(t, n)
	n.stop()
	rec.fail(false)
	e.startedNode(nodeOpts{driver: n.driver, stateDir: n.srv.cfg.StateDir, audit: rec})
	got := rec.revokeFacts()
	if len(got) != 2 || got[0].Fields["retry"] != false || got[1].Fields["retry"] != true || got[0].MessageID == got[1].MessageID {
		t.Fatalf("the facts are %v", got)
	}
}

// The audit transport is down while declarations are taken. The answer says so, and each fact arrives once when the transport is back, with
// what was written at its time. More than the file holds are sent once, as any other fact.
//
// verifies: REQ-KEYS-360, REQ-SEC-034
func TestAFactThatTheTransportDidNotTakeIsSentLater(t *testing.T) {
	e := newTestEnv(t, "development")
	rec := &recorder{}
	n := e.startedNode(nodeOpts{audit: rec})
	rec.fail(true)
	unknown := func(i int) []byte {
		return append(e.declare("compromise", kidOf(i)), "allow_unknown: true\n"...)
	}
	for i := range maxUnsent {
		if res, err := n.revoke(unknown(i)); err != nil || res.GetAudited() {
			t.Fatalf("Revoke = %v, %v; want audited false", res, err)
		}
	}
	mustReload(t, n)
	if got := rec.revokeFacts(); len(got) != 0 {
		t.Fatalf("%d facts were emitted another way", len(got))
	}
	if _, err := n.revoke(unknown(maxUnsent)); err != nil {
		t.Fatal(err)
	}
	if got := rec.revokeFacts(); len(got) != 1 || got[0].MessageID != "" { // the fake keeps an Emit that failed
		t.Fatalf("the one that the file has no room for: %v", got)
	}
	rec.fail(false)
	mustReload(t, n)
	mustReload(t, n)
	got := rec.revokeFacts()[1:]
	if len(got) != maxUnsent || hasUnsent(t, n.srv.cfg.StateDir) {
		t.Fatalf("%d facts arrived, want %d", len(got), maxUnsent)
	}
	for i, ev := range got {
		if want := []string{kidOf(i)}; !slices.Equal(ev.Fields["written"].([]string), want) {
			t.Errorf("fact %d says %v, want %v", i, ev.Fields["written"], want)
		}
	}

	// store@ stops in the middle too: the fact says what is pending, also when it comes later.
	token, logKey := n.srv.keys["token-signing"].keyID, n.srv.keys["audit-log"].keyID
	rec.fail(true)
	e.store.mu.Lock()
	e.store.writesLeft = 1
	e.store.mu.Unlock()
	if _, err := n.revoke(e.declare("compromise", token, logKey)); err == nil {
		t.Fatal("the declaration was not stopped")
	}
	e.store.mu.Lock()
	e.store.failWrites = false
	e.store.mu.Unlock()
	rec.fail(false)
	mustReload(t, n)
	got = rec.revokeFacts()
	if last := got[len(got)-1]; len(got) != maxUnsent+2 || last.Fields["partial"] != true || !slices.Equal(last.Fields["pending"].([]string), []string{logKey}) {
		t.Fatalf("the fact of the partial declaration: %v", last)
	}
}

// store@ and the audit transport are down, and key@ takes the document of the source again at each reload. That is one fact that waits, with
// one id, so the facts of other declarations have their place in the file. When store@ is back, the fact says what was written in all, under
// the same id while the log takes that, and under another one after it.
//
// verifies: REQ-KEYS-360
func TestADocumentThatIsTakenAgainIsOneFact(t *testing.T) {
	t.Parallel()
	for _, old := range []bool{false, true} { // whether the id is too old for the log when store@ is back
		t.Run(fmt.Sprintf("old id %t", old), func(t *testing.T) {
			t.Parallel()
			m := newThreeNodes(t)
			token, logKey := m.c.srv.keys["token-signing"].keyID, m.c.srv.keys["audit-log"].keyID
			m.a.audit.fail(true)
			writes := func(left int, fail bool) {
				m.e.store.mu.Lock()
				defer m.e.store.mu.Unlock()
				m.e.store.writesLeft, m.e.store.failWrites = left, fail
			}
			writes(1, false) // the first key is written, and then store@ stops
			m.e.putSource(declarationFile, append(withdrawal([]string{m.gone}, token, logKey), "allow_unknown: true\n"...))
			if err := m.a.reload(); err == nil {
				t.Fatal("the document was taken whole")
			}
			writes(0, true)
			waits := func() []unsentFact { return m.a.srv.declarations.unsent }
			first := waits()[0]
			for range maxUnsent + 4 {
				if err := m.a.reload(); err == nil {
					t.Fatal("the document was taken whole")
				}
			}
			if got := waits(); len(got) != 1 || got[0].ID != first.ID || !slices.Equal(got[0].Record, first.Record) ||
				!slices.Equal(got[0].Pending, []string{logKey, stickyRecipient + m.gone}) {
				t.Fatalf("%d facts wait: %+v", len(got), got)
			}
			if _, err := m.a.revoke(append(m.e.declare("compromise", kidOf(7)), "allow_unknown: true\n"...)); err == nil {
				t.Fatal("the other declaration was taken whole")
			}
			if got := waits(); len(got) != 2 {
				t.Fatalf("%d facts wait, want that of the other declaration too", len(got))
			}

			writes(0, false)
			if old {
				m.a.audit.refuseID = first.ID
			}
			mustReload(t, m.a) // the transport is still down
			got := waits()
			if len(got) != 2 || (got[0].ID == first.ID) == old {
				t.Fatalf("after store@ is back: %+v", got)
			}
			m.a.audit.fail(false)
			mustReload(t, m.a)
			facts := m.a.audit.revokeFacts()
			if len(facts) != 2 || hasUnsent(t, m.a.srv.cfg.StateDir) {
				t.Fatalf("%d facts arrived, want 2: %v", len(facts), facts)
			}
			f := facts[0].Fields
			if !slices.Equal(f["written"].([]string), []string{logKey, token}) || len(f["already"].([]string)) != 0 || len(f["pending"].([]string)) != 0 || f["partial"] != false {
				t.Errorf("the fact of the document says %v", f)
			}
			validateAudit(t, facts[:1])
		})
	}
}

func kidOf(i int) string { return fmt.Sprintf("E%02d%s", i, strings.Repeat("A", 40)) }

// While KeyRevocation cannot be checked after a start, the fact waits: it says that the items are there.
//
// verifies: REQ-KEYS-360
func TestTheFactWaitsForTheItems(t *testing.T) {
	e := newTestEnv(t, "development")
	rec := &recorder{}
	n := e.startedNode(nodeOpts{audit: rec})
	token := n.srv.keys["token-signing"].keyID
	rec.fail(true)
	if _, err := n.revoke(e.declare("compromise", token)); err != nil {
		t.Fatal(err)
	}
	rec.fail(false)
	e.dropRevocationItem(token)
	n.srv.declarations.mu.Lock()
	n.srv.declarations.repaired = false // as after a start
	n.srv.declarations.mu.Unlock()
	fail := func(kind string) {
		e.store.mu.Lock()
		e.store.failKind = kind
		e.store.mu.Unlock()
	}
	fail("key-revocation")
	mustReload(t, n)
	if got := rec.revokeFacts(); len(got) != 0 {
		t.Fatalf("a fact was sent while store@ did not answer: %v", got)
	}
	fail("")
	mustReload(t, n)
	if got := rec.revokeFacts(); len(got) != 1 || e.revocationItems()[revocationID(targetKid, token)] == nil {
		t.Fatalf("after store@ is back: %d facts, want one and the item", len(got))
	}
}

// Whatever is in the place of the file, key@ starts, holds its revocations, sends nothing from it and takes the next declaration.
//
// verifies: REQ-KEYS-360
func TestABadFileOfFactsNeverStopsTheStart(t *testing.T) {
	t.Parallel()
	good := unsentHeader + "\n" + `{"id":"fact-0","record":"e30=","names":["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"]}` + "\n"
	file := func(text string, mode os.FileMode) func(string) error {
		return func(path string) error {
			return errors.Join(os.WriteFile(path, []byte(text), mode), os.Chmod(path, mode))
		}
	}
	for name, put := range map[string]func(path string) error{
		"empty":              file("", 0o600),
		"not the header":     file("x\n", 0o600),
		"not JSON":           file(unsentHeader+"\nx\n", 0o600),
		"no id":              file(strings.Replace(good, "fact-0", "", 1), 0o600),
		"no record":          file(strings.Replace(good, "e30=", "", 1), 0o600),
		"a name of no key":   file(strings.Replace(good, "AAEC", "a b ", 1), 0o600),
		"a record cut short": file(good[:len(good)-20], 0o600),
		"too many":           file(good+strings.Repeat(strings.SplitAfterN(good, "\n", 2)[1], maxUnsent), 0o600),
		"too large":          file(strings.TrimSuffix(good, "\n")+strings.Repeat(" ", maxUnsentFile), 0o600),
		"open to the group":  file(good, 0o640),
		"a pipe":             func(path string) error { return syscall.Mkfifo(path, 0o600) },
		"a link": func(path string) error {
			return errors.Join(os.WriteFile(path+".other", []byte(good), 0o600), os.Symlink(path+".other", path))
		},
		"a directory": func(path string) error {
			return errors.Join(os.Mkdir(path, 0o700), os.WriteFile(filepath.Join(path, "x"), nil, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, "development")
			a := e.startedNode(nodeOpts{})
			token, logKey := a.srv.keys["token-signing"].keyID, a.srv.keys["audit-log"].keyID
			if _, err := a.revoke(e.declare("compromise", token)); err != nil {
				t.Fatal(err)
			}
			a.stop()
			state := a.srv.cfg.StateDir
			if err := put(filepath.Join(state, unsentFile)); err != nil {
				t.Fatal(err)
			}
			if _, err := readUnsent(filepath.Join(state, unsentFile)); err == nil {
				t.Error("the file is taken")
			}
			n := e.startedNode(nodeOpts{driver: a.driver, stateDir: state})
			if aside, err := filepath.Glob(filepath.Join(state, unsentFile+".damaged-*")); err != nil || len(aside) != 1 || hasUnsent(t, state) {
				t.Errorf("the file is not aside: %v, %v", aside, err)
			}
			if !n.srv.declarations.isSticky(token) || len(n.audit.revokeFacts()) != 0 {
				t.Errorf("sticky %t, facts %v", n.srv.declarations.isSticky(token), n.audit.revokeFacts())
			}
			if res, err := n.revoke(e.declare("compromise", logKey)); err != nil || !res.GetAudited() || len(n.audit.revokeFacts()) != 1 {
				t.Errorf("the next declaration: %v, %v, facts %v", res, err, n.audit.revokeFacts())
			}
		})
	}
	path := filepath.Join(shortDir(t), unsentFile)
	if err := file(good, 0o600)(path); err != nil {
		t.Fatal(err)
	}
	if facts, err := readUnsent(path); err != nil || len(facts) != 1 {
		t.Errorf("the good file: %v, %v", facts, err)
	}
}

// Nothing in the store makes a node write the fact of a declaration that it did not take.
//
// verifies: REQ-KEYS-360
func TestAnItemOfTheStoreMakesNoFact(t *testing.T) {
	e := newTestEnv(t, "development")
	n := e.startedNode(nodeOpts{})
	e.revoke(targetKid, n.srv.keys["token-signing"].keyID)
	mustReload(t, n)
	n.stop()
	m := e.startedNode(nodeOpts{driver: n.driver, stateDir: n.srv.cfg.StateDir})
	mustReload(t, m)
	if got := append(n.audit.revokeFacts(), m.audit.revokeFacts()...); len(got) != 0 || hasUnsent(t, n.srv.cfg.StateDir) {
		t.Fatalf("an item of the store made %v", got)
	}
}
