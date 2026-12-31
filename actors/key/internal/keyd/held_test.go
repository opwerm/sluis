//go:build sluis_test

package keyd

import (
	"bytes"
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/wrap"
)

// sealAcme seals a value of the tenant acme on the first board.
func sealAcme(m threeNodes, grant []byte) ([]byte, error) {
	return seal1(m.a.client("session"), "data", "person", "acme", vecID, []byte("after"), grant)
}

// heldOnlyByGone is an installation whose first board has the key of the tenant acme open and has no wrap for it but the one of the stolen
// board.
func heldOnlyByGone(t *testing.T) (m threeNodes, key, grant []byte) {
	t.Helper()
	m = newThreeNodes(t)
	if _, err := m.c.use(acme); err != nil {
		t.Fatal(err)
	}
	key, err := m.a.use(acme)
	if err != nil {
		t.Fatal(err)
	}
	return m, key, m.a.grant("session", []string{"acme"}, sealOpen, time.Minute)
}

func wantNotSaved(t *testing.T, when string, err error) {
	t.Helper()
	if reason, _ := refusal.Reason(err); connect.CodeOf(err) != connect.CodeUnavailable || reason != reasonWrap {
		t.Errorf("%s: a seal under a key that is not saved: %v", when, err)
	}
}

// The document of the config source withdraws the board, and the cache of the first board ends before its next pass. What it sealed in
// between opens.
//
// verifies: REQ-KEYS-355
func TestWhatIsSealedBeforeTheNextPassOpensLater(t *testing.T) {
	m, _, _ := heldOnlyByGone(t)
	m.e.clock.advance(m.a.srv.cache.ttl - 30*time.Second)
	m.e.putSource(declarationFile, withdrawal([]string{m.gone}))
	mustReload(t, m.a)
	grant := m.a.grant("session", []string{"acme"}, sealOpen, time.Minute)
	env, err := sealAcme(m, grant)
	if err != nil {
		t.Fatalf("a seal after the withdrawal: %v", err)
	}
	m.e.clock.advance(50 * time.Second)
	if m.a.srv.cache.get(acme) != nil {
		t.Fatal("the cache still holds the key")
	}
	grant = m.a.grant("session", []string{"acme"}, sealOpen, time.Minute)
	if pt, err := open1(m.a.client("session"), "data", "person", "acme", vecID, env, grant); err != nil || string(pt) != "after" {
		t.Errorf("the value: %q, %v", pt, err)
	}
}

// The keys cannot be saved at once: a pass is at work, or the store does not say which ones need it. Nothing is sealed under them until a
// pass saved them, and a key that needs nothing serves again after it.
//
// verifies: REQ-KEYS-355
func TestAKeyThatCannotBeSavedAtOnceWaitsForThePass(t *testing.T) {
	t.Run("a pass is at work", func(t *testing.T) {
		m, key, grant := heldOnlyByGone(t)
		m.a.srv.rewrapMu.Lock()
		m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
		m.a.srv.rewrapMu.Unlock()
		_, err := sealAcme(m, grant)
		wantNotSaved(t, "before the pass", err)
		runPass(t, m.a)
		if _, err := sealAcme(m, grant); err != nil {
			t.Errorf("after the pass: %v", err)
		}
		if got, err := m.a.restarted().use(acme); err != nil || !bytes.Equal(got, key) {
			t.Errorf("after a restart: %v", err)
		}
	})
	t.Run("the store does not answer", func(t *testing.T) {
		m := newThreeNodes(t)
		if _, err := m.a.use(acme); err != nil { // its own key, with its own wrap
			t.Fatal(err)
		}
		grant := m.a.grant("session", []string{"acme"}, sealOpen, time.Minute)
		// A seal before the store stops: the node remembers the generation, and needs no listing to know it.
		if _, err := sealAcme(m, grant); err != nil {
			t.Fatal(err)
		}
		list := func(of string) {
			m.e.store.mu.Lock()
			defer m.e.store.mu.Unlock()
			m.e.store.failListOf = of
		}
		list("acme")
		m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
		_, err := sealAcme(m, grant)
		wantNotSaved(t, "while the store does not answer", err)
		list("")
		runPass(t, m.a)
		if _, err := sealAcme(m, grant); err != nil {
			t.Errorf("after the pass: %v", err)
		}
	})
	t.Run("a pass that began before", func(t *testing.T) {
		m, _, _ := heldOnlyByGone(t)
		makers, _, err := m.a.srv.makers(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		all, err := m.a.srv.listWraps(context.Background(), "acme", "")
		if err != nil {
			t.Fatal(err)
		}
		got := wrapsByKey("acme", all)[acme]
		if !m.a.srv.opensHere(acme, got, makers) {
			t.Fatal("the key has no wrap for the board")
		}
		m.a.lock(true)
		m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
		if m.a.srv.opensHere(acme, got, makers) {
			t.Error("the makers of a pass that began before the withdrawal count the wrap of the stolen board")
		}
	})
}

// While the items of the withdrawal are written and its fact is sent, the key is not saved yet, and nothing is sealed under it.
//
// verifies: REQ-KEYS-355
func TestNothingIsSealedWhileTheWithdrawalIsWritten(t *testing.T) {
	m, _, _ := heldOnlyByGone(t)
	sent := 0
	m.a.audit.step = func(name string) {
		if name != "send" {
			return
		}
		sent++
		if m.a.srv.lasting(acme) == nil {
			t.Error("the key serves before it is saved")
		}
	}
	m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
	if sent != 1 {
		t.Fatalf("the fact was sent %d times", sent)
	}
	if err := m.a.srv.lasting(acme); err != nil {
		t.Errorf("after the withdrawal: %v", err)
	}
}

// A key whose opening began before the declaration comes into the cache after it was looked at. It is saved too.
//
// verifies: REQ-KEYS-355
func TestAKeyThatIsBeingOpenedDuringTheWithdrawalIsSaved(t *testing.T) {
	m, key, _ := heldOnlyByGone(t)
	m.a.srv.cache.drop(acme)
	m.a.srv.loadMu.Lock() // the open is under way
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
	}()
	for m.a.audit.count(ActionRevoke) == 0 { // the declaration is taken and its fact is sent
		time.Sleep(time.Millisecond)
	}
	m.a.srv.cache.put(acme, bytes.Clone(key), 0)
	m.a.srv.loadMu.Unlock()
	<-done
	if !m.e.made(acme, m.a.srv.pairLabel, m.a.srv.pairLabel) {
		t.Error("the key was not saved")
	}
}

// An undeclared item withdraws the first board itself, while the stolen one is withdrawn. The board writes no wrap then, so it
// seals nothing under a key that it could not open again. What it sealed goes on opening, and it saves the key when the item is gone.
//
// verifies: REQ-KEYS-355
func TestABoardThatAnItemWithdrawsSealsNothingUnderAKeyItCannotSave(t *testing.T) {
	m, key, grant := heldOnlyByGone(t)
	own := keyRef{tenant: "own", purpose: "data", generation: 1}
	if _, err := m.a.use(own); err != nil {
		t.Fatal(err)
	}
	before, err := sealAcme(m, grant)
	if err != nil {
		t.Fatal(err)
	}
	m.e.revoke(targetRecipient, m.a.srv.pairLabel)
	m.b.revokeAnyway(t, withdrawal([]string{m.gone})) // the first board learns of it at its pass
	_ = m.a.srv.Rewrap(context.Background())
	_, err = sealAcme(m, grant)
	wantNotSaved(t, "while the item stands", err)
	if m.a.srv.lasting(own) != nil {
		t.Error("a key with a wrap of the board's own is refused too")
	}
	if pt, err := open1(m.a.client("session"), "data", "person", "acme", vecID, before, grant); err != nil || string(pt) != "after" {
		t.Errorf("what was sealed before: %q, %v", pt, err)
	}
	m.e.dropWithdrawal(m.a.srv.pairLabel)
	runPass(t, m.a)
	if _, err := sealAcme(m, grant); err != nil {
		t.Errorf("without the item: %v", err)
	}
	if got, err := m.a.restarted().use(acme); err != nil || !bytes.Equal(got, key) {
		t.Errorf("after a restart: %v", err)
	}
}

// A board that the plan does not list writes no wrap, and a withdrawal does not stop its seals for it.
//
// verifies: REQ-KEYS-355
func TestABoardThatIsNotListedKeepsItsKeysAfterAWithdrawal(t *testing.T) {
	m, _, _ := heldOnlyByGone(t)
	m.e.putPairs([]*wrap.PairPrivate{m.recovery}, m.b, m.c)
	m.a.revokeAnyway(t, withdrawal([]string{m.gone}))
	if err := m.a.srv.lasting(acme); err != nil {
		t.Errorf("a key of a board that is not listed: %v", err)
	}
}
