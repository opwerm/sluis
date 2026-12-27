package main

import (
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"sync"
	"time"

	"atoom.id/key/releaser"

	"sluis.id/kits/go/pinrelease"
)

// The host's last word on a PIN release (yubikeypiv.Options.Allow, ADR 0006 "Touch and PIN"). The driver asks after it has
// verified the signature of the request, and before it seals the PIN; what it asks about is read from the signed text, the
// request id and the time that the id carries included. The rule, by this host's clock:
//
//   - the time is at most pinrelease.ClockSkew ahead and at most pinrelease.RequestWindow old;
//   - the same id with the same text again is allowed: key@ asks again when its write of the answer failed;
//   - the same id with another text is a replay and is refused;
//   - the ids are held for longer than the window, in a memory with a bound; when it is full, a new id is refused.
//
// The memory is the process's own. A restart forgets it, and the restarted driver holds no PIN until a person or a peer
// unlocks the board.

// maxAllowed is how many request ids the rule holds at once: a locked board makes one in some minutes, so a boundary comes
// nowhere near it.
const maxAllowed = 1024

type allowedRequest struct {
	digest [sha512.Size384]byte
	at     time.Time // the time of the id
}

type releaseRule struct {
	now func() time.Time

	mu   sync.Mutex
	seen map[string]allowedRequest // by request id
}

func newReleaseRule(now func() time.Time) *releaseRule {
	return &releaseRule{now: now, seen: map[string]allowedRequest{}}
}

// Allow is yubikeypiv.Options.Allow. Its error is logged by the driver, so it names the rule and no value.
func (g *releaseRule) Allow(_ context.Context, r releaser.ReleaseRequest) error {
	if r.ID == "" || r.Node == "" || r.Time.IsZero() {
		return errors.New("the request has no id, node or time")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if why := pinrelease.Freshness(r.Time, now); why != "" {
		return fmt.Errorf("the request is %s", why)
	}
	// Held a clock skew longer than the window, so no id is forgotten while a request under it would still be taken.
	for id, a := range g.seen {
		if now.Sub(a.at) > pinrelease.RequestWindow()+pinrelease.ClockSkew {
			delete(g.seen, id)
		}
	}
	if prev, ok := g.seen[r.ID]; ok {
		if prev.digest != r.RequestSHA384 {
			return errors.New("the request id was used for another text")
		}
		return nil
	}
	if len(g.seen) >= maxAllowed {
		return errors.New("too many requests are remembered")
	}
	g.seen[r.ID] = allowedRequest{digest: r.RequestSHA384, at: r.Time}
	return nil
}
