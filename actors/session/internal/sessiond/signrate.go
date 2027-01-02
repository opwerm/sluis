package sessiond

import (
	"sync"
	"time"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// An ID token with RS256 is signed by a key that signs far fewer a second than the others, on a card above all, and one key
// serves both of entry's sockets. So what came in on the socket of the edge connector takes only a part of it: one signing a
// second, and two at once. A refresh that joins a signing takes nothing, and what came in at home is not counted here.
const (
	outsideRS256PerSecond = 1.0
	outsideRS256Burst     = 2.0
)

// rs256Bucket counts those signings in the memory of this process. The zero value is full.
type rs256Bucket struct {
	mu     sync.Mutex
	at     time.Time
	tokens float64
}

func (b *rs256Bucket) take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.at.IsZero() {
		b.at, b.tokens = now, outsideRS256Burst
	}
	if d := now.Sub(b.at); d > 0 {
		b.at, b.tokens = now, min(outsideRS256Burst, b.tokens+d.Seconds()*outsideRS256PerSecond)
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// admitSigning says whether a grant of a person's client with these scopes may start a signing: false only for one from
// outside whose ID token is signed with RS256, past that bound. It has then spent no code and rotated no token.
func (s *Service) admitSigning(outside bool, client *configv2alpha1.InstallationClient, scope string) bool {
	if !outside || client.GetSigningAlg() != "RS256" || !hasScope(scope, "openid") {
		return true
	}
	return s.outsideRS256.take(s.now())
}
