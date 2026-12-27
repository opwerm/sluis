package pinrelease

import (
	"time"

	"sluis.id/kits/go/registry"
)

// ClockSkew is how far ahead of the reader's clock the time of a request id may be: the request was made on another
// node's clock, and time sync keeps the nodes close (the board units start after time-sync.target).
const ClockSkew = 5 * time.Minute

// RequestWindow is how old a request may be and still be answered: the most the kind PinReleaseRequest lets it live
// (kinds.yaml, 15 minutes).
func RequestWindow() time.Duration {
	k, ok := registry.KindByName("PinReleaseRequest")
	if !ok || k.TTLMax <= 0 {
		return 15 * time.Minute
	}
	return k.TTLMax
}

// Freshness says why the time of a request id is not taken at now: "future" when it is more than ClockSkew ahead,
// "stale" when it is older than RequestWindow, and "" when it is fresh. key@ and the card driver's host both ask it.
func Freshness(at, now time.Time) string {
	switch {
	case at.After(now.Add(ClockSkew)):
		return "future"
	case now.Sub(at) > RequestWindow():
		return "stale"
	}
	return ""
}
