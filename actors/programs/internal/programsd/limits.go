package programsd

import (
	"sync"
	"time"
)

// The limits of one identity (ADR 0110). An identity is a ServiceAccount: all its pods count together.
const (
	callsPerMinute = 60
	callsAtOnce    = 10

	// callsInAll is how many calls run at once, of all identities together. Each may hold a message and an answer in memory, and
	// a cluster has more ServiceAccounts than the unit has memory for (tools/gen/units/memory.go).
	callsInAll = 100

	// maxIdentities bounds the memory of the limits. An identity is forgotten a minute after its last call.
	maxIdentities = 4096
)

// limits counts the calls of each identity.
type limits struct {
	now func() time.Time

	mu      sync.Mutex
	m       map[string]*usage
	running int // the calls of all of them
}

// usage is what one identity did in the last minute.
type usage struct {
	calls   [callsPerMinute]time.Time // the last calls that were let in, a ring
	next    int                       // the oldest of them, which the next call replaces
	running int

	told   time.Time // when a refusal was last recorded
	silent uint64    // the refusals since then
}

func newLimits(now func() time.Time) *limits { return &limits{now: now, m: map[string]*usage{}} }

// over is a call that is over a limit.
type over struct {
	why string
	// tell says that this refusal is recorded: the first of an identity in a minute. A record for each would let one identity
	// fill the log at the speed of its calls, which is what the limit is for.
	tell bool
	// silent is how many refusals before this one were not recorded.
	silent uint64
	// retry is how long the caller is told to wait, in whole seconds (Retry-After); 0 tells nothing.
	retry int
}

// enter counts a call, and returns the function that ends it. A call over a limit is not counted.
func (l *limits) enter(id string) (leave func(), refused *over) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	u := l.m[id]
	if u == nil {
		if len(l.m) >= maxIdentities {
			l.sweep(now)
		}
		if len(l.m) >= maxIdentities {
			return nil, &over{why: "identities"}
		}
		u = &usage{}
		l.m[id] = u
	}
	why, retry := "", 0
	switch {
	case u.running >= callsAtOnce:
		why, retry = "at_once", 1
	case l.running >= callsInAll:
		why, retry = "all_at_once", 1
	case !u.calls[u.next].IsZero() && now.Sub(u.calls[u.next]) < time.Minute:
		// Rounded up: a caller that comes back when told finds the place free.
		why, retry = "per_minute", int((time.Minute-now.Sub(u.calls[u.next])+time.Second-1)/time.Second)
	}
	if why != "" {
		if !u.told.IsZero() && now.Sub(u.told) < time.Minute {
			u.silent++
			return nil, &over{why: why, retry: retry}
		}
		o := &over{why: why, tell: true, silent: u.silent, retry: retry}
		u.told, u.silent = now, 0
		return nil, o
	}
	u.calls[u.next] = now
	u.next = (u.next + 1) % callsPerMinute
	u.running++
	l.running++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			u.running--
			l.running--
		})
	}, nil
}

// sweep forgets the identities that did nothing for a minute.
func (l *limits) sweep(now time.Time) {
	for id, u := range l.m {
		last := u.calls[(u.next+callsPerMinute-1)%callsPerMinute]
		if u.running == 0 && now.Sub(last) >= time.Minute && now.Sub(u.told) >= time.Minute {
			delete(l.m, id)
		}
	}
}
