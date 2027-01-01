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
	u := l.usageOf(id, now)
	if u == nil {
		return nil, &over{why: "identities"}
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
		return nil, u.refused(now, why, retry)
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

// refused is a refusal of this identity: the first in a minute is the one that is recorded. The caller has the lock.
func (u *usage) refused(now time.Time, why string, retry int) *over {
	if !u.told.IsZero() && now.Sub(u.told) < time.Minute {
		u.silent++
		return &over{why: why, retry: retry}
	}
	o := &over{why: why, tell: true, silent: u.silent, retry: retry}
	u.told, u.silent = now, 0
	return o
}

// refuse counts a refusal that is not one of a call, such as a connection without a place, with the refusals of the calls.
func (l *limits) refuse(id, why string) *over {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	u := l.usageOf(id, now)
	if u == nil {
		return &over{why: why}
	}
	return u.refused(now, why, 0)
}

// usageOf is the count of an identity, made when it has none, or nil when there are too many identities. The caller has the lock.
func (l *limits) usageOf(id string, now time.Time) *usage {
	u := l.m[id]
	if u == nil {
		if len(l.m) >= maxIdentities {
			l.sweep(now)
		}
		if len(l.m) >= maxIdentities {
			return nil
		}
		u = &usage{}
		l.m[id] = u
	}
	return u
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
