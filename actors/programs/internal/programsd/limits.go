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

	refusals map[string]*tally // by the limit
}

// tally is what is known of the refusals of one identity at one limit.
type tally struct {
	told    time.Time // when a refusal was last recorded
	silent  uint64    // the refusals since then
	writing bool      // a record is being written
}

func newLimits(now func() time.Time) *limits { return &limits{now: now, m: map[string]*usage{}} }

// over is a call that is over a limit.
type over struct {
	why string
	// tell says that this refusal is recorded: the first of an identity at a limit in a minute. A record for each would let one
	// identity fill the log at the speed of its calls, which is what the limit is for.
	tell bool
	// done is set with tell, and is called once: with whether the record was written.
	done func(recorded bool)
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
		return nil, l.refused(u, now, why, retry)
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

// refused is a refusal of an identity: the first in a minute at its limit is the one that is recorded. The caller has the lock.
//
// One record of an identity and a limit is written at a time, so that while the writer is down no more than one refusal of them
// waits for it; the others are counted and wait for nothing. A record that was not written takes no minute: its refusal is counted
// with the others, and the next one is recorded.
func (l *limits) refused(u *usage, now time.Time, why string, retry int) *over {
	t := u.refusals[why]
	if t == nil {
		if u.refusals == nil {
			u.refusals = map[string]*tally{}
		}
		t = &tally{}
		u.refusals[why] = t
	}
	if t.writing || (!t.told.IsZero() && now.Sub(t.told) < time.Minute) {
		t.silent++
		return &over{why: why, retry: retry}
	}
	o := &over{why: why, tell: true, silent: t.silent, retry: retry}
	t.silent, t.writing = 0, true
	o.done = func(recorded bool) {
		l.mu.Lock()
		defer l.mu.Unlock()
		t.writing = false
		if recorded {
			t.told = now
		} else {
			t.silent += o.silent + 1
		}
	}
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
	return l.refused(u, now, why, 0)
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

// recent says that a refusal of the identity was recorded in the last minute, or is being recorded. The caller has the lock.
func (u *usage) recent(now time.Time) bool {
	for _, t := range u.refusals {
		if t.writing || now.Sub(t.told) < time.Minute {
			return true
		}
	}
	return false
}

// sweep forgets the identities that did nothing for a minute.
func (l *limits) sweep(now time.Time) {
	for id, u := range l.m {
		last := u.calls[(u.next+callsPerMinute-1)%callsPerMinute]
		if u.running == 0 && now.Sub(last) >= time.Minute && !u.recent(now) {
			delete(l.m, id)
		}
	}
}
