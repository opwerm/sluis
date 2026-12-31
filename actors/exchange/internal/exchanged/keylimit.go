package exchanged

import (
	"sync"
	"time"
)

// The limit of requests for a key of one workload (ADR 0107): a program that asks in a loop is held back. An SDK asks once when
// it starts and again before its key ends, so the pods of one service account that start together stay far below it: the burst
// takes 300 requests at once, and after it one more is taken every second.
const (
	keyBurst = 300
	keyEvery = time.Second
)

// maxWorkloads bounds the table. Only a verified token adds to it, so this many are the service accounts of the clusters that
// the installation trusts, and not names that a caller made up.
const maxWorkloads = 10_000

// workload is the caller that the limit counts: the service account, whatever pod of it asks.
type workload struct{ cluster, namespace, serviceAccount string }

// keyLimit is a token bucket for each workload. It is kept in memory, so it holds for one instance of exchange: with several
// instances each counts its own.
type keyLimit struct {
	mu sync.Mutex
	// full is when the bucket of a workload is full again; a workload that is not in the table has a full one.
	full map[workload]time.Time
}

// take counts one request of w at now. When it is over the limit, nothing is counted and wait says how long it is until a
// request is taken again.
func (l *keyLimit) take(w workload, now time.Time) (wait time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	full, known := l.full[w]
	if full.Before(now) {
		full = now
	}
	// Each request that was taken moved the time of the full bucket one interval further.
	if wait = full.Add(keyEvery).Sub(now.Add(keyBurst * keyEvery)); wait > 0 {
		return wait, false
	}
	if !known && len(l.full) >= maxWorkloads {
		l.prune(now)
	}
	if l.full == nil {
		l.full = map[workload]time.Time{}
	}
	l.full[w] = full.Add(keyEvery)
	return 0, true
}

// prune forgets the workloads whose bucket is full. When every bucket is in use, it forgets all: the limit then starts again,
// and no caller is refused for the size of the table.
func (l *keyLimit) prune(now time.Time) {
	for w, full := range l.full {
		if !full.After(now) {
			delete(l.full, w)
		}
	}
	if len(l.full) >= maxWorkloads {
		clear(l.full)
	}
}
