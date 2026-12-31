//go:build sluis_test

package exchanged

import (
	"strconv"
	"testing"
	"time"
)

// verifies: REQ-EXCH-050
func TestAWorkloadIsHeldToItsLimit(t *testing.T) {
	var l keyLimit
	now := time.Unix(1_800_000_000, 0)
	a, b := workload{"main", "storage", "backups"}, workload{"main", "storage", "photos"}
	// 50 pods of one service account that start together, six requests each.
	for i := range keyBurst {
		if _, ok := l.take(a, now); !ok {
			t.Fatalf("request %d was refused", i+1)
		}
	}
	wait, ok := l.take(a, now)
	if ok || wait != time.Second {
		t.Fatalf("after the burst: ok = %v, wait = %v", ok, wait)
	}
	if _, ok := l.take(b, now); !ok {
		t.Error("another service account was refused")
	}
	// A refused request is not counted, so the wait does not grow.
	if wait, ok := l.take(a, now.Add(400*time.Millisecond)); ok || wait != 600*time.Millisecond {
		t.Errorf("ok = %v, wait = %v", ok, wait)
	}
	if _, ok := l.take(a, now.Add(time.Second)); !ok {
		t.Error("refused after the wait")
	}
	if _, ok := l.take(a, now.Add(time.Second)); ok {
		t.Error("two requests were taken for one interval")
	}
	// After as long as the burst took to fill, the whole burst is there again.
	later := now.Add(time.Hour)
	for i := range keyBurst {
		if _, ok := l.take(a, later); !ok {
			t.Fatalf("request %d was refused an hour later", i+1)
		}
	}
}

// verifies: REQ-EXCH-050
func TestTheTableOfTheLimitIsBounded(t *testing.T) {
	var l keyLimit
	now := time.Unix(1_800_000_000, 0)
	for i := range maxWorkloads + 10 {
		if _, ok := l.take(workload{serviceAccount: strconv.Itoa(i)}, now); !ok {
			t.Fatal("a new workload was refused")
		}
	}
	if len(l.full) > maxWorkloads {
		t.Errorf("%d workloads are kept", len(l.full))
	}
}
