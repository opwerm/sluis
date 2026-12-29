//go:build sluis_test

package programsd

import (
	"strconv"
	"testing"
	"time"
)

// verifies: REQ-KEYS-326
//
// Sixty calls in any minute, not in a minute of the clock. A refusal is told once a minute, with the number of those before it
// that were not, and is not counted as a call.
func TestTheLimitOfAMinuteSlides(t *testing.T) {
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	l := newLimits(func() time.Time { return now })
	in := func() bool {
		leave, over := l.enter("a")
		if over == nil {
			leave()
			leave() // a second time changes nothing
		}
		return over == nil
	}
	for i := range 60 {
		if !in() {
			t.Fatalf("call %d is refused", i+1)
		}
		now = now.Add(500 * time.Millisecond) // sixty calls in thirty seconds
	}
	if _, over := l.enter("a"); over == nil || !over.tell || over.why != "per_minute" || over.silent != 0 {
		t.Errorf("the sixty-first: %+v", over)
	}
	for range 7 {
		if _, over := l.enter("a"); over == nil || over.tell {
			t.Errorf("the next: %+v", over)
		}
	}
	now = now.Add(30 * time.Second) // the first call was a minute ago
	if !in() {
		t.Error("the first call is over, and another is refused")
	}
	if in() {
		t.Error("the second call is not over")
	}
	if l.m["a"].running != 0 {
		t.Errorf("%d calls run", l.m["a"].running)
	}
}

func TestTheRefusalsThatWereNotToldAreCounted(t *testing.T) {
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	l := newLimits(func() time.Time { return now })
	for range 10 {
		if _, over := l.enter("a"); over != nil {
			t.Fatal(over)
		}
	}
	for i := range 4 {
		if _, over := l.enter("a"); over == nil || over.why != "at_once" || over.tell != (i == 0) {
			t.Errorf("refusal %d: %+v", i, over)
		}
	}
	now = now.Add(time.Minute)
	if _, over := l.enter("a"); over == nil || !over.tell || over.silent != 3 {
		t.Errorf("a minute later: %+v", over)
	}
	if _, over := l.enter("b"); over != nil {
		t.Errorf("another identity: %+v", over)
	}
}

// verifies: REQ-KEYS-326
//
// All identities together have a limit too, whatever each of them may do. A call that ends makes room for one.
func TestTheCallsOfAllIdentitiesAreBounded(t *testing.T) {
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	l := newLimits(func() time.Time { return now })
	var leave func()
	for i := range callsInAll {
		out, over := l.enter(strconv.Itoa(i / callsAtOnce))
		if over != nil {
			t.Fatalf("call %d: %+v", i+1, over)
		}
		leave = out
	}
	if _, over := l.enter("new"); over == nil || over.why != "all_at_once" || !over.tell {
		t.Errorf("one more: %+v", over)
	}
	leave()
	leave() // a second time makes no more room
	if _, over := l.enter("new"); over != nil {
		t.Errorf("after one ended: %+v", over)
	}
	if _, over := l.enter("other"); over == nil || over.why != "all_at_once" {
		t.Errorf("the room was taken: %+v", over)
	}
}

// The memory of the limits has a bound: identities that did nothing for a minute are forgotten, and when none is left to forget
// a new one waits.
func TestTheIdentitiesAreBounded(t *testing.T) {
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	l := newLimits(func() time.Time { return now })
	for i := range maxIdentities {
		leave, over := l.enter(strconv.Itoa(i))
		if over != nil {
			t.Fatal(over)
		}
		if i != 0 {
			leave()
		}
	}
	if _, over := l.enter("new"); over == nil || over.why != "identities" || over.tell {
		t.Errorf("%+v", over)
	}
	now = now.Add(time.Minute)
	if _, over := l.enter("new"); over != nil {
		t.Errorf("a minute later: %+v", over)
	}
	if len(l.m) != 2 { // the one whose call still runs, and the new one
		t.Errorf("%d identities are kept", len(l.m))
	}
}
