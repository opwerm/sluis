//go:build sluis_test

package main

import (
	"context"
	"crypto/sha512"
	"fmt"
	"testing"
	"time"

	"atoom.id/key/releaser"

	"sluis.id/kits/go/pinrelease"
)

func asked(id string, at time.Time, text string) releaser.ReleaseRequest {
	return releaser.ReleaseRequest{Node: "node-b", ID: id, Time: at, Group: "test", RequestSHA384: sha512.Sum384([]byte(text))}
}

// The host allows a release of a request that is at most 5 minutes ahead and at most 15 minutes old by its own clock, again
// for the same id with the same text, and not for the same id with another text. It holds an id longer than any request under
// it is taken, in a memory with a bound.
//
// verifies: REQ-KEYS-293
func TestTheHostAllowsAFreshRequestOnceForItsId(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	rule := newReleaseRule(func() time.Time { return now })
	allow := func(r releaser.ReleaseRequest) error { return rule.Allow(context.Background(), r) }
	refused := func(what string, r releaser.ReleaseRequest) {
		t.Helper()
		if allow(r) == nil {
			t.Fatalf("%s was allowed", what)
		}
	}
	allowed := func(what string, r releaser.ReleaseRequest) {
		t.Helper()
		if err := allow(r); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	window, skew := pinrelease.RequestWindow(), pinrelease.ClockSkew
	if window != 15*time.Minute || skew != 5*time.Minute {
		t.Fatalf("window %s, skew %s; the rule is 15m and 5m", window, skew)
	}

	allowed("a request at the edge of the past", asked("old", now.Add(-window), "1"))
	allowed("a request at the edge of the future", asked("new", now.Add(skew), "2"))
	refused("a request older than the window", asked("older", now.Add(-window-time.Second), "3"))
	refused("a request further ahead than the skew", asked("newer", now.Add(skew+time.Second), "4"))
	refused("a request with no id", asked("", now, "5"))
	refused("a request with no time", asked("x", time.Time{}, "5"))
	r := asked("y", now, "5")
	r.Node = ""
	refused("a request with no node", r)

	allowed("a request", asked("id", now, "text"))
	allowed("the same request again", asked("id", now, "text"))
	refused("the same id with another text", asked("id", now, "other text"))
	allowed("the first text after the refusal", asked("id", now, "text"))

	// The id is held for as long as a request under it could be taken, and then it is too old to be taken at all.
	at := now
	now = at.Add(window)
	refused("another text under an id at the end of the window", asked("id", at, "other text"))
	now = at.Add(window + skew + time.Second)
	refused("an old request after its id is forgotten", asked("id", at, "text"))
	allowed("a fresh request", asked("z", now, "6"))
	if _, held := rule.seen["id"]; held {
		t.Fatal("an id is held after the window and the skew")
	}
	if _, held := rule.seen["new"]; !held {
		t.Fatal("an id whose request could still be taken was forgotten")
	}
}

// A full memory refuses a new id and forgets no live one.
func TestAFullMemoryOfRequestIdsRefuses(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	rule := newReleaseRule(func() time.Time { return now })
	for i := range maxAllowed {
		if err := rule.Allow(context.Background(), asked(fmt.Sprint(i), now, "t")); err != nil {
			t.Fatal(err)
		}
	}
	if rule.Allow(context.Background(), asked("one-more", now, "t")) == nil {
		t.Fatal("a new id was taken into a full memory")
	}
	if err := rule.Allow(context.Background(), asked("0", now, "t")); err != nil {
		t.Fatalf("a held id: %v", err)
	}
	if rule.Allow(context.Background(), asked("0", now, "u")) == nil {
		t.Fatal("a replay was allowed")
	}
}
