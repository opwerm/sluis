//go:build sluis_test

package sessiond_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"sluis.id/actors/session/internal/sessiond"
)

// A refresh signs its tokens before it writes the rotation of the refresh token (refresh.go).

// settled waits until no signing of s runs on, as when a signing that a caller left has ended.
func settled(t *testing.T, s *sessiond.Service) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, waiting, abandoned := s.Signings(); waiting == 0 && abandoned == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a signing does not end")
		}
	}
}

// cardSignature is what one signature of a card takes.
const cardSignature = 160 * time.Millisecond

// A caller gives up after 2 seconds, waits 2 seconds and tries again with the token it has. For more than 30 seconds the
// card is busy, with six signatures ahead of each one, so that the two tokens of a refresh take more than 2 seconds.
// When the card is free again the caller is answered, and the session is there: nothing was spent by the tries that it
// left. Here the signing that a caller leaves fails with it, so that only what signing first gives is at work.
//
// verifies: REQ-SESS-077
func TestRefreshOfACallerThatGivesUpWhileTheCardSignsCanBeTriedAgain(t *testing.T) {
	const (
		patience = 2 * time.Second
		pause    = 2 * time.Second
		busyFor  = 34 * time.Second
	)
	e := newEnv(t, nil)
	first, _ := e.redeemed()
	rt1 := first["refresh_token"].(string)
	sid, _, _ := strings.Cut(rt1, ".")

	start := e.clk.now()
	var began time.Time
	var giveUp context.CancelFunc
	e.signer.hook(func(context.Context) error {
		takes := cardSignature
		if e.clk.now().Sub(start) < busyFor {
			takes = 7 * cardSignature
		}
		e.clk.advance(takes)
		if e.clk.now().Sub(began) > patience {
			giveUp()
			return connect.NewError(connect.CodeCanceled, context.Canceled)
		}
		return nil
	})
	tries := 0
	for e.clk.now().Sub(start) < 2*busyFor {
		began = e.clk.now()
		ctx, cancel := context.WithCancel(context.Background())
		giveUp = cancel
		res, err := e.svc.Token(ctx, connect.NewRequest(refreshRequest(rt1)))
		cancel()
		settled(t, e.svc)
		tries++
		if err == nil {
			if res.Msg.GetStatus() != http.StatusOK {
				t.Fatalf("try %d, %v after the first: %d %s; %d ends of a chain", tries, began.Sub(start), res.Msg.GetStatus(),
					res.Msg.GetBody(), e.count("session.chain.end", ""))
			}
			if began.Sub(start) < busyFor-patience {
				t.Fatalf("the card was not busy: answered %v after the first try", began.Sub(start))
			}
			if n := e.count("session.chain.end", ""); n != 0 {
				t.Errorf("%d chain ends", n)
			}
			if chain, _, ok := e.chain(sid); !ok || chain.GetGeneration() != 1 {
				t.Errorf("chain there %v, generation %d", ok, chain.GetGeneration())
			}
			return
		}
		e.clk.advance(began.Add(patience + pause).Sub(e.clk.now()))
	}
	t.Fatalf("no answer in %d tries", tries)
}

// A signature that fails, and a caller that leaves during the first or the second signature, write nothing: the chain is
// the version it was, and the same token rotates afterwards, as a first use and not as a retry.
//
// verifies: REQ-SESS-077
func TestRefreshThatIsNotSignedWritesNothing(t *testing.T) {
	for name, leaveAt := range map[string]int32{"the signer fails": 0, "the caller leaves at the first signature": 1, "the caller leaves at the second signature": 2} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			first, _ := e.redeemed()
			rt1 := first["refresh_token"].(string)
			sid, _, _ := strings.Cut(rt1, ".")
			_, version, _ := e.chain(sid)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var signatures atomic.Int32
			e.signer.hook(func(context.Context) error {
				switch n := signatures.Add(1); {
				case leaveAt == 0:
					return connect.NewError(connect.CodeUnavailable, errors.New("broken"))
				case n == leaveAt:
					cancel()
					return connect.NewError(connect.CodeCanceled, context.Canceled)
				}
				return nil
			})
			if res, err := e.svc.Token(ctx, connect.NewRequest(refreshRequest(rt1))); err == nil {
				t.Fatalf("answered %d %s", res.Msg.GetStatus(), res.Msg.GetBody())
			}
			settled(t, e.svc)
			if _, now, ok := e.chain(sid); !ok || now != version {
				t.Fatalf("chain there %v, version %d (was %d)", ok, now, version)
			}
			e.signer.hook(nil)
			if r := e.token(refreshRequest(rt1)); r.GetStatus() != http.StatusOK {
				t.Fatalf("the same token: %d %s", r.GetStatus(), r.GetBody())
			}
			if granted, replays := e.grants(); granted != 1 || replays != 0 {
				t.Errorf("%d granted, %d of them replays", granted, replays)
			}
		})
	}
}

// A sign-out or a hold that comes while the tokens are being signed: no token leaves, for a rotation (its write finds
// the chain gone) and for a retry (which reads the chain once more after the signing), for both classes of session.
// A hold is made as the operator's command makes it: the hold, and then the end of the person's sign-ins.
//
// verifies: REQ-SESS-077
func TestNoTokenLeavesForASessionThatEndsWhileItsRefreshSigns(t *testing.T) {
	for _, agent := range []bool{false, true} {
		for _, hold := range []bool{false, true} {
			for _, retry := range []bool{false, true} {
				name := map[bool]string{false: "a person", true: "an agent"}[agent] + ", " +
					map[bool]string{false: "signed out", true: "held"}[hold] + ", " +
					map[bool]string{false: "rotation", true: "retry"}[retry]
				t.Run(name, func(t *testing.T) {
					var (
						e           *env
						o           *operators
						rt, person  string
						asOperator  = func(act func()) { act() }
						sessionThen = 0
					)
					if agent {
						e = agentEnv(t)
						e.becomes("")
						o = operatorsOf(e)
						e.becomes("agent")
						e.mfa("alice", 0)
						_, _, rt = e.issued(scopeRead)
						person = "workforce/alice"
						asOperator = func(act func()) {
							e.becomes("")
							defer e.becomes("agent")
							act()
						}
					} else {
						o = newOperators(t)
						e = o.env
						e.says(otherWho, acrMFA, 0)
						first, _ := e.redeemed()
						rt, person = first["refresh_token"].(string), otherPerson
					}
					if retry {
						if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK {
							t.Fatalf("the rotation: %d %s", r.GetStatus(), r.GetBody())
						}
						sessionThen = 1
					}
					var once sync.Once
					ended := false
					e.signer.hook(func(context.Context) error {
						once.Do(func() {
							asOperator(func() {
								var err error
								if hold {
									_, err = o.hold(person, why)
								}
								if err == nil {
									_, err = o.endAll(person)
								}
								if err != nil {
									t.Error(err)
								}
							})
							ended = !e.hasChain(sidOf(rt))
						})
						return nil
					})
					r := e.token(refreshRequest(rt))
					if b := body(t, r); r.GetStatus() != http.StatusBadRequest || b["error"] != "invalid_grant" || b["access_token"] != nil || b["refresh_token"] != nil {
						t.Errorf("%d %s", r.GetStatus(), r.GetBody())
					}
					if !ended || e.hasChain(sidOf(rt)) {
						t.Errorf("the session was ended during the signing: %v, is there now: %v", ended, e.hasChain(sidOf(rt)))
					}
					if granted, _ := e.grants(); granted != sessionThen {
						t.Errorf("%d refreshes granted, want %d", granted, sessionThen)
					}
				})
			}
		}
	}
}

// Two replicas that are asked with one token at once each sign their own pair, and one of them rotates: nobody is signed
// out. A replica that starts afterwards, as after a restart, answers the token as a retry.
//
// verifies: REQ-SESS-013, REQ-SESS-077
func TestTwoReplicasSignForOneTokenAndOneRotates(t *testing.T) {
	e := newEnv(t, nil)
	first, _ := e.redeemed()
	rt1 := first["refresh_token"].(string)
	sid, _, _ := strings.Cut(rt1, ".")
	_, before, _ := e.chain(sid)
	signed := len(e.signer.requests())

	// A replica that stops before the write has spent nothing.
	stopped := e.replica()
	ctx, cancel := context.WithCancel(context.Background())
	e.signer.hook(func(context.Context) error {
		cancel()
		return connect.NewError(connect.CodeCanceled, context.Canceled)
	})
	if _, err := stopped.Token(ctx, connect.NewRequest(refreshRequest(rt1))); err == nil {
		t.Fatal("answered")
	}

	// Each replica is held at its first signature until both are there: both have read the chain at one version.
	var arrived, done sync.WaitGroup
	arrived.Add(2)
	release := make(chan struct{})
	var calls atomic.Int32
	e.signer.hook(func(context.Context) error {
		if calls.Add(1) <= 2 {
			arrived.Done()
			<-release
		}
		return nil
	})
	tokens := make([]string, 2)
	for i, s := range []*sessiond.Service{e.svc, e.replica()} {
		done.Go(func() {
			if status, b := tokenAt(t, s, rt1); status == http.StatusOK {
				tokens[i], _ = b["refresh_token"].(string)
			}
		})
	}
	arrived.Wait()
	close(release)
	done.Wait()

	if tokens[0] == "" || tokens[0] != tokens[1] {
		t.Fatalf("answers %q", tokens)
	}
	if n := len(e.signer.requests()) - signed; n != 4 {
		t.Errorf("%d signatures, want 4", n)
	}
	if chain, version, ok := e.chain(sid); !ok || version != before+1 || chain.GetGeneration() != 1 {
		t.Errorf("chain there %v, version %d (was %d), generation %d", ok, version, before, chain.GetGeneration())
	}
	if status, b := tokenAt(t, e.replica(), rt1); status != http.StatusOK || b["refresh_token"] != tokens[0] {
		t.Errorf("a replica that started after the write: %d %v", status, b)
	}
	if granted, replays := e.grants(); granted != 3 || replays != 2 {
		t.Errorf("%d granted, %d of them replays", granted, replays)
	}
	if n := e.count("session.chain.end", ""); n != 0 {
		t.Errorf("%d chain ends", n)
	}
}

// The 30 seconds of the replaced token count from the rotation, which is written after the signing, and not from the
// moment the request arrived.
//
// verifies: REQ-SESS-077, REQ-SESS-014
func TestRefreshWindowCountsFromTheRotationAfterASlowSigning(t *testing.T) {
	e := newEnv(t, nil)
	first, _ := e.redeemed()
	rt1 := first["refresh_token"].(string)
	sid, _, _ := strings.Cut(rt1, ".")
	e.signer.hook(func(context.Context) error {
		e.clk.advance(10 * time.Second)
		return nil
	})
	rt2 := body(t, e.token(refreshRequest(rt1)))["refresh_token"].(string)
	e.signer.hook(nil)
	if chain, _, ok := e.chain(sid); !ok || !chain.GetRefreshedAt().AsTime().Equal(e.clk.now()) {
		t.Errorf("the rotation is stamped %v, want %v", chain.GetRefreshedAt().AsTime(), e.clk.now())
	}
	// 40 s after the request arrived, 20 s after the rotation.
	e.clk.advance(20 * time.Second)
	if r := e.token(refreshRequest(rt1)); r.GetStatus() != http.StatusOK || body(t, r)["refresh_token"] != rt2 {
		t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
	}
	e.clk.advance(testGrace - 20*time.Second + time.Second)
	assertOAuth(t, e.token(refreshRequest(rt1)), http.StatusBadRequest, "invalid_grant")
	if _, _, ok := e.chain(sid); ok {
		t.Fatal("the chain survived a token that was spent 31 s before")
	}
}

// A session whose absolute limit passes while the tokens are signed is not rotated: it is over.
//
// verifies: REQ-SESS-077
func TestRefreshWhoseSessionEndsByItsLimitWhileItSigns(t *testing.T) {
	e := newEnv(t, nil) // absolute limit 12 hours, idle limit 8
	first, _ := e.redeemed()
	rt1 := first["refresh_token"].(string)
	sid, _, _ := strings.Cut(rt1, ".")
	e.clk.advance(7 * time.Hour)
	rt2 := body(t, e.token(refreshRequest(rt1)))["refresh_token"].(string)
	e.clk.advance(5*time.Hour - 10*time.Second)
	e.signer.hook(func(context.Context) error {
		e.clk.advance(6 * time.Second)
		return nil
	})
	assertOAuth(t, e.token(refreshRequest(rt2)), http.StatusBadRequest, "invalid_grant")
	if _, _, ok := e.chain(sid); ok {
		t.Error("the chain is there past its limit")
	}
	if n := e.count("session.refresh", "expired"); n != 1 {
		t.Errorf("%d refusals for expiry, want 1", n)
	}
}

// A request that is still signing while its token and the next one both rotate is two rotations late when it comes to
// write: the chain ends (afterLostRace), as for any token two rotations old.
//
// verifies: REQ-SESS-014
func TestRefreshThatSignsThroughTwoRotationsEndsTheChain(t *testing.T) {
	e := newEnv(t, nil)
	first, _ := e.redeemed()
	rt1 := first["refresh_token"].(string)
	sid, _, _ := strings.Cut(rt1, ".")

	entered, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	e.signer.hook(func(context.Context) error {
		if held.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return nil
	})
	var status int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		status, _ = tokenAt(t, e.replica(), rt1)
	}()
	<-entered
	rt2 := body(t, e.token(refreshRequest(rt1)))["refresh_token"].(string)
	rt3 := body(t, e.token(refreshRequest(rt2)))["refresh_token"].(string)
	close(release)
	<-done

	if status != http.StatusBadRequest {
		t.Fatalf("the slow request was answered %d", status)
	}
	if _, _, ok := e.chain(sid); ok {
		t.Fatal("the chain survived")
	}
	assertOAuth(t, e.token(refreshRequest(rt3)), http.StatusBadRequest, "invalid_grant")
	if n := e.count("session.chain.end", ""); n != 1 {
		t.Errorf("%d chain ends, want 1", n)
	}
	if n := e.count("session.refresh", "reuse"); n != 1 {
		t.Errorf("%d refusals for reuse, want 1", n)
	}
}
