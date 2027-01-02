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
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
)

// Refreshes that overlap and would get the same tokens share one signing (refresh_share.go).

// until waits for a condition on the signings of s.
func until(t *testing.T, s *sessiond.Service, what string, ok func(held, waiting, abandoned int) bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		held, waiting, abandoned := s.Signings()
		if ok(held, waiting, abandoned) {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%s: %d signings, %d waiting, %d with nobody", what, held, waiting, abandoned)
			return
		}
	}
}

func waitingFor(n int) func(int, int, int) bool {
	return func(_, waiting, _ int) bool { return waiting == n }
}

func nothingHeld(held, _, _ int) bool { return held == 0 }

// holdSigning makes every signature wait until release is called, or until its signing is stopped. stopped counts the
// latter.
func (e *env) holdSigning() (release func(), stopped *atomic.Int32) {
	out := make(chan struct{})
	stopped = new(atomic.Int32)
	e.signer.hook(func(ctx context.Context) error {
		select {
		case <-out:
			return nil
		case <-ctx.Done():
			stopped.Add(1)
			return connect.NewError(connect.CodeCanceled, ctx.Err())
		}
	})
	var once sync.Once
	return func() { once.Do(func() { close(out) }) }, stopped
}

// pending is one refresh that runs beside the test.
type pending struct {
	status int32
	body   map[string]any
	err    error
	done   chan struct{}
}

func (e *env) ask(ctx context.Context, r *sessionv2alpha1.TokenRequest) *pending {
	a := &pending{done: make(chan struct{})}
	go func() {
		defer close(a.done)
		res, err := e.svc.Token(ctx, connect.NewRequest(r))
		if a.err = err; err == nil {
			a.status, a.body = res.Msg.GetStatus(), body(e.t, res.Msg)
		}
	}()
	return a
}

func (a *pending) wait() *pending { <-a.done; return a }

func (e *env) liveChain() (rt, sid string) {
	e.t.Helper()
	first, _ := e.redeemed()
	rt = first["refresh_token"].(string)
	sid, _, _ = strings.Cut(rt, ".")
	return rt, sid
}

// Twenty refreshes of one token at once, against a card that takes 160 ms for a signature and makes one at a time: two
// signatures, one pair of tokens and one refresh token for all, one rotation and a record for each.
//
// verifies: REQ-SESS-078
func TestOverlappingRefreshesShareOneSigning(t *testing.T) {
	const requests = 20
	e := newEnv(t, nil)
	rt, sid := e.liveChain()
	_, before, _ := e.chain(sid)
	signed := len(e.signer.requests())
	var card sync.Mutex
	e.signer.hook(func(context.Context) error {
		card.Lock()
		defer card.Unlock()
		until(t, e.svc, "all have joined", waitingFor(requests))
		time.Sleep(cardSignature)
		return nil
	})

	start := time.Now()
	all := make([]*pending, requests)
	for i := range all {
		all[i] = e.ask(context.Background(), refreshRequest(rt))
	}
	for _, a := range all {
		a.wait()
	}
	t.Logf("%d refreshes answered in %v", requests, time.Since(start))

	for i, a := range all {
		if a.err != nil || a.status != http.StatusOK {
			t.Fatalf("answer %d: %v %d %v", i, a.err, a.status, a.body)
		}
		for _, member := range []string{"access_token", "id_token", "refresh_token"} {
			if a.body[member] != all[0].body[member] {
				t.Errorf("answer %d has another %s", i, member)
			}
		}
	}
	if n := len(e.signer.requests()) - signed; n != 2 {
		t.Errorf("%d signatures, want 2", n)
	}
	if chain, version, ok := e.chain(sid); !ok || version != before+1 || chain.GetGeneration() != 1 {
		t.Errorf("chain there %v, version %d (was %d), generation %d", ok, version, before, chain.GetGeneration())
	}
	if granted, replays := e.grants(); granted != requests || replays != requests-1 {
		t.Errorf("%d granted, %d of them replays", granted, replays)
	}
	if n := e.count("session.chain.end", ""); n != 0 {
		t.Errorf("%d chain ends", n)
	}
	// Nobody left, so nothing is held after the last answer.
	if held, _, _ := e.svc.Signings(); held != 0 {
		t.Errorf("%d signings are held", held)
	}
}

// An agent's refreshes share their one signature in the same way.
//
// verifies: REQ-SESS-078
func TestOverlappingRefreshesOfAnAgentShareOneSigning(t *testing.T) {
	const requests = 6
	e := agentEnv(t)
	_, _, rt := e.issued(scopeRead)
	signed := len(e.signer.requests())
	release, _ := e.holdSigning()
	all := make([]*pending, requests)
	for i := range all {
		all[i] = e.ask(context.Background(), refreshRequest(rt))
	}
	until(t, e.svc, "all have joined", waitingFor(requests))
	release()
	for i, a := range all {
		if a.wait(); a.err != nil || a.status != http.StatusOK || a.body["access_token"] != all[0].body["access_token"] {
			t.Fatalf("answer %d: %v %d %v", i, a.err, a.status, a.body)
		}
	}
	if n := len(e.signer.requests()) - signed; n != 1 {
		t.Errorf("%d signatures, want 1", n)
	}
}

// A caller gives up after 2 seconds and tries again 2 seconds later, and the card stays busy for good, so that no pair of
// tokens is ever signed within its patience. The signing that it leaves goes on and its result is kept, so the next try
// is answered, with no further signature.
//
// verifies: REQ-SESS-078, REQ-SESS-079
func TestRefreshOfACallerThatGivesUpOnABusyCardGetsTheSigningItLeft(t *testing.T) {
	const patience, pause = 2 * time.Second, 2 * time.Second
	e := newEnv(t, nil)
	rt, sid := e.liveChain()
	signed := len(e.signer.requests())
	var began time.Time
	var giveUp context.CancelFunc
	e.signer.hook(func(context.Context) error {
		e.clk.advance(7 * cardSignature)
		if e.clk.now().Sub(began) > patience {
			giveUp()
			until(t, e.svc, "the caller has left", waitingFor(0))
		}
		return nil
	})
	for try := 1; try <= 2; try++ {
		began = e.clk.now()
		ctx, cancel := context.WithCancel(context.Background())
		giveUp = cancel
		res, err := e.svc.Token(ctx, connect.NewRequest(refreshRequest(rt)))
		cancel()
		if err == nil {
			if try != 2 || res.Msg.GetStatus() != http.StatusOK {
				t.Fatalf("try %d: %d %s", try, res.Msg.GetStatus(), res.Msg.GetBody())
			}
			// The tokens were signed 4 s ago, and expires_in says what is left of them now.
			if b := body(t, res.Msg); b["expires_in"] != float64(600-4) {
				t.Errorf("expires_in = %v", b["expires_in"])
			}
			if n := len(e.signer.requests()) - signed; n != 2 {
				t.Errorf("%d signatures, want 2", n)
			}
			if chain, _, ok := e.chain(sid); !ok || chain.GetGeneration() != 1 || e.count("session.chain.end", "") != 0 {
				t.Errorf("chain there %v, generation %d", ok, chain.GetGeneration())
			}
			return
		}
		until(t, e.svc, "the signing has ended", func(_, waiting, abandoned int) bool { return waiting == 0 && abandoned == 0 })
		e.clk.advance(began.Add(patience + pause).Sub(e.clk.now()))
	}
	t.Fatal("no answer")
}

// Only refreshes that would get the same claims share: another scope, or a person who holds other groups by the time of
// the second request, has a signing of its own, and a request that policy refuses joins none.
//
// verifies: REQ-SESS-078
func TestRefreshesThatWouldNotGetTheSameTokensDoNotShare(t *testing.T) {
	withScope := func(rt, scope string) *sessionv2alpha1.TokenRequest {
		r := refreshRequest(rt)
		r.Scope = scope
		return r
	}
	for name, second := range map[string]func(e *env, rt string) *sessionv2alpha1.TokenRequest{
		"another scope": func(_ *env, rt string) *sessionv2alpha1.TokenRequest { return withScope(rt, "openid") },
		"other groups": func(e *env, rt string) *sessionv2alpha1.TokenRequest {
			e.policy.grantNames = []string{testGroup, "dev:other-app:user"}
			return refreshRequest(rt)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			p := newAuthorize()
			p.req.Scope = "openid profile"
			a := e.authorize(p.req)
			up := location(t, a)
			cb := e.callback(&sessionv2alpha1.CallbackRequest{Code: "c-share-0001", State: up.Query().Get("state"), Cookie: cookieValue(t, a)})
			rt := body(t, e.token(codeRequest(location(t, cb).Query().Get("code"), p)))["refresh_token"].(string)
			signed := len(e.signer.requests())

			release, _ := e.holdSigning()
			one := e.ask(context.Background(), refreshRequest(rt))
			until(t, e.svc, "the first signs", waitingFor(1))
			two := e.ask(context.Background(), second(e, rt))
			until(t, e.svc, "a signing of its own", func(held, waiting, _ int) bool { return held == 2 && waiting == 2 })
			release()
			for _, x := range []*pending{one.wait(), two.wait()} {
				if x.err != nil || x.status != http.StatusOK {
					t.Fatalf("%v %d %v", x.err, x.status, x.body)
				}
			}
			if one.body["access_token"] == two.body["access_token"] || one.body["refresh_token"] != two.body["refresh_token"] {
				t.Error("want two access tokens and one refresh token")
			}
			if n := len(e.signer.requests()) - signed; n != 4 {
				t.Errorf("%d signatures, want 4", n)
			}
		})
	}
	t.Run("a refused one", func(t *testing.T) {
		e := newEnv(t, nil)
		rt, _ := e.liveChain()
		release, _ := e.holdSigning()
		one := e.ask(context.Background(), refreshRequest(rt))
		until(t, e.svc, "the first signs", waitingFor(1))
		e.policy.decide = func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
			return &policyv2alpha1.DecideResponse{Decision: policyv2alpha1.Decision_DENY, DecisionId: "d-deny", Digest: "digest-1"}, nil
		}
		assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")
		if held, waiting, _ := e.svc.Signings(); held != 1 || waiting != 1 {
			t.Errorf("%d signings, %d waiting", held, waiting)
		}
		release()
		if x := one.wait(); x.err != nil || x.status != http.StatusOK {
			t.Fatalf("%v %d %v", x.err, x.status, x.body)
		}
	})
}

// A request with a wrong client secret, and one of another client, are refused before there is anything to join. The
// same client with its secret joins.
//
// verifies: REQ-SESS-078
func TestARefreshThatDoesNotProveItsClientNeverJoinsASigning(t *testing.T) {
	e := confEnv(t)
	code, v := confSignIn(e)
	rt := body(t, e.token(withPost(confCode(code, v), confSecret)))["refresh_token"].(string)
	refresh := func(client string) *sessionv2alpha1.TokenRequest {
		return &sessionv2alpha1.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, ClientId: client}
	}
	signed := len(e.signer.requests())
	release, _ := e.holdSigning()
	one := e.ask(context.Background(), withPost(refresh(confClient), confSecret))
	until(t, e.svc, "the first signs", waitingFor(1))

	assertOAuth(t, e.token(withPost(refresh(confClient), wrongSecret)), http.StatusUnauthorized, "invalid_client")
	assertOAuth(t, e.token(refresh(confClient)), http.StatusUnauthorized, "invalid_client")
	assertOAuth(t, e.token(withPost(refresh("conf-other"), "another-clients-secret")), http.StatusBadRequest, "invalid_grant")
	if held, waiting, _ := e.svc.Signings(); held != 1 || waiting != 1 {
		t.Errorf("%d signings, %d waiting", held, waiting)
	}

	two := e.ask(context.Background(), withBasic(refresh(confClient), confClient, confSecret))
	until(t, e.svc, "the second joins", waitingFor(2))
	release()
	for _, x := range []*pending{one.wait(), two.wait()} {
		if x.err != nil || x.status != http.StatusOK || x.body["access_token"] != one.body["access_token"] {
			t.Fatalf("%v %d %v", x.err, x.status, x.body)
		}
	}
	if n := len(e.signer.requests()) - signed; n != 2 {
		t.Errorf("%d signatures, want 2", n)
	}
}

// The first caller leaves and the others do not notice. When they have all left, the signing goes on, and its result is
// kept for a while and then dropped.
//
// verifies: REQ-SESS-078, REQ-SESS-079
func TestASharedSigningGoesOnWhenItsCallersLeave(t *testing.T) {
	t.Run("the first leaves", func(t *testing.T) {
		e := newEnv(t, nil)
		e.svc.SetSigningLimits(time.Minute, 50*time.Millisecond)
		rt, _ := e.liveChain()
		signed := len(e.signer.requests())
		release, stopped := e.holdSigning()
		ctx, leave := context.WithCancel(context.Background())
		one := e.ask(ctx, refreshRequest(rt))
		until(t, e.svc, "the first signs", waitingFor(1))
		two := e.ask(context.Background(), refreshRequest(rt))
		until(t, e.svc, "the second joins", waitingFor(2))
		leave()
		if one.wait(); one.err == nil {
			t.Fatalf("the one that left was answered %d", one.status)
		}
		release()
		if two.wait(); two.err != nil || two.status != http.StatusOK {
			t.Fatalf("%v %d %v", two.err, two.status, two.body)
		}
		if n := len(e.signer.requests()) - signed; n != 2 || stopped.Load() != 0 {
			t.Errorf("%d signatures, %d stopped", n, stopped.Load())
		}
		until(t, e.svc, "the kept result is dropped", nothingHeld)
	})
	t.Run("all leave", func(t *testing.T) {
		e := newEnv(t, nil)
		e.svc.SetSigningLimits(time.Minute, time.Minute)
		rt, _ := e.liveChain()
		signed := len(e.signer.requests())
		release, _ := e.holdSigning()
		ctx, leave := context.WithCancel(context.Background())
		one := e.ask(ctx, refreshRequest(rt))
		two := e.ask(ctx, refreshRequest(rt))
		until(t, e.svc, "both wait", waitingFor(2))
		leave()
		one.wait()
		two.wait()
		if held, waiting, abandoned := e.svc.Signings(); held != 1 || waiting != 0 || abandoned != 1 {
			t.Fatalf("%d signings, %d waiting, %d with nobody", held, waiting, abandoned)
		}
		release()
		until(t, e.svc, "it ends", func(held, _, abandoned int) bool { return held == 1 && abandoned == 0 })
		if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
		if n := len(e.signer.requests()) - signed; n != 2 {
			t.Errorf("%d signatures, want 2", n)
		}
	})
}

// Sixteen signings may go on with nobody waiting. The next one stops when its caller leaves, and one that a caller comes
// back to is not counted any more.
//
// verifies: REQ-SESS-079
func TestSigningsWithNobodyWaitingAreBounded(t *testing.T) {
	const bound = 16
	e := newEnv(t, nil)
	e.svc.SetSigningLimits(time.Minute, 50*time.Millisecond)
	tokens := make([]string, bound+1)
	for i := range tokens {
		tokens[i], _ = e.liveChain()
	}
	release, stopped := e.holdSigning()
	var reached atomic.Int32
	held := e.signer.hooked()
	e.signer.hook(func(ctx context.Context) error {
		reached.Add(1)
		return held(ctx)
	})
	for i, rt := range tokens {
		ctx, leave := context.WithCancel(context.Background())
		a := e.ask(ctx, refreshRequest(rt))
		until(t, e.svc, "it signs", waitingFor(1))
		for deadline := time.Now().Add(10 * time.Second); reached.Load() <= int32(i) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		leave()
		a.wait()
	}
	until(t, e.svc, "the seventeenth is gone", func(held, _, abandoned int) bool { return held == bound && abandoned == bound })
	for deadline := time.Now().Add(10 * time.Second); stopped.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if n := stopped.Load(); n != 1 {
		t.Errorf("%d signings were stopped, want 1", n)
	}
	back := e.ask(context.Background(), refreshRequest(tokens[0]))
	until(t, e.svc, "one is waited for again", func(_, waiting, abandoned int) bool { return waiting == 1 && abandoned == bound-1 })
	release()
	if back.wait(); back.err != nil || back.status != http.StatusOK {
		t.Fatalf("%v %d %v", back.err, back.status, back.body)
	}
	until(t, e.svc, "all are dropped", nothingHeld)
}

// The results kept for callers that left count in the same bound as the signings that go on without one: a node holds
// 16 for nobody, and the oldest kept result gives its place to a new one, kept or still signing.
//
// verifies: REQ-SESS-079
func TestKeptResultsAreBoundedWithTheSigningsNobodyWaitsFor(t *testing.T) {
	const bound = 16
	e := newEnv(t, nil)
	e.svc.SetSigningLimits(time.Minute, time.Minute)
	tokens := make([]string, bound+2)
	for i := range tokens {
		tokens[i], _ = e.liveChain()
	}
	// leaveOne starts a refresh, gives it up while its signature is held, and says how to let the signature finish.
	leaveOne := func(rt string) (release func(), stopped *atomic.Int32) {
		release, stopped = e.holdSigning()
		ctx, leave := context.WithCancel(context.Background())
		a := e.ask(ctx, refreshRequest(rt))
		until(t, e.svc, "it signs", waitingFor(1))
		leave()
		a.wait()
		return release, stopped
	}
	for _, rt := range tokens[:bound+1] {
		release, _ := leaveOne(rt)
		release()
		until(t, e.svc, "its result is kept", func(_, waiting, abandoned int) bool { return waiting == 0 && abandoned == 0 })
	}
	if held, _, _ := e.svc.Signings(); held != bound {
		t.Fatalf("%d results are kept, want %d", held, bound)
	}
	// One that still signs takes the place of the oldest result that is kept, and goes on.
	release, stopped := leaveOne(tokens[bound+1])
	until(t, e.svc, "one result gave its place", func(held, _, abandoned int) bool { return held == bound && abandoned == 1 })
	release()
	until(t, e.svc, "its result is kept", func(held, _, abandoned int) bool { return held == bound && abandoned == 0 })
	if n := stopped.Load(); n != 0 {
		t.Errorf("%d signings were stopped", n)
	}

	e.signer.hook(nil)
	signs := func(rt string) bool {
		before := len(e.signer.requests())
		if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK {
			t.Fatalf("%d %s", r.GetStatus(), r.GetBody())
		}
		return len(e.signer.requests()) != before
	}
	for _, i := range []int{bound + 1, bound, 2} {
		if signs(tokens[i]) {
			t.Errorf("the result of refresh %d was not kept", i)
		}
	}
	for _, i := range []int{0, 1} {
		if !signs(tokens[i]) {
			t.Errorf("the result of refresh %d, the oldest, was kept", i)
		}
	}
}

// A signing takes no longer than its limit, one that fails fails for all who wait and is not kept, and the end of the
// server stops what runs. Nothing is spent by any of them.
//
// verifies: REQ-SESS-079, REQ-SESS-077
func TestASharedSigningThatEndsBadlySpendsNothing(t *testing.T) {
	for name, end := range map[string]func(e *env, fail func()){
		"past its time": func(*env, func()) {},
		"it fails":      func(_ *env, fail func()) { fail() },
		"a stop":        func(e *env, _ func()) { e.svc.StopSignings() },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			if name == "past its time" {
				e.svc.SetSigningLimits(200*time.Millisecond, time.Minute)
			}
			rt, sid := e.liveChain()
			_, version, _ := e.chain(sid)
			failing := make(chan struct{})
			e.signer.hook(func(ctx context.Context) error {
				select {
				case <-failing:
					return connect.NewError(connect.CodeUnavailable, errors.New("broken"))
				case <-ctx.Done():
					return connect.NewError(connect.CodeCanceled, ctx.Err())
				}
			})
			all := []*pending{e.ask(context.Background(), refreshRequest(rt))}
			if name != "past its time" {
				all = append(all, e.ask(context.Background(), refreshRequest(rt)), e.ask(context.Background(), refreshRequest(rt)))
				until(t, e.svc, "all wait", waitingFor(3))
			}
			end(e, func() { close(failing) })
			for _, a := range all {
				if a.wait(); a.err == nil {
					t.Errorf("answered %d %v", a.status, a.body)
				}
			}
			until(t, e.svc, "nothing is kept", nothingHeld)
			if _, now, ok := e.chain(sid); !ok || now != version {
				t.Fatalf("chain there %v, version %d (was %d)", ok, now, version)
			}
			e.signer.hook(nil)
			if r := e.token(refreshRequest(rt)); r.GetStatus() != http.StatusOK {
				t.Fatalf("the next call: %d %s", r.GetStatus(), r.GetBody())
			}
		})
	}
}

// A token that was spent more than 30 seconds ago ends the chain although the result of a signing for it is still in
// memory: the check comes before anything is joined.
//
// verifies: REQ-SESS-014, REQ-SESS-078
func TestAKeptResultDoesNotAnswerASpentTokenAfterTheWindow(t *testing.T) {
	e := newEnv(t, nil)
	e.svc.SetSigningLimits(time.Minute, time.Minute)
	rt, sid := e.liveChain()
	rt2 := body(t, e.token(refreshRequest(rt)))["refresh_token"].(string)
	release, _ := e.holdSigning()
	ctx, leave := context.WithCancel(context.Background())
	a := e.ask(ctx, refreshRequest(rt))
	until(t, e.svc, "the retry signs", waitingFor(1))
	leave()
	a.wait()
	release()
	until(t, e.svc, "its result is kept", func(held, _, abandoned int) bool { return held == 1 && abandoned == 0 })
	signed := len(e.signer.requests())

	e.clk.advance(testGrace + time.Second)
	assertOAuth(t, e.token(refreshRequest(rt)), http.StatusBadRequest, "invalid_grant")
	if _, _, ok := e.chain(sid); ok {
		t.Fatal("the chain survived")
	}
	assertOAuth(t, e.token(refreshRequest(rt2)), http.StatusBadRequest, "invalid_grant")
	if n := len(e.signer.requests()); n != signed {
		t.Errorf("%d tokens were signed", n-signed)
	}
}

// From outside, overlapping refreshes of an RS256 client take one grant from the bound: that of the request that starts
// the signing.
//
// verifies: REQ-SESS-078, REQ-SEC-061
func TestOverlappingRefreshesTakeOneGrantFromTheRS256Bound(t *testing.T) {
	const requests = 5
	e := newEnv(t, func(o *options) { o.client.SigningAlg = "RS256" })
	rt, _ := e.liveChain()
	outside := func(rt string) *sessionv2alpha1.TokenRequest {
		r := refreshRequest(rt)
		r.Outside = true
		return r
	}
	release, _ := e.holdSigning()
	all := make([]*pending, requests)
	for i := range all {
		all[i] = e.ask(context.Background(), outside(rt))
	}
	until(t, e.svc, "all have joined", waitingFor(requests))
	release()
	for _, a := range all {
		if a.wait(); a.err != nil || a.status != http.StatusOK {
			t.Fatalf("%v %d %v", a.err, a.status, a.body)
		}
	}
	// The bound has two grants at once: one is left.
	next := all[0].body["refresh_token"].(string)
	r := e.token(outside(next))
	if r.GetStatus() != http.StatusOK {
		t.Fatalf("the second grant: %d %s", r.GetStatus(), r.GetBody())
	}
	if r := e.token(outside(body(t, r)["refresh_token"].(string))); r.GetStatus() != http.StatusTooManyRequests {
		t.Errorf("the third grant: %d %s", r.GetStatus(), r.GetBody())
	}
}
