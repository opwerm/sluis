package sessiond

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
)

// Refreshes that overlap and would get the same tokens share one signing (REQ-SESS-078): a proxy refreshes once for
// each request that it holds, and a card signs only a few times a second. Only the signing is shared. Every caller proves
// its client, passes every check, writes (or, for a retry, reads the chain again) and is recorded on its own, so who is
// refused and when a chain ends do not change. Nothing is shared between nodes.
//
// A signing runs on a context of its own, so a caller that leaves does not take it from the others, and it goes on when
// they have all left, within the bounds below (REQ-SESS-079).
const (
	// heldForNobody bounds, together, the signings that go on with no caller waiting and the results that are kept for a
	// caller that left. A new one takes the place of the oldest kept result; when none is kept, a signing stops as its
	// last caller leaves.
	heldForNobody = 16
	// signingTime is how long a signing may take, from its start: two signatures of at most 10 s each (signer). A caller
	// that joins a signing near that end gets its timeout, and starts a new one with its next try.
	signingTime = 20 * time.Second
	// signingKeep is how long the result of a signing that a caller left stays in memory, for that caller's next try.
	signingKeep = 5 * time.Second
)

// errNotAdmitted says that a new signing was needed and the caller may not start one (signrate.go).
var errNotAdmitted = errors.New("sessiond: the signing is not admitted")

// signedTokens is what a signing gives: the answer, and the end of the access token, from which each caller's expires_in
// is worked out.
type signedTokens struct {
	response  tokenResponse
	expiresAt int64
}

// signings are the signings that run, and the few results that are kept, by what the tokens would say.
type signings struct {
	mu        sync.Mutex
	m         map[[sha256.Size]byte]*signing
	abandoned int        // running, with nobody waiting
	kept      []*signing // ended, with a result that is kept; the oldest first
	time      time.Duration
	keep      time.Duration
}

type signing struct {
	key    [sha256.Size]byte
	done   chan struct{}
	cancel context.CancelFunc
	// Under signings.mu.
	waiters int
	left    bool // a caller left before the end
	ended   bool
	timer   *time.Timer // drops a kept result
	// Written once, before done is closed.
	result signedTokens
	err    error
}

func newSignings() *signings {
	return &signings{m: map[[sha256.Size]byte]*signing{}, time: signingTime, keep: signingKeep}
}

// share gives the tokens of key: those of a signing that runs or is kept for it, otherwise it starts sign. admit is asked
// only by a caller that would start one; nil admits.
func (g *signings) share(ctx context.Context, key [sha256.Size]byte, admit func() bool, sign func(context.Context) (signedTokens, error)) (signedTokens, error) {
	g.mu.Lock()
	e := g.m[key]
	switch {
	case e == nil:
		if admit != nil && !admit() {
			g.mu.Unlock()
			return signedTokens{}, errNotAdmitted
		}
		own, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.time)
		e = &signing{key: key, done: make(chan struct{}), cancel: cancel}
		g.m[key] = e
		go g.run(own, key, e, sign)
	case e.waiters == 0 && !e.ended:
		g.abandoned--
	}
	e.waiters++
	g.mu.Unlock()

	select {
	case <-e.done:
	case <-ctx.Done():
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	e.waiters--
	listed := g.m[key] == e
	if !e.ended {
		e.left = true
		if e.waiters == 0 && listed {
			if g.place() {
				g.abandoned++
			} else {
				e.cancel()
				delete(g.m, key)
			}
		}
		code := connect.CodeCanceled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = connect.CodeDeadlineExceeded
		}
		return signedTokens{}, unavailable("signer", connect.NewError(code, ctx.Err()))
	}
	// With nobody gone early, nothing is held after the last answer.
	if e.waiters == 0 && !e.left && listed {
		delete(g.m, key)
	}
	return e.result, ownError(e.err)
}

// run makes the tokens of e.
func (g *signings) run(ctx context.Context, key [sha256.Size]byte, e *signing, sign func(context.Context) (signedTokens, error)) {
	defer e.cancel()
	var (
		result signedTokens
		err    error
	)
	// Deferred, so that the callers are answered whatever happens in sign: a panic here is on no request's goroutine.
	defer func() {
		if p := recover(); p != nil {
			slog.Error("internal error", "step", "signing")
			err = connect.NewError(connect.CodeInternal, errors.New("sessiond: signing failed"))
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		e.result, e.err, e.ended = result, err, true
		defer close(e.done)
		if g.m[key] != e {
			return // stopped, or dropped past the bound
		}
		if e.waiters == 0 {
			g.abandoned--
		}
		switch {
		case err != nil:
			// A failure is not kept: the next caller starts afresh. Those who wait have e.
			delete(g.m, key)
		case e.left && g.place():
			g.kept = append(g.kept, e)
			e.timer = time.AfterFunc(g.keep, func() {
				g.mu.Lock()
				defer g.mu.Unlock()
				if g.m[key] == e {
					g.drop(e)
				}
			})
		case e.left:
			// No place to keep it. Those who wait have e; with nobody waiting there is always a place, e's own.
			delete(g.m, key)
		}
	}()
	result, err = sign(ctx)
}

// place says there is room for one more that is held for nobody, and makes it by dropping the oldest kept result if
// that is what it takes. The caller holds mu.
func (g *signings) place() bool {
	if g.abandoned+len(g.kept) < heldForNobody {
		return true
	}
	if len(g.kept) == 0 {
		return false
	}
	g.drop(g.kept[0])
	return true
}

// drop forgets a kept result. The caller holds mu.
func (g *signings) drop(e *signing) {
	e.timer.Stop()
	g.kept = slices.DeleteFunc(g.kept, func(k *signing) bool { return k == e })
	delete(g.m, e.key)
}

// stop cancels every signing and drops every result, and waits for none.
func (g *signings) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, e := range g.m {
		e.cancel()
		if e.timer != nil {
			e.timer.Stop()
		}
	}
	clear(g.m)
	g.kept = nil
	g.abandoned = 0
}

// ownError is a caller's own copy of the error of a shared signing: an error of a call may be written to while it is
// answered.
func ownError(err error) error {
	switch {
	case err == nil, errors.Is(err, errSessionOver):
		return err
	case connect.CodeOf(err) == connect.CodeInternal:
		return internal("signing", err)
	}
	return unavailable("signer", err)
}

// signingKey names everything that the tokens of a refresh say, but for iat, exp and jti, and everything that their
// lifetimes follow from. Two refreshes with one key would get the same claims and the same refresh token, and so one pair
// of tokens answers both. It is a hash, so that no token is kept as a name.
func signingKey(tc *tokenCtx, agent bool, in mintInput) ([sha256.Size]byte, error) {
	k := struct {
		Agent                                                        bool
		Tenant, Issuer, Client, Algorithm, Person, SID, Scope, Nonce string
		Refresh                                                      string
		ACR                                                          *string
		AMR                                                          []string
		AMRPresent, HasAuthTime                                      bool
		AuthTime, ChainEnd                                           time.Time
		Groups, Held, ResourceGroups                                 []string
		Lifetimes                                                    Lifetimes
		ClientCap                                                    time.Duration
		Resource, ResourceClient                                     string
		ResourceClientCap, ResourceCap                               time.Duration
		Changes                                                      bool
	}{
		Agent: agent, Tenant: tc.tenant, Issuer: tc.boundary.GetIssuer(), Client: tc.client.GetId(), Algorithm: tc.client.GetSigningAlg(),
		Person: in.person, SID: in.sid, Scope: in.scope, Nonce: in.nonce, Refresh: in.refresh,
		ACR: in.assure.acr, AMR: in.assure.amr, AMRPresent: in.assure.amrPresent, HasAuthTime: in.assure.hasAuthTime,
		AuthTime: in.assure.authTime, ChainEnd: in.chainEnd, Groups: in.groups, Held: in.held,
		Lifetimes: tc.life, ClientCap: tc.client.GetTtlCap().AsDuration(),
	}
	if r := in.resource; r != nil {
		k.Resource, k.ResourceClient = r.uri(), r.clientID()
		k.ResourceClientCap, k.ResourceCap = r.client.GetTtlCap().AsDuration(), r.resource.GetTtlCap().AsDuration()
		k.ResourceGroups = groupsOf(in.held, r.client)
		k.Changes = agent && changesSomething(r.client, strings.Fields(in.scope))
	}
	b, err := json.Marshal(k)
	if err != nil {
		return [sha256.Size]byte{}, internal("signing key", err)
	}
	return sha256.Sum256(b), nil
}
