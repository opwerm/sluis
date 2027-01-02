package sessiond

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"log/slog"
	"maps"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// refreshGrant exchanges a refresh token for a new pair of tokens and a new refresh token (RFC 6749 section 6).
//
// The refresh token is "<sid>.<secret>"; the chain is found by the sid and the secret is compared by its hash. The
// secret holds a generation and a tag (refreshSecret). Every refresh rotates the token, to the next generation.
// Presenting a spent one, of any older generation, ends the chain at once (0018 "Session chains", REQ-SESS-001,
// REQ-SESS-014), with one exception: the token the last rotation replaced is answered again, with the same successor, for 30 seconds, so
// that a retry or a racing replica does not sign a person out (REQ-SESS-013, refresh_grace.go).
// The idle limit counts from the last refresh and the absolute limit from the sign-in, and neither is reset by the
// other (0018 "Human sessions"). Policy decides again at every refresh, with the person's state, so a held person or
// a tightened policy ends the session at its next refresh.
//
// A person's session and an agent session are refreshed by this one function. What differs between them is a refreshClass
// (refresh_class.go), and nothing here asks for the class in another way. What a refresh gives is decided before the write
// that rotates, and the tokens are signed before it too: a refusal that does not end the chain, a failed signature and a
// caller that has gone leave the presented token as good as it was.
func (s *Service) refreshGrant(ctx context.Context, r *sessionv2alpha1.TokenRequest) (*connect.Response[typev2alpha1.HttpReply], error) {
	tc, done, err := s.tokenContextFor(ctx, r, actionRefresh, true)
	if done != nil || err != nil {
		return done, err
	}
	class := s.refreshClassOf(tc.client)
	clientSubj := clientSubject(tc.tenant, tc.client.GetId())
	sid, secret, generation, ok := splitRefresh(r.GetRefreshToken())
	if !ok {
		return s.refuse(ctx, tc, clientSubj, nil, reasonRefresh, errInvalidGrant()), nil
	}
	it, err := s.chains.Get(ctx, tc.tenant, sid)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return s.refuse(ctx, tc, clientSubj, nil, reasonRefresh, errInvalidGrant()), nil
	case err != nil:
		return nil, unavailable("store", err)
	}
	chain := it.Value
	if !equal(chain.GetClientId(), tc.client.GetId()) || !class.owns(chain) {
		return s.refuse(ctx, tc, clientSubj, nil, reasonRefresh, errInvalidGrant()), nil
	}
	person := personSubject(tc.tenant, chain.GetSubject())

	// A narrower scope is allowed, a wider one is not (RFC 6749 section 6).
	scope := chain.GetScope()
	if want := strings.Fields(r.GetScope()); len(want) > 0 {
		var ok bool
		if scope, ok = narrowScope(chain.GetScope(), want); !ok {
			return s.refuse(ctx, tc, person, nil, reasonScope, errInvalidScope()), nil
		}
	}

	// Which token is this? The current one rotates, and the hash says so with no call to key@. One of a generation
	// below the chain's is a reuse if its tag is the one key@ makes for that generation, unless it is the one the last
	// rotation replaced and that was moments ago (the grace window, below); a reuse ends the chain once policy has
	// given a grant to delete with. Any other is not a token of this chain, and nothing is decided for it: a
	// generation at or above the chain's that is not the current token, or a tag that is not the one made, is a guess.
	h := secretHash(secret)
	current := hashEqual(h, chain.GetRefreshHash())
	if !current && generation >= chain.GetGeneration() {
		return s.refuse(ctx, tc, person, nil, reasonRefresh, errInvalidGrant()), nil
	}

	var facts sessionv2alpha1.SignInFacts
	if err := s.keys.openChain(ctx, tc.tenant, sid, chain.GetSealedFacts(), &facts); err != nil {
		if errors.Is(err, errNotOurs) {
			return s.refuse(ctx, tc, person, nil, reasonRefresh, errInvalidGrant()), nil
		}
		return nil, unavailable("key", err)
	}
	// A chain with no salt is one made before refresh tokens carried a tag: its tokens are of the old form and are not
	// known now (the alpha testers sign in again).
	salt := facts.GetRefreshSalt()
	if len(salt) != refreshSaltLen {
		return s.refuse(ctx, tc, person, nil, reasonRefresh, errInvalidGrant()), nil
	}
	spent := false
	if !current {
		want, err := s.keys.refreshSecret(ctx, tc.tenant, sid, generation, salt)
		if err != nil {
			return nil, unavailable("key", err)
		}
		if !equal(want, secret) {
			return s.refuse(ctx, tc, person, nil, reasonRefresh, errInvalidGrant()), nil
		}
		spent = true
	}
	assure := assuranceFrom(chain.GetAuthTime(), chain.Acr, chain.GetAmr(), chain.GetAmrPresent())
	state, err := s.stateOf(ctx, tc.tenant, chain.GetSubject())
	if err != nil {
		return nil, unavailable("store", err)
	}
	q := question{
		tenant: tc.tenant, subject: chain.GetSubject(), accounts: facts.GetAccounts(), state: state,
		client: tc.client, assure: assure, now: tc.now, verbs: []string{"update", "delete"},
	}
	v, err := s.decide(ctx, q)
	if err != nil {
		return nil, unavailable("policy", err)
	}
	if !v.allow {
		// A person who was signed out and is held as well: the program is told, although nothing can end the chain (tellSignedOut).
		signedOut, err := class.signedOut(ctx, tc.tenant, chain)
		if err != nil {
			return nil, err
		}
		if signedOut {
			if err := s.tellSignedOut(ctx, tc, sid, chain); err != nil {
				return nil, err
			}
		}
		return s.refuse(ctx, tc, person, &v, deniedReason(state, v), class.denied(v)), nil
	}

	// A spent token is answered again, with the same successor and with no write, only when it is the one the chain's
	// last rotation replaced (the generation before the chain's) and the rotation was within the grace window. Every
	// other spent token, and that one later, is a theft or a replay: the chain ends and its refresh tokens end with it
	// (REQ-SESS-014).
	replay := spent && generation+1 == chain.GetGeneration() && inGrace(tc.now, chain.GetRefreshedAt())
	if spent && !replay {
		if err := s.deleteChain(ctx, tc, sid, v.grant, reasonReuse); err != nil {
			return nil, err
		}
		return s.refuse(ctx, tc, person, &v, reasonReuse, errInvalidGrant()), nil
	}

	// The token this presentation is answered with is a function of the chain and a generation, so a twin of this
	// request, on this replica or another, is answered with the same one (REQ-SESS-013): the next generation for the
	// current token, and the chain's own for the one it replaced.
	answer := chain.GetGeneration() + 1
	if replay {
		answer = chain.GetGeneration()
	}
	next, err := s.keys.refreshSecret(ctx, tc.tenant, sid, answer, salt)
	if err != nil {
		return nil, unavailable("key", err)
	}
	if replay && !isSuccessor(chain, next) {
		// The chain's token is not the one of its generation: it is not a chain this build made.
		return s.refuse(ctx, tc, person, &v, reasonRefresh, errInvalidGrant()), nil
	}

	// The sign-out of the browser ends the chains under its session. One that the sign-out did not reach ends here.
	signedOut, err := class.signedOut(ctx, tc.tenant, chain)
	if err != nil {
		return nil, err
	}
	if signedOut {
		if err := s.deleteChain(ctx, tc, sid, v.grant, reasonSignedOut); err != nil {
			return nil, err
		}
		return s.refuse(ctx, tc, person, &v, reasonSignedOut, errInvalidGrant()), nil
	}

	ends := chain.GetEndsAt().AsTime()
	// The idle limit counts from the stamp of the last rotation as it is. A stamp from the future (a replica that runs ahead)
	// leaves the end after now whether or not it is cut back to now, so there is nothing to clamp: the chain is not ended for
	// it, and it idles out later by as much as that replica is ahead (see inGrace).
	idleEnd := chain.GetRefreshedAt().AsTime().Add(class.idle(tc.life))
	if !tc.now.Before(ends) || !tc.now.Before(idleEnd) {
		if err := s.deleteChain(ctx, tc, sid, v.grant, reasonExpired); err != nil {
			return nil, err
		}
		return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
	}

	// The resource of the chain is checked again at every refresh (REQ-CLIENT-025): the request's parameter here, and the rest
	// by the class. A refusal ends nothing: the chain is good for a refresh that fits.
	if !sameResource(r.GetResource(), chain.GetResource()) {
		return s.refuse(ctx, tc, person, &v, reasonResource, errInvalidTarget()), nil
	}
	terms, done, err := class.terms(ctx, tc, refreshAsk{chain: chain, person: person, q: q, v: v, scope: scope})
	if done != nil || err != nil {
		return done, err
	}

	// A retry writes nothing: the class may refuse it before anything is signed.
	if replay {
		switch err := class.standsForRetry(ctx, tc, sid); {
		case errors.Is(err, errSessionGone):
			return s.refuse(ctx, tc, person, &v, reasonRefresh, errInvalidGrant()), nil
		case err != nil:
			return nil, err
		}
	}

	// The tokens are signed before the rotation is written: a signature can take long, and a caller that gives up while it
	// waits has then spent nothing (REQ-SESS-077). They leave only after the write, or for a retry after one more read.
	// Refreshes that overlap and would get the same tokens share the signing (refresh_share.go).
	in := mintInput{
		person: chain.GetSubject(), sid: sid, scope: terms.scope, assure: assure,
		groups: groupsOf(v.grantNames, tc.client), chainEnd: ends, refresh: sid + "." + next, resource: terms.resource, held: v.grantNames,
	}
	key, err := signingKey(tc, isAgent(tc.client), in)
	if err != nil {
		return nil, err
	}
	var admit func() bool
	if !isAgent(tc.client) {
		// Before the token is rotated: a refusal here leaves it good for the same request a moment later. A caller that
		// joins a signing takes nothing from the bound.
		admit = func() bool { return s.admitSigning(fromOutside(ctx), tc.client, terms.scope) }
	}
	// The signing may outlive this request, so it has a copy of what it reads of it.
	own := *tc
	signed, err := s.signings.share(ctx, key, admit, func(ctx context.Context) (signedTokens, error) {
		out, err := class.issue(ctx, &own, in)
		return signedTokens{response: out, expiresAt: own.now.Unix() + out.ExpiresIn}, err
	})
	switch {
	case errors.Is(err, errNotAdmitted):
		return s.refuse(ctx, tc, person, &v, reasonSigningRate, errSigningRate()), nil
	case errors.Is(err, errSessionOver):
		return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
	case err != nil:
		return nil, err
	}

	if !replay {
		// The chain does not grow: the hash and the generation move on, and nothing is kept of the token that was replaced.
		rotated := proto.Clone(chain).(*sessionv2alpha1.SessionChain)
		rotated.Generation, rotated.RefreshHash = chain.GetGeneration()+1, secretHash(next)
		// The index goes with every write: store@ keeps none from the one before.
		ix, err := s.chainIndex(ctx, rotated.GetSubject())
		if err != nil {
			return nil, unavailable("key", err)
		}
		// The clock is read again: the signing took time, and the window of the replaced token counts from the rotation.
		now := s.now()
		if !now.Before(ends) {
			if err := s.deleteChain(ctx, tc, sid, v.grant, reasonExpired); err != nil {
				return nil, err
			}
			return s.refuse(ctx, tc, person, &v, reasonExpired, errInvalidGrant()), nil
		}
		rotated.RefreshedAt = timestamppb.New(now)
		// The chain keeps its absolute end: every write passes what is left of it as the lifetime, so a rotation never
		// extends the session (0018: "an absolute limit from the start of the session, never reset by use").
		_, err = s.chains.Update(ctx, tc.tenant, sid, rotated, it.Version, store.WithGrant(v.grant), store.WithTTL(ends.Sub(now)), store.WithIndex(indexBySubject, ix))
		switch {
		case errors.Is(err, store.ErrVersion) || errors.Is(err, store.ErrNotFound):
			// Another request moved the chain first. If it was this token's twin, this one is answered as the twin was.
			res, rerr := s.afterLostRace(ctx, tc, sid, next, person, &v)
			if res != nil || rerr != nil {
				return res, rerr
			}
			replay = true
		case err != nil:
			return nil, unavailable("store", err)
		}
	}
	if replay {
		// A replay writes nothing, so no conditional write says that the session was ended while the tokens were signed.
		switch _, err := s.chains.Get(ctx, tc.tenant, sid); {
		case errors.Is(err, store.ErrNotFound):
			return s.refuse(ctx, tc, person, &v, reasonRefresh, errInvalidGrant()), nil
		case err != nil:
			return nil, unavailable("store", err)
		}
	}
	record := refreshFacts(sid, replay)
	maps.Copy(record, terms.names)
	terms.resource.nameIn(record)
	if aerr := s.record(ctx, audited{
		action: tc.action, tenant: tc.tenant, subject: person, policy: terms.policy,
		sluis: tc.facts(record),
	}); aerr != nil {
		return nil, aerr
	}
	// The tokens may have been signed for another of the overlapping requests, and a moment ago.
	out := signed.response
	out.ExpiresIn = max(0, signed.expiresAt-s.now().Unix())
	return tokenOK(out)
}

// splitRefresh reads "<sid>.<secret>": a 26-character session id and the 43-character secret, whose first 8 bytes are
// the generation of the token (refreshSecret). It reads the generation and does not check the tag.
func splitRefresh(t string) (sid, secret string, generation uint64, ok bool) {
	sid, secret, ok = strings.Cut(t, ".")
	if !ok || len(sid) != cookieIDLen || len(secret) != 43 || store.ValidateID(sid) != nil || !vschar(secret, 43, false) {
		return "", "", 0, false
	}
	b, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(b) != 8+refreshTagLen {
		return "", "", 0, false
	}
	return sid, secret, binary.BigEndian.Uint64(b), true
}

// narrowScope returns the requested scopes if every one was granted, in the order they were granted.
func narrowScope(granted string, want []string) (string, bool) {
	have := map[string]bool{}
	for _, sc := range strings.Fields(granted) {
		have[sc] = true
	}
	asked := map[string]bool{}
	for _, sc := range want {
		if !have[sc] {
			return "", false
		}
		asked[sc] = true
	}
	var out []string
	for _, sc := range strings.Fields(granted) {
		if asked[sc] {
			out = append(out, sc)
		}
	}
	return strings.Join(out, " "), true
}

func hashEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// deleteChain ends a chain at once, under the grant of the decision in hand, and records the end once. Many
// presentations of one spent token can arrive together: each deletes at the version it read, only one succeeds, and
// only that one records the end, so a replay storm adds one record of an end and not one for each request. A chain
// that is gone already was ended, and recorded, by whoever ended it. A reuse tells the client (ADR 0060), and so does a sign-out
// that did not reach the chain, which is then told what the other sessions of the sign-in were told. An expiry does not: it ends
// at the client by the same limit.
func (s *Service) deleteChain(ctx context.Context, tc *tokenCtx, sid string, grant []byte, reason string) error {
	one, cancel := begun(ctx)
	defer cancel()
	_, err := s.endedChain(one, tc, sid, grant, 0, reason, reason == reasonReuse || reason == reasonSignedOut, nil)
	return err
}

// endedChain is deleteChain that also says whether this request ended the chain: false when the chain was gone already,
// so a caller that records more than the end (a revocation) records it only for the request that did the deleting. A caller
// that has just read the chain gives the version it read (0 for none) and the first delete is made at it with no new read:
// the read of a chain that is not there is a refusal that store@ audits (ADR 0005), and the chain is there but for a race.
// With tell, the client is owed a logout token, or the item that says it declares no address, written with the delete
// (logout.go). That item names person; nil is read off the chain.
func (s *Service) endedChain(ctx context.Context, tc *tokenCtx, sid string, grant []byte, read uint64, reason string, tell bool, person *logoutPerson) (bool, error) {
	var notice *storev2alpha1.Operation
	for range 3 {
		version := read
		read = 0
		if version == 0 || tell && person == nil {
			it, err := s.chains.Get(ctx, tc.tenant, sid)
			switch {
			case errors.Is(err, store.ErrNotFound):
				return false, nil
			case err != nil:
				return false, unavailable("store", err)
			}
			version = it.Version
			if tell && person == nil {
				person = &logoutPerson{index: s.logoutIndex(ctx, it.Value.GetSubject()), agent: it.Value.GetClass() == chainClassAgent}
			}
		}
		if tell {
			tell = false // once: the item is the same for every try
			var err error
			if notice, err = s.logoutNotice(ctx, tc.tenant, tc.client.GetId(), sid, *person, tc.now); err != nil {
				return false, err
			}
		}
		switch err := s.removeChain(ctx, tc.tenant, sid, version, grant, notice); {
		case err == nil:
			return true, s.recordChainEnd(ctx, tc, sid, reason)
		case errors.Is(err, store.ErrExists):
			notice, read = nil, version // the logout token of this session is owed already
			continue
		case errors.Is(err, store.ErrNotFound):
			return false, nil
		case errors.Is(err, store.ErrVersion):
			continue // a legitimate refresh moved the chain between the read and the delete: read again
		default:
			return false, unavailable("store", err)
		}
	}
	// Moved under every attempt: end it whatever the version is. The end is what is owed; the record is owed once.
	err := s.removeChain(ctx, tc.tenant, sid, 0, grant, notice)
	if errors.Is(err, store.ErrExists) {
		err = s.removeChain(ctx, tc.tenant, sid, 0, grant, nil)
	}
	switch {
	case err == nil:
		return true, s.recordChainEnd(ctx, tc, sid, reason)
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	default:
		return false, unavailable("store", err)
	}
}

func (s *Service) recordChainEnd(ctx context.Context, tc *tokenCtx, sid, reason string) error {
	// The end of a chain is recorded as a failure of the step that found the reason, and as the end of the session:
	// a rule on failed logons and a rule on session ends both see it.
	//
	// It is recorded after the delete, by the one request whose delete succeeded (deleteChain), so a storm records one.
	// It is best effort and counted (Emit), not required: the chain is gone whether the fact is accepted or not, and
	// answering unavailable then would hide the refusal and lose the fact all the same, with no loss counted and no
	// other request left to cover for it. A fact that is not accepted is in the count the next record carries
	// (ADR 0029, "Facts that are lost are counted"). A caller who has gone away does not stop it.
	ctx, cancel := owed(ctx)
	defer cancel()
	ev := s.event(audited{
		action: actionChainEnd, tenant: tc.tenant, subject: clientSubject(tc.tenant, tc.client.GetId()),
		sluis: map[string]any{"sid": sid, "reason": reason},
	})
	if err := s.opts.Audit.Emit(ctx, ev); err != nil {
		slog.Error("audit emit failed", "action", actionChainEnd.Name)
	}
	return nil
}

// endChain ends the chain of a replayed code. It asks policy for a grant to delete with: the person's facts are in
// the chain. A denial leaves the chain to expire, which it does within its absolute limit, and refusing the code is
// the answer either way.
func (s *Service) endChain(ctx context.Context, tc *tokenCtx, sid, reason string) error {
	it, err := s.chains.Get(ctx, tc.tenant, sid)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return unavailable("store", err)
	}
	chain := it.Value
	var facts sessionv2alpha1.SignInFacts
	if err := s.keys.openChain(ctx, tc.tenant, sid, chain.GetSealedFacts(), &facts); err != nil {
		if errors.Is(err, errNotOurs) {
			return nil
		}
		return unavailable("key", err)
	}
	state, err := s.stateOf(ctx, tc.tenant, chain.GetSubject())
	if err != nil {
		return unavailable("store", err)
	}
	v, err := s.decide(ctx, question{
		tenant: tc.tenant, subject: chain.GetSubject(), accounts: facts.GetAccounts(), state: state,
		client: tc.client, assure: assuranceFrom(chain.GetAuthTime(), chain.Acr, chain.GetAmr(), chain.GetAmrPresent()),
		now: tc.now, verbs: []string{"delete"},
	})
	if err != nil {
		return unavailable("policy", err)
	}
	if !v.allow {
		return nil
	}
	return s.deleteChain(ctx, tc, sid, v.grant, reason)
}
