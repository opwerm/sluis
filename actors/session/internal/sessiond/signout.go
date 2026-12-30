package sessiond

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// Sign-out of the browser (0018 "Human sessions", 0059).
//
// The page of a person's sign-ins (sessions.go) ends this browser the same way, and other sign-ins with the functions of
// signins.go, which this file uses too.
//
//  1. GET /signout (SignOutPage) shows what signing out ends, with a form bound to the browser session.
//  2. POST /signout (SignOut) ends the human session chains that name the browser session, deletes the BrowserSession, ends
//     the chains that began meanwhile, and takes the tenant's entry out of the cookie.
//
// The session that ends is the one the sealed cookie names, and the chains are those of its subject that name it, so a
// request can end nobody else's. A client can start this page too (endsession.go, /end_session). A chain that names a
// BrowserSession also lives only while the item exists (sessionAlive, asked when a code is redeemed, again once its chain
// is written, and at every refresh), so a chain that the listing missed gets no more tokens. Agent sessions are not ended
// (0018), and the page says so. The session at the identity provider is not touched.

const (
	// labelChainSubject makes the by_subject index of a SessionChain: a keyed hash of the subject.
	labelChainSubject = "sluis-session-chain-subject-v1"

	// chainPage and chainPages bound the listing of one person's chains. A person with more chains than that is not signed
	// out with a partial listing: the request fails.
	chainPage  = 100
	chainPages = 50
)

// chainIndex is the by_subject index entry value of a person's chains.
func (s *Service) chainIndex(ctx context.Context, subject string) ([]byte, error) {
	ix, err := s.keys.mac(ctx, labelChainSubject, []byte(subject))
	if err != nil {
		return nil, err
	}
	return ix[:32], nil
}

// sessionAlive says whether the BrowserSession that a sign-in was made under still exists.
func (s *Service) sessionAlive(ctx context.Context, tenant, id string) (bool, error) {
	_, err := s.sealed.getItem(ctx, browserSessionKind, tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, unavailable("store", err)
	}
	return true, nil
}

// endedMeanwhile says whether the BrowserSession session ended while the chain sid was being written, and then ends the chain. A
// redemption asks it after the write and before it answers. An ending deletes the BrowserSession before it lists the chains for
// the last time, so either that listing finds the chain or this finds the BrowserSession gone. The client never heard of the
// chain, so it is owed no logout token.
func (s *Service) endedMeanwhile(ctx context.Context, tc *tokenCtx, session, sid string, grant []byte) (bool, error) {
	alive, err := s.sessionAlive(ctx, tc.tenant, session)
	if err != nil || alive {
		return false, err
	}
	one, cancel := begun(ctx)
	defer cancel()
	_, err = s.endedChain(one, tc, sid, grant, 0, reasonSignedOut, false, nil)
	return true, err
}

// sessionChain is a chain of a person, as the listing found it.
type sessionChain struct {
	id, clientID, subject string
	agent                 bool
	version               uint64
}

// listedChain is the sessionChain of an item.
func listedChain(it store.Item[*sessionv2alpha1.SessionChain]) sessionChain {
	return sessionChain{
		id: it.ID, clientID: it.Value.GetClientId(), subject: it.Value.GetSubject(), agent: it.Value.GetClass() == chainClassAgent, version: it.Version,
	}
}

// chainsUnder lists the person's human chains that name the browser session.
func (s *Service) chainsUnder(ctx context.Context, tenant, subject, session string) ([]sessionChain, error) {
	ix, err := s.chainIndex(ctx, subject)
	if err != nil {
		return nil, unavailable("key", err)
	}
	var out []sessionChain
	token := ""
	for range chainPages {
		items, next, err := s.chains.List(ctx, tenant, store.ByIndex(indexBySubject, ix), store.PageSize(chainPage), store.PageToken(token))
		if err != nil {
			return nil, unavailable("store", err)
		}
		for _, it := range items {
			c := it.Value
			if c.GetClass() == chainClassHuman && c.GetBrowserSession() == session && equal(c.GetSubject(), subject) {
				out = append(out, listedChain(it))
			}
		}
		if token = next; token == "" {
			return out, nil
		}
	}
	return nil, unavailable("store", errors.New("sessiond: more chains of one person than a sign-out reads"))
}

// signOutGrant asks policy for the grant that the deletes are made with. Policy decides about a person and a client, so it
// is asked for the client of the latest sign-in and then for those of the chains, until one allows: a person who has lost
// access to one client can still sign out. v is the last verdict, nil when no client could be asked about.
func (s *Service) signOutGrant(ctx context.Context, tenant string, bs *browserSession, chains []sessionChain, state string, now time.Time) (v *verdict, err error) {
	ids := []string{bs.rec.GetClientId()}
	for _, c := range chains {
		ids = append(ids, c.clientID)
	}
	var asked []string
	for _, id := range ids {
		if id == "" || slices.Contains(asked, id) {
			continue
		}
		asked = append(asked, id)
		var cl *configv2alpha1.InstallationClient
		cl, err = s.opts.Config.Client(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			continue
		case err != nil:
			return nil, unavailable("client", err)
		}
		got, err := s.decide(ctx, question{
			tenant: tenant, subject: bs.rec.GetSubject(), accounts: []string{bs.rec.GetAccount()}, state: state,
			client: cl, assure: sessionAssurance(bs.rec), now: now, verbs: []string{"delete"},
		})
		if err != nil {
			return nil, unavailable("policy", err)
		}
		v = &got
		if got.allow {
			break
		}
	}
	return v, nil
}

// endChains ends the listed chains under the grant and records each end. It returns how many this request ended.
func (s *Service) endChains(ctx context.Context, tenant string, chains []sessionChain, grant []byte, now time.Time) (int, error) {
	// The person signed out.
	return s.endChainsFor(ctx, tenant, chains, grant, now, reasonSignedOut)
}

// endChainsFor is endChains with the reason that each record names.
func (s *Service) endChainsFor(ctx context.Context, tenant string, chains []sessionChain, grant []byte, now time.Time, reason string) (int, error) {
	n := 0
	var index []byte
	for i, c := range chains {
		if err := ctx.Err(); err != nil {
			return n, unavailable("store", connect.NewError(connect.CodeCanceled, err))
		}
		tc := &tokenCtx{tenant: tenant, client: &configv2alpha1.InstallationClient{Id: c.clientID}, now: now, action: actionSignout}
		// The chains are of one person, so key@ is asked once.
		if i == 0 || c.subject != chains[i-1].subject {
			index = s.logoutIndex(ctx, c.subject)
		}
		// The client of each chain that ends here is told, or the item says that it declares no address (ADR 0060, ADR 0108).
		one, cancel := begun(ctx)
		ended, err := s.endedChain(one, tc, c.id, grant, c.version, reason, true, &logoutPerson{index: index, agent: c.agent})
		cancel()
		if err != nil {
			return n, err
		}
		if ended {
			n++
		}
	}
	return n, nil
}

// deleteBrowserSession deletes the item, which the caller read at version, and says whether this call did. One that is gone already
// is no error. store@ takes a delete that names no version also when the item is not there, so of two calls at once each would be
// told that it had ended the sign-in: the delete names the version, and one that has moved since (a new authentication) is read
// again.
func (s *Service) deleteBrowserSession(ctx context.Context, tenant, id string, version uint64, grant []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, unavailable("store", connect.NewError(connect.CodeCanceled, err))
	}
	ctx, cancel := begun(ctx)
	defer cancel()
	write := func(version uint64) error {
		_, err := s.opts.Store.Write(ctx, connect.NewRequest(&storev2alpha1.WriteRequest{
			Operations: []*storev2alpha1.Operation{{Verb: storev2alpha1.Verb_DELETE, Address: browserSessionAddress(tenant, id), IfVersion: version}},
			Grant:      grant,
		}))
		return err
	}
	for range keepRounds {
		err := write(version)
		switch {
		case err == nil:
			return true, nil
		case connect.CodeOf(err) != connect.CodeAborted:
			return false, unavailable("store", err)
		}
		it, err := s.sealed.getItem(ctx, browserSessionKind, tenant, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return false, nil
		case err != nil:
			return false, unavailable("store", err)
		}
		version = it.GetVersion()
	}
	// It moved under every try. The end is what is owed, whatever the version is.
	if err := write(0); err != nil {
		return false, unavailable("store", err)
	}
	return true, nil
}

// liveSession is the browser session that the cookie names in the tenant, nil when there is none; entries is what the
// cookie holds.
func (s *Service) liveSession(ctx context.Context, tenant, cookie string, now time.Time) (bs *browserSession, entries []*sessionv2alpha1.SessionCookieEntry, err error) {
	if entries, err = s.openSessionCookie(ctx, cookie); err != nil {
		return nil, nil, unavailable("key", err)
	}
	e := entryOf(entries, tenant)
	if e == nil {
		return nil, entries, nil
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, nil, unavailable("config", err)
	}
	bs, err = s.readSession(ctx, e, now, life)
	switch {
	case errors.Is(err, errNoSession):
		return nil, entries, nil
	case err != nil:
		return nil, nil, err
	}
	return bs, entries, nil
}

// cookieWithout is the Set-Cookie that leaves the browser with every entry but the tenant's.
func (s *Service) cookieWithout(ctx context.Context, entries []*sessionv2alpha1.SessionCookieEntry, tenant string) (*typev2alpha1.Header, error) {
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("config", err)
	}
	return s.sealSessionCookie(ctx, without(entries, tenant), life.SessionAbsolute)
}

// SignOutPage serves GET /signout.
func (s *Service) SignOutPage(ctx context.Context, req *connect.Request[sessionv2alpha1.SignOutPageRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	now := s.now()
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	bs, _, err := s.liveSession(ctx, b.GetDefaultTenant(), req.Msg.GetSessionCookie(), now)
	if err != nil {
		return nil, err
	}
	if bs == nil {
		return notSignedInPage(ctx), nil
	}
	return s.signOutForm(ctx, bs, logoutTarget{}, false, now)
}

// SignOut serves POST /signout.
func (s *Service) SignOut(ctx context.Context, req *connect.Request[sessionv2alpha1.SignOutRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
	r, now := req.Msg, s.now()
	b, err := s.opts.Config.Boundary(ctx)
	if err != nil {
		return nil, unavailable("boundary", err)
	}
	tenant := b.GetDefaultTenant()
	refuse := func(reason string) (*connect.Response[typev2alpha1.HttpReply], error) {
		logRefusal(actionSignout, "access_denied", reason, "")
		if err := s.record(ctx, audited{action: actionSignout, tenant: tenant, reason: reason}); err != nil {
			return nil, err
		}
		return signOutRestartPage(ctx, clearFormCookie()), nil
	}
	switch r.GetDecision() {
	case "", decisionSignOut, decisionStay:
	default:
		return refuse(reasonRequest)
	}
	// The form is checked before anything of the session is read.
	form, err := s.openForm(ctx, formSignout, r.GetFormCookie(), r.GetCsrf(), now)
	switch {
	case errors.Is(err, errForm):
		return refuse(reasonCookie)
	case err != nil:
		return nil, err
	}
	bs, entries, err := s.liveSession(ctx, tenant, r.GetSessionCookie(), now)
	if err != nil {
		return nil, err
	}
	e := entryOf(entries, tenant)
	if e == nil || !equal(e.GetSessionId(), form.GetSessionId()) {
		return refuse(reasonNoSession)
	}
	if r.GetDecision() == decisionStay {
		// The person declined: nothing ends, and they are sent nowhere.
		a := audited{action: actionSignout, tenant: tenant, reason: reasonDeclined}
		if bs != nil {
			a.subject = personSubject(tenant, bs.rec.GetSubject())
		}
		if err := s.record(ctx, a); err != nil {
			return nil, err
		}
		return staySignedInPage(ctx, clearFormCookie()), nil
	}
	return s.signOutBrowser(ctx, b, form, bs, entries, now)
}

// signOutBrowser ends the browser session of the cookie (bs, nil when it is gone already) for a person who asked for it on
// a page of sluis: the post of /signout, and the button of /sessions for this browser.
func (s *Service) signOutBrowser(ctx context.Context, b *configv2alpha1.Boundary, form *sessionv2alpha1.FormBinding, bs *browserSession, entries []*sessionv2alpha1.SessionCookieEntry, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	tenant := b.GetDefaultTenant()
	cookie, err := s.cookieWithout(ctx, entries, tenant)
	if err != nil {
		return nil, err
	}
	if bs == nil {
		// Ended elsewhere, or past its limit, after the page was shown: the browser forgets it.
		return s.signedOut(ctx, b.GetEnvironment(), form, cookie, clearFormCookie()), nil
	}
	subject := bs.rec.GetSubject()
	person := personSubject(tenant, subject)
	state, err := s.stateOf(ctx, tenant, subject)
	if err != nil {
		return nil, unavailable("store", err)
	}
	chains, err := s.chainsUnder(ctx, tenant, subject, bs.id)
	if err != nil {
		return nil, err
	}
	v, err := s.signOutGrant(ctx, tenant, bs, chains, state, now)
	if err != nil {
		return nil, err
	}
	if v == nil || !v.allow {
		// No grant, so nothing can be deleted (a held person, or one with no access left). The browser forgets the session,
		// and the page does not say that it ended.
		reason := reasonDenied
		if state == stateHeld {
			reason = reasonHeld
		}
		logRefusal(actionSignout, "access_denied", reason, "")
		a := audited{action: actionSignout, tenant: tenant, subject: person, reason: reason}
		if v != nil {
			a.policy = v.ref()
		}
		if err := s.record(ctx, a); err != nil {
			return nil, err
		}
		return signOutFailedPage(ctx, cookie, clearFormCookie()), nil
	}
	n, _, err := s.endSignIn(ctx, tenant, subject, bs.id, bs.version, chains, func(context.Context) (*verdict, error) { return v, nil }, now)
	if err != nil {
		return nil, err
	}
	// The session is gone whether or not the record is accepted: the record is best effort and counted, as the end of a
	// revoked chain is.
	s.emit(ctx, audited{
		action: actionSignout, tenant: tenant, subject: person, policy: v.ref(),
		sluis: map[string]any{"chains_ended": int64(n.chains)},
	})
	return s.signedOut(ctx, b.GetEnvironment(), form, cookie, clearFormCookie()), nil
}

func notSignedInPage(ctx context.Context) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusOK, "signout-none", "Sign out", `<p>This browser is not signed in.</p>
`)
}

func signedOutPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusOK, "signed-out", "Signed out", `<p>This browser is signed out. Signing out does not end agent sessions that act for you; you end each of them on the page of your sign-ins. Your sign-in at your identity provider stays too.</p>
`, h...)
}

func signOutRestartPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusForbidden, "signout-restart", "Start again", `<p>This page is no longer valid. Nothing was signed out.</p>
<p><a href="/signout" data-sluis-action="again">Start again</a></p>
`, h...)
}

func signOutFailedPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusServiceUnavailable, "signout-failed", "Sessions were not ended", `<p>Your sessions could not be ended. This browser no longer keeps your sign-in. Ask an administrator to end your sessions.</p>
`, h...)
}
