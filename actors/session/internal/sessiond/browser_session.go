package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "atoom.id/common/gen/atoom/common/v1alpha1"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// The browser session (0059): a person's sign-in in one browser.
//
//   - The item, a BrowserSession, is in the store: who signed in, when the session began, and what the latest authentication was.
//     Deleting it ends the session, whatever the browser holds.
//   - The cookie names one item for each tenant. It is sealed at key@ under the boundary's cookie key, and proves nothing by
//     itself: every authorization reads the item.
//
// The callback and the passkey sign-in write it (keepSession), and /authorize admits a returning browser from it (sessionFor) with
// the same admit that they use.

const (
	browserSessionKind = "BrowserSession"
	// browserSessionSegment is the address segment of the kind, which its value is sealed to.
	browserSessionSegment = "browser-session"
	// sessionCookieAddr is the address kind the session cookie is sealed to (keys.sealFlow).
	sessionCookieAddr = "session-cookie"
	// labelBrowserSessionSubject makes the by_subject index: a keyed hash of the subject, so that the index holds no subject.
	labelBrowserSessionSubject = "sluis-browser-session-subject-v1"

	// maxSessionEntries is how many tenants one browser holds sessions of. A sign-in to one more drops the entry of the oldest
	// sign-in, which leaves the cookie far below the 4 KiB that a browser keeps. 0059 leaves the number to the account picker.
	maxSessionEntries = 8

	// sessionTail is the end of a session in which it is no longer used: the time to live of a code. A code made later could be
	// redeemed after the session has ended, and the client would get an error and not a sign-in.
	sessionTail = time.Minute

	// keepRounds is how often a session that another request is writing is read again before a new one is made.
	keepRounds = 3
)

// errNoSession says there is no session to use: the item is absent, does not open, is another person's or is past its limit.
var errNoSession = errors.New("sessiond: no browser session")

// browserSessionID is 256 random bits as 52 characters of lower-case base32. It says nothing about the person or the tenant.
func browserSessionID() (string, error) {
	b, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	return lowerBase32(b), nil
}

// ---- the cookie -------------------------------------------------------------------------------------------------------

// sealSessionCookie is the Set-Cookie that makes the browser hold these entries, or that clears the cookie when there are none. The
// value is "<id>.<base64url envelope>", as the sign-in cookie's. The browser keeps it for life, the longest a session lasts.
func (s *Service) sealSessionCookie(ctx context.Context, entries []*sessionv2alpha1.SessionCookieEntry, life time.Duration) (*typev2alpha1.Header, error) {
	if len(entries) > maxSessionEntries {
		entries = entries[len(entries)-maxSessionEntries:]
	}
	for ; len(entries) > 0; entries = entries[1:] {
		id, err := randomID()
		if err != nil {
			return nil, internal("random", err)
		}
		env, err := s.keys.sealFlow(ctx, sessionCookieAddr, id, &sessionv2alpha1.SessionCookie{Entries: entries})
		if err != nil {
			return nil, unavailable("key", err)
		}
		v := id + "." + base64.RawURLEncoding.EncodeToString(env)
		// The name, the "=" and the value must fit what a browser keeps. Only very long tenant names come near it.
		if len(SessionCookie)+1+len(v) <= maxCookie {
			return setSessionCookie(v, int(life/time.Second)), nil
		}
	}
	return clearSessionCookie(), nil
}

// sessionsOf is what an opened session cookie holds, or errNotOurs when an entry is not one that session writes.
func sessionsOf(c *sessionv2alpha1.SessionCookie) ([]*sessionv2alpha1.SessionCookieEntry, error) {
	for _, e := range c.GetEntries() {
		if e.GetTenant() == "" || e.GetSubject() == "" || store.ValidateID(e.GetSessionId()) != nil {
			return nil, errNotOurs
		}
	}
	return c.GetEntries(), nil
}

// openSessionCookie opens the session cookie alone. A cookie that is missing, malformed, altered, or of another boundary or key is no
// session and no error: the browser signs in as one that has none.
func (s *Service) openSessionCookie(ctx context.Context, cookie string) ([]*sessionv2alpha1.SessionCookieEntry, error) {
	it, err := flowOfCookie(sessionCookieAddr, cookie, &sessionv2alpha1.SessionCookie{})
	if err != nil {
		return nil, nil //nolint:nilerr // a cookie that is not ours is no session
	}
	switch err := s.keys.openFlows(ctx, it); {
	case errors.Is(err, errNotOurs):
		return nil, nil
	case err != nil:
		return nil, err
	}
	entries, err := sessionsOf(it.m.(*sessionv2alpha1.SessionCookie))
	if err != nil {
		return nil, nil //nolint:nilerr // as above
	}
	return entries, nil
}

// openSignin opens the two cookies of a sign-in that is ending, in one call to key@. The sign-in cookie is what the request is
// believed by: errNotOurs says it is missing, malformed, altered, from another boundary or kind, or past its end; any other error is
// key@ failing. The session cookie is not: one that does not open is none, and the sign-in goes on. key@ opens all or none and does
// not say which it refused, so a refusal is followed by one call for each. The sign-in of an agent client is sealed to a kind of
// its own, which its cookie's suffix names, and what it holds must say the same.
func (s *Service) openSignin(ctx context.Context, cookie, session string, now time.Time) (*sessionv2alpha1.PendingSignIn, []*sessionv2alpha1.SessionCookieEntry, error) {
	p, sc := &sessionv2alpha1.PendingSignIn{}, &sessionv2alpha1.SessionCookie{}
	value, agent := strings.CutSuffix(cookie, agentCookieSuffix)
	kind := pendingKind
	if agent {
		kind = pendingAgentKind
	}
	pending, err := flowOfCookie(kind, value, p)
	if err != nil {
		return nil, nil, err
	}
	checked := func() (*sessionv2alpha1.PendingSignIn, error) {
		if p.GetAgent() != agent {
			return nil, errNotOurs
		}
		return checkPending(p, now)
	}
	if held, herr := flowOfCookie(sessionCookieAddr, session, sc); herr == nil {
		switch err := s.keys.openFlows(ctx, pending, held); {
		case err == nil:
			entries, eerr := sessionsOf(sc)
			if eerr != nil {
				entries = nil
			}
			p, err = checked()
			return p, entries, err
		case !errors.Is(err, errNotOurs):
			return nil, nil, err
		}
	}
	if err := s.keys.openFlows(ctx, pending); err != nil {
		return nil, nil, err
	}
	if p, err = checked(); err != nil {
		return nil, nil, err
	}
	entries, err := s.openSessionCookie(ctx, session)
	return p, entries, err
}

// entryOf is the entry of a tenant, nil when the browser has no session there.
func entryOf(entries []*sessionv2alpha1.SessionCookieEntry, tenant string) *sessionv2alpha1.SessionCookieEntry {
	for _, e := range entries {
		if e.GetTenant() == tenant {
			return e
		}
	}
	return nil
}

// without is the entries of every other tenant, in their order.
func without(entries []*sessionv2alpha1.SessionCookieEntry, tenant string) []*sessionv2alpha1.SessionCookieEntry {
	out := make([]*sessionv2alpha1.SessionCookieEntry, 0, len(entries)+1)
	for _, e := range entries {
		if e.GetTenant() != tenant {
			out = append(out, e)
		}
	}
	return out
}

// ---- the item ---------------------------------------------------------------------------------------------------------

func browserSessionAddress(tenant, id string) *typev2alpha1.Address {
	return &typev2alpha1.Address{Kind: browserSessionSegment, Tenant: tenant, Id: id}
}

// browserSession is a BrowserSession that is live, as it was read.
type browserSession struct {
	rec     *sessionv2alpha1.BrowserSession
	id      string
	version uint64
	ends    time.Time
}

// readSession reads the session that an entry names, linearizably, so that one that was ended before the request is seen as ended.
// errNoSession says there is none to use.
func (s *Service) readSession(ctx context.Context, e *sessionv2alpha1.SessionCookieEntry, now time.Time, life Lifetimes) (*browserSession, error) {
	tenant, id := e.GetTenant(), e.GetSessionId()
	it, err := s.sealed.getItem(ctx, browserSessionKind, tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, errNoSession
	case err != nil:
		return nil, unavailable("store", err)
	}
	rec := &sessionv2alpha1.BrowserSession{}
	err = s.keys.open(ctx, "chain", browserSessionAddress(tenant, id), it.GetValue(), rec)
	switch {
	case errors.Is(err, errNotOurs):
		// The tenant's chain key was revoked, which ends what it sealed (0041).
		return nil, errNoSession
	case err != nil:
		return nil, unavailable("key", err)
	}
	if rec.GetAccount() == "" || !equal(rec.GetSubject(), e.GetSubject()) {
		return nil, errNoSession
	}
	// The limit is the one of now when that is the shorter: the token endpoint holds the code to it, and a session that is admitted
	// here and refused there would send the browser round in circles.
	ends := rec.GetStartedAt().AsTime().Add(life.SessionAbsolute)
	if at := rec.GetEndsAt().AsTime(); at.Before(ends) {
		ends = at
	}
	if !now.Add(sessionTail).Before(ends) {
		return nil, errNoSession
	}
	return &browserSession{rec: rec, id: id, version: it.GetVersion(), ends: ends}, nil
}

// writeSession seals a session and writes it under the grant: a create when version is 0, and otherwise an update of that version,
// for which store.ErrVersion says that another request wrote or ended it. The index and the time to live go with every write, because
// store@ keeps neither from the one before.
func (s *Service) writeSession(ctx context.Context, tenant, id string, version uint64, rec *sessionv2alpha1.BrowserSession, ttl time.Duration, grant []byte) error {
	a := browserSessionAddress(tenant, id)
	env, err := s.keys.seal(ctx, "chain", a, rec, grant)
	if err != nil {
		return unavailable("key", err)
	}
	ix, err := s.keys.mac(ctx, labelBrowserSessionSubject, []byte(rec.GetSubject()))
	if err != nil {
		return unavailable("key", err)
	}
	verb := storev2alpha1.Verb_CREATE
	if version != 0 {
		verb = storev2alpha1.Verb_UPDATE
	}
	_, err = s.opts.Store.Write(ctx, connect.NewRequest(&storev2alpha1.WriteRequest{
		Operations: []*storev2alpha1.Operation{{
			Verb: verb, Address: a, Value: env, IfVersion: version, Ttl: durationpb.New(ttl),
			Indexes: []*commonv1alpha1.IndexEntry{{Name: indexBySubject, Value: ix[:32]}},
		}},
		Grant: grant,
	}))
	switch {
	case err == nil:
		return nil
	case version != 0 && connect.CodeOf(err) == connect.CodeAborted:
		return fmt.Errorf("store update: %w: %w", store.ErrVersion, err)
	}
	return unavailable("store", err)
}

// authenticated is an authentication that sluis has just accepted, as a session keeps it.
type authenticated struct {
	subject, account string
	client           string
	assure           assurance
	// upstreamChecked is set for a passkey: when the person last authenticated at the upstream (StaffPasskey.upstream_checked_at).
	upstreamChecked *timestamppb.Timestamp
}

// authenticate puts the authentication in the session as its latest. An auth_time in the future is the skew of a clock and is kept
// as now, or the authentication would seem fresher later than it is; one too far ahead to be skew is no time.
func authenticate(rec *sessionv2alpha1.BrowserSession, a authenticated, now time.Time) {
	rec.Account, rec.ClientId = a.account, a.client
	rec.AuthenticatedAt = timestamppb.New(now)
	rec.AuthTime = nil
	if _, ok := a.assure.authAge(now); ok {
		rec.AuthTime = timestamppb.New(upstreamAuthenticatedAt(a.assure, now))
	}
	rec.Acr, rec.Amr, rec.AmrPresent = a.assure.acr, a.assure.amr, a.assure.amrPresent
	rec.UpstreamCheckedAt = a.upstreamChecked
}

// refreshed is the session after the authentication, and false when it changes nothing. The start and the end never move. A session
// keeps the authentication that is the later one: an upstream that answers from its own single sign-on session can report one from
// before a step-up that the session has, and two sign-ins of one browser can end in either order. What an earlier one does say is
// that the upstream still knew the person then, which a session that a passkey signed in keeps as the passkey does (sawUpstream).
func refreshed(rec *sessionv2alpha1.BrowserSession, a authenticated, now time.Time) (*sessionv2alpha1.BrowserSession, bool) {
	next := proto.Clone(rec).(*sessionv2alpha1.BrowserSession)
	at, had := upstreamAuthenticatedAt(a.assure, now), rec.GetAuthenticatedAt().AsTime()
	if t := rec.GetAuthTime(); t != nil {
		had = t.AsTime()
	}
	switch {
	case !at.Before(had):
		authenticate(next, a, now)
		return next, true
	case rec.GetUpstreamCheckedAt() != nil && a.upstreamChecked == nil && rec.GetAccount() == a.account && rec.GetUpstreamCheckedAt().AsTime().Before(at):
		next.UpstreamCheckedAt = timestamppb.New(at)
		return next, true
	}
	return rec, false
}

// keepSession keeps an authentication in this browser's session of the tenant, under the grant of the decision that admitted it, and
// returns the session and the cookie. A session of the same person that is still live is refreshed: its id and its start stay. In
// every other case the session is a new one with a new id, so the id of one person's session is never another's, and one that has
// ended does not come back.
func (s *Service) keepSession(ctx context.Context, tenant string, entries []*sessionv2alpha1.SessionCookieEntry, a authenticated, now time.Time, grant []byte) (id string, started time.Time, h []*typev2alpha1.Header, err error) {
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return "", time.Time{}, nil, unavailable("config", err)
	}
	id, started, err = s.refreshSession(ctx, tenant, entryOf(entries, tenant), a, now, life, grant)
	if errors.Is(err, errNoSession) {
		if id, err = browserSessionID(); err != nil {
			return "", time.Time{}, nil, internal("random", err)
		}
		started = now
		rec := &sessionv2alpha1.BrowserSession{Subject: a.subject, StartedAt: timestamppb.New(now), EndsAt: timestamppb.New(now.Add(life.SessionAbsolute))}
		authenticate(rec, a, now)
		err = s.writeSession(ctx, tenant, id, 0, rec, life.SessionAbsolute, grant)
	}
	if err != nil {
		return "", time.Time{}, nil, err
	}
	entries = append(without(entries, tenant), &sessionv2alpha1.SessionCookieEntry{Tenant: tenant, SessionId: id, Subject: a.subject})
	cookie, err := s.sealSessionCookie(ctx, entries, life.SessionAbsolute)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	return id, started, []*typev2alpha1.Header{cookie}, nil
}

// refreshSession keeps the authentication in the session that the entry names. errNoSession says there is none to keep it in: no
// entry, another person's, an ended one, or one that other requests keep writing.
func (s *Service) refreshSession(ctx context.Context, tenant string, e *sessionv2alpha1.SessionCookieEntry, a authenticated, now time.Time, life Lifetimes, grant []byte) (string, time.Time, error) {
	if e == nil || !equal(e.GetSubject(), a.subject) {
		return "", time.Time{}, errNoSession
	}
	for range keepRounds {
		bs, err := s.readSession(ctx, e, now, life)
		if err != nil {
			return "", time.Time{}, err
		}
		next, changed := refreshed(bs.rec, a, now)
		if changed {
			err = s.writeSession(ctx, tenant, bs.id, bs.version, next, bs.ends.Sub(now), grant)
		}
		if errors.Is(err, store.ErrVersion) {
			continue
		}
		return bs.id, bs.rec.GetStartedAt().AsTime(), err
	}
	return "", time.Time{}, errNoSession
}

// ---- the admission of a returning browser -----------------------------------------------------------------------------

// sessionFor is the browser's session for a request of the tenant, nil when it cannot answer the request and the person has to
// authenticate. set is what the answer does to the cookie: an entry whose session has ended leaves it, so that the absent item is
// asked for once. An entry whose session is live and is not enough for this request stays, because the sign-in that follows refreshes
// it and does not begin another.
func (s *Service) sessionFor(ctx context.Context, cookie string, p *sessionv2alpha1.PendingSignIn, now time.Time) (bs *browserSession, set []*typev2alpha1.Header, err error) {
	if cookie == "" {
		return nil, nil, nil
	}
	entries, err := s.openSessionCookie(ctx, cookie)
	if err != nil {
		return nil, nil, unavailable("key", err)
	}
	if entries == nil {
		return nil, []*typev2alpha1.Header{clearSessionCookie()}, nil
	}
	e := entryOf(entries, p.GetTenant())
	// prompt=login and max_age=0 ask for an authentication because of this request, which a session never is.
	if e == nil || p.GetPrompt() == "login" || (p.MaxAge != nil && p.GetMaxAge() == 0) {
		return nil, nil, nil
	}
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, nil, unavailable("config", err)
	}
	bs, err = s.readSession(ctx, e, now, life)
	switch {
	case errors.Is(err, errNoSession):
		h, err := s.sealSessionCookie(ctx, without(entries, p.GetTenant()), life.SessionAbsolute)
		if err != nil {
			return nil, nil, err
		}
		return nil, []*typev2alpha1.Header{h}, nil
	case err != nil:
		return nil, nil, err
	}
	ok, err := s.sessionMeets(ctx, bs.rec, p, now)
	if err != nil || !ok {
		return nil, nil, err
	}
	return bs, nil, nil
}

// admitReturning admits the person of a session that meets the request. It is the callback's admit, with the session's authentication
// in place of a new one: policy, the hold and the rules of the request are asked again, and only the upstream is not. facts are what
// the audit record of the authorization has in any case. The answer sets no cookie, and the session is not written.
func (s *Service) admitReturning(ctx context.Context, b *configv2alpha1.Boundary, cl *configv2alpha1.InstallationClient, p *sessionv2alpha1.PendingSignIn, bs *browserSession, facts map[string]any, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	facts = maps.Clone(facts)
	facts["browser_session"] = true
	subject := bs.rec.GetSubject()
	return s.admit(ctx, &admission{
		action: actionAuthorize, boundary: b, pending: p, client: cl, now: now, who: personSubject(p.GetTenant(), subject),
		returning: true, assure: sessionAssurance(bs.rec), account: bs.rec.GetAccount(), subject: subject,
		verbs:  []string{"create"},
		person: func(context.Context, []byte, bool) (string, bool, error) { return subject, false, nil },
		settle: func(context.Context, string, bool, []byte) error { return nil },
		session: func(context.Context, string, []byte) (string, time.Time, []*typev2alpha1.Header, error) {
			return bs.id, bs.rec.GetStartedAt().AsTime(), nil, nil
		},
		refused:  facts,
		recorded: func(bool) map[string]any { return facts },
	})
}

// sessionMeets says whether the session's latest authentication is enough for the request: the person of the hint, the acr_values and
// the max_age. They are the rules that admit holds every sign-in to; here a session that fails one is not a refusal, the person is
// asked to authenticate. A session that a passkey signed in is held to upstream_recheck as the passkey is, so it does not outlast it.
func (s *Service) sessionMeets(ctx context.Context, rec *sessionv2alpha1.BrowserSession, p *sessionv2alpha1.PendingSignIn, now time.Time) (bool, error) {
	a := sessionAssurance(rec)
	if want := p.GetHintSubject(); want != "" && !equal(rec.GetSubject(), want) {
		return false, nil
	}
	if v := p.GetAcrValues(); v != "" && !acrMet(v, a) {
		return false, nil
	}
	if p.MaxAge != nil {
		if age, ok := a.authAge(now); !ok || age > p.GetMaxAge() {
			return false, nil
		}
	}
	checked := rec.GetUpstreamCheckedAt()
	if checked == nil {
		return true, nil
	}
	pk, err := s.opts.Config.Passkeys(ctx)
	switch {
	case errors.Is(err, errPasskeysOff):
		return false, nil
	case err != nil:
		return false, unavailable("config", err)
	}
	return now.Sub(checked.AsTime()) <= pk.UpstreamRecheck(), nil
}

// sessionAssurance is the assurance of the session's latest authentication, with the time at which it happened and not the time of
// the request that the session answers.
func sessionAssurance(rec *sessionv2alpha1.BrowserSession) assurance {
	return assuranceFrom(rec.GetAuthTime(), rec.Acr, rec.GetAmr(), rec.GetAmrPresent())
}

// flowOfCookie reads the form of a cookie that session sealed, "<id>.<base64url envelope>", into what openFlows takes. errNotOurs says
// it has another form.
func flowOfCookie(kind, cookie string, m proto.Message) (flowItem, error) {
	id, enc, ok := strings.Cut(cookie, ".")
	if !ok || len(id) != cookieIDLen || store.ValidateID(id) != nil {
		return flowItem{}, errNotOurs
	}
	envelope, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(envelope) == 0 {
		return flowItem{}, errNotOurs
	}
	return flowItem{kind: kind, id: id, envelope: envelope, m: m}, nil
}
