package sessiond

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// The page of a person's sign-ins (REQ-SESS-006, the person's half; REQ-SESS-011).
//
//  1. GET /sessions (SessionsPage) lists the browser sessions of the tenant and subject of the cookie's session, with a form
//     that is bound to that session. It names each entry by its number in a list that is sealed into the form: no id of a
//     session and no sid stands in the page or in a URL. It lists the person's agent sessions too (agents.go).
//  2. POST /sessions (SessionsEnd) ends one of them, or all sign-ins (signins.go). Ending this browser's own is what /signout
//     does. An agent session ends only by its own button.
//
// Whose sign-ins these are is what the cookie says and nothing else, and every item is opened and held to that subject.
// Looking at one's own list is a read of the caller's own data (0027 "Reads", R0) and is not audited.

const (
	// sessionListAddr is the address kind the list of a page is sealed to.
	sessionListAddr = "session-list"
	// endAll is the value of the button that ends every sign-in.
	endAll = "everywhere"
	// sessionsShown is the most sign-ins a page lists. Its sealed list stays far below the bound of one form value at entry.
	sessionsShown = 50
)

// appUse is an application signed in under a browser session, and when it last got tokens.
type appUse struct {
	client    string
	refreshed time.Time
}

// pageNote is what a page says about the request that led to it.
type pageNote struct {
	status       int
	marker, text string
}

var (
	noteEnded   = pageNote{http.StatusOK, "ended", "That sign-in has ended."}
	noteGone    = pageNote{http.StatusOK, "gone", "That sign-in had ended already."}
	noteNotAll  = pageNote{http.StatusServiceUnavailable, "not-all", "Not all of your sign-ins ended. Press the button again."}
	noteNoEnd   = pageNote{http.StatusServiceUnavailable, "not-ended", "That sign-in did not end completely. Press the button again."}
	noteRefused = pageNote{http.StatusServiceUnavailable, "denied", "Your sign-ins could not be ended. Ask an administrator to end them."}
)

// SessionsPage serves GET /sessions.
func (s *Service) SessionsPage(ctx context.Context, req *connect.Request[sessionv2alpha1.SessionsPageRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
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
		return nobodyPage(ctx), nil
	}
	return s.sessionList(ctx, b.GetDefaultTenant(), bs, pageNote{}, now)
}

// SessionsEnd serves POST /sessions.
func (s *Service) SessionsEnd(ctx context.Context, req *connect.Request[sessionv2alpha1.SessionsEndRequest]) (*connect.Response[typev2alpha1.HttpReply], error) {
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
		return sessionsRestartPage(ctx, clearFormCookie()), nil
	}
	// The form is checked before anything of the session is read.
	form, err := s.openForm(ctx, formSessions, r.GetFormCookie(), r.GetCsrf(), now)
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
	if bs == nil {
		// Ended elsewhere, or past its limit, after the page was shown: the browser forgets it, and is told nothing of others.
		cookie, err := s.cookieWithout(ctx, entries, tenant)
		if err != nil {
			return nil, err
		}
		res := nobodyPage(ctx)
		res.Msg.Headers = append(res.Msg.Headers, cookie, clearFormCookie())
		return res, nil
	}
	list, err := s.openSessionList(ctx, r.GetEntries())
	switch {
	case errors.Is(err, errNotOurs):
		return refuse(reasonRequest)
	case err != nil:
		return nil, unavailable("key", err)
	}
	// The list works for the browser session, the person and the form it was made for, and for a short time.
	if !equal(list.GetSessionId(), bs.id) || !equal(list.GetTenant(), tenant) || !equal(list.GetSubject(), bs.rec.GetSubject()) ||
		!equal(list.GetCsrf(), r.GetCsrf()) || list.GetExpiresAt() == nil || !now.Before(list.GetExpiresAt().AsTime()) {
		return refuse(reasonRequest)
	}
	if r.GetEnd() == endAll {
		return s.signOutEverywhere(ctx, b, bs, entries, now)
	}
	if n, ok := strings.CutPrefix(r.GetEnd(), buttonAgent); ok {
		id, ok := target(list.GetAgentTargets(), n)
		if !ok {
			return refuse(reasonRequest)
		}
		return s.endAgent(ctx, tenant, bs, id, now)
	}
	id, ok := target(list.GetTargets(), r.GetEnd())
	if !ok {
		return refuse(reasonRequest)
	}
	if id == bs.id {
		return s.signOutBrowser(ctx, b, &sessionv2alpha1.FormBinding{}, bs, entries, now)
	}
	return s.endOther(ctx, tenant, bs, id, now)
}

// target is the id under the number of a button, which is written as the page writes it.
func target(targets []string, n string) (string, bool) {
	i, err := strconv.Atoi(n)
	if err != nil || i < 0 || i >= len(targets) || strconv.Itoa(i) != n {
		return "", false
	}
	return targets[i], true
}

// endOther ends another sign-in of the person of bs.
func (s *Service) endOther(ctx context.Context, tenant string, bs *browserSession, id string, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	subject := bs.rec.GetSubject()
	person := personSubject(tenant, subject)
	fail := func(note pageNote, reason string, n endedCount, v *verdict) (*connect.Response[typev2alpha1.HttpReply], error) {
		logRefusal(actionSignout, "access_denied", reason, "")
		a := audited{action: actionSignout, tenant: tenant, subject: person, reason: reason, sluis: map[string]any{"chains_ended": int64(n.chains)}}
		if v != nil {
			a.policy = v.ref()
		}
		if err := s.record(ctx, a); err != nil {
			return nil, err
		}
		return s.sessionListOr(ctx, tenant, bs, note, now), nil
	}
	version, chains, reason := s.listedSignIn(ctx, tenant, subject, id)
	if reason != "" {
		return fail(noteNoEnd, reason, endedCount{}, nil)
	}
	if version == 0 && len(chains) == 0 {
		return s.sessionList(ctx, tenant, bs, noteGone, now)
	}
	state, err := s.stateOf(ctx, tenant, subject)
	if err != nil {
		_ = unavailable("store", err)
		return fail(noteNoEnd, reasonIncomplete, endedCount{}, nil)
	}
	n, v, err := s.endSignIn(ctx, tenant, subject, id, version, chains, s.keptGrant(tenant, bs, chains, state), now)
	switch {
	case errors.Is(err, errNoGrant):
		return fail(noteRefused, grantReason(state), n, v)
	case err != nil:
		return fail(noteNoEnd, reasonIncomplete, n, v)
	}
	s.emit(ctx, audited{
		action: actionSignout, tenant: tenant, subject: person, policy: v.ref(),
		sluis: map[string]any{"chains_ended": int64(n.chains)},
	})
	return s.sessionList(ctx, tenant, bs, noteEnded, now)
}

// listedSignIn is one sign-in that a list showed, as it is now: the version of the browser session, which is the person's, or 0 when
// it is gone, and the chains under it. reason is why it must not or cannot be ended, empty otherwise.
func (s *Service) listedSignIn(ctx context.Context, tenant, subject, id string) (version uint64, chains []sessionChain, reason string) {
	bs, reason := s.signInByID(ctx, tenant, subject, id)
	switch {
	case reason != "":
		return 0, nil, reason
	case bs != nil:
		version = bs.version
	}
	// Chains are the person's own by the subject that each names, so one that is left of a session that is gone ends too.
	chains, err := s.chainsUnder(ctx, tenant, subject, id)
	if err != nil {
		return 0, nil, reasonIncomplete
	}
	return version, chains, ""
}

// signInByID is the browser session of an id that was shown, as it is now: nil when it is gone. reason is as of listedSignIn.
func (s *Service) signInByID(ctx context.Context, tenant, subject, id string) (*browserSession, string) {
	// The item is opened and held to the person: the list says which id was shown, and the item says whose it is now.
	it, err := s.sealed.getItem(ctx, browserSessionKind, tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, ""
	case err != nil:
		_ = unavailable("store", err) // Logged here; the answer is the caller's.
		return nil, reasonIncomplete
	}
	rec := &sessionv2alpha1.BrowserSession{}
	switch err := s.keys.open(ctx, "chain", browserSessionAddress(tenant, id), it.GetValue(), rec); {
	case errors.Is(err, errNotOurs):
		return nil, reasonDenied
	case err != nil:
		_ = unavailable("key", err)
		return nil, reasonIncomplete
	case !equal(rec.GetSubject(), subject):
		return nil, reasonDenied
	}
	return &browserSession{rec: rec, id: id, version: it.GetVersion(), ends: rec.GetEndsAt().AsTime()}, ""
}

func grantReason(state string) string {
	if state == stateHeld {
		return reasonHeld
	}
	return reasonDenied
}

// signOutEverywhere ends every sign-in of the person in the tenant, this browser's last.
func (s *Service) signOutEverywhere(ctx context.Context, b *configv2alpha1.Boundary, bs *browserSession, entries []*sessionv2alpha1.SessionCookieEntry, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	tenant, subject := b.GetDefaultTenant(), bs.rec.GetSubject()
	person := personSubject(tenant, subject)
	var (
		n    endedCount
		v    *verdict
		done bool
	)
	state, err := s.stateOf(ctx, tenant, subject)
	if err != nil {
		_ = unavailable("store", err)
	} else {
		// The chains give policy further clients to be asked about, when the latest one's is gone.
		var chains []heldChain
		if chains, _, err = s.chainsOf(ctx, tenant, subject); err == nil {
			var clients []sessionChain
			for _, c := range chains {
				clients = append(clients, c.sessionChain)
			}
			n, v, done, err = s.endEverywhere(ctx, tenant, subject, bs.id, s.keptGrant(tenant, bs, clients, state), now)
		}
	}
	facts := map[string]any{"chains_ended": int64(n.chains), "sessions_ended": int64(n.sessions)}
	a := audited{action: actionSignout, tenant: tenant, subject: person, sluis: facts}
	if v != nil {
		a.policy = v.ref()
	}
	if err == nil {
		s.emit(ctx, a)
		cookie, cerr := s.cookieWithout(ctx, entries, tenant)
		if cerr != nil {
			return nil, cerr
		}
		return signedOutEverywherePage(ctx, n.sessions, cookie, clearFormCookie()), nil
	}
	a.reason = reasonIncomplete
	denied := errors.Is(err, errNoGrant)
	if denied {
		a.reason = grantReason(state)
	}
	logRefusal(actionSignout, "access_denied", a.reason, "")
	if rerr := s.record(ctx, a); rerr != nil {
		return nil, rerr
	}
	if denied && n.sessions == 0 {
		// As at /signout: no grant, so the browser forgets the session and the page does not say that it ended.
		cookie, cerr := s.cookieWithout(ctx, entries, tenant)
		if cerr != nil {
			return nil, cerr
		}
		return signOutFailedPage(ctx, cookie, clearFormCookie()), nil
	}
	// Whether the button can be pressed again here is whether this browser's session is still there.
	life, lerr := s.opts.Config.Lifetimes(ctx)
	if lerr == nil && !done {
		_, serr := s.readSession(ctx, entryOf(entries, tenant), now, life)
		if !errors.Is(serr, errNoSession) {
			return s.sessionListOr(ctx, tenant, bs, noteNotAll, now), nil
		}
	}
	cookie, cerr := s.cookieWithout(ctx, entries, tenant)
	if cerr != nil {
		return nil, cerr
	}
	return htmlPage(ctx, http.StatusServiceUnavailable, "sessions-partial", "Not every sign-in ended", `<p>This browser is signed out, but not all of your sign-ins ended. Sign in again and open your sign-ins to end the rest.</p>
<p><a href="/sessions" data-sluis-action="again">Your sign-ins</a></p>
`, cookie, clearFormCookie()), nil
}

// sessionListOr is sessionList after a request that changed something or failed: when the list cannot be made, a page that
// says what happened and links to it.
func (s *Service) sessionListOr(ctx context.Context, tenant string, bs *browserSession, note pageNote, now time.Time) *connect.Response[typev2alpha1.HttpReply] {
	res, err := s.sessionList(ctx, tenant, bs, note, now)
	if err == nil {
		return res
	}
	return htmlPage(ctx, note.status, "sessions-failed", "Your sign-ins", `<p role="alert" data-sluis-note="`+note.marker+`">`+note.text+`</p>
<p><a href="/sessions" data-sluis-action="again">Show your sign-ins again</a></p>
`, clearFormCookie())
}

// sessionList is the page of the person's sign-ins, this browser's first.
func (s *Service) sessionList(ctx context.Context, tenant string, bs *browserSession, note pageNote, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	subject := bs.rec.GetSubject()
	life, err := s.opts.Config.Lifetimes(ctx)
	if err != nil {
		return nil, unavailable("config", err)
	}
	read, err := s.signInsOf(ctx, tenant, subject)
	if err != nil {
		return nil, err
	}
	shown := append([]*browserSession{bs}, listedSignIns(read.found, bs.id, now, life)...)
	more := read.more
	if len(shown) > sessionsShown {
		shown, more = shown[:sessionsShown], true
	}
	chains, moreChains, err := s.allChainsOf(ctx, tenant, subject)
	if err != nil {
		return nil, err
	}
	apps := appsBySession(ofClass(chains, chainClassHuman), now, life)
	agents, moreAgents := liveAgents(chains, now), moreChains
	if len(agents) > agentsShown {
		agents, moreAgents = agents[:agentsShown], true
	}
	views, err := s.agentViews(ctx, agents)
	if err != nil {
		return nil, err
	}

	list := &sessionv2alpha1.SessionList{SessionId: bs.id, Tenant: tenant, Subject: subject, ExpiresAt: timestamppb.New(now.Add(formLife))}
	for _, o := range shown {
		list.Targets = append(list.Targets, o.id)
	}
	for _, a := range agents {
		list.AgentTargets = append(list.AgentTargets, a.id)
	}
	csrf, cookie, err := s.bindForm(ctx, &sessionv2alpha1.FormBinding{Page: formSessions, SessionId: bs.id}, now)
	if err != nil {
		return nil, err
	}
	list.Csrf = csrf
	sealed, err := s.sealSessionList(ctx, list)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	if note.marker != "" {
		b.WriteString(`<p class="note" role="alert" data-sluis-note="` + note.marker + `">` + note.text + "</p>\n")
	}
	b.WriteString(`<p class="lead">Browsers and agents that are signed in as you. End what you do not recognise.</p>
<p>These are the sign-ins of your account in browsers. Ending one also ends the sessions that applications and devices started from it: they cannot renew their tokens any more. A token that was already handed out works until it expires, and an application may keep its own session.</p>
<p><strong>Signing out does not end agent sessions that act for you</strong>: they are under "Agents" below. Your sign-in at your identity provider stays too. Times are in UTC.</p>
`)
	if more {
		b.WriteString(`<p data-sluis-more="true">You have more sign-ins than this page lists. "Sign out everywhere" ends all of them.</p>
`)
	}
	if moreChains {
		b.WriteString(`<p data-sluis-more="applications">Not every application is listed.</p>
`)
	}
	if read.unreadable > 0 {
		b.WriteString(`<p data-sluis-unreadable="true">Some records of sign-ins cannot be read and are not listed. They cannot be used to sign in; "Sign out everywhere" ends what applications started from them.</p>
`)
	}
	b.WriteString(`<form method="post" action="/sessions" data-sluis-action="sessions">
` + csrfField(csrf) + `
<input type="hidden" name="entries" value="` + html.EscapeString(sealed) + `">
<h2>Browsers</h2>
<ul class="cards">
`)
	for i, o := range shown {
		writeSignIn(&b, i, o, i == 0, apps[o.id], life)
	}
	b.WriteString("</ul>\n")
	writeAgents(&b, views, moreAgents)
	b.WriteString(`<h2>Everywhere</h2>
<p class="help" id="everywhere-what">Ends every sign-in of your account, this browser included, and what applications and devices started from them. It does not end agents.</p>
<button type="submit" name="end" value="` + endAll + `" class="danger" aria-describedby="everywhere-what">Sign out everywhere</button>
</form>
`)
	return htmlPage(ctx, note.status, "sessions", "Your sign-ins", b.String(), cookie), nil
}

// workingApps are the chains of applications and devices that are inside their limits.
func workingApps(chains []heldChain, now time.Time, life Lifetimes) []heldChain {
	var out []heldChain
	for _, c := range ofClass(chains, chainClassHuman) {
		if now.Before(c.rec.GetEndsAt().AsTime()) && now.Before(c.rec.GetRefreshedAt().AsTime().Add(life.RefreshIdle)) {
			out = append(out, c)
		}
	}
	return out
}

// appsBySession is the applications signed in under each browser session, by the chains that still work, sorted by name.
func appsBySession(chains []heldChain, now time.Time, life Lifetimes) map[string][]appUse {
	out := map[string][]appUse{}
	for _, c := range workingApps(chains, now, life) {
		if c.session == "" {
			continue
		}
		refreshed := c.rec.GetRefreshedAt().AsTime()
		apps := out[c.session]
		i := slices.IndexFunc(apps, func(a appUse) bool { return a.client == c.clientID })
		switch {
		case i < 0:
			out[c.session] = append(apps, appUse{client: c.clientID, refreshed: refreshed})
		case refreshed.After(apps[i].refreshed):
			apps[i].refreshed = refreshed
		}
	}
	for _, apps := range out {
		sort.Slice(apps, func(i, j int) bool { return apps[i].client < apps[j].client })
	}
	return out
}

// The forms of a date and of a time that a person reads on a page.
const (
	dateForm     = "2 Jan 2006"
	dateTimeForm = "2 Jan 2006, 15:04 UTC"
)

// timeElement is a time of a page, in UTC and said to be.
func timeElement(t time.Time) string {
	t = t.UTC()
	return `<time datetime="` + t.Format(time.RFC3339) + `">` + t.Format(dateTimeForm) + `</time>`
}

// dayElement is a time of a page of which a person reads only the day, in UTC.
func dayElement(t time.Time) string {
	t = t.UTC()
	return `<time datetime="` + t.Format(time.RFC3339) + `">` + t.Format(dateForm) + `</time>`
}

// signInTimes is what a list says of one sign-in: when it began, when it ends by itself, when the person last proved who
// they are, and whether that was with a passkey.
func signInTimes(o *browserSession, life Lifetimes) (started, ends, proved time.Time, passkey bool) {
	started = o.rec.GetStartedAt().AsTime()
	ends = started.Add(life.SessionAbsolute)
	if o.ends.Before(ends) {
		ends = o.ends
	}
	at := o.rec.GetAuthTime()
	if at == nil {
		at = o.rec.GetAuthenticatedAt()
	}
	return started, ends, at.AsTime(), o.rec.GetUpstreamCheckedAt() != nil
}

// listedSignIns are the sign-ins of a list beside the one of the browser that asks (skip, empty for none): those that still
// admit their browser, the newest first.
func listedSignIns(found []*browserSession, skip string, now time.Time, life Lifetimes) []*browserSession {
	var out []*browserSession
	for _, o := range found {
		if o.id != skip && liveAt(o, now, life) {
			out = append(out, o)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].rec.GetStartedAt().AsTime().After(out[j].rec.GetStartedAt().AsTime())
	})
	return out
}

// writeSignIn writes one entry of the list. An InstallationClient has no display name, so an application is named by its id.
func writeSignIn(b *strings.Builder, i int, o *browserSession, this bool, apps []appUse, life Lifetimes) {
	n := strconv.Itoa(i)
	started, ends, proved, passkey := signInTimes(o, life)
	how := "your identity provider"
	if passkey {
		how = "a passkey"
	}
	which, name := "other", "Another browser"
	button := "End the sign-in that began " + started.UTC().Format(dateTimeForm)
	if this {
		which, name, button = "this", `<span class="badge">This browser</span>`, "Sign out this browser"
	}
	b.WriteString(`<li data-sluis-session="` + which + `" class="card">
<h3 id="session-` + n + `">` + name + `</h3>
<dl id="facts-` + n + `">
<dt>Signed in</dt><dd>` + timeElement(started) + `</dd>
<dt>Ends</dt><dd>` + timeElement(ends) + `</dd>
<dt>Last proved who you are</dt><dd>` + timeElement(proved) + `, with ` + how + `</dd>
<dt>Applications</dt>
`)
	if len(apps) == 0 {
		b.WriteString("<dd>None</dd>\n")
	}
	for _, a := range apps {
		b.WriteString(`<dd data-sluis-application="true">` + html.EscapeString(a.client) + `, last renewed ` + timeElement(a.refreshed) + "</dd>\n")
	}
	b.WriteString(`</dl>
<button type="submit" name="end" value="` + n + `" aria-describedby="session-` + n + ` facts-` + n + `">` + button + `</button>
</li>
`)
}

// sealSessionList is the value of the hidden field that holds the list, "<id>.<base64url envelope>" as a cookie's.
func (s *Service) sealSessionList(ctx context.Context, l *sessionv2alpha1.SessionList) (string, error) {
	id, err := randomID()
	if err != nil {
		return "", internal("random", err)
	}
	env, err := s.keys.sealFlow(ctx, sessionListAddr, id, l)
	if err != nil {
		return "", unavailable("key", err)
	}
	return id + "." + base64.RawURLEncoding.EncodeToString(env), nil
}

// openSessionList opens that value. errNotOurs says it is missing, altered or not one that session sealed as a list.
func (s *Service) openSessionList(ctx context.Context, value string) (*sessionv2alpha1.SessionList, error) {
	l := &sessionv2alpha1.SessionList{}
	item, err := flowOfCookie(sessionListAddr, value, l)
	if err != nil {
		return nil, err
	}
	if err := s.keys.openFlows(ctx, item); err != nil {
		return nil, err
	}
	return l, nil
}

// nobodyPage says nothing of any sign-in.
func nobodyPage(ctx context.Context) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusOK, "sessions-none", "Your sign-ins", `<p>Nobody is signed in here.</p>
`)
}

func sessionsRestartPage(ctx context.Context, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusForbidden, "sessions-restart", "Start again", `<p>This page is no longer valid. Nothing was signed out.</p>
<p><a href="/sessions" data-sluis-action="again">Start again</a></p>
`, h...)
}

func signedOutEverywherePage(ctx context.Context, n int, h ...*typev2alpha1.Header) *connect.Response[typev2alpha1.HttpReply] {
	return htmlPage(ctx, http.StatusOK, "signed-out-everywhere", "Signed out everywhere", `<p data-sluis-ended="`+strconv.Itoa(n)+`">You are signed out in every browser. Sign-ins ended: `+strconv.Itoa(n)+`.</p>
<p>A token that was already handed out works until it expires, and an application may keep its own session. Signing out does not end agent sessions that act for you: sign in again and end each of them on the page of your sign-ins. Your sign-in at your identity provider stays too.</p>
`, h...)
}
