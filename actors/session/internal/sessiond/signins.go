package sessiond

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"connectrpc.com/connect"

	sessionv2alpha1 "sluis.id/gen/go/sluis/session/v2alpha1"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// The browser sign-ins of one person of one tenant (0059 "Operators and people list and end browser sessions"): find them
// all, end one, end all. Everything here takes the tenant and the subject and a granter, and nothing of a browser, so that
// an operator's surface (REQ-SESS-056) can call it too.
//
// An item is this person's only when it opens and names the subject. The by_subject index finds it and proves nothing: an
// item of another subject under this index value is left alone, and so is one that does not open. An item that does not
// open admits no browser (readSession) and expires by its time to live; the chains that applications hold are read from the
// chains, which name their subject themselves, so ending everything ends them all the same.

const (
	// sessionPage and sessionPages bound one reading of the index for a page. A reading that ends everything has no such
	// bound: it follows the pages to the last one.
	sessionPage  = 100
	sessionPages = 10
	// endedLookups bounds the sign-ins that endedSignIns looks up one by one.
	endedLookups = 100
	// openBatch is the most envelopes one Open of key@ takes.
	openBatch = 64
	// endPasses bounds how often ending everything reads the index again, for sign-ins that began meanwhile.
	endPasses = 20
	// grantReuse is how long one grant of policy is used for further deletes. A grant lives about a minute (ADR 0007).
	grantReuse = 20 * time.Second
	// requestMargin is what ending everything leaves of the request's deadline, to answer the person in.
	requestMargin = 3 * time.Second
)

// errNoGrant says that policy gives no grant to end the person's sessions with.
var errNoGrant = errors.New("sessiond: no grant to end sessions")

// errNotAll says that a bound was reached with sign-ins left: the same request again goes on.
var errNotAll = errors.New("sessiond: not every sign-in ended")

// granter gives the grant for the next deletes of the person's sessions, and errNoGrant when policy gives none.
type granter func(ctx context.Context) (*verdict, error)

// keptGrant is a granter that asks signOutGrant and keeps its answer for grantReuse.
func (s *Service) keptGrant(tenant string, bs *browserSession, chains []sessionChain, state string) granter {
	var v *verdict
	var at time.Time
	return func(ctx context.Context) (*verdict, error) {
		now := s.now()
		if v != nil && now.Sub(at) < grantReuse {
			return v, nil
		}
		got, err := s.signOutGrant(ctx, tenant, bs, chains, state, now)
		switch {
		case err != nil:
			return nil, err
		case got == nil || !got.allow:
			return got, errNoGrant
		}
		v, at = got, now
		return v, nil
	}
}

func (s *Service) sessionSubjectIndex(ctx context.Context, subject string) ([]byte, error) {
	ix, err := s.keys.mac(ctx, labelBrowserSessionSubject, []byte(subject))
	if err != nil {
		return nil, unavailable("key", err)
	}
	return ix[:32], nil
}

// signInPage reads one page of the person's browser sessions: those that open and name the subject, past their limit or
// not. unreadable counts the items that do not open.
func (s *Service) signInPage(ctx context.Context, tenant, subject string, index []byte, token string) (found []*browserSession, unreadable int, next string, err error) {
	seg, err := segment(browserSessionKind)
	if err != nil {
		return nil, 0, "", internal("kind", err)
	}
	res, err := s.opts.Store.List(ctx, connect.NewRequest(&storev2alpha1.ListRequest{
		Kind: seg, Tenant: tenant, Index: indexBySubject, IndexValue: index, PageSize: sessionPage, PageToken: token,
		Consistency: storev2alpha1.Consistency_LINEARIZABLE,
	}))
	if err != nil {
		return nil, 0, "", unavailable("store", err)
	}
	items := res.Msg.GetItems()
	for len(items) > 0 {
		n := min(len(items), openBatch)
		recs, err := s.openSignIns(ctx, tenant, items[:n])
		if err != nil {
			return nil, 0, "", err
		}
		for i, rec := range recs {
			switch {
			case rec == nil:
				unreadable++
			case equal(rec.GetSubject(), subject):
				found = append(found, &browserSession{
					rec: rec, id: items[i].GetAddress().GetId(), version: items[i].GetVersion(), ends: rec.GetEndsAt().AsTime(),
				})
			}
		}
		items = items[n:]
	}
	return found, unreadable, res.Msg.GetNextPageToken(), nil
}

// openSignIns opens a batch of listed BrowserSession items. The result has nil where an item does not open. key@ opens all
// or none, so a batch that it refuses is opened one by one.
func (s *Service) openSignIns(ctx context.Context, tenant string, items []*storev2alpha1.Item) ([]*sessionv2alpha1.BrowserSession, error) {
	out := make([]*sessionv2alpha1.BrowserSession, len(items))
	for i := range out {
		out[i] = &sessionv2alpha1.BrowserSession{}
	}
	batch := make([]flowItem, len(items))
	for i, it := range items {
		batch[i] = flowItem{id: it.GetAddress().GetId(), envelope: it.GetValue(), m: out[i]}
	}
	err := s.keys.openAll(ctx, "chain", func(id string) *typev2alpha1.Address { return browserSessionAddress(tenant, id) }, nil, batch)
	switch {
	case err == nil:
		return out, nil
	case !errors.Is(err, errNotOurs):
		return nil, unavailable("key", err)
	}
	for i, it := range items {
		rec := &sessionv2alpha1.BrowserSession{}
		switch err := s.keys.open(ctx, "chain", browserSessionAddress(tenant, it.GetAddress().GetId()), it.GetValue(), rec); {
		case errors.Is(err, errNotOurs):
			out[i] = nil
		case err != nil:
			return nil, unavailable("key", err)
		default:
			out[i] = rec
		}
	}
	return out, nil
}

// signIns is what a bounded reading of the person's browser sessions found. more says that the reading ended before the
// index did.
type signIns struct {
	found      []*browserSession
	unreadable int
	more       bool
}

func (s *Service) signInsOf(ctx context.Context, tenant, subject string) (signIns, error) {
	var out signIns
	index, err := s.sessionSubjectIndex(ctx, subject)
	if err != nil {
		return out, err
	}
	token := ""
	for range sessionPages {
		found, unreadable, next, err := s.signInPage(ctx, tenant, subject, index, token)
		if err != nil {
			return out, err
		}
		out.found = append(out.found, found...)
		out.unreadable += unreadable
		if token = next; token == "" {
			return out, nil
		}
	}
	out.more = true
	return out, nil
}

// endedSignIn is a browser sign-in that is gone while applications under it are left: its ending was cut off or missed one, or it ran
// out before them.
type endedSignIn struct {
	id      string
	started time.Time
}

// endedSignIns are the sign-ins under which apps stand and which are gone, the newest first, at most room of them; more says that
// there can be others. read was read after apps: a sign-in begins before its applications, so one that a whole reading does not find
// is gone. After a reading that is not whole each is looked up.
func (s *Service) endedSignIns(ctx context.Context, tenant string, read signIns, apps []heldChain, room int) (out []endedSignIn, more bool, err error) {
	seen := map[string]bool{"": true}
	for _, o := range read.found {
		seen[o.id] = true
	}
	var absent []endedSignIn
	for _, c := range apps {
		if !seen[c.session] {
			seen[c.session] = true
			absent = append(absent, endedSignIn{id: c.session, started: c.rec.GetStartedAt().AsTime()})
		}
	}
	sort.SliceStable(absent, func(i, j int) bool { return absent[i].started.After(absent[j].started) })
	whole := !read.more && read.unreadable == 0
	for i, e := range absent {
		if len(out) >= room || !whole && i >= endedLookups {
			return out, true, nil
		}
		if !whole {
			alive, err := s.sessionAlive(ctx, tenant, e.id)
			if err != nil {
				return nil, false, err
			}
			if alive {
				continue
			}
		}
		out = append(out, e)
	}
	return out, false, nil
}

// chainsOf lists the person's human chains in the tenant, up to chainPages pages; more says that there are further ones.
func (s *Service) chainsOf(ctx context.Context, tenant, subject string) ([]heldChain, bool, error) {
	all, more, err := s.allChainsOf(ctx, tenant, subject)
	return ofClass(all, chainClassHuman), more, err
}

// ofClass are the chains of one class.
func ofClass(chains []heldChain, class string) []heldChain {
	var out []heldChain
	for _, c := range chains {
		if c.rec.GetClass() == class {
			out = append(out, c)
		}
	}
	return out
}

// allChainsOf is chainsOf for the chains of every class, from one listing.
func (s *Service) allChainsOf(ctx context.Context, tenant, subject string) (out []heldChain, more bool, err error) {
	ix, err := s.chainIndex(ctx, subject)
	if err != nil {
		return nil, false, unavailable("key", err)
	}
	token := ""
	for range chainPages {
		items, next, err := s.chains.List(ctx, tenant, store.ByIndex(indexBySubject, ix), store.PageSize(chainPage), store.PageToken(token), store.Linearizable())
		if err != nil {
			return nil, false, unavailable("store", err)
		}
		for _, it := range items {
			c := it.Value
			if equal(c.GetSubject(), subject) {
				out = append(out, heldChain{sessionChain: listedChain(it), session: c.GetBrowserSession(), rec: c})
			}
		}
		if token = next; token == "" {
			return out, false, nil
		}
	}
	return out, true, nil
}

// heldChain is a chain of the person with the browser session it names and what it holds.
type heldChain struct {
	sessionChain
	session string
	rec     *sessionv2alpha1.SessionChain
}

func bySession(chains []heldChain) map[string][]sessionChain {
	m := map[string][]sessionChain{}
	for _, c := range chains {
		m[c.session] = append(m[c.session], c.sessionChain)
	}
	return m
}

// ended is what a request ended: browser sign-ins, and the chains under them.
type endedCount struct{ sessions, chains int }

// endSignIn ends one browser sign-in: the chains that were listed under it first, so that a failure leaves the session
// there to be tried again, then the item, which was read at version, then the chains that began between the listing and the delete.
// Version 0 is a sign-in that is gone already, of which only chains are left.
func (s *Service) endSignIn(ctx context.Context, tenant, subject, id string, version uint64, chains []sessionChain, grant granter, now time.Time) (n endedCount, v *verdict, err error) {
	if v, err = grant(ctx); err != nil {
		return n, v, err
	}
	if n.chains, err = s.endChains(ctx, tenant, chains, v.grant, now); err != nil {
		return n, v, err
	}
	if version != 0 {
		deleted, err := s.deleteBrowserSession(ctx, tenant, id, version, v.grant)
		if err != nil {
			return n, v, err
		}
		if deleted {
			n.sessions = 1
		}
	}
	late, err := s.chainsUnder(ctx, tenant, subject, id)
	if err != nil {
		return n, v, err
	}
	m, err := s.endChains(ctx, tenant, late, v.grant, now)
	n.chains += m
	return n, v, err
}

// roomLeft says errNotAll when too little of the request's time is left to end another session.
func roomLeft(ctx context.Context) error {
	if d, ok := ctx.Deadline(); ok && time.Until(d) < requestMargin {
		return errNotAll
	}
	return nil
}

// endEverywhere ends every browser sign-in of the person in the tenant and every human chain of theirs; agent sessions stay
// (endAgents ends those). last, when not
// empty, is ended after the others (the session of the browser that asks, so that it can ask again when something fails).
//
// The index is read again until a whole reading finds no sign-in and no chain, at most endPasses times: what a finished call
// guarantees is that every sign-in that was there when it last looked is over. One that begins after that stays. done says
// that last was ended.
func (s *Service) endEverywhere(ctx context.Context, tenant, subject, last string, grant granter, now time.Time) (n endedCount, v *verdict, done bool, err error) {
	index, err := s.sessionSubjectIndex(ctx, subject)
	if err != nil {
		return n, v, false, err
	}
	done = last == ""
	// use takes the grant for the next delete, and keeps the verdict for the record.
	use := func() ([]byte, error) {
		if err := roomLeft(ctx); err != nil {
			return nil, err
		}
		got, err := grant(ctx)
		if got != nil {
			v = got
		}
		if err != nil {
			return nil, err
		}
		return got.grant, nil
	}
	for range endPasses {
		chains, more, err := s.chainsOf(ctx, tenant, subject)
		if err != nil {
			return n, v, done, err
		}
		under := bySession(chains)
		others, token := 0, ""
		var lastVersion uint64 // 0 when this reading did not find last: it is gone
		for {
			if err := roomLeft(ctx); err != nil {
				return n, v, done, err
			}
			found, _, next, err := s.signInPage(ctx, tenant, subject, index, token)
			if err != nil {
				return n, v, done, err
			}
			for _, bs := range found {
				if bs.id == last {
					lastVersion = bs.version
					continue
				}
				others++
				g, err := use()
				if err != nil {
					return n, v, done, err
				}
				m, err := s.endChains(ctx, tenant, under[bs.id], g, now)
				n.chains += m
				if err != nil {
					return n, v, done, err
				}
				delete(under, bs.id)
				deleted, err := s.deleteBrowserSession(ctx, tenant, bs.id, bs.version, g)
				if err != nil {
					return n, v, done, err
				}
				if deleted {
					n.sessions++
				}
			}
			if token = next; token == "" {
				break
			}
		}
		if others > 0 {
			continue
		}
		// No other sign-in is left. Chains that are: those whose session is gone, or cannot be read.
		var rest []sessionChain
		for id, c := range under {
			if id != last || done {
				rest = append(rest, c...)
			}
		}
		if len(rest) == 0 && done && more {
			return n, v, done, errNotAll
		}
		switch {
		case len(rest) > 0:
			g, err := use()
			if err != nil {
				return n, v, done, err
			}
			m, err := s.endChains(ctx, tenant, rest, g, now)
			n.chains += m
			if err != nil {
				return n, v, done, err
			}
		case !done:
			if _, err := use(); err != nil {
				return n, v, done, err
			}
			m, got, err := s.endSignIn(ctx, tenant, subject, last, lastVersion, under[last], grant, now)
			n.sessions += m.sessions
			n.chains += m.chains
			if got != nil {
				v = got
			}
			if err != nil {
				return n, v, done, err
			}
			done = true
		default:
			return n, v, done, nil
		}
	}
	slog.Error("sign-ins are left after every pass", "passes", endPasses)
	return n, v, done, fmt.Errorf("%w: %d passes", errNotAll, endPasses)
}

// liveAt says whether a listed session still admits its browser, by the rule of readSession.
func liveAt(bs *browserSession, now time.Time, life Lifetimes) bool {
	ends := bs.rec.GetStartedAt().AsTime().Add(life.SessionAbsolute)
	if bs.ends.Before(ends) {
		ends = bs.ends
	}
	return bs.rec.GetAccount() != "" && now.Add(sessionTail).Before(ends)
}
