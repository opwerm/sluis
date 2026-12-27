package keyd

// The rewrap pass (ADR 0006, "Keys per board" and "Who may receive a wrap"): every data key gets a wrap for every
// recipient of the KeyPlan, of every tenant that has one (ADR 0096).
//
// A pass runs every DefaultRewrapEvery over the tenants this process knows. A walk is what reaches every tenant that
// store@ lists: it starts at the first such pass, when the recipient list changed, and DefaultRewrapWalkEvery after the
// last one ended, and it goes on from pass to pass until it has been over all of them.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"sluis.id/kits/go/store"
)

const (
	// DefaultRewrapOpenGap is the least time between two data keys that a rewrap pass opens. A card does about seven
	// operations a second (ADR 0006, "The cache"), so this leaves most of them to the requests.
	DefaultRewrapOpenGap = 500 * time.Millisecond
	// DefaultRewrapOpens is the most data keys that one rewrap pass opens. The next pass goes on with the rest, so a pass
	// stays shorter than its period, and an erasure is seen at each one.
	DefaultRewrapOpens = 60
	// DefaultRewrapWalkEvery is how long after a walk over every tenant ended the next one starts, when the recipient
	// list did not change meanwhile.
	DefaultRewrapWalkEvery = time.Hour
)

// maxPassErrors is the most failures that the error of one pass names; the rest are counted.
const maxPassErrors = 8

// walk is what the rewrap passes remember between them. rewrapMu guards it.
type walk struct {
	on    bool      // a walk over every tenant is under way
	list  string    // the recipient labels the walk writes wraps for
	ended time.Time // when the last walk ended; zero: the next pass starts one
	again bool      // something failed that may pass, so the walk after this one starts at once
	// failed holds the keys that failed since the walk started. No pass opens one again before the next walk, so
	// keys that fail cannot use up the opens of every pass and keep the others waiting.
	failed map[keyRef]bool
}

func (w *walk) skip(ref keyRef) {
	if w.failed == nil {
		w.failed = map[keyRef]bool{}
	}
	w.failed[ref] = true
}

// pass is what one rewrap pass may still do, and what failed in it.
type pass struct {
	recips []recipient
	paced  bool
	opens  int  // the data keys it may still open
	cut    bool // it left a key for the next pass
	again  bool // something failed that may pass
	errs   []error
	more   int
}

func (p *pass) fail(err error) {
	if len(p.errs) < maxPassErrors {
		p.errs = append(p.errs, err)
		return
	}
	p.more++
}

func (p *pass) err() error {
	if p.more > 0 {
		p.errs = append(p.errs, fmt.Errorf("and %d more failures", p.more))
		p.more = 0
	}
	return errors.Join(p.errs...)
}

// Rewrap is one rewrap pass: for each data key this node can open, of the boundary and of the tenants of the pass, it
// writes a wrap for every recipient of the KeyPlan that lacks one. The plan is read again at each pass, so a change of
// the list takes effect at the next one, which starts a walk over every tenant. A data key is opened only when a wrap of
// it is missing, at a pace that leaves the card to the requests, and at most DefaultRewrapOpens of them in a pass: what
// is left is done at the next one, as is what an interrupted pass did not reach. It is idempotent. A failure for one
// tenant does not stop the others.
func (s *Server) Rewrap(ctx context.Context) error {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	p, err := s.newPass(ctx, true)
	if err != nil {
		return err
	}
	w := &s.walk
	s.startWalk(p.recips)
	tenants := s.knownTenants()
	listed := true
	if w.on {
		all, err := s.listTenants(ctx)
		if err != nil {
			// The tenants this process knows are still rewrapped, and their erasures seen.
			listed = false
			p.fail(fmt.Errorf("the tenants cannot be listed: %w", err))
		}
		tenants = append(tenants, all...)
	}
	for _, t := range sortedTenants(tenants) {
		if ctx.Err() != nil {
			p.fail(ctx.Err())
			break
		}
		if err := s.rewrapTenant(ctx, p, t); err != nil {
			p.fail(fmt.Errorf("tenant %q: %w", t, err))
		}
	}
	w.again = w.again || p.again
	if w.on && listed && !p.cut && ctx.Err() == nil {
		w.on, w.ended = false, s.now()
	}
	if !w.on && w.again {
		w.ended = time.Time{}
	}
	return p.err()
}

// startWalk starts a walk over every tenant when one is due: the recipients are not those of the last walk, or that walk
// ended long enough ago. The caller holds rewrapMu.
func (s *Server) startWalk(recips []recipient) {
	labels := make([]string, 0, len(recips))
	for _, r := range recips {
		labels = append(labels, r.label)
	}
	slices.Sort(labels)
	list := strings.Join(labels, " ")
	w := &s.walk
	if list == w.list && (w.on || !w.ended.IsZero() && s.now().Sub(w.ended) < DefaultRewrapWalkEvery) {
		return
	}
	*w = walk{on: true, list: list}
}

// rewrapKnown is the pass of the start, before key@ serves: the boundary, the default tenant and nothing that waits for
// a list of tenants. The first walk follows one period later.
func (s *Server) rewrapKnown(ctx context.Context) error {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	p, err := s.newPass(ctx, false)
	if err != nil {
		return err
	}
	for _, t := range sortedTenants(s.knownTenants()) {
		if err := s.rewrapTenant(ctx, p, t); err != nil {
			p.fail(fmt.Errorf("tenant %q: %w", t, err))
		}
	}
	return p.err()
}

func (s *Server) newPass(ctx context.Context, paced bool) (*pass, error) {
	set, err := s.recipients(ctx)
	if err != nil {
		return nil, err
	}
	for _, ev := range set.events {
		s.audit(ctx, ev)
	}
	opens := s.cfg.RewrapOpens
	if opens <= 0 {
		opens = DefaultRewrapOpens
	}
	return &pass{recips: set.wrap, paced: paced, opens: opens}, nil
}

// knownTenants is the boundary ("") and the tenants whose keys this process has used. A tenant that was erased is not
// listed any more, and its cached keys are dropped because it is visited here.
func (s *Server) knownTenants() []string {
	tenants := []string{""}
	s.tenants.Range(func(k, _ any) bool { tenants = append(tenants, k.(string)); return true })
	return tenants
}

func sortedTenants(t []string) []string {
	slices.Sort(t)
	return slices.Compact(t)
}

// listTenants returns the tenants that hold a DataKeyWrap, over every page. On an error it returns those it has.
func (s *Server) listTenants(ctx context.Context) ([]string, error) {
	var out []string
	token := ""
	for {
		tenants, next, err := s.wraps.ListTenants(ctx, store.PageSize(500), store.PageToken(token))
		if err != nil {
			return out, err
		}
		out = append(out, tenants...)
		if next == "" {
			return out, nil
		}
		token = next
	}
}

// wrapsByKey groups the wraps of a tenant by key (purpose, generation and KV store) and recipient.
func wrapsByKey(tenant string, all []wrapItem) map[keyRef]map[string]wrapItem {
	have := map[keyRef]map[string]wrapItem{}
	for _, it := range all {
		ref, r, ok := parseWrapID(it.ID)
		if !ok {
			continue
		}
		ref.tenant = tenant
		if have[ref] == nil {
			have[ref] = map[string]wrapItem{}
		}
		have[ref][r] = it
	}
	return have
}

func (s *Server) rewrapTenant(ctx context.Context, p *pass, tenant string) error {
	all, err := s.listWraps(ctx, tenant, "")
	if err != nil {
		p.again = true
		return err
	}
	s.warnLegacy(legacyLabels(all))
	have := wrapsByKey(tenant, all)
	s.dropErased(tenant, have)
	if tenant == "" {
		s.cache.setNewest(newestGenerations(all)) // the wraps of the KV stores have no tenant
	}
	var errs []error
	for ref, got := range have {
		// This node's wrap under the label of its pair, then under the older label: a key that has only older wraps gets
		// pair wraps under a plan of pairs, and the other way round.
		ownLabel := s.pairLabel
		own, ok := got[ownLabel]
		if !ok {
			ownLabel = s.recipient
			own, ok = got[ownLabel]
		}
		if !ok {
			continue // not ours to open: another node will wrap it for us
		}
		var missing []recipient
		for _, r := range p.recips {
			if _, ok := got[r.label]; !ok {
				missing = append(missing, r)
			}
		}
		if len(missing) == 0 || s.walk.failed[ref] {
			continue
		}
		if p.opens == 0 {
			p.cut = true
			break
		}
		p.opens--
		if err := s.rewrapKey(ctx, p, ref, ownLabel, own.ID, missing); err != nil {
			errs = append(errs, fmt.Errorf("%s/%d: %w", keyName(ref), ref.generation, err))
		}
	}
	return errors.Join(errs...)
}

// rewrapKey opens one data key from this node's wrap and writes the wraps that are missing. The key is neither taken
// from the cache nor put into it: it is the key of exactly the wrap the write depends on, and a pass over every tenant
// must not fill the cache. The wrap is read again after the wait, so that the write is guarded by what is there now.
//
// The write holds only while this node's wrap is still the one that was opened (store.CreateWhile). So a key that is
// erased while the pass is at it gets no new wrap: an erased tenant stays erased.
//
// A key that fails is left out until the next walk (walk.failed). A failure that may pass also asks for that walk at
// once, and a key-store driver that does not answer ends the opens of the pass: the card is locked or away.
func (s *Server) rewrapKey(ctx context.Context, p *pass, ref keyRef, ownLabel, ownID string, missing []recipient) (err error) {
	if p.paced {
		if err := s.paceOpen(ctx); err != nil {
			return err
		}
	}
	defer func() {
		if err != nil && ctx.Err() == nil {
			s.walk.skip(ref)
		}
	}()
	own, err := s.wraps.Get(ctx, ref.tenant, ownID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil // erased since the listing
	case err != nil:
		p.again = true
		return err
	}
	octx, cancel := context.WithTimeout(ctx, s.openTimeout())
	defer cancel()
	key, err := s.unwrap(octx, ref, ownLabel, own.Value)
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnavailable {
			p.again, p.cut, p.opens = true, true, 0
		}
		return err
	}
	defer clear(key)
	items := make([]store.NewItem[wrapMessage], 0, len(missing))
	for _, r := range missing {
		it, err := s.wrapFor(ref, r, key)
		if err != nil {
			return err
		}
		items = append(items, newWrap(ref.tenant, it))
	}
	kept := newWrap(ref.tenant, wrapItem{ID: ownID, Wrap: own.Value})
	err = s.wraps.CreateWhile(ctx, kept, own.Version, items)
	switch {
	case err == nil:
		for _, r := range missing {
			s.auditWrap(ctx, ref, r.label)
		}
		return nil
	case errors.Is(err, store.ErrExists), errors.Is(err, store.ErrVersion), errors.Is(err, store.ErrNotFound):
		// Another node was first, or the key was erased meanwhile. Nothing was written, and the next walk looks again.
		slog.Debug("the wraps of a data key changed during the rewrap", "purpose", ref.purpose, "generation", ref.generation)
		p.again = true
		s.walk.skip(ref)
		return nil
	default:
		p.again = true
		return err
	}
}

// paceOpen waits until the next data key may be opened. The caller holds rewrapMu.
func (s *Server) paceOpen(ctx context.Context) error {
	gap := s.cfg.RewrapOpenGap
	if gap == 0 {
		gap = DefaultRewrapOpenGap
	}
	if wait := time.Until(s.rewrapOpened.Add(gap)); gap > 0 && wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	s.rewrapOpened = time.Now()
	return nil
}

// missingWraps looks at the wraps of every tenant and says how many data keys there are, how many of them lack a wrap under
// one of the labels of the listed recipients, how many have for a listed recipient only a wrap of the older form (under
// the label that older gives for its pair's label), and which wraps are under the old label format. It opens no key and
// names no tenant.
func (s *Server) missingWraps(ctx context.Context, labels []string, older map[string]string) (keys, lacking, onlyOlder int, legacy []string, err error) {
	tenants, err := s.listTenants(ctx)
	if err != nil {
		return 0, 0, 0, nil, errors.New("store@: the tenants that have wraps cannot be listed")
	}
	for _, t := range sortedTenants(append(tenants, "")) {
		items, err := s.listWraps(ctx, t, "")
		if err != nil {
			return 0, 0, 0, nil, errors.New("store@: the wraps cannot be listed")
		}
		legacy = append(legacy, legacyLabels(items)...)
		for _, got := range wrapsByKey(t, items) {
			keys++
			has := func(label string) bool { _, ok := got[label]; return ok }
			if slices.ContainsFunc(labels, func(l string) bool { return !has(l) }) {
				lacking++
			}
			if slices.ContainsFunc(labels, func(l string) bool { return !has(l) && has(older[l]) }) {
				onlyOlder++
			}
		}
	}
	return keys, lacking, onlyOlder, legacy, nil
}
