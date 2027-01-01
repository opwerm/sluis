package keyd

// The rewrap pass (ADR 0006, "Keys per board" and "Who may receive a wrap"): every data key gets a wrap for every
// recipient of the KeyPlan, of every tenant that has one (ADR 0096).
//
// A wrap opens only while the KeyPlan lists the node that made it, so no node may depend on another one for a key. In the end
// each node has a wrap that it made for itself, and each recovery recipient has one from every node:
//
//   - A node that has none from itself opens one that another node made for it, makes its own, and then deletes the others: only
//     the recipient deletes them.
//   - A node makes a wrap for each other node that has none of its own yet, and for every recovery recipient.
//   - A wrap for the node itself that does not open is deleted by it, and is an audit fact. The others then see that it has none.
//   - A node that has none that it believes, because the only maker was withdrawn, makes its own from the key while it still has it open.
//
// Every item of a data key has a check that only a holder of the key can make (wrap.Check). A pass opens a key once after its items
// changed, or takes it from the cache, and looks at each: a wrap that this node made and that is not as it made it is made anew, and
// one of another node does not count.
//
// A pass runs every DefaultRewrapEvery over the tenants this process knows. A walk is what reaches every tenant that
// store@ lists: it starts at the first such pass, when the recipient list changed, and DefaultRewrapWalkEvery after the
// last one ended, and it goes on from pass to pass until it has been over all of them.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/store"
)

const (
	// DefaultRewrapOpenGap is the least time for each two key agreements of a rewrap pass, which is what one open takes. A card
	// does about seven operations a second (ADR 0006, "The cache"), so this leaves most of them to the requests.
	DefaultRewrapOpenGap = 500 * time.Millisecond
	// DefaultRewrapOpens is the most opens of one rewrap pass, each of two agreements; a wrap that it makes takes one more. The next
	// pass goes on with the rest, so a pass stays shorter than its period, and an erasure is seen at each one.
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
	// tried says that this node's pair opened what was sealed to it since the walk started, so a wrap that does not open is spoiled.
	tried bool
	// settled holds the keys whose unlisted wraps this walk removed or refused to remove (unlisted.go). It stops no
	// missing wrap from being added.
	settled map[keyRef]bool
}

func (w *walk) skip(ref keyRef) {
	if w.failed == nil {
		w.failed = map[keyRef]bool{}
	}
	w.failed[ref] = true
}

func (w *walk) settle(ref keyRef) {
	if w.settled == nil {
		w.settled = map[keyRef]bool{}
	}
	w.settled[ref] = true
}

// pass is what one rewrap pass may still do, and what failed in it.
type pass struct {
	recips []recipient
	makers map[string]*wrap.PairPublic
	pairs  spin.PlanPairs
	list   wrapList
	// withdrawn says that this node is withdrawn: it writes and deletes nothing.
	withdrawn bool
	remove    bool // it may delete unlisted wraps
	paced     bool
	opens     int  // the opens it may still do, of two agreements each; below zero when the last key took more
	cut       bool // it left a key for the next pass
	stopped   bool // the key store does not answer
	again     bool // something failed that may pass
	// restored is the data keys that still have a wrap for this node by the pair of a restore, in the listing of this pass.
	restored int
	waiting  int // the data keys that have no wrap for this node
	// own holds the data keys to open that have a wrap for this node by itself (rewrapTenants), at most ownWaits of them: a pass has no
	// opens for more. With ownWaits at 0 they are opened as they come.
	own      []keyRef
	ownWaits int
	// saved is the last data key of which this node wrote its own wrap.
	saved keyRef
	errs  []error
	more  int
}

// spend counts agreements of the key store, for the opens of the pass and for the pace.
func (p *pass) spend(s *Server, agreements int) {
	opens := (agreements + 1) / 2
	p.opens -= opens
	s.rewrapSpent += opens
}

// stop ends the opens of the pass: the key store does not answer.
func (p *pass) stop() { p.again, p.cut, p.stopped, p.opens = true, true, true, 0 }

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
//
// When the plan says remove_unlisted_wraps, the pass also deletes the wraps for recipients that are not listed
// (unlisted.go), and opens a key for that too. A pass that cannot list every tenant deletes nothing.
func (s *Server) Rewrap(ctx context.Context) error {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	return s.rewrapLocked(ctx)
}

// rewrapLocked is Rewrap for a caller that holds rewrapMu.
func (s *Server) rewrapLocked(ctx context.Context) error {
	p, err := s.newPass(ctx, true)
	if err != nil {
		return err
	}
	w := &s.walk
	s.startWalk(p.recips, p.list.remove)
	tenants := s.knownTenants()
	listed := true
	if w.on {
		all, err := s.listTenants(ctx)
		if err != nil {
			// The tenants this process knows are still rewrapped, and their erasures seen.
			listed, p.remove = false, false
			p.fail(fmt.Errorf("the tenants cannot be listed: %w", err))
		}
		tenants = append(tenants, all...)
	}
	s.rewrapTenants(ctx, p, tenants)
	w.again = w.again || p.again
	if w.on && listed && !p.cut && ctx.Err() == nil {
		w.on, w.ended = false, s.now()
		// A node that is withdrawn wrote nothing, so what the restore gave it is still all that it has.
		if p.restored == 0 && !p.withdrawn {
			s.endRestore(ctx, p)
		}
	}
	if !w.on && w.again {
		w.ended = time.Time{}
	}
	return p.err()
}

// startWalk starts a walk over every tenant when one is due: the recipients are not those of the last walk, unlisted wraps
// are to be removed now and were not then, or that walk ended long enough ago. The caller holds rewrapMu.
func (s *Server) startWalk(recips []recipient, remove bool) {
	labels := make([]string, 0, len(recips))
	for _, r := range recips {
		if r.node {
			labels = append(labels, r.label+"+") // it makes wraps too
			continue
		}
		labels = append(labels, r.label)
	}
	slices.Sort(labels)
	if remove {
		labels = append(labels, "remove") // no label is as short
	}
	list := strings.Join(labels, " ")
	w := &s.walk
	if list == w.list && (w.on || !w.ended.IsZero() && s.now().Sub(w.ended) < DefaultRewrapWalkEvery) {
		return
	}
	*w = walk{on: true, list: list}
	if maker := s.restoreMaker(); maker != "" {
		slog.Warn("a restore is not finished: wraps by the recovery pair are opened too", "maker", maker)
	}
}

// rewrapKnown is the pass of the start, before key@ serves: the boundary, the default tenant and nothing that waits for
// a list of tenants. The first walk follows one period later. This pass deletes nothing.
func (s *Server) rewrapKnown(ctx context.Context) error {
	s.rewrapMu.Lock()
	defer s.rewrapMu.Unlock()
	p, err := s.newPass(ctx, false)
	if err != nil {
		return err
	}
	s.rewrapTenants(ctx, p, s.knownTenants())
	return p.err()
}

// rewrapTenants goes over the data keys of the tenants. Those that have no wrap for this node by itself are opened first: when the node
// that made their only one is withdrawn, they are lost here. The others wait for the opens that are left.
func (s *Server) rewrapTenants(ctx context.Context, p *pass, tenants []string) {
	p.ownWaits = p.opens
	for _, t := range sortedTenants(tenants) {
		if ctx.Err() != nil {
			p.fail(ctx.Err())
			return
		}
		if err := s.rewrapTenant(ctx, p, t); err != nil {
			p.fail(fmt.Errorf("tenant %q: %w", t, err))
		}
	}
	for _, ref := range p.own {
		if ctx.Err() != nil {
			p.fail(ctx.Err())
			return
		}
		if p.opens <= 0 {
			p.cut = true
			return
		}
		if err := s.rewrapKey(ctx, p, ref); err != nil {
			p.fail(fmt.Errorf("tenant %q: %s: %w", ref.tenant, keyItemID(ref), err))
		}
	}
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
	return &pass{recips: set.wrap, makers: set.makers, pairs: set.pairs, list: set.list, withdrawn: set.withdrawn, remove: paced && set.list.remove, paced: paced, opens: opens}, nil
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

func (s *Server) rewrapTenant(ctx context.Context, p *pass, tenant string) error {
	all, err := s.listWraps(ctx, tenant, "")
	if err != nil {
		p.again, p.cut = true, true // the walk is not over: nothing is known of this tenant
		return err
	}
	s.warnOtherForm(all)
	have := wrapsByKey(tenant, all)
	s.dropErased(tenant, have)
	if err := s.lookAtNewest(ctx, p, tenant, all); err != nil {
		p.again = true
		return err
	}
	var errs []error
	for ref, got := range have {
		if err := s.rewrapOne(ctx, p, ref, got); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", keyItemID(ref), err))
		}
	}
	return errors.Join(errs...)
}

// lookAtNewest notes the newest generation of each key of one tenant ("" for the boundary, the KV stores and the keys of programs,
// whose wraps have no tenant), and says which are below their least one. One that
// is, is looked at a second time: the listing of the pass may be older than a generation that was made and opened since.
func (s *Server) lookAtNewest(ctx context.Context, p *pass, tenant string, all []wrapItem) error {
	// held is taken before the listing: a generation that this process opens meanwhile is not in it.
	held := map[owner]uint32{}
	below := func(newest map[owner]uint32) (out []owner) {
		for of, least := range held {
			if newest[of] < least {
				out = append(out, of)
			}
		}
		return out
	}
	hold := func() {
		for _, of := range s.heldToLeast(tenant) {
			held[of] = s.leastOf(of)
		}
	}
	hold()
	newest := s.newestGenerations(ctx, tenant, all, p.makers)
	if len(below(newest)) > 0 {
		hold()
		now, err := s.listWraps(ctx, tenant, "", store.Linearizable())
		if err != nil {
			return err
		}
		newest = s.newestGenerations(ctx, tenant, now, p.makers)
	}
	s.cache.setNewest(tenant, newest)
	for of, g := range newest {
		// A value was opened under it before the generations below it were looked at.
		if s.cache.get(keyRef{tenant: of.tenant, purpose: of.purpose, generation: g, store: of.store, program: of.program}) != nil {
			s.cache.raise(of, g)
		}
	}
	for _, of := range below(newest) {
		s.auditGone(ctx, of)
	}
	return nil
}

// work is what this node has to do for one data key.
type work struct {
	missing []recipient // those that it makes a wrap for
	extra   []wrapItem  // the wraps for this node that others made, when it has its own
	misfit  []wrapItem  // the items at an address of its own that are not what it makes there
}

func (w work) none() bool { return len(w.missing)+len(w.extra)+len(w.misfit) == 0 }

// workFor looks at the wraps of a data key. With the key in hand it is given what genuine leaves of them, and all is what there is: what
// stands at an address of this node's own and is not what it makes there is a misfit.
func (s *Server) workFor(p *pass, ref keyRef, k, all *keyItems) (w work) {
	for _, r := range p.recips {
		if _, ok := k.of(ref, r.label, s.pairLabel); ok {
			continue
		}
		if it, taken := all.wraps[r.label][s.pairLabel]; taken {
			w.misfit = append(w.misfit, it)
			continue
		}
		if r.node && r.label != s.pairLabel {
			if _, ok := k.of(ref, r.label, r.label); ok {
				continue // it has its own
			}
		}
		w.missing = append(w.missing, r)
	}
	if _, ok := k.of(ref, s.pairLabel, s.pairLabel); ok {
		for maker := range p.makers {
			if it, ok := k.of(ref, s.pairLabel, maker); ok && maker != s.pairLabel {
				w.extra = append(w.extra, it)
			}
		}
	}
	return w
}

// rewrapOne does for one data key what the listing of the pass says is to be done. Two states that no pass repairs are reported: the
// item of a key with no wrap at all, which stands in the way of a new key, and wraps with no item, which is a key that is being
// erased or whose item is gone. Such a key serves on, and gets no new wrap.
func (s *Server) rewrapOne(ctx context.Context, p *pass, ref keyRef, got *keyItems) error {
	_, suspect := s.suspects.Load(ref)
	if _, ok := got.of(ref, s.pairLabel, s.restoreMaker()); ok {
		p.restored++
	}
	switch {
	case !got.made():
		s.auditFound(ctx, ref, whatNoKeyItem, "")
		return nil
	case len(got.wraps) == 0:
		s.auditFound(ctx, ref, whatNoWrap, "")
		return nil
	case p.withdrawn:
		s.markUnsaved(ref, got, p.makers)
		return nil // no node would open what this one makes
	case !p.list.nodes[s.pairLabel]:
		return nil
	case !s.opensHere(ref, got, p.makers):
		err := s.saveKey(ctx, p, ref, got)
		if p.saved != ref {
			s.waitFor(ctx, p, ref, suspect) // not ours to open: another node will wrap it for us
		}
		return err
	}
	delete(s.waiting, ref)
	s.unsaved.Delete(ref)
	s.dropOther(ctx, ref, got.key)
	at, closed := s.shutAt.Load(ref)
	if !suspect && !closed && s.inOrder(p, ref, got) {
		if dated, err := s.dateOwn(ctx, p, ref, got); dated || err != nil {
			return err
		}
		return s.removeUnlisted(ctx, p, ref, got)
	}
	// One that did not open is tried again before the next walk when its items are not those that did not.
	if s.walk.failed[ref] && (!closed || at.(shut).items == got.digest()) {
		return nil
	}
	if _, own := got.of(ref, s.pairLabel, s.pairLabel); own && p.ownWaits > 0 {
		if len(p.own) < p.ownWaits {
			p.own = append(p.own, ref)
		} else {
			p.cut = true
		}
		return nil
	}
	if p.opens <= 0 {
		p.cut = true
		return nil
	}
	return s.rewrapKey(ctx, p, ref)
}

// saveKey writes this node's own wrap of a data key that it still has open and that has no wrap for it any more: the node that made its
// only one was withdrawn. The key must be the one that the item of the key names. While it is not saved, nothing is sealed under it: after a
// restart this node could not open that. Each pass tries it again, also when it has no opens left: the cache does not hold it long, and
// there are only so many keys in use.
func (s *Server) saveKey(ctx context.Context, p *pass, ref keyRef, got *keyItems) (err error) {
	held := s.cachedKey(ref, got.key)
	if held == nil {
		return nil
	}
	clear(held)
	if !p.stopped {
		err = s.rewrapKey(ctx, p, ref)
	}
	if p.saved != ref {
		s.unsaved.Store(ref, struct{}{})
		return err
	}
	delete(s.waiting, ref)
	s.opensAgain(ref)
	slog.Warn("a data key had no wrap for this node any more and was still open here: this node wrote its own", "purpose", ref.purpose, "generation", ref.generation)
	return err
}

// opensHere says whether the data key has a wrap for this node by one of the makers. Whether it opens is not known. A maker that a
// declaration withdrew since the makers were read counts no more.
func (s *Server) opensHere(ref keyRef, k *keyItems, makers map[string]*wrap.PairPublic) bool {
	for maker := range makers {
		if maker != s.pairLabel && s.declarations.withdrew(maker) {
			continue
		}
		if _, ok := k.of(ref, s.pairLabel, maker); ok {
			return true
		}
	}
	return false
}

// waitFor counts a data key that has no wrap for this node. That is so for a while on a node that is new. When it stays so for as long
// as a walk takes to come again, no node makes one: the key is gone for this node, or no node knows it, and its item stands in the way
// of a key of that name.
func (s *Server) waitFor(ctx context.Context, p *pass, ref keyRef, suspect bool) {
	p.waiting++
	since, seen := s.waiting[ref]
	switch {
	case !seen:
		if s.waiting == nil {
			s.waiting = map[keyRef]time.Time{}
		}
		s.waiting[ref] = s.now()
	case s.now().Sub(since) >= DefaultRewrapWalkEvery:
		s.auditFound(ctx, ref, whatNotForNode, s.pairLabel)
	}
	if suspect {
		s.auditFound(ctx, ref, whatDoesNotOpen, s.pairLabel)
	}
}

// inOrder says whether the items of a data key need nothing from this node. They were looked at with the key in hand and have not
// changed since, or the key is in the cache and says so now.
func (s *Server) inOrder(p *pass, ref keyRef, got *keyItems) bool {
	if _, right := got.rightKey(ref); !right || !s.workFor(p, ref, got, got).none() {
		return false
	}
	digest := got.digest()
	if s.checked[ref] == digest {
		return true
	}
	e := s.cache.get(ref)
	if e == nil {
		return false
	}
	var good bool
	if used, _ := e.use(func(key []byte) error {
		good = s.checks(ref, key, got.key) && s.workFor(p, ref, s.genuine(ref, key, got), got).none()
		return nil
	}); !used {
		return false
	}
	if good {
		s.setChecked(ref, digest)
	}
	return good
}

// dropOther drops a key from the cache that is not the one that the item of the data key names. The key was erased and made again by
// another node, and what this node sealed under the old one nobody else could open.
func (s *Server) dropOther(ctx context.Context, ref keyRef, item wrapItem) {
	e := s.cache.get(ref)
	if e == nil {
		return
	}
	is := true
	_, _ = e.use(func(key []byte) error { is = s.checks(ref, key, item); return nil })
	if !is {
		s.cache.drop(ref)
		s.auditFound(ctx, ref, whatOtherKey, "")
	}
}

func (s *Server) setChecked(ref keyRef, digest [sha256.Size]byte) {
	if s.checked == nil {
		s.checked = map[keyRef][sha256.Size]byte{}
	}
	s.checked[ref] = digest
}

// rewrapKey opens the wraps of one data key for this node, and then writes what is missing, or deletes what this node needs no more.
// The key is neither taken from the cache nor put into it: it is the key of exactly the wrap the write depends on, and a pass over
// every tenant must not fill the cache. Only a key that no wrap for this node opens is taken from there, when it is the one that the item
// of the key names. The items are read again after the wait, by a linearizable read, so that the write is guarded by what is there now.
//
// A write holds only while the item of the key and the wrap that was opened, if one was, are still those that were read
// (store.CreateWhile). So a key that is erased while the pass is at it gets no new wrap: an erased tenant stays erased. The pass never writes the item of a key.
//
// A key that fails is left out until the next walk (walk.failed). A failure that may pass also asks for that walk at
// once, and a key-store driver that does not answer ends the opens of the pass: the card is locked or away.
func (s *Server) rewrapKey(ctx context.Context, p *pass, ref keyRef) (err error) {
	if err := s.paceOpen(ctx, p); err != nil {
		return err
	}
	defer func() {
		if err != nil && ctx.Err() == nil {
			s.walk.skip(ref)
		}
	}()
	all, err := s.listWraps(ctx, ref.tenant, ref.purpose, store.Linearizable())
	if err != nil {
		p.again = true
		return err
	}
	k := wrapsByKey(ref.tenant, all)[ref]
	if !k.made() {
		return nil // erased since the listing
	}
	if err := s.lookAgain(ctx, p); err != nil {
		return err
	}
	if p.withdrawn {
		return nil
	}
	octx, cancel := context.WithTimeout(ctx, s.openTimeout())
	defer cancel()
	o, err := s.openWraps(octx, ref, k, p.makers)
	defer func() { clear(o.key) }()
	p.spend(s, o.asked)
	switch {
	case errors.Is(err, errNotWrapped):
		if o.key = s.cachedKey(ref, k.key); o.key == nil {
			return nil // the others deleted theirs meanwhile, or nobody has made one yet
		}
		err = nil // this node has it open, so it makes its own (saveKey)
	case connect.CodeOf(err) == connect.CodeUnavailable:
		p.stop()
		return err
	}
	s.suspects.Delete(ref)
	s.dropOther(ctx, ref, k.key)
	if own, ok := k.wraps[s.pairLabel][s.pairLabel]; ok && o.key == nil {
		if o.key = s.cachedKey(ref, k.key); o.key != nil {
			// The node still holds the key, so its own wrap is put right from it. A node alone has no other way.
			misfit := s.workFor(p, ref, s.genuine(ref, o.key, k), k).misfit
			if !slices.ContainsFunc(misfit, func(it wrapItem) bool { return it.ID == own.ID }) {
				misfit = append([]wrapItem{own}, misfit...)
			}
			s.auditClosed(ctx, ref, o)
			return s.putRight(octx, p, ref, k, o, misfit)
		}
	}
	s.auditClosed(ctx, ref, o)
	if o.key == nil {
		delete(s.checked, ref)
		// Nothing is deleted, and nothing can be made: another node must make a wrap for this one. It sees by their checks which are
		// not as a holder of the key wrote them.
		if len(o.closed) > 0 && !s.walk.tried {
			// A key store that answers for another key closes every wrap: then the pass ends here. One trial in a walk is enough.
			p.spend(s, 3)
			if err := s.checkPair(octx); err != nil {
				p.stop()
				return err
			}
			s.walk.tried = true
		}
		s.shutAt.Store(ref, shut{at: s.now(), items: k.digest()})
		s.cache.forgetNewest(ref.owner()) // it is no generation to seal under
		return err
	}
	guard := []store.Kept[wrapMessage]{keptWrap(ref.tenant, k.key)}
	if o.from.Wrap != nil { // none when the key is from the cache
		s.opensAgain(ref)
		guard = append(guard, keptWrap(ref.tenant, o.from))
	}
	w := s.workFor(p, ref, s.genuine(ref, o.key, k), k)
	if _, right := k.rightKey(ref); len(w.misfit) > 0 || !right {
		return s.putRight(octx, p, ref, k, o, w.misfit)
	}
	hasOwn := o.from.Wrap.GetMaker() == s.pairLabel
	// The wraps that others made for this node and that are of no use to it.
	gone := append(slices.Clone(o.closed), o.strays...)
	closed := len(o.closed) > 0
	switch {
	case len(gone) > 0:
		// They are deleted, and the next pass makes anew what this node makes. A key store that answers for another key would close every
		// wrap, so it is tried first.
		if closed {
			p.spend(s, 3)
			if err := s.checkPair(octx); err != nil {
				p.stop()
				return err
			}
		}
		p.cut = true
		_, err := s.deleteWraps(ctx, p, ref, guard, gone)
		return err
	case len(w.missing) > 0:
		most := store.MaxBatch - len(guard)
		// Then nothing is left to do for the key: it has one wrap for this node, its own.
		whole := hasOwn && len(k.wraps[s.pairLabel]) == 1 && len(w.missing) <= most
		if len(w.missing) > most {
			w.missing, p.cut = w.missing[:most], true
		}
		p.spend(s, len(w.missing))
		if !hasOwn {
			p.spend(s, 2) // it is opened again
		}
		items, err := s.wrapFor(octx, ref, w.missing, o.key)
		if err != nil {
			if connect.CodeOf(err) == connect.CodeUnavailable {
				p.stop()
			}
			return err
		}
		done, err := s.addWraps(ctx, p, ref, guard, items)
		if done && slices.ContainsFunc(items, func(it wrapItem) bool { return it.Wrap.GetRecipient() == s.pairLabel }) {
			p.saved = ref
		}
		if done && whole {
			s.setChecked(ref, k.with(items).digest())
		}
		return err
	case len(w.extra) > 0:
		for _, it := range w.extra {
			if !s.checks(ref, o.key, it) {
				s.auditFound(ctx, ref, whatNotAsMade, s.pairLabel)
			}
		}
		// This node opened its own, and the others hold the same key or none. After a restore the walk goes on until it finds none.
		p.cut = p.cut || s.restoreMaker() != ""
		done, err := s.deleteWraps(ctx, p, ref, guard, w.extra)
		if done && len(w.extra) <= maxRemovals {
			s.setChecked(ref, k.without(w.extra).digest())
		}
		return err
	}
	s.setChecked(ref, k.digest())
	_, err = s.dateOwn(ctx, p, ref, k)
	return err
}

// dateOwn writes the time into this node's own wrap of a data key that has none, or one that is not to be believed: the wrap of an older
// release, or one that was made while the clock was not synchronised. A retirement waits from it (waitedSince). The check of the wrap
// does not cover it, so nothing is opened. It writes once: a time that it wrote is believed from then on. It says whether it tried.
func (s *Server) dateOwn(ctx context.Context, p *pass, ref keyRef, k *keyItems) (bool, error) {
	own, ok := k.of(ref, s.pairLabel, s.pairLabel)
	if !ok || own.Expires || !s.clockSynced() {
		return false, nil
	}
	// A time in the future is left as it is: the retirement is refused until it has passed, and writing "now" over it would shorten
	// the wait. Only a missing time, or one before the floor, is written.
	if at := own.Wrap.GetMadeAt(); at != nil && !at.AsTime().Before(madeAtFloor) {
		return false, nil
	}
	as := proto.Clone(own.Wrap).(*keyv2alpha1.DataKeyWrap)
	as.MadeAt = timestamppb.New(s.now())
	next := own
	next.Wrap = as
	p.cut = true // what else there is to do is for the next pass
	if err := s.wraps.UpdateWhile(ctx, []store.Kept[wrapMessage]{keptWrap(ref.tenant, k.key)}, []store.Kept[wrapMessage]{keptWrap(ref.tenant, next)}); err != nil {
		return true, s.passMoved(p, ref, err)
	}
	if s.checked[ref] == k.digest() {
		s.setChecked(ref, k.with([]wrapItem{next}).digest())
	}
	return true, nil
}

func (s *Server) auditClosed(ctx context.Context, ref keyRef, o opened) {
	if len(o.closed) > 0 {
		s.auditFound(ctx, ref, whatDoesNotOpen, s.pairLabel)
	}
	if len(o.strays) > 0 {
		s.auditFound(ctx, ref, whatDiffer, s.pairLabel)
	}
}

// cachedKey is a copy of the data key when it is in the cache and is the one that its item names, or nil. The caller wipes it.
func (s *Server) cachedKey(ref keyRef, item wrapItem) (key []byte) {
	if e := s.cache.get(ref); e != nil {
		_, _ = e.use(func(k []byte) error {
			if s.checks(ref, k, item) {
				key = bytes.Clone(k)
			}
			return nil
		})
	}
	return key
}

// putRight makes the items anew that stand at an address of this node's own and are not as it writes them there, with the key in hand.
// Each is replaced in one write, so that there is no moment without it: the wrap that this node made for itself may be the only one
// that it has. The item of the key is written with it as key@ writes it, without an expiry. A key that was erased has no item, and gets
// nothing.
func (s *Server) putRight(ctx context.Context, p *pass, ref keyRef, k *keyItems, o opened, misfit []wrapItem) error {
	p.cut = true // what else there is to do is for the next pass
	key, right := k.rightKey(ref)
	switch {
	case k.key.Expires:
		s.auditFound(ctx, ref, whatExpires, "")
	case !right:
		s.auditFound(ctx, ref, whatNotAsMade, "")
	}
	if most := store.MaxBatch - 2; len(misfit) > most {
		misfit = misfit[:most]
	}
	versions := map[string]uint64{}
	var to []recipient
	for _, it := range misfit {
		_, of, _ := parseWrapID(it.ID)
		i := slices.IndexFunc(p.recips, func(r recipient) bool { return r.label == of.recipient })
		if i < 0 {
			continue
		}
		s.auditFound(ctx, ref, whatNotAsMade, of.recipient)
		versions[it.ID], to = it.Version, append(to, p.recips[i])
	}
	p.spend(s, len(to))
	if _, own := versions[wrapID(ref, s.pairLabel, s.pairLabel)]; own {
		p.spend(s, 2) // it is opened again
	}
	made, err := s.wrapFor(ctx, ref, to, o.key)
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnavailable {
			p.stop()
		}
		return err
	}
	var items []store.Kept[wrapMessage]
	for _, it := range made {
		it.Version = versions[it.ID]
		items = append(items, keptWrap(ref.tenant, it))
	}
	if _, replaced := versions[o.from.ID]; !replaced && o.from.Wrap != nil { // none when the key is from the cache
		items = append(items, keptWrap(ref.tenant, o.from))
	}
	if err := s.wraps.UpdateWhile(ctx, []store.Kept[wrapMessage]{keptWrap(ref.tenant, key)}, items); err != nil {
		return s.passMoved(p, ref, err)
	}
	s.opensAgain(ref)
	for _, it := range made {
		s.auditWrap(ctx, ref, it.Wrap.GetRecipient())
	}
	return nil
}

// addWraps writes the wraps that a pass made, and says whether they were written. After the first one of this node for itself the walk goes on, so that those that the
// others made for it are deleted soon.
func (s *Server) addWraps(ctx context.Context, p *pass, ref keyRef, guard []store.Kept[wrapMessage], made []wrapItem) (bool, error) {
	items := make([]store.NewItem[wrapMessage], 0, len(made))
	for _, it := range made {
		items = append(items, newWrap(ref.tenant, it))
	}
	if err := s.wraps.CreateWhile(ctx, guard, items); err != nil {
		return false, s.passMoved(p, ref, err)
	}
	for _, it := range made {
		s.auditWrap(ctx, ref, it.Wrap.GetRecipient())
		if it.Wrap.GetRecipient() == s.pairLabel {
			p.cut = true
		}
	}
	return true, nil
}

// deleteWraps deletes wraps of a data key at the versions that were read, at most one write of them; the next pass goes on. It says
// whether they were deleted.
func (s *Server) deleteWraps(ctx context.Context, p *pass, ref keyRef, guard []store.Kept[wrapMessage], gone []wrapItem) (bool, error) {
	if len(gone) > maxRemovals {
		gone, p.cut = gone[:maxRemovals], true
	}
	items := make([]store.Versioned, 0, len(gone))
	for _, it := range gone {
		items = append(items, store.Versioned{Tenant: ref.tenant, ID: it.ID, Version: it.Version})
	}
	if err := s.wraps.DeleteWhile(ctx, guard, items); err != nil {
		return false, s.passMoved(p, ref, err)
	}
	s.auditRemoved(ctx, ref, gone)
	return true, nil
}

// passMoved is the answer to a write of the pass that failed. When another node was first, or the key was erased meanwhile, nothing was
// written, and the next walk looks again.
func (s *Server) passMoved(p *pass, ref keyRef, err error) error {
	p.again = true
	if errors.Is(err, store.ErrExists) || errors.Is(err, store.ErrVersion) || errors.Is(err, store.ErrNotFound) {
		slog.Debug("the wraps of a data key changed during the rewrap", "purpose", ref.purpose, "generation", ref.generation)
		s.walk.skip(ref)
		return nil
	}
	return err
}

// errPairWrong says that the key store answers for another key than the P-384 half of this node's pair.
var errPairWrong = errors.New("keyd: this node's pair does not open what it seals: the key store answers for another key than the wrapping key that it names")

// checkPair seals a small key for this node and opens it again: three agreements. What a pair seals whose key store answers for
// another key never opens, and nothing else would say so. It is unavailable when the key store does not answer, as a card does
// that is locked.
func (s *Server) checkPair(ctx context.Context) error {
	want := make([]byte, wrap.DataKeyLen)
	if _, err := rand.Read(want); err != nil {
		return fmt.Errorf("keyd: random: %w", err)
	}
	c := wrap.Context{Boundary: s.cfg.Boundary, Tenant: envelope.NoTenant, Purpose: pairCheckPurpose, Recipient: s.pairLabel}
	enc, wrapped, err := wrap.SealPair(ctx, c, s.pair, s.pair.Public(), want)
	var got []byte
	if err == nil {
		got, err = wrap.OpenPair(ctx, c, s.pair, s.pair.Public(), enc, wrapped)
	}
	switch {
	case errors.Is(err, wrap.ErrAgree):
		return unavailable(reasonDriver)
	case err != nil || subtle.ConstantTimeCompare(got, want) != 1:
		return errPairWrong
	}
	return nil
}

// pairCheckPurpose is no purpose of keys.yaml, so that what checkPair seals is no wrap of a data key.
const pairCheckPurpose = "pair-check"

// paceOpen waits until the pass may ask the key store again: the gap for each open that it did since the last wait. The pass of the
// start does not wait. The caller holds rewrapMu.
func (s *Server) paceOpen(ctx context.Context, p *pass) error {
	if !p.paced {
		return nil
	}
	gap := s.cfg.RewrapOpenGap
	if gap == 0 {
		gap = DefaultRewrapOpenGap
	}
	gap *= time.Duration(max(1, s.rewrapSpent))
	if wait := time.Until(s.rewrapOpened.Add(gap)); gap > 0 && wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	s.rewrapOpened, s.rewrapSpent = time.Now(), 0
	return nil
}

// wrapCount is what countWraps found.
type wrapCount struct {
	keys      int // the data keys
	noItem    int // those that have wraps and not the item of the key
	noWrap    int // those that have the item of the key and no wrap at all
	lacking   int // those that lack a wrap for a listed recipient that is not withdrawn
	closed    int // those of them that have no wrap for a pair at all, so that this release never opens them
	unlisted  int // the wraps for or by pairs that are not listed
	leftover  int // the data keys that have one
	unproved  int // those of them with one that this node never removes: it is not listed itself, or the wrap does not fit its address
	otherForm int // the wraps of a form that this release does not open
	// evidence are the data keys of the purpose `evidence` with an item of the key, evidenceUndated those of them that do not say when
	// they were made, and evidenceNewest the latest time by which each of the others was there.
	evidence, evidenceUndated int
	evidenceNewest            time.Time
	// alone is, for each listed node that is not withdrawn, the data keys that no other listed recipient could open if that node left the plan
	// now (loses).
	alone map[string]int
}

// warnOtherForm logs, once while this process runs, that the store has wraps of a form that this release does not open. The
// wraps for pairs beside them serve their keys; a key that has none is refused (errNotWrapped).
func (s *Server) warnOtherForm(items []wrapItem) {
	if !slices.ContainsFunc(items, wrapItem.otherForm) {
		return
	}
	if _, dup := s.reported.LoadOrStore("other-form", struct{}{}); !dup {
		slog.Warn("the store has data key wraps of a form that this release does not open, which an older release made: they stay as they are, and `sluis key check --wraps` counts them")
	}
}

// madeBy is a time by which the data key was there: the earliest that its item or one of its wraps says and that is to be believed.
// A wrap is made at or after its key, so this is never before the key was.
func (s *Server) madeBy(k *keyItems) (first time.Time, ok bool) {
	for _, it := range append([]wrapItem{k.key}, k.all()...) {
		if t, believed := s.believable(it.Wrap.GetMadeAt()); believed && (!ok || t.Before(first)) {
			first, ok = t, true
		}
	}
	return first, ok
}

// countWraps looks at the wraps of every tenant. left is the list without the withdrawn nodes, and own the label of this node's pair. It
// opens no key and names no tenant.
func (s *Server) countWraps(ctx context.Context, list, left wrapList, own string) (wrapCount, error) {
	n := wrapCount{alone: map[string]int{}}
	tenants, err := s.listTenants(ctx)
	if err != nil {
		return n, errors.New("store@: the tenants that have wraps cannot be listed")
	}
	for _, t := range sortedTenants(append(tenants, "")) {
		items, err := s.listWraps(ctx, t, "")
		if err != nil {
			return n, errors.New("store@: the wraps cannot be listed")
		}
		for ref, got := range wrapsByKey(t, items) {
			n.keys++
			items := got.all()
			switch {
			case !got.made():
				n.noItem++
			case len(items) == 0:
				n.noWrap++
			}
			other := 0
			for _, it := range items {
				if it.otherForm() {
					other++
				}
			}
			n.otherForm += other
			if ref.purpose == "evidence" && got.made() {
				n.evidence++
				if made, ok := s.madeBy(got); !ok {
					n.evidenceUndated++
				} else if made.After(n.evidenceNewest) {
					n.evidenceNewest = made
				}
			}
			if !left.complete(ref, got) {
				n.lacking++
				if other > 0 && other == len(items) {
					n.closed++
				}
			}
			for node := range left.nodes {
				if left.loses(ref, got, left.without(map[string]bool{node: true})) {
					n.alone[node]++
				}
			}
			if u := list.unlisted(got); u > 0 {
				n.unlisted += u
				n.leftover++
				if len(list.removable(ref, got, own)) < u {
					n.unproved++
				}
			}
		}
	}
	return n, nil
}
