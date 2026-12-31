package keyd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/rpc"
	"sluis.id/kits/go/store"
)

// errNoKey says there is no wrap for this node and no data key at all, and the caller did not ask to make one.
var errNoKey = errors.New("keyd: no such data key")

// errNotWrapped says the data key exists but no wrap of it is for this node yet: another node made it and the
// rewrap pass has not reached us, or an older release made it and no wrap of it is of the form that this release opens
// (warnOtherForm says so). A new key is never made then, because it would lose the CREATE race at best and split the
// tenant's data across two keys at worst.
var errNotWrapped = errors.New("keyd: the data key has no wrap for this node yet")

// errErased says that a generation which this process has opened is not in the store any more. It is not made again: another node may
// still hold the key that had its name. The caller chooses the generation again.
var errErased = errors.New("keyd: the data key was erased")

// wrapContext is what a wrap is bound to. The key of a KV store is bound with the store in the place of the tenant and
// with the plain purpose, as atoom's seal block binds a key to its scope (ADR 0086). So a wrap that is copied to the id of
// another store does not open there. A store is never named "-", which stands for no tenant and no scope. A tenant never
// has a key of the purpose `secret`. The key of a program is bound in the same way, with its name <program>.<key> in that place
// and the purpose `program`, which no tenant has a key of either.
func (s *Server) wrapContext(ref keyRef, recipient string) wrap.Context {
	t := ref.tenant
	if scope := ref.owner().scope(); scope != "" {
		t = scope
	}
	if t == "" {
		t = envelope.NoTenant
	}
	return wrap.Context{Boundary: s.cfg.Boundary, Tenant: t, Purpose: ref.purpose, Generation: ref.generation, Recipient: recipient}
}

// withKey runs fn with the data key of ref, opened from this node's wrap and cached. With create, a key that has
// no wrap at all is made first (D-4: on the first need). The bytes are valid only during fn.
func (s *Server) withKey(ctx context.Context, ref keyRef, create bool, fn func(key []byte) error) error {
	for range 2 {
		e := s.cache.get(ref)
		if e == nil {
			var err error
			if e, err = s.load(ctx, ref, create); err != nil {
				return err
			}
		}
		if used, err := e.use(fn); used {
			return err
		}
		// The entry was wiped between get and use (it expired): load it again.
	}
	return unavailable(reasonWrap)
}

// withExistingKey is withKey for a call that may not make the key: the key is used when it exists, and errNoKey says it does
// not. It makes nothing, so it does not take loadMu, which serializes the makers: a caller that names a tenant with no
// key (and no grant to make one) costs the store a Get and a List, as any call does, and never holds up the cold load of a
// key for anyone else. Two callers that open the same wrap at once do the work twice and the later put replaces the
// earlier entry, which is wiped once its users are done (cache.put).
func (s *Server) withExistingKey(ctx context.Context, ref keyRef, fn func(key []byte) error) error {
	for range 3 {
		e := s.cache.get(ref)
		if e == nil {
			var err error
			if e, err = s.openShared(ctx, ref); err != nil {
				return err
			}
			if e == nil {
				continue // another open of the key ended with its caller gone, or the entry was evicted: look again
			}
		}
		if used, err := e.use(fn); used {
			return err
		}
	}
	return unavailable(reasonWrap)
}

// flight is one open of a key that is under way: the callers that want the same key wait for it.
type flight struct {
	id    string // its correlation id
	done  chan struct{}
	entry *entry // the cache entry, when the open succeeded
	err   error
}

// openOwnTimeout bounds one open of a key from its wrap: the read of the wrap and the call to the driver. A stuck driver ends
// the flight with this, and not the callers one by one.
const openOwnTimeout = 20 * time.Second

// openShared opens the key of ref from this node's wrap, once for all the callers that ask for it at the same time. The
// work is the flight's: it runs in a goroutine of its own, on a context that comes from the server's run context and not
// from any caller (so a caller that goes away, a browser that disconnects, does not fail the others, and shutdown ends the
// flight), bounded by openOwnTimeout (so a stuck driver does not hold the waiters for ever). Serve waits for the flights
// before it wipes the cache, and the cache refuses a key put after it closed, so nothing refills it after shutdown. Every
// caller, the first included, waits for the flight or for its own context. This is not loadMu, which serializes the makers
// and every different key behind one another: a flight is per key, and a caller whose key is not being opened starts its own.
// The result is the cache entry; the caller looks at the cache again when the entry has already been dropped.
//
// Attribution: the flight has a correlation id of its own, made when it starts, and the store Get and the ECDH it makes carry
// it. The log line of the start names the id of the caller that started it, and each caller that joins logs the flight it
// joined (debug), so a trace by a caller's id finds the flight and the flight's id finds the calls it made. The first caller's
// id is not the flight's: it would put the work in one request's trace and leave the others' without it.
func (s *Server) openShared(ctx context.Context, ref keyRef) (*entry, error) {
	s.flightMu.Lock()
	if s.flightsClosed {
		s.flightMu.Unlock()
		return nil, unavailable(reasonWrap)
	}
	f, ok := s.flights[ref]
	if !ok {
		f = &flight{done: make(chan struct{}), id: newFlightID()}
		if s.flights == nil {
			s.flights = map[keyRef]*flight{}
		}
		s.flights[ref] = f
		s.flightWG.Add(1)
		slog.Info("opening a data key", "flight", f.id, "started_by", rpc.CorrelationID(ctx), "purpose", ref.purpose)
		go s.runFlight(ref, f)
	} else {
		slog.Debug("joined the opening of a data key", "flight", f.id, "caller", rpc.CorrelationID(ctx), "purpose", ref.purpose)
	}
	s.flightMu.Unlock()
	select {
	case <-f.done:
		return f.entry, f.err
	case <-ctx.Done():
		return nil, unavailable(reasonWrap)
	}
}

// newFlightID is the correlation id of a flight: "flight-" and 64 random bits in hex.
func newFlightID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "flight-" + hex.EncodeToString(b)
}

// runContext is the context the server runs under, or the background one before Serve and in tests that call the methods
// without it.
func (s *Server) runContext() context.Context {
	if p := s.runCtx.Load(); p != nil {
		return *p
	}
	return context.Background()
}

// endFlights refuses new flights and waits for the ones under way, which end with the run context. Serve calls it after its
// servers have stopped and before it wipes the cache.
func (s *Server) endFlights() {
	s.flightMu.Lock()
	s.flightsClosed = true
	s.flightMu.Unlock()
	s.flightWG.Wait()
}

// runFlight does the work of a flight and ends it, whatever happens: a panic in the open ends the flight with an error and is
// logged (its type and stack, never its value, at most once a minute), and the flight leaves the map and wakes its waiters
// either way, so no later caller of the key waits for a flight that is gone.
func (s *Server) runFlight(ref keyRef, f *flight) {
	defer s.flightWG.Done()
	defer func() {
		if r := recover(); r != nil {
			s.panics.log(ref.purpose, fmt.Sprintf("%T", r), debug.Stack())
			f.entry, f.err = nil, unavailable(reasonWrap)
		}
		s.flightMu.Lock()
		delete(s.flights, ref)
		s.flightMu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(rpc.WithCorrelationID(s.runContext(), f.id), s.openTimeout())
	defer cancel()
	open := s.openOwn
	if s.openFn != nil {
		open = s.openFn
	}
	key, err := open(ctx, ref)
	if err != nil {
		f.err = err
		return
	}
	if ref.tenant != "" {
		s.tenants.Store(ref.tenant, struct{}{})
	}
	f.entry = s.cache.put(ref, key, s.plannedLeast(ref.owner()))
}

// panicLog logs a panic of an open without its value and at most once a minute, with the number it held back: a bug that
// panics on every cold open would otherwise write a stack for each request.
type panicLog struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func (p *panicLog) log(purpose, typ string, stack []byte) {
	p.mu.Lock()
	now := time.Now()
	if !p.last.IsZero() && now.Sub(p.last) < time.Minute {
		p.suppressed++
		p.mu.Unlock()
		return
	}
	held := p.suppressed
	p.last, p.suppressed = now, 0
	p.mu.Unlock()
	slog.Error("opening a data key panicked", "purpose", purpose, "type", typ, "suppressed", held, "stack", string(stack))
}

func (s *Server) openTimeout() time.Duration {
	if s.openTimeoutOverride > 0 {
		return s.openTimeoutOverride
	}
	return openOwnTimeout
}

// load opens the key of ref, making it when asked and when no wrap of it exists. One key is loaded at a time.
// The audit facts of a new key (1 + N, each with its own timeout) are emitted after the lock is released, so a
// slow transport holds up the caller that made the key and no other.
func (s *Server) load(ctx context.Context, ref keyRef, create bool) (*entry, error) {
	e, events, err := s.loadLocked(ctx, ref, create)
	for _, ev := range events {
		s.audit(ctx, ev)
	}
	return e, err
}

func (s *Server) loadLocked(ctx context.Context, ref keyRef, create bool) (*entry, []Event, error) {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	if e := s.cache.get(ref); e != nil {
		return e, nil, nil
	}
	var events []Event
	key, err := s.openOwn(ctx, ref)
	switch {
	case err == nil:
	case errors.Is(err, errNoKey) && create && ref.owner().sealsAtNewest() && ref.generation <= s.cache.openedOf(ref.owner()):
		s.cache.forgetNewest(ref.owner())
		return nil, nil, errErased
	case errors.Is(err, errNoKey) && create:
		if key, events, err = s.makeKey(ctx, ref); err != nil {
			return nil, events, err
		}
		s.unsaved.Delete(ref) // another key of that name was erased
	default:
		return nil, nil, err
	}
	if ref.tenant != "" {
		// The rewrap pass visits the tenants whose keys this node has used.
		s.tenants.Store(ref.tenant, struct{}{})
	}
	return s.cache.put(ref, key, s.plannedLeast(ref.owner())), events, nil
}

// openOwn opens the data key of ref from the wraps for this node. errNoKey when the store has nothing of the key at all,
// errNotWrapped when it has and no wrap for this node by a node of the KeyPlan. An item of any form says that the key exists.
//
// The item of the key and the wraps are read at their addresses, one wrap for each node that the KeyPlan lists. No other item is
// looked at.
func (s *Server) openOwn(ctx context.Context, ref keyRef) ([]byte, error) {
	if v, ok := s.shutAt.Load(ref); ok && s.now().Sub(v.(shut).at) < closedFor {
		return nil, errNotWrapped // each try costs the key store agreements, and the next pass repairs what it can
	}
	makers, pairs, err := s.makers(ctx)
	if err != nil {
		return nil, unavailable(reasonStore)
	}
	mine := &keyItems{wraps: map[string]map[string]wrapItem{s.pairLabel: {}}}
	if it, found, err := s.getWrap(ctx, ref.tenant, keyItemID(ref)); err != nil {
		return nil, unavailable(reasonStore)
	} else if found {
		mine.key = it
	}
	for maker := range makers {
		it, found, err := s.getWrap(ctx, ref.tenant, wrapID(ref, s.pairLabel, maker))
		if err != nil {
			return nil, unavailable(reasonStore)
		}
		if found {
			mine.wraps[s.pairLabel][maker] = it
		}
	}
	// Who is withdrawn is looked up only when the key has a wrap for this node by another one. In the end none has, and then an open costs
	// no more reads.
	asked := false
	believed := func() error {
		if asked {
			return nil
		}
		out, err := s.withdrawnOf(ctx, pairs)
		if err != nil {
			return err
		}
		makers, asked = s.believed(makers, out), true
		return nil
	}
	if _, own := mine.wraps[s.pairLabel][s.pairLabel]; len(mine.wraps[s.pairLabel]) > 1 || len(mine.wraps[s.pairLabel]) == 1 && !own {
		if err := believed(); err != nil {
			return nil, err
		}
		maps.DeleteFunc(mine.wraps[s.pairLabel], func(maker string, _ wrapItem) bool { return makers[maker] == nil })
	}
	if !mine.made() || len(mine.wraps[s.pairLabel]) == 0 {
		// The listing is linearizable: the wraps of a key for others are at other addresses, so one that is not seen here would
		// not stop a second key of the same name from being made.
		all, err := s.listWraps(ctx, ref.tenant, ref.purpose, store.Linearizable())
		if err != nil {
			return nil, unavailable(reasonStore)
		}
		id := keyItemID(ref)
		ofKey := slices.DeleteFunc(slices.Clone(all), func(it wrapItem) bool { return it.ID != id && !strings.HasPrefix(it.ID, id+"/") })
		if len(ofKey) == 0 {
			return nil, errNoKey
		}
		s.warnOtherForm(ofKey)
		if err := believed(); err != nil {
			return nil, err
		}
		mine = wrapsByKey(ref.tenant, ofKey)[ref] // another node may have made the key since the reads above, with its wrap for this one
		if !mine.made() || !slices.ContainsFunc(slices.Collect(maps.Keys(makers)), func(m string) bool { _, ok := mine.wraps[s.pairLabel][m]; return ok }) {
			return nil, errNotWrapped
		}
	}
	o, err := s.openWraps(ctx, ref, mine, makers)
	switch {
	case o.key != nil:
		s.opensAgain(ref)
	case len(o.closed)+len(o.strays) > 0:
		s.shutAt.Store(ref, shut{at: s.now()})
		s.cache.forgetNewest(ref.owner()) // it is no generation to seal under
	}
	if len(o.closed)+len(o.strays) > 0 {
		// The next pass looks at the key, repairs what it can and writes the audit fact (rewrap.go).
		s.suspects.Store(ref, struct{}{})
		s.tenants.Store(ref.tenant, struct{}{})
	}
	return o.key, err
}

// shut is what is known of a data key whose wraps for this node do not open.
type shut struct {
	at time.Time
	// items is the digest of the items that a pass found so, so that the next one tries again when they are others. It is zero when a
	// request found it: then the next pass tries.
	items [sha256.Size]byte
}

// lasting is errNotWrapped for a data key that this node has open and could not open again after a restart (saveKey). It opens what was
// sealed under it for as long as the cache holds it, and nothing new goes under it.
func (s *Server) lasting(ref keyRef) error {
	if _, unsaved := s.unsaved.Load(ref); unsaved {
		return errNotWrapped
	}
	return nil
}

// opensAgain notes that a data key opens.
func (s *Server) opensAgain(ref keyRef) {
	s.unsaved.Delete(ref)
	if _, was := s.shutAt.LoadAndDelete(ref); was {
		s.cache.forgetNewest(ref.owner()) // it may be the newest
	}
}

// closedFor is how long a data key whose wraps do not open is not tried again for a request.
const closedFor = 5 * time.Second

// errWrapsDiffer says that every wrap for this node that opens holds another key than the item of the data key names. None is used
// then, to seal or to open: two nodes would go on with two keys under one name.
var errWrapsDiffer = errors.New("keyd: the wraps for this node hold another key than the data key")

// opened is what openWraps found.
type opened struct {
	key    []byte     // the data key; the caller wipes it
	from   wrapItem   // the wrap that holds it
	closed []wrapItem // the wraps that do not open
	strays []wrapItem // those that open and hold another key than the item of the data key names
	asked  int        // the agreements that the key store was asked for, at most
}

// openWraps opens the wraps for this node that the makers made, this node's own first, until one holds the key that the item of the
// data key names. So all nodes use one key. One that does not open is passed over, and so is one that holds another key. The error is
// the refusal of a key store that did not answer, errWrapsDiffer, or that of the first wrap when none opens. Then there is no key.
func (s *Server) openWraps(ctx context.Context, ref keyRef, items *keyItems, makers map[string]*wrap.PairPublic) (o opened, err error) {
	by := slices.Sorted(maps.Keys(makers))
	slices.SortStableFunc(by, func(a, b string) int {
		switch s.pairLabel {
		case a:
			return -1
		case b:
			return 1
		}
		return 0
	})
	var first error
	fail := func(err error) (opened, error) {
		return o, err
	}
	if !items.made() {
		return fail(errNotWrapped)
	}
	for _, maker := range by {
		it, ok := items.wraps[s.pairLabel][maker]
		if !ok {
			continue
		}
		o.asked += 2
		key, err := s.unwrap(ctx, ref, maker, makers[maker], it.Wrap)
		switch {
		case connect.CodeOf(err) == connect.CodeUnavailable:
			return fail(err)
		case err != nil:
			slog.Error("a wrap of a data key does not open", "purpose", ref.purpose, "generation", ref.generation, "maker", maker, "err", err)
			o.closed = append(o.closed, it)
			if first == nil {
				first = err
			}
			continue
		case !s.checks(ref, key, items.key):
			clear(key)
			slog.Error("a wrap holds another key than the data key", "purpose", ref.purpose, "generation", ref.generation, "maker", maker)
			o.strays = append(o.strays, it)
			continue
		}
		o.key, o.from = key, it
		return o, nil
	}
	switch {
	case len(o.strays) > 0:
		return fail(errWrapsDiffer)
	case first == nil:
		first = errNotWrapped
	}
	return fail(first)
}

// makers are the pairs whose wraps this node opens, by label, from the KeyPlan as it is now (planMakers), with the pairs of that plan.
// The label in a wrap only chooses one of them. The caller takes the withdrawn ones out (believed).
func (s *Server) makers(ctx context.Context) (map[string]*wrap.PairPublic, spin.PlanPairs, error) {
	plan, err := readKind(ctx, s, s.plan)
	if err != nil {
		return nil, spin.PlanPairs{}, err
	}
	pairs, err := planPairs(plan)
	if err != nil {
		return nil, spin.PlanPairs{}, err
	}
	makers, err := s.planMakers(plan)
	return makers, pairs, err
}

// unwrap opens a wrap for this node's pair that the pair maker made. The key store does two ECDH with the wrapping key, which is the
// P-384 half, and key@ opens with its ML-KEM half too. A key store that does not answer, or answers with what is no shared secret,
// is "unavailable"; a wrap that does not open is told apart from that.
func (s *Server) unwrap(ctx context.Context, ref keyRef, label string, maker *wrap.PairPublic, w *keyv2alpha1.DataKeyWrap) ([]byte, error) {
	// The key of a store or of a program is at no tenant's address. The context does not say so (its name stands where a tenant
	// would), so it is checked here.
	if ref.owner().scope() != "" && ref.tenant != "" || !(wrapItem{Wrap: w}).fits(ref, ends{s.pairLabel, label}) {
		return nil, errors.New("keyd: the wrap does not match its address")
	}
	// The one form is this constant. A wrap that names another one is refused.
	switch form := w.GetForm(); form {
	case wrap.PairForm:
	case "":
		return nil, errors.New("keyd: the wrap names no form: it is for a P-384 key alone, which this release does not open")
	default:
		return nil, fmt.Errorf("keyd: the wrap has the form %.64q, which this build does not know", form)
	}
	key, err := wrap.OpenPair(ctx, s.wrapContext(ref, s.pairLabel), s.pair, maker, w.GetEphemeralPublic(), w.GetWrappedKey())
	switch {
	case errors.Is(err, wrap.ErrAgree):
		return nil, unavailable(reasonDriver)
	case err != nil:
		return nil, errors.New("keyd: the wrap does not open")
	}
	return key, nil
}

// wrapFor wraps dataKey for each recipient, with this node as the maker: one agreement each. A wrap for this node itself is opened
// again before it is given out, with two agreements, so that no key is stored that its own maker cannot open.
func (s *Server) wrapFor(ctx context.Context, ref keyRef, to []recipient, dataKey []byte) ([]wrapItem, error) {
	items := make([]wrapItem, 0, len(to))
	for _, r := range to {
		w := &keyv2alpha1.DataKeyWrap{Purpose: ref.purpose, Generation: ref.generation, Recipient: r.label, Maker: s.pairLabel, Form: wrap.PairForm}
		var err error
		w.EphemeralPublic, w.WrappedKey, err = wrap.SealPair(ctx, s.wrapContext(ref, r.label), s.pair, r.pub, dataKey)
		switch {
		case errors.Is(err, wrap.ErrAgree):
			return nil, unavailable(reasonDriver)
		case err != nil:
			return nil, fmt.Errorf("keyd: wrap: %w", err)
		}
		if r.label == s.pairLabel {
			got, err := s.unwrap(ctx, ref, s.pairLabel, s.pair.Public(), w)
			same := subtle.ConstantTimeCompare(got, dataKey) == 1
			clear(got)
			if err != nil {
				return nil, err
			}
			if !same {
				return nil, errors.New("keyd: the wrap that this node made for itself holds another key")
			}
		}
		if r.label == s.pairLabel && s.clockSynced() {
			w.MadeAt = timestamppb.New(s.now()) // a retirement waits from it too (waitedSince); without it a later pass writes it (dateOwn)
		}
		it := wrapItem{ID: wrapID(ref, r.label, s.pairLabel), Wrap: w}
		if err := s.setCheck(ref, dataKey, it); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, nil
}

// makeKey makes a data key (32 random bytes from the operating system) and writes the item of the key and its wraps for every
// recipient in one batch of CREATEs. A CREATE that loses means another key@ made the key first: ours is discarded, and
// theirs is read and opened. It returns the audit facts of the new key for the caller to emit.
//
// The item of the key is at an address that has no maker in it. It is what two nodes that make the same key at once meet at.
func (s *Server) makeKey(ctx context.Context, ref keyRef) ([]byte, []Event, error) {
	set, err := s.recipients(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !set.self {
		// A key this node could not open again would be lost with its cache entry, and the tenant's data with it.
		slog.Warn("no data key is made: this node's pair is not in the KeyPlan recipients, or it is withdrawn or left alone by the store", "pair_label", s.pairLabel)
		return nil, set.events, unavailable(reasonWrap)
	}
	key := make([]byte, wrap.DataKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, set.events, fmt.Errorf("keyd: random: %w", err)
	}
	items, err := s.wrapFor(ctx, ref, set.wrap, key)
	if err != nil {
		clear(key)
		return nil, set.events, err
	}
	item, err := s.keyItem(ref, key)
	if err != nil {
		clear(key)
		return nil, set.events, err
	}
	err = s.createWraps(ctx, ref.tenant, append([]wrapItem{item}, items...))
	switch {
	case err == nil:
	case errors.Is(err, errTaken):
		clear(key)
		slog.Info("data key was made by another node first", "purpose", ref.purpose, "generation", ref.generation)
		key, err := s.openOwn(ctx, ref) // errNotWrapped if the winner left us out
		return key, set.events, err
	default:
		clear(key)
		return nil, set.events, unavailable(reasonStore)
	}
	events := append([]Event(nil), set.events...)
	events = append(events, Event{Action: ActionDataKeyMake, Tenant: ref.tenant, Fields: withScope(map[string]any{
		"purpose": ref.purpose, "generation": int64(ref.generation), "recipients": int64(len(items)),
	}, ref.owner())})
	for _, it := range items {
		events = append(events, wrapEvent(ref, it.Wrap.GetRecipient()))
	}
	return key, events, nil
}

func wrapEvent(ref keyRef, recipient string) Event {
	return Event{Action: ActionWrapWrite, Tenant: ref.tenant, Fields: withScope(map[string]any{
		"purpose": ref.purpose, "generation": int64(ref.generation), "recipient": recipient,
	}, ref.owner())}
}

// withScope adds the KV store to the members of a fact about the key of one, and the name of the key to those of a fact about a
// key of a program.
func withScope(fields map[string]any, of owner) map[string]any {
	if of.store != "" {
		fields["kv_store"] = of.store
	}
	if of.program != "" {
		fields["program_key"] = of.program
	}
	return fields
}

func (s *Server) auditWrap(ctx context.Context, ref keyRef, recipient string) {
	s.audit(ctx, wrapEvent(ref, recipient))
}

// dropErased drops, from the cache, the data keys of a tenant that have no wrap for this node any more (REQ-KEYS-040). A
// wrap is deleted when its tenant exits, when its evidence retention ends or when this node's recipient is removed, and a
// key that stays in the cache would go on opening what the deletion was meant to make unreadable until its entry expired.
// The listing of the pass is the proof that the wrap is gone: a pass that could not list drops nothing (the entry's time
// to live is the bound then), and a key that was made after the listing was taken is dropped for nothing and loaded
// again from its wrap, which costs a read and nothing else. key@ has no Go client of store@'s Watch yet, so the deletion
// is seen at the next rewrap pass, which is DefaultRewrapEvery at the most. Whoever erases a key deletes its item first, then its
// wraps, and lists again until none is left: no pass adds a wrap to a key without its item (rewrapKey). ADR 0006 ("The cache") says watch; this is the bound until the client exists.
func (s *Server) dropErased(tenant string, have map[keyRef]*keyItems) {
	for _, ref := range s.cache.refsOf(tenant) {
		if k := have[ref]; k == nil || len(k.wraps[s.pairLabel]) == 0 {
			s.cache.drop(ref)
			slog.Info("data key dropped: its wrap is gone", "purpose", ref.purpose, "generation", ref.generation)
		}
	}
}
