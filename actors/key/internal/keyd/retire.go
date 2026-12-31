package keyd

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	"sluis.id/actors/key/internal/wrap"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/store"
)

// The retirement of one generation of a data key, which root on a node starts (ADR 0115). It deletes the item of the key and then its
// wraps, and nothing brings them back but a restore from an archive. So it is refused unless all of this holds: it is the lowest
// generation that has an item, a higher one opens on this node, least_generations of the KeyPlan is above it, every node of the plan
// has made itself a wrap of a higher one, the clock of this node is synchronised, and the wait of its purpose has passed since a higher
// one was made.
//
// A node that cannot open a higher generation keeps sealing under the old one, and what it sealed would open nowhere after the deletion.
// The wrap that a node made for itself says that it has opened the higher one. compromised does not ask for the last three conditions:
// what those keys seal only ends sign-ins, and an emergency does not wait for a node that is gone.
//
// The deletion of the item of the key comes first. No node makes a wrap of a key without it (rewrapOne; every write of a pass is guarded
// by it), and no node opens one (openOwn). What a node has cached it drops at its next pass, or when the entry ends. The number is not
// used again: a higher generation stands, a rotation goes above that, and the least generation of the plan is above it for good.
//
// key@ cannot see the values: whether something is still sealed under the generation it does not know (values_moved).

// The reasons of a refused retirement beside those of a rotation, all failed_precondition but the first, which is invalid_argument.
const (
	reasonCompromised = "compromised" // the key takes no compromised: what is sealed under it would be lost with the wait
	reasonValues      = "values"      // nobody has said that the values were sealed again
	reasonOrder       = "order"       // a lower generation is there: that one goes first
	reasonNewest      = "newest"      // no higher generation is there
	reasonLeast       = "least"       // least_generations of the KeyPlan is not above it
	reasonWait        = "wait"        // the wait of the purpose is not over
	reasonMadeAt      = "made-at"     // no higher generation says when it was made
	reasonNodes       = "nodes"       // a node of the KeyPlan has no wrap of a higher generation by itself
	reasonClock       = "clock"       // the clock of this node is not synchronised
)

// The waits of ADR 0115: how long after a higher generation was made a value of the older one may still be in use.
const (
	drainShort    = 2 * time.Hour               // what is sealed again, and grants: twice the longest time a key is cached
	drainCookie   = 25 * time.Hour              // what `cookie` seals lasts a day at most
	drainChain    = 90*24*time.Hour + time.Hour // no chain outlives 90 days
	drainBoundary = 30*24*time.Hour + time.Hour // `data` of the boundary: the longest PendingEnrolment
)

// madeAtFloor is the earliest time of making that is believed. No release wrote one before, so an earlier one is the clock of a node
// that did not know the time.
var madeAtFloor = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// retireRounds is how often one call lists the generation and deletes what it finds. Each round deletes up to a write full.
const retireRounds = 32

// retirement is what key@ knows of the retirement of the generations of one kind of data key.
type retirement struct {
	wait time.Duration
	// compromise says that compromised may skip the wait: a forged value is the threat, and what is lost is a session or a call.
	compromise bool
	// values says that durable values are sealed under the key, or may be, and that the operator has to say that they were moved.
	values bool
	// before is what the operator has to have done, in words.
	before string
}

const unseen = "key@ cannot see whether a value is still sealed under this generation, and a value that is cannot be opened after the retirement. "

// afterRestore ends each text: an archive holds what was retired after it was made.
const afterRestore = " A restore from an archive that is older than the retirement brings the generation back: retire it again."

// retirementOf is the retirement of a key, and false for one whose generations are never retired: `evidence` is append-only and kept
// for its retention, and `mac` and `pseudonym` seal nothing (REQ-KEYS-383).
func retirementOf(of owner) (retirement, bool) {
	var r retirement
	switch of.purpose {
	case "grant":
		r = retirement{wait: drainShort, compromise: true, before: "Nothing is to be sealed again: a grant lives about a minute."}
	case "cookie":
		r = retirement{wait: drainCookie, compromise: true, before: "Nothing is to be sealed again. A browser session or a sign-in that is still under this generation ends."}
	case "chain":
		r = retirement{wait: drainChain, compromise: true, before: "Nothing is to be sealed again. A session that is still under this generation ends, and an agent needs a new consent."}
	case "data":
		r = retirement{wait: drainBoundary, values: true, before: unseen + "Retire only when no value of the boundary is under it."}
		if of.tenant != "" {
			r.wait = drainShort
			r.before = unseen + "A record that is still under it is lost, and with it the sign-in that needs it. values_moved is your own statement about every kind of record under the data key of the tenant. A run that seals person records again covers only the kinds that it names: it has to report nothing changed and nothing unreadable, and a second run after the wait has to change nothing."
		}
	case "credential":
		r = retirement{wait: drainShort, values: true, before: unseen + "A passkey that is still under it is lost and has to be registered again. values_moved is your own statement: where a run sealed passkeys again, it has to report nothing changed and nothing unreadable, and a second run after the wait has to change nothing."}
	case secretPurpose:
		r = retirement{wait: drainShort, values: true, before: unseen + "After least_generations names a higher generation, run `sluis kv rewrap " + of.store + "`: it must end without an error, under the newest generation, and rewrap nothing."}
	case programPurpose:
		r = retirement{wait: drainShort, values: true, before: unseen + "The program that owns the key " + of.program + " must have sealed all its values again, and has to confirm it."}
	default:
		return retirement{}, false
	}
	r.before += afterRestore
	return r, true
}

// generationItems is what the store has of the generations of one data key.
type generationItems struct {
	all    map[uint32]*keyItems
	ids    map[uint32][]wrapItem // every item at or below the address of the key, whatever its form
	sorted []uint32
}

// generationsOf reads the items of the generations of one data key, by a linearizable listing.
func (s *Server) generationsOf(ctx context.Context, of owner) (items []wrapItem, out generationItems, err error) {
	items, err = s.listWraps(ctx, of.tenant, of.purpose, store.Linearizable())
	if err != nil {
		return nil, generationItems{}, err
	}
	out = generationItems{all: map[uint32]*keyItems{}, ids: map[uint32][]wrapItem{}}
	for ref, k := range wrapsByKey(of.tenant, items) {
		if ref.owner() != of {
			continue
		}
		out.all[ref.generation] = k
		id := keyItemID(ref)
		for _, it := range items {
			if it.ID == id || strings.HasPrefix(it.ID, id+"/") {
				out.ids[ref.generation] = append(out.ids[ref.generation], it)
			}
		}
	}
	out.sorted = slices.Sorted(maps.Keys(out.all))
	return items, out, nil
}

// openNewest is the newest generation of a key, when this node opens it now: from its wrap, not from the cache, because a deletion
// is to follow. 0 and no error when there is none that opens. The node then holds to it, as to one that it sealed under.
func (s *Server) openNewest(ctx context.Context, of owner, items []wrapItem, makers map[string]*wrap.PairPublic) (uint32, error) {
	newest := s.newestGenerations(ctx, of.tenant, items, makers)[of]
	if newest == 0 {
		return 0, nil
	}
	key, err := s.openOwn(ctx, keyRef{tenant: of.tenant, purpose: of.purpose, generation: newest, store: of.store, program: of.program})
	clear(key)
	switch {
	case connect.CodeOf(err) == connect.CodeUnavailable:
		return 0, err
	case err != nil:
		return 0, nil
	}
	s.cache.raise(of, newest)
	s.cache.putNewest(of, newest)
	if of.tenant != "" {
		s.tenants.Store(of.tenant, struct{}{}) // the pass of this node looks after the tenant from now on
	}
	return newest, nil
}

// waitFrom is when the lowest higher generation, up to the newest, that says so was made. A time before madeAtFloor or after now is
// none: it never shortens a wait.
func (s *Server) waitFrom(g generationItems, generation, newest uint32) (time.Time, bool) {
	for _, h := range g.sorted {
		k := g.all[h]
		if h <= generation || h > newest || !k.made() {
			continue
		}
		at := k.key.Wrap.GetMadeAt()
		if at == nil || at.CheckValid() != nil {
			continue
		}
		if t := at.AsTime(); !t.Before(madeAtFloor) && !t.After(s.now()) {
			return t, true
		}
	}
	return time.Time{}, false
}

// clockSynced says whether the kernel holds the clock of this node to be synchronised.
func (s *Server) clockSynced() bool {
	o := s.clock()
	return o.Observed && o.Synced
}

// reached is how far each node of the KeyPlan has come: the generations of which it made itself a wrap.
type reached struct {
	nodes  []recipient
	names  map[string]string
	newest map[string]uint32 // by label: the highest generation, at least the least one, of which the node has its own wrap
}

// behind names the nodes that have no wrap of their own of a generation above this one, sorted.
func (r reached) behind(generation uint32) (out []string) {
	for _, n := range r.nodes {
		if r.newest[n.label] > generation {
			continue
		}
		out = append(out, cmp.Or(r.names[n.label], n.label))
	}
	slices.Sort(out)
	return out
}

// reachedBy looks at the generations from the highest one down to least, until every node of the plan is found: the wrap has to be at
// the address of the node by itself, and to carry the check of a holder of the data key. A generation that this node does not open is
// passed over, which leaves a node behind and never lets one through.
func (s *Server) reachedBy(ctx context.Context, of owner, g generationItems, least uint32, set recipientSet) (reached, error) {
	out := reached{names: set.names, newest: map[string]uint32{}}
	for _, r := range set.wrap {
		if r.node {
			out.nodes = append(out.nodes, r)
		}
	}
	missing := slices.Clone(out.nodes)
	for _, h := range slices.Backward(g.sorted) {
		if least == 0 || h < least || len(missing) == 0 { // with no least generation nothing is retired at all
			break
		}
		k := g.all[h]
		ref := keyRef{tenant: of.tenant, purpose: of.purpose, generation: h, store: of.store, program: of.program}
		if !k.made() || !slices.ContainsFunc(missing, func(n recipient) bool { _, ok := k.of(ref, n.label, n.label); return ok }) {
			continue
		}
		key, err := s.openOwn(ctx, ref)
		switch {
		case connect.CodeOf(err) == connect.CodeUnavailable:
			clear(key)
			return reached{}, err
		case err != nil:
			clear(key)
			continue
		}
		genuine := s.genuine(ref, key, k)
		clear(key)
		missing = slices.DeleteFunc(missing, func(n recipient) bool {
			_, ok := genuine.of(ref, n.label, n.label)
			if ok {
				out.newest[n.label] = h
			}
			return ok
		})
	}
	return out, nil
}

// standsInTheWay says why the generation may not be retired now, "" when nothing does but what the operator has to say (values).
// newest is the newest generation that this node opened in this call, and least the one of the KeyPlan.
func (s *Server) standsInTheWay(r retirement, g generationItems, have reached, generation, newest, least uint32, compromised bool) (code connect.Code, reason, path string) {
	switch {
	case g.sorted[0] != generation:
		return connect.CodeFailedPrecondition, reasonOrder, "generation"
	case g.sorted[len(g.sorted)-1] == generation:
		return connect.CodeFailedPrecondition, reasonNewest, "generation"
	case least <= generation:
		return connect.CodeFailedPrecondition, reasonLeast, "keyplan.least_generations"
	case newest <= generation || newest < least:
		// What opens here has to be one that this node seals under afterwards.
		return connect.CodeUnavailable, reasonWrap, ""
	case compromised:
		return 0, "", ""
	case len(have.behind(generation)) > 0:
		return connect.CodeFailedPrecondition, reasonNodes, "keyplan.node_keys"
	case !s.clockSynced():
		return connect.CodeFailedPrecondition, reasonClock, ""
	}
	from, known := s.waitFrom(g, generation, newest)
	switch {
	case !known:
		return connect.CodeFailedPrecondition, reasonMadeAt, "generation"
	case s.now().Sub(from) < r.wait:
		return connect.CodeFailedPrecondition, reasonWait, "generation"
	}
	return 0, "", ""
}

// reasonOf is the reason of a failed open: the store or the driver did not answer.
func reasonOf(err error) string {
	if r, ok := refusal.Reason(err); ok {
		return r
	}
	return reasonStore
}

// ListKeyGenerations says which generations a data key has, and what stands in the way of the retirement of each. It writes and deletes
// nothing of a generation. It opens the newest one as a seal does, and this node holds to it from then on (openNewest).
func (s *Server) ListKeyGenerations(ctx context.Context, req *connect.Request[keyv2alpha1.ListKeyGenerationsRequest]) (*connect.Response[keyv2alpha1.ListKeyGenerationsResponse], error) {
	of, wrong, field := rotated(req.Msg)
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuseFor(ctx, adminCaller, "list-key-generations", of.purpose, of, code, reason, path)
	}
	if wrong != "" {
		return nil, refuse(connect.CodeInvalidArgument, wrong, field)
	}
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()
	set, err := s.recipients(ctx) // it reads the KeyPlan
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	for _, ev := range set.events {
		s.audit(ctx, ev)
	}
	items, have, err := s.generationsOf(ctx, of)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	if len(have.sorted) == 0 {
		return nil, refuse(connect.CodeFailedPrecondition, reasonNoKey, namedBy(req.Msg.GetProgramKey(), req.Msg.GetPurpose()))
	}
	newest, err := s.openNewest(ctx, of, items, set.makers)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonOf(err), "")
	}
	r, retirable := retirementOf(of)
	least := s.plannedLeast(of)
	var nodes reached
	if retirable {
		if nodes, err = s.reachedBy(ctx, of, have, least, set); err != nil {
			return nil, refuse(connect.CodeUnavailable, reasonOf(err), "")
		}
	}
	out := &keyv2alpha1.ListKeyGenerationsResponse{
		Newest: newest, LeastGeneration: least, NeedsValuesMoved: r.values, MayBeCompromised: r.compromise, BeforeRetiring: r.before,
	}
	if !retirable {
		out.BeforeRetiring = "A generation of the " + of.purpose + " key is never retired."
	}
	for _, g := range have.sorted {
		k := have.all[g]
		row := &keyv2alpha1.KeyGeneration{
			Generation: g, Item: k.made(),
			WrappedHere: s.opensHere(keyRef{tenant: of.tenant, purpose: of.purpose, generation: g, store: of.store, program: of.program}, k, set.makers),
		}
		if k.made() {
			row.MadeAt = k.key.Wrap.GetMadeAt()
		}
		if !retirable {
			row.Refused, row.RefusedPath = reasonPurpose, "purpose"
		} else {
			if from, known := s.waitFrom(have, g, newest); known {
				row.RetirableFrom = timestamppb.New(from.Add(r.wait))
			}
			_, row.Refused, row.RefusedPath = s.standsInTheWay(r, have, nodes, g, newest, least, false)
			if row.Refused == reasonNodes {
				row.NodesBehind = nodes.behind(g)
			}
		}
		out.Generations = append(out.Generations, row)
	}
	return connect.NewResponse(out), nil
}

// RetireKeyGeneration deletes one generation of a data key. A call that stopped half way is made again with the same words: the
// conditions hold as before, and what is left is deleted.
func (s *Server) RetireKeyGeneration(ctx context.Context, req *connect.Request[keyv2alpha1.RetireKeyGenerationRequest]) (*connect.Response[keyv2alpha1.RetireKeyGenerationResponse], error) {
	m := req.Msg
	generation := m.GetGeneration()
	of, wrong, field := rotated(m)
	refuse := func(code connect.Code, reason, path string) error {
		return s.refuseFor(ctx, adminCaller, "retire-key-generation", of.purpose, of, code, reason, path)
	}
	if wrong != "" {
		return nil, refuse(connect.CodeInvalidArgument, wrong, field)
	}
	r, retirable := retirementOf(of)
	switch {
	case !retirable:
		return nil, refuse(connect.CodeInvalidArgument, reasonPurpose, "purpose")
	case m.GetCompromised() && !r.compromise:
		return nil, refuse(connect.CodeInvalidArgument, reasonCompromised, "compromised")
	case generation == 0:
		return nil, refuse(connect.CodeInvalidArgument, reasonSchema, "generation")
	}
	// One at a time with the rotations of this node.
	s.rotateMu.Lock()
	defer s.rotateMu.Unlock()

	// The deletions and the fact do not stop with the caller.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	set, err := s.recipients(wctx) // it reads the KeyPlan
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	for _, ev := range set.events {
		s.audit(wctx, ev)
	}
	if !set.self {
		return nil, refuse(connect.CodeFailedPrecondition, reasonRecipient, "keyplan.recipients")
	}
	items, have, err := s.generationsOf(wctx, of)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	if len(have.sorted) == 0 {
		return nil, refuse(connect.CodeFailedPrecondition, reasonNoKey, namedBy(m.GetProgramKey(), m.GetPurpose()))
	}
	ref := keyRef{tenant: of.tenant, purpose: of.purpose, generation: generation, store: of.store, program: of.program}
	out := &keyv2alpha1.RetireKeyGenerationResponse{Generation: generation, BeforeRetiring: r.before}
	if have.all[generation] == nil {
		if have.sorted[0] < generation {
			return nil, refuse(connect.CodeFailedPrecondition, reasonGeneration, "generation")
		}
		s.forget(ref)
		out.Already = true
		return connect.NewResponse(out), nil
	}
	newest, err := s.openNewest(wctx, of, items, set.makers)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonOf(err), "")
	}
	least := s.plannedLeast(of)
	nodes, err := s.reachedBy(wctx, of, have, least, set)
	if err != nil {
		return nil, refuse(connect.CodeUnavailable, reasonOf(err), "")
	}
	if code, reason, path := s.standsInTheWay(r, have, nodes, generation, newest, least, m.GetCompromised()); reason != "" {
		err := refuse(code, reason, path)
		if reason == reasonNodes {
			err = withNodes(err, nodes.behind(generation))
		}
		return nil, err
	}
	if r.values && !m.GetValuesMoved() {
		return nil, refuse(connect.CodeFailedPrecondition, reasonValues, "values_moved")
	}
	peer, _ := adminPeerOf(ctx)
	// Durable before the first deletion: what cannot be undone does not happen without its fact. A compromised key is the exception: it
	// goes also while the spool of the audit transport is full, and the loss of the fact is counted, as for a rotation.
	fields := map[string]any{
		"purpose": of.purpose, "generation": int64(generation), "compromised": m.GetCompromised(), "values_moved": m.GetValuesMoved(),
		"node": s.cfg.Node, "peer_uid": int64(peer),
	}
	if m.GetCompromised() {
		if out.NodesBehind = nodes.behind(generation); len(out.NodesBehind) > 0 {
			fields["nodes_behind"] = strings.Join(out.NodesBehind, " ")
		}
	}
	err = s.auditBlocking(wctx, Event{Action: ActionDataKeyRetire, Tenant: of.tenant, BestEffort: m.GetCompromised(), Fields: withScope(fields, of)})
	if err != nil && !m.GetCompromised() {
		return nil, refuse(connect.CodeUnavailable, reasonAudit, "")
	}
	out.Audited = err == nil
	deleted, err := s.deleteGeneration(wctx, of, generation, newest)
	out.ItemsDeleted = uint32(deleted) //nolint:gosec // G115: at most retireRounds writes of a batch
	s.forget(ref)
	if err != nil {
		slog.Error("a retirement stopped half way: make the same call again", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope(),
			"generation", generation, "deleted", deleted, "err", err)
		return nil, refuse(connect.CodeUnavailable, reasonStore, "")
	}
	slog.Warn("a generation of a data key was retired", "purpose", of.purpose, "tenant", of.tenant, "key", of.scope(), "generation", generation,
		"deleted", deleted, "compromised", m.GetCompromised(), "nodes_behind", out.NodesBehind, "peer_uid", peer, "audited", out.Audited)
	return connect.NewResponse(out), nil
}

// withNodes adds the names of the nodes that are behind to a refusal.
func withNodes(err error, names []string) error {
	var ce *connect.Error
	if errors.As(err, &ce) {
		if detail, derr := connect.NewErrorDetail(&keyv2alpha1.NodesBehind{Nodes: names}); derr == nil {
			ce.AddDetail(detail)
		}
	}
	return err
}

// forget drops what this node holds of one generation of a data key.
func (s *Server) forget(ref keyRef) {
	s.cache.drop(ref)
	s.cache.forgetNewest(ref.owner())
	s.shutAt.Delete(ref)
	s.unsaved.Delete(ref)
	s.suspects.Delete(ref)
}

// deleteGeneration deletes the item of the key, then its wraps, and lists again until nothing is left. Each write holds only while the
// item of the newest generation is still there: the old one does not go when the key that replaces it went. It says how many items
// it deleted.
func (s *Server) deleteGeneration(ctx context.Context, of owner, generation, newest uint32) (deleted int, err error) {
	for range retireRounds {
		_, have, err := s.generationsOf(ctx, of)
		if err != nil {
			return deleted, err
		}
		all := have.ids[generation]
		if len(all) == 0 {
			return deleted, nil
		}
		stands := have.all[newest]
		if !stands.made() {
			return deleted, errNoKey
		}
		// The item of the key goes first and alone: from then on no node opens the generation or adds a wrap to it.
		id := keyItemID(keyRef{purpose: of.purpose, generation: generation, store: of.store, program: of.program})
		if i := slices.IndexFunc(all, func(it wrapItem) bool { return it.ID == id }); i >= 0 {
			all = all[i : i+1]
		} else if len(all) > maxRemovals {
			all = all[:maxRemovals]
		}
		gone := make([]store.Versioned, 0, len(all))
		for _, it := range all {
			gone = append(gone, store.Versioned{Tenant: of.tenant, ID: it.ID, Version: it.Version})
		}
		switch err := s.wraps.DeleteWhile(ctx, []store.Kept[wrapMessage]{keptWrap(of.tenant, stands.key)}, gone); {
		case err == nil:
			deleted += len(gone)
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrVersion): // another node wrote or deleted meanwhile: list again
		default:
			return deleted, err
		}
	}
	return deleted, errNoKey
}
