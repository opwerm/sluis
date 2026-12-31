package keyd

import (
	"context"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"

	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
	"sluis.id/kits/go/store"
)

// The data keys of the KV stores (ADR 0047; ADR 0006, "Data keys"). A KV store belongs to no tenant and has a data key of its
// own, of the purpose `secret`. The store is not a field of a request: key@ reads it from the id of the address, and the whole
// address is the authenticated data of the envelope, so the store that the grant is checked for, the store whose key is used
// and the store the value is bound to are one and the same text.

// secretPurpose is the purpose of the data key of a KV store.
const secretPurpose = "secret"

// The segments of the kinds that the key of a KV store seals: the metadata of a path, and the value of one version of it.
const (
	kvSecretKind  = "kv-secret"
	kvVersionKind = "kv-version"
)

// maxGrantStores is the most KV stores one grant names (type.proto, Grant).
const maxGrantStores = 16

var (
	// storeRE is the name of a KV store: the id of a KvStore document. It holds no dot, so the store of an id ends at the first.
	// It is 1 to 32 characters of a-z, 0-9, "-" and "_", and not "-" alone, which stands for no scope (ADR 0086).
	storeRE = regexp.MustCompile(`^([a-z0-9_][a-z0-9_-]{0,31}|-[a-z0-9_-]{1,31})$`)
	// pathHashRE is the keyed hash of a store and a path in an id: base32 in lower case, with no padding.
	pathHashRE = regexp.MustCompile(`^[a-z2-7]+$`)
	// versionRE is the number of a version: from 1, in the one form a number has.
	versionRE = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
)

// owner says whose a data key is: a tenant's, a KV store's, that of a key of a program (<program>.<key>, programkey.go), or the
// boundary's own when all three are empty. It is never two of them. It says the purpose too: each tenant, and the boundary, has
// one key per purpose.
type owner struct{ purpose, tenant, store, program string }

// scope is the name of the KV store or of the program's key, and "" for a key of a tenant or of the boundary. It stands in the
// wrap id after the purpose, and in the place of the tenant in what the wrap is bound to.
func (o owner) scope() string { return o.store + o.program }

// sealsAtNewest says whether a seal for the owner goes under the newest generation of its key, with all that hangs on it: the
// generation is looked up, what this process opened is kept, and an erased one is not made again. It is so for every key that can
// have generations, that is all but two: the key of `mac` gets no new one (REQ-KEYS-043), and the generation of `pseudonym` is its
// month.
func (o owner) sealsAtNewest() bool { return o.purpose != "mac" && o.purpose != "pseudonym" }

// scopedOwner is the owner with the scope name for one of the two purposes that have one. It is false for a name that is not of
// the form of the purpose.
func scopedOwner(purpose, name string) (owner, bool) {
	switch {
	case purpose == secretPurpose && validStore(name):
		return owner{purpose: purpose, store: name}, true
	case purpose == programPurpose && validProgramKey(name):
		return owner{purpose: purpose, program: name}, true
	}
	return owner{}, false
}

// validStore says whether the text is the name of a KV store.
func validStore(name string) bool { return storeRE.MatchString(name) }

// storesOK says whether a grant may name these KV stores: at most maxGrantStores names, each once. There is no name for every
// store.
func storesOK(names []string) bool { return namesOK(names, maxGrantStores, validStore) }

// namesOK says whether a grant may hold the names: at most as many as given, each valid and each once.
func namesOK(names []string, most int, valid func(string) bool) bool {
	if len(names) > most {
		return false
	}
	seen := map[string]bool{}
	for _, n := range names {
		if !valid(n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// ownerOf is whose key a Seal or an Open at the address uses. It is false for the address of a KV kind that names no store in
// the form of ADR 0047: <store>.<h> for the metadata of a path and <store>.<h>.<n> for a version. It is false too for an address
// of a program's value that names no key (programOwnerOf).
func ownerOf(purpose, tenant string, a envelope.Address) (owner, bool) {
	switch purpose {
	case secretPurpose:
	case programPurpose:
		return programOwnerOf(a)
	default:
		return owner{purpose: purpose, tenant: tenant}, true
	}
	parts := strings.Split(a.ID, ".")
	switch {
	case a.Kind == kvSecretKind && len(parts) == 2:
	case a.Kind == kvVersionKind && len(parts) == 3 && versionRE.MatchString(parts[2]):
	default:
		return owner{}, false
	}
	if !validStore(parts[0]) || !pathHashRE.MatchString(parts[1]) {
		return owner{}, false
	}
	return owner{purpose: purpose, store: parts[0]}, true
}

// generationOf is the generation a Seal uses. Every key that seals is at the newest generation that has a wrap, and at the first
// when it has none yet, so that what is sealed again moves to the newest key (REQ-KV-034, REQ-KEYS-378). `mac` is at
// sealGeneration (sealsAtNewest).
//
// It is refused while that generation is below the least one of the KeyPlan, or below one that this process has opened: the newest is
// gone then, and nothing new is sealed under an older one (REQ-KEYS-339). A new generation is the way out (RotateStoreKey), on the
// node that refuses: another one may know of no higher generation.
//
// The answer is remembered for the time to live of a key, and each rewrap pass brings it up to date. So a node may seal under
// the generation before the newest for as long: a value sealed then opens as any other, and a generation may only be retired
// after that time.
//
// first says that the listing made now had nothing of the key, so that the caller may make it at this generation. A generation that is
// remembered or listed is never made: a number alone is no reason to make a key. none says more than first: the listing had no item at
// all of the purpose for the tenant, not one of another generation or of a form that key@ does not read.
func (s *Server) generationOf(ctx context.Context, of owner) (g uint32, first, none bool, err error) {
	if !of.sealsAtNewest() {
		return sealGeneration, true, false, nil
	}
	// Read before the listing: a generation that this process opens meanwhile is not in it, and would make the key look erased.
	opened := s.cache.openedOf(of)
	least := max(opened, s.plannedLeast(of))
	g, ok := s.cache.newestOf(of)
	// A remembered number below the least one is looked up again: another node may have made the next generation since, and this one
	// opened a value under it.
	if !ok || s.least.Load() == nil || g < least {
		makers, pairs, err := s.makers(ctx)
		if err != nil {
			return 0, false, false, unavailable(reasonStore)
		}
		least = max(opened, s.plannedLeast(of)) // makers has read the KeyPlan
		out, err := s.withdrawnOf(ctx, pairs)
		if err != nil {
			return 0, false, false, err
		}
		items, err := s.listWraps(ctx, of.tenant, of.purpose, store.Linearizable())
		if err != nil {
			return 0, false, false, unavailable(reasonStore)
		}
		if g, ok = s.newestGenerations(ctx, of.tenant, items, s.believed(makers, out))[of]; ok {
			s.cache.putNewest(of, g)
		} else {
			// Not remembered: the key is made next, by this node or by another. When this process has opened one before, the whole key
			// was erased, and the new one stands above it: so an item of the erased one is never the newest.
			g, first, none = max(sealGeneration, opened+1), true, len(items) == 0
		}
	}
	if g == 0 || g < least {
		s.auditGone(ctx, of)
		return 0, false, false, unavailable(reasonWrap)
	}
	return g, first, none, nil
}

// leastOf is the least generation that may seal for a KV store or a key of a program: that of the KeyPlan as it was last read, or
// the highest that this process has opened and that was not too far above the others (cache.put). 0 is none.
func (s *Server) leastOf(of owner) uint32 {
	return max(s.cache.openedOf(of), s.plannedLeast(of))
}

// plannedLeast is the least generation of the KeyPlan as it was last read, 0 when it names none.
func (s *Server) plannedLeast(of owner) uint32 {
	if plan := s.least.Load(); plan != nil {
		return (*plan)[of]
	}
	return 0
}

// heldToLeast are the owners of one tenant ("" for the boundary, the KV stores and the keys of programs) that have a least
// generation: of the KeyPlan, or one that this process has opened. A listing of the wraps is of one tenant, so only its owners can be
// compared with it.
func (s *Server) heldToLeast(tenant string) []owner {
	all := s.cache.owners()
	if plan := s.least.Load(); plan != nil {
		for of := range *plan {
			all[of] = true
		}
	}
	maps.DeleteFunc(all, func(of owner, _ bool) bool { return of.tenant != tenant })
	return slices.Collect(maps.Keys(all))
}

// auditGone writes that the least generation of a key is not in the store any more, or does not open.
func (s *Server) auditGone(ctx context.Context, of owner) {
	s.auditFound(ctx, keyRef{tenant: of.tenant, purpose: of.purpose, generation: s.leastOf(of), store: of.store, program: of.program}, whatGenerationGone, "")
}

// maxGenerationStep is how far above the one before it a generation may be. Numbers only go up and none is used twice, so there must
// always be room for the next rotations (ADR 0112).
//
// The rule: of one data key that seals at its newest generation, a generation is taken as the newest only when it is at most 1024 above the highest lower
// generation that this node takes. The first one is held to the greatest of 1, the least generation of the KeyPlan, and the highest one that
// this node has opened and that was itself within the rule. What lies further is passed over, by a seal and by a rotation, and is reported.
// It still opens what was sealed under it, and that changes nothing of what is taken.
//
// When every generation lies further, the node does not start a second key beside them. With no least generation and none opened, it goes up
// from the lowest of them instead, and reports that one. Else it takes none and refuses to seal: the ones that it was held to are gone, and
// what is left may be the key of a node that was withdrawn.
const maxGenerationStep = 1024

// withinStep says whether a generation is at most maxGenerationStep above base. No base is below the first generation.
func withinStep(g, base uint32) bool {
	return uint64(g) <= uint64(max(sealGeneration, base))+maxGenerationStep
}

// newestWithin is the newest of some generations that maxGenerationStep lets a node take, going up from base, 0 when none; and the lowest of
// those that it passes over, 0 when none. It sorts them.
func newestWithin(generations []uint32, base uint32) (newest, far uint32) {
	slices.Sort(generations)
	for _, g := range generations {
		if !withinStep(g, max(base, newest)) {
			return newest, g
		}
		newest = g
	}
	return newest, 0
}

// nextGeneration is the first generation above base that has no item at all: where one is, a new key would not be written. It is 0 when
// there is none that maxGenerationStep allows: the nodes would pass it over.
func nextGeneration(items []wrapItem, of owner, base uint32) uint32 {
	have := wrapsByKey(of.tenant, items)
	for g := base; g < math.MaxUint32 && withinStep(g+1, base); {
		g++
		if have[keyRef{tenant: of.tenant, purpose: of.purpose, generation: g, store: of.store, program: of.program}] == nil {
			return g
		}
	}
	return 0
}

// newestGenerations is, for each key among the items of one tenant ("" for none) that seals at its newest generation (sealsAtNewest), the newest generation that has a wrap
// for this node by one of the makers, did not fail to open and is not too far above the others (maxGenerationStep). So a generation that does
// not open does not stop the node from sealing. When there is no such generation it is the newest of all that are not too far: a node that
// has no wrap yet makes no key beside those. When all are too far it is the newest going up from the lowest of them, or 0 when the node is
// held to a generation that is not there.
func (s *Server) newestGenerations(ctx context.Context, tenant string, items []wrapItem, makers map[string]*wrap.PairPublic) map[owner]uint32 {
	all, opens := map[owner][]uint32{}, map[owner][]uint32{}
	for ref, k := range wrapsByKey(tenant, items) {
		of := ref.owner()
		if !of.sealsAtNewest() {
			continue
		}
		all[of] = append(all[of], ref.generation)
		if _, closed := s.shutAt.Load(ref); !closed && k.made() && s.opensHere(ref, k, makers) {
			opens[of] = append(opens[of], ref.generation)
		}
	}
	newest := map[owner]uint32{}
	for of, generations := range all {
		base := s.leastOf(of)
		g, far := newestWithin(generations, base)
		open, farOpen := newestWithin(opens[of], base)
		if farOpen != 0 {
			far = farOpen
		}
		switch {
		case open != 0:
			g, far = open, farOpen
		case g != 0 || base != 0:
		case farOpen != 0:
			g, _ = newestWithin(opens[of], farOpen)
		default:
			g, _ = newestWithin(generations, far)
		}
		newest[of] = g
		if far != 0 {
			s.auditFound(ctx, keyRef{tenant: of.tenant, purpose: of.purpose, generation: far, store: of.store, program: of.program}, whatGenerationFar, "")
		}
	}
	return newest
}
