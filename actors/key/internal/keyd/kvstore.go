package keyd

import (
	"context"
	"regexp"
	"strings"

	"sluis.id/v2/actors/key/internal/envelope"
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

// owner says whose a data key is: a tenant's, a KV store's, or the boundary's own when both are empty. It is never both.
type owner struct{ tenant, store string }

// validStore says whether the text is the name of a KV store.
func validStore(name string) bool { return storeRE.MatchString(name) }

// storesOK says whether a grant may name these KV stores: at most maxGrantStores names, each once. There is no name for every
// store.
func storesOK(names []string) bool {
	if len(names) > maxGrantStores {
		return false
	}
	seen := map[string]bool{}
	for _, n := range names {
		if !validStore(n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// ownerOf is whose key a Seal or an Open at the address uses. It is false for the address of a KV kind that names no store in
// the form of ADR 0047: <store>.<h> for the metadata of a path and <store>.<h>.<n> for a version.
func ownerOf(purpose, tenant string, a envelope.Address) (owner, bool) {
	if purpose != secretPurpose {
		return owner{tenant: tenant}, true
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
	return owner{store: parts[0]}, true
}

// generationOf is the generation a Seal uses. The key of a KV store is at the newest generation that has a wrap, and at the
// first when the store has no key yet, so that what is sealed again moves to the newest key (REQ-KV-034). Every other key is
// at sealGeneration.
//
// The answer is remembered for the time to live of a key, and each rewrap pass brings it up to date. So a node may seal under
// the generation before the newest for as long: a value sealed then opens as any other, and a generation may only be retired
// after that time.
func (s *Server) generationOf(ctx context.Context, of owner) (uint32, error) {
	if of.store == "" {
		return sealGeneration, nil
	}
	if g, ok := s.cache.newestOf(of.store); ok {
		return g, nil
	}
	items, err := s.listWraps(ctx, "", secretPurpose)
	if err != nil {
		return 0, unavailable(reasonStore)
	}
	g, ok := newestGenerations(items)[of.store]
	if !ok {
		return sealGeneration, nil // not remembered: the key is made next, by this node or by another
	}
	s.cache.putNewest(of.store, g)
	return g, nil
}

// newestGenerations is the newest generation of the key of each KV store that has a wrap among the items.
func newestGenerations(items []wrapItem) map[string]uint32 {
	out := map[string]uint32{}
	for _, it := range items {
		if ref, _, ok := parseWrapID(it.ID); ok && ref.store != "" {
			out[ref.store] = max(out[ref.store], ref.generation)
		}
	}
	return out
}
