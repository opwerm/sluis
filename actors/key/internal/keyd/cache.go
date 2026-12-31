package keyd

import (
	"maps"
	"slices"
	"sync"
	"time"
)

// keyRef names a data key: the tenant ("" for a boundary purpose), the purpose and the generation, for the key of a KV
// store (the purpose `secret`, which has no tenant) the store, and for a key of a program (the purpose `program`, which has no
// tenant either) its name, <program>.<key>.
type keyRef struct {
	tenant, purpose string
	generation      uint32
	store           string
	program         string
}

// owner is whose key the ref names.
func (r keyRef) owner() owner {
	return owner{purpose: r.purpose, tenant: r.tenant, store: r.store, program: r.program}
}

// newest is the newest generation of a key that seals at it (sealsAtNewest), as this node last saw it.
type newest struct {
	generation uint32
	expires    time.Time
}

// entry is an opened data key in the cache. Users hold the read lock while they use the bytes, so the key is
// never zeroed under a running operation.
type entry struct {
	mu      sync.RWMutex
	key     []byte
	expires time.Time
	dead    bool
}

// use runs fn with the key. It returns used == false when the entry was wiped before fn could run.
func (e *entry) use(fn func(key []byte) error) (used bool, err error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.dead {
		return false, nil
	}
	return true, fn(e.key)
}

// wipe zeroes the key. Go gives no guarantee that no copy of the bytes lives elsewhere (the garbage collector
// may have moved the buffer, and the AES key schedule that crypto/aes expanded from it stays in the heap until it
// is collected), so this is best effort (ADR 0012 says the same of Go).
func (e *entry) wipe() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.key)
	e.key = nil
	e.dead = true
}

// cache holds opened data keys, and data keys only: never a wrapping key or an authority key. Each entry has
// the time to live of the KeyPlan, under the built-in maximum (ADR 0006, "The cache").
type cache struct {
	mu sync.Mutex
	m  map[keyRef]*entry
	// newest holds, for each owner that seals at its newest generation (sealsAtNewest), the generation that Seal uses. An entry
	// lives as long as a key does.
	newest map[owner]newest
	// opened holds, for each of them, the highest generation that this process has opened, and that is not too far above the others to
	// be taken (maxGenerationStep). It does not expire, also when the whole key is erased: no generation is ever taken back, so when a
	// lower one is the newest, a generation is gone.
	opened map[owner]uint32
	ttl    time.Duration
	now    func() time.Time
	// closed is set when the server shuts down: a key put after it is wiped and not kept, so nothing refills the cache that
	// wipeAll has emptied.
	closed bool
}

func newCache(ttl time.Duration, now func() time.Time) *cache {
	return &cache{m: map[keyRef]*entry{}, newest: map[owner]newest{}, opened: map[owner]uint32{}, ttl: ttl, now: now}
}

// get returns the live entry of ref, or nil. An expired entry is wiped and dropped.
func (c *cache) get(ref keyRef) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[ref]
	if e == nil {
		return nil
	}
	if !c.now().Before(e.expires) {
		delete(c.m, ref)
		go e.wipe()
		return nil
	}
	return e
}

// put stores the key under ref and takes ownership of the slice. A key already there is replaced and wiped. least is the least generation
// of the KeyPlan for its owner. A generation that is more than maxGenerationStep above that and above what was opened before is kept and
// opens what it sealed, and holds no seal and no rotation to itself: a node that was stolen can have made it.
func (c *cache) put(ref keyRef, key []byte, least uint32) *entry {
	e := &entry{key: key, expires: c.now().Add(c.ttl)}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		e.wipe() // the server is shutting down: the entry is dead, and the caller finds it so
		return e
	}
	old := c.m[ref]
	c.m[ref] = e
	if of := ref.owner(); of.sealsAtNewest() && withinStep(ref.generation, max(c.opened[of], least)) {
		c.opened[of] = max(c.opened[of], ref.generation)
	}
	c.mu.Unlock()
	if old != nil {
		go old.wipe()
	}
	return e
}

// raise notes a generation that this node opened and that newestGenerations or a rotation chose. It may be further above the one before
// than one step: then the generations between them were seen.
func (c *cache) raise(of owner, generation uint32) {
	if !of.sealsAtNewest() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opened[of] = max(c.opened[of], generation)
}

// newestOf returns the newest generation of the key of an owner, when this node looked within the time to live.
func (c *cache) newestOf(of owner) (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.newest[of]
	if !ok || n.generation == 0 || pastOnEitherClock(c.now(), n.expires) {
		return 0, false // 0 is a key of which the pass could take no generation
	}
	return n.generation, true
}

// pastOnEitherClock says whether at has come. A time.Time of this process is compared by the monotonic clock, which stands still while
// a machine is suspended or paused, so the wall clock is asked too: what a node knows of the newest generation does not outlive the wait
// of a retirement because the node slept.
func pastOnEitherClock(now, at time.Time) bool {
	return !now.Before(at) || !now.Round(0).Before(at.Round(0))
}

// openedOf is the highest generation of the key of an owner that this process has opened, 0 when none. One that was too
// far above the others is not it (put).
func (c *cache) openedOf(of owner) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opened[of]
}

// owners are those of which this process has opened a generation.
func (c *cache) owners() map[owner]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[owner]bool, len(c.opened))
	for of := range c.opened {
		out[of] = true
	}
	return out
}

// putNewest notes the newest generation of the key of one owner.
func (c *cache) putNewest(of owner, generation uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.newest[of] = newest{generation: generation, expires: c.now().Add(c.ttl)}
}

// forgetNewest makes the next seal for the owner look at the store again.
func (c *cache) forgetNewest(of owner) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.newest, of)
}

// setNewest replaces what is known of the owners of one tenant ("" for the boundary, the KV stores and the keys of programs) by what
// one listing of its wraps says: one of them that is not in it has no key any more. The other tenants keep what is known of them.
func (c *cache) setNewest(tenant string, all map[owner]uint32) {
	expires := c.now().Add(c.ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.newest, func(of owner, _ newest) bool { return of.tenant == tenant })
	for of, g := range all {
		c.newest[of] = newest{generation: g, expires: expires}
	}
}

// sweep drops and wipes the expired entries.
func (c *cache) sweep() {
	c.mu.Lock()
	var dead []*entry
	for ref, e := range c.m {
		if !c.now().Before(e.expires) {
			delete(c.m, ref)
			dead = append(dead, e)
		}
	}
	c.mu.Unlock()
	for _, e := range dead {
		e.wipe()
	}
}

// refsOf returns the refs of the entries of a tenant ("" for the boundary's own keys), live or not yet swept.
func (c *cache) refsOf(tenant string) []keyRef {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []keyRef
	for ref := range c.m {
		if ref.tenant == tenant {
			out = append(out, ref)
		}
	}
	return out
}

// refs returns the refs of all entries, live or not yet swept.
func (c *cache) refs() []keyRef {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Collect(maps.Keys(c.m))
}

// drop removes the entry of ref and wipes its key. It does nothing when there is none.
func (c *cache) drop(ref keyRef) {
	c.mu.Lock()
	e := c.m[ref]
	delete(c.m, ref)
	c.mu.Unlock()
	if e != nil {
		e.wipe()
	}
}

// close stops the cache from keeping keys and wipes what it holds: the end of the server (wipeAll alone leaves it usable).
func (c *cache) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.wipeAll()
}

// wipeAll drops and wipes every entry.
func (c *cache) wipeAll() {
	c.mu.Lock()
	all := c.m
	c.m = map[keyRef]*entry{}
	c.newest = map[owner]newest{}
	c.mu.Unlock()
	for _, e := range all {
		e.wipe()
	}
}
