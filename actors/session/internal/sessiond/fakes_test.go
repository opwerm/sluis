//go:build sluis_test

package sessiond_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/proto"

	commonv1alpha1 "atoom.id/common/gen/atoom/common/v1alpha1"
	"atoom.id/common/refusal"
	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	"sluis.id/gen/go/sluis/integration/v2alpha1/integrationv2alpha1connect"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	"sluis.id/gen/go/sluis/signer/v2alpha1/signerv2alpha1connect"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
)

// clock is the test's time. Every fake and the service read it, so a test moves time for all at once.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// ---- store@ -----------------------------------------------------------------------------------------------------

type storedItem struct {
	value   []byte
	version uint64
	expires time.Time
	indexes map[string][]byte // the declared indexes the writer computed
}

// fakeStore is store@ in memory: versions, conditional writes, expiry by the test clock, and the grant rule (a write
// to a tenant-scoped address needs a grant of the fake policy that names the tenant and the verb).
type fakeStore struct {
	storev2alpha1connect.UnimplementedStoreServiceHandler
	clk    *clock
	policy *fakePolicy
	mu     sync.Mutex
	items  map[string]*storedItem
	// beforeWrite, when set, runs before a write is applied, with the lock held: a test makes a racing writer.
	beforeWrite func(s *fakeStore, ops []*storev2alpha1.Operation)
	// beforeGet, when set, runs before a get is answered, with the lock held: a test makes a writer that commits
	// between two reads.
	beforeGet func(s *fakeStore, a *typev2alpha1.Address)
	// afterList, when set, runs after each listing, with the lock held: a test makes a writer that commits between two of them.
	afterList  func(s *fakeStore)
	writes     [][]*storev2alpha1.Operation // every accepted write
	ttls       map[string]time.Duration     // the ttl each key was last written with
	failWrites error
	failKind   string                       // when set, a write of an item of this kind finds the store down
	failGet    string                       // when set, a get of an item with this id finds the store down
	failLists  error                        // when set, every listing fails with it
	absentGets []string                     // the kind of every Get that found nothing
	gets       []string                     // the kind of every Get asked, found or not
	lists      []*storev2alpha1.ListRequest // every listing asked for
	// newerIndexes are index names that a newer store@ declares and this version of session does not know.
	newerIndexes []string
	// failPages, when set, is what a listing that continues from a token fails with.
	failPages error
}

// fakeCaller is the actor the fake store serves: store@ judges every call by the rules of the registry for its caller.
const fakeCaller = "session"

// checkAddress is store@'s judgement of an address (the state block's kind_and_tenant, which store@ hosts; ADR 0066), taken from the generated
// registry and not written by hand: the kind must exist, a boundary-scoped kind has no tenant, a tenant-scoped one has a
// real tenant (not empty and not `-`). The caller must also hold the verb on the kind by the registry's rules.
func checkAddress(a *typev2alpha1.Address, verb string) (registry.Kind, error) {
	k, ok := registry.KindBySegment(a.GetKind())
	if !ok {
		return k, refusal.New(connect.CodeInvalidArgument, "address", "address.kind")
	}
	switch k.Scope {
	case "boundary":
		if a.GetTenant() != "" {
			return k, refusal.New(connect.CodeInvalidArgument, "address", "address.tenant")
		}
	case "boundary+tenant":
		if a.GetTenant() == "" || a.GetTenant() == "-" {
			return k, refusal.New(connect.CodeInvalidArgument, "address", "address.tenant")
		}
	}
	if !registry.StoreAllows(fakeCaller, k.Segment, verb) {
		return k, refusal.New(connect.CodePermissionDenied, "rule", "address.kind")
	}
	return k, nil
}

// needsGrant says whether store@ asks a grant for a write to the kind: every tenant-scoped address does.
func needsGrant(k registry.Kind) bool { return k.Scope == "boundary+tenant" }

// defaultTTL is the default of the kinds whose registry row states one. store@ refuses a write to another temp kind without a ttl.
var defaultTTL = map[string]time.Duration{"auth-code": time.Minute, "web-authn-challenge": 5 * time.Minute, "device-code": 10 * time.Minute, "confirmation-use": 10 * time.Minute}

// ttlOf is the lifetime of a write, or store@'s refusal of it.
func ttlOf(op *storev2alpha1.Operation) (time.Duration, error) {
	k, _ := registry.KindBySegment(op.GetAddress().GetKind())
	ttl := defaultTTL[k.Segment]
	if op.GetTtl() != nil {
		ttl = op.GetTtl().AsDuration()
	}
	if k.Class == "temp" && op.GetVerb() != storev2alpha1.Verb_DELETE && (ttl <= 0 || ttl > k.TTLMax) {
		return 0, refusal.New(connect.CodeInvalidArgument, "ttl", "operations.ttl")
	}
	return ttl, nil
}

func key(kind, tenant, id string) string { return kind + "\x00" + tenant + "\x00" + id }

func (f *fakeStore) put(kind, tenant, id string, v proto.Message) {
	b, err := proto.Marshal(v)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items[key(kind, tenant, id)] = &storedItem{value: b, version: 1}
}

func (f *fakeStore) putRaw(kind, tenant, id string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items[key(kind, tenant, id)] = &storedItem{value: b, version: 1}
}

func (f *fakeStore) remove(kind, tenant, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.items, key(kind, tenant, id))
}

func (f *fakeStore) live(k string) (*storedItem, bool) {
	it, ok := f.items[k]
	if !ok {
		return nil, false
	}
	if !it.expires.IsZero() && !f.clk.now().Before(it.expires) {
		delete(f.items, k)
		return nil, false
	}
	return it, true
}

// getsOf is how many Gets of a kind have been asked so far.
func (f *fakeStore) getsOf(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, k := range f.gets {
		if k == kind {
			n++
		}
	}
	return n
}

func (f *fakeStore) count(kind, tenant string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k := range f.items {
		if _, ok := f.live(k); ok && strings.HasPrefix(k, kind+"\x00"+tenant+"\x00") {
			n++
		}
	}
	return n
}

// ids lists the ids of a kind in a tenant, sorted.
func (f *fakeStore) ids(kind, tenant string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.items {
		if _, ok := f.live(k); ok && strings.HasPrefix(k, kind+"\x00"+tenant+"\x00") {
			out = append(out, strings.TrimPrefix(k, kind+"\x00"+tenant+"\x00"))
		}
	}
	sort.Strings(out)
	return out
}

// indexNames are the names of the indexes an item holds, sorted.
func (f *fakeStore) indexNames(kind, tenant, id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.live(key(kind, tenant, id))
	if !ok {
		return nil
	}
	var out []string
	for n := range it.indexes {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// values are the stored values of a kind, of every tenant.
func (f *fakeStore) values(kind string) [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]byte
	for k, it := range f.items {
		if strings.HasPrefix(k, kind+"\x00") {
			out = append(out, it.value)
		}
	}
	return out
}

// touchLocked moves the version of an item, as another writer of the same value does. Only beforeWrite calls it, which
// runs with the lock held.
func (f *fakeStore) touchLocked(a *typev2alpha1.Address) {
	if it, ok := f.items[key(a.GetKind(), a.GetTenant(), a.GetId())]; ok {
		it.version++
	}
}

func (f *fakeStore) raw(kind, tenant, id string) ([]byte, uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.live(key(kind, tenant, id))
	if !ok {
		return nil, 0, false
	}
	return append([]byte(nil), it.value...), it.version, true
}

func (f *fakeStore) Get(_ context.Context, req *connect.Request[storev2alpha1.GetRequest]) (*connect.Response[storev2alpha1.GetResponse], error) {
	a := req.Msg.GetAddress()
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := checkAddress(a, "get"); err != nil {
		return nil, err
	}
	f.gets = append(f.gets, a.GetKind())
	if f.beforeGet != nil {
		f.beforeGet(f, a)
	}
	if f.failGet != "" && a.GetId() == f.failGet {
		return nil, refusal.New(connect.CodeUnavailable, "store", "down")
	}
	it, ok := f.live(key(a.GetKind(), a.GetTenant(), a.GetId()))
	if !ok {
		// store@ audits this as a refusal, store.refused (ADR 0005): a Get of an item that is expected to be absent writes one.
		f.absentGets = append(f.absentGets, a.GetKind())
		return nil, refusal.New(connect.CodeNotFound, "absent", "address")
	}
	return connect.NewResponse(&storev2alpha1.GetResponse{Item: &storev2alpha1.Item{
		Address: a, Version: it.version, Value: append([]byte(nil), it.value...),
	}}), nil
}

func (f *fakeStore) List(_ context.Context, req *connect.Request[storev2alpha1.ListRequest]) (*connect.Response[storev2alpha1.ListResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists = append(f.lists, req.Msg)
	if f.afterList != nil {
		defer f.afterList(f)
	}
	if f.failLists != nil {
		return nil, f.failLists
	}
	if f.failPages != nil && req.Msg.GetPageToken() != "" {
		return nil, f.failPages
	}
	lk, err := checkAddress(&typev2alpha1.Address{Kind: req.Msg.GetKind(), Tenant: req.Msg.GetTenant()}, "list")
	if err != nil {
		return nil, err
	}
	if ix := req.Msg.GetIndex(); ix != "" && !slices.Contains(lk.Indexes, ix) {
		return nil, refusal.New(connect.CodeInvalidArgument, "index", "index")
	}
	var items []*storev2alpha1.Item
	next := ""
	for _, id := range f.idsLocked(req.Msg.GetKind(), req.Msg.GetTenant()) {
		// Pages by id: the token is the last id of the page before.
		if id <= req.Msg.GetPageToken() {
			continue
		}
		if n := int(req.Msg.GetPageSize()); n > 0 && len(items) == n {
			next = items[len(items)-1].GetAddress().GetId()
			break
		}
		it := f.items[key(req.Msg.GetKind(), req.Msg.GetTenant(), id)]
		if ix := req.Msg.GetIndex(); ix != "" && !bytes.Equal(it.indexes[ix], req.Msg.GetIndexValue()) {
			continue
		}
		listed := &storev2alpha1.Item{
			Address: &typev2alpha1.Address{Kind: req.Msg.GetKind(), Tenant: req.Msg.GetTenant(), Id: id}, Version: it.version, Value: it.value,
		}
		for _, name := range slices.Sorted(maps.Keys(it.indexes)) {
			listed.Indexes = append(listed.Indexes, &commonv1alpha1.IndexEntry{Name: name, Value: it.indexes[name]})
		}
		items = append(items, listed)
	}
	return connect.NewResponse(&storev2alpha1.ListResponse{Items: items, NextPageToken: next}), nil
}

func (f *fakeStore) idsLocked(kind, tenant string) []string {
	var out []string
	for k := range f.items {
		if _, ok := f.live(k); ok && strings.HasPrefix(k, kind+"\x00"+tenant+"\x00") {
			out = append(out, strings.TrimPrefix(k, kind+"\x00"+tenant+"\x00"))
		}
	}
	sort.Strings(out)
	return out
}

var verbName = map[storev2alpha1.Verb]string{
	storev2alpha1.Verb_CREATE: "create", storev2alpha1.Verb_UPDATE: "update",
	storev2alpha1.Verb_DELETE: "delete", storev2alpha1.Verb_APPLY: "apply",
}

func (f *fakeStore) Write(_ context.Context, req *connect.Request[storev2alpha1.WriteRequest]) (*connect.Response[storev2alpha1.WriteResponse], error) {
	ops := req.Msg.GetOperations()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWrites != nil {
		return nil, f.failWrites
	}
	if f.beforeWrite != nil {
		f.beforeWrite(f, ops)
	}
	// The address and the rules of the registry for every operation, then the grant for every operation on a tenant-scoped
	// address: one grant that names the tenant and the verb. The indexes an operation sends must be declared by the kind.
	for _, op := range ops {
		a := op.GetAddress()
		if f.failKind != "" && a.GetKind() == f.failKind {
			return nil, connect.NewError(connect.CodeUnavailable, nil)
		}
		k, err := checkAddress(a, verbName[op.GetVerb()])
		if err != nil {
			return nil, err
		}
		for _, ix := range op.GetIndexes() {
			if !slices.Contains(k.Indexes, ix.GetName()) && !slices.Contains(f.newerIndexes, ix.GetName()) {
				return nil, refusal.New(connect.CodeInvalidArgument, "index", "operations.indexes")
			}
		}
		if !needsGrant(k) {
			continue
		}
		g, ok := f.policy.open(req.Msg.GetGrant(), f.clk.now())
		if !ok || g.tenant != a.GetTenant() || !contains(g.verbs, verbName[op.GetVerb()]) {
			return nil, refusal.New(connect.CodePermissionDenied, "grant", "grant")
		}
	}
	// All or none: check every condition first.
	seen := map[string]bool{}
	for _, op := range ops {
		a := op.GetAddress()
		k := key(a.GetKind(), a.GetTenant(), a.GetId())
		if seen[k] {
			return nil, refusal.New(connect.CodeInvalidArgument, "batch", "operations")
		}
		seen[k] = true
		if _, err := ttlOf(op); err != nil {
			return nil, err
		}
		cur, exists := f.live(k)
		switch op.GetVerb() {
		case storev2alpha1.Verb_CREATE:
			if exists {
				return nil, refusal.New(connect.CodeAlreadyExists, "taken", "address")
			}
		case storev2alpha1.Verb_UPDATE:
			if !exists || cur.version != op.GetIfVersion() {
				return nil, refusal.New(connect.CodeAborted, "version", "if_version")
			}
		case storev2alpha1.Verb_DELETE:
			if op.GetIfVersion() != 0 && (!exists || cur.version != op.GetIfVersion()) {
				return nil, refusal.New(connect.CodeAborted, "version", "if_version")
			}
		}
	}
	var out []*storev2alpha1.Item
	for _, op := range ops {
		a := op.GetAddress()
		k := key(a.GetKind(), a.GetTenant(), a.GetId())
		if op.GetVerb() == storev2alpha1.Verb_DELETE {
			delete(f.items, k)
			continue
		}
		ttl, _ := ttlOf(op)
		if f.ttls == nil {
			f.ttls = map[string]time.Duration{}
		}
		f.ttls[k] = ttl
		it := &storedItem{value: append([]byte(nil), op.GetValue()...), version: 1}
		// store@ replaces the whole index set of an item on every put: an update that sends none leaves the item with none.
		if len(op.GetIndexes()) > 0 {
			it.indexes = map[string][]byte{}
			for _, ix := range op.GetIndexes() {
				it.indexes[ix.GetName()] = append([]byte(nil), ix.GetValue()...)
			}
		}
		if cur, ok := f.live(k); ok {
			it.version = cur.version + 1
		}
		if ttl > 0 {
			it.expires = f.clk.now().Add(ttl)
		}
		f.items[k] = it
		out = append(out, &storev2alpha1.Item{Address: a, Version: it.version, Value: it.value})
	}
	f.writes = append(f.writes, ops)
	return connect.NewResponse(&storev2alpha1.WriteResponse{Items: out}), nil
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// ---- policy -----------------------------------------------------------------------------------------------------

// fakeGrant is what the fake policy puts in the sealed grant, in a form the other fakes read back.
type fakeGrant struct {
	id, tenant string
	verbs, ops []string
	expires    time.Time
}

// fakePolicy decides token.issue, and token.exchange with a requester (the gate of a resource), like the real one in the ways session depends on: it refuses a question with an
// empty org or client kind, answers allow with a sealed grant whose verbs and operations are what were asked, or a
// deny with the reasons.
type fakePolicy struct {
	policyv2alpha1connect.UnimplementedPolicyServiceHandler
	clk *clock
	mu  sync.Mutex
	// decide, when set, answers the question; the default allows with grantNames.
	decide     func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error)
	grantNames []string
	reqs       []*policyv2alpha1.DecideRequest
	n          int
}

func (f *fakePolicy) requests() []*policyv2alpha1.DecideRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*policyv2alpha1.DecideRequest(nil), f.reqs...)
}

func (f *fakePolicy) Decide(ctx context.Context, req *connect.Request[policyv2alpha1.DecideRequest]) (*connect.Response[policyv2alpha1.DecideResponse], error) {
	r := req.Msg
	if p, ok := rpc.PeerFromContext(ctx); !ok || p.Name != "session" {
		return nil, refusal.New(connect.CodePermissionDenied, "rule", "action")
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, proto.Clone(r).(*policyv2alpha1.DecideRequest))
	f.n++
	n := f.n
	f.mu.Unlock()
	// An operator's question is about another person, named by an account, and about no client.
	// The holds are about everybody, so their resource is the boundary.
	operator := slices.Contains([]string{
		"session.list", "session.end", "person.hold", "person.release", "person.holds", "person.list", "person.passkeys", "person.passkey_remove",
		"person.rewrap",
	}, r.GetAction())
	resource := "Account"
	if r.GetAction() == "person.holds" || r.GetAction() == "person.list" || r.GetAction() == "person.rewrap" {
		resource = "Boundary"
	}
	// Root on a node (ADR 0105): the rules (decide) are not asked, and the question holds nothing about any other caller.
	root := r.GetPrincipal().GetType() == "NodeRoot"
	switch {
	case root && !operator:
		return nil, refusal.New(connect.CodePermissionDenied, "rule", "action")
	case root && (r.GetPerson() != nil || r.GetContext() != nil || r.GetClient() != nil || r.GetRequester() != nil || r.GetActor() != nil || r.GetKv() != nil):
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "person")
	case root && r.GetPrincipal().GetId() == "":
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "principal.id")
	case operator && (r.GetResource().GetType() != resource || r.GetResource().GetId() == "" || r.GetClient() != nil):
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "resource")
	case root && r.GetTenant() != "":
		// Allowed, below.
	case !operator && r.GetAction() != "token.issue" && (r.GetAction() != "token.exchange" || r.GetRequester().GetId() == ""):
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "action")
	case r.GetPerson().GetOrg() == "":
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "person.org")
	case !operator && r.GetClient().GetKind() == "":
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "client.kind")
	case r.GetPerson().GetSubject() == "" || r.GetPerson().GetSubject() != r.GetPrincipal().GetId():
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "person.subject")
	case r.GetTenant() == "":
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "tenant")
	}
	if f.decide != nil && !root {
		// An answer of nil with no error leaves the question to the default below.
		if res, err := f.decide(r); res != nil || err != nil {
			return wrapDecide(res, err)
		}
	}
	id := fmt.Sprintf("d-%d", n)
	verbs, ops := grantCaps(r)
	g := fakeGrant{id: id, tenant: r.GetTenant(), verbs: verbs, ops: ops, expires: f.clk.now().Add(time.Minute)}
	return connect.NewResponse(&policyv2alpha1.DecideResponse{
		Decision: policyv2alpha1.Decision_ALLOW, DecisionId: id, Digest: "digest-1", GrantNames: f.grantNames,
		Reasons:     []*policyv2alpha1.Reason{{PolicyId: "token-requires", Layer: "config"}},
		SealedGrant: []byte(g.encode()),
	}), nil
}

func wrapDecide(r *policyv2alpha1.DecideResponse, err error) (*connect.Response[policyv2alpha1.DecideResponse], error) {
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(r), nil
}

func (g fakeGrant) encode() string {
	return strings.Join([]string{"grant", g.id, g.tenant, strings.Join(g.verbs, ","), strings.Join(g.ops, ","), strconv.FormatInt(g.expires.UnixNano(), 10)}, "|")
}

// open reads a grant back, and says false for none, a malformed one or an expired one.
func (f *fakePolicy) open(b []byte, now time.Time) (fakeGrant, bool) {
	p := strings.Split(string(b), "|")
	if len(p) != 6 || p[0] != "grant" {
		return fakeGrant{}, false
	}
	ns, err := strconv.ParseInt(p[5], 10, 64)
	if err != nil {
		return fakeGrant{}, false
	}
	g := fakeGrant{id: p[1], tenant: p[2], verbs: splitNonEmpty(p[3]), ops: splitNonEmpty(p[4]), expires: time.Unix(0, ns)}
	if !now.Before(g.expires) {
		return fakeGrant{}, false
	}
	return g, true
}

func splitNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// ---- key@ -------------------------------------------------------------------------------------------------------

// fakeKey is key@ with real AES-256-GCM (a fixed test key per purpose) and real HMAC-SHA384, bound to the address as
// the envelope of store-api.md is. It applies the grant rule of D-5: a tenant data seal or open needs a grant of the
// fake policy for the tenant and the operation.
type fakeKey struct {
	keyv2alpha1connect.UnimplementedKeyServiceHandler
	clk    *clock
	policy *fakePolicy
	mu     sync.Mutex
	calls  []string // "seal cookie", "open data acme", "mac mac" ...
	// macHook, when set, runs at the start of every Mac with its label and no lock held: a test holds requests there
	// until they have all arrived.
	macHook func(label string)
	// macDown makes every Mac for the pseudonym purpose fail, as key@ does in an outage.
	macDown atomic.Bool
	// failLabel, when it holds a string, makes every Mac with that label fail.
	failLabel atomic.Value
	made      map[string]bool
	// generations are the newest generation of the key of a purpose and tenant that was rotated, under "purpose|tenant"; every
	// other key has its first alone. gone is a generation that was taken away, under "purpose|tenant|generation".
	generations map[string]uint32
	gone        map[string]bool
	// onSeal, when set, runs before every seal with no lock held: a test makes a key@ that changes its mind.
	onSeal func()
}

// rotate makes the next generation of the key of a purpose and tenant, as `sluis key rotate` does.
func (f *fakeKey) rotate(purpose, tenant string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.generations == nil {
		f.generations = map[string]uint32{}
	}
	f.generations[purpose+"|"+tenant] = f.newestLocked(purpose, tenant) + 1
}

func (f *fakeKey) newestLocked(purpose, tenant string) uint32 {
	return max(f.generations[purpose+"|"+tenant], 1)
}

// retire takes a generation away: what it sealed does not open from here on.
func (f *fakeKey) retire(purpose, tenant string, generation uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone == nil {
		f.gone = map[string]bool{}
	}
	f.gone[fmt.Sprintf("%s|%s|%d", purpose, tenant, generation)] = true
}

// makes says whether the call may have the tenant's key of the purpose: it exists, or the grant names the tenant and the
// operation. key@ makes a tenant's first chain key only under such a grant, and uses one that exists by rule.
func (f *fakeKey) makes(purpose, tenant, op string, grant []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := purpose + "|" + tenant
	if f.made[id] {
		return true
	}
	g, ok := f.policy.open(grant, f.clk.now())
	if !ok || g.tenant != tenant || !contains(g.ops, op) {
		return false
	}
	if f.made == nil {
		f.made = map[string]bool{}
	}
	f.made[id] = true
	return true
}

func (f *fakeKey) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

// reset forgets the calls so far.
func (f *fakeKey) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeKey) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// purposeByte is the purpose byte of the envelope of store-api.md.
var purposeByte = map[string]byte{"data": 1, "cookie": 3, "chain": 5, "credential": 6}

// seal makes an envelope of the layout of store-api.md under the newest generation of the key.
func (f *fakeKey) seal(purpose string, a *typev2alpha1.Address, plaintext []byte) ([]byte, error) {
	f.mu.Lock()
	generation := f.newestLocked(purpose, a.GetTenant())
	f.mu.Unlock()
	g := f.aead(purpose, a.GetTenant(), generation)
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	env := binary.BigEndian.AppendUint32([]byte{1, purposeByte[purpose]}, generation)
	env = append(env, nonce...)
	return g.Seal(env, nonce, plaintext, aad(purpose, a)), nil
}

// open opens such an envelope under the generation that it names.
func (f *fakeKey) open(purpose string, a *typev2alpha1.Address, e []byte) ([]byte, error) {
	refused := refusal.New(connect.CodePermissionDenied, "open", "")
	const header = 6
	if len(e) < header || e[0] != 1 || e[1] != purposeByte[purpose] {
		return nil, refused
	}
	generation := binary.BigEndian.Uint32(e[2:header])
	f.mu.Lock()
	gone := f.gone[fmt.Sprintf("%s|%s|%d", purpose, a.GetTenant(), generation)]
	f.mu.Unlock()
	g := f.aead(purpose, a.GetTenant(), generation)
	if gone || len(e) < header+g.NonceSize()+g.Overhead() {
		return nil, refused
	}
	pt, err := g.Open(nil, e[header:header+g.NonceSize()], e[header+g.NonceSize():], aad(purpose, a))
	if err != nil {
		return nil, refused
	}
	return pt, nil
}

func (f *fakeKey) aead(purpose, tenant string, generation uint32) cipher.AEAD {
	k := sha512.Sum512_256([]byte(fmt.Sprintf("test key|%s|%s|%d", purpose, tenant, generation)))
	b, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

func aad(purpose string, a *typev2alpha1.Address) []byte {
	t := a.GetTenant()
	if t == "" {
		t = "-"
	}
	return []byte(strings.Join([]string{"sluis-seal-v1", purpose, "dev", t, a.GetKind(), a.GetId()}, "|"))
}

func (f *fakeKey) check(purpose string, a *typev2alpha1.Address, op string, grant []byte) error {
	switch purpose {
	case "cookie":
		if a.GetTenant() != "" {
			return refusal.New(connect.CodeInvalidArgument, "tenant", "address.tenant")
		}
	case "chain":
		// session may seal and open a tenant's chain key, by rule and with no grant once it exists (actors.yaml;
		// REQ-KEYS-082); its first seal is under a grant that names the tenant (REQ-KEYS-260).
		if a.GetTenant() == "" {
			return refusal.New(connect.CodeInvalidArgument, "tenant", "address.tenant")
		}
		if op == "seal" && !f.makes(purpose, a.GetTenant(), op, grant) {
			return refusal.New(connect.CodePermissionDenied, "grant", "grant")
		}
	case "credential":
		// session may seal and open a tenant's credential key for the StaffPasskey kind alone, by rule and with no grant once
		// it exists (actors.yaml; REQ-KEYS-263); its first seal is under a grant that names the tenant (REQ-KEYS-260).
		if a.GetTenant() == "" {
			return refusal.New(connect.CodeInvalidArgument, "tenant", "address.tenant")
		}
		if a.GetKind() != "staff-passkey" {
			return refusal.New(connect.CodeInvalidArgument, "address", "address.kind")
		}
		if op == "seal" && !f.makes(purpose, a.GetTenant(), op, grant) {
			return refusal.New(connect.CodePermissionDenied, "grant", "grant")
		}
	case "data":
		if a.GetTenant() == "" {
			return refusal.New(connect.CodeInvalidArgument, "tenant", "address.tenant")
		}
		g, ok := f.policy.open(grant, f.clk.now())
		if !ok || g.tenant != a.GetTenant() || !contains(g.ops, op) {
			return refusal.New(connect.CodePermissionDenied, "grant", "grant")
		}
	default:
		return refusal.New(connect.CodePermissionDenied, "rule", "purpose")
	}
	return nil
}

func (f *fakeKey) Seal(_ context.Context, req *connect.Request[keyv2alpha1.SealRequest]) (*connect.Response[keyv2alpha1.SealResponse], error) {
	m := req.Msg
	f.record("seal " + m.GetPurpose())
	if f.onSeal != nil {
		f.onSeal()
	}
	if err := f.check(m.GetPurpose(), m.GetAddress(), "seal", m.GetGrant()); err != nil {
		return nil, err
	}
	env, err := f.seal(m.GetPurpose(), m.GetAddress(), m.GetPlaintext())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keyv2alpha1.SealResponse{Envelope: env}), nil
}

func (f *fakeKey) Open(_ context.Context, req *connect.Request[keyv2alpha1.OpenRequest]) (*connect.Response[keyv2alpha1.OpenResponse], error) {
	var out [][]byte
	for _, it := range req.Msg.GetItems() {
		f.record("open " + it.GetPurpose())
		if err := f.check(it.GetPurpose(), it.GetAddress(), "open", req.Msg.GetGrant()); err != nil {
			return nil, err
		}
		pt, err := f.open(it.GetPurpose(), it.GetAddress(), it.GetEnvelope())
		if err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	return connect.NewResponse(&keyv2alpha1.OpenResponse{Plaintexts: out}), nil
}

func (f *fakeKey) Mac(_ context.Context, req *connect.Request[keyv2alpha1.MacRequest]) (*connect.Response[keyv2alpha1.MacResponse], error) {
	m := req.Msg
	if f.macHook != nil {
		f.macHook(m.GetLabel())
	}
	f.record("mac " + m.GetPurpose())
	if f.macDown.Load() && m.GetPurpose() == "pseudonym" || f.failLabel.Load() == m.GetLabel() {
		return nil, refusal.New(connect.CodeUnavailable, "key", "")
	}
	switch m.GetPurpose() {
	case "mac":
		if m.GetTenant() != "" {
			return nil, refusal.New(connect.CodeInvalidArgument, "tenant", "tenant")
		}
	case "pseudonym":
		if m.GetTenant() == "" {
			return nil, refusal.New(connect.CodeInvalidArgument, "tenant", "tenant")
		}
	default:
		return nil, refusal.New(connect.CodePermissionDenied, "rule", "purpose")
	}
	h := hmac.New(sha512.New384, []byte("test mac key|"+m.GetPurpose()+"|"+m.GetTenant()))
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(m.GetLabel())&0xffff)))
	h.Write([]byte(m.GetLabel()))
	h.Write(m.GetInput())
	return connect.NewResponse(&keyv2alpha1.MacResponse{Mac: h.Sum(nil)}), nil
}

// ---- signer -----------------------------------------------------------------------------------------------------

// fakeSigner signs a token like signer does: ES384 with the typ and the kid in the protected header, under a key of its
// own that its KeySet publishes. It keeps the requests.
type fakeSigner struct {
	signerv2alpha1connect.UnimplementedSignerServiceHandler
	mu   sync.Mutex
	reqs []*signerv2alpha1.SignTokenRequest
	err  error
	// key is made on first use; hideKey takes it out of KeySet, as a revoked key is (the tokens it signed stay signed).
	key     *ecdsa.PrivateKey
	hideKey bool
	keySets int           // how many times KeySet was asked
	delay   time.Duration // how long KeySet takes
	// more are further keys of the set: an earlier key that no longer signs, or an RS256 one.
	more []jose.JSONWebKey
	// before, when set, runs before each signature and without the lock: a test makes signing slow, or acts while it lasts. An
	// error is the answer to that call.
	before func(ctx context.Context) error
}

const fakeKID = "kid-1"

// hook sets before. A signing may go on when its request has ended, so it is set under the lock.
func (f *fakeSigner) hook(before func(context.Context) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.before = before
}

// hooked is the hook that is set.
func (f *fakeSigner) hooked() func(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.before
}

func (f *fakeSigner) signingKey() *ecdsa.PrivateKey {
	if f.key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			panic(err)
		}
		f.key = k
	}
	return f.key
}

// signAs signs claims as a token of typ under the key and kid: also what a test uses to make a token signer would not.
func signAs(key *ecdsa.PrivateKey, kid, typ string, claims []byte) string {
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		panic(err)
	}
	obj, err := sg.Sign(claims)
	if err != nil {
		panic(err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return tok
}

func (f *fakeSigner) SignToken(ctx context.Context, req *connect.Request[signerv2alpha1.SignTokenRequest]) (*connect.Response[signerv2alpha1.SignTokenResponse], error) {
	f.mu.Lock()
	before := f.before
	f.mu.Unlock()
	if before != nil {
		if err := before(ctx); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.reqs = append(f.reqs, proto.Clone(req.Msg).(*signerv2alpha1.SignTokenRequest))
	tok := signAs(f.signingKey(), fakeKID, req.Msg.GetTyp(), req.Msg.GetClaimsJson())
	return connect.NewResponse(&signerv2alpha1.SignTokenResponse{Token: tok, KeyId: fakeKID}), nil
}

func (f *fakeSigner) KeySet(ctx context.Context, _ *connect.Request[signerv2alpha1.KeySetRequest]) (*connect.Response[signerv2alpha1.KeySetResponse], error) {
	f.mu.Lock()
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keySets++
	if f.err != nil {
		return nil, f.err
	}
	set := jose.JSONWebKeySet{}
	if !f.hideKey {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &f.signingKey().PublicKey, KeyID: fakeKID, Algorithm: string(jose.ES384), Use: "sig"})
	} else {
		other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &other.PublicKey, KeyID: "kid-other", Algorithm: string(jose.ES384), Use: "sig"})
	}
	set.Keys = append(set.Keys, f.more...)
	b, err := json.Marshal(set)
	if err != nil {
		panic(err)
	}
	return connect.NewResponse(&signerv2alpha1.KeySetResponse{JwksJson: b}), nil
}

func (f *fakeSigner) requests() []*signerv2alpha1.SignTokenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*signerv2alpha1.SignTokenRequest(nil), f.reqs...)
}

// ---- adapter-upstream-oidc ---------------------------------------------------------------------------------------

// fakeUpstream is the adapter. It checks what the real adapter checks of session's calls: the callback it was given
// at Begin, the state and nonce shape, the S256 challenge, and that the verifier of Complete is the one of the
// challenge of Begin. A code works once.
type fakeUpstream struct {
	integrationv2alpha1connect.UnimplementedUpstreamServiceHandler
	clk        *clock
	mu         sync.Mutex
	begins     []*integrationv2alpha1.BeginRequest
	completes  []*integrationv2alpha1.CompleteRequest
	assertion  *integrationv2alpha1.Assertion
	completeFn func(*integrationv2alpha1.CompleteRequest) (*integrationv2alpha1.Assertion, error)
	beginErr   error
	spent      map[string]bool
}

func (f *fakeUpstream) Begin(_ context.Context, req *connect.Request[integrationv2alpha1.BeginRequest]) (*connect.Response[integrationv2alpha1.BeginResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.begins = append(f.begins, proto.Clone(req.Msg).(*integrationv2alpha1.BeginRequest))
	if f.beginErr != nil {
		return nil, f.beginErr
	}
	r := req.Msg
	if r.GetUpstream() == "" || len(r.GetCodeChallenge()) != 43 || r.GetState() == "" || r.GetNonce() == "" || !strings.HasSuffix(r.GetRedirectUri(), "/callback") {
		return nil, refusal.New(connect.CodeInvalidArgument, "INVALID", "request")
	}
	return connect.NewResponse(&integrationv2alpha1.BeginResponse{
		AuthorizationUrl: "https://idp.example.test/auth?state=" + r.GetState() + "&nonce=" + r.GetNonce() + "&code_challenge=" + r.GetCodeChallenge(),
	}), nil
}

func (f *fakeUpstream) Complete(_ context.Context, req *connect.Request[integrationv2alpha1.CompleteRequest]) (*connect.Response[integrationv2alpha1.CompleteResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := req.Msg
	f.completes = append(f.completes, proto.Clone(r).(*integrationv2alpha1.CompleteRequest))
	if f.completeFn != nil {
		a, err := f.completeFn(r)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&integrationv2alpha1.CompleteResponse{Assertion: a}), nil
	}
	var begin *integrationv2alpha1.BeginRequest
	for _, b := range f.begins {
		if b.GetNonce() == r.GetNonce() {
			begin = b
		}
	}
	if begin == nil || begin.GetCodeChallenge() != s256(r.GetCodeVerifier()) || r.GetRedirectUri() != begin.GetRedirectUri() {
		return nil, refusal.New(connect.CodeFailedPrecondition, "REJECTED", "code_verifier")
	}
	if f.spent == nil {
		f.spent = map[string]bool{}
	}
	if r.GetCode() == "" || f.spent[r.GetCode()] {
		return nil, refusal.New(connect.CodeFailedPrecondition, "REJECTED", "code")
	}
	f.spent[r.GetCode()] = true
	a := f.assertion
	if a == nil {
		auth := f.clk.now().Add(-30 * time.Second)
		a = &integrationv2alpha1.Assertion{
			Issuer: "https://idp.example.test/realms/test", SubjectClaim: "preferred_username", Subject: "alice",
			Amr: []string{"pwd", "otp", "mfa"}, AmrPresent: true, AuthTime: timestampOf(auth),
		}
	}
	return connect.NewResponse(&integrationv2alpha1.CompleteResponse{Assertion: a}), nil
}

// ---- audit transport ---------------------------------------------------------------------------------------------

type fakeTransport struct {
	transportv1alpha1connect.UnimplementedTransportServiceHandler
	mu   sync.Mutex
	msgs []*transportv1alpha1.Message
	err  error
}

func (f *fakeTransport) Emit(_ context.Context, req *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	f.msgs = append(f.msgs, req.Msg.GetMessage())
	return connect.NewResponse(&transportv1alpha1.EmitResponse{}), nil
}

func (f *fakeTransport) records() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]byte
	for _, m := range f.msgs {
		out = append(out, bytes.Clone(m.GetPayload()))
	}
	return out
}

// sealForTest seals a message as another session instance would have, for a test that makes a racing writer.
func (f *fakeKey) sealForTest(purpose string, a *typev2alpha1.Address, m proto.Message) ([]byte, error) {
	pt, err := proto.Marshal(m)
	if err != nil {
		return nil, err
	}
	return f.seal(purpose, a, pt)
}

// openForTest opens an envelope as another actor that holds the purpose would (exchange, for the chain key). It does
// not count as a call of session and is not subject to the rule of session.
func (f *fakeKey) openForTest(purpose string, a *typev2alpha1.Address, e []byte) ([]byte, error) {
	return f.open(purpose, a, e)
}

func ecdsaKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }

// isSignInQuestion says whether a question to policy is the one of the callback, the sign-in, which asks for the verbs
// create and apply alone; the token endpoint and a refresh ask for update, create or delete.
func isSignInQuestion(r *policyv2alpha1.DecideRequest) bool {
	return strings.Join(r.GetGrantStoreVerbs(), ",") == "create,apply"
}

// grantCaps is what the real policy gives for a question: the verbs and operations asked, narrowed to the caps of the
// action, sorted (actors/policy/src/service.rs, narrowed). The caps are the shared vectors the policy's own tests hold its
// table to (tests/testdata/policy/grant-caps.json), so this stand-in cannot give session more than the real one: a grant
// that copied what was asked hid, once, that token.issue had no mac for the key operation session asked.
func grantCaps(r *policyv2alpha1.DecideRequest) (verbs, ops []string) {
	raw, err := os.ReadFile("../../../../tests/testdata/policy/grant-caps.json")
	if err != nil {
		panic(err)
	}
	var f struct {
		Actions map[string]struct {
			Verbs []string `json:"verbs"`
			Ops   []string `json:"ops"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		panic(err)
	}
	caps, ok := f.Actions[r.GetAction()]
	if !ok {
		panic("grantCaps: no caps for the action " + r.GetAction())
	}
	narrow := func(asked, allowed []string) []string {
		var out []string
		for _, a := range asked {
			if slices.Contains(allowed, a) && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		slices.Sort(out)
		return out
	}
	return narrow(r.GetGrantStoreVerbs(), caps.Verbs), narrow(r.GetGrantKeyOps(), caps.Ops)
}
