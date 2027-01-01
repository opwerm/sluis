//go:build sluis_test

package keyd

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	"atoom.id/key/gen/atoom/key/pinrelease/v1alpha1/pinreleasev1alpha1connect"
	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"sluis.id/actors/key/internal/envelope"
	"sluis.id/actors/key/internal/wrap"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/kernelclock"
	spin "sluis.id/kits/go/pinrelease"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/rpc"
)

// The slow tests of this package call t.Parallel. A test may do so only when it has an environment of its own, changes
// no package variable or process default (captureLog, slog.SetDefault, maxPinPages) and asserts nothing that a loaded
// machine changes, such as how much is done within a real period. Go runs the parallel tests after the others have ended.

// testBoundary is the boundary of the vector in store-api.md.
const testBoundary = "prod"

// clock is a settable clock.
type clock struct{ t atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.t.Store(time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *clock) now() time.Time          { return time.Unix(0, c.t.Load()).UTC() }
func (c *clock) advance(d time.Duration) { c.t.Add(int64(d)) }

// shortDir is a short temporary directory: a Unix socket path holds about 108 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// resolver names the one process of the tests: every connection is the actor in who, in uid block 0.
type resolver struct{ who atomic.Value }

func (r *resolver) set(name string) { r.who.Store(name) }
func (r *resolver) resolve(uid uint32) (string, uint32, bool) {
	self := uint32(os.Getuid()) //nolint:gosec // a uid is non-negative
	name, _ := r.who.Load().(string)
	return name, 0, uid == self && name != ""
}

// serveFake serves a handler on a socket of the tests, for any caller, and stops it with the test.
func serveFake(t *testing.T, socket, path string, h http.Handler) {
	t.Helper()
	r := &resolver{}
	r.set("key")
	cfg := rpc.WithNameResolver(rpc.ServerConfig{
		Actor: "store", Socket: socket, Allow: func(rpc.Peer, string) bool { return true },
	}, r.resolve)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(ctx, cfg, rpc.Handler{Path: path, H: h}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("fake Serve: %v", err)
		}
	})
	waitSocket(t, socket)
}

func waitSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("socket %s did not appear", path)
}

// fakeStore is an in-memory StoreServiceHandler with the batch atomicity and the indexes key@ relies on.
type fakeStore struct {
	storev2alpha1connect.UnimplementedStoreServiceHandler
	mu         sync.Mutex
	items      map[string]*storev2alpha1.Item
	wrapWrites int // CREATE operations of data-key-wrap that were applied
	failWrites bool
	// failListOf is the tenant whose items cannot be listed.
	failListOf string
	// writesLeft, when above zero, is how many more writes succeed before every write fails, as a store@ that goes
	// down half way.
	writesLeft int
	// failKind makes every Get and List of the kind (a segment) unavailable, as a store@ that is down for it.
	failKind string
	// signedCalls counts the GetSignedConfig calls. key@ takes no configuration from store@, so it stays 0: the RPC is
	// still served, and a test says key@ never calls it.
	signedCalls int
	// itemCalls counts the Get, List and Write calls on items, which is every lookup of a data-key wrap: a test that
	// says key@ looked nothing up compares it before and after.
	itemCalls int
	// absent counts the Gets that found no item. Each one is a refusal, and ADR 0005 says store@ audits every
	// refusal, so this is the number of audit facts the lookups of key@ cost.
	absent int
	// listCalls counts the List calls of the kind in listKind, and failListAt, when above zero, makes the call with that
	// number fail as a store@ that goes down half way through a walk; endless makes every page name a next page.
	listKind   string
	listCalls  int
	failListAt int
	endless    bool
	// weakLists counts the Lists of listKind that did not ask for LINEARIZABLE; refuseLinearizable makes a List that asks
	// for it fail, as a store@ in the middle of a leader change does.
	weakLists          int
	refuseLinearizable bool
	// failTenants makes ListTenants unavailable; tenantPage, when above zero, is the most tenants of a page of it; and
	// beforeWrite, when set, runs at the start of each Write with the tenant it writes to and with no lock held, until it
	// says it is done: what happens between a rewrap pass's listing and its write.
	failTenants bool
	tenantPage  int
	beforeWrite func(tenant string) (done bool)
	// beforeList, when set, runs at the start of each List with the kind it asks for and with no lock held, until it says
	// it is done: what happens between a read of one item and the listing that follows it.
	beforeList func(kind string) (done bool)
	// afterList, when set, runs once when a List of that kind has its answer and has not given it yet, with no lock held: what it changes
	// is not in the answer.
	afterList map[string]func()
}

// ListTenants names the tenants that hold items of the kind, sorted, in pages: the token is "after:" and the last name of the
// page before, which may be the empty name.
func (f *fakeStore) ListTenants(_ context.Context, req *connect.Request[storev2alpha1.ListTenantsRequest]) (*connect.Response[storev2alpha1.ListTenantsResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failTenants {
		return nil, refusal.New(connect.CodeUnavailable, "engine", "")
	}
	var all []string
	after, paged := strings.CutPrefix(req.Msg.GetPageToken(), "after:")
	for _, it := range f.items {
		if a := it.GetAddress(); a.GetKind() == req.Msg.GetKind() && (!paged || a.GetTenant() > after) {
			all = append(all, a.GetTenant())
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	n := int(req.Msg.GetPageSize())
	if f.tenantPage > 0 {
		n = f.tenantPage
	}
	next := ""
	if n > 0 && len(all) > n {
		all = all[:n]
		next = "after:" + all[n-1]
	}
	return connect.NewResponse(&storev2alpha1.ListTenantsResponse{Tenants: all, NextPageToken: next}), nil
}

// weakListCount is the number of Lists of listKind so far that did not ask for a linearizable read.
func (f *fakeStore) weakListCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.weakLists
}

// listCallCount is the number of List calls of the kind in listKind so far.
func (f *fakeStore) listCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listCalls
}

// absentCount is the number of Gets so far that found no item.
func (f *fakeStore) absentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.absent
}

// itemCallCount is the number of Get, List and Write calls on items so far.
func (f *fakeStore) itemCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.itemCalls
}

func newFakeStore() *fakeStore {
	return &fakeStore{items: map[string]*storev2alpha1.Item{}}
}

func itemKey(a *typev2alpha1.Address) string {
	return a.GetTenant() + "|" + a.GetKind() + "|" + a.GetId()
}

func (f *fakeStore) put(kind, tenant, id string, v proto.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := proto.Marshal(v)
	if err != nil {
		panic(err)
	}
	a := &typev2alpha1.Address{Kind: kind, Tenant: tenant, Id: id}
	f.items[itemKey(a)] = &storev2alpha1.Item{Address: a, Version: 1, Value: b}
}

func (f *fakeStore) Get(_ context.Context, req *connect.Request[storev2alpha1.GetRequest]) (*connect.Response[storev2alpha1.GetResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.itemCalls++
	if f.failKind != "" && req.Msg.GetAddress().GetKind() == f.failKind {
		return nil, refusal.New(connect.CodeUnavailable, "engine", "")
	}
	it, ok := f.items[itemKey(req.Msg.GetAddress())]
	if !ok {
		f.absent++
		return nil, refusal.New(connect.CodeNotFound, "absent", "")
	}
	return connect.NewResponse(&storev2alpha1.GetResponse{Item: it}), nil
}

func (f *fakeStore) GetSignedConfig(context.Context, *connect.Request[storev2alpha1.GetSignedConfigRequest]) (*connect.Response[storev2alpha1.GetSignedConfigResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signedCalls++
	return nil, refusal.New(connect.CodeUnavailable, "engine", "")
}

// signedCallCount is the number of GetSignedConfig calls so far.
func (f *fakeStore) signedCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.signedCalls
}

func (f *fakeStore) List(ctx context.Context, req *connect.Request[storev2alpha1.ListRequest]) (*connect.Response[storev2alpha1.ListResponse], error) {
	res, err := f.list(ctx, req)
	f.mu.Lock()
	after := f.afterList[req.Msg.GetKind()]
	delete(f.afterList, req.Msg.GetKind())
	f.mu.Unlock()
	if after != nil {
		after()
	}
	return res, err
}

func (f *fakeStore) list(_ context.Context, req *connect.Request[storev2alpha1.ListRequest]) (*connect.Response[storev2alpha1.ListResponse], error) {
	f.mu.Lock()
	hook := f.beforeList
	f.mu.Unlock()
	if hook != nil && hook(req.Msg.GetKind()) {
		f.mu.Lock()
		f.beforeList = nil
		f.mu.Unlock()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.itemCalls++
	if f.failKind != "" && req.Msg.GetKind() == f.failKind {
		return nil, refusal.New(connect.CodeUnavailable, "engine", "")
	}
	if f.failListOf != "" && req.Msg.GetTenant() == f.failListOf {
		return nil, refusal.New(connect.CodeUnavailable, "engine", "")
	}
	var all []*storev2alpha1.Item
	for _, it := range f.items {
		a := it.GetAddress()
		if a.GetKind() != req.Msg.GetKind() || a.GetTenant() != req.Msg.GetTenant() {
			continue
		}
		if idx := req.Msg.GetIndex(); idx != "" {
			match := false
			for _, e := range it.GetIndexes() {
				if e.GetName() == idx && string(e.GetValue()) == string(req.Msg.GetIndexValue()) {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		all = append(all, it)
	}
	slices.SortFunc(all, func(a, b *storev2alpha1.Item) int {
		return strings.Compare(a.GetAddress().GetId(), b.GetAddress().GetId())
	})
	if req.Msg.GetKind() == f.listKind {
		f.listCalls++
		if req.Msg.GetConsistency() != storev2alpha1.Consistency_LINEARIZABLE {
			f.weakLists++
		} else if f.refuseLinearizable {
			return nil, refusal.New(connect.CodeUnavailable, "engine", "")
		}
		if f.failListAt > 0 && f.listCalls == f.failListAt {
			return nil, refusal.New(connect.CodeUnavailable, "engine", "")
		}
	}
	// Pages, as store@ makes them: sorted by id, the token is the last id of the page before.
	next := ""
	if after := req.Msg.GetPageToken(); after != "" {
		i := slices.IndexFunc(all, func(it *storev2alpha1.Item) bool { return it.GetAddress().GetId() > after })
		if i < 0 {
			all = nil
		} else {
			all = all[i:]
		}
	}
	if n := int(req.Msg.GetPageSize()); n > 0 && len(all) > n {
		all = all[:n]
		next = all[n-1].GetAddress().GetId()
	}
	if f.endless && next == "" {
		next = "more"
	}
	return connect.NewResponse(&storev2alpha1.ListResponse{Items: all, NextPageToken: next}), nil
}

func (f *fakeStore) Write(_ context.Context, req *connect.Request[storev2alpha1.WriteRequest]) (*connect.Response[storev2alpha1.WriteResponse], error) {
	f.mu.Lock()
	hook := f.beforeWrite
	f.mu.Unlock()
	if ops := req.Msg.GetOperations(); hook != nil && len(ops) > 0 && hook(ops[0].GetAddress().GetTenant()) {
		f.mu.Lock()
		f.beforeWrite = nil
		f.mu.Unlock()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.itemCalls++
	if f.failWrites {
		return nil, refusal.New(connect.CodeUnavailable, "engine", "")
	}
	if f.writesLeft > 0 {
		f.writesLeft--
		if f.writesLeft == 0 {
			f.failWrites = true
		}
	}
	seen := map[string]bool{}
	for _, op := range req.Msg.GetOperations() { // all or none: check first
		k := itemKey(op.GetAddress())
		if op.GetVerb() == storev2alpha1.Verb_CREATE && (f.items[k] != nil || seen[k]) {
			return nil, refusal.New(connect.CodeAlreadyExists, "taken", "")
		}
		if op.GetVerb() == storev2alpha1.Verb_UPDATE {
			// As store@ answers: an item that is not there has no version that matches.
			if f.items[k].GetVersion() != op.GetIfVersion() {
				return nil, refusal.New(connect.CodeAborted, "version", "")
			}
		}
		if op.GetVerb() == storev2alpha1.Verb_DELETE {
			if f.items[k] == nil {
				return nil, refusal.New(connect.CodeNotFound, "absent", "")
			}
			if f.items[k].GetVersion() != op.GetIfVersion() {
				return nil, refusal.New(connect.CodeAborted, "version", "")
			}
		}
		seen[k] = true
	}
	var out []*storev2alpha1.Item
	for _, op := range req.Msg.GetOperations() {
		k := itemKey(op.GetAddress())
		if op.GetVerb() == storev2alpha1.Verb_DELETE {
			delete(f.items, k)
			continue
		}
		cur := f.items[k]
		it := &storev2alpha1.Item{Address: op.GetAddress(), Version: cur.GetVersion() + 1, Value: op.GetValue(), Indexes: op.GetIndexes()}
		f.items[k] = it
		out = append(out, it)
		if isWrap(it) && op.GetVerb() == storev2alpha1.Verb_CREATE {
			f.wrapWrites++
		}
	}
	return connect.NewResponse(&storev2alpha1.WriteResponse{Items: out}), nil
}

func (f *fakeStore) wrapCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, it := range f.items {
		if isWrap(it) {
			n++
		}
	}
	return n
}

// eraseWraps deletes every wrap of the tenant, as a tenant's exit does, and returns how many there were.
func (f *fakeStore) eraseWraps(tenant string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k, it := range f.items {
		if it.GetAddress().GetKind() == "data-key-wrap" && it.GetAddress().GetTenant() == tenant {
			delete(f.items, k)
			n++
		}
	}
	return n
}

func (f *fakeStore) wrapWriteCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.wrapWrites
}

// fakeDriver is a key-store driver that holds software keys in memory, one per purpose.
type fakeDriver struct {
	keyv1alpha1connect.UnimplementedKeyStoreServiceHandler
	store string
	mu    sync.Mutex
	keys  map[string]*ecdsa.PrivateKey
	// rsaKeys holds the RSA-2048 key of the RS256 purpose, made with crypto/rsa as the software driver makes it, and signed
	// with PKCS#1 v1.5 over SHA-256.
	rsaKeys map[string]*rsa.PrivateKey
	ecdhs   atomic.Int64
	// ecdhHold is how long an ECDH takes, in nanoseconds: a card is slow, and a burst of opens overlaps in it.
	ecdhHold atomic.Int64
	signs    atomic.Int64
	// wrongCurve makes Ensure answer a P-384 key for an ES256 request, as a driver that does not enforce the pairing would.
	wrongCurve bool
	// rsBusy makes the RS256 Sign refuse as the card driver does when it admits no more RSA signatures: resource_exhausted, busy.
	rsBusy atomic.Bool
	// badSignature makes Sign return a signature over the wrong digest.
	badSignature bool
	// now stamps the keys it makes, as a store reports their age; nil is time.Now.
	now  func() time.Time
	made map[string]time.Time
	// The PIN of a card driver (pinrelease_test.go): locked is a driver that holds no PIN, cardPIN is the PIN its card
	// takes, held the PIN it holds once unlocked. A locked driver signs with the pin-release key only.
	locked   bool
	cardPIN  string
	held     []byte
	oneTime  *ecdh.PrivateKey
	oneText  []byte // the request text Begin wrote, for the one-time key
	node     string // the node and boundary Begin writes into the request text
	boundary string
	// refuseCheck makes Seal and Finish refuse with this reason of the card driver's own check, as a
	// driver whose verification disagrees with key@'s does.
	refuseCheck string
	finishCalls atomic.Int64
	sealCalls   atomic.Int64
	verifyCalls atomic.Int64 // VerifyAttestation
	pinTries    atomic.Int64
	// attestLie makes the attestation of the pin-release key state PIN once.
	attestLie bool
}

func newFakeDriver(storeName string) *fakeDriver {
	return &fakeDriver{store: storeName, keys: map[string]*ecdsa.PrivateKey{}, rsaKeys: map[string]*rsa.PrivateKey{}}
}

// wrappingSPKI makes the wrapping key if there is none and returns its public key.
func (d *fakeDriver) wrappingSPKI() []byte {
	res, err := d.Ensure(context.Background(), connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "wrapping", Algorithm: "ECDH-P384"}))
	if err != nil {
		panic(err)
	}
	return res.Msg.GetSpkiDer()
}

// wrappingID is the RFC 7638 thumbprint of the wrapping key: the id of its certificate and its pair file.
func (d *fakeDriver) wrappingID() string {
	id, err := spkiThumbprint(d.wrappingSPKI())
	if err != nil {
		panic(err)
	}
	return id
}

func (d *fakeDriver) Capabilities(context.Context, *connect.Request[keyv1alpha1.CapabilitiesRequest]) (*connect.Response[keyv1alpha1.CapabilitiesResponse], error) {
	// Both drivers declare RS256: the card holds the RSA key of the RS256 purpose in slot 88.
	algs := []string{"ES384", "ES256", "RS256", "ECDH-P384"}
	return connect.NewResponse(&keyv1alpha1.CapabilitiesResponse{Store: d.store, Attests: d.store == "yubikey-piv", Algorithms: algs}), nil
}

func (d *fakeDriver) Ensure(_ context.Context, req *connect.Request[keyv1alpha1.EnsureRequest]) (*connect.Response[keyv1alpha1.EnsureResponse], error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.Msg.GetAlgorithm() == "RS256" {
		rk, ok := d.rsaKeys[req.Msg.GetPurpose()]
		if !ok {
			var err error
			if rk, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
				return nil, err
			}
			d.rsaKeys[req.Msg.GetPurpose()] = rk
		}
		der, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&keyv1alpha1.EnsureResponse{SpkiDer: der, Created: !ok}), nil
	}
	k, ok := d.keys[req.Msg.GetPurpose()]
	if !ok {
		var err error
		curve := elliptic.P384()
		if req.Msg.GetAlgorithm() == "ES256" && !d.wrongCurve {
			curve = elliptic.P256()
		}
		if k, err = ecdsa.GenerateKey(curve, rand.Reader); err != nil {
			return nil, err
		}
		d.keys[req.Msg.GetPurpose()] = k
		if d.made == nil {
			d.made = map[string]time.Time{}
		}
		at := time.Now()
		if d.now != nil {
			at = d.now()
		}
		d.made[req.Msg.GetPurpose()] = at
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	res := &keyv1alpha1.EnsureResponse{SpkiDer: der, Created: !ok, CreatedAt: timestamppb.New(d.made[req.Msg.GetPurpose()])}
	return connect.NewResponse(res), nil
}

func (d *fakeDriver) PublicKey(_ context.Context, req *connect.Request[keyv1alpha1.PublicKeyRequest]) (*connect.Response[keyv1alpha1.PublicKeyResponse], error) {
	if rk := d.rsaKey(req.Msg.GetPurpose()); rk != nil {
		der, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&keyv1alpha1.PublicKeyResponse{SpkiDer: der}), nil
	}
	k, err := d.key(req.Msg.GetPurpose())
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keyv1alpha1.PublicKeyResponse{SpkiDer: der}), nil
}

// rsaKey is the RSA key of the purpose, or nil.
func (d *fakeDriver) rsaKey(purpose string) *rsa.PrivateKey {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rsaKeys[purpose]
}

func (d *fakeDriver) key(purpose string) (*ecdsa.PrivateKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k, ok := d.keys[purpose]
	if !ok {
		return nil, refusal.New(connect.CodeNotFound, "absent", "")
	}
	return k, nil
}

func (d *fakeDriver) Sign(_ context.Context, req *connect.Request[keyv1alpha1.SignRequest]) (*connect.Response[keyv1alpha1.SignResponse], error) {
	// As the card driver: the pin-release key signs only the texts the driver writes (BeginPinRelease, SealPin).
	if req.Msg.GetPurpose() == "pin-release" {
		return nil, refusal.New(connect.CodeInvalidArgument, "purpose", "purpose")
	}
	if d.isLocked() {
		return nil, refusal.New(connect.CodeFailedPrecondition, "locked", "")
	}
	if rk := d.rsaKey(req.Msg.GetPurpose()); rk != nil {
		if d.rsBusy.Load() {
			return nil, refusal.New(connect.CodeResourceExhausted, "busy", "")
		}
		d.signs.Add(1)
		digest := req.Msg.GetDigest()
		if len(digest) != sha256.Size || req.Msg.GetAlgorithm() != "RS256" {
			return nil, refusal.New(connect.CodeInvalidArgument, "digest", "digest")
		}
		if d.badSignature {
			digest = make([]byte, len(digest))
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&keyv1alpha1.SignResponse{SignatureDer: sig}), nil
	}
	k, err := d.key(req.Msg.GetPurpose())
	if err != nil {
		return nil, err
	}
	d.signs.Add(1)
	digest := req.Msg.GetDigest()
	if d.badSignature {
		digest = make([]byte, len(digest))
	}
	sig, err := ecdsa.SignASN1(rand.Reader, k, digest)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keyv1alpha1.SignResponse{SignatureDer: sig}), nil
}

func (d *fakeDriver) Ecdh(_ context.Context, req *connect.Request[keyv1alpha1.EcdhRequest]) (*connect.Response[keyv1alpha1.EcdhResponse], error) {
	if d.isLocked() {
		return nil, refusal.New(connect.CodeFailedPrecondition, "locked", "")
	}
	k, err := d.key(req.Msg.GetPurpose())
	if err != nil {
		return nil, err
	}
	d.ecdhs.Add(1)
	time.Sleep(time.Duration(d.ecdhHold.Load()))
	peer, err := ecdh.P384().NewPublicKey(req.Msg.GetPeerPublic())
	if err != nil {
		return nil, refusal.New(connect.CodeInvalidArgument, "schema", "peer_public")
	}
	ek, err := k.ECDH()
	if err != nil {
		return nil, err
	}
	secret, err := ek.ECDH(peer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keyv1alpha1.EcdhResponse{SharedSecret: secret}), nil
}

// recorder is an Auditor that keeps the events; failing makes every emit an error.
type recorder struct {
	mu      sync.Mutex
	events  []Event
	corr    []string // the correlation id of the context of each Emit
	failing bool
	step    func(name string) // called before a Prepare and before a Send, when it is set
	// refuseID is a message id that is too old for a record of now.
	refuseID string
}

func (r *recorder) at(name string) {
	if r.step != nil {
		r.step(name)
	}
}

// fail makes the transport refuse, or take again, what comes.
func (r *recorder) fail(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failing = on
}

func (r *recorder) Emit(ctx context.Context, ev Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	r.corr = append(r.corr, rpc.CorrelationID(ctx))
	if r.failing {
		return errors.New("transport down")
	}
	return nil
}

// prepared is the events behind the messages that Prepare made, by their bytes: a key@ that starts again sends what an earlier one kept.
var (
	prepared   sync.Map
	preparedID atomic.Int64
)

// Prepare makes a message of the event. An event that was prepared under an id keeps it, as in the library.
func (r *recorder) Prepare(_ context.Context, ev Event) (string, []byte, error) {
	r.at("prepare")
	if ev.MessageID != "" && ev.MessageID == r.refuseID {
		return "", nil, errors.New("the id is too old")
	}
	if ev.MessageID == "" {
		ev.MessageID = fmt.Sprintf("fact-%d", preparedID.Add(1))
	}
	// The record has what key@ reads back from a record of the library before it sends it.
	status := audit.StatusSuccess
	if ev.Failure {
		status = audit.StatusFailure
	}
	record, err := json.Marshal(map[string]any{
		"metadata":  map[string]any{"uid": ev.MessageID, "event_code": ev.Action},
		"status_id": status,
		"unmapped":  map[string]any{"sluis": ev.Fields},
	})
	if err != nil {
		return "", nil, err
	}
	prepared.Store(string(record), ev)
	return ev.MessageID, record, nil
}

// Send keeps the event of a message that arrives; one that the transport does not take is not kept.
func (r *recorder) Send(ctx context.Context, id string, record []byte) error {
	r.at("send")
	r.mu.Lock()
	defer r.mu.Unlock()
	ev, ok := prepared.Load(string(record))
	if !ok || ev.(Event).MessageID != id {
		return errors.New("not a message of this id")
	}
	if r.failing {
		return errors.New("transport down")
	}
	r.events = append(r.events, ev.(Event))
	r.corr = append(r.corr, rpc.CorrelationID(ctx))
	return nil
}

func (r *recorder) all() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

// correlationOf is the correlation ids that the events of an action were emitted under.
func (r *recorder) correlationOf(action string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for i, e := range r.events {
		if e.Action == action {
			out = append(out, r.corr[i])
		}
	}
	return out
}

func (r *recorder) count(action string) int {
	n := 0
	for _, e := range r.all() {
		if e.Action == action {
			n++
		}
	}
	return n
}

// testEnv is one boundary of the tests: one fake store, and any number of key@ nodes on it.
type testEnv struct {
	t     *testing.T
	clock *clock
	store *fakeStore
	sock  string // the store's socket

	// The config directory every node reads: the delivery path of the boundary's configuration. The documents in it are plain;
	// a test that changes the source writes here, as the delivery does.
	configDir string
	plan      *configv2alpha1.KeyPlan
	boundary  *configv2alpha1.Boundary
}

// defaultPlan is the KeyPlan of tonight.
func defaultPlan() *configv2alpha1.KeyPlan {
	return &configv2alpha1.KeyPlan{
		CacheTtl: durationpb.New(15 * time.Minute),
		Purposes: []*configv2alpha1.KeyPurposePlan{
			{Purpose: "wrapping", Algorithm: "ECDH-P384", Slot: "9d"},
			{Purpose: "token-signing", Algorithm: "ES384", Slot: "9a"},
			{Purpose: "audit-log", Algorithm: "ES256", Slot: "84"},
			{Purpose: "data", Algorithm: "AES-256-GCM"},
		},
	}
}

func newTestEnv(t *testing.T, environment string) *testEnv {
	t.Helper()
	e := &testEnv{t: t, clock: newClock(), store: newFakeStore()}
	e.configDir = shortDir(t)
	e.putBoundary(&configv2alpha1.Boundary{Name: testBoundary, Kind: "environment", Level: "L2", Environment: environment,
		Issuer: "https://sluis.example.test", DefaultTenant: "acme"})
	e.putPlan(defaultPlan())
	e.sock = filepath.Join(shortDir(t), "st.sock")
	path, h := storev2alpha1connect.NewStoreServiceHandler(e.store)
	serveFake(t, e.sock, path, h)
	return e
}

// putPlan publishes a KeyPlan as the delivery would: the plain document, in the place of the one before.
func (e *testEnv) putPlan(plan *configv2alpha1.KeyPlan) {
	e.t.Helper()
	e.plan = plan
	e.putSource(planFile, planPayload(e.t, plan))
}

// putBoundary publishes a Boundary as the delivery would: the plain document, in the place of the one before.
func (e *testEnv) putBoundary(b *configv2alpha1.Boundary) {
	e.t.Helper()
	e.boundary = b
	e.putSource(boundaryFile, boundaryPayload(e.t, b))
}

// putSource replaces a document of the config directory, whatever it holds.
func (e *testEnv) putSource(name string, doc []byte) {
	e.t.Helper()
	writeSource(e.t, e.configDir, name, doc)
}

// source is the document of the config directory now, or nil.
func (e *testEnv) source(name string) []byte {
	e.t.Helper()
	return readSourceFile(e.t, e.configDir, name)
}

// dropSource removes a document from the config directory, as a delivery that no longer carries it.
func (e *testEnv) dropSource(name string) {
	e.t.Helper()
	if err := os.Remove(filepath.Join(e.configDir, name)); err != nil {
		e.t.Fatal(err)
	}
}

// listNodes adds the pairs of nodes to the KeyPlan, as a reviewed commit would.
func (e *testEnv) listNodes(pairs ...*wrap.PairPublic) {
	e.t.Helper()
	knownMakers(pairs...)
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	for _, p := range pairs {
		if !slices.Contains(plan.Recipients, p.Label()) {
			plan.Recipients = append(plan.Recipients, p.Label())
			plan.NodeKeys = append(plan.NodeKeys, p.Bytes())
		}
	}
	e.putPlan(plan)
}

// listRecovery adds the pairs of backup recovery keys to the KeyPlan. Nothing is written to the store.
func (e *testEnv) listRecovery(pairs ...*wrap.PairPrivate) {
	e.t.Helper()
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	for _, p := range pairs {
		plan.Recipients = append(plan.Recipients, p.Public().Label())
		plan.RecoveryKeys = append(plan.RecoveryKeys, p.Public().Bytes())
	}
	e.putPlan(plan)
}

// pairIn is the pair of the wrapping key in a state directory. It makes the file when there is none, as the first start of
// a node does, so that a test can list a node before it starts.
func (e *testEnv) pairIn(stateDir string, wrappingSPKI []byte) *wrap.PairPublic {
	e.t.Helper()
	point, err := wrappingPoint(wrappingSPKI)
	if err != nil {
		e.t.Fatal(err)
	}
	thumb, err := spkiThumbprint(wrappingSPKI)
	if err != nil {
		e.t.Fatal(err)
	}
	noAgree := func(context.Context, *ecdh.PublicKey) ([]byte, error) { return nil, errors.New("not in this test") }
	if err := makePair(stateDir, thumb, point, noAgree); err != nil {
		e.t.Fatal(err)
	}
	p, err := readPair(stateDir, thumb, point, noAgree, os.Getuid())
	if err != nil {
		e.t.Fatal(err)
	}
	return p.Public()
}

// pair is the public pair of the node, started or not.
func (n *node) pair() *wrap.PairPublic {
	n.e.t.Helper()
	return n.e.pairIn(n.srv.cfg.StateDir, n.driver.wrappingSPKI())
}

// node is one key@ with its driver, its auditor and its sockets.
type node struct {
	e      *testEnv
	srv    *Server
	driver *fakeDriver
	audit  *recorder // nil when the node has another Auditor
	runDir string
	who    *resolver
	cancel context.CancelFunc
	done   chan error
	// unsynced says that the kernel does not hold the clock of this node to be synchronised.
	unsynced *atomic.Bool
}

// nodeOpts are the options of a node.
type nodeOpts struct {
	name      string // the recipient label base
	driver    *fakeDriver
	audit     Auditor
	transport string // the emit socket, for the check command
	// unlisted leaves the node's pair out of the KeyPlan, as a node is until a commit lists it.
	unlisted bool
	// stateDir is key@'s durable state; empty makes a new one, as a node with a new disk has.
	stateDir string
	// rewrapEvery is the period of the rewrap pass; 0 is an hour, which no test waits for.
	rewrapEvery time.Duration
	// reloadEvery is the period of the reload of the key revocation declaration; 0 is an hour, which no test waits for.
	reloadEvery time.Duration
	// refusalWindow is the window of the rate limit of refusals at the guard; 0 is the transport's default, a minute.
	refusalWindow time.Duration
	// refusalBurst is the burst of that limit; 0 is a million, so that a test that counts the facts of its refusals sees
	// every one. The flood tests say 10, the default.
	refusalBurst int
	// refusalHourly is the hourly cap of a caller and reason; 0 is a million, as for the burst; a negative value is the limiter's default.
	refusalHourly int
	// refusalTotal is the total of an hour over all keys; 0 is a million. A negative value is the default of the limiter.
	refusalTotal int
	// real runs key@ against the real software key driver (realdriver_test.go) instead of the fake: the node's driver
	// field stays a fake that nothing calls, so a test that counts the driver's signatures uses the fake.
	real *realDriver
	// rewrapGap and rewrapOpens are Config.RewrapOpenGap and RewrapOpens; a zero gap is no wait, zero opens the default.
	rewrapGap   time.Duration
	rewrapOpens int
}

// newNode makes a key@ for the node, with its run directory and driver, but does not start it.
func (e *testEnv) newNode(o nodeOpts) *node {
	e.t.Helper()
	if o.name == "" {
		o.name = "node-1"
	}
	if o.driver == nil {
		o.driver = newFakeDriver("software")
	}
	if o.driver.now == nil {
		o.driver.now = e.clock.now // the keys are made at the time of the test's clock
	}
	if o.audit == nil {
		o.audit = &recorder{}
	}
	rec, _ := o.audit.(*recorder)
	if o.stateDir == "" {
		o.stateDir = shortDir(e.t)
	}
	if !o.unlisted {
		if o.real != nil {
			e.listNodes(e.pairIn(o.stateDir, o.real.ensure(e.t, "wrapping", "ECDH-P384")))
		} else {
			e.listNodes(e.pairIn(o.stateDir, o.driver.wrappingSPKI()))
		}
	}
	runDir := shortDir(e.t)
	for _, c := range registry.CallersOf("key") {
		if err := os.Mkdir(filepath.Join(runDir, c), 0o750); err != nil {
			e.t.Fatal(err)
		}
	}
	dsock := filepath.Join(shortDir(e.t), "d.sock")
	if o.real != nil {
		dsock = o.real.socket
	} else {
		dpath, dh := keyv1alpha1connect.NewKeyStoreServiceHandler(o.driver)
		serveFake(e.t, dsock, dpath, dh)
		// A card driver serves the PIN release on a socket of its own beside it; the software driver has none.
		if o.driver.store == "yubikey-piv" {
			rpath, rh := pinreleasev1alpha1connect.NewPinReleaseServiceHandler(o.driver)
			serveFake(e.t, spin.ReleaseSocket(dsock), rpath, rh)
		}
	}

	if o.refusalBurst == 0 {
		o.refusalBurst = 1 << 20
	}
	if o.refusalHourly == 0 {
		o.refusalHourly = 1 << 20
	} else if o.refusalHourly < 0 {
		o.refusalHourly = 0 // the limiter's own default
	}
	if o.refusalTotal == 0 {
		o.refusalTotal = 1 << 20
	} else if o.refusalTotal < 0 {
		o.refusalTotal = 0
	}
	if o.rewrapEvery == 0 {
		o.rewrapEvery = time.Hour
	}
	if o.reloadEvery == 0 {
		o.reloadEvery = time.Hour
	}
	// The clock of a node is synchronised unless a test says otherwise.
	unsynced := &atomic.Bool{}
	srv, err := New(Config{
		Clock: func() kernelclock.Observation {
			return kernelclock.Observation{Observed: true, Synced: !unsynced.Load()}
		},
		ReloadEvery: o.reloadEvery,
		Boundary:    testBoundary, RunDir: runDir, StoreSocket: e.sock, DriverSocket: dsock, Node: o.name,
		ConfigDir: e.configDir, StateDir: o.stateDir, Auditor: o.audit, Now: e.clock.now, RefusalBurst: o.refusalBurst, RefusalHourly: o.refusalHourly, RefusalTotal: o.refusalTotal, RefusalWindow: o.refusalWindow, RewrapEvery: o.rewrapEvery, TransportSocket: o.transport,
		// No wait between the keys a pass opens, unless a test asks for one.
		RewrapOpenGap: cmp.Or(o.rewrapGap, -1), RewrapOpens: o.rewrapOpens,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	n := &node{e: e, srv: srv, driver: o.driver, audit: rec, runDir: runDir, who: &resolver{}, unsynced: unsynced}
	n.who.set("policy")
	srv.serverConfig = func(c rpc.ServerConfig) rpc.ServerConfig {
		return rpc.WithNameResolver(c, n.who.resolve)
	}
	// The admin socket serves root; the tests run as another user, which stands for root here.
	srv.adminAllow = func(uid uint32) bool { return int(uid) == os.Getuid() }
	return n
}

// start initialises the node and serves its sockets until the test ends.
func (n *node) start() {
	n.e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	if err := n.srv.Init(ctx); err != nil {
		cancel()
		n.e.t.Fatalf("Init: %v", err)
	}
	knownMakers(n.srv.pair.Public())
	n.cancel = cancel
	n.done = make(chan error, 1)
	go func() { n.done <- n.srv.Serve(ctx) }()
	for _, c := range registry.CallersOf("key") {
		waitSocket(n.e.t, filepath.Join(n.runDir, c, socketName))
	}
	waitSocket(n.e.t, filepath.Join(n.runDir, adminSocketName))
	n.e.t.Cleanup(n.stop)
}

func (n *node) stop() {
	if n.cancel == nil {
		return
	}
	n.cancel()
	n.cancel = nil
	if err := <-n.done; err != nil {
		n.e.t.Errorf("Serve: %v", err)
	}
}

// startedNode is newNode and start.
func (e *testEnv) startedNode(o nodeOpts) *node {
	e.t.Helper()
	n := e.newNode(o)
	n.start()
	return n
}

// as returns a client that reaches the socket of `socketOf` as the actor `who`. The identity is read once per
// connection, so every call gets a client of its own.
func (n *node) as(who, socketOf string) keyv2alpha1connect.KeyServiceClient {
	n.who.set(who)
	hc, url := rpc.Dial(filepath.Join(n.runDir, socketOf, socketName))
	return keyv2alpha1connect.NewKeyServiceClient(hc, url, rpc.ClientOptions()...)
}

// client is the client of an actor on its own socket.
func (n *node) client(actor string) keyv2alpha1connect.KeyServiceClient { return n.as(actor, actor) }

// grant has policy seal a grant and returns it sealed.
func (n *node) grant(holder string, tenants, ops []string, life time.Duration) []byte {
	n.e.t.Helper()
	g := grantProto(holder, tenants, n.e.clock.now(), life)
	g.KeyOps = ops
	res, err := n.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
	if err != nil {
		n.e.t.Fatalf("SealGrant: %v", err)
	}
	return res.Msg.GetSealedGrant()
}

// storeGrant has policy seal a grant for KV stores and returns it sealed.
func (n *node) storeGrant(holder string, stores, ops []string, life time.Duration) []byte {
	n.e.t.Helper()
	g := grantProto(holder, nil, n.e.clock.now(), life)
	g.Stores, g.KeyOps = stores, ops
	res, err := n.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
	if err != nil {
		n.e.t.Fatalf("SealGrant for the KV stores %v: %v", stores, err)
	}
	return res.Msg.GetSealedGrant()
}

// programGrant has policy seal a grant for keys of programs and returns it sealed.
func (n *node) programGrant(holder string, keys, ops []string, life time.Duration) []byte {
	n.e.t.Helper()
	g := grantProto(holder, nil, n.e.clock.now(), life)
	g.ProgramKeys, g.KeyOps = keys, ops
	res, err := n.client("policy").SealGrant(context.Background(), connect.NewRequest(&keyv2alpha1.SealGrantRequest{Grant: g}))
	if err != nil {
		n.e.t.Fatalf("SealGrant for the keys %v: %v", keys, err)
	}
	return res.Msg.GetSealedGrant()
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 2*n)
	for _, c := range b {
		out = append(out, hexd[c>>4], hexd[c&15])
	}
	return string(out)
}

func addr(kind, tenant, id string) *typev2alpha1.Address {
	return &typev2alpha1.Address{Kind: kind, Tenant: tenant, Id: id}
}

// wantRefusal checks the code and the reason of an error.
func wantRefusal(t *testing.T, err error, code connect.Code, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %v/%s", code, reason)
	}
	got, _ := refusal.Reason(err)
	if connect.CodeOf(err) != code || got != reason {
		t.Fatalf("error = %v/%s (%v), want %v/%s", connect.CodeOf(err), got, err, code, reason)
	}
}

// sealAt seals with an explicit generation, as an older key@ would have.
func sealAt(key []byte, generation uint32, purpose, boundary, tenant, kind, id string, pt []byte) ([]byte, error) {
	code, _ := envelope.Code(purpose)
	return envelope.Seal(key, code, generation, envelope.Address{Boundary: boundary, Tenant: tenant, Kind: kind, ID: id}, pt)
}

// grantProto is a grant for the holder, valid from `issued` for `life`.
func grantProto(holder string, tenants []string, issued time.Time, life time.Duration) *typev2alpha1.Grant {
	return &typev2alpha1.Grant{
		Boundary: testBoundary, Tenants: tenants, Holder: holder, KeyOps: []string{"seal", "open"},
		IssuedAt: timestamppb.New(issued), ExpiresAt: timestamppb.New(issued.Add(life)),
		DecisionId: "0192f4a0-0000-7000-8000-" + randHex(6), Action: "token.issue",
	}
}

func fmtAny(v any) string { return fmt.Sprint(v) }
