//go:build sluis_test

package mintd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"atoom.id/common/refusal"
	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	integrationv2alpha1 "sluis.id/gen/go/sluis/integration/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	storev2alpha1 "sluis.id/gen/go/sluis/store/v2alpha1"
	"sluis.id/gen/go/sluis/store/v2alpha1/storev2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/audit"
	"sluis.id/kits/go/registry"
	"sluis.id/kits/go/version"
)

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testParent  = "abcdefabcdefabcdefabcdefabcdefab"
)

var (
	testSecret = strings.Repeat("0123456789abcdef", 4)
	testNow    = time.Unix(1_800_000_020, 0)
	testIssued = time.Unix(1_800_000_000, 0)
)

// deps are the dependencies of the adapter, in memory: store@, key@ and the audit transport.
type deps struct {
	storev2alpha1connect.StoreServiceClient
	keyv2alpha1connect.KeyServiceClient
	transportv1alpha1connect.TransportServiceClient

	items             map[string]proto.Message
	storeErr, openErr error
	grant             *typev2alpha1.Grant
	emitErr           error
	records           []string
}

func (d *deps) Get(_ context.Context, r *connect.Request[storev2alpha1.GetRequest]) (*connect.Response[storev2alpha1.GetResponse], error) {
	if d.storeErr != nil {
		return nil, d.storeErr
	}
	a := r.Msg.GetAddress()
	m, ok := d.items[a.GetKind()+"/"+a.GetId()]
	if !ok {
		return nil, refusal.New(connect.CodeNotFound, "absent", "address")
	}
	b, err := proto.Marshal(m)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&storev2alpha1.GetResponse{Item: &storev2alpha1.Item{Address: a, Version: 1, Value: b}}), nil
}

func (d *deps) OpenGrant(context.Context, *connect.Request[keyv2alpha1.OpenGrantRequest]) (*connect.Response[keyv2alpha1.OpenGrantResponse], error) {
	if d.openErr != nil {
		return nil, d.openErr
	}
	return connect.NewResponse(&keyv2alpha1.OpenGrantResponse{Grant: d.grant}), nil
}

func (d *deps) Emit(_ context.Context, r *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	if d.emitErr != nil {
		return nil, d.emitErr
	}
	d.records = append(d.records, string(r.Msg.GetMessage().GetPayload())+protojson.Format(r.Msg.GetMessage()))
	return connect.NewResponse(&transportv1alpha1.EmitResponse{}), nil
}

// newEnv is an adapter with one target, its parent key and a grant that fits it.
func newEnv(t *testing.T) (*Service, *deps) {
	t.Helper()
	d := &deps{
		items: map[string]proto.Message{
			"installation-minter-target/build-cache": &configv2alpha1.InstallationMinterTarget{
				R2: &configv2alpha1.R2Target{
					Account: testAccount, Jurisdiction: "eu", Bucket: "build-cache", Prefixes: []string{"linux/", "a&b/"},
					Access: "read-write", Parent: "runners",
				},
			},
			"minter-secret/runners": &configv2alpha1.MinterSecret{
				Parent: "runners", Secret: []byte(`{"access_key_id":"` + testParent + `","secret_access_key":"` + testSecret + `"}` + "\n"),
			},
		},
		grant: &typev2alpha1.Grant{
			Boundary: "dev", Holder: Actor, Action: policyMint, MintTarget: "build-cache", DecisionId: "dec-1",
			IssuedAt: timestamppb.New(testIssued), ExpiresAt: timestamppb.New(testIssued.Add(time.Minute)),
		},
	}
	cfg, err := NewConfig(d)
	if err != nil {
		t.Fatal(err)
	}
	em, err := audit.New(audit.Config{Actor: Actor, Boundary: "dev", Release: version.Version, Transport: d, Keys: d})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Boundary: "dev", Config: cfg, Keys: d, Audit: em, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

func ask(s *Service) (*integrationv2alpha1.MintResponse, error) {
	res, err := s.Mint(context.Background(), connect.NewRequest(&integrationv2alpha1.MintRequest{SealedGrant: []byte("sealed"), Target: "build-cache"}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (d *deps) target() *configv2alpha1.InstallationMinterTarget {
	return d.items["installation-minter-target/build-cache"].(*configv2alpha1.InstallationMinterTarget)
}

func (d *deps) r2() *configv2alpha1.R2Target {
	return d.target().GetR2()
}

// The wanted key was calculated by another program (Python's hmac, json and base64) from the format on Cloudflare's page.
func TestAKeyIsSignedAsCloudflareDescribes(t *testing.T) {
	s, d := newEnv(t)
	k, err := ask(s)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "0744a02481a47f3c450d4e84369c8efc2db46f5b446a22257d61530c978749aa"
	const session = "and0L2V5SmhiR2NpT2lKSVV6STFOaUlzSW5SNWNDSTZJa3BYVkNKOS5leUppZFdOclpYUWlPaUppZFdsc1pDMWpZV05vWlNJc0luTmpiM0JsSWpvaWIySnFaV04wTFhKbFlXUXRkM0pwZEdVaUxDSndZWFJvY3lJNmV5SndjbVZtYVhoUVlYUm9jeUk2V3lKc2FXNTFlQzhpTENKaFhIVXdNREkyWWk4aVhYMHNJbk4xWWlJNklqQXhNak0wTlRZM09EbGhZbU5rWldZd01USXpORFUyTnpnNVlXSmpaR1ZtSWl3aWFYTnpJam9pWVdKalpHVm1ZV0pqWkdWbVlXSmpaR1ZtWVdKalpHVm1ZV0pqWkdWbVlXSWlMQ0poZFdRaU9pSXdNVEl6TkRVMk56ZzVZV0pqWkdWbU1ERXlNelExTmpjNE9XRmlZMlJsWmk1bGRTNXlNaTVqYkc5MVpHWnNZWEpsYzNSdmNtRm5aUzVqYjIwaUxDSnBZWFFpT2pFNE1EQXdNREF3TURBc0ltVjRjQ0k2TVRnd01EQXdNell3TUgwLndOMmVnZkFvN1JZWUQwYzQ4aXctM3I1TEtlNTNCTTBOT3loazQwbnM1bWs="
	if k.GetAccessKeyId() != testParent || k.GetSecretAccessKey() != secret || k.GetSessionToken() != session {
		t.Errorf("key = %v", k)
	}
	if got := k.GetExpiresAt().AsTime(); !got.Equal(testIssued.Add(time.Hour)) {
		t.Errorf("expires at %v", got)
	}
	if len(d.records) != 1 {
		t.Fatalf("%d records", len(d.records))
	}
	for _, want := range []string{"cloudflare.key", "dec-1", "build-cache", "runners", "1800003600", testAccount, "linux/", "a&b/", `"jurisdiction":"eu"`} {
		if !strings.Contains(d.records[0], want) {
			t.Errorf("the record has no %q", want)
		}
	}
	for _, never := range []string{testSecret, testParent, secret, session} {
		if strings.Contains(d.records[0], never) {
			t.Error("the record holds a part of a key")
		}
	}
}

// verifies: REQ-EXCH-046
// A grant that is used twice gives one key: the key begins when policy decided. So nothing is won by using it again.
func TestAGrantUsedTwiceGivesTheSameKey(t *testing.T) {
	s, _ := newEnv(t)
	a, err := ask(s)
	if err != nil {
		t.Fatal(err)
	}
	s.opts.Now = func() time.Time { return testNow.Add(20 * time.Second) }
	b, err := ask(s)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(a, b) {
		t.Errorf("two keys: %v and %v", a, b)
	}
}

func TestTheKeyHasWhatTheTargetSays(t *testing.T) {
	r := &configv2alpha1.R2Target{Account: testAccount, Bucket: "b-1", Access: "read"}
	if got, want := host(r), testAccount+".r2.cloudflarestorage.com"; got != want {
		t.Errorf("host = %s, want %s", got, want)
	}
	read, err := sign(parentKey{testParent, testSecret}, r, testIssued, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r.Access = "read-write"
	write, err := sign(parentKey{testParent, testSecret}, r, testIssued, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if read.secret == write.secret {
		t.Error("reading and writing have one key")
	}
	r.Access = "admin"
	if _, err := sign(parentKey{testParent, testSecret}, r, testIssued, time.Hour); err == nil {
		t.Error("an access that is not known was signed")
	}
	r.Access, r.Prefixes = "read", []string{"a/", ""}
	if _, err := sign(parentKey{testParent, testSecret}, r, testIssued, time.Hour); err == nil {
		t.Error("an empty prefix, which is the whole bucket, was signed")
	}
	s, d := newEnv(t)
	d.target().Lifetime = durationpb.New(15 * time.Minute)
	k, err := ask(s)
	if err != nil {
		t.Fatal(err)
	}
	if got := k.GetExpiresAt().AsTime().Sub(testIssued); got != 15*time.Minute {
		t.Errorf("lives %v", got)
	}
}

// verifies: REQ-EXCH-047
func TestNoKeyWithoutAGrantThatFits(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*deps)
		code   connect.Code
		reason string
	}{
		"another holder":       {func(d *deps) { d.grant.Holder = "signer" }, connect.CodePermissionDenied, "grant"},
		"another boundary":     {func(d *deps) { d.grant.Boundary = "prod" }, connect.CodePermissionDenied, "grant"},
		"another action":       {func(d *deps) { d.grant.Action = "token.issue" }, connect.CodePermissionDenied, "grant"},
		"another target":       {func(d *deps) { d.grant.MintTarget = "backups" }, connect.CodePermissionDenied, "grant"},
		"no target":            {func(d *deps) { d.grant.MintTarget = "" }, connect.CodePermissionDenied, "grant"},
		"a right of the store": {func(d *deps) { d.grant.StoreVerbs = []string{"get"} }, connect.CodePermissionDenied, "grant"},
		"a right of a key":     {func(d *deps) { d.grant.KeyOps = []string{"open"} }, connect.CodePermissionDenied, "grant"},
		"a tenant as well":     {func(d *deps) { d.grant.Tenants = []string{"acme"} }, connect.CodePermissionDenied, "grant"},
		"a KV store as well":   {func(d *deps) { d.grant.Stores = []string{"local"} }, connect.CodePermissionDenied, "grant"},
		"a key of a program":   {func(d *deps) { d.grant.ProgramKeys = []string{"photos.root"} }, connect.CodePermissionDenied, "grant"},
		"no time":              {func(d *deps) { d.grant.IssuedAt = nil }, connect.CodePermissionDenied, "grant"},
		"an old one":           {func(d *deps) { d.grant.IssuedAt = timestamppb.New(testNow.Add(-2 * time.Minute)) }, connect.CodePermissionDenied, "grant"},
		"one of the future":    {func(d *deps) { d.grant.IssuedAt = timestamppb.New(testNow.Add(2 * time.Minute)) }, connect.CodePermissionDenied, "grant"},
		"no grant":             {func(d *deps) { d.grant = nil }, connect.CodePermissionDenied, "grant"},
		"key@ refuses it":      {func(d *deps) { d.openErr = refusal.New(connect.CodeFailedPrecondition, "expired", "sealed_grant") }, connect.CodePermissionDenied, "grant"},
		"key@ is away":         {func(d *deps) { d.openErr = connect.NewError(connect.CodeUnavailable, errors.New("x")) }, connect.CodeUnavailable, "key"},
		"store@ is away":       {func(d *deps) { d.storeErr = connect.NewError(connect.CodeUnavailable, errors.New("x")) }, connect.CodeUnavailable, "store"},
		"no targets":           {func(d *deps) { delete(d.items, "installation-minter-target/build-cache") }, connect.CodeNotFound, "target"},
		"a target that went": {func(d *deps) {
			d.items["installation-minter-target/other"] = d.target()
			delete(d.items, "installation-minter-target/build-cache")
		}, connect.CodeNotFound, "target"},
		"a target without a bucket": {func(d *deps) { d.target().R2 = nil }, connect.CodeNotFound, "target"},
		"a life that is too long": {func(d *deps) {
			d.target().Lifetime = durationpb.New(48 * time.Hour)
		}, connect.CodeUnavailable, "target"},
		"no access":     {func(d *deps) { d.r2().Access = "" }, connect.CodeUnavailable, "target"},
		"no parent key": {func(d *deps) { delete(d.items, "minter-secret/runners") }, connect.CodeUnavailable, "parent"},
		"a parent key of another name": {func(d *deps) {
			d.items["minter-secret/runners"].(*configv2alpha1.MinterSecret).Parent = "other"
		}, connect.CodeUnavailable, "parent"},
		"a parent key that is no JSON": {func(d *deps) {
			d.items["minter-secret/runners"].(*configv2alpha1.MinterSecret).Secret = []byte(testSecret)
		}, connect.CodeUnavailable, "parent"},
		"a parent key with no secret": {func(d *deps) {
			d.items["minter-secret/runners"].(*configv2alpha1.MinterSecret).Secret = []byte(`{"access_key_id":"` + testParent + `"}`)
		}, connect.CodeUnavailable, "parent"},
	} {
		t.Run(name, func(t *testing.T) {
			s, d := newEnv(t)
			tc.change(d)
			k, err := ask(s)
			if err == nil {
				t.Fatalf("a key was given: %v", k.GetExpiresAt())
			}
			if reason, _ := refusal.Reason(err); connect.CodeOf(err) != tc.code || reason != tc.reason {
				t.Errorf("refused with %v %q, want %v %q", connect.CodeOf(err), reason, tc.code, tc.reason)
			}
			if len(d.records) != 1 || strings.Contains(d.records[0], testSecret) || strings.Contains(err.Error(), testSecret) {
				t.Errorf("records %d, or a secret in a text", len(d.records))
			}
		})
	}
}

// verifies: REQ-EXCH-048
// A key whose record was not accepted is not given.
func TestNoKeyWithoutItsRecord(t *testing.T) {
	s, d := newEnv(t)
	d.emitErr = connect.NewError(connect.CodeUnavailable, errors.New("full"))
	if _, err := ask(s); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("err = %v", err)
	}
}

// Only the adapter reads the parent keys, and policy never does; the actors that ask for a key are the ones of the call graph.
func TestWhoReachesTheParentKeys(t *testing.T) {
	for _, a := range []string{"exchange", "policy", "entry", "session", "signer", "console", "adapter-upstream-oidc", "adapter-github", "adapter-slack"} {
		if registry.StoreAllows(a, "minter-secret", "get") {
			t.Errorf("%s may read the parent keys", a)
		}
	}
	if !registry.StoreAllows(Actor, "minter-secret", "get") || !registry.StoreAllows(Actor, "installation-minter-target", "get") || !registry.MayCall("exchange", Actor) {
		t.Error("the adapter cannot do its work")
	}
	if registry.MayCall("policy", Actor) || registry.MayCall("session", Actor) {
		t.Error("an actor that asks for no key may call the adapter")
	}
}
