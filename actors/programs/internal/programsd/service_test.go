//go:build sluis_test

package programsd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	sealv1alpha1 "atoom.id/blocks/seal/gen/atoom/seal/v1alpha1"
	"atoom.id/common/refusal"
	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
)

var album = []string{"album", "7"}

// verifies: REQ-KEYS-306, REQ-KEYS-316, REQ-KEYS-329
//
// The happy path over TLS with atoom's generated client, with each protocol that it speaks: the keeper seals, the server opens a
// batch under two keys. key@ gets the address of the documentation and no tenant, policy one question for all keys, and each
// call one record that names who, from where, which token, which keys and which decision, and nothing of the values.
func TestAProgramSealsAndOpens(t *testing.T) {
	for name, options := range map[string][]connect.ClientOption{"connect": nil, "grpc": {connect.WithGRPC()}, "grpc-web": {connect.WithGRPCWeb()}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			keeper, server := e.as("photos/photos-keeper", options...), e.as("photos/photos", options...)
			first, second := []byte("the first secret value"), []byte("the second secret value")
			one, err := seal(keeper, "photos.root", []string{"master"}, first)
			if err != nil {
				t.Fatal(err)
			}
			two, err := seal(keeper, "photos.index", album, second)
			if err != nil {
				t.Fatal(err)
			}
			got, err := open(server, item("photos.root", []string{"master"}, one), item("photos.index", album, two), item("photos.root", []string{"master"}, one))
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 3 || !bytes.Equal(got[0], first) || !bytes.Equal(got[1], second) || !bytes.Equal(got[2], first) {
				t.Fatalf("opened %q", got)
			}

			at := e.key.sealed[1].GetAddress()
			if at.GetTenant() != "" || at.GetKind() != "program-key" || at.GetId() != addressID("photos.index", album) || e.key.sealed[1].GetPurpose() != "program" {
				t.Errorf("key@ was asked for %v", at)
			}
			asked := e.policy.requests()
			want := &policyv2alpha1.DecideRequest{
				Action: "program.open", Workload: &policyv2alpha1.WorkloadFacts{Cluster: "home", Namespace: "photos", ServiceAccount: "photos"},
				ProgramKeys: []string{"photos.index", "photos.root"}, GrantKeyOps: []string{"open"},
			}
			if len(asked) != 3 || !proto.Equal(asked[2], want) {
				t.Errorf("policy was asked %v, want %v", asked, want)
			}
			if asked[0].GetAction() != "program.seal" || !slices.Equal(asked[0].GetGrantKeyOps(), []string{"seal"}) {
				t.Errorf("a seal was asked as %v", asked[0])
			}

			records := e.transport.records(t)
			if len(records) != 3 {
				t.Fatalf("%d records, want 3", len(records))
			}
			r := records[2]
			s := r.Unmapped.Sluis
			if r.Metadata.EventCode != "program.open" || r.StatusID != 1 || r.API.Operation != "Open" || s.Workload.ID != photosID ||
				s.Workload.Pod != "photos-0" || s.Workload.PodUID == "" || len(s.Workload.Proof) != 96 || s.Source != "127.0.0.1" ||
				!slices.Equal(s.Keys, []string{"photos.index", "photos.root"}) || !strings.Contains(r.raw, testDecision) {
				t.Errorf("the record of the open is %s", r.raw)
			}
			if records[0].Metadata.EventCode != "program.seal" || records[0].Unmapped.Sluis.Workload.ID != keeperID {
				t.Errorf("the record of the seal is %s", records[0].raw)
			}
			e.nothingLeaked(string(first), string(second), "album", "master", string(one), addressHash(album))
		})
	}
}

// nothingLeaked fails the test when a text is in a record or in the journal.
func (e *env) nothingLeaked(texts ...string) {
	e.t.Helper()
	for _, text := range texts {
		for _, r := range e.transport.records(e.t) {
			if strings.Contains(r.raw, text) {
				e.t.Errorf("a record holds %q: %s", text, r.raw)
			}
		}
		if strings.Contains(e.log.String(), text) {
			e.t.Errorf("the journal holds %q", text)
		}
	}
}

// verifies: REQ-KEYS-313
//
// All or none: a call with one key that the identity may open and one that it may not is refused whole, key@ is not asked, and
// the one record names both keys.
func TestAnOpenOfTwoKeysWithTheRightToOneIsRefusedWhole(t *testing.T) {
	e := newEnv(t)
	keeper := e.as("photos/photos-keeper")
	root, err := seal(keeper, "photos.root", album, []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	index, err := seal(keeper, "photos.index", album, []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(keeper, item("photos.index", album, index)); err != nil {
		t.Fatalf("the keeper may open index: %v", err)
	}
	for _, items := range [][]*sealv1alpha1.OpenItem{
		{item("photos.index", album, index), item("photos.root", album, root)},
		{item("photos.root", album, root), item("photos.index", album, index)},
	} {
		before := len(e.transport.records(t))
		_, opens := e.key.counts()
		_, err := open(keeper, items...)
		told(t, err, connect.CodePermissionDenied, "rule")
		if _, after := e.key.counts(); after != opens {
			t.Error("key@ was asked for a call that is refused")
		}
		records := e.transport.records(t)[before:]
		if len(records) != 1 || records[0].Metadata.EventCode != "program.deny" || records[0].StatusCode != "rule" || records[0].StatusID != 2 ||
			records[0].Unmapped.Sluis.Why != "unlisted" || !slices.Equal(records[0].Unmapped.Sluis.Keys, []string{"photos.index", "photos.root"}) {
			t.Errorf("the records are %+v", records)
		}
	}
}

// verifies: REQ-KEYS-323
//
// Who has no right hears one and the same answer, whether the key exists, belongs to somebody else, or is no key at all.
func TestARefusalDoesNotSayWhetherAKeyExists(t *testing.T) {
	e := newEnv(t)
	answers := map[string]bool{}
	for _, scope := range []string{"albums.root", "photos.root", "photos.nosuchkey", "nosuchprogram.root"} {
		for _, who := range []string{"photos/other", "photos/photos-keeper", "albums/photos"} {
			c := e.as(who)
			if who == "photos/photos-keeper" && scope == "photos.root" {
				_, err := open(c, item(scope, album, []byte("x"))) // it may seal it, not open it
				told(t, err, connect.CodePermissionDenied, "rule")
				continue
			}
			_, err := seal(c, scope, album, []byte("x"))
			told(t, err, connect.CodePermissionDenied, "rule")
			answers[fmt.Sprint(err)] = true
			_, err = open(c, item(scope, album, []byte("x")))
			told(t, err, connect.CodePermissionDenied, "rule")
			answers[fmt.Sprint(err)] = true
			var ce *connect.Error
			if errors.As(err, &ce) {
				for _, d := range ce.Details() {
					if v, _ := d.Value(); strings.Contains(fmt.Sprint(v), "photos") || strings.Contains(fmt.Sprint(v), "albums") {
						t.Errorf("the detail names a program: %v", v)
					}
				}
			}
		}
	}
	if len(answers) != 1 {
		t.Errorf("the refusals differ: %v", answers)
	}
	if seals, opens := e.key.counts(); seals+opens != 0 {
		t.Error("key@ was asked")
	}
	if n := len(e.policy.requests()); n != 0 {
		t.Errorf("policy was asked %d times for what no document lists", n)
	}
}

// verifies: REQ-KEYS-309
//
// A sealed value opens at its own address alone: not under another key, not with another part, and not with the same octets
// split in another place.
func TestASealedValueOpensAtItsOwnAddressAlone(t *testing.T) {
	e := newEnv(t)
	keeper, server := e.as("photos/photos-keeper"), e.as("photos/photos")
	env, err := seal(keeper, "photos.index", album, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	for name, it := range map[string]*sealv1alpha1.OpenItem{
		"another key":             item("photos.root", album, env),
		"another part":            item("photos.index", []string{"album", "8"}, env),
		"parts split elsewhere":   item("photos.index", []string{"albu", "m7"}, env),
		"the parts as one":        item("photos.index", []string{"album7"}, env),
		"the parts turned around": item("photos.index", []string{"7", "album"}, env),
		"one part more":           item("photos.index", []string{"album", "7", "x"}, env),
		"another envelope":        item("photos.index", album, append(bytes.Clone(env), 0)),
		"no envelope":             item("photos.index", album, nil),
	} {
		_, err := open(server, it)
		if told(t, err, connect.CodePermissionDenied, "open"); t.Failed() {
			t.Fatal(name)
		}
	}
	// One bad value of a batch, and nothing is opened.
	_, err = open(server, item("photos.index", album, env), item("photos.index", album, []byte("no envelope")))
	told(t, err, connect.CodePermissionDenied, "open")
	records := e.transport.records(t)
	if r := records[len(records)-1]; r.Metadata.EventCode != "program.open" || r.StatusID != 2 || r.StatusCode != "open" {
		t.Errorf("the record is %s", r.raw)
	}
	got, err := open(server, item("photos.index", album, env))
	if err != nil || len(got) != 1 || string(got[0]) != "value" {
		t.Errorf("opened %q, %v", got, err)
	}
}

// verifies: REQ-KEYS-324
//
// The form of a message: each mistake is its own word and the name of a field, and never what was sent. The bounds are those of
// the documentation, and the largest address and the largest batch are taken.
func TestTheFormOfAMessage(t *testing.T) {
	e := newEnv(t)
	keeper := e.as("photos/photos-keeper")
	ctx := context.Background()
	good := func() *sealv1alpha1.SealRequest {
		return &sealv1alpha1.SealRequest{Purpose: "program", Scope: "photos.root", Address: album, Plaintext: []byte("x")}
	}
	for _, tc := range []struct {
		word, path string
		change     func(*sealv1alpha1.SealRequest)
	}{
		{"purpose", "purpose", func(r *sealv1alpha1.SealRequest) { r.Purpose = "" }},
		{"purpose", "purpose", func(r *sealv1alpha1.SealRequest) { r.Purpose = "secrets" }},
		{"scope", "scope", func(r *sealv1alpha1.SealRequest) { r.Scope = "" }},
		{"scope", "scope", func(r *sealv1alpha1.SealRequest) { r.Scope = "photos" }},
		{"scope", "scope", func(r *sealv1alpha1.SealRequest) { r.Scope = "photos.root.x" }},
		{"scope", "scope", func(r *sealv1alpha1.SealRequest) { r.Scope = "Photos.root" }},
		{"scope", "scope", func(r *sealv1alpha1.SealRequest) { r.Scope = "photos.root\n" }},
		{"scope", "scope", func(r *sealv1alpha1.SealRequest) { r.Scope = strings.Repeat("p", 33) + ".root" }},
		{"address", "address", func(r *sealv1alpha1.SealRequest) { r.Address = nil }},
		{"address", "address", func(r *sealv1alpha1.SealRequest) { r.Address = []string{"a", ""} }},
		{"address", "address", func(r *sealv1alpha1.SealRequest) { r.Address = slices.Repeat([]string{"a"}, 17) }},
		{"address", "address", func(r *sealv1alpha1.SealRequest) { r.Address = []string{strings.Repeat("a", 1025)} }},
		{"authorization", "authorization", func(r *sealv1alpha1.SealRequest) { r.Authorization = []byte("x") }},
	} {
		m := good()
		tc.change(m)
		_, err := keeper.Seal(ctx, connect.NewRequest(m))
		told(t, err, connect.CodeInvalidArgument, tc.word)
		if path, _ := refusal.FieldPath(err); path != tc.path {
			t.Errorf("%s: the path is %q", tc.word, path)
		}
		// The same mistake in an item of a batch.
		if tc.word == "authorization" {
			continue
		}
		_, err = open(keeper, &sealv1alpha1.OpenItem{Purpose: "program", Scope: "photos.index", Address: album},
			&sealv1alpha1.OpenItem{Purpose: m.GetPurpose(), Scope: m.GetScope(), Address: m.GetAddress()})
		told(t, err, connect.CodeInvalidArgument, tc.word)
	}
	e.later(time.Minute) // the limit of an identity is not what is tested here
	_, err := open(keeper)
	told(t, err, connect.CodeInvalidArgument, "items")
	_, err = open(keeper, slices.Repeat([]*sealv1alpha1.OpenItem{item("photos.index", album, []byte("x"))}, 65)...)
	told(t, err, connect.CodeInvalidArgument, "items")
	_, err = keeper.Open(ctx, connect.NewRequest(&sealv1alpha1.OpenRequest{Items: []*sealv1alpha1.OpenItem{item("photos.index", album, nil)}, Authorization: []byte("x")}))
	told(t, err, connect.CodeInvalidArgument, "authorization")
	if n := len(e.policy.requests()); n != 0 {
		t.Errorf("policy was asked %d times for a message with a mistake", n)
	}
	for _, r := range e.transport.records(t) {
		if r.Metadata.EventCode != "program.deny" || r.Unmapped.Sluis.Why != r.StatusCode {
			t.Errorf("the record is %s", r.raw)
		}
	}

	// The largest of each.
	big := slices.Repeat([]string{strings.Repeat("a", 1024)}, 16)
	env, err := seal(keeper, "photos.index", big, []byte("value"))
	if err != nil {
		t.Fatalf("16 parts of 1024 octets: %v", err)
	}
	if got, err := open(keeper, item("photos.index", big, env)); err != nil || string(got[0]) != "value" {
		t.Errorf("16 parts of 1024 octets: %q, %v", got, err)
	}
	if env, err = seal(keeper, "photos.index", album, bytes.Repeat([]byte("v"), 300)); err != nil {
		t.Fatal(err)
	}
	if got, err := open(keeper, slices.Repeat([]*sealv1alpha1.OpenItem{item("photos.index", album, env)}, 64)...); err != nil || len(got) != 64 {
		t.Errorf("64 values: %d, %v", len(got), err)
	}
}

// verifies: REQ-KEYS-314, REQ-KEYS-315
//
// What a failure of each dependency is to the program. Only a rule and a value that does not open are final. Everything that is
// not known to be one of them makes the program wait.
func TestAFailureIsAWordThatSaysWaitOrStop(t *testing.T) {
	unavailable := func(word string) error { return refusal.New(connect.CodeUnavailable, word, "") }
	for name, tc := range map[string]struct {
		breaks func(*env)
		code   connect.Code
		word   string
	}{
		"the card is locked":            {func(e *env) { e.key.failWith(unavailable("driver")) }, connect.CodeUnavailable, "locked"},
		"key@ has no store":             {func(e *env) { e.key.failWith(unavailable("store")) }, connect.CodeUnavailable, "store"},
		"no wrap yet":                   {func(e *env) { e.key.failWith(unavailable("wrap")) }, connect.CodeUnavailable, "wrap"},
		"key@ says another word":        {func(e *env) { e.key.failWith(unavailable("record")) }, connect.CodeUnavailable, "key"},
		"key@ denies the grant":         {func(e *env) { e.key.failWith(refusal.New(connect.CodePermissionDenied, "grant", "")) }, connect.CodeUnavailable, "key"},
		"key@ denies with no word":      {func(e *env) { e.key.failWith(connect.NewError(connect.CodePermissionDenied, errors.New("x"))) }, connect.CodeUnavailable, "key"},
		"key@ breaks":                   {func(e *env) { e.key.failWith(connect.NewError(connect.CodeInternal, errors.New("x"))) }, connect.CodeUnavailable, "key"},
		"key@ does not know the call":   {func(e *env) { e.key.failWith(connect.NewError(connect.CodeUnimplemented, errors.New("x"))) }, connect.CodeUnavailable, "key"},
		"key@ answers a value too few":  {func(e *env) { e.key.short = true }, connect.CodeUnavailable, "key"},
		"the value does not open":       {func(e *env) { e.key.failWith(refusal.New(connect.CodePermissionDenied, "open", "")) }, connect.CodePermissionDenied, "open"},
		"store@ was there and is not":   {func(e *env) { e.store.down(true) }, connect.CodeUnavailable, "store"},
		"policy is not there":           {func(e *env) { e.policy.answers(answersError(unavailable("config"))) }, connect.CodeUnavailable, "policy"},
		"policy has no audit writer":    {func(e *env) { e.policy.answers(answersError(unavailable("audit"))) }, connect.CodeUnavailable, "policy"},
		"policy gets no grant sealed":   {func(e *env) { e.policy.answers(answersError(unavailable("keys"))) }, connect.CodeUnavailable, "key"},
		"policy refuses the question":   {func(e *env) { e.policy.answers(answersError(refusal.New(connect.CodePermissionDenied, "caller", ""))) }, connect.CodeUnavailable, "policy"},
		"policy has older documents":    {func(e *env) { e.policy.answers(answersDenied(unlistedPolicy)) }, connect.CodeUnavailable, "policy"},
		"a rule of policy failed":       {func(e *env) { e.policy.answers(answersDenied()) }, connect.CodeUnavailable, "policy"},
		"a rule of the operator":        {func(e *env) { e.policy.answers(answersDenied("night-stop")) }, connect.CodePermissionDenied, "rule"},
		"a rule beside older documents": {func(e *env) { e.policy.answers(answersDenied(unlistedPolicy, "night-stop")) }, connect.CodePermissionDenied, "rule"},
		"policy says nothing": {func(e *env) {
			e.policy.answers(func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				return &policyv2alpha1.DecideResponse{}, nil
			})
		}, connect.CodeUnavailable, "policy"},
		"policy allows without a grant": {func(e *env) {
			e.policy.answers(func(m *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				return allowedAs(m.GetWorkload(), ""), nil
			})
		}, connect.CodeUnavailable, "policy"},
		"policy allows somebody else": {func(e *env) {
			e.policy.answers(func(m *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
				d := allowedAs(m.GetWorkload(), "grant:open:photos.index")
				d.WorkloadId = keeperID
				return d, nil
			})
		}, connect.CodeUnavailable, "policy"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			env, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("value"))
			if err != nil {
				t.Fatal(err)
			}
			server := e.as("photos/photos")
			if _, err := open(server, item("photos.index", album, env)); err != nil {
				t.Fatal(err)
			}
			before := len(e.transport.records(t))
			tc.breaks(e)
			_, err = open(server, item("photos.index", album, env))
			told(t, err, tc.code, tc.word)
			// What policy decided is recorded with the word; what waited before it is in the journal.
			records := e.transport.records(t)[before:]
			decided := tc.word != "policy" && !strings.HasPrefix(name, "store@") && !strings.HasPrefix(name, "policy")
			if decided != (len(records) == 1) {
				t.Errorf("%d records", len(records))
			}
			if len(records) == 1 && (records[0].StatusCode != tc.word || records[0].StatusID != 2) {
				t.Errorf("the record is %s", records[0].raw)
			}
			if tc.code == connect.CodeUnavailable && !strings.Contains(e.log.String(), "a call must wait") {
				t.Error("the journal does not say why a program waits")
			}
		})
	}
}

func answersError(err error) func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	return func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) { return nil, err }
}

func answersDenied(ids ...string) func(*policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
	return func(m *policyv2alpha1.DecideRequest) (*policyv2alpha1.DecideResponse, error) {
		return denied(m.GetWorkload(), ids...), nil
	}
}

// verifies: REQ-KEYS-325
//
// A right that is taken out of the documents stops with the next call, while policy still allows it.
func TestARightThatWasTakenBackStopsAtOnce(t *testing.T) {
	e := newEnv(t)
	env, err := seal(e.as("photos/photos-keeper"), "photos.root", album, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	server := e.as("photos/photos")
	if _, err := open(server, item("photos.root", album, env)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*configv2alpha1.ProgramKeys){
		"the right":    func(d *configv2alpha1.ProgramKeys) { d.Identities[0].Open = []string{"index"} },
		"the identity": func(d *configv2alpha1.ProgramKeys) { d.Identities = d.Identities[1:] },
		"the key":      func(d *configv2alpha1.ProgramKeys) { d.Keys = []string{"index"} },
	} {
		_, opens := e.key.counts()
		d := testPrograms()["photos"]
		change(d)
		e.store.set("program-keys", "photos", d)
		_, err := open(server, item("photos.root", album, env))
		told(t, err, connect.CodePermissionDenied, "rule")
		if _, now := e.key.counts(); now != opens {
			t.Errorf("%s: key@ was asked", name)
		}
	}
	e.store.set("program-keys", "photos", nil)
	_, err = open(server, item("photos.root", album, env))
	told(t, err, connect.CodePermissionDenied, "rule")
	e.store.set("program-keys", "photos", testPrograms()["photos"])
	if _, err := open(server, item("photos.root", album, env)); err != nil {
		t.Errorf("the right is back: %v", err)
	}
}

// verifies: REQ-KEYS-316
//
// No record, no answer: with the audit writer away an opened value does not leave, a sealed one neither, and a refusal is not
// told as one.
func TestWithoutARecordNothingIsAnswered(t *testing.T) {
	e := newEnv(t)
	keeper, server := e.as("photos/photos-keeper"), e.as("photos/photos")
	env, err := seal(keeper, "photos.index", album, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	e.transport.down(true)
	_, before := e.key.counts()
	got, err := open(server, item("photos.index", album, env))
	told(t, err, connect.CodeUnavailable, "record")
	if got != nil {
		t.Errorf("a value left: %q", got)
	}
	if _, after := e.key.counts(); after != before+1 {
		t.Error("the value was not opened, so the test proves nothing")
	}
	_, err = seal(keeper, "photos.index", album, []byte("value"))
	told(t, err, connect.CodeUnavailable, "record")
	_, err = open(server, item("albums.root", album, env))
	told(t, err, connect.CodeUnavailable, "record")
	_, err = open(server)
	told(t, err, connect.CodeUnavailable, "record")
	_, err = server.PublicKey(context.Background(), connect.NewRequest(&sealv1alpha1.PublicKeyRequest{}))
	told(t, err, connect.CodeUnavailable, "record")
	res := e.post(e.http(tokenOf("photos/photos")), "/atoom.seal.v1alpha1.SealService/Open", "application/proto", []byte("\xff\xff\xff"))
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a message that cannot be read, without a record: %d", res.StatusCode)
	}
	e.transport.down(false)
	if _, err := open(server, item("photos.index", album, env)); err != nil {
		t.Error(err)
	}
}

// post sends a body as it is, and reads the answer.
func (e *env) post(c *http.Client, path, contentType string, body []byte) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.url()+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	res, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body = io.NopCloser(bytes.NewReader(b))
	return res
}

// verifies: REQ-KEYS-306
//
// Every other call of the contract is unimplemented, and is recorded: a known workload tried it.
func TestTheOtherCallsAreUnimplemented(t *testing.T) {
	e := newEnv(t)
	c := e.as("photos/photos")
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"Mac":  func() error { _, err := c.Mac(ctx, connect.NewRequest(&sealv1alpha1.MacRequest{})); return err },
		"Sign": func() error { _, err := c.Sign(ctx, connect.NewRequest(&sealv1alpha1.SignRequest{})); return err },
		"PublicKey": func() error {
			_, err := c.PublicKey(ctx, connect.NewRequest(&sealv1alpha1.PublicKeyRequest{}))
			return err
		},
		"SignWrapped": func() error {
			_, err := c.SignWrapped(ctx, connect.NewRequest(&sealv1alpha1.SignWrappedRequest{}))
			return err
		},
		"RevokeWrapped": func() error {
			_, err := c.RevokeWrapped(ctx, connect.NewRequest(&sealv1alpha1.RevokeWrappedRequest{}))
			return err
		},
		"CheckWrapped": func() error {
			_, err := c.CheckWrapped(ctx, connect.NewRequest(&sealv1alpha1.CheckWrappedRequest{}))
			return err
		},
		"Rotate": func() error { _, err := c.Rotate(ctx, connect.NewRequest(&sealv1alpha1.RotateRequest{})); return err },
		"Erase":  func() error { _, err := c.Erase(ctx, connect.NewRequest(&sealv1alpha1.EraseRequest{})); return err },
		"Rewrap": func() error { _, err := c.Rewrap(ctx, connect.NewRequest(&sealv1alpha1.RewrapRequest{})); return err },
		"MarkCompromised": func() error {
			_, err := c.MarkCompromised(ctx, connect.NewRequest(&sealv1alpha1.MarkCompromisedRequest{}))
			return err
		},
	} {
		before := len(e.transport.records(t))
		told(t, call(), connect.CodeUnimplemented, "unimplemented")
		records := e.transport.records(t)[before:]
		if len(records) != 1 || records[0].API.Operation != name || records[0].Unmapped.Sluis.Why != "unimplemented" {
			t.Errorf("%s: the records are %+v", name, records)
		}
	}
	if len(methods) != 13 {
		t.Errorf("the contract has %d calls: is the new one refused?", len(methods))
	}
}

// Capabilities says what is served to an identity that a document names, and nothing to any other.
func TestCapabilitiesAreForProgramsAlone(t *testing.T) {
	e := newEnv(t)
	res, err := e.as("photos/photos").Capabilities(context.Background(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if p := res.Msg.GetPurposes(); len(p) != 1 || p[0].GetName() != "program" || p[0].GetUse() != sealv1alpha1.Use_USE_SEAL || p[0].GetCode() != 8 {
		t.Errorf("the purposes are %v", p)
	}
	if res, err = e.as("photos/other").Capabilities(context.Background(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{})); err != nil || len(res.Msg.GetPurposes()) != 0 {
		t.Errorf("an identity of no document hears %v, %v", res, err)
	}
	e.store.down(true)
	_, err = e.as("photos/photos").Capabilities(context.Background(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
	told(t, err, connect.CodeUnavailable, "store")
}

// verifies: REQ-KEYS-316, REQ-KEYS-329
//
// A message that no handler sees is recorded all the same, and nothing of it is in the record: octets that are no message, a
// message that is too large, a path that is none of the contract's.
func TestAMessageThatCannotBeReadIsRecorded(t *testing.T) {
	e := newEnv(t)
	c := e.http(tokenOf("photos/photos"))
	const open = "/atoom.seal.v1alpha1.SealService/Open"
	for name, tc := range map[string]struct {
		path, contentType, operation string
		body                         []byte
	}{
		"no Protobuf":     {open, "application/proto", "Open", []byte("\xff\xffsecret-text")},
		"no JSON":         {open, "application/json", "Open", []byte(`{"secret-text`)},
		"too large":       {open, "application/proto", "Open", bytes.Repeat([]byte("secret-text"), 7000)},
		"no codec":        {open, "text/plain", "Open", []byte("secret-text")},
		"another path":    {"/secret-text", "application/proto", "unknown", nil},
		"another service": {"/sluis.key.v2alpha1.KeyService/Open", "application/proto", "unknown", nil},
	} {
		before := len(e.transport.records(t))
		res := e.post(c, tc.path, tc.contentType, tc.body)
		if res.StatusCode < 400 || res.StatusCode >= 500 {
			t.Errorf("%s: %s", name, res.Status)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control is %q", name, res.Header.Get("Cache-Control"))
		}
		records := e.transport.records(t)[before:]
		if len(records) != 1 || records[0].Metadata.EventCode != "program.deny" || records[0].Unmapped.Sluis.Why != "message" || records[0].API.Operation != tc.operation {
			t.Errorf("%s: the records are %+v", name, records)
		}
	}
	e.nothingLeaked("secret-text")
}

// An answer is never compressed and never kept, whatever the caller asks for.
func TestAnAnswerIsNotCompressedAndNotKept(t *testing.T) {
	e := newEnv(t)
	env, err := seal(e.as("photos/photos-keeper"), "photos.index", album, bytes.Repeat([]byte("a"), 4000))
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&sealv1alpha1.OpenRequest{Items: []*sealv1alpha1.OpenItem{item("photos.index", album, env)}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.url()+"/atoom.seal.v1alpha1.SealService/Open", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/proto")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+tokenOf("photos/photos"))
	res, err := e.raw().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "" || len(b) < 4000 {
		t.Errorf("%s, encoding %q, %d octets", res.Status, res.Header.Get("Content-Encoding"), len(b))
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control is %q", res.Header.Get("Cache-Control"))
	}
}

// retryAfter holds a refusal to the seconds it tells the caller to wait.
func retryAfter(t testing.TB, err error, want string) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Meta().Get("Retry-After") != want {
		t.Errorf("Retry-After of %v is not %q", err, want)
	}
}

// verifies: REQ-KEYS-326, REQ-KEYS-366
//
// The limits of an identity over the wire: the eleventh call at once and the sixty-first of a minute are refused with the same
// word, one record of each of the two limits says so, and another identity goes on.
func TestTheLimitsOfAnIdentity(t *testing.T) {
	e := newEnv(t)
	keeper := e.as("photos/photos-keeper")
	env, err := seal(keeper, "photos.index", album, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	e.key.hold, e.key.inside = make(chan any), make(chan string, callsAtOnce)
	server := e.as("photos/photos")
	e.stand() // before the first counted call of server, so the seconds of the refusals are exact
	done := make(chan error, callsAtOnce)
	for range callsAtOnce {
		go func() { _, err := open(server, item("photos.index", album, env)); done <- err }()
	}
	for range callsAtOnce {
		<-e.key.inside
	}
	_, err = open(server, item("photos.index", album, env))
	told(t, err, connect.CodeResourceExhausted, "rate")
	retryAfter(t, err, "1") // too many at once
	if _, err := seal(keeper, "photos.index", album, []byte("value")); err != nil {
		t.Errorf("another identity: %v", err)
	}
	close(e.key.hold)
	for range callsAtOnce {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	for range callsPerMinute - callsAtOnce {
		if _, err := open(server, item("photos.index", album, env)); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		_, err = open(server, item("photos.index", album, env))
		told(t, err, connect.CodeResourceExhausted, "rate")
		retryAfter(t, err, "60") // the clock stands: the oldest call of the minute was made now
	}
	// The seconds are rounded up, so a caller that waits as told finds a place.
	e.later(20*time.Second + time.Millisecond)
	_, err = open(server, item("photos.index", album, env))
	retryAfter(t, err, "40")
	var over []auditRecord
	for _, r := range e.transport.records(t) {
		if r.StatusCode == "rate" {
			over = append(over, r)
		}
	}
	if len(over) != 2 || over[0].Unmapped.Sluis.Why != "at_once" || over[1].Unmapped.Sluis.Why != "per_minute" || over[0].Unmapped.Sluis.Workload.ID != photosID {
		t.Errorf("the records of the limit are %+v", over)
	}
	e.later(40 * time.Second)
	if _, err := open(server, item("photos.index", album, env)); err != nil {
		t.Errorf("a minute later: %v", err)
	}
}

// verifies: REQ-KEYS-329
//
// A panic of the service ends one call. The journal has its type and its place, and not its value, which may be a secret.
func TestAPanicSaysNothingOfItsValue(t *testing.T) {
	e := newEnv(t)
	c := &call{method: "Open"}
	if e.server.contained(c, func() { panic("secret-text") }) {
		t.Error("a panic is a call that came to its end")
	}
	e.policy.answers(nil)
	e.server.policy = panics{}
	_, err := open(e.as("photos/photos"), item("photos.index", album, []byte("x")))
	told(t, err, connect.CodeUnavailable, "key")
	if log := e.log.String(); strings.Contains(log, "secret-text") || !strings.Contains(log, "a call broke off") || !strings.Contains(log, "type=string") {
		t.Errorf("the journal is %s", log)
	}
}

type panics struct{}

func (panics) Decide(context.Context, *connect.Request[policyv2alpha1.DecideRequest]) (*connect.Response[policyv2alpha1.DecideResponse], error) {
	panic("secret-text")
}

// The value of a call is zero when the call is over.
func TestTheValuesOfACallAreCleared(t *testing.T) {
	e := newEnv(t)
	kept := &keeps{KeyServiceClient: e.server.keys}
	e.server.keys = kept
	env, err := seal(e.as("photos/photos-keeper"), "photos.index", album, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(e.as("photos/photos"), item("photos.index", album, env)); err != nil || string(got[0]) != "value" {
		t.Fatalf("%q, %v", got, err)
	}
	// The answer has left before the clearing, so give it a moment.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		kept.mu.Lock()
		left := 0
		for _, v := range kept.values {
			if !bytes.Equal(v, make([]byte, len(v))) {
				left++
			}
		}
		n := len(kept.values)
		kept.mu.Unlock()
		if n == 2 && left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d values are not cleared", left, n)
		}
	}
}

// keeps keeps the octets that the actor holds: the value it sends to be sealed, and the values that were opened.
type keeps struct {
	keyv2alpha1connect.KeyServiceClient
	mu     sync.Mutex
	values [][]byte
}

func (k *keeps) Seal(ctx context.Context, r *connect.Request[keyv2alpha1.SealRequest]) (*connect.Response[keyv2alpha1.SealResponse], error) {
	k.mu.Lock()
	k.values = append(k.values, r.Msg.GetPlaintext())
	k.mu.Unlock()
	return k.KeyServiceClient.Seal(ctx, r)
}

func (k *keeps) Open(ctx context.Context, r *connect.Request[keyv2alpha1.OpenRequest]) (*connect.Response[keyv2alpha1.OpenResponse], error) {
	res, err := k.KeyServiceClient.Open(ctx, r)
	if err == nil {
		k.mu.Lock()
		k.values = append(k.values, res.Msg.GetPlaintexts()...)
		k.mu.Unlock()
	}
	return res, err
}
