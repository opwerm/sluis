//go:build sluis_test

package wrap_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"math"
	"os"
	"slices"
	"strings"
	"testing"

	"atoom.id/key/pair"

	"sluis.id/actors/key/internal/wrap"
)

var update = flag.Bool("update", false, "write this language's half of the vectors")

// pairVectorPath is the file that the Rust tests of kits/rust/sluis-backup read too.
const pairVectorPath = "../../../../tests/testdata/key/pair-wrap-vectors.json"

const pairVectorNote = "TEST DATA ONLY: the private keys and the data keys below are public and protect nothing. Fixed vectors for the wrap of a key " +
	"for a pair, in the form that the member form names (ADR 0101; docs/reference/backup-archive.md): a data key of a tenant, one of the boundary, " +
	"one of a KV store, and the key of a backup archive. binding is what the wrap is bound to: \"sluis-wrap-v1\" | u16 len | boundary | u16 len | " +
	"tenant, or the KV store, or - | u16 len | purpose | u32 generation | u16 len | recipient, big-endian. enc is the ML-KEM-1024 ciphertext " +
	"(1568 octets) and an ephemeral P-384 point (97 octets). Bytes are hex. A case of refused takes from the wrap that it names whatever it does not " +
	"say itself; want is the refusal (unwrap: it does not open; recipient: the context is not for the key), and agreements is how often the " +
	"P-384 half is asked. made_by says which language made a wrap: `go test -tags sluis_test ./actors/key/internal/wrap -run " +
	"TestTheVectorsForAPair -update` writes the keys, its own two wraps and the refused cases, and then `cargo test -p sluis-backup -- --ignored " +
	"write_the_pair_wraps_of_the_vectors` the other two."

// unhexed is bytes that are hex in the file.
type unhexed []byte

func (u unhexed) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, u), nil }

func (u *unhexed) UnmarshalText(b []byte) (err error) {
	*u, err = hex.DecodeString(string(b))
	return err
}

type pairKey struct {
	Name    string  `json:"name"`
	Seed    unhexed `json:"mlkem1024_seed"`
	Private unhexed `json:"p384_private"`
	Public  unhexed `json:"public"`
	Label   string  `json:"label"`
}

type pairWrap struct {
	Name       string  `json:"name"`
	MadeBy     string  `json:"made_by"`
	Key        string  `json:"key"`
	Boundary   string  `json:"boundary"`
	Tenant     string  `json:"tenant"`
	Purpose    string  `json:"purpose"`
	Generation uint32  `json:"generation"`
	Recipient  string  `json:"recipient"`
	Binding    unhexed `json:"binding"`
	Enc        unhexed `json:"enc"`
	Wrapped    unhexed `json:"wrapped"`
	DataKey    unhexed `json:"data_key"`
}

func (w pairWrap) context() wrap.Context {
	return wrap.Context{Boundary: w.Boundary, Tenant: w.Tenant, Purpose: w.Purpose, Generation: w.Generation, Recipient: w.Recipient}
}

// pairRefusal is a wrap of the file with something changed.
type pairRefusal struct {
	Name       string   `json:"name"`
	Wrap       string   `json:"wrap"`
	Key        string   `json:"key,omitempty"`
	Boundary   string   `json:"boundary,omitempty"`
	Tenant     string   `json:"tenant,omitempty"`
	Purpose    string   `json:"purpose,omitempty"`
	Generation uint32   `json:"generation,omitempty"`
	Recipient  string   `json:"recipient,omitempty"`
	Enc        *unhexed `json:"enc,omitempty"`
	Wrapped    *unhexed `json:"wrapped,omitempty"`
	Want       string   `json:"want"`
	Agreements int      `json:"agreements"`
}

// of is the wrap w as this case gives it to be opened.
func (r pairRefusal) of(w pairWrap) pairWrap {
	set := func(to *string, s string) {
		if s != "" {
			*to = s
		}
	}
	set(&w.Key, r.Key)
	set(&w.Boundary, r.Boundary)
	set(&w.Tenant, r.Tenant)
	set(&w.Purpose, r.Purpose)
	set(&w.Recipient, r.Recipient)
	if r.Generation != 0 {
		w.Generation = r.Generation
	}
	if r.Enc != nil {
		w.Enc = *r.Enc
	}
	if r.Wrapped != nil {
		w.Wrapped = *r.Wrapped
	}
	return w
}

type pairVectors struct {
	Note    string        `json:"note"`
	Form    string        `json:"form"`
	Keys    []pairKey     `json:"keys"`
	Wraps   []pairWrap    `json:"wraps"`
	Refused []pairRefusal `json:"refused"`
}

func (v pairVectors) key(t testing.TB, name string) pairKey {
	t.Helper()
	i := slices.IndexFunc(v.Keys, func(k pairKey) bool { return k.Name == name })
	if i < 0 {
		t.Fatalf("no key %q", name)
	}
	return v.Keys[i]
}

func (v pairVectors) wrap(t testing.TB, name string) pairWrap {
	t.Helper()
	i := slices.IndexFunc(v.Wraps, func(w pairWrap) bool { return w.Name == name })
	if i < 0 {
		t.Fatalf("no wrap %q", name)
	}
	return v.Wraps[i]
}

func readPairVectors(t testing.TB) pairVectors {
	t.Helper()
	b, err := os.ReadFile(pairVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v pairVectors
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.Form != pair.Form {
		t.Fatalf("the vectors are of the form %q, and atoom's is %q", v.Form, pair.Form)
	}
	return v
}

func (k pairKey) scalar(t testing.TB) *ecdh.PrivateKey {
	t.Helper()
	p, err := ecdh.P384().NewPrivateKey(k.Private)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (k pairKey) recipient(t testing.TB) *pair.Public {
	t.Helper()
	p, err := pair.ParsePublic(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// private is the pair with its P-384 half in software, and the count of the agreements that it was asked for.
func (k pairKey) private(t testing.TB) (*pair.Private, *int) {
	t.Helper()
	asked := new(int)
	scalar := k.scalar(t)
	p, err := pair.NewPrivate(k.Seed, scalar.PublicKey(), func(ctx context.Context, peer *ecdh.PublicKey) ([]byte, error) {
		*asked++
		return pair.Software(scalar)(ctx, peer)
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, asked
}

// refusal is the name that the vectors have for an error of OpenPair.
func refusal(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, wrap.ErrRecipient):
		return "recipient"
	case errors.Is(err, pair.ErrAgree):
		return "agree"
	case errors.Is(err, pair.ErrOpen):
		return "unwrap"
	}
	return err.Error()
}

// counted is n octets that count up from first.
func counted(first byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

const (
	ownPair      = "own"
	mlkemSwapped = "own, with another ML-KEM-1024 half"
	p384Swapped  = "own, with another P-384 half"
)

// makePairVectors makes the keys, the two wraps of Go and the refused cases, and keeps the wraps of Rust in old.
func makePairVectors(t *testing.T, old []pairWrap) pairVectors {
	t.Helper()
	v := pairVectors{Note: pairVectorNote, Form: pair.Form}
	for _, k := range []pairKey{
		{Name: ownPair, Seed: counted(0x00, pair.SeedSize), Private: counted(0x01, 48)},
		{Name: mlkemSwapped, Seed: counted(0x40, pair.SeedSize), Private: counted(0x01, 48)},
		{Name: p384Swapped, Seed: counted(0x00, pair.SeedSize), Private: counted(0x31, 48)},
	} {
		p, err := pair.NewPrivate(k.Seed, k.scalar(t).PublicKey(), pair.Software(k.scalar(t)))
		if err != nil {
			t.Fatal(err)
		}
		k.Public, k.Label = p.Public().Bytes(), p.Public().Label()
		v.Keys = append(v.Keys, k)
	}
	own := v.key(t, ownPair)
	to := own.recipient(t)
	for _, w := range []pairWrap{
		{Name: "tenant", Boundary: "prod", Tenant: "acme", Purpose: "data", Generation: 1, DataKey: counted(0xa0, 32)},
		{Name: "archive", Boundary: "prod", Tenant: "-", Purpose: "backup-archive", Generation: 1, DataKey: counted(0xc0, 32)},
	} {
		w.MadeBy, w.Key, w.Recipient = "go", ownPair, own.Label
		w.Binding = info(w.context())
		enc, wrapped, err := wrap.SealPair(w.context(), to, w.DataKey)
		if err != nil {
			t.Fatal(err)
		}
		w.Enc, w.Wrapped = enc, wrapped
		v.Wraps = append(v.Wraps, w)
	}
	for _, w := range old {
		if w.MadeBy == "rust" {
			v.Wraps = append(v.Wraps, w)
		}
	}

	w := v.wrap(t, "tenant")
	add := func(r pairRefusal) {
		if r.Wrap == "" {
			r.Wrap = w.Name
		}
		v.Refused = append(v.Refused, r)
	}
	some := func(b []byte) *unhexed { u := unhexed(b); return &u }
	// sealed is a key sealed for the own pair with atoom alone, so with a binding or of a length that SealPair refuses.
	sealed := func(c wrap.Context, key []byte) (*unhexed, *unhexed) {
		enc, wrapped, err := to.Seal(info(c), key)
		if err != nil {
			t.Fatal(err)
		}
		return some(enc), some(wrapped)
	}
	changed := func(b []byte, at int) *unhexed {
		b = bytes.Clone(b)
		b[at] ^= 1
		return some(b)
	}

	// The key. A swapped half is another pair with another label, so the context is not for it; and when the wrap is bound to
	// that label, the half itself is what does not fit.
	for _, name := range []string{mlkemSwapped, p384Swapped} {
		other := v.key(t, name)
		half := strings.TrimPrefix(name, "own, with ")
		add(pairRefusal{Name: half, Key: name, Want: "recipient"})
		c := w.context()
		c.Recipient = other.Label
		enc, wrapped := sealed(c, w.DataKey)
		add(pairRefusal{Name: half + ", and the wrap bound to its label", Key: name, Recipient: other.Label, Enc: enc, Wrapped: wrapped, Want: "unwrap", Agreements: 1})
		add(pairRefusal{Name: "a wrap for the own pair, bound to the label of the pair with " + half, Enc: enc, Wrapped: wrapped, Want: "unwrap", Agreements: 1})
	}

	// The binding.
	for _, r := range []pairRefusal{
		{Name: "another boundary", Boundary: "stage"},
		{Name: "another tenant", Tenant: "globex"},
		{Name: "no tenant", Tenant: "-"},
		{Name: "a letter moved from the tenant to the boundary", Boundary: "proda", Tenant: "cme"},
		{Name: "another purpose", Purpose: "chain"},
		{Name: "another generation", Generation: 2},
		{Name: "the key of the boundary as that of a tenant", Wrap: "boundary", Tenant: "acme"},
		{Name: "the key of a KV store as that of a tenant with its name", Wrap: "kv-store", Purpose: "data"},
		{Name: "the key of an archive as a data key of the boundary", Wrap: "archive", Purpose: "data"},
	} {
		r.Want, r.Agreements = "unwrap", 1
		add(r)
	}
	add(pairRefusal{Name: "another recipient", Recipient: v.key(t, mlkemSwapped).Label, Want: "recipient"})

	// The lengths.
	for _, r := range []pairRefusal{
		{Name: "enc empty", Enc: some([]byte{})},
		{Name: "enc without its last octet", Enc: some(w.Enc[:len(w.Enc)-1])},
		{Name: "enc with one octet more", Enc: some(append(bytes.Clone(w.Enc), 0))},
		{Name: "wrapped empty", Wrapped: some([]byte{})},
		{Name: "wrapped without its last octet", Wrapped: some(w.Wrapped[:len(w.Wrapped)-1])},
		{Name: "wrapped with one octet more", Wrapped: some(append(bytes.Clone(w.Wrapped), 0))},
	} {
		r.Want = "unwrap"
		add(r)
	}
	for _, n := range []int{31, 33} {
		enc, wrapped := sealed(w.context(), counted(0xa0, n))
		add(pairRefusal{Name: map[int]string{31: "a key of 31 octets, sealed well", 33: "a key of 33 octets, sealed well"}[n], Enc: enc, Wrapped: wrapped, Want: "unwrap"})
	}

	// The octets. A changed point is on the curve no more, so the P-384 half is not asked about it.
	for _, r := range []pairRefusal{
		{Name: "the first octet of enc changed", Enc: changed(w.Enc, 0), Agreements: 1},
		{Name: "the last octet of the ML-KEM ciphertext changed", Enc: changed(w.Enc, pair.MLKEM1024Size-1), Agreements: 1},
		{Name: "the first octet of the point changed", Enc: changed(w.Enc, pair.MLKEM1024Size)},
		{Name: "the last octet of enc changed", Enc: changed(w.Enc, len(w.Enc)-1)},
		{Name: "the first octet of wrapped changed", Wrapped: changed(w.Wrapped, 0), Agreements: 1},
		{Name: "the last octet of wrapped changed", Wrapped: changed(w.Wrapped, len(w.Wrapped)-1), Agreements: 1},
	} {
		r.Want = "unwrap"
		add(r)
	}

	// The older form, for the P-384 half alone.
	point, older, err := wrap.Wrap(w.context(), own.scalar(t).PublicKey(), w.DataKey)
	if err != nil {
		t.Fatal(err)
	}
	add(pairRefusal{Name: "a wrap of the older form", Enc: some(point), Wrapped: some(older), Want: "unwrap"})
	add(pairRefusal{
		Name: "a wrap of the older form, filled up to the lengths of this one",
		Enc:  some(append(make([]byte, pair.MLKEM1024Size), point...)), Wrapped: some(append(older, make([]byte, 8)...)), Want: "unwrap", Agreements: 1,
	})
	return v
}

// TestTheVectorsForAPair opens every wrap of the file, which two languages made, and refuses every case of it for the reason
// and at the place that the file says. The binding of each is written here from the documented layout, and opens the wrap with
// atoom's module alone, so the code is bound to no other octets.
func TestTheVectorsForAPair(t *testing.T) {
	if *update {
		var old pairVectors
		if b, err := os.ReadFile(pairVectorPath); err == nil {
			if err := json.Unmarshal(b, &old); err != nil {
				t.Fatal(err)
			}
		}
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.SetIndent("", "  ")
		if err := e.Encode(makePairVectors(t, old.Wraps)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pairVectorPath, b.Bytes(), 0o644); err != nil { //nolint:gosec // a file of the repository
			t.Fatal(err)
		}
	}
	v := readPairVectors(t)

	for _, k := range v.Keys {
		p, _ := k.private(t)
		if !bytes.Equal(p.Public().Bytes(), k.Public) || p.Public().Label() != k.Label {
			t.Errorf("%s: the public half or the label is not that of the private one", k.Name)
		}
	}
	made := map[string]int{}
	for _, w := range v.Wraps {
		made[w.MadeBy]++
		c := w.context()
		if !bytes.Equal(info(c), w.Binding) {
			t.Errorf("%s: the binding is %x", w.Name, w.Binding)
		}
		k := v.key(t, w.Key)
		own, asked := k.private(t)
		got, err := wrap.OpenPair(t.Context(), c, own, w.Enc, w.Wrapped)
		if err != nil || !bytes.Equal(got, w.DataKey) || *asked != 1 {
			t.Errorf("%s: OpenPair = %x, %v, after %d agreements", w.Name, got, err, *asked)
		}
		if got, err = own.Open(t.Context(), w.Binding, w.Enc, w.Wrapped); err != nil || !bytes.Equal(got, w.DataKey) {
			t.Errorf("%s: with the binding of the file = %x, %v", w.Name, got, err)
		}
		// A new wrap of the same key is another one, and is bound to the same octets.
		enc, wrapped, err := wrap.SealPair(c, k.recipient(t), w.DataKey)
		if err != nil || len(enc) != wrap.PairEncLen || len(wrapped) != wrap.PairWrappedLen || bytes.Equal(enc, w.Enc) {
			t.Fatalf("%s: SealPair = %d and %d octets, %v", w.Name, len(enc), len(wrapped), err)
		}
		if got, err = own.Open(t.Context(), w.Binding, enc, wrapped); err != nil || !bytes.Equal(got, w.DataKey) {
			t.Errorf("%s: a new wrap, with the binding of the file = %x, %v", w.Name, got, err)
		}
	}
	if made["go"] != 2 || made["rust"] != 2 || len(v.Wraps) != 4 {
		t.Errorf("the wraps are made by %v, want two of each language", made)
	}

	if len(v.Refused) < 30 {
		t.Errorf("%d refused cases: the vectors lost some", len(v.Refused))
	}
	for _, r := range v.Refused {
		w := r.of(v.wrap(t, r.Wrap))
		own, asked := v.key(t, w.Key).private(t)
		got, err := wrap.OpenPair(t.Context(), w.context(), own, w.Enc, w.Wrapped)
		if refusal(err) != r.Want || got != nil {
			t.Errorf("%s: OpenPair = %x, %v, want the refusal %q", r.Name, got, err, r.Want)
		}
		if *asked != r.Agreements {
			t.Errorf("%s: %d agreements, want %d", r.Name, *asked, r.Agreements)
		}
		// atoom refuses another length of enc too. This package does not rely on it, so the refusal is to be its own.
		other := len(w.Enc) != wrap.PairEncLen || len(w.Wrapped) != wrap.PairWrappedLen
		if r.Want == "unwrap" && other != strings.Contains(err.Error(), "a part has the wrong length") {
			t.Errorf("%s: with %d and %d octets: %v", r.Name, len(w.Enc), len(w.Wrapped), err)
		}
	}
}

// TestAWrapForAPairDoesNotOpenAsOneOfTheOlderForm gives the code of the older form each wrap for a pair, with the shared secret that
// the P-384 half makes with the point in it. The other way round is among the refused cases of the vectors.
func TestAWrapForAPairDoesNotOpenAsOneOfTheOlderForm(t *testing.T) {
	v := readPairVectors(t)
	for _, w := range v.Wraps {
		if _, err := wrap.ParsePublic(w.Enc); err == nil {
			t.Errorf("%s: enc is taken for a point", w.Name)
		}
		point, err := wrap.ParsePublic(w.Enc[pair.MLKEM1024Size:])
		if err != nil {
			t.Fatal(err)
		}
		secret, err := v.key(t, w.Key).scalar(t).ECDH(point)
		if err != nil {
			t.Fatal(err)
		}
		for _, wrapped := range [][]byte{w.Wrapped, w.Wrapped[:40], w.Wrapped[8:]} {
			if key, err := wrap.Unwrap(w.context(), secret, wrapped); err == nil {
				t.Errorf("%s: %d octets of it opened as a wrap of the older form: %x", w.Name, len(wrapped), key)
			}
		}
	}
}

// TestAFailedAgreementIsNoWrapThatDoesNotOpen: a card that did not answer must not look like a wrap that was changed.
func TestAFailedAgreementIsNoWrapThatDoesNotOpen(t *testing.T) {
	v := readPairVectors(t)
	w := v.wrap(t, "tenant")
	k := v.key(t, w.Key)
	errCard := errors.New("the card was not touched")
	type called struct{}
	for name, c := range map[string]struct {
		secret []byte
		err    error
	}{
		"the card says no":    {nil, errCard},
		"a secret too short":  {make([]byte, 47), nil},
		"a secret and an err": {make([]byte, 48), errCard},
	} {
		own, err := pair.NewPrivate(k.Seed, k.scalar(t).PublicKey(), func(ctx context.Context, _ *ecdh.PublicKey) ([]byte, error) {
			if ctx.Value(called{}) == nil {
				t.Errorf("%s: the agreement has not the context of the call", name)
			}
			return c.secret, c.err
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := wrap.OpenPair(context.WithValue(t.Context(), called{}, true), w.context(), own, w.Enc, w.Wrapped)
		if got != nil || !errors.Is(err, pair.ErrAgree) || errors.Is(err, pair.ErrOpen) || (c.err != nil && !errors.Is(err, errCard)) {
			t.Errorf("%s: OpenPair = %x, %v", name, got, err)
		}
	}
}

// TestSealPairRefusesWhatNoReaderOpens: another recipient than the context names, a key of another length, and a context that has no one
// spelling. OpenPair refuses such a context too, and asks the P-384 half for nothing.
func TestSealPairRefusesWhatNoReaderOpens(t *testing.T) {
	v := readPairVectors(t)
	w := v.wrap(t, "tenant")
	to := v.key(t, w.Key).recipient(t)
	c := w.context()

	for _, n := range []int{0, 16, 31, 33} {
		if _, _, err := wrap.SealPair(c, to, make([]byte, n)); err == nil {
			t.Errorf("a key of %d octets was wrapped", n)
		}
	}
	if _, _, err := wrap.SealPair(c, v.key(t, mlkemSwapped).recipient(t), w.DataKey); !errors.Is(err, wrap.ErrRecipient) {
		t.Errorf("for another pair than the context names: %v", err)
	}
	if _, _, err := wrap.SealPair(c, nil, w.DataKey); err == nil {
		t.Error("a key was wrapped for nobody")
	}
	if _, err := wrap.OpenPair(t.Context(), c, nil, w.Enc, w.Wrapped); err == nil {
		t.Error("a wrap opened with no key")
	}

	long := strings.Repeat("a", math.MaxUint16+1)
	for name, edit := range map[string]func(*wrap.Context){
		"no tenant":          func(c *wrap.Context) { c.Tenant = "" },
		"a long boundary":    func(c *wrap.Context) { c.Boundary = long },
		"a long tenant":      func(c *wrap.Context) { c.Tenant = long },
		"a long purpose":     func(c *wrap.Context) { c.Purpose = long },
		"a recipient's name": func(c *wrap.Context) { c.Recipient = "node-1" },
	} {
		bad := c
		edit(&bad)
		if _, _, err := wrap.SealPair(bad, to, w.DataKey); err == nil {
			t.Errorf("%s: a key was wrapped", name)
		}
		// Sealed with atoom alone for exactly this context, so that only the check stands in the way.
		enc, wrapped, err := to.Seal(info(bad), w.DataKey)
		if err != nil {
			t.Fatal(err)
		}
		own, asked := v.key(t, w.Key).private(t)
		if got, err := wrap.OpenPair(t.Context(), bad, own, enc, wrapped); err == nil || *asked != 0 {
			t.Errorf("%s: OpenPair = %x, %v, after %d agreements", name, got, err, *asked)
		}
	}
}

// FuzzOpenPair gives OpenPair any wrap and any context. The one wrap that opens is the one that was sealed, in its own context, and the
// P-384 half, which is a slow card in life, is asked only for a wrap of the right form for the right recipient. `go test` runs the
// seeds; `just go-fuzz-wrap` explores beyond them.
func FuzzOpenPair(f *testing.F) {
	v := readPairVectors(f)
	add := func(w pairWrap) {
		f.Add([]byte(w.Enc), []byte(w.Wrapped), w.Boundary, w.Tenant, w.Purpose, w.Generation, w.Recipient)
	}
	for _, w := range v.Wraps {
		add(w)
	}
	for _, r := range v.Refused {
		add(r.of(v.wrap(f, r.Wrap)))
	}
	own, asked := v.key(f, ownPair).private(f)
	label := own.Public().Label()
	f.Fuzz(func(t *testing.T, enc, wrapped []byte, boundary, tenant, purpose string, generation uint32, recipient string) {
		c := wrap.Context{Boundary: boundary, Tenant: tenant, Purpose: purpose, Generation: generation, Recipient: recipient}
		*asked = 0
		key, err := wrap.OpenPair(t.Context(), c, own, enc, wrapped)
		if *asked > 1 || (*asked == 1 && (recipient != label || len(enc) != 1665 || len(wrapped) != 48 || tenant == "")) {
			t.Fatalf("%d agreements for %d and %d octets for %q", *asked, len(enc), len(wrapped), recipient)
		}
		same := func(w pairWrap) bool {
			return bytes.Equal(w.Enc, enc) && bytes.Equal(w.Wrapped, wrapped) && w.context() == c
		}
		i := slices.IndexFunc(v.Wraps, same)
		switch {
		case (err == nil) != (i >= 0):
			t.Fatalf("OpenPair = %x, %v, and the wrap is number %d of the vectors", key, err, i)
		case err == nil && !bytes.Equal(key, v.Wraps[i].DataKey):
			t.Fatalf("%s opened to another key", v.Wraps[i].Name)
		case err != nil && key != nil:
			t.Fatal("a refusal gave a key")
		}
	})
}
