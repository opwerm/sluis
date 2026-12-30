//go:build sluis_test

package wrap_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/binary"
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
	"for a pair (ADR 0101; docs/reference/backup-archive.md): a data key of a tenant, one of the boundary and one of a KV store, in the form that the " +
	"member form names, by the pair of the member maker, which is the recipient itself in one of them; and the key of a backup archive, whose own form needs no maker. binding is what the wrap is bound to: \"sluis-wrap-v1\" | u16 len | boundary | u16 len | " +
	"tenant, or the KV store, or - | u16 len | purpose | u32 generation | u16 len | recipient, big-endian. enc is the ML-KEM-1024 ciphertext " +
	"(1568 octets) and an ephemeral P-384 point (97 octets). Bytes are hex. A case of refused takes from the wrap that it names whatever it does not " +
	"say itself, and is opened as a data key; want is the refusal (unwrap: it does not open; recipient: the context is not for the key), and agreements is how often the " +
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
	Form       string  `json:"form,omitempty"` // of the archive alone
	Key        string  `json:"key"`
	Maker      string  `json:"maker,omitempty"` // of the others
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
	Maker      string   `json:"maker,omitempty"`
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
	set(&w.Maker, r.Maker)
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
	if v.Form != wrap.PairForm {
		t.Fatalf("the vectors are of the form %q, and key@'s is %q", v.Form, wrap.PairForm)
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

// info is what a wrap is bound to, written here from the documented layout and not from the code's.
func info(c wrap.Context) []byte {
	b := []byte("sluis-wrap-v1")
	for _, s := range []string{c.Boundary, c.Tenant, c.Purpose} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s))) //nolint:gosec // a string of a test
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint32(b, c.Generation)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.Recipient))) //nolint:gosec // a string of a test
	return append(b, c.Recipient...)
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
	makerPair    = "maker"
	mlkemSwapped = "own, with another ML-KEM-1024 half"
	p384Swapped  = "own, with another P-384 half"
)

// makePairVectors makes the keys, the two wraps of Go and the refused cases, and keeps from old the wraps of Rust and the cases of
// the older form.
func makePairVectors(t *testing.T, old pairVectors) pairVectors {
	t.Helper()
	v := pairVectors{Note: pairVectorNote, Form: wrap.PairForm}
	for _, k := range []pairKey{
		{Name: ownPair, Seed: counted(0x00, pair.SeedSize), Private: counted(0x01, 48)},
		{Name: mlkemSwapped, Seed: counted(0x40, pair.SeedSize), Private: counted(0x01, 48)},
		{Name: p384Swapped, Seed: counted(0x00, pair.SeedSize), Private: counted(0x31, 48)},
		{Name: makerPair, Seed: counted(0x80, pair.SeedSize), Private: counted(0x61, 48)},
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
	maker, _ := v.key(t, makerPair).private(t)
	for _, w := range []pairWrap{
		{Name: "tenant", Boundary: "prod", Tenant: "acme", Purpose: "data", Generation: 1, DataKey: counted(0xa0, 32)},
		{Name: "archive", Boundary: "prod", Tenant: "-", Purpose: "backup-archive", Generation: 1, DataKey: counted(0xc0, 32)},
	} {
		w.MadeBy, w.Key, w.Recipient = "go", ownPair, own.Label
		w.Binding = info(w.context())
		var enc, wrapped []byte
		var err error
		if w.Purpose == "backup-archive" { // whoever makes an archive holds no private key
			w.Form = pair.Form
			enc, wrapped, err = to.Seal(w.Binding, w.DataKey)
		} else {
			w.Maker = makerPair
			enc, wrapped, err = wrap.SealPair(t.Context(), w.context(), maker, to, w.DataKey)
		}
		if err != nil {
			t.Fatal(err)
		}
		w.Enc, w.Wrapped = enc, wrapped
		v.Wraps = append(v.Wraps, w)
	}
	for _, w := range old.Wraps {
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
		enc, wrapped, err := maker.SealTo(t.Context(), to, info(c), key)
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
		add(pairRefusal{Name: half + ", and the wrap bound to its label", Key: name, Recipient: other.Label, Enc: enc, Wrapped: wrapped, Want: "unwrap", Agreements: 2})
		add(pairRefusal{Name: "a wrap for the own pair, bound to the label of the pair with " + half, Enc: enc, Wrapped: wrapped, Want: "unwrap", Agreements: 2})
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
		{Name: "the key of an archive as a data key of the boundary", Wrap: "archive", Maker: makerPair, Purpose: "data"},
		{Name: "the key of an archive as a data key that the recipient made", Wrap: "archive", Maker: ownPair},
	} {
		r.Want, r.Agreements = "unwrap", 2
		add(r)
	}
	add(pairRefusal{Name: "another recipient", Recipient: v.key(t, mlkemSwapped).Label, Want: "recipient"})

	// The maker. The labels in the store choose one of the plan, and the wrap says whether it is the right one.
	for _, r := range []pairRefusal{
		{Name: "the recipient as the maker", Maker: ownPair},
		{Name: "a pair with the recipient's P-384 half as the maker", Maker: mlkemSwapped},
		{Name: "another maker than the recipient itself", Wrap: "boundary", Maker: makerPair},
	} {
		r.Want, r.Agreements = "unwrap", 2
		add(r)
	}
	enc, wrapped, err := to.Seal(w.Binding, w.DataKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, by := range []string{makerPair, ownPair} {
		add(pairRefusal{Name: "sealed in the form without a maker, as made by " + by, Maker: by, Enc: some(enc), Wrapped: some(wrapped), Want: "unwrap", Agreements: 2})
	}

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
		{Name: "the first octet of enc changed", Enc: changed(w.Enc, 0), Agreements: 2},
		{Name: "the last octet of the ML-KEM ciphertext changed", Enc: changed(w.Enc, pair.MLKEM1024Size-1), Agreements: 2},
		{Name: "the first octet of the point changed", Enc: changed(w.Enc, pair.MLKEM1024Size)},
		{Name: "the last octet of enc changed", Enc: changed(w.Enc, len(w.Enc)-1)},
		{Name: "the first octet of wrapped changed", Wrapped: changed(w.Wrapped, 0), Agreements: 2},
		{Name: "the last octet of wrapped changed", Wrapped: changed(w.Wrapped, len(w.Wrapped)-1), Agreements: 2},
	} {
		r.Want = "unwrap"
		add(r)
	}

	// The older form, for the P-384 half alone. No code makes one any more, so its two cases keep their octets: the keys and
	// the context that they were made for never change.
	kept := 0
	for _, r := range old.Refused {
		if strings.HasPrefix(r.Name, "a wrap of the older form") {
			if r.Agreements > 0 { // as long as a wrap of this form, so the key is asked twice
				r.Agreements = 2
			}
			add(r)
			kept++
		}
	}
	if kept != 2 {
		t.Fatalf("%d cases of the older form in the file, want 2: they cannot be made again", kept)
	}
	return v
}

// TestTheVectorsForAPair opens every wrap of the file, which two languages made, and refuses every case of it for the reason
// and at the place that the file says. The binding of each is written here from the documented layout, and opens the wrap with
// atoom's module alone, so the code is bound to no other octets.
//
// verifies: REQ-KEYS-301, REQ-KEYS-331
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
		if err := e.Encode(makePairVectors(t, old)); err != nil {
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
		if !bytes.Equal(info(c), w.Binding) || !bytes.Equal(wrap.Info(c), w.Binding) {
			t.Errorf("%s: the binding is %x", w.Name, w.Binding)
		}
		k := v.key(t, w.Key)
		own, asked := k.private(t)
		if w.Maker == "" { // the archive
			if got, err := own.Open(t.Context(), w.Binding, w.Enc, w.Wrapped); err != nil || !bytes.Equal(got, w.DataKey) || w.Form != pair.Form {
				t.Errorf("%s: %x, %v", w.Name, got, err)
			}
			continue
		}
		maker := v.key(t, w.Maker).recipient(t)
		got, err := wrap.OpenPair(t.Context(), c, own, maker, w.Enc, w.Wrapped)
		if err != nil || !bytes.Equal(got, w.DataKey) || *asked != 2 || w.Form != "" {
			t.Errorf("%s: OpenPair = %x, %v, after %d agreements", w.Name, got, err, *asked)
		}
		if got, err = own.OpenFrom(t.Context(), maker, w.Binding, w.Enc, w.Wrapped); err != nil || !bytes.Equal(got, w.DataKey) {
			t.Errorf("%s: with the binding of the file = %x, %v", w.Name, got, err)
		}
		// A new wrap of the same key is another one, and is bound to the same octets. Making one takes one agreement of the maker.
		theirs, made := v.key(t, w.Maker).private(t)
		enc, wrapped, err := wrap.SealPair(t.Context(), c, theirs, k.recipient(t), w.DataKey)
		if by := *made; err != nil || len(enc) != wrap.PairEncLen || len(wrapped) != wrap.PairWrappedLen || bytes.Equal(enc, w.Enc) || by != 1 {
			t.Fatalf("%s: SealPair = %d and %d octets, %v, after %d agreements", w.Name, len(enc), len(wrapped), err, by)
		}
		if got, err = own.OpenFrom(t.Context(), maker, w.Binding, enc, wrapped); err != nil || !bytes.Equal(got, w.DataKey) {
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
		got, err := wrap.OpenPair(t.Context(), w.context(), own, v.key(t, w.Maker).recipient(t), w.Enc, w.Wrapped)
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
		ctx := context.WithValue(t.Context(), called{}, true)
		maker := v.key(t, w.Maker).recipient(t)
		got, err := wrap.OpenPair(ctx, w.context(), own, maker, w.Enc, w.Wrapped)
		if got != nil || !errors.Is(err, pair.ErrAgree) || errors.Is(err, pair.ErrOpen) || (c.err != nil && !errors.Is(err, errCard)) {
			t.Errorf("%s: OpenPair = %x, %v", name, got, err)
		}
		// The maker's half can fail too, and nothing is made then.
		if enc, wrapped, err := wrap.SealPair(ctx, w.context(), own, k.recipient(t), w.DataKey); enc != nil || wrapped != nil || !errors.Is(err, pair.ErrAgree) {
			t.Errorf("%s: SealPair = %x, %x, %v", name, enc, wrapped, err)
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
	by, sealed := v.key(t, w.Maker).private(t)
	maker := by.Public()

	for _, n := range []int{0, 16, 31, 33} {
		if _, _, err := wrap.SealPair(t.Context(), c, by, to, make([]byte, n)); err == nil {
			t.Errorf("a key of %d octets was wrapped", n)
		}
	}
	if _, _, err := wrap.SealPair(t.Context(), c, by, v.key(t, mlkemSwapped).recipient(t), w.DataKey); !errors.Is(err, wrap.ErrRecipient) {
		t.Errorf("for another pair than the context names: %v", err)
	}
	if _, _, err := wrap.SealPair(t.Context(), c, by, nil, w.DataKey); err == nil {
		t.Error("a key was wrapped for nobody")
	}
	if _, err := wrap.OpenPair(t.Context(), c, nil, maker, w.Enc, w.Wrapped); err == nil {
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
		if _, _, err := wrap.SealPair(t.Context(), bad, by, to, w.DataKey); err == nil {
			t.Errorf("%s: a key was wrapped", name)
		}
		// Sealed with atoom alone for exactly this context, so that only the check stands in the way.
		if *sealed != 0 {
			t.Errorf("%s: the maker's half was asked %d times", name, *sealed)
		}
		enc, wrapped, err := by.SealTo(t.Context(), to, info(bad), w.DataKey)
		if err != nil {
			t.Fatal(err)
		}
		*sealed = 0
		own, asked := v.key(t, w.Key).private(t)
		if got, err := wrap.OpenPair(t.Context(), bad, own, maker, enc, wrapped); err == nil || *asked != 0 {
			t.Errorf("%s: OpenPair = %x, %v, after %d agreements", name, got, err, *asked)
		}
	}
}

// FuzzOpenPair gives OpenPair any wrap and any context. The one wrap that opens is the one that was sealed, in its own context, and the
// P-384 half, which is a slow card in life, is asked only for a wrap of the right lengths for the right recipient. `go test` runs the
// seeds; `just go-fuzz-wrap` explores beyond them.
func FuzzOpenPair(f *testing.F) {
	v := readPairVectors(f)
	add := func(w pairWrap) {
		f.Add([]byte(w.Enc), []byte(w.Wrapped), w.Boundary, w.Tenant, w.Purpose, w.Generation, w.Recipient)
	}
	for _, w := range v.Wraps {
		add(w)
	}
	maker := v.key(f, makerPair).recipient(f)
	for _, r := range v.Refused {
		add(r.of(v.wrap(f, r.Wrap)))
	}
	own, asked := v.key(f, ownPair).private(f)
	label := own.Public().Label()
	f.Fuzz(func(t *testing.T, enc, wrapped []byte, boundary, tenant, purpose string, generation uint32, recipient string) {
		c := wrap.Context{Boundary: boundary, Tenant: tenant, Purpose: purpose, Generation: generation, Recipient: recipient}
		*asked = 0
		key, err := wrap.OpenPair(t.Context(), c, own, maker, enc, wrapped)
		if *asked > 2 || (*asked > 0 && (recipient != label || len(enc) != 1665 || len(wrapped) != 48 || tenant == "")) {
			t.Fatalf("%d agreements for %d and %d octets for %q", *asked, len(enc), len(wrapped), recipient)
		}
		same := func(w pairWrap) bool {
			return w.Maker == makerPair && bytes.Equal(w.Enc, enc) && bytes.Equal(w.Wrapped, wrapped) && w.context() == c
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
