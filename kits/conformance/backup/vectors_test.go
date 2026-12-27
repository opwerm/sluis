package backup

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// vectorKey is a P-384 key; or a pair, when it has the seed of an ML-KEM-1024 key: then public is both halves and thumbprint its label.
type vectorKey struct {
	MLKEM1024Seed string `json:"mlkem1024_seed,omitempty"`
	Private       string `json:"private"`
	Public        []byte `json:"public"`
	Thumbprint    string `json:"thumbprint"`
}

// archive is one whole archive: in the vectors, or in a file beside them.
type archive struct {
	Name   string `json:"name"`
	File   string `json:"file,omitempty"`
	Base64 []byte `json:"base64,omitempty"`
	SHA384 string `json:"sha384"`
}

// part is some bytes of an archive, up to but not including `to`, or bytes of its own.
type part struct {
	Of   string `json:"of,omitempty"`
	From int    `json:"from,omitempty"`
	To   int    `json:"to,omitempty"`
	Hex  string `json:"hex,omitempty"`
}

type vectorCase struct {
	Name  string  `json:"name"`
	Key   string  `json:"key"`
	Parts []part  `json:"parts"`
	Want  *string `json:"want"`
}

type vectorFile struct {
	About    string               `json:"about"`
	Keys     map[string]vectorKey `json:"keys"`
	State    state                `json:"state"`
	Archives []archive            `json:"archives"`
	Cases    []vectorCase         `json:"cases"`
}

const about = "The backup archive (docs/reference/backup-archive.md). An archive to read is the parts of a case, one after the other, " +
	"opened with the private key of its key (a P-384 scalar, for tests only; a pair has the seed of an ML-KEM-1024 key beside it, public is then " +
	"both public halves, and thumbprint the label of the pair). want is null for an archive that is whole, or the name of the " +
	"refusal. state is what the archive small holds, so that a writer can be held to its tar. Made by " +
	"`go test ./kits/conformance/backup -update`; written-by-rust.archive and written-by-rust-pair.archive hold the same state, written by " +
	"kits/rust/sluis-backup."

func some(boundary, id string, version uint64, value string) item {
	return item{Address: boundary + "/" + id, Value: []byte(value), Version: fmt.Sprint(version)}
}

func smallState() state {
	revocation := some("dev", "-/key-revocation/a-key", 1, "the value of a revocation")
	person := some("dev", "acme/person/0a", 18446744073709551615, "\x00\xff sealed, still sealed")
	person.Indexes = []index{{"email", []byte("keyed hash 1")}, {"email", []byte("keyed hash 2")}, {"subject", []byte{0}}}
	other := some("dev", "example/person/7", 2, "")
	other.ExpiresAt = "2027-01-01T00:00:00.500Z"
	return state{
		Boundary: "dev", ConfigDigest: digest([]byte("a config snapshot")), CreatedAt: "2026-12-24T17:00:00Z",
		// Later by a fraction of the same second, which the text does not show by sorting.
		ReadUntil: "2026-12-24T17:00:00.250Z", Release: "v2.0.0-alpha.3", SchemaVersion: "v2alpha1",
		Files: []kindFile{
			{"key-revocation", []item{revocation}},
			{"person", []item{person, other}},
			{"tombstone", []item{}},
		},
	}
}

// oneState is the least state that a change of a manifest or an item needs.
func oneState() state {
	s := smallState()
	s.Files = []kindFile{{"person", []item{
		some("dev", "acme/person/a", 1, "a"), some("dev", "acme/person/b", 2, "b"),
	}}}
	return s
}

// chunksState fills exactly three chunks, the last one too.
func chunksState(name string) state {
	s := oneState()
	fit := func(n int) int {
		s.Files[0].Items = nil
		for i := range 40 {
			s.Files[0].Items = append(s.Files[0].Items,
				some("dev", fmt.Sprintf("acme/person/%s-%02d", name, i), 1, strings.Repeat("x", n)))
		}
		size := 0
		for _, i := range s.Files[0].Items {
			size += len(canonical(i)) + 1
		}
		return size
	}
	// The manifest takes three blocks with its header, the header of the file one, the end two; the file fills what is left.
	want := 3*chunk - 6*512
	for n := 3000; ; n++ {
		if size := fit(n); size > want-512 && size <= want {
			return s
		}
	}
}

func vectorsNow(t *testing.T) (vectorFile, map[string][]byte) {
	t.Helper()
	nonces = 0
	v := vectorFile{About: about, Keys: map[string]vectorKey{}, State: smallState()}
	for _, n := range []string{"restore", "recovery", "stranger"} {
		k := seeded(n)
		der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		v.Keys[n] = vectorKey{"", hex.EncodeToString(k.Bytes()), der, thumbprint(k.PublicKey())}
	}
	for _, n := range []string{"pair", "other-pair"} {
		h := holderOf(n)
		v.Keys[n] = vectorKey{hex.EncodeToString(mlkemSeed(n)), hex.EncodeToString(h.p384.Bytes()), h.public(), h.name()}
	}
	data := map[string][]byte{}
	add := func(name, file string, b []byte) {
		data[name] = b
		a := archive{Name: name, File: file, SHA384: digest(b)}
		if file == "" {
			a.Base64 = b
		}
		v.Archives = append(v.Archives, a)
	}
	whole := func(of string) []part { return []part{{Of: of, To: len(data[of])}} }
	one := func(name, key, want string, parts ...part) {
		c := vectorCase{Name: name, Key: key, Parts: parts}
		if want != "" {
			c.Want = &want
		}
		v.Cases = append(v.Cases, c)
	}

	// ---- Archives that are whole
	add("small", "", makeArchive("small", smallState(), change{}))
	add("three-chunks", "three-chunks.archive", makeArchive("three-chunks", chunksState("a"), change{}))
	add("three-chunks-other", "three-chunks-other.archive", makeArchive("three-chunks-other", chunksState("b"), change{}))
	if n := len(data["three-chunks"]) - headLen(data["three-chunks"]); n != 3*(chunk+overhead) {
		t.Fatalf("three-chunks has %d bytes of chunks", n)
	}
	rust, err := os.ReadFile(rustArchive)
	if err != nil {
		t.Fatal(err)
	}
	add("written-by-rust", rustArchive, rust)
	one("the restore key opens it", "restore", "", whole("small")...)
	one("the recovery key opens it", "recovery", "", whole("small")...)
	one("an archive of three whole chunks", "restore", "", whole("three-chunks")...)
	one("another one", "restore", "", whole("three-chunks-other")...)
	one("an archive that the Rust library wrote", "restore", "", whole("written-by-rust")...)
	one("the same with the recovery key", "recovery", "", whole("written-by-rust")...)
	add("unknown-method", "", makeArchive("unknown-method", oneState(), change{stanzas: func(_ []byte, s []stanza) []stanza {
		return []stanza{{[]byte{}, "ANOTHER-METHOD", thumbprint(seeded("stranger").PublicKey()), []byte("opaque")}, s[0]}
	}}))
	one("a recipient of a method that the reader does not know is passed over", "restore", "", whole("unknown-method")...)
	one("and its key does not open it", "stranger", "no-key", whole("unknown-method")...)
	one("a key that is no recipient", "stranger", "no-key", whole("small")...)

	// ---- The first line
	n := len(data["small"])
	one("nothing", "restore", "not-an-archive")
	one("another file", "restore", "not-an-archive", part{Hex: hex.EncodeToString([]byte("age-encryption.org/v1\n"))})
	one("cut off in the first line", "restore", "not-an-archive", part{Of: "small", To: 10})
	one("version 2", "restore", "version",
		part{Of: "small", To: len(magic) - 2}, part{Hex: "32"}, part{Of: "small", From: len(magic) - 1, To: n})

	// ---- The chunks: each fault with everything else as it was
	const c = chunk + overhead
	name := "three-chunks"
	h, end := headLen(data[name]), len(data[name])
	of := func(from, to int) part { return part{Of: name, From: from, To: to} }
	flip := func(name, key, want, archive string, at int) {
		one(name, key, want, part{Of: archive, To: at}, part{Hex: hex.EncodeToString([]byte{data[archive][at] ^ 1})},
			part{Of: archive, From: at + 1, To: len(data[archive])})
	}
	one("cut off before the first chunk", "restore", "chunk", of(0, h))
	one("cut off between two chunks", "restore", "chunk", of(0, h+2*c))
	one("cut off inside the last chunk", "restore", "chunk", of(0, end-1))
	one("cut off inside the nonce of the last chunk", "restore", "chunk", of(0, h+2*c+5))
	one("the first chunk is missing", "restore", "chunk", of(0, h), of(h+c, end))
	one("a chunk in the middle is missing", "restore", "chunk", of(0, h+c), of(h+2*c, end))
	one("the first two chunks are swapped", "restore", "chunk", of(0, h), of(h+c, h+2*c), of(h, h+c), of(h+2*c, end))
	one("the last two chunks are swapped", "restore", "chunk", of(0, h+c), of(h+2*c, end), of(h+c, h+2*c))
	one("a chunk is there twice", "restore", "chunk", of(0, h+c), of(h, end))
	one("the last chunk is there twice", "restore", "chunk", of(0, end), of(h+2*c, end))
	other := headLen(data["three-chunks-other"])
	one("a chunk of another archive in its place", "restore", "chunk",
		of(0, h+c), part{Of: "three-chunks-other", From: other + c, To: other + 2*c}, of(h+2*c, end))
	one("the header of one archive and the chunks of another", "restore", "chunk",
		of(0, h), part{Of: "three-chunks-other", From: other, To: len(data["three-chunks-other"])})
	one("a byte after the end", "restore", "chunk", of(0, end), part{Hex: "00"})
	flip("a changed nonce", "restore", "chunk", name, h+c)
	flip("a changed byte of the manifest", "restore", "chunk", name, h+12+600)
	flip("a changed byte of an item", "restore", "chunk", name, h+2*c+12+100)
	flip("a changed tag", "restore", "chunk", name, end-1)
	one("cut off by one byte, a small archive", "restore", "chunk", part{Of: "small", To: n - 1})

	// ---- The header, changed by someone without the archive key
	var hd header
	hl := bytes.IndexByte(data["small"][len(magic):], '\n')
	if err := parse(data["small"][len(magic):len(magic)+hl], &hd); err != nil {
		t.Fatal(err)
	}
	line := func(b []byte) []part {
		return []part{{Of: "small", To: len(magic)}, {Hex: hex.EncodeToString(b)}, {Of: "small", From: len(magic) + hl, To: n}}
	}
	changed := func(f func(*header)) []part {
		h := hd
		h.Salt = slices.Clone(h.Salt)
		h.Recipients = slices.Clone(h.Recipients)
		for i := range h.Recipients {
			h.Recipients[i].Enc = slices.Clone(h.Recipients[i].Enc)
			h.Recipients[i].Wrapped = slices.Clone(h.Recipients[i].Wrapped)
		}
		f(&h)
		return line(canonical(h))
	}
	stranger := wrap("someone else", make([]byte, 32), "dev", seeded("stranger").PublicKey())
	one("cut off in the header", "restore", "header", part{Of: "small", To: len(magic) + 40})
	one("cut off in the MAC", "restore", "header", part{Of: "small", To: headLen(data["small"]) - 9})
	one("another salt", "restore", "header-mac", changed(func(h *header) { h.Salt[0] ^= 1 })...)
	one("a recipient removed", "restore", "header-mac", changed(func(h *header) { h.Recipients = h.Recipients[:1] })...)
	one("a recipient added", "restore", "header-mac", changed(func(h *header) { h.Recipients = append(h.Recipients, stranger) })...)
	one("the added recipient cannot open it either", "stranger", "header-mac",
		changed(func(h *header) { h.Recipients = append(h.Recipients, stranger) })...)
	one("the recipients in another order", "restore", "header-mac", changed(func(h *header) { slices.Reverse(h.Recipients) })...)
	one("the wrap of the other recipient changed", "restore", "header-mac",
		changed(func(h *header) { h.Recipients[1].Wrapped[0] ^= 1 })...)
	one("the reader's own wrap changed", "recovery", "unwrap", changed(func(h *header) { h.Recipients[1].Wrapped[0] ^= 1 })...)
	one("another ephemeral key", "restore", "unwrap",
		changed(func(h *header) { h.Recipients[0].Enc = h.Recipients[1].Enc })...)
	one("an ephemeral key that is not on the curve", "restore", "unwrap", changed(func(h *header) { h.Recipients[0].Enc[96] ^= 1 })...)
	one("another boundary", "restore", "unwrap", changed(func(h *header) { h.Boundary = "prod" })...)
	flip("a changed MAC", "restore", "header-mac", "small", headLen(data["small"])-20)
	one("a header with a space", "restore", "header", line(slices.Concat([]byte("{ "), canonical(hd)[1:]))...)
	one("a header with a field that does not exist", "restore", "header",
		line(slices.Concat([]byte(`{"a":1,`), canonical(hd)[1:]))...)
	one("no recipient", "restore", "header", changed(func(h *header) { h.Recipients = []stanza{} })...)
	one("a recipient twice", "restore", "header",
		changed(func(h *header) { h.Recipients = append(h.Recipients, h.Recipients[0]) })...)
	one("seventeen recipients", "restore", "header", changed(func(h *header) {
		for i := range 15 {
			h.Recipients = append(h.Recipients, wrap("many", make([]byte, 32), "dev", seeded(fmt.Sprint(i)).PublicKey()))
		}
	})...)
	one("a salt of 16 bytes", "restore", "header", changed(func(h *header) { h.Salt = h.Salt[:16] })...)

	// ---- What only a holder of the archive key can write
	faulty := func(name, want string, s state, ch change) {
		id := strings.ReplaceAll(name, " ", "-")
		if ch.recipients == nil && ch.stanzas == nil {
			ch.recipients = []string{"restore"}
		}
		add(id, "", makeArchive(id, s, ch))
		one(name, "restore", want, whole(id)...)
	}
	add("two-archive-keys", "", makeArchive("two-archive-keys", oneState(), change{stanzas: func(_ []byte, s []stanza) []stanza {
		return []stanza{s[0], wrap("two-archive-keys", make([]byte, 32), "dev", seeded("recovery").PublicKey())}
	}}))
	one("the wraps hold two keys: the first opens", "restore", "", whole("two-archive-keys")...)
	one("the wraps hold two keys: the second does not", "recovery", "header-mac", whole("two-archive-keys")...)

	m := func(name, want string, f func(*manifest)) { faulty(name, want, oneState(), change{manifest: f}) }
	m("the count of a kind is wrong", "file", func(m *manifest) { m.Files[0].Items = 1 })
	m("the digest of a kind is wrong", "file", func(m *manifest) { m.Files[0].SHA384 = digest(nil) })
	m("the size of a kind is wrong", "tar", func(m *manifest) { m.Files[0].Bytes-- })
	m("the manifest names another boundary", "manifest", func(m *manifest) { m.Boundary = "prod" })
	m("the manifest names another recipient", "manifest", func(m *manifest) { m.Recipients[0] = thumbprint(seeded("stranger").PublicKey()) })
	m("the manifest names one recipient too many", "manifest",
		func(m *manifest) { m.Recipients = append(m.Recipients, thumbprint(seeded("stranger").PublicKey())) })
	m("the manifest has version 2", "version", func(m *manifest) { m.FormatVersion = 2 })
	m("the manifest names a kind that is not in the tar", "tar",
		func(m *manifest) { m.Files = append(m.Files, file{0, 0, "tombstone", digest(nil)}) })
	m("the manifest leaves out a kind that is in the tar", "tar", func(m *manifest) { m.Files = []file{} })
	window := func(name, want, from, until string) {
		m(name, want, func(m *manifest) { m.CreatedAt, m.ReadUntil = from, until })
	}
	window("read_until is created_at", "", "2026-12-24T17:00:00Z", "2026-12-24T17:00:00Z")
	window("read_until is earlier than created_at", "read-window", "2026-12-24T17:00:00Z", "2026-12-24T16:59:59Z")
	// As text, the earlier of these two sorts after the later.
	window("read_until is earlier than created_at by a fraction", "read-window",
		"2026-12-24T17:00:00.500Z", "2026-12-24T17:00:00Z")
	window("read_until is not a time in UTC", "manifest", "2026-12-24T17:00:00Z", "2026-12-24T18:00:00+01:00")
	e := func(name, want string, f func([]byte) []byte) { faulty(name, want, oneState(), change{encoded: f}) }
	e("a manifest without read_until", "manifest", func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"read_until":"2026-12-24T17:00:00.250Z",`), nil, 1)
	})
	e("a manifest of version 2 with other fields", "version", func([]byte) []byte { return []byte(`{"format_version":2,"new":{}}`) })
	e("a manifest with no version", "manifest", func([]byte) []byte { return []byte(`{}`) })
	e("a manifest with a space", "manifest", func(b []byte) []byte { return append([]byte("{ "), b[1:]...) })
	e("a manifest with a field that does not exist", "manifest", func(b []byte) []byte { return append([]byte(`{"a":1,`), b[1:]...) })
	two := smallState()
	faulty("the kinds are not sorted", "manifest", two, change{
		manifest: func(m *manifest) { slices.Reverse(m.Files) },
		entries:  func(e []entry) []entry { slices.Reverse(e[1:]); return e },
	})

	x := func(name string, f func([]entry) []entry) { faulty(name, "tar", oneState(), change{entries: f}) }
	x("the manifest is not first", func(e []entry) []entry { slices.Reverse(e); return e })
	x("a file more than the manifest names", func(e []entry) []entry { return append(e, entry{"dev", "zone.jsonl", nil}) })
	x("a file under another name", func(e []entry) []entry { e[1].name = "persons.jsonl"; return e })
	x("a file of another boundary", func(e []entry) []entry { e[1].dir = "prod"; return e })
	y := func(name string, f func([]byte) []byte) { faulty(name, "tar", oneState(), change{tar: f}) }
	y("a tar without its end", func(b []byte) []byte { return b[:len(b)-1024] })
	y("a tar with something after its end", func(b []byte) []byte { return append(b, make([]byte, 512)...) })
	y("a tar with something in its padding", func(b []byte) []byte { b[len(b)-1025] = 1; return b })
	y("a tar with another mode", func(b []byte) []byte {
		h := b[:512]
		h[104] = '4' // 0640 in place of 0600, and the checksum with it
		sum := 256
		for i, c := range h {
			if i < 148 || i >= 156 {
				sum += int(c)
			}
		}
		copy(h[148:], fmt.Sprintf("%06o", sum))
		return b
	})

	i := func(name string, f func([]byte) []byte) {
		faulty(name, "item", oneState(), change{body: func(_ string, b []byte) []byte { return f(b) }})
	}
	replace := func(from, to string) func([]byte) []byte {
		return func(b []byte) []byte {
			if !bytes.Contains(b, []byte(from)) {
				t.Fatalf("no %q in %s", from, b)
			}
			return bytes.Replace(b, []byte(from), []byte(to), 1)
		}
	}
	i("the items are not sorted", func(b []byte) []byte {
		l := bytes.SplitAfter(b, []byte("\n"))
		return slices.Concat(l[1], l[0])
	})
	i("an item is there twice", replace("person/b", "person/a"))
	i("an item is not canonical", replace(`,"value"`, `, "value"`))
	i("an item has a field that does not exist", replace(`{"address"`, `{"a":1,"address"`))
	i("an item is of another kind", replace("acme/person/a", "acme/persona/a"))
	i("an item is of another boundary", replace("dev/", "prod/"))
	i("an item has version 0", replace(`"version":"1"`, `"version":"0"`))
	i("an item has a version with a zero before it", replace(`"version":"1"`, `"version":"01"`))
	i("an item has a version that is a number", replace(`"version":"1"`, `"version":1`))
	i("an item has a value that is not base64", replace(`"YQ=="`, `"YQ"`))
	i("an item has a time that is not in UTC", replace(`,"value"`, `,"expires_at":"2027-01-01T00:00:00+01:00","value"`))
	i("the last item has no newline", func(b []byte) []byte { return b[:len(b)-1] })
	i("an empty line", replace("\n", "\n\n"))

	// ---- A recipient that is a pair of an ML-KEM-1024 key and a P-384 key
	add("pair", "", makeArchive("pair", smallState(), change{recipients: []string{"pair", "recovery"}}))
	if rust, err = os.ReadFile(rustPairArchive); err != nil {
		t.Fatal(err)
	}
	add("written-by-rust-pair", rustPairArchive, rust)
	for _, of := range []string{"pair", "written-by-rust-pair"} {
		by := map[string]string{"pair": "an archive for a pair", "written-by-rust-pair": "one for a pair that the Rust library wrote"}[of]
		one(by+": the pair opens it", "pair", "", whole(of)...)
		one(by+": the P-384 key beside the pair opens it", "recovery", "", whole(of)...)
		one(by+": another pair does not", "other-pair", "no-key", whole(of)...)
		one(by+": a P-384 key that is no recipient does not", "restore", "no-key", whole(of)...)
	}
	b := data["pair"]
	var ph header
	if err := parse(b[len(magic):len(magic)+bytes.IndexByte(b[len(magic):], '\n')], &ph); err != nil {
		t.Fatal(err)
	}
	own, me, them := ph.Recipients[0], holderOf("pair").name(), holderOf("other-pair").name()
	text := base64.StdEncoding.EncodeToString
	enc, wrapped := text(own.Enc), text(own.Wrapped)
	// swap puts one text of the header in the place of another, by someone without the archive key.
	swap := func(name, key, want, from, to string) {
		at := bytes.Index(b, []byte(from))
		if at < 0 || bytes.Count(b, []byte(from)) != 1 {
			t.Fatalf("%s: %q does not stand once in the header", name, from)
		}
		one("an archive for a pair: "+name, key, want, part{Of: "pair", To: at}, part{Hex: hex.EncodeToString([]byte(to))},
			part{Of: "pair", From: at + len(from), To: len(b)})
	}
	flipped := func(b []byte, at int) string {
		b = slices.Clone(b)
		b[at] ^= 1
		return text(b)
	}
	const head = 32         // characters of a text that stand once in the header
	tail := len(enc) - head // and those at its end: enc fills whole groups of base64
	swap("the first octet of enc changed", "pair", "unwrap", enc[:head], flipped(own.Enc, 0)[:head])
	swap("the last octet of enc changed", "pair", "unwrap", enc[tail:], flipped(own.Enc, len(own.Enc)-1)[tail:])
	swap("the first octet of wrapped changed", "pair", "unwrap", wrapped, flipped(own.Wrapped, 0))
	swap("the last octet of wrapped changed", "pair", "unwrap", wrapped, flipped(own.Wrapped, len(own.Wrapped)-1))
	swap("the wrap for the pair changed, read by the other recipient", "recovery", "header-mac", wrapped, flipped(own.Wrapped, 0))
	swap("another boundary", "pair", "unwrap", `"boundary":"dev"`, `"boundary":"prod"`)
	swap("another pair in its place", "pair", "no-key", me, them)
	swap("another pair in its place, which cannot open it either", "other-pair", "unwrap", me, them)
	swap("a later form, which the reader does not know", "pair", "no-key", pairMethod, "atoom-key-pair-v2")
	swap("a later form, read by the other recipient", "recovery", "header-mac", pairMethod, "atoom-key-pair-v2")
	swap("the method of a P-384 key", "pair", "header", pairMethod, method)
	swap("enc without its last octet", "pair", "header", enc[tail:], text(own.Enc[:len(own.Enc)-1])[tail:])
	swap("enc with one octet more", "pair", "header", enc[tail:], text(append(slices.Clone(own.Enc), 0))[tail:])
	swap("wrapped without its last octet", "pair", "header", wrapped, text(own.Wrapped[:len(own.Wrapped)-1]))
	swap("wrapped with one octet more", "pair", "header", wrapped, text(append(slices.Clone(own.Wrapped), 0)))
	swap("a label without its last character", "pair", "header", me, me[:51])
	swap("a label with one character more", "pair", "header", me, me+"a")
	swap("a label in capitals", "pair", "header", me, strings.ToUpper(me))
	swap("a label in another spelling", "pair", "header", me, me[:51]+"b")
	swap("a thumbprint in the place of the label", "pair", "header", me, thumbprint(holderOf("pair").p384.PublicKey()))
	return v, data
}

// headLen is the length of the three lines before the chunks.
func headLen(b []byte) int {
	n := 0
	for range 3 {
		n += bytes.IndexByte(b[n:], '\n') + 1
	}
	return n
}

// TestTheVectorsAreTheOnesThisPackageMakes holds the committed files to the maker, so that nobody edits a vector by hand.
//
// verifies: REQ-BACKUP-006
func TestTheVectorsAreTheOnesThisPackageMakes(t *testing.T) {
	v, data := vectorsNow(t)
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	if err := e.Encode(v); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{vectors: b.Bytes()}
	for _, a := range v.Archives {
		if a.File != "" && a.File != rustArchive && a.File != rustPairArchive {
			files[a.File] = data[a.Name]
		}
	}
	for name, want := range files {
		if *update {
			if err := os.WriteFile(name, want, 0o644); err != nil { //nolint:gosec // a file of the repository
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, want) { //nolint:gosec // a name of this file
			t.Errorf("%s is not what the maker makes: run `go test ./kits/conformance/backup -update` (%v)", name, err)
		}
	}
}

func read(t *testing.T) (vectorFile, map[string][]byte) {
	t.Helper()
	b, err := os.ReadFile(vectors)
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	data := map[string][]byte{}
	for _, a := range v.Archives {
		data[a.Name] = a.Base64
		if a.File != "" {
			if data[a.Name], err = os.ReadFile(a.File); err != nil {
				t.Fatal(err)
			}
		}
		if digest(data[a.Name]) != a.SHA384 {
			t.Fatalf("%s: another digest", a.Name)
		}
	}
	return v, data
}

// TestASecondReaderGivesEachVectorItsVerdict reads the vectors as a tool outside sluis would, with this package and archive/tar.
//
// verifies: REQ-BACKUP-006, REQ-BACKUP-040, REQ-BACKUP-044, REQ-BACKUP-049
func TestASecondReaderGivesEachVectorItsVerdict(t *testing.T) {
	v, data := read(t)
	if len(v.Cases) < 80 {
		t.Fatalf("%d cases: the vectors lost some", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var b []byte
			for _, p := range c.Parts {
				own, err := hex.DecodeString(p.Hex)
				if err != nil {
					t.Fatal(err)
				}
				b = append(append(b, data[p.Of][p.From:p.To]...), own...)
			}
			_, err := open(b, holderOf(c.Key))
			var got refused
			errors.As(err, &got)
			want := ""
			if c.Want != nil {
				want = *c.Want
			}
			if string(got) != want {
				t.Fatalf("refused as %q, want %q", got, want)
			}
		})
	}
}

// laterStanza is of a method that no reader knows yet, each field as long as given.
func laterStanza(recipient string, enc, wrapped int) stanza {
	return stanza{bytes.Repeat([]byte{1}, enc), "LATER-METHOD", recipient, bytes.Repeat([]byte{2}, wrapped)}
}

func verdict(b []byte, key string) string {
	_, err := open(b, holderOf(key))
	var got refused
	errors.As(err, &got)
	return string(got)
}

// TestAStanzaOfAnUnknownMethodIsPassedOver gives the Go reader the archives that the tests of the Rust library give theirs.
//
// verifies: REQ-BACKUP-090
func TestAStanzaOfAnUnknownMethodIsPassedOver(t *testing.T) {
	made := func(f func(own stanza) []stanza) []byte {
		return makeArchive("later", oneState(), change{stanzas: func(_ []byte, s []stanza) []stanza { return f(s[0]) }})
	}
	long := laterStanza(strings.Repeat("x-_9", 32), 4096, 4096)
	for name, c := range map[string]struct {
		archive []byte
		want    string
	}{
		"unknown first":        {made(func(own stanza) []stanza { return []stanza{long, own} }), ""},
		"unknown last":         {made(func(own stanza) []stanza { return []stanza{own, long} }), ""},
		"the shortest fields":  {made(func(own stanza) []stanza { return []stanza{laterStanza("a", 0, 1), own} }), ""},
		"unknown only":         {made(func(stanza) []stanza { return []stanza{long} }), "no-key"},
		"a header over 64 KiB": {made(func(own stanza) []stanza { return append(manyLater(6), own) }), "header"},
		"a header below it":    {made(func(own stanza) []stanza { return append(manyLater(5), own) }), ""},
	} {
		if got := verdict(c.archive, "restore"); got != c.want {
			t.Errorf("%s: refused as %q, want %q", name, got, c.want)
		}
	}
}

func manyLater(n int) []stanza {
	var s []stanza
	for i := range n {
		s = append(s, laterStanza(fmt.Sprintf("later-%d", i), 4096, 4096))
	}
	return s
}

// TestAStanzaIsHeldToTheBoundsOfItsMethod changes the header of a whole archive without its key: what is outside the bounds is
// refused for its form, and what is within them by the MAC, which covers the stanzas that the reader passes over too.
//
// verifies: REQ-BACKUP-090
func TestAStanzaIsHeldToTheBoundsOfItsMethod(t *testing.T) {
	whole := makeArchive("later", oneState(), change{stanzas: func(_ []byte, s []stanza) []stanza {
		return []stanza{laterStanza("later-key", 40, 40), s[0]}
	}})
	if got := verdict(whole, "restore"); got != "" {
		t.Fatalf("the archive is refused as %q", got)
	}
	line, rest, _ := bytes.Cut(whole[len(magic):], []byte("\n"))
	me := thumbprint(seeded("restore").PublicKey())
	const unknown, own = 0, 1
	for _, c := range []struct {
		name string
		at   int
		edit func(*stanza)
		want string
	}{
		{"another enc", unknown, func(s *stanza) { s.Enc[0] ^= 1 }, "header-mac"},
		{"another wrapped", unknown, func(s *stanza) { s.Wrapped[0] ^= 1 }, "header-mac"},
		{"another recipient", unknown, func(s *stanza) { s.Recipient = "another" }, "header-mac"},
		{"another method", unknown, func(s *stanza) { s.Method = "ANOTHER-METHOD" }, "header-mac"},
		{"the longest enc", unknown, func(s *stanza) { s.Enc = make([]byte, 4096) }, "header-mac"},
		{"the longest wrapped", unknown, func(s *stanza) { s.Wrapped = make([]byte, 4096) }, "header-mac"},
		{"the longest recipient", unknown, func(s *stanza) { s.Recipient = strings.Repeat("a", 128) }, "header-mac"},
		{"enc too long", unknown, func(s *stanza) { s.Enc = make([]byte, 4097) }, "header"},
		{"wrapped too long", unknown, func(s *stanza) { s.Wrapped = make([]byte, 4097) }, "header"},
		{"wrapped empty", unknown, func(s *stanza) { s.Wrapped = []byte{} }, "header"},
		{"recipient too long", unknown, func(s *stanza) { s.Recipient = strings.Repeat("a", 129) }, "header"},
		{"recipient empty", unknown, func(s *stanza) { s.Recipient = "" }, "header"},
		{"recipient with a dot", unknown, func(s *stanza) { s.Recipient = "a.b" }, "header"},
		{"method too long", unknown, func(s *stanza) { s.Method = strings.Repeat("m", 65) }, "header"},
		{"method with an underscore", unknown, func(s *stanza) { s.Method = "a_method" }, "header"},

		{"P-384: enc too long", own, func(s *stanza) { s.Enc = make([]byte, 1025) }, "header"},
		{"P-384: wrapped too long", own, func(s *stanza) { s.Wrapped = make([]byte, 1025) }, "header"},
		{"P-384: wrapped empty", own, func(s *stanza) { s.Wrapped = []byte{} }, "header"},
		{"P-384: a short thumbprint", own, func(s *stanza) { s.Recipient = me[1:] }, "header"},
		{"P-384: a long thumbprint", own, func(s *stanza) { s.Recipient = me + "A" }, "header"},
		{"P-384: a short enc", own, func(s *stanza) { s.Enc = s.Enc[:96] }, "unwrap"},
		{"P-384: a short wrapped", own, func(s *stanza) { s.Wrapped = s.Wrapped[:39] }, "unwrap"},
	} {
		var h header
		if err := parse(line, &h); err != nil {
			t.Fatal(err)
		}
		c.edit(&h.Recipients[c.at])
		if got := verdict(slices.Concat([]byte(magic), canonical(h), []byte("\n"), rest), "restore"); got != c.want {
			t.Errorf("%s: refused as %q, want %q", c.name, got, c.want)
		}
	}
}

// TestTheArchiveOfTheRustLibraryHoldsTheState reads what the library wrote, and what the maker made, down to each item.
//
// verifies: REQ-BACKUP-006, REQ-BACKUP-050
func TestTheArchiveOfTheRustLibraryHoldsTheState(t *testing.T) {
	v, data := read(t)
	for name, keys := range map[string][]string{
		"small": {"restore", "recovery"}, "written-by-rust": {"restore", "recovery"},
		"pair": {"pair", "recovery"}, "written-by-rust-pair": {"pair", "recovery"},
	} {
		for _, key := range keys {
			o, err := open(data[name], holderOf(key))
			if err != nil {
				t.Fatalf("%s, %s: %v", name, key, err)
			}
			m, s := o.manifest, v.State
			if m.Boundary != s.Boundary || m.ConfigDigest != s.ConfigDigest || m.CreatedAt != s.CreatedAt || m.FormatVersion != 1 ||
				m.ReadUntil != s.ReadUntil || m.Release != s.Release || m.SchemaVersion != s.SchemaVersion ||
				!slices.Equal(m.Recipients, []string{v.Keys[keys[0]].Thumbprint, v.Keys[keys[1]].Thumbprint}) {
				t.Errorf("%s: the manifest is %+v", name, m)
			}
			if !reflect.DeepEqual(o.files, s.Files) {
				t.Errorf("%s: the items are\n%+v, want\n%+v", name, o.files, s.Files)
			}
		}
	}
}
