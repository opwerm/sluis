// Package backup holds the vectors of the backup archive (docs/reference/backup-archive.md) and a second implementation of the
// format, in Go and only for tests: it makes the vectors, and it reads them and an archive that the Rust library wrote with
// archive/tar, so that the format is what the page says and not what one library does (REQ-BACKUP-006).
//
// The maker takes fixed keys and counts its nonces, so that the same vectors come out of every run. That is for vectors alone: a
// writer of archives takes both from the library's random generator.
package backup

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"

	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	josecipher "github.com/go-jose/go-jose/v4/cipher"
)

var update = flag.Bool("update", false, "write the vectors")

const (
	magic      = "sluis-backup-archive/v1\n"
	method     = "ECDH-P384-HKDF-SHA384-A256KW"
	pairMethod = "atoom-key-pair-v1"
	chunk      = 64 * 1024
	overhead   = 12 + 16
	// The longest header line, with its newline.
	headerMax = 64 * 1024
	vectors   = "archive-vectors.json"
	// What the Rust library wrote of the state of the archive `small`, for two P-384 keys, and for a pair and a P-384 key;
	// `cargo test -p sluis-backup -- --ignored` writes both again.
	rustArchive     = "written-by-rust.archive"
	rustPairArchive = "written-by-rust-pair.archive"
)

// ---- The JSON of the format: the fields stand in the order of RFC 8785 -------------------------------------------------

type stanza struct {
	Enc       []byte `json:"enc"`
	Method    string `json:"method"`
	Recipient string `json:"recipient"`
	Wrapped   []byte `json:"wrapped"`
}

type header struct {
	Boundary   string   `json:"boundary"`
	Recipients []stanza `json:"recipients"`
	Salt       []byte   `json:"salt"`
}

type file struct {
	Bytes  int64  `json:"bytes"`
	Items  int    `json:"items"`
	Kind   string `json:"kind"`
	SHA384 string `json:"sha384"`
}

type manifest struct {
	Boundary      string   `json:"boundary"`
	ConfigDigest  string   `json:"config_digest"`
	CreatedAt     string   `json:"created_at"`
	Files         []file   `json:"files"`
	FormatVersion int      `json:"format_version"`
	ReadUntil     string   `json:"read_until"`
	Recipients    []string `json:"recipients"`
	Release       string   `json:"release"`
	SchemaVersion string   `json:"schema_version"`
}

type index struct {
	Name  string `json:"name"`
	Value []byte `json:"value"`
}

type item struct {
	Address   string  `json:"address"`
	ExpiresAt string  `json:"expires_at,omitempty"`
	Indexes   []index `json:"indexes,omitempty"`
	Value     []byte  `json:"value"`
	Version   string  `json:"version"`
}

func canonical(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// parse reads b into v and refuses any spelling but the canonical one.
func parse(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if !bytes.Equal(canonical(v), b) {
		return errors.New("not canonical")
	}
	return nil
}

// ---- The keys -------------------------------------------------------------------------------------------------------------

// seeded is the test key of a name. Nothing but these vectors uses it.
func seeded(name string) *ecdh.PrivateKey {
	d := sha512.Sum384([]byte("sluis backup vectors: " + name))
	d[0] = 0 // below the order of the group
	k, err := ecdh.P384().NewPrivateKey(d[:])
	if err != nil {
		panic(err)
	}
	return k
}

func thumbprint(k *ecdh.PublicKey) string {
	p := k.Bytes()
	u := base64.RawURLEncoding.EncodeToString
	d := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-384","kty":"EC","x":"%s","y":"%s"}`, u(p[1:49]), u(p[49:])))
	return u(d[:])
}

// holder is who opens an archive: a P-384 key, and with an ML-KEM-1024 key beside it a pair.
type holder struct {
	p384  *ecdh.PrivateKey
	mlkem *mlkem.DecapsulationKey1024
}

// mlkemSeed is the private ML-KEM-1024 half of the test pair of a name.
func mlkemSeed(name string) []byte {
	d := sha512.Sum512([]byte("sluis backup vectors: ML-KEM-1024 of " + name))
	return d[:]
}

// holderOf is the test key of a name, or the test pair when the name is that of one.
func holderOf(name string) holder {
	h := holder{p384: seeded(name)}
	if name == "pair" || name == "other-pair" {
		var err error
		if h.mlkem, err = mlkem.NewDecapsulationKey1024(mlkemSeed(name)); err != nil {
			panic(err)
		}
	}
	return h
}

// public is what the maker of an archive has of the holder: the point, and before it the ML-KEM key of a pair.
func (h holder) public() []byte {
	if h.mlkem == nil {
		return h.p384.PublicKey().Bytes()
	}
	return append(h.mlkem.EncapsulationKey().Bytes(), h.p384.PublicKey().Bytes()...)
}

// name is the recipient of the holder in a header: the thumbprint of a P-384 key, or the label of a pair.
func (h holder) name() string {
	if h.mlkem == nil {
		return thumbprint(h.p384.PublicKey())
	}
	d := sha256.Sum256(h.public())
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(d[:]))
}

func (h holder) method() string {
	if h.mlkem == nil {
		return method
	}
	return pairMethod
}

// binding is what a wrap of either method is bound to.
func binding(boundary, recipient string) []byte {
	info := []byte("sluis-wrap-v1")
	text := func(s string) {
		info = binary.BigEndian.AppendUint16(info, uint16(len(s))) //nolint:gosec // short names
		info = append(info, s...)
	}
	text(boundary)
	text("-")
	text("backup-archive")
	info = binary.BigEndian.AppendUint32(info, 1)
	text(recipient)
	return info
}

// kek is the key-encryption key of a wrap (docs/reference/backup-archive.md, "The wrap for a P-384 key").
func kek(secret []byte, boundary, recipient string) cipher.Block {
	k, err := hkdf.Key(sha512.New384, secret, nil, string(binding(boundary, recipient)), 32)
	if err != nil {
		panic(err)
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	return b
}

// pairInfo is the info of HPKE for a wrap for a pair (the same page, "The wrap for a pair").
func pairInfo(boundary, recipient string) []byte {
	return slices.Concat([]byte(pairMethod), []byte{0}, binding(boundary, recipient))
}

func subkey(key, salt []byte, what string, n int) []byte {
	k, err := hkdf.Key(sha512.New384, key, salt, "sluis-backup-archive/v1 "+what, n)
	if err != nil {
		panic(err)
	}
	return k
}

func gcm(key, salt []byte) cipher.AEAD {
	b, err := aes.NewCipher(subkey(key, salt, "payload", 32))
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

func mac(key, salt, signed []byte) []byte {
	h := hmac.New(sha512.New384, subkey(key, salt, "header", 48))
	h.Write(signed)
	return h.Sum(nil)
}

func place(i uint64, last bool) []byte {
	b := binary.BigEndian.AppendUint64(nil, i)
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

func digest(b []byte) string {
	d := sha512.Sum384(b)
	return hex.EncodeToString(d[:])
}

// ---- The tar --------------------------------------------------------------------------------------------------------------

// tarHeader writes the header by hand, from the table of the page.
func tarHeader(dir, name string, size int) []byte {
	h := make([]byte, 512)
	copy(h[0:], name)
	copy(h[100:], "0000600\x000000000\x000000000\x00")
	copy(h[124:], fmt.Sprintf("%011o\x00%011o\x00", size, 0))
	copy(h[148:], "        0")
	copy(h[257:], "ustar\x0000")
	copy(h[329:], "0000000\x000000000\x00")
	copy(h[345:], dir)
	sum := 0
	for _, b := range h {
		sum += int(b)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	return h
}

type entry struct {
	dir, name string
	body      []byte
}

func tarOf(entries []entry) []byte {
	var b []byte
	for _, e := range entries {
		b = append(b, tarHeader(e.dir, e.name, len(e.body))...)
		b = append(b, e.body...)
		b = append(b, make([]byte, (512-len(e.body)%512)%512)...)
	}
	return append(b, make([]byte, 1024)...)
}

// ---- The maker ------------------------------------------------------------------------------------------------------------

type kindFile struct {
	Kind  string `json:"kind"`
	Items []item `json:"items"`
}

// state is what an archive is made of.
type state struct {
	Boundary      string     `json:"boundary"`
	ConfigDigest  string     `json:"config_digest"`
	CreatedAt     string     `json:"created_at"`
	Files         []kindFile `json:"files"`
	ReadUntil     string     `json:"read_until"`
	Release       string     `json:"release"`
	SchemaVersion string     `json:"schema_version"`
}

// change is one fault of an archive whose writer holds the archive key: everything else of the archive fits.
type change struct {
	recipients []string // the recipients in place of the restore key and the recovery key
	stanzas    func(key []byte, s []stanza) []stanza
	body       func(kind string, b []byte) []byte // of a kind's file, before the manifest is made
	manifest   func(*manifest)
	encoded    func([]byte) []byte   // of the manifest
	entries    func([]entry) []entry // of the tar
	tar        func([]byte) []byte
}

var nonces uint64

func makeArchive(name string, s state, c change) []byte {
	seed := func(what string, n int) []byte {
		k, err := hkdf.Key(sha512.New384, []byte("sluis backup vectors"), nil, name+" "+what, n)
		if err != nil {
			panic(err)
		}
		return k
	}
	key, salt := seed("archive key", 32), seed("salt", 32)
	names := c.recipients
	if names == nil {
		names = []string{"restore", "recovery"}
	}
	h := header{Boundary: s.Boundary, Salt: salt, Recipients: []stanza{}}
	for _, n := range names {
		if to := holderOf(n); to.mlkem != nil {
			h.Recipients = append(h.Recipients, wrapPair(name, key, s.Boundary, to))
			continue
		}
		h.Recipients = append(h.Recipients, wrap(name, key, s.Boundary, seeded(n).PublicKey()))
	}
	if c.stanzas != nil {
		h.Recipients = c.stanzas(key, h.Recipients)
	}

	m := manifest{
		Boundary: s.Boundary, ConfigDigest: s.ConfigDigest, CreatedAt: s.CreatedAt, FormatVersion: 1,
		ReadUntil: s.ReadUntil, Release: s.Release, SchemaVersion: s.SchemaVersion, Files: []file{}, Recipients: []string{},
	}
	for _, r := range h.Recipients {
		m.Recipients = append(m.Recipients, r.Recipient)
	}
	entries := []entry{{"", "manifest.json", nil}}
	for _, f := range s.Files {
		var body []byte
		for _, i := range f.Items {
			body = append(append(body, canonical(i)...), '\n')
		}
		if c.body != nil {
			body = c.body(f.Kind, body)
		}
		entries = append(entries, entry{s.Boundary, f.Kind + ".jsonl", body})
		m.Files = append(m.Files, file{int64(len(body)), len(f.Items), f.Kind, digest(body)})
	}
	if c.manifest != nil {
		c.manifest(&m)
	}
	entries[0].body = canonical(m)
	if c.encoded != nil {
		entries[0].body = c.encoded(entries[0].body)
	}
	if c.entries != nil {
		entries = c.entries(entries)
	}
	t := tarOf(entries)
	if c.tar != nil {
		t = c.tar(t)
	}
	return seal(h, key, t)
}

func wrap(name string, key []byte, boundary string, to *ecdh.PublicKey) stanza {
	eph := seeded(name + " ephemeral for " + thumbprint(to))
	secret, err := eph.ECDH(to)
	if err != nil {
		panic(err)
	}
	w, err := josecipher.KeyWrap(kek(secret, boundary, thumbprint(to)), key)
	if err != nil {
		panic(err)
	}
	return stanza{eph.PublicKey().Bytes(), method, thumbprint(to), w}
}

// wrapPair is a wrap for a pair, written out from RFC 9180 and the page of the form, so that it can take fixed random bytes. The reader
// below opens it with the standard library's HPKE, which knows nothing of this function.
func wrapPair(name string, key []byte, boundary string, to holder) stanza {
	must := func(b []byte, err error) []byte {
		if err != nil {
			panic(err)
		}
		return b
	}
	random := sha256.Sum256([]byte("sluis backup vectors: " + name + " ML-KEM-1024 for " + to.name()))
	first, ciphertext, err := mlkemtest.Encapsulate1024(to.mlkem.EncapsulationKey(), random[:])
	if err != nil {
		panic(err)
	}
	eph := seeded(name + " ephemeral for " + to.name())
	point, own := eph.PublicKey().Bytes(), to.p384.PublicKey()
	shared := sha3.Sum256(slices.Concat(first, must(eph.ECDH(own)), point, own.Bytes(), []byte("MLKEM1024-P384")))

	// The key schedule of HPKE, base mode: KEM 0x0051, HKDF-SHA384, AES-256-GCM.
	const suite = "HPKE-v1" + "HPKE\x00\x51\x00\x02\x00\x02"
	extract := func(salt []byte, label string, b []byte) []byte {
		return must(hkdf.Extract(sha512.New384, append([]byte(suite+label), b...), salt))
	}
	context := slices.Concat([]byte{0}, extract(nil, "psk_id_hash", nil), extract(nil, "info_hash", pairInfo(boundary, to.name())))
	secret := extract(shared[:], "secret", nil)
	expand := func(label string, n byte) []byte {
		return must(hkdf.Expand(sha512.New384, secret, "\x00"+string(rune(n))+suite+label+string(context), int(n)))
	}
	block, err := aes.NewCipher(expand("key", 32))
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return stanza{append(ciphertext, point...), pairMethod, to.name(), a.Seal(nil, expand("base_nonce", 12), key, nil)}
}

// head is the three lines before the chunks.
func head(h header, key []byte) []byte {
	b := append([]byte(magic), canonical(h)...)
	b = append(b, '\n')
	return append(b, base64.StdEncoding.EncodeToString(mac(key, h.Salt, b))+"\n"...)
}

func seal(h header, key, plain []byte) []byte {
	out := head(h, key)
	a := gcm(key, h.Salt)
	for i := uint64(0); ; i++ {
		n := min(len(plain), chunk)
		last := n == len(plain)
		nonces++
		nonce := binary.BigEndian.AppendUint64([]byte{0, 0, 0, 0}, nonces)
		out = a.Seal(append(out, nonce...), nonce, plain[:n], place(i, last))
		if plain = plain[n:]; last {
			return out
		}
	}
}

// ---- The reader -----------------------------------------------------------------------------------------------------------

type opened struct {
	manifest manifest
	files    []kindFile
}

// refused is why an archive is refused: the code of the vectors.
type refused string

func (r refused) Error() string { return string(r) }

func open(b []byte, with holder) (*opened, error) {
	first, rest, ok := bytes.Cut(b, []byte("\n"))
	version, is := strings.CutPrefix(string(first), "sluis-backup-archive/v")
	if _, err := strconv.ParseUint(version, 10, 32); !ok || !is || err != nil {
		return nil, refused("not-an-archive")
	}
	if version != "1" {
		return nil, refused("version")
	}
	line, rest, ok := bytes.Cut(rest, []byte("\n"))
	var h header
	if !ok || len(line) >= headerMax || parse(line, &h) != nil || !goodHeader(h) {
		return nil, refused("header")
	}
	signed := b[:len(magic)+len(line)+1]
	line, rest, ok = bytes.Cut(rest, []byte("\n"))
	given, err := base64.StdEncoding.DecodeString(string(line))
	if !ok || err != nil || len(given) != 48 {
		return nil, refused("header")
	}

	key, err := unwrap(h, with)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(given, mac(key, h.Salt, signed)) {
		return nil, refused("header-mac")
	}
	var plain []byte
	a := gcm(key, h.Salt)
	for i := uint64(0); ; i++ {
		n := min(len(rest), chunk+overhead)
		last := n == len(rest)
		if n <= overhead {
			return nil, refused("chunk")
		}
		if plain, err = a.Open(plain, rest[:12], rest[12:n], place(i, last)); err != nil {
			return nil, refused("chunk")
		}
		if rest = rest[n:]; last {
			break
		}
	}
	return unpack(h, plain)
}

func goodHeader(h header) bool {
	seen := map[string]bool{}
	for _, s := range h.Recipients {
		if seen[s.Recipient] || !goodStanza(s) {
			return false
		}
		seen[s.Recipient] = true
	}
	return len(seen) >= 1 && len(seen) <= 16 && len(h.Salt) == 32 && h.Boundary != ""
}

var (
	methodForm      = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	fingerprintForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	// The last of the 52 characters holds one bit.
	labelForm = regexp.MustCompile(`^[a-z2-7]{51}[aq]$`)
)

// goodStanza holds a stanza of a method that this reader knows to the bounds of that method, and one of any other method to the
// wider bounds of what is passed over.
func goodStanza(s stanza) bool {
	if s.Method == pairMethod {
		return labelForm.MatchString(s.Recipient) && len(s.Enc) == 1568+97 && len(s.Wrapped) == 32+16
	}
	recipient, most := fingerprintForm.MatchString(s.Recipient), 4096
	if s.Method == method {
		_, err := base64.RawURLEncoding.Strict().DecodeString(s.Recipient)
		recipient, most = err == nil && len(s.Recipient) == 43, 1024
	}
	return methodForm.MatchString(s.Method) && recipient && len(s.Enc) <= most && len(s.Wrapped) >= 1 && len(s.Wrapped) <= most
}

func unwrap(h header, with holder) ([]byte, error) {
	me := with.name()
	for _, s := range h.Recipients {
		if s.Recipient != me || s.Method != with.method() {
			continue
		}
		if with.mlkem != nil {
			return unwrapPair(s, h.Boundary, with)
		}
		p, err := ecdh.P384().NewPublicKey(s.Enc)
		if err != nil {
			return nil, refused("unwrap")
		}
		secret, err := with.p384.ECDH(p)
		if err != nil {
			return nil, refused("unwrap")
		}
		key, err := josecipher.KeyUnwrap(kek(secret, h.Boundary, me), s.Wrapped)
		if err != nil {
			return nil, refused("unwrap")
		}
		return key, nil
	}
	return nil, refused("no-key")
}

// unwrapPair opens a wrap for a pair with the standard library alone.
func unwrapPair(s stanza, boundary string, with holder) ([]byte, error) {
	private, err := hpke.NewHybridPrivateKey(with.mlkem, with.p384)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(s.Enc, private, hpke.HKDFSHA384(), hpke.AES256GCM(), pairInfo(boundary, s.Recipient))
	if err != nil {
		return nil, refused("unwrap")
	}
	key, err := r.Open(nil, s.Wrapped)
	if err != nil {
		return nil, refused("unwrap")
	}
	return key, nil
}

// unpack reads the tar with archive/tar, which any tool outside sluis may use in its place, and then holds it to the one spelling
// of the format.
func unpack(h header, plain []byte) (*opened, error) {
	var entries []entry
	t := tar.NewReader(bytes.NewReader(plain))
	for {
		e, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, refused("tar")
		}
		body, err := io.ReadAll(t)
		if err != nil {
			return nil, refused("tar")
		}
		dir, name, in := strings.Cut(e.Name, "/")
		if !in {
			dir, name = "", dir
		}
		entries = append(entries, entry{dir, name, body})
	}
	if len(entries) == 0 || entries[0].name != "manifest.json" || !bytes.Equal(plain, tarOf(entries)) {
		return nil, refused("tar")
	}
	var versioned struct {
		FormatVersion *uint64 `json:"format_version"`
	}
	b := entries[0].body
	if err := json.Unmarshal(b, &versioned); err != nil || versioned.FormatVersion == nil {
		return nil, refused("manifest")
	}
	if *versioned.FormatVersion != 1 {
		return nil, refused("version")
	}
	o := &opened{}
	m := &o.manifest
	if parse(b, m) != nil || m.Boundary != h.Boundary || len(m.Recipients) != len(h.Recipients) {
		return nil, refused("manifest")
	}
	for i, r := range h.Recipients {
		if m.Recipients[i] != r.Recipient {
			return nil, refused("manifest")
		}
	}
	from, fromOK := instant(m.CreatedAt)
	until, untilOK := instant(m.ReadUntil)
	if !fromOK || !untilOK {
		return nil, refused("manifest")
	}
	if until.Before(from) {
		return nil, refused("read-window")
	}
	if !slices.IsSortedFunc(m.Files, func(a, b file) int { return strings.Compare(a.Kind, b.Kind) }) {
		return nil, refused("manifest")
	}
	if len(entries) != 1+len(m.Files) {
		return nil, refused("tar")
	}
	for i, f := range m.Files {
		e := entries[1+i]
		if e.dir != m.Boundary || e.name != f.Kind+".jsonl" || int64(len(e.body)) != f.Bytes {
			return nil, refused("tar")
		}
		items, err := lines(m.Boundary, f.Kind, e.body)
		if err != nil {
			return nil, err
		}
		if len(items) != f.Items || digest(e.body) != f.SHA384 {
			return nil, refused("file")
		}
		o.files = append(o.files, kindFile{f.Kind, items})
	}
	return o, nil
}

// timeForm is the one spelling of a time: UTC, and a fraction of 3, 6 or 9 digits or none.
var timeForm = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.(\d{3}){1,3})?Z$`)

func instant(s string) (time.Time, bool) {
	m := timeForm.FindStringSubmatch(s)
	if m == nil || (m[1] != "" && strings.HasSuffix(s, "000Z")) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

func lines(boundary, kind string, body []byte) ([]item, error) {
	items, last := []item{}, ""
	for len(body) > 0 {
		line, rest, ok := bytes.Cut(body, []byte("\n"))
		var i item
		if !ok || parse(line, &i) != nil {
			return nil, refused("item")
		}
		at := strings.SplitN(i.Address, "/", 4)
		v, err := strconv.ParseUint(i.Version, 10, 64)
		if len(at) != 4 || at[0] != boundary || at[2] != kind || i.Address <= last || err != nil || v == 0 ||
			strconv.FormatUint(v, 10) != i.Version {
			return nil, refused("item")
		}
		if i.ExpiresAt != "" && !strings.HasSuffix(i.ExpiresAt, "Z") {
			return nil, refused("item")
		}
		if !slices.IsSortedFunc(i.Indexes, func(a, b index) int { return strings.Compare(a.Name, b.Name) }) {
			return nil, refused("item")
		}
		items, body, last = append(items, i), rest, i.Address
	}
	return items, nil
}
