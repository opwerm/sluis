//! The library held to the vectors of the format (`kits/conformance/backup`), which a second implementation makes and reads too.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::PathBuf;

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey, UnparsedPublicKey, agree};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::*;
use crate::chunks::{ChunkReader, ChunkWriter, Sink, Source};
use crate::header::Header;
use crate::json::{B64, hex, is_sha384_hex};
use crate::pair::{PairKey, PairRecipient, open_pair};
use crate::sluis::LABELS;

/// A private key in software, for tests: what a card or a cloud key is behind the same trait.
struct Software {
    key: PrivateKey,
    recipient: P384Recipient,
}

impl Identity for Software {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        let peer = UnparsedPublicKey::new(&ECDH_P384, stanza.enc());
        agree(&self.key, peer, Error::Unwrap, |secret| {
            open_p384(labels, stanza, boundary, secret).map(Some)
        })
    }
}

/// What agrees with the P-384 half of a pair.
pub(crate) type Agree =
    Box<dyn Fn(&[u8; 97]) -> std::result::Result<Zeroizing<Vec<u8>>, crate::pair::AgreeError>>;

/// A pair in software, for tests.
struct SoftwarePair {
    key: PairKey<Agree>,
    recipient: PairRecipient,
}

impl SoftwarePair {
    fn new(seed: &[u8; 64], scalar: &[u8; 48]) -> Self {
        let half = atoom_key_pair::Software::new(scalar).unwrap();
        let point = half.public_key();
        let agree: Agree = Box::new(move |peer| half.agree(peer));
        let key = PairKey::new(seed, &point, agree).unwrap();
        let recipient = PairRecipient::from_bytes(key.public().as_bytes()).unwrap();
        Self { key, recipient }
    }
}

impl Identity for SoftwarePair {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        open_pair(labels, stanza, boundary, &self.key).map(Some)
    }
}

#[derive(Deserialize)]
struct Vectors {
    keys: BTreeMap<String, VectorKey>,
    state: State,
    archives: Vec<Archive>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct VectorKey {
    /// With it the key is a pair.
    mlkem1024_seed: Option<String>,
    private: String,
    public: B64,
    thumbprint: String,
}

#[derive(Deserialize)]
struct State {
    boundary: String,
    config_digest: String,
    created_at: String,
    files: Vec<StateFile>,
    read_until: String,
    release: String,
    schema_version: String,
}

#[derive(Deserialize)]
struct StateFile {
    kind: String,
    items: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Archive {
    name: String,
    file: Option<String>,
    base64: Option<B64>,
    sha384: String,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    key: String,
    parts: Option<Vec<Part>>,
    want: Option<String>,
}

#[derive(Deserialize)]
struct Part {
    #[serde(default)]
    of: String,
    #[serde(default)]
    from: usize,
    #[serde(default)]
    to: usize,
    #[serde(default)]
    hex: String,
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/backup")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

impl Vectors {
    fn load() -> (Self, BTreeMap<String, Vec<u8>>) {
        let b = std::fs::read(dir().join("archive-vectors.json")).unwrap();
        let v: Self = serde_json::from_slice(&b).unwrap();
        let data = v
            .archives
            .iter()
            .map(|a| {
                let b = match &a.file {
                    Some(f) => std::fs::read(dir().join(f)).unwrap(),
                    None => a.base64.clone().unwrap().0,
                };
                (a.name.clone(), b)
            })
            .collect();
        (v, data)
    }

    fn key(&self, name: &str) -> Software {
        let k = &self.keys[name];
        Software {
            key: PrivateKey::from_private_key(&ECDH_P384, &unhex(&k.private)).unwrap(),
            recipient: P384Recipient::from_spki(&k.public.0).unwrap(),
        }
    }

    fn pair(&self, name: &str) -> SoftwarePair {
        let k = &self.keys[name];
        let seed = unhex(k.mlkem1024_seed.as_ref().unwrap());
        let pair = SoftwarePair::new(
            &seed.try_into().unwrap(),
            &unhex(&k.private).try_into().unwrap(),
        );
        assert_eq!(pair.key.public().as_bytes().as_slice(), k.public.0);
        assert_eq!(pair.recipient.label(), k.thumbprint);
        pair
    }

    /// The holder of the key `name`, of either kind.
    fn identity(&self, name: &str) -> Box<dyn Identity> {
        if self.keys[name].mlkem1024_seed.is_some() {
            Box::new(self.pair(name))
        } else {
            Box::new(self.key(name))
        }
    }

    fn about(&self) -> About {
        About {
            release: self.state.release.clone(),
            created_at: self.state.created_at.clone(),
            read_until: self.state.read_until.clone(),
            config_digest: self.state.config_digest.clone(),
            schema_version: self.state.schema_version.clone(),
        }
    }

    fn items(&self) -> Vec<(String, Vec<Item>)> {
        self.state
            .files
            .iter()
            .map(|f| {
                let items = f
                    .items
                    .iter()
                    .map(|i| {
                        let line = json::canonical(i).unwrap();
                        Item::parse(&line, &self.state.boundary, &f.kind).unwrap()
                    })
                    .collect();
                (f.kind.clone(), items)
            })
            .collect()
    }

    /// The state of the vectors, written by this library.
    fn write(&self) -> (Vec<u8>, Sealed) {
        self.write_in(self.items())
    }

    /// The same, with the kinds added in the order of `files`.
    fn write_in(&self, files: Vec<(String, Vec<Item>)>) -> (Vec<u8>, Sealed) {
        let (restore, recovery) = (self.key("restore"), self.key("recovery"));
        self.write_for(files, &[&restore.recipient, &recovery.recipient])
    }

    fn write_for(
        &self,
        files: Vec<(String, Vec<Item>)>,
        recipients: &[&dyn Recipient],
    ) -> (Vec<u8>, Sealed) {
        let b = self.collect(files);
        let key = ArchiveKey::generate().unwrap();
        let wraps = wrap_for(&LABELS, &key, &self.state.boundary, recipients).unwrap();
        let mut out = Vec::new();
        let sealed = b.seal(self.about(), key, wraps, &mut out).unwrap();
        (out, sealed)
    }

    fn collect(&self, files: Vec<(String, Vec<Item>)>) -> Builder<Cursor<Vec<u8>>> {
        let kinds = self.state.files.iter().map(|f| f.kind.clone());
        let mut b =
            Builder::new(LABELS, &self.state.boundary, kinds, Cursor::new(Vec::new())).unwrap();
        for (kind, items) in files {
            b.kind(&kind).unwrap();
            for i in items {
                b.item(&i).unwrap();
            }
        }
        b
    }

    /// The state as a later release may write it: `with` gets the stanza of the restore key, and gives those of the archive.
    fn write_later(&self, with: impl FnOnce(Stanza) -> Vec<Stanza>) -> Vec<u8> {
        let key = ArchiveKey::generate().unwrap();
        let restore = self.key("restore").recipient;
        let own = restore.wrap(&LABELS, &key, &self.state.boundary).unwrap();
        let mut out = Vec::new();
        self.collect(self.items())
            .write(self.about(), key, with(own), &mut out)
            .unwrap();
        out
    }
}

/// A stanza of a method that this release does not know, each field as long as given.
fn later(recipient: usize, enc: usize, wrapped: usize) -> Result<Stanza, Error> {
    let recipient = "A_later-key.".replace('.', &"x".repeat(recipient - 11));
    Stanza::new("LATER-METHOD", &recipient, vec![1; enc], vec![2; wrapped])
}

/// `archive` with its header changed by someone without the archive key: the MAC stays.
fn edited(archive: &[u8], edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut lines = archive.splitn(3, |c| *c == b'\n');
    let (magic, header, rest) = (lines.next(), lines.next(), lines.next());
    let mut header: serde_json::Value = serde_json::from_slice(header.unwrap()).unwrap();
    edit(&mut header);
    let header = json::canonical(&header).unwrap();
    [magic.unwrap(), &header, rest.unwrap()].join(&b'\n')
}

/// The tar of an archive.
fn plain(archive: &[u8], with: &Software) -> Vec<u8> {
    let mut src = Source::new(archive);
    let (h, key) = Header::read(&mut src, &LABELS, with).unwrap();
    let mut r = ChunkReader::new(src, key.payload_key(&LABELS, h.salt()).unwrap());
    let mut out = Vec::new();
    while let Some(b) = r.peek(usize::MAX).unwrap() {
        out.extend_from_slice(b);
        let n = b.len();
        r.consume(n);
    }
    out
}

/// verifies: REQ-BACKUP-006, REQ-BACKUP-020, REQ-BACKUP-040, REQ-BACKUP-044, REQ-BACKUP-049, REQ-BACKUP-050
#[test]
fn each_vector_gets_its_verdict() {
    let (v, data) = Vectors::load();
    assert!(v.cases.len() >= 80, "{} cases", v.cases.len());
    let mut codes = std::collections::BTreeSet::new();
    for c in &v.cases {
        let mut b = Vec::new();
        for p in c.parts.iter().flatten() {
            if !p.of.is_empty() {
                b.extend_from_slice(&data[&p.of][p.from..p.to]);
            }
            b.extend(unhex(&p.hex));
        }
        let got = verify(b.as_slice(), &LABELS, &*v.identity(&c.key));
        let code = got.as_ref().err().map(|e| e.code().to_owned());
        assert_eq!(code, c.want, "{}: {got:?}", c.name);
        codes.extend(code);
        // The version that is not supported is named.
        if let Err(e @ Error::Version(_)) = &got {
            assert!(e.to_string().contains("format version 2"), "{e}");
        }
    }
    // Every refusal that a reader can give has a vector.
    let all = [
        "chunk",
        "file",
        "header",
        "header-mac",
        "item",
        "manifest",
        "no-key",
        "not-an-archive",
        "read-window",
        "tar",
        "unwrap",
        "version",
    ];
    assert!(codes.iter().eq(all.iter()), "{codes:?}");
}

/// verifies: REQ-BACKUP-006
#[test]
fn a_whole_archive_gives_back_its_items_its_manifest_and_its_digest() {
    let (v, data) = Vectors::load();
    for (name, first, with) in [
        ("small", "restore", "recovery"),
        ("written-by-rust", "restore", "recovery"),
        ("pair", "pair", "pair"),
        ("written-by-rust-pair", "pair", "pair"),
        ("written-by-rust-pair", "pair", "recovery"),
    ] {
        let b = &data[name];
        let mut r = Reader::new(b.as_slice(), &LABELS, &*v.identity(with)).unwrap();
        let mut got = Vec::new();
        while let Some(i) = r.next_item().unwrap() {
            assert!(r.archive().is_none(), "not whole yet");
            got.push(i);
        }
        assert!(r.next_item().unwrap().is_none(), "the end stays the end");
        let want: Vec<_> = v.items().into_iter().flat_map(|(_, i)| i).collect();
        assert_eq!(got, want);
        let expected = &v.archives.iter().find(|a| a.name == name).unwrap().sha384;
        assert_eq!(r.archive().unwrap(), (expected.clone(), b.len() as u64));
        let m = r.manifest();
        assert_eq!(m.boundary, v.state.boundary);
        assert_eq!(m.release, v.state.release);
        assert_eq!(m.schema_version, v.state.schema_version);
        assert_eq!(m.config_digest, v.state.config_digest);
        assert_eq!(m.created_at, v.state.created_at);
        assert_eq!(m.read_until, v.state.read_until);
        assert_eq!(
            m.recipients,
            [first, "recovery"].map(|k| v.keys[k].thumbprint.clone())
        );
        let counts: Vec<_> = m.files.iter().map(|f| (f.kind.as_str(), f.items)).collect();
        assert_eq!(
            counts,
            [("key-revocation", 1), ("person", 2), ("tombstone", 0)]
        );
    }
}

/// verifies: REQ-BACKUP-040, REQ-BACKUP-050
#[test]
fn the_same_state_makes_the_tar_of_the_vectors_byte_for_byte() {
    let (v, data) = Vectors::load();
    let (out, sealed) = v.write();
    let restore = v.key("restore");
    assert_eq!(plain(&out, &restore), plain(&data["small"], &restore));
    let read = verify(out.as_slice(), &LABELS, &restore).unwrap();
    assert_eq!(
        (read.sha384, read.bytes, read.manifest),
        (sealed.sha384, sealed.bytes, sealed.manifest)
    );
    assert_eq!(sealed.bytes, out.len() as u64);
}

/// verifies: REQ-BACKUP-040
#[test]
fn the_kinds_added_in_any_order_make_the_same_tar() {
    let (v, data) = Vectors::load();
    let restore = v.key("restore");
    let want = plain(&data["small"], &restore);
    let mut files = v.items();
    assert_eq!(files.len(), 3);
    // Every order of the three: each turn of the list, and each turn of it reversed.
    for _ in 0..2 {
        for _ in 0..files.len() {
            files.rotate_left(1);
            let (out, sealed) = v.write_in(files.clone());
            assert!(plain(&out, &restore) == want, "{:?}", sealed.manifest.files);
            verify(out.as_slice(), &LABELS, &restore).unwrap();
        }
        files.reverse();
    }
}

/// The labels are sluis's, and the bytes that come from them are those of the vectors, which the second implementation makes with
/// its own copies of them.
///
/// verifies: REQ-BACKUP-006
#[test]
fn the_header_of_a_vector_is_computed_again_byte_for_byte_and_other_labels_do_not_open_it() {
    let (v, data) = Vectors::load();
    let restore = v.key("restore");
    let small = &data["small"];
    let (h, key) = Header::read(&mut Source::new(small.as_slice()), &LABELS, &restore).unwrap();
    let head = h.encode(&LABELS, &key).unwrap();
    assert!(small.starts_with(&head));

    let refused = |labels: Labels| {
        verify(small.as_slice(), &labels, &restore)
            .unwrap_err()
            .code()
    };
    assert_eq!(
        refused(Labels {
            format: "example-archive",
            ..LABELS
        }),
        "not-an-archive"
    );
    for labels in [
        Labels {
            wrap: "example-wrap-v1",
            ..LABELS
        },
        Labels {
            purpose: "example",
            ..LABELS
        },
    ] {
        assert_eq!(refused(labels), "unwrap");
    }
}

/// Writes the archive that the Go reader opens. Its random parts differ each time, so it is written by hand, and the vectors after
/// it (`go test ./kits/conformance/backup -update`).
#[test]
#[ignore = "writes a file of the vectors"]
fn write_the_archive_of_the_vectors() {
    let (v, _) = Vectors::load();
    std::fs::write(dir().join("written-by-rust.archive"), v.write().0).unwrap();
}

/// The same for the archive with a pair among its recipients.
#[test]
#[ignore = "writes a file of the vectors"]
fn write_the_archive_for_a_pair_of_the_vectors() {
    let (v, _) = Vectors::load();
    let (pair, recovery) = (v.pair("pair"), v.key("recovery"));
    let (b, _) = v.write_for(v.items(), &[&pair.recipient, &recovery.recipient]);
    std::fs::write(dir().join("written-by-rust-pair.archive"), b).unwrap();
}

/// An archive may have 16 recipients. When all of them are pairs, the header line of this small state has 38,552 bytes with its newline,
/// of the 65,536 that it may have.
#[test]
fn a_header_has_room_for_sixteen_pairs() {
    let (v, _) = Vectors::load();
    let scalar = [9; 48];
    let pairs: Vec<_> = (0..17)
        .map(|i| SoftwarePair::new(&[i; 64], &scalar))
        .collect();
    let seal = |n: usize| {
        let key = ArchiveKey::generate().unwrap();
        let to: Vec<&dyn Recipient> = pairs[..n].iter().map(|p| &p.recipient as _).collect();
        let wraps = wrap_for(&LABELS, &key, &v.state.boundary, &to).unwrap();
        let mut out = Vec::new();
        let sealed = v
            .collect(v.items())
            .seal(v.about(), key, wraps, &mut out)
            .map(|_| ());
        (sealed, out)
    };
    let (sealed, out) = seal(RECIPIENTS_MAX);
    sealed.unwrap();
    let line = out.split_inclusive(|c| *c == b'\n').nth(1).unwrap();
    assert_eq!(line.len(), 38_552);
    for p in &pairs[..RECIPIENTS_MAX] {
        let read = verify(out.as_slice(), &LABELS, p).unwrap();
        assert_eq!(read.manifest.recipients.len(), RECIPIENTS_MAX);
    }
    let code = |e: Error| e.code();
    let stranger = verify(out.as_slice(), &LABELS, &pairs[RECIPIENTS_MAX]);
    assert_eq!(stranger.map_err(code).unwrap_err(), "no-key");
    assert_eq!(seal(17).0.map_err(code).unwrap_err(), "header");
}

/// The holder of the P-384 half did not answer: the reader says so, and not that the archive was changed or is for another key.
#[test]
fn a_pair_whose_p384_half_does_not_answer_is_told_so() {
    let (v, data) = Vectors::load();
    let good = v.pair("pair");
    let seed = unhex(v.keys["pair"].mlkem1024_seed.as_ref().unwrap());
    let silent: Agree = Box::new(|_| Err("the card was not touched".into()));
    let key = PairKey::new(&seed.try_into().unwrap(), good.key.public().p384(), silent).unwrap();
    let card = SoftwarePair {
        key,
        recipient: good.recipient,
    };
    let e = verify(data["pair"].as_slice(), &LABELS, &card).unwrap_err();
    assert_eq!(e.code(), "agree");
    // An archive that is not for it asks the card for nothing.
    let e = verify(data["small"].as_slice(), &LABELS, &card).unwrap_err();
    assert_eq!(e.code(), "no-key");
}

/// verifies: REQ-BACKUP-049
#[test]
fn an_archive_written_twice_has_two_keys_and_no_byte_of_the_state_in_clear() {
    let (v, _) = Vectors::load();
    let ((a, _), (b, _)) = (v.write(), v.write());
    let restore = v.key("restore");
    let key = |b: &[u8]| {
        let (h, k) = Header::read(&mut Source::new(b), &LABELS, &restore).unwrap();
        (*k.as_bytes(), h.salt().to_vec())
    };
    let (ka, kb) = (key(&a), key(&b));
    assert_ne!(ka.0, kb.0);
    assert_ne!(ka.1, kb.1);
    let holds = |b: &[u8], s: &[u8]| b.windows(s.len()).any(|w| w == s);
    for s in [&b"acme"[..], b"person", b"manifest.json", b"ustar"] {
        assert!(!holds(&a, s), "{:?}", String::from_utf8_lossy(s));
    }
    assert!(!holds(&a, &ka.0));
    assert_eq!(
        format!("{:?}", ArchiveKey::generate().unwrap()),
        "ArchiveKey(..)"
    );
}

/// verifies: REQ-BACKUP-049
#[test]
fn every_changed_byte_and_every_cut_is_refused() {
    let (v, data) = Vectors::load();
    let restore = v.key("restore");
    let whole = &data["small"];
    let mut b = whole.clone();
    for i in 0..b.len() {
        b[i] ^= 0x20;
        assert!(
            verify(b.as_slice(), &LABELS, &restore).is_err(),
            "byte {i} changed"
        );
        b[i] ^= 0x20;
        assert!(
            verify(&whole[..i], &LABELS, &restore).is_err(),
            "cut at {i}"
        );
    }
    verify(b.as_slice(), &LABELS, &restore).unwrap();
}

/// verifies: REQ-BACKUP-090
#[test]
fn a_stanza_of_an_unknown_method_is_passed_over_before_and_after_the_readers_own() {
    let (v, _) = Vectors::load();
    let restore = v.key("restore");
    // The longest fields, in the header and so in the manifest too.
    let unknown = later(128, 4096, 4096).unwrap();
    let first = v.write_later(|own| vec![unknown.clone(), own]);
    let last = v.write_later(|own| vec![own, unknown.clone()]);
    for b in [&first, &last] {
        let read = verify(b.as_slice(), &LABELS, &restore).unwrap();
        assert_eq!(read.manifest.recipients.len(), 2);
        assert!(
            read.manifest
                .recipients
                .contains(&unknown.recipient().to_owned())
        );
    }
    // The shortest ones, and one stanza of a known method for another key whose `enc` is no point: no ECDH is done with it.
    let other = v.key("stranger").recipient;
    let not_ours = Stanza::new(P384_METHOD, other.thumbprint(), vec![], vec![1]).unwrap();
    let short = Stanza::new("m", "a", vec![], vec![1]).unwrap();
    let b = v.write_later(|own| vec![short, not_ours, own]);
    verify(b.as_slice(), &LABELS, &restore).unwrap();
}

/// verifies: REQ-BACKUP-090
#[test]
fn a_key_that_no_stanza_is_for_is_told_the_recipients_and_their_methods() {
    let (v, _) = Vectors::load();
    let unknown = later(20, 0, 40).unwrap();
    let refused = |b: &[u8]| match verify(b, &LABELS, &v.key("recovery")) {
        Err(e @ Error::NoKey(_)) => e.to_string(),
        other => panic!("{other:?}"),
    };
    let only = refused(&v.write_later(|_| vec![unknown.clone()]));
    let listed = "A_later-keyxxxxxxxxx (LATER-METHOD)";
    assert!(only.ends_with(&format!("which lists: {listed}")), "{only}");
    let both = refused(&v.write_later(|own| vec![unknown.clone(), own]));
    let known = format!("{} ({P384_METHOD})", v.keys["restore"].thumbprint);
    assert!(
        both.ends_with(&format!("which lists: {listed}, {known}")),
        "{both}"
    );
}

/// verifies: REQ-BACKUP-090
#[test]
fn a_changed_stanza_of_an_unknown_method_is_refused() {
    let (v, _) = Vectors::load();
    let restore = v.key("restore");
    let whole = v.write_later(|own| vec![later(20, 40, 40).unwrap(), own]);
    verify(whole.as_slice(), &LABELS, &restore).unwrap();
    let code = |b: &[u8]| verify(b, &LABELS, &restore).unwrap_err().code();
    type Edit = fn(&mut serde_json::Value);
    let edits: [Edit; 5] = [
        |h| h["recipients"][0]["enc"] = "AAAA".into(),
        |h| h["recipients"][0]["method"] = "ANOTHER-METHOD".into(),
        |h| h["recipients"][0]["recipient"] = "another".into(),
        |h| h["recipients"][0]["wrapped"] = "AAAA".into(),
        |h| drop(h["recipients"].as_array_mut().unwrap().remove(0)),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        assert_eq!(code(&edited(&whole, edit)), "header-mac", "edit {i}");
    }
    assert_eq!(edited(&whole, |_| ()), whole);
    // No byte of the header can change, whatever it then says.
    let start = whole.iter().position(|c| *c == b'\n').unwrap() + 1;
    let len = whole[start..].iter().position(|c| *c == b'\n').unwrap();
    let mut b = whole.clone();
    for i in start..start + len {
        b[i] ^= 1;
        verify(b.as_slice(), &LABELS, &restore).unwrap_err();
        b[i] ^= 1;
    }
}

/// verifies: REQ-BACKUP-090
#[test]
fn a_stanza_is_held_to_the_bounds_of_its_method() {
    let (v, _) = Vectors::load();
    let restore = v.key("restore");
    let whole = v.write_later(|own| vec![later(20, 40, 40).unwrap(), own]);
    let code = |at: usize, field: &str, to: String| {
        let b = edited(&whole, |h| h["recipients"][at][field] = to.into());
        verify(b.as_slice(), &LABELS, &restore).unwrap_err().code()
    };
    let bytes = |n: usize| json::base64(&vec![0; n]);

    // A method that the reader does not know. What is within the bounds comes as far as the MAC, which was not made for it.
    for (field, to) in [
        ("enc", bytes(0)),
        ("enc", bytes(4096)),
        ("wrapped", bytes(1)),
        ("wrapped", bytes(4096)),
        ("recipient", "_".into()),
        ("recipient", "-".repeat(128)),
    ] {
        let len = to.len();
        assert_eq!(code(0, field, to), "header-mac", "{field}, {len} long");
    }
    for (field, to) in [
        ("enc", bytes(4097)),
        ("wrapped", bytes(0)),
        ("wrapped", bytes(4097)),
        ("recipient", String::new()),
        ("recipient", "a".repeat(129)),
        ("recipient", "a.b".into()),
        ("recipient", "a b".into()),
        ("recipient", "é".into()),
        ("method", String::new()),
        ("method", "m".repeat(65)),
        ("method", "a_method".into()),
    ] {
        let len = to.len();
        assert_eq!(code(0, field, to), "header", "{field}, {len} long");
    }

    // The P-384 method is as strict as it was: nothing of the wider bounds is for it.
    let me = restore.recipient.thumbprint();
    for (field, to) in [
        ("enc", bytes(1025)),
        ("wrapped", bytes(0)),
        ("wrapped", bytes(1025)),
        ("recipient", me[1..].to_owned()),
        ("recipient", format!("{me}A")),
        ("recipient", "a".into()),
    ] {
        let len = to.len();
        assert_eq!(code(1, field, to), "header", "{field}, {len} long");
    }
    // Within the bounds and of a wrong length, it is the reader's own stanza that does not open, and no missing recipient.
    for (field, to) in [
        ("enc", bytes(0)),
        ("enc", bytes(96)),
        ("enc", bytes(98)),
        ("wrapped", bytes(39)),
        ("wrapped", bytes(41)),
    ] {
        let len = to.len();
        assert_eq!(code(1, field, to), "unwrap", "{field}, {len} long");
    }

    // The bound of the whole header stays: stanzas that are each within theirs do not widen it.
    let many = |n: usize| {
        v.write_later(|own| {
            let unknown = (0..n).map(|i| later(20 + i, 4096, 4096).unwrap());
            unknown.chain([own]).collect()
        })
    };
    verify(many(5).as_slice(), &LABELS, &restore).unwrap();
    let e = verify(many(6).as_slice(), &LABELS, &restore).unwrap_err();
    assert!(e.to_string().contains("cut off or too long"), "{e}");
}

/// A stanza of another method can be made, and no archive is written with it.
///
/// verifies: REQ-BACKUP-090
#[test]
fn the_writer_writes_no_method_that_it_does_not_know() {
    let (v, _) = Vectors::load();
    let restore = v.key("restore").recipient;
    let key = ArchiveKey::generate().unwrap();
    let own = restore.wrap(&LABELS, &key, "dev").unwrap();
    let mut out = Vec::new();
    let e = v
        .collect(v.items())
        .seal(
            v.about(),
            key,
            vec![own, later(20, 0, 40).unwrap()],
            &mut out,
        )
        .unwrap_err();
    assert!(
        e.to_string().contains("not one that this release writes"),
        "{e}"
    );
    assert!(out.is_empty());
}

/// The shared secret is the key itself: the fuzz tests below open many archives, and the wrap is not their subject.
struct Bare;

impl Identity for Bare {
    fn open(&self, _: &Labels, stanza: &Stanza, _: &str) -> Result<Option<ArchiveKey>, Error> {
        let key = stanza.wrapped().try_into().map_err(|_| Error::Unwrap)?;
        Ok(Some(ArchiveKey::from_bytes(key)))
    }
}

/// The numbers of xorshift64, the same in each run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    /// `b` with one to four faults: a byte changed, bytes cut out, bytes repeated, or a part of `b` in another place.
    fn faults(&mut self, b: &[u8]) -> Vec<u8> {
        let mut b = b.to_vec();
        for _ in 0..=self.below(4) {
            if b.is_empty() {
                break;
            }
            let from = self.below(b.len());
            let to = (from + 1 + self.below(600)).min(b.len());
            match self.below(4) {
                0 => b[from] = u8::try_from(self.below(256)).unwrap(),
                1 => drop(b.drain(from..to)),
                2 => {
                    let part = b[from..to].to_vec();
                    b.splice(from..from, part);
                }
                _ => {
                    let part = b[from..to].to_vec();
                    let at = self.below(b.len());
                    let end = (at + part.len()).min(b.len());
                    b.splice(at..end, part);
                }
            }
        }
        b
    }
}

/// verifies: REQ-SEC-018
#[test]
fn no_tar_that_a_key_holder_writes_makes_the_reader_panic_or_changes_an_item() {
    let (v, data) = Vectors::load();
    let good = plain(&data["small"], &v.key("restore"));
    let raw = [3; 32];
    let key = ArchiveKey::from_bytes(raw);
    let wraps = ["restore", "recovery"]
        .map(|k| Stanza::new("BARE", &v.keys[k].thumbprint, Vec::new(), raw.to_vec()).unwrap());
    let header = Header::new("dev", wraps.to_vec()).unwrap();
    let head = header.encode(&LABELS, &key).unwrap();
    let seal = |tar: &[u8]| {
        let mut out = head.clone();
        let payload = key.payload_key(&LABELS, header.salt()).unwrap();
        let mut w = ChunkWriter::new(Sink::new(&mut out), payload);
        w.put(tar).unwrap();
        w.finish().unwrap().finish().unwrap();
        out
    };
    let items = |b: &[u8]| -> Result<Vec<Item>, Error> {
        let mut r = Reader::new(b, &LABELS, &Bare)?;
        let mut all = Vec::new();
        while let Some(i) = r.next_item()? {
            all.push(i);
        }
        Ok(all)
    };
    let want = items(&seal(&good)).unwrap();
    // Where the files begin: after the header of the manifest and its whole blocks.
    let size = crate::tar::size(good[..crate::tar::BLOCK].try_into().unwrap()).unwrap();
    let files = crate::tar::BLOCK + usize::try_from(size).unwrap() + crate::tar::padding(size);
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut read = 0;
    for _ in 0..5_000 {
        let tar = random.faults(&good);
        if let Ok(got) = items(&seal(&tar)) {
            // Only a text of the manifest, such as the release, can change alone.
            assert_eq!(got, want);
            assert!(tar[files..] == good[files..]);
            read += 1;
        }
    }
    assert!(read < 500, "{read} of 5000 faults were not seen");
}

/// verifies: REQ-SEC-018
#[test]
fn no_header_makes_the_reader_panic() {
    let (_, data) = Vectors::load();
    let good = &data["small"];
    let end = good.iter().enumerate().filter(|(_, c)| **c == b'\n');
    let head = &good[..=end.map(|(i, _)| i).nth(2).unwrap()];
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    for _ in 0..5_000 {
        let b = random.faults(head);
        assert!(Reader::new(b.as_slice(), &LABELS, &Bare).is_err());
    }
}

/// A reader that gives one byte at a time, as a slow stream may.
struct Slow<'a>(&'a [u8]);

impl Read for Slow<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(1);
        self.0.read(&mut buf[..n])
    }
}

#[test]
fn a_payload_of_any_length_around_a_chunk_comes_back() {
    let key = ArchiveKey::from_bytes([7; 32]);
    for len in [
        1,
        CHUNK - 1,
        CHUNK,
        CHUNK + 1,
        2 * CHUNK - 1,
        2 * CHUNK,
        2 * CHUNK + 1,
    ] {
        let want: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let mut out = Vec::new();
        let payload = key.payload_key(&LABELS, b"salt").unwrap();
        let mut w = ChunkWriter::new(Sink::new(&mut out), payload);
        for part in want.chunks(1000) {
            w.put(part).unwrap();
        }
        w.finish().unwrap().finish().unwrap();
        let chunks = len.div_ceil(CHUNK);
        assert_eq!(out.len(), len + chunks * 28, "{len}");

        let src = Source::new(Slow(&out));
        let mut r = ChunkReader::new(src, key.payload_key(&LABELS, b"salt").unwrap());
        let mut got = vec![0; len];
        assert!(r.exact(&mut got).unwrap());
        assert!(got == want, "{len}");
        assert!(r.peek(1).unwrap().is_none(), "{len}");
    }
}

#[test]
fn a_refused_archive_stays_refused_and_gives_no_item_after_the_fault() {
    let (v, data) = Vectors::load();
    let b = &data["the-items-are-not-sorted"];
    let mut r = Reader::new(b.as_slice(), &LABELS, &v.key("restore")).unwrap();
    assert!(r.next_item().unwrap().is_some());
    assert!(r.next_item().is_err());
    assert!(r.next_item().is_err());
    assert!(r.archive().is_none());
}

/// verifies: REQ-BACKUP-050
#[test]
fn a_set_of_items_has_the_count_and_the_digest_of_the_manifest_in_any_order() {
    let (v, data) = Vectors::load();
    let restore = v.key("restore");
    let mut names: Vec<&str> = v.archives.iter().map(|a| a.name.as_str()).collect();
    names.retain(|n| verify(data[*n].as_slice(), &LABELS, &restore).is_ok());
    for name in ["small", "written-by-rust", "three-chunks"] {
        assert!(names.contains(&name), "{names:?}");
    }
    for name in names {
        let mut r = Reader::new(data[name].as_slice(), &LABELS, &restore).unwrap();
        let mut items = Vec::new();
        while let Some(i) = r.next_item().unwrap() {
            items.push(i);
        }
        let m = r.manifest();
        for f in &m.files {
            let mut of_kind: Vec<&Item> = items
                .iter()
                .filter(|i| i.address.split('/').nth(2) == Some(f.kind.as_str()))
                .collect();
            for _ in 0..2 {
                let got = File::of(&m.boundary, &f.kind, of_kind.iter().copied()).unwrap();
                assert_eq!(&got, f, "{name}");
                of_kind.reverse();
            }
        }
    }
}

#[test]
fn the_digest_of_a_kind_follows_every_byte_and_every_item() {
    let of = |items: &[Item]| File::of("dev", "person", items).unwrap();
    let all = ["c", "a", "b"].map(|id| item(&format!("dev/acme/person/{id}")));
    let whole = of(&all);
    assert_eq!(whole.items, 3);

    let mut changed = all.clone();
    changed[1].value[0] ^= 1;
    assert_ne!(of(&changed).sha384, whole.sha384);
    assert_eq!(of(&changed).bytes, whole.bytes);

    // Without an item it is the file that a writer makes of the others.
    let mut b = builder();
    b.kind("person").unwrap();
    b.item(&all[1]).unwrap();
    b.item(&all[0]).unwrap();
    b.kind("device").unwrap();
    let (v, _) = Vectors::load();
    let restore = v.key("restore");
    let key = ArchiveKey::generate().unwrap();
    let wraps = wrap_for(&LABELS, &key, "dev", &[&restore.recipient]).unwrap();
    let sealed = b.seal(v.about(), key, wraps, Vec::new()).unwrap();
    let smaller = of(&all[..2]);
    assert_eq!(smaller, sealed.manifest.files[1]);
    assert_ne!(smaller.sha384, whole.sha384);
    // A kind with nothing left is the empty file of the manifest.
    let empty = File {
        kind: "person".into(),
        ..sealed.manifest.files[0].clone()
    };
    assert_eq!(of(&[]), empty);

    let twice = [all[0].clone(), all[1].clone(), all[0].clone()];
    let e = File::of("dev", "person", &twice).unwrap_err().to_string();
    assert!(e.contains("line 3: does not come after the item"), "{e}");
    assert!(File::of("dev", "device", &all).is_err());
}

/// A new backed-up kind fails here until it is put in one of the three lists, and in [`crate::sluis::class`] if it is a wrap or a
/// withdrawal.
#[test]
fn each_backed_up_kind_has_the_class_that_was_chosen_for_it() {
    use crate::sluis::{Class, READ_ORDER, RESTORE_ORDER, backed_up_kinds, class};

    let wraps = ["data-key-wrap"];
    let withdrawals = [
        "key-revocation",
        "revocation",
        "ssh-revocation",
        "tombstone",
    ];
    let values = [
        "kv-secret",
        "kv-version",
        "tenant",
        "person",
        "upstream-link",
        "upstream-pin",
        "person-hold",
        "erasure-hold",
        "person-status",
        "staff-passkey",
        "signing-ring",
        "open-pgp-binding",
        "key-certificate",
        "issued-certificate",
        "issued-ssh-certificate",
        "enrolment-token",
        "seen-instance-identity",
        "tenant-client",
        "client-secret",
        "client-secret-export",
        "tenant-branding",
        "token-lifetime-tenant",
        "sign-in-methods-tenant",
        "policy-link",
        "predefined-policy-link",
        "switch",
        "git-hub-app",
        "git-hub-installation",
        "git-hub-account-link",
        "slack-connection",
        "entra-connection",
        "directory-connection",
        "minter-connection",
        "minter-target",
        "reconcile-target",
        "held-change",
        "console-channel",
    ];
    let mut chosen = Vec::new();
    for (of, kinds) in [
        (Class::Value, &values[..]),
        (Class::Wrap, &wraps[..]),
        (Class::Withdrawal, &withdrawals[..]),
    ] {
        for k in kinds {
            assert_eq!(class(k), of, "{k}");
            chosen.push((*k).to_owned());
        }
    }
    chosen.sort();
    let mut backed_up = backed_up_kinds();
    backed_up.sort();
    assert_eq!(chosen, backed_up);

    assert_eq!(READ_ORDER, [Class::Value, Class::Wrap, Class::Withdrawal]);
    assert_eq!(
        RESTORE_ORDER,
        [Class::Wrap, Class::Value, Class::Withdrawal]
    );
}

fn item(address: &str) -> Item {
    Item {
        address: address.into(),
        version: 1,
        value: b"v".to_vec(),
        expires_at: None,
        indexes: Vec::new(),
    }
}

fn builder() -> Builder<Cursor<Vec<u8>>> {
    Builder::new(
        LABELS,
        "dev",
        ["person".into(), "device".into()],
        Cursor::new(Vec::new()),
    )
    .unwrap()
}

/// verifies: REQ-BACKUP-045, REQ-BACKUP-002
#[test]
fn an_archive_holds_each_backed_up_kind_of_the_registry_and_no_other() {
    let mut b = Builder::new(
        LABELS,
        "dev",
        crate::sluis::backed_up_kinds(),
        Cursor::new(Vec::new()),
    )
    .unwrap();
    let mut want: Vec<_> = sluis_registry::kinds()
        .iter()
        .filter(|k| k.backed_up)
        .map(|k| k.segment.to_owned())
        .collect();
    want.sort();
    assert!(want.len() > 30);
    assert_eq!(b.kinds(), want);
    for k in sluis_registry::kinds().iter().filter(|k| !k.backed_up) {
        let e = b.kind(k.segment).unwrap_err().to_string();
        assert!(e.contains("is not one of the kinds of the archive"), "{e}");
    }
    // Every one of them has a file, an empty one too: none can be left out in silence.
    let key = ArchiveKey::generate().unwrap();
    for k in &want[..want.len() - 1] {
        b.kind(k).unwrap();
    }
    let (v, _) = Vectors::load();
    let e = b.seal(v.about(), key, Vec::new(), Vec::new()).unwrap_err();
    assert!(e.to_string().contains("has no file for it"), "{e}");
}

/// verifies: REQ-BACKUP-040
#[test]
fn the_writer_refuses_what_the_reader_would_refuse() {
    let refused = |r: Result<(), Error>, rule: &str| {
        let e = r.unwrap_err().to_string();
        assert!(e.contains(rule), "{e}");
    };
    refused(
        builder().item(&item("dev/acme/person/a")),
        "before the first kind",
    );
    refused(builder().kind("zone"), "not one of the kinds");
    let mut b = builder();
    b.kind("device").unwrap();
    refused(b.kind("device"), "was added before");
    b.kind("person").unwrap();
    refused(b.kind("device"), "was added before");
    b.item(&item("dev/acme/person/b")).unwrap();
    for (i, rule) in [
        (item("dev/acme/person/b"), "after the item before it"),
        (item("dev/acme/person/a"), "after the item before it"),
        (item("prod/acme/person/c"), "of another boundary or kind"),
        (item("dev/acme/device/c"), "of another boundary or kind"),
        (item("dev/acme/person"), "the address is not one"),
        (item("dev/Acme/person/c"), "the address is not one"),
        (
            Item {
                version: 0,
                ..item("dev/acme/person/c")
            },
            "the version",
        ),
        (
            Item {
                expires_at: Some("tomorrow".into()),
                ..item("dev/acme/person/c")
            },
            "expires_at",
        ),
        (
            Item {
                indexes: vec![
                    Index {
                        name: "a".into(),
                        value: vec![1]
                    };
                    2
                ],
                ..item("dev/acme/person/c")
            },
            "the indexes",
        ),
        (
            Item {
                value: vec![0; LINE_MAX],
                ..item("dev/acme/person/c")
            },
            "longer than 4 MiB",
        ),
    ] {
        refused(b.item(&i), rule);
    }
    // The refusals left nothing behind: the archive has the one item.
    let (v, _) = Vectors::load();
    let restore = v.key("restore");
    let key = ArchiveKey::generate().unwrap();
    let wraps = wrap_for(&LABELS, &key, "dev", &[&restore.recipient]).unwrap();
    let mut out = Vec::new();
    b.seal(v.about(), key, wraps, &mut out).unwrap();
    let m = verify(out.as_slice(), &LABELS, &restore).unwrap().manifest;
    assert_eq!(m.files[1].items, 1);
}

#[test]
fn a_header_needs_recipients_and_a_manifest_its_fields() {
    let (v, _) = Vectors::load();
    let restore = v.key("restore");
    let seal = |about: About, n: usize| {
        let mut b = builder();
        b.kind("device").unwrap();
        b.kind("person").unwrap();
        let key = ArchiveKey::generate().unwrap();
        let wrap = restore.recipient.wrap(&LABELS, &key, "dev").unwrap();
        b.seal(about, key, vec![wrap; n], Vec::new())
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    seal(v.about(), 1).unwrap();
    assert!(seal(v.about(), 0).unwrap_err().contains("1 to 16"));
    assert!(seal(v.about(), 2).unwrap_err().contains("twice"));
    type Edit = fn(&mut About);
    let edits: [Edit; 5] = [
        |a| a.release = String::new(),
        |a| a.schema_version = "two words".into(),
        |a| a.created_at = "2026-12-24T17:00:00+01:00".into(),
        |a| a.config_digest = "00".into(),
        |a| a.config_digest = a.config_digest.to_uppercase(),
    ];
    for f in edits {
        let mut a = v.about();
        f(&mut a);
        assert!(seal(a, 1).unwrap_err().contains("the manifest"));
    }
    // read_until is compared with created_at as a time: as text, `.` sorts before `Z`.
    let window = |from: &str, until: &str| {
        let mut a = v.about();
        a.created_at = format!("2026-12-24T17:00:{from}Z");
        a.read_until = format!("2026-12-24T17:00:{until}Z");
        seal(a, 1)
    };
    for (from, until) in [
        ("00", "00"),
        ("00", "00.000000001"),
        ("00.999", "01"),
        ("00.500", "00.500000001"),
    ] {
        window(from, until).unwrap();
    }
    for (from, until) in [
        ("01", "00"),
        ("00.500", "00"),
        ("00.000001", "00"),
        ("00.500000001", "00.500"),
    ] {
        let e = window(from, until).unwrap_err();
        assert!(e.contains("earlier than created_at"), "{e}");
    }
    let mut a = v.about();
    a.read_until = "later".into();
    assert!(seal(a, 1).unwrap_err().contains("read_until is not a time"));
    assert!(Stanza::new(P384_METHOD, "not-a-thumbprint", vec![], vec![1]).is_err());
    let me = restore.recipient.thumbprint();
    assert!(Stanza::new("", me, vec![], vec![1]).is_err());
    assert!(Stanza::new(P384_METHOD, me, vec![], vec![]).is_err());
    assert!(Stanza::new(P384_METHOD, me, vec![0; 1025], vec![1]).is_err());
}

#[test]
fn a_recipient_is_a_p384_key_with_the_thumbprint_of_the_vectors() {
    let (v, _) = Vectors::load();
    for k in v.keys.values() {
        let der = &k.public.0;
        if k.mlkem1024_seed.is_some() {
            // A pair is no P-384 key, and its P-384 half alone is no recipient of either kind.
            assert!(P384Recipient::from_spki(der).is_err());
            assert!(PairRecipient::from_bytes(&der[1568..]).is_err());
            continue;
        }
        assert!(PairRecipient::from_bytes(der).is_err());
        let r = P384Recipient::from_spki(der).unwrap();
        assert_eq!(r.thumbprint(), k.thumbprint);
        assert!(P384Recipient::from_spki(&der[23..]).is_err());
        let mut bad = der.clone();
        bad[119] ^= 1;
        assert!(P384Recipient::from_spki(&bad).is_err());
    }
}

/// An archive key is bound to its boundary and its recipient, and to being an archive key.
#[test]
fn a_wrap_opens_for_its_boundary_and_recipient_alone() {
    let (v, _) = Vectors::load();
    let (restore, recovery) = (v.key("restore"), v.key("recovery"));
    let key = ArchiveKey::generate().unwrap();
    let s = restore.recipient.wrap(&LABELS, &key, "dev").unwrap();
    let got = restore.open(&LABELS, &s, "dev").unwrap().unwrap();
    assert_eq!(got.as_bytes(), key.as_bytes());
    assert!(matches!(
        restore.open(&LABELS, &s, "prod"),
        Err(Error::Unwrap)
    ));
    assert!(recovery.open(&LABELS, &s, "dev").unwrap().is_none());
    let relabelled = Stanza::new(
        s.method(),
        recovery.recipient.thumbprint(),
        s.enc().to_vec(),
        s.wrapped().to_vec(),
    )
    .unwrap();
    assert!(matches!(
        recovery.open(&LABELS, &relabelled, "dev"),
        Err(Error::Unwrap)
    ));
}

/// The address rules are the store's (`kits/conformance/kit/store-address-vectors.json`).
#[test]
fn an_address_is_what_the_store_takes() {
    #[derive(Deserialize)]
    struct Addresses {
        valid: Vec<String>,
        invalid: Vec<Invalid>,
    }
    #[derive(Deserialize)]
    struct Invalid {
        address: String,
    }
    let b = std::fs::read(dir().join("../kit/store-address-vectors.json")).unwrap();
    let v: Addresses = serde_json::from_slice(&b).unwrap();
    assert!(v.valid.len() > 4 && v.invalid.len() > 10);
    for a in v.valid {
        assert!(crate::item::valid_address(&a), "{a}");
    }
    for a in v.invalid {
        assert!(!crate::item::valid_address(&a.address), "{}", a.address);
    }
    let long = |n: usize| format!("dev/acme/person/{}", "a".repeat(n));
    assert!(crate::item::valid_address(&long(128)));
    assert!(!crate::item::valid_address(&long(129)));
    assert!(!crate::item::valid_address(&format!(
        "{}/{}/{}",
        long(128),
        "a".repeat(128),
        "a".repeat(30)
    )));
}

#[test]
fn a_time_is_in_utc_and_has_one_spelling() {
    for t in [
        "2026-12-24T17:00:00Z",
        "2028-02-29T23:59:59.500Z",
        "2000-02-29T00:00:00.000001Z",
        "2026-01-31T00:00:00.123456789Z",
    ] {
        assert!(crate::item::valid_time(t), "{t}");
    }
    for t in [
        "",
        "Z",
        "2026-12-24",
        "2026-12-24T17:00:00",
        "2026-12-24t17:00:00Z",
        "2026-12-24T17:00:00z",
        "2026-12-24T17:00:00+00:00",
        "2026-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-12-24T24:00:00Z",
        "2026-12-24T17:60:00Z",
        "2026-12-24T17:00:60Z",
        "2026-12-24T17:00:00.5Z",
        "2026-12-24T17:00:00.000Z",
        "2026-12-24T17:00:00.500000Z",
        "+026-12-24T17:00:00Z",
        "2026-12-2éT17:00:0Z",
    ] {
        assert!(!crate::item::valid_time(t), "{t}");
    }
}

#[test]
fn a_digest_is_lower_case_hex() {
    assert!(is_sha384_hex(&hex(&[0xab; 48])));
    assert!(!is_sha384_hex(&hex(&[0xab; 47])));
    assert!(!is_sha384_hex(&"AB".repeat(48)));
}
