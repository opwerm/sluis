#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The check of a downloaded copy of a log, over folders made here and signed with keys made here.

use std::path::Path;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sluis_log::copy::{self, Error};
use sluis_log::entry::bundle_path;
use sluis_log::merkle::{Range, leaf_hash};
use sluis_log::note::{self, Checkpoint, LogKey};
use tempfile::TempDir;

/// [`copy::check`] of a test that does not read the entries.
fn check(dir: &Path, key: &LogKey, origin: &str) -> Result<Checkpoint, Error> {
    copy::check(dir, key, origin, |_| {})
}

const ORIGIN: &str = "example.test/dev/p/audit/main";
/// The DER prefix of a P-256 `SubjectPublicKeyInfo` (RFC 5480), up to the point.
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

struct Signer {
    pair: EcdsaKeyPair,
    spki: Vec<u8>,
}

impl Signer {
    fn new() -> Self {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let spki = [&SPKI_P256_PREFIX[..], pair.public_key().as_ref()].concat();
        Self { pair, spki }
    }

    fn id(&self) -> [u8; 4] {
        digest::digest(&digest::SHA256, &self.spki).as_ref()[..4]
            .try_into()
            .unwrap()
    }

    fn key(&self) -> LogKey {
        let hex: String = self.id().iter().map(|b| format!("{b:02x}")).collect();
        let data = STANDARD.encode([&[0x02u8][..], &self.spki].concat());
        LogKey::parse(&format!("log+{hex}+{data}")).unwrap()
    }

    fn note(&self, size: u64, root: &[u8]) -> Vec<u8> {
        let text = format!("{ORIGIN}\n{size}\n{}\n", STANDARD.encode(root));
        let sig = self
            .pair
            .sign(&SystemRandom::new(), text.as_bytes())
            .unwrap();
        let blob = [&self.id()[..], sig.as_ref()].concat();
        format!("{text}\n\u{2014} log {}\n", STANDARD.encode(blob)).into_bytes()
    }
}

fn entry(i: u64) -> Vec<u8> {
    format!("entry {i}").into_bytes()
}

fn write(dir: &Path, path: &str, data: &[u8]) {
    let p = dir.join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn bundle(from: u64, to: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for i in from..to {
        let e = entry(i);
        out.extend(u16::try_from(e.len()).unwrap().to_be_bytes());
        out.extend(e);
    }
    out
}

/// A copy of a log of `size` entries: the bundles, and a signed checkpoint at each of `checkpoints`.
fn log(s: &Signer, checkpoints: &[u64]) -> TempDir {
    let dir = TempDir::new().unwrap();
    let size = *checkpoints.iter().max().unwrap();
    for n in 0..size.div_ceil(256) {
        let width = 256.min(size - n * 256);
        write(
            dir.path(),
            &bundle_path(n, width),
            &bundle(n * 256, n * 256 + width),
        );
    }
    let mut range = Range::new();
    for i in 0..size {
        range.append(leaf_hash(&entry(i)));
        if checkpoints.contains(&(i + 1)) {
            write(
                dir.path(),
                &format!("checkpoints/{}", i + 1),
                &s.note(i + 1, &range.root()),
            );
        }
    }
    dir
}

#[test]
fn a_whole_copy_gives_its_largest_checkpoint() {
    let s = Signer::new();
    // Sizes whose names sort otherwise than their numbers, and more than one bundle.
    let dir = log(&s, &[9, 100, 300]);
    write(dir.path(), "checkpoints/0400", b"not a checkpoint's name");
    let mut given = Vec::new();
    let head = copy::check(dir.path(), &s.key(), ORIGIN, |e| given.push(e.to_vec())).unwrap();
    assert_eq!((head.size, head.origin.as_str()), (300, ORIGIN));
    assert_eq!(given, (0..300).map(entry).collect::<Vec<_>>());
}

#[test]
fn a_full_bundle_stands_in_for_a_partial_one() {
    let s = Signer::new();
    let dir = log(&s, &[10]);
    std::fs::remove_file(dir.path().join(bundle_path(0, 10))).unwrap();
    write(dir.path(), &bundle_path(0, 256), &bundle(0, 256));
    assert_eq!(check(dir.path(), &s.key(), ORIGIN).unwrap().size, 10);
}

#[test]
fn a_missing_bundle_is_refused() {
    let s = Signer::new();
    let dir = log(&s, &[300]);
    std::fs::remove_file(dir.path().join(bundle_path(1, 44))).unwrap();
    assert_eq!(
        check(dir.path(), &s.key(), ORIGIN),
        Err(Error::BundleMissing(256))
    );
}

#[test]
fn a_changed_or_cut_entry_is_refused() {
    let s = Signer::new();
    let dir = log(&s, &[300]);
    let path = dir.path().join(bundle_path(0, 256));
    let whole = std::fs::read(&path).unwrap();
    let mut changed = whole.clone();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &changed).unwrap();
    assert_eq!(check(dir.path(), &s.key(), ORIGIN), Err(Error::Root));
    std::fs::write(&path, &whole[..whole.len() - 1]).unwrap();
    assert_eq!(
        check(dir.path(), &s.key(), ORIGIN),
        Err(Error::BundleFormat(0))
    );
}

#[test]
fn a_wrong_key_another_origin_or_a_renamed_checkpoint_is_refused() {
    let s = Signer::new();
    let dir = log(&s, &[5]);
    assert_eq!(
        check(dir.path(), &Signer::new().key(), ORIGIN),
        Err(Error::Checkpoint(note::Error::Signature))
    );
    assert_eq!(
        check(dir.path(), &s.key(), "example.test/other"),
        Err(Error::Origin)
    );
    std::fs::rename(
        dir.path().join("checkpoints/5"),
        dir.path().join("checkpoints/6"),
    )
    .unwrap();
    assert_eq!(check(dir.path(), &s.key(), ORIGIN), Err(Error::Size));
}

#[test]
fn an_empty_folder_is_refused() {
    let s = Signer::new();
    let dir = TempDir::new().unwrap();
    assert_eq!(
        check(dir.path(), &s.key(), ORIGIN),
        Err(Error::NoCheckpoint)
    );
    std::fs::create_dir(dir.path().join("checkpoints")).unwrap();
    assert_eq!(
        check(dir.path(), &s.key(), ORIGIN),
        Err(Error::NoCheckpoint)
    );
}
