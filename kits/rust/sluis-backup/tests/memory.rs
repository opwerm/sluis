//! Both sides stream: an archive much larger than the bound is written and read, and the process stays below the bound. The test
//! is alone in its process, so the peak it reads is its own.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::io::{Seek, SeekFrom};

use sluis_backup::pair::{PAIR_METHOD, PAIR_PUBLIC_LEN};
use sluis_backup::sluis::{LABELS, backed_up_kinds};
use sluis_backup::{About, ArchiveKey, Builder, Error, Identity, Item, Labels, Stanza, verify};

/// The most the process may take, in KiB: the archive is four times as large.
const BOUND: u64 = 16 * 1024;
const VALUE: usize = 512 * 1024;
const ITEMS: usize = 96;

/// A wrap that begins with the key as it is: memory is the subject here, not custody.
struct Bare;

impl Identity for Bare {
    fn open(&self, _: &Labels, stanza: &Stanza, _: &str) -> Result<Option<ArchiveKey>, Error> {
        let key = stanza.wrapped()[..32]
            .try_into()
            .map_err(|_| Error::Unwrap)?;
        Ok(Some(ArchiveKey::from_bytes(key)))
    }
}

/// The peak of the resident memory of this process, in KiB.
fn peak() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn an_archive_four_times_the_bound_is_written_and_read_within_it() {
    let spool = tempfile::tempfile().unwrap();
    let mut b = Builder::new(LABELS, "dev", backed_up_kinds(), spool).unwrap();
    for kind in b.kinds().to_vec() {
        b.kind(&kind).unwrap();
        if kind != "person" {
            continue;
        }
        let mut item = Item {
            address: String::new(),
            version: 1,
            value: vec![0x5a; VALUE],
            expires_at: None,
            indexes: Vec::new(),
        };
        for i in 0..ITEMS {
            item.address = format!("dev/acme/person/{i:06}");
            b.item(&item).unwrap();
        }
    }
    let raw = [9; 32];
    // The writer writes no other method, and `enc` of this one is as long as a public pair.
    let wrapped = [&raw[..], &[0; 16]].concat();
    let enc = vec![0; PAIR_PUBLIC_LEN];
    let stanza = Stanza::new(PAIR_METHOD, &"a".repeat(52), enc, wrapped).unwrap();
    let about = About {
        release: "test".into(),
        created_at: "2026-12-24T17:00:00Z".into(),
        read_until: "2026-12-24T17:00:05Z".into(),
        config_digest: "0".repeat(96),
        schema_version: "v2alpha1".into(),
    };
    let mut out = tempfile::tempfile().unwrap();
    let sealed = b
        .seal(about, ArchiveKey::from_bytes(raw), vec![stanza], &mut out)
        .unwrap();
    assert!(
        sealed.bytes > 4 * BOUND * 1024,
        "{} bytes are too few to show anything",
        sealed.bytes
    );
    out.seek(SeekFrom::Start(0)).unwrap();
    let read = verify(out, &LABELS, &Bare).unwrap();
    assert_eq!(read.sha384, sealed.sha384);
    let peak = peak();
    assert!(peak < BOUND, "the peak was {peak} KiB");
}
