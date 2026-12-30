//! The document `restore-input/3` (ADR 0089): what `store restore prepare` makes on the operator's machine and
//! `store restore plan` and `apply` take on the board. Canonical JSON (RFC 8785), so that one content has one digest.
//!
//! The identity, the node, the wrap of the archive key and each added data key wrap are of a pair (ADR 0101), and each added wrap
//! proves that the identity made it. The forms `restore-input/1` and `restore-input/2`, with the same members and wraps of an older
//! form, are of older releases, and are refused by name.
//!
//! It holds wraps and addresses: no KV path, no secret's name, no value and no unwrapped key. The address of a wrap
//! names a tenant or a KV store by its id. The file is made with mode 0600.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use aws_lc_rs::digest::{SHA384, digest};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sluis_backup::Stanza;
use sluis_backup::pair::{PAIR_METHOD, is_label};
use sluis_kit::cli::{Refused, Usage};

/// The name of the form.
pub const FORMAT: &str = "restore-input/3";
/// The names of the forms of older releases.
const OLDER_FORMATS: [&str; 2] = ["restore-input/1", "restore-input/2"];
/// The most bytes of a document. An archive holds at most 8 MiB, and a pair wrap takes about 2.7 KB in a document, so there is
/// room for one new wrap of every data key of a full archive.
pub const MAX: u64 = 64 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub format: String,
    /// Of the archive that was read.
    pub archive_sha384: String,
    pub boundary: String,
    /// The label of the pair that opened the archive, which is the maker of each added data key wrap.
    pub identity_thumbprint: String,
    /// The label of the new node's pair; none when nothing was wrapped anew.
    pub node_thumbprint: Option<String>,
    /// The audit log was not read.
    pub without_log: bool,
    /// The checkpoint of each copy of the log that was read; none with `without_log`.
    pub logs: Vec<LogHead>,
    /// The archive key wrapped for the key that `plan` and `apply` are given as `--identity`.
    pub archive_stanza: Option<Stanza>,
    /// Items to write beside those of the archive.
    pub add: Vec<Added>,
    /// Addresses of items of the archive that are not to be written.
    pub withhold: Vec<String>,
    /// The addresses of the items of data keys that the operator named with `--without-key`, sorted. Neither the key nor a wrap of it
    /// is written.
    pub without_keys: Vec<String>,
}

/// A copy of the audit log, as far as it was read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogHead {
    /// The origin that the checkpoint names.
    pub origin: String,
    pub size: u64,
    /// The root hash of the tree, in lower-case hex.
    pub root: String,
}

/// An item to add. Its version is 1 and it does not expire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Added {
    pub address: String,
    /// Standard base64.
    pub value: String,
    pub indexes: Vec<AddedIndex>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddedIndex {
    pub name: String,
    /// Standard base64.
    pub value: String,
}

impl Added {
    #[must_use]
    pub fn new(address: String, value: &[u8], indexes: &[(&str, &[u8])]) -> Self {
        Self {
            address,
            value: STANDARD.encode(value),
            indexes: indexes
                .iter()
                .map(|(name, value)| AddedIndex {
                    name: (*name).to_owned(),
                    value: STANDARD.encode(value),
                })
                .collect(),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-384 of the bytes of a document, in lower-case hex.
#[must_use]
pub fn sha384(bytes: &[u8]) -> String {
    hex(digest(&SHA384, bytes).as_ref())
}

impl Input {
    /// Whether each key that the document names is a pair. [`super::prepared`] holds the added wraps to it.
    fn is_of_pairs(&self) -> bool {
        is_label(&self.identity_thumbprint)
            && self.node_thumbprint.as_deref().is_none_or(is_label)
            && self
                .archive_stanza
                .as_ref()
                .is_none_or(|s| s.method() == PAIR_METHOD)
    }

    /// The bytes of the document.
    ///
    /// # Errors
    ///
    /// The document has no canonical form.
    pub fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(serde_json_canonicalizer::to_vec(self)?)
    }

    /// Reads a document that must have the SHA-384 `expect`.
    ///
    /// # Errors
    ///
    /// [`Usage`] when the file cannot be read. [`Refused`] when it has another digest, is too large, is of the form of an
    /// older release, is not a canonical document of this form, or names a key that is no pair. No error holds a part of the
    /// file.
    pub fn read(path: &Path, expect: &str) -> anyhow::Result<Self> {
        let unreadable = |e: std::io::Error| {
            Usage(format!(
                "--prepared: the file cannot be read ({})",
                e.kind()
            ))
        };
        let file = std::fs::File::open(path).map_err(unreadable)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX + 1), &mut bytes)
            .map_err(unreadable)?;
        if bytes.len() as u64 > MAX {
            return Err(too_large());
        }
        if sha384(&bytes) != expect {
            return Err(Refused(
                "the prepared document does not have the SHA-384 that --expect-prepared-sha384 gives"
                    .into(),
            )
            .into());
        }
        let not_one = || Refused(format!("--prepared: not a document of the form {FORMAT}"));
        let input: Self = serde_json::from_slice(&bytes).map_err(|_| not_one())?;
        if OLDER_FORMATS.contains(&input.format.as_str()) {
            return Err(Refused(format!(
                "--prepared: a document of the form {}, which an older release made: make it again with `store \
                 restore prepare` of this release",
                input.format
            ))
            .into());
        }
        if input.format != FORMAT || input.to_bytes()? != bytes {
            return Err(not_one().into());
        }
        if !input.is_of_pairs() {
            return Err(Refused(
                "--prepared: the document names a key that is not a pair, which this release does not take"
                    .into(),
            )
            .into());
        }
        Ok(input)
    }

    /// Writes the document to a new file that only its owner reads.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the file exists: it is never written over; and when the document is larger than `plan` and `apply`
    /// take. [`Usage`] when it cannot be written.
    pub fn write_new(&self, path: &Path) -> anyhow::Result<String> {
        let bytes = self.to_bytes()?;
        if bytes.len() as u64 > MAX {
            return Err(too_large());
        }
        write_new("out", path, &bytes)?;
        Ok(sha384(&bytes))
    }

    /// How many items of each kind the document adds.
    #[must_use]
    pub fn added_by_kind(&self) -> BTreeMap<String, u64> {
        by_kind(self.add.iter().map(|a| a.address.as_str()))
    }
}

fn too_large() -> anyhow::Error {
    Refused(format!(
        "the prepared document is larger than {} MiB",
        MAX >> 20
    ))
    .into()
}

/// Writes the file of an option, such as `--out`: a new file that only its owner reads.
///
/// # Errors
///
/// As [`Input::write_new`].
pub(super) fn write_new(flag: &str, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let cannot = |kind: ErrorKind| Usage(format!("--{flag}: the file cannot be written ({kind})"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| -> anyhow::Error {
            if e.kind() == ErrorKind::AlreadyExists {
                Refused(format!(
                    "--{flag}: the file exists, and it is never written over"
                ))
                .into()
            } else {
                cannot(e.kind()).into()
            }
        })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        // The file is ours: it was made above.
        let _ = std::fs::remove_file(path);
        return Err(cannot(e.kind()).into());
    }
    Ok(())
}

fn by_kind<'a>(addresses: impl Iterator<Item = &'a str>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for a in addresses {
        *out.entry(a.split('/').nth(2).unwrap_or_default().to_owned())
            .or_insert(0) += 1;
    }
    out
}
