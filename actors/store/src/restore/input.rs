//! The document `restore-input/1` or `/2` (ADR 0089): what `store restore prepare` makes on the operator's machine and
//! `store restore plan` and `apply` take on the board. Canonical JSON (RFC 8785), so that one content has one digest.
//!
//! The two have the same members. `/2` is a document in which something is of a pair (ADR 0101): the identity, the node,
//! the wrap of the archive key or an added data key wrap. `/1` has nothing of a pair, so a release that knows no pairs
//! refuses by the name of the form what it could not read.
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

use super::prepared::{WRAP_KIND, is_for_pair};

/// The name of the form with nothing of a pair.
pub const FORMAT: &str = "restore-input/1";
/// The name of the form with something of a pair.
pub const FORMAT_PAIRS: &str = "restore-input/2";
/// The most bytes of a document of [`FORMAT`]: an archive holds at most 8 MiB, and a document adds no more than it.
pub const MAX: u64 = 8 << 20;
/// The most bytes of a document of [`FORMAT_PAIRS`]. A pair wrap takes about 2.7 KB in a document and an older wrap about
/// 560 bytes in an archive, so an archive of 8 MiB with one older wrap for each data key gives about 40 MB.
pub const MAX_PAIRS: u64 = 64 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub format: String,
    /// Of the archive that was read.
    pub archive_sha384: String,
    pub boundary: String,
    /// The thumbprint of the key that opened the archive, or the label of the pair that did.
    pub identity_thumbprint: String,
    /// The thumbprint of the new node's wrapping key, or the label of its pair; none when nothing was wrapped anew.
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

/// Whether an added item is a data key wrap for a pair.
fn is_pair_wrap(added: &Added) -> bool {
    added.address.split('/').nth(2) == Some(WRAP_KIND)
        && STANDARD
            .decode(&added.value)
            .is_ok_and(|value| is_for_pair(&value))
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
    /// The name of the form that the content asks for: [`FORMAT_PAIRS`] when, and only when, something in it is of a pair.
    #[must_use]
    pub fn form(&self) -> &'static str {
        let of_a_pair = is_label(&self.identity_thumbprint)
            || self.node_thumbprint.as_deref().is_some_and(is_label)
            || self
                .archive_stanza
                .as_ref()
                .is_some_and(|s| s.method() == PAIR_METHOD)
            || self.add.iter().any(is_pair_wrap);
        if of_a_pair { FORMAT_PAIRS } else { FORMAT }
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
    /// [`Usage`] when the file cannot be read. [`Refused`] when it has another digest, is too large, or is not a
    /// canonical document of this form. No error holds a part of the file.
    pub fn read(path: &Path, expect: &str) -> anyhow::Result<Self> {
        let unreadable = |e: std::io::Error| {
            Usage(format!(
                "--prepared: the file cannot be read ({})",
                e.kind()
            ))
        };
        let file = std::fs::File::open(path).map_err(unreadable)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_PAIRS + 1), &mut bytes)
            .map_err(unreadable)?;
        if bytes.len() as u64 > MAX_PAIRS {
            return Err(too_large(FORMAT_PAIRS));
        }
        if sha384(&bytes) != expect {
            return Err(Refused(
                "the prepared document does not have the SHA-384 that --expect-prepared-sha384 gives"
                    .into(),
            )
            .into());
        }
        let not_one = || {
            Refused(format!(
                "--prepared: not a document of the form {FORMAT} or {FORMAT_PAIRS}"
            ))
        };
        let input: Self = serde_json::from_slice(&bytes).map_err(|_| not_one())?;
        if ![FORMAT, FORMAT_PAIRS].contains(&input.format.as_str()) || input.to_bytes()? != bytes {
            return Err(not_one().into());
        }
        let form = input.form();
        if input.format != form {
            let what = if form == FORMAT_PAIRS {
                "something"
            } else {
                "nothing"
            };
            return Err(Refused(format!(
                "--prepared: the document is of the form {}, and {what} in it is of a pair",
                input.format
            ))
            .into());
        }
        if bytes.len() as u64 > max(form) {
            return Err(too_large(form));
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
        if bytes.len() as u64 > max(self.form()) {
            return Err(too_large(self.form()));
        }
        write_new(path, &bytes)?;
        Ok(sha384(&bytes))
    }

    /// How many items of each kind the document adds.
    #[must_use]
    pub fn added_by_kind(&self) -> BTreeMap<String, u64> {
        by_kind(self.add.iter().map(|a| a.address.as_str()))
    }
}

/// The most bytes of a document of the form.
fn max(form: &str) -> u64 {
    if form == FORMAT_PAIRS { MAX_PAIRS } else { MAX }
}

fn too_large(form: &str) -> anyhow::Error {
    Refused(format!(
        "the prepared document is larger than {} MiB",
        max(form) >> 20
    ))
    .into()
}

/// Writes `--out`: a new file that only its owner reads.
///
/// # Errors
///
/// As [`Input::write_new`].
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let cannot = |kind: ErrorKind| Usage(format!("--out: the file cannot be written ({kind})"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| -> anyhow::Error {
            if e.kind() == ErrorKind::AlreadyExists {
                Refused("--out: the file exists, and it is never written over".into()).into()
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
