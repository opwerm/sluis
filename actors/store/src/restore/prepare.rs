//! `store restore prepare` (ADR 0089, ADR 0091): what a restore needs a key of the operator for, done on the operator's
//! machine. It reads the archive, opens the wraps of the data keys with `--identity`, wraps them again for the new node,
//! reads a copy of the audit log ([`super::rollforward`]), and writes one document ([`super::input`]). It reads no
//! bootstrap file, dials nothing and writes nothing else.
//!
//! The new node's key and the key of the archive are pairs (ADR 0101). A data key wrap that an older release made for a P-384
//! key alone may still stand in the archive beside those for pairs: it is not opened, and is counted for the operator.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use anyhow::anyhow;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use serde_json::Value;
use sluis_backup::datakey::{DataKey, WrapContext};
use sluis_backup::pair::{PAIR_METHOD, PAIR_PUBLIC_LEN, PairRecipient, wrap_data_key_for_pair};
use sluis_backup::sluis::{LABELS, SCHEMA_VERSION};
use sluis_backup::{ArchiveKey, Error, Identity, Item, Labels, Reader, Recipient as _, Stanza};
use sluis_kit::BACKUP_ARCHIVE_MAX;
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;

use super::input::{self, Added, Input};
use super::prepared::{
    KV_SECRET_KIND, KV_VERSION_KIND, PASSKEY_KIND, WRAP_KIND, WrapForm, older_wraps_hint, quoted,
    wrap_form,
};
use super::rollforward::{self, Findings, Logs};
use super::source::{ArchiveSource, KeyFile};
use crate::config::rules::is_older_key;

/// The purpose of the data key of a KV store, whose wraps have the store in their id.
const STORE_PURPOSE: &str = "secret";

/// The two public pairs of the new node. They are given together or not at all.
pub struct Rewrap {
    /// The wrapping pair of the new node's key@.
    pub node: PairRecipient,
    /// The pair made on the board to open the archive with, once.
    pub archive: PairRecipient,
}

/// What the operator gives.
pub struct Request<'a> {
    pub boundary: &'a str,
    pub source: &'a dyn ArchiveSource,
    /// The name of the archive; None for the newest of the boundary.
    pub archive: Option<&'a str>,
    pub identity: &'a KeyFile,
    pub expect_sha384: &'a str,
    pub rewrap: Option<Rewrap>,
    /// The copies of the audit log to roll forward from; None for `--without-log`.
    pub log: Option<&'a Logs>,
    /// The release that restores.
    pub release: &'a str,
}

/// The document, and what was found for the operator to read.
#[derive(Debug)]
pub struct Made {
    pub input: Input,
    /// Of the log.
    pub findings: Option<Findings>,
    /// The data key wraps of the archive that an older release made for a P-384 key alone. `plan` and `apply` leave them out.
    pub older_wraps_left_out: u64,
}

fn refused(why: impl Into<String>) -> anyhow::Error {
    Refused(why.into()).into()
}

fn archive_error(e: Error) -> anyhow::Error {
    match e {
        Error::Io(e) => anyhow!("the archive cannot be read: {e}"),
        e => refused(e.to_string()),
    }
}

/// The identity of the operator, which also keeps the archive key it unwrapped, for the new stanza.
struct Keeping<'a> {
    inner: &'a KeyFile,
    key: RefCell<Option<ArchiveKey>>,
}

impl Identity for Keeping<'_> {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        let key = self.inner.open(labels, stanza, boundary)?;
        if let Some(k) = &key {
            *self.key.borrow_mut() = Some(ArchiveKey::from_bytes(*k.as_bytes()));
        }
        Ok(key)
    }
}

/// What one reading of an archive gives, after the whole of it was checked against the digest the operator gave.
struct Archive {
    key: ArchiveKey,
    /// When the reading of the store began, as the manifest has it.
    created_at: String,
    /// The items of the kinds that were asked for, by kind.
    items: BTreeMap<String, Vec<Item>>,
}

fn read_archive(request: &Request<'_>, kinds: &[&str]) -> anyhow::Result<Archive> {
    let boundary = request.boundary;
    let name = match request.archive {
        Some(name) => name.to_owned(),
        None => request
            .source
            .newest(boundary)?
            .ok_or_else(|| Usage("--from: there is no archive of the boundary".into()))?,
    };
    let (size, file) = request.source.open(boundary, &name)?;
    let max = BACKUP_ARCHIVE_MAX as u64;
    if size > max {
        return Err(refused("the archive is larger than 8 MiB"));
    }
    let identity = Keeping {
        inner: request.identity,
        key: RefCell::new(None),
    };
    let mut reader = Reader::new(file.take(max), &LABELS, &identity).map_err(archive_error)?;
    let manifest = reader.manifest().clone();
    let mut items: BTreeMap<String, Vec<Item>> = BTreeMap::new();
    while let Some(item) = reader.next_item().map_err(archive_error)? {
        let kind = item.address.split('/').nth(2).unwrap_or_default();
        if kinds.contains(&kind) {
            items.entry(kind.to_owned()).or_default().push(item);
        }
    }
    let (sha384, _) = reader
        .archive()
        .ok_or_else(|| refused("the archive was not read to its end"))?;
    if sha384 != request.expect_sha384 {
        return Err(refused(
            "the archive does not have the SHA-384 that --expect-sha384 gives",
        ));
    }
    if manifest.boundary != boundary {
        return Err(refused(
            "the archive is of another boundary than --boundary",
        ));
    }
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(refused(format!(
            "the archive has the schema version {}, and this release restores {SCHEMA_VERSION}",
            manifest.schema_version
        )));
    }
    let key = identity
        .key
        .take()
        .ok_or_else(|| refused("the archive key was not unwrapped"))?;
    Ok(Archive {
        key,
        created_at: manifest.created_at,
        items,
    })
}

/// The wraps of one data key, by the label of their recipient.
type Wraps<'a> = BTreeMap<&'a str, &'a Item>;

/// The data keys of an archive, and the key of `--identity` that opens their wraps.
pub(super) struct DataKeys<'a> {
    boundary: &'a str,
    identity: &'a KeyFile,
    /// The wraps by (tenant of the address, purpose or `secret/<store>`, generation). A data key whose wraps are all of an
    /// older release is there with none.
    keys: BTreeMap<(&'a str, &'a str, &'a str), Wraps<'a>>,
    /// The wraps of an older release.
    older: u64,
}

fn not_a_wrap() -> anyhow::Error {
    refused("a data key wrap of the archive is not of the form of one")
}

/// The purpose of a key's name, and the KV store of the key of one.
fn purpose_of(name: &str) -> anyhow::Result<(&str, Option<&str>)> {
    match name.split_once('/') {
        Some((STORE_PURPOSE, store)) => Ok((STORE_PURPOSE, Some(store))),
        Some(_) => Err(not_a_wrap()),
        None => Ok((name, None)),
    }
}

impl<'a> DataKeys<'a> {
    fn new(boundary: &'a str, identity: &'a KeyFile, wraps: &'a [Item]) -> anyhow::Result<Self> {
        let mut keys: BTreeMap<_, Wraps<'a>> = BTreeMap::new();
        let mut older = 0;
        for item in wraps {
            let mut parts = item.address.splitn(4, '/').skip(1);
            let (Some(tenant), Some(_), Some(id)) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(not_a_wrap());
            };
            let (rest, recipient) = id.rsplit_once('/').ok_or_else(not_a_wrap)?;
            let (name, generation) = rest.rsplit_once('/').ok_or_else(not_a_wrap)?;
            let of_key = keys.entry((tenant, name, generation)).or_default();
            if wrap_form(id, &item.value) == WrapForm::Older {
                older += 1;
            } else {
                of_key.insert(recipient, item);
            }
        }
        Ok(Self {
            boundary,
            identity,
            keys,
            older,
        })
    }

    /// The wrap of a data key that is for the pair of `--identity`.
    fn mine(&self, of_key: &Wraps<'a>) -> Option<&'a Item> {
        of_key.get(self.identity.label()).copied()
    }

    /// Whether the archive has a data key of the purpose for the tenant.
    pub(super) fn has(&self, tenant: &str, name: &str) -> bool {
        self.generations(tenant, name).next().is_some()
    }

    /// The generations of the data key that the archive has.
    pub(super) fn generations<'b>(
        &'b self,
        tenant: &'b str,
        name: &'b str,
    ) -> impl Iterator<Item = &'a str> + 'b {
        self.keys
            .keys()
            .filter(move |(t, n, _)| *t == tenant && *n == name)
            .map(|(_, _, g)| *g)
    }

    /// The data key; `None` when the archive has no wrap of it at all.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the archive has wraps of it and `--identity` opens none.
    pub(super) fn open(
        &self,
        tenant: &str,
        name: &str,
        generation: &str,
    ) -> anyhow::Result<Option<DataKey>> {
        let Some(((tenant, name, generation), of_key)) = self
            .keys
            .iter()
            .find(|((t, n, g), _)| *t == tenant && *n == name && *g == generation)
        else {
            return Ok(None);
        };
        let (purpose, store) = purpose_of(name)?;
        let item = self.mine(of_key).ok_or_else(|| {
            refused(format!(
                "a data key of the purpose {purpose} has no wrap that --identity can open{}",
                older_wraps_hint(self.older)
            ))
        })?;
        let held = DataKeyWrap::decode_from_slice(&item.value).map_err(|_| not_a_wrap())?;
        let context = WrapContext {
            boundary: self.boundary,
            tenant: store.unwrap_or(tenant),
            purpose,
            generation: generation.parse().map_err(|_| not_a_wrap())?,
            recipient: self.identity.label(),
        };
        // A form that this build does not know is refused: a wrap is never opened as another one than it says it is.
        self.identity
            .open_wrap(&held, &context)
            .ok_or_else(|| {
                refused(format!(
                    "a data key wrap of the purpose {purpose} is of a form that this restore does not open with --identity: {}",
                    quoted(&held.form)
                ))
            })?
            .map(Some)
            .map_err(|_| {
                refused(format!(
                    "a data key wrap of the purpose {purpose} does not open with --identity"
                ))
            })
    }

    /// Wraps every data key of the archive for the new node: one wrap for each (tenant, purpose, generation) and KV store
    /// that has none for it yet.
    fn rewrap(&self, node: &PairRecipient) -> anyhow::Result<Vec<Added>> {
        let to = node.label();
        let boundary = self.boundary;
        let mut closed = BTreeMap::<&str, u64>::new();
        let mut add = Vec::new();
        for ((tenant, name, generation), of_key) in &self.keys {
            if of_key.contains_key(to) {
                continue;
            }
            let (purpose, store) = purpose_of(name)?;
            if self.mine(of_key).is_none() {
                *closed.entry(purpose).or_default() += 1;
                continue;
            }
            let key = self
                .open(tenant, name, generation)?
                .ok_or_else(not_a_wrap)?;
            let number: u32 = generation.parse().map_err(|_| not_a_wrap())?;
            let context = WrapContext {
                boundary,
                tenant: store.unwrap_or(tenant),
                purpose,
                generation: number,
                recipient: to,
            };
            let wrap = wrap_data_key_for_pair(node, &key, &context).map_err(archive_error)?;
            let value = DataKeyWrap {
                purpose: purpose.to_owned(),
                generation: number,
                recipient: to.to_owned(),
                ephemeral_public: wrap.enc,
                wrapped_key: wrap.wrapped,
                form: PAIR_METHOD.to_owned(),
                ..DataKeyWrap::default()
            }
            .encode_to_vec();
            add.push(Added::new(
                format!("{boundary}/{tenant}/{WRAP_KIND}/{name}/{generation}/{to}"),
                &value,
                &[
                    ("by_purpose", purpose.as_bytes()),
                    ("by_recipient", to.as_bytes()),
                ],
            ));
        }
        if !closed.is_empty() {
            let list = closed
                .iter()
                .map(|(purpose, n)| format!("{purpose} {n}"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(refused(format!(
                "data keys with no wrap that --identity can open, by purpose: {list}{}",
                older_wraps_hint(self.older)
            )));
        }
        Ok(add)
    }
}

/// The time of a manifest, in milliseconds.
fn milliseconds(at: &str) -> anyhow::Result<i64> {
    let t: Timestamp = serde_json::from_value(Value::String(at.to_owned()))
        .map_err(|_| refused("the creation time of the archive is not a time"))?;
    Ok(t.seconds * 1000 + i64::from(t.nanos) / 1_000_000)
}

/// Reads the archive, and the copies of the audit log when there are any, and makes the document. Nothing is written.
///
/// # Errors
///
/// [`Refused`]: the archive does not verify, has another digest or boundary or schema version than given, or
/// `--identity` cannot open it or one of its data keys; a copy of the log does not verify, holds no `backup.completed` of
/// the archive, or holds what this release cannot act on. [`Usage`] when there is no archive or a copy cannot be read.
pub fn prepare(request: &Request<'_>) -> anyhow::Result<Made> {
    let archive = read_archive(
        request,
        &[WRAP_KIND, KV_SECRET_KIND, KV_VERSION_KIND, PASSKEY_KIND],
    )?;
    let mut input = Input {
        format: input::FORMAT.to_owned(),
        archive_sha384: request.expect_sha384.to_owned(),
        boundary: request.boundary.to_owned(),
        identity_thumbprint: request.identity.label().to_owned(),
        node_thumbprint: None,
        without_log: request.log.is_none(),
        logs: Vec::new(),
        archive_stanza: None,
        add: Vec::new(),
        withhold: Vec::new(),
    };
    let of_kind = |kind: &str| archive.items.get(kind).map_or(&[][..], Vec::as_slice);
    let keys = DataKeys::new(request.boundary, request.identity, of_kind(WRAP_KIND))?;
    if let Some(to) = &request.rewrap {
        input.node_thumbprint = Some(to.node.label().to_owned());
        input.archive_stanza = Some(
            to.archive
                .wrap(&LABELS, &archive.key, request.boundary)
                .map_err(archive_error)?,
        );
        input.add = keys.rewrap(&to.node)?;
    }
    let mut findings = None;
    if let Some(logs) = request.log {
        let kv: Vec<&Item> = of_kind(KV_SECRET_KIND)
            .iter()
            .chain(of_kind(KV_VERSION_KIND))
            .collect();
        let forward = rollforward::forward(
            logs,
            &rollforward::Of {
                boundary: request.boundary,
                archive_sha384: request.expect_sha384,
                created_ms: milliseconds(&archive.created_at)?,
                release: request.release,
                keys: &keys,
                kv: &kv,
                passkeys: of_kind(PASSKEY_KIND)
                    .iter()
                    .map(|i| i.address.as_str())
                    .collect(),
            },
        )?;
        input.add.extend(forward.add);
        input.withhold = forward.withhold;
        input.logs = forward.logs;
        findings = Some(forward.findings);
    }
    input.add.sort_by(|a, b| a.address.cmp(&b.address));
    let older_wraps_left_out = keys.older;
    Ok(Made {
        input,
        findings,
        older_wraps_left_out,
    })
}

/// The most bytes of a file with a public pair: its base64, and the end of its line.
const PUBLIC_KEY_MAX: usize = PAIR_PUBLIC_LEN.div_ceil(3) * 4 + 2;

/// Reads a public pair: its 1,665 joined octets, or the base64 of them as `key check` prints it.
///
/// # Errors
///
/// [`Usage`]: the file cannot be read, or holds no public pair. [`Refused`] when it holds the public key of a P-384 key
/// alone, which an older release took. Nothing of its content is in the error.
pub fn read_public_pair(flag: &str, path: &Path) -> anyhow::Result<PairRecipient> {
    let unreadable =
        |e: std::io::Error| Usage(format!("--{flag}: the file cannot be read ({})", e.kind()));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(PUBLIC_KEY_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let not_one = || Usage(format!("--{flag}: not a public pair"));
    // One byte more was read than is taken, so a longer file is never read as its beginning.
    if bytes.len() > PUBLIC_KEY_MAX {
        return Err(not_one().into());
    }
    let text = bytes.trim_ascii();
    let decoded = URL_SAFE_NO_PAD
        .decode(text)
        .or_else(|_| STANDARD.decode(text))
        .unwrap_or_default();
    if is_older_key(&bytes) || is_older_key(&decoded) {
        return Err(refused(format!(
            "--{flag}: the file holds a P-384 key alone, which this release does not take: give the public pair of an \
             ML-KEM-1024 and a P-384 key"
        )));
    }
    PairRecipient::from_bytes(&bytes)
        .or_else(|_| PairRecipient::from_bytes(&decoded))
        .map_err(|_| not_one().into())
}
