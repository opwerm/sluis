//! `store restore prepare` (ADR 0089, ADR 0091): what a restore needs a key of the operator for, done on the operator's
//! machine. It reads the archive, opens the wraps of the data keys with `--identity`, wraps them again for the new node,
//! reads a copy of the audit log ([`super::rollforward`]), and writes one document ([`super::input`]). It reads no
//! bootstrap file, dials nothing and writes nothing else.
//!
//! The new node's key and the key of the archive are both P-384 keys or both pairs (ADR 0101). What is closed to pairs is
//! never closed to a P-384 key alone; what is closed to a P-384 key may be closed to a pair, which is the way to pairs
//! after a loss.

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
use sluis_backup::datakey::{DataKey, WrapContext, wrap_data_key};
use sluis_backup::pair::{PAIR_METHOD, PAIR_PUBLIC_LEN, PairRecipient, wrap_data_key_for_pair};
use sluis_backup::sluis::{LABELS, SCHEMA_VERSION};
use sluis_backup::{
    ArchiveKey, Error, Header, Identity, Item, Labels, P384Recipient, Reader, Recipient, Stanza,
};
use sluis_kit::BACKUP_ARCHIVE_MAX;
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;

use super::input::{self, Added, Input};
use super::prepared::{KV_SECRET_KIND, KV_VERSION_KIND, WRAP_KIND, label_of, names_a_form, quoted};
use super::rollforward::{self, Findings, Logs};
use super::source::{ArchiveSource, KeyFile};

/// The purpose of the data key of a KV store, whose wraps have the store in their id.
const STORE_PURPOSE: &str = "secret";

/// A public key of the new node: a P-384 key or a pair.
pub trait NodeKey: Recipient {
    /// The `form` of a data key wrap for such a key.
    const FORM: &'static str;

    /// Its name, as a `KeyPlan` lists it: the thumbprint of a P-384 key, the label of a pair.
    fn name(&self) -> &str;

    /// Wraps a data key: what the sender adds, and the wrapped key.
    ///
    /// # Errors
    ///
    /// The library failed, or a part of the context is too long.
    fn wrap_data_key(
        &self,
        key: &DataKey,
        context: &WrapContext<'_>,
    ) -> Result<(Vec<u8>, Vec<u8>), Error>;
}

impl NodeKey for P384Recipient {
    const FORM: &'static str = "";

    fn name(&self) -> &str {
        self.thumbprint()
    }

    fn wrap_data_key(
        &self,
        key: &DataKey,
        context: &WrapContext<'_>,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        wrap_data_key(self, key, context).map(|w| (w.ephemeral, w.wrapped))
    }
}

impl NodeKey for PairRecipient {
    const FORM: &'static str = PAIR_METHOD;

    fn name(&self) -> &str {
        self.label()
    }

    fn wrap_data_key(
        &self,
        key: &DataKey,
        context: &WrapContext<'_>,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        wrap_data_key_for_pair(self, key, context).map(|w| (w.enc, w.wrapped))
    }
}

/// The two public keys of the new node. They are given together or not at all, and they are of one kind: an archive key
/// that is closed to a P-384 key alone would undo what the pair of the node protects.
pub struct Rewrap<K = P384Recipient> {
    /// The wrapping key of the new node's key@.
    pub node: K,
    /// The key made on the board to open the archive with, once.
    pub archive: K,
}

/// What the operator gives.
pub struct Request<'a, K = P384Recipient> {
    pub boundary: &'a str,
    pub source: &'a dyn ArchiveSource,
    /// The name of the archive; None for the newest of the boundary.
    pub archive: Option<&'a str>,
    pub identity: &'a KeyFile,
    pub expect_sha384: &'a str,
    pub rewrap: Option<Rewrap<K>>,
    /// The copies of the audit log to roll forward from; None for `--without-log`.
    pub log: Option<&'a Logs>,
    /// The release that restores.
    pub release: &'a str,
}

impl<'a, K> Request<'a, K> {
    /// The same request for these public keys of the new node.
    #[must_use]
    pub fn with<N>(self, rewrap: Rewrap<N>) -> Request<'a, N> {
        Request {
            boundary: self.boundary,
            source: self.source,
            archive: self.archive,
            identity: self.identity,
            expect_sha384: self.expect_sha384,
            rewrap: Some(rewrap),
            log: self.log,
            release: self.release,
        }
    }
}

/// The document, and what was found in the log for the operator to read.
#[derive(Debug)]
pub struct Made {
    pub input: Input,
    pub findings: Option<Findings>,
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
    /// Whether the archive key is wrapped for a pair.
    for_pairs: bool,
    /// When the reading of the store began, as the manifest has it.
    created_at: String,
    /// The items of the kinds that were asked for, by kind.
    items: BTreeMap<String, Vec<Item>>,
}

fn read_archive<K>(request: &Request<'_, K>, kinds: &[&str]) -> anyhow::Result<Archive> {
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
    let for_pairs = is_for_pairs(reader.header());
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
        for_pairs,
        created_at: manifest.created_at,
        items,
    })
}

/// Whether an archive is closed to a pair.
pub(super) fn is_for_pairs(header: &Header) -> bool {
    header
        .recipients()
        .iter()
        .any(|s| s.method() == PAIR_METHOD)
}

/// The wraps of one data key, by the label of their recipient.
type Wraps<'a> = BTreeMap<&'a str, &'a Item>;

/// The data keys of an archive, and the key of `--identity` that opens their wraps.
pub(super) struct DataKeys<'a> {
    boundary: &'a str,
    identity: &'a KeyFile,
    /// The wraps by (tenant of the address, purpose or `secret/<store>`, generation).
    keys: BTreeMap<(&'a str, &'a str, &'a str), Wraps<'a>>,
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
        for item in wraps {
            let mut parts = item.address.splitn(4, '/').skip(1);
            let (Some(tenant), Some(_), Some(id)) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(not_a_wrap());
            };
            let (rest, recipient) = id.rsplit_once('/').ok_or_else(not_a_wrap)?;
            let (name, generation) = rest.rsplit_once('/').ok_or_else(not_a_wrap)?;
            keys.entry((tenant, name, generation))
                .or_default()
                .insert(recipient, item);
        }
        Ok(Self {
            boundary,
            identity,
            keys,
        })
    }

    /// The wrap of a data key that is for the key of `--identity`, with its label. As key@ does, a pair takes its own wrap,
    /// and that of its P-384 half when there is none.
    fn mine(&self, of_key: &Wraps<'a>) -> Option<(&'a str, &'a Item)> {
        self.identity
            .wrap_labels()
            .find_map(|label| of_key.get_key_value(label))
            .map(|(label, item)| (*label, *item))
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
        let (label, item) = self.mine(of_key).ok_or_else(|| {
            refused(format!(
                "a data key of the purpose {purpose} has no wrap that --identity can open"
            ))
        })?;
        let held = DataKeyWrap::decode_from_slice(&item.value).map_err(|_| not_a_wrap())?;
        let context = WrapContext {
            boundary: self.boundary,
            tenant: store.unwrap_or(tenant),
            purpose,
            generation: generation.parse().map_err(|_| not_a_wrap())?,
            recipient: label,
        };
        // A form that this build does not know, and one form under the label of the other, are refused: a wrap is never
        // opened as another one than it says it is.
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
    /// that has none for it yet. A data key that is closed to pairs alone gets no wrap for a P-384 key.
    fn rewrap<K: NodeKey>(&self, node: &K) -> anyhow::Result<Vec<Added>> {
        let to = label_of(node.name()).ok_or_else(|| anyhow!("the node's key has no label"))?;
        let boundary = self.boundary;
        let mut closed = BTreeMap::<&str, u64>::new();
        let mut add = Vec::new();
        for ((tenant, name, generation), of_key) in &self.keys {
            if of_key.contains_key(to.as_str()) {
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
            if K::FORM.is_empty() && of_key.values().all(|i| names_a_form(&i.value)) {
                return Err(refused(format!(
                    "a data key of the purpose {purpose} is wrapped for pairs only, and --for-node is a P-384 key alone: \
                     give the new node's pair"
                )));
            }
            let number: u32 = generation.parse().map_err(|_| not_a_wrap())?;
            let context = WrapContext {
                boundary,
                tenant: store.unwrap_or(tenant),
                purpose,
                generation: number,
                recipient: &to,
            };
            let (enc, wrapped) = node.wrap_data_key(&key, &context).map_err(archive_error)?;
            let value = DataKeyWrap {
                purpose: purpose.to_owned(),
                generation: number,
                recipient: to.clone(),
                ephemeral_public: enc,
                wrapped_key: wrapped,
                form: K::FORM.to_owned(),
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
                "data keys with no wrap that --identity can open, by purpose: {list}"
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
/// `--identity` cannot open it or one of its data keys; the archive or a data key is closed to pairs and the new node's
/// keys are not pairs; a copy of the log does not verify, holds no `backup.completed` of the archive, or holds what this
/// release cannot act on. [`Usage`] when there is no archive or a copy cannot be read.
pub fn prepare<K: NodeKey>(request: &Request<'_, K>) -> anyhow::Result<Made> {
    let archive = read_archive(request, &[WRAP_KIND, KV_SECRET_KIND, KV_VERSION_KIND])?;
    if archive.for_pairs && request.rewrap.is_some() && K::FORM.is_empty() {
        return Err(refused(
            "the archive is closed to pairs, and --for-archive and --for-node are P-384 keys alone: whoever breaks one of \
             them could read what the pairs protect; give the pairs",
        ));
    }
    let mut input = Input {
        format: input::FORMAT.to_owned(),
        archive_sha384: request.expect_sha384.to_owned(),
        boundary: request.boundary.to_owned(),
        identity_thumbprint: request.identity.name().to_owned(),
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
        input.node_thumbprint = Some(to.node.name().to_owned());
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
            },
        )?;
        input.add.extend(forward.add);
        input.withhold = forward.withhold;
        input.logs = forward.logs;
        findings = Some(forward.findings);
    }
    input.add.sort_by(|a, b| a.address.cmp(&b.address));
    input.form().clone_into(&mut input.format);
    Ok(Made { input, findings })
}

/// A public key that the operator gives, of either form.
pub enum PublicKey {
    P384(P384Recipient),
    Pair(PairRecipient),
}

impl PublicKey {
    fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() == PAIR_PUBLIC_LEN {
            return PairRecipient::from_bytes(bytes).ok().map(Self::Pair);
        }
        P384Recipient::from_spki(bytes).ok().map(Self::P384)
    }

    /// As a `KeyPlan` lists it: the thumbprint of a P-384 key, the label of a pair.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::P384(key) => key.name(),
            Self::Pair(pair) => pair.name(),
        }
    }
}

/// The most bytes of a file with a public key: a joined public pair in base64, and the end of its line.
const PUBLIC_KEY_MAX: usize = PAIR_PUBLIC_LEN.div_ceil(3) * 4 + 2;

/// Reads a public key: the SubjectPublicKeyInfo in DER of a P-384 key or the 1,665 octets of a joined public pair, or the
/// base64 of either as `key check` prints it.
///
/// # Errors
///
/// [`Usage`]: the file cannot be read, or holds neither. Nothing of its content is in the error.
pub fn read_public_key(flag: &str, path: &Path) -> anyhow::Result<PublicKey> {
    let unreadable =
        |e: std::io::Error| Usage(format!("--{flag}: the file cannot be read ({})", e.kind()));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(PUBLIC_KEY_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let text = bytes.trim_ascii();
    // One byte more was read than is taken, so a longer file is never read as its beginning.
    (bytes.len() <= PUBLIC_KEY_MAX)
        .then(|| {
            PublicKey::read(&bytes).or_else(|| {
                URL_SAFE_NO_PAD
                    .decode(text)
                    .or_else(|_| STANDARD.decode(text))
                    .ok()
                    .and_then(|raw| PublicKey::read(&raw))
            })
        })
        .flatten()
        .ok_or_else(|| Usage(format!("--{flag}: not a P-384 public key or a public pair")).into())
}
