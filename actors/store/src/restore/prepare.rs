//! `store restore prepare` (ADR 0089): what a restore needs a key of the operator for, done on the operator's machine.
//! It reads the archive, opens the wraps of the data keys with `--identity`, wraps them again for the new node, and
//! writes one `restore-input/1` document. It reads no bootstrap file, dials nothing and writes nothing else.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use anyhow::anyhow;
use aws_lc_rs::agreement::PrivateKey;
use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use buffa::Message as _;
use sluis_backup::datakey::{WrapContext, open_data_key, wrap_data_key};
use sluis_backup::sluis::{LABELS, SCHEMA_VERSION};
use sluis_backup::{
    ArchiveKey, Error, Identity, Item, Labels, P384Recipient, Reader, Recipient as _, Stanza,
};
use sluis_kit::BACKUP_ARCHIVE_MAX;
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;
use sluis_store::revocation::thumbprint_label;

use super::input::{self, Added, Input};
use super::source::{ArchiveSource, KeyFile};

const WRAP_KIND: &str = "data-key-wrap";
/// The purpose of the data key of a KV store, whose wraps have the store in their id.
const STORE_PURPOSE: &str = "secret";

/// The two public keys of the new node. They are given together or not at all.
pub struct Rewrap {
    /// The wrapping key of the new node's key@.
    pub node: P384Recipient,
    /// The key made on the board to open the archive with, once.
    pub archive: P384Recipient,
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
pub(super) struct Archive {
    pub key: ArchiveKey,
    /// The items of the kinds that were asked for, by kind.
    pub items: BTreeMap<String, Vec<Item>>,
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
    Ok(Archive { key, items })
}

/// The public half of a private key, as a recipient.
fn recipient_of(private: &PrivateKey) -> anyhow::Result<P384Recipient> {
    let public = private
        .compute_public_key()
        .map_err(|_| anyhow!("the public key of --identity cannot be made"))?;
    let der: PublicKeyX509Der<'_> = public
        .as_der()
        .map_err(|_| anyhow!("the public key of --identity cannot be written"))?;
    P384Recipient::from_spki(der.as_ref()).map_err(archive_error)
}

fn label(recipient: &P384Recipient) -> anyhow::Result<String> {
    thumbprint_label(recipient.thumbprint()).ok_or_else(|| anyhow!("a thumbprint is not one"))
}

/// The wraps of one data key, by the label of their recipient.
type Wraps<'a> = BTreeMap<&'a str, &'a Item>;

/// Wraps every data key of the archive for the new node: one wrap for each (tenant, purpose, generation) and KV store
/// that has none for it yet.
fn rewrap(
    boundary: &str,
    identity: &KeyFile,
    node: &P384Recipient,
    wraps: &[Item],
) -> anyhow::Result<Vec<Added>> {
    let (mine, to) = (label(&recipient_of(identity.private())?)?, label(node)?);
    // (tenant of the address, purpose or `secret/<store>`, generation)
    let mut keys: BTreeMap<(&str, &str, &str), Wraps<'_>> = BTreeMap::new();
    let bad = || refused("a data key wrap of the archive is not of the form of one");
    for item in wraps {
        let mut parts = item.address.splitn(4, '/').skip(1);
        let (Some(tenant), Some(_), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        let (rest, recipient) = id.rsplit_once('/').ok_or_else(bad)?;
        let (name, generation) = rest.rsplit_once('/').ok_or_else(bad)?;
        keys.entry((tenant, name, generation))
            .or_default()
            .insert(recipient, item);
    }
    let mut closed = BTreeMap::<&str, u64>::new();
    let mut add = Vec::new();
    for ((tenant, name, generation), of_key) in keys {
        if of_key.contains_key(to.as_str()) {
            continue;
        }
        let (purpose, store) = match name.split_once('/') {
            Some((STORE_PURPOSE, store)) => (STORE_PURPOSE, Some(store)),
            Some(_) => return Err(bad()),
            None => (name, None),
        };
        let Some(item) = of_key.get(mine.as_str()) else {
            *closed.entry(purpose).or_default() += 1;
            continue;
        };
        let held = DataKeyWrap::decode_from_slice(&item.value).map_err(|_| bad())?;
        let number: u32 = generation.parse().map_err(|_| bad())?;
        let context = |recipient| WrapContext {
            boundary,
            tenant: store.unwrap_or(tenant),
            purpose,
            generation: number,
            recipient,
        };
        let key = open_data_key(
            identity.private(),
            &held.ephemeral_public,
            &held.wrapped_key,
            &context(mine.as_str()),
        )
        .map_err(|_| {
            refused(format!(
                "a data key wrap of the purpose {purpose} does not open with --identity"
            ))
        })?;
        let new = wrap_data_key(node, &key, &context(to.as_str())).map_err(archive_error)?;
        let value = DataKeyWrap {
            purpose: purpose.to_owned(),
            generation: number,
            recipient: to.clone(),
            ephemeral_public: new.ephemeral,
            wrapped_key: new.wrapped,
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
    add.sort_by(|a, b| a.address.cmp(&b.address));
    Ok(add)
}

/// Reads the archive and makes the document. Nothing is written.
///
/// # Errors
///
/// [`Refused`]: the archive does not verify, has another digest or boundary or schema version than given, or
/// `--identity` cannot open it or one of its data keys. [`Usage`] when there is no archive.
pub fn prepare(request: &Request<'_>) -> anyhow::Result<Input> {
    let archive = read_archive(request, &[WRAP_KIND])?;
    let identity = recipient_of(request.identity.private())?;
    let mut input = Input {
        format: input::FORMAT.to_owned(),
        archive_sha384: request.expect_sha384.to_owned(),
        boundary: request.boundary.to_owned(),
        identity_thumbprint: identity.thumbprint().to_owned(),
        node_thumbprint: None,
        without_log: true,
        archive_stanza: None,
        add: Vec::new(),
        withhold: Vec::new(),
    };
    if let Some(to) = &request.rewrap {
        input.node_thumbprint = Some(to.node.thumbprint().to_owned());
        input.archive_stanza = Some(
            to.archive
                .wrap(&LABELS, &archive.key, request.boundary)
                .map_err(archive_error)?,
        );
        let wraps = archive.items.get(WRAP_KIND).map(Vec::as_slice);
        input.add = rewrap(
            request.boundary,
            request.identity,
            &to.node,
            wraps.unwrap_or_default(),
        )?;
    }
    Ok(input)
}

/// Reads a public key: SubjectPublicKeyInfo in DER, or its base64 as `key check` prints it.
///
/// # Errors
///
/// [`Usage`]: the file cannot be read, or holds no P-384 public key. Nothing of its content is in the error.
pub fn read_public_key(flag: &str, path: &Path) -> anyhow::Result<P384Recipient> {
    let unreadable =
        |e: std::io::Error| Usage(format!("--{flag}: the file cannot be read ({})", e.kind()));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(1024)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let text = bytes.trim_ascii();
    P384Recipient::from_spki(&bytes)
        .ok()
        .or_else(|| {
            URL_SAFE_NO_PAD
                .decode(text)
                .or_else(|_| STANDARD.decode(text))
                .ok()
                .and_then(|der| P384Recipient::from_spki(&der).ok())
        })
        .ok_or_else(|| Usage(format!("--{flag}: not a P-384 public key")).into())
}
