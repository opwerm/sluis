//! What a prepared document ([`super::input`]) changes of an archive, as the board takes it. The board cannot trust the
//! document: it may add data key wraps and key revocations only, and withhold KV items only. Each added item is held to
//! the form that its kind has; [`super::plan`] then holds it to the archive and to the target's config.
//!
//! No refusal names an address.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use sluis_backup::{Index, Item};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::{DataKeyWrap, KeyRevocation};

use super::input::{Added, Input};

pub(super) const WRAP_KIND: &str = "data-key-wrap";
pub(super) const REVOCATION_KIND: &str = "key-revocation";
pub(super) const KV_SECRET_KIND: &str = "kv-secret";
pub(super) const KV_VERSION_KIND: &str = "kv-version";
/// The bytes of a SEC1 uncompressed P-384 point, and of a 32-byte key under AES key wrap.
const POINT: usize = 97;
const WRAPPED: usize = 40;

/// A prepared document and the SHA-384 of its file.
#[derive(Clone, Debug)]
pub struct Prepared {
    pub input: Input,
    pub sha384: String,
}

/// What is left to apply while an archive is read. What is applied is taken out.
#[derive(Default)]
pub(super) struct Changes {
    /// The items to add, by kind.
    pub add: BTreeMap<String, Vec<Item>>,
    /// The addresses to withhold.
    pub withhold: BTreeSet<String>,
}

fn refused(why: &str) -> anyhow::Error {
    Refused(format!("the prepared document {why}")).into()
}

/// `(tenant, kind, id)` of an address of `boundary`.
fn parts<'a>(boundary: &str, address: &'a str) -> Option<(&'a str, &'a str, &'a str)> {
    let mut p = address.splitn(4, '/');
    (p.next() == Some(boundary)).then_some(())?;
    Some((p.next()?, p.next()?, p.next()?))
}

/// The recipient label of a wrap's id, `<purpose>[/<store>]/<generation>/<label>`.
pub(super) fn wrap_label(id: &str) -> Option<&str> {
    id.rsplit_once('/').map(|(_, label)| label)
}

/// Whether the value and the indexes of an added wrap are those of its address.
fn wrap_ok(id: &str, item: &Item) -> bool {
    let Ok(wrap) = DataKeyWrap::decode_from_slice(&item.value) else {
        return false;
    };
    let mut parts = id.split('/');
    let purpose = parts.next().unwrap_or_default();
    // The key of a KV store has the store after the purpose.
    if purpose == "secret" && parts.next().is_none() {
        return false;
    }
    let (Some(generation), Some(label), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    wrap.purpose == purpose
        && generation == wrap.generation.to_string()
        && wrap.recipient == label
        && wrap.form.is_empty()
        && wrap.ephemeral_public.len() == POINT
        && wrap.wrapped_key.len() == WRAPPED
        && indexes_are(item, &[("by_purpose", purpose), ("by_recipient", label)])
}

/// Whether the value and the index of an added revocation are those of a key id. store@'s own values hook holds the
/// rest of it to its address.
fn revocation_ok(item: &Item) -> bool {
    KeyRevocation::decode_from_slice(&item.value).is_ok_and(|r| {
        r.target_kind == "kid" && indexes_are(item, &[("by_target", &format!("kid/{}", r.target))])
    })
}

fn indexes_are(item: &Item, want: &[(&str, &str)]) -> bool {
    item.indexes.len() == want.len()
        && item
            .indexes
            .iter()
            .zip(want)
            .all(|(i, (name, value))| i.name == *name && i.value == value.as_bytes())
}

fn item(added: &Added) -> Option<Item> {
    let decode = |s: &str| STANDARD.decode(s).ok();
    Some(Item {
        address: added.address.clone(),
        version: 1,
        value: decode(&added.value)?,
        expires_at: None,
        indexes: added
            .indexes
            .iter()
            .map(|i| {
                Some(Index {
                    name: i.name.clone(),
                    value: decode(&i.value)?,
                })
            })
            .collect::<Option<_>>()?,
    })
}

impl Changes {
    /// The changes of a document for a target of `boundary`.
    ///
    /// # Errors
    ///
    /// [`Refused`]: another boundary, an item of another kind than the document may add or withhold, an added item that
    /// is not of the form of its kind, or an address that is there twice.
    pub(super) fn of(input: &Input, boundary: &str) -> anyhow::Result<Self> {
        if input.boundary != boundary {
            return Err(refused("is of another boundary than the target"));
        }
        let mut changes = Self::default();
        let mut seen = BTreeSet::new();
        for added in &input.add {
            let (tenant, kind, id) = parts(boundary, &added.address)
                .ok_or_else(|| refused("adds an item with no address of the boundary"))?;
            if tenant.is_empty() || !seen.insert(added.address.as_str()) {
                return Err(refused("adds an item twice, or one with no tenant part"));
            }
            let item = item(added).ok_or_else(|| refused("adds an item that does not decode"))?;
            let ok = match kind {
                WRAP_KIND => wrap_ok(id, &item),
                REVOCATION_KIND => revocation_ok(&item),
                _ => {
                    return Err(refused(
                        "adds an item that is neither a data key wrap nor a key revocation",
                    ));
                }
            };
            if !ok {
                return Err(refused("adds an item that is not of the form of its kind"));
            }
            changes.add.entry(kind.to_owned()).or_default().push(item);
        }
        for address in &input.withhold {
            let kv = parts(boundary, address)
                .is_some_and(|(_, kind, _)| kind == KV_SECRET_KIND || kind == KV_VERSION_KIND);
            if !kv {
                return Err(refused("withholds an item that is not of the KV service"));
            }
            if !changes.withhold.insert(address.clone()) {
                return Err(refused("withholds an item twice"));
            }
        }
        Ok(changes)
    }
}
