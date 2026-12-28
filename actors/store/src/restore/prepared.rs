//! What a prepared document ([`super::input`]) changes of an archive, as the board takes it. The board cannot trust the
//! document: it may add data key wraps and key revocations only, and withhold KV items only. Each added item is held to
//! the form that its kind has; [`super::plan`] then holds it to the archive and to the target's config.
//!
//! No refusal names an address.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use sluis_backup::pair::{PAIR_METHOD, is_label};
use sluis_backup::{Index, Item};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::{DataKeyWrap, KeyRevocation};
use sluis_store::revocation::thumbprint_label;

use super::input::{Added, Input};

pub(super) const WRAP_KIND: &str = "data-key-wrap";
pub(super) const REVOCATION_KIND: &str = "key-revocation";
pub(super) const KV_SECRET_KIND: &str = "kv-secret";
pub(super) const KV_VERSION_KIND: &str = "kv-version";
/// The bytes of a SEC1 uncompressed P-384 point, and of a 32-byte key under AES key wrap.
const POINT: usize = 97;
const WRAPPED: usize = 40;
/// The same of a wrap for a pair: an ML-KEM-1024 ciphertext and a point, and a 32-byte key with the tag of AES-256-GCM.
const PAIR_ENC: usize = 1665;
const PAIR_WRAPPED: usize = 48;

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

/// The label under which the data key wraps for a key stand, from the name that a `KeyPlan` or a document has for it: a pair
/// has its label as its name, and the label of a P-384 key comes from its thumbprint.
pub(super) fn label_of(name: &str) -> Option<String> {
    if is_label(name) {
        return Some(name.to_owned());
    }
    thumbprint_label(name)
}

/// What a data key wrap says it is, as far as that is seen without opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WrapForm {
    /// For one P-384 key, and whole: its address and its lengths are those of the form.
    Older,
    /// For a pair, and whole.
    Pair,
    /// It names no form, and does not decode or is not whole.
    Unread,
    /// It names the form of a pair and is not whole, or it names a form that this release does not know.
    Unusable,
}

/// The parts of a wrap's id: the purpose, the generation and the recipient label.
fn wrap_id(id: &str) -> Option<(&str, &str, &str)> {
    let mut parts = id.split('/');
    let purpose = parts.next()?;
    // The key of a KV store has the store after the purpose.
    if purpose == "secret" {
        parts.next()?;
    }
    let of = (purpose, parts.next()?, parts.next()?);
    parts.next().is_none().then_some(of)
}

/// Reads the form of the wrap `value` that stands under `id`. The form says what the other fields hold, so it is read first
/// and never guessed from a length.
pub(super) fn wrap_form(id: &str, value: &[u8]) -> WrapForm {
    let Ok(wrap) = DataKeyWrap::decode_from_slice(value) else {
        return WrapForm::Unread;
    };
    let whole = |enc: usize, wrapped: usize| {
        wrap_id(id).is_some_and(|(purpose, generation, label)| {
            wrap.purpose == purpose
                && generation == wrap.generation.to_string()
                && wrap.recipient == label
        }) && wrap.ephemeral_public.len() == enc
            && wrap.wrapped_key.len() == wrapped
    };
    match wrap.form.as_str() {
        "" if whole(POINT, WRAPPED) => WrapForm::Older,
        "" => WrapForm::Unread,
        PAIR_METHOD if whole(PAIR_ENC, PAIR_WRAPPED) => WrapForm::Pair,
        _ => WrapForm::Unusable,
    }
}

/// The form of a wrap, quoted for a message and cut to 64 characters, when this release does not know it.
fn unknown_form(value: &[u8]) -> Option<String> {
    let form = DataKeyWrap::decode_from_slice(value).ok()?.form;
    (!form.is_empty() && form != PAIR_METHOD).then(|| quoted(&form))
}

/// Whether a data key wrap says that it is for a pair.
pub(super) fn is_for_pair(value: &[u8]) -> bool {
    DataKeyWrap::decode_from_slice(value).is_ok_and(|w| w.form == PAIR_METHOD)
}

/// Whether a data key wrap names a form, so that it is not one for a P-384 key alone.
pub(super) fn names_a_form(value: &[u8]) -> bool {
    DataKeyWrap::decode_from_slice(value).is_ok_and(|w| !w.form.is_empty())
}

/// The name of a form for a message: quoted, and at most 64 characters of it.
pub(super) fn quoted(form: &str) -> String {
    format!("{:?}", form.chars().take(64).collect::<String>())
}

/// Whether the value and the indexes of an added wrap are those of its address, in the form that its node's key has.
fn wrap_ok(id: &str, item: &Item, for_pair: bool) -> bool {
    let form = if for_pair {
        WrapForm::Pair
    } else {
        WrapForm::Older
    };
    wrap_form(id, &item.value) == form
        && wrap_id(id).is_some_and(|(purpose, _, label)| {
            indexes_are(item, &[("by_purpose", purpose), ("by_recipient", label)])
        })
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
    /// [`Refused`]: another boundary, a node and an archive key of two forms, an item of another kind than the document may
    /// add or withhold, an added item that is not of the form of its kind and of its node's key, or an address that is there
    /// twice.
    pub(super) fn of(input: &Input, boundary: &str) -> anyhow::Result<Self> {
        if input.boundary != boundary {
            return Err(refused("is of another boundary than the target"));
        }
        let for_pair = input.node_thumbprint.as_deref().is_some_and(is_label);
        if let (Some(_), Some(stanza)) = (&input.node_thumbprint, &input.archive_stanza)
            && for_pair != (stanza.method() == PAIR_METHOD)
        {
            return Err(refused(
                "is for a node and an archive key of which one is a pair and one is not",
            ));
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
                WRAP_KIND => {
                    if let Some(form) = unknown_form(&item.value) {
                        return Err(refused(&format!(
                            "adds a data key wrap of the form {form}, which this release does not know"
                        )));
                    }
                    wrap_ok(id, &item, for_pair)
                }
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
