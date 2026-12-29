//! What a prepared document ([`super::input`]) changes of an archive, as the board takes it. The board cannot trust the
//! document: it may add data key wraps and key revocations only, and withhold KV items and passkeys only. Each added item is
//! held to the form that its kind has; [`super::plan`] then holds it to the archive and to the target's config.
//!
//! No refusal names an address.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use sluis_backup::pair::PAIR_METHOD;
use sluis_backup::{Index, Item};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::{DataKeyWrap, KeyRevocation};

use super::input::{Added, Input};

pub(super) const WRAP_KIND: &str = "data-key-wrap";
pub(super) const REVOCATION_KIND: &str = "key-revocation";
pub(super) const KV_SECRET_KIND: &str = "kv-secret";
pub(super) const KV_VERSION_KIND: &str = "kv-version";
pub(super) const PASSKEY_KIND: &str = "staff-passkey";
/// The purposes of the data keys that belong to a name and to no tenant: a KV store's (ADR 0086) and a program's (ADR 0093). The
/// id of such a wrap has the name after the purpose, `secret/<store>/…` and `program/<program>.<key>/…`, and the wrap is bound
/// to the name in the place of the tenant.
pub(super) const NAMED_PURPOSES: [&str; 2] = ["secret", "program"];
/// The kinds that a document may withhold items of: what the audit log can say was taken away and the archive holds as an item of
/// its own (ADR 0091, ADR 0106). The list is closed: a document that could withhold a hold would let a held person in.
const WITHHELD_KINDS: [&str; 3] = [KV_SECRET_KIND, KV_VERSION_KIND, PASSKEY_KIND];
/// The bytes of a wrap for a pair: an ML-KEM-1024 ciphertext and an uncompressed P-384 point, and a 32-byte key with the tag
/// of AES-256-GCM.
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

/// What a data key wrap says it is, as far as that is seen without opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WrapForm {
    /// For a pair, and whole: its address and its lengths are those of the form.
    Pair,
    /// It names no form, as the wraps of an older release for a P-384 key alone do. A restore leaves it out.
    Older,
    /// It does not decode, names the form of a pair and is not whole, or names a form that this release does not know.
    Unusable,
}

/// The parts of a wrap's id: the purpose, the generation and the recipient label.
fn wrap_id(id: &str) -> Option<(&str, &str, &str)> {
    let mut parts = id.split('/');
    let purpose = parts.next()?;
    if NAMED_PURPOSES.contains(&purpose) {
        parts.next()?;
    }
    let of = (purpose, parts.next()?, parts.next()?);
    parts.next().is_none().then_some(of)
}

/// Reads the form of the wrap `value` that stands under `id`. The form says what the other fields hold, so it is read first
/// and never guessed from a length.
pub(super) fn wrap_form(id: &str, value: &[u8]) -> WrapForm {
    let Ok(wrap) = DataKeyWrap::decode_from_slice(value) else {
        return WrapForm::Unusable;
    };
    let whole = || {
        wrap_id(id).is_some_and(|(purpose, generation, label)| {
            wrap.purpose == purpose
                && generation == wrap.generation.to_string()
                && wrap.recipient == label
        }) && wrap.ephemeral_public.len() == PAIR_ENC
            && wrap.wrapped_key.len() == PAIR_WRAPPED
    };
    match wrap.form.as_str() {
        "" => WrapForm::Older,
        PAIR_METHOD if whole() => WrapForm::Pair,
        _ => WrapForm::Unusable,
    }
}

/// The form of a wrap, quoted for a message and cut to 64 characters, when this release does not know it.
fn unknown_form(value: &[u8]) -> Option<String> {
    let form = DataKeyWrap::decode_from_slice(value).ok()?.form;
    (!form.is_empty() && form != PAIR_METHOD).then(|| quoted(&form))
}

/// What a refusal says beside the data keys that nobody can open, when the archive has wraps of an older release.
pub(super) fn older_wraps_hint(older: u64) -> String {
    if older == 0 {
        return String::new();
    }
    format!(
        "; the archive has {older} older wraps for a P-384 key alone, which this release does not open: restore it with the \
         store program of the release that made them"
    )
}

/// The name of a form for a message: quoted, and at most 64 characters of it.
pub(super) fn quoted(form: &str) -> String {
    format!("{:?}", form.chars().take(64).collect::<String>())
}

/// Whether the value and the indexes of an added wrap are those of its address, in the form of a pair.
fn wrap_ok(id: &str, item: &Item) -> bool {
    wrap_form(id, &item.value) == WrapForm::Pair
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
    /// [`Refused`]: another boundary, an item of another kind than the document may add or withhold, an added item that is not
    /// of the form of its kind, or an address that is there twice.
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
                WRAP_KIND => {
                    if let Some(form) = unknown_form(&item.value) {
                        return Err(refused(&format!(
                            "adds a data key wrap of the form {form}, which this release does not know"
                        )));
                    }
                    if wrap_form(id, &item.value) == WrapForm::Older {
                        return Err(refused(
                            "adds a data key wrap for a P-384 key alone, which this release does not write",
                        ));
                    }
                    wrap_ok(id, &item)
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
            let may =
                parts(boundary, address).is_some_and(|(_, kind, _)| WITHHELD_KINDS.contains(&kind));
            if !may {
                return Err(refused(
                    "withholds an item that is neither of the KV service nor a passkey",
                ));
            }
            if !changes.withhold.insert(address.clone()) {
                return Err(refused("withholds an item twice"));
            }
        }
        Ok(changes)
    }
}
