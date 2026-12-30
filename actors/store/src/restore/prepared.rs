//! What a prepared document ([`super::input`]) changes of an archive, as the board takes it. The board cannot trust the
//! document: it may add data key wraps and key revocations only, withhold KV items and passkeys only, and leave out data keys that
//! the operator named. Each added item is
//! held to the form that its kind has; [`super::plan`] then holds it to the archive and to the target's config.
//!
//! No refusal names an address.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use sluis_backup::pair::{DATA_KEY_FORM, DATA_KEY_ITEM_FORM, PAIR_METHOD, is_label};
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
/// The bytes of the check of an item of a data key: an HMAC-SHA-384.
const CHECK: usize = 48;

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
    /// The data keys to leave out with all their wraps: the tenant part of the address, and [`WrapId::key`].
    pub without_keys: BTreeSet<(String, String)>,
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

/// The tenant and the [`WrapId::key`] of the address of the item of a data key.
pub(super) fn data_key_at<'a>(boundary: &str, address: &'a str) -> Option<(&'a str, &'a str)> {
    let (tenant, kind, id) = parts(boundary, address)?;
    let id = WrapId::parse(id)?;
    (kind == WRAP_KIND && !tenant.is_empty() && id.ends.is_none()).then_some((tenant, id.key))
}

/// The id of a data key wrap, or of the item of a data key itself: `<purpose>[/<owner>]/<generation>[/<recipient>/<maker>]`, as key@
/// reads it (`parseWrapID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WrapId<'a> {
    /// `<purpose>[/<owner>]/<generation>`: the id of the item of the key itself.
    pub key: &'a str,
    /// `<purpose>[/<owner>]`.
    pub name: &'a str,
    pub purpose: &'a str,
    pub generation: &'a str,
    /// The labels of the pairs that may open the wrap and that made it; none for the item of the key itself.
    pub ends: Option<Ends<'a>>,
}

/// The two pairs of a wrap. One of an older release names no maker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ends<'a> {
    pub recipient: &'a str,
    pub maker: Option<&'a str>,
}

impl<'a> WrapId<'a> {
    pub(super) fn parse(id: &'a str) -> Option<Self> {
        let parts: Vec<&str> = id.split('/').collect();
        let named = usize::from(NAMED_PURPOSES.contains(parts.first()?));
        let (purpose, generation) = (*parts.first()?, *parts.get(1 + named)?);
        let ends = &parts[2 + named..];
        let ends = match ends {
            [] => None,
            [recipient] => Some(Ends {
                recipient,
                maker: None,
            }),
            [recipient, maker] => Some(Ends {
                recipient,
                maker: Some(maker),
            }),
            _ => return None,
        };
        // A number has one spelling, and the first generation is 1.
        let number: u32 = generation.parse().ok()?;
        if number == 0 || parts.contains(&"") || number.to_string() != generation {
            return None;
        }
        // Each part but the last is followed by a slash.
        let length = |n: usize| parts[..n].iter().map(|p| p.len() + 1).sum::<usize>() - 1;
        Some(Self {
            key: &id[..length(2 + named)],
            name: &id[..length(1 + named)],
            purpose,
            generation,
            ends,
        })
    }
}

/// What a data key wrap says it is, as far as that is seen without opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WrapForm {
    /// The item of a data key itself. It holds no key.
    Key,
    /// For a pair by a pair, and whole: its address and its lengths are those of the form.
    Pair,
    /// Of an older release: it names no form or an older one, or its address names no maker. A restore leaves it out.
    Older,
    /// It does not decode, names one of the two forms and is not whole, or names a form that this release does not know.
    Unusable,
}

/// Reads the form of the wrap `value` that stands under `id`. The form says what the other fields hold, so it is read first
/// and never guessed from a length.
pub(super) fn wrap_form(id: &WrapId<'_>, value: &[u8]) -> WrapForm {
    let Ok(wrap) = DataKeyWrap::decode_from_slice(value) else {
        return WrapForm::Unusable;
    };
    let of_address = |recipient: &str, maker: &str| {
        wrap.purpose == id.purpose
            && id.generation == wrap.generation.to_string()
            && wrap.recipient == recipient
            && wrap.maker == maker
    };
    match (wrap.form.as_str(), id.ends) {
        ("" | PAIR_METHOD, _) | (_, Some(Ends { maker: None, .. })) => WrapForm::Older,
        // Its check does not cover the fields that say again what the address says: `key_as_written` puts those right.
        (DATA_KEY_ITEM_FORM, None) if wrap.recipient.is_empty() && wrap.check.len() == CHECK => {
            WrapForm::Key
        }
        (
            DATA_KEY_FORM,
            Some(Ends {
                recipient,
                maker: Some(maker),
            }),
        ) if of_address(recipient, maker)
            && wrap.ephemeral_public.len() == PAIR_ENC
            && wrap.wrapped_key.len() == PAIR_WRAPPED =>
        {
            WrapForm::Pair
        }
        _ => WrapForm::Unusable,
    }
}

/// The value of the item of a data key as key@ writes it at the address, when `value` differs from it in the fields that say again what
/// the address says.
pub(super) fn key_as_written(id: &WrapId<'_>, value: &[u8]) -> Option<Vec<u8>> {
    let mut wrap = DataKeyWrap::decode_from_slice(value).ok()?;
    let generation = id.generation.parse().ok()?;
    if wrap.purpose == id.purpose && wrap.generation == generation && wrap.maker.is_empty() {
        return None;
    }
    id.purpose.clone_into(&mut wrap.purpose);
    wrap.generation = generation;
    wrap.maker.clear();
    Some(wrap.encode_to_vec())
}

/// Whether a wrap that a document adds has a check, which key@ asks for later. The board cannot know whether it is right.
fn has_check(value: &[u8]) -> bool {
    DataKeyWrap::decode_from_slice(value).is_ok_and(|w| w.check.len() == CHECK)
}

/// The form of a wrap, quoted for a message and cut to 64 characters, when this release does not know it.
fn unknown_form(value: &[u8]) -> Option<String> {
    let form = DataKeyWrap::decode_from_slice(value).ok()?.form;
    (!["", PAIR_METHOD, DATA_KEY_FORM].contains(&form.as_str())).then(|| quoted(&form))
}

/// What a refusal says beside the data keys that nobody can open, when the archive has wraps of an older release.
pub(super) fn older_wraps_hint(older: u64) -> String {
    if older == 0 {
        return String::new();
    }
    format!(
        "; the archive has {older} older wraps, which this release does not open: restore \
         it with the store program of the release that made them"
    )
}

/// The name of a form for a message: quoted, and at most 64 characters of it.
pub(super) fn quoted(form: &str) -> String {
    format!("{:?}", form.chars().take(64).collect::<String>())
}

/// Whether the value and the indexes of an added wrap are those of its address, in the form of a pair by a pair.
fn wrap_ok(id: &str, item: &Item) -> bool {
    WrapId::parse(id).is_some_and(|id| {
        let Some(ends) = id.ends else { return false };
        wrap_form(&id, &item.value) == WrapForm::Pair
            && has_check(&item.value)
            && is_label(ends.recipient)
            && ends.maker.is_some_and(is_label)
            && indexes_are(
                item,
                &[("by_purpose", id.purpose), ("by_recipient", ends.recipient)],
            )
    })
}

/// Whether the value and the index of an added revocation are those of a key id, or of a recipient by the label of its pair. store@'s
/// own values hook holds the rest of it to its address.
fn revocation_ok(item: &Item) -> bool {
    KeyRevocation::decode_from_slice(&item.value).is_ok_and(|r| {
        (r.target_kind == "kid" || r.target_kind == "recipient" && is_label(&r.target))
            && indexes_are(
                item,
                &[("by_target", &format!("{}/{}", r.target_kind, r.target))],
            )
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
                    if WrapId::parse(id)
                        .is_some_and(|id| wrap_form(&id, &item.value) == WrapForm::Older)
                    {
                        return Err(refused(
                            "adds a data key wrap of an older form, which this release does not write",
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
        for address in &input.without_keys {
            let (tenant, key) = data_key_at(boundary, address)
                .ok_or_else(|| refused("leaves out a data key at no address of one"))?;
            if !changes
                .without_keys
                .insert((tenant.to_owned(), key.to_owned()))
            {
                return Err(refused("leaves out a data key twice"));
            }
        }
        Ok(changes)
    }
}
