//! `store restore prepare` (ADR 0089, ADR 0091): what a restore needs a key of the operator for, done on the operator's
//! machine. It reads the archive, opens the wraps of the data keys that a node of `--key-plan` made for `--identity`, wraps the
//! keys again for the new node with that pair as the maker,
//! reads a copy of the audit log ([`super::rollforward`]), and writes one document ([`super::input`]). It reads no
//! bootstrap file, dials nothing and writes nothing else.
//!
//! The makers come from the `KeyPlan` of the time of the archive, which the operator takes from the history of the configuration. Which
//! key a data key is, its own item says: it has a check that only a holder of the key can make. A wrap by another pair, one that does
//! not open and one that holds another key is passed over and counted while another wrap of the key opens. A wrap of an older release
//! is not opened, and is counted too.
//!
//! A data key that `--identity` does not open stops the document, with its address, for the operator to look at. `--without-key` leaves
//! such a key out.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;

use anyhow::anyhow;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use serde_json::Value;
use sluis_backup::datakey::{CheckedItem, DataKey, WrapContext};
use sluis_backup::pair::{DATA_KEY_FORM, PAIR_PUBLIC_LEN, PairRecipient, is_label};
use sluis_backup::sluis::{LABELS, SCHEMA_VERSION};
use sluis_backup::{ArchiveKey, Error, Identity, Item, Labels, Reader, Recipient as _, Stanza};
use sluis_kit::BACKUP_ARCHIVE_MAX;
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;

use super::input::{self, Added, Input};
use super::prepared::{
    Ends, KV_SECRET_KIND, KV_VERSION_KIND, NAMED_PURPOSES, PASSKEY_KIND, REVOCATION_KIND,
    WRAP_KIND, WrapForm, WrapId, data_key_at, older_wraps_hint, wrap_form,
};
use super::rollforward::{self, Findings, Logs, MAC_PURPOSE, RECIPIENT};
use super::source::{ArchiveSource, KeyFile};
use crate::config::rules::is_older_key;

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
    /// The nodes of the `KeyPlan` of the time of the archive: whose wraps are opened.
    pub makers: &'a [PairRecipient],
    pub expect_sha384: &'a str,
    pub rewrap: Option<Rewrap>,
    /// The data keys to leave out, as `TENANT/PURPOSE[/OWNER]/GENERATION`.
    pub without_keys: &'a BTreeSet<String>,
    /// A new file for the names of all data keys that stand in the way, when there are any: the refusal itself names a few.
    pub closed_keys: Option<&'a Path>,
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
    /// The data key wraps of the archive that are of an older form. `plan` and `apply` leave them out.
    pub older_wraps_left_out: u64,
    /// The wraps for `--identity` that another wrap of their key stood in for: by a pair that is no maker, that did not open, or that
    /// hold another key than the item of the data key says.
    pub wraps_passed_over: u64,
    /// The withdrawn nodes whose wraps the document leaves in the archive, those that the log names first.
    pub withdrawn: Vec<Withdrawn>,
}

/// A node that was withdrawn, and whose data key wraps are in the archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawn {
    /// The label of its pair.
    pub label: String,
    /// The wraps for it and by it.
    pub wraps: u64,
    /// The audit log says so. Else only an item of the archive does, and whoever could write the store may have put that there.
    pub by_log: bool,
}

/// The warning about the nodes of [`Made::withdrawn`]; empty when there are none. The operator decides, because the item of a
/// withdrawal in an archive proves nothing: only a node that is really stolen loses its wraps.
#[must_use]
pub fn withdrawn_text(of: &[Withdrawn]) -> String {
    if of.is_empty() {
        return String::new();
    }
    let mut lines = vec!["warning: the archive has data key wraps for or by nodes that were withdrawn, and a restore keeps them:".to_owned()];
    for w in of.iter().take(NAMED) {
        let says = if w.by_log {
            "the audit log says so"
        } else {
            "only an item of the archive says so, which proves nothing: compare it with your own record"
        };
        lines.push(format!("  {}: {} ({says})", w.label, w.wraps));
    }
    let more = of.len().saturating_sub(NAMED);
    if more > 0 {
        lines.push(format!("  and {more} more"));
    }
    lines.push(
        "  for each one that is really stolen, give `--without-recipient LABEL` to `store restore plan` and `store restore apply`"
            .to_owned(),
    );
    lines.join("\n") + "\n"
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
        return Err(refused(format!(
            "the archive is of another boundary than --boundary: it is of \"{of}\" and --boundary is \"{boundary}\"; \
             give --boundary \"{of}\", or an archive of \"{boundary}\"",
            of = manifest.boundary.escape_debug(),
        )));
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

/// What the archive has of one data key.
#[derive(Default)]
struct OfKey<'a> {
    /// The item of the key itself.
    item: Option<&'a Item>,
    /// There is an item at that address, and it is not one of a data key.
    spoiled: bool,
    /// The wraps for `--identity`, by the label of their maker.
    mine: BTreeMap<&'a str, &'a Item>,
    /// It has a wrap of an older release, which made no such item.
    older: bool,
    /// There is a wrap of it, of any form. The item of the key itself is none.
    wrapped: bool,
    /// There is a whole wrap of it for a node of `--key-plan`, by one of them or by `--identity`.
    served: bool,
}

/// The names of the data keys that stand in the way of a restore, as `--without-key` takes them.
#[derive(Default)]
struct InTheWay {
    /// No wrap of them opens.
    closed: Vec<String>,
    /// Their own item is spoiled.
    spoiled: Vec<String>,
    /// Some other data key of the archive is good.
    some_good: bool,
}

/// The data keys of an archive, and the key of `--identity` that opens their wraps.
pub(super) struct DataKeys<'a> {
    boundary: &'a str,
    identity: &'a KeyFile,
    /// The pairs whose wraps are opened, by label.
    makers: BTreeMap<&'a str, &'a PairRecipient>,
    /// What there is by (tenant of the address, purpose or `secret/<store>` or `program/<program>.<key>`, generation). A data key
    /// whose wraps are all of an older release is there with none.
    keys: BTreeMap<(&'a str, &'a str, &'a str), OfKey<'a>>,
    /// The wraps of an older release.
    older: u64,
    /// How many wraps are for or by each pair, by its label: those that `--without-recipient` leaves out.
    of_pair: BTreeMap<&'a str, u64>,
    /// The addresses of the wraps for `--identity` that were passed over.
    passed_over: RefCell<BTreeSet<String>>,
    /// The addresses of the data keys that the operator named.
    without: Vec<String>,
    /// Some data key has wraps for `--identity`, and none of them by a maker.
    unproved: Cell<bool>,
}

fn not_a_wrap() -> anyhow::Error {
    refused("a data key wrap of the archive is not of the form of one")
}

/// What a refusal says of a data key that stands in the way.
const WITHOUT_KEY: &str = "; --without-key leaves out one that nothing was sealed under";

/// How many data keys a refusal names.
const NAMED: usize = 20;

/// The data keys of a refusal, as `--without-key` takes them.
pub(super) fn list(keys: &[String]) -> String {
    let more = match keys.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    keys[..keys.len().min(NAMED)].join(", ") + &more
}

/// The purpose of a key's name, and the KV store or the program's key that the data key belongs to.
fn purpose_of(name: &str) -> anyhow::Result<(&str, Option<&str>)> {
    match name.split_once('/') {
        Some((purpose, owner)) if NAMED_PURPOSES.contains(&purpose) => Ok((purpose, Some(owner))),
        Some(_) => Err(not_a_wrap()),
        None => Ok((name, None)),
    }
}

impl<'a> DataKeys<'a> {
    fn new(
        boundary: &'a str,
        identity: &'a KeyFile,
        makers: &'a [PairRecipient],
        wraps: &'a [Item],
        without: &BTreeSet<String>,
    ) -> anyhow::Result<Self> {
        let mut keys: BTreeMap<_, OfKey<'a>> = BTreeMap::new();
        let mut older = 0;
        let mut of_pair = BTreeMap::new();
        let mut left_out = BTreeSet::new();
        let node = |label: &str| makers.iter().any(|m| m.label() == label);
        for item in wraps {
            let mut parts = item.address.splitn(4, '/').skip(1);
            let (Some(tenant), Some(_), Some(id)) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(not_a_wrap());
            };
            // It is at no address of a data key, so no data key misses it. The plan leaves it out and counts it.
            let Some(id) = WrapId::parse(id) else {
                continue;
            };
            let named = format!("{tenant}/{}", id.key);
            if without.contains(&named) {
                left_out.insert(named);
                continue;
            }
            let of_key = keys.entry((tenant, id.name, id.generation)).or_default();
            let form = wrap_form(&id, &item.value);
            of_key.wrapped |= id.ends.is_some();
            if form == WrapForm::Older {
                of_key.older = true;
                older += 1;
            }
            if let (
                WrapForm::Pair,
                Some(Ends {
                    recipient,
                    maker: Some(maker),
                }),
            ) = (form, id.ends)
            {
                of_key.served |= node(recipient) && (node(maker) || maker == identity.label());
                for label in BTreeSet::from([recipient, maker]) {
                    *of_pair.entry(label).or_default() += 1;
                }
            }
            match id.ends {
                None if form == WrapForm::Key => of_key.item = Some(item),
                None => of_key.spoiled = true,
                Some(Ends {
                    recipient,
                    maker: Some(maker),
                }) if recipient == identity.label() => {
                    of_key.mine.insert(maker, item);
                }
                Some(_) => {}
            }
        }
        if let Some(name) = without.iter().find(|name| !left_out.contains(*name)) {
            return Err(refused(format!(
                "--without-key or --without-keys-from names {name:?}, which the archive has no data key of"
            )));
        }
        Ok(Self {
            boundary,
            identity,
            makers: makers.iter().map(|m| (m.label(), m)).collect(),
            keys,
            older,
            of_pair,
            passed_over: RefCell::default(),
            without: left_out
                .iter()
                .map(|name| {
                    let (tenant, key) = name.split_once('/').unwrap_or_default();
                    format!("{boundary}/{tenant}/{WRAP_KIND}/{key}")
                })
                .collect(),
            unproved: Cell::new(false),
        })
    }

    /// Whether the archive has a data key of the purpose for the tenant.
    pub(super) fn has(&self, tenant: &str, name: &str) -> bool {
        self.generations(tenant, name).next().is_some()
    }

    /// The generations of the data key that the archive has a wrap of.
    pub(super) fn generations<'b>(
        &'b self,
        tenant: &'b str,
        name: &'b str,
    ) -> impl Iterator<Item = &'a str> + 'b {
        self.keys
            .iter()
            .filter(move |((t, n, _), of_key)| *t == tenant && *n == name && of_key.wrapped)
            .map(|((_, _, g), _)| *g)
    }

    /// Whether `key` is the data key of the item, which has the check of it.
    fn is_key_of(key: &DataKey, item: &Item, context: &WrapContext<'_>) -> bool {
        let id = item.address.splitn(4, '/').nth(3).unwrap_or_default();
        DataKeyWrap::decode_from_slice(&item.value).is_ok_and(|w| {
            let of = CheckedItem {
                id,
                form: &w.form,
                ephemeral: &w.ephemeral_public,
                wrapped: &w.wrapped_key,
            };
            let context = WrapContext {
                recipient: "",
                ..*context
            };
            key.checks(&context, &of, &w.check)
        })
    }

    /// Opens every wrap that a maker made for `--identity`, and gives the key that the item of the data key is of. `None` when none
    /// holds it. A key without its item is being erased; what was sealed under it is still read, so then the wraps must agree.
    ///
    /// # Errors
    ///
    /// [`Refused`] when there is no item and two of them hold different keys: which one is the data key is not known here.
    fn open_mine(
        &self,
        of_key: &OfKey<'a>,
        context: &WrapContext<'_>,
    ) -> anyhow::Result<Option<DataKey>> {
        let mut found: Option<DataKey> = None;
        let mut passed = Vec::new();
        for (maker, item) in &of_key.mine {
            let opened = self.makers.get(maker).and_then(|maker| {
                let id = item.address.splitn(4, '/').nth(3).and_then(WrapId::parse)?;
                if wrap_form(&id, &item.value) != WrapForm::Pair {
                    return None;
                }
                let wrap = DataKeyWrap::decode_from_slice(&item.value).ok()?;
                self.identity.open_wrap(maker, &wrap, context).ok()
            });
            let opened =
                opened.filter(|key| of_key.item.is_none_or(|i| Self::is_key_of(key, i, context)));
            match (opened, &found) {
                (None, _) => passed.push(item.address.clone()),
                (Some(key), None) => found = Some(key),
                (Some(key), Some(first)) if key.as_bytes() == first.as_bytes() => {}
                (Some(_), Some(_)) => {
                    return Err(refused(format!(
                        "two wraps of a data key of the purpose {} hold different keys, and it has no item of its own that says which is right",
                        context.purpose
                    )));
                }
            }
        }
        if found.is_some() {
            self.passed_over.borrow_mut().extend(passed);
        } else if !passed.is_empty() {
            self.unproved.set(true);
        }
        Ok(found)
    }

    fn context<'b>(
        &'b self,
        tenant: &'b str,
        name: &'b str,
        generation: &str,
        recipient: &'b str,
    ) -> anyhow::Result<WrapContext<'b>> {
        let (purpose, owner) = purpose_of(name)?;
        Ok(WrapContext {
            boundary: self.boundary,
            tenant: owner.unwrap_or(tenant),
            purpose,
            generation: generation.parse().map_err(|_| not_a_wrap())?,
            recipient,
        })
    }

    /// The end of a refusal about data keys that `--identity` does not open.
    fn hint(&self) -> String {
        let unproved = if self.unproved.get() {
            "; the archive has wraps for --identity that no node of --key-plan made, that do not open or that hold another key: give the \
             KeyPlan that was in force when the archive was made"
        } else {
            ""
        };
        unproved.to_owned() + &older_wraps_hint(self.older)
    }

    /// Whether the archive has the item of the data key itself. Without it a key is being erased or is unknown, and the plan leaves it
    /// out.
    pub(super) fn has_item(&self, tenant: &str, name: &str, generation: &str) -> bool {
        self.keys
            .get(&(tenant, name, generation))
            .is_some_and(|k| k.item.is_some() || k.spoiled || k.older)
    }

    /// Finds the data keys that `plan` would refuse for a target whose nodes are those of `--key-plan` and hold their keys still: the
    /// rule of its `check_keys`. With copies of the log the names of the KV secrets are needed too, so a key of theirs is one of them
    /// when `--identity` does not open it.
    fn in_the_way(&self, with_log: bool) -> anyhow::Result<InTheWay> {
        let mut found = InTheWay::default();
        for ((tenant, name, generation), of_key) in self.keys.iter().filter(|(_, k)| k.wrapped) {
            let named = format!("{tenant}/{name}/{generation}");
            if of_key.spoiled {
                found.spoiled.push(named);
                continue;
            }
            if of_key.item.is_none() && !of_key.older {
                continue;
            }
            let read = !(with_log && *tenant == "-" && *name == MAC_PURPOSE) || {
                let context = self.context(tenant, name, generation, self.identity.label())?;
                self.open_mine(of_key, &context)?.is_some()
            };
            if of_key.item.is_some() && of_key.served && read {
                found.some_good = true;
            } else {
                found.closed.push(named);
            }
        }
        Ok(found)
    }

    /// Refuses when data keys stand in the way, and writes all their names to the new file `closed_keys`. When there is no good one, the
    /// flags are wrong and not the archive, so no names are written: with them the restore would leave out every data key.
    fn refuse(&self, found: &InTheWay, by: &str, closed_keys: Option<&Path>) -> anyhow::Result<()> {
        let names: BTreeSet<&String> = found.closed.iter().chain(&found.spoiled).collect();
        if let (Some(path), false, true) = (closed_keys, names.is_empty(), found.some_good) {
            let lines: String = names
                .iter()
                .flat_map(|name| [name.as_str(), "\n"])
                .collect();
            input::write_new("closed-keys", path, lines.as_bytes())?;
        }
        if !names.is_empty() && !found.some_good && closed_keys.is_some() {
            return Err(refused(format!(
                "no data key of the archive has a wrap that {by} can open, so --identity or --key-plan is not the one of the archive; \
                 --closed-keys writes no names{}",
                self.hint()
            )));
        }
        if !found.closed.is_empty() {
            return Err(refused(format!(
                "data keys with no wrap that {by} can open: {}{}{WITHOUT_KEY}",
                list(&found.closed),
                self.hint()
            )));
        }
        if !found.spoiled.is_empty() {
            return Err(refused(format!(
                "data keys whose own item is spoiled, so that nothing says which key they are: {}{WITHOUT_KEY}",
                list(&found.spoiled)
            )));
        }
        Ok(())
    }

    /// The data key; `None` when the archive has no wrap of it at all.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the archive has wraps of it and `--identity` opens none that a maker made, or when two of them differ.
    pub(super) fn open(
        &self,
        tenant: &str,
        name: &str,
        generation: &str,
    ) -> anyhow::Result<Option<DataKey>> {
        let Some(((tenant, name, generation), of_key)) = self
            .keys
            .iter()
            .find(|((t, n, g), k)| k.wrapped && *t == tenant && *n == name && *g == generation)
        else {
            return Ok(None);
        };
        let context = self.context(tenant, name, generation, self.identity.label())?;
        self.open_mine(of_key, &context)?.map(Some).ok_or_else(|| {
            refused(format!(
                "the data key {tenant}/{name}/{generation} has no wrap that --identity can open{}{WITHOUT_KEY}",
                self.hint()
            ))
        })
    }

    /// Wraps every data key of the archive for the new node, with `--identity` as the maker: one wrap for each (tenant, purpose,
    /// generation), KV store and program's key. A wrap for the node that the archive has already is not counted on: whether it opens
    /// is not known here. One at the same address, of a restore before this one, is replaced. A key without its item, or without a wrap,
    /// is passed by: key@ uses neither, and the plan leaves them out.
    fn rewrap(
        &self,
        node: &PairRecipient,
        closed_keys: Option<&Path>,
    ) -> anyhow::Result<Vec<Added>> {
        let (to, by) = (node.label(), self.identity.label());
        let boundary = self.boundary;
        let mut found = InTheWay::default();
        let mut add = Vec::new();
        for ((tenant, name, generation), of_key) in self.keys.iter().filter(|(_, k)| k.wrapped) {
            if of_key.spoiled {
                found.spoiled.push(format!("{tenant}/{name}/{generation}"));
            }
            if of_key.item.is_none() {
                // An older release made no such item, so its key was not erased.
                if of_key.older && !of_key.spoiled {
                    found.closed.push(format!("{tenant}/{name}/{generation}"));
                }
                continue;
            }
            let own = self.context(tenant, name, generation, by)?;
            let Some(key) = self.open_mine(of_key, &own)? else {
                found.closed.push(format!("{tenant}/{name}/{generation}"));
                continue;
            };
            let context = WrapContext {
                recipient: to,
                ..own
            };
            let wrap = self
                .identity
                .wrap(node, &key, &context)
                .map_err(archive_error)?;
            let id = format!("{name}/{generation}/{to}/{by}");
            let check = key
                .check(
                    &context,
                    &CheckedItem {
                        id: &id,
                        form: DATA_KEY_FORM,
                        ephemeral: &wrap.enc,
                        wrapped: &wrap.wrapped,
                    },
                )
                .map_err(archive_error)?;
            let value = DataKeyWrap {
                purpose: context.purpose.to_owned(),
                generation: context.generation,
                recipient: to.to_owned(),
                maker: by.to_owned(),
                ephemeral_public: wrap.enc,
                wrapped_key: wrap.wrapped,
                form: DATA_KEY_FORM.to_owned(),
                check: check.to_vec(),
                ..DataKeyWrap::default()
            }
            .encode_to_vec();
            add.push(Added::new(
                format!("{boundary}/{tenant}/{WRAP_KIND}/{id}"),
                &value,
                &[
                    ("by_purpose", context.purpose.as_bytes()),
                    ("by_recipient", to.as_bytes()),
                ],
            ));
        }
        found.some_good = !add.is_empty();
        self.refuse(&found, "--identity", closed_keys)?;
        Ok(add)
    }
}

/// The time of a manifest, in milliseconds.
fn milliseconds(at: &str) -> anyhow::Result<i64> {
    let t: Timestamp = serde_json::from_value(Value::String(at.to_owned()))
        .map_err(|_| refused("the creation time of the archive is not a time"))?;
    Ok(t.seconds * 1000 + i64::from(t.nanos) / 1_000_000)
}

/// The labels of the nodes that a withdrawal names, and whether the log has one. An item of the archive counts by its address alone,
/// as key@ reads it: one that does not decode withdraws too.
fn withdrawn_labels(
    boundary: &str,
    items: &[Item],
    findings: Option<&Findings>,
) -> BTreeMap<String, bool> {
    let prefix = format!("{boundary}/-/{REVOCATION_KIND}/{RECIPIENT}/");
    let mut labels: BTreeMap<String, bool> = items
        .iter()
        .filter_map(|item| item.address.strip_prefix(&prefix))
        .filter(|label| is_label(label))
        .map(|label| (label.to_owned(), false))
        .collect();
    for (label, _) in findings.into_iter().flat_map(|f| f.revoked_of(RECIPIENT)) {
        labels.insert(label.to_owned(), true);
    }
    labels
}

/// Holds the document to the withdrawals of nodes: the new node may be none of them, because no node would wrap a key for it and it
/// would open nothing. Gives those whose wraps stay in the archive.
fn check_withdrawn(
    labels: BTreeMap<String, bool>,
    node: Option<&str>,
    keys: &DataKeys<'_>,
) -> anyhow::Result<Vec<Withdrawn>> {
    if let Some((label, by_log)) = node.and_then(|node| labels.get_key_value(node)) {
        let says = if *by_log {
            "as the audit log says"
        } else {
            "as an item of the archive says"
        };
        return Err(refused(format!(
            "--for-node is the pair {label}, which was withdrawn, {says}: a withdrawal is for ever, so make a new pair on the node"
        )));
    }
    let mut withdrawn: Vec<Withdrawn> = labels
        .into_iter()
        // Nobody withdraws a recovery pair, and the plan does not leave its wraps out.
        .filter(|(label, _)| label != keys.identity.label())
        .filter_map(|(label, by_log)| {
            let wraps = *keys.of_pair.get(label.as_str())?;
            Some(Withdrawn {
                label,
                wraps,
                by_log,
            })
        })
        .collect();
    withdrawn.sort_by_key(|w| !w.by_log);
    Ok(withdrawn)
}

/// Reads the archive, and the copies of the audit log when there are any, and makes the document. Nothing is written.
///
/// # Errors
///
/// [`Refused`]: the archive does not verify, has another digest or boundary or schema version than given, or
/// `--identity` cannot open it or one of its data keys; a copy of the log does not verify, holds no `backup.completed` of
/// the archive, or holds what this release cannot act on; the pair of the new node was withdrawn. [`Usage`] when there is no archive
/// or a copy cannot be read.
pub fn prepare(request: &Request<'_>) -> anyhow::Result<Made> {
    let archive = read_archive(
        request,
        &[
            WRAP_KIND,
            KV_SECRET_KIND,
            KV_VERSION_KIND,
            PASSKEY_KIND,
            REVOCATION_KIND,
        ],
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
        without_keys: Vec::new(),
    };
    let of_kind = |kind: &str| archive.items.get(kind).map_or(&[][..], Vec::as_slice);
    let keys = DataKeys::new(
        request.boundary,
        request.identity,
        request.makers,
        of_kind(WRAP_KIND),
        request.without_keys,
    )?;
    input.without_keys.clone_from(&keys.without);
    if let Some(to) = &request.rewrap {
        input.node_thumbprint = Some(to.node.label().to_owned());
        input.archive_stanza = Some(
            to.archive
                .wrap(&LABELS, &archive.key, request.boundary)
                .map_err(archive_error)?,
        );
        input.add = keys.rewrap(&to.node, request.closed_keys)?;
    } else if request.closed_keys.is_some() {
        let found = keys.in_the_way(request.log.is_some())?;
        keys.refuse(&found, "a node of --key-plan", request.closed_keys)?;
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
    let withdrawn = check_withdrawn(
        withdrawn_labels(
            request.boundary,
            of_kind(REVOCATION_KIND),
            findings.as_ref(),
        ),
        input.node_thumbprint.as_deref(),
        &keys,
    )?;
    input.add.sort_by(|a, b| a.address.cmp(&b.address));
    Ok(Made {
        withdrawn,
        input,
        findings,
        older_wraps_left_out: keys.older,
        wraps_passed_over: keys.passed_over.borrow().len() as u64,
    })
}

/// The most bytes of a file of names: as much as the document may hold.
const NAMES_MAX: u64 = 64 << 20;

/// Reads the names of data keys, one in a line, as `--closed-keys` writes them.
///
/// # Errors
///
/// [`Usage`]: the file cannot be read, or a line is not the name of a data key.
pub fn read_names(path: &Path) -> anyhow::Result<Vec<String>> {
    let flag = "--without-keys-from";
    let unreadable =
        |e: std::io::Error| Usage(format!("{flag}: the file cannot be read ({})", e.kind()));
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(NAMES_MAX + 1)
        .read_to_string(&mut text)
        .map_err(unreadable)?;
    if text.len() as u64 > NAMES_MAX {
        return Err(Usage(format!("{flag}: the file is too large")).into());
    }
    text.lines()
        .enumerate()
        .map(|(i, name)| {
            if is_data_key(name) {
                Ok(name.to_owned())
            } else {
                Err(Usage(format!("{flag}: line {} is not a data key", i + 1)).into())
            }
        })
        .collect()
}

/// Whether `--without-key` names a data key: `TENANT/PURPOSE[/OWNER]/GENERATION`, with `-` for the tenant of a key of the boundary.
#[must_use]
pub fn is_data_key(name: &str) -> bool {
    name.split_once('/').is_some_and(|(tenant, key)| {
        data_key_at("", &format!("/{tenant}/{WRAP_KIND}/{key}")).is_some()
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

/// The most bytes of a `KeyPlan` document: far more than the pairs of 63 recipients.
const KEY_PLAN_MAX: u64 = 1 << 20;

/// Reads the pairs of the nodes from a `KeyPlan` document, as the configuration has it: the member `node_keys` of the item `default`.
/// Whether the other rules of a plan hold is not asked: an older plan was in force once.
///
/// # Errors
///
/// [`Usage`]: the file cannot be read, or is no such document. [`Refused`] when it lists no node, or one that is not a pair.
pub fn read_makers(path: &Path) -> anyhow::Result<Vec<PairRecipient>> {
    let unreadable = |e: std::io::Error| {
        Usage(format!(
            "--key-plan: the file cannot be read ({})",
            e.kind()
        ))
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(KEY_PLAN_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let not_one = || Usage("--key-plan: not a KeyPlan document".into());
    if bytes.len() as u64 > KEY_PLAN_MAX {
        return Err(not_one().into());
    }
    let document: Value = serde_json::from_slice(&bytes).map_err(|_| not_one())?;
    let plan = document
        .get("default")
        .and_then(Value::as_object)
        .ok_or_else(not_one)?;
    let nodes = match plan.get("node_keys") {
        None => &[][..],
        Some(nodes) => nodes.as_array().ok_or_else(not_one)?,
    };
    if nodes.is_empty() {
        return Err(refused(
            "--key-plan: the KeyPlan lists no node in node_keys, so it says of no wrap who made it",
        ));
    }
    nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            node.as_str()
                .and_then(|text| {
                    STANDARD
                        .decode(text)
                        .or_else(|_| URL_SAFE_NO_PAD.decode(text))
                        .ok()
                })
                .and_then(|key| PairRecipient::from_bytes(&key).ok())
                .ok_or_else(|| refused(format!("--key-plan: node_keys[{i}] is not a public pair")))
        })
        .collect()
}
