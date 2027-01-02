//! The plan of a restore: the archive read to its end and checked against the target.
//!
//! The plan digest is the SHA-384 of the canonical JSON (RFC 8785) of the archive's digest, the target (boundary, release,
//! config digest, `KeyPlan` recipients), the row of each kind (kind, items, tenants, digest of its file), the SHA-384 of the
//! prepared document, whether the audit log was left unread, the recipients whose wraps are left out, and the numbers of older
//! wraps, of unreadable items and of named data keys that are left out. No clock and no random value is in it, so two runs give one digest, and a restore that
//! stopped can be resumed however late. What has expired is printed, and is fixed by the archive's digest.
//!
//! A prepared document ([`super::input`]) changes what is restored: it adds wraps and revocations and withholds KV items and
//! passkeys. It is held to the archive and to the target here; the rows say what the store holds after those changes.
//!
//! The wraps of a node that was stolen are left out when the operator names it ([`Request::without`]). The archive's wraps
//! of a node that only broke are restored as they are.
//!
//! An archive may hold data key wraps that an older release made for a P-384 key alone. Nothing in this release opens one, so
//! they are always left out and counted, and a data key that has no other wrap is refused as closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail};
use aws_lc_rs::digest::{SHA384, digest};
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use serde_json::{Value, json};
use sluis_backup::sluis::{Class, LABELS, RESTORE_ORDER, SCHEMA_VERSION, backed_up_kinds, class};
use sluis_backup::{
    ArchiveKey, Error, File, Identity, Index, Item, Labels, Manifest, Reader, Stanza,
};
use sluis_kit::BACKUP_ARCHIVE_MAX;
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};

use super::input::Input;
use super::prepare::list;
use super::prepared::{
    Changes, KV_SECRET_KIND, KV_VERSION_KIND, PASSKEY_KIND, Prepared, REVOCATION_KIND, WRAP_KIND,
    WrapForm, WrapId, key_as_written, older_wraps_hint, wrap_form,
};
use super::source::ArchiveSource;
use super::target::{self, Target};
use crate::{maintenance, messages, owner};

/// The name of the form that the plan digest covers.
const FORMAT: &str = "restore-plan/4";
/// The highest version that a `Restore` of the store port takes: a driver keeps a version in a signed number and must
/// still be able to add to it.
const MAX_VERSION: u64 = 1 << 62;

/// The purposes whose data keys get no new generation on demand: every key that seals gets one (ADR 0115).
const FIXED_PURPOSES: [&str; 2] = ["mac", "pseudonym"];
/// The most labels of recipients that are not listed that the text of a plan names. The JSON has all of them.
const UNLISTED_SHOWN: usize = 16;

/// What the operator gives.
pub struct Request<'a> {
    pub source: &'a dyn ArchiveSource,
    /// The name of the archive; None for the newest of the boundary.
    pub archive: Option<&'a str>,
    pub identity: &'a dyn Identity,
    /// The SHA-384 that the archive must have, in lower-case hex.
    pub expect_sha384: &'a str,
    /// The release that restores.
    pub release: &'a str,
    /// What an expiry is compared with, for the count that is printed.
    pub now: SystemTime,
    /// The document of `store restore prepare`; None for `--without-log`.
    pub prepared: Option<&'a Prepared>,
    /// The labels of the pairs whose data key wraps are not written.
    pub without: &'a BTreeSet<String>,
}

/// What a restore would write of one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub kind: String,
    /// Whether the archive has a file of the kind. An older archive may lack one, and the kind is then empty.
    pub in_archive: bool,
    pub items: u64,
    /// How many tenants the items are of.
    pub tenants: u64,
    /// How many of the items are past their expiry, and would not be written.
    pub expired: u64,
    /// Of the kind's file in the archive.
    pub sha384: String,
    /// Of what the store would hold of the kind after the restore.
    pub expected_sha384: String,
    /// Items the prepared document adds to the kind.
    pub added: u64,
    /// Items of the archive that the prepared document withholds.
    pub withheld: u64,
    /// Wraps of the archive that are not written: of the recipients that were named, and of an older release.
    pub left_out: u64,
}

impl Row {
    /// What a restore writes of the kind: the archive's items, less what is withheld, with what is added.
    #[must_use]
    pub fn to_write(&self) -> u64 {
        self.items.saturating_sub(self.withheld + self.left_out) + self.added
    }
}

/// What a restore does beside writing the archive's items.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Withdrawals {
    /// Of the prepared document; None with `--without-log`.
    pub prepared_sha384: Option<String>,
    /// The audit log was not read.
    pub without_log: bool,
    /// The label of the new node's pair, when the document wraps for one.
    pub node_thumbprint: Option<String>,
    /// The label of the pair that made those wraps.
    pub restorer: Option<String>,
    pub wraps_added: u64,
    pub revocations_added: u64,
    /// Revocations of the document that the archive already has.
    pub revocations_held: u64,
    pub withheld: u64,
    /// The entries of the copies of the log that the document was read from; None without a log.
    pub log_size: Option<u64>,
    /// The recipient labels that were named to be left out, sorted.
    pub without_recipients: Vec<String>,
    /// The wraps that are left out for them.
    pub wraps_left_out: u64,
    /// The wraps of an older form, which are always left out.
    pub older_wraps_left_out: u64,
    /// The items at no address of a data key or of a wrap, and those whose value or index is not of one, which are always left out.
    pub unreadable_wraps_left_out: u64,
    /// The data keys that the operator named to be left out.
    pub keys_left_out: u64,
    /// The data keys and wraps with an end date, a version or index rows that key@ never gives one. They are written as key@ writes them.
    pub wraps_put_right: u64,
}

/// A plan that nothing refuses.
#[derive(Clone, Debug)]
pub struct Plan {
    pub archive: String,
    pub bytes: u64,
    pub sha384: String,
    pub manifest: Manifest,
    pub boundary: String,
    pub release: String,
    pub config_digest: String,
    /// In the order a restore writes them ([`RESTORE_ORDER`]).
    pub kinds: Vec<Row>,
    /// How many data keys the archive has wraps of, by purpose.
    pub data_keys: BTreeMap<String, u64>,
    /// The data keys that have wraps and not the item of the key itself, which are left out: key@ uses no such key.
    pub keys_without_item: u64,
    /// The items of data keys that the archive has no wrap of, which are left out. Nobody can open such a key.
    pub keys_without_wrap: u64,
    pub withdrawals: Withdrawals,
    /// How many data key wraps would be written for or by each pair that the target's `KeyPlan` does not list and that is no
    /// backup recovery key, by label. A notice for the operator, which the digest does not cover.
    pub unlisted: BTreeMap<String, u64>,
    /// The target is in a restore of this plan that has not finished.
    pub resume: bool,
    pub digest: String,
}

fn refused(why: impl Into<String>) -> anyhow::Error {
    Refused(why.into()).into()
}

fn archive_error(e: sluis_backup::Error) -> anyhow::Error {
    match e {
        sluis_backup::Error::Io(e) => anyhow!("the archive cannot be read: {e}"),
        e => refused(e.to_string()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// What a restore would leave of one data key.
#[derive(Default)]
struct DataKey {
    /// The item of the key itself.
    made: bool,
    /// There is something else at the address of that item.
    spoiled: bool,
    /// It has a wrap of an older release, which made no such item: that the item is missing does not say that the key was erased.
    older: bool,
    /// The archive has a wrap of it, written or left out.
    wrapped: bool,
    /// The form of each wrap that is written, by the labels of its recipient and its maker.
    wraps: BTreeMap<(String, String), WrapForm>,
}

impl DataKey {
    /// Whether it is written: key@ uses no key without its item, and nobody can open one without a wrap.
    fn written(&self) -> bool {
        self.made && self.wrapped
    }
}

/// What one reading of the archive keeps: counts, and the names that the checks ask for. The items of one kind are held at a
/// time, for the digest of what would be left of it.
#[derive(Default)]
struct Seen {
    rows: BTreeMap<String, Row>,
    kind: String,
    items: Vec<Item>,
    tenants: BTreeSet<String>,
    expired: u64,
    /// The data keys by tenant and name.
    keys: BTreeMap<(String, String), DataKey>,
    /// The KV stores that items are of, with how many.
    stores: BTreeMap<String, u64>,
    /// The items that the store would not take ([`fits`]), by kind.
    unfit: BTreeMap<String, u64>,
    /// Every item that is to be written, for an apply; None for a plan, which holds the items of one kind at a time.
    all: Option<Vec<Item>>,
    /// What the prepared document still has to change.
    changes: Changes,
    /// Addresses of the open kind that were withheld.
    withheld: u64,
    revocations_held: u64,
    /// The labels of the pairs whose wraps are left out: those for them and those that they made.
    without: BTreeSet<String>,
    /// Those of them that a wrap of the archive names.
    dropped: BTreeSet<String>,
    /// Wraps that were left out for them.
    wraps_left_out: u64,
    /// Wraps of an older release that were left out.
    older_wraps_left_out: u64,
    /// Items that are neither a data key nor a wrap, though the kind says so.
    unreadable: u64,
    /// The data keys of the document's `without_keys` that the archive has.
    keys_left_out: BTreeSet<(String, String)>,
    /// Items of the kind of the wraps that are left out for any reason.
    left_out: u64,
    /// Items of that kind that [`as_key_writes`] changed.
    put_right: u64,
}

impl Seen {
    fn take(&mut self, manifest: &Manifest, mut item: Item, now: Duration) -> anyhow::Result<()> {
        let address = item.address.clone();
        let mut parts = address.splitn(4, '/');
        let (Some(_), Some(tenant), Some(kind), Some(id)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(refused("an item of the archive has no address"));
        };
        if kind != self.kind {
            self.close(manifest, now)?;
            kind.clone_into(&mut self.kind);
        }
        if tenant != "-" {
            self.tenants.insert(tenant.to_owned());
        }
        if self.changes.withhold.remove(&item.address) {
            self.withheld += 1;
            return Ok(());
        }
        match kind {
            WRAP_KIND => {
                // An item that is neither a data key nor a wrap does not stop the restore of the rest.
                let Some(wrap) = WrapId::parse(id) else {
                    self.unreadable += 1;
                    self.left_out += 1;
                    return Ok(());
                };
                let at = (tenant.to_owned(), wrap.key.to_owned());
                if self.changes.without_keys.contains(&at) {
                    self.keys_left_out.insert(at);
                    self.left_out += 1;
                    return Ok(());
                }
                let key = self.keys.entry(at).or_default();
                // The data key stays known, so that it is refused when nothing else is left of it.
                let mut form = wrap_form(&wrap, &item.value);
                if matches!(form, WrapForm::Key | WrapForm::Pair) {
                    let changed = as_key_writes(&wrap, &mut item);
                    if !fits(tenant, kind, id, &item) {
                        form = WrapForm::Unusable;
                    } else if changed {
                        self.put_right += 1;
                    }
                }
                key.made |= form == WrapForm::Key;
                key.spoiled |= wrap.ends.is_none() && form != WrapForm::Key;
                key.wrapped |= wrap.ends.is_some();
                match form {
                    WrapForm::Older => {
                        key.older = true;
                        self.older_wraps_left_out += 1;
                    }
                    WrapForm::Unusable => self.unreadable += 1,
                    WrapForm::Key | WrapForm::Pair => {}
                }
                if matches!(form, WrapForm::Older | WrapForm::Unusable) {
                    self.left_out += 1;
                    return Ok(());
                }
                let id = wrap;
                if let Some((to, by)) = id.ends.and_then(|e| Some((e.recipient, e.maker?))) {
                    let named: Vec<&str> = [to, by]
                        .into_iter()
                        .filter(|l| self.without.contains(*l))
                        .collect();
                    if !named.is_empty() {
                        self.dropped.extend(named.into_iter().map(str::to_owned));
                        self.wraps_left_out += 1;
                        self.left_out += 1;
                        return Ok(());
                    }
                    key.wraps.insert((to.to_owned(), by.to_owned()), form);
                }
            }
            // `<store>.<path>` and `<store>.<path>.<version>`.
            KV_SECRET_KIND | KV_VERSION_KIND => {
                let dots = if kind == KV_SECRET_KIND { 1 } else { 2 };
                let store = id.rsplitn(dots + 1, '.').nth(dots).unwrap_or_default();
                *self.stores.entry(store.to_owned()).or_default() += 1;
            }
            _ => {}
        }
        let expired = item
            .expires_at
            .as_deref()
            .map(|t| passed(t, now))
            .transpose()?;
        if expired == Some(true) {
            self.expired += 1;
        }
        if !fits(tenant, kind, id, &item) {
            *self.unfit.entry(kind.to_owned()).or_insert(0) += 1;
        }
        self.items.push(item);
        Ok(())
    }

    /// Ends the kind that is open.
    fn close(&mut self, manifest: &Manifest, now: Duration) -> anyhow::Result<()> {
        let kind = std::mem::take(&mut self.kind);
        let items = std::mem::take(&mut self.items);
        let tenants = std::mem::take(&mut self.tenants);
        let expired = std::mem::take(&mut self.expired);
        let withheld = std::mem::take(&mut self.withheld);
        let mut items = items;
        if kind == WRAP_KIND {
            let before = items.len();
            items.retain(|i| self.is_of_a_written_key(i));
            self.left_out += (before - items.len()) as u64;
        }
        let added = self.add(&kind, &mut items)?;
        let (left_out, put_right) = if kind == WRAP_KIND {
            (self.left_out, self.put_right)
        } else {
            (0, 0)
        };
        let in_archive = manifest.files.iter().find(|f| f.kind == kind);
        let file = match in_archive {
            Some(file) => file.clone(),
            None if added == 0 => return Ok(()),
            None => File::of(&manifest.boundary, &kind, []).map_err(archive_error)?,
        };
        if let Some(all) = &mut self.all {
            all.extend(items.iter().cloned());
        }
        self.rows.insert(
            kind.clone(),
            Row {
                kind,
                in_archive: in_archive.is_some(),
                items: file.items,
                tenants: tenants.len() as u64,
                expired,
                sha384: file.sha384.clone(),
                expected_sha384: file.sha384.clone(),
                added,
                withheld,
                left_out,
            },
        );
        if expired > 0 || withheld > 0 || left_out > 0 || added > 0 || put_right > 0 {
            let left = items.iter().filter(|i| {
                // Every expiry was read once in `take`, so none fails here.
                !matches!(
                    i.expires_at.as_deref().map(|t| passed(t, now)),
                    Some(Ok(true))
                )
            });
            let digest = File::of(&manifest.boundary, &file.kind, left)
                .map_err(archive_error)?
                .sha384;
            if let Some(row) = self.rows.get_mut(&file.kind) {
                row.expected_sha384 = digest;
            }
        }
        Ok(())
    }

    /// Whether an item of the kind of the wraps is of a data key that is written.
    fn is_of_a_written_key(&self, item: &Item) -> bool {
        let mut parts = item.address.splitn(4, '/').skip(1);
        let (tenant, id) = (parts.next(), parts.nth(1).and_then(WrapId::parse));
        let (Some(tenant), Some(id)) = (tenant, id) else {
            return false;
        };
        self.keys
            .get(&(tenant.to_owned(), id.key.to_owned()))
            .is_some_and(DataKey::written)
    }

    /// Adds the prepared document's items of the kind to those of the archive, and says how many. A wrap is added only
    /// for a data key that is written. It takes the place of one at its address, such as that of a restore before this one: what it
    /// holds is known, and what that one holds is not. A revocation that the archive has is left as the archive has it.
    fn add(&mut self, kind: &str, items: &mut Vec<Item>) -> anyhow::Result<u64> {
        let mut added = 0;
        for item in self.changes.add.remove(kind).unwrap_or_default() {
            let mut parts = item.address.splitn(4, '/').skip(1);
            let tenant = parts.next().unwrap_or_default().to_owned();
            let id = parts.nth(1).unwrap_or_default().to_owned();
            let held = items.iter().any(|i| i.address == item.address);
            if kind == WRAP_KIND {
                let of = WrapId::parse(&id);
                let ends = of.and_then(|w| Some((w.ends?.recipient, w.ends?.maker?)));
                let key = of.and_then(|w| self.keys.get_mut(&(tenant.clone(), w.key.to_owned())));
                let (Some(key), Some(of), Some((to, by))) =
                    (key.filter(|key| key.written()), of, ends)
                else {
                    return Err(refused(
                        "the prepared document adds a wrap of a data key that the archive does not have",
                    ));
                };
                if held {
                    items.retain(|i| i.address != item.address);
                    self.left_out += 1;
                }
                key.wraps
                    .insert((to.to_owned(), by.to_owned()), wrap_form(&of, &item.value));
            } else if held {
                self.revocations_held += 1;
                continue;
            }
            if !fits(&tenant, kind, &id, &item) {
                *self.unfit.entry(kind.to_owned()).or_insert(0) += 1;
            }
            added += 1;
            items.push(item);
        }
        items.sort_by(|a, b| a.address.cmp(&b.address));
        Ok(added)
    }
}

/// The operator's identity, which opens the stanza of the prepared document in place of those of the archive's header:
/// the archive key is the same, and the header's MAC says so.
struct Restanza<'a> {
    inner: &'a dyn Identity,
    stanza: Option<&'a Stanza>,
}

impl Identity for Restanza<'_> {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        self.inner
            .open(labels, self.stanza.unwrap_or(stanza), boundary)
    }
}

/// Gives a data key or a wrap the version, the index rows and the end date (none) that key@ gives one, and says whether it changed. The
/// item of a data key itself also gets the fields that say again what its address says. All of them follow from the address, so a
/// restore needs none of them from the archive.
fn as_key_writes(id: &WrapId<'_>, item: &mut Item) -> bool {
    let index = |name: &str, value: &str| Index {
        name: name.to_owned(),
        value: value.as_bytes().to_vec(),
    };
    let mut indexes = vec![index("by_purpose", id.purpose)];
    if let Some(ends) = id.ends {
        indexes.push(index("by_recipient", ends.recipient));
    }
    let mut held = item.indexes.clone();
    held.sort_by(|a, b| (&a.name, &a.value).cmp(&(&b.name, &b.value)));
    let version = (1..=MAX_VERSION).contains(&item.version);
    let value = id
        .ends
        .is_none()
        .then(|| key_as_written(id, &item.value))
        .flatten();
    if value.is_none() && version && item.expires_at.is_none() && held == indexes {
        return false;
    }
    if !version {
        item.version = 1;
    }
    if let Some(value) = value {
        item.value = value;
    }
    item.expires_at = None;
    item.indexes = indexes;
    true
}

/// Whether the store would take the item: the durable class, a version that a driver takes, the declared indexes, and the
/// value as store@'s own values hook holds it. An item that it would refuse is found by the plan, not in the middle of a
/// restore. `tenant` is the address's, `-` for none.
fn fits(tenant: &str, segment: &str, id: &str, item: &Item) -> bool {
    let tenant = if tenant == "-" { "" } else { tenant };
    sluis_registry::kind_by_segment(segment).is_some_and(|k| {
        let value = if k.treatment == "sealed" {
            messages::envelope_ok(segment, &item.value)
        } else {
            messages::decodes(segment, tenant, id, &item.value) != Some(false)
        };
        k.class == sluis_registry::Class::Durable
            && (1..=MAX_VERSION).contains(&item.version)
            && item
                .indexes
                .iter()
                .all(|i| k.indexes.contains(&i.name.as_str()))
            && value
    })
}

/// `a 1, b 2`.
pub(super) fn by_kind(counts: &BTreeMap<String, u64>) -> String {
    counts
        .iter()
        .map(|(kind, n)| format!("{kind} {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether the time `at` of an item has passed at `now`, since the epoch.
pub(super) fn passed(at: &str, now: Duration) -> anyhow::Result<bool> {
    let t: Timestamp = serde_json::from_value(Value::String(at.to_owned()))
        .map_err(|_| refused("an expiry of the archive is not a time"))?;
    let at = (t.seconds, t.nanos);
    let now = (
        i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
        i32::try_from(now.subsec_nanos()).unwrap_or(0),
    );
    Ok(at <= now)
}

/// The version of a release, which may be written with a `v`.
fn version(release: &str) -> Option<semver::Version> {
    semver::Version::parse(release.strip_prefix('v').unwrap_or(release)).ok()
}

/// The place of a kind in the order of a restore.
pub(super) fn place(kind: &str) -> usize {
    let c: Class = class(kind);
    RESTORE_ORDER
        .iter()
        .position(|o| *o == c)
        .unwrap_or(RESTORE_ORDER.len())
}

/// Reads the archive, checks it against `target` and gives the plan. Nothing is written.
///
/// # Errors
///
/// [`Refused`]: the archive does not verify, has another digest than the one given, or is of another boundary, schema
/// version or release, or holds a kind that this release does not back up; a data key has no wrap that a node of the target
/// can open; a KV item is of a store that the target does not configure; the target is not empty and is not in a restore
/// of this plan; or an item is one that the store would not take. [`Usage`] when there is no archive. Any other error for a
/// driver that did not answer.
pub async fn plan(target: &Target, request: &Request<'_>) -> anyhow::Result<Plan> {
    read(target, request, false).await.map(|(plan, _)| plan)
}

/// [`plan`], with the items of the archive when `keep` asks for them: what [`super::apply`] writes is what was checked,
/// read once. No item is given unless the archive was read to its end and nothing refused it.
#[allow(clippy::too_many_lines)]
pub(super) async fn read(
    target: &Target,
    request: &Request<'_>,
    keep: bool,
) -> anyhow::Result<(Plan, Vec<Item>)> {
    let boundary = target.boundary.as_str();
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
    let now = request.now.duration_since(UNIX_EPOCH).unwrap_or_default();

    let input = request.prepared.map(|p| &p.input);
    let identity = Restanza {
        inner: request.identity,
        stanza: input.and_then(|i| i.archive_stanza.as_ref()),
    };
    let mut reader = Reader::new(file.take(max), &LABELS, &identity).map_err(archive_error)?;
    let manifest = reader.manifest().clone();
    let mut seen = Seen {
        all: keep.then(Vec::new),
        without: request.without.clone(),
        changes: match input {
            Some(input) => Changes::of(input, boundary)?,
            None => Changes::default(),
        },
        ..Seen::default()
    };
    while let Some(item) = reader.next_item().map_err(archive_error)? {
        seen.take(&manifest, item, now)?;
    }
    seen.close(&manifest, now)?;
    // The kinds that the document adds to and the archive has no item of.
    for kind in seen.changes.add.keys().cloned().collect::<Vec<_>>() {
        seen.kind = kind;
        seen.close(&manifest, now)?;
    }
    let (sha384, bytes) = reader
        .archive()
        .ok_or_else(|| refused("the archive was not read to its end"))?;

    if sha384 != request.expect_sha384 {
        return Err(refused(
            "the archive does not have the SHA-384 that --expect-sha384 gives",
        ));
    }
    if manifest.boundary != boundary {
        return Err(refused(format!(
            "the archive is of another boundary than the target: it is of \"{of}\" and the target is \"{boundary}\"; \
             restore it into a store of \"{of}\", or give an archive of \"{boundary}\"",
            of = manifest.boundary.escape_debug(),
        )));
    }
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(refused(format!(
            "the archive has the schema version {}, and this release restores {SCHEMA_VERSION}",
            manifest.schema_version
        )));
    }
    let ours = version(request.release)
        .ok_or_else(|| refused("the release of this program is not a version"))?;
    let theirs = version(&manifest.release)
        .ok_or_else(|| refused("the release of the archive is not a version"))?;
    if theirs.cmp_precedence(&ours).is_gt() {
        return Err(refused(format!(
            "the archive was written by the release {}, which is newer than {}",
            manifest.release, request.release
        )));
    }
    let known = backed_up_kinds();
    if let Some(f) = manifest.files.iter().find(|f| !known.contains(&f.kind)) {
        return Err(refused(format!(
            "the archive holds the kind {}, which this release does not back up",
            f.kind
        )));
    }
    if input.is_some_and(|i| i.archive_sha384 != sha384) {
        return Err(refused("the prepared document is of another archive"));
    }
    if !seen.changes.withhold.is_empty() {
        return Err(refused(
            "the prepared document withholds an item that the archive does not have",
        ));
    }
    if seen.keys_left_out.len() != seen.changes.without_keys.len() {
        return Err(refused(
            "the prepared document leaves out a data key that the archive does not have",
        ));
    }
    if let Some(input) = input {
        check_node(target, input)?;
    }
    check_without(target, request.without, &seen.dropped)?;
    let restorer = input.map(|i| i.identity_thumbprint.as_str());
    check_keys(target, &seen, restorer)?;
    let lost: u64 = seen
        .stores
        .iter()
        .filter(|(store, _)| !target.config.kv_stores.contains(*store))
        .map(|(_, items)| items)
        .sum();
    if lost > 0 {
        return Err(refused(format!(
            "{lost} items of the KV service are of a store that no KvStore document of the target declares"
        )));
    }

    let mut kinds = Vec::with_capacity(known.len());
    for kind in &known {
        let row = match seen.rows.remove(kind) {
            Some(row) => row,
            None => {
                let empty = File::of(boundary, kind, []).map_err(archive_error)?;
                Row {
                    kind: kind.clone(),
                    in_archive: manifest.files.iter().any(|f| f.kind == *kind),
                    items: 0,
                    tenants: 0,
                    expired: 0,
                    sha384: empty.sha384.clone(),
                    expected_sha384: empty.sha384,
                    added: 0,
                    withheld: 0,
                    left_out: 0,
                }
            }
        };
        kinds.push(row);
    }
    kinds.sort_by(|a, b| (place(&a.kind), &a.kind).cmp(&(place(&b.kind), &b.kind)));

    let mut data_keys = BTreeMap::new();
    for ((_, name), _) in seen.keys.iter().filter(|(_, key)| key.written()) {
        let purpose = name.split('/').next().unwrap_or_default();
        *data_keys.entry(purpose.to_owned()).or_insert(0) += 1;
    }

    let withdrawals = Withdrawals {
        without_recipients: request.without.iter().cloned().collect(),
        wraps_left_out: seen.wraps_left_out,
        older_wraps_left_out: seen.older_wraps_left_out,
        unreadable_wraps_left_out: seen.unreadable,
        keys_left_out: seen.keys_left_out.len() as u64,
        wraps_put_right: seen.put_right,
        ..withdrawals(request.prepared, &kinds, seen.revocations_held)
    };
    let digest = plan_digest(&sha384, target, request.release, &kinds, &withdrawals)?;
    let resume = check_target(target, &digest).await?;
    // The last check: what the store would refuse when it is written.
    if !seen.unfit.is_empty() {
        return Err(refused(format!(
            "the archive holds items that the store would refuse (a value or an index that is not of the kind, or a version that no driver takes), by kind: {}",
            by_kind(&seen.unfit)
        )));
    }
    let plan = Plan {
        archive: name,
        bytes,
        sha384,
        manifest,
        boundary: boundary.to_owned(),
        release: request.release.to_owned(),
        config_digest: target.config.digest.clone(),
        kinds,
        data_keys,
        keys_without_item: count(&seen, |key| key.wrapped && !key.made),
        keys_without_wrap: count(&seen, |key| !key.wrapped),
        withdrawals,
        unlisted: unlisted(target, &seen),
        resume,
        digest,
    };
    Ok((plan, seen.all.unwrap_or_default()))
}

fn count(seen: &Seen, of: impl Fn(&DataKey) -> bool) -> u64 {
    seen.keys.values().filter(|key| of(key)).count() as u64
}

/// The wraps of a document are for one node, and that node is one of the target's `KeyPlan`: whoever replaced the key
/// that `prepare` wrapped for would otherwise be given every data key. They are by the pair that opened the archive, and key@ takes
/// them of a recovery key of the `KeyPlan` alone.
fn check_node(target: &Target, input: &Input) -> anyhow::Result<()> {
    let node = input.node_thumbprint.as_deref();
    if node.is_some_and(|label| !target.config.nodes.contains(label)) {
        return Err(refused(
            "the prepared document wraps for a key that the target's KeyPlan does not list",
        ));
    }
    let mut wraps = input.add.iter().filter_map(|a| {
        let mut parts = a.address.splitn(4, '/').skip(2);
        (parts.next() == Some(WRAP_KIND)).then(|| parts.next().and_then(WrapId::parse)?.ends)
    });
    let maker = input.identity_thumbprint.as_str();
    if wraps.any(|ends| ends.map(|e| (Some(e.recipient), e.maker)) != Some((node, Some(maker)))) {
        return Err(refused(
            "the prepared document adds a wrap for another key than its node's, or by another than its identity",
        ));
    }
    if node.is_some() && !target.config.restorers.contains(maker) {
        return Err(refused(
            "the prepared document wraps with a pair that recovery_keys of the target's KeyPlan does not list, so key@ would open none of its wraps",
        ));
    }
    Ok(())
}

fn withdrawals(prepared: Option<&Prepared>, kinds: &[Row], revocations_held: u64) -> Withdrawals {
    let added = |kind: &str| {
        kinds
            .iter()
            .filter(|r| r.kind == kind)
            .map(|r| r.added)
            .sum()
    };
    Withdrawals {
        prepared_sha384: prepared.map(|p| p.sha384.clone()),
        without_log: prepared.is_none_or(|p| p.input.without_log),
        node_thumbprint: prepared.and_then(|p| p.input.node_thumbprint.clone()),
        restorer: prepared
            .filter(|p| p.input.node_thumbprint.is_some())
            .map(|p| p.input.identity_thumbprint.clone()),
        wraps_added: added(WRAP_KIND),
        revocations_added: added(REVOCATION_KIND),
        revocations_held,
        withheld: kinds.iter().map(|r| r.withheld).sum(),
        log_size: prepared
            .filter(|p| !p.input.without_log)
            .map(|p| p.input.logs.iter().map(|l| l.size).sum()),
        ..Withdrawals::default()
    }
}

/// The wraps that would be written for or by pairs that the target does not know, by label: a node that broke or was stolen,
/// or a key that was replaced. A restore cannot tell which, so it shows them and refuses nothing.
fn unlisted(target: &Target, seen: &Seen) -> BTreeMap<String, u64> {
    let mut wraps = BTreeMap::new();
    let written = seen.keys.values().filter(|key| key.written());
    for (to, by) in written.flat_map(|key| key.wraps.keys()) {
        for label in BTreeSet::from([to, by]) {
            if !target.config.recipients.contains(label) && !target.config.recovery.contains(label)
            {
                *wraps.entry(label.clone()).or_insert(0) += 1;
            }
        }
    }
    wraps
}

/// What is left out is a node that the target no longer has: one that the `KeyPlan` lists keeps its wraps, so does the
/// backup recovery key, and a name that no wrap of the archive has is a mistake of the operator. A wrap of an older release
/// is left out in any case, so naming its recipient is one too.
fn check_without(
    target: &Target,
    without: &BTreeSet<String>,
    dropped: &BTreeSet<String>,
) -> anyhow::Result<()> {
    if !without.is_disjoint(&target.config.recovery) {
        return Err(refused(
            "--without-recipient names the backup recovery key of the BackupPlan, whose wraps are never left out",
        ));
    }
    if target.config.recipients.iter().any(|r| without.contains(r)) {
        return Err(refused(
            "--without-recipient names a recipient that the target's KeyPlan lists: take it out of the KeyPlan first",
        ));
    }
    if without != dropped {
        return Err(refused(
            "--without-recipient names a recipient that no data key wrap for a pair in the archive is for or by",
        ));
    }
    Ok(())
}

/// Every data key needs a whole pair wrap that a node of the target can open: for a recipient of the `KeyPlan` other than the
/// backup recovery key, which no actor can open with (ADR 0006), and by a node of the `KeyPlan` or by `restorer`, the pair that
/// prepared the document. An item without a wrap and wraps without an item stand in the way of nothing: neither is written. A key with
/// wraps whose own item is spoiled does, and one of an older release, which made no such items: values may be sealed under it.
fn check_keys(target: &Target, seen: &Seen, restorer: Option<&str>) -> anyhow::Result<()> {
    if seen.keys.is_empty() {
        return Ok(());
    }
    if !target.config.has_backup_plan {
        return Err(refused(
            "the target has no BackupPlan, which names the backup recovery key: a node's key cannot be told from it",
        ));
    }
    let nodes = &target.config.nodes;
    let mut closed = Vec::new();
    let opens = |((to, by), form): (&(String, String), &WrapForm)| {
        *form == WrapForm::Pair
            && nodes.contains(to)
            && (nodes.contains(by) || restorer == Some(by.as_str()))
    };
    for ((tenant, name), key) in &seen.keys {
        let opened = key.made && key.wraps.iter().any(opens);
        if key.wrapped && (key.made || key.spoiled || key.older) && !opened {
            closed.push(format!("{tenant}/{name}"));
        }
    }
    if closed.is_empty() {
        return Ok(());
    }
    Err(refused(format!(
        "data keys with no wrap that a node of the target's KeyPlan can open, or whose own item is spoiled: {}{}",
        list(&closed),
        older_wraps_hint(seen.older_wraps_left_out)
    )))
}

fn plan_digest(
    archive: &str,
    target: &Target,
    release: &str,
    kinds: &[Row],
    withdrawals: &Withdrawals,
) -> anyhow::Result<String> {
    let rows: Vec<Value> = kinds
        .iter()
        .map(
            |r| json!({"kind": r.kind, "items": r.items, "tenants": r.tenants, "sha384": r.sha384}),
        )
        .collect();
    let covered = json!({
        "format": FORMAT,
        "archive_sha384": archive,
        "target": {
            "boundary": target.boundary,
            "release": release,
            "config_digest": target.config.digest,
            "recipients": target.config.recipients,
        },
        "kinds": rows,
        "prepared_sha384": withdrawals.prepared_sha384,
        "without_log": withdrawals.without_log,
        "without_recipients": withdrawals.without_recipients,
        "older_wraps_left_out": withdrawals.older_wraps_left_out,
        "unreadable_wraps_left_out": withdrawals.unreadable_wraps_left_out,
        "keys_left_out": withdrawals.keys_left_out,
    });
    let bytes = serde_json_canonicalizer::to_vec(&covered)?;
    Ok(hex(digest(&SHA384, &bytes).as_ref()))
}

/// Whether the target is in a restore of the plan `digest`; false when it is empty. Anything else is refused.
async fn check_target(target: &Target, digest: &str) -> anyhow::Result<bool> {
    // Whose the stores are: the look at what this boundary holds would not see another one's items. It writes nothing.
    match owner::inspect(&target.durable, &target.temp, &target.boundary).await {
        Ok(()) => {}
        Err(owner::Fault::Refused(why)) => return Err(refused(why)),
        Err(owner::Fault::Unanswered(why)) => bail!("{why}"),
    }
    let item = maintenance::item(&target.durable, &target.boundary)
        .await
        .map_err(|why| anyhow!("the durable store did not give MaintenanceMode ({why})"))?;
    if let Some(item) = item {
        let mode = MaintenanceMode::decode_from_slice(&item).ok();
        let state = mode.as_ref().and_then(|m| m.state.as_known());
        let same = mode.is_some_and(|m| m.plan_digest == digest);
        return match state {
            Some(MaintenanceState::MAINTENANCE_STATE_RESTORING) if same => Ok(true),
            Some(MaintenanceState::MAINTENANCE_STATE_RESTORING) => Err(refused(
                "the target is in a restore of another plan: first check that this is the right target; then give the \
                 archive and the config of that plan, or wipe it",
            )),
            Some(MaintenanceState::MAINTENANCE_STATE_OPEN) if same => Err(refused(
                "the restore of this plan has finished and the store is open: there is nothing to restore; start store@",
            )),
            _ => Err(refused(
                "the target is not empty: it has a MaintenanceMode item and no restore under way",
            )),
        };
    }
    for (client, class) in [(&target.durable, "durable"), (&target.temp, "temp")] {
        if target::holds_any(client, &target.boundary, class).await? {
            return Err(refused(format!(
                "the target is not empty: its {class} store holds items"
            )));
        }
    }
    Ok(false)
}

impl Plan {
    /// What the operator has to know beside the figures.
    fn notes(&self) -> Vec<String> {
        let fixed = self
            .data_keys
            .iter()
            .filter(|(p, _)| FIXED_PURPOSES.contains(&p.as_str()))
            .map(|(_, n)| n)
            .sum::<u64>();
        let w = &self.withdrawals;
        let mut notes = vec![
            "nothing was written; `store restore apply` with --plan-digest writes this plan".into(),
            "temporary state is not in an archive: everyone signs in again".into(),
            format!("data keys that cannot be rotated after a restore: {fixed}"),
        ];
        if w.without_log {
            notes.push(format!(
                "the audit log was not read: what was withdrawn after {} comes back, removed passkeys too, and secrets written since are not listed",
                self.manifest.created_at
            ));
        } else {
            let passkeys: u64 = self
                .kinds
                .iter()
                .filter(|r| r.kind == PASSKEY_KIND)
                .map(|r| r.withheld)
                .sum();
            notes.push(format!(
                "from the audit log: {} key revocations added ({} already in the archive), {} items of the KV service and {passkeys} passkeys withheld; records after the last copy of the log are not known",
                w.revocations_added,
                w.revocations_held,
                w.withheld - passkeys
            ));
        }
        if let (Some(node), Some(restorer)) = (&w.node_thumbprint, &w.restorer) {
            notes.push(format!(
                "data key wraps added for the node {node}: {}; it opens them only while the file restore-maker of key@'s state \
                 directory names the pair that made them, {restorer}",
                w.wraps_added
            ));
        }
        if self.keys_without_item > 0 {
            notes.push(format!(
                "data keys without the item of the key itself: {}; they were being erased, or the item is gone: they are left out, and what is sealed under them stays closed",
                self.keys_without_item
            ));
        }
        if self.keys_without_wrap > 0 {
            notes.push(format!(
                "data keys with no wrap at all in the archive: {}; nobody can open them, and they are left out",
                self.keys_without_wrap
            ));
        }
        if w.keys_left_out > 0 {
            notes.push(format!(
                "data keys left out because the operator named them: {}; what is sealed under them stays closed",
                w.keys_left_out
            ));
        }
        if w.wraps_put_right > 0 {
            notes.push(format!(
                "data keys and wraps with an end date, a version or index rows that key@ never gives one: {}; they are written as key@ writes them",
                w.wraps_put_right
            ));
        }
        if w.unreadable_wraps_left_out > 0 {
            notes.push(format!(
                "items among the data keys that are neither a data key nor a wrap: {}; they are left out",
                w.unreadable_wraps_left_out
            ));
        }
        if !w.without_recipients.is_empty() {
            notes.push(format!(
                "data key wraps left out, for or by {} pairs named with --without-recipient: {}; this does not protect what their holder has read already",
                w.without_recipients.len(),
                w.wraps_left_out
            ));
        }
        if w.older_wraps_left_out > 0 {
            notes.push(format!(
                "older data key wraps left out: {}; nothing in this release opens one",
                w.older_wraps_left_out
            ));
        }
        notes.push(
            "the key check compares labels only: check the node's key with `sluis key status`"
                .into(),
        );
        notes
    }

    fn warnings(&self) -> Vec<String> {
        if self.manifest.config_digest == self.config_digest {
            Vec::new()
        } else {
            vec!["the config of the target differs from the config of the source".into()]
        }
    }

    /// The plan as one JSON object (cli.md, "JSON output").
    #[must_use]
    pub fn to_json(&self) -> Value {
        let kinds: Vec<Value> = self
            .kinds
            .iter()
            .map(|r| {
                json!({
                    "kind": r.kind, "in_archive": r.in_archive, "items": r.items, "tenants": r.tenants,
                    "expired": r.expired, "sha384": r.sha384, "expected_sha384": r.expected_sha384,
                    "added": r.added, "withheld": r.withheld, "left_out": r.left_out,
                })
            })
            .collect();
        let m = &self.manifest;
        let mut plan = json!({
            "archive": {
                "name": self.archive, "bytes": self.bytes, "sha384": self.sha384, "created_at": m.created_at,
                "read_until": m.read_until, "release": m.release, "schema_version": m.schema_version,
                "recipients": m.recipients, "config_digest": m.config_digest,
            },
            "target": {
                "boundary": self.boundary, "release": self.release, "config_digest": self.config_digest,
                "state": if self.resume { "restoring" } else { "empty" },
            },
            "kinds": kinds,
            "data_keys": self.data_keys,
            "withdrawals": {
                "prepared_sha384": self.withdrawals.prepared_sha384,
                "without_log": self.withdrawals.without_log,
                "node_thumbprint": self.withdrawals.node_thumbprint,
                "wraps_added": self.withdrawals.wraps_added,
                "revocations_added": self.withdrawals.revocations_added,
                "revocations_held": self.withdrawals.revocations_held,
                "withheld": self.withdrawals.withheld,
                "log_size": self.withdrawals.log_size,
                "without_recipients": self.withdrawals.without_recipients,
                "wraps_left_out": self.withdrawals.wraps_left_out,
                "older_wraps_left_out": self.withdrawals.older_wraps_left_out,
                "unreadable_wraps_left_out": self.withdrawals.unreadable_wraps_left_out,
                "keys_left_out": self.withdrawals.keys_left_out,
                "wraps_put_right": self.withdrawals.wraps_put_right,
            },
            "warnings": self.warnings(),
            "notes": self.notes(),
            "plan_digest": self.digest,
        });
        if !self.unlisted.is_empty() {
            plan["unlisted_recipients"] = json!(self.unlisted);
        }
        plan
    }

    /// The plan as text.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        // A write to a String does not fail.
        let _ = self.write_text(&mut s);
        s
    }

    fn write_text(&self, s: &mut String) -> std::fmt::Result {
        let m = &self.manifest;
        writeln!(s, "archive {} ({} bytes)", self.archive, self.bytes)?;
        writeln!(s, "  sha384 {}", self.sha384)?;
        writeln!(s, "  read from {} to {}", m.created_at, m.read_until)?;
        writeln!(s, "  release {}, schema {}", m.release, m.schema_version)?;
        writeln!(s, "  config {}", m.config_digest)?;
        for r in &m.recipients {
            writeln!(s, "  recipient {r}")?;
        }
        writeln!(s, "target {}, release {}", self.boundary, self.release)?;
        writeln!(s, "  config {}", self.config_digest)?;
        let state = if self.resume {
            "in a restore of this plan that has not finished: a resume"
        } else {
            "empty"
        };
        writeln!(s, "  {state}")?;
        writeln!(s, "kinds, in the order of a restore:")?;
        for r in &self.kinds {
            if r.items == 0 && r.added == 0 {
                let why = if r.in_archive {
                    ""
                } else {
                    " (not in the archive)"
                };
                writeln!(s, "  {}: empty{why}", r.kind)?;
                continue;
            }
            writeln!(
                s,
                "  {}: {} items, {} tenants, {} expired",
                r.kind, r.items, r.tenants, r.expired
            )?;
            if r.added > 0 || r.withheld > 0 {
                writeln!(s, "    {} added, {} withheld", r.added, r.withheld)?;
            }
            if r.left_out > 0 {
                writeln!(s, "    {} left out", r.left_out)?;
            }
            writeln!(s, "    sha384 {}", r.sha384)?;
            if r.expected_sha384 != r.sha384 {
                writeln!(s, "    after the restore {}", r.expected_sha384)?;
            }
        }
        for (purpose, n) in &self.data_keys {
            writeln!(
                s,
                "data keys for {purpose}: {n}, each with a wrap a node can open"
            )?;
        }
        if let Some(sha384) = &self.withdrawals.prepared_sha384 {
            writeln!(s, "prepared document, sha384 {sha384}")?;
        }
        if !self.unlisted.is_empty() {
            writeln!(
                s,
                "data key wraps for or by pairs that the target's KeyPlan does not list:"
            )?;
            for (label, n) in self.unlisted.iter().take(UNLISTED_SHOWN) {
                writeln!(s, "  {label}: {n}")?;
            }
            let more = self.unlisted.len().saturating_sub(UNLISTED_SHOWN);
            if more > 0 {
                writeln!(s, "  and {more} more pairs")?;
            }
            writeln!(
                s,
                "  a node that broke may keep them; for a stolen node, give its label to --without-recipient"
            )?;
        }
        for w in self.warnings() {
            writeln!(s, "warning: {w}")?;
        }
        for n in self.notes() {
            writeln!(s, "note: {n}")?;
        }
        writeln!(s, "plan digest {}", self.digest)
    }
}
