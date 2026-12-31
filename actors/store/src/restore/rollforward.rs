//! The roll-forward of `store restore prepare` (ADR 0091): a copy of the audit log is checked, its records since the
//! archive are opened with the archive's `evidence` keys, and what each record takes away is collected: keys to revoke,
//! and KV secrets and passkeys to withhold. What was written or changed since is only listed, to the operator's terminal.
//!
//! The action table says what a restore does with a record (`roll_forward`), and this module has code for every action
//! that it marks `withdraws` or `list` ([`HANDLED`]). An action without it refuses the log, and so does a newer release:
//! a withdrawal that is not understood is not passed over.
//!
//! No refusal names a person, a path or a value. One names a tenant: the record whose evidence key the archive does not have, because
//! the operator needs it to choose another archive.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::anyhow;
use buffa::Message as _;
use buffa::MessageField;
use buffa_types::google::protobuf::Timestamp;
use serde_json::{Value, json};
use sluis_audit::{Emitter, PRODUCT};
use sluis_backup::Item;
use sluis_backup::datakey::DataKey;
use sluis_backup::envelope::{Address, EVIDENCE, envelope_header, open_envelope};
use sluis_backup::pair::is_label;
use sluis_kit::cli::{Refused, Usage};
use sluis_log::copy;
use sluis_log::entry::{self, Entry, Opened, RecordEntry, SEAL_KIND, seal_id};
use sluis_log::note::{self, LogKey};
use sluis_proto::sluis::key::v2alpha1::KeyRevocation;
use sluis_store::kvid::{PATH_LABEL, hashed, secret_id};
use sluis_store::revocation::thumbprint_label;

use super::input::{Added, LogHead};
use super::prepare::DataKeys;
use super::prepared::{KV_SECRET_KIND, KV_VERSION_KIND, PASSKEY_KIND, REVOCATION_KIND};

/// The kind of a log that the writer writes.
const LOG_KIND: &str = "audit";
/// Records from this long before the archive on are read: a withdrawal is redone twice sooner than not at all.
const BEFORE_MS: i64 = 60_000;
/// The purpose of the data keys that the records are sealed under, and of the one that names a KV secret's item.
const EVIDENCE_PURPOSE: &str = "evidence";
pub(super) const MAC_PURPOSE: &str = "mac";
/// The target kinds of a revocation that a declaration writes: a key by its id, and a node by the label of its pair.
const KID: &str = "kid";
pub(super) const RECIPIENT: &str = "recipient";
/// The action that removes a passkey (ADR 0106).
const PASSKEY_REMOVE: &str = "person.passkey_remove";

/// The copies of the audit log and the keys that their checkpoints are signed with. The origin of a log is the name of
/// its key.
pub struct Logs {
    /// The folder of each copy of one log, named by the log's id.
    pub dirs: Vec<PathBuf>,
    pub keys: Vec<LogKey>,
}

/// What a record of an action is to the restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    Revoke,
    Delete,
    Destroy,
    Write,
    Settings,
    Undelete,
    StoreKey,
    Retire,
    Certificate,
    SignIn,
    Passkey,
    PasskeyRemove,
}

/// Every action that the table marks `withdraws` or `list`, with that word.
const HANDLED: [(&str, &str, Act); 12] = [
    ("key.revoke", "withdraws", Act::Revoke),
    (PASSKEY_REMOVE, "withdraws", Act::PasskeyRemove),
    ("kv.delete", "withdraws", Act::Delete),
    ("kv.destroy", "withdraws", Act::Destroy),
    ("kv.write", "list", Act::Write),
    ("kv.metadata.write", "list", Act::Settings),
    ("kv.undelete", "list", Act::Undelete),
    ("key.store_key.rotate", "list", Act::StoreKey),
    ("key.data_key.retire", "list", Act::Retire),
    ("key.certificate.install", "list", Act::Certificate),
    ("session.signin", "list", Act::SignIn),
    ("session.passkey_register", "list", Act::Passkey),
];

fn refused(why: impl Into<String>) -> anyhow::Error {
    Refused(why.into()).into()
}

/// What the action is to the restore; `None` for one that a restore does nothing about.
fn action(name: &str) -> anyhow::Result<Option<Act>> {
    let Some(word) = Emitter::roll_forward(name) else {
        return Err(refused(format!(
            "the log holds the action {name:?}, which this release does not know"
        )));
    };
    if word == "none" {
        return Ok(None);
    }
    HANDLED
        .iter()
        .find(|(n, w, _)| *n == name && *w == word)
        .map(|(_, _, act)| Some(*act))
        .ok_or_else(|| {
            refused(format!(
                "a restore is to act on the action {name:?}, and this release has no code for it"
            ))
        })
}

/// What one record says, in the words of its members.
#[derive(Debug, PartialEq, Eq)]
enum Effect {
    /// What is revoked: the target kind of its item, and the target.
    Revoke {
        targets: Vec<(&'static str, String)>,
        reason: String,
    },
    Secret {
        store: String,
        path: String,
    },
    /// The id of a passkey's item.
    PasskeyGone(String),
    StoreKey(String),
    /// A rotated data key that is no KV store's: its words, without the tenant, which is the record's, and the new generation.
    DataKey(String, u64),
    /// A generation of a data key that was retired: the words of the key without the tenant, the generation, and whether it was
    /// retired as compromised.
    Retired(String, u64, bool),
    Certificate(String),
    Counted,
    Nothing,
}

/// Reads what an action needs of a record's members.
fn effect(act: Act, success: bool, members: &Value) -> anyhow::Result<Effect> {
    let text = |name: &str| members.get(name).and_then(Value::as_str);
    let incomplete = || refused("a record of the log does not say what its action needs");
    Ok(match act {
        Act::Revoke => {
            let mut targets = Vec::new();
            // What is revoked, and what a delivery that stopped has still to revoke. The recipients are every one that was named; a
            // record of a declaration that names none, or of an earlier release, has no such member.
            for (name, kind) in [
                ("written", KID),
                ("already", KID),
                ("pending", KID),
                ("recipients", RECIPIENT),
            ] {
                let of = match members.get(name) {
                    None if kind == RECIPIENT => continue,
                    of => of.and_then(Value::as_array).ok_or_else(incomplete)?,
                };
                for target in of {
                    targets.push((kind, target.as_str().ok_or_else(incomplete)?.to_owned()));
                }
            }
            Effect::Revoke {
                targets,
                reason: text("reason").ok_or_else(incomplete)?.to_owned(),
            }
        }
        // A call that failed counts too: a write whose outcome was open may have been made. A call whose names are not
        // those of a secret has no member of them, and changed nothing.
        Act::Delete | Act::Destroy | Act::Write | Act::Settings | Act::Undelete => {
            match (text("kv_store"), text("path")) {
                (Some(store), Some(path)) => Effect::Secret {
                    store: store.to_owned(),
                    path: path.to_owned(),
                },
                _ if success => return Err(incomplete()),
                _ => Effect::Nothing,
            }
        }
        // The record names the key by one of three members: a KV store, a key of a program, or the purpose of a key.
        Act::StoreKey if success => {
            let of = match (text("kv_store"), text("program_key"), text("purpose")) {
                (Some(store), ..) => return Ok(Effect::StoreKey(store.to_owned())),
                (None, Some(program), _) => format!("program key {program}"),
                (None, None, Some(purpose)) => format!("purpose {purpose}"),
                (None, None, None) => return Err(incomplete()),
            };
            let generation = members.get("generation").and_then(Value::as_u64);
            Effect::DataKey(of, generation.ok_or_else(incomplete)?)
        }
        Act::Retire if success => {
            let of = match (text("kv_store"), text("program_key"), text("purpose")) {
                (Some(store), ..) => format!("KV store {store}"),
                (None, Some(program), _) => format!("program key {program}"),
                (None, None, Some(purpose)) => format!("purpose {purpose}"),
                (None, None, None) => return Err(incomplete()),
            };
            let generation = members.get("generation").and_then(Value::as_u64);
            let compromised = members.get("compromised").and_then(Value::as_bool);
            Effect::Retired(
                of,
                generation.ok_or_else(incomplete)?,
                compromised.ok_or_else(incomplete)?,
            )
        }
        Act::Certificate if success => Effect::Certificate(format!(
            "{} {}",
            text("purpose").ok_or_else(incomplete)?,
            text("key_id").ok_or_else(incomplete)?
        )),
        // The removal is recorded as a success before it is made. A refused one took nothing away, and one that was recorded
        // and then not made has the first record too.
        Act::PasskeyRemove if success => {
            Effect::PasskeyGone(text("passkey").ok_or_else(incomplete)?.to_owned())
        }
        Act::SignIn | Act::Passkey if success => Effect::Counted,
        Act::StoreKey
        | Act::Retire
        | Act::Certificate
        | Act::SignIn
        | Act::Passkey
        | Act::PasskeyRemove => Effect::Nothing,
    })
}

/// A checked log, as it is shown.
#[derive(Debug)]
struct Checked {
    head: LogHead,
    /// When the writer filed the newest record of the copy, in milliseconds.
    newest_ms: Option<i64>,
}

/// What `prepare` found in the log, for the operator to read. It holds paths and key ids: it is printed, never written
/// into the document.
#[derive(Debug, Default)]
pub struct Findings {
    logs: Vec<Checked>,
    /// The keys and the nodes to revoke: the time and the reason of the first record, by the target kind and the target.
    revoked: BTreeMap<(&'static str, String), (i64, String)>,
    /// The secrets that were deleted or destroyed, as `store/path`, and how many items of the archive that withholds.
    withheld: BTreeMap<(String, String), (bool, u64)>,
    /// The passkeys that were removed, as the tenant and the id of the item, and whether the archive has it.
    removed: BTreeMap<(String, String), bool>,
    written: BTreeSet<String>,
    settings: BTreeSet<String>,
    undeleted: BTreeSet<String>,
    store_keys: BTreeSet<String>,
    /// The other data keys that were rotated, each with its tenant when it has one.
    /// By the words of the key: the newest generation that the log says.
    data_keys: BTreeMap<String, u64>,
    /// The generations of data keys that were retired, by the words of the key and the number, and whether it was as compromised. An
    /// archive from before the retirement brings them back.
    retired: BTreeMap<(String, u64), bool>,
    certificates: BTreeSet<String>,
    sign_ins: u64,
    passkeys: u64,
    /// The records of tenants that the archive has no evidence key of, by tenant.
    unopened: BTreeMap<String, u64>,
    /// Those of them whose class and activity are of an action that withdraws, by tenant: they were not applied.
    possible_withdrawals: BTreeMap<String, u64>,
}

/// What a restore is to take from the log: the items to add and the addresses to withhold.
#[derive(Debug)]
pub(super) struct Forward {
    pub add: Vec<Added>,
    pub withhold: Vec<String>,
    pub logs: Vec<LogHead>,
    pub findings: Findings,
}

/// The id of the log: the name of the folder that holds its copy.
fn log_id(dir: &Path) -> anyhow::Result<String> {
    let dir = dir
        .canonicalize()
        .map_err(|e| Usage(format!("--log: the folder cannot be read ({})", e.kind())))?;
    dir.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| Usage("--log: the folder has no name, which is the log's id".into()).into())
}

/// Checks one copy and gives its records from `from_ms` on.
fn read_log(
    dir: &Path,
    keys: &[LogKey],
    from_ms: i64,
) -> anyhow::Result<(Checked, Vec<RecordEntry>)> {
    for key in keys {
        let mut records = Vec::new();
        let (mut newest_ms, mut bad) = (None, false);
        let head = copy::check(dir, key, key.name(), |bytes| {
            match entry::parse_entry(bytes) {
                Ok(Entry::Record(r)) => {
                    newest_ms = newest_ms.max(Some(r.recorded_ms));
                    if r.time_ms >= from_ms {
                        records.push(r);
                    }
                }
                Ok(Entry::Seal) => {}
                Err(_) => bad = true,
            }
        });
        let head = match head {
            Ok(head) => head,
            Err(copy::Error::Checkpoint(note::Error::Signature)) => continue,
            Err(e @ copy::Error::Read(_)) => {
                return Err(Usage(format!("--log: {e}")).into());
            }
            Err(e) => return Err(refused(format!("the copy of the log does not verify: {e}"))),
        };
        if bad {
            return Err(refused(
                "the copy of the log holds an entry that the writer does not make",
            ));
        }
        let head = LogHead {
            origin: head.origin,
            size: head.size,
            root: head.root.iter().map(|b| format!("{b:02x}")).collect(),
        };
        return Ok((Checked { head, newest_ms }, records));
    }
    Err(refused(
        "the newest checkpoint of a copy of the log is signed by no key of --log-key",
    ))
}

/// The version of a release, which may be written with a `v`.
fn version(release: &str) -> Option<semver::Version> {
    semver::Version::parse(release.strip_prefix('v').unwrap_or(release)).ok()
}

/// Why the log is refused when a record of a tenant that the archive has is sealed under a key that it does not have, and the way out.
fn key_missing(tenant: &str, generation: u32, newest: Option<u32>) -> String {
    let of = match tenant {
        "-" => "no tenant".to_owned(),
        tenant => format!("the tenant {}", shown(tenant)),
    };
    let has = newest.map_or_else(
        || "the archive has no generation of it".to_owned(),
        |n| format!("the newest generation that the archive has is {n}"),
    );
    let why = format!(
        "a record of the log is sealed under generation {generation} of the data key of the purpose {EVIDENCE_PURPOSE} of \
         {of}, which the archive does not have: {has}"
    );
    match newest {
        Some(n) if generation > n => format!(
            "{why}. The key was rotated after the archive was made: use an archive taken after the rotation"
        ),
        _ => why,
    }
}

/// The reading of the records, one at a time.
struct Records<'a> {
    boundary: &'a str,
    archive_sha384: &'a str,
    release: semver::Version,
    keys: &'a DataKeys<'a>,
    /// The addresses of the archive's passkeys.
    passkeys: &'a BTreeSet<&'a str>,
    /// The evidence keys that were opened, by tenant and generation; `None` for one that the archive does not have.
    opened: BTreeMap<(String, u32), Option<DataKey>>,
    /// The records that were read, by id: two copies of one log hold them twice.
    seen: BTreeSet<String>,
    /// A record says that the archive was made.
    covered: bool,
    findings: Findings,
}

impl Records<'_> {
    fn take(&mut self, log: &str, e: &RecordEntry) -> anyhow::Result<()> {
        if !self.seen.insert(e.uid.clone()) {
            return Ok(());
        }
        let tenant = if e.tenant.is_empty() { "-" } else { &e.tenant };
        let does_not_open = || {
            refused(
                "a record of the log does not open with its data key: each --log is the folder of one log, named by the \
                 log's id",
            )
        };
        let header = envelope_header(&e.sealed).map_err(|_| does_not_open())?;
        if header.purpose != EVIDENCE {
            return Err(does_not_open());
        }
        let generation = header.generation;
        let key = match self.opened.entry((tenant.to_owned(), generation)) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => v.insert(self.keys.open(
                tenant,
                EVIDENCE_PURPOSE,
                &generation.to_string(),
            )?),
        };
        let Some(key) = key else {
            // A tenant that was first seen after the archive has no key there. A record with no tenant, or of a tenant
            // that the archive knows, is one that a withdrawal could be in.
            if tenant == "-" || self.keys.has(tenant, EVIDENCE_PURPOSE) {
                let newest = self
                    .keys
                    .generations(tenant, EVIDENCE_PURPOSE)
                    .filter_map(|g| g.parse::<u32>().ok())
                    .max();
                return Err(refused(key_missing(tenant, generation, newest)));
            }
            *self.findings.unopened.entry(tenant.to_owned()).or_insert(0) += 1;
            // The removal of a passkey shares its class and activity with every refresh of a token. It takes nothing away from
            // an archive that has no passkey of the tenant, so it is not a possible one there.
            let prefix = format!("{}/{tenant}/{PASSKEY_KIND}/", self.boundary);
            let except: &[&str] = if self.passkeys.iter().any(|a| a.starts_with(&prefix)) {
                &[]
            } else {
                &[PASSKEY_REMOVE]
            };
            if Emitter::may_withdraw(e.class_uid, e.activity_id, except) {
                let of = &mut self.findings.possible_withdrawals;
                *of.entry(tenant.to_owned()).or_insert(0) += 1;
            }
            return Ok(());
        };
        let id = seal_id(PRODUCT, LOG_KIND, log, &e.uid);
        let address = Address {
            boundary: self.boundary,
            tenant,
            kind: SEAL_KIND,
            id: &id,
        };
        let text =
            open_envelope(key, &e.sealed, EVIDENCE, &address).map_err(|_| does_not_open())?;
        Opened::parse(&text)
            .and_then(|r| r.check(e, self.boundary))
            .map_err(|_| refused("a record of the log disagrees with its entry"))?;
        let record: Value =
            serde_json::from_slice(&text).map_err(|_| refused("a record of the log is not one"))?;
        self.apply(e, &record)
    }

    /// Takes what an opened record says.
    fn apply(&mut self, e: &RecordEntry, record: &Value) -> anyhow::Result<()> {
        let metadata = &record["metadata"];
        let release = metadata["product"]["version"].as_str().and_then(version);
        let Some(release) = release.filter(|_| metadata["product"]["name"] == PRODUCT) else {
            return Err(refused(
                "the log holds a record of another product, or one that names no release",
            ));
        };
        if release > self.release {
            return Err(refused(format!(
                "the log holds a record of the release {release}, which is newer than this program ({}): run the \
                 store program of the release that the node ran, or a later one",
                self.release
            )));
        }
        let name = metadata["event_code"]
            .as_str()
            .ok_or_else(|| refused("a record of the log names no action"))?;
        let success = e.status_id == 1;
        let members = &record["unmapped"][PRODUCT];
        if name == "backup.completed" && success && members["sha384"] == self.archive_sha384 {
            self.covered = true;
        }
        let Some(act) = action(name)? else {
            return Ok(());
        };
        let f = &mut self.findings;
        match effect(act, success, members)? {
            Effect::Revoke { targets, reason } => {
                for target in targets {
                    let first = f
                        .revoked
                        .entry(target)
                        .or_insert((e.time_ms, reason.clone()));
                    if e.time_ms < first.0 {
                        *first = (e.time_ms, reason.clone());
                    }
                }
            }
            Effect::Secret { store, path } => match act {
                Act::Delete | Act::Destroy => {
                    f.withheld.entry((store, path)).or_default().0 |= act == Act::Destroy;
                }
                Act::Write => {
                    f.written.insert(format!("{store}/{path}"));
                }
                Act::Settings => {
                    f.settings.insert(format!("{store}/{path}"));
                }
                _ => {
                    f.undeleted.insert(format!("{store}/{path}"));
                }
            },
            Effect::PasskeyGone(id) => {
                let address = format!("{}/{}/{PASSKEY_KIND}/{id}", self.boundary, e.tenant);
                let held = self.passkeys.contains(address.as_str());
                f.removed.insert((e.tenant.clone(), id), held);
            }
            Effect::StoreKey(store) => {
                f.store_keys.insert(store);
            }
            Effect::DataKey(of, generation) => {
                let of = match e.tenant.as_str() {
                    "" | "-" => of,
                    tenant => format!("{of} of tenant {tenant}"),
                };
                let newest = f.data_keys.entry(of).or_default();
                *newest = (*newest).max(generation);
            }
            Effect::Retired(of, generation, compromised) => {
                let of = match e.tenant.as_str() {
                    "" | "-" => of,
                    tenant => format!("{of} of tenant {tenant}"),
                };
                *f.retired.entry((of, generation)).or_default() |= compromised;
            }
            Effect::Certificate(of) => {
                f.certificates.insert(of);
            }
            Effect::Counted if act == Act::SignIn => f.sign_ins += 1,
            Effect::Counted => f.passkeys += 1,
            Effect::Nothing => {}
        }
        Ok(())
    }
}

/// The revocation of a key or of a node, as `key@` writes it.
fn revocation(
    boundary: &str,
    (kind, target): (&str, &str),
    reason: &str,
    at_ms: i64,
) -> anyhow::Result<Added> {
    let label = if kind == RECIPIENT {
        is_label(target)
            .then(|| target.to_owned())
            .ok_or_else(|| refused("a revocation of the log names a node that is no pair's label"))
    } else {
        thumbprint_label(target).ok_or_else(|| {
            refused("a revocation of the log names a key id that is not a thumbprint")
        })
    }?;
    let value = KeyRevocation {
        target_kind: kind.to_owned(),
        target: target.to_owned(),
        reason_code: reason.to_owned(),
        revoked_at: MessageField::some(Timestamp {
            seconds: at_ms.div_euclid(1000),
            nanos: i32::try_from(at_ms.rem_euclid(1000) * 1_000_000).unwrap_or(0),
            ..Timestamp::default()
        }),
        ..KeyRevocation::default()
    }
    .encode_to_vec();
    Ok(Added::new(
        format!("{boundary}/-/{REVOCATION_KIND}/{kind}/{label}"),
        &value,
        &[("by_target", format!("{kind}/{target}").as_bytes())],
    ))
}

/// The addresses of the archive that hold a secret of `deleted`: the secret and every version of it. A deleted or
/// destroyed secret is withheld whole, because the board does not edit its sealed table.
fn withheld(
    keys: &DataKeys<'_>,
    kv: &[&Item],
    deleted: &mut BTreeMap<(String, String), (bool, u64)>,
) -> anyhow::Result<Vec<String>> {
    let mut out = BTreeSet::new();
    if deleted.is_empty() || kv.is_empty() {
        return Ok(Vec::new());
    }
    let mut macs = Vec::new();
    for generation in keys.generations("-", MAC_PURPOSE) {
        match keys.open("-", MAC_PURPOSE, generation) {
            Ok(key) => macs.extend(key),
            // The target gets no such key, so nothing that it names is found there.
            Err(_) if !keys.has_item("-", MAC_PURPOSE, generation) => {}
            Err(e) => return Err(e),
        }
    }
    if macs.is_empty() {
        return Err(refused(
            "the archive has KV secrets and no key that names them, so what was deleted cannot be found",
        ));
    }
    for ((store, path), (_, items)) in deleted {
        for mac in &macs {
            let tag = mac
                .mac(PATH_LABEL, &hashed(store, path))
                .map_err(|_| anyhow!("the hash of a path cannot be made"))?;
            let id = secret_id(store, &tag);
            for item in kv {
                let mut parts = item.address.splitn(4, '/').skip(2);
                let (kind, held) = (parts.next(), parts.next().unwrap_or_default());
                let of_it = match kind {
                    Some(KV_SECRET_KIND) => held == id,
                    Some(KV_VERSION_KIND) => held.rsplit_once('.').is_some_and(|(s, _)| s == id),
                    _ => false,
                };
                if of_it && out.insert(item.address.clone()) {
                    *items += 1;
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// What the archive is and what of it the roll-forward needs.
pub(super) struct Of<'a> {
    pub boundary: &'a str,
    pub archive_sha384: &'a str,
    pub created_ms: i64,
    /// The release that restores.
    pub release: &'a str,
    pub keys: &'a DataKeys<'a>,
    /// The KV items of the archive.
    pub kv: &'a [&'a Item],
    /// The addresses of the archive's passkeys.
    pub passkeys: BTreeSet<&'a str>,
}

/// Checks the copies of the log and reads what was withdrawn after the archive.
pub(super) fn forward(logs: &Logs, of: &Of<'_>) -> anyhow::Result<Forward> {
    let mut records = Records {
        boundary: of.boundary,
        archive_sha384: of.archive_sha384,
        release: version(of.release).ok_or_else(|| anyhow!("this release has no version"))?,
        keys: of.keys,
        passkeys: &of.passkeys,
        opened: BTreeMap::new(),
        seen: BTreeSet::new(),
        covered: false,
        findings: Findings::default(),
    };
    for dir in &logs.dirs {
        let id = log_id(dir)?;
        let (checked, entries) = read_log(dir, &logs.keys, of.created_ms - BEFORE_MS)?;
        for e in &entries {
            records.take(&id, e)?;
        }
        records.findings.logs.push(checked);
    }
    if !records.covered {
        return Err(refused(
            "the log holds no backup.completed with the archive's SHA-384: it does not cover the archive",
        ));
    }
    let mut findings = records.findings;
    let mut add = Vec::new();
    for ((kind, target), (at_ms, reason)) in &findings.revoked {
        add.push(revocation(of.boundary, (*kind, target), reason, *at_ms)?);
    }
    let mut withhold = withheld(of.keys, of.kv, &mut findings.withheld)?;
    // A passkey that was added and removed after the archive is not in it, and `plan` refuses to withhold what is not there.
    for ((tenant, id), held) in &findings.removed {
        if *held {
            withhold.push(format!("{}/{tenant}/{PASSKEY_KIND}/{id}", of.boundary));
        }
    }
    withhold.sort();
    let mut heads: Vec<LogHead> = findings.logs.iter().map(|c| c.head.clone()).collect();
    heads.sort_by(|a, b| (&a.origin, a.size, &a.root).cmp(&(&b.origin, b.size, &b.root)));
    Ok(Forward {
        add,
        withhold,
        logs: heads,
        findings,
    })
}

/// A string of a record, fit for a terminal.
fn shown(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn time(ms: Option<i64>) -> String {
    ms.and_then(|ms| {
        serde_json::to_value(Timestamp {
            seconds: ms.div_euclid(1000),
            ..Timestamp::default()
        })
        .ok()
    })
    .and_then(|v| v.as_str().map(str::to_owned))
    .unwrap_or_else(|| "none".into())
}

impl Findings {
    /// The secrets that were deleted or destroyed, as `(store/path, how, items of the archive)`.
    fn gone(&self) -> impl Iterator<Item = (String, &'static str, u64)> {
        self.withheld
            .iter()
            .map(|((store, path), (destroyed, items))| {
                let how = if *destroyed { "destroyed" } else { "deleted" };
                (format!("{store}/{path}"), how, *items)
            })
    }

    /// The targets to revoke of one kind, each with its reason.
    pub(super) fn revoked_of(&self, kind: &'static str) -> impl Iterator<Item = (&str, &str)> {
        self.revoked
            .iter()
            .filter(move |((k, _), _)| *k == kind)
            .map(|((_, target), (_, reason))| (target.as_str(), reason.as_str()))
    }

    /// The lists, for the operator.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        let _ = self.write_text(&mut s);
        s
    }

    fn write_text(&self, s: &mut String) -> std::fmt::Result {
        for log in &self.logs {
            writeln!(
                s,
                "log {}: a checkpoint of {} entries, the newest record filed at {}; what was recorded later is not known",
                shown(&log.head.origin),
                log.head.size,
                time(log.newest_ms)
            )?;
        }
        for (title, kind) in [
            ("keys to revoke", KID),
            ("nodes to withdraw, by the label of their pair", RECIPIENT),
        ] {
            writeln!(s, "{title}: {}", self.revoked_of(kind).count())?;
            for (target, reason) in self.revoked_of(kind) {
                writeln!(s, "  {} ({})", shown(target), shown(reason))?;
            }
        }
        writeln!(
            s,
            "secrets withheld, to write again: {}",
            self.withheld.len()
        )?;
        for (secret, how, items) in self.gone() {
            let held = if items == 0 {
                ", not in the archive"
            } else {
                ""
            };
            writeln!(s, "  {} ({how}{held})", shown(&secret))?;
        }
        writeln!(
            s,
            "passkeys withheld, which an operator removed: {}",
            self.removed.len()
        )?;
        for ((tenant, id), held) in &self.removed {
            let held = if *held { "" } else { " (not in the archive)" };
            writeln!(s, "  {}/{}{held}", shown(tenant), shown(id))?;
        }
        for (title, of) in [
            (
                "secrets written since, whose new value is not restored: write or rotate them",
                &self.written,
            ),
            ("secrets whose settings changed", &self.settings),
            (
                "secrets that were undeleted, which is not done again",
                &self.undeleted,
            ),
            ("KV stores whose data key was rotated", &self.store_keys),
            ("certificates installed", &self.certificates),
        ] {
            writeln!(s, "{title}: {}", of.len())?;
            for line in of {
                writeln!(s, "  {}", shown(line))?;
            }
        }
        writeln!(
            s,
            "other data keys that were rotated: {}",
            self.data_keys.len()
        )?;
        for (of, generation) in &self.data_keys {
            writeln!(s, "  {}, generation {generation}", shown(of))?;
        }
        writeln!(
            s,
            "data key generations that were retired, which an older archive brings back: retire them again, after their values are moved: {}",
            self.retired.len()
        )?;
        if !self.retired.is_empty() {
            writeln!(
                s,
                "  first move the values again until a run moves nothing (sluis kv rewrap, sluis persons rewrap, the program itself), and only then retire: the archive can hold values under the old generation, and its times can let key@ ask for no wait\n  where the archive has no higher generation: name one above the retired one in least_generations, rotate, move the values, wait again, move them once more, then retire"
            )?;
        }
        for ((of, generation), compromised) in &self.retired {
            let how = if *compromised { " (compromised)" } else { "" };
            writeln!(s, "  {}, generation {generation}{how}", shown(of))?;
        }
        writeln!(s, "sign-ins since: {}", self.sign_ins)?;
        writeln!(s, "passkeys added since: {}", self.passkeys)?;
        for (tenant, n) in &self.unopened {
            writeln!(
                s,
                "records not opened, of the tenant {} that the archive has no key of: {n}",
                shown(tenant)
            )?;
        }
        for (tenant, n) in &self.possible_withdrawals {
            writeln!(
                s,
                "of those of the tenant {}, {n} may be deletions or revocations that were NOT applied: compare the secrets and the passkeys with that tenant before users are let in",
                shown(tenant)
            )?;
        }
        Ok(())
    }

    /// The lists as one JSON object.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let logs: Vec<Value> = self
            .logs
            .iter()
            .map(|l| {
                json!({ "origin": l.head.origin, "size": l.head.size, "newest_record": time(l.newest_ms) })
            })
            .collect();
        let revoked: Vec<Value> = self
            .revoked_of(KID)
            .map(|(kid, reason)| json!({ "kid": kid, "reason": reason }))
            .collect();
        let nodes: Vec<Value> = self
            .revoked_of(RECIPIENT)
            .map(|(label, reason)| json!({ "recipient": label, "reason": reason }))
            .collect();
        let gone: Vec<Value> = self
            .gone()
            .map(|(secret, how, items)| json!({ "secret": secret, "how": how, "items": items }))
            .collect();
        let removed: Vec<Value> = self
            .removed
            .iter()
            .map(|((tenant, id), held)| json!({ "tenant": tenant, "passkey": id, "items": u64::from(*held) }))
            .collect();
        let data_keys: Vec<Value> = self
            .data_keys
            .iter()
            .map(|(of, generation)| json!({ "key": of, "generation": generation }))
            .collect();
        let retired: Vec<Value> = self
            .retired
            .iter()
            .map(|((of, generation), compromised)| json!({ "key": of, "generation": generation, "compromised": compromised }))
            .collect();
        json!({
            "logs": logs, "revoked": revoked, "nodes_withdrawn": nodes, "withheld": gone, "passkeys_removed": removed, "written": self.written,
            "settings_changed": self.settings, "undeleted": self.undeleted, "store_keys_rotated": self.store_keys, "data_keys_rotated": data_keys,
            "data_key_generations_retired": retired,
            "certificates_installed": self.certificates, "sign_ins": self.sign_ins, "passkeys": self.passkeys,
            "unopened": self.unopened, "possible_withdrawals": self.possible_withdrawals,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure

    use super::*;

    /// One example record for each action of the table, as the generator of the table makes them.
    const VECTORS: &str = include_str!("../../../../kits/conformance/audit/action-vectors.json");

    /// Every action of the table is either left alone or has code here, under the word the table has; and the code reads
    /// the members of the record that the table's example has.
    ///
    /// verifies: REQ-BACKUP-085
    #[test]
    fn every_action_that_a_restore_acts_on_has_code() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        let mut found = BTreeSet::new();
        for case in vectors["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let Some(act) = action(name).unwrap_or_else(|e| panic!("{name}: {e}")) else {
                assert_eq!(Emitter::roll_forward(name), Some("none"), "{name}");
                continue;
            };
            found.insert(name.to_owned());
            let record: Value = serde_json::from_str(case["expected"].as_str().unwrap()).unwrap();
            let read = effect(act, true, &record["unmapped"][PRODUCT])
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_ne!(read, Effect::Nothing, "{name}");
        }
        let handled: BTreeSet<String> = HANDLED.iter().map(|(n, ..)| (*n).to_owned()).collect();
        assert_eq!(found, handled);
    }

    /// A rotation of a key that is no KV store's is read too: a log that holds one is not refused.
    ///
    /// verifies: REQ-BACKUP-085
    #[test]
    fn a_rotation_of_every_kind_of_data_key_is_read() {
        for (members, want) in [
            (json!({"kv_store": "dev"}), Effect::StoreKey("dev".into())),
            (
                json!({"program_key": "photos.root", "generation": 2}),
                Effect::DataKey("program key photos.root".into(), 2),
            ),
            (
                json!({"purpose": "chain", "generation": 3}),
                Effect::DataKey("purpose chain".into(), 3),
            ),
        ] {
            assert_eq!(effect(Act::StoreKey, true, &members).unwrap(), want);
        }
        assert!(effect(Act::StoreKey, true, &json!({"generation": 2})).is_err());
        assert!(effect(Act::StoreKey, true, &json!({"purpose": "chain"})).is_err());
    }

    /// A retirement of a generation is read with the words of its key, and one that does not say what it took refuses the log.
    ///
    /// verifies: REQ-BACKUP-085
    #[test]
    fn a_retirement_of_every_kind_of_data_key_is_read() {
        for (mut members, want) in [
            (
                json!({"kv_store": "dev", "purpose": "secret"}),
                "KV store dev",
            ),
            (
                json!({"program_key": "photos.root", "purpose": "program"}),
                "program key photos.root",
            ),
            (json!({"purpose": "cookie"}), "purpose cookie"),
        ] {
            members["generation"] = json!(2);
            members["compromised"] = json!(false);
            assert_eq!(
                effect(Act::Retire, true, &members).unwrap(),
                Effect::Retired(want.into(), 2, false)
            );
        }
        assert!(effect(Act::Retire, true, &json!({"purpose": "cookie"})).is_err());
    }

    #[test]
    fn an_action_that_the_table_lacks_is_refused() {
        let e = action("kv.purge").unwrap_err();
        assert!(e.to_string().contains("does not know"), "{e}");
    }
}
