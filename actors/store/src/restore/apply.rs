//! `store restore apply`: the archive written into the empty target under the digest of its plan, read back, and only then
//! the store opened (ADR 0089).
//!
//! The order is: the plan again, with every refusal of a plan (that the store would take every item is one of them); the
//! digest the operator gives; that the durable driver serves `Restore`; the audit fact `restore.started`; `MaintenanceMode` as
//! `restoring`; the items in batches of one class, in [`sluis_backup::sluis::RESTORE_ORDER`]; the read-back of
//! everything both stores hold; `restore.completed`; `MaintenanceMode` as `open`. Nothing before `restore.started` writes.
//!
//! **Time.** The plan digest holds no clock, so an item may expire between the plan and the apply, and between a stop and
//! a resume. `EXPIRED` is taken for an item whose expiry has passed and for no other. In the read-back an item of the
//! archive may be absent only when its expiry has passed at a time taken after the read; one that the store does hold is
//! compared whatever its expiry says.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use atoom_blocks_state::atoom::common::v1alpha1::IndexEntry;
use atoom_blocks_state::atoom::state::v1alpha1::{
    Address, Item as StateItem, Operation, RestoreOutcome, RestoreRequest, StateServiceClient,
    StateServiceExt as _, Verb, WriteRequest,
};
use atoom_blocks_state::{Options, StartError, start};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::Router;
use connectrpc::error::ErrorCode;
use serde_json::{Map, Value, json};
use sluis_audit::{Action, Emitter, Entity, Event, Status};
use sluis_backup::sluis::class;
use sluis_backup::{File, Index, Item};
use sluis_kit::Client;
use sluis_kit::cli::Refused;
use sluis_proto::atoom::store::v1alpha1::DriverItem;
use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};

use super::plan::{self, Plan, Request, Withdrawals, by_kind};
use super::target::{self, Target};
use crate::{maintenance, messages, owner};

/// The most items of one batch: the state block's bound.
pub const BATCH_ITEMS: usize = 64;
/// The most bytes of the items of one batch, but for an item that is larger alone.
pub const BATCH_BYTES: usize = 1 << 20;
/// How long the audit transport may take to say that a fact is durable.
const AUDIT_WAIT: Duration = Duration::from_secs(10);
/// The random bytes of a mark: eight characters of base64url.
const MARK_BYTES: usize = 6;

const STARTED: &str = "restore.started";
const COMPLETED: &str = "restore.completed";
const FAILED: &str = "restore.failed";
/// OCSF class 3004, Entity Management, and its activity 99, Other.
const ENTITY_MANAGEMENT: u32 = 3004;
const ACTIVITY_OTHER: u32 = 99;

const NO_RESTORE: &str = "the durable driver serves no Restore: start it with --allow-restore for the time of the restore";

/// What [`apply`] needs beside what a plan needs.
pub struct Apply<'a> {
    /// The plan digest that the operator read and gives.
    pub plan_digest: &'a str,
    /// The block of the command with the rules of an apply ([`target::apply_options`]). It is started only after every
    /// refusal.
    pub block: Options,
    /// The audit emitter of `store`.
    pub audit: &'a Emitter,
    /// The clock that expiries are compared with while the restore runs.
    pub clock: &'a dyn Fn() -> SystemTime,
}

/// What became of one kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub kind: String,
    /// Items of the archive.
    pub items: u64,
    /// Written by this run.
    pub written: u64,
    /// The store held exactly this item.
    pub same: u64,
    /// Past their expiry when they were to be written.
    pub expired: u64,
    /// Items the store holds after the restore.
    pub read_back: u64,
    /// Of what was read back, which equals what had to be there.
    pub sha384: String,
}

/// A restore that finished.
#[derive(Clone, Debug)]
pub struct Report {
    pub archive: String,
    pub sha384: String,
    pub boundary: String,
    pub plan_digest: String,
    /// The restore continued one that had stopped.
    pub resumed: bool,
    /// Every backed-up kind, in the order of a restore.
    pub kinds: Vec<Row>,
    pub withdrawals: Withdrawals,
}

/// Why a restore that had begun stopped: the closed reason of `restore.failed`, and what the operator is told.
struct Stop {
    reason: &'static str,
    error: anyhow::Error,
}

/// A finding: the store holds, or would hold, something else than the archive.
fn finding(reason: &'static str, what: impl std::fmt::Display) -> Stop {
    Stop {
        reason,
        error: Refused(format!(
            "{what}; the store stays in maintenance: first check that this is the right target, then wipe it and \
             restore again"
        ))
        .into(),
    }
}

/// Something that did not answer: the same command goes on where it stopped.
fn engine(what: impl std::fmt::Display) -> Stop {
    Stop {
        reason: "engine",
        error: anyhow!(
            "{what}; the store stays in maintenance: run the same command again to go on"
        ),
    }
}

/// Restores the archive of `request` into `target`.
///
/// # Errors
///
/// [`Refused`]: every refusal of [`plan::plan`]; another plan digest than the one given; a durable driver without
/// `Restore` (all of these before the first write); and, after it, an address that is taken, an item refused as expired
/// that is not, or a read-back that differs. [`sluis_kit::cli::Usage`] as a plan gives it. Any other error for a driver, a
/// source or an audit transport that did not answer.
pub async fn apply(
    target: &Target,
    request: &Request<'_>,
    apply: Apply<'_>,
) -> anyhow::Result<Report> {
    let (plan, mut items) = plan::read(target, request, true).await?;
    if plan.digest != apply.plan_digest {
        return Err(Refused(
            "the plan has another digest than --plan-digest gives: run `store restore plan` again and read it".into(),
        )
        .into());
    }
    if !target::serves_restore(&target.durable).await? {
        return Err(Refused(NO_RESTORE.into()).into());
    }
    let (mode, version) = mode_of(target, &plan).await?;

    let block = match Box::pin(start(apply.block)).await {
        Ok(block) => Arc::new(block),
        Err(e @ StartError::Store { .. }) => return Err(anyhow!("{e}")),
        Err(e) => return Err(Refused(format!("state block: {e}")).into()),
    };
    let router = Arc::clone(&block).register(Router::new());
    let socket = atoom_socket::in_process(router);
    let state = StateServiceClient::new(socket.transport(), socket.config());

    let planned: BTreeMap<&str, u64> = plan
        .kinds
        .iter()
        .filter(|r| r.to_write() > 0)
        .map(|r| (r.kind.as_str(), r.to_write()))
        .collect();
    let fact = |action, reason| fact(&plan, action, &planned, reason);
    if !said(apply.audit, fact(STARTED, "")).await {
        return Err(anyhow!(
            "the audit transport did not take restore.started: nothing was written"
        ));
    }

    items.sort_by(|a, b| order(a).cmp(&order(b)));
    let run = Run {
        target,
        plan: &plan,
        state: &state,
        clock: apply.clock,
        audit: apply.audit,
    };
    match Box::pin(run.run(&items, mode, version)).await {
        Ok(kinds) => Ok(Report {
            archive: plan.archive,
            sha384: plan.sha384,
            boundary: plan.boundary,
            plan_digest: plan.digest,
            resumed: plan.resume,
            kinds,
            withdrawals: plan.withdrawals,
        }),
        Err(stop) => {
            if !said(apply.audit, fact(FAILED, stop.reason)).await {
                tracing::error!(
                    action = FAILED,
                    reason = stop.reason,
                    "the audit fact was not taken"
                );
            }
            Err(stop.error)
        }
    }
}

/// The one form of a mark, which kv@ holds it to: [`MARK_BYTES`] bytes in base64url without padding.
fn mark_form(mark: &str) -> bool {
    mark.len() == MARK_BYTES.div_ceil(3) * 4
        && mark
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The `MaintenanceMode` item of this restore, with the version it has in the store: the one a stopped restore of this
/// plan left, mark and all, or a new one with version 0.
async fn mode_of(target: &Target, plan: &Plan) -> anyhow::Result<(MaintenanceMode, u64)> {
    let held = maintenance::stored(&target.durable, &target.boundary)
        .await
        .map_err(|why| anyhow!("the durable store did not give MaintenanceMode ({why})"))?;
    if let Some((value, version)) = held {
        let mode = MaintenanceMode::decode_from_slice(&value)
            .ok()
            .filter(|m| {
                m.state.as_known() == Some(MaintenanceState::MAINTENANCE_STATE_RESTORING)
                    && m.plan_digest == plan.digest
                    && mark_form(&m.mark)
            })
            .ok_or_else(|| {
                Refused(
                    "MaintenanceMode is not the item of a restore of this plan with its mark: first check that this is the \
                     right target, then wipe it"
                        .into(),
                )
            })?;
        return Ok((mode, version));
    }
    let mut raw = [0; MARK_BYTES];
    aws_lc_rs::rand::fill(&mut raw).map_err(|_| anyhow!("no random bytes for the mark"))?;
    Ok((
        MaintenanceMode {
            state: MaintenanceState::MAINTENANCE_STATE_RESTORING.into(),
            plan_digest: plan.digest.clone(),
            archive_sha384: plan.sha384.clone(),
            mark: URL_SAFE_NO_PAD.encode(raw),
            ..MaintenanceMode::default()
        },
        0,
    ))
}

/// The kind of an item of the archive.
fn kind_of(address: &str) -> &str {
    address.split('/').nth(2).unwrap_or_default()
}

/// The place of an item in the order of a restore.
fn order(item: &Item) -> (usize, &str, &str) {
    let kind = kind_of(&item.address);
    (plan::place(kind), kind, &item.address)
}

fn timestamp(text: &str) -> Option<Timestamp> {
    serde_json::from_value(Value::String(text.to_owned())).ok()
}

/// The one form of a time, so that what the store holds and what the archive says compare as times.
fn time_text(t: &Timestamp) -> Option<String> {
    serde_json::to_value(t)
        .ok()?
        .as_str()
        .map(std::borrow::ToOwned::to_owned)
}

/// The items of the next batch: of one class, at most [`BATCH_ITEMS`] and [`BATCH_BYTES`].
fn batches(items: &[Item]) -> Vec<&[Item]> {
    let size = |i: &Item| {
        i.address.len()
            + i.value.len()
            + i.indexes
                .iter()
                .map(|x| x.name.len() + x.value.len())
                .sum::<usize>()
    };
    let mut out = Vec::new();
    let (mut from, mut bytes) = (0, 0);
    for (at, item) in items.iter().enumerate() {
        let full = at - from == BATCH_ITEMS
            || bytes + size(item) > BATCH_BYTES
            || class(kind_of(&item.address)) != class(kind_of(&items[from].address));
        if at > from && full {
            out.push(&items[from..at]);
            (from, bytes) = (at, 0);
        }
        bytes += size(item);
    }
    if from < items.len() {
        out.push(&items[from..]);
    }
    out
}

/// The item as `Restore` takes it.
fn state_item(item: &Item) -> StateItem {
    let mut parts = item.address.splitn(4, '/').skip(1);
    let tenant = parts.next().unwrap_or_default();
    StateItem {
        address: Address {
            tenant: if tenant == "-" {
                String::new()
            } else {
                tenant.to_owned()
            },
            kind: parts.next().unwrap_or_default().to_owned(),
            id: parts.next().unwrap_or_default().to_owned(),
            ..Address::default()
        }
        .into(),
        version: item.version,
        value: item.value.clone(),
        expires_at: item.expires_at.as_deref().and_then(timestamp).into(),
        indexes: item
            .indexes
            .iter()
            .map(|i| IndexEntry {
                name: i.name.clone(),
                value: i.value.clone(),
                ..IndexEntry::default()
            })
            .collect(),
        ..StateItem::default()
    }
}

/// An item of a driver as an archive would hold it.
fn archived(item: &DriverItem) -> Item {
    Item {
        address: String::from_utf8_lossy(&item.key).into_owned(),
        version: item.version,
        value: item.value.clone(),
        expires_at: item.expires_at.as_option().and_then(time_text),
        indexes: item
            .indexes
            .iter()
            .map(|i| Index {
                name: i.name.clone(),
                value: i.value.clone(),
            })
            .collect(),
    }
}

fn since_epoch(t: SystemTime) -> Duration {
    t.duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Whether the expiry of `item` has passed at `now`.
fn expired(item: &Item, now: Duration) -> bool {
    item.expires_at
        .as_deref()
        .is_some_and(|t| plan::passed(t, now).unwrap_or(false))
}

struct Run<'a> {
    target: &'a Target,
    plan: &'a Plan,
    state: &'a StateServiceClient<sluis_kit::Transport>,
    clock: &'a dyn Fn() -> SystemTime,
    audit: &'a Emitter,
}

impl Run<'_> {
    async fn run(
        &self,
        items: &[Item],
        mode: MaintenanceMode,
        version: u64,
    ) -> Result<Vec<Row>, Stop> {
        // Before any other write: each store says whose it is. The plan has looked; another boundary that has taken a
        // store since then stops the restore here.
        let target = self.target;
        match owner::take(&target.durable, &target.temp, &target.boundary).await {
            Ok(()) => {}
            Err(owner::Fault::Refused(why)) => {
                return Err(Stop {
                    reason: "engine",
                    error: Refused(why).into(),
                });
            }
            Err(owner::Fault::Unanswered(why)) => {
                return Err(Stop {
                    reason: "engine",
                    error: anyhow!("{why}: run the same command again to go on"),
                });
            }
        }
        // Before any restored item: the mode survives a crash and keeps a half-restored store closed.
        let version = if version == 0 {
            self.write_mode(&mode, Verb::CREATE, 0).await?;
            self.mode_version().await?
        } else {
            version
        };
        let mut rows: BTreeMap<String, Row> = self
            .plan
            .kinds
            .iter()
            .map(|r| {
                let row = Row {
                    kind: r.kind.clone(),
                    items: r.to_write(),
                    ..Row::default()
                };
                (r.kind.clone(), row)
            })
            .collect();
        for batch in batches(items) {
            self.restore(batch, &mut rows).await?;
        }
        self.read_back(items, &mut rows).await?;
        // The fact before the write that opens the store: a store is not opened that the audit log does not know of.
        let counts: BTreeMap<&str, u64> = rows
            .values()
            .filter(|r| r.read_back > 0)
            .map(|r| (r.kind.as_str(), r.read_back))
            .collect();
        if !said(self.audit, fact(self.plan, COMPLETED, &counts, "")).await {
            return Err(Stop {
                reason: "audit",
                error: anyhow!(
                    "the audit transport did not take restore.completed; the store stays in maintenance: run the same command again"
                ),
            });
        }
        let open = MaintenanceMode {
            state: MaintenanceState::MAINTENANCE_STATE_OPEN.into(),
            ..mode
        };
        self.write_mode(&open, Verb::UPDATE, version).await?;
        let mut rows: Vec<Row> = rows.into_values().collect();
        rows.sort_by(|a, b| (plan::place(&a.kind), &a.kind).cmp(&(plan::place(&b.kind), &b.kind)));
        Ok(rows)
    }

    async fn write_mode(
        &self,
        mode: &MaintenanceMode,
        verb: Verb,
        if_version: u64,
    ) -> Result<(), Stop> {
        let request = WriteRequest {
            operations: vec![Operation {
                verb: verb.into(),
                address: Address {
                    kind: messages::MAINTENANCE_KIND.into(),
                    id: messages::MAINTENANCE_ID.into(),
                    ..Address::default()
                }
                .into(),
                value: mode.encode_to_vec(),
                if_version,
                ..Operation::default()
            }],
            ..WriteRequest::default()
        };
        self.state.write(request).await.map_err(|e| {
            engine(format_args!(
                "MaintenanceMode was not written ({})",
                e.code.as_str()
            ))
        })?;
        Ok(())
    }

    async fn mode_version(&self) -> Result<u64, Stop> {
        maintenance::stored(&self.target.durable, &self.target.boundary)
            .await
            .ok()
            .flatten()
            .map(|(_, version)| version)
            .ok_or_else(|| engine("MaintenanceMode was written and cannot be read"))
    }

    /// One batch. Every outcome is counted before any of them stops the restore, so that the message names them all.
    async fn restore(&self, batch: &[Item], rows: &mut BTreeMap<String, Row>) -> Result<(), Stop> {
        let request = RestoreRequest {
            items: batch.iter().map(state_item).collect(),
            ..RestoreRequest::default()
        };
        let answer = self.state.restore(request).await.map_err(|e| {
            if e.code == ErrorCode::Unimplemented {
                return Stop {
                    reason: "driver",
                    error: Refused(format!("{NO_RESTORE}; the store stays in maintenance")).into(),
                };
            }
            let why = sluis_kit::refusal_reason(&e).unwrap_or_default();
            let what = format!(
                "a batch of the restore was not taken ({} {why})",
                e.code.as_str()
            );
            if e.code == ErrorCode::InvalidArgument {
                finding("batch", what)
            } else {
                engine(what)
            }
        })?;
        let outcomes = answer.into_owned().outcomes;
        if outcomes.len() != batch.len() {
            return Err(engine(
                "a batch was answered with other outcomes than asked",
            ));
        }
        // Read after the answer: what the driver found expired has expired by now.
        let now = since_epoch((self.clock)());
        let (mut taken, mut early) = (BTreeMap::new(), BTreeMap::new());
        for (item, outcome) in batch.iter().zip(outcomes) {
            let kind = kind_of(&item.address);
            let row = rows.entry(kind.to_owned()).or_default();
            match outcome.as_known() {
                Some(RestoreOutcome::RESTORE_OUTCOME_RESTORED) => row.written += 1,
                Some(RestoreOutcome::RESTORE_OUTCOME_SAME) => row.same += 1,
                Some(RestoreOutcome::RESTORE_OUTCOME_EXPIRED) if expired(item, now) => {
                    row.expired += 1;
                }
                Some(RestoreOutcome::RESTORE_OUTCOME_EXPIRED) => {
                    *early.entry(kind.to_owned()).or_insert(0) += 1;
                }
                Some(RestoreOutcome::RESTORE_OUTCOME_TAKEN) => {
                    *taken.entry(kind.to_owned()).or_insert(0) += 1;
                }
                _ => return Err(engine("a batch was answered with an unknown outcome")),
            }
        }
        if !taken.is_empty() {
            return Err(finding(
                "taken",
                format_args!(
                    "the store holds something else where items of the archive go, by kind: {}",
                    by_kind(&taken)
                ),
            ));
        }
        if !early.is_empty() {
            return Err(finding(
                "expired",
                format_args!(
                    "the store called items expired that are not, by kind: {}",
                    by_kind(&early)
                ),
            ));
        }
        Ok(())
    }

    /// Everything both stores hold, asked of the store port itself (a listing of the block narrows some kinds to the
    /// caller's own ids), compared per kind with what must be there.
    async fn read_back(
        &self,
        items: &[Item],
        rows: &mut BTreeMap<String, Row>,
    ) -> Result<(), Stop> {
        let boundary = self.target.boundary.as_str();
        let mode = atoom_blocks_state::address::key(
            boundary,
            "",
            messages::MAINTENANCE_KIND,
            messages::MAINTENANCE_ID,
        );
        let mut found = Vec::new();
        for (client, store) in [
            (&self.target.durable, "durable"),
            (&self.target.temp, "temp"),
        ] {
            let held: Vec<DriverItem> = self.held(client, store).await?;
            found.extend(
                held.into_iter()
                    .filter(|i| !(store == "durable" && i.key == mode)),
            );
        }
        // After the read: an item that was hidden from it has expired by now.
        let now = since_epoch((self.clock)());

        // An item of a restore has no counter; one that has is not the item of the archive.
        let counted: BTreeSet<&str> = found
            .iter()
            .filter(|i| i.counter != 0)
            .map(|i| kind_of(std::str::from_utf8(&i.key).unwrap_or_default()))
            .collect();
        let mut held = BTreeMap::<String, Vec<Item>>::new();
        let mut present = BTreeSet::new();
        for item in &found {
            let item = archived(item);
            present.insert(item.address.clone());
            held.entry(kind_of(&item.address).to_owned())
                .or_default()
                .push(item);
        }
        let mut due = BTreeMap::<String, Vec<Item>>::new();
        for item in items {
            if present.contains(&item.address) || !expired(item, now) {
                let mut item = item.clone();
                item.expires_at = item
                    .expires_at
                    .as_deref()
                    .and_then(timestamp)
                    .and_then(|t| time_text(&t));
                due.entry(kind_of(&item.address).to_owned())
                    .or_default()
                    .push(item);
            }
        }

        let kinds: BTreeSet<&String> = rows.keys().chain(held.keys()).chain(due.keys()).collect();
        let kinds: Vec<String> = kinds.into_iter().cloned().collect();
        let mut differ = Vec::new();
        for kind in kinds {
            let figures = |of: &BTreeMap<String, Vec<Item>>| {
                let items = of.get(&kind).map(Vec::as_slice).unwrap_or_default();
                // Only items that no archive can hold have no digest.
                let digest = File::of(boundary, &kind, items)
                    .map_or_else(|_| "none".to_owned(), |f| f.sha384);
                (items.len() as u64, digest)
            };
            let (want, have) = (figures(&due), figures(&held));
            if want != have || counted.contains(kind.as_str()) {
                // A key that names no kind of the registry is not printed: it could be anything.
                let name = if sluis_registry::kind_by_segment(&kind).is_some() {
                    kind.as_str()
                } else {
                    "an unknown kind"
                };
                differ.push(format!(
                    "{name}: expected {} items with sha384 {}, read {} with sha384 {}",
                    want.0, want.1, have.0, have.1
                ));
            }
            if let Some(row) = rows.get_mut(&kind) {
                (row.read_back, row.sha384) = have;
            }
        }
        if differ.is_empty() {
            return Ok(());
        }
        Err(finding(
            "mismatch",
            format_args!("the read-back differs: {}", differ.join("; ")),
        ))
    }

    async fn held(&self, client: &Client, store: &str) -> Result<Vec<DriverItem>, Stop> {
        target::everything(client, &self.target.boundary, store)
            .await
            .map_err(engine)
    }
}

/// An audit fact of a restore: the archive, the plan and counts, and nothing of an item, a person or a tenant.
fn fact(plan: &Plan, action: &str, kinds: &BTreeMap<&str, u64>, reason: &str) -> Event {
    let kinds: Map<String, Value> = kinds
        .iter()
        .map(|(kind, items)| ((*kind).to_owned(), json!({ "items": items })))
        .collect();
    let mut members = Map::new();
    members.insert("archive_sha384".into(), Value::String(plan.sha384.clone()));
    members.insert("plan_digest".into(), Value::String(plan.digest.clone()));
    members.insert("resumed".into(), Value::Bool(plan.resume));
    members.insert("kinds".into(), Value::Object(kinds));
    // The row of restore.failed has no member of the withdrawals.
    if action != FAILED {
        let w = &plan.withdrawals;
        if let Some(sha384) = &w.prepared_sha384 {
            members.insert("prepared_sha384".into(), json!(sha384));
        }
        if let Some(node) = &w.node_thumbprint {
            members.insert("node_thumbprint".into(), json!(node));
        }
        members.insert("wraps_added".into(), json!(w.wraps_added));
        members.insert("withheld".into(), json!(w.withheld));
        members.insert("revocations_added".into(), json!(w.revocations_added));
        members.insert("without_log".into(), json!(w.without_log));
        if let Some(size) = w.log_size {
            members.insert("log_size".into(), json!(size));
        }
        if !w.without_recipients.is_empty() {
            members.insert("without_recipients".into(), json!(w.without_recipients));
            members.insert("wraps_left_out".into(), json!(w.wraps_left_out));
        }
    }
    Event {
        action: Action {
            name: action.to_owned(),
            class_uid: ENTITY_MANAGEMENT,
            activity_id: ACTIVITY_OTHER,
            activity_name: "Restore".into(),
        },
        status: if reason.is_empty() {
            Status::Success
        } else {
            Status::Failure
        },
        status_code: reason.to_owned(),
        entity: Some(Entity {
            kind: "backup_archive".into(),
            name: plan.sha384.clone(),
            ..Entity::default()
        }),
        product_object: members,
        ..Event::default()
    }
}

/// Whether the audit transport says that the fact is durable.
async fn said(audit: &Emitter, event: Event) -> bool {
    let action = event.action.name.clone();
    match tokio::time::timeout(AUDIT_WAIT, audit.emit_blocking(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::warn!(action, code = e.code.as_str(), "audit emit failed");
            false
        }
        Err(_) => false,
    }
}

impl Report {
    /// What the operator does next.
    fn next(&self) -> Vec<String> {
        let mut steps: Vec<String> = vec![
            "start the durable driver again without --allow-restore".into(),
            "delete the job-state.json of exporter@".into(),
            "start store@, then the other actors".into(),
            format!(
                "give each KV store a new data key: `sluis key rotate --boundary {} --store NAME`",
                self.boundary
            ),
            "wait one hour before users are let in: spent grants and replay guards are not restored".into(),
        ];
        if let Some(restorer) = &self.withdrawals.restorer {
            steps.insert(
                2,
                format!(
                    "before key@ starts: write the label of the pair that prepared the document, {restorer}, to the file \
                     restore-maker in key@'s state directory; key@ removes it when it has made every wrap itself"
                ),
            );
            steps.push(
                "when the node is a new one, revoke the token keys of the lost node (`sluis key revoke`, reason lost-board): until then the new key waits to sign"
                    .into(),
            );
        }
        steps
    }

    /// The report as one JSON object (cli.md, "JSON output").
    #[must_use]
    pub fn to_json(&self) -> Value {
        let kinds: Vec<Value> = self
            .kinds
            .iter()
            .map(|r| {
                json!({
                    "kind": r.kind, "items": r.items, "written": r.written, "same": r.same, "expired": r.expired,
                    "read_back": r.read_back, "sha384": r.sha384,
                })
            })
            .collect();
        json!({
            "archive": { "name": self.archive, "sha384": self.sha384 },
            "target": { "boundary": self.boundary, "state": "open" },
            "plan_digest": self.plan_digest,
            "resumed": self.resumed,
            "kinds": kinds,
            "prepared_sha384": self.withdrawals.prepared_sha384,
            "without_log": self.withdrawals.without_log,
            "older_wraps_left_out": self.withdrawals.older_wraps_left_out,
            "unreadable_wraps_left_out": self.withdrawals.unreadable_wraps_left_out,
            "keys_left_out": self.withdrawals.keys_left_out,
            "wraps_put_right": self.withdrawals.wraps_put_right,
            "mark_kept": true,
            "next": self.next(),
        })
    }

    /// The report as text.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        // A write to a String does not fail.
        let _ = self.write_text(&mut s);
        s
    }

    fn write_text(&self, s: &mut String) -> std::fmt::Result {
        writeln!(s, "restored: the store of {} is open", self.boundary)?;
        writeln!(s, "archive {}", self.archive)?;
        writeln!(s, "  sha384 {}", self.sha384)?;
        writeln!(s, "plan digest {}", self.plan_digest)?;
        if self.withdrawals.without_log {
            writeln!(s, "the audit log was not read")?;
        }
        if self.withdrawals.older_wraps_left_out > 0 {
            writeln!(
                s,
                "older data key wraps left out: {}",
                self.withdrawals.older_wraps_left_out
            )?;
        }
        if self.resumed {
            writeln!(s, "this run finished a restore that had stopped")?;
        }
        writeln!(s, "kinds, in the order of a restore:")?;
        for r in &self.kinds {
            if r.items == 0 && r.read_back == 0 {
                writeln!(s, "  {}: empty", r.kind)?;
                continue;
            }
            writeln!(
                s,
                "  {}: {} items, {} written, {} already there, {} expired, {} read back",
                r.kind, r.items, r.written, r.same, r.expired, r.read_back
            )?;
            writeln!(s, "    sha384 {}", r.sha384)?;
        }
        writeln!(
            s,
            "MaintenanceMode is open and keeps the mark of this restore (not printed)"
        )?;
        writeln!(s, "next:")?;
        for (i, step) in self.next().iter().enumerate() {
            writeln!(s, "  {}. {step}", i + 1)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: &str, id: usize, bytes: usize) -> Item {
        Item {
            address: format!("dev/acme/{kind}/{id:04}"),
            version: 1,
            value: vec![0; bytes],
            expires_at: None,
            indexes: Vec::new(),
        }
    }

    /// verifies: REQ-BACKUP-058
    #[test]
    fn a_batch_is_of_one_class_and_bounded_in_items_and_bytes() {
        let mut items: Vec<Item> = (0..3).map(|i| item("data-key-wrap", i, 1)).collect();
        items.extend((0..130).map(|i| item("person", i, 1)));
        items.extend((0..3).map(|i| item("tenant", i, 700 << 10)));
        items.push(item("tombstone", 0, 2 << 20));
        items.push(item("tombstone", 1, 1));
        let lengths: Vec<usize> = batches(&items).iter().map(|b| b.len()).collect();
        // The values are one class: the two kinds share a batch until a bound is met.
        assert_eq!(lengths, [3, 64, 64, 3, 1, 1, 1, 1]);
        assert!(batches(&[]).is_empty());
    }
}
