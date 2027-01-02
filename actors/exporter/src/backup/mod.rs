//! The backup job of exporter@ (ADR 0010, ADR 0076, ADR 0088; REQ-BACKUP-051).
//!
//! It is idle without a `BackupPlan`. With one, it makes an archive every `interval` (at least 5 minutes), and at once on
//! SIGUSR1, which only root and exporter@'s own user can send: the job has no socket and no other way in.
//!
//! A run holds the lease `exporter/backup` and renews it; a renewal that fails ends all of its work. It reads the
//! backed-up kinds ([`read`]), seals them for the plan's recipients into a file of `work/` ([`sluis_backup`]), records
//! the archive as **pending** ([`state`]), writes it once through the blob port, and announces the end with
//! `backup.completed` or `backup.failed`. exporter@ opens nothing, and nothing here logs a value, a key or the name of
//! a tenant.
//!
//! The job only **adds** to the destination: it never lists it and never reads an object back (REQ-BACKUP-052). The
//! proof that the destination holds the archive is its answer to the create: the tag, which the blob port makes from the
//! bytes it was given (their SHA-384), must be the archive's. When no answer comes, the same sealed file is sent again
//! under the same name, and `already_exists` then says that it is stored: the name has 16 random hexadecimal digits and
//! only this job sends to it. When the last run succeeded is what `job-state.json` says.
//!
//! The same job copies the audit log ([`crate::logcopy`], ADR 0082, ADR 0090) when the plan has `audit_log_copy_interval`: every
//! interval, and right after each stored archive, so that the archive's audit fact leaves the board with it. It runs
//! under **the same lease** as the backup: one lease is declared and store@ refuses every other (ADR 0088), and one job
//! does one thing at a time. It writes no audit fact: a fact for each copy would grow the log and ask for the next.

pub mod read;
pub mod state;

use std::io::{Read as _, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::SHA384;
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::error::ErrorCode;
use sluis_backup::pair::PairRecipient;
use sluis_backup::sluis::{LABELS, SCHEMA_VERSION, backed_up_kinds};
use sluis_backup::{About, ArchiveKey, Builder, Recipient, wrap_for};
use sluis_kit::{BACKUP_ARCHIVE_MAX, BACKUP_MESSAGE_MAX, Transport, dial};
use sluis_proto::atoom::blob::v1alpha1::{BlobServiceClient, CreateRequest};
use sluis_proto::sluis::config::v2alpha1::BackupPlan;
use sluis_proto::sluis::store::v2alpha1::{GetRequest, ListRequest, StoreServiceClient};
use sluis_proto::sluis::r#type::v2alpha1::Address;
use sluis_store::lease::BackupLease;
use tokio::sync::{Notify, oneshot, watch};

use crate::audit::{Auditor, Backup};
use crate::boundary;
use crate::logcopy::{self, Copied, Copier};
use read::{Fail, Reader};
use state::{ARCHIVE, Dir, Last, Record, State};

/// The destination as the audit facts name it: the blob store behind the `blob` port.
pub const DESTINATION: &str = "blob";
/// The end of the name of an archive.
const SUFFIX: &str = ".sluis-backup";
/// The shortest time between two scheduled runs.
const INTERVAL_MIN: u64 = 5 * 60;
/// How long after an archive the log is copied: the writer closes a batch within 5 seconds, so the archive's fact is in
/// the log by then.
const SETTLE: u64 = 10;

/// Why a run failed: the closed list of `backup.failed`.
pub mod reason {
    /// The plan cannot be used.
    pub const PLAN: &str = "plan_invalid";
    /// store@ did not answer, or refused a read.
    pub const STORE: &str = "store_unavailable";
    /// The page tokens of a kind were refused again and again.
    pub const UNSTABLE: &str = "read_unstable";
    /// A renewal of the lease failed.
    pub const LEASE: &str = "lease_lost";
    /// The archive is larger than one message of the blob port may hold.
    pub const TOO_LARGE: &str = "too_large";
    /// The archive could not be made from what was read.
    pub const SEAL: &str = "seal_failed";
    /// A file of `--state-dir` failed.
    pub const IO: &str = "local_io";
    /// The destination did not take the object.
    pub const UNAVAILABLE: &str = "destination_unavailable";
    /// The destination refused the object.
    pub const REFUSED: &str = "destination_refused";
    /// The destination took other bytes than the archive's.
    pub const DIGEST: &str = "digest_mismatch";
    /// The run ended and left nothing that can be sent.
    pub const INTERRUPTED: &str = "interrupted";
}

/// The times of the job.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// How often the plan and the job's state are looked at.
    pub tick: Duration,
    /// The TTL of the lease.
    pub lease_ttl: Duration,
    /// How often the lease is renewed while a run works.
    pub renew: Duration,
    /// The longest wait after a failed run; a shorter interval is the wait.
    pub retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(30),
            lease_ttl: Duration::from_secs(60),
            renew: Duration::from_secs(15),
            retry: Duration::from_secs(5 * 60),
        }
    }
}

/// What the job needs.
pub struct Config {
    /// The boundary.
    pub boundary: String,
    /// store@'s socket.
    pub store: PathBuf,
    /// The socket of the blob driver.
    pub blob: PathBuf,
    /// The sockets of the copy of the audit log; without them it is not copied, whatever the plan says.
    pub copy: Option<logcopy::Sockets>,
    /// exporter@'s state directory.
    pub state_dir: PathBuf,
    /// The times.
    pub timing: Timing,
    /// The clock.
    pub now: fn() -> SystemTime,
}

/// What one look at the plan and the job's state did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// There is no plan, or the plan has no interval and nothing asked for a run.
    Idle,
    /// The last archive is younger than the interval, or the wait after a failure has not passed.
    NotDue,
    /// Another holds the lease.
    Held,
    /// An archive was stored and announced; its path.
    Done(String),
    /// A run, or a send of an earlier archive, failed, with the closed reason.
    Failed(&'static str),
    /// An archive is not finished: the run stopped while sending it, or the audit log did not take its fact. The next
    /// look goes on with it.
    Pending,
    /// The plan, the job's state or the lease could not be read: no run began.
    Unavailable,
}

/// What one look at the copy of the audit log did.
#[derive(Debug, PartialEq, Eq)]
pub enum CopyOutcome {
    /// The plan has no `audit_log_copy_interval`, or there is no socket for it.
    Off,
    /// The last copy is younger than the interval, or the wait after a failure has not passed.
    NotDue,
    /// Another holds the lease.
    Held,
    /// The lease could not be taken.
    Unavailable,
    /// The log is at the destination up to its newest checkpoint.
    Done(Copied),
    /// The copy did not finish, with the closed reason.
    Failed(&'static str),
    /// The source is not the log that was copied: nothing was sent.
    Diverged(&'static str),
}

/// When the copy runs; kept in memory only.
#[derive(Default)]
struct CopyTimes {
    /// The interval of the plan last read; `None` turns the copy off.
    interval: Option<u64>,
    /// An archive was stored: a copy is owed from this time.
    owed: Option<u64>,
    /// No scheduled copy before this time, after one that failed.
    not_before: u64,
    failures: u32,
    /// The first look with the copy on, from which its age counts while there never was one.
    since: Option<u64>,
    /// When the age was last raised.
    stale_at: Option<u64>,
}

/// The renewal of the lease beside a piece of work.
struct Renewal {
    lost: watch::Receiver<bool>,
    latest: watch::Receiver<u64>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Renewal {
    fn start(lease: BackupLease, token: u64, timing: Timing) -> Self {
        let (lost_tx, lost) = watch::channel(false);
        let (latest_tx, latest) = watch::channel(token);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(renew(lease, token, timing, latest_tx, lost_tx, stopped));
        Self {
            lost,
            latest,
            stop,
            task,
        }
    }

    /// Stops the renewal and gives the token of the lease.
    async fn end(self) -> u64 {
        // Not aborted: a renewal under way may already be applied, and its token is the lease from then on.
        let _ = self.stop.send(());
        let _ = self.task.await;
        *self.latest.borrow()
    }
}

/// The plan as a run uses it.
struct Plan {
    interval: Option<u64>,
    message: BackupPlan,
    /// The SHA-384 of the documents of the config that the job reads: the `Boundary` and the `BackupPlan`.
    digest: String,
}

/// The recipients of a plan, each a pair (ADR 0101), whose label is its name in the header, the manifest, the job's state
/// and the facts. All of them, or `None`: an archive is never made for a part of a plan's recipients, and never for none.
fn recipients(plan: &BackupPlan) -> Option<Vec<PairRecipient>> {
    let all = plan
        .recipients
        .iter()
        .map(|r| PairRecipient::from_bytes(&r.public_key).ok())
        .collect::<Option<Vec<_>>>()?;
    (!all.is_empty()).then_some(all)
}

/// The job.
pub struct Job {
    boundary: String,
    plans: StoreServiceClient<Transport>,
    reader: Reader,
    blob: BlobServiceClient<Transport>,
    lease: BackupLease,
    audit: Auditor,
    dir: Dir,
    timing: Timing,
    now: fn() -> SystemTime,
    /// The last token of the lease: while the lease has not ended it is still this job's.
    token: Option<u64>,
    /// No scheduled run before this time, after one that failed.
    not_before: u64,
    /// The failures since the last success: each doubles the wait. Kept in memory only.
    failures: u32,
    /// The last look began a run of its own, and did not only finish an earlier one.
    began_run: bool,
    copier: Option<Copier>,
    copy_times: CopyTimes,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha384(bytes: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&SHA384, bytes).as_ref())
}

/// A time as the Protobuf JSON mapping writes it.
fn rfc3339(secs: u64) -> Option<String> {
    let t = Timestamp {
        seconds: i64::try_from(secs).ok()?,
        ..Timestamp::default()
    };
    match serde_json::to_value(&t) {
        Ok(serde_json::Value::String(s)) => Some(s),
        _ => None,
    }
}

impl Job {
    /// A job; nothing is dialled until the first call.
    ///
    /// # Errors
    ///
    /// When a kind is not in the registry, or the job's directory cannot be made or cleaned of what a run left.
    pub fn new(c: Config, audit: Auditor) -> anyhow::Result<Self> {
        let store = dial(&c.store);
        let blob = dial(&c.blob);
        let copier = c
            .copy
            .as_ref()
            .map(|s| Copier::new(&c.store, s, c.state_dir.clone()))
            .transpose()?;
        let dir = Dir::new(c.state_dir);
        dir.clean()?;
        Ok(Self {
            copier,
            copy_times: CopyTimes::default(),
            plans: StoreServiceClient::new(store.transport(), store.config()),
            reader: Reader::new(&store, &c.boundary),
            blob: BlobServiceClient::new(
                blob.transport(),
                blob.config()
                    .with_default_max_message_size(BACKUP_MESSAGE_MAX),
            ),
            lease: BackupLease::new(store.clone()).map_err(|e| anyhow::anyhow!("{e}"))?,
            boundary: c.boundary,
            audit,
            dir,
            timing: c.timing,
            now: c.now,
            token: None,
            not_before: 0,
            failures: 0,
            began_run: false,
        })
    }

    fn now(&self) -> u64 {
        (self.now)()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn prefix(&self) -> String {
        format!("{}/", self.boundary)
    }

    /// The plan, `None` when there is none. It is listed, not fetched: a `Get` of an absent item is a refusal that
    /// store@ audits, and a job with no plan looks every half minute.
    async fn plan(&self) -> Result<Option<Plan>, boundary::Fault> {
        let listed = self
            .plans
            .list(ListRequest {
                kind: "backup-plan".into(),
                ..ListRequest::default()
            })
            .await
            .map_err(|e| boundary::Fault::Unread {
                document: "BackupPlan",
                why: e.code.as_str().to_owned(),
            })?
            .into_owned();
        let Some(item) = listed.items.iter().find(|i| i.address.id == "default") else {
            return Ok(None);
        };
        let message =
            BackupPlan::decode_from_slice(&item.value).map_err(|_| boundary::Fault::Unread {
                document: "BackupPlan",
                why: "it does not decode".to_owned(),
            })?;
        let item_of_boundary = self
            .plans
            .get(GetRequest {
                address: Address {
                    kind: "boundary".into(),
                    id: "default".into(),
                    ..Address::default()
                }
                .into(),
                ..GetRequest::default()
            })
            .await
            .map_err(|e| boundary::Fault::Unread {
                document: "Boundary",
                why: e.code.as_str().to_owned(),
            })?
            .into_owned();
        // A run under another name would put it into an archive.
        boundary::check(&item_of_boundary.item.value, &self.boundary)?;
        let digest = sluis_backup::sluis::config_digest(&item_of_boundary.item.value, &item.value);
        Ok(Some(Plan {
            interval: message
                .interval
                .as_option()
                .map(|d| u64::try_from(d.seconds).unwrap_or(0).max(INTERVAL_MIN)),
            digest,
            message,
        }))
    }

    /// Whether a scheduled run is due: the interval passed since the last archive that was stored.
    fn due(&self, plan: &Plan, state: &State) -> bool {
        let Some(interval) = plan.interval else {
            return false;
        };
        let now = self.now();
        // A time of the future is a clock that went back: it counts as now.
        now >= self.not_before
            && state
                .last
                .as_ref()
                .is_none_or(|l| now >= l.at.min(now).saturating_add(interval))
    }

    /// Takes the lease, or keeps the one the job still holds.
    async fn hold(&mut self) -> Result<Option<u64>, sluis_store::Error> {
        let ttl = Some(self.timing.lease_ttl);
        if let Some(token) = self.lease.take(ttl).await? {
            return Ok(Some(token));
        }
        match self.token {
            Some(mine) => match self.lease.keep(mine, ttl).await {
                Ok(token) => Ok(Some(token)),
                Err(sluis_store::Error::Version) => Ok(None),
                Err(e) => Err(e),
            },
            None => Ok(None),
        }
    }

    /// One look: finishes an archive that is not announced, and runs when one is due or `forced`.
    pub async fn tick(&mut self, forced: bool) -> Outcome {
        self.began_run = false;
        let plan = match self.plan().await {
            Ok(plan) => plan,
            Err(boundary::Fault::Unread { document, why }) => {
                // The copy of the audit log and its stale alarm go on with the plan that was read last.
                tracing::warn!(document, why, "the backup plan could not be read");
                return Outcome::Unavailable;
            }
            Err(boundary::Fault::Other(why)) => {
                // Nothing is written under another name, a copy of the audit log neither.
                self.copy_times.interval = None;
                tracing::error!(alert = "backup-boundary", "{why}");
                return Outcome::Unavailable;
            }
        };
        self.copy_times.interval = plan
            .as_ref()
            .and_then(|p| p.message.audit_log_copy_interval.as_option())
            .map(|d| u64::try_from(d.seconds).unwrap_or(0).max(INTERVAL_MIN));
        let state = match self.dir.load() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(alert = "backup-state", why = %e.kind(), "the state of the backup job cannot be read: no run");
                return Outcome::Unavailable;
            }
        };
        match &state.pending {
            // A send that failed waits like a run that failed.
            Some(p) if !p.stored && !forced && self.now() < self.not_before => {
                return Outcome::NotDue;
            }
            Some(_) => {}
            None => {
                let Some(plan) = plan.as_ref() else {
                    return Outcome::Idle;
                };
                if !forced {
                    if plan.interval.is_none() {
                        return Outcome::Idle;
                    }
                    if !self.due(plan, &state) {
                        return Outcome::NotDue;
                    }
                }
            }
        }
        let token = match self.hold().await {
            Ok(Some(t)) => t,
            Ok(None) => return Outcome::Held,
            Err(e) => {
                tracing::warn!(why = %e, "the lease could not be taken");
                return Outcome::Unavailable;
            }
        };
        let mut renewal = Renewal::start(self.lease.clone(), token, self.timing);
        let mut began = None;
        let done = tokio::select! {
            // The work first: a run that ended as the lease was lost keeps its own end, and is not said to have failed too.
            biased;
            o = self.under_lease(plan.as_ref(), forced, &mut began) => Some(o),
            _ = renewal.lost.wait_for(|l| *l) => None,
        };
        self.token = Some(renewal.end().await);
        self.began_run = began.is_some();
        let outcome = match done {
            Some(o) => o,
            None => {
                tracing::error!(
                    alert = "backup-lease",
                    "the lease was not renewed: the run stops"
                );
                // With a pending archive the next look sends or announces it; without one nothing was written, and
                // that is said here.
                match self.dir.load() {
                    Ok(State { pending: None, .. }) => match began {
                        Some((id, at)) => self.failed(&id, at, reason::LEASE).await,
                        None => Outcome::Unavailable,
                    },
                    _ => Outcome::Pending,
                }
            }
        };
        match outcome {
            Outcome::Failed(_) => self.back_off(plan.and_then(|p| p.interval)),
            Outcome::Done(_) => {
                (self.failures, self.not_before) = (0, 0);
                self.copy_times.owed = Some(self.now().saturating_add(SETTLE));
                // The fact of this archive is not to wait for the copy's own back-off.
                self.copy_times.not_before = 0;
            }
            _ => {}
        }
        outcome
    }

    /// One look at the copy of the audit log, with the interval of the plan that the last [`tick`](Self::tick) read: it
    /// copies when the interval passed or an archive was stored.
    pub async fn copy(&mut self) -> CopyOutcome {
        let now = self.now();
        let (Some(interval), Some(copier)) = (self.copy_times.interval, self.copier.as_ref())
        else {
            return CopyOutcome::Off;
        };
        let completed = copier.completed_at();
        let since = *self.copy_times.since.get_or_insert(now);
        // The age of the last complete copy, raised once an interval while it is over two.
        let age = now.saturating_sub(completed.unwrap_or(since));
        if age > interval.saturating_mul(2)
            && self
                .copy_times
                .stale_at
                .is_none_or(|at| now >= at.min(now).saturating_add(interval))
        {
            self.copy_times.stale_at = Some(now);
            tracing::error!(
                alert = "audit-log-copy-stale",
                age_seconds = age,
                never = completed.is_none(),
                "the last complete copy of the audit log is older than two intervals"
            );
        }
        let owed = self.copy_times.owed.is_some_and(|at| now >= at);
        // A time of the future is a clock that went back: it counts as now.
        let due = completed.is_none_or(|at| now >= at.min(now).saturating_add(interval));
        // A copy that failed waits, whichever of the two asked for it.
        if now < self.copy_times.not_before || (!owed && !due) {
            return CopyOutcome::NotDue;
        }
        let token = match self.hold().await {
            Ok(Some(t)) => t,
            Ok(None) => return CopyOutcome::Held,
            Err(e) => {
                tracing::warn!(why = %e, "the lease could not be taken");
                return CopyOutcome::Unavailable;
            }
        };
        let mut renewal = Renewal::start(self.lease.clone(), token, self.timing);
        let done = match self.copier.as_ref() {
            Some(copier) => tokio::select! {
                biased;
                r = copier.run(now) => Some(r),
                _ = renewal.lost.wait_for(|l| *l) => None,
            },
            None => None,
        };
        self.token = Some(renewal.end().await);
        // A copy owed to an archive stays owed until one that began after the archive had time to reach the log is
        // complete: a copy that runs for another reason at once after the archive does not hold its fact.
        if owed && matches!(done, Some(Ok(_))) {
            self.copy_times.owed = None;
        }
        let outcome = match done {
            Some(Ok(copied)) => CopyOutcome::Done(copied),
            Some(Err(logcopy::Fail::Failed(why))) => CopyOutcome::Failed(why),
            Some(Err(logcopy::Fail::Diverged(why))) => CopyOutcome::Diverged(why),
            None => CopyOutcome::Failed(reason::LEASE),
        };
        match &outcome {
            CopyOutcome::Done(c) => {
                (self.copy_times.failures, self.copy_times.not_before) = (0, 0);
                self.copy_times.stale_at = None;
                tracing::info!(
                    entries = c.entries,
                    created = c.created,
                    "the audit log was copied"
                );
                return outcome;
            }
            CopyOutcome::Diverged(why) => tracing::error!(
                alert = "audit-log-copy-diverged",
                reason = why,
                age_seconds = age,
                "the audit log is not the one that was copied: nothing was sent"
            ),
            CopyOutcome::Failed(why) => tracing::error!(
                alert = "audit-log-copy-failed",
                reason = why,
                age_seconds = age,
                "the copy of the audit log failed"
            ),
            _ => {}
        }
        let first = self.timing.retry.as_secs();
        let wait = first
            .saturating_mul(1 << self.copy_times.failures.min(32))
            .min(interval);
        self.copy_times.failures = self.copy_times.failures.saturating_add(1);
        self.copy_times.not_before = now.saturating_add(wait);
        outcome
    }

    /// Puts off the next scheduled run: the wait is `retry`, or the interval if that is shorter, and doubles with each
    /// failure in a row up to the interval.
    fn back_off(&mut self, interval: Option<u64>) {
        let first = self.timing.retry.as_secs();
        let most = interval.unwrap_or(first);
        let wait = first
            .min(most)
            .saturating_mul(1 << self.failures.min(32))
            .min(most);
        self.failures = self.failures.saturating_add(1);
        self.not_before = self.now().saturating_add(wait);
    }

    /// What is done while the lease is held. `began` names the run once there is one.
    async fn under_lease(
        &self,
        plan: Option<&Plan>,
        forced: bool,
        began: &mut Option<(String, u64)>,
    ) -> Outcome {
        let Ok(mut state) = self.dir.load() else {
            return Outcome::Unavailable;
        };
        if let Some(record) = state.pending.clone() {
            let outcome = self.resume(&mut state, record).await;
            // A run that was asked for follows, however the earlier archive ended; not while that one is unfinished.
            if !forced || state.pending.is_some() {
                return outcome;
            }
        }
        let Some(plan) = plan else {
            return Outcome::Idle;
        };
        // Again under the lease: the state may have changed since the look before it.
        if !forced && !self.due(plan, &state) {
            return Outcome::NotDue;
        }
        let mut raw = [0; 8];
        if aws_lc_rs::rand::fill(&mut raw).is_err() {
            return Outcome::Unavailable;
        }
        let (id, started) = (hex(&raw), self.now());
        *began = Some((id.clone(), started));
        match self.make(plan, &id, started).await {
            Ok((record, data)) => {
                state.pending = Some(record.clone());
                if self.dir.save(&state).is_err() {
                    return self.failed(&id, started, reason::IO).await;
                }
                self.send(&mut state, record, data, false).await
            }
            Err(why) => self.failed(&id, started, why).await,
        }
    }

    /// Reads the store and seals the archive: what the run will say of it, and its bytes.
    async fn make(
        &self,
        plan: &Plan,
        id: &str,
        started: u64,
    ) -> Result<(Record, Vec<u8>), &'static str> {
        let recipients = recipients(&plan.message).ok_or(reason::PLAN)?;
        self.dir.clean().map_err(|_| reason::IO)?;
        let kinds = backed_up_kinds();
        let spool = self.dir.work("items").map_err(|_| reason::IO)?;
        let collected = self.reader.read(&kinds, spool).await.map_err(|f| match f {
            Fail::Store => reason::STORE,
            Fail::Unstable => reason::UNSTABLE,
            Fail::TooLarge => reason::TOO_LARGE,
            Fail::Io => reason::IO,
        })?;
        let read_until = self.now().max(started);
        let about = About {
            release: sluis_version::VERSION.to_owned(),
            created_at: rfc3339(started).ok_or(reason::SEAL)?,
            read_until: rfc3339(read_until).ok_or(reason::SEAL)?,
            config_digest: plan.digest.clone(),
            schema_version: SCHEMA_VERSION.to_owned(),
        };
        let boundary = self.boundary.clone();
        let tar = self.dir.work("tar").map_err(|_| reason::IO)?;
        let out = self.dir.work(ARCHIVE).map_err(|_| reason::IO)?;
        let names: Vec<String> = recipients.iter().map(|r| r.label().to_owned()).collect();
        // Sealing reads and writes files and does not wait: it runs beside the renewal of the lease.
        let (sealed, data) = tokio::task::spawn_blocking(move || {
            seal(&boundary, kinds, &collected, &recipients, about, tar, out)
        })
        .await
        .map_err(|_| reason::SEAL)??;
        // The pending record that follows says this file can be sent: it must be on the disk first.
        self.dir.sync_work().map_err(|_| reason::IO)?;
        let path = format!("{}{started:010}-{id}{SUFFIX}", self.prefix());
        let record = Record {
            id: id.to_owned(),
            path,
            started_at: started,
            ended_at: 0,
            bytes: sealed.bytes,
            sha384: sealed.sha384,
            kinds: sealed
                .manifest
                .files
                .iter()
                .map(|f| {
                    let name = sluis_registry::kind_by_segment(&f.kind)
                        .map_or(f.kind.as_str(), |k| k.name);
                    (name.to_owned(), f.items)
                })
                .collect(),
            recipients: names,
            stored: false,
        };
        Ok((record, data))
    }

    /// Sends the sealed archive under its name. `again` says that it may have been sent before: `already_exists` is then
    /// the answer that did not arrive, because the name is this job's own.
    async fn send(
        &self,
        state: &mut State,
        mut record: Record,
        data: Vec<u8>,
        again: bool,
    ) -> Outcome {
        let created = self
            .blob
            .create(CreateRequest {
                path: record.path.clone(),
                data,
                ..CreateRequest::default()
            })
            .await;
        match created {
            // The tag is the SHA-384 of the bytes the destination was given (the blob port).
            Ok(answer) => {
                if answer.view().etag != record.sha384 {
                    return self.give_up(state, record, reason::DIGEST).await;
                }
            }
            Err(e) => {
                tracing::warn!(code = e.code.as_str(), "the archive was not created");
                match e.code {
                    ErrorCode::AlreadyExists if again => {}
                    // A refusal: this send stored nothing, and another would be refused too.
                    ErrorCode::AlreadyExists
                    | ErrorCode::PermissionDenied
                    | ErrorCode::InvalidArgument
                    | ErrorCode::ResourceExhausted
                    | ErrorCode::FailedPrecondition => {
                        return self.give_up(state, record, reason::REFUSED).await;
                    }
                    // No answer says whether it is stored: it stays pending and is sent again.
                    _ => {
                        self.report(&record, reason::UNAVAILABLE).await;
                        return Outcome::Failed(reason::UNAVAILABLE);
                    }
                }
            }
        }
        record.stored = true;
        record.ended_at = self.now().max(record.started_at);
        state.last = Some(Last {
            at: record.started_at,
            path: record.path.clone(),
        });
        state.pending = Some(record.clone());
        // When this fails, the next look sends the archive again and is told that it is there.
        if let Err(e) = self.dir.save(state) {
            tracing::warn!(why = %e.kind(), "the state was not saved");
        }
        self.complete(state, record).await
    }

    /// Goes on with a pending archive: sends it again, or announces it when it is stored.
    async fn resume(&self, state: &mut State, record: Record) -> Outcome {
        if record.stored {
            return self.complete(state, record).await;
        }
        match self.dir.archive() {
            Ok(data) if sha384(&data) == record.sha384 => {
                self.send(state, record, data, true).await
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(why = %e.kind(), "the pending archive could not be read");
                Outcome::Pending
            }
            // Nothing to send: whether an earlier send stored it is not known, so it does not count.
            _ => self.give_up(state, record, reason::INTERRUPTED).await,
        }
    }

    /// Announces a stored archive and ends its run.
    async fn complete(&self, state: &mut State, record: Record) -> Outcome {
        // The fact first, the state after it: a run that dies between them says it again.
        if !self.announce(&record, None).await {
            return Outcome::Pending;
        }
        state.pending = None;
        if let Err(e) = self.dir.save(state) {
            tracing::warn!(why = %e.kind(), "the state was not saved: the fact will be said again");
        }
        tracing::info!(bytes = record.bytes, "an archive was written");
        Outcome::Done(record.path)
    }

    async fn announce(&self, r: &Record, failure: Option<&str>) -> bool {
        let kinds: Vec<(&str, u64)> = r.kinds.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        let recipients: Vec<&str> = r.recipients.iter().map(String::as_str).collect();
        let written = (!r.sha384.is_empty()).then_some(r.sha384.as_str());
        self.audit
            .backup_ended(&Backup {
                archive: &r.id,
                destination: DESTINATION,
                started_at: r.started_at,
                ended_at: if r.ended_at == 0 {
                    self.now().max(r.started_at)
                } else {
                    r.ended_at
                },
                kinds: &kinds,
                bytes: written.map(|_| r.bytes),
                sha384: written,
                recipients: &recipients,
                failure,
            })
            .await
    }

    /// Says that an archive failed, to the log and the audit log.
    async fn report(&self, record: &Record, why: &'static str) {
        tracing::error!(
            alert = "backup-failed",
            reason = why,
            "the backup run failed"
        );
        self.announce(record, Some(why)).await;
    }

    /// Ends a pending archive as failed.
    async fn give_up(&self, state: &mut State, record: Record, why: &'static str) -> Outcome {
        self.report(&record, why).await;
        state.pending = None;
        if let Err(e) = self.dir.save(state) {
            tracing::warn!(why = %e.kind(), "the state was not saved");
        }
        Outcome::Failed(why)
    }

    /// A run that failed before it had an archive.
    async fn failed(&self, id: &str, started: u64, why: &'static str) -> Outcome {
        let record = Record {
            id: id.to_owned(),
            started_at: started,
            ..Record::default()
        };
        self.report(&record, why).await;
        let _ = self.dir.clean();
        Outcome::Failed(why)
    }

    /// Looks every `tick`, and at once when `trigger` rings, until `stop` says so.
    pub async fn run(mut self, trigger: std::sync::Arc<Notify>, mut stop: watch::Receiver<bool>) {
        let mut forced = false;
        loop {
            let look = async {
                let outcome = self.tick(forced).await;
                // What a run left is not kept until the next one.
                if !matches!(outcome, Outcome::Idle | Outcome::NotDue) {
                    let _ = self.dir.clean();
                }
                self.copy().await;
                outcome
            };
            let outcome = tokio::select! {
                _ = stop.wait_for(|s| *s) => return,
                o = look => o,
            };
            // A run that was asked for and did not begin is still owed, also behind an earlier archive that is not
            // announced yet.
            forced = forced
                && match outcome {
                    Outcome::Held | Outcome::Unavailable => true,
                    Outcome::Pending => !self.began_run,
                    _ => false,
                };
            // The next look is a tick away, or earlier where a copy is owed to an archive before that.
            let wait = match self.copy_times.owed.map(|at| at.saturating_sub(self.now())) {
                Some(left) if left > 0 => self.timing.tick.min(Duration::from_secs(left)),
                _ => self.timing.tick,
            };
            tokio::select! {
                _ = stop.wait_for(|s| *s) => return,
                () = trigger.notified() => forced = true,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// Renews the lease until `stop`, which is looked at between renewals only; a renewal that fails, or does not answer in
/// time, says `lost`.
async fn renew(
    lease: BackupLease,
    mut token: u64,
    timing: Timing,
    latest: watch::Sender<u64>,
    lost: watch::Sender<bool>,
    mut stop: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut stop => return,
            () = tokio::time::sleep(timing.renew) => {}
        }
        let patience = timing.lease_ttl.saturating_sub(timing.renew);
        match tokio::time::timeout(patience, lease.keep(token, Some(timing.lease_ttl))).await {
            Ok(Ok(next)) => {
                token = next;
                let _ = latest.send(next);
            }
            Ok(Err(e)) => {
                tracing::warn!(why = %e, "the lease was not renewed");
                break;
            }
            Err(_) => break,
        }
    }
    let _ = lost.send(true);
    // Keep the channel open: the receiver reads the value.
    let _ = stop.await;
}

/// Writes the archive of what was read into `out`, and gives its bytes.
fn seal(
    boundary: &str,
    kinds: Vec<String>,
    collected: &read::Collected,
    recipients: &[PairRecipient],
    about: About,
    tar: std::fs::File,
    mut out: std::fs::File,
) -> Result<(sluis_backup::Sealed, Vec<u8>), &'static str> {
    let bad = |_| reason::SEAL;
    let spool = collected.spool().map_err(|_| reason::IO)?;
    let mut builder = Builder::new(LABELS, boundary, kinds, tar).map_err(bad)?;
    for (kind, items) in collected.kinds() {
        builder.kind(kind).map_err(bad)?;
        for (address, at, len) in items {
            let item = read::Collected::item(&spool, address, at, len).map_err(|_| reason::IO)?;
            builder.item(&item).map_err(bad)?;
        }
    }
    let key = ArchiveKey::generate().map_err(bad)?;
    let all: Vec<&dyn Recipient> = recipients.iter().map(|r| r as &dyn Recipient).collect();
    let stanzas = wrap_for(&LABELS, &key, boundary, &all).map_err(bad)?;
    let sealed = builder.seal(about, key, stanzas, &mut out).map_err(bad)?;
    out.sync_all().map_err(|_| reason::IO)?;
    if sealed.bytes > BACKUP_ARCHIVE_MAX as u64 {
        return Err(reason::TOO_LARGE);
    }
    out.seek(SeekFrom::Start(0)).map_err(|_| reason::IO)?;
    let mut data = Vec::with_capacity(usize::try_from(sealed.bytes).map_err(|_| reason::IO)?);
    out.read_to_end(&mut data).map_err(|_| reason::IO)?;
    Ok((sealed, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_protobuf_json_writes_it() {
        assert_eq!(rfc3339(0).as_deref(), Some("1970-01-01T00:00:00Z"));
    }
}
