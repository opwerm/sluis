//! The backup job of exporter@ (ADR 0010, ADR 0076, ADR 0088; REQ-BACKUP-051).
//!
//! It is idle without a `BackupPlan`. With one, it makes an archive every `interval` (at least 5 minutes), and at once on
//! SIGUSR1, which only root and exporter@'s own user can send: the job has no socket and no other way in.
//!
//! A run holds the lease `exporter/backup` and renews it; a renewal that fails ends all of its work. It reads the
//! backed-up kinds ([`read`]), seals them for the plan's recipients into a file of `work/` ([`sluis_backup`]), records
//! the archive as **pending** ([`state`]), writes it once through the blob port, reads it back and compares its SHA-384,
//! and announces the end with `backup.completed` or `backup.failed`. exporter@ opens nothing, and nothing here logs a
//! value, a key or the name of a tenant.
//!
//! When the last run succeeded is what the destination says (the newest object of the job), less what `job-state.json`
//! says is not one.

pub mod read;
pub mod state;

use std::io::{Read as _, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA384};
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::error::ErrorCode;
use sluis_backup::sluis::{LABELS, backed_up_kinds};
use sluis_backup::{About, ArchiveKey, Builder, P384Recipient, Recipient, wrap_for};
use sluis_kit::{BACKUP_ARCHIVE_MAX, BACKUP_MESSAGE_MAX, Transport, dial};
use sluis_proto::atoom::blob::v1alpha1::{
    BlobGetRequest, BlobListRequest, BlobServiceClient, CreateRequest,
};
use sluis_proto::sluis::config::v2alpha1::BackupPlan;
use sluis_proto::sluis::store::v2alpha1::{GetRequest, ListRequest, StoreServiceClient};
use sluis_proto::sluis::r#type::v2alpha1::Address;
use sluis_store::lease::BackupLease;
use tokio::sync::{Notify, oneshot, watch};

use crate::audit::{Auditor, Backup};
use read::{Fail, Reader};
use state::{Dir, Record, State};

/// The destination as the audit facts name it: the blob store behind the `blob` port.
pub const DESTINATION: &str = "blob";
/// The end of the name of an archive.
const SUFFIX: &str = ".sluis-backup";
/// The version of the schemas of the kinds that this release writes.
const SCHEMA_VERSION: &str = "v2alpha1";
/// The shortest time between two scheduled runs.
const INTERVAL_MIN: u64 = 5 * 60;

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
    /// The object at the destination is not the archive.
    pub const DIGEST: &str = "digest_mismatch";
    /// The run ended before its object was stored.
    pub const INTERRUPTED: &str = "interrupted";
}

/// The times of the job.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// How often the plan and the destination are looked at.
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
    /// exporter@'s state directory.
    pub state_dir: PathBuf,
    /// The times.
    pub timing: Timing,
    /// The clock.
    pub now: fn() -> SystemTime,
}

/// What one look at the plan and the destination did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// There is no plan, or the plan has no interval and nothing asked for a run.
    Idle,
    /// The last archive is younger than the interval.
    NotDue,
    /// Another holds the lease.
    Held,
    /// An archive was written, compared and announced; its path.
    Done(String),
    /// A run failed, with the closed reason.
    Failed(&'static str),
    /// An archive is not announced yet: the destination or the audit log did not answer. The next look goes on with it.
    Pending,
    /// The plan, the destination or the lease could not be read: no run began.
    Unavailable,
}

/// The plan as a run uses it.
struct Plan {
    interval: Option<u64>,
    message: BackupPlan,
    /// The SHA-384 of the documents of the config that the job reads: the `Boundary` and the `BackupPlan`.
    digest: String,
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

/// When the object at `path` was begun, if it is an archive of the job.
fn begun(prefix: &str, path: &str) -> Option<u64> {
    let name = path.strip_prefix(prefix)?.strip_suffix(SUFFIX)?;
    name.split_once('-')?.0.parse().ok()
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
        let dir = Dir::new(c.state_dir);
        dir.clean()?;
        Ok(Self {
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
    async fn plan(&self) -> Option<Option<Plan>> {
        let listed = self
            .plans
            .list(ListRequest {
                kind: "backup-plan".into(),
                ..ListRequest::default()
            })
            .await
            .ok()?
            .into_owned();
        let Some(item) = listed.items.iter().find(|i| i.address.id == "default") else {
            return Some(None);
        };
        let message = BackupPlan::decode_from_slice(&item.value).ok()?;
        let boundary = self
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
            .ok()?
            .into_owned();
        let mut digest = Context::new(&SHA384);
        for (name, value) in [
            ("boundary", &boundary.item.value),
            ("backup-plan", &item.value),
        ] {
            digest.update(name.as_bytes());
            digest.update(&(value.len() as u64).to_be_bytes());
            digest.update(value);
        }
        Some(Some(Plan {
            interval: message
                .interval
                .as_option()
                .map(|d| u64::try_from(d.seconds).unwrap_or(0).max(INTERVAL_MIN)),
            digest: hex(digest.finish().as_ref()),
            message,
        }))
    }

    /// When the newest archive at the destination was begun.
    async fn newest(&self, state: &State) -> Option<Option<u64>> {
        let prefix = self.prefix();
        let (mut token, mut newest) = (String::new(), None);
        loop {
            let page = self
                .blob
                .list(BlobListRequest {
                    prefix: prefix.clone(),
                    page_token: token,
                    ..BlobListRequest::default()
                })
                .await
                .ok()?
                .into_owned();
            let pending = state.pending.as_ref().map(|p| &p.path);
            newest = page
                .paths
                .iter()
                .filter(|p| Some(*p) != pending && !state.rejected.contains(p))
                .filter_map(|p| begun(&prefix, p))
                .chain(newest)
                .max();
            if page.next_page_token.is_empty() {
                return Some(newest);
            }
            token = page.next_page_token;
        }
    }

    fn due(&self, plan: &Plan, newest: Option<u64>) -> bool {
        let Some(interval) = plan.interval else {
            return false;
        };
        let now = self.now();
        // A time of the future is a clock that went back: it counts as now.
        now >= self.not_before && newest.is_none_or(|t| now >= t.min(now).saturating_add(interval))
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
        let Some(plan) = self.plan().await else {
            tracing::warn!("the backup plan could not be read");
            return Outcome::Unavailable;
        };
        let state = match self.dir.load() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(alert = "backup-state", why = %e.kind(), "the state of the backup job cannot be read: no run");
                return Outcome::Unavailable;
            }
        };
        if state.pending.is_none() {
            let Some(plan) = plan.as_ref() else {
                return Outcome::Idle;
            };
            if !forced {
                if plan.interval.is_none() {
                    return Outcome::Idle;
                }
                match self.newest(&state).await {
                    Some(newest) if self.due(plan, newest) => {}
                    Some(_) => return Outcome::NotDue,
                    None => return Outcome::Unavailable,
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
        let (lost_tx, mut lost) = watch::channel(false);
        let (latest_tx, latest) = watch::channel(token);
        let (stop_tx, stop) = oneshot::channel();
        let renewal = tokio::spawn(renew(
            self.lease.clone(),
            token,
            self.timing,
            latest_tx,
            lost_tx,
            stop,
        ));
        let mut began = None;
        let done = tokio::select! {
            // The work first: a run that ended as the lease was lost keeps its own end, and is not said to have failed too.
            biased;
            o = self.under_lease(plan.as_ref(), forced, &mut began) => Some(o),
            _ = lost.wait_for(|l| *l) => None,
        };
        // Not aborted: a renewal under way may already be applied, and its token is the lease from then on.
        let _ = stop_tx.send(());
        let _ = renewal.await;
        self.token = Some(*latest.borrow());
        self.began_run = began.is_some();
        let outcome = match done {
            Some(o) => o,
            None => {
                tracing::error!(
                    alert = "backup-lease",
                    "the lease was not renewed: the run stops"
                );
                // With a pending archive the next look says what is at the destination; without one nothing was
                // written, and that is said here.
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
            Outcome::Done(_) => (self.failures, self.not_before) = (0, 0),
            _ => {}
        }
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
            let outcome = self.finish(&mut state, record).await;
            // A run that was asked for follows, however the earlier archive ended.
            if !forced || outcome == Outcome::Pending {
                return outcome;
            }
        }
        let Some(plan) = plan else {
            return Outcome::Idle;
        };
        // Again under the lease: another may have run while this job waited for it.
        if !forced {
            match self.newest(&state).await {
                Some(newest) if self.due(plan, newest) => {}
                Some(_) => return Outcome::NotDue,
                None => return Outcome::Unavailable,
            }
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
                self.store_object(&mut state, record, data).await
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
        let recipients = plan
            .message
            .recipients
            .iter()
            .map(|r| P384Recipient::from_spki(&r.public_key))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| reason::PLAN)?;
        if recipients.is_empty() {
            return Err(reason::PLAN);
        }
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
        let out = self.dir.work("archive").map_err(|_| reason::IO)?;
        let thumbprints: Vec<String> = recipients
            .iter()
            .map(|r| r.thumbprint().to_owned())
            .collect();
        // Sealing reads and writes files and does not wait: it runs beside the renewal of the lease.
        let (sealed, data) = tokio::task::spawn_blocking(move || {
            seal(&boundary, kinds, &collected, &recipients, about, tar, out)
        })
        .await
        .map_err(|_| reason::SEAL)??;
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
            recipients: thumbprints,
        };
        Ok((record, data))
    }

    /// Creates the object, once, and finishes the run.
    async fn store_object(&self, state: &mut State, record: Record, data: Vec<u8>) -> Outcome {
        let created = self
            .blob
            .create(CreateRequest {
                path: record.path.clone(),
                data,
                ..CreateRequest::default()
            })
            .await;
        if let Err(e) = created {
            tracing::warn!(code = e.code.as_str(), "the archive was not created");
            // A refusal is certain: nothing was stored. Anything else may have stored the object, and it is looked at.
            if matches!(
                e.code,
                ErrorCode::AlreadyExists
                    | ErrorCode::PermissionDenied
                    | ErrorCode::InvalidArgument
                    | ErrorCode::ResourceExhausted
                    | ErrorCode::FailedPrecondition
            ) {
                return self.give_up(state, record, reason::REFUSED).await;
            }
            return self.look(state, record, reason::UNAVAILABLE).await;
        }
        self.finish(state, record).await
    }

    /// Finishes a pending archive by what is at the destination.
    async fn finish(&self, state: &mut State, record: Record) -> Outcome {
        self.look(state, record, reason::INTERRUPTED).await
    }

    /// Reads the object back and compares it. `absent` is the reason when there is none.
    async fn look(&self, state: &mut State, mut record: Record, absent: &'static str) -> Outcome {
        let got = self
            .blob
            .get(BlobGetRequest {
                path: record.path.clone(),
                ..BlobGetRequest::default()
            })
            .await;
        match got {
            Ok(object) => {
                if sha384(object.view().data) != record.sha384 {
                    state.reject(&record.path);
                    return self.give_up(state, record, reason::DIGEST).await;
                }
            }
            Err(e) if e.code == ErrorCode::NotFound => {
                // The driver may still store it: what is said to have failed never counts.
                state.reject(&record.path);
                return self.give_up(state, record, absent).await;
            }
            Err(e) => {
                tracing::warn!(
                    code = e.code.as_str(),
                    "the archive could not be read back yet"
                );
                return Outcome::Pending;
            }
        }
        if record.ended_at == 0 {
            record.ended_at = self.now().max(record.started_at);
        }
        // The fact first, the state after it: a run that dies between them says it again.
        if !self.announce(&record, None).await {
            state.pending = Some(record);
            let _ = self.dir.save(state);
            return Outcome::Pending;
        }
        state.pending = None;
        if let Err(e) = self.dir.save(state) {
            tracing::warn!(why = %e.kind(), "the state was not saved: the fact will be said again");
        }
        tracing::info!(bytes = record.bytes, "an archive was written and compared");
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

    /// Ends a pending archive as failed.
    async fn give_up(&self, state: &mut State, record: Record, why: &'static str) -> Outcome {
        tracing::error!(
            alert = "backup-failed",
            reason = why,
            "the backup run failed"
        );
        self.announce(&record, Some(why)).await;
        state.pending = None;
        if let Err(e) = self.dir.save(state) {
            tracing::warn!(why = %e.kind(), "the state was not saved");
        }
        Outcome::Failed(why)
    }

    /// A run that failed before it had an archive.
    async fn failed(&self, id: &str, started: u64, why: &'static str) -> Outcome {
        tracing::error!(
            alert = "backup-failed",
            reason = why,
            "the backup run failed"
        );
        let record = Record {
            id: id.to_owned(),
            started_at: started,
            ..Record::default()
        };
        self.announce(&record, Some(why)).await;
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
            tokio::select! {
                _ = stop.wait_for(|s| *s) => return,
                () = trigger.notified() => forced = true,
                () = tokio::time::sleep(self.timing.tick) => {}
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
    recipients: &[P384Recipient],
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
    fn a_name_gives_its_time_back() {
        assert_eq!(
            begun("dev/", "dev/0001794000-0011223344556677.sluis-backup"),
            Some(1_794_000)
        );
        assert_eq!(begun("dev/", "dev/notes.txt"), None);
        assert_eq!(begun("dev/", "other/0001794000-aa.sluis-backup"), None);
        assert_eq!(rfc3339(0).as_deref(), Some("1970-01-01T00:00:00Z"));
    }
}
