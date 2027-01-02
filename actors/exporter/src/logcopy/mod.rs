//! The copy of the audit log to a second blob destination (ADR 0082, ADR 0090; REQ-BACKUP-077, REQ-BACKUP-078, REQ-BACKUP-079).
//!
//! It reads the writer's blob folder through a read-only driver and writes to a driver of its own, both over the blob
//! port. exporter@ opens no sealed record and holds no key of the writer. The job ([`crate::backup::Job`]) says when.
//!
//! One copy takes each audit log of the boundary from the checkpoint copied last to the newest one, `N`:
//!
//! 1. Read the `checkpoint` pointer and `checkpoints/<N>` of the source.
//! 2. **Before anything is sent,** compute from the source's tiles the root at `N`, at the size copied last and at the
//!    size a copy was sending towards. Each must be the root that was signed then: the source is the same log, grown.
//!    A source that is shorter, or leads elsewhere, is not copied and raises `audit-log-copy-diverged`.
//! 3. Create the entry bundles and the hash tiles that `N` needs and that were not sent, each checked against that tree
//!    before it goes; then the writer's segments and quarantine objects not sent; then `checkpoints/<N>`, **last**, so
//!    that an interrupted copy is a shorter log and never a broken one.
//!
//! A run with something to send first creates again each checkpoint that is recorded as copied: a destination that takes
//! it is empty or another one, and the copy stops there ([`Copier::check_destination`]).
//!
//! The pointers `checkpoint` and `state/writer-state` are never copied: the destination is only added to, and is never
//! listed or read. Its answer `already_exists` says nothing about the object that is there, so it counts as copied only
//! for an object that this copy was sending: one named in the [`Journal`], which is written before each object goes.
//! For any other, something else put it there (another log under the same bucket and prefix, or a copy that
//! `log-copy.json` no longer knows of), and the copy ends as diverged without sending anything more. So does a copy
//! whose destination answers with another tag than the object's. Such a stop is recorded in the journal and holds until
//! `log-copy.json` is removed ([`Copier::stop`]).

pub mod state;
pub mod tree;

use std::collections::hash_map::Entry;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::digest::{SHA384, digest};
use connectrpc::error::ErrorCode;
use sluis_kit::{BACKUP_MESSAGE_MAX, Transport, dial};
use sluis_proto::atoom::blob::v1alpha1::{
    BlobGetRequest, BlobListRequest, BlobServiceClient, CreateRequest,
};
use sluis_proto::sluis::config::v2alpha1::AuditLog;
use sluis_store::{Kind, Store};

use state::{Cursor, Journal, Point, State};
use tree::{Checkpoint, Tiles, WIDTH};

/// The kind of log that is copied. sluis's writer writes no usage log yet.
const AUDIT: &str = "audit";
/// The writer's write-once objects beside its logs.
const BESIDE: [&str; 2] = ["state/seen/", "quarantine/"];
/// How many of those are sent between two saves of the state.
const SAVE_EVERY: usize = 64;

/// Why a copy did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The source is not the log that was copied, grown: nothing more is sent. An operator looks.
    Diverged(&'static str),
    /// Something failed; the next try may pass.
    Failed(&'static str),
}

/// The closed words of a [`Fail`].
pub mod reason {
    /// The source's checkpoint names another origin than `AuditLog`, or than the copy made before.
    pub const ORIGIN: &str = "source_origin";
    /// The source is smaller than what was copied.
    pub const SHRANK: &str = "source_shrank";
    /// The source does not lead through what was copied.
    pub const FORKED: &str = "source_forked";
    /// The source's checkpoint is gone.
    pub const GONE: &str = "source_gone";
    /// An object of the source is absent or does not fit its checkpoint.
    pub const BROKEN: &str = "source_broken";
    /// The read-only driver did not answer.
    pub const SOURCE: &str = "source_unavailable";
    /// `AuditLog` could not be read, or declares no audit log.
    pub const CONFIG: &str = "config_unavailable";
    /// The destination did not take an object.
    pub const UNAVAILABLE: &str = "destination_unavailable";
    /// The destination refused an object.
    pub const REFUSED: &str = "destination_refused";
    /// The destination took other bytes than were sent.
    pub const DIGEST: &str = "digest_mismatch";
    /// The destination took the checkpoint that is recorded as copied: it is empty or another one.
    pub const ABSENT: &str = "destination_checkpoint_absent";
    /// The destination holds an object that the copy has no record of sending.
    pub const FOREIGN: &str = "destination_object_unknown";
    /// The state file of the copy.
    pub const IO: &str = "local_io";
}

/// What a finished copy did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    /// The objects the destination took.
    pub created: u64,
    /// The objects it said it holds already.
    pub existed: u64,
    /// The sizes of the logs copied, summed.
    pub entries: u64,
}

/// Takes over a state of an earlier release, which saved the checkpoint it was sending towards before the first object
/// and the segments and quarantine objects only now and then: what that checkpoint covers counts as sent.
fn adopt(state: &mut State, journal: &mut Journal) -> std::io::Result<()> {
    for (id, cursor) in &state.logs {
        if let Some(target) = &cursor.target {
            let from = cursor.copied.as_ref().map_or(0, |p| p.size);
            journal.add(tree_paths(&format!("{AUDIT}/{id}/"), from, target.size))?;
        }
    }
    state.adopt_beside = true;
    state.version = state::VERSION;
    Ok(())
}

/// The paths that a copy of a log from size `from` to `size` creates (`send_tree`, then the checkpoint).
fn tree_paths(prefix: &str, from: u64, size: u64) -> Vec<String> {
    let mut paths = Vec::new();
    for n in from / WIDTH..size.div_ceil(WIDTH) {
        let width = tree::width(size, 0, n);
        paths.push(format!("{prefix}{}", tree::bundle_path(n, width)));
        paths.push(format!("{prefix}{}", tree::tile_path(0, n, width)));
    }
    let mut level = 1u8;
    while tree::count(size, level) > 0 {
        let (old, new) = (tree::count(from, level), tree::count(size, level));
        if new > old {
            for n in old / WIDTH..new.div_ceil(WIDTH) {
                let width = tree::width(size, level, n);
                paths.push(format!("{prefix}{}", tree::tile_path(level, n, width)));
            }
        }
        level += 1;
    }
    paths.push(format!("{prefix}checkpoints/{size}"));
    paths
}

/// A create that ended in an error other than `already_exists`.
fn not_created(journal: &mut Journal, path: &str, new: bool, code: ErrorCode) -> Fail {
    tracing::warn!(code = code.as_str(), "an object of the log was not created");
    let why = match code {
        ErrorCode::PermissionDenied
        | ErrorCode::InvalidArgument
        | ErrorCode::ResourceExhausted
        | ErrorCode::FailedPrecondition => reason::REFUSED,
        _ => reason::UNAVAILABLE,
    };
    // Refused, so the object did not go; with no answer it may have, and stays in the journal.
    if new && why == reason::REFUSED && journal.forget(path).is_err() {
        return Fail::Failed(reason::IO);
    }
    Fail::Failed(why)
}

/// The alert of a stop, said at every run.
fn stopped(why: &'static str, object: &str) -> Fail {
    tracing::error!(
        alert = "audit-log-copy-diverged",
        reason = why,
        object,
        "the copy stopped at this object of its destination and sends nothing more. Check why: another log copies to \
         the same bucket and prefix, log-copy.json was lost or restored from an older copy, with digest_mismatch the \
         destination changes what it takes, or with destination_checkpoint_absent the destination is empty or another \
         one than was copied to (the checkpoint asked about is now in it). Keep what is there and verify it with `sluis audit verify`. To go on: \
         stop exporter@, remove log-copy.json, give the copy an empty destination (for a bucket, a new prefix that the \
         role may write), start exporter@"
    );
    Fail::Diverged(why)
}

struct AuditLogKind;
impl Kind for AuditLogKind {
    type Id = &'static str;
    type Value = AuditLog;
    const NAME: &'static str = "AuditLog";
}

/// The sockets of the two drivers.
#[derive(Clone, Debug)]
pub struct Sockets {
    /// The read-only driver over the writer's blob folder.
    pub source: PathBuf,
    /// The destination's driver.
    pub destination: PathBuf,
}

/// The copy.
pub struct Copier {
    logs: Store<AuditLogKind>,
    source: BlobServiceClient<Transport>,
    destination: BlobServiceClient<Transport>,
    state_dir: PathBuf,
    /// The stop, kept by the process too: the journal may not have taken it.
    stopped: Mutex<Option<(&'static str, String)>>,
}

/// What one log needs before it is sent.
struct Plan {
    id: String,
    prefix: String,
    from: u64,
    head: Checkpoint,
    note: Vec<u8>,
    tiles: Tiles,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn blob(socket: &Path) -> BlobServiceClient<Transport> {
    let dial = dial(socket);
    BlobServiceClient::new(
        dial.transport(),
        dial.config()
            .with_default_max_message_size(BACKUP_MESSAGE_MAX),
    )
}

const BROKEN: Fail = Fail::Failed(reason::BROKEN);

impl Copier {
    /// A copier; nothing is dialled until the first call.
    ///
    /// # Errors
    ///
    /// When `AuditLog` is not in the registry.
    pub fn new(store: &Path, sockets: &Sockets, state_dir: PathBuf) -> anyhow::Result<Self> {
        Ok(Self {
            logs: Store::new(dial(store)).map_err(|e| anyhow::anyhow!("{e}"))?,
            source: blob(&sockets.source),
            destination: blob(&sockets.destination),
            state_dir,
            stopped: Mutex::new(None),
        })
    }

    /// When the last copy that left nothing behind ended; `None` when there was none or the state cannot be read.
    #[must_use]
    pub fn completed_at(&self) -> Option<u64> {
        state::load(&self.state_dir).ok()?.completed_at
    }

    /// Copies what is new, and records `now` as the time of the copy when nothing is left.
    ///
    /// # Errors
    ///
    /// [`Fail`]. What was sent stays; no checkpoint is sent whose objects are not all there.
    pub async fn run(&self, now: u64) -> Result<Copied, Fail> {
        let io = |_| Fail::Failed(reason::IO);
        // The stop is looked for before the state is read. A stop holds until the state is removed. It is looked for first in the process, which needs no write.
        if !state::exists(&self.state_dir).map_err(io)? {
            *self.held() = None;
        }
        let held = self.held().clone();
        if let Some((why, object)) = held {
            return Err(stopped(why, &object));
        }
        let mut journal = Journal::open(&self.state_dir).map_err(io)?;
        if let Some((why, object)) = journal.stopped() {
            let why = [reason::DIGEST, reason::ABSENT]
                .into_iter()
                .find(|w| *w == why)
                .unwrap_or(reason::FOREIGN);
            return Err(stopped(why, object));
        }
        let mut state = state::load(&self.state_dir).map_err(io)?;
        if state.version != state::VERSION {
            adopt(&mut state, &mut journal).map_err(io)?;
        }
        // No copy was complete yet; one may have begun.
        let first = state.logs.values().all(|c| c.copied.is_none());
        let logs = self.declared().await?;
        // Every log is checked before anything of any of them is sent.
        let mut plans = Vec::new();
        for (id, origin) in &logs {
            let cursor = state.logs.get(id).cloned().unwrap_or_default();
            if let Some(plan) = self.check(id, origin, &cursor).await? {
                plans.push(plan);
            }
        }
        for p in &plans {
            let cursor = state.logs.entry(p.id.clone()).or_default();
            cursor.origin.clone_from(&p.head.origin);
            cursor.target = Some(Point {
                size: p.head.size,
                root: hex(&p.head.root),
            });
        }
        state::save(&self.state_dir, &state).map_err(io)?;

        // The checkpoints that the record says are at the destination, asked about before anything else goes.
        let mut copied: Vec<(String, Point)> = logs
            .iter()
            .filter_map(|(id, _)| {
                let point = state.logs.get(id)?.copied.clone()?;
                Some((format!("{AUDIT}/{id}/"), point))
            })
            .collect();
        if !plans.is_empty() {
            self.check_destination(&mut journal, &mut copied).await?;
        }
        let mut done = Copied::default();
        for p in &mut plans {
            self.send_tree(p, &mut journal, &mut done).await?;
        }
        self.send_beside(&mut state, &mut copied, &mut journal, &mut done)
            .await?;
        for p in &plans {
            let path = format!("{}checkpoints/{}", p.prefix, p.head.size);
            self.create(&mut journal, path, p.note.clone(), false, &mut done)
                .await?;
            done.entries += p.head.size;
            let cursor = state.logs.entry(p.id.clone()).or_default();
            cursor.copied = cursor.target.take();
        }
        state.completed_at = Some(now);
        state.adopt_beside = false;
        state::save(&self.state_dir, &state).map_err(io)?;
        Journal::clear(&self.state_dir).map_err(io)?;
        // Before the first complete copy no object should be at the destination but what an unfinished one sent.
        if first && done.existed > 0 {
            tracing::warn!(
                alert = "audit-log-copy-unverified",
                existed = done.existed,
                "no checkpoint was recorded as copied and the destination held objects already: verify the copy with `sluis audit verify`"
            );
        }
        Ok(done)
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<(&'static str, String)>> {
        self.stopped.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the copy until `log-copy.json` is removed.
    ///
    /// The destination's answer is followed by one synced append to the journal, which is open. What stays open: the
    /// object's path is in the journal since before the send, so a process that is killed, or a node that loses power,
    /// between the answer and that line leaves the path alone, and the next run takes that one object as sent. It stops
    /// at the next such object, if there is one. The same holds when the process ends after neither the line nor, in its
    /// place, the journal without the path could be written; the process that saw the answer stays stopped.
    fn stop(&self, journal: &mut Journal, why: &'static str, object: &str) -> Fail {
        *self.held() = Some((why, object.to_owned()));
        if let Err(e) = journal.stop(why, object) {
            tracing::error!(why = %e, "the stop of the copy was not recorded");
            // A checkpoint that was not there keeps its path: the next run then asks for a verification.
            if why != reason::ABSENT
                && let Err(e) = journal.forget(object)
            {
                tracing::error!(why = %e, "the object was not taken out of the record of the copy");
            }
        }
        stopped(why, object)
    }

    /// The audit logs of the boundary: id and origin.
    async fn declared(&self) -> Result<Vec<(String, String)>, Fail> {
        let config = Fail::Failed(reason::CONFIG);
        let doc = self
            .logs
            .get("", "default")
            .await
            .map_err(|_| config)?
            .value;
        let out: Vec<_> = doc
            .logs
            .into_iter()
            .filter(|l| l.kind == AUDIT)
            .map(|l| (l.id, l.origin))
            .collect();
        let usable = !out.is_empty()
            && out.iter().all(|(id, origin)| {
                !id.is_empty() && !id.contains(['/', '.']) && !origin.is_empty()
            });
        usable.then_some(out).ok_or(config)
    }

    /// An object of the source, `None` when there is none.
    async fn find(&self, path: &str) -> Result<Option<Vec<u8>>, Fail> {
        let answer = self
            .source
            .get(BlobGetRequest {
                path: path.to_owned(),
                ..BlobGetRequest::default()
            })
            .await;
        match answer {
            Ok(r) => Ok(Some(r.into_owned().data)),
            Err(e) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => {
                tracing::warn!(code = e.code.as_str(), "the log was not read");
                Err(Fail::Failed(reason::SOURCE))
            }
        }
    }

    /// An object that the checkpoint says is there.
    async fn need(&self, path: &str) -> Result<Vec<u8>, Fail> {
        self.find(path).await?.ok_or(BROKEN)
    }

    /// Tile `(level, n)` of the tree of `size`, and its bytes.
    async fn tile(
        &self,
        prefix: &str,
        size: u64,
        level: u8,
        n: u64,
    ) -> Result<(Vec<tlog_core::Hash>, Vec<u8>), Fail> {
        let width = tree::width(size, level, n);
        let path = format!("{prefix}{}", tree::tile_path(level, n, width));
        let data = self.need(&path).await?;
        let hashes = tree::hashes(&data, width).ok_or(BROKEN)?;
        Ok((hashes, data))
    }

    /// Whether the source of a log is what was copied, grown; `None` when there is nothing new.
    async fn check(&self, id: &str, origin: &str, cursor: &Cursor) -> Result<Option<Plan>, Fail> {
        let prefix = format!("{AUDIT}/{id}/");
        let known = [&cursor.copied, &cursor.target];
        let Some(pointer) = self.find(&format!("{prefix}checkpoint")).await? else {
            return if known.iter().all(|k| k.is_none()) {
                Ok(None)
            } else {
                Err(Fail::Diverged(reason::GONE))
            };
        };
        let head = tree::checkpoint(&pointer).ok_or(BROKEN)?;
        if head.origin != origin || (!cursor.origin.is_empty() && cursor.origin != head.origin) {
            return Err(Fail::Diverged(reason::ORIGIN));
        }
        if known.into_iter().flatten().any(|k| head.size < k.size) {
            return Err(Fail::Diverged(reason::SHRANK));
        }
        let from = cursor.copied.as_ref().map_or(0, |p| p.size);
        if head.size == from {
            let same = cursor
                .copied
                .as_ref()
                .is_none_or(|p| p.root == hex(&head.root));
            return if same {
                Ok(None)
            } else {
                Err(Fail::Diverged(reason::FORKED))
            };
        }
        // The history object is what is copied, and it must state what the pointer states.
        let note = self
            .need(&format!("{prefix}checkpoints/{}", head.size))
            .await?;
        if tree::checkpoint(&note).as_ref() != Some(&head) {
            return Err(BROKEN);
        }
        let mut tiles = Tiles::default();
        let points = [
            Some(head.size),
            known[0].as_ref().map(|p| p.size),
            known[1].as_ref().map(|p| p.size),
        ];
        for size in points.into_iter().flatten() {
            for (level, n) in tree::root_tiles(size) {
                if let Entry::Vacant(at) = tiles.0.entry((level, n)) {
                    let (hashes, _) = self.tile(&prefix, head.size, level, n).await?;
                    at.insert(hashes);
                }
            }
        }
        if tiles.root(head.size) != Some(head.root) {
            return Err(BROKEN);
        }
        for k in known.into_iter().flatten() {
            if tiles.root(k.size).map(|r| hex(&r)) != Some(k.root.clone()) {
                return Err(Fail::Diverged(reason::FORKED));
            }
        }
        Ok(Some(Plan {
            id: id.to_owned(),
            prefix,
            from,
            head,
            note,
            tiles,
        }))
    }

    /// Creates the entry bundles and hash tiles that the checkpoint needs beyond `from`. Each is checked first: a
    /// bundle against its level 0 tile, a hash of a higher tile against the full tile below it. The right edge of the
    /// tree was checked against the signed root.
    async fn send_tree(
        &self,
        p: &mut Plan,
        journal: &mut Journal,
        done: &mut Copied,
    ) -> Result<(), Fail> {
        let size = p.head.size;
        for n in p.from / WIDTH..size.div_ceil(WIDTH) {
            let width = tree::width(size, 0, n);
            let path = format!("{}{}", p.prefix, tree::bundle_path(n, width));
            let bundle = self.need(&path).await?;
            let (hashes, tile) = self.tile(&p.prefix, size, 0, n).await?;
            let entries = tree::entries(&bundle).ok_or(BROKEN)?;
            if entries.len() != hashes.len()
                || entries
                    .iter()
                    .zip(&hashes)
                    .any(|(e, h)| tlog_core::record_hash(e) != *h)
                || p.tiles.0.get(&(0, n)).is_some_and(|t| *t != hashes)
            {
                return Err(BROKEN);
            }
            self.create(journal, path, bundle, false, done).await?;
            let tile_path = format!("{}{}", p.prefix, tree::tile_path(0, n, width));
            self.create(journal, tile_path, tile, false, done).await?;
        }
        let mut level = 1u8;
        while tree::count(size, level) > 0 {
            let (old, new) = (tree::count(p.from, level), tree::count(size, level));
            if new > old {
                for n in old / WIDTH..new.div_ceil(WIDTH) {
                    let (hashes, tile) = self.tile(&p.prefix, size, level, n).await?;
                    for (j, hash) in (0u64..).zip(&hashes) {
                        let (below, _) =
                            self.tile(&p.prefix, size, level - 1, n * WIDTH + j).await?;
                        if tree::subtree_root(&below) != Some(*hash) {
                            return Err(BROKEN);
                        }
                    }
                    let width = tree::width(size, level, n);
                    let path = format!("{}{}", p.prefix, tree::tile_path(level, n, width));
                    self.create(journal, path, tile, false, done).await?;
                }
            }
            level += 1;
        }
        Ok(())
    }

    /// The writer's segments and quarantine objects that were not sent.
    async fn send_beside(
        &self,
        state: &mut State,
        copied: &mut Vec<(String, Point)>,
        journal: &mut Journal,
        done: &mut Copied,
    ) -> Result<(), Fail> {
        let io = |_| Fail::Failed(reason::IO);
        let mut unsaved = 0;
        for prefix in BESIDE {
            let mut token = String::new();
            loop {
                let page = self
                    .source
                    .list(BlobListRequest {
                        prefix: prefix.to_owned(),
                        page_token: token,
                        ..BlobListRequest::default()
                    })
                    .await
                    .map_err(|e| {
                        tracing::warn!(code = e.code.as_str(), "the log was not listed");
                        Fail::Failed(reason::SOURCE)
                    })?
                    .into_owned();
                for path in page.paths {
                    if state.sent.contains(&path) {
                        continue;
                    }
                    self.check_destination(journal, copied).await?;
                    let data = self.need(&path).await?;
                    self.create(journal, path.clone(), data, state.adopt_beside, done)
                        .await?;
                    state.sent.insert(path);
                    unsaved += 1;
                    if unsaved >= SAVE_EVERY {
                        state::save(&self.state_dir, state).map_err(io)?;
                        unsaved = 0;
                    }
                }
                token = page.next_page_token;
                if token.is_empty() {
                    break;
                }
            }
        }
        state::save(&self.state_dir, state).map_err(io)
    }

    /// Creates again each checkpoint of `copied`, and empties the list: the destination that holds the copy says
    /// `already_exists`. One that takes it is empty or another one; the checkpoint is then in it, and the copy stops.
    /// The path is in the journal while there is no answer, so that an `already_exists` after a lost one is not taken
    /// for the copy's: it may be what this question left. The run then asks for a verification and goes on.
    async fn check_destination(
        &self,
        journal: &mut Journal,
        copied: &mut Vec<(String, Point)>,
    ) -> Result<(), Fail> {
        let io = |_| Fail::Failed(reason::IO);
        for (prefix, point) in std::mem::take(copied) {
            let path = format!("{prefix}checkpoints/{}", point.size);
            let note = self.need(&path).await?;
            if tree::checkpoint(&note).map(|c| (c.size, hex(&c.root)))
                != Some((point.size, point.root))
            {
                return Err(BROKEN);
            }
            let new = journal.add([path.clone()]).map_err(io)?;
            let created = self
                .destination
                .create(CreateRequest {
                    path: path.clone(),
                    data: note,
                    ..CreateRequest::default()
                })
                .await;
            match created {
                Ok(_) => return Err(self.stop(journal, reason::ABSENT, &path)),
                Err(e) if e.code == ErrorCode::AlreadyExists => {
                    if new {
                        journal.forget(&path).map_err(io)?;
                    } else {
                        tracing::warn!(
                            alert = "audit-log-copy-unverified",
                            object = path.as_str(),
                            "an earlier question about the copied checkpoint got no answer: verify the copy with `sluis audit verify`"
                        );
                    }
                }
                Err(e) => return Err(not_created(journal, &path, new, e.code)),
            }
        }
        Ok(())
    }

    /// Creates one object. It is in the journal before it goes. `adopt`: one that is there counts as sent even though
    /// no record names it ([`State::adopt_beside`]).
    async fn create(
        &self,
        journal: &mut Journal,
        path: String,
        data: Vec<u8>,
        adopt: bool,
        done: &mut Copied,
    ) -> Result<(), Fail> {
        let io = |_| Fail::Failed(reason::IO);
        let new = journal.add([path.clone()]).map_err(io)?;
        let sha384 = hex(digest(&SHA384, &data).as_ref());
        let created = self
            .destination
            .create(CreateRequest {
                path: path.clone(),
                data,
                ..CreateRequest::default()
            })
            .await;
        match created {
            Ok(answer) if answer.view().etag == sha384 => done.created += 1,
            Ok(_) => return Err(self.stop(journal, reason::DIGEST, &path)),
            Err(e) => match e.code {
                ErrorCode::AlreadyExists if new && !adopt => {
                    return Err(self.stop(journal, reason::FOREIGN, &path));
                }
                ErrorCode::AlreadyExists => done.existed += 1,
                code => return Err(not_created(journal, &path, new, code)),
            },
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const OBJECT: &str = "audit/audit/tile/entries/000";

    /// The journal takes no line for the stop. The process stays stopped; where the journal can be written again without
    /// the path, that holds the stop over a restart too.
    ///
    /// verifies: REQ-BACKUP-123
    #[tokio::test]
    async fn a_stop_that_is_not_appended_still_stops() {
        for mode in [0o500, 0o700] {
            let dir = tempfile::tempdir().unwrap();
            let sockets = Sockets {
                source: dir.path().join("source.sock"),
                destination: dir.path().join("destination.sock"),
            };
            let store = dir.path().join("store.sock");
            let copier = Copier::new(&store, &sockets, dir.path().to_owned()).unwrap();
            state::save(dir.path(), &state::load(dir.path()).unwrap()).unwrap();
            let mut journal = Journal::open(dir.path()).unwrap();
            journal.add([OBJECT.to_owned()]).unwrap();
            journal.unwritable();
            let perms = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(dir.path(), perms).unwrap();

            let diverged = Fail::Diverged(reason::FOREIGN);
            assert_eq!(copier.stop(&mut journal, reason::FOREIGN, OBJECT), diverged);
            assert_eq!(copier.run(1).await, Err(diverged), "{mode:o}");
            let restarted = Copier::new(&store, &sockets, dir.path().to_owned()).unwrap();
            if mode == 0o700 {
                assert_eq!(restarted.run(1).await, Err(diverged));
            }
            let perms = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(dir.path(), perms).unwrap();
        }
    }
}
