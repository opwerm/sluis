//! The copy of the audit log (ADR 0082) between the two folder drivers, over sockets. A copy is checked with the verifier
//! of the product, `sluis audit verify`, built from `cli/sluis`: a missing Go toolchain is a failure, never a skip.
//!
//! The job around it (the interval, the lease, the run after an archive) is in `tests/backup.rs`.
#![allow(refining_impl_trait)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/log.rs"]
mod log;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use buffa::Message as _;
use connectrpc::error::ErrorCode;
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream};
use exporter::logcopy::{Copied, Copier, Fail, Sockets, reason};
use log::{Drivers, Log, serve};
use sluis_kit::refusal;
use sluis_proto::sluis::store::v2alpha1::{
    GetRequest, GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, Item, ListRequest,
    ListResponse, StoreService, StoreServiceExt, WatchRequest, WatchResponse, WriteRequest,
    WriteResponse,
};
use sluis_proto::sluis::r#type::v2alpha1::Address;

/// store@ with one item, `AuditLog`.
struct Config(Option<Vec<u8>>);

impl StoreService for Config {
    async fn get(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, GetRequest>,
    ) -> ServiceResult<GetResponse> {
        let Some(value) = self.0.clone().filter(|_| r.address.kind == "audit-log") else {
            return Err(refusal(ErrorCode::NotFound, "absent", ""));
        };
        Response::ok(GetResponse {
            item: Some(Item {
                address: Address {
                    kind: r.address.kind.to_string(),
                    id: r.address.id.to_string(),
                    ..Address::default()
                }
                .into(),
                version: 1,
                value,
                ..Item::default()
            })
            .into(),
            ..GetResponse::default()
        })
    }

    async fn list(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn write(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, WriteRequest>,
    ) -> ServiceResult<WriteResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn list_tenants(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, sluis_proto::sluis::store::v2alpha1::ListTenantsRequest>,
    ) -> ServiceResult<sluis_proto::sluis::store::v2alpha1::ListTenantsResponse> {
        Err(connectrpc::ConnectError::new(
            connectrpc::error::ErrorCode::Unimplemented,
            "not served by this fake",
        ))
    }

    async fn get_signed_config(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetSignedConfigRequest>,
    ) -> ServiceResult<GetSignedConfigResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn watch(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, WatchRequest>,
    ) -> ServiceResult<ServiceStream<WatchResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

/// A log of `size` entries with a segment and a quarantine object, its drivers, and a copier.
struct World {
    log: Log,
    drivers: Drivers,
    copier: Copier,
    run: tempfile::TempDir,
    _store: tokio::sync::oneshot::Sender<()>,
}

/// What a first copy of 300 entries creates: 2 bundles, 2 tiles of level 0, 1 of level 1, a segment, a quarantine object
/// and the checkpoint.
const FIRST: u64 = 8;

impl World {
    async fn new(size: usize) -> Self {
        let mut log = Log::new();
        log.put("state/seen/1-aa", b"segment one");
        log.put("quarantine/bb", b"a refused record");
        log.grow(size);
        let run = tempfile::tempdir().unwrap();
        let drivers = Drivers::new(&log, run.path()).await;
        let store = run.path().join("store.sock");
        let config = Config(Some(log::audit_log().encode_to_vec()));
        let stop = serve(
            &store,
            "store",
            std::sync::Arc::new(config).register(Router::new()),
        )
        .await;
        std::fs::create_dir(run.path().join("state")).unwrap();
        let copier = Copier::new(&store, &drivers.sockets, run.path().join("state")).unwrap();
        Self {
            log,
            drivers,
            copier,
            run,
            _store: stop,
        }
    }

    fn state(&self) -> PathBuf {
        self.run.path().join("state/log-copy.json")
    }

    /// The record of what the copy under way has sent.
    fn journal(&self) -> PathBuf {
        self.run.path().join("state/log-copy.sending")
    }

    async fn copy(&self) -> Result<Copied, Fail> {
        self.copier.run(1_000).await
    }

    /// The destination alone passes the product's verifier; returns the report.
    fn verify(&self) -> String {
        let out = Command::new(verifier())
            .args(["audit", "verify"])
            .arg(self.drivers.destination().join("audit/audit"))
            .arg("--key")
            .arg(self.log.verifier_key())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "sluis audit verify refused the copy:\n{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        text
    }

    fn no_checkpoint(&self, size: u64) {
        assert!(
            !self
                .drivers
                .holds(&format!("audit/audit/checkpoints/{size}")),
            "an unfinished copy left a checkpoint"
        );
    }

    fn no_pointers(&self) {
        assert!(!self.drivers.holds("audit/audit/checkpoint"));
        assert!(!self.drivers.holds("state/writer-state"));
        assert_eq!(self.drivers.faults.reads.load(Ordering::SeqCst), 0);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// `sluis`, built once from the tree.
fn verifier() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bin = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sluis-verify");
        let out = Command::new("go")
            .current_dir(root)
            .args(["build", "-o"])
            .arg(&bin)
            .arg("./cli/sluis")
            .output()
            .expect("go build: is Go on the PATH (devbox)?");
        assert!(
            out.status.success(),
            "go build of cli/sluis failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        bin
    })
}

/// verifies: REQ-BACKUP-077, REQ-BACKUP-078
#[tokio::test]
async fn a_copy_verifies_from_the_destination_alone() {
    let w = World::new(300).await;
    let copied = w.copy().await.unwrap();
    assert_eq!(
        copied,
        Copied {
            created: FIRST,
            existed: 0,
            entries: 300
        }
    );
    assert!(w.verify().contains("300 entries"));
    w.no_pointers();
    let creates = w.drivers.faults.creates();
    assert_eq!(creates.last().unwrap(), "audit/audit/checkpoints/300");
    for path in creates {
        let there = std::fs::read(w.drivers.destination().join(&path)).unwrap();
        assert_eq!(there, w.log.read(&path), "{path}");
    }
    assert_eq!(w.copier.completed_at(), Some(1_000));
}

/// verifies: REQ-BACKUP-077
#[tokio::test]
async fn a_second_run_sends_only_what_is_new() {
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    w.drivers.faults.forget();
    assert_eq!(w.copy().await.unwrap(), Copied::default());
    assert!(w.drivers.faults.creates().is_empty());

    w.log.put("state/seen/2-cc", b"segment two");
    w.log.grow(600);
    w.copy().await.unwrap();
    assert_eq!(
        w.drivers.faults.creates(),
        [
            "audit/audit/checkpoints/300",
            "audit/audit/tile/entries/001",
            "audit/audit/tile/0/001",
            "audit/audit/tile/entries/002.p/88",
            "audit/audit/tile/0/002.p/88",
            "audit/audit/tile/1/000.p/2",
            "state/seen/2-cc",
            "audit/audit/checkpoints/600",
        ]
    );
    let report = w.verify();
    assert!(
        report.contains("600 entries") && report.contains("2 checkpoints"),
        "{report}"
    );
    w.no_pointers();
}

/// The writer names a segment by an older hour and a digest, and a quarantine object by a digest, so an object can
/// appear below one that was sent: the copy remembers every path, not the last one.
///
/// verifies: REQ-BACKUP-077
#[tokio::test]
async fn an_object_that_sorts_before_those_sent_is_still_sent() {
    let w = World::new(300).await;
    w.copy().await.unwrap();
    w.drivers.faults.forget();

    w.log.put("state/seen/0-zz", b"a segment of an older hour");
    w.log.put("quarantine/aa", b"another refused record");
    w.copy().await.unwrap();
    assert_eq!(
        w.drivers.faults.creates(),
        [
            "audit/audit/checkpoints/300",
            "state/seen/0-zz",
            "quarantine/aa"
        ]
    );
}

/// The destination goes away before each object in turn. No checkpoint is there while its objects are not, and the next
/// run finishes the copy.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_copy_that_stops_anywhere_is_finished_by_the_next() {
    for passed in 0..FIRST {
        let w = World::new(300).await;
        *w.drivers.faults.left.lock().unwrap() = Some(passed);
        assert_eq!(
            w.copy().await,
            Err(Fail::Failed(reason::UNAVAILABLE)),
            "after {passed}"
        );
        w.no_checkpoint(300);
        assert_eq!(w.copier.completed_at(), None);
        *w.drivers.faults.left.lock().unwrap() = None;
        let copied = w.copy().await.unwrap();
        // Once only the checkpoint is left, the segment and the quarantine object are saved as sent and are not tried.
        let existed = if passed == FIRST - 1 {
            passed - 2
        } else {
            passed
        };
        assert_eq!(
            (copied.created, copied.existed),
            (FIRST - passed, existed),
            "after {passed}"
        );
        w.verify();
        w.no_pointers();
    }
}

/// The object is stored and the answer does not arrive, for the first object and for the checkpoint. The next run goes on.
///
/// verifies: REQ-BACKUP-078, REQ-BACKUP-123
#[tokio::test]
async fn a_lost_answer_is_repaired() {
    let w = World::new(300).await;
    w.drivers.faults.lose.store(true, Ordering::SeqCst);
    assert_eq!(w.copy().await, Err(Fail::Failed(reason::UNAVAILABLE)));
    assert_eq!(w.copy().await.unwrap().existed, 1);
    w.verify();
}

/// The copy ends after an object arrived and before anything records the answer, at each object in turn: the process
/// died, or the lease was lost. The next run knows it was sending the object and goes on.
///
/// verifies: REQ-BACKUP-078, REQ-BACKUP-123
#[tokio::test]
async fn a_copy_that_ends_after_a_send_goes_on() {
    for passed in 0..FIRST {
        let w = World::new(300).await;
        *w.drivers.faults.stall.lock().unwrap() = Some(passed);
        // The copy is dropped once the create that gets no answer is in the store.
        let stored = async {
            loop {
                let asked = w.drivers.faults.creates();
                let last = asked.len() as u64 == passed + 1;
                if last && w.drivers.holds(asked.last().unwrap()) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            done = w.copy() => panic!("after {passed}: the copy ended: {done:?}"),
            () = stored => {}
        }
        *w.drivers.faults.stall.lock().unwrap() = None;
        let copied = w.copy().await.unwrap();
        // With only the checkpoint left, the segment and the quarantine object are recorded as sent and are not tried.
        let tried = if passed == FIRST - 1 {
            FIRST - 2
        } else {
            FIRST
        };
        assert_eq!(copied.created + copied.existed, tried, "after {passed}");
        w.verify();
        assert!(!w.journal().exists(), "a complete copy keeps no record");
    }
}

/// Another log in the same place, as with one prefix for two logs: the first object that is there ends the copy, and a
/// later run asks nothing of the destination. Nothing of the other log changes.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn another_log_in_the_same_place_stops_at_the_first_object() {
    let first = World::new(300).await;
    first.copy().await.unwrap();
    let mut second = World::new(0).await;
    second.log.grow(300);
    second.log.rewrite(0);
    copy_tree(first.drivers.destination(), second.drivers.destination());
    assert_eq!(second.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    assert_eq!(
        second.drivers.faults.creates(),
        ["audit/audit/tile/entries/000"]
    );
    second.drivers.faults.forget();
    for _ in 0..2 {
        assert_eq!(second.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    }
    assert!(second.drivers.faults.creates().is_empty());
    assert_eq!(second.copier.completed_at(), None);
    first.verify();
}

/// A log-copy.json that is gone or older than the destination stops the copy until the operator gives it an empty
/// destination.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn a_lost_or_older_record_stops_the_copy() {
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    let older = std::fs::read(w.state()).unwrap();

    w.log.grow(600);
    w.copy().await.unwrap();
    std::fs::write(w.state(), &older).unwrap();
    w.drivers.faults.forget();
    assert_eq!(
        w.copy().await,
        Err(Fail::Diverged(reason::FOREIGN)),
        "older"
    );
    // The checkpoint that the older record names is there, so the first new object tells.
    assert_eq!(
        w.drivers.faults.creates(),
        [
            "audit/audit/checkpoints/300",
            "audit/audit/tile/entries/001"
        ]
    );

    std::fs::remove_file(w.state()).unwrap();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)), "lost");

    for entry in std::fs::read_dir(w.drivers.destination()).unwrap() {
        std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
    }
    std::fs::remove_file(w.state()).unwrap();
    w.copy().await.unwrap();
    assert!(w.verify().contains("600 entries"));
}

/// A state of a release that recorded less: it named the checkpoint it was sending towards and saved the segments only
/// now and then. What that covers counts as sent, and the first complete copy ends the allowance.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn a_state_of_an_earlier_release_goes_on() {
    // Cut before the checkpoint: a target, and none of the segments saved.
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    let mut old: serde_json::Value =
        serde_json::from_slice(&std::fs::read(w.state()).unwrap()).unwrap();
    let copied = old["logs"]["audit"]["copied"].take();
    old["logs"]["audit"] = serde_json::json!({"origin": w.log.origin, "target": copied});
    old["sent"] = serde_json::json!([]);
    old.as_object_mut().unwrap().remove("version");
    old.as_object_mut().unwrap().remove("completed_at");
    std::fs::write(w.state(), serde_json::to_vec(&old).unwrap()).unwrap();
    std::fs::remove_file(w.drivers.destination().join("audit/audit/checkpoints/300")).unwrap();
    w.log.grow(600);
    w.copy().await.unwrap();
    assert!(w.verify().contains("600 entries"));

    // Cut among the segments of a log that had not grown: no target.
    let mut old: serde_json::Value =
        serde_json::from_slice(&std::fs::read(w.state()).unwrap()).unwrap();
    old["sent"] = serde_json::json!([]);
    old.as_object_mut().unwrap().remove("version");
    std::fs::write(w.state(), serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!(w.copy().await.unwrap().existed, 2);

    // The allowance is over: an object that the state does not name stops the copy.
    let mut new: serde_json::Value =
        serde_json::from_slice(&std::fs::read(w.state()).unwrap()).unwrap();
    new["sent"] = serde_json::json!([]);
    std::fs::write(w.state(), serde_json::to_vec(&new).unwrap()).unwrap();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
}

/// A state of an earlier release allows only what it was sending: a later object that is there stops the copy.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn a_state_of_an_earlier_release_allows_no_other_object() {
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    let mut old: serde_json::Value =
        serde_json::from_slice(&std::fs::read(w.state()).unwrap()).unwrap();
    old.as_object_mut().unwrap().remove("version");
    std::fs::write(w.state(), serde_json::to_vec(&old).unwrap()).unwrap();
    w.log.grow(600);
    let at = w.drivers.destination().join("audit/audit/tile/entries/001");
    std::fs::write(at, b"another log's").unwrap();
    w.drivers.faults.forget();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    assert_eq!(
        w.drivers.faults.creates(),
        [
            "audit/audit/checkpoints/300",
            "audit/audit/tile/entries/001"
        ]
    );
}

/// A copier of the same state folder in a process that starts now.
fn restarted(w: &World) -> Copier {
    let store = w.run.path().join("store.sock");
    Copier::new(&store, &w.drivers.sockets, w.run.path().join("state")).unwrap()
}

/// The stop is recorded: after a restart nothing is asked of the destination, also when the object is gone, until
/// log-copy.json is removed.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn a_stop_survives_a_restart() {
    let w = World::new(300).await;
    let object = w.drivers.destination().join("audit/audit/tile/entries/000");
    std::fs::create_dir_all(object.parent().unwrap()).unwrap();
    std::fs::write(&object, b"another log's").unwrap();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    std::fs::remove_file(&object).unwrap();
    w.drivers.faults.forget();
    let copier = restarted(&w);
    assert_eq!(copier.run(2).await, Err(Fail::Diverged(reason::FOREIGN)));
    assert!(w.drivers.faults.creates().is_empty());
    w.no_checkpoint(300);

    std::fs::remove_file(w.state()).unwrap();
    copier.run(3).await.unwrap();
    w.verify();
}

/// The state folder stops taking new files between the send and the answer: the copy still ends as diverged, and so does
/// every later run.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn a_stop_holds_when_the_state_folder_turns_read_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let w = World::new(300).await;
    let object = w.drivers.destination().join("audit/audit/tile/entries/000");
    std::fs::create_dir_all(object.parent().unwrap()).unwrap();
    std::fs::write(&object, b"another log's").unwrap();
    let folder = w.run.path().join("state");
    *w.drivers.faults.lock.lock().unwrap() = Some(folder.clone());
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    w.drivers.faults.forget();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FOREIGN)));
    assert_eq!(
        restarted(&w).run(2).await,
        Err(Fail::Diverged(reason::FOREIGN))
    );
    assert!(w.drivers.faults.creates().is_empty());
    w.no_checkpoint(300);
}

/// A destination that answers with another tag than the object's holds something else: the copy stops there for good.
///
/// verifies: REQ-BACKUP-078, REQ-BACKUP-123
#[tokio::test]
async fn another_tag_than_the_objects_stops_the_copy() {
    let w = World::new(300).await;
    w.drivers.faults.wrong_tag.store(true, Ordering::SeqCst);
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::DIGEST)));
    w.drivers.faults.wrong_tag.store(false, Ordering::SeqCst);
    w.drivers.faults.forget();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::DIGEST)));
    assert_eq!(
        restarted(&w).run(2).await,
        Err(Fail::Diverged(reason::DIGEST))
    );
    assert!(w.drivers.faults.creates().is_empty());
    w.no_checkpoint(300);
}

thread_local! {
    static LINES: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Keeps the log lines of each thread apart. Each test runs its copy on its own thread.
struct Lines;

/// For the process, once: a thread's own subscriber misses callsites that another test reached first.
fn capture() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(|| Lines)
                .finish(),
        )
        .unwrap();
    });
}

/// What this test's thread logged.
fn logged() -> String {
    LINES.with_borrow(|l| String::from_utf8_lossy(l).into_owned())
}

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LINES.with_borrow_mut(|l| l.extend_from_slice(b));
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A destination that takes the checkpoint recorded as copied is empty or another one: nothing else goes to it.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_destination_without_the_copied_checkpoint_stops_the_copy() {
    for grown in [600, 300] {
        let mut w = World::new(300).await;
        w.copy().await.unwrap();
        for entry in std::fs::read_dir(w.drivers.destination()).unwrap() {
            std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
        }
        if grown == 300 {
            w.log.put("state/seen/2-cc", b"segment two");
        } else {
            w.log.grow(grown);
        }
        w.drivers.faults.forget();
        assert_eq!(w.copy().await, Err(Fail::Diverged(reason::ABSENT)));
        assert_eq!(
            w.drivers.faults.creates(),
            ["audit/audit/checkpoints/300"],
            "{grown}"
        );
        w.drivers.faults.forget();
        assert_eq!(
            restarted(&w).run(2).await,
            Err(Fail::Diverged(reason::ABSENT))
        );
        assert!(w.drivers.faults.creates().is_empty());

        std::fs::remove_dir_all(w.drivers.destination().join("audit")).unwrap();
        std::fs::remove_file(w.state()).unwrap();
        w.copy().await.unwrap();
        w.verify();
    }
}

/// The answer for the checkpoint asked again is lost: the next run cannot tell who put it there, says so and goes on.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_lost_answer_for_the_copied_checkpoint_asks_for_a_verification() {
    capture();
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    w.log.grow(600);
    w.drivers.faults.lose.store(true, Ordering::SeqCst);
    assert_eq!(w.copy().await, Err(Fail::Failed(reason::UNAVAILABLE)));
    assert!(!logged().contains("audit-log-copy-unverified"));
    w.copy().await.unwrap();
    assert!(logged().contains("audit-log-copy-unverified"));
    assert!(w.verify().contains("600 entries"));
}

/// An answer that did arrive is not asked about again: a copy that is cut later goes on without a warning.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn an_answered_checkpoint_raises_nothing_later() {
    capture();
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    w.log.grow(600);
    *w.drivers.faults.left.lock().unwrap() = Some(2);
    w.copy().await.unwrap_err();
    *w.drivers.faults.left.lock().unwrap() = None;
    w.copy().await.unwrap();
    assert!(!logged().contains("audit-log-copy-unverified"));
}

/// The stop is looked for before the state is read: a state that changes at that moment does not lift it.
///
/// verifies: REQ-BACKUP-123
#[tokio::test]
async fn a_stop_is_looked_for_before_the_state_is_read() {
    let w = World::new(300).await;
    w.drivers.faults.wrong_tag.store(true, Ordering::SeqCst);
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::DIGEST)));
    std::fs::write(w.state(), b"{").unwrap();
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::DIGEST)));
    assert_eq!(
        restarted(&w).run(2).await,
        Err(Fail::Diverged(reason::DIGEST))
    );
}

/// A first copy that did not finish and is resumed takes what is there as its own, and says so.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_resumed_first_copy_asks_for_a_verification() {
    capture();
    let w = World::new(300).await;
    w.drivers.faults.lose.store(true, Ordering::SeqCst);
    w.copy().await.unwrap_err();
    assert_eq!(w.copy().await.unwrap().existed, 1);
    assert!(
        logged().contains("audit-log-copy-unverified"),
        "{}",
        logged()
    );
}

/// A state file that is not the copy's stops it: without it a fork would not be told.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_damaged_cursor_stops_the_copy() {
    let w = World::new(300).await;
    std::fs::write(w.state(), b"{").unwrap();
    assert_eq!(w.copy().await, Err(Fail::Failed(reason::IO)));
    assert!(w.drivers.faults.creates().is_empty());
}

/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_refused_or_absent_destination_fails_the_copy() {
    let w = World::new(300).await;
    for (code, why) in [
        (ErrorCode::PermissionDenied, reason::REFUSED),
        (ErrorCode::ResourceExhausted, reason::REFUSED),
        (ErrorCode::Unavailable, reason::UNAVAILABLE),
    ] {
        *w.drivers.faults.refuse.lock().unwrap() = Some(code);
        assert_eq!(w.copy().await, Err(Fail::Failed(why)));
    }
    *w.drivers.faults.refuse.lock().unwrap() = None;
    w.no_checkpoint(300);
    assert_eq!(w.copier.completed_at(), None);

    // No driver at the destination's socket.
    let sockets = Sockets {
        destination: w.run.path().join("nobody.sock"),
        ..w.drivers.sockets.clone()
    };
    let store = w.run.path().join("store.sock");
    let copier = Copier::new(&store, &sockets, w.run.path().join("state")).unwrap();
    assert_eq!(copier.run(1).await, Err(Fail::Failed(reason::UNAVAILABLE)));
    w.no_checkpoint(300);
}

/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_source_that_is_not_the_log_grown_sends_nothing() {
    let mut w = World::new(300).await;
    w.copy().await.unwrap();
    w.drivers.faults.forget();
    let copy = |why| Err::<Copied, _>(Fail::Diverged(why));

    w.log.grow(200);
    assert_eq!(w.copy().await, copy(reason::SHRANK));
    w.log.grow(300);
    w.log.rewrite(10);
    assert_eq!(w.copy().await, copy(reason::FORKED), "the same size");
    w.log.grow(700);
    assert_eq!(w.copy().await, copy(reason::FORKED), "grown past the copy");
    w.log.origin = "example.test/log/other".into();
    w.log.write();
    assert_eq!(w.copy().await, copy(reason::ORIGIN));
    std::fs::remove_file(w.log.path().join("audit/audit/checkpoint")).unwrap();
    assert_eq!(w.copy().await, copy(reason::GONE));
    assert!(w.drivers.faults.creates().is_empty());
    w.verify();
}

/// A log that forked after a copy began and before it finished is told by the checkpoint the copy was sending towards.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_fork_after_an_unfinished_copy_is_told() {
    let mut w = World::new(300).await;
    *w.drivers.faults.left.lock().unwrap() = Some(3);
    w.copy().await.unwrap_err();
    *w.drivers.faults.left.lock().unwrap() = None;
    w.drivers.faults.forget();
    w.log.rewrite(10);
    w.log.grow(400);
    assert_eq!(w.copy().await, Err(Fail::Diverged(reason::FORKED)));
    assert!(w.drivers.faults.creates().is_empty());
}

/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_source_object_that_does_not_fit_its_checkpoint_stops_the_copy() {
    for (path, change) in [
        ("audit/audit/tile/entries/000", true),
        ("audit/audit/tile/entries/001.p/44", false),
        ("audit/audit/tile/0/000", true),
        ("audit/audit/tile/1/000.p/1", true),
        ("audit/audit/checkpoints/300", false),
    ] {
        let w = World::new(300).await;
        if change {
            let mut data = w.log.read(path);
            *data.last_mut().unwrap() ^= 1;
            w.log.put(path, &data);
        } else {
            std::fs::remove_file(w.log.path().join(path)).unwrap();
        }
        assert_eq!(
            w.copy().await,
            Err(Fail::Failed(reason::BROKEN)),
            "{path} {change}"
        );
        w.no_checkpoint(300);
    }
}

/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn no_log_yet_or_no_declaration() {
    let w = World::new(0).await;
    std::fs::remove_dir_all(w.log.path().join("audit")).unwrap();
    let copied = w.copy().await.unwrap();
    assert_eq!(copied.entries, 0);
    let absent = w.run.path().join("absent.sock");
    let _stop = serve(
        &absent,
        "store",
        std::sync::Arc::new(Config(None)).register(Router::new()),
    )
    .await;
    let copier = Copier::new(&absent, &w.drivers.sockets, w.run.path().join("state")).unwrap();
    assert_eq!(copier.run(1).await, Err(Fail::Failed(reason::CONFIG)));
}
