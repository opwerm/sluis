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
        ["state/seen/0-zz", "quarantine/aa"]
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

/// The object is stored and the answer does not arrive, for the first object and for the checkpoint; and the process ends
/// after the checkpoint and before the state is saved.
///
/// verifies: REQ-BACKUP-078
#[tokio::test]
async fn a_lost_answer_or_a_state_not_saved_is_repaired() {
    let w = World::new(300).await;
    w.drivers.faults.lose.store(true, Ordering::SeqCst);
    assert_eq!(w.copy().await, Err(Fail::Failed(reason::UNAVAILABLE)));
    let before = std::fs::read(w.state()).unwrap();
    assert_eq!(w.copy().await.unwrap().existed, 1);
    // The state as it was before the checkpoint went: only the target.
    std::fs::write(w.state(), before).unwrap();
    let again = w.copy().await.unwrap();
    assert_eq!((again.created, again.existed), (0, FIRST));
    w.verify();
}

/// verifies: REQ-BACKUP-077
#[tokio::test]
async fn a_lost_cursor_sends_everything_again() {
    let w = World::new(300).await;
    w.copy().await.unwrap();
    std::fs::remove_file(w.state()).unwrap();
    w.drivers.faults.forget();
    let copied = w.copy().await.unwrap();
    assert_eq!((copied.created, copied.existed), (0, FIRST));
    assert_eq!(w.drivers.faults.creates().len(), 8);
    w.verify();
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
    w.drivers.faults.wrong_tag.store(true, Ordering::SeqCst);
    assert_eq!(w.copy().await, Err(Fail::Failed(reason::DIGEST)));
    w.drivers.faults.wrong_tag.store(false, Ordering::SeqCst);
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
