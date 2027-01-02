//! An audit log as the writer lays it out in its blob folder, the two folder drivers of the copy over sockets, and a stand
//! between the copy and its destination that can fail.

#![allow(dead_code)] // each test file uses its part

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atoom_blob_fs::service::Service;
use atoom_blob_fsreadonly::ReadOnly;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use connectrpc::error::ErrorCode;
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult};
use exporter::logcopy::Sockets;
use exporter::logcopy::tree::{bundle_path, tile_path};
use sluis_kit::{Allow, Identities, ServerConfig, Transport, dial, refusal};
use sluis_proto::atoom::blob::v1alpha1::{
    BlobGetRequest, BlobGetResponse, BlobListRequest, BlobListResponse, BlobService,
    BlobServiceClient, BlobServiceExt, CreateRequest, CreateResponse, PutRequest, PutResponse,
};
use sluis_proto::sluis::config::v2alpha1::{AuditLog, LogDecl};
use tlog_core::{Hash, node_hash, record_hash};
use tokio::sync::oneshot;

pub const ORIGIN: &str = "example.test/log/audit";
const KEY_NAME: &str = "test-log";

/// The `AuditLog` document that declares the log of [`Log`].
pub fn audit_log() -> AuditLog {
    let decl = |kind: &str, id: &str| LogDecl {
        kind: kind.into(),
        id: id.into(),
        origin: format!("example.test/log/{id}"),
        ..LogDecl::default()
    };
    AuditLog {
        project: "test".into(),
        logs: vec![decl("audit", "audit"), decl("usage", "usage")],
        lock_mode: "none".into(),
        ..AuditLog::default()
    }
}

fn folder() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    dir
}

/// The root of RFC 6962 section 2.1, apart from the code under test.
fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => Hash(digest(&SHA256, b"").as_ref().try_into().unwrap()),
        1 => leaves[0],
        n => {
            let k = n.next_power_of_two() / 2;
            node_hash(root(&leaves[..k]), root(&leaves[k..]))
        }
    }
}

pub struct Log {
    dir: tempfile::TempDir,
    key: EcdsaKeyPair,
    entries: Vec<Vec<u8>>,
    pub origin: String,
}

impl Log {
    pub fn new() -> Self {
        Self {
            dir: folder(),
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            entries: Vec::new(),
            origin: ORIGIN.into(),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn spki(&self) -> Vec<u8> {
        let mut der = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        der.extend_from_slice(self.key.public_key().as_ref());
        der
    }

    fn key_id(&self) -> [u8; 4] {
        digest(&SHA256, &self.spki()).as_ref()[..4]
            .try_into()
            .unwrap()
    }

    /// The verifier key, as `sluis audit verify --key` takes it.
    pub fn verifier_key(&self) -> String {
        let id: String = self.key_id().iter().map(|b| format!("{b:02x}")).collect();
        let mut data = vec![2u8];
        data.extend(self.spki());
        format!("{KEY_NAME}+{id}+{}", STANDARD.encode(data))
    }

    pub fn put(&self, path: &str, data: &[u8]) {
        let at = self.path().join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, data).unwrap();
    }

    pub fn read(&self, path: &str) -> Vec<u8> {
        std::fs::read(self.path().join(path)).unwrap()
    }

    /// Appends entries up to `size`, or drops those beyond it, and signs a checkpoint.
    pub fn grow(&mut self, size: usize) {
        self.entries.truncate(size);
        for i in self.entries.len()..size {
            self.entries.push(format!("entry {i}").into_bytes());
        }
        self.write();
    }

    /// Changes entry `at` and signs the log again: another log of the same key and origin.
    pub fn rewrite(&mut self, at: usize) {
        self.entries[at] = b"another entry".to_vec();
        self.write();
    }

    /// The tiles, bundles, checkpoint and pointers of the current size, in the writer's order.
    pub fn write(&self) {
        let size = self.entries.len();
        let mut hashes: Vec<Hash> = self.entries.iter().map(|e| record_hash(e)).collect();
        for (n, chunk) in (0u64..).zip(self.entries.chunks(256)) {
            let mut bundle = Vec::new();
            for e in chunk {
                bundle.extend(u16::try_from(e.len()).unwrap().to_be_bytes());
                bundle.extend(e);
            }
            self.put(
                &format!("audit/audit/{}", bundle_path(n, chunk.len() as u64)),
                &bundle,
            );
        }
        let all = hashes.clone();
        let mut level = 0u8;
        while !hashes.is_empty() {
            for (n, chunk) in (0u64..).zip(hashes.chunks(256)) {
                let tile: Vec<u8> = chunk.iter().flat_map(|h| h.0).collect();
                self.put(
                    &format!("audit/audit/{}", tile_path(level, n, chunk.len() as u64)),
                    &tile,
                );
            }
            hashes = hashes
                .as_chunks::<256>()
                .0
                .iter()
                .map(|c| root(c))
                .collect();
            level += 1;
        }
        let text = format!(
            "{}\n{size}\n{}\n",
            self.origin,
            STANDARD.encode(root(&all).0)
        );
        let sig = self
            .key
            .sign(&SystemRandom::new(), text.as_bytes())
            .unwrap();
        let mut line = self.key_id().to_vec();
        line.extend_from_slice(sig.as_ref());
        let note = format!("{text}\n\u{2014} {KEY_NAME} {}\n", STANDARD.encode(line));
        self.put(&format!("audit/audit/checkpoints/{size}"), note.as_bytes());
        self.put("state/writer-state", b"{}");
        self.put("audit/audit/checkpoint", note.as_bytes());
    }
}

/// What the stand before the destination does.
#[derive(Default)]
pub struct Faults {
    /// The paths of every create that was asked for.
    pub creates: Mutex<Vec<String>>,
    /// Refuse every create with this code.
    pub refuse: Mutex<Option<ErrorCode>>,
    /// Creates that still pass; after them the destination is gone. `None`: all pass.
    pub left: Mutex<Option<u64>>,
    /// Creates that still answer; the next is stored and never answered, so that the caller can be ended there.
    pub stall: Mutex<Option<u64>>,
    /// The next create makes this folder read-only before it answers.
    pub lock: Mutex<Option<PathBuf>>,
    /// The next create reaches the store and its answer is lost.
    pub lose: AtomicBool,
    /// Answer with another tag than the object's.
    pub wrong_tag: AtomicBool,
    /// Every `get` and `list`: the copy has no right to them.
    pub reads: AtomicU64,
}

impl Faults {
    pub fn creates(&self) -> Vec<String> {
        self.creates.lock().unwrap().clone()
    }

    pub fn forget(&self) {
        self.creates.lock().unwrap().clear();
    }
}

struct Stand {
    faults: Arc<Faults>,
    driver: BlobServiceClient<Transport>,
}

impl BlobService for Stand {
    async fn create(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, CreateRequest>,
    ) -> ServiceResult<CreateResponse> {
        let request = r.to_owned_message();
        self.faults
            .creates
            .lock()
            .unwrap()
            .push(request.path.clone());
        if let Some(code) = *self.faults.refuse.lock().unwrap() {
            return Err(refusal(code, "engine", ""));
        }
        {
            let mut left = self.faults.left.lock().unwrap();
            if let Some(n) = left.as_mut() {
                if *n == 0 {
                    return Err(refusal(ErrorCode::Unavailable, "engine", ""));
                }
                *n -= 1;
            }
        }
        let stall = {
            let mut stall = self.faults.stall.lock().unwrap();
            match stall.as_mut() {
                Some(0) => true,
                Some(n) => {
                    *n -= 1;
                    false
                }
                None => false,
            }
        };
        if let Some(folder) = self.faults.lock.lock().unwrap().take() {
            let read_only = std::os::unix::fs::PermissionsExt::from_mode(0o500);
            std::fs::set_permissions(folder, read_only).unwrap();
        }
        let created = self.driver.create(request).await;
        if stall {
            std::future::pending::<()>().await;
        }
        if self.faults.lose.swap(false, Ordering::SeqCst) {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let etag = created?.into_owned().etag;
        let etag = if self.faults.wrong_tag.load(Ordering::SeqCst) {
            "00".to_owned()
        } else {
            etag
        };
        Response::ok(CreateResponse {
            etag,
            ..CreateResponse::default()
        })
    }

    async fn put(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, PutRequest>,
    ) -> ServiceResult<PutResponse> {
        Err(refusal(ErrorCode::PermissionDenied, "rule", ""))
    }

    async fn get(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, BlobGetRequest>,
    ) -> ServiceResult<BlobGetResponse> {
        self.faults.reads.fetch_add(1, Ordering::SeqCst);
        Err(refusal(ErrorCode::PermissionDenied, "rule", ""))
    }

    async fn list(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, BlobListRequest>,
    ) -> ServiceResult<BlobListResponse> {
        self.faults.reads.fetch_add(1, Ordering::SeqCst);
        Err(refusal(ErrorCode::PermissionDenied, "rule", ""))
    }
}

/// Serves `router` to exporter@, which is this process.
pub async fn serve(socket: &Path, actor: &'static str, router: Router) -> oneshot::Sender<()> {
    let me = rustix::process::geteuid().as_raw();
    let cfg = ServerConfig {
        actor,
        boundary: "dev".into(),
        socket: socket.to_path_buf(),
        mode: 0o600,
        socket_gid: None,
        allow: Allow::Exact("exporter"),
        default_deadline: Duration::from_secs(60),
    };
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(sluis_kit::serve_reading_with(
        cfg,
        sluis_kit::BACKUP_MESSAGE_MAX,
        router,
        async move {
            let _ = rx.await;
        },
        Identities::with(0, move |u| (u == me).then_some(("exporter", 0))),
    ));
    for _ in 0..500 {
        if socket.exists() {
            return tx;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no socket");
}

/// The two folder drivers of the copy: the read-only one over the log's folder, the write-once one over a folder of its
/// own, behind the stand.
pub struct Drivers {
    pub sockets: Sockets,
    pub faults: Arc<Faults>,
    destination: tempfile::TempDir,
    run: PathBuf,
    stops: Vec<oneshot::Sender<()>>,
}

impl Drivers {
    pub async fn new(log: &Log, run: &Path) -> Self {
        let destination = folder();
        let sockets = Sockets {
            source: run.join("log-source.sock"),
            destination: run.join("log-copy.sock"),
        };
        let me = rustix::process::geteuid().as_raw();
        let source = atoom_blob_fsdir::Fs::open_read_only(log.path(), me).unwrap();
        let store = atoom_blob_fs::Fs::open(destination.path()).unwrap();
        let driver = run.join("driver.sock");
        let faults = Arc::new(Faults::default());
        let mut stops = vec![
            serve(&sockets.source, "drv", ReadOnly(source).router()).await,
            serve(&driver, "drv", Service(store).router()).await,
        ];
        let dialed = dial(&driver);
        let stand = Stand {
            faults: Arc::clone(&faults),
            driver: BlobServiceClient::new(
                dialed.transport(),
                dialed
                    .config()
                    .with_default_max_message_size(sluis_kit::BACKUP_MESSAGE_MAX),
            ),
        };
        stops.push(
            serve(
                &sockets.destination,
                "drv",
                Arc::new(stand).register(Router::new()),
            )
            .await,
        );
        Self {
            sockets,
            faults,
            destination,
            run: run.to_path_buf(),
            stops,
        }
    }

    /// The destination's folder.
    pub fn destination(&self) -> &Path {
        self.destination.path()
    }

    pub fn holds(&self, path: &str) -> bool {
        self.destination().join(path).exists()
    }
}
