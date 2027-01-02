//! The backup job against stand-ins for store@ (with `ListTenants` and the lease), the blob driver and the audit
//! transport. Every call between them is Connect over `proto/`, and every archive is opened with a key of the test.
#![allow(refining_impl_trait)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/log.rs"]
mod log;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use atoom_blocks_state::atoom::state::v1alpha1::{
    ListTenantsRequest, ListTenantsResponse, StateService, StateServiceExt,
};
use aws_lc_rs::agreement::{self, ECDH_P384, ParsedPublicKey, PrivateKey, UnparsedPublicKey};
use buffa::Message as _;
use buffa_types::google::protobuf::Duration as Wire;
use common::{FakeSpool, SpoolSvc};
use connectrpc::error::ErrorCode;
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream};
use exporter::audit::Auditor;
use exporter::backup::state::{Dir, Record, State};
use exporter::backup::{Config, CopyOutcome, Job, Outcome, Timing};
use exporter::logcopy::Sockets;
use exporter::run::{Settings, Waiting};
use log::{Drivers, Log as AuditLogFiles};
use sluis_backup::pair::{AgreeError, PAIR_METHOD, PairKey, PairRecipient, open_pair};
use sluis_backup::sluis::{LABELS, backed_up_kinds};
use sluis_backup::{
    About, ArchiveKey, Builder, Error, Identity, Index, Item as ArchiveItem, Labels, Reader,
    Recipient, Stanza, wrap_for,
};
use sluis_kit::{Allow, BACKUP_ARCHIVE_MAX, Identities, ServerConfig, refusal};
use sluis_proto::atoom::blob::v1alpha1::{
    BlobGetRequest, BlobGetResponse, BlobListRequest, BlobListResponse, BlobService,
    BlobServiceExt, CreateRequest, CreateResponse, PutRequest, PutResponse,
};
use sluis_proto::atoom::transport::v1alpha1::TransportServiceExt;
use sluis_proto::sluis::config::v2alpha1::{BackupPlan, BackupRecipient, Boundary};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;
use sluis_proto::sluis::store::v2alpha1::{
    GetRequest, GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, Item, ListRequest,
    ListResponse, StoreService, StoreServiceExt, Verb, WatchRequest, WatchResponse, WriteRequest,
    WriteResponse,
};
use sluis_proto::sluis::r#type::v2alpha1::Address;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

// ---------------------------------------------------------------- store@

/// (kind, tenant, id).
type Key = (String, String, String);

#[derive(Default)]
struct Vault {
    items: BTreeMap<Key, Vec<u8>>,
    /// Every `list` and `list_tenants`, in order: `list <kind> <tenant>`, `tenants <kind>`.
    calls: Vec<String>,
    /// The lease: its version and whether it is held.
    lease: (u64, bool),
    /// Items that appear when a `list` of the kind named first is answered.
    appear: Vec<(String, Key, Vec<u8>)>,
    /// Kinds whose next page token is refused, once for each entry.
    expire: Vec<String>,
    /// Kinds whose page tokens are refused always.
    expired: BTreeSet<String>,
    /// Kinds whose tenant token is refused once.
    expire_tenants: Vec<String>,
}

#[derive(Default)]
struct Store {
    vault: Mutex<Vault>,
    /// Every write of the lease is refused as lost after the list of this kind began, and the list waits.
    steal_at: Mutex<Option<String>>,
    stolen: AtomicBool,
    down: AtomicBool,
    /// The reads of this config kind are refused.
    unread: Mutex<Option<&'static str>>,
    /// A renewal of the lease is applied at once and answered a second later.
    slow_renewal: AtomicBool,
}

impl Store {
    fn put(&self, kind: &str, tenant: &str, id: &str, value: &[u8]) {
        self.vault
            .lock()
            .unwrap()
            .items
            .insert((kind.into(), tenant.into(), id.into()), value.to_vec());
    }

    fn calls(&self) -> Vec<String> {
        self.vault.lock().unwrap().calls.clone()
    }
}

fn wire(k: &Key, value: &[u8]) -> Item {
    Item {
        address: Address {
            kind: k.0.clone(),
            tenant: k.1.clone(),
            id: k.2.clone(),
            ..Address::default()
        }
        .into(),
        version: 1,
        value: value.to_vec(),
        ..Item::default()
    }
}

struct StoreSvc(Arc<Store>);

impl StoreService for StoreSvc {
    async fn get(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, GetRequest>,
    ) -> ServiceResult<GetResponse> {
        if *self.0.unread.lock().unwrap() == Some(r.address.kind) {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let key = (
            r.address.kind.to_string(),
            r.address.tenant.to_string(),
            r.address.id.to_string(),
        );
        match self.0.vault.lock().unwrap().items.get(&key) {
            Some(v) => Response::ok(GetResponse {
                item: Some(wire(&key, v)).into(),
                ..GetResponse::default()
            }),
            None => Err(refusal(ErrorCode::NotFound, "absent", "")),
        }
    }

    /// A page holds one item, so that every kind with two has a token.
    async fn list(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        let (kind, tenant, token) = (
            r.kind.to_string(),
            r.tenant.to_string(),
            r.page_token.to_string(),
        );
        let config = matches!(kind.as_str(), "backup-plan" | "boundary");
        if *self.0.unread.lock().unwrap() == Some(kind.as_str()) {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        if self.0.down.load(Ordering::SeqCst) && !config {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let steal = self.0.steal_at.lock().unwrap().as_deref() == Some(&kind);
        if steal {
            self.0.stolen.store(true, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        let mut v = self.0.vault.lock().unwrap();
        if !config {
            v.calls.push(format!("list {kind} {tenant}"));
        }
        if !token.is_empty() {
            let once = v.expire.iter().position(|k| *k == kind);
            if let Some(i) = once {
                v.expire.remove(i);
            }
            if once.is_some() || v.expired.contains(&kind) {
                return Err(refusal(ErrorCode::InvalidArgument, "schema", "page_token"));
            }
        }
        let skip: usize = token.parse().unwrap_or(0);
        let rows: Vec<Item> = v
            .items
            .iter()
            .filter(|((k, t, _), _)| *k == kind && *t == tenant)
            .map(|(k, b)| wire(k, b))
            .collect();
        let more = rows.len() > skip + 1;
        let (now, later): (Vec<_>, Vec<_>) = std::mem::take(&mut v.appear)
            .into_iter()
            .partition(|(at, _, _)| *at == kind);
        v.appear = later;
        for (_, key, value) in now {
            v.items.insert(key, value);
        }
        Response::ok(ListResponse {
            items: rows.into_iter().skip(skip).take(1).collect(),
            next_page_token: if more {
                (skip + 1).to_string()
            } else {
                String::new()
            },
            ..ListResponse::default()
        })
    }

    async fn write(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, WriteRequest>,
    ) -> ServiceResult<WriteResponse> {
        let req = r.to_owned_message();
        let [op] = req.operations.as_slice() else {
            return Err(refusal(ErrorCode::InvalidArgument, "schema", "operations"));
        };
        assert_eq!(op.address.kind, "lease", "the job writes the lease only");
        assert_eq!(op.address.id, "exporter/backup");
        let version = {
            let mut v = self.0.vault.lock().unwrap();
            let (version, held) = v.lease;
            match op.verb.as_known() {
                Some(Verb::CREATE) if held => {
                    return Err(refusal(ErrorCode::AlreadyExists, "exists", ""));
                }
                Some(Verb::CREATE) => {}
                Some(Verb::UPDATE)
                    if op.if_version != version || self.0.stolen.load(Ordering::SeqCst) =>
                {
                    return Err(refusal(ErrorCode::Aborted, "version", ""));
                }
                Some(Verb::UPDATE) => {}
                _ => return Err(refusal(ErrorCode::PermissionDenied, "rule", "verb")),
            }
            v.lease = (version + 1, true);
            version
        };
        let renewal = op.verb.as_known() == Some(Verb::UPDATE);
        if renewal && self.0.slow_renewal.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let key = ("lease".into(), String::new(), "exporter/backup".into());
        let mut item = wire(&key, &[]);
        item.version = version + 1;
        Response::ok(WriteResponse {
            items: vec![item],
            ..WriteResponse::default()
        })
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

struct StateSvc(Arc<Store>);

impl StateService for StateSvc {
    /// A page names one tenant, after an empty first page: only an empty token ends the walk.
    async fn list_tenants(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, ListTenantsRequest>,
    ) -> ServiceResult<ListTenantsResponse> {
        let (kind, token) = (r.kind.to_string(), r.page_token.to_string());
        let mut v = self.0.vault.lock().unwrap();
        v.calls.push(format!("tenants {kind}"));
        if !token.is_empty()
            && let Some(i) = v.expire_tenants.iter().position(|k| *k == kind)
        {
            v.expire_tenants.remove(i);
            return Err(refusal(ErrorCode::InvalidArgument, "schema", "page_token"));
        }
        let all: BTreeSet<String> = v
            .items
            .keys()
            .filter(|(k, _, _)| *k == kind)
            .map(|(_, t, _)| t.clone())
            .collect();
        let at: Option<usize> = token.parse().ok();
        let next = at.map_or(0, |a| a + 1);
        Response::ok(ListTenantsResponse {
            tenants: at
                .and_then(|a| all.iter().nth(a).cloned())
                .into_iter()
                .collect(),
            next_page_token: if at.is_none_or(|a| a + 1 < all.len()) && !all.is_empty() {
                next.to_string()
            } else {
                String::new()
            },
            ..ListTenantsResponse::default()
        })
    }

    async fn get(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::GetRequest>,
    ) -> ServiceResult<atoom_blocks_state::atoom::state::v1alpha1::GetResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn list(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::ListRequest>,
    ) -> ServiceResult<atoom_blocks_state::atoom::state::v1alpha1::ListResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn write(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::WriteRequest>,
    ) -> ServiceResult<atoom_blocks_state::atoom::state::v1alpha1::WriteResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn watch(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::WatchRequest>,
    ) -> ServiceResult<ServiceStream<atoom_blocks_state::atoom::state::v1alpha1::WatchResponse>>
    {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn describe(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::DescribeRequest>,
    ) -> ServiceResult<atoom_blocks_state::atoom::state::v1alpha1::DescribeResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn count(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::CountRequest>,
    ) -> ServiceResult<atoom_blocks_state::atoom::state::v1alpha1::CountResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn export(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::ExportRequest>,
    ) -> ServiceResult<ServiceStream<atoom_blocks_state::atoom::state::v1alpha1::ExportResponse>>
    {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn restore(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, atoom_blocks_state::atoom::state::v1alpha1::RestoreRequest>,
    ) -> ServiceResult<atoom_blocks_state::atoom::state::v1alpha1::RestoreResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

// ---------------------------------------------------------------- the blob driver

#[derive(Default)]
struct Blob {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Refuse a create with this code.
    refuse: Mutex<Option<ErrorCode>>,
    /// Store another byte than the one given.
    corrupt: AtomicBool,
    /// A create takes this many milliseconds.
    slow: AtomicU64,
    /// Store the object and answer that the engine is unavailable: the answer is lost.
    lose: AtomicBool,
    /// Store the object and never answer.
    hang: AtomicBool,
    /// Every create, as it was given.
    sent: Mutex<Vec<(String, Vec<u8>)>>,
    /// Every `get` and `list`: the job has no right to them.
    reads: AtomicU64,
}

impl Blob {
    fn objects(&self) -> BTreeMap<String, Vec<u8>> {
        self.objects.lock().unwrap().clone()
    }

    fn sent(&self) -> Vec<(String, Vec<u8>)> {
        self.sent.lock().unwrap().clone()
    }

    fn refuse(&self, code: Option<ErrorCode>) {
        *self.refuse.lock().unwrap() = code;
    }
}

fn sha(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct BlobSvc(Arc<Blob>);

impl BlobService for BlobSvc {
    async fn put(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, PutRequest>,
    ) -> ServiceResult<PutResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }

    async fn create(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, CreateRequest>,
    ) -> ServiceResult<CreateResponse> {
        let path = r.path.to_string();
        let mut data = r.data.to_vec();
        self.0
            .sent
            .lock()
            .unwrap()
            .push((path.clone(), data.clone()));
        if let Some(code) = *self.0.refuse.lock().unwrap() {
            return Err(refusal(code, "engine", ""));
        }
        let slow = self.0.slow.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(slow)).await;
        if self.0.corrupt.load(Ordering::SeqCst) {
            data[0] ^= 1;
        }
        let etag = sha(&data);
        {
            let mut objects = self.0.objects.lock().unwrap();
            if objects.contains_key(&path) {
                return Err(refusal(ErrorCode::AlreadyExists, "taken", ""));
            }
            objects.insert(path, data);
        }
        if self.0.hang.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
        if self.0.lose.load(Ordering::SeqCst) {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        Response::ok(CreateResponse {
            etag,
            ..CreateResponse::default()
        })
    }

    /// As a write-only bucket role: no read, in every test of this file.
    async fn get(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, BlobGetRequest>,
    ) -> ServiceResult<BlobGetResponse> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        Err(refusal(ErrorCode::PermissionDenied, "rule", ""))
    }

    async fn list(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, BlobListRequest>,
    ) -> ServiceResult<BlobListResponse> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        Err(refusal(ErrorCode::PermissionDenied, "rule", ""))
    }
}

// ---------------------------------------------------------------- the keys and the world

/// What agrees with the P-384 half of a pair.
type Agree = Box<dyn Fn(&[u8; 97]) -> Result<Zeroizing<Vec<u8>>, AgreeError>>;

/// A pair in software, made for one test.
struct Pair {
    key: PairKey<Agree>,
    recipient: PairRecipient,
}

impl Pair {
    fn new() -> Self {
        let mut seed = [0; 64];
        aws_lc_rs::rand::fill(&mut seed).unwrap();
        let half = PrivateKey::generate(&ECDH_P384).unwrap();
        let point = half.compute_public_key().unwrap().as_ref().to_vec();
        let agree: Agree = Box::new(move |peer| {
            let peer = UnparsedPublicKey::new(&ECDH_P384, peer);
            agreement::agree(&half, peer, AgreeError::from("no agreement"), |secret| {
                Ok(Zeroizing::new(secret.to_vec()))
            })
        });
        let key = PairKey::new(&seed, &point, agree).unwrap();
        let recipient = PairRecipient::from_bytes(key.public().as_bytes()).unwrap();
        Self { key, recipient }
    }

    fn public(&self) -> Vec<u8> {
        self.key.public().as_bytes().to_vec()
    }

    /// The P-384 half alone in SubjectPublicKeyInfo: what a plan of an older release listed.
    fn p384_alone(&self) -> Vec<u8> {
        let prefix = b"\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00";
        let spki = [&prefix[..], self.key.public().p384()].concat();
        // It is a key, so a plan that refuses it does not do so for its form.
        ParsedPublicKey::try_from(UnparsedPublicKey::new(&ECDH_P384, &spki)).unwrap();
        spki
    }

    fn label(&self) -> String {
        self.recipient.label().to_owned()
    }
}

impl Identity for Pair {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        open_pair(labels, stanza, boundary, &self.key).map(Some)
    }
}

fn open(archive: &[u8], key: &Pair) -> Vec<ArchiveItem> {
    let mut r = Reader::new(archive, &LABELS, key).unwrap();
    std::iter::from_fn(|| r.next_item().unwrap()).collect()
}

struct World {
    store: Arc<Store>,
    blob: Arc<Blob>,
    spool: Arc<FakeSpool>,
    restore: Pair,
    recovery: Pair,
    dir: tempfile::TempDir,
    stops: Vec<oneshot::Sender<()>>,
}

fn serve(socket: &Path, actor: &'static str, router: Router) -> oneshot::Sender<()> {
    let me = rustix::process::geteuid().as_raw();
    let cfg = ServerConfig {
        actor,
        boundary: "dev".into(),
        socket: socket.to_path_buf(),
        mode: 0o660,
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
    tx
}

/// A job over the sockets of `dir`, with its state directory in it.
fn job_at(dir: &Path) -> Job {
    job_clocked(dir, SystemTime::now)
}

fn job_clocked(dir: &Path, now: fn() -> SystemTime) -> Job {
    job_copying(dir, now, None)
}

/// As [`job_clocked`], with the sockets of the copy of the audit log.
fn job_copying(dir: &Path, now: fn() -> SystemTime, copy: Option<Sockets>) -> Job {
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let audit = Auditor::new(sluis_audit::Config {
        actor: "exporter".into(),
        boundary: "dev".into(),
        release: "0.0.0-test".into(),
        transport_socket: dir.join("emit.sock"),
        key_socket: None,
        now: None,
    })
    .unwrap();
    Job::new(
        Config {
            boundary: "dev".into(),
            store: dir.join("store.sock"),
            blob: dir.join("blob.sock"),
            copy,
            state_dir: dir.join("state"),
            timing: Timing {
                tick: Duration::from_millis(20),
                lease_ttl: Duration::from_secs(10),
                renew: Duration::from_millis(50),
                retry: Duration::from_secs(300),
            },
            now,
        },
        audit,
    )
    .unwrap()
}

/// A `Boundary` document of this name.
fn boundary_named(name: &str) -> Vec<u8> {
    Boundary {
        name: name.into(),
        ..Boundary::default()
    }
    .encode_to_vec()
}

fn plan(interval: Option<i64>, recipients: &[&Pair]) -> Vec<u8> {
    plan_of(interval, recipients.iter().map(|p| p.public()).collect())
}

/// A plan of these public keys, the first for the restore role and the others for recovery.
fn plan_of(interval: Option<i64>, keys: Vec<Vec<u8>>) -> Vec<u8> {
    BackupPlan {
        interval: interval
            .map(|seconds| Wire {
                seconds,
                ..Wire::default()
            })
            .into(),
        recipients: keys
            .into_iter()
            .enumerate()
            .map(|(i, public_key)| BackupRecipient {
                role: if i == 0 { "restore" } else { "recovery" }.into(),
                public_key,
                ..BackupRecipient::default()
            })
            .collect(),
        ..BackupPlan::default()
    }
    .encode_to_vec()
}

impl World {
    /// A world with a plan and items of two tenants.
    async fn new() -> Self {
        let w = Self::empty().await;
        w.store.put(
            "backup-plan",
            "",
            "default",
            &plan(Some(3600), &[&w.restore, &w.recovery]),
        );
        for tenant in ["acme", "beta"] {
            w.store
                .put("kv-secret", "", &format!("{tenant}/app"), b"sealed-kv");
            w.store.put("person", tenant, "p1", b"one");
            w.store.put("person", tenant, "p2", b"two");
            w.store.put("data-key-wrap", tenant, "key/1", b"wrap");
            w.store.put("key-revocation", tenant, "kid/a", b"revoked");
            w.store.put("tombstone", tenant, "person/gone", b"gone");
        }
        w
    }

    async fn empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::default());
        let blob = Arc::new(Blob::default());
        let spool = Arc::new(FakeSpool::default());
        store.put("boundary", "", "default", &boundary_named("dev"));
        let router = Arc::new(StoreSvc(Arc::clone(&store))).register(Router::new());
        let router = Arc::new(StateSvc(Arc::clone(&store))).register(router);
        let stops = vec![
            serve(&dir.path().join("store.sock"), "store", router),
            serve(
                &dir.path().join("blob.sock"),
                "drv",
                Arc::new(BlobSvc(Arc::clone(&blob))).register(Router::new()),
            ),
            serve(
                &dir.path().join("emit.sock"),
                "transport",
                Arc::new(SpoolSvc(Arc::clone(&spool))).register(Router::new()),
            ),
        ];
        for n in ["store.sock", "blob.sock", "emit.sock"] {
            for _ in 0..500 {
                if dir.path().join(n).exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        Self {
            store,
            blob,
            spool,
            restore: Pair::new(),
            recovery: Pair::new(),
            dir,
            stops,
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn job(&self) -> Job {
        job_at(self.dir.path())
    }

    fn state(&self) -> State {
        Dir::new(self.state_dir()).load().unwrap()
    }

    fn work_is_empty(&self) -> bool {
        self.work().is_empty()
    }

    /// The names of the files of `work/`.
    fn work(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.state_dir().join("work"))
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn save(&self, pending: Record) {
        std::fs::create_dir_all(self.state_dir()).unwrap();
        Dir::new(self.state_dir())
            .save(&State {
                pending: Some(pending),
                ..State::default()
            })
            .unwrap();
    }

    /// The one `backup.completed` fact carries the digest of the object at `path`.
    fn completed_once(&self, path: &str) {
        let done = self.spool.of("backup.completed");
        assert_eq!(done.len(), 1, "one success");
        let digest = sha(&self.blob.objects()[path]);
        assert!(done[0].to_string().contains(&digest));
    }

    /// The one `backup.failed` fact, as text.
    fn failure(&self) -> String {
        let failed = self.spool.of("backup.failed");
        assert_eq!(failed.len(), 1, "one failure");
        assert!(self.spool.of("backup.completed").is_empty());
        failed[0].to_string()
    }

    /// The TTL of the lease passed: the next job may take it.
    fn lease_ends(&self) {
        self.store.vault.lock().unwrap().lease.1 = false;
    }

    fn only_archive(&self) -> (String, Vec<u8>) {
        let mut objects = self.blob.objects().into_iter();
        let one = objects.next().unwrap();
        assert!(objects.next().is_none());
        one
    }
}

impl Drop for World {
    fn drop(&mut self) {
        for s in self.stops.drain(..) {
            let _ = s.send(());
        }
        if !std::thread::panicking() {
            assert_eq!(
                self.blob.reads.load(Ordering::SeqCst),
                0,
                "the job only adds"
            );
        }
    }
}

fn addresses(items: &[ArchiveItem]) -> BTreeSet<&str> {
    items.iter().map(|i| i.address.as_str()).collect()
}

// ---------------------------------------------------------------- the tests

/// The whole run: every item as store@ holds it, both recipients, the order of reading, the fact and the state.
///
/// verifies: REQ-BACKUP-017
/// verifies: REQ-BACKUP-019
/// verifies: REQ-BACKUP-046
/// verifies: REQ-BACKUP-047
/// verifies: REQ-BACKUP-051
/// verifies: REQ-BACKUP-054
#[tokio::test]
async fn a_run_reads_in_order_seals_stores_and_announces() {
    let w = World::new().await;
    let mut job = w.job();
    let Outcome::Done(path) = job.tick(false).await else {
        panic!("no archive");
    };
    let (stored, archive) = w.only_archive();
    assert_eq!(stored, path);
    let items = open(&archive, &w.restore);
    assert_eq!(items.len(), open(&archive, &w.recovery).len());
    assert_eq!(items.len(), 12);
    for tenant in ["acme", "beta"] {
        for a in [
            format!("dev/-/kv-secret/{tenant}/app"),
            format!("dev/{tenant}/person/p2"),
            format!("dev/{tenant}/data-key-wrap/key/1"),
            format!("dev/{tenant}/tombstone/person/gone"),
        ] {
            assert!(addresses(&items).contains(a.as_str()), "{a}");
        }
    }
    let kv = items
        .iter()
        .find(|i| i.address == "dev/-/kv-secret/acme/app")
        .unwrap();
    assert_eq!(kv.value, b"sealed-kv", "as the store holds it");

    let calls = w.store.calls();
    let lists: Vec<&str> = calls
        .iter()
        .filter_map(|c| c.strip_prefix("list "))
        .filter_map(|c| c.split(' ').next())
        .collect();
    let phase = |k: &str| match k {
        "key-revocation" | "revocation" | "ssh-revocation" | "tombstone" => 2,
        "data-key-wrap" => 1,
        _ => 0,
    };
    let phases: Vec<u8> = lists.iter().map(|k| phase(k)).collect();
    assert!(phases.is_sorted(), "values, wraps, revocations: {lists:?}");
    assert_eq!(phases.last(), Some(&2));
    assert!(
        calls.iter().filter(|c| *c == "tenants person").count() >= 2,
        "the tenants are asked for again"
    );

    let done = w.spool.of("backup.completed");
    assert_eq!(done.len(), 1);
    let fact = done[0].to_string();
    let sha = sluis_backup::verify(&archive[..], &LABELS, &w.restore)
        .unwrap()
        .sha384;
    assert!(fact.contains(&sha), "the digest is in the fact");
    assert!(w.state().pending.is_none());
    assert_eq!(w.state().last.unwrap().path, path);
    assert!(w.store.vault.lock().unwrap().lease.0 > 0, "under a lease");

    assert_eq!(job.tick(false).await, Outcome::NotDue);
    assert_eq!(w.spool.of("backup.completed").len(), 1);
}

#[tokio::test]
async fn without_a_plan_the_job_is_idle_and_without_an_interval_it_waits_to_be_asked() {
    let w = World::empty().await;
    let mut job = w.job();
    assert_eq!(job.tick(false).await, Outcome::Idle);
    assert_eq!(job.tick(true).await, Outcome::Idle);
    assert_eq!(w.store.vault.lock().unwrap().lease, (0, false));
    assert!(w.spool.records().is_empty());

    w.store
        .put("backup-plan", "", "default", &plan(None, &[&w.restore]));
    assert_eq!(job.tick(false).await, Outcome::Idle);
    assert!(matches!(job.tick(true).await, Outcome::Done(_)));
}

/// Past the plan's interval of an hour.
fn two_hours_on() -> SystemTime {
    SystemTime::now() + Duration::from_secs(2 * 3600)
}

#[tokio::test]
async fn the_state_says_when_a_run_is_due_and_a_lost_state_costs_one_archive() {
    let w = World::new().await;
    assert!(matches!(w.job().tick(false).await, Outcome::Done(_)));
    w.lease_ends();
    assert_eq!(w.job().tick(false).await, Outcome::NotDue);
    let mut later = job_clocked(w.dir.path(), two_hours_on);
    assert!(matches!(later.tick(false).await, Outcome::Done(_)));
    std::fs::remove_file(w.state_dir().join("job-state.json")).unwrap();
    w.lease_ends();
    let mut job = w.job();
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    assert_eq!(job.tick(false).await, Outcome::NotDue);
    assert_eq!(w.blob.objects().len(), 3);
}

/// A run that stopped before the destination had the archive: the sealed file is kept, alone, and sent again under the
/// same name.
#[tokio::test]
async fn an_archive_that_was_not_sent_is_sent_after_a_restart() {
    let w = World::new().await;
    w.blob.refuse(Some(ErrorCode::Unavailable));
    let mut job = w.job();
    let failed = Outcome::Failed("destination_unavailable");
    assert_eq!(job.tick(false).await, failed);
    assert_eq!(job.tick(false).await, Outcome::NotDue, "not at once");
    // A run that is asked for sends the same file, and makes no other while it is not stored.
    assert_eq!(job.tick(true).await, failed);
    assert_eq!(w.spool.of("backup.failed").len(), 2);
    assert!(!w.state().pending.unwrap().stored);
    std::fs::write(w.state_dir().join("work/items"), b"left").unwrap();
    drop(w.job());
    assert_eq!(w.work(), ["archive"]);

    w.blob.refuse(None);
    w.lease_ends();
    let Outcome::Done(path) = w.job().tick(false).await else {
        panic!("not sent");
    };
    let sent = w.blob.sent();
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|s| *s == sent[0]), "one name, one content");
    assert_eq!(path, sent[0].0);
    w.completed_once(&path);
    drop(w.job());
    assert!(w.work_is_empty());
}

/// verifies: REQ-BACKUP-052
#[tokio::test]
async fn a_lost_answer_is_settled_by_sending_the_archive_again() {
    let w = World::new().await;
    w.blob.lose.store(true, Ordering::SeqCst);
    assert_eq!(
        w.job().tick(false).await,
        Outcome::Failed("destination_unavailable")
    );
    assert!(w.spool.of("backup.completed").is_empty());
    w.blob.lose.store(false, Ordering::SeqCst);
    w.lease_ends();
    let Outcome::Done(path) = w.job().tick(false).await else {
        panic!("not settled");
    };
    assert_eq!(w.blob.sent().len(), 2);
    assert_eq!(w.only_archive().0, path);
    w.completed_once(&path);
    assert_eq!(w.state().last.unwrap().path, path);
}

/// The job dies while the create is under way, after the destination stored the object: on the disk this is also a
/// death between the answer and the state.
#[tokio::test]
async fn a_run_that_dies_during_the_send_is_finished_by_the_next_one() {
    let w = World::new().await;
    w.blob.hang.store(true, Ordering::SeqCst);
    let mut job = w.job();
    let run = tokio::spawn(async move { job.tick(false).await });
    for _ in 0..600 {
        if !w.blob.objects().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    run.abort();
    assert!(run.await.unwrap_err().is_cancelled());
    assert!(!w.state().pending.unwrap().stored);

    w.blob.hang.store(false, Ordering::SeqCst);
    // A renewal that was under way when the run was stopped may still be applied after this, and then the lease is held once
    // more, as it is for a job that died: the next run waits for its end.
    let mut outcome = Outcome::Held;
    for _ in 0..100 {
        w.lease_ends();
        outcome = w.job().tick(false).await;
        if outcome != Outcome::Held {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let Outcome::Done(path) = outcome else {
        panic!("not finished: {outcome:?}");
    };
    assert_eq!(w.only_archive().0, path);
    w.completed_once(&path);
    assert!(w.spool.of("backup.failed").is_empty());
}

#[tokio::test]
async fn a_run_that_dies_between_the_fact_and_the_state_says_the_fact_again() {
    let w = World::new().await;
    let record = Record {
        stored: true,
        ended_at: 2,
        ..lost_record()
    };
    w.save(record.clone());
    let mut job = w.job();
    assert_eq!(job.tick(false).await, Outcome::Done(record.path));
    let done = w.spool.of("backup.completed");
    assert_eq!(done.len(), 1);
    assert!(done[0].to_string().contains(&record.sha384));
    assert!(w.blob.sent().is_empty(), "nothing is sent again");
}

/// The recipients that a `backup.completed` fact names.
fn named(fact: &serde_json::Value) -> Vec<String> {
    serde_json::from_value(fact["unmapped"]["sluis"]["recipients"].clone()).unwrap()
}

/// A plan of pairs gets an archive that every pair opens, with the same items, and that names the labels of the pairs
/// in its header, its manifest and its fact. Another pair is told that it is no recipient.
#[tokio::test]
async fn a_plan_of_pairs_makes_an_archive_that_each_pair_opens() {
    let w = World::new().await;
    let labels = [w.restore.label(), w.recovery.label()];
    assert!(matches!(w.job().tick(false).await, Outcome::Done(_)));
    let (_, archive) = w.only_archive();

    let mut read = Vec::new();
    for pair in [&w.restore, &w.recovery] {
        let mut r = Reader::new(&archive[..], &LABELS, pair).unwrap();
        let listed: Vec<(&str, &str)> = r
            .header()
            .recipients()
            .iter()
            .map(|s| (s.method(), s.recipient()))
            .collect();
        assert_eq!(
            listed,
            [
                (PAIR_METHOD, labels[0].as_str()),
                (PAIR_METHOD, labels[1].as_str()),
            ]
        );
        assert_eq!(r.manifest().recipients, labels);
        read.push(std::iter::from_fn(|| r.next_item().unwrap()).collect::<Vec<_>>());
    }
    assert_eq!(read[0], read[1]);
    assert_eq!(read[0].len(), 12);
    assert!(addresses(&read[0]).contains("dev/acme/data-key-wrap/key/1"));

    let done = w.spool.of("backup.completed");
    assert_eq!(done.len(), 1);
    assert_eq!(named(&done[0]), labels);

    let Err(Error::NoKey(listed)) = Reader::new(&archive[..], &LABELS, &Pair::new()) else {
        panic!("another pair is no recipient of the archive");
    };
    for label in &labels {
        assert!(
            listed.contains(&format!("{label} ({PAIR_METHOD})")),
            "{listed}"
        );
    }
}

/// An archive is for every recipient of its plan or it is not made: a plan with a P-384 key alone, which an older release
/// took, a key that is not one and a plan of nobody get none. The store is not written to.
///
/// verifies: REQ-BACKUP-107
#[tokio::test]
async fn a_plan_with_a_key_that_cannot_be_read_makes_no_archive() {
    let (good, alone) = (Pair::new().public(), Pair::new().p384_alone());
    assert_eq!(alone.len(), 120);
    let plans = [
        ("P-384 keys alone", vec![alone.clone(), alone.clone()]),
        (
            "a pair, then a P-384 key",
            vec![good.clone(), alone.clone()],
        ),
        ("a P-384 key, then a pair", vec![alone, good.clone()]),
        (
            "a pair that is not one",
            vec![good.clone(), vec![0; good.len()]],
        ),
        ("nobody", Vec::new()),
    ];
    for (name, keys) in plans {
        let w = World::new().await;
        w.store
            .put("backup-plan", "", "default", &plan_of(Some(3600), keys));
        let before = w.store.vault.lock().unwrap().items.clone();
        let mut job = w.job();
        assert_eq!(
            job.tick(false).await,
            Outcome::Failed("plan_invalid"),
            "{name}"
        );
        assert!(w.blob.sent().is_empty(), "{name}");
        assert!(w.work_is_empty(), "{name}");
        assert!(w.state().pending.is_none(), "{name}");
        assert!(w.failure().contains("plan_invalid"), "{name}");
        assert_eq!(w.store.vault.lock().unwrap().items, before, "{name}");
    }
}

/// An archive that was not sent when the plan changed is sent as it was sealed, and announced with the names it was
/// sealed for. The next one is for the recipients of the new plan.
#[tokio::test]
async fn a_pending_archive_keeps_its_recipients_when_the_plan_changes() {
    let w = World::new().await;
    w.blob.refuse(Some(ErrorCode::Unavailable));
    assert!(matches!(w.job().tick(false).await, Outcome::Failed(_)));
    let (path, sealed) = w.blob.sent()[0].clone();
    let before = [w.restore.label(), w.recovery.label()];
    assert_eq!(w.state().pending.unwrap().recipients, before);

    let pairs = [Pair::new(), Pair::new()];
    w.store.put(
        "backup-plan",
        "",
        "default",
        &plan(Some(3600), &[&pairs[0], &pairs[1]]),
    );
    w.blob.refuse(None);
    w.lease_ends();
    let mut job = job_clocked(w.dir.path(), two_hours_on);
    assert_eq!(job.tick(false).await, Outcome::Done(path.clone()));
    assert_eq!(w.blob.objects()[&path], sealed);
    assert_eq!(open(&sealed, &w.restore).len(), 12);
    let done = w.spool.of("backup.completed");
    assert_eq!(done.len(), 1);
    assert_eq!(named(&done[0]), before);

    let Outcome::Done(next) = job.tick(false).await else {
        panic!("no archive for the new plan");
    };
    let archive = w.blob.objects()[&next].clone();
    let r = Reader::new(&archive[..], &LABELS, &pairs[1]).unwrap();
    let labels = pairs.each_ref().map(Pair::label);
    assert_eq!(r.manifest().recipients, labels);
    let done = w.spool.of("backup.completed");
    assert_eq!(done.len(), 2);
    assert!(done.iter().any(|f| named(f) == labels));
}

/// The size of an archive of `tenants` tenants, each with five data keys, and for each key a wrap for each of `labels`,
/// which are sorted. The items are the data key wraps alone, as key@ writes them: an installation holds more beside them.
fn size_of_an_archive(tenants: usize, labels: &[String], to: &[&dyn Recipient]) -> u64 {
    let boundary = "dev";
    let mut builder = Builder::new(
        LABELS,
        boundary,
        backed_up_kinds(),
        std::io::Cursor::new(Vec::new()),
    )
    .unwrap();
    for kind in builder.kinds().to_vec() {
        builder.kind(&kind).unwrap();
        if kind != "data-key-wrap" {
            continue;
        }
        for tenant in 0..tenants {
            for purpose in ["chain", "data", "evidence", "mac", "pseudonym"] {
                for label in labels {
                    let value = DataKeyWrap {
                        purpose: purpose.into(),
                        generation: 1,
                        recipient: label.clone(),
                        ephemeral_public: vec![7; 1665],
                        wrapped_key: vec![9; 48],
                        form: PAIR_METHOD.into(),
                        ..DataKeyWrap::default()
                    }
                    .encode_to_vec();
                    let index = |name: &str, value: &str| Index {
                        name: name.into(),
                        value: value.as_bytes().to_vec(),
                    };
                    builder
                        .item(&ArchiveItem {
                            address: format!(
                                "{boundary}/t{tenant:05}/data-key-wrap/{purpose}/1/{label}"
                            ),
                            version: 1,
                            value,
                            expires_at: None,
                            indexes: vec![
                                index("by_purpose", purpose),
                                index("by_recipient", label),
                            ],
                        })
                        .unwrap();
                }
            }
        }
    }
    let key = ArchiveKey::generate().unwrap();
    let stanzas = wrap_for(&LABELS, &key, boundary, to).unwrap();
    let about = About {
        release: "0.0.0-test".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        read_until: "2026-01-01T00:00:00Z".into(),
        config_digest: "0".repeat(96),
        schema_version: "1".into(),
    };
    let mut out = Vec::new();
    builder.seal(about, key, stanzas, &mut out).unwrap().bytes
}

/// Measures how many tenants an archive of 8 MiB holds, with four recipients. It asserts nothing about the number: it
/// prints it for `docs/reference/backup-archive.md`.
///
/// `cargo test -p exporter --test backup -- --ignored --nocapture how_many_tenants`
#[test]
#[ignore = "a measurement, run by hand"]
fn how_many_tenants_fit_an_archive() {
    let max = BACKUP_ARCHIVE_MAX as u64;
    let pairs: Vec<Pair> = (0..4).map(|_| Pair::new()).collect();
    let mut labels: Vec<String> = pairs.iter().map(Pair::label).collect();
    labels.sort();
    let to: Vec<&dyn Recipient> = pairs
        .iter()
        .map(|p| &p.recipient as &dyn Recipient)
        .collect();
    let size = |n| size_of_an_archive(n, &labels, &to);
    let (mut fits, mut over) = (1, 2);
    while size(over) <= max {
        (fits, over) = (over, over * 2);
    }
    while over - fits > 1 {
        let mid = usize::midpoint(fits, over);
        if size(mid) <= max {
            fits = mid;
        } else {
            over = mid;
        }
    }
    println!(
        "{fits} tenants make {} bytes, {over} make {}; the limit is {max}",
        size(fits),
        size(over)
    );
}

#[tokio::test]
async fn an_old_pending_archive_is_sent_and_a_fresh_one_follows() {
    let w = World::new().await;
    w.blob.refuse(Some(ErrorCode::Unavailable));
    assert!(matches!(w.job().tick(false).await, Outcome::Failed(_)));
    w.blob.refuse(None);
    w.lease_ends();
    let mut job = job_clocked(w.dir.path(), two_hours_on);
    let old = w.blob.sent()[0].0.clone();
    assert_eq!(job.tick(false).await, Outcome::Done(old));
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    assert_eq!(w.blob.objects().len(), 2);
    assert_eq!(w.spool.of("backup.completed").len(), 2);
}

#[tokio::test]
async fn an_archive_that_is_refused_when_it_is_sent_again_is_dropped() {
    let w = World::new().await;
    w.blob.refuse(Some(ErrorCode::Unavailable));
    assert!(matches!(w.job().tick(false).await, Outcome::Failed(_)));
    w.blob.refuse(Some(ErrorCode::PermissionDenied));
    w.lease_ends();
    assert_eq!(
        w.job().tick(false).await,
        Outcome::Failed("destination_refused")
    );
    assert!(w.state().pending.is_none());
    drop(w.job());
    assert!(w.work_is_empty());
}

/// verifies: REQ-BACKUP-051
#[tokio::test]
async fn a_lease_that_is_lost_midway_stops_the_run() {
    let w = World::new().await;
    *w.store.steal_at.lock().unwrap() = Some("person".into());
    let mut job = w.job();
    let outcome = tokio::time::timeout(Duration::from_secs(10), job.tick(false))
        .await
        .expect("the run stops, it does not wait for the list");
    assert_eq!(outcome, Outcome::Failed("lease_lost"));
    assert!(w.failure().contains("lease_lost"));
    assert!(w.blob.objects().is_empty());
    let calls = w.store.calls();
    assert!(!calls.iter().any(|c| c.starts_with("list key-revocation")));
}

#[tokio::test]
async fn a_run_does_not_begin_while_another_holds_the_lease() {
    let w = World::new().await;
    w.store.vault.lock().unwrap().lease = (7, true);
    assert_eq!(w.job().tick(false).await, Outcome::Held);
    assert!(w.store.calls().is_empty());
    assert!(w.spool.records().is_empty());
}

/// A run that ends while a renewal is under way still learns the token of the lease, and the next run takes it.
#[tokio::test]
async fn a_renewal_under_way_at_the_end_of_a_run_does_not_cost_the_lease() {
    let w = World::new().await;
    w.store.slow_renewal.store(true, Ordering::SeqCst);
    // The run ends after the first renewal was applied and before it is answered.
    w.blob.slow.store(300, Ordering::SeqCst);
    let mut job = w.job();
    for run in ["first", "second"] {
        let mut outcome = job.tick(true).await;
        // On a busy machine a call may get no answer in time, and the next look goes on with that archive. A lease that
        // was lost is `Held` there.
        for _ in 0..5 {
            if outcome != Outcome::Pending {
                break;
            }
            outcome = job.tick(true).await;
        }
        assert!(matches!(outcome, Outcome::Done(_)), "{run}: {outcome:?}");
    }
}

#[tokio::test]
async fn a_tenant_that_appears_midway_is_read_and_the_revocations_after_it() {
    let w = World::new().await;
    for (kind, id, value) in [("person", "p1", "late"), ("data-key-wrap", "key/1", "late")] {
        w.store.vault.lock().unwrap().appear.push((
            "data-key-wrap".into(),
            (kind.into(), "gamma".into(), id.into()),
            value.into(),
        ));
    }
    assert!(matches!(w.job().tick(false).await, Outcome::Done(_)));
    let items = open(&w.only_archive().1, &w.restore);
    assert!(addresses(&items).contains("dev/gamma/person/p1"));
    assert!(addresses(&items).contains("dev/gamma/data-key-wrap/key/1"));
    let calls = w.store.calls();
    let late = calls.iter().position(|c| c == "list person gamma").unwrap();
    assert!(
        calls[late..]
            .iter()
            .any(|c| c.starts_with("list key-revocation")),
        "the revocations are read again after the late tenant"
    );
}

#[tokio::test]
async fn an_expired_page_token_starts_the_kind_again() {
    let w = World::new().await;
    {
        let mut v = w.store.vault.lock().unwrap();
        v.expire = vec!["person".into()];
        v.expire_tenants = vec!["person".into()];
    }
    assert!(matches!(w.job().tick(false).await, Outcome::Done(_)));
    assert_eq!(open(&w.only_archive().1, &w.restore).len(), 12);
    let v = w.store.vault.lock().unwrap();
    assert!(v.expire.is_empty() && v.expire_tenants.is_empty());
}

#[tokio::test]
async fn a_token_that_is_always_refused_ends_the_run() {
    let w = World::new().await;
    w.store
        .vault
        .lock()
        .unwrap()
        .expired
        .insert("person".into());
    assert_eq!(w.job().tick(false).await, Outcome::Failed("read_unstable"));
    assert!(w.failure().contains("read_unstable"));
    assert!(w.blob.objects().is_empty());
}

#[tokio::test]
async fn a_store_that_is_down_fails_the_run_and_the_next_one_waits() {
    let w = World::new().await;
    w.store.down.store(true, Ordering::SeqCst);
    let mut job = w.job();
    assert_eq!(job.tick(false).await, Outcome::Failed("store_unavailable"));
    w.store.down.store(false, Ordering::SeqCst);
    assert_eq!(job.tick(false).await, Outcome::NotDue, "not at once");
    assert!(matches!(job.tick(true).await, Outcome::Done(_)));
}

/// A record of an archive whose create never reached the destination.
fn lost_record() -> Record {
    Record {
        id: "0123456789abcdef".into(),
        path: "dev/0000000001-0123456789abcdef.sluis-backup".into(),
        started_at: 1,
        bytes: 3,
        sha384: "0".repeat(96),
        ..Record::default()
    }
}

#[tokio::test]
async fn a_run_that_was_asked_for_follows_an_earlier_archive_that_failed() {
    let w = World::new().await;
    let mut job = w.job();
    Dir::new(w.state_dir())
        .save(&State {
            pending: Some(lost_record()),
            ..State::default()
        })
        .unwrap();
    assert!(matches!(job.tick(true).await, Outcome::Done(_)));
    assert_eq!(w.spool.of("backup.failed").len(), 1);
    assert_eq!(w.spool.of("backup.completed").len(), 1);
}

/// The loop is asked while the audit log takes nothing, with an earlier archive that is not announced (`earlier`) or
/// without one; then the audit log comes back. `wanted` facts of success are waited for, and no more may follow. The
/// number of archives at the destination at the end.
async fn asked_while_the_audit_log_is_away(earlier: bool, wanted: usize) -> usize {
    let mut w = World::empty().await;
    w.store
        .put("backup-plan", "", "default", &plan(None, &[&w.restore]));
    let _ = w.stops.pop().unwrap().send(());
    std::fs::remove_file(w.dir.path().join("emit.sock")).ok();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let job = w.job();
    if earlier {
        let data = b"abc".to_vec();
        let record = Record {
            sha384: sha(&data),
            stored: true,
            ..lost_record()
        };
        w.blob
            .objects
            .lock()
            .unwrap()
            .insert(record.path.clone(), data);
        Dir::new(w.state_dir())
            .save(&State {
                pending: Some(record),
                ..State::default()
            })
            .unwrap();
    }
    let trigger = Arc::new(tokio::sync::Notify::new());
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(job.run(Arc::clone(&trigger), stopping));
    trigger.notify_one();
    // Every look with a pending archive takes the lease: at the third, the asked-for look has ended.
    for _ in 0..600 {
        if w.store.vault.lock().unwrap().lease.0 >= 3 && w.state().pending.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(w.spool.records().is_empty());
    assert!(w.state().pending.is_some());
    w.stops.push(serve(
        &w.dir.path().join("emit.sock"),
        "transport",
        Arc::new(SpoolSvc(Arc::clone(&w.spool))).register(Router::new()),
    ));
    for _ in 0..300 {
        if w.spool.of("backup.completed").len() >= wanted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Time for a run too many.
    tokio::time::sleep(Duration::from_secs(1)).await;
    stop.send(true).unwrap();
    running.await.unwrap();
    assert_eq!(w.spool.of("backup.completed").len(), wanted);
    w.blob.objects().len()
}

#[tokio::test]
async fn a_run_that_was_asked_for_is_still_owed_while_an_earlier_archive_is_pending() {
    assert_eq!(asked_while_the_audit_log_is_away(true, 2).await, 2);
}

#[tokio::test]
async fn an_asked_for_run_whose_own_archive_is_pending_is_not_made_twice() {
    assert_eq!(asked_while_the_audit_log_is_away(false, 1).await, 1);
}

/// What `skewed` is ahead of the clock, in seconds.
static SKEW: AtomicU64 = AtomicU64::new(0);

fn skewed() -> SystemTime {
    SystemTime::now() + Duration::from_secs(SKEW.load(Ordering::SeqCst))
}

#[tokio::test]
async fn the_wait_after_failures_in_a_row_doubles_up_to_the_interval() {
    let w = World::new().await;
    w.store.down.store(true, Ordering::SeqCst);
    let mut job = job_clocked(w.dir.path(), skewed);
    let failed = Outcome::Failed("store_unavailable");
    assert_eq!(job.tick(false).await, failed);
    // The plan's interval is an hour and the first wait 5 minutes.
    for wait in [300, 600, 1200, 2400, 3600, 3600] {
        SKEW.fetch_add(wait - 10, Ordering::SeqCst);
        assert_eq!(job.tick(false).await, Outcome::NotDue, "before {wait} s");
        SKEW.fetch_add(10, Ordering::SeqCst);
        assert_eq!(job.tick(false).await, failed, "after {wait} s");
    }
    // A run that was asked for succeeds: the next failure waits 5 minutes again.
    w.store.down.store(false, Ordering::SeqCst);
    assert!(matches!(job.tick(true).await, Outcome::Done(_)));
    w.store.down.store(true, Ordering::SeqCst);
    SKEW.fetch_add(3600, Ordering::SeqCst);
    assert_eq!(job.tick(false).await, failed);
    SKEW.fetch_add(300, Ordering::SeqCst);
    assert_eq!(job.tick(false).await, failed, "the wait began again");
}

/// verifies: REQ-BACKUP-051
#[tokio::test]
async fn an_archive_that_is_too_large_is_refused() {
    // 10 MiB of items cannot be read into an archive; 7 MiB are read, and their archive is too large.
    for items in [10, 7] {
        let w = World::new().await;
        for i in 0..items {
            w.store
                .put("person", "acme", &format!("big{i:02}"), &vec![7; 1 << 20]);
        }
        assert_eq!(w.job().tick(false).await, Outcome::Failed("too_large"));
        assert!(w.failure().contains("too_large"));
        assert!(w.blob.objects().is_empty());
        assert_eq!(w.state(), State::default());
        assert!(w.work_is_empty());
    }
}

#[tokio::test]
async fn a_destination_that_refuses_or_stores_something_else_fails_the_run() {
    // `already_exists` on the first send of a name is a refusal too: nothing of the job can be there.
    for code in [
        ErrorCode::PermissionDenied,
        ErrorCode::ResourceExhausted,
        ErrorCode::AlreadyExists,
    ] {
        let w = World::new().await;
        w.blob.refuse(Some(code));
        assert_eq!(
            w.job().tick(false).await,
            Outcome::Failed("destination_refused")
        );
        assert!(w.failure().contains("destination_refused"));
        assert!(w.state().pending.is_none());
    }

    let w = World::new().await;
    w.blob.corrupt.store(true, Ordering::SeqCst);
    assert_eq!(
        w.job().tick(false).await,
        Outcome::Failed("digest_mismatch")
    );
    assert!(w.failure().contains("digest_mismatch"));
    assert!(w.state().pending.is_none() && w.state().last.is_none());
    // The object is not a backup: a job that starts anew runs.
    w.blob.corrupt.store(false, Ordering::SeqCst);
    w.lease_ends();
    assert!(matches!(w.job().tick(false).await, Outcome::Done(_)));
}

#[tokio::test]
async fn what_a_crashed_run_left_is_removed_and_its_end_is_said() {
    let w = World::new().await;
    let work = w.state_dir().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("items"), b"left").unwrap();
    std::fs::write(w.state_dir().join("job-state.json.tmp"), b"half").unwrap();
    drop(w.job());
    assert!(w.work_is_empty());
    assert!(!w.state_dir().join("job-state.json.tmp").exists());

    // A file of a run that never became pending goes too.
    std::fs::write(work.join("archive"), b"left").unwrap();
    drop(w.job());
    assert!(w.work_is_empty());
}

/// A pending archive whose sealed file is gone, or is not the one of the record, is never sent.
#[tokio::test]
async fn a_pending_archive_with_nothing_to_send_is_interrupted() {
    for file in [None, Some(b"other".as_slice())] {
        let w = World::new().await;
        w.save(lost_record());
        if let Some(bytes) = file {
            std::fs::create_dir_all(w.state_dir().join("work")).unwrap();
            std::fs::write(w.state_dir().join("work/archive"), bytes).unwrap();
        }
        assert_eq!(w.job().tick(false).await, Outcome::Failed("interrupted"));
        assert!(w.failure().contains("interrupted"));
        assert_eq!(w.state(), State::default());
        assert!(w.blob.sent().is_empty());
    }
}

#[tokio::test]
async fn a_fact_that_the_transport_does_not_take_is_said_later() {
    let mut w = World::new().await;
    // The transport goes away: it was started last.
    let _ = w.stops.pop().unwrap().send(());
    std::fs::remove_file(w.dir.path().join("emit.sock")).ok();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut job = w.job();
    assert_eq!(job.tick(false).await, Outcome::Pending);
    assert!(w.state().pending.is_some(), "no success is lost");
    assert_eq!(job.tick(false).await, Outcome::Pending);
    assert_eq!(w.blob.objects().len(), 1, "and no second archive");
    assert!(w.state().pending.unwrap().stored);
    // A restart between the destination's answer and the fact: the sealed file is not needed any more.
    w.lease_ends();
    let mut job = w.job();
    assert!(w.work_is_empty());
    w.stops.push(serve(
        &w.dir.path().join("emit.sock"),
        "transport",
        Arc::new(SpoolSvc(Arc::clone(&w.spool))).register(Router::new()),
    ));
    for _ in 0..200 {
        if matches!(job.tick(false).await, Outcome::Done(_)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    w.completed_once(&w.only_archive().0);
    assert_eq!(w.blob.sent().len(), 1);
    assert!(w.state().pending.is_none());
}

#[tokio::test]
async fn the_loop_runs_when_it_is_asked_and_stops_when_it_is_told() {
    let w = World::empty().await;
    w.store
        .put("backup-plan", "", "default", &plan(None, &[&w.restore]));
    let trigger = Arc::new(tokio::sync::Notify::new());
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let job = tokio::spawn(w.job().run(Arc::clone(&trigger), stopping));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(w.blob.objects().is_empty());
    trigger.notify_one();
    for _ in 0..600 {
        if !w.spool.of("backup.completed").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(w.blob.objects().len(), 1);
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), job)
        .await
        .expect("the job stops")
        .unwrap();
}

/// The job of the next test, alone in its process so that the peak it reads is its own: one run against the sockets of
/// the parent. Without the variable it does nothing.
#[tokio::test]
async fn the_job_in_its_own_process() {
    let Ok(dir) = std::env::var("JOB_DIR") else {
        return;
    };
    assert!(matches!(
        job_at(Path::new(&dir)).tick(false).await,
        Outcome::Done(_)
    ));
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    println!("PEAK {}", line.split_whitespace().nth(1).unwrap());
}

/// exporter@'s unit has `MemoryMax=96M`: a run whose archive is near the bound stays below it, with room for the rest of
/// the process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_run_at_nearly_the_largest_archive_stays_within_the_memory_of_the_unit() {
    let w = World::new().await;
    for i in 0..22 {
        w.store
            .put("person", "acme", &format!("big{i:02}"), &vec![7; 1 << 18]);
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "the_job_in_its_own_process", "--nocapture"])
        .env("JOB_DIR", w.dir.path());
    // The other threads of the runtime serve the child while this one waits.
    let out = tokio::task::spawn_blocking(move || child.output().unwrap())
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    let peak: u64 = said
        .split("PEAK ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    let bytes = w.only_archive().1.len();
    println!("an archive of {bytes} bytes; the job's peak: {peak} KiB");
    assert!(bytes > 7 << 20, "{bytes} bytes are not near the bound");
    assert!(peak < 80 * 1024, "the peak was {peak} KiB");
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log of the process. For the process: a thread's own subscriber misses callsites that another test reached
/// first. So the lines of every test of this file are in it.
fn logged() -> &'static Log {
    static LOG: OnceLock<Log> = OnceLock::new();
    LOG.get_or_init(|| {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        log
    })
}

/// Neither a value, nor the name of a tenant or of an item, is in a log line or a fact; the archive holds no value in the
/// clear.
///
/// verifies: REQ-BACKUP-032
#[tokio::test]
async fn nothing_secret_is_logged_or_said() {
    let log = logged();

    let w = World::new().await;
    w.store.put(
        "kv-secret",
        "",
        "hidden-tenant/hidden-item",
        b"HIDDEN-VALUE",
    );
    w.store
        .put("person", "hidden-tenant", "hidden-item", b"HIDDEN-VALUE");
    w.store.vault.lock().unwrap().expire = vec!["person".into()];
    let mut job = w.job();
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    w.blob.corrupt.store(true, Ordering::SeqCst);
    assert!(matches!(job.tick(true).await, Outcome::Failed(_)));
    w.store.down.store(true, Ordering::SeqCst);
    assert!(matches!(job.tick(true).await, Outcome::Failed(_)));

    let said = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(said.contains("store_unavailable"), "the log was captured");
    let facts: String = w.spool.records().iter().map(ToString::to_string).collect();
    for secret in [
        "HIDDEN",
        "hidden-tenant",
        "hidden-item",
        "acme",
        "sealed-kv",
    ] {
        assert!(!said.contains(secret), "{secret} is in the log");
        assert!(!facts.contains(secret), "{secret} is in a fact");
    }
    let (_, archive) = w.blob.objects().into_iter().next().unwrap();
    for secret in [b"HIDDEN-VALUE".as_slice(), b"hidden-tenant"] {
        assert!(!archive.windows(secret.len()).any(|x| x == secret));
    }
}

// ---------------------------------------------------------------- the copy of the audit log, as the job runs it

/// A world with an audit log, the drivers of its copy, and a plan that copies it every `interval` seconds.
async fn copying(interval: Option<i64>) -> (World, AuditLogFiles, Drivers) {
    let w = World::new().await;
    let mut log = AuditLogFiles::new();
    log.grow(3);
    let drivers = Drivers::new(&log, w.dir.path()).await;
    w.store.put(
        "audit-log",
        "",
        "default",
        &log::audit_log().encode_to_vec(),
    );
    let mut plan_message =
        BackupPlan::decode_from_slice(&plan(Some(86_400), &[&w.restore, &w.recovery])).unwrap();
    plan_message.audit_log_copy_interval = interval
        .map(|seconds| Wire {
            seconds,
            ..Wire::default()
        })
        .into();
    w.store
        .put("backup-plan", "", "default", &plan_message.encode_to_vec());
    (w, log, drivers)
}

/// A clock that stands still but for what a test adds, so that a busy machine does not move a wait on.
fn frozen(skew: &AtomicU64) -> SystemTime {
    static START: OnceLock<SystemTime> = OnceLock::new();
    *START.get_or_init(SystemTime::now) + Duration::from_secs(skew.load(Ordering::SeqCst))
}

static COPY_SKEW: AtomicU64 = AtomicU64::new(0);

fn copy_skewed() -> SystemTime {
    frozen(&COPY_SKEW)
}

fn entries(outcome: &CopyOutcome) -> u64 {
    match outcome {
        CopyOutcome::Done(c) => c.entries,
        other => panic!("no copy: {other:?}"),
    }
}

/// verifies: REQ-BACKUP-079
#[tokio::test]
async fn the_log_is_copied_on_its_interval_and_after_a_stored_archive() {
    let (w, mut log, drivers) = copying(Some(3600)).await;
    let mut job = job_copying(w.dir.path(), copy_skewed, Some(drivers.sockets.clone()));
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    assert_eq!(entries(&job.copy().await), 3, "there was never a copy");

    log.grow(5);
    assert_eq!(job.copy().await, CopyOutcome::NotDue);
    // An archive is stored: a copy follows a moment later.
    assert!(matches!(job.tick(true).await, Outcome::Done(_)));
    assert_eq!(job.copy().await, CopyOutcome::NotDue, "not at once");
    COPY_SKEW.fetch_add(10, Ordering::SeqCst);
    assert_eq!(entries(&job.copy().await), 5);

    log.grow(6);
    assert_eq!(job.copy().await, CopyOutcome::NotDue);
    COPY_SKEW.fetch_add(3600, Ordering::SeqCst);
    assert_eq!(entries(&job.copy().await), 6);
    // No fact is said of a copy: the log would grow by each.
    assert_eq!(w.spool.of("backup.completed").len(), 2);
}

static FIRST_SKEW: AtomicU64 = AtomicU64::new(0);

fn first_skewed() -> SystemTime {
    frozen(&FIRST_SKEW)
}

/// The first copy of all is due at once, also right after an archive, before the writer has sealed the archive's fact:
/// it does not pay what is owed to the archive.
///
/// verifies: REQ-BACKUP-079
#[tokio::test]
async fn a_copy_at_once_after_an_archive_leaves_the_archive_owed() {
    let (w, mut log, drivers) = copying(Some(3600)).await;
    let mut job = job_copying(w.dir.path(), first_skewed, Some(drivers.sockets.clone()));
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    assert_eq!(entries(&job.copy().await), 3, "there was never a copy");

    log.grow(5);
    FIRST_SKEW.fetch_add(10, Ordering::SeqCst);
    assert_eq!(entries(&job.copy().await), 5);
    assert_eq!(job.copy().await, CopyOutcome::NotDue, "owed once");
}

/// verifies: REQ-BACKUP-079
#[tokio::test]
async fn without_an_interval_nothing_is_copied() {
    let (w, _log, drivers) = copying(None).await;
    let mut job = job_copying(w.dir.path(), SystemTime::now, Some(drivers.sockets.clone()));
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    assert_eq!(job.copy().await, CopyOutcome::Off);
    assert!(drivers.faults.creates().is_empty());
}

static RETRY_SKEW: AtomicU64 = AtomicU64::new(0);

fn retry_skewed() -> SystemTime {
    frozen(&RETRY_SKEW)
}

/// The copy takes the job's lease, and waits longer after each failure in a row.
///
/// verifies: REQ-BACKUP-079
#[tokio::test]
async fn a_copy_waits_for_the_lease_and_backs_off() {
    let (w, _log, drivers) = copying(Some(3600)).await;
    let mut job = job_copying(w.dir.path(), retry_skewed, Some(drivers.sockets.clone()));
    w.store.vault.lock().unwrap().lease = (1, true);
    assert_eq!(job.tick(false).await, Outcome::Held);
    assert_eq!(job.copy().await, CopyOutcome::Held);
    assert!(drivers.faults.creates().is_empty());

    w.store.vault.lock().unwrap().lease = (1, false);
    *drivers.faults.refuse.lock().unwrap() = Some(ErrorCode::PermissionDenied);
    let failed = CopyOutcome::Failed("destination_refused");
    assert_eq!(job.copy().await, failed);
    for wait in [300, 600] {
        RETRY_SKEW.fetch_add(wait - 10, Ordering::SeqCst);
        assert_eq!(job.copy().await, CopyOutcome::NotDue, "before {wait} s");
        RETRY_SKEW.fetch_add(10, Ordering::SeqCst);
        assert_eq!(job.copy().await, failed, "after {wait} s");
    }
    // An archive is stored: the copy it owes does not wait out the back-off, and stays owed while it fails.
    assert!(matches!(job.tick(true).await, Outcome::Done(_)));
    RETRY_SKEW.fetch_add(10, Ordering::SeqCst);
    assert_eq!(job.copy().await, failed);
    assert_eq!(job.copy().await, CopyOutcome::NotDue);
    *drivers.faults.refuse.lock().unwrap() = None;
    RETRY_SKEW.fetch_add(3600, Ordering::SeqCst);
    assert_eq!(entries(&job.copy().await), 3);
}

static UNREAD_SKEW: AtomicU64 = AtomicU64::new(0);

fn unread_skewed() -> SystemTime {
    frozen(&UNREAD_SKEW)
}

/// A look that cannot read the config says which document it did not get, and the copy of the audit log and its stale
/// alarm go on with the plan that was read before.
///
/// verifies: REQ-BACKUP-079
#[tokio::test]
async fn a_config_that_cannot_be_read_leaves_the_copy_and_its_alarm_on() {
    let log_of_the_process = logged();
    let (w, mut log, drivers) = copying(Some(3600)).await;
    let mut job = job_copying(w.dir.path(), unread_skewed, Some(drivers.sockets.clone()));
    assert!(matches!(job.tick(false).await, Outcome::Done(_)));
    assert_eq!(entries(&job.copy().await), 3);

    // Each age is one that no other test reaches, so that its line is this test's.
    for (kind, document, more, age) in [
        ("boundary", "Boundary", 5, 12_347),
        ("backup-plan", "BackupPlan", 6, 23_459),
    ] {
        *w.store.unread.lock().unwrap() = Some(kind);
        log.grow(more);
        UNREAD_SKEW.fetch_add(age, Ordering::SeqCst);
        assert_eq!(job.tick(false).await, Outcome::Unavailable);
        assert_eq!(entries(&job.copy().await), more as u64, "{kind}");

        let said = String::from_utf8(log_of_the_process.0.lock().unwrap().clone()).unwrap();
        assert!(
            said.lines().any(|l| l.contains("could not be read")
                && l.contains(&format!("document=\"{document}\""))),
            "{document} is not named"
        );
        assert!(
            said.lines()
                .any(|l| l.contains("audit-log-copy-stale")
                    && l.contains(&format!("age_seconds={age}"))),
            "no stale alarm after {kind}"
        );
    }
}

/// verifies: REQ-BACKUP-122
#[tokio::test]
async fn a_boundary_of_another_name_makes_no_archive() {
    let w = World::new().await;
    w.store
        .put("boundary", "", "default", &boundary_named("prod-example"));
    let mut job = w.job();
    assert_eq!(job.tick(true).await, Outcome::Unavailable);
    assert!(w.blob.objects().is_empty(), "no object was written");
    assert!(w.spool.of("backup.completed").is_empty());
    assert_eq!(job.copy().await, CopyOutcome::Off);
}

/// verifies: REQ-BACKUP-122
#[tokio::test]
async fn exporter_does_not_start_on_a_boundary_of_another_name() {
    let w = World::new().await;
    w.store
        .put("boundary", "", "default", &boundary_named("prod-example"));
    let dir = w.dir.path();
    let settings = Settings {
        boundary: "dev".into(),
        sockets: exporter::config::Sockets {
            store: dir.join("store.sock"),
            audit: dir.join("emit.sock"),
            drivers: dir.to_path_buf(),
        },
        destinations: None,
        reconcile: Duration::from_secs(60),
        state_dir: Some(w.state_dir()),
        waiting: Waiting::default(),
    };
    let refused = exporter::run::serve(settings, tokio::time::sleep(Duration::from_secs(10)))
        .await
        .expect_err("exporter@ must not serve under another name")
        .to_string();
    for part in ["\"prod-example\"", "\"dev\"", "--boundary"] {
        assert!(refused.contains(part), "{part} in {refused}");
    }
    assert!(w.blob.objects().is_empty());
}

// ---------------------------------------------------------------- the wait for store@ at the start

/// `serve` of the world over a store@ that is not there yet, with the socket it will come up on.
fn serve_before_store(
    w: &World,
    socket: &str,
) -> (tokio::task::JoinHandle<()>, oneshot::Sender<()>) {
    let dir = w.dir.path();
    let settings = Settings {
        boundary: "dev".into(),
        sockets: exporter::config::Sockets {
            store: dir.join(socket),
            audit: dir.join("emit.sock"),
            drivers: dir.to_path_buf(),
        },
        destinations: None,
        reconcile: Duration::from_secs(60),
        state_dir: Some(w.state_dir()),
        waiting: Waiting {
            alert_after: Duration::from_millis(100),
            again: Duration::from_millis(100),
        },
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(async move {
        exporter::run::serve(settings, async move {
            let _ = stopped.await;
        })
        .await
        .unwrap();
    });
    (served, stop)
}

/// store@ of the world, on `socket`.
fn store_comes_up(w: &World, socket: &str) -> oneshot::Sender<()> {
    let router = Arc::new(StoreSvc(Arc::clone(&w.store))).register(Router::new());
    let router = Arc::new(StateSvc(Arc::clone(&w.store))).register(router);
    serve(&w.dir.path().join(socket), "store", router)
}

/// Until the errors of the wait on `socket` of this world are at least `count`, each with a reason. The log is the
/// process's, and other tests wait too: a line of theirs does not count.
async fn waiting_said(log: &Log, w: &World, socket: &str, count: usize) {
    let socket = format!("socket={}", w.dir.path().join(socket).display());
    for _ in 0..1500 {
        let said = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let errors = said
            .lines()
            .filter(|l| {
                l.contains("ERROR")
                    && l.contains("exporter-waiting")
                    && l.contains("why=")
                    && l.contains(&socket)
            })
            .count();
        if errors >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the wait was not said {count} times");
}

async fn archived(w: &World) {
    for _ in 0..1500 {
        if !w.blob.objects().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no archive");
}

/// A wait that goes on is an error with a reason, said again, and what was due is done once store@ is there.
///
/// verifies: REQ-BACKUP-122
#[tokio::test]
async fn exporter_says_that_it_waits_for_the_store_and_goes_on_when_it_comes() {
    let log = logged();
    let w = World::new().await;
    let (served, stop) = serve_before_store(&w, "late.sock");
    waiting_said(log, &w, "late.sock", 2).await;
    assert!(w.blob.objects().is_empty());
    let _up = store_comes_up(&w, "late.sock");
    archived(&w).await;
    let _ = stop.send(());
    served.await.unwrap();
}

/// A run that is asked for during the wait is made after it.
///
/// verifies: REQ-BACKUP-122
#[tokio::test]
async fn a_run_asked_for_while_exporter_waits_is_made() {
    let log = logged();
    let w = World::new().await;
    // No interval: nothing but the signal asks for a run.
    w.store.put(
        "backup-plan",
        "",
        "default",
        &plan(None, &[&w.restore, &w.recovery]),
    );
    let (served, stop) = serve_before_store(&w, "asked.sock");
    // Once the wait is said, exporter@ listens for the signal.
    waiting_said(log, &w, "asked.sock", 1).await;
    let sent = std::process::Command::new("kill")
        .args(["-USR1", &std::process::id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let _up = store_comes_up(&w, "asked.sock");
    archived(&w).await;
    let _ = stop.send(());
    served.await.unwrap();
}
