//! The tests of `store restore apply`, over the world of the plan's tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atoom_blocks_state::Binding;
use atoom_store::atoom::store::v1alpha1::{
    AddRequest, AddResponse, CapabilitiesRequest, CapabilitiesResponse, ExportRequest,
    ExportResponse, ItemGetRequest, ItemGetResponse, ItemService, ItemServiceClient,
    ItemServiceExt as _, QueryRequest, QueryResponse, RestoreOutcome, RestoreRequest,
    RestoreResponse, TailLogRequest, TailLogResponse, TransactRequest, TransactResponse,
};
use atoom_store_memory::MemoryEngine;
use buffa::Message as _;
use connectrpc::error::ErrorCode;
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream};
use sluis_backup::Identity;
use sluis_backup::{Index, Item};
use sluis_kit::cli::Refused;
use sluis_kit::{Allow, Client, Identities, ServerConfig, refusal};
use sluis_proto::atoom::transport::v1alpha1::{
    AckRequest, AckResponse, EmitRequest, EmitResponse, ReceiveRequest, ReceiveResponse,
    TransportService, TransportServiceExt as _,
};
use sluis_proto::sluis::store::v2alpha1::{
    MaintenanceMode, MaintenanceState, StoreOwner, Verb as WriteVerb,
};
use store::restore::apply::{Apply, Report, apply};
use store::restore::plan::Request;
use store::restore::prepared::Prepared;
use store::restore::source::Folder;
use store::restore::target::{self, Target};

use super::common::{BOUNDARY, F, op, put_raw, refused, sealed, sealed_for};
use super::{
    Content, NOW, RELEASE, World, sha384, vector_archives, vector_key, vectors, wrap, wrap_value,
};

const MODE: &str = "dev/-/maintenance-mode/default";
const FAR: &str = "2099-01-01T00:00:00.500Z";

// ---- the audit transport ----

#[derive(Default)]
struct Spool {
    reqs: Mutex<Vec<EmitRequest>>,
}

#[allow(refining_impl_trait)] // the answers are the messages themselves
impl TransportService for Spool {
    async fn emit(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, EmitRequest>,
    ) -> ServiceResult<EmitResponse> {
        self.reqs.lock().unwrap().push(request.to_owned_message());
        Response::ok(EmitResponse::default())
    }
    async fn receive(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ReceiveRequest>,
    ) -> ServiceResult<ServiceStream<ReceiveResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn ack(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, AckRequest>,
    ) -> ServiceResult<AckResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

pub(super) struct Audit {
    spool: Arc<Spool>,
    pub(super) sock: PathBuf,
    _dir: tempfile::TempDir,
}

impl Audit {
    pub(super) async fn up() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let spool = Arc::new(Spool::default());
        let sock = dir.path().join("emit.sock");
        let me = rustix::process::geteuid().as_raw();
        tokio::spawn(sluis_kit::serve_with(
            ServerConfig {
                actor: "transport",
                boundary: BOUNDARY.into(),
                socket: sock.clone(),
                mode: 0o660,
                socket_gid: None,
                allow: Allow::Exact("store"),
                default_deadline: Duration::from_secs(5),
            },
            Arc::clone(&spool).register(Router::new()),
            std::future::pending(),
            Identities::with(0, move |u| (u == me).then_some(("store", 0))),
        ));
        super::common::wait_for(&sock).await;
        Self {
            spool,
            sock,
            _dir: dir,
        }
    }

    fn emitter(sock: &std::path::Path) -> sluis_audit::Emitter {
        sluis_audit::Emitter::new(sluis_audit::Config {
            actor: "store".into(),
            boundary: BOUNDARY.into(),
            release: "0.0.0".into(),
            transport_socket: sock.to_owned(),
            key_socket: None,
            now: None,
        })
        .unwrap()
    }

    /// The records, each with whether the emit waited for it to be durable.
    pub(super) fn facts(&self) -> Vec<(serde_json::Value, bool)> {
        self.spool
            .reqs
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    serde_json::from_slice(&r.message.payload).unwrap(),
                    r.blocking,
                )
            })
            .collect()
    }

    /// Each fact as `restore.x` or `restore.failed reason`.
    fn told(&self) -> Vec<String> {
        self.facts()
            .iter()
            .map(|(r, _)| {
                let code = r["metadata"]["event_code"].as_str().unwrap();
                match r["status_code"].as_str() {
                    Some(why) => format!("{code} {why}"),
                    None => code.to_owned(),
                }
            })
            .collect()
    }
}

// ---- a driver that fails ----

/// What the driver in front of the memory store does wrong. A count is of calls, from 1.
#[derive(Default)]
struct Fault {
    /// This `Restore` answers unavailable; with `written` the store took it first.
    restore: Option<usize>,
    written: bool,
    /// This `Transact` answers unavailable.
    transact: Option<usize>,
    /// Every `Query` after a `Restore` answers unavailable.
    read_back: bool,
    /// The first item of every `Restore` is called expired and is not written.
    early_expiry: bool,
    /// `Query` leaves this key out.
    hide: Option<Vec<u8>>,
    /// After the first `Restore` the store holds this item too.
    extra: Option<(MemoryEngine, String)>,
    restores: usize,
    transacts: usize,
}

#[derive(Clone)]
struct Faulty {
    inner: Client,
    fault: Arc<Mutex<Fault>>,
}

impl Faulty {
    fn over(engine: &MemoryEngine, fault: Fault) -> Client {
        let faulty = Faulty {
            inner: atoom_socket::in_process(engine.clone().router()),
            fault: Arc::new(Mutex::new(fault)),
        };
        atoom_socket::in_process(Arc::new(faulty).register(Router::new()))
    }

    fn client(&self) -> ItemServiceClient<atoom_socket::Transport> {
        ItemServiceClient::new(self.inner.transport(), self.inner.config())
    }
}

fn down<T>() -> ServiceResult<T> {
    Err(refusal(ErrorCode::Unavailable, "engine", ""))
}

#[allow(refining_impl_trait)] // the answers are the messages themselves
impl ItemService for Faulty {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        let r = self
            .client()
            .capabilities(request.to_owned_message())
            .await?;
        Response::ok(r.into_owned())
    }
    async fn get(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ItemGetRequest>,
    ) -> ServiceResult<ItemGetResponse> {
        let r = self.client().get(request.to_owned_message()).await?;
        Response::ok(r.into_owned())
    }
    async fn query(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, QueryRequest>,
    ) -> ServiceResult<QueryResponse> {
        let (read_back, hide) = {
            let f = self.fault.lock().unwrap();
            (f.read_back && f.restores > 0, f.hide.clone())
        };
        if read_back {
            return down();
        }
        let mut r = self
            .client()
            .query(request.to_owned_message())
            .await?
            .into_owned();
        r.items.retain(|i| hide.as_ref() != Some(&i.key));
        Response::ok(r)
    }
    async fn transact(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TransactRequest>,
    ) -> ServiceResult<TransactResponse> {
        let fail = {
            let mut f = self.fault.lock().unwrap();
            f.transacts += 1;
            f.transact == Some(f.transacts)
        };
        if fail {
            return down();
        }
        let r = self.client().transact(request.to_owned_message()).await?;
        Response::ok(r.into_owned())
    }
    async fn restore(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, RestoreRequest>,
    ) -> ServiceResult<RestoreResponse> {
        let (fail, written, early, extra) = {
            let mut f = self.fault.lock().unwrap();
            f.restores += 1;
            (
                f.restore == Some(f.restores),
                f.written,
                f.early_expiry,
                f.extra.take(),
            )
        };
        if fail && !written {
            return down();
        }
        let mut request = request.to_owned_message();
        let skipped = if early {
            Some(request.items.remove(0))
        } else {
            None
        };
        let mut r = if request.items.is_empty() {
            RestoreResponse::default()
        } else {
            self.client().restore(request).await?.into_owned()
        };
        if skipped.is_some() {
            r.outcomes
                .insert(0, RestoreOutcome::RESTORE_OUTCOME_EXPIRED.into());
        }
        if let Some((engine, key)) = extra {
            put_raw(&engine, &key, b"extra").await;
        }
        if fail {
            return down();
        }
        Response::ok(r)
    }
    async fn add(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, AddRequest>,
    ) -> ServiceResult<AddResponse> {
        Err(refusal(ErrorCode::Unimplemented, "rule", ""))
    }
    async fn export(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ExportRequest>,
    ) -> ServiceResult<ServiceStream<ExportResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "rule", ""))
    }
    async fn tail_log(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, TailLogRequest>,
    ) -> ServiceResult<ServiceStream<TailLogResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "rule", ""))
    }
}

// ---- the content ----

fn item(address: &str, version: u64, value: Vec<u8>, indexes: &[(&str, &str)]) -> Item {
    Item {
        address: format!("{BOUNDARY}/{address}"),
        version,
        value,
        expires_at: None,
        indexes: indexes
            .iter()
            .map(|(n, v)| Index {
                name: (*n).to_owned(),
                value: v.as_bytes().to_vec(),
            })
            .collect(),
    }
}

/// Items of every class of a restore, with values and indexes that the store takes: versions as large as a version is, an
/// expiry with a fraction, and a `switch`, which `store` lists for its own ids only. `more` is added.
fn content(w: &World, more: Vec<Item>) -> Content {
    let data_wrap = wrap("acme", "data", &w.node);
    let store_wrap = wrap("-", "secret/dev", &w.node);
    let whole = |address: &str| wrap_value(address.splitn(3, '/').last().unwrap(), b"wrap");
    let mut passkey = item(
        "acme/staff-passkey/p1",
        4,
        sealed_for("staff-passkey"),
        &[("by_credential", "c"), ("by_subject", "s")],
    );
    passkey.expires_at = Some(FAR.to_owned());
    let mut secret = sealed();
    secret[1] = 7;
    let key = |address: &str, purpose: &str| {
        let value = super::key_value(&format!("/{address}"));
        item(address, 1, value, &[("by_purpose", purpose)])
    };
    let label = w.node.label();
    let of_wrap = |purpose| [("by_purpose", purpose), ("by_recipient", label.as_str())];
    let mut items = vec![
        key("acme/data-key-wrap/data/1", "data"),
        key("-/data-key-wrap/secret/dev/1", "secret"),
        item(&data_wrap, 1, whole(&data_wrap), &of_wrap("data")),
        item(&store_wrap, 1, whole(&store_wrap), &of_wrap("secret")),
        item("acme/person/0a", 1 << 62, sealed(), &[]),
        item("example/person/7", 2, sealed(), &[]),
        passkey,
        item("acme/tombstone/t1", 1, b"gone".to_vec(), &[]),
        item("acme/revocation/r1", 1, b"revoked".to_vec(), &[]),
        item("-/switch/console/recovery", 3, b"off".to_vec(), &[]),
        item(
            "-/kv-secret/dev.abc",
            5,
            secret.clone(),
            &[("by_ancestor", "a"), ("by_ancestor", "b")],
        ),
        item("-/kv-version/dev.abc.1", 1, secret, &[]),
    ];
    items.extend(more);
    let mut c = Content::default();
    for i in items {
        let kind = i.address.split('/').nth(2).unwrap().to_owned();
        c.items.entry(kind).or_default().push(i);
    }
    for of_kind in c.items.values_mut() {
        of_kind.sort_by(|a, b| a.address.cmp(&b.address));
    }
    c
}

/// A world whose durable driver serves `Restore`, with an archive of `more` and the usual items, and its plan digest.
async fn ready(more: Vec<Item>) -> (World, Vec<u8>, String) {
    let mut w = World::new();
    w.parts.durable = MemoryEngine::new().with_allow_restore(true);
    let archive = content(&w, more).write(&w.operator, false);
    let digest = w.plan_of(&archive).await.unwrap().digest;
    (w, archive, digest)
}

/// Applies `archive` to the world through the durable driver `durable`, or the memory store itself.
async fn run(
    w: &World,
    durable: Option<Client>,
    archive: &[u8],
    digest: &str,
    audit: &std::path::Path,
) -> anyhow::Result<Report> {
    let (identity, now) = (&w.operator, None);
    let without = BTreeSet::new();
    run_with(w, durable, archive, digest, audit, identity, now, &without).await
}

/// [`run`] with another identity and a prepared document.
#[allow(clippy::too_many_arguments)] // each is one thing that a test changes
pub(super) async fn run_with(
    w: &World,
    durable: Option<Client>,
    archive: &[u8],
    digest: &str,
    audit: &std::path::Path,
    identity: &dyn Identity,
    prepared: Option<&Prepared>,
    without: &BTreeSet<String>,
) -> anyhow::Result<Report> {
    let mut target: Target = w.target().await;
    if let Some(durable) = durable {
        target.durable = durable;
    }
    w.put_archive(w.boundary, archive);
    let folder = Folder::new(PathBuf::from(w.folder.path()));
    let p = &w.parts;
    let source = atoom_socket::in_process(
        atoom_source_file::service::Service(atoom_source_file::Dir::open(p.docs.path()).unwrap())
            .router(),
    );
    let block = target::apply_options(
        w.boundary,
        Binding::new(target.durable.clone()).allow_lossy_for_durable(),
        Binding::new(target.temp.clone()),
        source,
        atoom_socket::in_process(
            atoom_source::atoom::source::v1alpha1::SourceServiceExt::register(
                Arc::clone(&p.secrets),
                Router::new(),
            ),
        ),
    )
    .unwrap();
    let emitter = Audit::emitter(audit);
    let sha = sha384(archive);
    let request = Request {
        source: &folder,
        archive: None,
        identity,
        expect_sha384: &sha,
        release: RELEASE,
        now: SystemTime::now(),
        prepared,
        without,
    };
    Box::pin(apply(
        &target,
        &request,
        Apply {
            plan_digest: digest,
            block,
            audit: &emitter,
            clock: &SystemTime::now,
        },
    ))
    .await
}

/// An item as a driver holds it: version, value, expiry and index entries.
type Held = (u64, Vec<u8>, Option<(i64, i32)>, Vec<(String, Vec<u8>)>);

async fn stored(engine: &MemoryEngine) -> BTreeMap<String, Held> {
    let c = atoom_socket::in_process(engine.clone().router());
    let page = ItemServiceClient::new(c.transport(), c.config())
        .query(QueryRequest {
            page_size: 500,
            linearizable: true,
            ..QueryRequest::default()
        })
        .await
        .unwrap()
        .into_owned();
    page.items
        .into_iter()
        .map(|i| {
            let expiry = i.expires_at.as_option().map(|t| (t.seconds, t.nanos));
            let mut indexes: Vec<_> = i.indexes.into_iter().map(|e| (e.name, e.value)).collect();
            indexes.sort();
            let key = String::from_utf8(i.key).unwrap();
            (key, (i.version, i.value, expiry, indexes))
        })
        .collect()
}

fn expiry_of(text: &str) -> (i64, i32) {
    let t: buffa_types::google::protobuf::Timestamp = serde_json::from_value(text.into()).unwrap();
    (t.seconds, t.nanos)
}

fn as_held(c: &Content) -> BTreeMap<String, Held> {
    c.items
        .values()
        .flatten()
        .map(|i| {
            let indexes = i
                .indexes
                .iter()
                .map(|x| (x.name.clone(), x.value.clone()))
                .collect();
            let expiry = i.expires_at.as_deref().map(expiry_of);
            (
                i.address.clone(),
                (i.version, i.value.clone(), expiry, indexes),
            )
        })
        .collect()
}

async fn mode(w: &World) -> Option<MaintenanceMode> {
    stored(&w.parts.durable)
        .await
        .get(MODE)
        .map(|h| MaintenanceMode::decode_from_slice(&h.1).unwrap())
}

#[track_caller]
fn state(mode: Option<&MaintenanceMode>) -> Option<MaintenanceState> {
    mode.and_then(|m| m.state.as_known())
}

const RESTORING: Option<MaintenanceState> = Some(MaintenanceState::MAINTENANCE_STATE_RESTORING);
const OPEN: Option<MaintenanceState> = Some(MaintenanceState::MAINTENANCE_STATE_OPEN);

/// The owner item of a store, and its value for the boundary `name`.
const OWNER: &str = "_sluis/owner";

fn owner_value(name: &str) -> Vec<u8> {
    StoreOwner {
        boundary: name.to_owned(),
        ..StoreOwner::default()
    }
    .encode_to_vec()
}

/// The durable store holds the items of the archive, `MaintenanceMode` and its owner item, and the temp store its owner
/// item alone.
async fn holds_the_archive(w: &World, more: Vec<Item>) {
    let mut held = stored(&w.parts.durable).await;
    held.remove(MODE).expect("MaintenanceMode");
    assert_eq!(
        held.remove(OWNER).expect("the owner item").1,
        owner_value(BOUNDARY)
    );
    assert_eq!(held, as_held(&content(w, more)));
    let temp = stored(&w.parts.temp).await;
    assert_eq!(temp.keys().collect::<Vec<_>>(), [OWNER]);
}

#[track_caller]
fn words(r: anyhow::Result<Report>) -> String {
    match r {
        Ok(r) => panic!("the restore finished: {}", r.to_text()),
        Err(e) => {
            assert!(e.downcast_ref::<Refused>().is_some(), "{e:?}");
            e.to_string()
        }
    }
}

/// The form that kv@ holds a mark to: 6 random bytes in base64url without padding.
#[track_caller]
fn assert_mark(mark: &str) {
    assert_eq!(mark.len(), 8, "{mark}");
    assert!(
        mark.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "{mark}"
    );
}

// ---- a restore ----

/// A mark of another form is not the mark of a restore: kv@ would refuse every etag under it.
///
/// verifies: REQ-BACKUP-012, REQ-BACKUP-067
#[tokio::test]
async fn a_resume_refuses_a_mark_of_another_form() {
    for mark in ["", "AAAAAAA", "AAAAAAAAA", "AAAA+AA="] {
        let (w, archive, digest) = ready(Vec::new()).await;
        let held = MaintenanceMode {
            state: MaintenanceState::MAINTENANCE_STATE_RESTORING.into(),
            plan_digest: digest.clone(),
            mark: mark.to_owned(),
            ..MaintenanceMode::default()
        };
        put_raw(&w.parts.durable, MODE, &held.encode_to_vec()).await;
        let before = stored(&w.parts.durable).await;
        let audit = Audit::up().await;
        let why = words(run(&w, None, &archive, &digest, &audit.sock).await);
        assert!(why.contains("with its mark"), "{mark}: {why}");
        assert_eq!(stored(&w.parts.durable).await, before, "{mark}");
    }
}

/// verifies: REQ-BACKUP-003, REQ-BACKUP-012, REQ-BACKUP-056, REQ-BACKUP-058
#[tokio::test]
async fn an_apply_writes_every_item_as_the_archive_has_it_and_opens_the_store() {
    let (w, archive, digest) = ready(Vec::new()).await;
    let audit = Audit::up().await;
    let report = run(&w, None, &archive, &digest, &audit.sock).await.unwrap();
    println!("{}", report.to_text());

    holds_the_archive(&w, Vec::new()).await;
    let mode = mode(&w).await.unwrap();
    assert_eq!(state(Some(&mode)), OPEN);
    assert_eq!(mode.plan_digest, digest);
    assert_eq!(mode.archive_sha384, sha384(&archive));
    assert_mark(&mode.mark);

    assert!(!report.resumed);
    let person = report.kinds.iter().find(|r| r.kind == "person").unwrap();
    assert_eq!((person.items, person.written, person.read_back), (2, 2, 2));
    // `store` lists a switch for its own ids only, so a read-back through the block would have found none.
    assert!(sluis_registry::store_self_scoped_for(
        "store", "switch", "list"
    ));
    let switch = report.kinds.iter().find(|r| r.kind == "switch").unwrap();
    assert_eq!((switch.written, switch.read_back), (1, 1));

    let out = format!("{}{}", report.to_text(), report.to_json());
    for seeded in ["acme", "example/", "recovery", "dev.abc", &mode.mark] {
        assert!(!out.contains(seeded), "{seeded}");
    }
    assert!(out.contains("--allow-restore") && out.contains("job-state.json"));
    assert_eq!(report.to_json()["target"]["state"], "open");

    assert_eq!(audit.told(), ["restore.started", "restore.completed"]);
    for (record, durable) in audit.facts() {
        assert!(durable, "a fact of a restore is waited for");
        let sluis = &record["unmapped"]["sluis"];
        assert_eq!(sluis["archive_sha384"], sha384(&archive));
        assert_eq!(sluis["plan_digest"], digest);
        assert_eq!(sluis["kinds"]["person"]["items"], 2);
        let text = record.to_string();
        for seeded in ["acme", "dev/", "recovery", &mode.mark] {
            assert!(!text.contains(seeded), "{seeded}");
        }
    }
}

/// verifies: REQ-BACKUP-012, REQ-BACKUP-067
#[tokio::test]
async fn a_finished_restore_is_not_run_again_and_each_restore_has_its_own_mark() {
    let (w, archive, digest) = ready(Vec::new()).await;
    let audit = Audit::up().await;
    run(&w, None, &archive, &digest, &audit.sock).await.unwrap();
    let before = stored(&w.parts.durable).await;
    let why = words(run(&w, None, &archive, &digest, &audit.sock).await);
    assert!(why.contains("has finished and the store is open"), "{why}");
    assert_eq!(stored(&w.parts.durable).await, before);
    assert_eq!(audit.told().len(), 2);
    assert_mark(&mode(&w).await.unwrap().mark);

    let (other, archive, digest) = ready(Vec::new()).await;
    run(&other, None, &archive, &digest, &audit.sock)
        .await
        .unwrap();
    assert_ne!(
        mode(&w).await.unwrap().mark,
        mode(&other).await.unwrap().mark
    );
}

// ---- what is refused before the first write ----

/// verifies: REQ-BACKUP-010, REQ-BACKUP-056
#[tokio::test]
async fn another_plan_digest_writes_nothing() {
    let (w, archive, _) = ready(Vec::new()).await;
    let audit = Audit::up().await;
    let why = words(run(&w, None, &archive, &sha384(b"another"), &audit.sock).await);
    assert!(why.contains("--plan-digest"), "{why}");
    assert!(w.held().await.is_empty());
    assert!(audit.told().is_empty());
}

/// verifies: REQ-BACKUP-056
#[tokio::test]
async fn a_driver_without_restore_is_told_to_be_started_with_it_and_nothing_is_written() {
    let (mut w, archive, digest) = ready(Vec::new()).await;
    w.parts.durable = MemoryEngine::new();
    let audit = Audit::up().await;
    let why = words(run(&w, None, &archive, &digest, &audit.sock).await);
    assert!(why.contains("--allow-restore"), "{why}");
    assert!(w.held().await.is_empty());
    assert!(audit.told().is_empty());
}

/// verifies: REQ-BACKUP-056
#[tokio::test]
async fn without_the_audit_transport_nothing_is_written() {
    let (w, archive, digest) = ready(Vec::new()).await;
    let dir = tempfile::tempdir().unwrap();
    let e = run(&w, None, &archive, &digest, &dir.path().join("none.sock"))
        .await
        .unwrap_err();
    assert!(e.downcast_ref::<Refused>().is_none(), "{e:?}");
    assert!(e.to_string().contains("nothing was written"), "{e}");
    assert!(w.held().await.is_empty());
}

/// The vectors are vectors of the format: their values are no envelopes, a person has indexes there that the kind does not
/// declare and a version above what a driver takes, so a store takes none of them. A plan refuses them, and so does an
/// apply, whatever digest it is given, before it writes.
///
/// verifies: REQ-BACKUP-003
#[tokio::test]
async fn an_archive_with_items_that_the_store_would_refuse_is_refused_before_the_first_write() {
    let (dir, v) = vectors();
    let archives = vector_archives(&dir, &v);
    let audit = Audit::up().await;
    for name in ["small", "written-by-rust"] {
        let mut w = World::new();
        w.parts.durable = MemoryEngine::new().with_allow_restore(true);
        let archive = &archives[name];
        let key = vector_key(&v, "restore");
        let planned = w
            .plan_with(archive, &key, &sha384(archive), NOW)
            .await
            .unwrap_err()
            .to_string();
        w.operator = key;
        let why = words(run(&w, None, archive, &sha384(b"any"), &audit.sock).await);
        assert_eq!(why, planned);
        assert!(
            why.ends_with("by kind: key-revocation 1, person 2"),
            "{why}"
        );
        assert!(w.held().await.is_empty());
    }
    assert!(audit.told().is_empty());
}

// ---- the owner of a store ----

/// A target that looks empty for this boundary and belongs to another one, by its owner item or, for a store of an earlier
/// release, by its keys.
///
/// verifies: REQ-BACKUP-120
#[tokio::test]
async fn a_target_of_another_boundary_is_refused_before_the_first_write() {
    let theirs = [
        (OWNER, owner_value("prod-example")),
        ("prod-example/acme/person/p1", sealed()),
    ];
    for (key, value) in theirs {
        for in_temp in [false, true] {
            let (w, archive, digest) = ready(Vec::new()).await;
            let store = if in_temp {
                &w.parts.temp
            } else {
                &w.parts.durable
            };
            put_raw(store, key, &value).await;
            let before = w.held().await;
            let audit = Audit::up().await;
            let planned = w.plan_of(&archive).await.unwrap_err();
            assert!(planned.downcast_ref::<Refused>().is_some(), "{planned:?}");
            let why = words(run(&w, None, &archive, &digest, &audit.sock).await);
            for part in ["\"prod-example\"", "\"dev\""] {
                assert!(why.contains(part), "{part} in {why}");
            }
            assert_eq!(why, planned.to_string());
            assert_eq!(w.held().await, before);
            assert!(audit.told().is_empty());
        }
    }
}

/// A store that store@ has started on, with nothing else in it, is an empty target: the owner item is no item of it, and
/// the counts of the manifest agree after the restore.
///
/// verifies: REQ-BACKUP-120, REQ-BACKUP-121
#[tokio::test]
async fn a_target_with_its_own_owner_item_is_empty_and_is_restored_into() {
    let (w, archive, digest) = ready(Vec::new()).await;
    put_raw(&w.parts.durable, OWNER, &owner_value(BOUNDARY)).await;
    put_raw(&w.parts.temp, OWNER, &owner_value(BOUNDARY)).await;
    assert!(!w.plan_of(&archive).await.unwrap().resume);
    let audit = Audit::up().await;
    let report = run(&w, None, &archive, &digest, &audit.sock).await.unwrap();
    holds_the_archive(&w, Vec::new()).await;
    for row in &report.kinds {
        assert_eq!(row.items - row.expired, row.read_back, "{}", row.kind);
    }
}

/// The archive of a test installation does not go into a real one, nor the other way round. Both run under the local
/// name `dev` on their hosts: what tells them apart is the name of the boundary.
///
/// verifies: REQ-BACKUP-010, REQ-BACKUP-120
#[tokio::test]
async fn an_archive_of_an_installation_of_another_name_is_refused_by_plan_and_apply() {
    let (test, real) = ("sandbox-example", "prod-example");
    for (theirs, ours) in [(test, real), (real, test)] {
        let mut w = World::new();
        w.boundary = ours;
        w.parts.durable = MemoryEngine::new().with_allow_restore(true);
        w.parts
            .docs
            .edit("boundary", |v| v["default"]["name"] = ours.into());
        put_raw(&w.parts.durable, OWNER, &owner_value(ours)).await;
        put_raw(&w.parts.temp, OWNER, &owner_value(ours)).await;
        let content = Content {
            boundary: theirs,
            ..Content::default()
        };
        let archive = content.write(&w.operator, false);
        let before = w.held().await;
        let audit = Audit::up().await;

        let planned = w.plan_of(&archive).await.unwrap_err();
        assert!(planned.downcast_ref::<Refused>().is_some(), "{planned:?}");
        let digest = "0".repeat(96);
        let why = words(run(&w, None, &archive, &digest, &audit.sock).await);

        assert_eq!(why, planned.to_string());
        for name in [theirs, ours] {
            assert!(why.contains(&format!("\"{name}\"")), "{name} in {why}");
        }
        assert_eq!(w.held().await, before);
        assert!(audit.told().is_empty());
    }
}

// ---- a stop and a resume ----

/// The restore is stopped at each of its writes and at its read-back, and then run again with the same plan digest.
///
/// verifies: REQ-BACKUP-012, REQ-BACKUP-056, REQ-BACKUP-067
#[tokio::test]
async fn a_restore_that_stopped_at_any_phase_is_finished_by_the_same_command() {
    let restore = |n, written| Fault {
        restore: Some(n),
        written,
        ..Fault::default()
    };
    let transact = |n| Fault {
        transact: Some(n),
        ..Fault::default()
    };
    let phases = [
        ("the owner item", transact(1)),
        ("MaintenanceMode", transact(2)),
        ("the wraps", restore(1, false)),
        ("the wraps, written", restore(1, true)),
        ("the values", restore(2, false)),
        ("the values, written", restore(2, true)),
        ("the withdrawals", restore(3, false)),
        (
            "the read-back",
            Fault {
                read_back: true,
                ..Fault::default()
            },
        ),
        ("the opening", transact(3)),
    ];
    for (phase, fault) in phases {
        let (w, archive, digest) = ready(Vec::new()).await;
        let audit = Audit::up().await;
        let driver = Faulty::over(&w.parts.durable, fault);
        let e = run(&w, Some(driver), &archive, &digest, &audit.sock)
            .await
            .unwrap_err();
        assert!(e.downcast_ref::<Refused>().is_none(), "{phase}: {e:?}");
        let told = audit.told();
        assert_eq!(told[0], "restore.started", "{phase}");
        assert_eq!(
            told.last().unwrap(),
            "restore.failed engine",
            "{phase}: {told:?}"
        );
        let stopped = mode(&w).await;
        if phase == "the owner item" {
            assert!(w.held().await.is_empty());
        } else if phase == "MaintenanceMode" {
            // The owner item is written before it: nothing else is.
            assert!(
                stopped.is_none() && w.held().await.iter().all(|(k, _, _)| k == OWNER.as_bytes())
            );
        } else {
            assert_eq!(state(stopped.as_ref()), RESTORING, "{phase}");
        }

        let report = run(&w, None, &archive, &digest, &audit.sock)
            .await
            .unwrap_or_else(|e| panic!("{phase}: {e}"));
        assert_eq!(report.resumed, stopped.is_some(), "{phase}");
        holds_the_archive(&w, Vec::new()).await;
        let done = mode(&w).await.unwrap();
        assert_eq!(state(Some(&done)), OPEN, "{phase}");
        if let Some(stopped) = stopped {
            assert_eq!(done.mark, stopped.mark, "{phase}");
        }
        if phase == "the values, written" {
            let person = report.kinds.iter().find(|r| r.kind == "person").unwrap();
            assert_eq!((person.written, person.same), (0, 2));
        }
    }
}

// ---- time ----

fn expiring(at: SystemTime) -> Vec<Item> {
    let mut i = item("acme/person/late", 1, sealed(), &[]);
    let secs = at.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let t = buffa_types::google::protobuf::Timestamp {
        seconds: i64::try_from(secs).unwrap(),
        ..Default::default()
    };
    i.expires_at = Some(
        serde_json::to_value(t)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned(),
    );
    vec![i]
}

/// The plan digest holds no clock, so it is the same once an item has expired, and the apply takes `EXPIRED` for it.
///
/// verifies: REQ-BACKUP-012
#[tokio::test]
async fn an_item_that_expired_since_the_plan_is_left_out_and_is_no_mismatch() {
    let gone = expiring(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let (w, archive, _) = ready(gone.clone()).await;
    // A plan made before the item expired.
    let before = w
        .plan_with(&archive, &w.operator, &sha384(&archive), 1_600_000_000)
        .await
        .unwrap();
    assert!(before.kinds.iter().all(|r| r.expired == 0));
    let audit = Audit::up().await;
    let report = run(&w, None, &archive, &before.digest, &audit.sock)
        .await
        .unwrap();
    let person = report.kinds.iter().find(|r| r.kind == "person").unwrap();
    assert_eq!(
        (
            person.items,
            person.written,
            person.expired,
            person.read_back
        ),
        (3, 2, 1, 2)
    );
    assert!(
        !stored(&w.parts.durable)
            .await
            .contains_key("dev/acme/person/late")
    );
}

/// verifies: REQ-BACKUP-012, REQ-BACKUP-067
#[tokio::test]
async fn an_item_that_expired_between_a_stop_and_the_resume_is_no_mismatch() {
    // Far enough for the first apply to write the item, on a machine that is busy.
    let at = SystemTime::now() + Duration::from_secs(40);
    let (w, archive, digest) = ready(expiring(at)).await;
    let audit = Audit::up().await;
    let fault = Fault {
        restore: Some(3),
        ..Fault::default()
    };
    let driver = Faulty::over(&w.parts.durable, fault);
    run(&w, Some(driver), &archive, &digest, &audit.sock)
        .await
        .unwrap_err();
    assert!(
        stored(&w.parts.durable)
            .await
            .contains_key("dev/acme/person/late")
    );
    let left = at.duration_since(SystemTime::now()).unwrap_or_default();
    tokio::time::sleep(left + Duration::from_secs(2)).await;
    let report = run(&w, None, &archive, &digest, &audit.sock).await.unwrap();
    let person = report.kinds.iter().find(|r| r.kind == "person").unwrap();
    assert_eq!((person.items, person.expired, person.read_back), (3, 1, 2));
}

// ---- findings ----

/// verifies: REQ-BACKUP-012, REQ-BACKUP-067
#[tokio::test]
async fn an_address_that_holds_something_else_stops_the_restore() {
    let (w, archive, digest) = ready(Vec::new()).await;
    let held = MaintenanceMode {
        state: MaintenanceState::MAINTENANCE_STATE_RESTORING.into(),
        plan_digest: digest.clone(),
        mark: "AAAAAAAA".into(),
        ..MaintenanceMode::default()
    };
    put_raw(&w.parts.durable, MODE, &held.encode_to_vec()).await;
    put_raw(&w.parts.durable, "dev/acme/person/0a", b"other").await;
    let audit = Audit::up().await;
    let why = words(run(&w, None, &archive, &digest, &audit.sock).await);
    assert!(why.contains("by kind: person 1;"), "{why}");
    assert!(why.contains("stays in maintenance") && !why.contains("acme"));
    assert_eq!(state(mode(&w).await.as_ref()), RESTORING);
    assert_eq!(audit.told(), ["restore.started", "restore.failed taken"]);
    let held = stored(&w.parts.durable).await;
    assert_eq!(held["dev/acme/person/0a"].1, b"other");
    // Nothing after the batch that was taken: the withdrawals are not written.
    assert!(!held.contains_key("dev/acme/tombstone/t1"));
}

/// verifies: REQ-BACKUP-012
#[tokio::test]
async fn a_driver_that_calls_a_live_item_expired_stops_the_restore() {
    let (w, archive, digest) = ready(Vec::new()).await;
    let audit = Audit::up().await;
    let fault = Fault {
        early_expiry: true,
        ..Fault::default()
    };
    let driver = Faulty::over(&w.parts.durable, fault);
    let why = words(run(&w, Some(driver), &archive, &digest, &audit.sock).await);
    assert!(why.contains("expired that are not"), "{why}");
    assert_eq!(state(mode(&w).await.as_ref()), RESTORING);
    assert_eq!(audit.told(), ["restore.started", "restore.failed expired"]);
}

/// verifies: REQ-BACKUP-012
#[tokio::test]
async fn a_read_back_that_differs_stays_in_maintenance_and_names_the_kind_and_both_figures() {
    let hidden = |w: &World| {
        let _ = w;
        Fault {
            hide: Some(b"dev/acme/person/0a".to_vec()),
            ..Fault::default()
        }
    };
    let extra = |engine: &MemoryEngine, key: &str| Fault {
        extra: Some((engine.clone(), key.to_owned())),
        ..Fault::default()
    };
    for case in ["missing", "extra", "extra in temp"] {
        let (w, archive, digest) = ready(Vec::new()).await;
        let (fault, figures) = match case {
            "missing" => (hidden(&w), ("person: expected 2 items", "read 1 with")),
            "extra" => (
                extra(&w.parts.durable, "dev/-/switch/kv/other"),
                ("switch: expected 1 items", "read 2 with"),
            ),
            _ => (
                extra(&w.parts.temp, "dev/-/replay-guard/r1"),
                ("replay-guard: expected 0 items", "read 1 with"),
            ),
        };
        let audit = Audit::up().await;
        let driver = Faulty::over(&w.parts.durable, fault);
        let why = words(run(&w, Some(driver), &archive, &digest, &audit.sock).await);
        assert!(
            why.contains(figures.0) && why.contains(figures.1),
            "{case}: {why}"
        );
        assert!(!why.contains("acme"), "{case}: {why}");
        assert_eq!(state(mode(&w).await.as_ref()), RESTORING, "{case}");
        assert_eq!(
            audit.told(),
            ["restore.started", "restore.failed mismatch"],
            "{case}"
        );
    }
}

// ---- store@ on the result ----

/// verifies: REQ-BACKUP-056, REQ-BACKUP-058, REQ-DATA-051
#[tokio::test]
async fn the_serving_store_serves_the_result_and_refuses_writes_while_restoring() {
    for finished in [false, true] {
        let (w, archive, digest) = ready(Vec::new()).await;
        let audit = Audit::up().await;
        let fault = Fault {
            restore: (!finished).then_some(3),
            ..Fault::default()
        };
        let driver = Faulty::over(&w.parts.durable, fault);
        let done = run(&w, Some(driver), &archive, &digest, &audit.sock).await;
        assert_eq!(done.is_ok(), finished);

        let World { parts, .. } = w;
        let f = F::start(parts).await.unwrap();
        f.as_("session");
        let got = f.get("person", "acme", "0a").await.unwrap();
        assert_eq!(got.item.version, 1 << 62);
        let grant = f.grant("session", &["acme"], &["create"], 60);
        let one = op(WriteVerb::CREATE, "person", "acme", "new", &sealed());
        let written = f.write(vec![one], &grant).await;
        if finished {
            written.unwrap();
        } else {
            refused(written, ErrorCode::FailedPrecondition, "maintenance");
        }
    }
}
