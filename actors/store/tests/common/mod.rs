#![allow(refining_impl_trait)] // the generated traits return `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
#![allow(dead_code)] // each test binary uses part of the harness
//! The harness of the store@ tests: atoom's state block started as `store serve` starts it (`run.rs`: the declarations of
//! sluis and audit, sluis's rules, values, config-set and events hooks), over the in-process memory store for the durable and
//! the temp class, a directory of the local installation's plain documents (served in process
//! by atoom's `file` driver), a secret source that serves raw bytes by the derived name `<segment>--<id>`, and a fake key@ on
//! a Unix socket that opens the grants a test registered. The block and the bridge are served together on a Unix socket by
//! the kit, as `serve` serves them; the test's own uid plays every caller, and the table of the kit's test seam says which
//! actor it is for the next call.

#[path = "../config_support/mod.rs"]
pub mod config_support;

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use atoom_blocks_state::atoom::state::v1alpha1::{StateServiceClient, StateServiceExt as _};
use atoom_blocks_state::{Binding, ConfigBinding, Options, Reloaded, Reloader, StateBlock, start};
use atoom_socket::InProcessConfig;
use atoom_source::atoom::source::v1alpha1::{
    CapabilitiesRequest, CapabilitiesResponse, ReadRequest, ReadResponse, SourceService,
    SourceServiceExt as _, SourceWatchRequest, SourceWatchResponse, Watch,
};
use atoom_store::atoom::store::v1alpha1::{ItemServiceClient, Put, QueryRequest, TransactRequest};
use atoom_store_memory::MemoryEngine;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::error::ErrorCode;
use connectrpc::interceptor::{Next, UnaryRequest, UnaryResponse};
use connectrpc::{
    ConnectError, Interceptor, RequestContext, Response, Router, ServiceRequest, ServiceResult,
    ServiceStream,
};
use sluis_kit::{Allow, Identities, ServerConfig, dial, refusal, refusal_reason};
use sluis_proto::atoom::common::v1alpha1::IndexEntry;
use sluis_proto::sluis::key::v2alpha1::{
    KeyService, KeyServiceExt as _, MacRequest, MacResponse, OpenGrantRequest, OpenGrantResponse,
    OpenRequest, OpenResponse, PublicKeyRequest, PublicKeyResponse, SealGrantRequest,
    SealGrantResponse, SealRequest, SealResponse, SignRequest, SignResponse,
};
use sluis_proto::sluis::store::v2alpha1::{
    GetRequest, GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, ListRequest,
    ListResponse, ListTenantsRequest, ListTenantsResponse, Operation, StoreServiceClient,
    StoreServiceExt as _, Verb, WatchRequest, WatchResponse, WriteRequest, WriteResponse,
};
use sluis_proto::sluis::r#type::v2alpha1::{Address, Grant};
use store::audit::{AuditEvent, AuditSink, Auditor};
use store::bridge::Bridge;
use store::config::rules::{Declared, SetRules};
use store::grant::KeyOpener;
use store::host::{self, AuditEvents, ServedValues, SluisRules};

use config_support::{LOCAL, put};

/// The test clock's start, in seconds since the epoch. It is past the wall clock, so the memory store (which keeps the wall
/// clock) never expires an item under a test: what is expired is the block's to say, on the test clock.
pub const T0: u64 = 1_800_000_000;

/// The boundary of the harness, as the local installation's `Boundary` names it.
pub const BOUNDARY: &str = "dev";

/// The drivers `store.start` names, as the bootstrap file's ports would.
pub const DRIVERS: [(&str, &str); 4] = [
    ("config_source", "file"),
    ("secret_source", "credential"),
    ("durable", "memory"),
    ("temp", "memory"),
];

// ---- the secret source ----

/// A secret source that serves the raw bytes it was given by name, as the `credential` driver does, and counts and names the
/// reads that reach it.
#[derive(Default)]
pub struct Secrets {
    pub items: Mutex<HashMap<String, Vec<u8>>>,
    pub down: AtomicBool,
    pub reads: AtomicUsize,
    /// The names asked for, in order.
    pub names: Mutex<Vec<String>>,
}

impl Secrets {
    pub fn put(&self, name: &str, value: &[u8]) {
        self.items
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.to_vec());
    }
}

impl SourceService for Secrets {
    async fn capabilities(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, CapabilitiesRequest>,
    ) -> ServiceResult<CapabilitiesResponse> {
        Response::ok(CapabilitiesResponse {
            watch: Watch::NONE.into(),
            ..CapabilitiesResponse::default()
        })
    }

    async fn read(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ReadRequest>,
    ) -> ServiceResult<ReadResponse> {
        let name = request.to_owned_message().name;
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.names.lock().unwrap().push(name.clone());
        if self.down.load(Ordering::SeqCst) {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        match self.items.lock().unwrap().get(&name) {
            Some(data) => Response::ok(ReadResponse {
                data: data.clone(),
                version: "v1".into(),
                ..ReadResponse::default()
            }),
            None => Err(refusal(ErrorCode::NotFound, "absent", "name")),
        }
    }

    async fn watch(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, SourceWatchRequest>,
    ) -> ServiceResult<ServiceStream<SourceWatchResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "rule", ""))
    }
}

// ---- key@ ----

/// A key@ that opens the grants a test registered, and nothing else.
#[derive(Default)]
pub struct FakeKey {
    pub grants: Mutex<HashMap<Vec<u8>, Grant>>,
    pub opens: AtomicUsize,
    pub down: AtomicBool,
}

fn not_here() -> ConnectError {
    ConnectError::new(ErrorCode::Unimplemented, "the fake key@ opens grants only")
}

impl KeyService for FakeKey {
    async fn seal(
        &self,
        _c: RequestContext,
        _r: ServiceRequest<'_, SealRequest>,
    ) -> ServiceResult<SealResponse> {
        Err(not_here())
    }
    async fn open(
        &self,
        _c: RequestContext,
        _r: ServiceRequest<'_, OpenRequest>,
    ) -> ServiceResult<OpenResponse> {
        Err(not_here())
    }
    async fn seal_grant(
        &self,
        _c: RequestContext,
        _r: ServiceRequest<'_, SealGrantRequest>,
    ) -> ServiceResult<SealGrantResponse> {
        Err(not_here())
    }
    async fn open_grant(
        &self,
        _c: RequestContext,
        r: ServiceRequest<'_, OpenGrantRequest>,
    ) -> ServiceResult<OpenGrantResponse> {
        if self.down.load(Ordering::SeqCst) {
            return Err(ConnectError::new(ErrorCode::Unavailable, "down"));
        }
        self.opens.fetch_add(1, Ordering::SeqCst);
        let sealed = r.to_owned_message().sealed_grant;
        match self.grants.lock().unwrap().get(&sealed) {
            Some(g) => Response::ok(OpenGrantResponse {
                grant: g.clone().into(),
                ..OpenGrantResponse::default()
            }),
            None => Err(refusal(
                ErrorCode::PermissionDenied,
                "grant",
                "sealed_grant",
            )),
        }
    }
    async fn sign(
        &self,
        _c: RequestContext,
        _r: ServiceRequest<'_, SignRequest>,
    ) -> ServiceResult<SignResponse> {
        Err(not_here())
    }
    async fn mac(
        &self,
        _c: RequestContext,
        _r: ServiceRequest<'_, MacRequest>,
    ) -> ServiceResult<MacResponse> {
        Err(not_here())
    }
    async fn put_certificate(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, sluis_proto::sluis::key::v2alpha1::PutCertificateRequest>,
    ) -> ServiceResult<sluis_proto::sluis::key::v2alpha1::PutCertificateResponse> {
        Err(not_here())
    }
    async fn token_key(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, sluis_proto::sluis::key::v2alpha1::TokenKeyRequest>,
    ) -> ServiceResult<sluis_proto::sluis::key::v2alpha1::TokenKeyResponse> {
        Err(not_here())
    }
    async fn public_key(
        &self,
        _c: RequestContext,
        _r: ServiceRequest<'_, PublicKeyRequest>,
    ) -> ServiceResult<PublicKeyResponse> {
        Err(not_here())
    }
}

// ---- audit ----

#[derive(Clone, Default)]
pub struct RecSink {
    pub events: Arc<Mutex<Vec<AuditEvent>>>,
    pub fail: Arc<AtomicBool>,
}

impl AuditSink for RecSink {
    async fn emit(&self, event: AuditEvent) -> Result<(), String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("spool down".into());
        }
        self.events.lock().unwrap().push(event);
        Ok(())
    }
}

// ---- the plain documents ----

/// The directory of plain documents the config source serves. No configuration is signed: a document is the payload of its
/// kind, and what makes it trustworthy is who may write the directory.
pub struct Docs {
    dir: tempfile::TempDir,
}

impl Docs {
    /// The local installation's documents.
    fn local() -> Self {
        let d = Docs {
            dir: tempfile::tempdir().unwrap(),
        };
        config_support::write_local(d.dir.path());
        d
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Puts `payload` as the document of the kind with the segment `segment`, in place of the one there.
    pub fn set(&self, segment: &str, payload: &[u8]) {
        put(self.dir.path(), segment, payload);
    }

    /// The local document of the kind, as JSON, changed by `edit` and put in place of the one there.
    pub fn edit(&self, segment: &str, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut v: serde_json::Value =
            serde_json::from_str(config_support::local(segment)).unwrap();
        edit(&mut v);
        self.set(segment, &serde_json::to_vec(&v).unwrap());
    }

    /// Removes the document of the kind.
    pub fn remove(&self, segment: &str) {
        std::fs::remove_file(self.dir.path().join(format!("{segment}.jws"))).unwrap();
    }
}

// ---- the fixture ----

pub struct F {
    _run: tempfile::TempDir,
    pub docs: Docs,
    pub caller: Arc<Mutex<&'static str>>,
    pub durable: MemoryEngine,
    pub durable_lists: DurableLists,
    pub temp: MemoryEngine,
    pub key: Arc<FakeKey>,
    pub secrets: Arc<Secrets>,
    pub sink: RecSink,
    pub auditor: Arc<Auditor<RecSink>>,
    pub clock: Arc<AtomicU64>,
    pub block: Arc<StateBlock>,
    pub reloader: Reloader,
    /// The facts of the start (`store.start`), set aside so that a test reads the facts of its own calls.
    pub start_facts: Vec<AuditEvent>,
    client: StoreServiceClient<sluis_kit::Transport>,
    /// atoom's client of the same socket: the block's own service.
    pub state: StateServiceClient<sluis_kit::Transport>,
    /// The kit's client of the same socket.
    pub kit: sluis_kit::Client,
    next_grant: AtomicUsize,
}

pub async fn wait_for(path: &Path) {
    for _ in 0..300 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} did not appear", path.display());
}

/// What a fixture is started over: the documents, the secret source, the stores and the audit sink, each of which a test
/// may prepare before the start.
/// The `Query` calls of the durable driver, which a listing makes: counted, and refused as a driver that is down refuses them while `down` is set.
#[derive(Clone, Default)]
pub struct DurableLists {
    pub calls: Arc<AtomicUsize>,
    pub down: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl Interceptor for DurableLists {
    async fn intercept_unary(
        &self,
        req: UnaryRequest,
        next: Next<'_>,
    ) -> Result<UnaryResponse, ConnectError> {
        if req.ctx.path().is_some_and(|p| p.ends_with("/Query")) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(ConnectError::new(ErrorCode::Unavailable, "down"));
            }
        }
        next.run(req).await
    }
}

pub struct Parts {
    pub docs: Docs,
    pub secrets: Arc<Secrets>,
    pub sink: RecSink,
    pub durable: MemoryEngine,
    pub temp: MemoryEngine,
    pub durable_lists: DurableLists,
}

impl Parts {
    pub fn new() -> Self {
        Parts {
            docs: Docs::local(),
            secrets: Arc::new(Secrets::default()),
            sink: RecSink::default(),
            durable: MemoryEngine::new(),
            temp: MemoryEngine::new(),
            durable_lists: DurableLists::default(),
        }
    }
}

impl Default for Parts {
    fn default() -> Self {
        Self::new()
    }
}

/// The options of the block as `run.rs` builds them, over the parts of a test.
fn options(
    p: &Parts,
    key_sock: &Path,
    auditor: &Arc<Auditor<RecSink>>,
    clock: &Arc<AtomicU64>,
    closed: bool,
) -> Options {
    let c = Arc::clone(clock);
    let rules_clock: host::Clock =
        Arc::new(move || SystemTime::UNIX_EPOCH + Duration::from_secs(c.load(Ordering::SeqCst)));
    let block_clock = Arc::clone(&rules_clock);
    let source = atoom_socket::in_process(
        atoom_source_file::service::Service(atoom_source_file::Dir::open(p.docs.path()).unwrap())
            .router(),
    );
    let declared = Declared::default();
    let mut o = Options::new(
        BOUNDARY,
        SluisRules::new(
            BOUNDARY,
            KeyOpener::new(&dial(key_sock)),
            rules_clock,
            declared.clone(),
        )
        .closed_for_maintenance(closed),
        host::identify,
    )
    .values(ServedValues)
    .config_set(SetRules::new(BOUNDARY).recording(declared))
    .events(AuditEvents::new(
        BOUNDARY,
        DRIVERS
            .iter()
            .map(|(port, d)| (*port, (*d).to_owned()))
            .collect(),
        Arc::clone(auditor),
    ))
    .clock(move || block_clock())
    // store/memory is lossy; the test binds it to the durable class on purpose, as atoom's kit does.
    .durable(
        Binding::new(atoom_socket::in_process_with(
            p.durable.clone().router(),
            InProcessConfig::new().with_interceptor(p.durable_lists.clone()),
        ))
        .allow_lossy_for_durable(),
    )
    .temp(Binding::new(atoom_socket::in_process(
        p.temp.clone().router(),
    )))
    .config(ConfigBinding::new(source))
    .secrets(atoom_socket::in_process(
        Arc::clone(&p.secrets).register(Router::new()),
    ));
    for d in host::declarations().unwrap() {
        o = o.declare(d);
    }
    o
}

impl F {
    /// The local installation, as it is.
    pub async fn new() -> F {
        F::with(|_| {}).await
    }

    /// The local installation, with the parts changed by `prepare` before the start.
    pub async fn with(prepare: impl FnOnce(&Parts)) -> F {
        let p = Parts::new();
        prepare(&p);
        F::start(p)
            .await
            .unwrap_or_else(|e| panic!("the block did not start: {e}"))
    }

    /// Starts the block over `p`, or says why it did not start.
    pub async fn start(p: Parts) -> Result<F, String> {
        let run = tempfile::tempdir().unwrap();
        let me = rustix::process::geteuid().as_raw();

        // key@, which only store may call.
        let key = Arc::new(FakeKey::default());
        let key_sock = run.path().join("key.sock");
        let key_ids = Identities::with(0, move |u| (u == me).then_some(("store", 0)));
        tokio::spawn(sluis_kit::serve_with(
            ServerConfig {
                actor: "key",
                boundary: BOUNDARY.into(),
                socket: key_sock.clone(),
                mode: 0o660,
                socket_gid: None,
                allow: Allow::Exact("store"),
                default_deadline: Duration::from_secs(5),
            },
            Arc::clone(&key).register(Router::new()),
            std::future::pending(),
            key_ids,
        ));
        wait_for(&key_sock).await;

        let clock = Arc::new(AtomicU64::new(T0));
        // A test of what an emit does, not of how long it may take: the limit is long (`test-audit-timeout`).
        let auditor = Arc::new(Auditor::new(p.sink.clone()).with_timeout(Duration::from_secs(60)));
        let durable = atoom_socket::in_process(p.durable.clone().router());
        let closed = store::maintenance::closed(&durable, BOUNDARY).await?;
        let block = Box::pin(start(options(&p, &key_sock, &auditor, &clock, closed)))
            .await
            .map_err(|e| e.to_string())?;
        let reloader = block.config().expect("sluis declares config kinds");
        let block = Arc::new(block);
        // The block's own service, and the bridge onto it, as `serve` registers them.
        let router = Arc::clone(&block).register(Router::new());
        let refusals = AuditEvents::new(BOUNDARY, Vec::new(), Arc::clone(&auditor));
        let router = Arc::new(Bridge::new(Arc::clone(&block), refusals)).register(router);

        // store@, called as whichever actor the test says.
        let caller: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("session"));
        let who = Arc::clone(&caller);
        let ids = Identities::with(0, move |u| (u == me).then(|| (*who.lock().unwrap(), 0)));
        let sock = run.path().join("store.sock");
        tokio::spawn(sluis_kit::serve_with(
            ServerConfig {
                actor: "store",
                boundary: BOUNDARY.into(),
                socket: sock.clone(),
                mode: 0o660,
                socket_gid: None,
                allow: Allow::CallGraph,
                default_deadline: Duration::from_secs(5),
            },
            router,
            std::future::pending(),
            ids,
        ));
        wait_for(&sock).await;
        let cl = dial(&sock);
        let start_facts = std::mem::take(&mut *p.sink.events.lock().unwrap());
        Ok(F {
            _run: run,
            docs: p.docs,
            caller,
            durable: p.durable,
            durable_lists: p.durable_lists,
            temp: p.temp,
            key,
            secrets: p.secrets,
            sink: p.sink,
            auditor,
            clock,
            block,
            reloader,
            start_facts,
            client: StoreServiceClient::new(cl.transport(), cl.config()),
            state: StateServiceClient::new(cl.transport(), cl.config()),
            kit: cl,
            next_grant: AtomicUsize::new(0),
        })
    }

    pub fn as_(&self, name: &'static str) -> &Self {
        *self.caller.lock().unwrap() = name;
        self
    }

    pub fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(self.clock.load(Ordering::SeqCst))
    }

    pub fn advance(&self, secs: u64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    /// Reads every document again, as the reloader of `serve` does when the source says one changed.
    pub async fn reload(&self) -> Reloaded {
        self.reloader.reload().await
    }

    /// Registers a grant at the fake key@ and returns its sealed bytes. `expires_in` is relative to
    /// the test clock.
    pub fn grant(
        &self,
        holder: &str,
        tenants: &[&str],
        verbs: &[&str],
        expires_in: i64,
    ) -> Vec<u8> {
        let n = self.next_grant.fetch_add(1, Ordering::SeqCst);
        let sealed = format!("sealed-grant-{n}").into_bytes();
        let g = Grant {
            boundary: BOUNDARY.into(),
            tenants: tenants.iter().map(|s| (*s).to_owned()).collect(),
            holder: holder.into(),
            store_verbs: verbs.iter().map(|s| (*s).to_owned()).collect(),
            issued_at: Timestamp {
                seconds: i64::try_from(T0).unwrap(),
                ..Timestamp::default()
            }
            .into(),
            expires_at: Timestamp {
                seconds: i64::try_from(self.clock.load(Ordering::SeqCst)).unwrap() + expires_in,
                ..Timestamp::default()
            }
            .into(),
            ..Grant::default()
        };
        self.key.grants.lock().unwrap().insert(sealed.clone(), g);
        sealed
    }

    /// Registers a grant with a field changed by `f`.
    pub fn grant_with(&self, f: impl FnOnce(&mut Grant)) -> Vec<u8> {
        let sealed = self.grant(
            "session",
            &["acme"],
            &["create", "update", "delete", "apply"],
            60,
        );
        f(self.key.grants.lock().unwrap().get_mut(&sealed).unwrap());
        sealed
    }

    pub async fn get(
        &self,
        kind: &str,
        tenant: &str,
        id: &str,
    ) -> Result<GetResponse, ConnectError> {
        self.get_req(GetRequest {
            address: addr(kind, tenant, id).into(),
            ..GetRequest::default()
        })
        .await
    }

    pub async fn get_req(&self, r: GetRequest) -> Result<GetResponse, ConnectError> {
        Ok(self.client.get(r).await?.into_owned())
    }

    pub async fn get_signed_config(
        &self,
        kind: &str,
    ) -> Result<GetSignedConfigResponse, ConnectError> {
        Ok(self
            .client
            .get_signed_config(GetSignedConfigRequest {
                kind: kind.into(),
                ..GetSignedConfigRequest::default()
            })
            .await?
            .into_owned())
    }

    pub async fn list(&self, r: ListRequest) -> Result<ListResponse, ConnectError> {
        Ok(self.client.list(r).await?.into_owned())
    }

    /// A listing of the kind at the tenant, with nothing else asked.
    pub async fn list_of(&self, kind: &str, tenant: &str) -> Result<ListResponse, ConnectError> {
        self.list(ListRequest {
            kind: kind.into(),
            tenant: tenant.into(),
            ..ListRequest::default()
        })
        .await
    }

    /// `ListTenants` through sluis's contract, one page.
    pub async fn list_tenants(
        &self,
        kind: &str,
        page_size: i32,
        page_token: &str,
    ) -> Result<ListTenantsResponse, ConnectError> {
        Ok(self
            .client
            .list_tenants(ListTenantsRequest {
                kind: kind.into(),
                page_size,
                page_token: page_token.into(),
                ..ListTenantsRequest::default()
            })
            .await?
            .into_owned())
    }

    pub async fn write(
        &self,
        ops: Vec<Operation>,
        grant: &[u8],
    ) -> Result<WriteResponse, ConnectError> {
        let r = WriteRequest {
            operations: ops,
            grant: grant.to_vec(),
            ..WriteRequest::default()
        };
        Ok(self.client.write(r).await?.into_owned())
    }

    /// Opens a watch. The refusal of a watch comes as the answer to the call, or as the first thing the stream says;
    /// either way it is the `Err` here.
    pub async fn watch_open(&self, r: WatchRequest) -> Result<Watcher, ConnectError> {
        let mut stream = self.client.watch(r).await?;
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        let task = tokio::spawn(async move {
            loop {
                let next = match stream.message().await {
                    Ok(Some(m)) => Ok(m.to_owned_message()),
                    Ok(None) => return,
                    Err(e) => Err(e),
                };
                let failed = next.is_err();
                if tx.send(next).await.is_err() || failed {
                    return;
                }
            }
        });
        let mut w = Watcher {
            rx,
            task,
            held: None,
        };
        // A refusal that rides in the stream: wait a moment for it.
        if let Some(Err(e)) = w.peek_error(Duration::from_millis(150)).await {
            return Err(e);
        }
        Ok(w)
    }

    /// Opens a watch of the kind at the tenant, from now.
    pub async fn watch(&self, kind: &str, tenant: &str) -> Result<Watcher, ConnectError> {
        self.watch_open(WatchRequest {
            kind: kind.into(),
            tenant: tenant.into(),
            ..WatchRequest::default()
        })
        .await
    }

    /// The facts of the calls since the start (the start's own are in [`F::start_facts`]).
    pub fn audit(&self) -> Vec<AuditEvent> {
        self.sink.events.lock().unwrap().clone()
    }

    /// The keys a memory store holds, live on the wall clock.
    pub async fn keys_of(engine: &MemoryEngine) -> Vec<String> {
        let c = atoom_socket::in_process(engine.clone().router());
        let r = ItemServiceClient::new(c.transport(), c.config())
            .query(QueryRequest {
                page_size: 500,
                linearizable: true,
                ..QueryRequest::default()
            })
            .await
            .unwrap()
            .into_owned();
        r.items
            .into_iter()
            .map(|i| String::from_utf8(i.key).unwrap())
            .collect()
    }

    /// The keys the durable store holds.
    pub async fn durable_keys(&self) -> Vec<String> {
        Self::keys_of(&self.durable).await
    }

    /// The keys the temp store holds.
    pub async fn temp_keys(&self) -> Vec<String> {
        Self::keys_of(&self.temp).await
    }

    /// The expiry the temp store holds for `key`, in seconds; None for none.
    pub async fn temp_expiry(&self, key: &str) -> Option<i64> {
        let c = atoom_socket::in_process(self.temp.clone().router());
        let r = ItemServiceClient::new(c.transport(), c.config())
            .query(QueryRequest {
                prefix: key.as_bytes().to_vec(),
                page_size: 1,
                linearizable: true,
                ..QueryRequest::default()
            })
            .await
            .unwrap()
            .into_owned();
        let item = r.items.into_iter().next().expect("the item");
        item.expires_at.as_option().map(|t| t.seconds)
    }

    /// Puts an item into the durable store directly, under any key: what another boundary's item looks like to it.
    pub async fn put_durable_raw(&self, key: &str, value: &[u8]) {
        put_raw(&self.durable, key, value).await;
    }
}

/// Puts an item into a memory store directly, before or after the block's start.
pub async fn put_raw(engine: &MemoryEngine, key: &str, value: &[u8]) {
    let c = atoom_socket::in_process(engine.clone().router());
    ItemServiceClient::new(c.transport(), c.config())
        .transact(TransactRequest {
            puts: vec![Put {
                key: key.as_bytes().to_vec(),
                value: value.to_vec(),
                ..Put::default()
            }],
            ..TransactRequest::default()
        })
        .await
        .unwrap();
}

/// A watch that is open: what it said is read with a bound, so that a test never waits for ever.
pub struct Watcher {
    rx: tokio::sync::mpsc::Receiver<Result<WatchResponse, ConnectError>>,
    task: tokio::task::JoinHandle<()>,
    /// A message that `peek_error` read while it looked for a refusal.
    held: Option<WatchResponse>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Watcher {
    async fn peek_error(&mut self, within: Duration) -> Option<Result<(), ConnectError>> {
        match tokio::time::timeout(within, self.rx.recv()).await {
            Ok(Some(Err(e))) => Some(Err(e)),
            Ok(Some(Ok(m))) => {
                self.held = Some(m);
                None
            }
            _ => None,
        }
    }

    /// The next message within the bound that is not a bookmark (a message with no item), or None when the stream is quiet
    /// or ended. An error is a message.
    pub async fn next(&mut self, within: Duration) -> Option<Result<WatchResponse, ConnectError>> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let m = if let Some(m) = self.held.take() {
                Some(Ok(m))
            } else {
                tokio::time::timeout(left, self.rx.recv())
                    .await
                    .ok()
                    .flatten()
            };
            match m {
                Some(Ok(m)) if m.item.as_option().is_none() => {}
                other => return other,
            }
        }
    }

    /// The next change, which must come within five seconds and must not be an error.
    pub async fn msg(&mut self) -> WatchResponse {
        self.next(Duration::from_secs(5))
            .await
            .expect("the watch said nothing in five seconds")
            .expect("the watch ended in an error")
    }
}

pub fn addr(kind: &str, tenant: &str, id: &str) -> Address {
    Address {
        kind: kind.into(),
        tenant: tenant.into(),
        id: id.into(),
        ..Address::default()
    }
}

pub fn op(verb: Verb, kind: &str, tenant: &str, id: &str, value: &[u8]) -> Operation {
    Operation {
        verb: verb.into(),
        address: addr(kind, tenant, id).into(),
        value: value.to_vec(),
        ..Operation::default()
    }
}

pub fn with_ttl(mut o: Operation, secs: i64) -> Operation {
    o.ttl = buffa_types::google::protobuf::Duration {
        seconds: secs,
        ..Default::default()
    }
    .into();
    o
}

pub fn with_index(mut o: Operation, name: &str, value: &[u8]) -> Operation {
    o.indexes.push(IndexEntry {
        name: name.into(),
        value: value.to_vec(),
        ..IndexEntry::default()
    });
    o
}

pub fn with_version(mut o: Operation, v: u64) -> Operation {
    o.if_version = v;
    o
}

/// A value with the header and the size of a sealed envelope. store@ never opens it.
pub fn sealed() -> Vec<u8> {
    let mut v = vec![0u8; 41];
    v[0] = 1;
    v[1] = 1;
    v
}

/// The sealed envelope of the kind with the segment `segment`: its purpose byte is `credential` for `StaffPasskey`, `chain`
/// for `BrowserSession`, `secret` for the two kinds of a KV store and `data` for every other kind.
pub fn sealed_for(segment: &str) -> Vec<u8> {
    let mut v = sealed();
    v[1] = match segment {
        "staff-passkey" => 6,
        "browser-session" => 5,
        "kv-secret" | "kv-version" => 7,
        _ => 1,
    };
    v
}

pub fn reason(e: &ConnectError) -> String {
    refusal_reason(e).unwrap_or_else(|| "-".into())
}

/// The refusal must be this code with this reason.
#[track_caller]
pub fn refused<T>(r: Result<T, ConnectError>, code: ErrorCode, why: &str) {
    match r {
        Ok(_) => panic!("expected {} / {why}, the call succeeded", code.as_str()),
        Err(e) => assert_eq!((e.code, reason(&e)), (code, why.to_owned()), "{e:?}"),
    }
}

/// The field path of the `Refusal` detail of an error.
pub fn refusal_path(e: &ConnectError) -> String {
    use base64::Engine as _;
    use buffa::Message as _;
    e.details
        .iter()
        .find_map(|d| {
            let raw = d.value.as_deref()?;
            let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(raw)
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(raw))
                .ok()?;
            sluis_proto::atoom::common::v1alpha1::Refusal::decode_from_slice(&bytes)
                .ok()
                .map(|r| r.field_path)
        })
        .unwrap_or_default()
}

/// A KeyRevocation message of a purpose or generation target, with a time: what key@ writes on a declaration.
pub fn revocation(kind: &str, target: &str, reason: &str) -> Vec<u8> {
    use buffa::Message as _;
    sluis_proto::sluis::key::v2alpha1::KeyRevocation {
        target_kind: kind.into(),
        target: target.into(),
        reason_code: reason.into(),
        revoked_at: buffa::MessageField::some(buffa_types::google::protobuf::Timestamp {
            seconds: 1_793_800_000,
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec()
}

/// The facts of one action.
pub fn facts_of(events: &[AuditEvent], action: &str) -> Vec<AuditEvent> {
    events
        .iter()
        .filter(|e| e.action == action)
        .cloned()
        .collect()
}

/// The names of the local documents, for a test that sweeps them.
pub fn local_segments() -> Vec<&'static str> {
    LOCAL.iter().map(|(s, _)| *s).collect()
}
