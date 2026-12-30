#![allow(refining_impl_trait)] // the generated traits return `impl Encodable`; a concrete type is fine
#![allow(dead_code)] // each test program uses its own part of the rig
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The rig of the end-to-end tests: `kv` on a Unix socket, over the real key@ (a process, with the software key driver, another
//! process), the real store@ (in this process, over atoom's memory store and file source) and the real policy (in this process).
//! Only the audit transport is a fake, which keeps the records and can be made to fail.
//!
//! The test process has one uid and is every caller. Each socket has its own table, which names the one caller it belongs to: a call
//! as `entry` goes to the socket for `entry`. The two Go binaries are built with the tag `sluis_test`, which gives them the same.

#[path = "../../../store/tests/config_support/mod.rs"]
#[allow(clippy::duplicate_mod)]
pub mod config_support;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atoom_blocks_state::atoom::state::v1alpha1::StateServiceExt as _;
use atoom_blocks_state::{Binding, ConfigBinding, Options, StateBlock, start};
use atoom_store_memory::MemoryEngine;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connectrpc::client::CallOptions;
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};
use kv::ports::Sockets;
use kv::run::Settings;
use policy::engine::Engine;
use policy::service::{Deps, Service as PolicyService};
use policy::source::StoreSource;
use serde_json::{Value, json};
use sluis_kit::{Allow, Identities, ServerConfig, Transport, dial, refusal};
use sluis_proto::atoom::transport::v1alpha1::{
    AckRequest, AckResponse, EmitRequest, EmitResponse, ReceiveRequest, ReceiveResponse,
    TransportService, TransportServiceExt as _,
};
use sluis_proto::sluis::key::v2alpha1::{
    KeyAdminServiceClient, KeyServiceClient, RotateStoreKeyRequest,
};
use sluis_proto::sluis::kv::v2alpha1::{
    DeleteRequest, DeleteResponse, DestroyRequest, DestroyResponse, GetMetadataRequest,
    GetMetadataResponse, GetRequest, GetResponse, KvServiceClient, KvServiceExt as _, ListRequest,
    ListResponse, Metadata, PutMetadataRequest, PutMetadataResponse, PutRequest, PutResponse,
    RewrapRequest, RewrapResponse, UndeleteRequest, UndeleteResponse,
};
use sluis_proto::sluis::policy::v2alpha1::PolicyServiceExt as _;
use sluis_proto::sluis::signer::v2alpha1::{SigningKey, SigningRing};
use sluis_proto::sluis::store::v2alpha1::{
    GetRequest as StoreGet, Operation, StoreServiceClient, StoreServiceExt as _, Verb, WriteRequest,
};
use sluis_proto::sluis::r#type::v2alpha1::Address;
use store::audit::{AuditEvent, AuditSink, Auditor};
use store::bridge::Bridge;
use store::config::rules::{Declared, SetRules};
use store::grant::KeyOpener;
use store::host::{self, AuditEvents, SluisRules, SluisValues};

/// The boundary, the issuer and the operator's own tenant, as the local installation's `Boundary` names them.
pub const BOUNDARY: &str = "dev";
const ISSUER: &str = "https://sluis.dev.local.test";
pub const OPERATOR: &str = "operator";
/// The id of the key that signs the tokens of the test.
const KID: &str = "k1";

/// The roles of KV in the local vocabulary.
pub const READER: &str = "dev:kv:reader";
pub const WRITER: &str = "dev:kv:writer";
pub const OPERATES: &str = "dev:kv:operator";

/// What every value of these tests holds, so that one search finds any that leaked.
pub const MARK: &str = "canary-value";
/// A member name inside a value, which is as secret as the value.
pub const NAME_MARK: &str = "canary-name";

/// The rules that this rig adds to the local policy: one person reads and writes one folder of the store `dev`, and nothing else.
const FOLDER_RULE: &str = r#"
@id("e2e-one-folder")
permit (
  principal == Person::"p-folder",
  action in [Action::"kv.read", Action::"kv.list", Action::"kv.metadata.read", Action::"kv.write"],
  resource in KvNode::"dev/team/a"
);

@id("e2e-strict")
permit (
  principal is Person,
  action in [Action::"kv.read", Action::"kv.write", Action::"kv.metadata.read", Action::"kv.metadata.write"],
  resource in KvStore::"strict"
)
when { principal has grants && principal.grants.contains(Grant::"dev:kv:writer") };
"#;

// ---- the audit transport ------------------------------------------------------------------

/// An audit transport that keeps what it was given, or fails.
#[derive(Default)]
pub struct Spool {
    kept: Mutex<Vec<EmitRequest>>,
    down: Mutex<bool>,
}

/// A record as the transport got it.
#[derive(Clone, Debug)]
pub struct Record {
    pub json: Value,
    pub blocking: bool,
}

impl Record {
    /// The part of the record that is sluis's own.
    pub fn own(&self) -> &Value {
        &self.json["unmapped"]["sluis"]
    }

    pub fn action(&self) -> &str {
        self.json["metadata"]["event_code"].as_str().unwrap()
    }

    pub fn code(&self) -> &str {
        self.json["status_code"].as_str().unwrap_or_default()
    }
}

impl Spool {
    pub fn records(&self) -> Vec<Record> {
        let kept = self.kept.lock().unwrap();
        kept.iter()
            .map(|r| Record {
                json: serde_json::from_slice(&r.message.payload).unwrap(),
                blocking: r.blocking,
            })
            .collect()
    }

    /// The records since the last call, which are then forgotten.
    pub fn take(&self) -> Vec<Record> {
        let all = self.records();
        self.kept.lock().unwrap().clear();
        all
    }

    pub fn set_down(&self, down: bool) {
        *self.down.lock().unwrap() = down;
    }
}

impl TransportService for Spool {
    async fn emit(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, EmitRequest>,
    ) -> ServiceResult<EmitResponse> {
        if *self.down.lock().unwrap() {
            return Err(refusal(ErrorCode::ResourceExhausted, "full", ""));
        }
        self.kept.lock().unwrap().push(request.to_owned_message());
        Response::ok(EmitResponse::default())
    }
    async fn receive(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ReceiveRequest>,
    ) -> ServiceResult<ServiceStream<ReceiveResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn ack(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, AckRequest>,
    ) -> ServiceResult<AckResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

/// The audit sink of store@, which keeps its facts as text.
#[derive(Clone, Default)]
pub struct StoreFacts(Arc<Mutex<Vec<String>>>);

impl AuditSink for StoreFacts {
    async fn emit(&self, event: AuditEvent) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("{event:?}"));
        Ok(())
    }
}

// ---- the journal --------------------------------------------------------------------------

/// Everything this process logs, of every test, at every level that a product build has on.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Journal {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn journal() -> &'static Journal {
    static J: OnceLock<Journal> = OnceLock::new();
    J.get_or_init(|| {
        let j = Journal::default();
        let to = j.clone();
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || to.clone())
            .init();
        j
    })
}

/// What this process logged so far.
pub fn logged() -> String {
    String::from_utf8_lossy(&journal().0.lock().unwrap()).into_owned()
}

// ---- processes and sockets ----------------------------------------------------------------

/// A Go command of the repository, built once with the tag `sluis_test`. A missing toolchain is a failure, never a skip.
fn go_binary(cell: &'static OnceLock<PathBuf>, name: &str, package: &str) -> &'static Path {
    cell.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bin = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kv-e2e-{name}"));
        let out = Command::new("go")
            .current_dir(root)
            .args(["build", "-tags", "sluis_test", "-o"])
            .arg(&bin)
            .arg(package)
            .output()
            .expect("go build: is Go on the PATH (devbox)?");
        assert!(
            out.status.success(),
            "go build of {package} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        bin
    })
}

fn driver_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    go_binary(&BIN, "key-driver", "./drivers/key/software")
}

fn key_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    go_binary(&BIN, "key", "./actors/key")
}

/// A process that ends with the test.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts a process whose output goes to `log`.
fn spawn(c: &mut Command, log: &Path) -> Process {
    let out = File::create(log).unwrap();
    let err = out.try_clone().unwrap();
    Process(
        c.stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .unwrap(),
    )
}

/// Waits until something answers on the socket; `log` is shown when nothing does.
async fn wait_for(socket: &Path, log: Option<&Path>) {
    for _ in 0..600 {
        if tokio::net::UnixStream::connect(socket).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let log = log.map(|l| std::fs::read_to_string(l).unwrap());
    panic!(
        "{} did not appear\n{}",
        socket.display(),
        log.unwrap_or_default()
    );
}

/// Serves `router` as `actor` on `socket`, where the test process is `caller`.
async fn serve(
    actor: &'static str,
    caller: &'static str,
    socket: &Path,
    allow: Allow,
    router: Router,
) {
    let cfg = ServerConfig {
        actor,
        boundary: BOUNDARY.into(),
        socket: socket.to_owned(),
        mode: 0o660,
        socket_gid: None,
        allow,
        default_deadline: Duration::from_secs(30),
    };
    serve_config(cfg, caller, router).await;
}

async fn serve_config(cfg: ServerConfig, caller: &'static str, router: Router) {
    let me = rustix::process::geteuid().as_raw();
    let ids = Identities::with(0, move |u| (u == me).then_some((caller, 0)));
    let socket = cfg.socket.clone();
    // The task ends with the runtime of the test.
    tokio::spawn(sluis_kit::serve_with(
        cfg,
        router,
        std::future::pending(),
        ids,
    ));
    wait_for(&socket, None).await;
}

// ---- the rig ------------------------------------------------------------------------------

/// Everything around `kv`, and `kv`.
pub struct Rig {
    pub run: tempfile::TempDir,
    /// The audit transport of `kv`.
    pub spool: Arc<Spool>,
    /// The audit transport of key@ and policy.
    pub others: Arc<Spool>,
    store_facts: StoreFacts,
    /// The durable store under store@.
    pub durable: MemoryEngine,
    /// store@ as each of its callers sees it.
    pub store: StoreServiceClient<Transport>,
    pub sockets: Sockets,
    signs: EcdsaKeyPair,
    pub kv: Caller,
    /// The processes, after everything that calls them.
    _processes: Vec<Process>,
}

/// A client of one `kv`.
pub struct Caller(KvServiceClient<Transport>);

fn now_s() -> i64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(d.as_secs()).unwrap()
}

/// The public pair of a node as a KeyPlan lists it: its label in `recipients`, its public half in `node_keys`.
struct Pair {
    label: String,
    public: String,
}

/// The key of the cluster `home` of the ProgramTrust, whose ServiceAccounts may be programs: the private half goes to a file, for
/// the tests of `programs`, and the public half is the one key of the cluster.
fn cluster_key(file: &Path) -> Value {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    std::fs::write(file, key.to_pkcs8v1().unwrap()).unwrap();
    // The point: 0x04, x and y.
    let (x, y) = key.public_key().as_ref()[1..].split_at(32);
    let enc = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    json!({"kid": "rig", "kty": "EC", "crv": "P-256", "x": enc(x), "y": enc(y), "alg": "ES256", "use": "sig"})
}

/// The documents of the local installation, with two more stores, two more rules, the pairs of this run as the recipients, and
/// `cluster` as the key of the cluster whose workloads are programs.
fn write_config(dir: &Path, pairs: &[Pair], cache_ttl: &str, cluster: &Value, listed: bool) {
    config_support::write_local(dir);
    let put = |segment: &str, v: &Value| {
        config_support::put(dir, segment, &serde_json::to_vec(v).unwrap());
    };
    let mut plan: Value = serde_json::from_str(config_support::local("key-plan")).unwrap();
    plan["default"]["recipients"] = pairs.iter().map(|p| json!(p.label)).collect();
    plan["default"]["node_keys"] = pairs.iter().map(|p| json!(p.public)).collect();
    plan["default"]["cache_ttl"] = json!(cache_ttl);
    if listed {
        let other = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let slot = json!({"slot": "9a", "purpose": "token-signing", "public_key": URL_SAFE_NO_PAD.encode(spki(&other))});
        plan["default"]["slot_map"] = json!([{"node": "elsewhere", "slots": [slot]}]);
    }
    put("key-plan", &plan);
    let mut stores: Value = serde_json::from_str(config_support::local("kv-store")).unwrap();
    stores["other"] = json!({"groups": ["elsewhere"]});
    stores["strict"] = json!({"max_versions": 2, "cas_required": true});
    put("kv-store", &stores);
    let mut trust: Value = serde_json::from_str(config_support::local("program-trust")).unwrap();
    trust["default"]["issuers"][0]["keys"] = json!([cluster]);
    put("program-trust", &trust);
    let rules = format!("{}{FOLDER_RULE}", config_support::local("policy"));
    config_support::put(dir, "policy", rules.as_bytes());
}

/// store@ in this process: atoom's state block with sluis's rules, and the bridge that serves `StoreService` from it.
struct LocalStore {
    block: Arc<StateBlock>,
    bridge: Arc<Bridge>,
}

impl LocalStore {
    /// The services, as `serve` of store@ registers them. Every socket has a router of its own.
    fn router(&self) -> Router {
        Arc::clone(&self.bridge).register(Arc::clone(&self.block).register(Router::new()))
    }
}

async fn start_store(
    docs: &Path,
    key: &Path,
    durable: &MemoryEngine,
    facts: &StoreFacts,
) -> LocalStore {
    let auditor = Arc::new(Auditor::new(facts.clone()));
    let files = |dir: &Path| {
        let dir = atoom_source_file::Dir::open(dir).unwrap();
        atoom_socket::in_process(atoom_source_file::service::Service(dir).router())
    };
    let source = files(docs);
    let declared = Declared::default();
    let clock: host::Clock = Arc::new(SystemTime::now);
    let rules = SluisRules::new(
        BOUNDARY,
        KeyOpener::new(&dial(key)),
        clock,
        declared.clone(),
    );
    let mut o = Options::new(BOUNDARY, rules, host::identify)
        .values(SluisValues)
        .config_set(SetRules::new(BOUNDARY).recording(declared))
        .events(AuditEvents::new(BOUNDARY, Vec::new(), Arc::clone(&auditor)))
        .durable(
            Binding::new(atoom_socket::in_process(durable.clone().router()))
                .allow_lossy_for_durable(),
        )
        .temp(Binding::new(atoom_socket::in_process(
            MemoryEngine::new().router(),
        )))
        .config(ConfigBinding::new(source))
        // No secret kind is read here: the source has none.
        .secrets(files(&docs.join("../none")));
    for d in host::declarations().unwrap() {
        o = o.declare(d);
    }
    let block: Arc<StateBlock> =
        Arc::new(Box::pin(start(o)).await.unwrap_or_else(|e| panic!("{e}")));
    let refusals = AuditEvents::new(BOUNDARY, Vec::new(), auditor);
    let bridge = Arc::new(Bridge::new(Arc::clone(&block), refusals));
    LocalStore { block, bridge }
}

/// What the names of the files of each node end with.
const NODES: [&str; 2] = ["", "2"];

/// Starts the key driver of a node.
async fn start_driver(run: &Path, node: &str) -> Process {
    let at = |p: &str| run.join(p);
    let socket = at(&format!("driver{node}.sock"));
    let log = at(&format!("driver{node}.log"));
    let driver = spawn(
        Command::new(driver_binary())
            .args([
                "serve",
                "--boundary",
                BOUNDARY,
                "--environment",
                "development",
                "--socket",
            ])
            .arg(&socket)
            .arg("--state-dir")
            .arg(at(&format!("d{node}")))
            .env("SLUIS_TEST_CALLER", "key"),
        &log,
    );
    wait_for(&socket, Some(&log)).await;
    driver
}

/// A command of key@ of a node, over the driver of the node and the one store@.
fn key_command(run: &Path, node: &str, command: &str) -> Command {
    let at = |p: &str| run.join(p);
    let name = if node.is_empty() { "node-1" } else { "node-2" };
    let mut c = Command::new(key_binary());
    c.args([command, "--boundary", BOUNDARY, "--node", name, "--run-dir"])
        .arg(at(&format!("k{node}")))
        .arg("--store-socket")
        .arg(at("s/key.sock"))
        .arg("--driver-socket")
        .arg(at(&format!("driver{node}.sock")))
        .arg("--transport-socket")
        .arg(at("key-emit.sock"))
        .arg("--config-dir")
        .arg(at("docs"))
        .arg("--state-dir")
        .arg(at(&format!("ks{node}")))
        .env("SLUIS_TEST_CALLER_BY_SOCKET", "1");
    c
}

/// Makes the pair of a node and reads its public half, as an operator does before the first KeyPlan with recipients: key@
/// makes the pair before it needs store@, which is not there yet, so this start ends; its check then prints the pair.
fn make_pair(run: &Path, node: &str) -> Pair {
    let first = key_command(run, node, "serve").output().unwrap();
    assert!(!first.status.success(), "key@ served without a store@");
    let check = key_command(run, node, "check").output().unwrap();
    let said = String::from_utf8(check.stdout).unwrap();
    let line = |name: &str| {
        said.lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| {
                let start = String::from_utf8_lossy(&first.stderr);
                panic!("the check does not print {name:?}:\n{said}\nthe first start:\n{start}")
            })
            .to_owned()
    };
    Pair {
        label: line("pair label: "),
        public: line("pair public key: "),
    }
}

/// Starts key@ of a node.
async fn start_key(run: &Path, node: &str) -> Process {
    let at = |p: &str| run.join(p);
    let log = at(&format!("key{node}.log"));
    let key = spawn(&mut key_command(run, node, "serve"), &log);
    for caller in ["kv", "policy", "programs", "store"] {
        let socket = at(&format!("k{node}")).join(caller).join("key.sock");
        wait_for(&socket, Some(&log)).await;
    }
    key
}

impl Rig {
    pub async fn new() -> Self {
        Self::with(1, "900s", false).await
    }

    /// The rig of two nodes, each with its own key@ and driver, where a key@ forgets a key after `cache_ttl`.
    pub async fn pair(cache_ttl: &str) -> Self {
        Self::with(2, cache_ttl, false).await
    }

    /// One node, under a KeyPlan whose slot map lists a token-signing key: another one than the ring holds.
    pub async fn with_a_listed_key() -> Self {
        Self::with(1, "900s", true).await
    }

    async fn with(nodes: usize, cache_ttl: &str, listed: bool) -> Self {
        journal();
        // Short: the path of a socket holds about 108 bytes.
        let run = tempfile::Builder::new()
            .prefix("kv")
            .tempdir_in("/tmp")
            .unwrap();
        let at = |p: &str| run.path().join(p);
        // key@ and its driver take no directory that others may write, whatever the umask is.
        let private = |d: PathBuf| {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new().mode(0o700).create(d).unwrap();
        };
        for d in ["docs", "none", "s"] {
            private(at(d));
        }

        // The audit transports.
        let (spool, others) = (Arc::new(Spool::default()), Arc::new(Spool::default()));
        for (name, caller, to) in [
            ("kv", "kv", &spool),
            ("key", "key", &others),
            ("policy", "policy", &others),
            ("programs", "programs", &others),
        ] {
            let router = Arc::clone(to).register(Router::new());
            let socket = at(&format!("{name}-emit.sock"));
            serve("transport", caller, &socket, Allow::Exact(caller), router).await;
        }

        // The key drivers and the pairs first: a KeyPlan lists the pairs that key@ makes under a plan that lists none.
        let cluster = cluster_key(&at("cluster-key.der"));
        write_config(&at("docs"), &[], cache_ttl, &cluster, listed);
        let (mut drivers, mut pairs) = (Vec::new(), Vec::new());
        for node in &NODES[..nodes] {
            for d in ["d", "k", "ks"] {
                private(at(&format!("{d}{node}")));
            }
            for caller in sluis_registry::callers_of("key") {
                private(at(&format!("k{node}")).join(caller));
            }
            drivers.push(start_driver(run.path(), node).await);
            pairs.push(make_pair(run.path(), node));
        }
        write_config(&at("docs"), &pairs, cache_ttl, &cluster, listed);

        // store@, on one socket for each caller.
        let (durable, store_facts) = (MemoryEngine::new(), StoreFacts::default());
        let key_for = |caller: &str| at("k").join(caller).join("key.sock");
        let store = start_store(&at("docs"), &key_for("store"), &durable, &store_facts).await;
        let store_for = |caller: &str| at("s").join(format!("{caller}.sock"));
        for caller in ["key", "policy", "kv", "signer", "programs"] {
            serve(
                "store",
                caller,
                &store_for(caller),
                Allow::CallGraph,
                store.router(),
            )
            .await;
        }

        // key@, one for each driver.
        let mut processes = Vec::new();
        for (node, driver) in NODES.iter().zip(drivers) {
            processes.push(start_key(run.path(), node).await);
            processes.push(driver);
        }

        // policy.
        let source = StoreSource::new(&dial(&store_for("policy")), BOUNDARY).unwrap();
        let inputs = source.fetch().await.unwrap();
        let k = dial(&key_for("policy"));
        let policy = PolicyService::new(Deps {
            engine: Engine::build_on_stack(&inputs)
                .await
                .unwrap_or_else(|e| panic!("{e}")),
            keys: KeyServiceClient::new(k.transport(), k.config()),
            audit: sluis_audit::Emitter::new(sluis_audit::Config {
                actor: "policy".into(),
                boundary: BOUNDARY.into(),
                release: "0.0.0-test".into(),
                transport_socket: at("policy-emit.sock"),
                key_socket: Some(key_for("policy")),
                now: None,
            })
            .unwrap(),
            clock: SystemTime::now,
        });
        let policy = Arc::new(policy);
        for (caller, socket) in [("kv", "policy.sock"), ("programs", "policy-programs.sock")] {
            let router = Arc::clone(&policy).register(Router::new());
            serve("policy", caller, &at(socket), Allow::CallGraph, router).await;
        }

        // The key that signs the tokens, as `signer` publishes it.
        let signs = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        publish(&store_for("signer"), &signs).await;

        let sockets = Sockets {
            store: store_for("kv"),
            key: key_for("kv"),
            policy: at("policy.sock"),
            audit: at("kv-emit.sock"),
        };
        let kv = serve_kv(&at("kv.sock"), "entry", &sockets, SystemTime::now).await;
        let st = dial(&store_for("kv"));
        let rig = Self {
            spool,
            others,
            store_facts,
            durable,
            store: StoreServiceClient::new(st.transport(), st.config()),
            sockets,
            signs,
            kv,
            _processes: processes,
            run,
        };
        rig.others.take();
        rig
    }

    /// `kv` of the second node: its own process of key@, and the same store@, policy and audit transport.
    pub async fn second_node(&self) -> Caller {
        let key = self.run.path().join("k2/kv/key.sock");
        let to = Sockets {
            key,
            ..self.sockets.clone()
        };
        serve_kv(
            &self.run.path().join("kv2.sock"),
            "entry",
            &to,
            SystemTime::now,
        )
        .await
    }

    /// Starts a new generation of the key of a store on the first node, as `sluis key rotate` does, and gives its number.
    pub async fn rotate(&self, store: &str) -> u32 {
        let c = dial(&self.run.path().join("k/admin.sock"));
        KeyAdminServiceClient::new(c.transport(), c.config())
            .rotate_store_key(RotateStoreKeyRequest {
                store: store.into(),
                ..RotateStoreKeyRequest::default()
            })
            .await
            .unwrap()
            .into_owned()
            .generation
    }

    /// The items of a kind as store@ gives them to `kv`: the id and the sealed value. One that will end by itself is not among them.
    pub async fn sealed(&self, segment: &str) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for id in self.ids(segment).await {
            let address = Address {
                kind: segment.into(),
                id: id.clone(),
                ..Address::default()
            };
            let q = StoreGet {
                address: address.into(),
                ..StoreGet::default()
            };
            let got = self.store.get(q).await.unwrap().into_owned();
            let item = got.item.into_option().unwrap();
            if !item.expires_at.is_set() {
                out.push((id, item.value));
            }
        }
        out.sort();
        out
    }

    /// The generation in the clear head of each sealed value of a kind (ADR 0006, "The envelope").
    pub async fn generations(&self, segment: &str) -> Vec<(String, u32)> {
        let all = self.sealed(segment).await;
        all.into_iter()
            .map(|(id, v)| (id, u32::from_be_bytes(v[2..6].try_into().unwrap())))
            .collect()
    }

    /// Another `kv` over the same actors, on a socket of its own, where the test process is `caller`.
    pub async fn another(
        &self,
        name: &str,
        caller: &'static str,
        now: fn() -> SystemTime,
    ) -> Caller {
        serve_kv(&self.run.path().join(name), caller, &self.sockets, now).await
    }

    /// The token of a person with these roles, who signed in a minute ago.
    pub fn token(&self, subject: &str, groups: &[&str]) -> String {
        self.token_with(subject, groups, |_| {})
    }

    pub fn token_with(
        &self,
        subject: &str,
        groups: &[&str],
        edit: impl FnOnce(&mut Value),
    ) -> String {
        let now = now_s();
        let mut claims = json!({"iss": ISSUER, "sub": subject, "aud": "kv", "iat": now, "exp": now + 7200, "jti": format!("jti-{subject}"),
                                "client_id": "sluis-cli", "auth_time": now - 60, "groups": groups});
        edit(&mut claims);
        sign(&self.signs, &claims)
    }

    pub fn reader(&self) -> String {
        self.token("p-reader", &[READER])
    }

    /// A person who may destroy and rewrap in the store `dev`, and all that a writer may.
    pub fn operator(&self) -> String {
        self.token("p-operator", &[READER, OPERATES])
    }

    pub fn writer(&self) -> String {
        self.token("p-writer", &[READER, WRITER])
    }

    /// The items of the durable store: the key and the bytes.
    pub async fn stored(&self) -> Vec<(String, Vec<u8>)> {
        use atoom_store::atoom::store::v1alpha1::{ItemServiceClient, QueryRequest};
        let c = atoom_socket::in_process(self.durable.clone().router());
        ItemServiceClient::new(c.transport(), c.config())
            .query(QueryRequest {
                page_size: 500,
                linearizable: true,
                ..QueryRequest::default()
            })
            .await
            .unwrap()
            .into_owned()
            .items
            .into_iter()
            .map(|i| (String::from_utf8(i.key).unwrap(), i.value))
            .collect()
    }

    /// Writes the item `MaintenanceMode` under store@, as the restore command does while everything is stopped.
    pub async fn maintenance(&self, value: &[u8]) {
        use atoom_store::atoom::store::v1alpha1::{ItemServiceClient, Put, TransactRequest};
        let c = atoom_socket::in_process(self.durable.clone().router());
        let put = Put {
            key: format!("{BOUNDARY}/-/maintenance-mode/default").into_bytes(),
            value: value.to_vec(),
            ..Put::default()
        };
        ItemServiceClient::new(c.transport(), c.config())
            .transact(TransactRequest {
                puts: vec![put],
                ..TransactRequest::default()
            })
            .await
            .unwrap();
    }

    /// Takes the items out of the durable store whose key holds each of the parts, and gives them back, as if they had never been
    /// written; `put_back` writes them again.
    pub async fn take_out(&self, parts: &[&str]) -> Vec<(String, Vec<u8>)> {
        use atoom_store::atoom::store::v1alpha1::{Delete, ItemServiceClient, TransactRequest};
        let mut taken = self.stored().await;
        taken.retain(|(k, _)| parts.iter().all(|p| k.contains(p)));
        let deletes = taken
            .iter()
            .map(|(k, _)| Delete {
                key: k.clone().into_bytes(),
                ..Delete::default()
            })
            .collect();
        let c = atoom_socket::in_process(self.durable.clone().router());
        ItemServiceClient::new(c.transport(), c.config())
            .transact(TransactRequest {
                deletes,
                ..TransactRequest::default()
            })
            .await
            .unwrap();
        taken
    }

    pub async fn put_back(&self, items: Vec<(String, Vec<u8>)>) {
        use atoom_store::atoom::store::v1alpha1::{ItemServiceClient, Put, TransactRequest};
        let puts = items
            .into_iter()
            .map(|(k, value)| Put {
                key: k.into_bytes(),
                value,
                ..Put::default()
            })
            .collect();
        let c = atoom_socket::in_process(self.durable.clone().router());
        ItemServiceClient::new(c.transport(), c.config())
            .transact(TransactRequest {
                puts,
                ..TransactRequest::default()
            })
            .await
            .unwrap();
    }

    /// The ids of the stored items of a kind.
    pub async fn ids(&self, segment: &str) -> Vec<String> {
        let part = format!("/{segment}/");
        let all = self.stored().await;
        all.iter()
            .filter_map(|(k, _)| k.split_once(&part).map(|(_, id)| id.to_owned()))
            .collect()
    }

    /// Everything that was written about the calls so far: the records of every actor, the facts of store@, the journal of this
    /// process (`kv`, store@, policy) and those of key@ and its driver.
    pub fn everything_said(&self) -> String {
        let file = |n: &str| std::fs::read_to_string(self.run.path().join(n)).unwrap();
        let records =
            |s: &Spool| -> String { s.records().iter().map(|r| r.json.to_string()).collect() };
        [
            records(&self.spool),
            records(&self.others),
            self.store_facts.0.lock().unwrap().concat(),
            logged(),
            file("key.log"),
            file("driver.log"),
        ]
        .concat()
    }
}

/// A test that fails shows what key@ said, which is another process.
impl Drop for Rig {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = std::fs::read_to_string(self.run.path().join("key.log"));
            eprintln!("key@ said:\n{}", log.unwrap_or_default());
        }
    }
}

/// A signed access token with these claims.
fn sign(key: &EcdsaKeyPair, claims: &Value) -> String {
    let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    let head = json!({"alg": "ES384", "typ": "at+jwt", "kid": KID});
    let signed = format!("{}.{}", enc(&head), enc(claims));
    let sig = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

/// The public key as the ring and a slot map have it.
fn spki(key: &EcdsaKeyPair) -> Vec<u8> {
    // SubjectPublicKeyInfo of a P-384 key (RFC 5480), up to the point.
    let mut spki = vec![
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    ];
    spki.extend_from_slice(key.public_key().as_ref());
    spki
}

/// Writes the signing ring with the one key, as `signer` does.
async fn publish(store: &Path, key: &EcdsaKeyPair) {
    use buffa::Message as _;
    let ring = SigningRing {
        keys: vec![SigningKey {
            key_id: KID.into(),
            algorithm: "ES384".into(),
            state: "active".into(),
            spki_der: spki(key),
            ..SigningKey::default()
        }],
        ..SigningRing::default()
    };
    let c = dial(store);
    StoreServiceClient::new(c.transport(), c.config())
        .write(WriteRequest {
            operations: vec![Operation {
                verb: Verb::CREATE.into(),
                address: Address {
                    kind: "signing-ring".into(),
                    id: "default".into(),
                    ..Address::default()
                }
                .into(),
                value: ring.encode_to_vec(),
                ..Operation::default()
            }],
            ..WriteRequest::default()
        })
        .await
        .unwrap();
}

/// Serves a `kv` as its own `serve` does, but for the table of callers and the clock.
async fn serve_kv(
    socket: &Path,
    caller: &'static str,
    to: &Sockets,
    now: fn() -> SystemTime,
) -> Caller {
    let s = Settings {
        boundary: BOUNDARY.into(),
        sockets: to.clone(),
        service: socket.to_owned(),
        socket_gid: None,
    };
    let service = Arc::new(kv::run::service(&s, now).unwrap());
    serve_config(kv::run::server(&s), caller, service.register(Router::new())).await;
    let c = dial(socket);
    Caller(KvServiceClient::new(c.transport(), c.config()))
}

// ---- calls --------------------------------------------------------------------------------

pub type Answer<T> = Result<T, ConnectError>;

fn with_token(token: &str) -> CallOptions {
    let o = CallOptions::default();
    if token.is_empty() {
        o
    } else {
        o.with_header("authorization", format!("Bearer {token}"))
    }
}

/// A write with a request id made for it.
pub fn write(store: &str, path: &str, data: &[u8]) -> PutRequest {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    PutRequest {
        store: store.into(),
        path: path.into(),
        data: data.to_vec(),
        request_id: format!("request-id-{n:08}"),
        ..PutRequest::default()
    }
}

/// A value that every test can recognise if it leaks.
pub fn value(n: u32) -> Vec<u8> {
    format!("{{\"{NAME_MARK}\": \"{MARK}-{n}\"}}").into_bytes()
}

impl Caller {
    pub async fn get(
        &self,
        token: &str,
        store: &str,
        path: &str,
        version: u64,
    ) -> Answer<GetResponse> {
        let q = GetRequest {
            store: store.into(),
            path: path.into(),
            version,
            ..GetRequest::default()
        };
        Ok(self
            .0
            .get_with_options(q, with_token(token))
            .await?
            .into_owned())
    }

    pub async fn put(&self, token: &str, q: &PutRequest) -> Answer<PutResponse> {
        let r = self
            .0
            .put_with_options(q.clone(), with_token(token))
            .await?;
        Ok(r.into_owned())
    }

    /// The version that a write made.
    pub async fn put_version(&self, token: &str, q: &PutRequest) -> Answer<u64> {
        Ok(self.put(token, q).await?.info.version)
    }

    pub async fn metadata(
        &self,
        token: &str,
        store: &str,
        path: &str,
    ) -> Answer<GetMetadataResponse> {
        let q = GetMetadataRequest {
            store: store.into(),
            path: path.into(),
            ..GetMetadataRequest::default()
        };
        let r = self
            .0
            .get_metadata_with_options(q, with_token(token))
            .await?;
        Ok(r.into_owned())
    }

    pub async fn list(&self, token: &str, q: ListRequest) -> Answer<ListResponse> {
        Ok(self
            .0
            .list_with_options(q, with_token(token))
            .await?
            .into_owned())
    }

    pub async fn delete(&self, token: &str, q: DeleteRequest) -> Answer<DeleteResponse> {
        let r = self.0.delete_with_options(q, with_token(token)).await?;
        Ok(r.into_owned())
    }

    pub async fn undelete(&self, token: &str, q: UndeleteRequest) -> Answer<UndeleteResponse> {
        let r = self.0.undelete_with_options(q, with_token(token)).await?;
        Ok(r.into_owned())
    }

    pub async fn destroy(&self, token: &str, q: DestroyRequest) -> Answer<DestroyResponse> {
        let r = self.0.destroy_with_options(q, with_token(token)).await?;
        Ok(r.into_owned())
    }

    pub async fn put_metadata(
        &self,
        token: &str,
        q: PutMetadataRequest,
    ) -> Answer<PutMetadataResponse> {
        let r = self
            .0
            .put_metadata_with_options(q, with_token(token))
            .await?;
        Ok(r.into_owned())
    }

    pub async fn rewrap(&self, token: &str, q: RewrapRequest) -> Answer<RewrapResponse> {
        let r = self.0.rewrap_with_options(q, with_token(token)).await?;
        Ok(r.into_owned())
    }

    /// The metadata of a secret that is there.
    pub async fn table(&self, token: &str, store: &str, path: &str) -> Metadata {
        let m = self.metadata(token, store, path).await.unwrap();
        m.metadata.into_option().unwrap()
    }
}

/// Versions to hide, with no check.
pub fn hide(store: &str, path: &str, versions: &[u64]) -> DeleteRequest {
    DeleteRequest {
        store: store.into(),
        path: path.into(),
        versions: versions.to_vec(),
        ..DeleteRequest::default()
    }
}

/// Versions to bring back, with no check.
pub fn show(store: &str, path: &str, versions: &[u64]) -> UndeleteRequest {
    UndeleteRequest {
        store: store.into(),
        path: path.into(),
        versions: versions.to_vec(),
        ..UndeleteRequest::default()
    }
}

/// Versions to remove for good, with no check.
pub fn erase(store: &str, path: &str, versions: &[u64]) -> DestroyRequest {
    DestroyRequest {
        store: store.into(),
        path: path.into(),
        versions: versions.to_vec(),
        ..DestroyRequest::default()
    }
}

/// A whole secret to remove for good.
pub fn erase_all(store: &str, path: &str, if_match: &str) -> DestroyRequest {
    DestroyRequest {
        secret: true,
        if_match: if_match.into(),
        ..erase(store, path, &[])
    }
}

/// The first page of a rewrap.
pub fn page(store: &str, page_size: i32) -> RewrapRequest {
    RewrapRequest {
        store: store.into(),
        page_size,
        ..RewrapRequest::default()
    }
}

/// A listing of a folder, from its start.
pub fn folder(store: &str, folder: &str) -> ListRequest {
    ListRequest {
        store: store.into(),
        folder: folder.into(),
        ..ListRequest::default()
    }
}
