#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The owner item of the durable and the temp store: which boundary a store belongs to, over atoom's memory store and over
//! a real rqlite. The tests with rqlite need `just rqlite-fetch`; without the binary they print `SKIP`, which is "not run".

mod common;

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atoom_store::atoom::store::v1alpha1::{
    DriverItem, ItemServiceClient, Put, QueryRequest, TransactRequest,
};
use atoom_store_memory::MemoryEngine;
use atoom_store_rqlite::Driver;
use atoom_store_rqlite::client::Rq;
use atoom_store_rqlite::sql::Ns;
use buffa::Message as _;
use common::*;
use connectrpc::error::ErrorCode;
use connectrpc::interceptor::{Next, UnaryRequest, UnaryResponse};
use connectrpc::{ConnectError, Interceptor};
use sluis_kit::{Client, dial};
use sluis_proto::sluis::store::v2alpha1::{StoreOwner, StoreServiceClient};
use store::owner::{self, Fault};

const OWNER: &str = "_sluis/owner";

/// A memory store and a client of it in this process.
struct Mem {
    engine: MemoryEngine,
    client: Client,
}

impl Mem {
    fn up() -> Self {
        let engine = MemoryEngine::new();
        let client = atoom_socket::in_process(engine.clone().router());
        Self { engine, client }
    }

    fn client(&self) -> Client {
        self.client.clone()
    }

    /// Serves the store on a socket at `sock`, for the executable.
    async fn serve(&self, sock: &Path) {
        let (served, path) = (self.engine.clone(), sock.to_owned());
        tokio::spawn(async move { served.serve(&path, std::future::pending()).await });
        wait_for(sock).await;
    }
}

/// Every item of the store behind `client`.
async fn all(client: &Client) -> Vec<DriverItem> {
    ItemServiceClient::new(client.transport(), client.config())
        .query(QueryRequest {
            page_size: 100,
            linearizable: true,
            ..QueryRequest::default()
        })
        .await
        .unwrap()
        .into_owned()
        .items
}

async fn keys(client: &Client) -> Vec<String> {
    all(client)
        .await
        .into_iter()
        .map(|i| String::from_utf8(i.key).unwrap())
        .collect()
}

async fn owner_of(client: &Client) -> Option<String> {
    all(client)
        .await
        .into_iter()
        .find(|i| i.key == OWNER.as_bytes())
        .map(|i| StoreOwner::decode_from_slice(&i.value).unwrap().boundary)
}

async fn put(client: &Client, key: &str) {
    ItemServiceClient::new(client.transport(), client.config())
        .transact(TransactRequest {
            puts: vec![Put {
                key: key.as_bytes().to_vec(),
                value: b"x".to_vec(),
                ..Put::default()
            }],
            ..TransactRequest::default()
        })
        .await
        .unwrap();
}

fn refused(r: Result<(), Fault>) -> String {
    match r {
        Err(Fault::Refused(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

// ---- over any driver ----

/// No refusal tells the operator to delete: what the store holds may be another installation's, and alive.
#[track_caller]
fn advises_no_emptying(why: &str) {
    assert!(why.contains("delete nothing"), "{why}");
    assert!(!why.contains("empty") && !why.contains("wipe"), "{why}");
}

/// One boundary takes an empty pair of stores; another is refused, before and after the first has written items.
async fn one_owner(durable: &Client, temp: &Client) {
    owner::take(durable, temp, "dev").await.unwrap();
    for client in [durable, temp] {
        assert_eq!(keys(client).await, [OWNER]);
        assert_eq!(owner_of(client).await.as_deref(), Some("dev"));
    }
    // The same boundary again, with items of its own.
    put(durable, "dev/acme/person/p1").await;
    owner::take(durable, temp, "dev").await.unwrap();
    let why = refused(owner::take(durable, temp, "prod-example").await);
    for part in ["durable", "belongs to", "\"dev\"", "\"prod-example\""] {
        assert!(why.contains(part), "{part} in {why}");
    }
    advises_no_emptying(&why);
    assert_eq!(owner_of(durable).await.as_deref(), Some("dev"));
}

/// Boundaries that start at the same moment: one of them owns both stores, and only a program of that name goes on.
async fn one_wins(durable: &Client, temp: &Client) {
    let names = ["dev", "prod-example", "dev"];
    let (a, b, c) = tokio::join!(
        owner::take(durable, temp, names[0]),
        owner::take(durable, temp, names[1]),
        owner::take(durable, temp, names[2]),
    );
    let winner = owner_of(durable).await.unwrap();
    assert_eq!(owner_of(temp).await.as_deref(), Some(winner.as_str()));
    for (name, result) in names.iter().zip([a, b, c]) {
        if *name == winner {
            result.unwrap();
        } else {
            refused(result);
        }
    }
}

/// A store of an earlier release, with no owner item and a key of another boundary on either side of this one's keys.
async fn foreign(durable: &Client, temp: &Client, key: &str, in_temp: bool) {
    put(durable, "dev/-/boundary/default").await;
    put(temp, "dev/acme/session/s1").await;
    put(if in_temp { temp } else { durable }, key).await;
    let why = refused(owner::take(durable, temp, "dev").await);
    let other = key.split('/').next().unwrap();
    assert!(why.contains(&format!("holds keys of \"{other}\"")), "{why}");
    assert!(
        why.contains(if in_temp {
            "temporary store"
        } else {
            "durable store"
        }),
        "{why}"
    );
    advises_no_emptying(&why);
    assert_eq!(owner_of(durable).await, None, "nothing was written");
    assert_eq!(owner_of(temp).await, None, "nothing was written");
}

/// Keys that sort before and after every key of `dev`.
const FOREIGN: [&str; 6] = [
    "1dev/-/person/p1",
    "abc/-/person/p1",
    "dev-x/-/person/p1",
    "devx/-/person/p1",
    "dev0/-/person/p1",
    "prod/-/person/p1",
];

// ---- memory ----

/// verifies: REQ-DATA-135
#[tokio::test]
async fn a_store_has_one_owner() {
    let (durable, temp) = (Mem::up(), Mem::up());
    one_owner(&durable.client(), &temp.client()).await;
}

/// verifies: REQ-DATA-135
#[tokio::test]
async fn of_boundaries_that_start_at_once_one_wins() {
    let (durable, temp) = (Mem::up(), Mem::up());
    one_wins(&durable.client(), &temp.client()).await;
}

/// verifies: REQ-DATA-137
#[tokio::test]
async fn a_store_with_a_key_of_another_boundary_is_refused() {
    for key in FOREIGN {
        for in_temp in [false, true] {
            let (durable, temp) = (Mem::up(), Mem::up());
            foreign(&durable.client(), &temp.client(), key, in_temp).await;
        }
    }
}

/// A store without the item, with keys of two boundaries: each is refused, told whose keys the store holds, and
/// neither is told to delete them.
///
/// verifies: REQ-DATA-137
#[tokio::test]
async fn of_two_installations_in_one_old_store_neither_is_told_to_empty_it() {
    let (durable, temp) = (Mem::up(), Mem::up());
    put(&durable.client(), "dev/acme/person/p1").await;
    put(&durable.client(), "prod-example/acme/person/p1").await;
    for (ours, theirs) in [("dev", "prod-example"), ("prod-example", "dev")] {
        let why = refused(owner::take(&durable.client(), &temp.client(), ours).await);
        assert!(
            why.contains(&format!("holds keys of \"{theirs}\"")),
            "{why}"
        );
        advises_no_emptying(&why);
    }
}

/// verifies: REQ-DATA-135
#[tokio::test]
async fn a_store_that_does_not_answer_is_not_a_store_without_an_owner() {
    let durable = Mem::up();
    let dir = tempfile::tempdir().unwrap();
    let gone = dial(&dir.path().join("temp.sock"));
    let r = owner::take(&durable.client(), &gone, "dev").await;
    assert!(matches!(r, Err(Fault::Unanswered(_))), "{r:?}");
    assert!(
        keys(&durable.client()).await.is_empty(),
        "nothing was written"
    );
}

/// verifies: REQ-DATA-136
#[tokio::test]
async fn the_owner_item_is_created_only_if_absent_with_no_expiry_and_no_log_row() {
    let writes: Arc<Mutex<Vec<TransactRequest>>> = Arc::default();
    let (durable, temp) = (recorded(&writes), recorded(&writes));
    owner::take(&durable, &temp, "dev").await.unwrap();
    let seen = writes.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "one write to each store");
    for w in &seen {
        assert!(w.deletes.is_empty());
        let [put] = w.puts.as_slice() else {
            panic!("one put")
        };
        assert_eq!(put.key, OWNER.as_bytes());
        assert!(put.expires_at.as_option().is_none() && !put.log && put.indexes.is_empty());
        let [c] = w.conditions.as_slice() else {
            panic!("one condition")
        };
        assert_eq!(c.key, OWNER.as_bytes());
        assert!(
            format!("{:?}", c.expect).contains("Absent(true)"),
            "{:?}",
            c.expect
        );
    }
    // A store that has its owner is written no more.
    owner::take(&durable, &temp, "dev").await.unwrap();
    assert_eq!(writes.lock().unwrap().len(), 2);
}

/// What goes wrong around the one write of a store.
enum Wrong {
    /// Another creates the item first, and the read after the lost create fails.
    Lost(MemoryEngine),
    /// The write is applied, and its answer does not arrive.
    Unheard,
}

/// [`Wrong`], once, over a memory store.
struct Once {
    wrong: Wrong,
    written: AtomicBool,
    read_failed: AtomicBool,
}

#[async_trait::async_trait]
impl Interceptor for Once {
    async fn intercept_unary(
        &self,
        req: UnaryRequest,
        next: Next<'_>,
    ) -> Result<UnaryResponse, ConnectError> {
        let path = req.ctx.path().unwrap_or_default().to_owned();
        let failed = || ConnectError::new(ErrorCode::Unavailable, "engine");
        if path.ends_with("/Transact") && !self.written.swap(true, Ordering::SeqCst) {
            if let Wrong::Lost(engine) = &self.wrong {
                let other = atoom_socket::in_process(engine.clone().router());
                owner::take(&other, &Mem::up().client(), "prod-example")
                    .await
                    .unwrap();
                return next.run(req).await;
            }
            next.run(req).await?;
            return Err(failed());
        }
        if path.ends_with("/Get")
            && matches!(self.wrong, Wrong::Lost(_))
            && self.written.load(Ordering::SeqCst)
            && !self.read_failed.swap(true, Ordering::SeqCst)
        {
            return Err(failed());
        }
        next.run(req).await
    }
}

fn wrong(engine: &MemoryEngine, wrong: Wrong) -> Client {
    atoom_socket::in_process_with(
        engine.clone().router(),
        atoom_socket::InProcessConfig::new().with_interceptor(Once {
            wrong,
            written: AtomicBool::new(false),
            read_failed: AtomicBool::new(false),
        }),
    )
}

/// verifies: REQ-DATA-135
#[tokio::test]
async fn a_lost_create_whose_read_fails_leaves_the_temp_store_alone_and_is_refused_next_time() {
    let (engine, temp) = (MemoryEngine::new(), Mem::up());
    let durable = wrong(&engine, Wrong::Lost(engine.clone()));
    let r = owner::take(&durable, &temp.client(), "dev").await;
    assert!(matches!(r, Err(Fault::Unanswered(_))), "{r:?}");
    assert!(keys(&temp.client()).await.is_empty(), "nothing was written");
    let why = refused(owner::take(&durable, &temp.client(), "dev").await);
    for part in ["\"prod-example\"", "\"dev\""] {
        assert!(why.contains(part), "{part} in {why}");
    }
}

/// verifies: REQ-DATA-135, REQ-DATA-136
#[tokio::test]
async fn a_create_whose_answer_is_lost_is_found_by_the_next_try() {
    let (engine, temp) = (MemoryEngine::new(), Mem::up());
    let durable = wrong(&engine, Wrong::Unheard);
    let r = owner::take(&durable, &temp.client(), "dev").await;
    assert!(matches!(r, Err(Fault::Unanswered(_))), "{r:?}");
    assert_eq!(owner_of(&durable).await.as_deref(), Some("dev"), "applied");
    owner::take(&durable, &temp.client(), "dev").await.unwrap();
    assert_eq!(owner_of(&temp.client()).await.as_deref(), Some("dev"));
}

/// The owner item is an item of no kind: no listing of store@ shows it.
///
/// verifies: REQ-BACKUP-121
#[tokio::test]
async fn no_listing_shows_the_owner_item() {
    let p = Parts::new();
    put_raw(&p.durable, OWNER, b"\n\x03dev").await;
    put_raw(&p.temp, OWNER, b"\n\x03dev").await;
    put_raw(&p.durable, "dev/acme/person/p1", &sealed()).await;
    let f = F::start(p).await.unwrap();
    f.as_("exporter");
    let mut listed = 0;
    for kind in sluis_registry::kinds() {
        let tenant = if kind.scope == sluis_registry::Scope::BoundaryTenant {
            "acme"
        } else {
            ""
        };
        if let Ok(r) = f.list_of(kind.segment, tenant).await {
            for item in &r.items {
                let a = &item.address;
                assert!(
                    !a.id.contains("owner") && !a.tenant.contains("_sluis"),
                    "{}",
                    a.id
                );
                listed += 1;
            }
        }
    }
    assert!(listed > 0, "a sweep over nothing");
    let tenants = StoreServiceClient::new(f.kit.transport(), f.kit.config())
        .list_tenants(sluis_proto::sluis::store::v2alpha1::ListTenantsRequest {
            kind: "person".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(tenants.tenants, ["acme"]);
}

/// The writes of a memory store, as they arrive.
struct Writes(Arc<Mutex<Vec<TransactRequest>>>);

#[async_trait::async_trait]
impl Interceptor for Writes {
    async fn intercept_unary(
        &self,
        req: UnaryRequest,
        next: Next<'_>,
    ) -> Result<UnaryResponse, ConnectError> {
        if req.ctx.path().is_some_and(|p| p.ends_with("/Transact")) {
            let message = req.payload.message::<TransactRequest>()?.clone();
            self.0.lock().unwrap().push(message);
        }
        next.run(req).await
    }
}

/// A memory store whose writes are recorded in `writes`.
fn recorded(writes: &Arc<Mutex<Vec<TransactRequest>>>) -> Client {
    atoom_socket::in_process_with(
        MemoryEngine::new().router(),
        atoom_socket::InProcessConfig::new().with_interceptor(Writes(Arc::clone(writes))),
    )
}

// ---- the executable ----

const LOCAL: &str = include_str!("../../../tests/installations/local/bootstrap.yaml");

/// `store serve` of the local installation (`dev`) over these two stores, with every other socket a listener that never
/// answers. It returns the exit code and standard error.
async fn serve(durable: &Mem, temp: &Mem) -> (Option<i32>, String) {
    store_over("serve", durable, temp).await
}

/// [`serve`], with another command of the executable that takes the same flags.
async fn store_over(subcommand: &str, durable: &Mem, temp: &Mem) -> (Option<i32>, String) {
    store_at(subcommand, Some(durable), temp).await
}

/// [`store_over`]; with no durable store, its socket takes a connection and never answers.
async fn store_at(subcommand: &str, durable: Option<&Mem>, temp: &Mem) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut text = LOCAL.replace("start_timeout: 30s", "start_timeout: 5s");
    let mut listeners = Vec::new();
    for name in ["config-source", "secret-source"] {
        let sock = dir.path().join(format!("{name}.sock"));
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
        listeners.push(UnixListener::bind(&sock).unwrap());
    }
    for (name, mem) in [("durable", durable), ("temp", Some(temp))] {
        let sock = dir.path().join(format!("{name}.sock"));
        match mem {
            Some(mem) => mem.serve(&sock).await,
            None => listeners.push(UnixListener::bind(&sock).unwrap()),
        }
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
    }
    let transport = dir.path().join("emit.sock");
    listeners.push(UnixListener::bind(&transport).unwrap());
    let file = dir.path().join("dev.yaml");
    std::fs::write(&file, text).unwrap();
    std::fs::set_permissions(
        &file,
        std::os::unix::fs::PermissionsExt::from_mode(0o600_u32),
    )
    .unwrap();
    let sock = dir.path().join("store.sock");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_store"));
    command
        .args([subcommand, "--bootstrap"])
        .arg(&file)
        .arg("--socket")
        .arg(&sock)
        .arg("--key-socket")
        .arg(dir.path().join("no-key.sock"))
        .arg("--transport-socket")
        .arg(&transport);
    let o = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .unwrap();
    assert!(!sock.exists(), "nothing was served");
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// verifies: REQ-DATA-135
#[tokio::test(flavor = "multi_thread")]
async fn serve_refuses_a_store_of_another_boundary() {
    let (durable, temp) = (Mem::up(), Mem::up());
    owner::take(&durable.client(), &temp.client(), "prod-example")
        .await
        .unwrap();
    let (code, err) = serve(&durable, &temp).await;
    assert_eq!(code, Some(3), "{err}");
    for part in ["\"prod-example\"", "\"dev\""] {
        assert!(err.contains(part), "{part} in {err}");
    }
}

/// A store of an earlier release gets the item at the next start. The memory store declares lossy durability, which ends
/// this start at the step after the owner item.
///
/// verifies: REQ-DATA-136
#[tokio::test(flavor = "multi_thread")]
async fn serve_gives_both_stores_their_owner_item() {
    let (durable, temp) = (Mem::up(), Mem::up());
    put(&durable.client(), "dev/acme/person/p1").await;
    let (_, err) = serve(&durable, &temp).await;
    assert!(err.contains("lossy durability"), "{err}");
    assert_eq!(owner_of(&durable.client()).await.as_deref(), Some("dev"));
    assert_eq!(owner_of(&temp.client()).await.as_deref(), Some("dev"));
}

/// An update of several nodes shows the refusal before the first restart. `check` writes nothing.
///
/// verifies: REQ-DATA-135
#[tokio::test(flavor = "multi_thread")]
async fn check_refuses_what_serve_would_refuse_and_writes_nothing() {
    let (durable, temp) = (Mem::up(), Mem::up());
    let (code, err) = store_over("check", &durable, &temp).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(keys(&durable.client()).await.is_empty());
    assert!(keys(&temp.client()).await.is_empty());

    put(&temp.client(), "prod-example/acme/session/s1").await;
    let (code, err) = store_over("check", &durable, &temp).await;
    assert_eq!(code, Some(3), "{err}");
    assert!(err.contains("temporary store holds keys of"), "{err}");

    let (durable, temp) = (Mem::up(), Mem::up());
    owner::take(&durable.client(), &temp.client(), "prod-example")
        .await
        .unwrap();
    let (code, err) = store_over("check", &durable, &temp).await;
    assert_eq!(code, Some(3), "{err}");
    for part in ["\"prod-example\"", "\"dev\""] {
        assert!(err.contains(part), "{part} in {err}");
    }
}

/// A store that answers nothing does not hide what the other one says, and the wait for it fits a health check of 5
/// seconds. Alone it is a warning and no refusal.
///
/// verifies: REQ-DATA-135
#[tokio::test(flavor = "multi_thread")]
async fn check_looks_at_the_temp_store_when_the_durable_one_is_silent() {
    let temp = Mem::up();
    let started = std::time::Instant::now();
    let (code, err) = store_at("check", None, &temp).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("was not checked"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(4), "{err}");

    put(&temp.client(), "prod-example/acme/session/s1").await;
    let started = std::time::Instant::now();
    let (code, err) = store_at("check", None, &temp).await;
    assert_eq!(code, Some(3), "{err}");
    assert!(err.contains("temporary store holds keys of"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(4), "{err}");
}

// ---- rqlite ----

fn rqlited() -> Option<PathBuf> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => panic!("no rqlite release for {other}"),
    };
    let bin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".cache/rqlite")
        .join(format!("linux-{arch}/rqlited"));
    if bin.is_file() {
        return Some(bin);
    }
    assert!(
        std::env::var_os("SLUIS_REQUIRE_RQLITED").is_none(),
        "rqlited is not fetched ({}) and the test is required to run: run just rqlite-fetch",
        bin.display()
    );
    println!("SKIP: rqlited not fetched; run just rqlite-fetch");
    None
}

/// A running rqlited with the durable and the temp namespace of the driver.
struct Rqlite {
    child: Child,
    url: String,
    _dir: tempfile::TempDir,
}

impl Drop for Rqlite {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Rqlite {
    async fn up() -> Option<Self> {
        let bin = rqlited()?;
        let port = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let (http, raft) = (port(), port());
        let dir = tempfile::tempdir().unwrap();
        let child = Command::new(bin)
            .args(["-node-id", "n1"])
            .args(["-http-addr", &format!("127.0.0.1:{http}")])
            .args(["-raft-addr", &format!("127.0.0.1:{raft}")])
            .arg(dir.path().join("data"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let node = Self {
            child,
            url: format!("http://127.0.0.1:{http}"),
            _dir: dir,
        };
        let rq = Rq::new(&node.url, None).unwrap();
        for _ in 0..300 {
            if rq.is_leader().await.unwrap_or(false) {
                return Some(node);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("rqlited led nothing in 30 s");
    }

    async fn store(&self, ns: &str) -> Client {
        let driver = Driver::new(Rq::new(&self.url, None).unwrap(), Ns::new(ns).unwrap());
        driver
            .ensure_schema_within(Duration::from_secs(30))
            .await
            .unwrap();
        atoom_socket::in_process(driver.router())
    }

    async fn stores() -> Option<(Self, Client, Client)> {
        let node = Self::up().await?;
        let (durable, temp) = (node.store("durable").await, node.store("temp").await);
        Some((node, durable, temp))
    }
}

/// verifies: REQ-DATA-135
#[tokio::test(flavor = "multi_thread")]
async fn on_one_rqlite_a_store_has_one_owner() {
    let Some((_node, durable, temp)) = Rqlite::stores().await else {
        return;
    };
    one_owner(&durable, &temp).await;
}

/// verifies: REQ-DATA-135
#[tokio::test(flavor = "multi_thread")]
async fn on_one_rqlite_of_boundaries_that_start_at_once_one_wins() {
    let Some((_node, durable, temp)) = Rqlite::stores().await else {
        return;
    };
    one_wins(&durable, &temp).await;
}

/// verifies: REQ-DATA-137
#[tokio::test(flavor = "multi_thread")]
async fn on_rqlite_a_key_of_another_boundary_is_found_on_either_side() {
    for key in FOREIGN {
        let Some((_node, durable, temp)) = Rqlite::stores().await else {
            return;
        };
        foreign(&durable, &temp, key, false).await;
    }
}
