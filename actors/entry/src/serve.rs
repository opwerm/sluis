//! The listeners: a Unix socket, HTTP/1.1 and h2c, with the timeouts and limits of an edge. The identity front of a boundary
//! behind an edge has a second one, for the edge connector alone (ADR 0061).

use std::future::Future;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::audit::Auditor;
use crate::bundle::Bundle;
use crate::handler::{OutsideDoor, State, handle};
use crate::routes::{Front, Socket};

/// The sockets of the actors `entry` calls (PLAN.md "Socket layout"; each only where the registry's
/// call graph allows it).
#[derive(Clone, Debug)]
pub struct Sockets {
    /// `session`.
    pub session: PathBuf,
    /// `exchange`.
    pub exchange: PathBuf,
    /// `kv`.
    pub kv: PathBuf,
    /// `store@`, for the kinds `Boundary` and `SigningRing`.
    pub store: PathBuf,
    /// The audit transport's emit socket.
    pub audit: PathBuf,
    /// `reader`, for the audit front.
    pub reader: PathBuf,
    /// `console`, for the console front.
    pub console: PathBuf,
    /// key@, for the keyed hash of a source address (`mac` purpose, the boundary's key).
    pub key: PathBuf,
}

impl Sockets {
    /// The sockets under `run_dir` (`/run/sluis`) for a boundary.
    #[must_use]
    pub fn under(run_dir: &Path, boundary: &str) -> Self {
        Self {
            session: run_dir.join("session").join(format!("{boundary}.sock")),
            exchange: run_dir.join("exchange").join(format!("{boundary}.sock")),
            kv: run_dir.join("kv").join(format!("{boundary}.sock")),
            store: run_dir.join("store").join(format!("{boundary}.sock")),
            audit: run_dir.join("audit").join(boundary).join("emit.sock"),
            reader: run_dir.join("reader").join(format!("{boundary}.sock")),
            console: run_dir.join("console").join(format!("{boundary}.sock")),
            key: run_dir
                .join("key")
                .join(boundary)
                .join("entry")
                .join("key.sock"),
        }
    }
}

/// What one `entry` instance needs.
#[derive(Clone, Debug)]
pub struct Config {
    /// The boundary.
    pub boundary: String,
    /// The route set this instance serves.
    pub front: Front,
    /// Where it listens (`/run/sluis/entry/<boundary>.sock`, or `<boundary>-audit.sock`).
    pub socket: PathBuf,
    /// The mode of the socket file: a group mode such as 0o660, or 0o600. A mode that gives
    /// anything to others is refused at start (ADR 0003 "Listeners").
    pub socket_mode: u32,
    /// The group of the socket file: the forwarder's group, when it is not `entry`'s. 0 is refused.
    /// The process must be a member. It decides who may open the socket; the uid check on each
    /// connection decides who is served.
    pub socket_gid: Option<u32>,
    /// The actors it calls.
    pub sockets: Sockets,
    /// The directory of the console's pages: for [`Front::Console`], and for no other front.
    pub bundle: Option<PathBuf>,
    /// The socket of the edge connector, `<boundary>-outside.sock` beside [`Config::socket`] and with its mode: made when this
    /// is set and the `Boundary` declares `edge: cloudflare`. For [`Front::Identity`] alone.
    pub outside: Option<Outside>,
    /// The release, for the audit record (`sluis_version`).
    pub release: String,
}

/// What the socket of the edge connector needs.
#[derive(Clone, Copy, Debug)]
pub struct Outside {
    /// The group of the socket file, the connector's, as [`Config::socket_gid`] is the forwarder's.
    pub socket_gid: Option<u32>,
}

/// How long `entry` waits before it asks store@ again which edge the boundary declares.
const EDGE_RETRY: Duration = Duration::from_secs(1);
/// How long `entry` waits before it tries again to make the socket of the edge connector.
const OUTSIDE_RETRY: Duration = Duration::from_secs(30);
/// How long a socket rests after an accept that failed, so that a failure that lasts does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// The least time between two lines in the log about failed accepts of one socket.
const ACCEPT_LOG: Duration = Duration::from_secs(10);
/// The most connections of the edge connector's socket at once. Fewer where the process's limit of open files is low
/// ([`outside_cap`]).
const OUTSIDE_CONNECTIONS: u64 = 128;
/// The part of the limit of open files that the connections of the edge connector's socket may take. The rest stays for the
/// forwarder's socket and for the calls to the actors.
const OUTSIDE_SHARE: u64 = 4;
/// The longest a connection of the edge connector lives: its one request's head, the request and the writing of the answer.
const OUTSIDE_LIFE: Duration = Duration::from_secs(60);
/// The largest header block of the edge connector's socket.
const OUTSIDE_HEADER_MAX: usize = 32 * 1024;

/// How many connections of the edge connector are served at once: [`OUTSIDE_CONNECTIONS`], and no more than a quarter of the
/// open files the process may have.
fn outside_cap() -> usize {
    let files = rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .current
        .unwrap_or(u64::MAX);
    usize::try_from((files / OUTSIDE_SHARE).clamp(1, OUTSIDE_CONNECTIONS)).unwrap_or(1)
}

/// Longest wait for the request head, then for an idle connection (docs/reference/sluis/endpoints.md
/// "Hardening": headers 10 s; idle 2 min).
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest header block.
const HEADER_MAX: usize = 64 * 1024;
/// How long a graceful shutdown waits for requests in flight.
const GRACE: Duration = Duration::from_secs(5);

type Resolve = Arc<dyn Fn(u32) -> Option<(&'static str, u32)> + Send + Sync>;

/// Who may be served: on each socket the uid of its one peer ([`Socket::caller`]) in the uid block of this boundary
/// (REQ-ISO-072), read from `SO_PEERCRED` once per connection. A uid of another name or of another boundary's block
/// is refused before a byte is read.
struct Peers {
    resolve: Resolve,
    own_block: u32,
}

impl Peers {
    fn admits(&self, socket: Socket, uid: u32) -> bool {
        (self.resolve)(uid) == Some((socket.caller(), self.own_block))
    }
}

/// How long a socket may take to accept the check's connection.
const REACH: Duration = Duration::from_secs(2);

/// The health check of the console front: what its first call would need, the pages and the sockets of the actors it calls
/// (`console`, and `store@` and key@ for the limits of calls). It connects and asks nothing, so it writes no audit record.
///
/// # Errors
///
/// What is missing, in one line.
pub async fn check_console(cfg: &Config) -> Result<(), String> {
    let mut missing = Vec::new();
    match &cfg.bundle {
        Some(dir) => {
            if let Err(e) = Bundle::load(dir) {
                missing.push(format!("the console's pages: {e:#}"));
            }
        }
        None => missing.push("the console's pages: --bundle is needed".to_owned()),
    }
    for (name, path) in [
        ("console", &cfg.sockets.console),
        ("store@", &cfg.sockets.store),
        ("key@", &cfg.sockets.key),
    ] {
        let why = match tokio::time::timeout(REACH, UnixStream::connect(path)).await {
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => format!("{:?}", e.kind()),
            Err(_) => "timed out".to_owned(),
        };
        missing.push(format!("{name}: {} unreachable ({why})", path.display()));
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing.join("; "))
    }
}

/// Serves until `shutdown` resolves, then drains for at most 5 s.
///
/// Each connection must come from the uid that its socket admits, in this boundary's block: `SO_PEERCRED`
/// is read on accept, any other peer is dropped and audited (ADR 0003 "Listeners").
///
/// # Errors
///
/// Fails when the process does not run as a uid of the registry (it could not tell its own
/// boundary), when the socket cannot be made or its mode is too wide, or when the audit emitter
/// cannot be built.
pub async fn serve(cfg: Config, shutdown: impl Future<Output = ()> + Send) -> anyhow::Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    let (_, own_block) = sluis_registry::name_for_uid(uid)
        .with_context(|| format!("own uid {uid} is not a uid of the registry"))?;
    serve_inner(
        cfg,
        shutdown,
        Peers {
            resolve: Arc::new(sluis_registry::name_for_uid),
            own_block,
        },
        crate::refusals::WINDOW,
    )
    .await
}

/// [`serve`] with a uid table of a test's own, and with the length of the window in which refusals share a record. Test builds only.
///
/// # Errors
///
/// As [`serve`], except for the uid of the process.
#[cfg(feature = "test-identities")]
pub async fn serve_with(
    cfg: Config,
    shutdown: impl Future<Output = ()> + Send,
    own_block: u32,
    resolve: impl Fn(u32) -> Option<(&'static str, u32)> + Send + Sync + 'static,
    window: Duration,
) -> anyhow::Result<()> {
    serve_inner(
        cfg,
        shutdown,
        Peers {
            resolve: Arc::new(resolve),
            own_block,
        },
        window,
    )
    .await
}

async fn serve_inner(
    cfg: Config,
    shutdown: impl Future<Output = ()> + Send,
    peers: Peers,
    window: Duration,
) -> anyhow::Result<()> {
    let audit = Auditor::new(sluis_audit::Config {
        actor: "entry".into(),
        boundary: cfg.boundary.clone(),
        release: cfg.release.clone(),
        transport_socket: cfg.sockets.audit.clone(),
        // entry names no person, so it needs no pseudonym key.
        key_socket: None,
        now: None,
    })?;
    // Before the socket is there: a front whose pages cannot be read never says that it serves.
    let bundle = match (cfg.front, &cfg.bundle) {
        (Front::Console, Some(dir)) => Some(Bundle::load(dir).context("the console's pages")?),
        (Front::Console, None) => {
            bail!("the front console needs --bundle, the directory of its pages")
        }
        (_, Some(_)) => bail!("only the front console serves pages: --bundle is refused"),
        (_, None) => None,
    };
    if cfg.outside.is_some() && cfg.front != Front::Identity {
        bail!("only the identity front has a socket for the edge connector: it is refused");
    }
    let state = Arc::new(State::new(cfg.front, &cfg.sockets, bundle, audit));
    let peers = Arc::new(peers);
    let listener = listen(&cfg.socket, cfg.socket_mode, cfg.socket_gid)?;
    tracing::info!(actor = "entry", boundary = %cfg.boundary, "listening");
    // The socket of the edge connector waits for the Boundary, which store@ may not serve yet; the first socket does not
    // wait for it. Until the answer there is no second socket, so nothing is served that should not be.
    let outside_path = cfg
        .socket
        .with_file_name(format!("{}-outside.sock", cfg.boundary));
    let made = outside_socket(
        Arc::clone(&state),
        outside_path.clone(),
        cfg.socket_mode,
        cfg.outside.and_then(|o| o.socket_gid),
    );
    tokio::pin!(made);
    let mut making = cfg.outside.is_some();
    let mut outside: Option<UnixListener> = None;
    let slots = Arc::new(Semaphore::new(outside_cap()));
    let (mut home_failed, mut outside_failed) = (AcceptLog::default(), AcceptLog::default());

    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    // The first tick comes after a whole window: one that came at once would begin the count anew behind the first requests.
    let mut windows = tokio::time::interval_at(tokio::time::Instant::now() + window, window);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = windows.tick() => {
                let state = Arc::clone(&state);
                tokio::spawn(async move { state.end_refusals(window).await });
            }
            l = &mut made, if making => {
                making = false;
                outside = Some(l);
                tracing::info!(actor = "entry", boundary = %cfg.boundary, "listening for the edge connector");
            }
            stream = accept_next(&listener, "forwarder", &mut home_failed) => {
                accept(stream, Socket::Forwarder, None, &state, &peers, &graceful);
            }
            (stream, slot) = accept_outside(outside.as_ref(), &slots, &mut outside_failed) => {
                accept(stream, Socket::Outside, Some(slot), &state, &peers, &graceful);
            }
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(&cfg.socket);
    if outside.take().is_some() {
        let _ = std::fs::remove_file(&outside_path);
    }
    if tokio::time::timeout(GRACE, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("requests still running after the grace period");
    }
    // What the last window counted has its record too.
    if tokio::time::timeout(GRACE, state.end_refusals(window))
        .await
        .is_err()
    {
        tracing::warn!("the refusals of the last window are not all recorded");
    }
    Ok(())
}

/// The socket of the edge connector, once the boundary declares `edge: cloudflare` and is for development; for any other
/// boundary this never answers. store@ is asked until it answers, and once: a change of the field takes effect at the next start. A socket that
/// cannot be made is logged and tried again; the forwarder's socket is served meanwhile.
async fn outside_socket(
    state: Arc<State>,
    path: PathBuf,
    mode: u32,
    gid: Option<u32>,
) -> UnixListener {
    loop {
        match state.outside_door().await {
            Ok(OutsideDoor::Open) => break,
            Ok(OutsideDoor::NotDeclared) => return std::future::pending().await,
            Ok(OutsideDoor::NotForDevelopment) => {
                tracing::warn!(
                    actor = "entry",
                    "no socket for the edge connector: it serves development installations for now (REQ-DEPLOY-047)"
                );
                return std::future::pending().await;
            }
            Err(_) => {
                tracing::warn!("the Boundary cannot be read yet: no socket for the edge connector");
                tokio::time::sleep(EDGE_RETRY).await;
            }
        }
    }
    loop {
        match listen(&path, mode, gid) {
            Ok(l) => return l,
            Err(e) => {
                tracing::error!(
                    error = format!("{e:#}"),
                    "the socket of the edge connector cannot be made; the edge connector is not served"
                );
                tokio::time::sleep(OUTSIDE_RETRY).await;
            }
        }
    }
}

/// When the log last had a line about a failed accept of a socket, and how many have failed since.
#[derive(Default)]
struct AcceptLog {
    said: Option<Instant>,
    unsaid: u64,
}

impl AcceptLog {
    fn failed(&mut self, socket: &str, e: &std::io::Error) {
        self.unsaid = self.unsaid.saturating_add(1);
        if self.said.is_none_or(|at| at.elapsed() >= ACCEPT_LOG) {
            tracing::error!(
                socket,
                error = %e,
                failed = self.unsaid,
                "accept failed; the socket is tried again"
            );
            self.said = Some(Instant::now());
            self.unsaid = 0;
        }
    }
}

/// The next connection of the listener. An accept that fails is logged and tried again after a pause, and the other socket is
/// served independently of it.
async fn accept_next(listener: &UnixListener, socket: &str, log: &mut AcceptLog) -> UnixStream {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => return stream,
            Err(e) => {
                log.failed(socket, &e);
                tokio::time::sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

/// The next connection of the edge connector, once one of its places is free; with no listener, none ever. A connection that
/// waits for a place waits in the kernel and holds no file of the process.
async fn accept_outside(
    listener: Option<&UnixListener>,
    slots: &Arc<Semaphore>,
    log: &mut AcceptLog,
) -> (UnixStream, OwnedSemaphorePermit) {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    let Ok(slot) = Arc::clone(slots).acquire_owned().await else {
        return std::future::pending().await;
    };
    (accept_next(listener, "edge-connector", log).await, slot)
}

fn accept(
    stream: UnixStream,
    socket: Socket,
    slot: Option<OwnedSemaphorePermit>,
    state: &Arc<State>,
    peers: &Peers,
    graceful: &GracefulShutdown,
) {
    let state = Arc::clone(state);
    // Without credentials, or from any other uid, the connection is not served.
    let cred = stream.peer_cred().ok();
    if !cred.is_some_and(|c| peers.admits(socket, c.uid())) {
        // The refusal names the peer by the registry name of its uid, a closed set of actors and drivers, or `unknown`
        // for a uid the registry does not know or credentials that could not be read; never an address.
        let who = cred
            .and_then(|c| (peers.resolve)(c.uid()))
            .map_or("unknown", |(name, _)| name);
        drop(stream);
        tokio::spawn(async move { state.refuse_peer(who).await });
        return;
    }
    let svc = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let state = Arc::clone(&state);
        async move { Ok::<_, std::convert::Infallible>(handle(&state, socket, req).await) }
    });
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    // The edge connector's socket faces the internet: one request on a connection, over HTTP/1 alone, and an end to the
    // connection's life, so that a slow sender or reader holds its place and its memory for a bounded time.
    if socket == Socket::Outside {
        builder = builder.http1_only();
        builder
            .http1()
            .keep_alive(false)
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(OUTSIDE_HEADER_MAX);
    } else {
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(HEADER_MAX);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_header_list_size(u32::try_from(HEADER_MAX).unwrap_or(u32::MAX));
    }
    let conn = builder
        .serve_connection(TokioIo::new(stream), svc)
        .into_owned();
    let conn = graceful.watch(conn);
    tokio::spawn(async move {
        let served = match slot {
            Some(_) => tokio::time::timeout(OUTSIDE_LIFE, conn).await,
            None => Ok(conn.await),
        };
        match served {
            Ok(Err(e)) => tracing::debug!(error = %e, "connection ended with an error"),
            Err(_) => tracing::debug!("a connection of the edge connector reached its end of life"),
            Ok(Ok(())) => {}
        }
        drop(slot);
    });
}

/// Makes the listening socket. A stale socket file is replaced; a live listener, a symlink or any
/// other file is refused, and so is a mode that gives anything to others. The socket gets its group
/// and mode before it has its final name, so it is never reachable more widely than asked for.
fn listen(path: &Path, mode: u32, gid: Option<u32>) -> anyhow::Result<UnixListener> {
    // Owner and group only: the world never opens this socket.
    if mode & !0o770 != 0 {
        bail!("the socket mode {mode:o} gives access to others or sets a special bit");
    }
    if gid == Some(0) {
        bail!("the socket group 0 is refused: use None for no group");
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("{}: a symlink is in the way of the socket", path.display())
        }
        Ok(m) if m.file_type().is_socket() => match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => bail!(
                "{}: a live listener already serves this socket",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path).context("remove the stale socket")?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("cannot tell whether the socket is stale; left alone"),
        },
        Ok(_) => bail!("{}: exists and is not a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("stat the socket path"),
    }
    let parent = path.parent().context("the socket path has no directory")?;
    let name = path.file_name().context("the socket path has no name")?;
    let mut tmp = name.to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = parent.join(tmp);
    let _ = std::fs::remove_file(&tmp);
    let listener = UnixListener::bind(&tmp).context("bind the socket")?;
    // The group first, then the mode, both before the final name. A failure leaves no socket behind.
    let placed = (|| -> anyhow::Result<()> {
        if let Some(g) = gid {
            std::os::unix::fs::chown(&tmp, None, Some(g)).context("set the socket group")?;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
            .context("set the socket mode")
    })();
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).context("put the socket in place")?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The health check of the console front says what a first call would lack, and passes when nothing is lacking.
    #[tokio::test]
    async fn the_console_front_is_healthy_only_with_its_pages_and_the_actors_it_calls() {
        let dir = tempfile::tempdir().unwrap();
        let pages = dir.path().join("pages");
        std::fs::create_dir(&pages).unwrap();
        let sockets = Sockets {
            console: dir.path().join("console.sock"),
            store: dir.path().join("store.sock"),
            key: dir.path().join("key.sock"),
            ..Sockets::under(dir.path(), "dev")
        };
        let cfg = Config {
            boundary: "dev".to_owned(),
            front: Front::Console,
            socket: dir.path().join("entry.sock"),
            socket_mode: 0o660,
            socket_gid: None,
            sockets,
            bundle: Some(pages.clone()),
            outside: None,
            release: "test".to_owned(),
        };
        let why = check_console(&cfg).await.unwrap_err();
        for name in ["pages", "console", "store@", "key@"] {
            assert!(why.contains(name), "{name}: {why}");
        }
        std::fs::write(pages.join("index.html"), "<!doctype html>").unwrap();
        let _listeners: Vec<_> = [&cfg.sockets.console, &cfg.sockets.store, &cfg.sockets.key]
            .map(|p| UnixListener::bind(p).unwrap())
            .into();
        assert_eq!(check_console(&cfg).await, Ok(()));
    }
}
