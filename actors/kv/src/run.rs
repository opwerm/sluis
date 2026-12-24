//! The command line of `kv`: `serve`, `check`, `version` (cli.md "Conventions").

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::bail;
use clap::{Arg, Command};
use connectrpc::Router;
use sluis_kit::cli::{Commands, Flags, Refused, shutdown_signal};
use sluis_kit::{Allow, ServerConfig, dial};
use sluis_proto::sluis::kv::v2alpha1::KvServiceExt as _;

use crate::config::Config;
use crate::ports::{Ports, Sockets};
use crate::service::Service;

/// The deadline of a call that carries none (contracts.md "Every call").
const DEFAULT_DEADLINE: Duration = Duration::from_secs(30);
/// How long one attempt to reach a socket may take.
const REACH: Duration = Duration::from_secs(2);

/// What `kv` needs to run.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The boundary.
    pub boundary: String,
    /// The sockets it calls.
    pub sockets: Sockets,
    /// Its own socket.
    pub service: PathBuf,
    /// The group of its own socket, when it is not the process's.
    pub socket_gid: Option<u32>,
}

/// The flags of `kv` beyond the global ones of the kit.
#[must_use]
pub fn extra(c: Command) -> Command {
    let path = |name: &'static str, help: &'static str| {
        Arg::new(name)
            .long(name)
            .value_name("PATH")
            .global(true)
            .help(help)
    };
    c.arg(
        Arg::new("run-dir")
            .long("run-dir")
            .value_name("DIR")
            .default_value("/run/sluis")
            .global(true)
            .help("The directory of the sockets of the actors"),
    )
    .arg(path(
        "store-socket",
        "store@'s socket; <run-dir>/store/<boundary>.sock by default",
    ))
    .arg(path(
        "key-socket",
        "key@'s socket for kv; <run-dir>/key/<boundary>/kv/key.sock by default",
    ))
    .arg(path(
        "policy-socket",
        "policy's socket; <run-dir>/policy/<boundary>.sock by default",
    ))
    .arg(path(
        "transport-socket",
        "the audit transport's emit socket; <run-dir>/audit/<boundary>/emit.sock by default",
    ))
    .arg(
        Arg::new("socket-gid")
            .long("socket-gid")
            .value_name("GID")
            .global(true)
            .help("Give the socket (mode 0660) to this group; the default is the group the process runs as"),
    )
}

fn settings(f: &Flags) -> anyhow::Result<Settings> {
    if f.boundary.is_empty() {
        bail!("--boundary is required");
    }
    let one = |name: &str| f.matches.get_one::<String>(name).filter(|s| !s.is_empty());
    let run = one("run-dir").map_or_else(|| PathBuf::from("/run/sluis"), PathBuf::from);
    let mut sockets = Sockets::under(&run, &f.boundary);
    for (name, slot) in [
        ("store-socket", &mut sockets.store),
        ("key-socket", &mut sockets.key),
        ("policy-socket", &mut sockets.policy),
        ("transport-socket", &mut sockets.audit),
    ] {
        if let Some(p) = one(name) {
            *slot = PathBuf::from(p);
        }
    }
    let socket_gid = match one("socket-gid") {
        None => None,
        Some(g) => match g.parse::<u32>() {
            Ok(g) if g != 0 => Some(g),
            _ => bail!("--socket-gid must be a group number other than 0"),
        },
    };
    let service = if f.socket.as_os_str().is_empty() {
        run.join("kv").join(format!("{}.sock", f.boundary))
    } else {
        f.socket.clone()
    };
    Ok(Settings {
        boundary: f.boundary.clone(),
        sockets,
        service,
        socket_gid,
    })
}

async fn reach(path: &Path) -> Result<(), String> {
    match tokio::time::timeout(REACH, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("{:?}", e.kind())),
        Err(_) => Err("timed out".into()),
    }
}

/// The service over the sockets of `s`, with the clock `now`.
///
/// # Errors
///
/// When the audit emitter or a reader of the config cannot be made.
pub fn service(s: &Settings, now: fn() -> SystemTime) -> anyhow::Result<Service> {
    let config = Config::new(&dial(&s.sockets.store)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let audit = sluis_audit::Emitter::new(sluis_audit::Config {
        actor: "kv".into(),
        boundary: s.boundary.clone(),
        release: sluis_version::VERSION.into(),
        transport_socket: s.sockets.audit.clone(),
        // The person of a record is a pseudonym, which key@ makes.
        key_socket: Some(s.sockets.key.clone()),
        now: None,
    })
    .map_err(|e| anyhow::anyhow!("the audit emitter: {}", e.code.as_str()))?;
    Ok(Service::new(config, Ports::new(&s.sockets), audit, now))
}

/// The configuration of `kv`'s own socket.
#[must_use]
pub fn server(s: &Settings) -> ServerConfig {
    ServerConfig {
        actor: "kv",
        boundary: s.boundary.clone(),
        socket: s.service.clone(),
        mode: 0o660,
        socket_gid: s.socket_gid,
        // `entry` is the one caller: it routes the service and passes the token on.
        allow: Allow::CallGraph,
        default_deadline: DEFAULT_DEADLINE,
    }
}

/// `kv`.
pub struct Kv;

impl Commands for Kv {
    async fn serve(&self, f: Flags) -> anyhow::Result<()> {
        let s = settings(&f)?;
        let svc = std::sync::Arc::new(service(&s, SystemTime::now)?);
        tracing::info!(boundary = %s.boundary, "serving KvService");
        sluis_kit::serve(server(&s), svc.register(Router::new()), shutdown_signal()).await
    }

    /// Reaches every dependency and reads the `Boundary` through store@.
    async fn check(&self, f: Flags) -> Option<anyhow::Result<()>> {
        Some(check(&f).await)
    }
}

async fn check(f: &Flags) -> anyhow::Result<()> {
    let s = settings(f)?;
    let mut missing = Vec::new();
    for (name, path) in [
        ("store@", &s.sockets.store),
        ("key@", &s.sockets.key),
        ("policy", &s.sockets.policy),
        ("audit transport", &s.sockets.audit),
    ] {
        if let Err(why) = reach(path).await {
            missing.push(format!("{name}: {} unreachable ({why})", path.display()));
        }
    }
    if missing.is_empty() {
        let config = Config::new(&dial(&s.sockets.store)).map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Err(e) = config.ready().await {
            missing.push(format!("config: {}", e.code.as_str()));
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Refused(missing.join("; ")).into())
    }
}
