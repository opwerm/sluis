//! The command line of `console`: `serve`, `check`, `version` (cli.md "Conventions").

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use clap::{Arg, Command};
use connectrpc::Router;
use sluis_kit::cli::{Commands, Flags, Refused, shutdown_signal};
use sluis_kit::{Allow, ServerConfig, dial};
use sluis_proto::sluis::console::v2alpha1::{OperatorServiceExt, PeopleServiceExt};

use crate::config::Config;
use crate::owner::Session;
use crate::service::Service;

/// The deadline of a call that carries none (contracts.md "Every call").
const DEFAULT_DEADLINE: Duration = Duration::from_secs(30);
/// How long one attempt to reach a socket may take.
const REACH: Duration = Duration::from_secs(2);

struct Settings {
    boundary: String,
    store: PathBuf,
    session: PathBuf,
    service: PathBuf,
}

/// The flags of `console` beyond the global ones of the kit.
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
        "session-socket",
        "session's socket; <run-dir>/session/<boundary>.sock by default",
    ))
}

fn settings(f: &Flags) -> anyhow::Result<Settings> {
    if f.boundary.is_empty() {
        bail!("--boundary is required");
    }
    let one = |name: &str| f.matches.get_one::<String>(name).filter(|s| !s.is_empty());
    let run = one("run-dir").map_or_else(|| PathBuf::from("/run/sluis"), PathBuf::from);
    let socket = format!("{}.sock", f.boundary);
    let of = |flag: &str, actor: &str| {
        one(flag).map_or_else(|| run.join(actor).join(&socket), PathBuf::from)
    };
    Ok(Settings {
        boundary: f.boundary.clone(),
        store: of("store-socket", "store"),
        session: of("session-socket", "session"),
        service: if f.socket.as_os_str().is_empty() {
            run.join("console").join(&socket)
        } else {
            f.socket.clone()
        },
    })
}

/// The services of the console on a router.
#[must_use]
pub fn router(svc: Service) -> Router {
    let svc = Arc::new(svc);
    let router = OperatorServiceExt::register(Arc::clone(&svc), Router::new());
    PeopleServiceExt::register(svc, router)
}

async fn reach(path: &Path) -> Result<(), String> {
    match tokio::time::timeout(REACH, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("{:?}", e.kind())),
        Err(_) => Err("timed out".into()),
    }
}

/// `console`.
pub struct Console;

impl Commands for Console {
    async fn serve(&self, f: Flags) -> anyhow::Result<()> {
        let s = settings(&f)?;
        let config = Config::new(&dial(&s.store)).map_err(|e| anyhow::anyhow!("{e}"))?;
        let svc = Service::new(config, Session::new(&s.session));
        tracing::info!(boundary = %s.boundary, "serving the operator API");
        sluis_kit::serve(
            ServerConfig {
                actor: "console",
                boundary: s.boundary.clone(),
                socket: s.service,
                mode: 0o660,
                socket_gid: None,
                allow: Allow::CallGraph,
                default_deadline: DEFAULT_DEADLINE,
            },
            router(svc),
            shutdown_signal(),
        )
        .await
    }

    /// Reaches every dependency and reads the declaration: what a first call would need. An installation without a console passes, since
    /// the program then has nothing to serve and says so to each caller.
    async fn check(&self, f: Flags) -> Option<anyhow::Result<()>> {
        Some(check(&f).await)
    }
}

async fn check(f: &Flags) -> anyhow::Result<()> {
    let s = settings(f)?;
    let mut missing = Vec::new();
    for (name, path) in [("store@", &s.store), ("session", &s.session)] {
        if let Err(why) = reach(path).await {
            missing.push(format!("{name}: {} unreachable ({why})", path.display()));
        }
    }
    if missing.is_empty() {
        let config = Config::new(&dial(&s.store)).map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Err(e) = config.console().await
            && e.code != connectrpc::error::ErrorCode::Unimplemented
        {
            missing.push(format!("config: {}", e.code.as_str()));
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Refused(missing.join("; ")).into())
    }
}
