//! The host of the `fs` blob driver of the writer.
//!
//! The driver is atoom's (github.com/truvity/atoom, `blob/fs`, pinned by release: `third_party/atoom/README.md`): the blob port over a local
//! directory. This file is what is sluis's: the socket with the peer credentials of its caller, the owner check (only `writer` may open it),
//! the command line (`serve`, `check`, `version`) and `--socket-gid`.
//!
//! ```text
//! driver-writer-fs serve       --socket PATH --root DIR [--socket-gid GID]
//! driver-writer-fs check       --root DIR
//! driver-writer-fs version
//! ```

use std::path::PathBuf;
use std::time::Duration;

use anyhow::bail;
use atoom_blob_fs::Fs;
use atoom_blob_fs::service::Service;
use clap::Arg;
use sluis_kit::cli::{Commands, Flags, Refused, shutdown_signal};
use sluis_kit::{Allow, ServerConfig};

/// The registry name of this driver's user and the actor that owns it (PLAN.md "Socket layout").
const NAME: &str = "driver-writer-fs";
const OWNER: &str = "writer";

/// The pointers of the writer's log layout, the only objects `put` may overwrite: the checkpoint of a log and the writer's own state.
/// Since atoom 0.9.0 the host declares them (atoom's record 0025); every other object is written once.
const POINTERS: [&str; 2] = ["checkpoint", "writer-state"];

/// Opens the blob directory with the writer's pointers declared.
fn open(root: &std::path::Path) -> anyhow::Result<Fs> {
    Ok(Fs::open(root)?.with_pointers(POINTERS)?)
}

struct Fsd;

fn root(f: &Flags) -> anyhow::Result<PathBuf> {
    match f.matches.get_one::<String>("root") {
        Some(r) if !r.is_empty() => Ok(PathBuf::from(r)),
        _ => bail!("--root is required"),
    }
}

/// The group of the socket (`--socket-gid`), if given. The socket is then 0660 for that group, so that the
/// owner, who joins it, can connect; without it the socket is 0600 for the driver's user alone. The peer
/// check (`OwnerOnly`) still decides who may call.
fn socket_gid(f: &Flags) -> anyhow::Result<Option<u32>> {
    match f.matches.get_one::<String>("socket-gid") {
        None => Ok(None),
        Some(g) => match g.parse::<u32>() {
            Ok(g) if g != 0 => Ok(Some(g)),
            _ => bail!("--socket-gid must be a group number other than 0"),
        },
    }
}

impl Commands for Fsd {
    async fn serve(&self, f: Flags) -> anyhow::Result<()> {
        if f.socket.as_os_str().is_empty() {
            bail!("--socket is required");
        }
        // The root is checked before the socket exists: no socket, no service.
        let fs = open(&root(&f)?)?;
        let gid = socket_gid(&f)?;
        // A crash can leave temporary files; serve is the one command that may remove them. A file written within the last hour
        // stays until a later start, because it may be a live write of another driver on the same root (atoom 0.21.0).
        let swept = fs.sweep()?;
        tracing::info!(swept, "temporary files of an earlier run removed");
        let cfg = ServerConfig {
            actor: NAME,
            boundary: f.boundary,
            socket: f.socket,
            mode: gid.map_or(0o600, |_| 0o660),
            socket_gid: gid,
            allow: Allow::OwnerOnly(OWNER),
            default_deadline: Duration::from_secs(30),
        };
        let router = Service(fs).router();
        sluis_kit::serve(cfg, router, shutdown_signal()).await
    }

    async fn check(&self, f: Flags) -> Option<anyhow::Result<()>> {
        let r = root(&f).and_then(|r| open(&r));
        Some(r.map(|_| ()).map_err(|e| Refused(format!("{e:#}")).into()))
    }
}

fn main() {
    sluis_kit::cli::main(NAME, Fsd, |c| {
        c.arg(
            Arg::new("root")
                .long("root")
                .value_name("DIR")
                .global(true)
                .help("The blob directory"),
        )
        .arg(
            Arg::new("socket-gid")
                .long("socket-gid")
                .value_name("GID")
                .global(true)
                .help("Open the socket (mode 0660) to this group; the default is 0600"),
        )
    });
}
