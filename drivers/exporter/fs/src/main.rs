//! The host of the `fs` blob driver of exporter@'s jobs: the backup, and the copy of the audit log (ADR 0082).
//!
//! The drivers are atoom's (github.com/opwerm/atoom, `blob/fs` and `blob/fsreadonly`, pinned by release:
//! `third_party/atoom/README.md`): the blob port over a local directory. This file is what is sluis's: the socket with the peer
//! credentials of its caller, the owner check (only exporter@ may open it), the command line (`serve`, `check`, `version`),
//! `--socket-gid` and `--read-only`. No pointer is declared, so every object is written once: a `put` is refused, and the port has no
//! delete. It reads a request of at most [`sluis_kit::BACKUP_MESSAGE_MAX`], more than the socket's 4 MiB, because a create holds a
//! whole archive.
//!
//! ```text
//! driver-exporter-fs serve       --socket PATH --root DIR [--socket-gid GID] [--read-only]
//! driver-exporter-fs check       --root DIR [--read-only]
//! driver-exporter-fs version
//! ```
//!
//! One user runs up to three processes of it, each with its own socket: `blob.sock` writes the backups, `log-copy.sock` writes the
//! copy of the audit log to a directory of its own, and `log-source.sock` (`--read-only`) reads the audit log itself. With
//! `--read-only` the directory is the one `driver-writer-fs` keeps: the uid that must own it is that driver's uid in this process's
//! own uid block (REQ-ISO-072), only `Get` and `List` are served, and nothing is swept.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use atoom_blob_fs::Fs;
use atoom_blob_fs::service::Service;
use atoom_blob_fsreadonly::ReadOnly;
use clap::{Arg, ArgAction};
use sluis_kit::cli::{Commands, Flags, Refused, shutdown_signal};
use sluis_kit::{Allow, ServerConfig};

/// The registry name of this driver's user.
const NAME: &str = "driver-exporter-fs";
/// The registry name of its one caller.
const OWNER: &str = "exporter";
/// The registry name of the writer's driver, whose directory `--read-only` reads.
const WRITER_DRIVER: &str = "driver-writer-fs";

struct Fsd;

fn root(f: &Flags) -> anyhow::Result<PathBuf> {
    match f.matches.get_one::<String>("root") {
        Some(r) if !r.is_empty() => Ok(PathBuf::from(r)),
        _ => bail!("--root is required"),
    }
}

/// Opens the directory of the writer's driver for reading: it must belong to that driver, in the uid block this process runs in.
fn open_source(root: &Path) -> anyhow::Result<atoom_blob_fsdir::Fs> {
    let me = rustix::process::geteuid().as_raw();
    let (name, block) = sluis_registry::name_for_uid(me)
        .with_context(|| format!("own uid {me} is not a uid of the registry"))?;
    if name != NAME {
        bail!("own uid {me} is {name}, not {NAME}");
    }
    let owner = sluis_registry::uid(WRITER_DRIVER, block)
        .with_context(|| format!("{WRITER_DRIVER} has no uid in block {block}"))?;
    atoom_blob_fsdir::Fs::open_read_only(root, owner)
}

/// The group of the socket (`--socket-gid`), if given. The socket is then 0660 for that group, so that the owner, who joins it, can
/// connect; without it the socket is 0600 for the driver's user alone. The peer check (`OwnerOnly`) still decides who may call.
fn socket_gid(f: &Flags) -> anyhow::Result<Option<u32>> {
    match f.matches.get_one::<String>("socket-gid") {
        None => Ok(None),
        Some(g) => match g.parse::<u32>() {
            Ok(g) if g != 0 => Ok(Some(g)),
            _ => bail!("--socket-gid must be a group number other than 0"),
        },
    }
}

fn server(f: Flags) -> anyhow::Result<ServerConfig> {
    if f.socket.as_os_str().is_empty() {
        bail!("--socket is required");
    }
    let gid = socket_gid(&f)?;
    Ok(ServerConfig {
        actor: NAME,
        boundary: f.boundary,
        socket: f.socket,
        mode: gid.map_or(0o600, |_| 0o660),
        socket_gid: gid,
        allow: Allow::OwnerOnly(OWNER),
        default_deadline: Duration::from_secs(30),
    })
}

impl Commands for Fsd {
    async fn serve(&self, f: Flags) -> anyhow::Result<()> {
        // The root is checked before the socket exists: no socket, no service.
        let root = root(&f)?;
        let router = if f.matches.get_flag("read-only") {
            ReadOnly(open_source(&root)?).router()
        } else {
            let fs = Fs::open(&root)?;
            // A crash can leave temporary files; serve is the one command that may remove them. A file written within the last
            // hour stays until a later start, because it may be a live write of another driver on the same root (atoom 0.21.0).
            let swept = fs.sweep()?;
            tracing::info!(swept, "temporary files of an earlier run removed");
            Service(fs).router()
        };
        // A create is one message that holds the whole archive: this socket, and no other, reads a larger one.
        sluis_kit::serve_reading(
            server(f)?,
            sluis_kit::BACKUP_MESSAGE_MAX,
            router,
            shutdown_signal(),
        )
        .await
    }

    async fn check(&self, f: Flags) -> Option<anyhow::Result<()>> {
        let r = root(&f).and_then(|r| {
            if f.matches.get_flag("read-only") {
                open_source(&r).map(drop)
            } else {
                Fs::open(&r).map(drop)
            }
        });
        Some(r.map_err(|e| Refused(format!("{e:#}")).into()))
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
        .arg(
            Arg::new("read-only")
                .long("read-only")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Serve reads only, of the directory of driver-writer-fs"),
        )
    });
}
