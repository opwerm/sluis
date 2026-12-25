//! The host of the `credential` driver of store@ (the secret source).
//!
//! The driver is atoom's (github.com/opwerm/atoom, `source/credential`, pinned by release: `third_party/atoom/README.md`): the source contract over
//! systemd credentials. This file is what is sluis's: the socket with the peer credentials of its caller, the owner check of the registry (only
//! store@ may open it), the command line (`serve`, `check`, `version`) and `--socket-gid`.
//!
//! ```text
//! credential serve       --socket PATH [--dir DIR] [--socket-gid GID]   # DIR defaults to $CREDENTIALS_DIRECTORY
//! credential check       [--dir DIR]                                    # opens DIR and reads every credential in it, printing no value
//! credential version
//! ```

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use atoom_source_credential::Dir;
use atoom_source_credential::service::Service;
use clap::Arg;
use sluis_kit::cli::{self, Commands, Flags, Refused, shutdown_signal};
use sluis_kit::{Allow, ServerConfig};

/// The registry name of this driver's user (docs/architecture/actors.yaml, drivers).
const DRIVER: &str = "driver-store-credential";

struct Credential;

/// The flag, else `$CREDENTIALS_DIRECTORY` (set by systemd for a unit with `LoadCredential=`).
fn dir(f: &Flags) -> anyhow::Result<PathBuf> {
    if let Some(d) = f.matches.get_one::<String>("dir").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    match std::env::var_os("CREDENTIALS_DIRECTORY") {
        Some(d) if !d.is_empty() => Ok(PathBuf::from(d)),
        _ => bail!("--dir is required when CREDENTIALS_DIRECTORY is not set"),
    }
}

/// The group of the socket (`--socket-gid`), if given. The socket is then 0660 for that group, so that
/// the owner, who joins it, can connect; without it the socket is 0600 for the driver's user alone.
/// The peer check (`OwnerOnly`) still decides who may call.
fn socket_gid(f: &Flags) -> anyhow::Result<Option<u32>> {
    match f.matches.get_one::<String>("socket-gid") {
        None => Ok(None),
        Some(g) => match g.parse::<u32>() {
            Ok(g) if g != 0 => Ok(Some(g)),
            _ => bail!("--socket-gid must be a group number other than 0"),
        },
    }
}

impl Commands for Credential {
    async fn serve(&self, f: Flags) -> anyhow::Result<()> {
        if f.socket.as_os_str().is_empty() {
            bail!("--socket is required");
        }
        // The directory is checked before the socket exists: no directory, no service.
        let dir = Dir::open(&dir(&f)?)?;
        let gid = socket_gid(&f)?;
        // Only store@ may open this socket (0005 "Drivers"): the owner is the registry's.
        let owner = sluis_registry::driver_owner(DRIVER)
            .with_context(|| format!("{DRIVER} is not a driver of the registry"))?;
        let cfg = ServerConfig {
            actor: DRIVER,
            boundary: f.boundary,
            socket: f.socket,
            mode: gid.map_or(0o600, |_| 0o660),
            socket_gid: gid,
            allow: Allow::OwnerOnly(owner),
            default_deadline: Duration::from_secs(30),
        };
        let router = Service(dir).router();
        sluis_kit::serve(cfg, router, shutdown_signal()).await
    }

    async fn check(&self, f: Flags) -> Option<anyhow::Result<()>> {
        // The directory is opened by the rules of serve, and every credential in it is read by the rules of a Read, so that a
        // directory systemd made in a way the driver refuses is found here and not by the first call of store@.
        let r = dir(&f).and_then(|d| Dir::open(&d)).and_then(|d| d.verify());
        Some(
            r.map(|n| println!("credentials directory ok: {n} credentials readable"))
                .map_err(|e| Refused(format!("{e:#}")).into()),
        )
    }
}

fn main() {
    cli::main("credential", Credential, |c| {
        c.arg(
            Arg::new("dir")
                .long("dir")
                .value_name("DIR")
                .global(true)
                .help("The credentials directory; default $CREDENTIALS_DIRECTORY"),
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
