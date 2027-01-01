//! The `entry` executable: `serve | check | version` (cli.md, `sluis-kit::cli`).

use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::Arg;
use entry::{Config, Front, Outside, Sockets};
use sluis_kit::cli::{self, Commands, Flags, Refused, shutdown_signal};

struct Entry;

/// The instance that the flags name.
fn config(f: &Flags) -> anyhow::Result<Config> {
    let boundary = f.boundary.clone();
    if boundary.is_empty() {
        bail!("--boundary is needed");
    }
    let run_dir = PathBuf::from(
        f.matches
            .get_one::<String>("run-dir")
            .cloned()
            .unwrap_or_default(),
    );
    let (front, suffix) = match f.matches.get_one::<String>("front").map(String::as_str) {
        Some("audit") => (Front::Audit, "-audit"),
        Some("console") => (Front::Console, "-console"),
        _ => (Front::Identity, ""),
    };
    let socket = if f.socket.as_os_str().is_empty() {
        run_dir
            .join("entry")
            .join(format!("{boundary}{suffix}.sock"))
    } else {
        f.socket.clone()
    };
    let mode = f
        .matches
        .get_one::<String>("socket-mode")
        .map(|m| u32::from_str_radix(m, 8))
        .transpose()
        .context("--socket-mode: an octal mode such as 660")?
        .unwrap_or(0o660);
    let group = f
        .matches
        .get_one::<String>("socket-gid")
        .map(|g| g.parse::<u32>())
        .transpose()
        .context("--socket-gid: a numeric group id")?;
    let outside = f
        .matches
        .get_one::<String>("outside-socket-gid")
        .map(|g| g.parse::<u32>())
        .transpose()
        .context("--outside-socket-gid: a numeric group id")?
        .map(|g| Outside {
            socket_gid: Some(g),
        });
    let sockets = Sockets::under(&run_dir, &boundary);
    let bundle = f
        .matches
        .get_one::<String>("bundle")
        .filter(|b| !b.is_empty())
        .map(PathBuf::from);
    Ok(Config {
        boundary,
        front,
        socket,
        socket_mode: mode,
        socket_gid: group,
        sockets,
        bundle,
        outside,
        release: sluis_version::VERSION.to_owned(),
    })
}

impl Commands for Entry {
    async fn serve(&self, f: Flags) -> anyhow::Result<()> {
        entry::serve(config(&f)?, shutdown_signal()).await
    }

    /// The console front alone: the health of the other two is the forwarder's probe through the identity front.
    async fn check(&self, f: Flags) -> Option<anyhow::Result<()>> {
        let cfg = match config(&f) {
            Ok(cfg) => cfg,
            Err(e) => return Some(Err(e)),
        };
        if cfg.front != Front::Console {
            return None;
        }
        Some(
            entry::check_console(&cfg)
                .await
                .map_err(|why| Refused(why).into()),
        )
    }
}

fn main() {
    cli::main("entry", Entry, |c| {
        c.arg(
            Arg::new("run-dir")
                .long("run-dir")
                .value_name("DIR")
                .default_value("/run/sluis")
                .global(true)
                .help("The directory of the sockets of the actors"),
        )
        .arg(
            Arg::new("front")
                .long("front")
                .value_parser(["identity", "audit", "console"])
                .default_value("identity")
                .global(true)
                .help("The route set: identity, audit (the audit front of ADR 0028), or console (the console's host, ADR 0111)"),
        )
        .arg(
            Arg::new("bundle")
                .long("bundle")
                .value_name("DIR")
                .global(true)
                .help("The files of the console's pages; needed by the front console, and refused by the others"),
        )
        .arg(
            Arg::new("socket-mode")
                .long("socket-mode")
                .value_name("OCTAL")
                .global(true)
                .help("The mode of the listening socket (default 660)"),
        )
        .arg(
            Arg::new("socket-gid")
                .long("socket-gid")
                .value_name("GID")
                .global(true)
                .help("The group of the listening socket, the forwarder's (not 0)"),
        )
        .arg(
            Arg::new("outside-socket-gid")
                .long("outside-socket-gid")
                .value_name("GID")
                .global(true)
                .help("The group of <boundary>-outside.sock, the edge connector's (not 0). The identity front makes that socket when the Boundary declares edge: cloudflare"),
        )
    })
}
