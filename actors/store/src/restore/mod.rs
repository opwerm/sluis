//! The restore of a backup archive into an empty target (ADR 0089): `store restore plan`, run once with store@ stopped.
//! `apply` is not built; it is to make the same [`plan::plan`] and write only under its digest.
//!
//! - [`source`] is where the archive comes from and the key that opens it.
//! - [`target`] is what is read of the target: its config, through atoom's state block, and whether it is empty, asked of the
//!   store port itself, because a listing of the block hides items.
//! - [`plan`] checks the archive against the target and gives what a restore would write, with the plan digest.
//! - [`rules`] are the rules of the block while this command hosts it.
//!
//! A plan writes nothing: it calls no write of a driver, and the rules refuse every write of the block. It emits no audit
//! fact. Nothing it prints is a value, a person, a tenant name or an address.

pub mod plan;
pub mod rules;
pub mod source;
pub mod target;

use std::io::Write as _;
use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::Context as _;
use atoom_blocks_state::Binding;
use clap::{Arg, ArgMatches, Command};
use sluis_kit::cli::{Flags, Usage};
use sluis_kit::dial;

use crate::bootstrap::Bootstrap;

/// The subcommand `restore` of the store binary.
#[must_use]
pub fn command() -> Command {
    let value = |name: &'static str, value: &'static str| {
        Arg::new(name).long(name).value_name(value).required(true)
    };
    Command::new("restore")
        .about("Restore a backup archive into an empty target; run with store@ stopped")
        .subcommand_required(true)
        .subcommand(
            Command::new("plan")
                .about("Check an archive against the target and print what a restore would write; writes nothing")
                .arg(value("from", "DIR").help("The folder that holds <boundary>/<archive>"))
                .arg(
                    Arg::new("archive")
                        .long("archive")
                        .value_name("NAME")
                        .help("The file name of the archive; default the newest of the boundary"),
                )
                .arg(value("identity", "FILE").help(
                    "The private key of a recipient of the archive, P-384 in PKCS#8 DER (a test key)",
                ))
                .arg(value("expect-sha384", "HEX").help(
                    "The SHA-384 of the archive, from the audit fact of the backup that made it",
                )),
        )
}

/// Runs `store restore <...>` over the bootstrap file `b`.
///
/// # Errors
///
/// [`sluis_kit::cli::Refused`] for a refusal of the plan, [`Usage`] for input it cannot act on, and any other error for a
/// driver or a source that did not answer.
pub async fn run(b: &Bootstrap, f: &Flags) -> anyhow::Result<()> {
    let args: &ArgMatches = f
        .matches
        .subcommand_matches("restore")
        .and_then(|m| m.subcommand_matches("plan"))
        .ok_or_else(|| Usage("restore: a command is needed: plan".into()))?;
    let flag = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let from = flag("from").context("--from")?;
    let expect = flag("expect-sha384").context("--expect-sha384")?;
    if expect.len() != 96
        || !expect
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Usage("--expect-sha384: 96 lower-case hex digits are needed".into()).into());
    }
    let identity = source::KeyFile::read(&PathBuf::from(flag("identity").context("--identity")?))?;
    let folder = source::Folder::new(PathBuf::from(from));

    let durable = dial(&b.durable.socket);
    let temp = dial(&b.temp.socket);
    let config = target::load(
        &b.boundary,
        Binding::new(durable.clone()),
        Binding::new(temp.clone()),
        dial(&b.config_source.socket),
        dial(&b.secret_source.socket),
    )
    .await?;
    let target = target::Target {
        boundary: b.boundary.clone(),
        durable,
        temp,
        config,
    };
    let plan = plan::plan(
        &target,
        &plan::Request {
            source: &folder,
            archive: flag("archive"),
            identity: &identity,
            expect_sha384: expect,
            release: sluis_version::VERSION,
            now: SystemTime::now(),
        },
    )
    .await?;
    let mut out = std::io::stdout().lock();
    if f.json {
        writeln!(out, "{}", plan.to_json())?;
    } else {
        write!(out, "{}", plan.to_text())?;
    }
    Ok(())
}
