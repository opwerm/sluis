//! The restore of a backup archive into an empty target (ADR 0089): `store restore plan` and `store restore apply`, each
//! run once with store@ stopped.
//!
//! - [`source`] is where the archive comes from and the key that opens it.
//! - [`target`] is what is read of the target: its config, through atoom's state block, and what its stores hold, asked of
//!   the store port itself, because a listing of the block hides items.
//! - [`plan`] checks the archive against the target and gives what a restore would write, with the plan digest.
//! - [`apply`] makes the same plan and writes only under its digest; it reads everything back before it opens the store.
//! - [`rules`] are the rules of the block while this command hosts it.
//!
//! A plan writes nothing and emits no audit fact. An apply emits `restore.started` before its first write, and then
//! `restore.completed` or `restore.failed`. Nothing either prints or records is a value, a person, a tenant name or an
//! address.

pub mod apply;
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
    let flags = |c: Command| {
        c.arg(value("from", "DIR").help("The folder that holds <boundary>/<archive>"))
            .arg(
                Arg::new("archive")
                    .long("archive")
                    .value_name("NAME")
                    .help("The file name of the archive; default the newest of the boundary"),
            )
            .arg(value("identity", "FILE").help(
                "The private key of a recipient of the archive, P-384 in PKCS#8 DER (a test key)",
            ))
            .arg(
                value("expect-sha384", "HEX").help(
                    "The SHA-384 of the archive, from the audit fact of the backup that made it",
                ),
            )
    };
    Command::new("restore")
        .about("Restore a backup archive into an empty target; run with store@ stopped")
        .subcommand_required(true)
        .subcommand(flags(Command::new("plan").about(
            "Check an archive against the target and print what a restore would write; writes nothing",
        )))
        .subcommand(
            flags(Command::new("apply").about(
                "Write the archive into the empty target under the digest of its plan, and open the store",
            ))
            .arg(value("plan-digest", "HEX").help("The plan digest that `store restore plan` printed")),
        )
}

/// A digest the operator gives: SHA-384 in lower-case hex.
fn digest<'a>(args: &'a ArgMatches, name: &str) -> anyhow::Result<&'a str> {
    let value = args
        .get_one::<String>(name)
        .map(String::as_str)
        .unwrap_or_default();
    if value.len() == 96
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(value)
    } else {
        Err(Usage(format!("--{name}: 96 lower-case hex digits are needed")).into())
    }
}

/// Runs `store restore <...>` over the bootstrap file `b`.
///
/// # Errors
///
/// [`sluis_kit::cli::Refused`] for a refusal or a finding, [`Usage`] for input it cannot act on, and any other error for a
/// driver, a source or an audit transport that did not answer.
pub async fn run(b: &Bootstrap, f: &Flags) -> anyhow::Result<()> {
    let (name, args) = f
        .matches
        .subcommand_matches("restore")
        .and_then(ArgMatches::subcommand)
        .ok_or_else(|| Usage("restore: a command is needed: plan or apply".into()))?;
    let flag = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let from = flag("from").context("--from")?;
    let expect = digest(args, "expect-sha384")?;
    let given = match name {
        "apply" => Some(digest(args, "plan-digest")?),
        _ => None,
    };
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
    let request = plan::Request {
        source: &folder,
        archive: flag("archive"),
        identity: &identity,
        expect_sha384: expect,
        release: sluis_version::VERSION,
        now: SystemTime::now(),
    };
    let (text, json) = if let Some(plan_digest) = given {
        let block = target::apply_options(
            &b.boundary,
            Binding::new(target.durable.clone()),
            Binding::new(target.temp.clone()),
            dial(&b.config_source.socket),
            dial(&b.secret_source.socket),
        )?;
        let audit = sluis_audit::Emitter::new(sluis_audit::Config {
            actor: "store".into(),
            boundary: b.boundary.clone(),
            release: sluis_version::VERSION.into(),
            transport_socket: crate::run::transport_socket(f, &b.boundary),
            // A restore names no person.
            key_socket: None,
            now: None,
        })?;
        let report = Box::pin(apply::apply(
            &target,
            &request,
            apply::Apply {
                plan_digest,
                block,
                audit: &audit,
                clock: &SystemTime::now,
            },
        ))
        .await?;
        (report.to_text(), report.to_json())
    } else {
        let plan = plan::plan(&target, &request).await?;
        (plan.to_text(), plan.to_json())
    };
    let mut out = std::io::stdout().lock();
    if f.json {
        writeln!(out, "{json}")?;
    } else {
        write!(out, "{text}")?;
    }
    Ok(())
}
