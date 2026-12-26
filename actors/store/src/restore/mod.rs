//! The restore of a backup archive into an empty target (ADR 0089): `store restore plan` and `store restore apply`, each
//! run once with store@ stopped, and `store restore prepare`, run before them on the operator's machine.
//!
//! - [`prepare`](mod@prepare) does what needs a key of the operator and gives the document of [`input`].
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
pub mod input;
mod locked;
pub mod plan;
pub mod prepare;
pub mod prepared;
pub mod rollforward;
pub mod rules;
pub mod source;
pub mod target;
mod terminal;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::Context as _;
use atoom_blocks_state::Binding;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command};
use sluis_kit::cli::{Flags, Refused, Usage};
use sluis_kit::dial;
use sluis_log::note::LogKey;
use sluis_store::revocation::thumbprint_label;

use crate::bootstrap::Bootstrap;

/// The subcommand `restore` of the store binary.
#[must_use]
pub fn command() -> Command {
    let value = |name: &'static str, value: &'static str| {
        Arg::new(name).long(name).value_name(value).required(true)
    };
    let flags = |c: Command| {
        c.arg(no_positional())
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
            .arg(
                value("expect-sha384", "HEX").help(
                    "The SHA-384 of the archive, from the audit fact of the backup that made it",
                ),
            )
    };
    // `plan` and `apply` take one of the two: whether the log was read is not taken for the operator.
    let chosen = |c: Command| {
        c.arg(
            Arg::new("prepared")
                .long("prepared")
                .value_name("FILE")
                .requires("expect-prepared-sha384")
                .help("The document of `store restore prepare`"),
        )
        .arg(
            Arg::new("expect-prepared-sha384")
                .long("expect-prepared-sha384")
                .value_name("HEX")
                .requires("prepared")
                .help("The SHA-384 of the document, as `prepare` printed it"),
        )
        .arg(
            Arg::new("without-log")
                .long("without-log")
                .action(ArgAction::SetTrue)
                .help("Read no audit log: nothing that was withdrawn after the backup is withheld"),
        )
        .group(
            ArgGroup::new("log")
                .args(["prepared", "without-log"])
                .required(true),
        )
        .arg(
            Arg::new("without-recipient")
                .long("without-recipient")
                .value_name("LABEL")
                .action(ArgAction::Append)
                // A thumbprint may begin with `-`. So a forgotten value takes the next flag, which the form check refuses.
                .allow_hyphen_values(true)
                .value_parser(recipient)
                .help("Leave out the data key wraps of a stolen node: its recipient label or thumbprint"),
        )
    };
    Command::new("restore")
        .about("Restore a backup archive into an empty target; run with store@ stopped")
        .subcommand(
            flags(prepare_flags(Command::new("prepare").about(
                "On the operator's machine: wrap the data keys for a new node into a document for plan and apply",
            )))
            .mut_arg("identity", |a| {
                a.help(
                    "The private key of a recipient of the archive, P-384 in PKCS#8: unlocked DER, or locked with a \
                     passphrase, which is asked on the terminal",
                )
            }),
        )
        .subcommand_required(true)
        .subcommand(chosen(flags(Command::new("plan").about(
            "Check an archive against the target and print what a restore would write; writes nothing",
        ))))
        .subcommand(
            chosen(flags(Command::new("apply").about(
                "Write the archive into the empty target under the digest of its plan, and open the store",
            )))
            .arg(value("plan-digest", "HEX").help("The plan digest that `store restore plan` printed")),
        )
}

/// No command of `restore` takes an argument without a flag. This one is declared to refuse it, because clap reads the
/// value of the flag before it first: a flag whose value was forgotten is then the one that the error names.
fn no_positional() -> Arg {
    Arg::new("argument")
        .hide(true)
        .action(ArgAction::Append)
        .value_parser(|_: &str| Err::<String, _>("no argument is taken without a flag"))
}

/// The flags of `prepare` beside those of the archive.
fn prepare_flags(c: Command) -> Command {
    let value =
        |name: &'static str, value: &'static str| Arg::new(name).long(name).value_name(value);
    let together = ["for-archive", "for-node", "for-node-thumbprint"];
    let mut c = c
        .arg(
            value("out", "FILE")
                .required(true)
                .help("The document that is written, a new file"),
        )
        .arg(
            value("log", "DIR")
                .action(ArgAction::Append)
                .requires("log-key")
                .help("A copy of one audit log, in a folder named by the log's id"),
        )
        .arg(
            value("log-key", "FILE")
                .action(ArgAction::Append)
                .requires("log")
                .help("The verifier key of a log, as `sluis audit verify --key` takes it"),
        )
        .arg(
            Arg::new("without-log")
                .long("without-log")
                .action(ArgAction::SetTrue)
                .help("Read no audit log: nothing that was withdrawn after the backup is withheld"),
        )
        .group(
            ArgGroup::new("log-choice")
                .args(["log", "without-log"])
                .required(true),
        );
    for (name, hint, help) in [
        (
            "for-archive",
            "PUB",
            "The public key made on the board to open the archive with",
        ),
        (
            "for-node",
            "PUB",
            "The wrapping public key of the new node, as `key check` prints it",
        ),
        (
            "for-node-thumbprint",
            "T",
            "The thumbprint of that key, typed from the board's console",
        ),
    ] {
        let mut arg = value(name, hint)
            .requires_all(together.into_iter().filter(|o| *o != name))
            .help(help);
        if name == "for-node-thumbprint" {
            arg = arg.allow_hyphen_values(true).value_parser(thumbprint);
        }
        c = c.arg(arg);
    }
    c
}

/// The value of `--for-node-thumbprint`: an RFC 7638 thumbprint, as it was typed.
fn thumbprint(of: &str) -> Result<String, &'static str> {
    thumbprint_label(of)
        .map(|_| of.to_owned())
        .ok_or("not a thumbprint: 43 characters of base64url")
}

/// The value of `--without-recipient`: the recipient's label.
fn recipient(of: &str) -> Result<String, &'static str> {
    plan::recipient_label(of).ok_or("neither a recipient label nor a thumbprint")
}

/// Whether the command is `restore prepare`, which reads no bootstrap file.
#[must_use]
pub fn is_prepare(f: &Flags) -> bool {
    f.matches
        .subcommand_matches("restore")
        .is_some_and(|m| m.subcommand_name() == Some("prepare"))
}

/// Runs `store restore prepare`: offline, over files of the operator's machine.
///
/// # Errors
///
/// As [`prepare::prepare`] and [`input::Input::write_new`], and [`Refused`] for another thumbprint than given.
pub fn run_prepare(f: &Flags) -> anyhow::Result<()> {
    let args = f
        .matches
        .subcommand_matches("restore")
        .and_then(|m| m.subcommand_matches("prepare"))
        .ok_or_else(|| Usage("restore: a command is needed".into()))?;
    let flag = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let path = |name: &str| flag(name).map(PathBuf::from);
    if f.boundary.is_empty() {
        return Err(Usage("--boundary NAME is required".into()).into());
    }
    let expect = digest(args, "expect-sha384")?;
    let rewrap = match (path("for-node"), path("for-archive")) {
        (Some(node), Some(archive)) => {
            let node = prepare::read_public_key("for-node", &node)?;
            if Some(node.thumbprint()) != flag("for-node-thumbprint") {
                return Err(Refused(
                    "--for-node holds a key with another thumbprint than --for-node-thumbprint gives"
                        .into(),
                )
                .into());
            }
            Some(prepare::Rewrap {
                node,
                archive: prepare::read_public_key("for-archive", &archive)?,
            })
        }
        _ => None,
    };
    let identity = source::KeyFile::unlock(
        &path("identity").context("--identity")?,
        terminal::ask_passphrase,
    )?;
    let folder = source::Folder::new(path("from").context("--from")?);
    let logs = logs(args)?;
    let prepare::Made { input, findings } = prepare::prepare(&prepare::Request {
        boundary: &f.boundary,
        source: &folder,
        archive: flag("archive"),
        identity: &identity,
        expect_sha384: expect,
        rewrap,
        log: logs.as_ref(),
        release: sluis_version::VERSION,
    })?;
    let sha384 = input.write_new(&path("out").context("--out")?)?;
    let added = input.added_by_kind();
    let mut out = std::io::stdout().lock();
    if f.json {
        let json = serde_json::json!({
            "prepared_sha384": sha384, "without_log": input.without_log,
            "node_thumbprint": input.node_thumbprint, "identity_thumbprint": input.identity_thumbprint,
            "added": added, "withheld": input.withhold.len(),
            "log": findings.as_ref().map(rollforward::Findings::to_json),
        });
        writeln!(out, "{json}")?;
    } else {
        writeln!(out, "prepared document written, sha384 {sha384}")?;
        match &input.node_thumbprint {
            Some(t) => writeln!(
                out,
                "data keys wrapped for the node {t}: {}",
                plan::by_kind(&added)
            )?,
            None => writeln!(out, "no data key was wrapped anew")?,
        }
        match &findings {
            Some(findings) => write!(out, "{}", findings.to_text())?,
            None => writeln!(
                out,
                "without the audit log: what was withdrawn after the backup comes back"
            )?,
        }
    }
    Ok(())
}

/// The copies of the audit log of `prepare` and their keys; `None` with `--without-log`.
fn logs(args: &ArgMatches) -> anyhow::Result<Option<rollforward::Logs>> {
    let all = |name: &str| args.get_many::<String>(name).into_iter().flatten();
    let dirs: Vec<PathBuf> = all("log").map(PathBuf::from).collect();
    if dirs.is_empty() {
        return Ok(None);
    }
    let keys = all("log-key")
        .map(|file| {
            let text = std::fs::read_to_string(file)
                .map_err(|e| Usage(format!("--log-key: the file cannot be read ({})", e.kind())))?;
            LogKey::parse(&text)
                .map_err(|e| Usage(format!("--log-key: not a verifier key ({e})")).into())
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(Some(rollforward::Logs { dirs, keys }))
}

/// The most recipients that a restore leaves out: what the audit fact of one holds.
const WITHOUT_MAX: usize = 16;

/// The recipient labels of `--without-recipient`.
fn without_recipients(args: &ArgMatches) -> anyhow::Result<BTreeSet<String>> {
    let without = args
        .get_many::<String>("without-recipient")
        .into_iter()
        .flatten()
        .cloned()
        .collect::<BTreeSet<_>>();
    if without.len() > WITHOUT_MAX {
        return Err(Usage(format!(
            "--without-recipient: at most {WITHOUT_MAX} recipients"
        ))
        .into());
    }
    Ok(without)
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
    let prepared = match flag("prepared") {
        Some(file) => {
            let sha384 = digest(args, "expect-prepared-sha384")?.to_owned();
            let input = input::Input::read(&PathBuf::from(file), &sha384)?;
            Some(prepared::Prepared { input, sha384 })
        }
        None => None,
    };

    let without = without_recipients(args)?;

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
        prepared: prepared.as_ref(),
        without: &without,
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
