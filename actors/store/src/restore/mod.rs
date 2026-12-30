//! The restore of a backup archive into an empty target (ADR 0089): `store restore plan` and `store restore apply`, each
//! run once with store@ stopped, and `store restore prepare`, run before them on the operator's machine. `store restore
//! pair` makes the pair that one restore opens its archive with.
//!
//! - [`prepare`](mod@prepare) does what needs a key of the operator and gives the document of [`input`].
//! - [`source`] is where the archive comes from and the key that opens it: a pair in the file of `pairfile`. `prepare` alone
//!   also opens a pair that is locked with a passphrase, in the file that ritueel makes (the crate `sluis-recovery`, ADR
//!   0102).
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
mod pairfile;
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
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::Context as _;
use atoom_blocks_state::Binding;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command};
use sluis_backup::pair::is_label;
use sluis_kit::cli::{Flags, Refused, Usage};
use sluis_kit::dial;
use sluis_log::note::LogKey;

use crate::bootstrap::Bootstrap;
use crate::config::rules::is_thumbprint;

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
                "The private pair of a recipient of the archive, in the pair file of `store restore pair`; made for this \
                 restore, never the recovery key",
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
                .value_parser(label)
                .help(
                    "Leave out the data key wraps for and by a stolen node: the label of its pair",
                ),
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
                    "The private pair of a recipient of the archive, in an unlocked pair file or in ritueel's \
                     recovery-software.age; a passphrase is asked on the terminal",
                )
            }),
        )
        .subcommand(
            Command::new("pair")
                .about(
                    "Make a pair of an ML-KEM-1024 and a P-384 key for one restore, whose public half --for-archive \
                     takes; delete it afterwards, and never use it as a recovery key",
                )
                .arg(no_positional())
                .arg(value("out", "FILE").help(
                    "The private pair, a new file that is not locked: for one restore, delete it afterwards; not for a \
                     recovery key",
                )),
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
            value("key-plan", "FILE").required(true).help(
                "The KeyPlan document that was in force when the archive was made, from the history of the configuration and \
                 never from beside the archive: only wraps that its nodes made are opened",
            ),
        )
        .arg(
            value("without-key", "TENANT/PURPOSE/GENERATION")
                .action(ArgAction::Append)
                // The tenant of a key of the boundary is `-`.
                .allow_hyphen_values(true)
                .value_parser(data_key)
                .help(
                    "Leave out a data key that no wrap opens, as a refusal of `prepare` names it. \
                     What is sealed under it stays closed",
                ),
        )
        .arg(value("without-keys-from", "FILE").help(
            "Leave out the data keys that the file names, one in a line, as --closed-keys writes them",
        ))
        .arg(value("closed-keys", "FILE").help(
            "Write the names of all data keys that no wrap opens to this new file when there are any: the refusal names the first few. \
             Without --for-node these are the keys that no node of --key-plan has a wrap of",
        ))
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
            "The public pair made on the board to open the archive with, as `store restore pair` prints it",
        ),
        (
            "for-node",
            "PUB",
            "The public pair of the new node, as `key check` prints it",
        ),
        (
            "for-node-thumbprint",
            "LABEL",
            "The label of that pair, typed from the board's console",
        ),
    ] {
        let mut arg = value(name, hint)
            .requires_all(together.into_iter().filter(|o| *o != name))
            .help(help);
        if name == "for-node-thumbprint" {
            // A thumbprint may begin with `-`, and is refused by name.
            arg = arg.allow_hyphen_values(true).value_parser(label);
        }
        c = c.arg(arg);
    }
    c
}

/// The value of `--for-node-thumbprint` and `--without-recipient`: the label of a pair. The thumbprint of a P-384 key, which an
/// older release took, is refused by name.
fn label(of: &str) -> Result<String, &'static str> {
    if is_label(of) {
        return Ok(of.to_owned());
    }
    Err(if is_thumbprint(of) {
        "the thumbprint of a P-384 key alone, which this release does not take: give the label of a pair"
    } else {
        "not the label of a pair: 52 characters of base32"
    })
}

/// The value of `--without-key`.
fn data_key(of: &str) -> Result<String, &'static str> {
    if prepare::is_data_key(of) {
        return Ok(of.to_owned());
    }
    Err(
        "not a data key: TENANT/PURPOSE/GENERATION, or -/PURPOSE/OWNER/GENERATION for one of a KV store or a program",
    )
}

/// Runs `restore prepare` or `restore pair`, which read no bootstrap file and dial nothing; None for another command.
pub fn run_offline(f: &Flags) -> Option<anyhow::Result<()>> {
    match f.matches.subcommand_matches("restore")?.subcommand()? {
        ("prepare", args) => Some(run_prepare(f, args)),
        ("pair", args) => Some(run_pair(f, args)),
        _ => None,
    }
}

/// `store restore pair`: a pair for one restore, its private halves in a new file and its public half printed, as
/// `key check` prints the pair of a node.
fn run_pair(f: &Flags, args: &ArgMatches) -> anyhow::Result<()> {
    let out = args.get_one::<String>("out").context("--out")?;
    let (content, pair) = pairfile::make()?;
    input::write_new("out", &PathBuf::from(out), &content)?;
    let public = URL_SAFE_NO_PAD.encode(pair.key.public().as_bytes());
    let label = pair.recipient.label();
    let mut out = std::io::stdout().lock();
    if f.json {
        let json = serde_json::json!({"pair_public_key": public, "pair_label": label});
        writeln!(out, "{json}")?;
    } else {
        writeln!(out, "pair public key: {public}\npair label: {label}")?;
        writeln!(
            out,
            "the file is not locked: it is for one restore, so delete it afterwards; it is not for a recovery key"
        )?;
    }
    Ok(())
}

/// Reads the public pairs of the new node, and compares the label of its pair with the one that was typed.
fn new_node(node: &Path, archive: &Path, typed: Option<&str>) -> anyhow::Result<prepare::Rewrap> {
    let node = prepare::read_public_pair("for-node", node)?;
    if Some(node.label()) != typed {
        return Err(Refused(
            "--for-node holds a pair with another label than --for-node-thumbprint gives".into(),
        )
        .into());
    }
    let archive = prepare::read_public_pair("for-archive", archive)?;
    Ok(prepare::Rewrap { node, archive })
}

/// `store restore prepare`: offline, over files of the operator's machine. Its errors are those of [`prepare::prepare`] and
/// [`input::Input::write_new`], and [`Refused`] for another label than given and for a P-384 key alone.
fn run_prepare(f: &Flags, args: &ArgMatches) -> anyhow::Result<()> {
    let flag = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let path = |name: &str| flag(name).map(PathBuf::from);
    if f.boundary.is_empty() {
        return Err(Usage("--boundary NAME is required".into()).into());
    }
    let expect = digest(args, "expect-sha384")?;
    let rewrap = match (path("for-node"), path("for-archive")) {
        (Some(node), Some(archive)) => {
            Some(new_node(&node, &archive, flag("for-node-thumbprint"))?)
        }
        _ => None,
    };
    // Before a passphrase is asked for.
    let makers = prepare::read_makers(&path("key-plan").context("--key-plan")?)?;
    let identity = source::KeyFile::unlock(
        &path("identity").context("--identity")?,
        terminal::ask_passphrase,
    )?;
    // Before the archive is read, so that a person can compare them. Not on standard output, which `--output json` owns.
    let mut said = std::io::stderr();
    writeln!(
        said,
        "--identity is the pair with the label {}",
        identity.label()
    )?;
    for maker in &makers {
        writeln!(
            said,
            "--key-plan lists the node with the label {}",
            maker.label()
        )?;
    }
    let folder = source::Folder::new(path("from").context("--from")?);
    let logs = logs(args)?;
    let mut without_keys: BTreeSet<String> = args
        .get_many::<String>("without-key")
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    if let Some(file) = path("without-keys-from") {
        without_keys.extend(prepare::read_names(&file)?);
    }
    let closed_keys = path("closed-keys");
    let request = prepare::Request {
        boundary: &f.boundary,
        source: &folder,
        archive: flag("archive"),
        identity: &identity,
        makers: &makers,
        expect_sha384: expect,
        rewrap,
        without_keys: &without_keys,
        closed_keys: closed_keys.as_deref(),
        log: logs.as_ref(),
        release: sluis_version::VERSION,
    };
    let prepare::Made {
        input,
        findings,
        older_wraps_left_out,
        wraps_passed_over,
        withdrawn,
    } = prepare::prepare(&request)?;
    let sha384 = input.write_new(&path("out").context("--out")?)?;
    let added = input.added_by_kind();
    let mut out = std::io::stdout().lock();
    if f.json {
        let json = serde_json::json!({
            "prepared_sha384": sha384, "without_log": input.without_log,
            "node_thumbprint": input.node_thumbprint, "identity_thumbprint": input.identity_thumbprint,
            "added": added, "withheld": input.withhold.len(),
            "older_wraps_left_out": older_wraps_left_out,
            "wraps_passed_over": wraps_passed_over,
            "keys_left_out": input.without_keys,
            "withdrawn_with_wraps": withdrawn
                .iter()
                .map(|w| serde_json::json!({ "recipient": w.label, "wraps": w.wraps, "by_log": w.by_log }))
                .collect::<Vec<_>>(),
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
        if older_wraps_left_out > 0 {
            writeln!(
                out,
                "older data key wraps in the archive: {older_wraps_left_out}; a restore leaves them out"
            )?;
        }
        if wraps_passed_over > 0 {
            writeln!(
                out,
                "data key wraps for --identity that were passed over: {wraps_passed_over}; no node of --key-plan made them, they do \
                 not open or they hold another key, and another wrap of the same key was opened: find out where they came from"
            )?;
        }
        if !input.without_keys.is_empty() {
            writeln!(
                out,
                "data keys left out because the operator named them: {}; what is sealed under them stays closed",
                input.without_keys.len()
            )?;
        }
        match &findings {
            Some(findings) => write!(out, "{}", findings.to_text())?,
            None => writeln!(
                out,
                "without the audit log: what was withdrawn after the backup comes back: revoked keys and nodes, deleted secrets and removed passkeys"
            )?,
        }
        write!(out, "{}", prepare::withdrawn_text(&withdrawn))?;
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
