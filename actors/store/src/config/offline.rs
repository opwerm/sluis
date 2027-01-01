//! The offline check of a config set: what `sluis config check` runs through `store check --validate DIR`
//! (ADR 0005, "Configuration loading"; signed-config.md "The snapshot"; REQ-DATA-090).
//!
//! No configuration is signed: a document is the plain payload of its kind, trusted by its delivery path, and a signed one
//! (a JWS) is refused as not plain. It reads each document from a directory with the `file` driver's own reader, then gives
//! the directory to the state block's own offline check ([`atoom_blocks_state::config::check_dir`]; ADR 0066): one document at
//! a time, each with store@'s rules of one item ([`super::rules::KindRules`]), so that every document is reported, and then the whole set
//! with store@'s rules of a set ([`super::rules::SetRules`]), the hook the block runs at a start and at a reload. The check
//! and store@ cannot disagree, because both are the block's code with the same hooks. Nothing is in force offline, so the
//! revision of every document is 1, as at a cold start.
//!
//! The check reports every document: one line per check, with the kind and the rule, never a value.

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use atoom_blocks_state::atoom::state::v1alpha1 as st;
use atoom_blocks_state::atoom::state::v1alpha1::Declaration;
use atoom_blocks_state::config as block;
use atoom_blocks_state::hooks::{ConfigSet, Snapshot};
use sluis_proto::sluis::config::v2alpha1 as pb;
use sluis_proto::sluis::store::v2alpha1 as sv;
use sluis_registry::{Class, Kind};

use super::rules::{KindRules, SetRules};
use crate::bootstrap::Bootstrap;

/// The words the block puts before a refusal of the host's hook of a config set.
const SET_REFUSED: &str = "the host's config set check refused: ";

/// The name of the check that reports the lock mode of the audit log's blob.
pub const LOCK_MODE: &str = "lock-mode";

/// The name of the warning about a recovery key that no data key is wrapped for.
pub const RECOVERY_KEYS: &str = "recovery-keys";
/// The name of the failure of the date of a plan with one recovery key.
pub const ONE_RECOVERY_KEY: &str = "one-recovery-key";
/// The check that reports which way each confidential client authenticates.
pub const CLIENT_AUTHENTICATION: &str = "client-authentication";

/// The check that reports whose sessions each client that signs people in has.
pub const CLIENT_CLASS: &str = "client-class";
/// The check that reports the scopes of each resource that takes agents.
pub const RESOURCE_SCOPES: &str = "resource-scopes";
/// The check that reports the limits of agent sessions, in a set with an agent client.
pub const AGENT_LIMITS: &str = "agent-limits";
/// The warning of a `Boundary` for the edge: a production one that declares none, or one that declares `cloudflare` and is not
/// for development.
pub const EDGE: &str = "edge";
/// The check that reports which upstreams an agent client can sign a person in through, and warns when there is none.
pub const AGENT_LEAVERS: &str = "agent-leavers";

/// The result of one check: cli.md "JSON output", the `checks` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What was checked: `bootstrap`, `document` or `set`.
    pub name: &'static str,
    /// `ok`, `warn`, `fail` or `not-run`.
    pub result: &'static str,
    /// The kind a document check is about; empty for the bootstrap file and the set.
    pub path: String,
    /// The step and rule that failed, with the field path; empty when it passed, except for a check that reports a
    /// fact (`lock-mode`), which holds the fact. For a check that did not run, what to do to run it. Never a value of
    /// a secret.
    pub rule: String,
}

/// The JSON object of `store check --validate`: `{"checks": [...]}`, each check as cli.md "JSON output" lists it,
/// with `rule` beside a failed one.
#[must_use]
pub fn to_json(checks: &[Check]) -> serde_json::Value {
    let list: Vec<_> = checks
        .iter()
        .map(|c| {
            let mut o = serde_json::json!({"name": c.name, "result": c.result, "path": c.path});
            if !c.rule.is_empty() {
                o["rule"] = serde_json::Value::String(c.rule.clone());
            }
            o
        })
        .collect();
    serde_json::json!({ "checks": list })
}

impl Check {
    pub(crate) fn ok(name: &'static str, path: &str) -> Self {
        Self {
            name,
            result: "ok",
            path: path.to_owned(),
            rule: String::new(),
        }
    }

    /// A finding that does not fail the check: it exits 0 and is read in the output.
    pub(crate) fn warn(name: &'static str, path: &str, rule: impl Into<String>) -> Self {
        Self {
            name,
            result: "warn",
            path: path.to_owned(),
            rule: rule.into(),
        }
    }

    pub(crate) fn fail(name: &'static str, path: &str, rule: impl Into<String>) -> Self {
        Self {
            name,
            result: "fail",
            path: path.to_owned(),
            rule: rule.into(),
        }
    }

    fn not_run(name: &'static str, path: &str) -> Self {
        Self::not_run_because(name, path, "")
    }

    /// A check that did not run, with the reason a person needs to run it.
    pub(crate) fn not_run_because(name: &'static str, path: &str, why: impl Into<String>) -> Self {
        Self {
            name,
            result: "not-run",
            path: path.to_owned(),
            rule: why.into(),
        }
    }
}

/// A document of the set that passed every check: what `sluis config explain` describes.
#[derive(Clone, Debug)]
pub struct Document {
    pub kind: &'static Kind,
    /// The revision the block counts for the document: 1 for a set read once.
    pub seq: u64,
    /// The SHA-384 of the payload in lower-case hex: `sha384sum` of the reviewed file.
    pub sha384: String,
    /// The payload: the bytes of the file.
    pub payload: Vec<u8>,
}

/// The checks of the bootstrap file `b` and of the documents in `dir`, in order: a document of every config kind, in the order
/// of the registry, then the set.
#[must_use]
pub fn check_dir(dir: &Path, b: &Bootstrap) -> Vec<Check> {
    check_dir_at(dir, b, SystemTime::now())
}

/// [`check_dir`] at the time `now`: what `sluis config check` runs. Beside what store@ checks at load, it judges the date of a
/// `BackupPlan` with one recovery key against `now` (ADR 0103), which store@ never does.
#[must_use]
pub fn check_dir_at(dir: &Path, b: &Bootstrap, now: SystemTime) -> Vec<Check> {
    let (mut checks, docs) = load_dir(dir, b, true);
    if let Some(c) = one_recovery_key_date(&docs, now) {
        // Before the set, which stays the last line.
        let at = checks.len().saturating_sub(1);
        checks.insert(at, c);
    }
    checks
}

/// The checks of what store@ does at load, and with `keep` the documents of a set that passed every check, in the order of the
/// registry. That set is what store@ would load, which `sluis config explain` describes; a caller that only checks passes
/// `false` and no document is returned. No clock is read.
#[must_use]
pub fn load_dir(path: &Path, b: &Bootstrap, keep: bool) -> (Vec<Check>, Vec<Document>) {
    let mut out = Vec::new();
    let Ok(dir) = atoom_source_file::Dir::open(path) else {
        out.push(Check::fail(
            "document",
            "",
            "the directory of the documents cannot be opened as a directory",
        ));
        out.push(Check::not_run("set", ""));
        return (out, Vec::new());
    };
    let declarations = match crate::host::declarations() {
        Ok(d) => d,
        Err(why) => {
            out.push(Check::fail("document", "", why));
            out.push(Check::not_run("set", ""));
            return (out, Vec::new());
        }
    };
    let mut docs = Vec::new();
    let mut all_read = true;
    for kind in sluis_registry::kinds()
        .iter()
        .filter(|k| k.class == Class::Config)
    {
        match accept(&dir, path, kind, b, &declarations) {
            Ok(d) => {
                out.push(Check::ok("document", kind.name));
                docs.push(d);
            }
            Err(why) => {
                all_read = false;
                out.push(Check::fail("document", kind.name, why));
            }
        }
    }
    if !all_read {
        out.push(Check::not_run("set", ""));
        return (out, Vec::new());
    }
    let rules = SetRules::new(b.boundary.clone());
    match block::check_dir(&b.boundary, &declarations, path, Some(&rules)) {
        Ok(_) => {
            // Before the set, which stays the last line.
            out.extend(client_authentication(&docs));
            out.extend(client_agents(&docs));
            out.extend(agent_settings(&docs));
            out.extend(recovery_warning(&docs));
            out.extend(edge_warning(&docs));
            out.extend(lock_mode(&docs));
            out.push(Check::ok("set", ""));
            (out, if keep { docs } else { Vec::new() })
        }
        Err(e) => {
            let rule = e
                .reason
                .strip_prefix(SET_REFUSED)
                .unwrap_or(&e.reason)
                .to_owned();
            out.push(Check::fail(
                "set",
                "",
                match e.kind {
                    Some(k) => format!("{k}: {rule}"),
                    None => rule,
                },
            ));
            (out, Vec::new())
        }
    }
}

/// The one item of a singleton kind among the documents of a set that passed.
fn item<M: serde::de::DeserializeOwned>(docs: &[Document], kind: &str) -> Option<M> {
    let d = docs.iter().find(|d| d.kind.name == kind)?;
    let mut items: std::collections::BTreeMap<String, M> =
        serde_json::from_slice(&d.payload).ok()?;
    items.remove(super::rules::SINGLETON_ID)
}

/// The failure of a `one_recovery_key_until` date that has passed at `now` or is too far from it (REQ-BACKUP-100).
fn one_recovery_key_date(docs: &[Document], now: SystemTime) -> Option<Check> {
    let backup = item::<pb::BackupPlan>(docs, "BackupPlan")?;
    let why = super::rules::one_recovery_key_refusal(&backup.one_recovery_key_until, now)?;
    Some(Check::fail(
        ONE_RECOVERY_KEY,
        "BackupPlan.default.one_recovery_key_until",
        why,
    ))
}

/// The warning of a recovery key of the `BackupPlan` that the `KeyPlan` does not list in `recovery_keys`
/// ([`super::rules::unwrapped_recovery`]). The set has passed its checks, so this is one outside production.
fn recovery_warning(docs: &[Document]) -> Option<Check> {
    let keys = item::<pb::KeyPlan>(docs, "KeyPlan")?;
    let backup = item::<pb::BackupPlan>(docs, "BackupPlan")?;
    let i = super::rules::unwrapped_recovery(&keys, &backup)?;
    Some(Check::warn(
        RECOVERY_KEYS,
        &format!("BackupPlan.default.recipients[{i}].public_key"),
        super::rules::UNWRAPPED_RECOVERY,
    ))
}

/// The warnings of `Boundary.edge` (ADR 0061, REQ-SEC-025): a production boundary that declares none, and one that declares
/// `cloudflare` and is not for development, which `entry` gives no socket for the edge connector (REQ-DEPLOY-047). It reads
/// that field and no other besides the environment: a declared `forwarder` is an answer and warns of nothing.
fn edge_warning(docs: &[Document]) -> Option<Check> {
    let b = item::<pb::Boundary>(docs, "Boundary")?;
    let why = match (b.environment.as_str(), b.edge.as_str()) {
        ("production", "") => {
            "a production installation declares no edge: nothing is said of what stands between it and the internet"
        }
        (e, "cloudflare") if e != "development" => {
            "the edge connector's socket serves development installations for now (REQ-DEPLOY-047)"
        }
        _ => return None,
    };
    Some(Check::warn(EDGE, "Boundary.default.edge", why))
}

/// The lock mode of the logs' blob, as the `AuditLog` document declares it, for a set that declares one: the report of
/// REQ-AUDIT-028. The set has passed its checks, so this reports what store@ would run with. A set whose `AuditLog` has no item
/// has no audit log to report.
fn lock_mode(docs: &[Document]) -> Option<Check> {
    let d = docs.iter().find(|d| d.kind.name == "AuditLog")?;
    let v: serde_json::Value = serde_json::from_slice(&d.payload).ok()?;
    let mode = v
        .get(super::rules::SINGLETON_ID)?
        .get("lock_mode")?
        .as_str()?;
    let mut c = Check::ok(LOCK_MODE, "AuditLog.default.lock_mode");
    c.rule = mode.to_owned();
    Some(c)
}

/// How each client of the set that authenticates does so, a line each: `private_key_jwt` or `client_secret`. A client that
/// presents no credentials has no line.
fn client_authentication(docs: &[Document]) -> Vec<Check> {
    let Some(d) = docs.iter().find(|d| d.kind.name == "InstallationClient") else {
        return Vec::new();
    };
    super::explain::client_authentication(&d.payload)
        .into_iter()
        .filter(|(_, how)| *how != "none")
        .map(|(id, how)| {
            let mut c = Check::ok(CLIENT_AUTHENTICATION, &format!("InstallationClient.{id}"));
            how.clone_into(&mut c.rule);
            c
        })
        .collect()
}

/// The class of each client that signs people in, a line each, then a line for each resource that takes agents with its
/// scopes; a scope that changes something says so.
fn client_agents(docs: &[Document]) -> Vec<Check> {
    let Some(d) = docs.iter().find(|d| d.kind.name == "InstallationClient") else {
        return Vec::new();
    };
    let classes = super::explain::client_classes(&d.payload)
        .into_iter()
        .map(|c| {
            let mut out = Check::ok(CLIENT_CLASS, &format!("InstallationClient.{}", c.id));
            c.class.clone_into(&mut out.rule);
            out
        });
    let resources = super::explain::agent_resources(&d.payload)
        .into_iter()
        .map(|r| {
            let path = format!("InstallationClient.{}.resources[{}]", r.id, r.index);
            let mut out = Check::ok(RESOURCE_SCOPES, &path);
            let names: Vec<_> = r
                .scopes
                .into_iter()
                .map(|(name, changes)| match changes {
                    true => format!("{name} (changes)"),
                    false => name,
                })
                .collect();
            out.rule = match names.is_empty() {
                true => super::explain::NO_SCOPE.to_owned(),
                false => names.join(", "),
            };
            out
        });
    classes.chain(resources).collect()
}

/// What a set with an agent client says of agent sessions: the limits in force, the defaults counted, and each upstream
/// that declares how sluis learns that a person has left. With no such upstream an agent client signs nobody in
/// (REQ-SESS-040), which is a warning and no refusal: the people of the installation sign in as before. A set with no
/// agent client gets no line. The set has passed its checks, so each value reads.
fn agent_settings(docs: &[Document]) -> Vec<Check> {
    fn typed<M: serde::de::DeserializeOwned>(
        docs: &[Document],
        kind: &str,
    ) -> std::collections::BTreeMap<String, M> {
        docs.iter()
            .find(|d| d.kind.name == kind)
            .and_then(|d| serde_json::from_slice(&d.payload).ok())
            .unwrap_or_default()
    }
    let agents = docs
        .iter()
        .find(|d| d.kind.name == "InstallationClient")
        .is_some_and(|d| {
            super::explain::client_classes(&d.payload)
                .iter()
                .any(|c| c.class == "agent")
        });
    if !agents {
        return Vec::new();
    }
    let life = typed::<pb::TokenLifetime>(docs, "TokenLifetime")
        .remove(super::rules::SINGLETON_ID)
        .unwrap_or_default();
    let cap = typed::<pb::Boundary>(docs, "Boundary")
        .remove(super::rules::SINGLETON_ID)
        .map_or(0, |b| b.agent_sessions_per_client);
    let secs = |d: Option<&buffa_types::google::protobuf::Duration>,
                default: std::time::Duration| {
        d.and_then(|d| u64::try_from(d.seconds).ok())
            .map_or(default, std::time::Duration::from_secs)
    };
    let shown = super::explain::duration;
    let mut limits = Check::ok(AGENT_LIMITS, "TokenLifetime.default");
    limits.rule = format!(
        "access token {}, consent {}, unused {}, {} sessions for each person and client",
        shown(secs(
            life.agent_access_token.as_option(),
            super::rules::AGENT_ACCESS
        )),
        shown(secs(
            life.agent_session_absolute.as_option(),
            super::rules::AGENT_SESSION
        )),
        shown(secs(
            life.agent_refresh_idle.as_option(),
            super::rules::AGENT_IDLE
        )),
        if cap == 0 {
            super::rules::AGENT_SESSIONS
        } else {
            cap
        },
    );
    let mut out = vec![limits];
    let upstreams: Vec<_> = typed::<pb::Upstream>(docs, "Upstream")
        .into_iter()
        .filter(|(_, u)| !u.leavers.is_empty())
        .collect();
    if upstreams.is_empty() {
        out.push(Check::warn(
            AGENT_LEAVERS,
            "Upstream",
            "no upstream declares leavers, so no agent client can sign a person in",
        ));
    }
    for (id, u) in upstreams {
        let mut line = Check::ok(AGENT_LEAVERS, &format!("Upstream.{id}"));
        line.rule = u.leavers;
        out.push(line);
    }
    out
}

/// Keeps the items of every config kind of the set the block shows its hook: the bytes the block serves. Every kind, so that
/// what policy@ reads is named in one place alone, `actors/policy/src/source.rs`: a list here would have to follow it, and a
/// kind missing from it would read as a kind with no item.
#[derive(Default)]
struct Keep(Mutex<Vec<st::Item>>);

impl ConfigSet for Keep {
    fn check(&self, s: &Snapshot) -> Result<(), String> {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.clear();
        for segment in sluis_registry::kinds()
            .iter()
            .filter(|k| k.class == Class::Config)
            .map(|k| k.segment)
        {
            for (id, value) in s.items(segment).into_iter().flatten() {
                kept.push(st::Item {
                    address: st::Address {
                        kind: segment.to_owned(),
                        id: id.clone(),
                        ..st::Address::default()
                    }
                    .into(),
                    value: value.clone(),
                    ..st::Item::default()
                });
            }
        }
        Ok(())
    }
}

/// What store@ would serve policy@ from the documents in `path`: every config item, as the answer of a `List` carries it. It
/// judges nothing: the caller has run the checks of the set.
///
/// # Errors
///
/// The block's words when it cannot load the set.
pub fn policy_items(path: &Path, b: &Bootstrap) -> Result<sv::ListResponse, String> {
    let declarations = crate::host::declarations()?;
    let keep = Keep::default();
    block::check_dir(&b.boundary, &declarations, path, Some(&keep)).map_err(|e| e.reason)?;
    let kept = keep.0.into_inner().unwrap_or_else(PoisonError::into_inner);
    Ok(sv::ListResponse {
        items: kept.into_iter().map(crate::bridge::to_sluis_item).collect(),
        ..sv::ListResponse::default()
    })
}

/// One document, read by the `file` driver's own code ([`atoom_source_file::Dir::read`]: the same name, the same
/// `openat2(RESOLVE_BENEATH)` resolution, the same refusal of a link out of the directory and of anything that is not a regular
/// file, and the same bound; a document the driver would not serve, the check does not read either), then checked by the block
/// alone: refused when it is a signed one, its items typed and checked by the kind's message and by store@'s rules of one
/// item ([`KindRules`]). The rule broken, never a value.
fn accept(
    dir: &atoom_source_file::Dir,
    path: &Path,
    kind: &'static Kind,
    b: &Bootstrap,
    declarations: &[Declaration],
) -> Result<Document, String> {
    let data = match dir.read(kind.segment) {
        Ok(d) => d.data,
        // The block's words for a `not_found` from the source.
        Err(atoom_source_file::Error::Absent) => {
            return Err("the source has no document of the kind".to_owned());
        }
        // The source refuses to serve it, which the block takes as a source that does not answer: store@ does not start. The
        // check says which refusal of the driver it was.
        Err(e) => {
            return Err(format!(
                "the config source did not answer: the file driver refuses the document ({e})"
            ));
        }
    };
    // The declaration of this one kind, under the name of the declaration that holds it, so the block reads this document only.
    let one: Vec<Declaration> = declarations
        .iter()
        .filter_map(|d| {
            let k = d.kinds.iter().find(|k| k.segment == kind.segment)?;
            Some(Declaration {
                name: d.name.clone(),
                kinds: vec![k.clone()],
                ..Declaration::default()
            })
        })
        .collect();
    // The rules of one item run here as well as in the set, so that a fault is reported against its document.
    let rules = KindRules(kind.name);
    let loaded = block::check_dir(&b.boundary, &one, path, Some(&rules)).map_err(|e| {
        let reason = e.reason.strip_prefix(SET_REFUSED).unwrap_or(&e.reason);
        // The line names the kind already: "<id>: <path>: <rule>".
        reason
            .strip_prefix(kind.name)
            .and_then(|r| r.strip_prefix(' '))
            .unwrap_or(reason)
            .to_owned()
    })?;
    // One declaration, one kind: the block reports the one document it read, with the revision it counts and the digest of
    // its bytes.
    let one = loaded
        .into_iter()
        .find(|l| l.kind == kind.name)
        .ok_or_else(|| "the block reported no document of the kind".to_owned())?;
    Ok(Document {
        kind,
        seq: one.seq,
        sha384: one.sha384,
        payload: data,
    })
}
