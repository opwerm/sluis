//! `sluis config explain`: what each setting of a bootstrap file and a config set resolves to, and where it comes
//! from (REQ-OPS-023; cli.md "`sluis config check` and `explain`"; ADR 0005, "Configuration loading").
//!
//! It runs on the very set that [`super::offline::load_dir`] accepts, so only a set that store@ would load is
//! explained: an effective value exists only for a set that is in force. For each setting it names the storage class,
//! the layer that set it (`bootstrap`, `config` or `built-in`), the version of that layer (the `seq` of a document,
//! the release for a built-in) and the source (the document as the audit fact of a start names it,
//! `Kind:seq:sha384`). Settings that share all of these are one [`Group`], so the output grows with the settings and
//! not with the provenance repeated on each.
//!
//! # What it prints and never prints
//!
//! It fails closed. [`FIELDS`] is a closed table of the fields of each readable kind, each with a [`Treatment`]; a
//! field the table does not list is a digest (`Treatment::Digest`), so a new field or a new readable kind never prints
//! in clear until someone has decided that it may. The sweep test below fails when the JSON schema of a kind (made from its
//! Protobuf message) has a key that the table does not cover.
//!
//! - `Show`: the value, for a name, a number or an identifier that a reviewer reads in git. A document holds no
//!   credential by construction (bootstrap-file.md; ADR 0004, "Storage classes").
//! - `Url`: the value without its query and fragment, which carry tokens more often than anything else in a URL. The
//!   payload refuses user information in a URL, and a URL that holds some anyway is a digest.
//! - `Duration`: the value in the largest whole unit, as the bootstrap file's grammar writes it (a document writes `"900s"`,
//!   the Protobuf JSON mapping; ADR 0066).
//!
//! No field of a document names a credential: a secret's name in the secret source is derived from its kind and id (ADR 0066).
//! - `Pin`: a public key, as the SHA-384 of its bytes.
//! - `Digest`: the SHA-384 of the value's bytes.
//!
//! Whatever the treatment, a value longer than [`SHOWN_MAX`] bytes, or with a control character or an invisible
//! format character (bidirectional controls, zero-width characters, line and paragraph separators), is a digest: a
//! line stays a line, and a document cannot write an escape sequence or reorder the text on a terminal. A refusal names
//! a path and a rule, never a value, as `sluis config check` does.

use super::offline::Document;
use crate::bootstrap::Bootstrap;
use base64::Engine as _;
use serde_json::Value;
use sluis_registry::Kind;

/// The longest value printed as it is; a longer one is printed as its digest.
pub const SHOWN_MAX: usize = 256;

/// The layer of the bootstrap file (bootstrap-file.md): a file of the host, not a kind.
pub const LAYER_BOOTSTRAP: &str = "bootstrap";
/// The layer of a signed config document (ADR 0004, "Layers and the direction rule").
pub const LAYER_CONFIG: &str = "config";
/// The layer of what the binary carries (ADR 0004, "Built-in").
pub const LAYER_BUILT_IN: &str = "built-in";

/// How a field of a document is printed. See the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Treatment {
    Show,
    Url,
    Duration,
    Pin,
    Digest,
}

use Treatment::{Digest, Duration, Pin, Show, Url};

/// The fields of the kinds this build reads, by kind and by path inside an item (a list element is `[]`). It is closed:
/// a field that is not here is printed as [`Treatment::Digest`].
pub const FIELDS: &[(&str, &str, Treatment)] = &[
    ("Boundary", "name", Show),
    ("Boundary", "kind", Show),
    ("Boundary", "level", Show),
    ("Boundary", "environment", Show),
    ("Boundary", "issuer", Url),
    ("Boundary", "uid_block", Show),
    ("Boundary", "declared_kinds[]", Show),
    ("Boundary", "default_tenant", Show),
    ("Boundary", "acr_values_supported[]", Show),
    ("Boundary", "token_certificate", Show),
    ("Boundary", "device_verification_client", Show),
    ("Boundary", "console_client", Show),
    ("Boundary", "edge", Show),
    ("KeyPlan", "purposes[].purpose", Show),
    ("KeyPlan", "purposes[].algorithm", Show),
    ("KeyPlan", "purposes[].slot", Show),
    ("KeyPlan", "cache_ttl", Duration),
    ("KeyPlan", "recipients[]", Show),
    ("KeyPlan", "recovery_keys[]", Pin),
    ("KeyPlan", "node_keys[]", Pin),
    ("KeyPlan", "remove_unlisted_wraps", Show),
    ("KeyPlan", "least_generations[].store", Show),
    ("KeyPlan", "least_generations[].program_key", Show),
    ("KeyPlan", "least_generations[].generation", Show),
    ("KeyPlan", "least_generations[].purpose", Show),
    ("KeyPlan", "least_generations[].tenant", Show),
    ("KeyPlan", "slot_map[].node", Show),
    ("KeyPlan", "slot_map[].slots[].slot", Show),
    ("KeyPlan", "slot_map[].slots[].purpose", Show),
    ("KeyPlan", "slot_map[].slots[].public_key", Pin),
    ("KeyPlan", "slot_map[].slots[].attestation", Digest),
    ("KeyPlan", "slot_map[].slots[].attestation_signer", Digest),
    ("TokenLifetime", "id_token", Duration),
    ("TokenLifetime", "access_token", Duration),
    ("TokenLifetime", "human_session_absolute", Duration),
    ("TokenLifetime", "refresh_idle", Duration),
    ("TokenLifetime", "agent_access_token", Duration),
    ("TokenLifetime", "agent_session_absolute", Duration),
    ("TokenLifetime", "agent_refresh_idle", Duration),
    ("Boundary", "agent_sessions_per_client", Show),
    ("Boundary", "trust_domain", Show),
    ("Upstream", "leavers", Show),
    ("AuditLog", "project", Show),
    ("AuditLog", "logs[].kind", Show),
    ("AuditLog", "logs[].id", Show),
    ("AuditLog", "logs[].origin", Show),
    ("AuditLog", "lock_mode", Show),
    ("AuditCatalogue", "release", Show),
    ("AuditCatalogue", "policy", Show),
    ("AuditCatalogue", "actions[]", Show),
    ("AuditCatalogue", "schemas[].name", Show),
    ("AuditCatalogue", "schemas[].json", Digest),
    ("ExchangeTrust", "issuers[].issuer", Url),
    ("ExchangeTrust", "issuers[].audiences[]", Show),
    ("ExchangeTrust", "issuers[].proof_kind", Show),
    ("ExchangeTrust", "issuers[].jwks_uri", Url),
    ("ExchangeTrust", "issuers[].cluster", Show),
    ("ExchangeTrust", "issuers[].keys[].kid", Show),
    ("ExchangeTrust", "issuers[].keys[].kty", Show),
    ("ExchangeTrust", "issuers[].keys[].n", Pin),
    ("ExchangeTrust", "issuers[].keys[].e", Show),
    ("ExchangeTrust", "issuers[].keys[].crv", Show),
    ("ExchangeTrust", "issuers[].keys[].x", Pin),
    ("ExchangeTrust", "issuers[].keys[].y", Pin),
    ("ExchangeTrust", "issuers[].keys[].alg", Show),
    ("ExchangeTrust", "issuers[].keys[].use", Show),
    ("Upstream", "name", Show),
    ("Upstream", "kind", Show),
    ("Upstream", "issuer", Url),
    ("Upstream", "client_id", Show),
    ("Upstream", "subject_claim", Show),
    ("Upstream", "org_claim", Show),
    ("Upstream", "scopes[]", Show),
    ("InstallationClient", "id", Show),
    ("InstallationClient", "kind", Show),
    ("InstallationClient", "redirects[]", Url),
    ("InstallationClient", "post_logout_redirects[]", Url),
    ("InstallationClient", "backchannel_logout_uri", Url),
    ("InstallationClient", "requires[]", Show),
    ("InstallationClient", "ttl_cap", Duration),
    ("InstallationClient", "profile", Show),
    ("InstallationClient", "signing_alg", Show),
    ("InstallationClient", "pkce", Show),
    ("InstallationClient", "groups[]", Show),
    ("InstallationClient", "groups_delimiter", Show),
    ("InstallationClient", "device_authorization", Show),
    ("InstallationClient", "keys[].kid", Show),
    ("InstallationClient", "keys[].kty", Show),
    ("InstallationClient", "keys[].crv", Show),
    ("InstallationClient", "keys[].alg", Show),
    ("InstallationClient", "keys[].use", Show),
    ("InstallationClient", "keys[].x", Pin),
    ("InstallationClient", "keys[].y", Pin),
    ("InstallationClient", "resources[].uri", Url),
    ("InstallationClient", "resources[].display_name", Show),
    ("InstallationClient", "resources[].requires[]", Show),
    ("InstallationClient", "resources[].ttl_cap", Duration),
    ("InstallationClient", "resources[].agents", Show),
    ("InstallationClient", "resources[].scopes[].name", Show),
    ("InstallationClient", "resources[].scopes[].text", Show),
    ("InstallationClient", "resources[].scopes[].changes", Show),
    (
        "InstallationClient",
        "resources[].scopes[].requires[]",
        Show,
    ),
    ("InstallationClient", "session_class", Show),
    ("InstallationClient", "display_name", Show),
    ("FrontHost", "rp_id", Show),
    ("FrontHost", "rp_name", Show),
    ("FrontHost", "origins[]", Show),
    ("SignInMethods", "passkey_acr", Show),
    ("SignInMethods", "registration_client", Show),
    ("SignInMethods", "upstream_recheck", Duration),
    ("RateBound", "token_client.limit", Show),
    ("RateBound", "token_client.window", Duration),
    ("RateBound", "token_address.limit", Show),
    ("RateBound", "token_address.window", Duration),
    ("RateBound", "authorize_client.limit", Show),
    ("RateBound", "authorize_client.window", Duration),
    ("RateBound", "authorize_address.limit", Show),
    ("RateBound", "authorize_address.window", Duration),
    ("RateBound", "recovery_address.limit", Show),
    ("RateBound", "recovery_address.window", Duration),
    ("RateBound", "device_address.limit", Show),
    ("RateBound", "device_address.window", Duration),
    ("RateBound", "device_entry_address.limit", Show),
    ("RateBound", "device_entry_address.window", Duration),
    ("RateBound", "device_user_code.limit", Show),
    ("RateBound", "device_user_code.window", Duration),
    ("RateBound", "kv_address.limit", Show),
    ("RateBound", "kv_address.window", Duration),
    ("RateBound", "sessions_address.limit", Show),
    ("RateBound", "sessions_address.window", Duration),
    ("RateBound", "console_address.limit", Show),
    ("RateBound", "console_address.window", Duration),
    ("RateBound", "credentials_address.limit", Show),
    ("RateBound", "credentials_address.window", Duration),
    ("MinterBounds", "r2[].account", Show),
    ("MinterBounds", "r2[].jurisdiction", Show),
    ("MinterBounds", "r2[].bucket", Show),
    ("MinterBounds", "r2[].prefixes[]", Show),
    ("MinterBounds", "r2[].access", Show),
    ("MinterBounds", "r2[].max_lifetime", Duration),
    ("MinterBounds", "r2[].parents[]", Show),
    ("InstallationMinterTarget", "lifetime", Duration),
    ("InstallationMinterTarget", "r2.account", Show),
    ("InstallationMinterTarget", "r2.jurisdiction", Show),
    ("InstallationMinterTarget", "r2.bucket", Show),
    ("InstallationMinterTarget", "r2.prefixes[]", Show),
    ("InstallationMinterTarget", "r2.access", Show),
    ("InstallationMinterTarget", "r2.parent", Show),
    ("KvStore", "groups[]", Show),
    ("KvStore", "max_versions", Show),
    ("KvStore", "cas_required", Show),
    ("KvStore", "soft_delete_retention", Duration),
    ("BackupPlan", "interval", Duration),
    ("BackupPlan", "retention", Duration),
    ("BackupPlan", "recipients[].role", Show),
    ("BackupPlan", "recipients[].public_key", Pin),
    ("BackupPlan", "audit_log_copy_interval", Duration),
    ("BackupPlan", "one_recovery_key_until", Show),
    ("ProgramTrust", "audience", Show),
    ("ProgramTrust", "issuers[].issuer", Url),
    ("ProgramTrust", "issuers[].cluster", Show),
    ("ProgramTrust", "issuers[].keys[].kid", Show),
    ("ProgramTrust", "issuers[].keys[].kty", Show),
    ("ProgramTrust", "issuers[].keys[].n", Pin),
    ("ProgramTrust", "issuers[].keys[].e", Show),
    ("ProgramTrust", "issuers[].keys[].crv", Show),
    ("ProgramTrust", "issuers[].keys[].x", Pin),
    ("ProgramTrust", "issuers[].keys[].y", Pin),
    ("ProgramTrust", "issuers[].keys[].alg", Show),
    ("ProgramTrust", "issuers[].keys[].use", Show),
    ("ProgramKeys", "keys[]", Show),
    ("ProgramKeys", "identities[].cluster", Show),
    ("ProgramKeys", "identities[].namespace", Show),
    ("ProgramKeys", "identities[].service_account", Show),
    ("ProgramKeys", "identities[].open[]", Show),
    ("ProgramKeys", "identities[].seal[]", Show),
    // The payload of these two is not a mapping of items. store@ does not interpret either (policy does), so each is
    // one setting, identified by the digest of the payload that `sha384sum` of the reviewed file gives.
    ("Policy", "cedar", Digest),
    ("GrantVocabulary", "document", Digest),
    ("RegulatedPartyPolicy", "cedar", Digest),
];

/// The treatment of the field `rel` of a kind (a path inside an item, `redirects[0]`); the digest when the table
/// does not list it.
#[must_use]
pub fn treatment(kind: &str, rel: &str) -> Treatment {
    let rel = generic(rel);
    FIELDS
        .iter()
        .find(|(k, p, _)| *k == kind && *p == rel)
        .map_or(Digest, |(_, _, t)| *t)
}

/// `purposes[2].slot` as `purposes[].slot`: the path as the table writes it.
fn generic(rel: &str) -> String {
    let mut out = String::with_capacity(rel.len());
    let mut chars = rel.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '[' {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
        }
    }
    out
}

/// One setting: where it is, and its value as it is printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    /// The place of the setting: the path in the bootstrap file (`durable.driver`, the one `config check` names), or
    /// `Kind.item.path` in a document (`Upstream.workforce.issuer`; a singleton kind's item is `default`).
    pub path: String,
    /// The value, or `sha384:` and the digest of one that is not printed as it is.
    pub value: String,
    /// The value is the name of a credential in the secret source, never the secret. No document field is one since
    /// ADR 0066 (a secret's name is derived), and the JSON output keeps the member for its readers.
    pub secret: bool,
    /// The value is a digest of what the file holds.
    pub digest: bool,
}

/// Settings with one provenance: cli.md "JSON output", the members `class`, `layer`, `version`, `source` and `checks`
/// of each field of `fields`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The storage class of the kind, `config`; `-` for the bootstrap file and for a built-in, which are not a kind.
    pub class: &'static str,
    /// `bootstrap`, `config` or `built-in`.
    pub layer: &'static str,
    /// The `seq` of the document, or the release of a built-in; empty for the bootstrap file, which has none.
    pub version: String,
    /// `bootstrap`, `store@` for a built-in, or the document as the audit fact names it: `Kind:seq:sha384`.
    pub source: String,
    /// The checks of `sluis config check` that cover the settings, by name.
    pub checks: Vec<&'static str>,
    pub settings: Vec<Setting>,
}

impl Group {
    fn same_provenance(&self, o: &Self) -> bool {
        (
            self.class,
            self.layer,
            &self.version,
            &self.source,
            &self.checks,
        ) == (o.class, o.layer, &o.version, &o.source, &o.checks)
    }
}

/// Appends `g` to `out`, joining it to the last group when they have one provenance, so that the order is kept.
fn push(out: &mut Vec<Group>, g: Group) {
    match out.last_mut() {
        Some(last) if last.same_provenance(&g) => last.settings.extend(g.settings),
        _ => out.push(g),
    }
}

/// Keeps the settings under `scope`, and drops a group left with none.
pub fn retain_within(groups: &mut Vec<Group>, scope: &str) {
    for g in groups.iter_mut() {
        g.settings.retain(|s| within(&s.path, scope));
    }
    groups.retain(|g| !g.settings.is_empty());
}

/// Whether `path` is `scope` or inside it: `durable` holds `durable.driver`, `Upstream.corp.scopes` holds `Upstream.corp.scopes[0]`.
/// The match is on the text at a `.` or `[`, and an item id may hold a dot, so with the items `corp` and
/// `corp.example` the scope `Upstream.corp` holds the settings of both.
#[must_use]
pub fn within(path: &str, scope: &str) -> bool {
    path.strip_prefix(scope)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
}

/// The settings of the bootstrap file, in the order of the file. The bootstrap file is a typed struct with a closed
/// list of keys, so each is printed by its own rule; none of it is a credential.
#[must_use]
pub fn bootstrap_groups(b: &Bootstrap, release: &str) -> Vec<Group> {
    let mut out = Vec::new();
    let mut file = |path: String, value: &str, checks: Vec<&'static str>| {
        let (value, digest) = printable(value);
        push(
            &mut out,
            Group {
                class: "-",
                layer: LAYER_BOOTSTRAP,
                version: String::new(),
                source: "bootstrap".to_owned(),
                checks,
                settings: vec![Setting {
                    path,
                    value,
                    secret: false,
                    digest,
                }],
            },
        );
    };
    file("boundary".to_owned(), &b.boundary, vec!["bootstrap"]);
    if b.start_timeout_set {
        file(
            "start_timeout".to_owned(),
            &duration(b.start_timeout),
            vec!["bootstrap"],
        );
    }
    for (port, d) in b.destinations() {
        file(
            format!("{port}.driver"),
            &d.driver,
            vec!["bootstrap", "installation"],
        );
        file(
            format!("{port}.socket"),
            &d.socket.display().to_string(),
            vec!["bootstrap"],
        );
    }
    if !b.start_timeout_set {
        // The default of a key the file leaves out is the binary's.
        push(
            &mut out,
            Group {
                class: "-",
                layer: LAYER_BUILT_IN,
                version: release.to_owned(),
                source: "store@".to_owned(),
                checks: vec!["bootstrap"],
                settings: vec![Setting {
                    path: "start_timeout".to_owned(),
                    value: duration(b.start_timeout),
                    secret: false,
                    digest: false,
                }],
            },
        );
    }
    out
}

/// A leaf of a payload as the file holds it, before the treatment of its field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// The item, `default` for a singleton kind.
    pub id: String,
    /// The path inside the item (`redirects[0]`).
    pub rel: String,
    /// The value as text: a string as it is, a number as it was written, a boolean as `true` or `false`.
    pub value: String,
    /// The file wrote a string (a quoted or plain text scalar), not a number or a boolean.
    pub text: bool,
}

/// The leaves of a payload, depth first in document order, for the verified payload `text` of `kind`. A `null`, an
/// empty list and an empty mapping set nothing, as the readers of the payload take them, so they are not leaves.
///
/// # Errors
///
/// The reason, with no value, when the payload is not readable.
pub fn leaves(kind: &Kind, text: &str) -> Result<Vec<Leaf>, String> {
    let one = |rel: &str| {
        vec![Leaf {
            id: super::rules::SINGLETON_ID.to_owned(),
            rel: rel.to_owned(),
            value: text.to_owned(),
            text: true,
        }]
    };
    match kind.name {
        // Opaque to store@: one setting each.
        "Policy" | "RegulatedPartyPolicy" => return Ok(one("cedar")),
        "GrantVocabulary" => return Ok(one("document")),
        _ => {}
    }
    let doc: Value = serde_json::from_str(text)
        .map_err(|_| format!("{}: the payload is not readable", kind.name))?;
    let Value::Object(items) = doc else {
        return Err(format!(
            "{}: the payload is not a mapping of items",
            kind.name
        ));
    };
    let mut out = Vec::new();
    for (id, item) in &items {
        walk(id, "", item, &mut out);
    }
    Ok(out)
}

fn walk(id: &str, rel: &str, v: &Value, out: &mut Vec<Leaf>) {
    let mut leaf = |value: String, text: bool| {
        out.push(Leaf {
            id: id.to_owned(),
            rel: rel.to_owned(),
            value,
            text,
        });
    };
    match v {
        Value::Null => {}
        Value::Bool(b) => leaf(b.to_string(), false),
        Value::Number(n) => leaf(n.to_string(), false),
        Value::String(s) => leaf(s.clone(), true),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                walk(id, &format!("{rel}[{i}]"), item, out);
            }
        }
        Value::Object(entries) => {
            for (k, item) in entries {
                let at = if rel.is_empty() {
                    k.clone()
                } else {
                    format!("{rel}.{k}")
                };
                walk(id, &at, item, out);
            }
        }
    }
}

/// The settings of an accepted document, in the order of its payload: one group. The payload is the one that was verified.
///
/// # Errors
///
/// The reason, with no value, when the payload is not readable. The document passed the block's checks a moment ago, so this
/// is a defect and not a finding about the config.
pub fn document_group(d: &Document) -> Result<Group, String> {
    let kind = d.kind;
    let text = std::str::from_utf8(&d.payload)
        .map_err(|_| format!("{}: the payload is not UTF-8", kind.name))?;
    let mut settings: Vec<Setting> = leaves(kind, text)?
        .into_iter()
        .map(|l| {
            let path = if l.rel.is_empty() {
                format!("{}.{}", kind.name, l.id)
            } else {
                format!("{}.{}.{}", kind.name, l.id, l.rel)
            };
            let t = treatment(kind.name, &l.rel);
            let (value, digest) = render(t, &l.value);
            Setting {
                path,
                value,
                secret: false,
                digest,
            }
        })
        .collect();
    // Which way a client authenticates follows from its kind and its keys, so no field of the document says it. Nor does a
    // field say what a class or a list of scopes left out means.
    if kind.name == "InstallationClient" {
        let mut derived = |path: String, value: &str| {
            settings.push(Setting {
                path: format!("{}.{path}", kind.name),
                value: value.to_owned(),
                secret: false,
                digest: false,
            });
        };
        for (id, how) in client_authentication(&d.payload) {
            derived(format!("{id}.authentication"), how);
        }
        for c in client_classes(&d.payload) {
            if !c.written {
                derived(format!("{}.session_class", c.id), c.class);
            }
        }
        for r in agent_resources(&d.payload) {
            if r.scopes.is_empty() {
                derived(format!("{}.resources[{}].scopes", r.id, r.index), NO_SCOPE);
            }
        }
    }
    for (path, value) in unset_defaults(kind.name, &d.payload) {
        settings.push(Setting {
            path: format!("{}.{path}", kind.name),
            value,
            secret: false,
            digest: false,
        });
    }
    Ok(Group {
        class: match kind.class {
            sluis_registry::Class::Config => "config",
            sluis_registry::Class::Secret => "secret",
            sluis_registry::Class::Durable => "durable",
            sluis_registry::Class::Temp => "temp",
        },
        layer: LAYER_CONFIG,
        version: d.seq.to_string(),
        source: format!("{}:{}:{}", kind.name, d.seq, d.sha384),
        checks: vec!["document", "set"],
        settings,
    })
}

/// What is said of an upstream that declares no way sluis learns that a person has left.
pub(crate) const NO_LEAVERS: &str = "none: no agent client signs a person of this upstream in";

/// The settings of agent sessions that a document leaves out, each by `<id>.<field>` with what it means then: the three
/// lifetimes of `TokenLifetime`, the cap of `Boundary`, and what an `Upstream` without `leavers` gives.
#[must_use]
pub(crate) fn unset_defaults(kind: &str, payload: &[u8]) -> Vec<(String, String)> {
    let unset = |item: &Value, field: &str| item.get(field).is_none_or(Value::is_null);
    let mut out = Vec::new();
    for (id, item) in items(payload) {
        let mut add = |field: &str, value: String| {
            if unset(&item, field) {
                out.push((format!("{id}.{field}"), value));
            }
        };
        match kind {
            "TokenLifetime" => {
                add("agent_access_token", duration(super::rules::AGENT_ACCESS));
                add(
                    "agent_session_absolute",
                    duration(super::rules::AGENT_SESSION),
                );
                add("agent_refresh_idle", duration(super::rules::AGENT_IDLE));
            }
            "Boundary" => add(
                "agent_sessions_per_client",
                super::rules::AGENT_SESSIONS.to_string(),
            ),
            "Upstream" => add("leavers", NO_LEAVERS.to_owned()),
            _ => {}
        }
    }
    out
}

/// The class of the sessions of a client that signs people in.
pub(crate) struct ClientClass {
    pub id: String,
    /// `human` or `agent`.
    pub class: &'static str,
    /// Whether the document says it, or it is the class of a client that says none.
    pub written: bool,
}

/// The class of each public and confidential client of an `InstallationClient` document, by id. An exchange client signs
/// no person in, so it has no session and no class. A word that is neither class is shown as `agent`: it is refused at
/// load, and session refuses it too.
#[must_use]
pub(crate) fn client_classes(payload: &[u8]) -> Vec<ClientClass> {
    items(payload)
        .into_iter()
        .filter(|(_, c)| {
            matches!(
                c.get("kind").and_then(Value::as_str),
                Some("public" | "confidential")
            )
        })
        .map(|(id, c)| {
            let word = c.get("session_class").and_then(Value::as_str).unwrap_or("");
            ClientClass {
                id,
                class: if matches!(word, "" | "human") {
                    "human"
                } else {
                    "agent"
                },
                written: !word.is_empty(),
            }
        })
        .collect()
}

/// What is said of a resource that takes agents and declares no scope.
pub(crate) const NO_SCOPE: &str = "none: no agent can get a token for the resource";

/// A resource with `agents`, and the scopes it declares.
pub(crate) struct AgentResource {
    /// The resource client.
    pub id: String,
    /// The resource's place in the client's list.
    pub index: usize,
    /// Each scope's name, and whether it changes anything.
    pub scopes: Vec<(String, bool)>,
}

/// The resources of an `InstallationClient` document that take agents.
#[must_use]
pub(crate) fn agent_resources(payload: &[u8]) -> Vec<AgentResource> {
    let mut out = Vec::new();
    for (id, c) in items(payload) {
        let resources = c.get("resources").and_then(Value::as_array);
        for (index, r) in resources.into_iter().flatten().enumerate() {
            if r.get("agents").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            let scopes = r.get("scopes").and_then(Value::as_array);
            let scopes = scopes
                .into_iter()
                .flatten()
                .filter_map(|s| {
                    let name = s.get("name").and_then(Value::as_str)?;
                    let changes = s.get("changes").and_then(Value::as_bool) == Some(true);
                    Some((name.to_owned(), changes))
                })
                .collect();
            out.push(AgentResource {
                id: id.clone(),
                index,
                scopes,
            });
        }
    }
    out
}

/// The items of a document that is a mapping, by id; none for a payload that is not one.
fn items(payload: &[u8]) -> std::collections::BTreeMap<String, Value> {
    serde_json::from_slice(payload).unwrap_or_default()
}

/// How each client of an `InstallationClient` document authenticates, by id: `private_key_jwt` for a confidential client
/// that declares keys and for a resource client that does (a server in front of another, ADR 0097), `client_secret` for a
/// confidential client that declares none, and `none` for a client that presents no credentials (public, or a resource
/// client that is an audience and nothing else).
#[must_use]
pub(crate) fn client_authentication(payload: &[u8]) -> Vec<(String, &'static str)> {
    items(payload)
        .into_iter()
        .map(|(id, c)| {
            let keys = c.get("keys").and_then(Value::as_array);
            let how = match c.get("kind").and_then(Value::as_str) {
                Some("confidential" | "exchange") if keys.is_some_and(|k| !k.is_empty()) => {
                    "private_key_jwt"
                }
                Some("confidential") => "client_secret",
                _ => "none",
            };
            (id, how)
        })
        .collect()
}

/// The value as it is printed for a field of the treatment `t`, and whether it is a digest.
fn render(t: Treatment, raw: &str) -> (String, bool) {
    match t {
        Show => printable(raw),
        Url => url_shown(raw),
        Duration => match json_duration(raw) {
            Some(d) => (duration(d), false),
            // The payload was accepted, so it is a duration; a value that is not is not shown.
            None => digest_of(raw.as_bytes()),
        },
        // The Protobuf JSON mapping writes bytes in base64, and its readers take the URL-safe alphabet too.
        Pin => match base64::engine::general_purpose::STANDARD
            .decode(raw)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw))
        {
            Ok(bytes) => digest_of(&bytes),
            Err(_) => digest_of(raw.as_bytes()),
        },
        Digest => digest_of(raw.as_bytes()),
    }
}

/// A duration of the Protobuf JSON mapping (`"900s"`, `"0.5s"`), or None for another text.
fn json_duration(raw: &str) -> Option<std::time::Duration> {
    let n = raw.strip_suffix('s')?;
    let (whole, frac) = n.split_once('.').unwrap_or((n, ""));
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<9}").parse().ok()?
    };
    Some(std::time::Duration::new(whole.parse().ok()?, nanos))
}

/// A duration in the grammar of the bootstrap file, in the largest whole unit (`90s`, `15m`, `1h`).
pub(crate) fn duration(d: std::time::Duration) -> String {
    let s = d.as_secs();
    for (unit, per) in [('d', 86_400), ('h', 3_600), ('m', 60)] {
        if s >= per && s.is_multiple_of(per) {
            return format!("{}{unit}", s / per);
        }
    }
    format!("{s}s")
}

fn digest_of(bytes: &[u8]) -> (String, bool) {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes);
    (format!("sha384:{}", hex(d.as_ref())), true)
}

/// Lower-case hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Whether a character may not reach a terminal from a document: a control character (Cc), or an invisible format
/// character (Cf: bidirectional controls, zero-width and joiner characters, the BOM, tags) or a line or paragraph
/// separator (Zl, Zp). The list is Unicode's general categories Cf, Zl and Zp.
#[must_use]
pub fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}')
}

/// `s` with each unsafe character replaced by `?`, for text that is printed whatever it holds.
#[must_use]
pub fn lossy(s: &str) -> String {
    s.chars()
        .map(|c| if is_unsafe(c) { '?' } else { c })
        .collect()
}

/// The value as it is printed: itself, or its digest when it is long or holds an unsafe character.
fn printable(value: &str) -> (String, bool) {
    if value.len() <= SHOWN_MAX && !value.chars().any(is_unsafe) {
        return (value.to_owned(), false);
    }
    digest_of(value.as_bytes())
}

/// A URL without its query and fragment: `https://h/cb?<elided>`. A URL that holds user information, which the
/// payload refuses, or anything that is not an `http` or `https` URL, is a digest.
fn url_shown(raw: &str) -> (String, bool) {
    let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    else {
        return digest_of(raw.as_bytes());
    };
    if super::rules::has_userinfo(rest) {
        return digest_of(raw.as_bytes());
    }
    let Some(at) = raw.find(['?', '#']) else {
        return printable(raw);
    };
    let (base, tail) = raw.split_at(at);
    let (shown, digest) = printable(base);
    if digest {
        return (shown, digest);
    }
    let mark = if tail.starts_with('?') { '?' } else { '#' };
    (format!("{shown}{mark}<elided>"), false)
}

/// The groups as the list of the helper's JSON object: `groups`, each with its provenance and its `settings`. The CLI
/// writes one field of cli.md "JSON output" for each setting.
#[must_use]
pub fn to_json(groups: &[Group]) -> serde_json::Value {
    serde_json::Value::Array(
        groups
            .iter()
            .map(|g| {
                let settings: Vec<_> = g
                    .settings
                    .iter()
                    .map(|s| {
                        let mut o = serde_json::json!({"path": s.path, "value": s.value});
                        if s.secret {
                            o["secret"] = serde_json::Value::Bool(true);
                        }
                        if s.digest {
                            o["digest"] = serde_json::Value::Bool(true);
                        }
                        o
                    })
                    .collect();
                serde_json::json!({
                    "class": g.class,
                    "layer": g.layer,
                    "version": g.version,
                    "source": g.source,
                    "checks": g.checks,
                    "settings": settings,
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn a_scope_holds_its_own_subtree_and_not_a_neighbour_by_prefix() {
        assert!(within("durable.driver", "durable"));
        assert!(within("durable", "durable"));
        assert!(within("Upstream.corp.scopes[0]", "Upstream.corp.scopes"));
        assert!(within(
            "Upstream.corp.scopes[0].x",
            "Upstream.corp.scopes[0]"
        ));
        assert!(!within("durable_x.driver", "durable"));
        assert!(!within(
            "Upstream.corp.scopes[10].x",
            "Upstream.corp.scopes[1]"
        ));
        assert!(!within("durable", "durable.driver"));
        // An item id with a dot reads as nested, so its scope holds what shares the text up to a dot.
        assert!(within("Upstream.corp.example.issuer", "Upstream.corp"));
        assert!(within(
            "Upstream.corp.example.issuer",
            "Upstream.corp.example"
        ));
    }

    #[test]
    fn durations_are_shown_in_the_largest_whole_unit() {
        let s = std::time::Duration::from_secs;
        assert_eq!(duration(s(30)), "30s");
        assert_eq!(duration(s(90)), "90s");
        assert_eq!(duration(s(900)), "15m");
        assert_eq!(duration(s(3600)), "1h");
        assert_eq!(duration(s(86_400)), "1d");
        assert_eq!(duration(s(86_460)), "1441m");
        // A document's duration is normalised the same way.
        assert_eq!(render(Duration, "3600s"), ("1h".to_owned(), false));
        assert_eq!(render(Duration, "60s"), ("1m".to_owned(), false));
        assert!(render(Duration, "soon").1);
    }

    #[test]
    fn a_long_value_or_one_with_an_unsafe_character_is_shown_as_its_digest() {
        assert_eq!(printable("dev"), ("dev".to_owned(), false));
        assert_eq!(
            printable(&"a".repeat(SHOWN_MAX)),
            ("a".repeat(SHOWN_MAX), false)
        );
        assert_eq!(
            printable("caf\u{e9} \u{4e2d}"),
            ("caf\u{e9} \u{4e2d}".to_owned(), false)
        );
        for v in [
            "a".repeat(SHOWN_MAX + 1),
            "one\ntwo".to_owned(),
            "esc\u{1b}[31m".to_owned(),
            "tab\there".to_owned(),
            // Cf: right-to-left override, zero-width space, BOM, word joiner, tag characters.
            "ab\u{202e}cd".to_owned(),
            "ab\u{200b}cd".to_owned(),
            "\u{feff}ab".to_owned(),
            "ab\u{2060}cd".to_owned(),
            "ab\u{e0041}cd".to_owned(),
            // Zl and Zp.
            "ab\u{2028}cd".to_owned(),
            "ab\u{2029}cd".to_owned(),
        ] {
            let (p, digest) = printable(&v);
            assert!(
                digest && p.starts_with("sha384:") && p.len() == 7 + 96,
                "{p}"
            );
        }
    }

    #[test]
    fn a_url_loses_its_query_and_fragment_and_never_shows_user_information() {
        let shown = |u: &str| url_shown(u);
        assert_eq!(
            shown("https://h.example.com/cb"),
            ("https://h.example.com/cb".to_owned(), false)
        );
        assert_eq!(
            shown("https://h.example.com/cb?token=zq"),
            ("https://h.example.com/cb?<elided>".to_owned(), false)
        );
        assert_eq!(
            shown("https://h.example.com/cb#zq"),
            ("https://h.example.com/cb#<elided>".to_owned(), false)
        );
        assert_eq!(
            shown("https://h.example.com/a?x=1#zq"),
            ("https://h.example.com/a?<elided>".to_owned(), false)
        );
        let (v, digest) = shown("https://u:zq@h.example.com/");
        assert!(digest && v.starts_with("sha384:"));
        assert!(shown("ftp://h").1);
        for (u, _) in [
            shown("https://h.example.com/cb?token=zq"),
            shown("https://h/#zq"),
        ] {
            assert!(!u.contains("zq"), "{u}");
        }
    }

    #[test]
    fn an_unlisted_field_is_a_digest_and_a_list_index_is_generic() {
        assert_eq!(treatment("Boundary", "issuer"), Url);
        assert_eq!(treatment("Boundary", "declared_kinds[3]"), Show);
        assert_eq!(
            treatment("KeyPlan", "slot_map[1].slots[22].public_key"),
            Pin
        );
        assert_eq!(treatment("Boundary", "a_field_nobody_listed"), Digest);
        assert_eq!(treatment("FirstAdmin", "email"), Digest);
        // The removed secret fields (ADR 0066) are listed nowhere.
        assert_eq!(treatment("Upstream", "secret"), Digest);
    }

    /// The keys of each checked kind's payload, by kind: every property name of the messages of its JSON schema, which
    /// `tools/gen/configschema` makes from the kind's Protobuf message.
    fn payload_keys() -> BTreeMap<&'static str, BTreeSet<String>> {
        fn collect(v: &serde_json::Value, out: &mut BTreeSet<String>) {
            match v {
                serde_json::Value::Object(m) => {
                    // A property whose schema is `false` is one the kind refuses (`secret` of v2, ADR 0066).
                    if let Some(serde_json::Value::Object(props)) = m.get("properties") {
                        out.extend(
                            props
                                .iter()
                                .filter(|(_, v)| **v != serde_json::Value::Bool(false))
                                .map(|(k, _)| k.clone()),
                        );
                    }
                    m.values().for_each(|x| collect(x, out));
                }
                serde_json::Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
                _ => {}
            }
        }
        const SCHEMAS: &[(&str, &str)] = &[
            (
                "Boundary",
                include_str!("../../../../schema/boundary/v1/boundary.schema.json"),
            ),
            (
                "KeyPlan",
                include_str!("../../../../schema/key-plan/v1/key-plan.schema.json"),
            ),
            (
                "TokenLifetime",
                include_str!("../../../../schema/token-lifetime/v1/token-lifetime.schema.json"),
            ),
            (
                "AuditLog",
                include_str!("../../../../schema/audit-log/v1/audit-log.schema.json"),
            ),
            (
                "AuditCatalogue",
                include_str!("../../../../schema/audit-catalogue/v1/audit-catalogue.schema.json"),
            ),
            (
                "ExchangeTrust",
                include_str!("../../../../schema/exchange-trust/v1/exchange-trust.schema.json"),
            ),
            (
                "Upstream",
                include_str!("../../../../schema/upstream/v2/upstream.schema.json"),
            ),
            (
                "InstallationClient",
                include_str!(
                    "../../../../schema/installation-client/v2/installation-client.schema.json"
                ),
            ),
            (
                "FrontHost",
                include_str!("../../../../schema/front-host/v1/front-host.schema.json"),
            ),
            (
                "SignInMethods",
                include_str!("../../../../schema/sign-in-methods/v1/sign-in-methods.schema.json"),
            ),
            (
                "RateBound",
                include_str!("../../../../schema/rate-bound/v1/rate-bound.schema.json"),
            ),
            (
                "KvStore",
                include_str!("../../../../schema/kv-store/v1/kv-store.schema.json"),
            ),
            (
                "MinterBounds",
                include_str!("../../../../schema/minter-bounds/v1/minter-bounds.schema.json"),
            ),
            (
                "InstallationMinterTarget",
                include_str!(
                    "../../../../schema/installation-minter-target/v1/installation-minter-target.schema.json"
                ),
            ),
            (
                "BackupPlan",
                include_str!("../../../../schema/backup-plan/v1/backup-plan.schema.json"),
            ),
            (
                "ProgramTrust",
                include_str!("../../../../schema/program-trust/v1/program-trust.schema.json"),
            ),
            (
                "ProgramKeys",
                include_str!("../../../../schema/program-keys/v1/program-keys.schema.json"),
            ),
        ];
        SCHEMAS
            .iter()
            .map(|(kind, text)| {
                let mut keys = BTreeSet::new();
                // The items' messages are under `$defs`; the root holds the ids of the items (`default` of a singleton).
                let schema: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
                collect(&schema["$defs"], &mut keys);
                (*kind, keys)
            })
            .collect()
    }

    /// The keys on a path of the table: `slot_map[].slots[].slot` is `slot_map`, `slots` and `slot`.
    fn segments(path: &str) -> impl Iterator<Item = &str> {
        path.split('.').map(|s| s.strip_suffix("[]").unwrap_or(s))
    }

    /// Every kind this build reads, and every key the payload reads for it, has a row in [`FIELDS`], and every row
    /// names a key that exists: a new field cannot print in clear by default, and the table cannot drift from the
    /// decoders. A sweep over nothing would prove nothing, so it also asserts how much it swept.
    #[test]
    fn the_table_covers_every_readable_kind_and_every_key_the_payload_reads() {
        let keys = payload_keys();
        let swept: usize = keys.values().map(BTreeSet::len).sum();
        assert!(
            swept >= 40,
            "the sweep found {swept} keys: have the schemas changed shape?"
        );
        assert_eq!(keys.len(), 17, "{:?}", keys.keys().collect::<Vec<_>>());

        let readable: Vec<_> = sluis_registry::kinds()
            .iter()
            .filter(|k| super::super::rules::CHECKED.contains(&k.name))
            .collect();
        assert!(readable.len() >= 10, "{} readable kinds", readable.len());
        for k in readable {
            assert!(
                FIELDS.iter().any(|(kn, _, _)| *kn == k.name),
                "{} is readable and has no row in FIELDS: it would print as digests only",
                k.name
            );
        }
        for (kind, ks) in &keys {
            for key in ks {
                assert!(
                    FIELDS
                        .iter()
                        .any(|(k, p, _)| k == kind && segments(p).any(|s| s == key)),
                    "{kind}.{key} is in the kind's schema and is not in FIELDS"
                );
            }
        }
        for (kind, path, _) in FIELDS {
            if matches!(*kind, "Policy" | "GrantVocabulary" | "RegulatedPartyPolicy") {
                continue;
            }
            for key in segments(path) {
                assert!(
                    keys.get(kind).is_some_and(|ks| ks.contains(key)),
                    "{kind}.{path} is in FIELDS and {key} is in no schema of the kind"
                );
            }
        }
    }
}
