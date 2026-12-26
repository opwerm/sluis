#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `store check --validate DIR`, the helper `sluis config check` runs (ADR 0012), over the local installation's documents
//! written as plain documents into a temporary directory: the set passes with a line for each config kind and then the set; a
//! signed document (none is accepted), a missing document, a broken rule of the set and a field the message no longer has
//! each fail with the kind and the rule; a value of a document is never printed; and `--explain` prints what each setting
//! resolves to. Each document and the set are checked by the state block's own offline check with store@'s rules of a set
//! (`config::offline`), so the check and a start of store@ give the same verdict; the block's reading of a document is
//! atoom's to prove.

mod config_support;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use base64::Engine as _;
use config_support::{LOCAL, bootstrap, local, put, sha384_hex, signed, write_local};
use serde_json::Value;
use store::config::offline;

const EXAMPLE: &str = include_str!("../../../tests/installations/local/bootstrap.yaml");

/// The example bootstrap file of the local installation, written with `mode`.
fn write_bootstrap(dir: &Path, mode: u32) -> String {
    let file = dir.join("dev.yaml");
    std::fs::write(&file, EXAMPLE).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    file.to_str().unwrap().to_owned()
}

fn validate(bootstrap: &str, docs: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_store"))
        .args([
            "check",
            "--output",
            "json",
            "--bootstrap",
            bootstrap,
            "--validate",
        ])
        .arg(docs)
        .args(extra)
        .output()
        .unwrap()
}

/// The exit code, the checks of the JSON object, and everything printed.
fn run(bootstrap: &str, docs: &Path) -> (Option<i32>, Vec<Value>, String) {
    run_with(bootstrap, docs, &[])
}

/// [`run`] with more flags, such as the runtime of the installation.
fn run_with(bootstrap: &str, docs: &Path, extra: &[&str]) -> (Option<i32>, Vec<Value>, String) {
    let o = validate(bootstrap, docs, extra);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let all = format!("{stdout}{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{e}: {all}"));
    (
        o.status.code(),
        v["checks"].as_array().unwrap().clone(),
        all,
    )
}

/// `store check --validate` with text output: the exit code and everything printed.
fn run_text(bootstrap: &str, docs: &Path) -> (Option<i32>, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_store"))
        .args(["check", "--bootstrap", bootstrap, "--validate"])
        .arg(docs)
        .output()
        .unwrap();
    (
        o.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

fn failures(checks: &[Value]) -> Vec<String> {
    checks
        .iter()
        .filter(|c| c["result"] == "fail")
        .map(|c| {
            format!(
                "{} {}: {}",
                c["name"].as_str().unwrap(),
                c["path"].as_str().unwrap(),
                c["rule"].as_str().unwrap()
            )
        })
        .collect()
}

/// What a case does to the local set before it is checked.
type Break = Box<dyn Fn(&Env)>;

struct Env {
    run: tempfile::TempDir,
    docs: tempfile::TempDir,
}

fn env() -> Env {
    let e = Env {
        run: tempfile::tempdir().unwrap(),
        docs: tempfile::tempdir().unwrap(),
    };
    write_local(e.docs.path());
    e
}

impl Env {
    /// Writes the plain document of the kind.
    fn put(&self, segment: &str, text: &str) {
        put(self.docs.path(), segment, text.as_bytes());
    }
    /// The local document of the kind, as JSON, changed by `edit` and written.
    fn edit(&self, segment: &str, edit: impl FnOnce(&mut Value)) {
        let mut v: Value = serde_json::from_str(local(segment)).unwrap();
        edit(&mut v);
        self.put(segment, &v.to_string());
    }
    fn bootstrap(&self) -> String {
        write_bootstrap(self.run.path(), 0o600)
    }
}

/// The names of the config kinds, in the order of the registry.
fn config_kinds() -> Vec<&'static str> {
    sluis_registry::kinds()
        .iter()
        .filter(|k| k.class == sluis_registry::Class::Config)
        .map(|k| k.name)
        .collect()
}

/// verifies: REQ-DATA-090
/// The local set passes: the bootstrap file, the installation check that was not asked for, one line for each config kind
/// of the registry in its order, the lock mode of the audit log and the set, last. The same in text.
#[test]
fn the_local_set_passes_with_a_line_per_config_kind_then_the_set() {
    let e = env();
    let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(0), "{all}");
    assert!(failures(&checks).is_empty(), "{all}");
    let kinds = config_kinds();
    assert_eq!(kinds.len(), LOCAL.len());
    let documents: Vec<&str> = checks
        .iter()
        .filter(|c| c["name"] == "document")
        .map(|c| {
            assert_eq!(c["result"], "ok", "{all}");
            c["path"].as_str().unwrap()
        })
        .collect();
    assert_eq!(documents, kinds, "{all}");
    let names: Vec<&str> = checks.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names[..2], ["bootstrap", "installation"], "{all}");
    assert_eq!(checks[1]["result"], "not-run", "{all}");
    assert_eq!(
        names[names.len() - 2..],
        [offline::LOCK_MODE, "set"],
        "{all}"
    );
    assert_eq!(checks.len(), kinds.len() + 4, "{all}");

    let (code, text) = run_text(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(0), "{text}");
    let lines: Vec<&str> = text.lines().filter(|l| l.contains(" document ")).collect();
    assert_eq!(lines.len(), kinds.len(), "{text}");
    assert_eq!(lines[0], "ok document Boundary", "{text}");
    assert_eq!(text.lines().last(), Some("ok set"), "{text}");
}

/// The library under the command: `load_dir` gives the checks and, for a set that passes, the documents store@ would load,
/// each with its revision (1: no document has changed since the start) and the digest of its payload.
#[test]
fn load_dir_gives_the_documents_of_a_set_that_passes() {
    let e = env();
    let b = bootstrap();
    let (checks, docs) = offline::load_dir(e.docs.path(), &b, true);
    assert_eq!(
        checks.last().map(|c| (c.name, c.result)),
        Some(("set", "ok"))
    );
    assert_eq!(
        docs.iter().map(|d| d.kind.name).collect::<Vec<_>>(),
        config_kinds()
    );
    for d in &docs {
        assert_eq!(d.seq, 1, "{}", d.kind.name);
        assert_eq!(d.sha384, sha384_hex(&d.payload));
    }
    // Without `keep`, the checks alone.
    assert!(offline::load_dir(e.docs.path(), &b, false).1.is_empty());
    // A set that fails gives no document.
    std::fs::remove_file(e.docs.path().join("upstream.jws")).unwrap();
    let (checks, docs) = offline::load_dir(e.docs.path(), &b, true);
    assert!(docs.is_empty());
    assert_eq!(
        checks.last().map(|c| (c.name, c.result)),
        Some(("set", "not-run"))
    );
}

/// verifies: REQ-DATA-090, REQ-DATA-132
/// Each class of rule fails with its kind and its rule, and exits 3.
#[test]
fn each_class_of_rule_fails_with_its_kind_and_rule() {
    let cases: Vec<(&str, Break, &str)> = vec![
        (
            "a signed document: no configuration is signed, so the source holds plain documents only",
            Box::new(|e| {
                put(
                    e.docs.path(),
                    "audit-log",
                    &signed(local("audit-log").as_bytes()),
                );
            }),
            "document AuditLog: ",
        ),
        (
            "a document that is not the kind's message",
            Box::new(|e| e.put("audit-log", "not a document")),
            "document AuditLog: ",
        ),
        (
            "a missing document",
            Box::new(|e| std::fs::remove_file(e.docs.path().join("upstream.jws")).unwrap()),
            "document Upstream: the source has no document of the kind",
        ),
        (
            "a rule of the set: the Boundary is not the bootstrap file's",
            Box::new(|e| e.edit("boundary", |v| v["default"]["name"] = "prod".into())),
            "set : Boundary default: name: is not the boundary of the bootstrap file",
        ),
        (
            "a field the message no longer has: an InstallationClient's secret (ADR 0066)",
            Box::new(|e| {
                e.edit("installation-client", |v| {
                    v["sluis-cli"]["secret"] = "client-sluis-cli".into();
                });
            }),
            "document InstallationClient: item \"sluis-cli\" is not the kind's message",
        ),
    ];
    for (name, break_it, want) in cases {
        let e = env();
        break_it(&e);
        let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
        assert_eq!(code, Some(3), "{name}: {all}");
        let f = failures(&checks);
        assert_eq!(f.len(), 1, "{name}: {f:?}");
        assert!(f[0].starts_with(want), "{name}: want {want}, got {f:?}");
    }
}

/// The rule of a failed check names the step, the item and the field, and never prints a value of a document.
#[test]
fn no_value_of_a_document_is_printed() {
    let marker = "zq-marker-7f3a";
    let e = env();
    e.edit("token-lifetime", |v| {
        v["default"]["access_token"] = marker.into()
    });
    e.edit("audit-log", |v| v["default"][marker] = marker.into());
    e.edit("boundary", |v| v["default"]["name"] = marker.into());
    let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(3), "{all}");
    assert_eq!(failures(&checks).len(), 2, "{all}");
    assert!(!all.contains(marker), "a value was printed: {all}");
    let (code, text) = run_text(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains("fail document TokenLifetime: "), "{text}");
    assert!(text.contains("fail document AuditLog: "), "{text}");
    assert!(!text.contains(marker), "a value was printed: {text}");
}

/// verifies: REQ-CLIENT-005, REQ-CLIENT-046, REQ-CLIENT-048, REQ-AUTHN-062
/// A client is held to its message (proto/sluis/config/v2alpha1/config.proto), whose rules the block applies to every item it
/// reads: a kind outside the closed set, none or more than one, an ID token algorithm other than ES384 and RS256, a groups
/// delimiter that is not one to eight printable characters outside the letters, digits, `-`, `_`, `:`, a quote and a comma,
/// and a front-channel logout or login-initiation address (flows sluis does not serve, so the message has no field for them)
/// each fail the document at the item, exit 3 and never print the value. The accepted values pass.
#[test]
fn a_client_outside_its_message_fails_its_document_at_the_item() {
    const MARK: &str = "zq-marker-c1d5";
    let refused: Vec<(&str, Value)> = vec![
        ("kind", "other".into()),
        ("kind", "Public".into()),
        ("kind", "".into()),
        ("kind", serde_json::json!(["public", "confidential"])),
        ("signing_alg", "PS256".into()),
        ("signing_alg", "ES256".into()),
        ("signing_alg", "es384".into()),
        ("groups_delimiter", "a".into()),
        ("groups_delimiter", ":".into()),
        ("groups_delimiter", ",".into()),
        ("groups_delimiter", "\"".into()),
        ("groups_delimiter", "_".into()),
        ("groups_delimiter", "/////////".into()),
        (
            "frontchannel_logout_uri",
            format!("https://{MARK}.local.test/logout").into(),
        ),
        (
            "initiate_login_uri",
            format!("https://{MARK}.local.test/login").into(),
        ),
    ];
    for (field, value) in refused {
        let e = env();
        let shown = value.to_string();
        e.edit("installation-client", |v| v["example-app"][field] = value);
        let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
        assert_eq!(code, Some(3), "{field} {shown}: {all}");
        let f = failures(&checks);
        assert_eq!(f.len(), 1, "{field} {shown}: {f:?}");
        assert!(
            f[0].starts_with("document InstallationClient: item \"example-app\""),
            "{field} {shown}: {f:?}"
        );
        assert!(!all.contains(MARK), "{field}: a value was printed: {all}");
    }
    for (field, value) in [
        ("signing_alg", "ES384"),
        ("groups_delimiter", "/"),
        ("groups_delimiter", "|~"),
    ] {
        let e = env();
        e.edit("installation-client", |v| {
            v["example-app"][field] = value.into();
        });
        let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
        assert_eq!(code, Some(0), "{field} {value}: {all}");
        assert!(failures(&checks).is_empty(), "{field} {value}: {all}");
    }
}

fn installation_checks(checks: &[Value]) -> Vec<(String, String)> {
    checks
        .iter()
        .filter(|c| c["name"] == "installation")
        .map(|c| {
            (
                c["path"].as_str().unwrap().to_owned(),
                c["result"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// verifies: REQ-DATA-072, REQ-OPS-009
#[test]
fn the_local_drivers_fit_a_bare_metal_installation() {
    let e = env();
    let (code, checks, all) = run_with(&e.bootstrap(), e.docs.path(), &["--runtime", "bare-metal"]);
    assert_eq!(code, Some(0), "{all}");
    // One check for each of the four ports: a sweep over nothing would prove nothing.
    assert_eq!(
        installation_checks(&checks),
        [
            ("config_source.driver", "ok"),
            ("secret_source.driver", "ok"),
            ("durable.driver", "ok"),
            ("temp.driver", "ok"),
        ]
        .map(|(p, r)| (p.to_owned(), r.to_owned())),
        "{all}"
    );
    assert!(checks.iter().all(|c| c["result"] == "ok"), "{all}");
}

/// verifies: REQ-DATA-072, REQ-OPS-009
#[test]
fn a_driver_that_does_not_fit_the_runtime_is_refused_with_its_field_and_not_its_name() {
    for runtime in ["serverless", "kubernetes"] {
        let e = env();
        let (code, checks, all) = run_with(&e.bootstrap(), e.docs.path(), &["--runtime", runtime]);
        assert_eq!(code, Some(3), "{runtime}: {all}");
        // rqlite and the systemd credentials need a disk and a node; the file driver fits every runtime.
        let want = format!("the driver does not fit the {runtime} runtime");
        assert_eq!(
            failures(&checks),
            [
                format!("installation secret_source.driver: {want}"),
                format!("installation durable.driver: {want}"),
                format!("installation temp.driver: {want}"),
            ],
            "{runtime}"
        );
        // The documents are still checked: one run shows every problem.
        assert_eq!(checks.last().unwrap()["name"], "set", "{runtime}");
        for name in ["rqlite", "credential"] {
            assert!(!all.contains(name), "{runtime}: the output names a driver");
        }
    }
}

#[test]
fn an_unknown_runtime_is_a_usage_error() {
    let e = env();
    let o = validate(&e.bootstrap(), e.docs.path(), &["--runtime", "edge"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn a_bootstrap_file_that_others_can_write_is_refused_and_nothing_else_is_run() {
    let e = env();
    let file = write_bootstrap(e.run.path(), 0o620);
    let (code, checks, all) = run(&file, e.docs.path());
    assert_eq!(code, Some(3), "{all}");
    assert_eq!(checks[0]["name"], "bootstrap");
    assert_eq!(checks[0]["result"], "fail", "{all}");
    assert!(
        checks[1..].iter().all(|c| c["result"] == "not-run"),
        "{all}"
    );
}

#[test]
fn a_bootstrap_file_that_is_a_fifo_is_refused_at_once() {
    let e = env();
    let fifo = e.run.path().join("dev.yaml");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let (file, docs) = (fifo.to_str().unwrap().to_owned(), e.docs.path().to_owned());
    std::thread::spawn(move || tx.send(run(&file, &docs)).unwrap());
    // A FIFO with no writer would block an open without O_NONBLOCK for ever.
    let (code, checks, all) = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the check hung on a FIFO");
    assert_eq!(code, Some(3), "{all}");
    assert_eq!(checks[0]["result"], "fail", "{all}");
    assert!(
        checks[0]["rule"]
            .as_str()
            .unwrap()
            .contains("not a regular file"),
        "{all}"
    );
}

/// `store check --validate --explain`: the exit code, the settings one by one (with their group's provenance), and
/// everything printed.
fn explain(bootstrap: &str, docs: &Path) -> (Option<i32>, Vec<Value>, String) {
    let o = validate(bootstrap, docs, &["--explain"]);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let all = format!("{stdout}{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{e}: {all}"));
    let mut fields = Vec::new();
    for g in v["groups"].as_array().unwrap_or(&Vec::new()) {
        for s in g["settings"].as_array().unwrap() {
            let mut f = s.clone();
            for k in ["class", "layer", "version", "source"] {
                f[k] = g[k].clone();
            }
            fields.push(f);
        }
    }
    (o.status.code(), fields, all)
}

fn field<'a>(fields: &'a [Value], path: &str) -> &'a Value {
    fields
        .iter()
        .find(|f| f["path"] == path)
        .unwrap_or_else(|| panic!("no field {path}"))
}

/// verifies: REQ-OPS-023
/// `--explain` prints each setting of a set that passes with its layer, its version and its document; a duration of a
/// document (the Protobuf JSON mapping writes seconds) is shown in its largest whole unit; and no setting is a credential's
/// reference, since a secret's name is derived from its kind and id (ADR 0066).
#[test]
fn explain_prints_durations_in_their_largest_unit_and_no_secret_reference() {
    let e = env();
    assert!(local("key-plan").contains("\"cache_ttl\": \"900s\""));
    assert!(local("token-lifetime").contains("\"id_token\": \"600s\""));
    let (code, fields, all) = explain(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(field(&fields, "KeyPlan.default.cache_ttl")["value"], "15m");
    assert_eq!(
        field(&fields, "TokenLifetime.default.id_token")["value"],
        "10m"
    );
    let f = field(&fields, "Boundary.default.environment");
    assert_eq!(
        (
            f["value"].as_str(),
            f["layer"].as_str(),
            f["version"].as_str()
        ),
        (Some("development"), Some("config"), Some("1"))
    );
    assert!(
        f["source"].as_str().unwrap().starts_with("Boundary:1:"),
        "{f}"
    );
    assert!(fields.len() > 20, "{} settings", fields.len());
    for f in &fields {
        assert_ne!(f["secret"], Value::Bool(true), "{f}");
        assert!(!f["path"].as_str().unwrap().ends_with(".secret"), "{f}");
    }
    assert!(!all.contains("client-sluis-cli") && !all.contains("upstream-workforce"));
}

/// verifies: REQ-AUTHN-103
/// `--explain` prints the PKCE setting of the client that sets it, and none for a client that leaves it out.
#[test]
fn explain_prints_the_pkce_setting_of_the_client_that_sets_it() {
    let e = env();
    e.edit("installation-client", |v| {
        v["example-app"]["pkce"] = "nonce".into();
        v["sluis-cli"]["pkce"] = "required".into();
    });
    let (code, fields, all) = explain(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(
        field(&fields, "InstallationClient.example-app.pkce")["value"],
        "nonce"
    );
    assert_eq!(
        field(&fields, "InstallationClient.sluis-cli.pkce")["value"],
        "required"
    );
    assert!(
        !fields
            .iter()
            .any(|f| f["path"] == "InstallationClient.oidf-suite.pkce"),
        "a client that leaves the setting out shows none: {all}"
    );
}

/// The previous bootstrap file: the current one with `from` replaced by `to`, written beside it with the same mode.
fn previous(e: &Env, from: &str, to: &str) -> String {
    let text = std::fs::read_to_string(e.bootstrap()).unwrap();
    assert!(text.contains(from), "the file holds no {from:?}");
    let file = e.run.path().join("previous.yaml");
    std::fs::write(&file, text.replacen(from, to, 1)).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    file.to_str().unwrap().to_owned()
}

fn against_lines(checks: &[Value]) -> Vec<String> {
    checks
        .iter()
        .filter(|c| c["name"] == "against")
        .map(|c| {
            format!(
                "{} {}: {}",
                c["result"].as_str().unwrap(),
                c["path"].as_str().unwrap(),
                c["rule"].as_str().unwrap_or_default()
            )
        })
        .collect()
}

/// A board whose recovery key is not in the KeyPlan's `recovery_keys` gets no data key wrapped for it: outside
/// production the check warns, naming the field of the `BackupPlan`, and exits 0; with the key listed there is no line.
///
/// verifies: REQ-KEYS-288
#[test]
fn a_recovery_key_that_no_data_key_is_wrapped_for_is_a_warning_outside_production() {
    let e = env();
    let backup: Value = serde_json::from_str(local("backup-plan")).unwrap();
    let recipients = backup["default"]["recipients"].as_array().unwrap();
    let at = recipients
        .iter()
        .position(|r| r["role"] == "recovery")
        .unwrap();
    let key = recipients[at]["public_key"].as_str().unwrap().to_owned();
    let id = sluis_backup::P384Recipient::from_spki(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&key)
            .unwrap(),
    )
    .unwrap()
    .thumbprint()
    .to_owned();
    let warnings = |checks: &[Value]| -> Vec<String> {
        checks
            .iter()
            .filter(|c| c["name"] == "recovery-keys")
            .map(|c| format!("{} {}", c["result"], c["path"]))
            .collect()
    };

    e.edit("key-plan", |v| {
        v["default"]["recipients"] = serde_json::json!([id]);
    });
    let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(
        warnings(&checks),
        [format!(
            "\"warn\" \"BackupPlan.default.recipients[{at}].public_key\""
        )],
        "{all}"
    );

    e.edit("key-plan", |v| {
        v["default"]["recipients"] = serde_json::json!([id]);
        v["default"]["recovery_keys"] = serde_json::json!([key]);
    });
    let (code, checks, all) = run(&e.bootstrap(), e.docs.path());
    assert_eq!(code, Some(0), "{all}");
    assert!(warnings(&checks).is_empty(), "{all}");
}

/// `--against OLD` is a warning for each setting of the bootstrap file that differs from the previous file, with the
/// path and the kind of change and never a value; it exits 0, and the same file is one `ok`.
///
/// verifies: REQ-OPS-130
#[test]
fn against_names_each_changed_setting_of_the_bootstrap_file_and_never_a_value() {
    let e = env();
    let new = e.bootstrap();
    let (code, checks, all) = run_with(&new, e.docs.path(), &["--against", &new]);
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(against_lines(&checks), ["ok : "], "{all}");

    let old = previous(&e, "start_timeout: 30s", "start_timeout: 45s");
    let text = std::fs::read_to_string(&old).unwrap();
    let text = text
        .replacen("durable.sock", "old-marker-durable.sock", 1)
        .replacen("temp.sock", "old-marker-temp.sock", 1);
    std::fs::write(&old, text).unwrap();
    let (code, checks, all) = run_with(&new, e.docs.path(), &["--against", &old]);
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(
        against_lines(&checks),
        [
            "warn durable.socket: changed",
            "warn start_timeout: changed",
            "warn temp.socket: changed",
        ],
        "{all}"
    );
    assert_eq!(checks.last().unwrap()["name"], "set", "{all}");
    for marker in ["old-marker", "45s"] {
        assert!(!all.contains(marker), "{marker} was printed: {all}");
    }
}

/// A previous file that cannot be read is a failed check, not a pass: the comparison did not run.
///
/// verifies: REQ-OPS-130
#[test]
fn against_a_previous_file_that_cannot_be_read_fails() {
    let e = env();
    let missing = e.run.path().join("none.yaml");
    let (code, checks, all) = run_with(
        &e.bootstrap(),
        e.docs.path(),
        &["--against", missing.to_str().unwrap()],
    );
    assert_eq!(code, Some(3), "{all}");
    let lines = against_lines(&checks);
    assert_eq!(lines.len(), 1, "{all}");
    assert!(
        lines[0].starts_with("fail : the previous bootstrap file: "),
        "{all}"
    );
}
