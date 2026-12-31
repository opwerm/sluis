//! What the config tests share: the local installation's config documents, written as plain documents (no configuration
//! is signed: a document is the payload of its kind), a document made to look signed, and a bootstrap file.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)] // each test file uses some of it

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;
use store::bootstrap::{Bootstrap, Destination};

/// The config documents of the local installation, by kind segment: one of every config kind of the registry (the block
/// loads every config kind, and `{}` is a kind the boundary does not configure), in the order of the declarations. The
/// items kinds are JSON in the Protobuf JSON mapping; `Policy` and `RegulatedPartyPolicy` are Cedar texts and
/// `GrantVocabulary` is YAML, each the opaque payload of its one item.
pub const LOCAL: [(&str, &str); 37] = [
    (
        "boundary",
        include_str!("../../../../tests/installations/local/config/boundary.json"),
    ),
    (
        "trust-anchors",
        include_str!("../../../../tests/installations/local/config/trust-anchors.json"),
    ),
    (
        "regulated-party",
        include_str!("../../../../tests/installations/local/config/regulated-party.json"),
    ),
    (
        "key-plan",
        include_str!("../../../../tests/installations/local/config/key-plan.json"),
    ),
    (
        "tunables",
        include_str!("../../../../tests/installations/local/config/tunables.json"),
    ),
    (
        "front-host",
        include_str!("../../../../tests/installations/local/config/front-host.json"),
    ),
    (
        "usage-emitter",
        include_str!("../../../../tests/installations/local/config/usage-emitter.json"),
    ),
    (
        "upstream",
        include_str!("../../../../tests/installations/local/config/upstream.json"),
    ),
    (
        "integration",
        include_str!("../../../../tests/installations/local/config/integration.json"),
    ),
    (
        "log-settings",
        include_str!("../../../../tests/installations/local/config/log-settings.json"),
    ),
    (
        "retention",
        include_str!("../../../../tests/installations/local/config/retention.json"),
    ),
    (
        "token-lifetime",
        include_str!("../../../../tests/installations/local/config/token-lifetime.json"),
    ),
    (
        "sign-in-methods",
        include_str!("../../../../tests/installations/local/config/sign-in-methods.json"),
    ),
    (
        "policy",
        include_str!("../../../../tests/installations/local/config/policy.cedar"),
    ),
    (
        "regulated-party-policy",
        include_str!("../../../../tests/installations/local/config/regulated-party-policy.cedar"),
    ),
    (
        "grant-vocabulary",
        include_str!("../../../../tests/installations/local/config/grant-vocabulary.yaml"),
    ),
    (
        "client-document-gate",
        include_str!("../../../../tests/installations/local/config/client-document-gate.json"),
    ),
    (
        "client-template",
        include_str!("../../../../tests/installations/local/config/client-template.json"),
    ),
    (
        "installation-client",
        include_str!("../../../../tests/installations/local/config/installation-client.json"),
    ),
    (
        "branding",
        include_str!("../../../../tests/installations/local/config/branding.json"),
    ),
    (
        "first-admin",
        include_str!("../../../../tests/installations/local/config/first-admin.json"),
    ),
    (
        "break-glass-passkey",
        include_str!("../../../../tests/installations/local/config/break-glass-passkey.json"),
    ),
    (
        "slack-app",
        include_str!("../../../../tests/installations/local/config/slack-app.json"),
    ),
    (
        "minter-bounds",
        include_str!("../../../../tests/installations/local/config/minter-bounds.json"),
    ),
    (
        "installation-minter-target",
        include_str!(
            "../../../../tests/installations/local/config/installation-minter-target.json"
        ),
    ),
    (
        "exchange-trust",
        include_str!("../../../../tests/installations/local/config/exchange-trust.json"),
    ),
    (
        "pki-profile",
        include_str!("../../../../tests/installations/local/config/pki-profile.json"),
    ),
    (
        "rate-bound",
        include_str!("../../../../tests/installations/local/config/rate-bound.json"),
    ),
    (
        "kv-store",
        include_str!("../../../../tests/installations/local/config/kv-store.json"),
    ),
    (
        "program-trust",
        include_str!("../../../../tests/installations/local/config/program-trust.json"),
    ),
    (
        "program-keys",
        include_str!("../../../../tests/installations/local/config/program-keys.json"),
    ),
    (
        "export-destination",
        include_str!("../../../../tests/installations/local/config/export-destination.json"),
    ),
    (
        "backup-plan",
        include_str!("../../../../tests/installations/local/config/backup-plan.json"),
    ),
    (
        "meter",
        include_str!("../../../../tests/installations/local/config/meter.json"),
    ),
    (
        "audit-log",
        include_str!("../../../../tests/installations/local/config/audit-log.json"),
    ),
    (
        "audit-witnesses",
        include_str!("../../../../tests/installations/local/config/audit-witnesses.json"),
    ),
    (
        "audit-catalogue",
        include_str!("../../../../tests/installations/local/config/audit-catalogue.json"),
    ),
];

/// A document that is a signed one: a JWS in the general JSON serialisation (RFC 7515, section 7.2.1) that holds `payload`.
/// Its signature is not a real one: no reader of a config source looks at it, it refuses the shape (a config trusted by its
/// source is the plain payload, and a JWS is not plain).
pub fn signed(payload: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    serde_json::to_vec(&json!({
        "payload": URL_SAFE_NO_PAD.encode(payload),
        "signatures": [{"protected": URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384"}"#), "signature": "AAAA"}],
    }))
    .unwrap()
}

/// The SHA-384 of `payload` in lower-case hex, as `sha384sum` prints it for the reviewed file.
pub fn sha384_hex(payload: &[u8]) -> String {
    use std::fmt::Write as _;
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, payload)
        .as_ref()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Writes (or replaces, by a rename) the document of a kind.
pub fn put(dir: &Path, segment: &str, doc: &[u8]) {
    let next = dir.join(".next");
    std::fs::write(&next, doc).unwrap();
    std::fs::rename(next, dir.join(format!("{segment}.jws"))).unwrap();
}

/// The local document of the kind with the segment `segment`.
pub fn local(segment: &str) -> &'static str {
    LOCAL
        .iter()
        .find(|(s, _)| *s == segment)
        .unwrap_or_else(|| panic!("no local document of {segment}"))
        .1
}

/// Writes every local source into `dir`, each as the plain document it is.
pub fn write_local(dir: &Path) {
    for (segment, text) in LOCAL {
        put(dir, segment, text.as_bytes());
    }
}

/// A bootstrap file for the boundary `dev`; the sockets are placeholders, the loader reads only the config source's,
/// which the caller dials.
pub fn bootstrap() -> Bootstrap {
    let d = |name: &str| Destination {
        driver: "file".into(),
        socket: PathBuf::from(format!("/nonexistent/{name}.sock")),
    };
    Bootstrap {
        boundary: "dev".into(),
        start_timeout: Duration::from_secs(5),
        start_timeout_set: true,
        config_source: d("config-source"),
        secret_source: d("secret-source"),
        durable: d("durable"),
        temp: d("temp"),
        publishers_ignored: false,
    }
}
