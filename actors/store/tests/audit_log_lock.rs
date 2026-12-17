#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The lock mode of an `AuditLog` is declared and is one of the three of ADR 0029 "Lock modes": the block reads the document
//! into the kind's message, whose rules hold the word (proto/sluis/config/v2alpha1/config.proto), and the offline check says
//! which mode a set that passes runs with.

mod config_support;

use config_support::{bootstrap, local, put, write_local};
use store::config::offline::{self, Check};

/// The checks of the local set with the `AuditLog` document whose `lock_mode` is `mode` (None: no `lock_mode` at all).
fn checks(mode: Option<serde_json::Value>) -> Vec<Check> {
    let dir = tempfile::tempdir().unwrap();
    write_local(dir.path());
    let mut v: serde_json::Value = serde_json::from_str(local("audit-log")).unwrap();
    assert_eq!(v["default"]["lock_mode"], "none", "the fixture changed");
    match mode {
        Some(m) => v["default"]["lock_mode"] = m,
        None => {
            v["default"].as_object_mut().unwrap().remove("lock_mode");
        }
    }
    put(dir.path(), "audit-log", &serde_json::to_vec(&v).unwrap());
    offline::load_dir(dir.path(), &bootstrap(), false).0
}

fn audit_log_check(c: &[Check]) -> &Check {
    c.iter()
        .find(|c| c.name == "document" && c.path == "AuditLog")
        .unwrap()
}

/// The log store is a blob store with an explicit lock mode: each of the three is taken as written and reported, and a
/// document with none, an empty one, another word, another case or another type is no `AuditLog`.
///
/// verifies: REQ-AUDIT-008, REQ-AUDIT-028
#[test]
fn an_audit_log_declares_its_lock_mode_as_none_removable_or_compliance() {
    for mode in ["none", "removable", "compliance"] {
        let c = checks(Some(mode.into()));
        assert_eq!(audit_log_check(&c).result, "ok", "{mode}: {c:?}");
        let lock = c.iter().find(|c| c.name == offline::LOCK_MODE).unwrap();
        assert_eq!(lock.rule, mode);
    }
    for bad in [
        Some("".into()),
        Some("governance".into()),
        Some("Compliance".into()),
        Some(true.into()),
        None,
    ] {
        let c = checks(bad.clone());
        let doc = audit_log_check(&c);
        assert_eq!(doc.result, "fail", "{bad:?}: {c:?}");
        assert!(
            doc.rule.contains("default"),
            "{bad:?}: the rule names the item: {}",
            doc.rule
        );
        assert!(
            !c.iter().any(|c| c.name == offline::LOCK_MODE),
            "{bad:?}: a refused set reports no lock mode"
        );
    }
}
