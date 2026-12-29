#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The config of store@ is plain documents, trusted by the path that delivers them (atoom record 0052): no document is signed
//! and no key is pinned. A plain document is accepted at the start, on a reload and by the offline check; a signed one (a
//! JWS) is refused in all three as not plain; and a document that is malformed is refused on a reload while the value in force
//! is kept. The same cases hold in Go for key@ (`actors/key/internal/keyd`).

mod common;

use atoom_blocks_state::Reloaded;
use common::config_support::{self, local, signed};
use common::*;
use serde_json::Value;
use store::config::offline;

/// The value of the item of the kind that `key` reads, and its version.
async fn key_plan(f: &F) -> (Vec<u8>, u64) {
    f.as_("key");
    let got = f.get("key-plan", "", "default").await.unwrap();
    (got.item.value.to_vec(), got.item.version)
}

/// A plain document is the payload itself: the start reads it, the item is the kind's message with the revision 1, and the
/// offline check passes the same set and hands out the bytes of the file.
#[tokio::test]
async fn a_plain_document_is_accepted_at_the_start_and_by_the_offline_check() {
    let f = F::new().await;
    let (value, version) = key_plan(&f).await;
    assert!(!value.is_empty());
    assert_eq!(version, 1);

    let dir = tempfile::tempdir().unwrap();
    config_support::write_local(dir.path());
    let (checks, docs) = offline::load_dir(dir.path(), &config_support::bootstrap(), true);
    assert_eq!(
        checks.last().map(|c| (c.name, c.result)),
        Some(("set", "ok")),
        "{checks:?}"
    );
    let plan = docs.iter().find(|d| d.kind.name == "KeyPlan").unwrap();
    assert_eq!(plan.payload, local("key-plan").as_bytes());
}

/// A JWS in the source is not a plain document and the block does not read it as one: the start is refused, with no value of
/// the document in the message.
#[tokio::test]
async fn a_signed_document_is_refused_at_the_start_as_not_plain() {
    const MARK: &str = "zq-marker-5e0b";
    let p = Parts::new();
    let mut v: Value = serde_json::from_str(local("key-plan")).unwrap();
    v["default"]["cache_ttl"] = "900s".into();
    v["default"][MARK] = MARK.into();
    p.docs
        .set("key-plan", &signed(&serde_json::to_vec(&v).unwrap()));
    let Err(why) = F::start(p).await.map(|_| ()) else {
        panic!("the block started over a signed document");
    };
    assert!(why.contains("not a plain document"), "{why}");
    assert!(!why.contains(MARK), "a value was printed: {why}");
}

/// A signed document that replaces a plain one on a reload is refused as not plain and the document in force stays.
#[tokio::test]
async fn a_signed_document_is_refused_on_a_reload_and_the_value_in_force_is_kept() {
    let f = F::new().await;
    let before = key_plan(&f).await;
    let mut v: Value = serde_json::from_str(local("key-plan")).unwrap();
    v["default"]["cache_ttl"] = "600s".into();
    f.docs
        .set("key-plan", &signed(&serde_json::to_vec(&v).unwrap()));
    let Reloaded::Refused(why) = f.reload().await else {
        panic!("a signed document was taken on a reload");
    };
    assert!(why.to_string().contains("not a plain document"), "{why}");
    assert_eq!(key_plan(&f).await, before);
    let refused = facts_of(&f.audit(), "store.reload.refused");
    assert_eq!(refused.len(), 1, "{:?}", f.audit());
}

/// A signed document is a failed check of the offline check, with the kind, and no set.
#[test]
fn a_signed_document_fails_the_offline_check_as_not_plain() {
    let dir = tempfile::tempdir().unwrap();
    config_support::write_local(dir.path());
    config_support::put(
        dir.path(),
        "key-plan",
        &signed(local("key-plan").as_bytes()),
    );
    let (checks, docs) = offline::load_dir(dir.path(), &config_support::bootstrap(), true);
    assert!(docs.is_empty());
    let failed: Vec<_> = checks.iter().filter(|c| c.result == "fail").collect();
    assert_eq!(failed.len(), 1, "{checks:?}");
    assert_eq!(
        (failed[0].name, failed[0].path.as_str()),
        ("document", "KeyPlan")
    );
    assert!(
        failed[0].rule.contains("not a plain document"),
        "{checks:?}"
    );
}

/// There is no way to name the address of a key set for the clusters of programs, in an entry or beside them, so nothing can
/// ever fetch one: the document is refused, and the value is not printed.
///
/// verifies: REQ-KEYS-312
#[test]
fn an_address_of_a_key_set_for_the_clusters_of_programs_is_refused() {
    let address = "https://kubernetes.home.local.test/openid/v1/jwks";
    let good: Value = serde_json::from_str(local("program-trust")).unwrap();
    let mut entry = good.clone();
    entry["default"]["issuers"][0]["jwks_uri"] = address.into();
    // Also in the place of the keys.
    let mut only = entry.clone();
    only["default"]["issuers"][0]
        .as_object_mut()
        .unwrap()
        .remove("keys");
    let mut beside = good;
    beside["default"]["jwks_uri"] = address.into();
    for doc in [entry, only, beside] {
        let dir = tempfile::tempdir().unwrap();
        config_support::write_local(dir.path());
        config_support::put(
            dir.path(),
            "program-trust",
            &serde_json::to_vec(&doc).unwrap(),
        );
        let (checks, docs) = offline::load_dir(dir.path(), &config_support::bootstrap(), true);
        assert!(docs.is_empty());
        let failed: Vec<_> = checks.iter().filter(|c| c.result == "fail").collect();
        assert_eq!(failed.len(), 1, "{checks:?}");
        assert_eq!(
            (failed[0].name, failed[0].path.as_str()),
            ("document", "ProgramTrust")
        );
        assert!(!format!("{checks:?}").contains(address), "{checks:?}");
    }
}

/// A document that is not the kind's message (not JSON, a field the message does not have, a value of the wrong type) is
/// refused on a reload, and the value in force and its revision stay, whatever the document is. A good document after it
/// loads, and the revision moves.
#[tokio::test]
async fn a_malformed_document_is_refused_on_a_reload_and_the_value_in_force_is_kept() {
    let f = F::new().await;
    let before = key_plan(&f).await;
    let mut unknown: Value = serde_json::from_str(local("key-plan")).unwrap();
    unknown["default"]["no_such_field"] = true.into();
    let mut wrong: Value = serde_json::from_str(local("key-plan")).unwrap();
    wrong["default"]["cache_ttl"] = "not a duration".into();
    for (name, doc) in [
        ("not JSON", b"this is not a document".to_vec()),
        ("empty", Vec::new()),
        (
            "a field the message has not",
            serde_json::to_vec(&unknown).unwrap(),
        ),
        (
            "a value of the wrong type",
            serde_json::to_vec(&wrong).unwrap(),
        ),
    ] {
        f.docs.set("key-plan", &doc);
        assert!(
            matches!(f.reload().await, Reloaded::Refused(_)),
            "{name}: the reload took the document"
        );
        assert_eq!(key_plan(&f).await, before, "{name}");
    }
    f.docs.edit("key-plan", |v| {
        v["default"]["cache_ttl"] = "600s".into();
    });
    assert!(matches!(f.reload().await, Reloaded::Applied(_)));
    let after = key_plan(&f).await;
    assert_ne!(after.0, before.0);
    assert_eq!(after.1, 2);
}
