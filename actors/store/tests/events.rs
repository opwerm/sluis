#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The block's events as store@'s audit facts (`AuditEvents`, the events hook; ADR 0005, "Rules", "The snapshot" and "A failed
//! reload"): `store.start` names the boundary, the drivers and every document in force; a reload that swaps a new set in is
//! `store.reload` with the whole set; a refused reload is `store.reload.refused` and a journal line, once for a document that
//! stays refused, never with a value.

mod common;

use std::sync::Arc;

use atoom_blocks_state::Reloaded;
use atoom_blocks_state::atoom::state::v1alpha1::Class;
use common::*;
use store::audit::AuditEvent;

/// The kinds of the config documents, in the order the block reports them: the order of the declarations, sluis's then
/// audit's.
fn config_kinds() -> Vec<(String, String)> {
    store::host::declarations()
        .unwrap()
        .into_iter()
        .flat_map(|d| d.kinds)
        .filter(|k| k.class.as_known() == Some(Class::CLASS_CONFIG))
        .map(|k| (k.name, k.segment))
        .collect()
}

/// The SHA-384 of a payload in lower-case hex, as `sha384sum` prints it for the reviewed file.
fn sha384(payload: &[u8]) -> String {
    config_support::sha384_hex(payload)
}

fn fields(e: &AuditEvent) -> Vec<(&'static str, String)> {
    e.fields.clone()
}

/// verifies: REQ-DATA-085
/// `store.start` is one fact: the boundary, the driver of each of the four ports of the bootstrap file, and every config
/// document in force, each with its kind, its revision (1 at a start: the block counts it, no document carries one) and the
/// SHA-384 of its payload, which is the digest of the reviewed file.
#[tokio::test]
async fn the_start_names_the_boundary_the_drivers_and_every_document() {
    let f = F::new().await;
    assert_eq!(f.start_facts.len(), 1, "{:?}", f.start_facts);
    let start = &f.start_facts[0];
    assert_eq!(
        (start.action, start.failure, start.reason.as_str()),
        ("store.start", false, "")
    );
    let mut want = vec![("boundary", BOUNDARY.to_owned())];
    want.extend(DRIVERS.iter().map(|(p, d)| (*p, (*d).to_owned())));
    assert_eq!(fields(start), want);
    let kinds = config_kinds();
    assert_eq!(kinds.len(), config_support::LOCAL.len());
    assert_eq!(start.documents.len(), kinds.len());
    for (d, (name, segment)) in start.documents.iter().zip(&kinds) {
        assert_eq!(&d.kind, name);
        assert_eq!(d.seq, 1, "{name}");
        assert_eq!(
            d.sha384,
            sha384(config_support::local(segment).as_bytes()),
            "{name}"
        );
    }
    assert!(f.audit().is_empty(), "nothing but the start was told");
}

/// verifies: REQ-DATA-086
/// A reload that swaps a new set in is `store.reload`, with the boundary and the whole set in force (not only the documents
/// that changed: a reviewer matches the set to the reviewed branch), and no driver. A reload that finds every document the
/// one in force tells nothing.
#[tokio::test]
async fn a_reload_after_a_document_changes_is_one_store_reload_with_the_whole_set() {
    let f = F::new().await;
    assert_eq!(f.reload().await, Reloaded::Unchanged);
    assert!(f.audit().is_empty());

    let text = config_support::local("token-lifetime").replace("\"600s\"", "\"300s\"");
    f.docs.set("token-lifetime", text.as_bytes());
    assert!(matches!(f.reload().await, Reloaded::Applied(_)));
    let facts = f.audit();
    assert_eq!(facts.len(), 1, "{facts:?}");
    let r = &facts[0];
    assert_eq!((r.action, r.failure), ("store.reload", false));
    assert_eq!(fields(r), [("boundary", BOUNDARY.to_owned())]);
    assert_eq!(r.documents.len(), config_kinds().len());
    let tl = r
        .documents
        .iter()
        .find(|d| d.kind == "TokenLifetime")
        .unwrap();
    assert_eq!((tl.seq, tl.sha384.clone()), (2, sha384(text.as_bytes())));
    assert!(
        r.documents
            .iter()
            .filter(|d| d.kind != "TokenLifetime")
            .all(|d| d.seq == 1)
    );
    // Read again, nothing changed: no fact.
    assert_eq!(f.reload().await, Reloaded::Unchanged);
    assert_eq!(f.audit().len(), 1);
}

/// A journal that keeps what is written to it.
#[derive(Clone, Default)]
struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Journal {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Journal {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// verifies: REQ-DATA-084, REQ-DATA-082
/// A refused reload keeps the snapshot in force, and is one `store.reload.refused` fact (the boundary, the document and the
/// rule broken, never a value) and one journal line: the same bad document read again at the next reload is not told again.
/// A set that loads clears it, so the next refusal is told.
#[tokio::test]
async fn a_refused_reload_is_one_fact_and_one_journal_line_until_a_set_loads() {
    let journal = Journal::default();
    let w = journal.clone();
    // The test runs on one thread, so the reload's journal line is this subscriber's.
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish(),
    );
    // While the process has one subscriber, tracing asks only the thread that meets a line first whether the line is wanted,
    // and keeps the answer: a test beside this one, which has no subscriber, would turn the line off here too. With a second
    // subscriber alive it asks them all.
    let _second = tracing::Dispatch::new(tracing_subscriber::registry());
    let f = F::new().await;
    const MARK: &str = "zq-marker-77c1";
    let bad = || {
        f.docs.edit("key-plan", |v| {
            v["default"]["cache_ttl"] = serde_json::Value::from(MARK);
        });
    };
    bad();
    for _ in 0..3 {
        assert!(matches!(f.reload().await, Reloaded::Refused(_)));
    }
    let facts = f.audit();
    assert_eq!(
        facts.len(),
        1,
        "one fact for one refused document: {facts:?}"
    );
    let r = &facts[0];
    assert_eq!(
        (r.action, r.failure, r.reason.as_str()),
        ("store.reload.refused", true, "config")
    );
    let names: Vec<_> = r.fields.iter().map(|(k, _)| *k).collect();
    assert_eq!(names, ["boundary", "document", "why"]);
    assert_eq!(r.fields[1].1, "KeyPlan");
    assert!(r.documents.is_empty());
    assert!(!format!("{facts:?}").contains(MARK), "{facts:?}");
    let text = journal.text();
    assert_eq!(
        text.matches("config reload refused").count(),
        1,
        "one journal line: {text}"
    );
    assert!(text.contains("ERROR") && text.contains("KeyPlan"), "{text}");
    assert!(!text.contains(MARK), "no value in the journal: {text}");

    // The snapshot in force stays.
    f.as_("key");
    assert_eq!(
        f.get("key-plan", "", "default").await.unwrap().item.version,
        1
    );

    // A good document loads and is told; the same bad one after it is told again.
    f.docs.edit("key-plan", |v| {
        v["default"]["cache_ttl"] = serde_json::Value::from("600s");
    });
    assert!(matches!(f.reload().await, Reloaded::Applied(_)));
    bad();
    assert!(matches!(f.reload().await, Reloaded::Refused(_)));
    assert!(matches!(f.reload().await, Reloaded::Refused(_)));
    let actions: Vec<_> = f.audit().iter().map(|e| e.action).collect();
    assert_eq!(
        actions,
        [
            "store.reload.refused",
            "store.reload",
            "store.reload.refused"
        ]
    );
    assert_eq!(journal.text().matches("config reload refused").count(), 2);
}

/// A reload that a rule of the set refuses (the Boundary names another boundary than the bootstrap file's) is told with the
/// rule and no document, since no one document is at fault; the snapshot in force stays.
#[tokio::test]
async fn a_reload_refused_by_a_rule_of_the_set_is_told_without_a_document() {
    let f = F::new().await;
    f.docs.edit("boundary", |v| {
        v["default"]["name"] = serde_json::Value::from("prod");
    });
    assert!(matches!(f.reload().await, Reloaded::Refused(_)));
    let facts = facts_of(&f.audit(), "store.reload.refused");
    assert_eq!(facts.len(), 1, "{:?}", f.audit());
    let names: Vec<_> = facts[0].fields.iter().map(|(k, _)| *k).collect();
    assert_eq!(names, ["boundary", "why"]);
    assert!(
        facts[0].fields[1].1.contains("Boundary"),
        "{:?}",
        facts[0].fields
    );
    assert!(!facts[0].fields[1].1.contains("prod"), "{:?}", facts[0]);
}
