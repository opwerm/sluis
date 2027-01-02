#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `MaintenanceMode` in the serving store@: read once at the start, it refuses every write of every actor and leaves reads
//! as they are; and no caller of the socket can write it.

mod common;

use std::cell::RefCell;

use buffa::Message as _;
use common::*;
use connectrpc::error::ErrorCode;
use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState, Verb as WriteVerb};
use sluis_registry::{Class, Scope};
use store::run::closed_as_read;

const ITEM: &str = "dev/-/maintenance-mode/default";
const VERBS: [WriteVerb; 4] = [
    WriteVerb::CREATE,
    WriteVerb::UPDATE,
    WriteVerb::DELETE,
    WriteVerb::APPLY,
];

fn mode(state: MaintenanceState) -> Vec<u8> {
    MaintenanceMode {
        state: state.into(),
        ..MaintenanceMode::default()
    }
    .encode_to_vec()
}

/// The fixture over a durable store that holds `item` as `MaintenanceMode`, and a person.
async fn with_item(item: Option<&[u8]>) -> F {
    let p = Parts::new();
    if let Some(item) = item {
        put_raw(&p.durable, ITEM, item).await;
    }
    put_raw(&p.durable, "dev/acme/person/p1", &sealed()).await;
    F::start(p).await.unwrap()
}

/// A write that the rules allow when the store is open.
async fn a_write(f: &F) -> Result<(), connectrpc::ConnectError> {
    f.as_("session");
    let grant = f.grant("session", &["acme"], &["create"], 60);
    let one = op(WriteVerb::CREATE, "person", "acme", "p2", &sealed());
    f.write(vec![one], &grant).await.map(|_| ())
}

/// verifies: REQ-DATA-051
#[tokio::test]
async fn while_restoring_every_write_of_every_actor_is_refused() {
    let f = with_item(Some(&mode(MaintenanceState::MAINTENANCE_STATE_RESTORING))).await;
    let before = (f.durable_keys().await, f.temp_keys().await);
    let kinds: Vec<_> = sluis_registry::kinds()
        .iter()
        .filter(|k| matches!(k.class, Class::Durable | Class::Temp))
        .collect();
    let callers = sluis_registry::callers_of("store");
    assert!(
        callers.len() > 10 && kinds.len() > 40,
        "a sweep over nothing"
    );
    for caller in callers {
        f.as_(caller);
        for k in &kinds {
            let tenant = if k.scope == Scope::BoundaryTenant {
                "acme"
            } else {
                ""
            };
            for verb in VERBS {
                let one = op(verb, k.segment, tenant, "default", &sealed());
                refused(
                    f.write(vec![one], &[]).await,
                    ErrorCode::FailedPrecondition,
                    "maintenance",
                );
            }
        }
    }
    assert_eq!((f.durable_keys().await, f.temp_keys().await), before);
    let audit = f.audit();
    assert!(!audit.is_empty());
    assert!(
        audit
            .iter()
            .all(|e| e.action == "store.refused" && e.reason == "maintenance")
    );
}

/// verifies: REQ-DATA-051
#[tokio::test]
async fn while_restoring_reads_keep_their_rules() {
    let f = with_item(Some(&mode(MaintenanceState::MAINTENANCE_STATE_RESTORING))).await;
    f.as_("session");
    assert!(f.get("person", "acme", "p1").await.is_ok());
    assert_eq!(f.list_of("person", "acme").await.unwrap().items.len(), 1);
    f.as_("ssh-ca");
    refused(
        f.get("person", "acme", "p1").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
}

/// verifies: REQ-DATA-051
#[tokio::test]
async fn no_item_and_the_state_open_are_normal_service() {
    let open = mode(MaintenanceState::MAINTENANCE_STATE_OPEN);
    for item in [None, Some(&open[..])] {
        let f = with_item(item).await;
        a_write(&f).await.unwrap();
    }
}

/// verifies: REQ-DATA-051
#[tokio::test]
async fn a_state_that_is_unset_or_unreadable_closes_the_store() {
    let unset = mode(MaintenanceState::MAINTENANCE_STATE_UNSPECIFIED);
    for item in [&unset[..], &[0x08, 0x09], &[0xff, 0xff]] {
        let f = with_item(Some(item)).await;
        refused(
            a_write(&f).await,
            ErrorCode::FailedPrecondition,
            "maintenance",
        );
    }
}

/// The item is read once: what is written under it later counts from the next start.
#[tokio::test]
async fn the_item_is_read_at_the_start() {
    let f = with_item(None).await;
    f.put_durable_raw(ITEM, &mode(MaintenanceState::MAINTENANCE_STATE_RESTORING))
        .await;
    a_write(&f).await.unwrap();
}

/// The registry gives the writes of the kind to the actor `store`, which is not a caller of its own socket, and reads to
/// every other actor. So the only writer is a program that does not go through the socket.
#[tokio::test]
async fn no_caller_of_the_socket_writes_maintenance_mode() {
    let f = F::new().await;
    let value = mode(MaintenanceState::MAINTENANCE_STATE_OPEN);
    assert!(!sluis_registry::may_call("store", "store"));
    for caller in sluis_registry::callers_of("store").iter().chain(&["store"]) {
        f.as_(caller);
        for verb in VERBS {
            let one = op(verb, "maintenance-mode", "", "default", &value);
            let why = if *caller == "store" {
                "call_graph"
            } else {
                "rule"
            };
            refused(
                f.write(vec![one], &[]).await,
                ErrorCode::PermissionDenied,
                why,
            );
        }
    }
    assert!(f.durable_keys().await.is_empty());
}

/// verifies: REQ-DATA-051
#[tokio::test]
async fn a_driver_that_does_not_answer_is_not_an_absent_item() {
    let dir = tempfile::tempdir().unwrap();
    let durable = sluis_kit::dial(&dir.path().join("no-durable.sock"));
    assert!(
        store::maintenance::closed(&durable, BOUNDARY)
            .await
            .is_err()
    );
}

/// A restore that begins while store@ starts: what was built open is not served, and what is served is built closed. An
/// item that cannot be read stops the start, at either read.
///
/// verifies: REQ-DATA-051
#[tokio::test]
async fn a_restore_that_begins_during_the_start_closes_what_is_served() {
    // The answers of the reads in order, and what is built: closed or not.
    async fn start(reads: &[Option<bool>]) -> (Option<bool>, Vec<bool>) {
        let reads = RefCell::new(reads.iter());
        let built = RefCell::new(Vec::new());
        let served = closed_as_read(
            async || {
                let read = *reads.borrow_mut().next().expect("no further read");
                read.ok_or_else(|| anyhow::anyhow!("unread"))
            },
            async |closed| {
                built.borrow_mut().push(closed);
                Ok(closed)
            },
        )
        .await
        .ok();
        (served, built.into_inner())
    }
    assert_eq!(
        start(&[Some(false), Some(false)]).await,
        (Some(false), vec![false])
    );
    assert_eq!(
        start(&[Some(false), Some(true)]).await,
        (Some(true), vec![false, true])
    );
    // Closed stays closed until the next start, whatever a later read would say.
    assert_eq!(start(&[Some(true)]).await, (Some(true), vec![true]));
    assert_eq!(start(&[None]).await, (None, vec![]));
    assert_eq!(start(&[Some(false), None]).await, (None, vec![false]));
}
