#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! sluis's rules on every call of store@, the host of atoom's state block (ADR 0005, ADR 0066), over the kit's transport and
//! through the bridge: the rule matrix, the one writer, the self-scoped ids, the sealed grant and key@'s own writes, the
//! purposes of an envelope and of a wrap, the kinds that only grow, the config and secret kinds, and the audit fact of every
//! refusal. The mechanics under them (the address, the scope, the TTL, the batch, the version, the index, the listing, the
//! watch, the signed documents) are the block's, which atoom's conformance kit proves.

mod common;

use std::sync::atomic::Ordering;

use atoom_blocks_state::atoom::state::v1alpha1::{
    Address as StateAddress, ExportRequest, Item, ListTenantsRequest, RestoreRequest,
};
use buffa::Message as _;
use common::*;
use connectrpc::error::ErrorCode;
use serde_json::Value;
use sluis_proto::sluis::config::v2alpha1 as pb;
use sluis_proto::sluis::store::v2alpha1::{GetRequest, GetResponse, ListRequest, Verb};
use sluis_registry::{Class, Scope};

const WRITES: [&str; 4] = ["create", "update", "delete", "apply"];

/// The test clock's start, as the seconds of a timestamp.
fn t0() -> i64 {
    i64::try_from(T0).unwrap()
}

fn g(f: &F) -> Vec<u8> {
    f.grant("session", &["acme"], &WRITES, 60)
}

/// verifies: REQ-DATA-047
#[tokio::test]
async fn no_rule_means_denied_and_the_refusal_is_audited_without_the_id() {
    let f = F::new().await;
    // exporter reads Person but never writes it.
    f.as_("exporter");
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "person",
                "acme",
                "secret-looking-id",
                &sealed(),
            )],
            &g(&f),
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    // An actor with no rule on the kind at all.
    f.as_("ssh-ca");
    refused(
        f.get("person", "acme", "x").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    let events = f.audit();
    assert_eq!(events.len(), 2, "{events:?}");
    let e = &events[0];
    assert_eq!(
        (e.action, e.failure, e.reason.as_str()),
        ("store.refused", true, "rule")
    );
    assert_eq!(
        e.fields,
        vec![
            ("caller", "exporter".to_owned()),
            ("kind", "Person".to_owned()),
            ("verb", "create".to_owned()),
            ("code", "permission_denied".to_owned())
        ]
    );
    assert!(!format!("{events:?}").contains("secret-looking-id"));
}

/// verifies: REQ-DATA-005
#[tokio::test]
async fn a_self_scoped_kind_takes_only_ids_under_the_callers_name() {
    let f = F::new().await;
    f.as_("exchange");
    // ReplayGuard is self-scoped: the id starts with the writing actor.
    let ok = with_ttl(
        op(Verb::CREATE, "replay-guard", "", "exchange/jti-1", b"h"),
        60,
    );
    f.write(vec![ok], &[]).await.unwrap();
    for id in ["session/jti-1", "exchangex/jti", "exchange", "jti-1"] {
        let bad = with_ttl(op(Verb::CREATE, "replay-guard", "", id, b"h"), 60);
        refused(
            f.write(vec![bad], &[]).await,
            ErrorCode::PermissionDenied,
            "writer",
        );
    }
    // Reads are bound the same way.
    refused(
        f.get("replay-guard", "", "session/jti-1").await,
        ErrorCode::PermissionDenied,
        "writer",
    );
    assert!(f.get("replay-guard", "", "exchange/jti-1").await.is_ok());
    // A spent grant is tenant-scoped and self-scoped: both rules apply.
    let spent = with_ttl(
        op(Verb::CREATE, "spent-grant", "acme", "session/g1", b"h"),
        60,
    );
    refused(
        f.write(vec![spent], &g(&f)).await,
        ErrorCode::PermissionDenied,
        "writer",
    );
}

/// session and exchange create the mark of a client assertion under one name, once over both, and may do nothing else with it.
///
/// verifies: REQ-DATA-005, REQ-CLIENT-056
#[tokio::test]
async fn a_client_assertion_is_marked_once_over_the_two_actors_that_take_one() {
    let f = F::new().await;
    let mark = |verb, id: &str| with_ttl(op(verb, "replay-guard", "", id, b"h"), 60);
    for (first, second) in [("session", "exchange"), ("exchange", "session")] {
        let id = format!("client-assertion/{first}-1");
        f.as_(first);
        f.write(vec![mark(Verb::CREATE, &id)], &[]).await.unwrap();
        for caller in [first, second] {
            f.as_(caller);
            assert_eq!(
                f.write(vec![mark(Verb::CREATE, &id)], &[])
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::AlreadyExists,
                "{caller}"
            );
            for verb in [Verb::UPDATE, Verb::APPLY, Verb::DELETE] {
                refused(
                    f.write(vec![mark(verb, &id)], &[]).await,
                    ErrorCode::PermissionDenied,
                    "writer",
                );
            }
            refused(
                f.get("replay-guard", "", &id).await,
                ErrorCode::PermissionDenied,
                "writer",
            );
        }
        for id in [
            "client-assertion",
            "client-assertion/",
            "client-assertionx/1",
        ] {
            assert!(
                f.write(vec![mark(Verb::CREATE, id)], &[]).await.is_err(),
                "{id}"
            );
        }
    }
    // An actor that authenticates no client makes none.
    f.as_("entry");
    refused(
        f.write(vec![mark(Verb::CREATE, "client-assertion/e")], &[])
            .await,
        ErrorCode::PermissionDenied,
        "writer",
    );
}

/// verifies: REQ-DATA-026, REQ-DATA-027
#[tokio::test]
async fn a_tenant_write_without_a_good_grant_is_refused() {
    let f = F::new().await;
    f.as_("session");
    let one = |t: &str| vec![op(Verb::CREATE, "person", t, "p1", &sealed())];

    // missing
    refused(
        f.write(one("acme"), &[]).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // not a grant key@ opens
    refused(
        f.write(one("acme"), b"garbage").await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // for another tenant
    let other = f.grant("session", &["globex"], &WRITES, 60);
    refused(
        f.write(one("acme"), &other).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // made for another actor
    let held = f.grant("exchange", &["acme"], &WRITES, 60);
    refused(
        f.write(one("acme"), &held).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // another boundary
    let b = f.grant_with(|g| g.boundary = "prod".into());
    refused(
        f.write(one("acme"), &b).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // not allowing the verb
    let v = f.grant("session", &["acme"], &["update", "delete", "apply"], 60);
    refused(
        f.write(one("acme"), &v).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // every tenant is for audit reads; a write never accepts it
    let star = f.grant("session", &["*"], &WRITES, 60);
    refused(
        f.write(one("acme"), &star).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    let star_and = f.grant("session", &["acme", "*"], &WRITES, 60);
    refused(
        f.write(one("acme"), &star_and).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // no expiry at all
    let none = f.grant_with(|g| g.expires_at = Default::default());
    refused(
        f.write(one("acme"), &none).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // expired
    let old = f.grant("session", &["acme"], &WRITES, -1);
    refused(
        f.write(one("acme"), &old).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // nothing was written by any of them
    assert!(f.durable_keys().await.is_empty());

    // a good one
    let ok = g(&f);
    f.write(one("acme"), &ok).await.unwrap();
    assert_eq!(f.durable_keys().await, ["dev/acme/person/p1"]);
}

/// The grant of the removal of a passkey deletes a passkey and nothing else that `session` writes for the tenant, and a grant of
/// another action keeps what it had.
///
/// verifies: REQ-SUBJ-079
#[tokio::test]
async fn the_grant_of_a_passkey_removal_deletes_no_other_kind() {
    let f = F::new().await;
    f.as_("session");
    let others = ["person", "person-hold", "upstream-link", "browser-session"];
    let mut ops = vec![op(
        Verb::CREATE,
        "staff-passkey",
        "acme",
        "k1",
        &sealed_for("staff-passkey"),
    )];
    for kind in others {
        let o = op(Verb::CREATE, kind, "acme", "x1", &sealed_for(kind));
        ops.push(if kind == "browser-session" {
            with_ttl(o, 60)
        } else {
            o
        });
    }
    for o in ops {
        f.write(vec![o], &g(&f)).await.unwrap();
    }
    let removal = f.grant_with(|g| {
        g.action = "person.passkey_remove".into();
        g.store_verbs = vec!["delete".into(), "list".into()];
    });
    let passkey = || op(Verb::DELETE, "staff-passkey", "acme", "k1", b"");
    for kind in others {
        let other = || op(Verb::DELETE, kind, "acme", "x1", b"");
        refused(
            f.write(vec![other()], &removal).await,
            ErrorCode::PermissionDenied,
            "grant",
        );
        // Nor beside a passkey: the batch is refused whole.
        refused(
            f.write(vec![passkey(), other()], &removal).await,
            ErrorCode::PermissionDenied,
            "grant",
        );
        assert!(f.get(kind, "acme", "x1").await.is_ok(), "{kind}");
    }
    f.write(vec![passkey()], &removal).await.unwrap();
    // The grant of the re-seal writes the records of people again, and no other kind of the tenant (ADR 0115).
    let rewrap = f.grant_with(|g| {
        g.action = "person.rewrap".into();
        g.store_verbs = vec!["list".into(), "update".into()];
    });
    let records = [
        "person",
        "person-hold",
        "person-name",
        "staff-passkey",
        "upstream-link",
    ];
    for kind in others.into_iter().filter(|k| *k != "browser-session") {
        let again = || {
            let mut o = op(Verb::UPDATE, kind, "acme", "x1", &sealed_for(kind));
            o.if_version = 1;
            o
        };
        let r = f.write(vec![again()], &rewrap).await;
        if records.contains(&kind) {
            r.unwrap_or_else(|e| panic!("{kind}: {e:?}"));
        } else {
            refused(r, ErrorCode::PermissionDenied, "grant");
        }
    }
    // The end of a person's sessions deletes a browser session as before.
    let end = f.grant_with(|g| g.action = "session.end".into());
    f.write(
        vec![op(Verb::DELETE, "browser-session", "acme", "x1", b"")],
        &end,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_grant_expiring_between_two_requests_is_not_served_from_the_cache() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 30);
    f.write(
        vec![op(Verb::CREATE, "person", "acme", "p1", &sealed())],
        &grant,
    )
    .await
    .unwrap();
    f.advance(31);
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p2", &sealed())],
            &grant,
        )
        .await,
        ErrorCode::PermissionDenied,
        "grant",
    );
}

#[tokio::test]
async fn a_batch_costs_one_open_of_the_grant() {
    let f = F::new().await;
    f.as_("session");
    let grant = g(&f);
    let ops = vec![
        op(Verb::CREATE, "person", "acme", "p1", &sealed()),
        op(Verb::CREATE, "person", "acme", "p2", &sealed()),
        op(Verb::CREATE, "person", "acme", "p3", &sealed()),
    ];
    f.write(ops, &grant).await.unwrap();
    assert_eq!(f.key.opens.load(Ordering::SeqCst), 1);
    // The next write of the same request is served from the cache until the grant expires.
    f.write(
        vec![op(Verb::CREATE, "person", "acme", "p4", &sealed())],
        &grant,
    )
    .await
    .unwrap();
    assert_eq!(f.key.opens.load(Ordering::SeqCst), 1);
}

/// verifies: REQ-DATA-026, REQ-DATA-049
#[tokio::test]
async fn one_operation_for_another_tenant_refuses_the_whole_batch() {
    let f = F::new().await;
    f.as_("session");
    let ops = vec![
        op(Verb::CREATE, "person", "acme", "p1", &sealed()),
        op(Verb::CREATE, "person", "globex", "p2", &sealed()),
    ];
    refused(
        f.write(ops, &g(&f)).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    assert!(f.durable_keys().await.is_empty());
}

#[tokio::test]
async fn key_unreachable_fails_closed() {
    let f = F::new().await;
    f.as_("session");
    f.key.down.store(true, Ordering::SeqCst);
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p1", &sealed())],
            &g(&f),
        )
        .await,
        ErrorCode::Unavailable,
        "engine",
    );
    assert!(f.durable_keys().await.is_empty());
}

/// The end of a session chain and the logout token that is owed for it are one batch of `session` (ADR 0060): the delete of
/// a tenant's chain under the grant, and the create of a boundary-scoped `LogoutDelivery`. A batch refused for either writes
/// neither.
#[tokio::test]
async fn a_chain_ends_and_its_logout_delivery_is_written_in_one_batch() {
    let f = F::new().await;
    f.as_("session");
    let chain = with_ttl(
        op(
            Verb::CREATE,
            "session-chain",
            "acme",
            "s1",
            &sealed_for("session-chain"),
        ),
        3600,
    );
    f.write(vec![chain], &g(&f)).await.unwrap();
    let indexed = |o, state: &[u8]| {
        with_index(
            with_index(with_ttl(o, 86_400), "by_state", state),
            "by_subject",
            &[7; 32],
        )
    };
    let delivery = || {
        indexed(
            op(Verb::CREATE, "logout-delivery", "", "s1", b"owed"),
            b"pending",
        )
    };
    let end = |version| {
        vec![
            with_version(
                op(Verb::DELETE, "session-chain", "acme", "s1", b""),
                version,
            ),
            delivery(),
        ]
    };
    // A version that is not the chain's refuses the whole batch.
    refused(f.write(end(9), &g(&f)).await, ErrorCode::Aborted, "version");
    refused(
        f.get("logout-delivery", "", "s1").await,
        ErrorCode::NotFound,
        "absent",
    );
    f.write(end(1), &g(&f)).await.unwrap();
    refused(
        f.get("session-chain", "acme", "s1").await,
        ErrorCode::NotFound,
        "absent",
    );
    assert_eq!(
        f.get("logout-delivery", "", "s1").await.unwrap().item.value,
        b"owed"
    );
    // The kind has no tenant and its indexes work all the same (ADR 0108). The sender loop has no grant, so it writes with
    // none, and an item whose state changed is found under the new one alone.
    let found = async |index: &str, value: &[u8]| {
        f.list(ListRequest {
            kind: "logout-delivery".into(),
            index: index.into(),
            index_value: value.to_vec(),
            ..ListRequest::default()
        })
        .await
        .unwrap()
        .items
        .len()
    };
    assert_eq!(found("by_state", b"pending").await, 1);
    let done = op(Verb::UPDATE, "logout-delivery", "", "s1", b"told");
    f.write(vec![with_version(indexed(done, b"done"), 1)], b"")
        .await
        .unwrap();
    assert_eq!(found("by_state", b"pending").await, 0);
    assert_eq!(found("by_state", b"done").await, 1);
    assert_eq!(found("by_subject", &[7; 32]).await, 1);
    assert_eq!(found("by_subject", &[8; 32]).await, 0);
}

/// A release of a person removes the version of the hold that it wrote itself (ADR 0099), so a write of the very same bytes
/// must still give a new version: nothing compares the value.
#[tokio::test]
async fn an_update_that_writes_the_same_bytes_still_moves_the_version() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &["create", "update", "delete"], 60);
    let hold = |verb| op(verb, "person-hold", "acme", "p1", &sealed());
    f.write(vec![hold(Verb::CREATE)], &grant).await.unwrap();
    let wrote = f
        .write(vec![with_version(hold(Verb::UPDATE), 1)], &grant)
        .await
        .unwrap();
    assert_eq!(wrote.items[0].version, 2);
    refused(
        f.write(vec![with_version(hold(Verb::DELETE), 1)], &grant)
            .await,
        ErrorCode::Aborted,
        "version",
    );
    assert_eq!(
        f.get("person-hold", "acme", "p1")
            .await
            .unwrap()
            .item
            .version,
        2
    );
}

/// verifies: REQ-DATA-027
#[tokio::test]
async fn a_boundary_scoped_write_needs_no_grant() {
    let f = F::new().await;
    f.as_("exchange");
    f.write(
        vec![with_ttl(
            op(Verb::CREATE, "replay-guard", "", "exchange/a", b"h"),
            60,
        )],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(f.key.opens.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn key_writes_its_wraps_without_a_grant_at_a_tenant_and_at_the_boundary() {
    let f = F::new().await;
    f.as_("key");
    // A tenant's wrap, and the boundary's own wraps at no tenant: one atomic batch.
    let ops = vec![
        op(
            Verb::CREATE,
            "data-key-wrap",
            "acme",
            "data/1/node-1-aaaa",
            b"wrap-1",
        ),
        op(
            Verb::CREATE,
            "data-key-wrap",
            "acme",
            "data/1/node-2-bbbb",
            b"wrap-2",
        ),
        op(
            Verb::CREATE,
            "data-key-wrap",
            "",
            "grant/1/node-1-aaaa",
            b"wrap-3",
        ),
        op(
            Verb::CREATE,
            "data-key-wrap",
            "",
            "cookie/1/node-1-aaaa",
            b"wrap-4",
        ),
        op(
            Verb::CREATE,
            "data-key-wrap",
            "acme",
            "chain/1/node-1-aaaa",
            b"wrap-5",
        ),
    ];
    let done = f.write(ops, &[]).await.unwrap();
    assert_eq!(done.items.len(), 5);
    assert_eq!(done.items[2].address.tenant, "");
    assert_eq!(done.items[4].address.tenant, "acme");
    assert_eq!(
        f.durable_keys().await,
        [
            "dev/-/data-key-wrap/cookie/1/node-1-aaaa",
            "dev/-/data-key-wrap/grant/1/node-1-aaaa",
            "dev/acme/data-key-wrap/chain/1/node-1-aaaa",
            "dev/acme/data-key-wrap/data/1/node-1-aaaa",
            "dev/acme/data-key-wrap/data/1/node-2-bbbb",
        ]
    );
    assert_eq!(
        f.key.opens.load(Ordering::SeqCst),
        0,
        "no grant was asked for"
    );

    // The boundary purposes are at no tenant and the tenant purposes at a tenant.
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "data-key-wrap",
                "",
                "pseudonym/202611/node-1-aaaa",
                b"w",
            )],
            &[],
        )
        .await,
        ErrorCode::InvalidArgument,
        "address",
    );
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "data-key-wrap",
                "acme",
                "grant/1/node-1-aaaa",
                b"w",
            )],
            &[],
        )
        .await,
        ErrorCode::InvalidArgument,
        "address",
    );
    // The chain purpose is a tenant's: the boundary has none.
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "data-key-wrap",
                "",
                "chain/1/node-1-aaaa",
                b"w",
            )],
            &[],
        )
        .await,
        ErrorCode::InvalidArgument,
        "address",
    );
    // So is the purpose of a KV store the boundary's side: a store has no tenant (ADR 0047).
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "data-key-wrap",
                "acme",
                "secret/team/1/node-1-aaaa",
                b"w",
            )],
            &[],
        )
        .await,
        ErrorCode::InvalidArgument,
        "address",
    );
    // And so is the purpose of a program's key (ADR 0093).
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "data-key-wrap",
                "acme",
                "program/photos.root/1/node-1-aaaa",
                b"w",
            )],
            &[],
        )
        .await,
        ErrorCode::InvalidArgument,
        "address",
    );
    // A batch with one taken wrap is refused whole.
    let ops = vec![
        op(
            Verb::CREATE,
            "data-key-wrap",
            "acme",
            "data/2/node-1-aaaa",
            b"w",
        ),
        op(
            Verb::CREATE,
            "data-key-wrap",
            "acme",
            "data/1/node-1-aaaa",
            b"w",
        ),
    ];
    refused(f.write(ops, &[]).await, ErrorCode::AlreadyExists, "taken");
    assert_eq!(f.durable_keys().await.len(), 5);

    // The exporter may read the wraps and nothing else.
    f.as_("exporter");
    assert!(
        f.get("data-key-wrap", "", "grant/1/node-1-aaaa")
            .await
            .is_ok()
    );
    let l = f
        .list(ListRequest {
            kind: "data-key-wrap".into(),
            tenant: "acme".into(),
            ..ListRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(l.items.len(), 3);
    refused(
        f.write(
            vec![op(
                Verb::DELETE,
                "data-key-wrap",
                "acme",
                "data/1/node-1-aaaa",
                b"",
            )],
            &g(&f),
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    // Another actor does not get the exemption: it has no rule on the kind.
    f.as_("session");
    refused(
        f.write(
            vec![op(Verb::CREATE, "data-key-wrap", "acme", "data/3/x", b"w")],
            &[],
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
    );
}

/// verifies: REQ-DATA-020, REQ-DATA-019
#[tokio::test]
async fn a_sealed_value_is_checked_for_its_envelope_and_never_opened() {
    let f = F::new().await;
    f.as_("session");
    let grant = g(&f);
    let create = |v: &[u8]| vec![op(Verb::CREATE, "person", "acme", "p1", v)];
    refused(
        f.write(create(&[1, 1, 0]), &grant).await,
        ErrorCode::InvalidArgument,
        "schema",
    );
    refused(
        f.write(create(&[]), &grant).await,
        ErrorCode::InvalidArgument,
        "schema",
    );
    let mut wrong_version = sealed();
    wrong_version[0] = 2;
    refused(
        f.write(create(&wrong_version), &grant).await,
        ErrorCode::InvalidArgument,
        "schema",
    );
    let mut wrong_purpose = sealed();
    wrong_purpose[1] = 2;
    refused(
        f.write(create(&wrong_purpose), &grant).await,
        ErrorCode::InvalidArgument,
        "schema",
    );
    let mut exactly_34 = sealed();
    exactly_34.truncate(34);
    let done = f.write(create(&exactly_34), &grant).await.unwrap();
    // What went in comes out as it was: store@ keeps the envelope's bytes.
    assert_eq!(
        f.get("person", "acme", "p1").await.unwrap().item.value,
        exactly_34
    );
    assert_eq!(done.items[0].value, exactly_34);
}

/// verifies: REQ-DATA-019
/// store@ holds no key that opens a stored value: of every data key purpose of every scope and every operation, key@'s rules
/// give store@ only `open` of the boundary's `grant` key, and `unwrap` of the archive key for a restore. What it keeps is the
/// writer's bytes as they were (`a_sealed_value_is_checked_for_its_envelope_and_never_opened`).
#[test]
fn store_holds_no_key_that_opens_a_stored_value() {
    use sluis_registry::{KeyScope, key_allows};
    let ops = [
        "seal",
        "open",
        "sign",
        "mac",
        "public-key",
        "wrap",
        "unwrap",
    ];
    for scope in [
        KeyScope::Tenant,
        KeyScope::Boundary,
        KeyScope::KvStore,
        KeyScope::ProgramKey,
    ] {
        for purpose in [
            "data",
            "pseudonym",
            "evidence",
            "chain",
            "credential",
            "secret",
            "program",
            "cookie",
            "mac",
            "grant",
        ] {
            for op in ops {
                let may = scope == KeyScope::Boundary && purpose == "grant" && op == "open";
                assert_eq!(
                    key_allows("store", scope, purpose, op),
                    may,
                    "store {scope:?} {purpose} {op}"
                );
            }
        }
    }
    assert!(key_allows(
        "store",
        KeyScope::Boundary,
        "backup-archive",
        "unwrap"
    ));
}

/// verifies: REQ-DATA-106
/// A watch is judged as a read: a caller with no watch rule on a watched kind is refused with `rule` before anything is
/// delivered, and the refusal is an audit fact; the caller with the rule watches the same kind.
#[tokio::test]
async fn a_watch_is_refused_like_a_read() {
    let f = F::new().await;
    let kind = "data-key-wrap";
    assert!(sluis_registry::store_allows("key", kind, "watch"));
    let callers: Vec<_> = sluis_registry::callers_of("store")
        .iter()
        .filter(|c| !sluis_registry::store_allows(c, kind, "watch"))
        .collect();
    assert!(callers.len() > 3, "callers without the rule: {callers:?}");
    for &&caller in &callers {
        f.as_(caller);
        let e = f
            .watch(kind, "acme")
            .await
            .err()
            .unwrap_or_else(|| panic!("{caller} watched {kind} with no rule"));
        assert_eq!(
            (e.code, reason(&e)),
            (ErrorCode::PermissionDenied, "rule".to_owned()),
            "{caller}"
        );
    }
    let facts = facts_of(&f.audit(), "store.refused");
    assert_eq!(facts.len(), callers.len(), "{facts:?}");
    f.as_("key");
    assert!(f.watch(kind, "acme").await.is_ok());
}

/// A StaffPasskey is sealed under the tenant's credential key and under no other, and no other kind is sealed under it
/// (ADR 0006, "Data keys").
///
/// verifies: REQ-KEYS-263
#[tokio::test]
async fn a_staff_passkey_takes_the_credential_purpose_and_no_other_kind_does() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    let credential = sealed_for("staff-passkey");
    assert_eq!(credential[1], 6);
    f.write(
        vec![op(Verb::CREATE, "staff-passkey", "acme", "k1", &credential)],
        &grant,
    )
    .await
    .unwrap();
    // The data purpose on a StaffPasskey, and the credential purpose on any other sealed kind, are refused.
    refused(
        f.write(
            vec![op(Verb::CREATE, "staff-passkey", "acme", "k2", &sealed())],
            &grant,
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
    );
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p9", &credential)],
            &grant,
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
    );
}

/// A BrowserSession is sealed under the tenant's chain key and under no other, and no other kind is sealed under it (ADR 0059).
#[tokio::test]
async fn a_browser_session_takes_the_chain_purpose_and_no_other_kind_does() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    let chain = sealed_for("browser-session");
    assert_eq!(chain[1], 5);
    let session = |id: &str, value: &[u8]| {
        with_ttl(
            op(Verb::CREATE, "browser-session", "acme", id, value),
            86_400,
        )
    };
    f.write(vec![session("b1", &chain)], &grant).await.unwrap();
    for o in [
        session("b2", &sealed()),
        session("b2", &sealed_for("staff-passkey")),
        op(Verb::CREATE, "person", "acme", "b2", &chain),
        op(Verb::CREATE, "staff-passkey", "acme", "b2", &chain),
    ] {
        refused(
            f.write(vec![o], &grant).await,
            ErrorCode::InvalidArgument,
            "schema",
        );
    }
}

/// The two kinds of a KV store have no tenant and take the purpose `secret` alone. `kv` writes them and nobody else does; the wraps
/// of the store's key are at no tenant too. A grant that names a KV store lets nobody write to a tenant's address.
///
/// verifies: REQ-KV-002
#[tokio::test]
async fn the_kv_kinds_take_the_secret_purpose_and_a_store_grant_writes_no_tenant() {
    let f = F::new().await;
    f.as_("key");
    f.write(
        vec![op(
            Verb::CREATE,
            "data-key-wrap",
            "",
            "secret/team/1/node-1-aaaa",
            b"wrap",
        )],
        &[],
    )
    .await
    .unwrap();
    f.as_("kv");
    let secret = sealed_for("kv-secret");
    assert_eq!(secret[1], 7);
    f.write(
        vec![
            op(Verb::CREATE, "kv-secret", "", "team.abc234", &secret),
            op(Verb::CREATE, "kv-version", "", "team.abc234.1", &secret),
        ],
        &[],
    )
    .await
    .unwrap();
    for value in [
        sealed(),
        sealed_for("staff-passkey"),
        sealed_for("browser-session"),
    ] {
        refused(
            f.write(
                vec![op(Verb::CREATE, "kv-version", "", "team.abc234.2", &value)],
                &[],
            )
            .await,
            ErrorCode::InvalidArgument,
            "schema",
        );
    }
    f.as_("exchange");
    refused(
        f.write(
            vec![op(Verb::CREATE, "kv-version", "", "team.abc234.2", &secret)],
            &[],
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    // The grant names the store "acme", and the address the tenant "acme".
    f.as_("session");
    let grant = f.grant_with(|g| {
        g.tenants = Vec::new();
        g.stores = vec!["acme".into()];
    });
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p1", &sealed())],
            &grant,
        )
        .await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // And a value sealed under the key of a store is no value of a tenant's kind.
    let good = f.grant("session", &["acme"], &WRITES, 60);
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p1", &secret)],
            &good,
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
    );
}

/// The wraps of the key of a program are at no tenant and are key@'s to write. store@ keeps no value of a program, so an envelope of
/// the purpose `program` (8) is refused for every kind of the store. A grant that names the key of a program lets nobody write to a
/// tenant's address, not even with `store_verbs` in it.
///
/// verifies: REQ-KEYS-308
#[tokio::test]
async fn the_wraps_of_a_programs_key_are_kept_and_its_values_and_grants_are_good_for_nothing() {
    let f = F::new().await;
    let wrap = || {
        op(
            Verb::CREATE,
            "data-key-wrap",
            "",
            "program/photos.root/1/node-1-aaaa",
            b"wrap",
        )
    };
    for other in ["programs", "kv", "session"] {
        f.as_(other);
        refused(
            f.write(vec![wrap()], &[]).await,
            ErrorCode::PermissionDenied,
            "rule",
        );
    }
    f.as_("key");
    f.write(vec![wrap()], &[]).await.unwrap();

    let grant = f.grant_with(|g| {
        g.tenants = Vec::new();
        g.program_keys = vec!["acme.root".into()];
    });
    let good = f.grant("session", &["acme"], &WRITES, 60);
    f.as_("session");
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p1", &sealed())],
            &grant,
        )
        .await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    let of_program = |kind: &str| {
        let mut value = sealed_for(kind);
        value[1] = 8;
        value
    };
    for kind in ["person", "staff-passkey"] {
        refused(
            f.write(
                vec![op(Verb::CREATE, kind, "acme", "p1", &of_program(kind))],
                &good,
            )
            .await,
            ErrorCode::InvalidArgument,
            "schema",
        );
    }
    f.as_("kv");
    refused(
        f.write(
            vec![op(
                Verb::CREATE,
                "kv-version",
                "",
                "team.abc234.1",
                &of_program("kv-version"),
            )],
            &[],
        )
        .await,
        ErrorCode::InvalidArgument,
        "schema",
    );
}

#[tokio::test]
async fn an_unmapped_plain_kind_passes_its_bytes() {
    let f = F::new().await;
    f.as_("exporter");
    f.write(
        vec![op(
            Verb::CREATE,
            "lease",
            "",
            "exporter/backup",
            &[0xff, 0xfe],
        )],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        f.get("lease", "", "exporter/backup")
            .await
            .unwrap()
            .item
            .value,
        [0xff, 0xfe]
    );
}

/// One lease is declared, the backup job's: every other write of a lease is refused, for every actor.
#[tokio::test]
async fn only_exporter_holds_a_lease_and_only_the_backup_jobs() {
    let f = F::new().await;
    for (caller, id) in [
        ("exchange", "exchange/job"),
        ("exchange", "exporter/backup"),
        ("exporter", "exporter/other"),
    ] {
        f.as_(caller);
        for verb in [Verb::CREATE, Verb::UPDATE] {
            refused(
                f.write(vec![op(verb, "lease", "", id, b"x")], &[]).await,
                ErrorCode::PermissionDenied,
                "rule",
            );
        }
    }
    assert!(f.temp_keys().await.is_empty());
}

/// The version of a lease goes on growing across the end of a lease: an ended lease reads as absent, and the store keeps it
/// for `lease_hold` (atoom record 0042).
#[tokio::test]
async fn a_leases_version_grows_across_its_end() {
    let f = F::new().await;
    f.as_("exporter");
    let lease = |verb, v| with_version(op(verb, "lease", "", "exporter/backup", b"a"), v);
    let first = f.write(vec![lease(Verb::CREATE, 0)], &[]).await.unwrap();
    assert_eq!(first.items[0].version, 1);
    // Past the lease's end by more than the longest TTL, and short of the hold.
    f.advance(31 * 24 * 3600);
    refused(
        f.get("lease", "", "exporter/backup").await,
        ErrorCode::NotFound,
        "absent",
    );
    refused(
        f.write(vec![lease(Verb::UPDATE, 1)], &[]).await,
        ErrorCode::Aborted,
        "version",
    );
    let again = f.write(vec![lease(Verb::CREATE, 0)], &[]).await.unwrap();
    assert_eq!(again.items[0].version, 2);
}

/// verifies: REQ-DATA-097, REQ-DATA-050, REQ-DATA-063
#[tokio::test]
async fn a_leases_version_only_grows_and_a_stale_holder_loses() {
    let f = F::new().await;
    f.as_("exporter");
    let lease =
        |verb, v, who: &[u8]| with_version(op(verb, "lease", "", "exporter/backup", who), v);

    let a = f
        .write(vec![lease(Verb::CREATE, 0, b"a")], &[])
        .await
        .unwrap()
        .items[0]
        .version;
    assert_eq!(a, 1);
    // B reads version 1 and takes the lease over; A, still holding 1, now loses.
    let b = f
        .write(vec![lease(Verb::UPDATE, 1, b"b")], &[])
        .await
        .unwrap()
        .items[0]
        .version;
    assert_eq!(b, 2);
    refused(
        f.write(vec![lease(Verb::UPDATE, 1, b"a")], &[]).await,
        ErrorCode::Aborted,
        "version",
    );
    assert_eq!(
        f.get("lease", "", "exporter/backup")
            .await
            .unwrap()
            .item
            .value,
        b"b"
    );
    // A takes it back at the version it reads now, and the token goes on growing.
    let c = f
        .write(vec![lease(Verb::UPDATE, 2, b"a")], &[])
        .await
        .unwrap()
        .items[0]
        .version;
    assert_eq!(c, 3);

    // A delete followed by a create would start over at 1: a lease is never deleted.
    refused(
        f.write(vec![lease(Verb::DELETE, 0, b"")], &[]).await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    refused(
        f.write(vec![lease(Verb::DELETE, 3, b"")], &[]).await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    // An apply would take the lease without naming the version it read.
    refused(
        f.write(vec![lease(Verb::APPLY, 0, b"z")], &[]).await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    refused(
        f.write(vec![lease(Verb::CREATE, 0, b"z")], &[]).await,
        ErrorCode::AlreadyExists,
        "taken",
    );
    // An update that names no version (0) can never match.
    refused(
        f.write(vec![lease(Verb::UPDATE, 0, b"z")], &[]).await,
        ErrorCode::Aborted,
        "version",
    );
    // A refused batch applies none of it.
    let batch = vec![lease(Verb::UPDATE, 3, b"d"), lease(Verb::DELETE, 0, b"")];
    refused(
        f.write(batch, &[]).await,
        ErrorCode::PermissionDenied,
        "rule",
    );

    let held = f.get("lease", "", "exporter/backup").await.unwrap().item;
    assert_eq!(
        (held.version, held.value.clone()),
        (3, b"a".to_vec()),
        "nothing moved the lease backwards"
    );
    // The refusals are audit facts with the kind and the verb.
    assert!(
        f.audit()
            .iter()
            .any(|e| e.reason == "rule" && e.fields.contains(&("verb", "delete".to_owned())))
    );
}

/// A listing of a kind bound to the caller's own ids shows those ids only, and cannot be made by an index.
#[tokio::test]
async fn a_self_scoped_list_shows_the_callers_own_ids_only() {
    let f = F::new().await;
    for who in ["exchange", "session"] {
        f.as_(who);
        for i in 0..2 {
            f.write(
                vec![with_ttl(
                    op(
                        Verb::CREATE,
                        "replay-guard",
                        "",
                        &format!("{who}/j{i}"),
                        b"h",
                    ),
                    60,
                )],
                &[],
            )
            .await
            .unwrap();
        }
    }
    f.as_("exchange");
    let l = f
        .list(ListRequest {
            kind: "replay-guard".into(),
            ..ListRequest::default()
        })
        .await
        .unwrap();
    let ids: Vec<_> = l.items.iter().map(|i| i.address.id.as_str()).collect();
    assert_eq!(ids, ["exchange/j0", "exchange/j1"]);
    // An index cannot be narrowed to the caller's own ids: a listing by one is refused with `rule` at `index` (the block's
    // wording since ADR 0066; store@ before it said `writer`), for every caller a rule binds to its own ids.
    let mut by_index = 0;
    for kind in sluis_registry::kinds()
        .iter()
        .filter(|k| !k.indexes.is_empty())
    {
        for &caller in sluis_registry::callers_of("store") {
            if !(kind.self_scoped
                || sluis_registry::store_self_scoped_for(caller, kind.segment, "list"))
                || !sluis_registry::store_allows(caller, kind.segment, "list")
            {
                continue;
            }
            f.as_(caller);
            let tenant = if kind.scope == sluis_registry::Scope::BoundaryTenant {
                "acme"
            } else {
                ""
            };
            let e = f
                .list(ListRequest {
                    kind: kind.segment.into(),
                    tenant: tenant.into(),
                    index: kind.indexes[0].into(),
                    index_value: b"v".to_vec(),
                    ..ListRequest::default()
                })
                .await
                .unwrap_err();
            assert_eq!(
                (e.code, reason(&e), refusal_path(&e)),
                (
                    ErrorCode::PermissionDenied,
                    "rule".to_owned(),
                    "index".to_owned()
                ),
                "{caller} {}",
                kind.name
            );
            by_index += 1;
        }
    }
    assert!(
        by_index > 0,
        "no caller lists a kind with an index under its own ids"
    );
}

#[tokio::test]
async fn an_audit_emit_that_fails_never_fails_the_call() {
    let f = F::new().await;
    f.as_("ssh-ca");
    f.sink.fail.store(true, Ordering::SeqCst);
    // The refusal still reaches the caller, with its reason.
    refused(
        f.get("person", "acme", "x").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    f.sink.fail.store(false, Ordering::SeqCst);
    assert!(f.audit().is_empty());
    refused(
        f.get("person", "acme", "x").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    assert_eq!(f.audit().len(), 1);
}

#[tokio::test]
async fn a_refusal_carries_the_correlation_id_of_the_call() {
    let f = F::new().await;
    f.as_("ssh-ca");
    let call = f.get("person", "acme", "x");
    let r = sluis_kit::correlation::scope(Some("req-42".into()), call).await;
    refused(r, ErrorCode::PermissionDenied, "rule");
    refused(
        f.get("person", "acme", "x").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    let ev = f.audit();
    assert_eq!(ev[0].correlation_id.as_deref(), Some("req-42"));
    assert_eq!(ev[1].correlation_id, None, "a call without an id has none");
}

/// verifies: REQ-KEYS-091
/// A revocation only grows. For every actor of the registry, key@ included, an update, a delete and an apply on an
/// existing KeyRevocation item are refused and the item is as it was; key@ creates one, at no tenant and at a tenant,
/// with no grant, and a second create of a target is `taken`. An item that is not a valid revocation, or that sits under
/// an id that does not name its target, is refused at the write, because the kind could not correct it later. Nobody
/// else can write the kind at all.
#[tokio::test]
async fn req_keys_091_a_key_revocation_only_grows_for_every_actor() {
    let f = F::new().await;
    f.as_("key");
    let create =
        |tenant: &str, id: &str, v: &[u8]| op(Verb::CREATE, "key-revocation", tenant, id, v);
    let mac = revocation("purpose", "mac", "compromise");
    let tok = revocation("purpose", "token-signing", "suspicion");
    f.write(vec![create("", "purpose/mac", &mac)], &[])
        .await
        .unwrap();
    f.write(vec![create("", "purpose/token-signing", &tok)], &[])
        .await
        .unwrap();
    // A tenant's data key generation: a tenant in the address, and still no grant for key@, its one writer.
    f.write(
        vec![create(
            "acme",
            "generation/data/3",
            &revocation("generation", "data/3", "drill"),
        )],
        &[],
    )
    .await
    .unwrap();
    // A second create of the same target is taken, not a replacement.
    refused(
        f.write(
            vec![create(
                "",
                "purpose/mac",
                &revocation("purpose", "mac", "drill"),
            )],
            &[],
        )
        .await,
        ErrorCode::AlreadyExists,
        "taken",
    );
    // An item that is wrong cannot be corrected, so it is refused: not a message, an id that does not name the target,
    // a reason outside the list.
    for (id, v) in [
        ("purpose/other", b"not a message".to_vec()),
        ("purpose/other", mac.clone()),
        ("purpose/other", revocation("purpose", "other", "because")),
    ] {
        refused(
            f.write(vec![create("", id, &v)], &[]).await,
            ErrorCode::InvalidArgument,
            "schema",
        );
    }
    // The tenant is part of the id: a revocation of a purpose has none and a data key generation has one, so a reader
    // that looks in the other place would never find it.
    for (tenant, id, v) in [
        (
            "acme",
            "purpose/other",
            revocation("purpose", "other", "drill"),
        ),
        (
            "",
            "generation/data/4",
            revocation("generation", "data/4", "drill"),
        ),
    ] {
        refused(
            f.write(vec![create(tenant, id, &v)], &[]).await,
            ErrorCode::InvalidArgument,
            "schema",
        );
    }
    // An apply is refused on a free address as well: the kind has no apply (the rule table gives key@ create, get and list).
    refused(
        f.write(
            vec![op(
                Verb::APPLY,
                "key-revocation",
                "",
                "purpose/other",
                &revocation("purpose", "other", "drill"),
            )],
            &[],
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
    );

    let actors: Vec<&'static str> = sluis_registry::actors().iter().map(|a| a.name).collect();
    assert!(
        actors.contains(&"key") && actors.len() > 10,
        "the sweep must cover the registry"
    );
    for actor in actors {
        f.as_(actor);
        for (verb, name) in [
            (Verb::UPDATE, "update"),
            (Verb::DELETE, "delete"),
            (Verb::APPLY, "apply"),
        ] {
            for id in ["purpose/mac", "purpose/token-signing"] {
                let v = revocation("purpose", id.split_once('/').unwrap().1, "drill");
                let o = if verb == Verb::UPDATE {
                    with_version(op(verb, "key-revocation", "", id, &v), 1)
                } else {
                    op(verb, "key-revocation", "", id, &v)
                };
                let e = f
                    .write(vec![o], &[])
                    .await
                    .expect_err(&format!("{actor} {name} {id} must be refused"));
                assert_eq!(
                    e.code,
                    ErrorCode::PermissionDenied,
                    "{actor} {name} {id}: {e:?}"
                );
            }
        }
    }
    // The items are as key@ made them.
    f.as_("key");
    assert_eq!(
        f.get("key-revocation", "", "purpose/mac")
            .await
            .unwrap()
            .item
            .value,
        mac
    );
    assert_eq!(
        f.get("key-revocation", "", "purpose/token-signing")
            .await
            .unwrap()
            .item
            .value,
        tok
    );
    // The refusals were audited.
    assert!(
        f.audit()
            .iter()
            .filter(|e| e.action == "store.refused")
            .count()
            > 100
    );
}

/// verifies: REQ-KEYS-091
/// Only key@ writes the kind: a create by an actor that reads it, or by any other, has no rule.
#[tokio::test]
async fn req_keys_091_only_key_creates_a_key_revocation() {
    let f = F::new().await;
    for actor in ["signer", "entry", "exporter", "ca", "session", "policy"] {
        f.as_(actor);
        refused(
            f.write(
                vec![op(
                    Verb::CREATE,
                    "key-revocation",
                    "",
                    "purpose/mac",
                    &revocation("purpose", "mac", "drill"),
                )],
                &[],
            )
            .await,
            ErrorCode::PermissionDenied,
            "rule",
        );
    }
}

/// The tenant and the id that make a valid address for `kind` as `caller` (the refusal under test is the rule, so the
/// address must be good).
fn address_for(kind: &sluis_registry::Kind, caller: &str) -> (&'static str, String) {
    let tenant = if kind.scope == sluis_registry::Scope::BoundaryTenant {
        "acme"
    } else {
        ""
    };
    let id = match kind.name {
        "DataKeyWrap" => "data/1/n-1".to_owned(),
        "KeyRevocation" => "purpose/p1".to_owned(),
        // An adapter writes a kind of its vendor under its own name.
        _ if kind.self_scoped
            || sluis_registry::store_self_scoped_for(caller, kind.segment, "create") =>
        {
            format!("{caller}/x")
        }
        _ => "x".to_owned(),
    };
    (tenant, id)
}

/// The actors the registry names as the one writer of the kind, among the callers of store@.
fn writers_of(kind: &sluis_registry::Kind) -> Vec<&'static str> {
    let callers = sluis_registry::callers_of("store");
    if kind.writer == "adapter-<vendor>" {
        return callers
            .iter()
            .copied()
            .filter(|c| c.starts_with("adapter-"))
            .collect();
    }
    callers
        .iter()
        .copied()
        .filter(|c| *c == kind.writer)
        .collect()
}

/// verifies: REQ-DATA-004
/// Every caller of store@ that is not the one writer of a kind, and holds a read rule on it or none, creates, updates and
/// deletes an item of the kind (and applies to it) and is refused with the rule's code, whatever the grant would say; the
/// engines are never reached. The writer is not refused by the rule. The restore command of store@ that the row names as
/// the one exception does not exist yet; the other exception, the actor named in the id of a self-scoped kind, is the
/// last part.
#[tokio::test]
async fn an_actor_that_is_not_the_writer_of_a_kind_is_refused_every_write() {
    use sluis_registry::Class;
    let f = F::new().await;
    let callers = sluis_registry::callers_of("store");
    assert!(callers.len() > 8, "the callers of store@: {callers:?}");

    let (mut refused_writes, mut readers_refused, mut kinds_swept) = (0usize, 0usize, 0usize);
    for kind in sluis_registry::kinds()
        .iter()
        .filter(|k| matches!(k.class, Class::Durable | Class::Temp) && !k.self_scoped)
    {
        kinds_swept += 1;
        let writers = writers_of(kind);
        for &caller in callers.iter().filter(|c| !writers.contains(c)) {
            f.as_(caller);
            let (tenant, id) = address_for(kind, caller);
            let reads = ["get", "list", "watch"]
                .iter()
                .any(|v| sluis_registry::store_allows(caller, kind.segment, v));
            for verb in [Verb::CREATE, Verb::UPDATE, Verb::DELETE, Verb::APPLY] {
                let o = with_version(op(verb, kind.segment, tenant, &id, &sealed()), 1);
                // A good grant of this very caller: the refusal must come from the writer rule, not from a missing grant.
                let grant = f.grant(caller, &["acme"], &WRITES, 60);
                let e = f
                    .write(vec![o], &grant)
                    .await
                    .expect_err(&format!("{caller} wrote {} ({verb:?})", kind.name));
                assert_eq!(
                    e.code,
                    ErrorCode::PermissionDenied,
                    "{caller} {}",
                    kind.name
                );
                assert!(
                    matches!(reason(&e).as_str(), "rule" | "writer"),
                    "{caller} {} {verb:?}: reason {}",
                    kind.name,
                    reason(&e)
                );
                refused_writes += 1;
                readers_refused += usize::from(reads);
            }
        }
    }
    assert!(kinds_swept > 40, "the sweep saw {kinds_swept} kinds");
    assert!(refused_writes > 1_000, "{refused_writes} refusals");
    assert!(
        readers_refused > 50,
        "callers with a read rule were refused {readers_refused} times"
    );
    assert!(
        f.durable_keys().await.is_empty() && f.temp_keys().await.is_empty(),
        "a refused write wrote something"
    );

    // The writer of a kind is not refused by the rule or the writer check.
    let mut writers_passed = 0usize;
    for kind in sluis_registry::kinds()
        .iter()
        .filter(|k| matches!(k.class, Class::Durable | Class::Temp) && !k.self_scoped)
    {
        for caller in writers_of(kind) {
            f.as_(caller);
            let (tenant, id) = address_for(kind, caller);
            let mut o = op(Verb::CREATE, kind.segment, tenant, &id, &sealed());
            if !kind.ttl_max.is_zero() {
                o = with_ttl(o, 60);
            }
            let grant = f.grant(caller, &["acme"], &WRITES, 60);
            if let Err(e) = f.write(vec![o], &grant).await {
                assert!(
                    !matches!(reason(&e).as_str(), "rule" | "writer"),
                    "the writer {caller} of {} was refused by the rule: {}",
                    kind.name,
                    reason(&e)
                );
            }
            writers_passed += 1;
        }
    }
    assert!(writers_passed > 30, "{writers_passed} writers tried");

    // A self-scoped kind has every actor as a writer, each under its own id and no other: the actor named in the id.
    // Every write verb the caller holds a rule for is refused with `writer` on another actor's id, and on an id that
    // names no actor; every write of a lease here is refused by the rule, which allows one lease alone.
    let (mut self_scoped_kinds, mut by_writer) = (0, 0);
    for kind in sluis_registry::kinds()
        .iter()
        .filter(|k| matches!(k.class, Class::Durable | Class::Temp) && k.self_scoped)
    {
        self_scoped_kinds += 1;
        let mut tried = 0;
        for &caller in callers
            .iter()
            .filter(|c| sluis_registry::store_allows(c, kind.segment, "create"))
        {
            f.as_(caller);
            let other = callers.iter().find(|c| **c != caller).unwrap();
            let (tenant, _) = address_for(kind, caller);
            let grant = f.grant(caller, &["acme"], &WRITES, 60);
            for id in [format!("{other}/x"), "x".to_owned()] {
                for (verb, name) in [
                    (Verb::CREATE, "create"),
                    (Verb::UPDATE, "update"),
                    (Verb::DELETE, "delete"),
                    (Verb::APPLY, "apply"),
                ] {
                    if !sluis_registry::store_allows(caller, kind.segment, name) {
                        continue;
                    }
                    let mut o = with_version(op(verb, kind.segment, tenant, &id, b"h"), 1);
                    if verb != Verb::DELETE {
                        o = with_ttl(o, 30);
                    }
                    let why = if kind.name == "Lease" {
                        "rule"
                    } else {
                        by_writer += 1;
                        "writer"
                    };
                    refused(
                        f.write(vec![o], &grant).await,
                        ErrorCode::PermissionDenied,
                        why,
                    );
                }
            }
            tried += 1;
        }
        assert!(tried > 0, "no caller creates {}", kind.name);
    }
    assert!(self_scoped_kinds > 0, "no self-scoped kind was swept");
    assert!(by_writer > 20, "{by_writer} refusals by the writer check");
}

/// The names of the kinds that kinds.yaml gives the profile `Fixed` (the generated registry carries no profile).
fn fixed_kinds() -> Vec<&'static str> {
    const KINDS: &str = include_str!("../../../docs/architecture/kinds.yaml");
    let (mut out, mut name, mut in_kinds) = (Vec::new(), "", false);
    for line in KINDS.lines() {
        if line == "kinds:" {
            in_kinds = true;
        } else if !in_kinds {
            continue;
        } else if let Some(n) = line.strip_prefix("  - name: ") {
            name = n.trim();
        } else if line.trim_end() == "    profile: Fixed" {
            out.push(name);
        }
    }
    out
}

/// Every caller, every write verb, each of the given kinds: refused with the rule, and the engines never reached.
async fn every_caller_is_refused_every_write(
    f: &F,
    kinds: &[&'static sluis_registry::Kind],
) -> usize {
    let mut n = 0;
    for kind in kinds {
        for &caller in sluis_registry::callers_of("store") {
            f.as_(caller);
            let (tenant, id) = address_for(kind, caller);
            let grant = f.grant(caller, &["acme"], &WRITES, 60);
            for verb in [Verb::CREATE, Verb::UPDATE, Verb::DELETE, Verb::APPLY] {
                let o = with_version(op(verb, kind.segment, tenant, &id, b"x"), 1);
                refused(
                    f.write(vec![o], &grant).await,
                    ErrorCode::PermissionDenied,
                    "rule",
                );
                n += 1;
            }
        }
    }
    assert!(
        f.durable_keys().await.is_empty() && f.temp_keys().await.is_empty(),
        "a write to a read-only kind wrote something"
    );
    n
}

/// verifies: REQ-DATA-015, REQ-DATA-049
/// No actor creates, updates, deletes or applies any config kind or any secret kind: all of them, all callers of store@,
/// all four write verbs. A batch that mixes one such write with a good write is refused whole. The permission of the
/// store@ unit on its sources (the second line of the row) needs the serverless installation and is not proved here.
#[tokio::test]
async fn no_actor_writes_a_config_kind_or_a_secret_kind() {
    use sluis_registry::Class;
    let f = F::new().await;
    let read_only: Vec<_> = sluis_registry::kinds()
        .iter()
        .filter(|k| matches!(k.class, Class::Config | Class::Secret))
        .collect();
    assert!(
        read_only.iter().any(|k| k.class == Class::Config)
            && read_only.iter().any(|k| k.class == Class::Secret)
            && read_only.len() > 30,
        "{} read-only kinds",
        read_only.len()
    );
    let n = every_caller_is_refused_every_write(&f, &read_only).await;
    assert!(n > read_only.len() * 8, "{n} refusals");

    // The good write of the same batch is not written either.
    f.as_("session");
    let grant = g(&f);
    refused(
        f.write(
            vec![
                op(Verb::CREATE, "person", "acme", "p1", &sealed()),
                op(Verb::CREATE, "tunables", "", "default", b"x"),
            ],
            &grant,
        )
        .await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    assert!(f.durable_keys().await.is_empty());
}

/// verifies: REQ-DATA-024
/// Every kind whose profile in kinds.yaml is Fixed refuses a write at run time: all callers of store@ (the console, which
/// carries what an operator or a tenant admin asks for, included), all four write verbs. An operator and a tenant admin
/// are not callers of store@; they reach it only through the console.
#[tokio::test]
async fn a_write_to_a_fixed_kind_is_refused_for_every_caller() {
    let f = F::new().await;
    let names = fixed_kinds();
    assert!(names.len() > 20, "{} Fixed kinds", names.len());
    let kinds: Vec<_> = names
        .iter()
        .map(|n| {
            sluis_registry::kind_by_name(n).unwrap_or_else(|| panic!("{n} is not in the registry"))
        })
        .collect();
    assert!(
        sluis_registry::callers_of("store").contains(&"console"),
        "the console calls store@"
    );
    let n = every_caller_is_refused_every_write(&f, &kinds).await;
    assert!(n > kinds.len() * 8, "{n} refusals");
}

/// verifies: REQ-DATA-013, REQ-DATA-048
/// The boundary of a call is the one store@ was started with, and the caller is the peer of the transport: no request
/// message has a field for either, a tenant, a grant or an id that names another boundary or another actor reaches
/// nothing of it, and every key lands under the boundary of the service.
///
/// Not proved here: that `store serve` starts the block with the boundary of its bootstrap file (`run.rs`, `options`, one
/// field passed as the block's scope and the rules' boundary). The harness starts the block as `options` does, with the
/// boundary of the local installation; the row stays partial for that copy.
#[tokio::test]
async fn the_boundary_and_the_caller_never_come_from_a_field_of_the_request() {
    // No field of any request message of the store service, nor of the address it carries, could name a boundary or a
    // caller.
    const STORE: &str = include_str!("../../../proto/sluis/store/v2alpha1/store.proto");
    const TYPES: &str = include_str!("../../../proto/sluis/type/v2alpha1/type.proto");
    let (mut messages, mut fields) = (0, 0);
    for (proto, wanted) in [
        (
            STORE,
            (|m: &str| m.ends_with("Request") || m == "Operation") as fn(&str) -> bool,
        ),
        (TYPES, |m: &str| m == "Address"),
    ] {
        let mut inside = false;
        for line in proto.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("message ") {
                let name = rest.split([' ', '{']).next().unwrap();
                inside = wanted(name);
                messages += usize::from(inside);
            } else if line.starts_with("enum ") || line.starts_with("service ") {
                inside = false;
            } else if inside && line.contains(" = ") && line.contains(';') {
                let field = line
                    .split(" = ")
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .last()
                    .unwrap()
                    .to_ascii_lowercase();
                fields += 1;
                for word in ["boundary", "caller", "actor", "holder", "peer"] {
                    assert!(
                        !field.contains(word),
                        "a request field could name the boundary or the caller: {line}"
                    );
                }
            }
        }
    }
    assert!(messages >= 7, "the scan saw {messages} messages");
    assert!(fields > 10, "the scan saw {fields} fields");

    let f = F::new().await;
    f.as_("session");
    // A grant that says another boundary does not open a door to it.
    let other = f.grant_with(|g| g.boundary = "prod-b".into());
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p1", &sealed())],
            &other,
        )
        .await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // A tenant that is spelled like a path into another boundary is no tenant.
    for tenant in ["prod-b/acme", "../prod-b", "prod-b/dev/acme"] {
        let e = f
            .write(
                vec![op(Verb::CREATE, "person", tenant, "p1", &sealed())],
                &f.grant("session", &[tenant], &WRITES, 60),
            )
            .await;
        refused(e, ErrorCode::InvalidArgument, "address");
        refused(
            f.get("person", tenant, "p1").await,
            ErrorCode::InvalidArgument,
            "address",
        );
    }
    // A tenant named "prod-b" is a tenant of this boundary: the key says so, and the service never holds any other prefix.
    f.write(
        vec![op(Verb::CREATE, "person", "prod-b", "p1", &sealed())],
        &f.grant("session", &["prod-b"], &WRITES, 60),
    )
    .await
    .unwrap();
    assert_eq!(
        f.durable_keys().await,
        vec!["dev/prod-b/person/p1".to_owned()]
    );

    // An item that sits in the engine under another boundary is not reached by any address.
    f.put_durable_raw("prod-b/acme/person/p9", &sealed()).await;
    refused(
        f.get("person", "acme", "p9").await,
        ErrorCode::NotFound,
        "absent",
    );
    refused(
        f.get("person", "prod-b", "acme/person/p9").await,
        ErrorCode::NotFound,
        "absent",
    );

    // The rule applied is the caller's own, whichever actor an id names: session is refused the id of exchange and the
    // refusal is session's in the audit, while exchange writes it.
    f.as_("session");
    let guard = |id: &str| with_ttl(op(Verb::CREATE, "replay-guard", "", id, b"h"), 60);
    refused(
        f.write(vec![guard("exchange/jti-1")], &[]).await,
        ErrorCode::PermissionDenied,
        "writer",
    );
    let facts = f.audit();
    let last = facts.last().unwrap();
    assert_eq!(
        last.fields.first(),
        Some(&("caller", "session".to_owned())),
        "{last:?}"
    );
    f.as_("exchange");
    f.write(vec![guard("exchange/jti-1")], &[]).await.unwrap();
    assert_eq!(
        f.get("replay-guard", "", "exchange/jti-1")
            .await
            .unwrap()
            .item
            .version,
        1
    );
}

/// verifies: REQ-DATA-064, REQ-DATA-063
/// A lease is created once and then taken over by a conditional update at the version its holder read; its TTL is the kind's,
/// 30 s by default and 10 min at most. The answer names the end of the lease; the store keeps the item `lease_hold` longer.
#[tokio::test]
async fn a_lease_is_taken_over_by_a_conditional_update_and_carries_the_kinds_ttl() {
    let f = F::new().await;
    f.as_("exporter");
    let lease = |verb, v| with_version(op(verb, "lease", "", "exporter/backup", b"holder-a"), v);
    let done = f.write(vec![lease(Verb::CREATE, 0)], &[]).await.unwrap();
    assert_eq!(done.items[0].expires_at.seconds, t0() + 30);
    assert_eq!(
        f.temp_expiry("dev/-/lease/exporter/backup").await,
        Some(t0() + 30 + 32 * 24 * 3600)
    );
    refused(
        f.write(vec![with_ttl(lease(Verb::UPDATE, 1), 601)], &[])
            .await,
        ErrorCode::InvalidArgument,
        "ttl",
    );
    let taken = f
        .write(vec![with_ttl(lease(Verb::UPDATE, 1), 600)], &[])
        .await
        .unwrap();
    assert_eq!(taken.items[0].version, 2);
    assert_eq!(taken.items[0].expires_at.seconds, t0() + 600);
    // A create finds the lease taken.
    refused(
        f.write(vec![lease(Verb::CREATE, 0)], &[]).await,
        ErrorCode::AlreadyExists,
        "taken",
    );
}

/// The kinds of the limits of `entry` (ADR 0036): `RateBound` is read from its document, and a boundary that does not configure
/// it signs `{}`, which lists no item.
///
/// verifies: REQ-SEC-047
#[tokio::test]
async fn a_rate_bound_lists_its_document_and_an_unconfigured_one_lists_no_item() {
    let f = F::new().await;
    f.as_("entry");
    let r = f.list_of("rate-bound", "").await.unwrap();
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].address.id, "default");
    assert_eq!(r.items[0].version, 1);

    let f = F::with(|p| p.docs.set("rate-bound", b"{}")).await;
    f.as_("entry");
    assert!(f.list_of("rate-bound", "").await.unwrap().items.is_empty());
    refused(
        f.get("rate-bound", "", "default").await,
        ErrorCode::NotFound,
        "absent",
    );
}

fn bucket(milli: u64) -> Vec<u8> {
    sluis_proto::sluis::entry::v2alpha1::RateWindow {
        milli_tokens: milli,
        at_ms: 1_700_000_000_000,
        ..Default::default()
    }
    .encode_to_vec()
}

/// verifies: REQ-SEC-027
///
/// `entry` writes the bucket of a source address with no tenant and no grant, creates it, updates it at its version and reads
/// it; the item is the message of the kind and its level is bounded; no other actor writes the kind; a bucket of a tenant
/// needs a grant like any item of a tenant.
#[tokio::test]
async fn entry_writes_a_bucket_that_is_no_tenants_without_a_grant_and_nobody_else_does() {
    let f = F::new().await;
    f.as_("entry");
    let id = "token-address/00112233445566778899aabbccddeeff";
    let create = |id: &str, tenant: &str, v: &[u8]| {
        with_ttl(op(Verb::CREATE, "rate-window", tenant, id, v), 60)
    };
    f.write(vec![create(id, "", &bucket(2000))], &[])
        .await
        .expect("a create with no tenant and no grant");
    let got = f.get("rate-window", "", id).await.unwrap();
    assert_eq!(got.item.version, 1);
    assert_eq!(
        sluis_proto::sluis::entry::v2alpha1::RateWindow::decode_from_slice(&got.item.value)
            .unwrap()
            .milli_tokens,
        2000
    );
    let update = with_version(op(Verb::UPDATE, "rate-window", "", id, &bucket(1000)), 1);
    f.write(vec![with_ttl(update, 60)], &[])
        .await
        .expect("an update at its version");
    // Not the message of the kind, or a level past the largest bucket of the release.
    for bad in [vec![0xff, 0xff, 0xff], bucket(100_000 * 1000 + 1)] {
        refused(
            f.write(vec![create("x/y", "", &bad)], &[]).await,
            ErrorCode::InvalidArgument,
            "schema",
        );
    }
    // A bucket of a tenant is a tenant's item and needs the tenant's grant.
    refused(
        f.write(vec![create("x/y", "acme", &bucket(1))], &[]).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    // No other actor writes the kind, and none writes one with no tenant by this exception.
    for who in ["session", "exchange", "console", "signer"] {
        f.as_(who);
        let e = f
            .write(vec![create("a/b", "", &bucket(1))], &[])
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied, "{who}");
    }
}

/// A sealed value as store@ keeps it: the envelope header of the `data` purpose and bytes that only key@ can read.
fn envelope() -> Vec<u8> {
    let mut v = sealed();
    v[2..].iter_mut().enumerate().for_each(|(i, b)| {
        *b = u8::try_from((i * 7 + 3) % 251).unwrap();
    });
    v
}

/// verifies: REQ-ISO-084
/// The store's rule is one of the two checks that a sealed value passes before it is plain: an actor whose rule gives it
/// `get` on the sealed kind `Person` reads the item and gets exactly the envelope that was written (store@ has no key,
/// so there is no other form for it to give), with no grant; an actor without that rule is refused by the rule, and the
/// envelope does not come back in the refusal. The other check, key@'s grant, is
/// `TestASealedValueNeedsTheStoreRuleAndTheKeyGrant` in actors/key.
#[tokio::test]
async fn a_sealed_value_is_given_only_to_an_actor_with_the_rule_and_only_as_the_envelope() {
    let f = F::new().await;
    let env = envelope();
    f.as_("session");
    let grant = f.grant("session", &["acme"], &["create"], 60);
    f.write(vec![op(Verb::CREATE, "person", "acme", "p1", &env)], &grant)
        .await
        .unwrap();

    let callers = sluis_registry::callers_of("store");
    assert!(callers.len() > 8, "the callers of store@: {callers:?}");
    let (mut read, mut refused) = (0usize, 0usize);
    for &caller in callers {
        f.as_(caller);
        let got = f.get("person", "acme", "p1").await;
        if sluis_registry::store_allows(caller, "person", "get") {
            let item = got
                .unwrap_or_else(|e| panic!("{caller} has the rule and was refused: {e:?}"))
                .item;
            assert_eq!(
                item.value, env,
                "{caller} was given something but the envelope"
            );
            read += 1;
        } else {
            let e = got.expect_err(&format!("{caller} has no rule on person and read it"));
            assert_eq!(e.code, ErrorCode::PermissionDenied, "{caller}");
            assert_eq!(reason(&e), "rule", "{caller}");
            assert!(
                !format!("{e:?}").contains(&format!("{:?}", &env[8..24])),
                "{caller}: the refusal repeats the value"
            );
            refused += 1;
        }
    }
    // Every actor of the registry is either a reader or refused: the sweep saw both sides.
    assert!(
        read >= 3 && refused >= 5,
        "{read} readers, {refused} refused"
    );
    assert_eq!(read + refused, callers.len());
}

// ---- config and secret kinds ----

/// A config kind is read from the snapshot of the plain documents: the item is the kind's message and its version the revision
/// of the document in force (1 at the start, and 1 more for each reload that changes it), which a reload moves. It is never
/// written, whoever asks, and an actor with no rule on it does not read it.
#[tokio::test]
async fn a_config_kind_is_read_from_the_snapshot_and_never_written() {
    let f = F::new().await;
    f.as_("key");
    let got = f.get("key-plan", "", "default").await.unwrap();
    assert_eq!(got.item.version, 1);
    let plan = pb::KeyPlan::decode_from_slice(&got.item.value).unwrap();
    assert!(!plan.purposes.is_empty(), "{plan:?}");
    refused(
        f.get("key-plan", "", "other").await,
        ErrorCode::NotFound,
        "absent",
    );
    assert_eq!(f.list_of("key-plan", "").await.unwrap().items.len(), 1);
    // A new document in force is what the next read gets.
    f.docs.edit("key-plan", |v| {
        v["default"]["cache_ttl"] = Value::from("600s");
    });
    assert!(matches!(
        f.reload().await,
        atoom_blocks_state::Reloaded::Applied(_)
    ));
    assert_eq!(
        f.get("key-plan", "", "default").await.unwrap().item.version,
        2
    );
    // An actor with no rule on it.
    f.as_("session");
    refused(
        f.get("key-plan", "", "default").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    // Config is read-only to sluis, whoever asks.
    f.as_("key");
    refused(
        f.write(vec![op(Verb::CREATE, "key-plan", "", "default", b"x")], &[])
            .await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    assert!(f.durable_keys().await.is_empty() && f.temp_keys().await.is_empty());
}

/// verifies: REQ-DATA-099
/// No configuration is signed, so a config kind has no signed document to give back: `GetSignedConfig` is not served, and
/// says so with `failed_precondition` ("unsigned") to a reader of the kind. The answer is still a read of the kind, so every
/// refusal of a read applies first, and an actor with no read rule on the kind is refused as it is for a read.
#[tokio::test]
async fn req_data_099_a_config_kind_has_no_signed_document_and_the_call_says_so_to_its_readers() {
    let f = F::new().await;
    f.as_("key");
    let e = f.get_signed_config("key-plan").await.unwrap_err();
    assert_eq!(e.code, ErrorCode::FailedPrecondition, "{e:?}");
    assert!(reason(&e).contains("unsigned"), "{e:?}");
    // Another reader of the kind is told the same.
    f.as_("signer");
    let e = f.get_signed_config("key-plan").await.unwrap_err();
    assert_eq!(e.code, ErrorCode::FailedPrecondition, "{e:?}");
    // An actor with no read rule on the kind does not, and the refusal is the one a read makes.
    f.as_("session");
    refused(
        f.get_signed_config("key-plan").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    assert!(
        f.audit()
            .iter()
            .any(|e| e.action == "store.refused" && e.reason == "rule"),
        "a refused read is an audit fact"
    );
    // Only a config kind has a signed document: a durable kind, an unknown segment and a bad one are refused at the kind.
    f.as_("key");
    for kind in ["data-key-wrap", "no-such-kind", "Bad/Kind", ""] {
        let e = f.get_signed_config(kind).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{kind}");
        assert!(refusal_path(&e).starts_with("kind"), "{kind}: {e:?}");
    }
}

/// The self-scoped config items of the tests: each actor's own item of `Tunables`, `Integration` and `LogSettings`.
fn self_scoped_items(p: &Parts) {
    p.docs.set(
        "tunables",
        br#"{"key/x": {}, "key/limits": {}, "session/x": {}, "session/limits": {}}"#,
    );
    p.docs.set(
        "integration",
        br#"{"adapter-github/x": {}, "adapter-slack/x": {}}"#,
    );
    p.docs.set("log-settings", br#"{"key/x": {}}"#);
}

/// verifies: REQ-DATA-099
/// a self-scoped kind has no signed document for any caller. The document holds every actor's items, and
/// an actor may read its own only, so the call is refused even to an actor that may read its own items (and,
/// as no configuration is signed, there is none to give in any case).
#[tokio::test]
async fn req_data_099_a_self_scoped_kind_has_no_signed_document_for_anyone() {
    let f = F::with(self_scoped_items).await;
    for (actor, kind) in [
        ("adapter-github", "integration"),
        ("adapter-slack", "integration"),
        ("key", "tunables"),
        ("session", "tunables"),
        ("key", "log-settings"),
    ] {
        f.as_(actor);
        // The same actor reads its own item.
        assert!(
            f.get(kind, "", &format!("{actor}/x")).await.is_ok(),
            "{actor} reads its own item of {kind}"
        );
        refused(
            f.get_signed_config(kind).await,
            ErrorCode::PermissionDenied,
            "rule",
        );
    }
}

#[tokio::test]
async fn a_self_scoped_config_kind_is_read_under_the_callers_name_only() {
    let f = F::with(self_scoped_items).await;
    f.as_("key");
    assert!(f.get("tunables", "", "key/limits").await.is_ok());
    refused(
        f.get("tunables", "", "session/limits").await,
        ErrorCode::PermissionDenied,
        "writer",
    );
    let l = f.list_of("tunables", "").await.unwrap();
    let ids: Vec<_> = l.items.iter().map(|i| i.address.id.as_str()).collect();
    assert_eq!(ids, ["key/limits", "key/x"]);
}

/// A secret that no audit fact, log line or refusal may repeat.
const CLIENT_SECRET: &[u8] = b"s3cret-with-%20-and-+-and-spaces ok";

/// The secret source of the client `example-app` of the local installation, by its derived name.
fn with_app_secret(p: &Parts) {
    p.secrets
        .put("installation-client-secret--example-app", CLIENT_SECRET);
}

/// verifies: REQ-ISO-106
/// adapter-upstream-oidc holds no credential of its own: store@ serves the client secret of an Upstream from the
/// secret source, to that adapter alone, under the name derived from the kind and the upstream (`upstream-secret--<id>`).
#[tokio::test]
async fn the_upstream_secret_is_served_to_its_one_reader_by_its_derived_name() {
    let f = F::with(|p| p.secrets.put("upstream-secret--workforce", CLIENT_SECRET)).await;
    f.as_("adapter-upstream-oidc");
    let r = f.get("upstream-secret", "", "workforce").await.unwrap();
    let item = r.item.as_option().expect("an item");
    let s = pb::UpstreamSecret::decode_from_slice(&item.value).unwrap();
    assert_eq!(
        (s.upstream.as_str(), s.secret.as_slice()),
        ("workforce", CLIENT_SECRET)
    );
    assert_eq!(
        *f.secrets.names.lock().unwrap(),
        ["upstream-secret--workforce"]
    );
    // An upstream the config set does not declare is absent, and the source is not asked.
    refused(
        f.get("upstream-secret", "", "nobody").await,
        ErrorCode::NotFound,
        "absent",
    );
    // Nobody else reads it, session included (ADR 0025: the client credential never leaves the adapter), and the source is
    // not asked for them.
    let reads = f.secrets.reads.load(Ordering::SeqCst);
    for caller in ["session", "exchange", "policy", "signer"] {
        f.as_(caller);
        refused(
            f.get("upstream-secret", "", "workforce").await,
            ErrorCode::PermissionDenied,
            "rule",
        );
    }
    assert_eq!(f.secrets.reads.load(Ordering::SeqCst), reads);
}

/// The secret of a Slack app is read by its derived name, by its one reader.
#[tokio::test]
async fn a_slack_app_secret_is_read_by_its_derived_name_and_only_by_its_reader() {
    let f = F::with(|p| p.secrets.put("slack-app-secret--workforce", CLIENT_SECRET)).await;
    f.as_("adapter-slack");
    let r = f.get("slack-app-secret", "", "workforce").await.unwrap();
    assert_eq!(r.item.value, CLIENT_SECRET);
    refused(
        f.get("slack-app-secret", "", "other").await,
        ErrorCode::NotFound,
        "absent",
    );
    // The rule still comes first.
    f.as_("session");
    refused(
        f.get("slack-app-secret", "", "workforce").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
}

fn decode_secret(r: &GetResponse) -> pb::InstallationClientSecret {
    let item = r.item.as_option().expect("an item");
    pb::InstallationClientSecret::decode_from_slice(&item.value).unwrap()
}

/// verifies: REQ-DATA-017
#[tokio::test]
async fn a_listed_reader_gets_the_secret_of_a_client_by_its_derived_name() {
    let f = F::with(with_app_secret).await;
    for reader in ["session", "exchange"] {
        f.as_(reader);
        let r = f
            .get("installation-client-secret", "", "example-app")
            .await
            .unwrap();
        let s = decode_secret(&r);
        assert_eq!(
            (s.client.as_str(), s.secret.as_slice()),
            ("example-app", CLIENT_SECRET),
            "{reader}"
        );
        assert!(r.item.as_option().unwrap().version > 0);
    }
    assert_eq!(
        f.secrets.names.lock().unwrap()[0],
        "installation-client-secret--example-app"
    );
}

/// verifies: REQ-DATA-016
/// store@ serves a secret kind only to the readers that the kind lists.
#[tokio::test]
async fn a_caller_that_is_not_a_listed_reader_gets_no_secret_and_the_source_is_not_asked() {
    let f = F::with(with_app_secret).await;
    for caller in ["ssh-ca", "policy", "signer", "adapter-upstream-oidc"] {
        f.as_(caller);
        refused(
            f.get("installation-client-secret", "", "example-app").await,
            ErrorCode::PermissionDenied,
            "rule",
        );
    }
    assert_eq!(f.secrets.reads.load(Ordering::SeqCst), 0);
}

/// verifies: REQ-DATA-017
#[tokio::test]
async fn the_secret_is_fetched_on_first_use_held_and_an_unchanged_get_carries_no_value() {
    let f = F::with(with_app_secret).await;
    f.as_("session");
    assert_eq!(
        f.secrets.reads.load(Ordering::SeqCst),
        0,
        "nothing is fetched before the first use"
    );
    let v = f
        .get("installation-client-secret", "", "example-app")
        .await
        .unwrap()
        .item
        .as_option()
        .unwrap()
        .version;
    assert_eq!(f.secrets.reads.load(Ordering::SeqCst), 1);
    // The source no longer holds it: the answer comes from memory.
    f.secrets.items.lock().unwrap().clear();
    let again = f
        .get("installation-client-secret", "", "example-app")
        .await
        .unwrap();
    assert_eq!(decode_secret(&again).secret, CLIENT_SECRET);
    assert_eq!(f.secrets.reads.load(Ordering::SeqCst), 1);
    let r = f
        .get_req(GetRequest {
            address: addr("installation-client-secret", "", "example-app").into(),
            if_none_match: v,
            ..GetRequest::default()
        })
        .await
        .unwrap();
    assert!(r.unchanged && r.item.as_option().is_none());
}

/// verifies: REQ-DATA-018
/// A client's secret is read by its derived name from the source, and only for a client the config set declares: a declared
/// client the source holds no secret for is absent, and a client the set does not declare is absent without the source being
/// asked, even when the source still holds its secret (a client removed from the config). A public client has no secret, so the
/// source is not asked for one either, colons in its id or not. One answer for all.
#[tokio::test]
async fn a_client_the_source_holds_no_secret_for_or_the_set_does_not_declare_has_none() {
    let f = F::with(|p| {
        with_app_secret(p);
        p.secrets
            .put("installation-client-secret--removed", CLIENT_SECRET);
    })
    .await;
    f.as_("session");
    for id in [
        "oidf-confidential",
        "sluis-cli",
        "removed",
        "nobody",
        "aws:reports:admin",
    ] {
        refused(
            f.get("installation-client-secret", "", id).await,
            ErrorCode::NotFound,
            "absent",
        );
    }
    assert_eq!(
        *f.secrets.names.lock().unwrap(),
        ["installation-client-secret--oidf-confidential"]
    );
    // The same for an upstream.
    f.as_("adapter-upstream-oidc");
    refused(
        f.get("upstream-secret", "", "removed").await,
        ErrorCode::NotFound,
        "absent",
    );
    assert_eq!(f.secrets.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_secret_source_that_does_not_answer_fails_closed() {
    let f = F::with(with_app_secret).await;
    f.secrets.down.store(true, Ordering::SeqCst);
    f.as_("exchange");
    refused(
        f.get("installation-client-secret", "", "example-app").await,
        ErrorCode::Unavailable,
        "engine",
    );
}

/// No refusal and no audit fact carries a secret. The fact of a refused read names the caller, the kind, the verb and the
/// code; it carries no id (the block's event has none).
#[tokio::test]
async fn no_audit_fact_and_no_refusal_carries_the_secret() {
    let f = F::with(|p| {
        with_app_secret(p);
        p.secrets.put(
            "installation-client-secret--oidf-confidential",
            CLIENT_SECRET,
        );
    })
    .await;
    // A listed reader whose read reaches the source, and succeeds.
    f.as_("session");
    f.get("installation-client-secret", "", "example-app")
        .await
        .unwrap();
    // Listed readers whose reads reach the source and fail: the source is down, and the secret of a declared client is missing.
    // The secret of another declared client is in the source all the time.
    let touched = f.secrets.reads.load(Ordering::SeqCst);
    let mut errors = Vec::new();
    f.secrets.down.store(true, Ordering::SeqCst);
    errors.push(
        f.get("installation-client-secret", "", "oidf-confidential")
            .await
            .unwrap_err(),
    );
    f.secrets.down.store(false, Ordering::SeqCst);
    errors.push(
        f.get("installation-client-secret", "", "oidf-confidential-2")
            .await
            .unwrap_err(),
    );
    assert_eq!(f.secrets.reads.load(Ordering::SeqCst), touched + 2);
    assert_eq!(
        errors.iter().map(|e| e.code).collect::<Vec<_>>(),
        [ErrorCode::Unavailable, ErrorCode::NotFound]
    );
    for e in &errors {
        assert!(!format!("{e:?}").contains("s3cret"), "{e:?}");
    }
    let facts = f.audit();
    assert_eq!(facts.len(), 2);
    for ev in &facts {
        let text = format!("{ev:?}");
        assert!(!text.contains("s3cret"), "{text}");
        assert_eq!(
            ev.fields,
            [
                ("caller", "session".to_owned()),
                ("kind", "InstallationClientSecret".to_owned()),
                ("verb", "get".to_owned()),
                ("code", ev.fields[3].1.clone()),
            ],
            "{text}"
        );
    }
    // A secret source cannot be listed.
    refused(
        f.list_of("installation-client-secret", "").await,
        ErrorCode::InvalidArgument,
        "address",
    );
}

/// verifies: REQ-DATA-052, REQ-DATA-050
#[tokio::test]
async fn every_refusal_is_an_audit_fact_whatever_its_code() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    let create = |id: &str| vec![op(Verb::CREATE, "person", "acme", id, &sealed())];
    let update = vec![op(Verb::UPDATE, "person", "acme", "p1", &sealed())];

    refused(
        f.get("person", "acme", "none").await,
        ErrorCode::NotFound,
        "absent",
    );
    f.write(create("p1"), &grant).await.unwrap();
    refused(
        f.write(create("p1"), &grant).await,
        ErrorCode::AlreadyExists,
        "taken",
    );
    refused(f.write(update, &grant).await, ErrorCode::Aborted, "version");
    refused(
        f.write(create("p2"), &[]).await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    refused(
        f.get("Person", "acme", "x").await,
        ErrorCode::InvalidArgument,
        "address",
    );
    // key@ down: a grant that is not cached yet cannot be opened.
    f.key.down.store(true, Ordering::SeqCst);
    refused(
        f.write(create("p3"), &f.grant("session", &["acme"], &WRITES, 60))
            .await,
        ErrorCode::Unavailable,
        "engine",
    );
    f.key.down.store(false, Ordering::SeqCst);

    let seen: Vec<(String, String)> = f
        .audit()
        .iter()
        .map(|e| {
            assert_eq!((e.action, e.failure), ("store.refused", true));
            let code = e
                .fields
                .iter()
                .find(|(k, _)| *k == "code")
                .unwrap()
                .1
                .clone();
            (code, e.reason.clone())
        })
        .collect();
    let want = [
        ("not_found", "absent"),
        ("already_exists", "taken"),
        ("aborted", "version"),
        ("permission_denied", "grant"),
        ("invalid_argument", "address"),
        ("unavailable", "engine"),
    ];
    assert_eq!(seen, want.map(|(c, r)| (c.to_owned(), r.to_owned())));
    // A call that is answered produces none.
    let before = f.audit().len();
    f.get("person", "acme", "p1").await.unwrap();
    assert_eq!(f.audit().len(), before);
}

// ---- what session meets in store@ ----

const VECTORS: &str = include_str!("../../../kits/conformance/store/session-vectors.json");

/// The value store@ takes for a kind: a sealed envelope for a sealed kind, the message for a kind with one, a few bytes for
/// the rest.
fn value_for(kind: &sluis_registry::Kind, tenant: &str, id: &str) -> Vec<u8> {
    if kind.treatment == "sealed" {
        return sealed_for(kind.segment);
    }
    if kind.segment == "web-authn-challenge" {
        return sluis_proto::sluis::session::v2alpha1::WebAuthnChallenge {
            ceremony: "assert".into(),
            ..Default::default()
        }
        .encode_to_vec();
    }
    assert_eq!(
        store::messages::decodes(kind.segment, tenant, id, b"x"),
        None,
        "{}: the vectors need a value for it",
        kind.name
    );
    b"x".to_vec()
}

/// The answer the vectors compare: `ok`, or `code/reason`.
fn said<T>(r: Result<T, connectrpc::ConnectError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => format!("{}/{}", e.code.as_str(), reason(&e)),
    }
}

/// verifies: REQ-DATA-045
/// What store@ does with the calls that session makes, as vectors (`kits/conformance/store/session-vectors.json`). The Go
/// tests of session run against a fake of store@; the same vectors run here against the real store@ (the block with sluis's
/// hooks) and there against the fake, so a rule that one of them has and the other lacks fails a test on one side.
#[tokio::test]
async fn the_vectors_of_what_session_meets_in_store_hold_for_the_real_service() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let mut steps = 0;
    for case in v["cases"].as_array().unwrap() {
        // A new store for every case: the cases do not share items.
        let f = F::new().await;
        f.as_("session");
        let name = case["name"].as_str().unwrap();
        for (n, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            steps += 1;
            if let Some(w) = step.get("write") {
                let segment = w["kind"].as_str().unwrap();
                let kind = sluis_registry::kind_by_segment(segment);
                let (tenant, id) = (w["tenant"].as_str().unwrap(), w["id"].as_str().unwrap());
                let value = kind.map_or(b"x".to_vec(), |k| value_for(k, tenant, id));
                let verb = match w["verb"].as_str().unwrap() {
                    "create" => Verb::CREATE,
                    "update" => Verb::UPDATE,
                    other => panic!("{other}"),
                };
                let mut o = op(verb, segment, tenant, id, &value);
                for ix in w["indexes"].as_array().unwrap() {
                    let ix = ix.as_str().unwrap();
                    o = with_index(o, ix, format!("v:{ix}").as_bytes());
                }
                o = with_version(o, w["if_version"].as_u64().unwrap());
                if let Some(secs) = w.get("ttl") {
                    o = with_ttl(o, secs.as_i64().unwrap());
                }
                let grant = if step["grant"].as_bool().unwrap() {
                    f.grant("session", &["acme"], &["create", "update"], 60)
                } else {
                    Vec::new()
                };
                let got = said(f.write(vec![o], &grant).await);
                assert_eq!(got, step["want"].as_str().unwrap(), "{name}: step {n}");
            } else {
                let l = &step["list"];
                let got = f
                    .list(ListRequest {
                        kind: l["kind"].as_str().unwrap().into(),
                        tenant: l["tenant"].as_str().unwrap().into(),
                        index: l["index"].as_str().unwrap().into(),
                        index_value: l["index_value"].as_str().unwrap().as_bytes().to_vec(),
                        ..ListRequest::default()
                    })
                    .await;
                match (&step["want_ids"], got) {
                    (Value::Array(want), Ok(r)) => {
                        let mut ids: Vec<_> =
                            r.items.iter().map(|i| i.address.id.clone()).collect();
                        ids.sort();
                        let want: Vec<_> = want
                            .iter()
                            .map(|x| x.as_str().unwrap().to_owned())
                            .collect();
                        assert_eq!(ids, want, "{name}: step {n}");
                    }
                    (Value::String(want), got) => {
                        assert_eq!(&said(got), want, "{name}: step {n}");
                    }
                    (want, got) => panic!(
                        "{name}: step {n}: want {want}, got {:?}",
                        got.map(|r| r.items.len())
                    ),
                }
            }
        }
    }
    assert!(steps >= 30, "{steps} steps: the vectors lost a case");
}

/// The redemption of a device code (RFC 8628) is one write of session: the item of the boundary moves on, and the chain of the
/// tenant begins under the grant of the decision. Of two redemptions one is accepted, and with the other no chain begins. No
/// write gives the item more than the 10 minutes that a device code may live (REQ-AUTHN-049).
#[tokio::test]
async fn a_device_code_is_spent_in_one_write_with_the_chain_of_the_tenant() {
    let f = F::new().await;
    f.as_("session");
    let device = |verb, ttl| with_ttl(op(verb, "device-code", "", "d1", b"x"), ttl);
    let refused = said(f.write(vec![device(Verb::CREATE, 601)], b"").await);
    assert_eq!(refused, "invalid_argument/ttl");
    let made = f.write(vec![device(Verb::CREATE, 600)], b"").await.unwrap();
    let read = made.items[0].version;
    let redeem = |sid: &str| {
        vec![
            with_version(device(Verb::UPDATE, 300), read),
            with_ttl(op(Verb::CREATE, "session-chain", "acme", sid, b"x"), 3600),
        ]
    };
    assert_eq!(
        said(f.write(redeem("s0"), b"").await),
        "permission_denied/grant"
    );
    let grant = f.grant("session", &["acme"], &["create", "update"], 60);
    f.write(redeem("s1"), &grant).await.unwrap();
    assert_eq!(said(f.write(redeem("s2"), &grant).await), "aborted/version");
    assert!(f.get("session-chain", "acme", "s1").await.is_ok());
    assert_eq!(
        said(f.get("session-chain", "acme", "s2").await),
        "not_found/absent"
    );
}

/// The redemption of the code of an agent's consent is one write of session: the code is spent, the chain begins, and the
/// gate of the person and the agent client moves on from the version that was read before the live sessions were counted.
/// Of two redemptions that read the same gate, or that both found none, one is accepted, and with the other nothing is
/// written: neither its chain nor the mark on its code.
#[tokio::test]
async fn an_agent_session_begins_in_one_write_that_holds_the_gate() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &["create", "update"], 60);
    let code = |verb, id: &str| with_ttl(op(verb, "auth-code", "acme", id, b"x"), 360);
    let mut versions = Vec::new();
    for id in ["c1", "c2", "c3", "c4"] {
        let made = f.write(vec![code(Verb::CREATE, id)], &grant).await.unwrap();
        versions.push(made.items[0].version);
    }
    let gate = |verb| {
        with_ttl(
            op(verb, "agent-session-gate", "acme", "g1", b"x"),
            90 * 24 * 3600,
        )
    };
    let redeem = |n: usize, gate_version: Option<u64>| {
        vec![
            with_version(code(Verb::UPDATE, &format!("c{}", n + 1)), versions[n]),
            with_ttl(
                op(
                    Verb::CREATE,
                    "session-chain",
                    "acme",
                    &format!("s{}", n + 1),
                    b"x",
                ),
                3600,
            ),
            match gate_version {
                None => gate(Verb::CREATE),
                Some(v) => with_version(gate(Verb::UPDATE), v),
            },
        ]
    };
    // Both found no gate: the second create is refused whole.
    let first = f.write(redeem(0, None), &grant).await.unwrap();
    assert_eq!(
        said(f.write(redeem(1, None), &grant).await),
        "already_exists/taken"
    );
    let read = first.items[2].version;
    f.write(redeem(2, Some(read)), &grant).await.unwrap();
    // Both read the same version: the second is refused whole.
    assert_eq!(
        said(f.write(redeem(3, Some(read)), &grant).await),
        "aborted/version"
    );
    for (sid, is) in [
        ("s1", "ok"),
        ("s2", "not_found/absent"),
        ("s3", "ok"),
        ("s4", "not_found/absent"),
    ] {
        assert_eq!(said(f.get("session-chain", "acme", sid).await), is, "{sid}");
    }
    // The code of a refused write is as it was.
    for (id, version) in [("c2", versions[1]), ("c4", versions[3])] {
        let got = f.get("auth-code", "acme", id).await.unwrap();
        assert_eq!(got.item.version, version, "{id}");
    }
}

/// verifies: REQ-DATA-047
/// verifies: REQ-KEYS-289
/// The block's `ListTenants` names the tenants of a kind (atoom 0064). The rule table gives the verb to `exporter`, on the
/// backed-up kinds that have tenants, and to `key` on `DataKeyWrap` alone (ADR 0096); every other actor, and every other
/// kind, is refused, and the rules' refusal is an audit fact that names the verb. A kind of the boundary alone has no
/// tenants: the block refuses its address before the rules are asked.
#[tokio::test]
async fn list_tenants_is_allowed_to_exporter_on_backed_up_kinds_and_to_key_on_its_wraps() {
    let f = F::new().await;
    session_reads_and_writes(&f).await;
    let mut allowed = 0;
    let mut keys_wraps = 0;
    // Every actor the call graph lets reach store@; the guard answers anyone else before the block.
    for actor in sluis_registry::actors()
        .iter()
        .filter(|a| sluis_registry::may_call(a.name, "store"))
    {
        f.as_(actor.name);
        for kind in sluis_registry::kinds() {
            let answer = f
                .state
                .list_tenants(ListTenantsRequest {
                    kind: kind.segment.into(),
                    ..ListTenantsRequest::default()
                })
                .await
                .map(|_| ());
            if actor.name == "exporter" && kind.backed_up && kind.scope == Scope::BoundaryTenant {
                assert!(answer.is_ok(), "{}: {answer:?}", kind.segment);
                allowed += 1;
                continue;
            }
            if actor.name == "key" && kind.segment == "data-key-wrap" {
                assert!(answer.is_ok(), "{}: {answer:?}", kind.segment);
                keys_wraps += 1;
                continue;
            }
            let e = answer.unwrap_err();
            let want = match kind.scope {
                Scope::BoundaryTenant => (ErrorCode::PermissionDenied, "rule"),
                Scope::Boundary => (ErrorCode::InvalidArgument, "address"),
            };
            assert_eq!(
                (e.code, reason(&e).as_str()),
                want,
                "{} on {}: {e:?}",
                actor.name,
                kind.segment
            );
        }
    }
    let backed_up = sluis_registry::kinds()
        .iter()
        .filter(|k| k.backed_up && k.scope == Scope::BoundaryTenant)
        .count();
    assert!(backed_up > 0);
    assert_eq!(allowed, backed_up, "exporter reaches store@");
    assert_eq!(keys_wraps, 1, "key reaches store@");
    let events = f.audit();
    assert!(
        events.iter().any(|e| e.action == "store.refused"
            && e.reason == "rule"
            && e.fields.contains(&("verb", "list_tenants".to_owned()))),
        "{events:?}"
    );
}

/// session creates and reads an item of a kind of the boundary and one of a tenant's kind: what an actor may do, before the
/// calls that no actor may make.
async fn session_reads_and_writes(f: &F) {
    f.as_("session");
    let device = with_ttl(op(Verb::CREATE, "device-code", "", "d1", b"x"), 600);
    f.write(vec![device], b"").await.unwrap();
    f.get("device-code", "", "d1").await.unwrap();
    let chain = with_ttl(op(Verb::CREATE, "session-chain", "acme", "s1", b"x"), 3600);
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    f.write(vec![chain], &grant).await.unwrap();
    f.get("session-chain", "acme", "s1").await.unwrap();
}

/// The actors the call graph lets reach store@, and the kinds a store holds: the block refuses a config or a secret kind
/// before the rules are asked.
fn every_actor_and_stored_kind() -> Vec<(&'static str, &'static sluis_registry::Kind)> {
    let mut all = Vec::new();
    for actor in sluis_registry::actors()
        .iter()
        .filter(|a| sluis_registry::may_call(a.name, "store"))
    {
        for kind in sluis_registry::kinds()
            .iter()
            .filter(|k| !matches!(k.class, Class::Config | Class::Secret))
        {
            all.push((actor.name, kind));
        }
    }
    all
}

/// The rules' refusal of `verb` is an audit fact that names it.
fn audited_refusal(f: &F, verb: &str) {
    let events = f.audit();
    assert!(
        events.iter().any(|e| e.action == "store.refused"
            && e.reason == "rule"
            && e.fields.contains(&("verb", verb.to_owned()))),
        "{events:?}"
    );
}

/// verifies: REQ-DATA-047, REQ-BACKUP-055
/// atoom's `Restore` writes an item at a version the caller names, and counts as a write (atoom 0065). The registry's rule
/// table gives the verb to `store` on the backed-up kinds, for the restore command of the binary, which hosts the block with
/// rules of its own. The serving store@ answers it to nobody: not to an actor that may write the kind, with a good grant or
/// without one. The name the table gives it cannot reach the socket, and `verb_word` (src/host.rs) has no word for the verb
/// whoever asks.
#[tokio::test]
async fn restore_is_refused_for_every_actor() {
    let f = F::new().await;
    session_reads_and_writes(&f).await;
    // The verb is in the table, so the refusals below are not those of a verb nobody has.
    assert!(sluis_registry::store_allows("store", "person", "restore"));
    assert!(!sluis_registry::may_call("store", "store"));
    let held = (f.durable_keys().await, f.temp_keys().await);
    for (actor, kind) in every_actor_and_stored_kind() {
        let tenant = match kind.scope {
            Scope::BoundaryTenant => "acme",
            Scope::Boundary => "",
        };
        let authorization = f.grant(actor, &["acme"], &WRITES, 60);
        f.as_(actor);
        let got = f
            .state
            .restore(RestoreRequest {
                items: vec![Item {
                    address: StateAddress {
                        tenant: tenant.into(),
                        kind: kind.segment.into(),
                        // A good id for every kind: `data` is a purpose of a key wrap of a tenant and of the boundary.
                        id: "data/r1".into(),
                        ..StateAddress::default()
                    }
                    .into(),
                    version: 7,
                    value: b"x".to_vec(),
                    ..Item::default()
                }],
                authorization,
                ..RestoreRequest::default()
            })
            .await
            .map(|_| ());
        let e = got.expect_err(&format!("{actor} restored {}", kind.segment));
        assert_eq!(
            (e.code, reason(&e).as_str()),
            (ErrorCode::PermissionDenied, "rule"),
            "{actor} on {}: {e:?}",
            kind.segment
        );
    }
    assert_eq!((f.durable_keys().await, f.temp_keys().await), held);
    audited_refusal(&f, "restore");
}

/// verifies: REQ-DATA-047
/// atoom's `Export` reads every item of a kind, of every tenant and owner (atoom 0065). The registry's rule table has no
/// such verb, so an actor that may read a kind may not export it.
#[tokio::test]
async fn export_is_refused_for_every_actor() {
    let f = F::new().await;
    session_reads_and_writes(&f).await;
    for (actor, kind) in every_actor_and_stored_kind() {
        f.as_(actor);
        // The refusal of a stream comes with the call or with its first message.
        let got = async {
            let mut stream = f
                .state
                .export(ExportRequest {
                    kinds: vec![kind.segment.into()],
                    ..ExportRequest::default()
                })
                .await?;
            stream.message().await.map(|_| ())
        }
        .await;
        let e = got.expect_err(&format!("{actor} exported {}", kind.segment));
        assert_eq!(
            (e.code, reason(&e).as_str()),
            (ErrorCode::PermissionDenied, "rule"),
            "{actor} on {}: {e:?}",
            kind.segment
        );
    }
    audited_refusal(&f, "export");
}
