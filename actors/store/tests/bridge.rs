#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The bridge (ADR 0066, Q1 B): `sluis.store.v2alpha1.StoreService` mapped onto the state block, served on the same socket as
//! the block's own `atoom.state.v1alpha1.StateService`. What one contract writes the other reads, field for field; the grant
//! of the one is the authorization of the other; a refusal is the block's in both, and one audit fact; and the values that
//! the block serves raw (a secret, an opaque document) come back through the bridge as the messages sluis's readers decode.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use atoom_blocks_state::atoom::state::v1alpha1 as st;
use buffa::Message as _;
use common::*;
use connectrpc::error::ErrorCode;
use sluis_proto::sluis::config::v2alpha1 as pb;
use sluis_proto::sluis::store::v2alpha1::{self as sv, Verb};

const WRITES: [&str; 4] = ["create", "update", "delete", "apply"];

fn state_addr(kind: &str, tenant: &str, id: &str) -> st::Address {
    st::Address {
        tenant: tenant.into(),
        kind: kind.into(),
        id: id.into(),
        ..st::Address::default()
    }
}

/// A `Get` through the block's own contract.
async fn state_get(f: &F, kind: &str, tenant: &str, id: &str) -> Result<st::Item, String> {
    f.state
        .get(st::GetRequest {
            address: state_addr(kind, tenant, id).into(),
            ..st::GetRequest::default()
        })
        .await
        .map(|r| r.into_owned().item.into_option().expect("an item"))
        .map_err(|e| format!("{}/{}", e.code.as_str(), reason(&e)))
}

/// A `Write` of one create through the block's own contract, with `authorization`.
async fn state_create(
    f: &F,
    kind: &str,
    tenant: &str,
    id: &str,
    value: &[u8],
    authorization: &[u8],
) -> Result<st::WriteResponse, connectrpc::ConnectError> {
    f.state
        .write(st::WriteRequest {
            operations: vec![st::Operation {
                verb: st::Verb::CREATE.into(),
                address: state_addr(kind, tenant, id).into(),
                value: value.to_vec(),
                ..st::Operation::default()
            }],
            authorization: authorization.to_vec(),
            ..st::WriteRequest::default()
        })
        .await
        .map(|r| r.into_owned())
}

/// An item written through the bridge is read back through the block's own client on the same socket, and one written
/// through the block's client is read through the bridge: the address, the version and the value are the same, and the
/// sealed grant of the bridge is the block's `authorization`.
#[tokio::test]
async fn what_one_contract_writes_the_other_reads() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    let mut v1 = sealed();
    v1[20] = 7;
    let done = f
        .write(vec![op(Verb::CREATE, "person", "acme", "p1", &v1)], &grant)
        .await
        .unwrap();
    assert_eq!(done.items[0].address.id, "p1");
    let read = state_get(&f, "person", "acme", "p1").await.unwrap();
    let a = read.address.as_option().unwrap();
    assert_eq!(
        (a.tenant.as_str(), a.kind.as_str(), a.id.as_str()),
        ("acme", "person", "p1")
    );
    assert_eq!((read.version, read.value), (1, v1));

    // The other way: the block's client, with the same grant as its authorization.
    let mut v2 = sealed();
    v2[20] = 9;
    let written = state_create(&f, "person", "acme", "p2", &v2, &grant)
        .await
        .unwrap();
    assert_eq!(written.items[0].version, 1);
    let read = f.get("person", "acme", "p2").await.unwrap().item;
    assert_eq!(
        (
            read.address.tenant.as_str(),
            read.address.kind.as_str(),
            read.address.id.as_str()
        ),
        ("acme", "person", "p2")
    );
    assert_eq!((read.version, read.value.clone()), (1, v2));

    // A listing through either contract names the same items at the same versions.
    let bridged = f.list_of("person", "acme").await.unwrap();
    let direct = f
        .state
        .list(st::ListRequest {
            kind: "person".into(),
            tenant: "acme".into(),
            ..st::ListRequest::default()
        })
        .await
        .unwrap()
        .into_owned();
    let bridged_ids: Vec<(String, u64)> = bridged
        .items
        .iter()
        .map(|i| (i.address.id.clone(), i.version))
        .collect();
    let direct_ids: Vec<(String, u64)> = direct
        .items
        .iter()
        .map(|i| (i.address.as_option().unwrap().id.clone(), i.version))
        .collect();
    assert_eq!(bridged_ids, direct_ids);
    assert_eq!(bridged.items.len(), 2);

    // An update through the bridge at the version the block's client read.
    let mut u = op(Verb::UPDATE, "person", "acme", "p2", &sealed());
    u.if_version = 1;
    assert_eq!(f.write(vec![u], &grant).await.unwrap().items[0].version, 2);
    assert_eq!(
        state_get(&f, "person", "acme", "p2").await.unwrap().version,
        2
    );
}

/// A refusal is the block's whichever contract carries the call: the same code and reason, and one audit fact each. A write
/// with no authorization through the block's client is refused for the grant, as a write with no grant through the bridge.
#[tokio::test]
async fn a_refusal_is_the_same_through_either_contract_and_one_fact_each() {
    let f = F::new().await;
    f.as_("session");
    refused(
        f.write(
            vec![op(Verb::CREATE, "person", "acme", "p1", &sealed())],
            &[],
        )
        .await,
        ErrorCode::PermissionDenied,
        "grant",
    );
    let e = state_create(&f, "person", "acme", "p1", &sealed(), &[])
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, reason(&e)),
        (ErrorCode::PermissionDenied, "grant".to_owned())
    );
    // A caller with no rule, through each.
    f.as_("ssh-ca");
    refused(
        f.get("person", "acme", "p1").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    assert_eq!(
        state_get(&f, "person", "acme", "p1").await.unwrap_err(),
        "permission_denied/rule"
    );
    let facts = f.audit();
    assert_eq!(facts.len(), 4, "{facts:?}");
    assert_eq!(facts[0].fields, facts[1].fields);
    assert_eq!(facts[2].fields, facts[3].fields);
    assert_eq!(facts[2].fields[0], ("caller", "ssh-ca".to_owned()));
}

/// verifies: REQ-KEYS-290
/// The write of key@'s rewrap pass, an update of its own wrap with creates of the missing ones, needs no grant and is all
/// or none: once the own wrap is gone or has moved on, no wrap of that data key is made.
#[tokio::test]
async fn a_wrap_is_created_only_while_the_own_wrap_is_unchanged() {
    let f = F::new().await;
    f.as_("key");
    let own = op(Verb::CREATE, "data-key-wrap", "acme", "data/1/node", b"");
    f.write(vec![own], b"").await.unwrap();
    let rewrap = |id: &str| {
        let mut kept = op(Verb::UPDATE, "data-key-wrap", "acme", "data/1/node", b"");
        kept.if_version = 1;
        vec![kept, op(Verb::CREATE, "data-key-wrap", "acme", id, b"")]
    };
    f.write(rewrap("data/1/second"), b"").await.unwrap();
    refused(
        f.write(rewrap("data/1/third"), b"").await,
        ErrorCode::Aborted,
        "version",
    );
    let gone = |id: &str| {
        let mut delete = op(Verb::DELETE, "data-key-wrap", "acme", id, b"");
        delete.if_version = if id == "data/1/node" { 2 } else { 1 };
        delete
    };
    let erase = vec![gone("data/1/node"), gone("data/1/second")];
    f.write(erase, b"").await.unwrap();
    refused(
        f.write(rewrap("data/1/third"), b"").await,
        ErrorCode::Aborted,
        "version",
    );
    for id in ["data/1/node", "data/1/second", "data/1/third"] {
        refused(
            f.get("data-key-wrap", "acme", id).await,
            ErrorCode::NotFound,
            "absent",
        );
    }
}

/// verifies: REQ-KEYS-297
/// The write of key@ that removes the wraps for unlisted recipients, an update of its own wrap with deletes of the others
/// by version, needs no grant and is all or none: when one of them has moved on or is gone, every wrap stays.
#[tokio::test]
async fn wraps_are_deleted_only_while_the_own_wrap_is_unchanged() {
    let f = F::new().await;
    f.as_("key");
    let at = |verb, id: &str, version| {
        let mut o = op(verb, "data-key-wrap", "acme", id, b"");
        o.if_version = version;
        o
    };
    let (own, a, b) = ("data/1/node", "data/1/a", "data/1/b");
    let wraps = [own, a, b]
        .iter()
        .map(|id| at(Verb::CREATE, id, 0))
        .collect();
    f.write(wraps, b"").await.unwrap();
    f.write(vec![at(Verb::UPDATE, b, 1)], b"").await.unwrap();

    // One of the others moved on, the own wrap moved on, or one of the others is not there.
    let remove = |kept: u64, last: (&str, u64)| {
        vec![
            at(Verb::UPDATE, own, kept),
            at(Verb::DELETE, a, 1),
            at(Verb::DELETE, last.0, last.1),
        ]
    };
    for write in [
        remove(1, (b, 1)),
        remove(2, (b, 2)),
        remove(1, ("data/1/c", 1)),
    ] {
        assert!(f.write(write, b"").await.is_err());
        for id in [own, a, b] {
            f.get("data-key-wrap", "acme", id).await.unwrap();
        }
    }

    f.write(remove(1, (b, 2)), b"").await.unwrap();
    f.get("data-key-wrap", "acme", own).await.unwrap();
    for id in [a, b] {
        refused(
            f.get("data-key-wrap", "acme", id).await,
            ErrorCode::NotFound,
            "absent",
        );
    }
}

/// verifies: REQ-KEYS-289
/// `ListTenants` through sluis's contract is the block's call: key@ learns the tenants that have data key wraps, page by
/// page, and every other caller is refused with one audit fact that names the verb.
#[tokio::test]
async fn key_lists_the_tenants_of_its_wraps_through_the_bridge() {
    let f = F::new().await;
    f.as_("key");
    for tenant in ["acme", "globex"] {
        let wrap = op(Verb::CREATE, "data-key-wrap", tenant, "data/1/node", &[]);
        f.write(vec![wrap], b"").await.unwrap();
    }
    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let page = f.list_tenants("data-key-wrap", 1, &token).await.unwrap();
        seen.extend(page.tenants);
        token = page.next_page_token;
        if token.is_empty() {
            break;
        }
    }
    seen.sort();
    assert_eq!(seen, ["acme", "globex"]);
    refused(
        f.list_tenants("person", 0, "").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    f.as_("session");
    refused(
        f.list_tenants("data-key-wrap", 0, "").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    let facts = f.audit();
    assert_eq!(facts.len(), 2, "{facts:?}");
    assert!(
        facts
            .iter()
            .all(|e| e.fields.contains(&("verb", "list_tenants".to_owned()))),
        "{facts:?}"
    );
}

/// The next change of a watch through the bridge, skipping bookmarks.
async fn bridged_change(w: &mut Watcher) -> (String, String, Vec<u8>) {
    let m = w.msg().await;
    (
        m.item.address.tenant.clone(),
        m.item.address.id.clone(),
        m.item.value.clone(),
    )
}

/// The next change of a watch through the block's own client, skipping bookmarks.
macro_rules! direct_change {
    ($s:expr) => {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(5), $s.message())
                .await
                .expect("the watch said nothing in five seconds")
                .unwrap()
                .expect("the stream ended")
                .to_owned_message();
            if let Some(i) = m.item.into_option() {
                let a = i.address.into_option().unwrap();
                break (a.tenant, a.id, i.value);
            }
        }
    };
}

/// A watch through the bridge sees a change written through the block's client, and a watch through the block's client sees
/// a change written through the bridge.
#[tokio::test]
async fn a_watch_of_either_contract_sees_a_write_of_the_other() {
    let f = F::new().await;
    f.as_("key");
    assert!(sluis_registry::store_allows(
        "key",
        "data-key-wrap",
        "watch"
    ));
    let mut bridged = f.watch("data-key-wrap", "acme").await.unwrap();
    let mut direct = f
        .state
        .watch(st::WatchRequest {
            kind: "data-key-wrap".into(),
            tenant: "acme".into(),
            ..st::WatchRequest::default()
        })
        .await
        .unwrap();

    state_create(&f, "data-key-wrap", "acme", "data/1/n-1", b"wrap-1", &[])
        .await
        .unwrap();
    let want = (
        "acme".to_owned(),
        "data/1/n-1".to_owned(),
        b"wrap-1".to_vec(),
    );
    assert_eq!(bridged_change(&mut bridged).await, want);
    assert_eq!(direct_change!(direct), want);

    f.write(
        vec![op(
            Verb::CREATE,
            "data-key-wrap",
            "acme",
            "data/1/n-2",
            b"wrap-2",
        )],
        &[],
    )
    .await
    .unwrap();
    let want = (
        "acme".to_owned(),
        "data/1/n-2".to_owned(),
        b"wrap-2".to_vec(),
    );
    assert_eq!(bridged_change(&mut bridged).await, want);
    assert_eq!(direct_change!(direct), want);
}

/// `GetSignedConfig` by the name it had in the block's own contract, which no longer has it (atoom 0052): the call is made without a
/// generated client, with the messages of sluis's contract, which are the same on the wire.
async fn state_signed_config(f: &F) -> connectrpc::ConnectError {
    use connectrpc::client::{CallOptions, call_unary};
    call_unary::<_, _, <sv::GetSignedConfigResponse as connectrpc::HasMessageView>::View<'static>>(
        &f.kit.transport(),
        &f.kit.config(),
        connectrpc::Spec::client(
            "/atoom.state.v1alpha1.StateService/GetSignedConfig",
            connectrpc::StreamType::Unary,
        ),
        sv::GetSignedConfigRequest {
            kind: "key-plan".into(),
            ..sv::GetSignedConfigRequest::default()
        },
        CallOptions::default(),
    )
    .await
    .map(|_| ())
    .unwrap_err()
}

/// verifies: REQ-DATA-099
/// No configuration is signed, so `GetSignedConfig` serves no document through either contract. Sluis's own still has the call: a
/// reader of the kind is told `failed_precondition` ("unsigned"), one that is not a reader is refused, and each refusal is one
/// audit fact that names the caller, the kind and the verb, as the block's facts do. The block's contract does not have the call,
/// for a reader or for anyone else.
#[tokio::test]
async fn the_signed_document_is_not_served_through_either_contract() {
    let f = F::new().await;
    f.as_("key");
    let e = f.get_signed_config("key-plan").await.unwrap_err();
    assert_eq!(e.code, ErrorCode::FailedPrecondition, "{e:?}");
    assert_eq!(
        (reason(&e), refusal_path(&e)),
        ("unsigned".to_owned(), "kind".to_owned())
    );
    let e = state_signed_config(&f).await;
    assert_eq!(e.code, ErrorCode::Unimplemented, "{e:?}");
    f.as_("session");
    refused(
        f.get_signed_config("key-plan").await,
        ErrorCode::PermissionDenied,
        "rule",
    );
    let e = state_signed_config(&f).await;
    assert_eq!(e.code, ErrorCode::Unimplemented, "{e:?}");

    let facts: Vec<_> = f
        .audit()
        .into_iter()
        .filter(|e| e.action == "store.refused")
        .map(|e| (e.reason, e.fields))
        .collect();
    let fact = |reason: &str, caller: &str, code: &str| {
        (
            reason.to_owned(),
            vec![
                ("caller", caller.to_owned()),
                ("kind", "KeyPlan".to_owned()),
                ("verb", "get".to_owned()),
                ("code", code.to_owned()),
            ],
        )
    };
    assert_eq!(
        facts,
        [
            fact("unsigned", "key", "failed_precondition"),
            fact("rule", "session", "permission_denied"),
        ]
    );
}

/// The first caller of store@ that may read the kind.
fn reader_of(segment: &str) -> &'static str {
    sluis_registry::callers_of("store")
        .iter()
        .copied()
        .find(|c| sluis_registry::store_allows(c, segment, "get"))
        .unwrap_or_else(|| panic!("nobody reads {segment}"))
}

const SECRET: &[u8] = b"a raw secret \x00\xff";

/// The block serves a secret as the raw bytes of its source, and an opaque document as its payload. The bridge gives
/// sluis's readers what they decode: `InstallationClientSecret{client, secret}` and `UpstreamSecret{upstream, secret}` for a
/// secret, `Policy{id, cedar}` for a policy and `GrantVocabulary{document}` for the vocabulary.
#[tokio::test]
async fn the_bridge_wraps_the_raw_values_of_the_block_into_sluis_messages() {
    let f = F::with(|p| {
        p.secrets
            .put("installation-client-secret--example-app", SECRET);
        p.secrets.put("upstream-secret--workforce", SECRET);
        p.secrets.put("minter-secret--example-cache", SECRET);
    })
    .await;

    f.as_("adapter-cloudflare");
    let item = f
        .get("minter-secret", "", "example-cache")
        .await
        .unwrap()
        .item;
    let s = pb::MinterSecret::decode_from_slice(&item.value).unwrap();
    assert_eq!(
        (s.parent.as_str(), s.secret.as_slice()),
        ("example-cache", SECRET)
    );

    f.as_("session");
    let raw = state_get(&f, "installation-client-secret", "", "example-app")
        .await
        .unwrap();
    assert_eq!(raw.value, SECRET);
    let item = f
        .get("installation-client-secret", "", "example-app")
        .await
        .unwrap()
        .item;
    let s = pb::InstallationClientSecret::decode_from_slice(&item.value).unwrap();
    assert_eq!(
        (s.client.as_str(), s.secret.as_slice()),
        ("example-app", SECRET)
    );
    assert_eq!(item.version, raw.version);

    f.as_("adapter-upstream-oidc");
    let item = f
        .get("upstream-secret", "", "workforce")
        .await
        .unwrap()
        .item;
    let s = pb::UpstreamSecret::decode_from_slice(&item.value).unwrap();
    assert_eq!(
        (s.upstream.as_str(), s.secret.as_slice()),
        ("workforce", SECRET)
    );

    let cedar = config_support::local("policy");
    f.as_(reader_of("policy"));
    let raw = state_get(&f, "policy", "", "default").await.unwrap();
    assert_eq!(raw.value, cedar.as_bytes());
    let p =
        pb::Policy::decode_from_slice(&f.get("policy", "", "default").await.unwrap().item.value)
            .unwrap();
    assert_eq!((p.id.as_str(), p.cedar.as_str()), ("default", cedar));

    let vocabulary = config_support::local("grant-vocabulary");
    f.as_(reader_of("grant-vocabulary"));
    let raw = state_get(&f, "grant-vocabulary", "", "default")
        .await
        .unwrap();
    assert_eq!(raw.value, vocabulary.as_bytes());
    let listed = f.list_of("grant-vocabulary", "").await.unwrap();
    assert_eq!(listed.items.len(), 1);
    let g = pb::GrantVocabulary::decode_from_slice(&listed.items[0].value).unwrap();
    assert_eq!(g.document, vocabulary.as_bytes());

    // Any other value passes as the block serves it: a typed config kind's message.
    f.as_("key");
    assert_eq!(
        f.get("key-plan", "", "default").await.unwrap().item.value,
        state_get(&f, "key-plan", "", "default")
            .await
            .unwrap()
            .value
    );
}

/// A sealed value of `len` bytes.
fn sealed_of(len: usize) -> Vec<u8> {
    let mut v = sealed();
    v.resize(len, 7);
    v
}

/// The ids of every item of a kind in a tenant, page by page, and the number of pages.
async fn walk(f: &F, kind: &str, tenant: &str) -> (Vec<String>, usize) {
    let (mut ids, mut pages, mut token) = (Vec::new(), 0, String::new());
    loop {
        let r = f
            .list(sv::ListRequest {
                kind: kind.into(),
                tenant: tenant.into(),
                page_size: 200,
                page_token: token,
                ..sv::ListRequest::default()
            })
            .await
            .unwrap();
        pages += 1;
        ids.extend(r.items.iter().map(|i| i.address.id.clone()));
        if r.next_page_token.is_empty() {
            return (ids, pages);
        }
        token = r.next_page_token;
    }
}

/// A value above the limit of an item is refused at its write, through either contract, and one at the limit is taken. A listing
/// ends a page before its answer is too large to be read, so items at the limit are all listed.
///
/// verifies: REQ-DATA-134
#[tokio::test]
async fn an_item_has_a_limit_and_a_page_ends_by_size() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    let over = sealed_of(store::host::ITEM_MAX + 1);
    let e = f
        .write(
            vec![op(Verb::CREATE, "person", "acme", "big", &over)],
            &grant,
        )
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, reason(&e).as_str()),
        (ErrorCode::InvalidArgument, "schema")
    );
    assert!(
        state_create(&f, "person", "acme", "big", &over, &grant)
            .await
            .is_err()
    );

    let most = sealed_of(store::host::ITEM_MAX);
    let want: Vec<String> = (0..5).map(|n| format!("p{n}")).collect();
    for id in &want {
        f.write(vec![op(Verb::CREATE, "person", "acme", id, &most)], &grant)
            .await
            .unwrap();
    }
    let (ids, pages) = walk(&f, "person", "acme").await;
    assert_eq!(ids, want);
    assert!(pages >= 3, "{pages} pages");
    // The driver had no answer for the first try of a page, and the caller got every page: no refusal of a listing is recorded.
    assert_eq!(refused_listings(&f), 0);
}

/// The records of a refused listing.
fn refused_listings(f: &F) -> usize {
    f.audit()
        .iter()
        .filter(|e| {
            e.action == "store.refused" && e.fields.iter().any(|(k, v)| *k == "verb" && v == "list")
        })
        .count()
}

/// A listing of a store that is down fails after two asks, the second for one item alone, and leaves one record.
///
/// verifies: REQ-DATA-134
#[tokio::test]
async fn a_listing_of_a_store_that_is_down_is_recorded_once() {
    let f = F::new().await;
    f.as_("session");
    let lists = &f.durable_lists;
    let before = lists.calls.load(Ordering::SeqCst);
    lists.down.store(true, Ordering::SeqCst);
    refused(
        f.list_of("person", "acme").await,
        ErrorCode::Unavailable,
        "engine",
    );
    assert_eq!(lists.calls.load(Ordering::SeqCst) - before, 2);
    assert_eq!(refused_listings(&f), 1);
}

/// An item above the limit that was stored before there was one is still read, alone on its page, and the items beside it are
/// still listed.
///
/// verifies: REQ-DATA-134
#[tokio::test]
async fn an_item_above_the_limit_that_is_stored_is_still_read() {
    let f = F::new().await;
    f.as_("session");
    let grant = f.grant("session", &["acme"], &WRITES, 60);
    for id in ["a", "c"] {
        f.write(
            vec![op(Verb::CREATE, "person", "acme", id, &sealed())],
            &grant,
        )
        .await
        .unwrap();
    }
    let big = sealed_of((4 << 20) - (64 << 10));
    let like_a = f.durable_keys().await;
    let key = like_a
        .iter()
        .find(|k| k.ends_with("/a"))
        .expect("the key of an item")
        .strip_suffix('a')
        .unwrap()
        .to_owned();
    f.put_durable_raw(&format!("{key}b"), &big).await;

    let got = f.get("person", "acme", "b").await.unwrap().item;
    assert_eq!(got.value.len(), big.len());
    let (ids, pages) = walk(&f, "person", "acme").await;
    assert_eq!(ids, ["a", "b", "c"]);
    assert_eq!(pages, 3);
}
