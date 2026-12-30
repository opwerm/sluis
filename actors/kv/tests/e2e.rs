#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `KvService` end to end on Unix sockets, with the real key@, store@ and policy (`common`): what is stored and how, the rules of a
//! write, who is refused and what they learn from it, and what the records say.

mod common;

use std::time::{Duration, SystemTime};

use common::{
    Answer, BOUNDARY, Caller, MARK, NAME_MARK, OPERATOR, READER, Rig, WRITER, folder, value, write,
};
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use serde_json::{Value, json};
use sluis_kit::{dial, refusal_reason};
use sluis_proto::sluis::key::v2alpha1::{
    KeyServiceClient, OpenItem, OpenRequest, SealGrantRequest, SealRequest,
};
use sluis_proto::sluis::kv::v2alpha1::{
    DeleteRequest, DestroyRequest, ListRequest, PutMetadataRequest, PutRequest, RewrapRequest,
    UndeleteRequest, VersionState,
};
use sluis_proto::sluis::store::v2alpha1::{GetRequest as StoreGet, StoreServiceClient};
use sluis_proto::sluis::r#type::v2alpha1::{Address, Grant};

const LIVE: VersionState = VersionState::VERSION_STATE_LIVE;

/// The code and the reason of a refusal.
fn refused<T: std::fmt::Debug>(r: Answer<T>) -> (ErrorCode, String) {
    let e = r.expect_err("the call was not refused");
    (e.code, refusal_reason(&e).unwrap_or_default())
}

fn is(code: ErrorCode, reason: &str) -> (ErrorCode, String) {
    (code, reason.to_owned())
}

fn with_cas(mut q: PutRequest, cas: u64) -> PutRequest {
    q.cas = Some(cas);
    q
}

async fn read(kv: &Caller, token: &str, store: &str, path: &str, version: u64) -> Vec<u8> {
    kv.get(token, store, path, version).await.unwrap().data
}

/// verifies: REQ-KV-001
/// verifies: REQ-KV-002
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_is_written_read_and_kept_sealed_under_no_tenant_and_no_path() {
    let r = Rig::new().await;
    let (reader, writer) = (r.reader(), r.writer());
    // Byte for byte: the spaces and the order of the names are the caller's.
    let first = br#"{ "b": "canary-value-1",  "a": {"canary-name": 1.50} }"#;
    let made =
        r.kv.put(&writer, &write("dev", "infra/db", first))
            .await
            .unwrap();
    let info = made.info.as_option().unwrap();
    assert_eq!((info.version, info.state.to_i32()), (1, LIVE as i32));
    assert!(info.created_at.is_set() && !info.deleted_at.is_set());
    let second = value(2);
    assert_eq!(
        r.kv.put_version(&writer, &write("dev", "infra/db", &second))
            .await
            .unwrap(),
        2
    );

    let got = r.kv.get(&reader, "dev", "infra/db", 0).await.unwrap();
    assert_eq!((got.data, got.info.version), (second, 2));
    assert_eq!(read(&r.kv, &reader, "dev", "infra/db", 1).await, first);
    // Policy allowed the path, so what is missing there may be said.
    assert_eq!(
        refused(r.kv.get(&reader, "dev", "infra/db", 3).await),
        is(ErrorCode::NotFound, "absent")
    );
    assert_eq!(
        refused(r.kv.get(&reader, "dev", "infra", 0).await),
        is(ErrorCode::NotFound, "absent")
    );

    let m = r.kv.metadata(&reader, "dev", "infra/db").await.unwrap();
    let m = m.metadata.as_option().unwrap().clone();
    assert_eq!(
        (m.current_version, m.oldest_version, m.versions.len()),
        (2, 1, 2)
    );
    assert!(!m.etag.is_empty() && m.etag.len() <= 64);
    r.kv.put(&writer, &write("dev", "infra/db", &value(3)))
        .await
        .unwrap();
    let next = r.kv.metadata(&reader, "dev", "infra/db").await.unwrap();
    assert_ne!(next.metadata.etag, m.etag);

    // The items belong to no tenant, and no key and no stored byte holds the path or the value.
    let all = r.stored().await;
    let kv: Vec<_> = all.iter().filter(|(k, _)| k.contains("/kv-")).collect();
    // The document of the stores is config and not here: one secret and three versions.
    assert_eq!(
        kv.len(),
        4,
        "{:?}",
        kv.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    for (key, bytes) in &all {
        assert!(
            !key.contains("infra") && !key.contains(&format!("/{OPERATOR}/kv-")),
            "{key}"
        );
        for clear in ["infra", MARK, NAME_MARK] {
            assert!(
                !bytes.windows(clear.len()).any(|w| w == clear.as_bytes()),
                "{key} holds {clear}"
            );
        }
    }
    let ids = r.ids("kv-secret").await;
    assert_eq!(ids.len(), 1);
    assert!(
        ids[0].starts_with("dev.") && ids[0].len() == "dev.".len() + 77,
        "{ids:?}"
    );
}

/// A token of a key that the slot map of the `KeyPlan` does not list is refused, whatever it says.
///
/// verifies: REQ-KEYS-335
#[tokio::test(flavor = "multi_thread")]
async fn a_token_of_a_key_that_the_plan_does_not_list_is_refused() {
    let r = Rig::with_a_listed_key().await;
    let e =
        r.kv.put(&r.writer(), &write("team", "app/db", b"value"))
            .await
            .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unauthenticated, "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeat_of_a_write_gives_the_version_that_the_first_one_made() {
    let r = Rig::new().await;
    let w = r.writer();
    let q = write("dev", "app/key", &value(1));
    let first = r.kv.put(&w, &q).await.unwrap();
    // The repeat is found although the current version moved on, and although `cas` would refuse it now.
    r.kv.put(&w, &write("dev", "app/key", &value(2)))
        .await
        .unwrap();
    assert_eq!(r.kv.put(&w, &q).await.unwrap(), first);
    let create = with_cas(write("dev", "app/new", &value(1)), 0);
    for _ in 0..3 {
        assert_eq!(r.kv.put_version(&w, &create).await.unwrap(), 1);
    }
    assert_eq!(r.ids("kv-version").await.len(), 3);

    // The same id with other data is refused, and writes nothing.
    let mut other = q.clone();
    other.data = value(9);
    assert_eq!(
        refused(r.kv.put(&w, &other).await),
        is(ErrorCode::FailedPrecondition, "request_id")
    );
    assert_eq!(read(&r.kv, &w, "dev", "app/key", 0).await, value(2));
    // An id belongs to its secret: the same one at another path is another write.
    let mut elsewhere = q.clone();
    elsewhere.path = "app/other".into();
    assert_eq!(r.kv.put_version(&w, &elsewhere).await.unwrap(), 1);
    // No id, and ids that are not in form.
    for bad in ["", "short", "has a space in it!", &"a".repeat(65)] {
        let mut q = write("dev", "app/key", &value(3));
        q.request_id = bad.into();
        assert_eq!(
            refused(r.kv.put(&w, &q).await).0,
            ErrorCode::InvalidArgument,
            "{bad:?}"
        );
    }

    let puts: Vec<_> = r
        .spool
        .records()
        .into_iter()
        .filter(|x| x.action() == "kv.write")
        .collect();
    let replays = puts
        .iter()
        .filter(|x| x.own()["replay"] == json!(true))
        .count();
    assert_eq!(replays, 3);
}

/// verifies: REQ-KV-007
/// verifies: REQ-KV-006
#[tokio::test(flavor = "multi_thread")]
async fn a_write_with_a_check_happens_only_on_the_version_it_names() {
    let r = Rig::new().await;
    let w = r.writer();
    let wrong = is(ErrorCode::FailedPrecondition, "cas");
    let q = |n| write("dev", "app/key", &value(n));
    // Absent: only 0 and no check write.
    assert_eq!(refused(r.kv.put(&w, &with_cas(q(1), 1)).await), wrong);
    assert_eq!(r.ids("kv-secret").await.len(), 0);
    assert_eq!(r.kv.put_version(&w, &with_cas(q(1), 0)).await.unwrap(), 1);
    // Version 1: neither 0 nor another number.
    for n in [0, 2, u64::MAX] {
        assert_eq!(
            refused(r.kv.put(&w, &with_cas(q(2), n)).await),
            wrong,
            "{n}"
        );
    }
    let before = r.stored().await;
    assert_eq!(refused(r.kv.put(&w, &with_cas(q(2), 7)).await), wrong);
    assert_eq!(
        r.stored().await,
        before,
        "a refused write changed the store"
    );
    assert_eq!(r.kv.put_version(&w, &with_cas(q(2), 1)).await.unwrap(), 2);
    assert_eq!(r.kv.put_version(&w, &q(3)).await.unwrap(), 3);

    // A store that asks for the check refuses a write without one, the first and any later one.
    let s = |n| write("strict", "app/key", &value(n));
    let required = is(ErrorCode::FailedPrecondition, "cas_required");
    assert_eq!(refused(r.kv.put(&w, &s(1)).await), required);
    assert_eq!(r.kv.put_version(&w, &with_cas(s(1), 0)).await.unwrap(), 1);
    assert_eq!(refused(r.kv.put(&w, &s(2)).await), required);
    assert_eq!(r.kv.put_version(&w, &with_cas(s(2), 1)).await.unwrap(), 2);

    // Of writes at once on one version, one happens; the others leave no trace.
    let race = |n| {
        let (kv, w) = (&r.kv, &w);
        let q = with_cas(q(n), 3);
        async move { kv.put_version(w, &q).await }
    };
    let done = tokio::join!(race(10), race(11), race(12), race(13));
    let done = [done.0, done.1, done.2, done.3];
    assert_eq!(
        done.iter().filter(|d| matches!(d, Ok(4))).count(),
        1,
        "{done:?}"
    );
    for d in done.into_iter().filter(Result::is_err) {
        assert_eq!(refused(d), wrong);
    }
    let versions = r.ids("kv-version").await;
    assert_eq!(versions.iter().filter(|v| v.starts_with("dev.")).count(), 4);
    // Without a check each of them makes a version of its own.
    let free = |n| {
        let (kv, w, q) = (&r.kv, &w, q(n));
        async move { kv.put_version(w, &q).await.unwrap() }
    };
    let made = tokio::join!(free(20), free(21), free(22));
    let mut made = [made.0, made.1, made.2];
    made.sort_unstable();
    assert_eq!(made, [5, 6, 7]);
}

/// verifies: REQ-KV-008
#[tokio::test(flavor = "multi_thread")]
async fn a_write_past_the_number_of_versions_removes_the_oldest_value() {
    let r = Rig::new().await;
    let w = r.writer();
    for n in 1..=11 {
        assert_eq!(
            r.kv.put_version(&w, &write("dev", "app/key", &value(n)))
                .await
                .unwrap(),
            u64::from(n)
        );
    }
    let m = r.kv.metadata(&w, "dev", "app/key").await.unwrap();
    assert_eq!(
        (
            m.metadata.oldest_version,
            m.metadata.current_version,
            m.metadata.versions.len()
        ),
        (2, 11, 10)
    );
    let ids = r.ids("kv-version").await;
    assert_eq!(ids.len(), 10);
    assert!(!ids.iter().any(|i| i.ends_with(".1")), "{ids:?}");
    assert_eq!(
        refused(r.kv.get(&w, "dev", "app/key", 1).await),
        is(ErrorCode::NotFound, "absent")
    );
    assert_eq!(read(&r.kv, &w, "dev", "app/key", 2).await, value(2));
    // The store's own number.
    for n in 1..=3 {
        let q = with_cas(write("strict", "k", &value(n)), u64::from(n - 1));
        r.kv.put(&w, &q).await.unwrap();
    }
    let m = r.kv.metadata(&w, "strict", "k").await.unwrap();
    assert_eq!(
        (m.metadata.oldest_version, m.metadata.versions.len()),
        (2, 2)
    );
    let last = r
        .spool
        .records()
        .into_iter()
        .rfind(|x| x.action() == "kv.write")
        .unwrap();
    assert_eq!(last.own()["pruned"], json!(["1"]));
}

/// verifies: REQ-KV-013
#[tokio::test(flavor = "multi_thread")]
async fn a_value_or_a_path_over_its_limit_is_refused() {
    const MAX: usize = 256 * 1024;
    let r = Rig::new().await;
    let w = r.writer();
    let sized = |n: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(n - 8)).into_bytes();
    let largest = sized(MAX);
    assert_eq!(largest.len(), MAX);
    r.kv.put(&w, &write("dev", "big", &largest)).await.unwrap();
    assert_eq!(read(&r.kv, &w, "dev", "big", 0).await, largest);
    let over = r.kv.put(&w, &write("dev", "big", &sized(MAX + 1))).await;
    assert_eq!(refused(over), is(ErrorCode::InvalidArgument, "bound"));
    let deepest = vec!["s"; 16].join("/");
    r.kv.put(&w, &write("dev", &deepest, b"{}")).await.unwrap();
    assert_eq!(read(&r.kv, &w, "dev", &deepest, 0).await, b"{}");
    let bad = [
        format!("{deepest}/s"),
        "a".repeat(513),
        String::new(),
        "/a".into(),
        "a//b".into(),
        "a/../b".into(),
        "a/".into(),
    ];
    for path in &bad {
        assert_eq!(
            refused(r.kv.put(&w, &write("dev", path, b"{}")).await).0,
            ErrorCode::InvalidArgument,
            "{path:?}"
        );
        assert_eq!(
            refused(r.kv.get(&w, "dev", path, 0).await).0,
            ErrorCode::InvalidArgument,
            "{path:?}"
        );
    }
    for data in [
        &b""[..],
        b"[]",
        b"1",
        b"{\"a\":1,\"a\":2}",
        b"{",
        b"{} {}",
        b"{\"a\":\"\xff\"}",
    ] {
        assert_eq!(
            refused(r.kv.put(&w, &write("dev", "x", data)).await).0,
            ErrorCode::InvalidArgument,
            "{data:?}"
        );
    }
    assert_eq!(
        refused(r.kv.get(&w, "dev", "x", 0).await),
        is(ErrorCode::NotFound, "absent")
    );
}

/// verifies: REQ-KV-012
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_gives_the_names_below_a_folder_from_keyed_hashes() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.writer());
    let mut writes = vec![
        "app/db".to_owned(),
        "app/db/ro".into(),
        "app/x/y/z".into(),
        "apple".into(),
    ];
    // More than one page of store@ and than one call of key@ holds.
    writes.extend((0..70).map(|n| format!("many/s{n:03}")));
    for p in &writes {
        r.kv.put(&w, &write("dev", p, b"{}")).await.unwrap();
    }
    let names = |q| async { r.kv.list(&reader, q).await.unwrap().names };
    assert_eq!(names(folder("dev", "")).await, ["app/", "apple", "many/"]);
    // A name that is a secret and a folder is there twice.
    assert_eq!(names(folder("dev", "app")).await, ["db", "db/", "x/"]);
    assert_eq!(names(folder("dev", "app/x")).await, ["y/"]);
    assert_eq!(
        refused(r.kv.list(&reader, folder("dev", "nothing")).await),
        is(ErrorCode::NotFound, "absent")
    );

    // In pages, each name once and in order.
    let page = |token: Vec<u8>| ListRequest {
        page_size: 30,
        page_token: token,
        ..folder("dev", "many")
    };
    let (mut all, mut token, mut pages) = (Vec::new(), Vec::new(), 0);
    let mut second = Vec::new();
    loop {
        let a = r.kv.list(&reader, page(token)).await.unwrap();
        all.extend(a.names);
        (token, pages) = (a.next_page_token, pages + 1);
        if pages == 1 {
            second.clone_from(&token);
        }
        if token.is_empty() {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(all, (0..70).map(|n| format!("s{n:03}")).collect::<Vec<_>>());
    // A page token is one person's, one folder's, whole, and good for a quarter of an hour.
    let bad = is(ErrorCode::InvalidArgument, "schema");
    let other = r.token("p-other", &[READER]);
    assert_eq!(refused(r.kv.list(&other, page(second.clone())).await), bad);
    let moved = ListRequest {
        page_token: second.clone(),
        ..folder("dev", "app")
    };
    assert_eq!(refused(r.kv.list(&reader, moved).await), bad);
    let mut changed = second.clone();
    changed[9] ^= 1;
    assert_eq!(refused(r.kv.list(&reader, page(changed)).await), bad);
    let later = r
        .another("later.sock", "entry", || {
            SystemTime::now() + Duration::from_secs(16 * 60)
        })
        .await;
    assert_eq!(
        refused(later.list(&reader, page(second.clone())).await),
        bad
    );
    assert_eq!(
        r.kv.list(&reader, page(second)).await.unwrap().names.len(),
        30
    );

    // What store@ holds for the index: a hash for each folder above the path, equal for one folder and never the folder itself.
    let mut entries = Vec::new();
    for id in r.ids("kv-secret").await {
        let q = StoreGet {
            address: Address {
                kind: "kv-secret".into(),
                id,
                ..Address::default()
            }
            .into(),
            ..StoreGet::default()
        };
        let item = r
            .store
            .get(q)
            .await
            .unwrap()
            .into_owned()
            .item
            .into_option()
            .unwrap();
        for e in item.indexes {
            assert_eq!((e.name.as_str(), e.value.len()), ("by_ancestor", 48));
            entries.push(e.value);
        }
    }
    entries.sort();
    entries.dedup();
    // The top, app, app/db, app/x, app/x/y and many.
    assert_eq!(entries.len(), 6);
}

/// verifies: REQ-KV-003
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_without_a_rule_is_refused_and_learns_nothing() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.writer());
    let one = r.token("p-folder", &[]);
    let nobody = r.token("p-nobody", &[]);
    let old = r.token_with("p-reader", &[READER], |c| {
        c["auth_time"] = json!(c["auth_time"].as_i64().unwrap() - 600)
    });
    let unknown_age = r.token_with("p-reader", &[READER], |c| {
        c.as_object_mut().unwrap().remove("auth_time");
    });
    r.kv.put(&w, &write("dev", "team/a/key", &value(1)))
        .await
        .unwrap();
    r.kv.put(&w, &write("dev", "team/b/key", &value(2)))
        .await
        .unwrap();
    r.kv.put(&w, &write("dev", "restricted/key", &value(3)))
        .await
        .unwrap();
    // What the rules do allow, so that a refusal below is the rule's and not the rig's.
    assert_eq!(read(&r.kv, &one, "dev", "team/a/key", 0).await, value(1));
    assert_eq!(
        r.kv.list(&one, folder("dev", "team/a"))
            .await
            .unwrap()
            .names,
        ["key"]
    );
    assert_eq!(
        read(&r.kv, &reader, "dev", "restricted/key", 0).await,
        value(3)
    );
    r.spool.take();

    let mut answers = Vec::new();
    for (who, token, store, path) in [
        ("another store", &reader, "other", "team/a/key"),
        (
            "a store that is not declared",
            &reader,
            "nowhere",
            "team/a/key",
        ),
        ("a secret beside the folder", &one, "dev", "team/b/key"),
        ("the same where nothing is", &one, "dev", "team/b/none"),
        ("the folder's own name", &one, "dev", "team/ab"),
        ("the folder in another store", &one, "other", "team/a/key"),
        ("no role", &nobody, "dev", "team/a/key"),
        ("an old sign-in", &old, "dev", "restricted/key"),
        (
            "a sign-in of no known age",
            &unknown_age,
            "dev",
            "restricted/key",
        ),
        (
            "an old sign-in where nothing is",
            &old,
            "dev",
            "restricted/none",
        ),
    ] {
        answers.push((who, r.kv.get(token, store, path, 0).await.unwrap_err()));
        answers.push((who, r.kv.get(token, store, path, 7).await.unwrap_err()));
        answers.push((who, r.kv.metadata(token, store, path).await.unwrap_err()));
    }
    for (who, token, store, at) in [
        ("another store", &reader, "other", ""),
        ("above the folder", &one, "dev", "team"),
        ("no role", &nobody, "dev", "team/a"),
    ] {
        answers.push((who, r.kv.list(token, folder(store, at)).await.unwrap_err()));
    }
    for (who, token, store, path) in [
        ("a reader writes", &reader, "dev", "team/a/key"),
        (
            "a writer writes to another store",
            &w,
            "other",
            "team/a/key",
        ),
        ("one folder's person beside it", &one, "dev", "team/b/key"),
    ] {
        answers.push((
            who,
            r.kv.put(token, &write(store, path, &value(4)))
                .await
                .unwrap_err(),
        ));
    }
    // One answer for all of them: the code, the text and the details.
    let whole = |e: &ConnectError| format!("{:?} {:?} {:?}", e.code, e.message, e.details);
    for (who, e) in &answers {
        assert_eq!(
            (e.code, refusal_reason(e).as_deref()),
            (ErrorCode::PermissionDenied, Some("rule")),
            "{who}"
        );
        assert_eq!(whole(e), whole(&answers[0].1), "{who}");
    }
    assert_eq!(r.ids("kv-secret").await.len(), 3);

    // Each has its record, with what the caller was not told: the names and policy's decision.
    let records = r.spool.take();
    assert_eq!(records.len(), answers.len());
    for x in &records {
        assert_eq!(
            (x.action(), x.code(), x.blocking),
            ("kv.deny", "rule", false)
        );
        assert!(
            x.own()["kv_store"].is_string() && x.own()["path"].is_string(),
            "{}",
            x.json
        );
        assert!(decision_id(&x.json).is_some(), "{}", x.json);
    }
}

/// The id of policy's decision in a record.
fn decision_id(record: &Value) -> Option<String> {
    record["policy"]["uid"].as_str().map(str::to_owned)
}

/// verifies: REQ-KV-039
#[tokio::test(flavor = "multi_thread")]
async fn a_call_without_a_good_token_is_refused_before_anything_else() {
    // The audience is a client that exchange alone issues for: it has nowhere to send a person back to.
    let clients: Value =
        serde_json::from_str(common::config_support::local("installation-client")).unwrap();
    assert_eq!(clients["kv"]["kind"], "exchange");
    assert!(clients["kv"]["redirects"].is_null());
    let r = Rig::new().await;
    r.kv.put(&r.writer(), &write("dev", "k", &value(1)))
        .await
        .unwrap();
    r.spool.take();
    let good = r.reader();
    let edit =
        |name: &'static str, v: Value| r.token_with("p-reader", &[READER], move |c| c[name] = v);
    let parts: Vec<&str> = good.split('.').collect();
    let bad = [
        ("none", String::new(), "no_token"),
        ("no token at all", "abc".into(), "signature"),
        (
            "another audience",
            edit("aud", json!("example-app")),
            "audience",
        ),
        (
            "another issuer",
            edit("iss", json!("https://other.example")),
            "claims",
        ),
        ("expired", edit("exp", json!(1)), "expired"),
        (
            "unsigned",
            format!("{}.{}.", parts[0], parts[1]),
            "signature",
        ),
    ];
    for (what, token, _) in &bad {
        let e = r.kv.get(token, "dev", "k", 0).await;
        assert_eq!(
            refused(e),
            is(ErrorCode::Unauthenticated, "token"),
            "{what}"
        );
        // The form of the request is not looked at either.
        assert_eq!(
            refused(r.kv.get(token, "dev", "a//b", 0).await),
            is(ErrorCode::Unauthenticated, "token"),
            "{what}"
        );
    }
    let records = r.spool.take();
    let words: Vec<&str> = records
        .iter()
        .step_by(2)
        .map(common::Record::code)
        .collect();
    assert_eq!(words, bad.iter().map(|b| b.2).collect::<Vec<_>>());
    // A refused name is not in the record of the call, because it may be anything.
    assert!(
        records
            .iter()
            .skip(1)
            .step_by(2)
            .all(|x| x.own()["path"].is_null())
    );

    // Only `entry` may call at all, whoever's token it holds.
    let other = r.another("session.sock", "session", SystemTime::now).await;
    let e = other.get(&good, "dev", "k", 0).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);

    // Every method, and before the form of the request too: each of these is empty.
    for token in ["", "abc"] {
        let answers = [
            refused(r.kv.put(token, &PutRequest::default()).await),
            refused(r.kv.list(token, ListRequest::default()).await),
            refused(r.kv.metadata(token, "", "").await),
            refused(r.kv.delete(token, DeleteRequest::default()).await),
            refused(r.kv.undelete(token, UndeleteRequest::default()).await),
            refused(r.kv.destroy(token, DestroyRequest::default()).await),
            refused(
                r.kv.put_metadata(token, PutMetadataRequest::default())
                    .await,
            ),
            refused(r.kv.rewrap(token, RewrapRequest::default()).await),
        ];
        for a in answers {
            assert_eq!(a, is(ErrorCode::Unauthenticated, "token"));
        }
    }
}

/// Policy's word alone does not open a store: key@ checks the grant too, and takes neither a tenant's grant nor another store's.
///
/// verifies: REQ-KV-003
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_of_a_tenant_or_of_another_store_opens_nothing() {
    let r = Rig::new().await;
    r.kv.put(&r.writer(), &write("dev", "k", &value(1)))
        .await
        .unwrap();
    let id = r.ids("kv-secret").await.remove(0);
    let address = Address {
        kind: "kv-secret".into(),
        id,
        ..Address::default()
    };
    let q = StoreGet {
        address: address.clone().into(),
        ..StoreGet::default()
    };
    let sealed = r
        .store
        .get(q)
        .await
        .unwrap()
        .into_owned()
        .item
        .into_option()
        .unwrap()
        .value;

    let policy = dial(&r.run.path().join("k/policy/key.sock"));
    let policy = KeyServiceClient::new(policy.transport(), policy.config());
    let grant = |tenants: &[&str], stores: &[&str]| {
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let at = |seconds| buffa_types::google::protobuf::Timestamp {
            seconds,
            ..Default::default()
        };
        let g = Grant {
            boundary: BOUNDARY.into(),
            tenants: tenants.iter().map(|s| (*s).to_owned()).collect(),
            stores: stores.iter().map(|s| (*s).to_owned()).collect(),
            holder: "kv".into(),
            key_ops: vec!["seal".into(), "open".into()],
            issued_at: at(now).into(),
            expires_at: at(now + 60).into(),
            decision_id: "0193f3a0-0000-7000-8000-000000000001".into(),
            action: "kv.read".into(),
            ..Grant::default()
        };
        let policy = &policy;
        async move {
            let q = SealGrantRequest {
                grant: g.into(),
                ..SealGrantRequest::default()
            };
            policy
                .seal_grant(q)
                .await
                .unwrap()
                .into_owned()
                .sealed_grant
        }
    };
    let keys = dial(&r.sockets.key);
    let keys = KeyServiceClient::new(keys.transport(), keys.config());
    let open = |grant: Vec<u8>| {
        let item = OpenItem {
            purpose: "secret".into(),
            address: address.clone().into(),
            envelope: sealed.clone(),
            ..OpenItem::default()
        };
        keys.open(OpenRequest {
            items: vec![item],
            grant,
            ..OpenRequest::default()
        })
    };
    let seal = |grant: Vec<u8>| {
        keys.seal(SealRequest {
            purpose: "secret".into(),
            address: address.clone().into(),
            plaintext: b"x".to_vec(),
            grant,
            ..SealRequest::default()
        })
    };
    // The grant that policy makes for this store opens it.
    let right = grant(&[], &["dev"]).await;
    assert!(open(right.clone()).await.is_ok() && seal(right).await.is_ok());
    for (what, g) in [
        ("none", Vec::new()),
        ("the operator's tenant", grant(&[OPERATOR], &[]).await),
        ("another tenant", grant(&["acme"], &[]).await),
        ("another store", grant(&[], &["other"]).await),
    ] {
        assert_eq!(
            open(g.clone()).await.unwrap_err().code,
            ErrorCode::PermissionDenied,
            "{what}"
        );
        assert_eq!(
            seal(g).await.unwrap_err().code,
            ErrorCode::PermissionDenied,
            "{what}"
        );
    }
    // And no other actor reads the items from store@.
    let policy_store = dial(&r.run.path().join("s/policy.sock"));
    let policy_store = StoreServiceClient::new(policy_store.transport(), policy_store.config());
    let q = StoreGet {
        address: address.into(),
        ..StoreGet::default()
    };
    assert_eq!(
        policy_store.get(q).await.unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}

/// verifies: REQ-KV-015
/// verifies: REQ-KV-016
#[tokio::test(flavor = "multi_thread")]
async fn without_an_audit_writer_nothing_is_allowed_and_a_refusal_stays_one() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.writer());
    r.kv.put(&w, &write("dev", "k", &value(1))).await.unwrap();
    r.spool.set_down(true);
    let down = is(ErrorCode::Unavailable, "engine");
    let read = r.kv.get(&reader, "dev", "k", 0).await.unwrap_err();
    assert!(!format!("{read:?}").contains(MARK));
    assert_eq!(refused::<()>(Err(read)), down);
    assert_eq!(refused(r.kv.metadata(&reader, "dev", "k").await), down);
    assert_eq!(refused(r.kv.list(&reader, folder("dev", "")).await), down);
    let q = write("dev", "k", &value(2));
    assert_eq!(refused(r.kv.put(&w, &q).await), down);
    // A denial needs no writer: it gives nothing away.
    assert_eq!(
        refused(r.kv.get(&reader, "other", "k", 0).await),
        is(ErrorCode::PermissionDenied, "rule")
    );

    // The writer is back: the caller repeats the write, which is then recorded, and it happened once.
    r.spool.set_down(false);
    r.spool.take();
    assert_eq!(r.kv.put_version(&w, &q).await.unwrap(), 2);
    let records = r.spool.take();
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].action(), &records[0].own()["replay"]),
        ("kv.write", &json!(true))
    );
    assert!(records[0].blocking);
    // The one fact that was lost, the denial's, is counted in the first record that gets through. The four allowed calls lost none:
    // their callers were told.
    assert_eq!(
        records[0].own()["lost"]["total"],
        json!(1),
        "{}",
        records[0].json
    );
    assert_eq!(r.ids("kv-version").await.len(), 2);
}

/// verifies: REQ-KV-017
/// verifies: REQ-KV-018
/// verifies: REQ-KV-019
#[tokio::test(flavor = "multi_thread")]
async fn every_call_leaves_a_record_that_says_who_and_what_and_no_value() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.token("p-writer", &[READER, WRITER]));
    r.kv.put(&w, &with_cas(write("dev", "team/a/key", &value(1)), 0))
        .await
        .unwrap();
    r.kv.get(&reader, "dev", "team/a/key", 0).await.unwrap();
    r.kv.metadata(&reader, "dev", "team/a/key").await.unwrap();
    r.kv.list(&reader, folder("dev", "team/a")).await.unwrap();
    // Allowed, and there is nothing: this too has the record of its action, and is no success.
    r.kv.get(&reader, "dev", "team/a/none", 0)
        .await
        .unwrap_err();
    r.kv.put(&w, &with_cas(write("dev", "team/a/key", &value(2)), 5))
        .await
        .unwrap_err();
    r.kv.put(
        &w,
        &write("dev", "team/a/key", b"{\"canary-name\": \"canary-value\",}"),
    )
    .await
    .unwrap_err();
    r.kv.put(&reader, &write("dev", "team/a/key", &value(3)))
        .await
        .unwrap_err();

    let records = r.spool.records();
    let short: Vec<_> = records
        .iter()
        .map(|x| {
            (
                x.action(),
                x.code(),
                x.blocking,
                x.own()["path"].as_str().unwrap(),
                x.own()["version"].as_u64(),
            )
        })
        .collect();
    let (key, none) = ("team/a/key", "team/a/none");
    assert_eq!(
        short,
        [
            ("kv.write", "", true, key, Some(1)),
            ("kv.read", "", true, key, Some(1)),
            ("kv.metadata.read", "", true, key, Some(1)),
            ("kv.list", "", true, "team/a", None),
            ("kv.read", "absent", true, none, None),
            ("kv.write", "cas", true, key, None),
            ("kv.deny", "schema", false, key, None),
            ("kv.deny", "rule", false, key, None),
        ]
    );
    let decided: Vec<Option<String>> = records.iter().map(|x| decision_id(&x.json)).collect();
    for (x, id) in records.iter().zip(&decided) {
        let own = x.own();
        assert_eq!(own["kv_store"], "dev", "{}", x.json);
        assert_eq!(own["client"], "sluis-cli");
        assert!(own["jti"].as_str().unwrap().starts_with("jti-p-"));
        // The record is the operator's: a person of KV is staff.
        assert_eq!(x.json["metadata"]["tenant_uid"], OPERATOR, "{}", x.json);
        // The person is a pseudonym.
        let text = x.json.to_string();
        assert!(
            !text.contains("\"p-reader\"") && !text.contains("\"p-writer\""),
            "{text}"
        );
        // A request that is not in form is not asked about.
        assert_eq!(id.is_none(), x.code() == "schema");
    }
    // The decision is one of policy's own records, which has no path; the journal holds both.
    let policy = r.others.records();
    let journal = common::logged();
    for id in decided.iter().flatten() {
        assert!(
            policy
                .iter()
                .any(|p| decision_id(&p.json).as_ref() == Some(id)),
            "{id}"
        );
        assert!(
            journal
                .lines()
                .any(|l| l.contains(id.as_str()) && l.contains("team/a")),
            "{id}"
        );
    }

    // No value, no name inside one, no sealed byte's text and no token, in any record, fact of store@ or line of a journal.
    let said = r.everything_said();
    assert!(said.contains("team/a/key"));
    let signature = |t: &str| t.rsplit('.').next().unwrap().to_owned();
    for secret in [
        MARK.to_owned(),
        NAME_MARK.into(),
        signature(&reader),
        signature(&w),
    ] {
        assert!(!said.contains(&secret), "{secret} was written down");
    }
}
