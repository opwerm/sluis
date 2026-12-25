#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The calls that change what a secret has, end to end with the real key@, store@ and policy (`common`): hiding versions and
//! bringing them back, removing them for good, the settings, and the change of the key of a store.

mod common;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use buffa::Message as _;
use buffa_types::google::protobuf::Duration as Span;
use common::{
    Answer, Caller, MARK, NAME_MARK, READER, Rig, WRITER, erase, erase_all, folder, hide, page,
    show, value, write,
};
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use serde_json::json;
use sluis_kit::refusal_reason;
use sluis_proto::sluis::kv::v2alpha1::{
    CustomMetadata, DeleteRequest, DestroyRequest, Metadata, PutMetadataRequest, PutRequest,
    RewrapRequest, RewrapResponse, UndeleteRequest, VersionInfo, VersionState,
};
use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};

const LIVE: i32 = VersionState::VERSION_STATE_LIVE as i32;
const DELETED: i32 = VersionState::VERSION_STATE_DELETED as i32;
const DESTROYED: i32 = VersionState::VERSION_STATE_DESTROYED as i32;

/// The code and the reason of a refusal.
fn refused<T: std::fmt::Debug>(r: Answer<T>) -> (ErrorCode, String) {
    let e = r.expect_err("the call was not refused");
    (e.code, refusal_reason(&e).unwrap_or_default())
}

fn is(code: ErrorCode, reason: &str) -> (ErrorCode, String) {
    (code, reason.to_owned())
}

fn absent() -> (ErrorCode, String) {
    is(ErrorCode::NotFound, "absent")
}

/// The refusal of a call whose etag is not the one of the secret.
fn stale() -> (ErrorCode, String) {
    is(ErrorCode::FailedPrecondition, "etag")
}

fn states(versions: &[VersionInfo]) -> Vec<(u64, i32)> {
    versions
        .iter()
        .map(|v| (v.version, v.state.to_i32()))
        .collect()
}

fn settings(store: &str, path: &str, if_match: &str) -> PutMetadataRequest {
    PutMetadataRequest {
        store: store.into(),
        path: path.into(),
        if_match: if_match.into(),
        ..PutMetadataRequest::default()
    }
}

/// Writes values 1 to `n` as the versions 1 to `n`.
async fn fill(r: &Rig, store: &str, path: &str, n: u32) {
    let w = r.writer();
    for i in 1..=n {
        let q = PutRequest {
            cas: Some(u64::from(i - 1)),
            ..write(store, path, &value(i))
        };
        r.kv.put(&w, &q).await.unwrap();
    }
}

/// Every row of the table that is not destroyed has its value, which only a live one gives; and store@ holds no other value.
async fn whole(r: &Rig, kv: &Caller, store: &str, path: &str) -> Metadata {
    let reader = r.reader();
    let m = kv.table(&reader, store, path).await;
    let mut held = 0;
    for v in &m.versions {
        let got = kv.get(&reader, store, path, v.version).await;
        if v.state.to_i32() == LIVE {
            assert_eq!(got.unwrap().info.version, v.version);
        } else {
            assert_eq!(refused(got), absent(), "version {}", v.version);
        }
        held += usize::from(v.state.to_i32() != DESTROYED);
    }
    let ids = r.ids("kv-version").await;
    let of_store = ids.iter().filter(|i| i.starts_with(&format!("{store}.")));
    assert_eq!(of_store.count(), held, "{:?}", states(&m.versions));
    m
}

/// verifies: REQ-KV-009
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_version_is_hidden_keeps_its_sealed_value_and_comes_back() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.writer());
    fill(&r, "dev", "app/key", 3).await;
    let before = r.kv.table(&reader, "dev", "app/key").await;
    let sealed = r.sealed("kv-version").await;

    let q = hide("dev", "app/key", &[3, 1, 3]);
    let done = r.kv.delete(&w, q.clone()).await.unwrap();
    // Each version once, in the order of the call.
    assert_eq!(states(&done.versions), [(3, DELETED), (1, DELETED)]);
    assert!(done.versions.iter().all(|v| v.deleted_at.is_set()));
    for v in [0, 1, 3] {
        assert_eq!(
            refused(r.kv.get(&reader, "dev", "app/key", v).await),
            absent()
        );
    }
    let live = r.kv.get(&reader, "dev", "app/key", 2).await.unwrap();
    assert_eq!(live.data, value(2));
    assert_eq!(
        r.sealed("kv-version").await,
        sealed,
        "a delete touched a value"
    );
    let hidden = r.kv.table(&reader, "dev", "app/key").await;
    assert_eq!(
        states(&hidden.versions),
        [(1, DELETED), (2, LIVE), (3, DELETED)]
    );
    assert_eq!(hidden.current_version, 3);
    assert_ne!(hidden.etag, before.etag);

    // A repeat succeeds and changes nothing, not even the time, and also when its etag was the one before the first call.
    for if_match in [String::new(), before.etag.clone()] {
        let q = DeleteRequest {
            if_match,
            ..q.clone()
        };
        assert_eq!(r.kv.delete(&w, q).await.unwrap(), done);
    }
    assert_eq!(r.kv.table(&reader, "dev", "app/key").await, hidden);

    // An etag that is not the secret's refuses a change, and the right one lets it through.
    let old = UndeleteRequest {
        if_match: before.etag,
        ..show("dev", "app/key", &[1, 3])
    };
    assert_eq!(refused(r.kv.undelete(&w, old.clone()).await), stale());
    let right = UndeleteRequest {
        if_match: hidden.etag,
        ..old
    };
    let back = r.kv.undelete(&w, right.clone()).await.unwrap();
    assert_eq!(states(&back.versions), [(1, LIVE), (3, LIVE)]);
    assert!(!back.versions.iter().any(|v| v.deleted_at.is_set()));
    assert_eq!(r.kv.undelete(&w, right).await.unwrap(), back);
    for v in [1, 3] {
        let got = r.kv.get(&reader, "dev", "app/key", v).await.unwrap();
        assert_eq!(got.data, value(u32::try_from(v).unwrap()));
    }

    // One version that is not there refuses the whole call.
    assert_eq!(
        refused(r.kv.delete(&w, hide("dev", "app/key", &[1, 9])).await),
        absent()
    );
    assert_eq!(
        refused(r.kv.undelete(&w, show("dev", "app/none", &[1])).await),
        absent()
    );
    whole(&r, &r.kv, "dev", "app/key").await;
    // The form.
    let many: Vec<u64> = (1..=101).collect();
    let bad = is(ErrorCode::InvalidArgument, "schema");
    for versions in [&[][..], &[0], &many] {
        let (d, u, e) = (
            hide("dev", "app/key", versions),
            show("dev", "app/key", versions),
            erase("dev", "app/key", versions),
        );
        assert_eq!(refused(r.kv.delete(&w, d).await), bad);
        assert_eq!(refused(r.kv.undelete(&w, u).await), bad);
        assert_eq!(refused(r.kv.destroy(&r.operator(), e).await), bad);
    }
}

/// verifies: REQ-KV-010
#[tokio::test(flavor = "multi_thread")]
async fn a_destroyed_version_is_gone_and_nothing_brings_it_back() {
    let r = Rig::new().await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    fill(&r, "dev", "app/key", 3).await;
    // A live one and a hidden one.
    r.kv.delete(&w, hide("dev", "app/key", &[1])).await.unwrap();
    let before = r.kv.table(&reader, "dev", "app/key").await;
    let wrong = DestroyRequest {
        if_match: "another".into(),
        ..erase("dev", "app/key", &[1])
    };
    assert_eq!(refused(r.kv.destroy(&o, wrong).await), stale());
    assert_eq!(r.ids("kv-version").await.len(), 3);
    let q = DestroyRequest {
        if_match: before.etag,
        ..erase("dev", "app/key", &[1, 3])
    };
    let done = r.kv.destroy(&o, q.clone()).await.unwrap();
    assert_eq!(states(&done.versions), [(1, DESTROYED), (3, DESTROYED)]);
    let gone = |ids: &[String]| ids.len() == 1 && ids[0].ends_with(".2");
    assert!(gone(&r.ids("kv-version").await));
    // A repeat finds them gone.
    assert_eq!(r.kv.destroy(&o, q).await.unwrap(), done);

    // Not by an undelete, and one destroyed version refuses the whole call.
    r.kv.delete(&w, hide("dev", "app/key", &[2])).await.unwrap();
    let no = is(ErrorCode::FailedPrecondition, "destroyed");
    for versions in [&[1][..], &[3], &[2, 3]] {
        assert_eq!(
            refused(r.kv.undelete(&w, show("dev", "app/key", versions)).await),
            no
        );
    }
    // Not by a delete, by a new key and a rewrap, or by a write.
    r.kv.delete(&w, hide("dev", "app/key", &[3])).await.unwrap();
    assert_eq!(r.rotate("dev").await, 2);
    let a = r.kv.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!((a.versions_seen, a.versions_rewrapped), (1, 1));
    assert!(gone(&r.ids("kv-version").await));
    let q = write("dev", "app/key", &value(4));
    let next = r.kv.put_version(&w, &q).await.unwrap();
    assert_eq!(next, 4, "a number was used again");
    assert_eq!(
        refused(r.kv.undelete(&w, show("dev", "app/key", &[1, 3])).await),
        no
    );
    let m = whole(&r, &r.kv, "dev", "app/key").await;
    assert_eq!(
        states(&m.versions),
        [(1, DESTROYED), (2, DELETED), (3, DESTROYED), (4, LIVE)]
    );
}

/// verifies: REQ-KV-010
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_destroyed_as_a_whole_leaves_no_value_and_can_be_made_anew() {
    let r = Rig::new().await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    fill(&r, "dev", "app/key", 3).await;
    let old = r.kv.table(&reader, "dev", "app/key").await;
    let bad = is(ErrorCode::InvalidArgument, "schema");
    assert_eq!(
        refused(r.kv.destroy(&o, erase_all("dev", "app/key", "")).await),
        bad
    );
    let both = DestroyRequest {
        versions: vec![1],
        ..erase_all("dev", "app/key", &old.etag)
    };
    assert_eq!(refused(r.kv.destroy(&o, both).await), bad);
    fill(&r, "dev", "app/other", 1).await;
    let q = erase_all("dev", "app/key", &old.etag);
    // A write since the etag was read is not destroyed with it.
    r.kv.put(&w, &write("dev", "app/key", &value(4)))
        .await
        .unwrap();
    assert_eq!(refused(r.kv.destroy(&o, q.clone()).await), stale());
    let now = r.kv.table(&reader, "dev", "app/key").await;
    let q = erase_all("dev", "app/key", &now.etag);
    let done = r.kv.destroy(&o, q.clone()).await.unwrap();
    assert!(done.versions.is_empty());

    assert_eq!(r.ids("kv-version").await.len(), 1, "app/other's alone");
    // The item of the secret itself ends by itself, and it is under the key of the store until then.
    let (all, lasting) = (r.ids("kv-secret").await, r.sealed("kv-secret").await);
    assert_eq!((all.len(), lasting.len()), (2, 1));
    assert_eq!(
        refused(r.kv.get(&reader, "dev", "app/key", 0).await),
        absent()
    );
    assert_eq!(
        refused(r.kv.metadata(&reader, "dev", "app/key").await),
        absent()
    );
    assert_eq!(
        refused(r.kv.undelete(&w, show("dev", "app/key", &[1])).await),
        absent()
    );
    let set = settings("dev", "app/key", &now.etag);
    assert_eq!(refused(r.kv.put_metadata(&w, set).await), absent());
    assert_eq!(refused(r.kv.destroy(&o, q.clone()).await), absent());
    let names = r.kv.list(&reader, folder("dev", "app")).await.unwrap();
    assert_eq!(names.names, ["other"]);
    r.rotate("dev").await;
    let a = r.kv.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!((a.versions_seen, a.next_page_token.len()), (1, 0));

    // Made anew it starts at 1, and no etag of the old one fits it: a late repeat of the destroy leaves it alone.
    let anew = PutRequest {
        cas: Some(0),
        ..write("dev", "app/key", &value(9))
    };
    assert_eq!(r.kv.put_version(&w, &anew).await.unwrap(), 1);
    let m = r.kv.table(&reader, "dev", "app/key").await;
    assert!(m.etag != old.etag && m.etag != now.etag);
    assert_eq!(refused(r.kv.destroy(&o, q).await), stale());
    let got = r.kv.get(&reader, "dev", "app/key", 0).await.unwrap();
    assert_eq!(got.data, value(9));
    let names = r.kv.list(&reader, folder("dev", "app")).await.unwrap();
    assert_eq!(names.names, ["key", "other"]);
}

/// `MaintenanceMode` as a restore that has finished leaves it.
fn restored(mark: &str) -> Vec<u8> {
    MaintenanceMode {
        state: MaintenanceState::MAINTENANCE_STATE_OPEN.into(),
        mark: mark.into(),
        ..MaintenanceMode::default()
    }
    .encode_to_vec()
}

/// verifies: REQ-BACKUP-068
#[tokio::test(flavor = "multi_thread")]
async fn without_a_restore_the_etag_has_no_mark() {
    for item in [None, Some(restored(""))] {
        let r = Rig::new().await;
        if let Some(item) = item {
            r.maintenance(&item).await;
        }
        fill(&r, "dev", "app/key", 1).await;
        let etag = r.kv.table(&r.reader(), "dev", "app/key").await.etag;
        // The random part of the secret and the count of its changes, and nothing after them.
        let (random, revision) = etag.split_once('.').unwrap();
        assert_eq!((random.len(), revision), (22, "1"));
    }
}

/// verifies: REQ-BACKUP-068
#[tokio::test(flavor = "multi_thread")]
async fn after_a_restore_every_etag_differs_and_one_from_before_is_refused() {
    let r = Rig::new().await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    fill(&r, "dev", "app/key", 2).await;
    let before = r.kv.table(&reader, "dev", "app/key").await.etag;

    // The restore gives back the same items, so the secret is as it was, and writes its mark. A `kv` that ran through it
    // would not see the mark: it reads the item once.
    r.maintenance(&restored("Zm9vYmFy")).await;
    assert_eq!(r.kv.table(&reader, "dev", "app/key").await.etag, before);
    let kv = r.another("after.sock", "entry", SystemTime::now).await;
    let after = kv.table(&reader, "dev", "app/key").await.etag;
    assert_eq!(after, format!("{before}.Zm9vYmFy"));
    assert!(after.len() <= 64);

    let old = DeleteRequest {
        if_match: before.clone(),
        ..hide("dev", "app/key", &[1])
    };
    assert_eq!(refused(kv.delete(&w, old).await), stale());
    let old = settings("dev", "app/key", &before);
    let old = PutMetadataRequest {
        max_versions: Some(5),
        ..old
    };
    assert_eq!(refused(kv.put_metadata(&w, old).await), stale());
    let old = DestroyRequest {
        if_match: before.clone(),
        ..erase("dev", "app/key", &[1])
    };
    assert_eq!(refused(kv.destroy(&o, old).await), stale());
    let old = erase_all("dev", "app/key", &before);
    assert_eq!(refused(kv.destroy(&o, old).await), stale());
    assert_eq!(kv.table(&reader, "dev", "app/key").await.etag, after);

    let new = DeleteRequest {
        if_match: after,
        ..hide("dev", "app/key", &[1])
    };
    kv.delete(&w, new).await.unwrap();
    let hidden = kv.table(&reader, "dev", "app/key").await.etag;
    assert!(hidden.ends_with(".Zm9vYmFy"));
    let new = PutMetadataRequest {
        max_versions: Some(5),
        ..settings("dev", "app/key", &hidden)
    };
    let set = kv.put_metadata(&w, new).await.unwrap();
    let set = set.metadata.into_option().unwrap().etag;
    kv.destroy(&o, erase_all("dev", "app/key", &set))
        .await
        .unwrap();
}

/// verifies: REQ-BACKUP-068
#[tokio::test(flavor = "multi_thread")]
async fn no_etag_is_given_or_taken_while_the_mark_cannot_be_read() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.writer());
    fill(&r, "dev", "app/key", 1).await;
    // Not the message of the kind.
    r.maintenance(&[0xff, 0xff]).await;
    let down = is(ErrorCode::Unavailable, "engine");
    assert_eq!(
        refused(r.kv.metadata(&reader, "dev", "app/key").await),
        down
    );
    let hide_it = hide("dev", "app/key", &[1]);
    assert_eq!(refused(r.kv.delete(&w, hide_it).await), down);
    // A mark that is not one.
    r.maintenance(&restored("short")).await;
    let broken = is(ErrorCode::Internal, "integrity");
    assert_eq!(
        refused(r.kv.metadata(&reader, "dev", "app/key").await),
        broken
    );
    // A value needs no etag.
    let got = r.kv.get(&reader, "dev", "app/key", 0).await.unwrap();
    assert_eq!(got.data, value(1));
    // Nothing was kept of the failures.
    r.maintenance(&restored("Zm9vYmFy")).await;
    let etag = r.kv.table(&reader, "dev", "app/key").await.etag;
    assert!(etag.ends_with(".1.Zm9vYmFy"), "{etag}");
}

/// A table that is longer than one write of store@ holds goes in steps, and none of it stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_table_is_destroyed_whole() {
    let r = Rig::new().await;
    // After a restore: a destroy in steps checks its own etag between them, mark and all.
    r.maintenance(&restored("AAAAAAAA")).await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    for path in ["a", "b"] {
        fill(&r, "dev", path, 1).await;
        let etag = r.kv.table(&reader, "dev", path).await.etag;
        let q = PutMetadataRequest {
            max_versions: Some(100),
            ..settings("dev", path, &etag)
        };
        let set = r.kv.put_metadata(&w, q).await.unwrap();
        assert_eq!(set.metadata.max_versions, 100);
        for n in 2..=100 {
            r.kv.put(&w, &write("dev", path, &value(n))).await.unwrap();
        }
    }
    let last = r.ids("kv-version").await;
    assert_eq!(last.len(), 200);
    let all: Vec<u64> = (1..=100).collect();
    let done = r.kv.destroy(&o, erase("dev", "a", &all)).await.unwrap();
    assert!(
        states(&done.versions)
            .iter()
            .all(|(_, state)| *state == DESTROYED)
    );
    assert_eq!(r.ids("kv-version").await.len(), 100);
    let etag = r.kv.table(&reader, "dev", "b").await.etag;
    r.kv.destroy(&o, erase_all("dev", "b", &etag))
        .await
        .unwrap();
    assert_eq!(r.ids("kv-version").await.len(), 0);
    assert_eq!(refused(r.kv.metadata(&reader, "dev", "b").await), absent());
    // One record for each call, and all versions in it.
    let destroys: Vec<_> = r.spool.records();
    let destroys: Vec<_> = destroys
        .iter()
        .filter(|x| x.action() == "kv.destroy")
        .collect();
    assert_eq!(destroys.len(), 2);
    for x in destroys {
        assert_eq!(x.own()["changed"].as_array().unwrap().len(), 100);
    }
}

/// A caller in a race is told that it lost, or that what it wanted is not there any more; nothing else goes wrong.
fn fair<T: std::fmt::Debug>(what: &str, r: Answer<T>) {
    let Err(e) = r else { return };
    let word = refusal_reason(&e).unwrap_or_default();
    let fine = matches!(
        (e.code, word.as_str()),
        (ErrorCode::NotFound, "absent")
            | (ErrorCode::Aborted, "version")
            | (ErrorCode::FailedPrecondition, "destroyed" | "etag")
    );
    assert!(fine, "{what}: {e:?}");
}

/// Two `kv` change the same secrets at the same time. Whatever wins, a row never names a value that is not there.
///
/// verifies: REQ-KV-014
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_race_never_leaves_a_row_without_its_value() {
    let r = Rig::new().await;
    let other = r.another("kv-b.sock", "entry", SystemTime::now).await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    for round in 0..12_u32 {
        let path = format!("race/s{round}");
        fill(&r, "dev", &path, 4).await;
        if round % 3 == 0 {
            r.rotate("dev").await;
        }
        let etag = r.kv.table(&reader, "dev", &path).await.etag;
        let put = |kv, n| {
            let q = write("dev", &path, &value(n));
            let (kv, w): (&Caller, _) = (kv, &w);
            async move { fair("put", kv.put(w, &q).await) }
        };
        let (a, b) = (&r.kv, &other);
        // In every third round the whole secret goes too, and a write makes it anew.
        let all = async {
            if round % 3 == 2 {
                fair(
                    "destroy all",
                    b.destroy(&o, erase_all("dev", &path, &etag)).await,
                );
                put(b, 30).await;
            }
        };
        tokio::join!(
            put(a, 20),
            put(b, 21),
            async { fair("delete", a.delete(&w, hide("dev", &path, &[2, 3])).await) },
            async {
                fair(
                    "undelete",
                    b.undelete(&w, show("dev", &path, &[1, 3])).await,
                );
            },
            async { fair("destroy", a.destroy(&o, erase("dev", &path, &[1])).await) },
            async { fair("destroy", b.destroy(&o, erase("dev", &path, &[1, 4])).await) },
            async { fair("rewrap", a.rewrap(&o, page("dev", 0)).await) },
            async { fair("rewrap", b.rewrap(&o, page("dev", 0)).await) },
            all,
        );
        for kv in [a, b] {
            whole(&r, kv, "dev", &path).await;
        }
        // Gone, so that the next round counts its own values.
        let etag = r.kv.table(&reader, "dev", &path).await.etag;
        a.destroy(&o, erase_all("dev", &path, &etag)).await.unwrap();
        assert_eq!(r.ids("kv-version").await.len(), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_settings_of_a_secret_change_one_by_one_on_the_etag_that_was_read() {
    let r = Rig::new().await;
    let (reader, w) = (r.reader(), r.writer());
    fill(&r, "dev", "app/key", 4).await;
    let first = r.kv.table(&reader, "dev", "app/key").await;
    let q = |etag: &str| settings("dev", "app/key", etag);
    let bad = is(ErrorCode::InvalidArgument, "schema");
    assert_eq!(refused(r.kv.put_metadata(&w, q("")).await), bad);
    let pairs = |p: &[(&str, &str)]| CustomMetadata {
        pairs: p
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..CustomMetadata::default()
    };
    let named = PutMetadataRequest {
        custom_metadata: pairs(&[("team", "platform")]).into(),
        max_versions: Some(3),
        ..q(&first.etag)
    };
    let a = r.kv.put_metadata(&w, named.clone()).await.unwrap();
    let a = a.metadata.into_option().unwrap();
    assert_eq!((a.max_versions, a.custom_metadata.len()), (3, 1));
    assert_eq!((a.versions.len(), a.cas_required), (4, false));
    assert_ne!(a.etag, first.etag);
    // The same again changes nothing and is no loss.
    let again = r.kv.put_metadata(&w, named).await.unwrap();
    assert_eq!(again.metadata.into_option().unwrap(), a);
    let got = r.kv.get(&reader, "dev", "app/key", 0).await.unwrap();
    assert_eq!(got.custom_metadata["team"], "platform");
    // Another change on the old etag is refused.
    let late = PutMetadataRequest {
        cas_required: Some(true),
        ..q(&first.etag)
    };
    assert_eq!(refused(r.kv.put_metadata(&w, late).await), stale());

    // A field that is left out stays. The next write drops what is over the new number.
    let strict = PutMetadataRequest {
        cas_required: Some(true),
        delete_version_after: Span::from_secs(1).into(),
        ..q(&a.etag)
    };
    let b = r.kv.put_metadata(&w, strict).await.unwrap();
    let b = b.metadata.into_option().unwrap();
    assert_eq!((b.max_versions, b.custom_metadata.len()), (3, 1));
    assert!(b.cas_required && b.delete_version_after.seconds == 1);
    let free = write("dev", "app/key", &value(5));
    assert_eq!(
        refused(r.kv.put(&w, &free).await),
        is(ErrorCode::FailedPrecondition, "cas_required")
    );
    let checked = PutRequest {
        cas: Some(4),
        ..free
    };
    assert_eq!(r.kv.put_version(&w, &checked).await.unwrap(), 5);
    // The version hides by itself after its second, and the ones before it do not.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let m = whole(&r, &r.kv, "dev", "app/key").await;
    assert_eq!(states(&m.versions), [(3, LIVE), (4, LIVE), (5, DELETED)]);

    // Zero, nothing and an empty set take the settings back.
    let none = PutMetadataRequest {
        max_versions: Some(0),
        cas_required: Some(false),
        delete_version_after: Span::from_secs(0).into(),
        custom_metadata: pairs(&[]).into(),
        ..q(&m.etag)
    };
    let c = r.kv.put_metadata(&w, none).await.unwrap();
    let c = c.metadata.into_option().unwrap();
    assert!(c.max_versions == 0 && !c.cas_required && c.custom_metadata.is_empty());
    assert!(!c.delete_version_after.is_set());

    // The bounds, each refused before anything is read.
    let long = "x".repeat(513);
    let many: Vec<(String, String)> = (0..65).map(|n| (format!("k{n}"), String::new())).collect();
    let many: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    for p in [pairs(&[("a", &long)]), pairs(&[(&long, "")]), pairs(&many)] {
        let q = PutMetadataRequest {
            custom_metadata: p.into(),
            ..q(&c.etag)
        };
        assert_eq!(
            refused(r.kv.put_metadata(&w, q).await),
            is(ErrorCode::InvalidArgument, "bound")
        );
    }
    let over = PutMetadataRequest {
        max_versions: Some(101),
        ..q(&c.etag)
    };
    assert_eq!(refused(r.kv.put_metadata(&w, over).await), bad);
    let past = PutMetadataRequest {
        delete_version_after: Span {
            seconds: -1,
            ..Span::default()
        }
        .into(),
        ..q(&c.etag)
    };
    assert_eq!(refused(r.kv.put_metadata(&w, past).await), bad);
    assert_eq!(r.kv.table(&reader, "dev", "app/key").await, c);
    assert_eq!(
        refused(
            r.kv.put_metadata(&w, settings("dev", "app/none", &c.etag))
                .await
        ),
        absent()
    );

    // What the store asks for, a secret of it cannot take back.
    fill(&r, "strict", "k", 1).await;
    let etag = r.kv.table(&w, "strict", "k").await.etag;
    let looser = PutMetadataRequest {
        cas_required: Some(false),
        ..settings("strict", "k", &etag)
    };
    assert_eq!(
        refused(r.kv.put_metadata(&w, looser).await),
        is(ErrorCode::FailedPrecondition, "cas_required")
    );
}

/// Rewraps a store to its last page and gives the versions seen, the versions moved and the pages.
async fn rewrap_all(kv: &Caller, token: &str, store: &str, size: i32) -> (u32, u32, u32) {
    let (mut seen, mut moved, mut pages) = (0, 0, 0);
    let mut q = page(store, size);
    loop {
        let a = kv.rewrap(token, q).await.unwrap();
        seen += a.versions_seen;
        moved += a.versions_rewrapped;
        pages += 1;
        if a.next_page_token.is_empty() {
            return (seen, moved, pages);
        }
        q = next(store, size, &a);
    }
}

/// The page after this one.
fn next(store: &str, size: i32, a: &RewrapResponse) -> RewrapRequest {
    RewrapRequest {
        page_token: a.next_page_token.clone(),
        ..page(store, size)
    }
}

/// verifies: REQ-KV-034
#[tokio::test(flavor = "multi_thread")]
async fn a_rewrap_moves_one_store_to_its_new_key_and_can_be_run_again() {
    let r = Rig::new().await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    for n in 0..10 {
        fill(&r, "dev", &format!("s{n}"), 2).await;
    }
    r.kv.delete(&w, hide("dev", "s0", &[1])).await.unwrap();
    fill(&r, "strict", "k", 2).await;
    let etag = r.kv.table(&reader, "dev", "s0").await.etag;
    let strict = (r.sealed("kv-secret").await, r.sealed("kv-version").await);
    let of = |store: &'static str, all: &[(String, u32)]| -> Vec<u32> {
        let mine = all.iter().filter(|(id, _)| id.starts_with(store));
        mine.map(|(_, g)| *g).collect()
    };
    // With nothing to do it does nothing.
    let a = r.kv.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!(
        (a.versions_seen, a.versions_rewrapped, a.generation),
        (20, 0, 1)
    );
    assert_eq!(r.sealed("kv-version").await, strict.1);

    assert_eq!(r.rotate("dev").await, 2);
    // Two pages, and then the run stops. The values of the old key and of the new one are readable beside each other.
    let one = r.kv.rewrap(&o, page("dev", 3)).await.unwrap();
    assert_eq!((one.versions_seen, one.versions_rewrapped), (6, 6));
    let two = r.kv.rewrap(&o, next("dev", 3, &one)).await.unwrap();
    assert_eq!((two.versions_rewrapped, two.generation), (6, 2));
    let g = of("dev.", &r.generations("kv-version").await);
    assert_eq!(g.iter().filter(|g| **g == 2).count(), 12);
    let readable = || async {
        for n in 0..10 {
            let path = format!("s{n}");
            let got = r.kv.get(&reader, "dev", &path, 0).await.unwrap();
            assert_eq!(got.data, value(2), "{path}");
        }
    };
    readable().await;
    // A run from the beginning ends it, and one more has nothing left to do and writes nothing.
    assert_eq!(rewrap_all(&r.kv, &o, "dev", 3).await, (20, 8, 4));
    let done = (r.sealed("kv-secret").await, r.sealed("kv-version").await);
    assert_eq!(rewrap_all(&r.kv, &o, "dev", 0).await, (20, 0, 1));
    assert_eq!(
        (r.sealed("kv-secret").await, r.sealed("kv-version").await),
        done
    );
    readable().await;
    for kind in ["kv-secret", "kv-version"] {
        let all = r.generations(kind).await;
        assert!(of("dev.", &all).iter().all(|g| *g == 2), "{all:?}");
        assert!(of("strict.", &all).iter().all(|g| *g == 1), "{all:?}");
    }
    // The other store is byte for byte what it was.
    let kept = |all: &[(String, Vec<u8>)]| -> Vec<(String, Vec<u8>)> {
        let mine = all.iter().filter(|(id, _)| id.starts_with("strict."));
        mine.cloned().collect()
    };
    assert_eq!(kept(&done.0), kept(&strict.0));
    assert_eq!(kept(&done.1), kept(&strict.1));
    assert_eq!(kept(&done.1).len(), 2);
    // A rewrap is no change of the secret: the etag stays, and what was hidden comes back with its value.
    assert_eq!(r.kv.table(&reader, "dev", "s0").await.etag, etag);
    r.kv.undelete(&w, show("dev", "s0", &[1])).await.unwrap();
    let got = r.kv.get(&reader, "dev", "s0", 1).await.unwrap();
    assert_eq!(got.data, value(1));
    // The index is there still.
    let names = r.kv.list(&reader, folder("dev", "")).await.unwrap().names;
    assert_eq!(names.len(), 10);

    // A page that was done and not answered is done again.
    r.rotate("dev").await;
    r.spool.set_down(true);
    assert_eq!(
        refused(r.kv.rewrap(&o, page("dev", 0)).await),
        is(ErrorCode::Unavailable, "engine")
    );
    r.spool.set_down(false);
    let a = r.kv.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!((a.versions_seen, a.generation), (20, 3));
    let all = r.generations("kv-version").await;
    assert!(of("dev.", &all).iter().all(|g| *g == 3), "{all:?}");
    readable().await;

    // A token is of one store, one person and the rewrap: not of another person's, and not a listing's.
    let bad = is(ErrorCode::InvalidArgument, "schema");
    let other = r.token("p-other", &[READER, common::OPERATES]);
    let first = r.kv.rewrap(&o, page("dev", 1)).await.unwrap();
    assert_eq!(
        refused(r.kv.rewrap(&other, next("dev", 1, &first)).await),
        bad
    );
    let mut listing = folder("dev", "");
    listing.page_size = 1;
    let listed = r.kv.list(&o, listing.clone()).await.unwrap();
    let q = RewrapRequest {
        page_token: listed.next_page_token,
        ..page("dev", 1)
    };
    assert_eq!(refused(r.kv.rewrap(&o, q).await), bad);
    listing.page_token = first.next_page_token;
    assert_eq!(refused(r.kv.list(&o, listing).await), bad);
    let q = page("dev", -1);
    assert_eq!(refused(r.kv.rewrap(&o, q).await), bad);
}

/// Two nodes, each with its own key@. The key of the store is changed on the first one, and the second one remembers the old key
/// for a time. Nobody notices.
///
/// verifies: REQ-KV-034
#[tokio::test(flavor = "multi_thread")]
async fn values_stay_readable_on_every_node_while_the_key_changes() {
    const TTL: Duration = Duration::from_secs(12);
    let r = Rig::pair("12s").await;
    let (a, b) = (&r.kv, &r.second_node().await);
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    let mut there: BTreeMap<String, u32> = BTreeMap::new();
    let check = |when: &'static str, there: BTreeMap<String, u32>| {
        let reader = &reader;
        async move {
            for (path, n) in there {
                for (node, kv) in [("first", a), ("second", b)] {
                    let got = kv.get(reader, "dev", &path, 0).await;
                    let got = got.unwrap_or_else(|e| panic!("{when}: {path} on {node}: {e:?}"));
                    assert_eq!(got.data, value(n), "{when}: {path} on {node}");
                }
            }
        }
    };
    let put = |kv: &'static str, path: &'static str, n: u32| {
        let kv = if kv == "first" { a } else { b };
        let w = &w;
        async move {
            let q = write("dev", path, &value(n));
            kv.put(w, &q).await.unwrap();
            (path.to_owned(), n)
        }
    };
    there.extend([put("first", "a", 1).await, put("second", "b", 2).await]);
    check("before", there.clone()).await;

    // From here the second node has the first generation in its memory, for the time of its cache.
    there.extend([put("second", "c", 3).await]);
    let remembered = std::time::Instant::now();
    assert_eq!(r.rotate("dev").await, 2);
    there.extend([put("first", "d", 4).await, put("second", "e", 5).await]);
    check("during", there.clone()).await;
    // The second node takes nothing back: what is under the new key stays there. And it says which key it used.
    let stale = b.rewrap(&o, page("dev", 0)).await.unwrap();
    assert!(
        remembered.elapsed() < TTL,
        "the machine is too slow for this test: the second node may have forgotten the old key"
    );
    assert_eq!((stale.versions_rewrapped, stale.generation), (0, 1));
    let of = |all: &[(String, u32)], g: u32| all.iter().filter(|(_, x)| *x == g).count();
    let all = r.generations("kv-version").await;
    assert_eq!(
        (of(&all, 1), of(&all, 2)),
        (4, 1),
        "only the first node seals under the new key: {all:?}"
    );
    // The first node moves everything, and the second one reads it.
    let moved = a.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!((moved.versions_rewrapped, moved.generation), (4, 2));
    check("rewrapped", there.clone()).await;
    // A write of the second node after that run is under the old key again, and both read it.
    there.extend([put("second", "b", 6).await]);
    check("a late write", there.clone()).await;

    // Later the second node has the new key too, and one more run leaves nothing under the old one.
    tokio::time::sleep(TTL.saturating_sub(remembered.elapsed()) + Duration::from_secs(1)).await;
    there.extend([put("second", "f", 7).await]);
    let last = b.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!(last.generation, 2);
    for kind in ["kv-secret", "kv-version"] {
        let all = r.generations(kind).await;
        assert_eq!(of(&all, 1), 0, "{all:?}");
    }
    check("after", there).await;
}

/// verifies: REQ-KV-003
#[tokio::test(flavor = "multi_thread")]
async fn a_change_without_a_rule_is_refused_as_every_other_call() {
    let r = Rig::new().await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    let one = r.token("p-folder", &[]);
    let old = r.token_with("p-writer", &[READER, WRITER], |c| {
        c["auth_time"] = json!(c["auth_time"].as_i64().unwrap() - 600);
    });
    for path in ["k", "restricted/k"] {
        fill(&r, "dev", path, 1).await;
    }
    fill(&r, "strict", "k", 1).await;
    let etag = r.kv.table(&reader, "dev", "k").await.etag;
    let before = r.stored().await;
    // The answer that the calls of the first milestone give.
    let model = r.kv.get(&reader, "other", "k", 0).await.unwrap_err();
    r.spool.take();

    let mut answers: Vec<(&str, ConnectError)> = Vec::new();
    for (who, token, store, path) in [
        ("a reader", &reader, "dev", "k"),
        ("a reader where nothing is", &reader, "dev", "none"),
        ("a writer in another store", &w, "other", "k"),
        ("a store that is not declared", &w, "nowhere", "k"),
        ("one folder's person beside it", &one, "dev", "k"),
        ("an operator in another store", &o, "other", "k"),
        ("an old sign-in", &old, "dev", "restricted/k"),
    ] {
        let q = hide(store, path, &[1]);
        answers.push((who, r.kv.delete(token, q).await.unwrap_err()));
        let q = show(store, path, &[1]);
        answers.push((who, r.kv.undelete(token, q).await.unwrap_err()));
        let q = settings(store, path, &etag);
        answers.push((who, r.kv.put_metadata(token, q).await.unwrap_err()));
        let q = erase(store, path, &[1]);
        answers.push((who, r.kv.destroy(token, q).await.unwrap_err()));
        let q = erase_all(store, path, &etag);
        answers.push((who, r.kv.destroy(token, q).await.unwrap_err()));
        answers.push((who, r.kv.rewrap(token, page(store, 0)).await.unwrap_err()));
    }
    // A writer does not destroy or rewrap, and an operator of one store does neither in another one, which has a secret here.
    let q = erase("dev", "k", &[1]);
    answers.push(("a writer", r.kv.destroy(&w, q).await.unwrap_err()));
    answers.push((
        "a writer",
        r.kv.rewrap(&w, page("dev", 0)).await.unwrap_err(),
    ));
    let q = erase("strict", "k", &[1]);
    answers.push(("an operator", r.kv.destroy(&o, q).await.unwrap_err()));
    let q = page("strict", 0);
    answers.push(("an operator", r.kv.rewrap(&o, q).await.unwrap_err()));
    let words = |e: &ConnectError| format!("{:?} {:?} {:?}", e.code, e.message, e.details);
    for (who, e) in &answers {
        assert_eq!(words(e), words(&model), "{who}");
    }
    assert_eq!(r.stored().await, before, "a refused call changed the store");
    let records = r.spool.take();
    assert_eq!(records.len(), answers.len());
    for x in &records {
        assert_eq!(
            (x.action(), x.code(), x.blocking),
            ("kv.deny", "rule", false)
        );
    }
}

/// verifies: REQ-KV-015
/// verifies: REQ-KV-017
/// verifies: REQ-KV-018
#[tokio::test(flavor = "multi_thread")]
async fn a_change_has_its_record_or_no_answer_and_a_destroy_has_it_first() {
    let r = Rig::new().await;
    let (reader, w, o) = (r.reader(), r.writer(), r.operator());
    fill(&r, "dev", "k", 3).await;
    let before = r.stored().await;
    r.spool.set_down(true);
    let down = is(ErrorCode::Unavailable, "engine");
    let etag = r
        .another("kv-c.sock", "entry", SystemTime::now)
        .await
        .metadata(&reader, "dev", "k")
        .await;
    assert_eq!(refused(etag), down);
    // A destroy that cannot be recorded does not happen.
    assert_eq!(
        refused(r.kv.destroy(&o, erase("dev", "k", &[1])).await),
        down
    );
    assert_eq!(r.stored().await, before);
    // A delete may have happened, so its caller is told nothing else than to call again, which succeeds.
    assert_eq!(refused(r.kv.delete(&w, hide("dev", "k", &[2])).await), down);
    r.spool.set_down(false);
    r.spool.take();
    r.kv.delete(&w, hide("dev", "k", &[2])).await.unwrap();
    r.kv.undelete(&w, show("dev", "k", &[1, 2])).await.unwrap();
    r.kv.undelete(&w, show("dev", "k", &[9])).await.unwrap_err();
    let etag = r.kv.table(&reader, "dev", "k").await.etag;
    let q = PutMetadataRequest {
        max_versions: Some(5),
        custom_metadata: CustomMetadata {
            pairs: [("note".to_owned(), "canary-pair".to_owned())]
                .into_iter()
                .collect(),
            ..CustomMetadata::default()
        }
        .into(),
        ..settings("dev", "k", &etag)
    };
    let set = r.kv.put_metadata(&w, q).await.unwrap();
    r.kv.destroy(&o, erase("dev", "k", &[1])).await.unwrap();
    r.rotate("dev").await;
    r.kv.rewrap(&o, page("dev", 0)).await.unwrap();
    assert_eq!(
        refused(
            r.kv.destroy(&o, erase_all("dev", "k", &set.metadata.etag))
                .await
        ),
        stale()
    );
    let etag = r.kv.table(&reader, "dev", "k").await.etag;
    r.kv.destroy(&o, erase_all("dev", "k", &etag))
        .await
        .unwrap();

    let records = r.spool.take();
    let short: Vec<_> = records
        .iter()
        .filter(|x| x.action() != "kv.metadata.read")
        .map(|x| {
            let own = x.own();
            assert!(x.blocking && own["kv_store"] == "dev", "{}", x.json);
            assert!(x.json["policy"]["uid"].is_string(), "{}", x.json);
            let of = |name: &str| own[name].clone();
            match x.action() {
                "kv.metadata.write" => (x.action(), x.code(), of("settings"), of("version")),
                "kv.rewrap" => (
                    x.action(),
                    x.code(),
                    json!([of("seen"), of("rewrapped")]),
                    of("generation"),
                ),
                _ => (x.action(), x.code(), of("versions"), of("changed")),
            }
        })
        .collect();
    assert_eq!(
        short,
        [
            // The one that was hidden before the writer came back: nothing changed any more.
            ("kv.delete", "", json!(["2"]), json!([])),
            ("kv.undelete", "", json!(["1", "2"]), json!(["2"])),
            ("kv.undelete", "absent", json!(["9"]), json!([])),
            (
                "kv.metadata.write",
                "",
                json!(["max_versions", "custom_metadata"]),
                json!(3)
            ),
            ("kv.destroy", "", json!(["1"]), json!(["1"])),
            ("kv.rewrap", "", json!([2, 2]), json!(2)),
            ("kv.destroy", "etag", json!([]), json!([])),
            ("kv.destroy", "", json!(["1", "2", "3"]), json!(["2", "3"])),
        ],
    );
    let whole: Vec<_> = records
        .iter()
        .filter(|x| x.action() == "kv.destroy")
        .map(|x| x.own()["whole"].clone())
        .collect();
    assert_eq!(whole, [json!(false), json!(true), json!(true)]);
    // key@ records the change of the key, and who started it.
    let key = r.others.records();
    let key: Vec<_> = key
        .iter()
        .filter(|x| x.action() == "key.store_key.rotate")
        .collect();
    assert_eq!(key.len(), 1);
    assert!(key[0].blocking && key[0].own()["kv_store"] == "dev");

    let said = r.everything_said();
    for secret in [MARK, NAME_MARK, "canary-pair"] {
        assert!(!said.contains(secret), "{secret} was written down");
    }
}
