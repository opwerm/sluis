//! The version table of a secret, as plain functions over the stored message: what a write makes of it, what a repeat finds in it,
//! and how a caller sees it. Nothing here calls another actor.

use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use buffa_types::google::protobuf::{Duration as Span, Timestamp};
use sluis_proto::sluis::config::v2alpha1::KvStore;
use sluis_proto::sluis::kv::v2alpha1::{
    KvSecret, KvVersionRow, Metadata, PutMetadataRequest, VersionInfo, VersionState,
};

/// The versions kept when neither the secret nor its store says a number, and the most that either may say (ADR 0047).
const KEPT_DEFAULT: u32 = 10;
pub const KEPT_MAX: u32 = 100;
/// The most versions one write removes: store@ takes 64 operations at once, and two of them are the write itself. What is left goes
/// with the next write.
pub const PRUNE_MAX: usize = 62;
/// The bytes of [`KvSecret::incarnation`].
pub const INCARNATION: usize = 16;
/// How long the item of a destroyed secret stays: the most that the registry lets it (kinds.yaml), and longer than any call lives.
pub const BURIED_FOR: Duration = Duration::from_secs(60 * 60);

/// The versions kept of a secret: its own number, or the store's, or ten.
#[must_use]
pub fn kept(secret: &KvSecret, store: &KvStore) -> usize {
    let n = [secret.max_versions, store.max_versions, KEPT_DEFAULT]
        .into_iter()
        .find(|n| *n > 0)
        .unwrap_or(KEPT_DEFAULT);
    n.min(KEPT_MAX) as usize
}

/// What is left of a version at `now`. With `delete_version_after` the time of the hiding is known when the version is written.
#[must_use]
pub fn state(row: &KvVersionRow, now: SystemTime) -> VersionState {
    if row.destroyed {
        VersionState::VERSION_STATE_DESTROYED
    } else if row
        .deleted_at
        .as_option()
        .is_some_and(|at| at_or_before(at, now))
    {
        VersionState::VERSION_STATE_DELETED
    } else {
        VersionState::VERSION_STATE_LIVE
    }
}

fn at_or_before(at: &Timestamp, now: SystemTime) -> bool {
    let now = Timestamp::from(now);
    (at.seconds, at.nanos) <= (now.seconds, now.nanos)
}

/// The row as a caller sees it.
#[must_use]
pub fn info(row: &KvVersionRow, now: SystemTime) -> VersionInfo {
    VersionInfo {
        version: row.version,
        state: state(row, now).into(),
        created_at: row.created_at.clone(),
        deleted_at: row.deleted_at.clone(),
        ..VersionInfo::default()
    }
}

/// The row of a version; 0 is the current one.
#[must_use]
pub fn row(secret: &KvSecret, version: u64) -> Option<&KvVersionRow> {
    let n = if version == 0 {
        secret.current_version
    } else {
        version
    };
    secret.versions.iter().find(|r| r.version == n)
}

/// The version that an earlier `Put` with this request id made, while the table still holds it (ADR 0085).
#[must_use]
pub fn made_by<'a>(secret: &'a KvSecret, request_id: &str) -> Option<&'a KvVersionRow> {
    secret.versions.iter().find(|r| r.request_id == request_id)
}

/// The etag: the random part that a secret made anew does not share, the count of the changes (kv.proto, `Metadata.etag`), and
/// the mark of the last restore, if there was one, because both of the first come back from an archive (maintenance.proto,
/// `MaintenanceMode.mark`).
#[must_use]
pub fn etag(secret: &KvSecret, mark: &str) -> String {
    let mut etag = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&secret.incarnation),
        secret.revision
    );
    if !mark.is_empty() {
        etag.push('.');
        etag.push_str(mark);
    }
    etag
}

/// The settings and the version table as a caller sees them.
#[must_use]
pub fn metadata(secret: &KvSecret, store: &KvStore, mark: &str, now: SystemTime) -> Metadata {
    Metadata {
        current_version: secret.current_version,
        oldest_version: secret.versions.first().map_or(0, |r| r.version),
        created_at: secret.created_at.clone(),
        updated_at: secret.updated_at.clone(),
        max_versions: secret.max_versions,
        cas_required: secret.cas_required || store.cas_required,
        delete_version_after: secret.delete_version_after.clone(),
        custom_metadata: secret.custom_metadata.clone(),
        versions: secret.versions.iter().map(|r| info(r, now)).collect(),
        etag: etag(secret, mark),
        ..Metadata::default()
    }
}

/// What a write makes of a secret.
#[derive(Clone, Debug)]
pub struct Next {
    /// The secret with the new version in its table.
    pub secret: KvSecret,
    /// The versions that the write drops from the table, the oldest first.
    pub pruned: Vec<u64>,
    /// Those of them that still have a stored value to remove.
    pub removed: Vec<u64>,
}

/// The table after one more version: `None` is a secret that does not exist yet, which gets `incarnation`.
#[must_use]
pub fn next(
    before: Option<&KvSecret>,
    store: &KvStore,
    (store_name, path): (&str, &str),
    request_id: &str,
    incarnation: [u8; INCARNATION],
    now: SystemTime,
) -> Next {
    let at = Timestamp::from(now);
    let mut secret = before.cloned().unwrap_or_else(|| KvSecret {
        store: store_name.to_owned(),
        path: path.to_owned(),
        created_at: at.clone().into(),
        incarnation: incarnation.to_vec(),
        ..KvSecret::default()
    });
    secret.current_version += 1;
    secret.revision += 1;
    secret.updated_at = at.clone().into();
    let deleted_at = secret.delete_version_after.as_option().and_then(|d| {
        let d = std::time::Duration::try_from(d.clone()).ok()?;
        (!d.is_zero()).then(|| now.checked_add(d))?
    });
    secret.versions.push(KvVersionRow {
        version: secret.current_version,
        created_at: at.into(),
        deleted_at: deleted_at.map(Timestamp::from).into(),
        request_id: request_id.to_owned(),
        ..KvVersionRow::default()
    });
    let over = secret.versions.len().saturating_sub(kept(&secret, store));
    let dropped: Vec<KvVersionRow> = secret.versions.drain(..over.min(PRUNE_MAX)).collect();
    Next {
        pruned: dropped.iter().map(|r| r.version).collect(),
        removed: dropped
            .iter()
            .filter(|r| !r.destroyed)
            .map(|r| r.version)
            .collect(),
        secret,
    }
}

/// What a change of a secret that exists makes of it.
#[derive(Clone, Debug)]
pub struct Changed<T> {
    pub secret: KvSecret,
    /// What is not as it was. Nothing here is a call that changes nothing, and `secret` is then the one that was given.
    pub what: Vec<T>,
}

impl<T> Changed<T> {
    fn of(mut secret: KvSecret, what: Vec<T>) -> Self {
        // Every change counts, and only a change: the etag says so.
        secret.revision += u64::from(!what.is_empty());
        Self { secret, what }
    }
}

/// Edits the rows of these versions; `edit` says whether it changed one.
fn edited(
    secret: &KvSecret,
    versions: &[u64],
    mut edit: impl FnMut(&mut KvVersionRow) -> bool,
) -> Changed<u64> {
    let mut secret = secret.clone();
    let mut what = Vec::new();
    for r in &mut secret.versions {
        if versions.contains(&r.version) && edit(r) {
            what.push(r.version);
        }
    }
    Changed::of(secret, what)
}

/// Hides the versions that can be read at `now`. One that is hidden keeps the time of its hiding.
#[must_use]
pub fn delete(secret: &KvSecret, versions: &[u64], now: SystemTime) -> Changed<u64> {
    edited(secret, versions, |r| {
        let live = state(r, now) == VersionState::VERSION_STATE_LIVE;
        if live {
            r.deleted_at = Timestamp::from(now).into();
        }
        live
    })
}

/// Brings hidden versions back. A version that can be read stays as it is, with the time at which it will be hidden.
#[must_use]
pub fn undelete(secret: &KvSecret, versions: &[u64], now: SystemTime) -> Changed<u64> {
    edited(secret, versions, |r| {
        let hidden = state(r, now) == VersionState::VERSION_STATE_DELETED;
        if hidden {
            r.deleted_at = None.into();
        }
        hidden
    })
}

/// Marks the versions as destroyed.
#[must_use]
pub fn destroy(secret: &KvSecret, versions: &[u64]) -> Changed<u64> {
    edited(secret, versions, |r| {
        !std::mem::replace(&mut r.destroyed, true)
    })
}

/// What a secret that is destroyed as a whole leaves behind (stored.proto, `KvSecret`).
#[must_use]
pub fn buried(secret: &KvSecret, now: SystemTime) -> KvSecret {
    KvSecret {
        store: secret.store.clone(),
        path: secret.path.clone(),
        expires_at: Timestamp::from(now + BURIED_FOR).into(),
        ..KvSecret::default()
    }
}

/// Whether the item is what [`buried`] leaves.
#[must_use]
pub fn is_buried(secret: &KvSecret) -> bool {
    secret.current_version == 0
}

fn span(d: Option<&Span>) -> (i64, i32) {
    d.map_or((0, 0), |d| (d.seconds, d.nanos))
}

/// The settings that a caller asks for; the names of those that change are for the record.
#[must_use]
pub fn settings(
    secret: &KvSecret,
    q: &PutMetadataRequest,
    now: SystemTime,
) -> Changed<&'static str> {
    let mut s = secret.clone();
    let mut what = Vec::new();
    if let Some(n) = q.max_versions.filter(|n| *n != s.max_versions) {
        s.max_versions = n;
        what.push("max_versions");
    }
    if let Some(cas) = q.cas_required.filter(|c| *c != s.cas_required) {
        s.cas_required = cas;
        what.push("cas_required");
    }
    // Zero seconds is never, which is kept as no time.
    if let Some(d) = q.delete_version_after.as_option()
        && span(Some(d)) != span(s.delete_version_after.as_option())
    {
        s.delete_version_after = (span(Some(d)) != (0, 0)).then(|| d.clone()).into();
        what.push("delete_version_after");
    }
    if let Some(c) = q.custom_metadata.as_option()
        && c.pairs != s.custom_metadata
    {
        s.custom_metadata.clone_from(&c.pairs);
        what.push("custom_metadata");
    }
    if !what.is_empty() {
        s.updated_at = Timestamp::from(now).into();
    }
    Changed::of(s, what)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sluis_proto::sluis::kv::v2alpha1::CustomMetadata;
    use std::time::UNIX_EPOCH;

    fn at(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000 + s)
    }

    fn store(max_versions: u32) -> KvStore {
        KvStore {
            max_versions,
            ..KvStore::default()
        }
    }

    fn write(before: Option<&KvSecret>, st: &KvStore, n: u64) -> Next {
        next(
            before,
            st,
            ("dev", "a/b"),
            &format!("request-{n:08}"),
            [7; 16],
            at(n),
        )
    }

    fn written(st: &KvStore, times: u64) -> KvSecret {
        let mut s = None;
        for n in 1..=times {
            s = Some(write(s.as_ref(), st, n).secret);
        }
        s.unwrap()
    }

    fn numbers(s: &KvSecret) -> Vec<u64> {
        s.versions.iter().map(|r| r.version).collect()
    }

    #[test]
    fn the_first_write_makes_the_secret_and_each_next_one_adds_a_version() {
        let first = write(None, &store(0), 1);
        let s = &first.secret;
        assert_eq!((s.store.as_str(), s.path.as_str()), ("dev", "a/b"));
        assert_eq!((s.current_version, s.revision), (1, 1));
        assert_eq!(s.incarnation, [7; 16]);
        assert!(first.pruned.is_empty() && first.removed.is_empty());
        let second = write(Some(s), &store(0), 2).secret;
        assert_eq!((second.current_version, second.revision), (2, 2));
        assert_eq!(numbers(&second), [1, 2]);
        assert_eq!(second.created_at, s.created_at);
        assert_ne!(second.updated_at, s.updated_at);
        assert_eq!(made_by(&second, "request-00000001").unwrap().version, 1);
        assert!(made_by(&second, "request-00000003").is_none());
        assert_eq!(row(&second, 0).unwrap().version, 2);
        assert!(row(&second, 3).is_none());
    }

    /// verifies: REQ-KV-006
    #[test]
    fn a_write_past_the_number_kept_removes_the_oldest_and_no_number_comes_back() {
        // Ten without a number, the store's number, and the secret's own before the store's.
        assert_eq!(
            numbers(&written(&store(0), 12)),
            (3..=12).collect::<Vec<_>>()
        );
        assert_eq!(numbers(&written(&store(3), 5)), [3, 4, 5]);
        let mut s = written(&store(3), 3);
        s.max_versions = 2;
        let n = write(Some(&s), &store(3), 4);
        assert_eq!(numbers(&n.secret), [3, 4]);
        assert_eq!((n.pruned, n.removed), (vec![1, 2], vec![1, 2]));
        // A destroyed version leaves the table and has no value to remove.
        let mut s = written(&store(2), 2);
        s.versions[0].destroyed = true;
        let n = write(Some(&s), &store(2), 3);
        assert_eq!((n.pruned, n.removed), (vec![1], vec![]));
        assert_eq!(n.secret.current_version, 3);
    }

    #[test]
    fn a_table_that_shrinks_a_lot_shrinks_over_several_writes() {
        let mut s = written(&store(100), 100);
        s.max_versions = 1;
        let n = write(Some(&s), &store(100), 101);
        assert_eq!(n.removed.len(), PRUNE_MAX);
        assert_eq!(n.secret.versions.len(), 101 - PRUNE_MAX);
        let n = write(Some(&n.secret), &store(100), 102);
        assert_eq!(numbers(&n.secret), [102]);
        // No number above the most that is kept.
        assert_eq!(
            kept(
                &KvSecret {
                    max_versions: 500,
                    ..KvSecret::default()
                },
                &store(0)
            ),
            100
        );
    }

    #[test]
    fn a_version_is_hidden_from_its_time_on() {
        let mut s = written(&store(0), 1);
        s.delete_version_after = Span::from_secs(60).into();
        let s = write(Some(&s), &store(0), 2).secret;
        // It holds for versions written from then on.
        assert_eq!(
            state(&s.versions[0], at(1000)),
            VersionState::VERSION_STATE_LIVE
        );
        assert_eq!(
            state(&s.versions[1], at(61)),
            VersionState::VERSION_STATE_LIVE
        );
        assert_eq!(
            state(&s.versions[1], at(62)),
            VersionState::VERSION_STATE_DELETED
        );
        let mut gone = s.versions[1].clone();
        gone.destroyed = true;
        assert_eq!(state(&gone, at(0)), VersionState::VERSION_STATE_DESTROYED);
        assert_eq!(
            info(&s.versions[1], at(3)).deleted_at,
            Timestamp::from(at(62)).into()
        );
    }

    #[test]
    fn the_etag_changes_with_every_write_and_with_a_secret_made_anew() {
        let one = write(None, &store(0), 1).secret;
        let two = write(Some(&one), &store(0), 2).secret;
        let anew = next(
            None,
            &store(0),
            ("dev", "a/b"),
            "request-00000001",
            [8; 16],
            at(1),
        )
        .secret;
        let tags = [etag(&one, ""), etag(&two, ""), etag(&anew, "")];
        assert!(tags.iter().all(|t| t.len() <= 64));
        assert!(tags[0] != tags[1] && tags[0] != tags[2] && tags[1] != tags[2]);
    }

    /// verifies: REQ-BACKUP-068
    #[test]
    fn a_mark_ends_the_etag_and_without_one_it_is_as_before() {
        let mut s = write(None, &store(0), 1).secret;
        // What a client of an installation that was never restored has kept stays good.
        assert_eq!(etag(&s, ""), "BwcHBwcHBwcHBwcHBwcHBw.1");
        assert_eq!(etag(&s, "AAAAAAAA"), "BwcHBwcHBwcHBwcHBwcHBw.1.AAAAAAAA");
        assert_ne!(etag(&s, "AAAAAAAA"), etag(&s, "BBBBBBBB"));
        s.revision = u64::MAX;
        assert!(etag(&s, "AAAAAAAA").len() <= 64);
    }

    fn states(s: &KvSecret, now: SystemTime) -> Vec<VersionState> {
        s.versions.iter().map(|r| state(r, now)).collect()
    }

    const LIVE: VersionState = VersionState::VERSION_STATE_LIVE;
    const DELETED: VersionState = VersionState::VERSION_STATE_DELETED;
    const DESTROYED: VersionState = VersionState::VERSION_STATE_DESTROYED;

    #[test]
    fn a_change_of_versions_says_what_it_changed_and_a_repeat_changes_nothing() {
        let s = written(&store(0), 3);
        let hidden = delete(&s, &[1, 3], at(10));
        assert_eq!(hidden.what, [1, 3]);
        assert_eq!(states(&hidden.secret, at(10)), [DELETED, LIVE, DELETED]);
        assert_ne!(etag(&hidden.secret, ""), etag(&s, ""));
        // The time of the hiding is that of the first call.
        let again = delete(&hidden.secret, &[1, 3], at(20));
        assert!(again.what.is_empty() && again.secret == hidden.secret);
        let back = undelete(&hidden.secret, &[1, 2], at(30));
        assert_eq!(back.what, [1]);
        assert_eq!(states(&back.secret, at(30)), [LIVE, LIVE, DELETED]);
        assert!(back.secret.versions[0].deleted_at.as_option().is_none());
        let gone = destroy(&back.secret, &[2, 3]);
        assert_eq!(gone.what, [2, 3]);
        assert_eq!(states(&gone.secret, at(30)), [LIVE, DESTROYED, DESTROYED]);
        assert!(destroy(&gone.secret, &[2, 3]).what.is_empty());
        // Nothing hides or brings back a version that is gone.
        assert!(delete(&gone.secret, &[2], at(40)).what.is_empty());
        assert!(undelete(&gone.secret, &[3], at(40)).what.is_empty());
        // The numbers go on, and no change of a version is a write of the secret.
        assert_eq!(
            write(Some(&gone.secret), &store(0), 4)
                .secret
                .current_version,
            4
        );
        assert_eq!(gone.secret.updated_at, s.updated_at);
        assert!(is_buried(&buried(&s, at(0))) && !is_buried(&s));
        assert_eq!(buried(&s, at(0)).path, "a/b");
    }

    #[test]
    fn a_version_that_will_be_hidden_can_be_hidden_now_and_keeps_its_time_otherwise() {
        let mut s = written(&store(0), 1);
        s.delete_version_after = Span::from_secs(60).into();
        let s = write(Some(&s), &store(0), 2).secret;
        assert!(undelete(&s, &[2], at(10)).what.is_empty());
        let hidden = delete(&s, &[2], at(10)).secret;
        assert_eq!(state(&hidden.versions[1], at(10)), DELETED);
        // Brought back, it stays: the time it had is over.
        let back = undelete(&s, &[2], at(100)).secret;
        assert_eq!(state(&back.versions[1], at(10_000)), LIVE);
    }

    #[test]
    fn settings_that_are_left_out_stay_and_the_same_ones_change_nothing() {
        let s = written(&store(0), 1);
        let pairs: std::collections::HashMap<_, _> = [("owner".to_owned(), "a".to_owned())].into();
        let q = PutMetadataRequest {
            max_versions: Some(3),
            cas_required: Some(true),
            delete_version_after: Span::from_secs(60).into(),
            custom_metadata: CustomMetadata {
                pairs: pairs.clone().into_iter().collect(),
                ..CustomMetadata::default()
            }
            .into(),
            ..PutMetadataRequest::default()
        };
        let one = settings(&s, &q, at(5));
        assert_eq!(
            one.what,
            [
                "max_versions",
                "cas_required",
                "delete_version_after",
                "custom_metadata"
            ]
        );
        assert_eq!(one.secret.revision, s.revision + 1);
        assert_ne!(one.secret.updated_at, s.updated_at);
        assert!(settings(&one.secret, &q, at(6)).what.is_empty());
        let nothing = settings(&one.secret, &PutMetadataRequest::default(), at(7));
        assert!(nothing.what.is_empty() && nothing.secret == one.secret);
        // Zero, false and no pair are asked for, not left out.
        let q = PutMetadataRequest {
            max_versions: Some(0),
            cas_required: Some(false),
            delete_version_after: Span::from_secs(0).into(),
            custom_metadata: CustomMetadata::default().into(),
            ..PutMetadataRequest::default()
        };
        let none = settings(&one.secret, &q, at(8));
        assert_eq!(none.what.len(), 4);
        assert!(none.secret.delete_version_after.as_option().is_none());
        assert!(none.secret.custom_metadata.is_empty());
        assert!(settings(&none.secret, &q, at(9)).what.is_empty());
    }

    #[test]
    fn the_metadata_says_what_the_store_requires_too() {
        let s = written(&store(2), 3);
        let m = metadata(&s, &store(2), "", at(9));
        assert_eq!(
            (m.current_version, m.oldest_version, m.max_versions),
            (3, 2, 0)
        );
        assert!(!m.cas_required);
        assert_eq!(m.versions.len(), 2);
        assert_eq!(m.etag, etag(&s, ""));
        let strict = KvStore {
            cas_required: true,
            ..KvStore::default()
        };
        assert!(metadata(&s, &strict, "", at(9)).cas_required);
    }
}
