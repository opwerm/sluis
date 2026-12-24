//! The version table of a secret, as plain functions over the stored message: what a write makes of it, what a repeat finds in it,
//! and how a caller sees it. Nothing here calls another actor.

use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use buffa_types::google::protobuf::Timestamp;
use sluis_proto::sluis::config::v2alpha1::KvStore;
use sluis_proto::sluis::kv::v2alpha1::{
    KvSecret, KvVersionRow, Metadata, VersionInfo, VersionState,
};

/// The versions kept when neither the secret nor its store says a number, and the most that either may say (ADR 0047).
const KEPT_DEFAULT: u32 = 10;
const KEPT_MAX: u32 = 100;
/// The most versions one write removes: store@ takes 64 operations at once, and two of them are the write itself. What is left goes
/// with the next write.
pub const PRUNE_MAX: usize = 62;
/// The bytes of [`KvSecret::incarnation`].
pub const INCARNATION: usize = 16;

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

/// The etag: the random part that a secret made anew does not share, and the count of the changes (kv.proto, `Metadata.etag`).
#[must_use]
pub fn etag(secret: &KvSecret) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&secret.incarnation),
        secret.revision
    )
}

/// The settings and the version table as a caller sees them.
#[must_use]
pub fn metadata(secret: &KvSecret, store: &KvStore, now: SystemTime) -> Metadata {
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
        etag: etag(secret),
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

#[cfg(test)]
mod tests {
    use super::*;
    use buffa_types::google::protobuf::Duration as Span;
    use std::time::{Duration, UNIX_EPOCH};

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
        let tags = [etag(&one), etag(&two), etag(&anew)];
        assert!(tags.iter().all(|t| t.len() <= 64));
        assert!(tags[0] != tags[1] && tags[0] != tags[2] && tags[1] != tags[2]);
        let mut most = one;
        most.revision = u64::MAX;
        assert!(etag(&most).len() <= 64);
    }

    #[test]
    fn the_metadata_says_what_the_store_requires_too() {
        let s = written(&store(2), 3);
        let m = metadata(&s, &store(2), at(9));
        assert_eq!(
            (m.current_version, m.oldest_version, m.max_versions),
            (3, 2, 0)
        );
        assert!(!m.cas_required);
        assert_eq!(m.versions.len(), 2);
        assert_eq!(m.etag, etag(&s));
        let strict = KvStore {
            cas_required: true,
            ..KvStore::default()
        };
        assert!(metadata(&s, &strict, at(9)).cas_required);
    }
}
