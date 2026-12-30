//! What `kv` reads of the boundary through store@: the issuer and the operator's own tenant (`Boundary`), the KV stores
//! (`KvStore`), the public keys that sign access tokens (`SigningRing` without the keys that `KeyRevocation` lists), and the
//! mark of the last restore (`MaintenanceMode`).

use std::time::{Duration, Instant};

use connectrpc::ConnectError;
use sluis_kit::Client;
use sluis_proto::sluis::config::v2alpha1::{Boundary, KvStore};
use sluis_proto::sluis::signer::v2alpha1::SigningRing;
use sluis_proto::sluis::store::v2alpha1::MaintenanceMode;
use sluis_store::revocation::{KeyRevocations, without_revoked};
use sluis_store::tokenkeys::{KeyPlanKind, RingCheck};
use sluis_store::{Error as StoreError, KEY_SET_CACHE, Kind, Store};
use tokio::sync::{Mutex, OnceCell};

use crate::ports::{down, integrity};
use crate::token::{self, Key};

/// The singleton id of a singleton kind (PLAN.md D-17).
const ID: &str = "default";
/// How long one read may take.
const READ: Duration = Duration::from_secs(5);

struct BoundaryKind;
impl Kind for BoundaryKind {
    type Id = &'static str;
    type Value = Boundary;
    const NAME: &'static str = "Boundary";
}

struct RingKind;
impl Kind for RingKind {
    type Id = &'static str;
    type Value = SigningRing;
    const NAME: &'static str = "SigningRing";
}

struct KvStoreKind;
impl Kind for KvStoreKind {
    type Id = String;
    type Value = KvStore;
    const NAME: &'static str = "KvStore";
}

struct MaintenanceKind;
impl Kind for MaintenanceKind {
    type Id = &'static str;
    type Value = MaintenanceMode;
    const NAME: &'static str = "MaintenanceMode";
}

/// The characters of a mark (maintenance.proto, `MaintenanceMode.mark`).
const MARK: usize = 8;

/// Whether `mark` has the form of one; empty is no mark.
fn mark_ok(mark: &str) -> bool {
    mark.is_empty()
        || (mark.len() == MARK
            && mark
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// What a token is checked against.
#[derive(Clone, Debug)]
pub struct Trust {
    pub issuer: String,
    /// The tenant of a person: the boundary's default tenant, the operator's own. A token names none, and only staff has one for
    /// the audience `kv` (ADR 0051).
    pub tenant: String,
    pub keys: Vec<Key>,
}

/// The reader of the kinds.
pub struct Config {
    boundary: Store<BoundaryKind>,
    ring: Store<RingKind>,
    plan: Store<KeyPlanKind>,
    check: RingCheck,
    kv: Store<KvStoreKind>,
    revocations: KeyRevocations,
    /// The trust that was read last, with the time. A revoked key stops being taken at most this long after.
    kept: Mutex<Option<(Instant, Trust)>>,
    maintenance: Store<MaintenanceKind>,
    /// The mark of the last restore, empty for none, once it has been read.
    mark: OnceCell<String>,
}

impl Config {
    /// A reader over store@'s socket.
    ///
    /// # Errors
    ///
    /// When a kind is not in the registry.
    pub fn new(store: &Client) -> Result<Self, StoreError> {
        Ok(Self {
            boundary: Store::new(store.clone())?,
            ring: Store::new(store.clone())?,
            plan: Store::new(store.clone())?,
            check: RingCheck::default(),
            kv: Store::new(store.clone())?,
            revocations: KeyRevocations::new(store)?,
            kept: Mutex::new(None),
            maintenance: Store::new(store.clone())?,
            mark: OnceCell::new(),
        })
    }

    /// The mark that every ETag carries, empty when no restore left one. It is read once: the item changes only while every
    /// actor is stopped (ADR 0089). The read is a listing, so that an item that is not there is not a refusal in store@'s
    /// audit log, and a linearizable one, so that a follower does not answer before it has the item.
    ///
    /// # Errors
    ///
    /// `unavailable` when it cannot be read, and then nothing is kept: a failed read is not "no mark". `internal` for a mark
    /// that does not have the form of one.
    pub async fn etag_mark(&self) -> Result<&str, ConnectError> {
        let mark = self
            .mark
            .get_or_try_init(|| async {
                let read = self.maintenance.list_linearizable("", None);
                let Ok(Ok((items, _))) = tokio::time::timeout(READ, read).await else {
                    return Err(down("config"));
                };
                let item = items.into_iter().find(|i| i.id == ID);
                let mark = item.map(|i| i.value.mark).unwrap_or_default();
                if mark_ok(&mark) {
                    Ok(mark)
                } else {
                    Err(integrity("maintenance-mode"))
                }
            })
            .await?;
        Ok(mark)
    }

    /// The issuer, the tenant and the keys, at most [`KEY_SET_CACHE`] old.
    ///
    /// # Errors
    ///
    /// `unavailable` when one of the four cannot be read: revocations that cannot be read are not "none revoked".
    pub async fn trust(&self) -> Result<Trust, ConnectError> {
        // The lock is held across the read: concurrent calls wait for one read.
        let mut kept = self.kept.lock().await;
        if let Some((at, trust)) = kept.as_ref()
            && at.elapsed() < KEY_SET_CACHE
        {
            return Ok(trust.clone());
        }
        let trust = self.read().await?;
        *kept = Some((Instant::now(), trust.clone()));
        Ok(trust)
    }

    async fn read(&self) -> Result<Trust, ConnectError> {
        let (boundary, ring, plan, revoked) = tokio::join!(
            tokio::time::timeout(READ, self.boundary.get("", ID)),
            tokio::time::timeout(READ, self.ring.get("", ID)),
            tokio::time::timeout(READ, self.plan.get("", ID)),
            tokio::time::timeout(READ, self.revocations.revoked_kids_linearizable()),
        );
        let (Ok(Ok(boundary)), Ok(Ok(ring)), Ok(Ok(plan)), Ok(Ok(revoked))) =
            (boundary, ring, plan, revoked)
        else {
            return Err(down("config"));
        };
        // Only the configuration says which keys may sign (REQ-KEYS-335).
        let ring = self.check.ring(ring.value, &plan.value, &boundary.value);
        let (issuer, tenant) = (boundary.value.issuer, boundary.value.default_tenant);
        if issuer.is_empty() || tenant.is_empty() {
            return Err(down("config"));
        }
        Ok(Trust {
            issuer,
            tenant,
            keys: token::keys(&without_revoked(ring, &revoked)),
        })
    }

    /// Reads the `Boundary`: what the command `check` asks. A check runs often, and store@ audits a refusal, so it asks for nothing
    /// that may not be there yet, as the ring of a new installation.
    ///
    /// # Errors
    ///
    /// `unavailable` when it cannot be read.
    pub async fn ready(&self) -> Result<(), ConnectError> {
        match tokio::time::timeout(READ, self.boundary.get("", ID)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) | Err(_) => Err(down("config")),
        }
    }

    /// The document of a KV store that policy knew when it allowed the call.
    ///
    /// # Errors
    ///
    /// `unavailable` when it cannot be read, or is gone since.
    pub async fn kv_store(&self, name: &str) -> Result<KvStore, ConnectError> {
        match tokio::time::timeout(READ, self.kv.get("", name)).await {
            Ok(Ok(item)) => Ok(item.value),
            Ok(Err(_)) | Err(_) => Err(down("config")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connectrpc::error::ErrorCode;

    #[test]
    fn a_mark_is_empty_or_eight_characters_of_base64url() {
        for good in ["", "AAAAAAAA", "a-_9Zz0x"] {
            assert!(mark_ok(good), "{good}");
        }
        for bad in [
            "m",
            "AAAAAAA",
            "AAAAAAAAA",
            "AAAA.AAA",
            "AAAAAA==",
            "AAAAAAé",
        ] {
            assert!(!mark_ok(bad), "{bad}");
        }
    }

    /// verifies: REQ-BACKUP-068
    #[tokio::test]
    async fn a_mark_that_cannot_be_read_is_not_taken_for_no_mark() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::new(&sluis_kit::dial(&dir.path().join("store.sock"))).unwrap();
        // Nothing is kept of the failure: each call asks again.
        for _ in 0..2 {
            let e = config.etag_mark().await.unwrap_err();
            assert_eq!(e.code, ErrorCode::Unavailable);
        }
    }
}
