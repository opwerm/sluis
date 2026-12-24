//! What `kv` reads of the boundary through store@: the issuer and the operator's own tenant (`Boundary`), the KV stores
//! (`KvStore`), and the public keys that sign access tokens (`SigningRing` without the keys that `KeyRevocation` lists).

use std::time::{Duration, Instant};

use connectrpc::ConnectError;
use sluis_kit::Client;
use sluis_proto::sluis::config::v2alpha1::{Boundary, KvStore};
use sluis_proto::sluis::signer::v2alpha1::SigningRing;
use sluis_store::revocation::{KeyRevocations, without_revoked};
use sluis_store::{Error as StoreError, KEY_SET_CACHE, Kind, Store};
use tokio::sync::Mutex;

use crate::ports::down;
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
    kv: Store<KvStoreKind>,
    revocations: KeyRevocations,
    /// The trust that was read last, with the time. A revoked key stops being taken at most this long after.
    kept: Mutex<Option<(Instant, Trust)>>,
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
            kv: Store::new(store.clone())?,
            revocations: KeyRevocations::new(store)?,
            kept: Mutex::new(None),
        })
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
        let (boundary, ring, revoked) = tokio::join!(
            tokio::time::timeout(READ, self.boundary.get("", ID)),
            tokio::time::timeout(READ, self.ring.get("", ID)),
            tokio::time::timeout(READ, self.revocations.revoked_kids_linearizable()),
        );
        let (Ok(Ok(boundary)), Ok(Ok(ring)), Ok(Ok(revoked))) = (boundary, ring, revoked) else {
            return Err(down("config"));
        };
        let (issuer, tenant) = (boundary.value.issuer, boundary.value.default_tenant);
        if issuer.is_empty() || tenant.is_empty() {
            return Err(down("config"));
        }
        Ok(Trust {
            issuer,
            tenant,
            keys: token::keys(&without_revoked(ring.value, &revoked)),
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
