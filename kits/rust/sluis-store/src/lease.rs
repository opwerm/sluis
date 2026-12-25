//! The backup job's lease: the one lease of the kind `Lease` that sluis declares (kinds.yaml, `lease_hold`; atoom record
//! 0042). Its version is the fencing token: it only grows, across the end of a lease too. There is no release: a lease
//! is given up by letting it end, so a holder asks for a short TTL and keeps renewing it while it works.

use std::time::Duration;

use buffa_types::google::protobuf::Empty;
use sluis_kit::Client;

use crate::{Error, Kind, Store, WriteOpts};

/// The id of the lease.
pub const BACKUP_LEASE: &str = "exporter/backup";

/// The one actor that may hold it; store@ refuses every other write of a lease.
pub const BACKUP_LEASE_HOLDER: &str = "exporter";

struct LeaseKind;

impl Kind for LeaseKind {
    type Id = String;
    type Value = Empty;
    const NAME: &'static str = "Lease";
}

/// The backup job's lease over store@.
#[derive(Clone)]
pub struct BackupLease {
    store: Store<LeaseKind>,
}

impl BackupLease {
    /// A lease client over store@.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownKind`] when the registry has no `Lease`.
    pub fn new(client: Client) -> Result<Self, Error> {
        Ok(Self {
            store: Store::new(client)?,
        })
    }

    /// Takes the lease for `ttl` (the kind's default when `None`): its fencing token, or `None` while someone holds it.
    ///
    /// # Errors
    ///
    /// The store's refusal.
    pub async fn take(&self, ttl: Option<Duration>) -> Result<Option<u64>, Error> {
        match self
            .store
            .create("", BACKUP_LEASE, &Empty::default(), opts(ttl))
            .await
        {
            Ok(item) => Ok(Some(item.version)),
            Err(Error::Exists) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Keeps the lease held with the token `token` for `ttl` more: the next token.
    ///
    /// # Errors
    ///
    /// [`Error::Version`] when the lease is no longer this holder's: it ended, or another took it. The work under it
    /// stops.
    pub async fn keep(&self, token: u64, ttl: Option<Duration>) -> Result<u64, Error> {
        self.store
            .update("", BACKUP_LEASE, &Empty::default(), token, opts(ttl))
            .await
            .map(|item| item.version)
    }
}

fn opts(ttl: Option<Duration>) -> WriteOpts {
    WriteOpts {
        ttl,
        ..WriteOpts::default()
    }
}
