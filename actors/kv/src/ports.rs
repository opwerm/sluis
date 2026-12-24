//! The actors that `kv` calls, as clients of the kit, and what a failure of one is to the caller.
//!
//! A dependency that is down gives `unavailable` / `engine`: `kv` fails closed (contracts.md "Errors"). A dependency that refuses a
//! call that policy allowed is the same to the caller, because nothing they could change would help; the journal says which one it was.

use std::path::{Path, PathBuf};
use std::time::Duration;

use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use sluis_kit::{Client, Transport, dial, refusal, refusal_reason};
use sluis_proto::sluis::key::v2alpha1::KeyServiceClient;
use sluis_proto::sluis::policy::v2alpha1::PolicyServiceClient;
use sluis_proto::sluis::store::v2alpha1::StoreServiceClient;

/// How long one call to a dependency may take.
pub const CALL: Duration = Duration::from_secs(10);

/// The sockets of the dependencies.
#[derive(Clone, Debug)]
pub struct Sockets {
    /// store@'s socket.
    pub store: PathBuf,
    /// key@'s socket for `kv`.
    pub key: PathBuf,
    /// policy's socket.
    pub policy: PathBuf,
    /// The audit transport's emit socket.
    pub audit: PathBuf,
}

impl Sockets {
    /// The sockets of the layout (PLAN.md "Socket layout") below `run`, for a boundary.
    #[must_use]
    pub fn under(run: &Path, boundary: &str) -> Self {
        Self {
            store: run.join("store").join(format!("{boundary}.sock")),
            key: run.join("key").join(boundary).join("kv").join("key.sock"),
            policy: run.join("policy").join(format!("{boundary}.sock")),
            audit: run.join("audit").join(boundary).join("emit.sock"),
        }
    }
}

/// The clients, one per socket. Nothing is dialled until the first call.
#[derive(Clone)]
pub struct Ports {
    pub store: StoreServiceClient<Transport>,
    pub keys: KeyServiceClient<Transport>,
    pub policy: PolicyServiceClient<Transport>,
}

impl Ports {
    #[must_use]
    pub fn new(s: &Sockets) -> Self {
        let (st, k, p): (Client, Client, Client) = (dial(&s.store), dial(&s.key), dial(&s.policy));
        Self {
            store: StoreServiceClient::new(st.transport(), st.config()),
            keys: KeyServiceClient::new(k.transport(), k.config()),
            policy: PolicyServiceClient::new(p.transport(), p.config()),
        }
    }
}

/// A dependency that did not answer in time, or not with an answer.
#[must_use]
pub fn down(what: &str) -> ConnectError {
    refusal(ErrorCode::Unavailable, "engine", what)
}

/// What is stored is not what `kv` wrote there: a closed word, never a value.
#[must_use]
pub fn integrity(what: &str) -> ConnectError {
    tracing::error!(what, "a stored item is not what its address says");
    refusal(ErrorCode::Internal, "integrity", what)
}

/// The failure of a dependency, as the caller is told: an envelope that key@ does not open is a fault of what is stored, and
/// everything else is a dependency that is down.
#[must_use]
pub fn failed(what: &str, e: &ConnectError) -> ConnectError {
    let reason = refusal_reason(e).unwrap_or_default();
    tracing::warn!(
        dependency = what,
        code = e.code.as_str(),
        reason,
        "a dependency refused or did not answer"
    );
    if e.code == ErrorCode::PermissionDenied && reason == "open" {
        return integrity(what);
    }
    down(what)
}
