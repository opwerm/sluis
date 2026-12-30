//! What `signer` reads of the boundary's config, through store@ (ADR 0005 "Configuration loading"):
//!
//! - `Boundary`: the issuer URL, the value `iss` must have (ADR 0017 "Issuers").
//! - `TokenLifetime`: the lifetime of an issuer's tokens, under the built-in maximum (ADR 0020
//!   "Lifetimes").
//! - `InstallationClient`: the registered clients. An audience is exactly one registered client id
//!   (ADR 0017 "Audiences"), a client may lower its tokens' lifetime with `ttl_cap`, and it names the algorithm of its ID
//!   tokens with `signing_alg` (empty is ES384; ADR 0006 "Named exceptions": the audience, not the caller, decides). Its
//!   `session_class` says whether it is an agent, and the `resources` of a resource client which scopes a token of an agent
//!   session may carry (ADR 0097).
//!
//! The tenant kinds (`TenantClient`, `TokenLifetimeTenant`) are not read: the first working version
//! has no `Tenant` items (D-4), so every client is one of the installation.
//!
//! `Boundary` and `TokenLifetime` are kept for ten seconds. A client is read for each token, because
//! a registration must not be believed after it ended.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use buffa_types::google::protobuf::Duration as PbDuration;
use sluis_kit::Client;
use sluis_proto::sluis::config::v2alpha1::{Boundary, InstallationClient, TokenLifetime};
use sluis_store::{Error as StoreError, Kind, Store};
use tokio::sync::Mutex;

use crate::claims::{Class, Typ};
use crate::keys::Alg;
use crate::service::Clock;

/// The singleton id of a singleton config kind (PLAN.md D-17).
const ID: &str = "default";
/// How long `Boundary` and `TokenLifetime` are kept.
const KEEP: Duration = Duration::from_secs(10);
/// How long one read may take.
const READ: Duration = Duration::from_secs(5);

pub(crate) struct BoundaryKind;
impl Kind for BoundaryKind {
    type Id = &'static str;
    type Value = Boundary;
    const NAME: &'static str = "Boundary";
}

struct LifetimeKind;
impl Kind for LifetimeKind {
    type Id = &'static str;
    type Value = TokenLifetime;
    const NAME: &'static str = "TokenLifetime";
}

struct ClientKind;
impl Kind for ClientKind {
    type Id = String;
    type Value = InstallationClient;
    const NAME: &'static str = "InstallationClient";
}

/// Why the config could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// store@ could not be reached or refused.
    Store,
    /// The boundary has no usable issuer.
    Config,
}

/// What the issuer's config says.
#[derive(Debug, Clone)]
pub struct Issuer {
    /// The issuer URL of the boundary.
    pub url: String,
    /// The lifetime of an ID token, in seconds, when the config sets one.
    pub id_token_secs: Option<i64>,
    /// The lifetime of an access token, in seconds, when the config sets one.
    pub access_token_secs: Option<i64>,
    /// The lifetime of an agent's access token, in seconds, when the config sets one.
    pub agent_access_token_secs: Option<i64>,
}

impl Issuer {
    /// The lifetime that the config sets for a type of token.
    #[must_use]
    pub fn lifetime_secs(&self, typ: Typ) -> Option<i64> {
        match typ {
            Typ::Id => self.id_token_secs,
            Typ::Access => self.access_token_secs,
            // A logout token has one cap, `claims::LOGOUT_CAP_SECS`: no config changes it.
            Typ::Logout => None,
        }
    }
}

/// A registered client.
#[derive(Debug, Clone)]
pub struct Registered {
    /// The longest token lifetime the client may get, in seconds, when it sets one.
    pub ttl_cap_secs: Option<i64>,
    /// The algorithm of the client's ID tokens: `None` when `signing_alg` names one this version does not sign with. A
    /// loader refuses such a value; if one is here anyway, `signer` signs nothing for the client and never falls back to
    /// ES384.
    pub signing_alg: Option<Alg>,
    /// What replaces each `:` of a grant name in the client's `groups`: empty keeps `:`. The groups of a token for this
    /// audience are checked as grant names written with it.
    pub groups_delimiter: String,
    /// Whose sessions the client has.
    pub class: Class,
    /// Whether it is a resource client (kind `exchange`) that declares keys: a server that can be in front of another.
    pub keyed_server: bool,
    /// The scopes of the client's resources that have `agents`, each with whether it changes something; `None` when the
    /// client is not a resource client or has no such resource, so that no token of an agent session is for it.
    pub agent_scopes: Option<BTreeMap<String, bool>>,
}

/// The class a client's `session_class` names.
fn class(s: &str) -> Class {
    match s {
        "" | "human" => Class::Person,
        "agent" => Class::Agent,
        _ => Class::Unknown,
    }
}

/// The scopes a token of an agent session may carry for this audience (ADR 0097). A token does not say which resource it
/// is for, so these are the scopes of every resource with `agents` of the client, and a scope that changes something at one
/// of them changes something.
fn agent_scopes(c: &InstallationClient) -> Option<BTreeMap<String, bool>> {
    if c.kind != "exchange" || !c.resources.iter().any(|r| r.agents) {
        return None;
    }
    let mut out = BTreeMap::new();
    for s in c
        .resources
        .iter()
        .filter(|r| r.agents)
        .flat_map(|r| &r.scopes)
    {
        *out.entry(s.name.clone()).or_insert(false) |= s.changes;
    }
    Some(out)
}

/// The algorithm a client's `signing_alg` names: empty is the default, ES384.
fn signing_alg(s: &str) -> Option<Alg> {
    if s.is_empty() {
        Some(Alg::Es384)
    } else {
        Alg::of(s)
    }
}

fn secs(d: Option<&PbDuration>) -> Option<i64> {
    d.map(|d| d.seconds).filter(|s| *s > 0)
}

/// The reader of the config.
pub struct Config {
    boundary: Store<BoundaryKind>,
    lifetime: Store<LifetimeKind>,
    clients: Store<ClientKind>,
    kept: Mutex<Option<(std::time::SystemTime, Arc<Issuer>)>>,
    clock: Clock,
}

impl Config {
    /// A reader over store@'s socket.
    ///
    /// # Errors
    ///
    /// When a kind is not in the registry.
    pub fn new(store: &Client, clock: Clock) -> Result<Self, StoreError> {
        Ok(Self {
            boundary: Store::new(store.clone())?,
            lifetime: Store::new(store.clone())?,
            clients: Store::new(store.clone())?,
            kept: Mutex::new(None),
            clock,
        })
    }

    /// The issuer of the boundary and its lifetimes.
    ///
    /// # Errors
    ///
    /// [`Unreadable`]: `signer` fails closed and signs nothing.
    pub async fn issuer(&self) -> Result<Arc<Issuer>, Unreadable> {
        // The lock is held across the reads: concurrent callers wait for one read, not make many.
        let mut kept = self.kept.lock().await;
        let now = (self.clock)();
        if let Some((at, i)) = kept.as_ref()
            && now.duration_since(*at).is_ok_and(|age| age < KEEP)
        {
            return Ok(Arc::clone(i));
        }
        let (b, l) = tokio::join!(
            tokio::time::timeout(READ, self.boundary.get("", ID)),
            tokio::time::timeout(READ, self.lifetime.get("", ID)),
        );
        let b = b.map_err(|_| Unreadable::Store)?.map_err(|e| match e {
            StoreError::NotFound => Unreadable::Config,
            _ => Unreadable::Store,
        })?;
        // No TokenLifetime means the built-in maximum alone (ADR 0020 "Lifetimes").
        let l = match l.map_err(|_| Unreadable::Store)? {
            Ok(item) => Some(item.value),
            Err(StoreError::NotFound) => None,
            Err(_) => return Err(Unreadable::Store),
        };
        let url = b.value.issuer;
        if url.is_empty() {
            return Err(Unreadable::Config);
        }
        let issuer = Arc::new(Issuer {
            url,
            id_token_secs: l.as_ref().and_then(|l| secs(l.id_token.as_option())),
            access_token_secs: l.as_ref().and_then(|l| secs(l.access_token.as_option())),
            agent_access_token_secs: l
                .as_ref()
                .and_then(|l| secs(l.agent_access_token.as_option())),
        });
        *kept = Some((now, Arc::clone(&issuer)));
        Ok(issuer)
    }

    /// The registration of a client id, or `None` when nobody registered it. An id that cannot be an
    /// address of the store is a client nobody registered.
    ///
    /// # Errors
    ///
    /// [`Unreadable::Store`].
    pub async fn client(&self, id: &str) -> Result<Option<Registered>, Unreadable> {
        match tokio::time::timeout(READ, self.clients.get("", id)).await {
            Ok(Ok(item)) => Ok(Some(Registered {
                ttl_cap_secs: secs(item.value.ttl_cap.as_option()),
                signing_alg: signing_alg(&item.value.signing_alg),
                groups_delimiter: item.value.groups_delimiter.clone(),
                class: class(&item.value.session_class),
                keyed_server: item.value.kind == "exchange" && !item.value.keys.is_empty(),
                agent_scopes: agent_scopes(&item.value),
            })),
            Ok(Err(StoreError::NotFound | StoreError::Address(_))) => Ok(None),
            _ => Err(Unreadable::Store),
        }
    }
}
