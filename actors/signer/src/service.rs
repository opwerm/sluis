//! `sluis.signer.v2alpha1.SignerService`: `SignToken` and `KeySet`.
//!
//! The caller is the peer the kit named from the transport (peer uid, through the registry's uid
//! map); no request field says who it is, and the call graph of the registry decides who may call at
//! all: `session` and `exchange`. A request names no boundary: the boundary is the connection.

// The generated trait returns `impl Encodable`; a concrete type is fine.
#![allow(refining_impl_trait)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connectrpc::error::ErrorCode;
use connectrpc::{ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult};
use serde_json::json;
use sluis_kit::{Allow, ServerConfig, dial, refusal};
use sluis_proto::sluis::signer::v2alpha1::{
    KeySetRequest, KeySetResponse, SignTokenRequest, SignTokenResponse, SignerService,
    SignerServiceExt as _,
};

use crate::audit::Auditor;
use crate::claims::{self, Bad, Typ};
use crate::config::{self, Unreadable};
use crate::jwks::jwks;
use crate::keys::{Alg, KeyAt, KeyError};
use crate::ring::{RingError, RingKeeper, Timing};

/// The one caller that may ask for a logout token: the actor of the call graph that owns the sign-in sessions.
const LOGOUT_CALLER: &str = "session";
/// The caller whose token with `act` is the one of a server in front of an agent (ADR 0097).
const EXCHANGE_CALLER: &str = "exchange";

/// The clock. Production passes `SystemTime::now`.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The deadline of a call that carries none (contracts.md "Every call").
const DEFAULT_DEADLINE: Duration = Duration::from_secs(30);
/// How often the loop looks at the ring when nobody asks for a token.
const LOOP: Duration = Duration::from_secs(30);
/// The pause between attempts while `serve` waits for key@ and store@.
const START_PAUSE: Duration = Duration::from_millis(500);

/// The sockets of the actors `signer` calls (PLAN.md "Socket layout"; each only where the registry's
/// call graph allows it).
#[derive(Clone, Debug)]
pub struct Sockets {
    /// `store@`.
    pub store: PathBuf,
    /// `key@`, the socket that only `signer` may open.
    pub key: PathBuf,
    /// The audit transport's emit socket.
    pub audit: PathBuf,
}

impl Sockets {
    /// The sockets under `run_dir` (`/run/sluis`) for a boundary.
    #[must_use]
    pub fn under(run_dir: &Path, boundary: &str) -> Self {
        Self {
            store: run_dir.join("store").join(format!("{boundary}.sock")),
            key: run_dir
                .join("key")
                .join(boundary)
                .join("signer")
                .join("key.sock"),
            audit: run_dir.join("audit").join(boundary).join("emit.sock"),
        }
    }
}

/// What one `signer` instance needs.
#[derive(Clone)]
pub struct Config {
    /// The boundary.
    pub boundary: String,
    /// Where it listens (`/run/sluis/signer/<boundary>.sock`).
    pub socket: PathBuf,
    /// The group of the socket file, when it is not `signer`'s own; 0 is refused.
    pub socket_gid: Option<u32>,
    /// The actors it calls.
    pub sockets: Sockets,
    /// The release, for the audit record (`sluis_version`).
    pub release: String,
    /// The node this instance runs on: the board, or the container. It names the keys of the ring
    /// that this instance may change (`SigningKey.node`).
    pub node: String,
    /// How long a key is published before it signs, and after it stopped.
    pub timing: Timing,
    /// How long `serve` waits for key@ and store@ before it gives up.
    pub start_timeout: Duration,
    /// The clock; `None` is the system clock. A test injects one.
    pub now: Option<Clock>,
}

/// A refusal in the making: the Connect code, the reason of the list in the crate docs, and the path
/// of the field at fault.
#[derive(Debug, PartialEq, Eq)]
struct Refuse {
    code: ErrorCode,
    reason: &'static str,
    path: &'static str,
}

const fn refuse(code: ErrorCode, reason: &'static str, path: &'static str) -> Refuse {
    Refuse { code, reason, path }
}

impl From<Bad> for Refuse {
    fn from(b: Bad) -> Self {
        // The same code and reason for every claim that does not fit, so that a wrong issuer, an
        // audience nobody registered and a lifetime past the cap look alike (contracts.md "Uniform
        // refusals at the edge"). The path says which field, to the caller inside sluis only.
        refuse(ErrorCode::InvalidArgument, "claims", b.0)
    }
}

impl From<Unreadable> for Refuse {
    fn from(u: Unreadable) -> Self {
        match u {
            Unreadable::Store => refuse(ErrorCode::Unavailable, "store", ""),
            Unreadable::Config => refuse(ErrorCode::Unavailable, "config", ""),
        }
    }
}

impl From<RingError> for Refuse {
    fn from(e: RingError) -> Self {
        match e {
            RingError::Store => refuse(ErrorCode::Unavailable, "store", ""),
            RingError::Key(_) => refuse(ErrorCode::Unavailable, "key", ""),
            RingError::NotActive => refuse(ErrorCode::Unavailable, "key_set", ""),
            RingError::Revoked => refuse(ErrorCode::Unavailable, "key_revoked", ""),
        }
    }
}

impl From<KeyError> for Refuse {
    fn from(e: KeyError) -> Self {
        match e {
            KeyError::Unavailable | KeyError::NotPlanned => {
                refuse(ErrorCode::Unavailable, "key", "")
            }
            KeyError::Inconsistent => refuse(ErrorCode::Internal, "signature", ""),
        }
    }
}

/// A node name is a short host-like word; it is written to the ring and to the audit log.
fn node_ok(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The signer.
pub struct Signer {
    config: config::Config,
    ring: RingKeeper,
    key: Arc<KeyAt>,
    audit: Arc<Auditor>,
    clock: Clock,
}

impl Signer {
    /// Builds the signer; nothing is dialled until the first call.
    ///
    /// # Errors
    ///
    /// When the audit emitter's configuration is refused, or a kind is not in the registry.
    pub fn new(cfg: &Config) -> anyhow::Result<Self> {
        if !node_ok(&cfg.node) {
            bail!("the node is 1 to 64 characters of letters, digits, '.', '-' and '_'");
        }
        let clock: Clock = cfg.now.clone().unwrap_or_else(|| Arc::new(SystemTime::now));
        let audit = Arc::new(Auditor::new(sluis_audit::Config {
            actor: "signer".into(),
            boundary: cfg.boundary.clone(),
            release: cfg.release.clone(),
            transport_socket: cfg.sockets.audit.clone(),
            // signer names no person, so it needs no pseudonym key.
            key_socket: None,
            now: None,
        })?);
        let key = Arc::new(KeyAt::new(&cfg.sockets.key));
        let store = dial(&cfg.sockets.store);
        let ring = RingKeeper::new(
            &store,
            Arc::clone(&key),
            Arc::clone(&audit),
            Arc::clone(&clock),
            cfg.timing,
            cfg.node.clone(),
        )
        .map_err(|e| anyhow::anyhow!("SigningRing: {e}"))?;
        let config = config::Config::new(&store, Arc::clone(&clock))
            .map_err(|e| anyhow::anyhow!("config kinds: {e}"))?;
        Ok(Self {
            config,
            ring,
            key,
            audit,
            clock,
        })
    }

    fn now_secs(&self) -> i64 {
        (self.clock)()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    /// Checks the claims against the config, and signs them through key@.
    async fn sign(
        &self,
        caller: &str,
        m: &SignTokenRequest,
    ) -> Result<(SignTokenResponse, Typ, claims::Shaped), Refuse> {
        let typ = Typ::parse(&m.typ).ok_or(refuse(ErrorCode::InvalidArgument, "typ", "typ"))?;
        // A logout token ends sessions at a client: the sign-in actor alone has a reason to ask for one.
        if typ == Typ::Logout && caller != LOGOUT_CALLER {
            return Err(refuse(ErrorCode::PermissionDenied, "caller", "typ"));
        }
        // The audience names the client that says how the groups are written, so the groups wait for it (below).
        let c = claims::shape_with(typ, &m.claims_json, None)?;
        let issuer = self.config.issuer().await?;
        claims::check_issuer(&c, &issuer.url)?;
        let audience = self
            .config
            .client(&c.audience)
            .await?
            .ok_or(Bad("claims.aud"))?;
        // A group is a grant name, written with the delimiter of the audience's client when it declares one.
        c.check_groups(&audience.groups_delimiter)?;
        let requester = match &c.client_id {
            Some(id) => Some(
                self.config
                    .client(id)
                    .await?
                    .ok_or(Bad("claims.client_id"))?,
            ),
            None => None,
        };
        // `exchange` has one form of token with `act`, the one a server in front gets for an agent (ADR 0097 "The second
        // server"), and it is held to that form here whatever `exchange` checked. Every other caller's `act` is the token's
        // own client, as `check_class` holds it.
        let agent_cap = if caller == EXCHANGE_CALLER
            && let Some(actor) = &c.actor
        {
            let agent = self.config.client(actor).await?;
            let front = requester.as_ref();
            Some(claims::check_exchanged(
                &c,
                &claims::Exchanged {
                    agent: agent.map(|a| a.class),
                    front_keyed: front
                        .is_some_and(|f| f.keyed_server && f.class == claims::Class::Person),
                    front: front.and_then(|f| f.agent_scopes.as_ref()),
                    behind: audience.agent_scopes.as_ref(),
                },
                issuer.agent_access_token_secs,
            )?)
        } else {
            // An access token says by `client_id` whose it is; an ID token is for its audience.
            let class = requester.as_ref().map_or(audience.class, |r| r.class);
            claims::check_class(
                &c,
                class,
                audience.agent_scopes.as_ref(),
                issuer.agent_access_token_secs,
            )?
        };
        // A logout token has a cap of its own, which a client's `ttl_cap` does not shorten: it is about how long the client's
        // sessions live, and a shorter value would only stop the client from being told that one ended.
        let cap = match typ {
            Typ::Logout => claims::LOGOUT_CAP_SECS,
            Typ::Id | Typ::Access => {
                claims::cap_secs(issuer.lifetime_secs(typ), audience.ttl_cap_secs)
            }
        };
        let cap = agent_cap.map_or(cap, |a| cap.min(a));
        claims::check_time(&c, self.now_secs(), cap)?;

        // The audience picks the algorithm, and the caller has no say: an ID token and a logout token for an audience whose
        // `signing_alg` is RS256 are RS256 (Back-Channel Logout 1.0 section 2.4 signs a logout token as the ID token is
        // signed), every other token is ES384 (an access token is read by the bearer check of `session`, which takes
        // ES384 alone). When there is no active RS256 key the answer is a refusal, and never an ES384 token: a relying party
        // that asked for RS256 would see an `alg` it did not expect (REQ-TOKEN-044).
        let alg = match (typ, audience.signing_alg) {
            // A `signing_alg` this version does not know signs no ID token (a loader refuses it; this is the second line).
            (Typ::Id | Typ::Logout, None) => {
                return Err(refuse(ErrorCode::Unavailable, "config", ""));
            }
            (Typ::Id | Typ::Logout, Some(Alg::Rs256)) => Alg::Rs256,
            _ => Alg::Es384,
        };
        let key = self.ring.signing_key(alg).await?;
        let header = json!({ "alg": key.alg.name(), "kid": key.key_id, "typ": typ.header() });
        let input = format!(
            "{}.{}",
            b64(&serde_json::to_vec(&header).unwrap_or_default()),
            b64(&c.payload())
        );
        let sig = self.key.sign(input.as_bytes(), &key).await?;
        let token = format!("{input}.{}", b64(&sig));
        Ok((
            SignTokenResponse {
                token,
                key_id: key.key_id,
                ..SignTokenResponse::default()
            },
            typ,
            c,
        ))
    }

    /// The caller, from the transport. The guard of the kit set it before the message was decoded.
    fn caller(ctx: &RequestContext) -> Result<&'static str, ConnectError> {
        sluis_kit::peer(ctx.extensions())
            .map(|p| p.name)
            .ok_or_else(|| refusal(ErrorCode::PermissionDenied, "caller", ""))
    }

    async fn failed(&self, caller: &str, method: &str, r: Refuse) -> ConnectError {
        self.audit.refused(caller, method, r.reason, r.path).await;
        refusal(r.code, r.reason, r.path)
    }
}

impl SignerService for Signer {
    async fn sign_token(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SignTokenRequest>,
    ) -> ServiceResult<SignTokenResponse> {
        let caller = Self::caller(&ctx)?;
        match self.sign(caller, &request.to_owned_message()).await {
            Ok((resp, typ, c)) => {
                self.audit
                    .signed(caller, typ.header(), &resp.key_id, &c.audience)
                    .await;
                Response::ok(resp)
            }
            Err(r) => Err(self.failed(caller, "SignToken", r).await),
        }
    }

    async fn key_set(
        &self,
        ctx: RequestContext,
        _: ServiceRequest<'_, KeySetRequest>,
    ) -> ServiceResult<KeySetResponse> {
        let caller = Self::caller(&ctx)?;
        match self.ring.read().await {
            Ok(ring) => Response::ok(KeySetResponse {
                jwks_json: jwks(&ring),
                ..KeySetResponse::default()
            }),
            Err(e) => Err(self.failed(caller, "KeySet", e.into()).await),
        }
    }
}

fn server_config(cfg: &Config) -> ServerConfig {
    ServerConfig {
        actor: "signer",
        boundary: cfg.boundary.clone(),
        socket: cfg.socket.clone(),
        mode: 0o660,
        socket_gid: cfg.socket_gid,
        allow: Allow::CallGraph,
        default_deadline: DEFAULT_DEADLINE,
    }
}

/// Builds the signer, waits for the ring to be in order, and starts the loop that keeps it so.
async fn assemble(cfg: &Config) -> anyhow::Result<(Router, tokio::task::JoinHandle<()>)> {
    let signer = Arc::new(Signer::new(cfg)?);
    // A cold start refuses on any failure: key@ and store@ get start_timeout to come up.
    let deadline = Instant::now() + cfg.start_timeout;
    loop {
        match signer.ring.reconcile().await {
            Ok(()) => break,
            Err(e) if Instant::now() >= deadline => {
                bail!(
                    "the key set is not in order within {}s: {e:?}",
                    cfg.start_timeout.as_secs()
                );
            }
            Err(_) => tokio::time::sleep(START_PAUSE).await,
        }
    }
    let background = tokio::spawn({
        let signer = Arc::clone(&signer);
        async move {
            loop {
                tokio::time::sleep(LOOP).await;
                if let Err(e) = signer.ring.reconcile().await {
                    tracing::warn!(error = ?e, "the key set could not be brought in order");
                }
            }
        }
    });
    Ok((signer.register(Router::new()), background))
}

/// Serves until `shutdown` resolves.
///
/// # Errors
///
/// Fails when key@ and store@ do not come up within the start timeout, when the process does not run
/// as a uid of the registry, or when the socket cannot be made.
pub async fn serve(cfg: Config, shutdown: impl Future<Output = ()> + Send) -> anyhow::Result<()> {
    let (router, background) = assemble(&cfg).await.context("start")?;
    let served = sluis_kit::serve(server_config(&cfg), router, shutdown).await;
    background.abort();
    served
}

/// [`serve`] with a uid table of a test's own. Test builds only.
///
/// # Errors
///
/// As [`serve`], except for the uid of the process.
#[cfg(feature = "test-identities")]
pub async fn serve_with(
    cfg: Config,
    shutdown: impl Future<Output = ()> + Send,
    identities: sluis_kit::Identities,
) -> anyhow::Result<()> {
    let (router, background) = assemble(&cfg).await.context("start")?;
    let served = sluis_kit::serve_with(server_config(&cfg), router, shutdown, identities).await;
    background.abort();
    served
}
