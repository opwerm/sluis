//! The limits of `entry` (ADR 0036, "Inside sluis", and its amendment of 2026-11-18, decision H7): a token bucket per client and
//! a token bucket per source address on `/token` and `/authorize`, and a token bucket per source address on the recovery
//! routes, on `/device_authorization`, on the posts of the device approval page, which also has a bucket per user code
//! (REQ-AUTHN-118), and on the key-value service (REQ-SEC-051). A bucket is an item of the temp kind `RateWindow`
//! (`sluis_store::ratewindow`), refilled by time.
//!
//! - **What a bucket is keyed by.** A client is its id, when the installation declares the client (`InstallationClient`): every
//!   other client id shares one bucket per limit, so a request cannot make a bucket by naming a client. A source address is a
//!   keyed hash made by key@'s `Mac` over the boundary's `mac` key (REQ-SEC-027), so the item holds no address. An address
//!   that is an IPv6 address is taken as its /64.
//! - **Where the address comes from.** `entry` serves one peer, the forwarder (`serve.rs`: any other uid is dropped before a
//!   byte is read), and the forwarder writes the address of the person into `X-Forwarded-For`. The last address of the header
//!   is the one the forwarder itself added; what a client wrote before it is never read. A request with no usable address is
//!   not counted against an address: a shared bucket for such requests would be a lock-out of everyone by anyone
//!   (REQ-SEC-017).
//! - **The address is counted before the client.** A source past its own bound is refused before it is charged to a client, so
//!   one address cannot empty the bucket of a client for the others.
//! - **The console** has a bucket for each sign-in that `session` has accepted, in the memory of this process ([`crate::known`]).
//! - **A refusal** is `RATE_LIMITED`: HTTP 429 with the fixed body and `Retry-After`, the same for every limit and every
//!   subject. The word of the limit that refused goes to the audit record only (`status_code`).
//! - **One write per admit.** The first state of a bucket is created, and each admit after it is one conditional update. A
//!   request refused for an empty bucket writes nothing: the bucket is read from what this process last saw, which can only be
//!   fuller than the store's (every other instance only empties it), so a refusal made from it is never wrong. When a write finds
//!   the bucket moved, it reads the bucket and tries again, a few times; a bucket that stays contended refuses. The requests of
//!   one process take turns on a bucket, so that only other instances contend for it.
//! - **A store that fails fails closed:** the request is refused with 503, as the discovery document is, and never let through
//!   unbounded.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::{HeaderMap, HeaderValue};
use sluis_kit::{Client, dial};
use sluis_proto::sluis::config::v2alpha1::InstallationClient;
use sluis_proto::sluis::key::v2alpha1::{KeyServiceClient, MacRequest};
use sluis_store::ratebound::{Limits, Rate, RateBoundKind};
use sluis_store::ratewindow::{Conflict, RateWindows};
use sluis_store::{Kind, Store};
use tokio::sync::Mutex;

use crate::Sockets;
use crate::known::{Counted, Known};
use crate::refuse::Refuse;
use crate::routes::Socket;

/// The label of the keyed hash of a source address. key@ binds it into the input, so no other use of the `mac` key makes
/// the same hash of the same bytes.
const ADDRESS_LABEL: &str = "sluis-rate-address-v1";
/// The label of the keyed hash of a user code that a person entered, so that the item holds no code.
const USER_CODE_LABEL: &str = "sluis-rate-user-code-v1";
/// The consonants a user code is made of (RFC 8628 section 6.1) and its length: session's `userCodeAlphabet`.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LEN: usize = 8;

/// How long the limits and the declared clients that were read are kept: a tightened bound takes effect within it.
const KEEP: Duration = Duration::from_secs(5);
/// How long a read of the store, or a call of key@, may take.
const READ: Duration = Duration::from_secs(5);
/// How many times an admit reads a bucket that moved and tries again.
const ATTEMPTS: usize = 5;
/// The most buckets this process remembers.
const SEEN_MAX: usize = 8192;
/// The most pages of clients that are read: a list that does not end is a store that does not answer as it should.
const PAGES_MAX: usize = 100;
/// The longest client id taken from a request: the store's longest id part.
const CLIENT_ID_MAX: usize = 128;

/// The limits, by the word the audit record gives for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limit {
    TokenClient,
    TokenAddress,
    AuthorizeClient,
    AuthorizeAddress,
    RecoveryAddress,
    DeviceAddress,
    DeviceEntryAddress,
    DeviceUserCode,
    KvAddress,
    SessionsAddress,
    ConsoleAddress,
    ConsoleSignIn,
    CredentialsAddress,
}

impl Limit {
    /// The word of the limit in a bucket id.
    const fn word(self) -> &'static str {
        match self {
            Self::TokenClient => "token-client",
            Self::TokenAddress => "token-address",
            Self::AuthorizeClient => "authorize-client",
            Self::AuthorizeAddress => "authorize-address",
            Self::RecoveryAddress => "recovery-address",
            Self::DeviceAddress => "device-address",
            Self::DeviceEntryAddress => "device-entry-address",
            Self::DeviceUserCode => "device-user-code",
            Self::KvAddress => "kv-address",
            Self::SessionsAddress => "sessions-address",
            Self::ConsoleAddress => "console-address",
            Self::ConsoleSignIn => "console-sign-in",
            Self::CredentialsAddress => "credentials-address",
        }
    }

    /// The refusal of a request past the limit: 429 with the fixed body, and the word of the limit for the audit record.
    const fn over(self) -> Refuse {
        Refuse::new(
            429,
            match self {
                Self::TokenClient => "rate_token_client",
                Self::TokenAddress => "rate_token_address",
                Self::AuthorizeClient => "rate_authorize_client",
                Self::AuthorizeAddress => "rate_authorize_address",
                Self::RecoveryAddress => "rate_recovery_address",
                Self::DeviceAddress => "rate_device_address",
                Self::DeviceEntryAddress => "rate_device_entry_address",
                Self::DeviceUserCode => "rate_device_user_code",
                Self::KvAddress => "rate_kv_address",
                Self::SessionsAddress => "rate_sessions_address",
                Self::ConsoleAddress => "rate_console_address",
                Self::ConsoleSignIn => "rate_console_sign_in",
                Self::CredentialsAddress => "rate_credentials_address",
            },
        )
    }

    fn rate(self, l: &Limits) -> Rate {
        match self {
            Self::TokenClient => l.token_client,
            Self::TokenAddress => l.token_address,
            Self::AuthorizeClient => l.authorize_client,
            Self::AuthorizeAddress => l.authorize_address,
            Self::RecoveryAddress => l.recovery_address,
            Self::DeviceAddress => l.device_address,
            Self::DeviceEntryAddress => l.device_entry_address,
            Self::DeviceUserCode => l.device_user_code,
            Self::KvAddress => l.kv_address,
            Self::SessionsAddress => l.sessions_address,
            // One number for both: what one operator may do does not depend on how `entry` counts it.
            Self::ConsoleAddress | Self::ConsoleSignIn => l.console_address,
            Self::CredentialsAddress => l.credentials_address,
        }
    }
}

/// What the bucket of one limit holds after an admit, by the arithmetic below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Level {
    pub milli_tokens: u64,
    pub at_ms: i64,
}

/// A typed user code in its normal form, as session reads it (RFC 8628 section 6.1): case, a hyphen and a space do not
/// matter. `None` for what is no user code.
fn normal_user_code(typed: &str) -> Option<Vec<u8>> {
    let code: Vec<u8> = typed
        .bytes()
        .filter(|c| !matches!(c, b'-' | b' '))
        .map(|c| c.to_ascii_uppercase())
        .take(USER_CODE_LEN + 1)
        .collect();
    (code.len() == USER_CODE_LEN && code.iter().all(|c| USER_CODE_ALPHABET.contains(c)))
        .then_some(code)
}

/// A token, in the thousandths that a level counts.
const TOKEN: u64 = 1000;

/// The level of a bucket at `now_ms`: the tokens it held at its last state, plus the refill since, and never more than the
/// size of the bucket. A bucket that is not there is full, and so is one whose last state is a whole window old. A clock that
/// went back adds nothing.
pub(crate) fn refilled(state: Option<Level>, rate: Rate, now_ms: i64) -> u64 {
    let cap = u64::from(rate.limit) * TOKEN;
    let Some(s) = state else { return cap };
    let elapsed = u128::try_from(now_ms.saturating_sub(s.at_ms)).unwrap_or(0);
    let window = rate.window.as_millis().max(1);
    // limit tokens per window, in thousandths: elapsed ms * limit * 1000 / window ms.
    let add = elapsed.saturating_mul(u128::from(cap)) / window;
    let level = u128::from(s.milli_tokens).saturating_add(add);
    u64::try_from(level.min(u128::from(cap))).unwrap_or(cap)
}

/// Takes one token. `None` when the bucket holds less than one.
pub(crate) fn take(state: Option<Level>, rate: Rate, now_ms: i64) -> Option<Level> {
    let level = refilled(state, rate, now_ms);
    let left = level.checked_sub(TOKEN)?;
    // The time of the new state never goes back, so an instance whose clock runs behind cannot refill a bucket by writing it.
    let at_ms = state.map_or(now_ms, |s| s.at_ms.max(now_ms));
    Some(Level {
        milli_tokens: left,
        at_ms,
    })
}

/// The time of the bucket: milliseconds since the Unix epoch, by the clock of this process.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

struct ClientKind;
impl Kind for ClientKind {
    type Id = String;
    type Value = InstallationClient;
    const NAME: &'static str = "InstallationClient";
}

/// What was read from the store: the limits in force and the clients the installation declares.
#[derive(Clone)]
struct Settings {
    limits: Limits,
    clients: std::sync::Arc<HashSet<String>>,
}

/// What this process last saw of a bucket, and when the item is gone from the store.
#[derive(Clone, Copy)]
struct Seen {
    level: Level,
    version: u64,
    until_ms: i64,
}

/// Why a request was not admitted.
pub(crate) type Denied = Refuse;

pub(crate) struct Limiter {
    windows: Option<RateWindows>,
    bound: Option<Store<RateBoundKind>>,
    clients: Option<Store<ClientKind>>,
    keys: KeyServiceClient<sluis_kit::Transport>,
    settings: Mutex<Option<(Instant, Settings)>>,
    seen: StdMutex<HashMap<String, Seen>>,
    /// One turn at a time for each bucket in this process.
    turns: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    /// The sign-ins at the console with a bucket of their own.
    pub(crate) known: Known,
}

impl Limiter {
    pub(crate) fn new(s: &Sockets) -> Self {
        let store: Client = dial(&s.store);
        let key: Client = dial(&s.key);
        Self {
            windows: RateWindows::new(&store).ok(),
            bound: Store::new(store.clone()).ok(),
            clients: Store::new(store).ok(),
            keys: KeyServiceClient::new(key.transport(), key.config()),
            settings: Mutex::new(None),
            seen: StdMutex::new(HashMap::new()),
            turns: StdMutex::new(HashMap::new()),
            known: Known::new(),
        }
    }

    /// Counts a call of the API of the console: by its sign-in when `session` has accepted that one before, and by the source address
    /// otherwise. A known sign-in does not look at the bucket of the address, which a stranger there can have emptied.
    ///
    /// # Errors
    ///
    /// As [`Limiter::address`].
    pub(crate) async fn console(
        &self,
        headers: &HeaderMap,
        cookie: Option<&str>,
    ) -> Result<(), Denied> {
        if let Some(cookie) = cookie {
            let limit = Limit::ConsoleSignIn;
            let rate = limit.rate(&self.settings().await?.limits);
            match self.known.count(cookie, rate, now_ms()) {
                Counted::Admitted => {
                    note_admitted();
                    return Ok(());
                }
                Counted::Over => return Err(limit.over()),
                Counted::Unknown => {}
            }
        }
        self.address(Limit::ConsoleAddress, headers).await
    }

    /// Counts a request against the source address of `limit`. A request that carries no usable address is not counted.
    ///
    /// # Errors
    ///
    /// The refusal of the request: 429 past the limit, 503 when a bucket cannot be read or written.
    pub(crate) async fn address(&self, limit: Limit, headers: &HeaderMap) -> Result<(), Denied> {
        let Some(addr) = forwarded_address(headers) else {
            return Ok(());
        };
        let settings = self.settings().await?;
        let hash = self.hash(ADDRESS_LABEL, &addr).await?;
        self.admit(limit, &hash, limit.rate(&settings.limits)).await
    }

    /// Counts a request against the client it names (`client_id` of the request, or the user of a Basic header). Each socket
    /// has its own buckets per client, so what arrives on one takes nothing from the limit of a client on the other.
    ///
    /// # Errors
    ///
    /// As [`Limiter::address`].
    pub(crate) async fn client(
        &self,
        limit: Limit,
        socket: Socket,
        client_id: &str,
    ) -> Result<(), Denied> {
        let settings = self.settings().await?;
        // An undeclared client is refused by the actor behind, whatever it names: all of them share one bucket, so a
        // request cannot make a bucket by naming a client, and cannot spend the bucket of a client that is declared.
        let subject = match (socket, settings.clients.contains(client_id)) {
            (Socket::Forwarder, true) => format!("c/{client_id}"),
            (Socket::Forwarder, false) => "other".to_owned(),
            (Socket::Outside, true) => format!("c-outside/{client_id}"),
            (Socket::Outside, false) => "other-outside".to_owned(),
        };
        self.admit(limit, &subject, limit.rate(&settings.limits))
            .await
    }

    /// Counts an entry of a user code, whoever makes it (REQ-AUTHN-118), before session is asked whether the code exists, so
    /// that the answer past the bound says nothing of it. What cannot be a user code is not counted: session finds nothing
    /// under it, and the address bound holds its sender.
    ///
    /// # Errors
    ///
    /// As [`Limiter::address`].
    pub(crate) async fn user_code(&self, typed: &str) -> Result<(), Denied> {
        let Some(code) = normal_user_code(typed) else {
            return Ok(());
        };
        let settings = self.settings().await?;
        let hash = self.hash(USER_CODE_LABEL, &code).await?;
        let limit = Limit::DeviceUserCode;
        self.admit(limit, &hash, limit.rate(&settings.limits)).await
    }

    async fn settings(&self) -> Result<Settings, Denied> {
        // The lock is held across the read: concurrent callers wait for one read, not make many.
        let mut kept = self.settings.lock().await;
        if let Some((at, s)) = kept.as_ref()
            && at.elapsed() < KEEP
        {
            return Ok(s.clone());
        }
        match self.read_settings().await {
            Ok(s) => {
                *kept = Some((Instant::now(), s.clone()));
                Ok(s)
            }
            // A store that fails after it answered once: the last answer stands, and the read is tried again after the
            // time it is kept. With no answer at all there is nothing to bound by, and the request is refused.
            Err(e) => match kept.as_mut() {
                Some((at, s)) => {
                    *at = Instant::now();
                    Ok(s.clone())
                }
                None => Err(e),
            },
        }
    }

    async fn read_settings(&self) -> Result<Settings, Denied> {
        let down = Refuse::new(503, "rate_store");
        let (Some(bound), Some(clients)) = (&self.bound, &self.clients) else {
            return Err(down);
        };
        let limits = async {
            // The kind is optional: a boundary that declares none has no item, and the defaults stand. A listing is an
            // answer in either case; a read of an item that is not there would be a refusal that store@ audits.
            let (items, _) = tokio::time::timeout(READ, bound.list("", None))
                .await
                .map_err(|_| down)?
                .map_err(|_| down)?;
            Ok::<_, Refuse>(
                items
                    .first()
                    .map_or_else(Limits::default, |i| Limits::from_bound(&i.value)),
            )
        };
        let declared = async {
            let mut ids = HashSet::new();
            let mut page = None;
            for _ in 0..PAGES_MAX {
                let (items, next) = tokio::time::timeout(READ, clients.list("", page))
                    .await
                    .map_err(|_| down)?
                    .map_err(|_| down)?;
                ids.extend(items.into_iter().map(|i| i.id));
                match next {
                    Some(n) => page = Some(n),
                    None => return Ok(ids),
                }
            }
            Err(down)
        };
        let (limits, clients) = tokio::join!(limits, declared);
        Ok(Settings {
            limits: limits?,
            clients: std::sync::Arc::new(clients?),
        })
    }

    /// The id of the bucket of a source address or of a user code: `<hex of the first 128 bits of the keyed hash>`. key@ makes
    /// it, and it holds the input in no form.
    async fn hash(&self, label: &str, input: &[u8]) -> Result<String, Denied> {
        let down = Refuse::new(503, "rate_key");
        let resp = tokio::time::timeout(
            READ,
            self.keys.mac(MacRequest {
                purpose: "mac".into(),
                label: label.into(),
                input: input.to_vec(),
                ..MacRequest::default()
            }),
        )
        .await
        .map_err(|_| down)?
        .map_err(|_| down)?
        .into_owned();
        let mac: &[u8] = &resp.mac;
        if mac.len() < 16 {
            return Err(down);
        }
        Ok(mac[..16].iter().map(|b| format!("{b:02x}")).collect())
    }

    async fn admit(&self, limit: Limit, subject: &str, rate: Rate) -> Result<(), Denied> {
        let (Some(windows), id) = (&self.windows, format!("{}/{subject}", limit.word())) else {
            return Err(Refuse::new(503, "rate_store"));
        };
        // The requests of this process on one bucket write it one after the other: many at once, as from a proxy that
        // refreshes for each of its parallel requests, would else find it moved by each other until they are refused.
        let turn = self.turn(&id);
        let in_turn = async {
            let _turn = turn.lock().await;
            self.spend(windows, &id, limit, rate.clamped()).await
        };
        // One limit for the wait and the writing together: with a store that does not answer, the requests that wait are
        // refused with the one that writes, not one after the other.
        tokio::time::timeout(READ, in_turn)
            .await
            .unwrap_or(Err(Refuse::new(503, "rate_store")))
    }

    /// Takes one token from the bucket `id`, whose turn the caller holds.
    async fn spend(
        &self,
        windows: &RateWindows,
        id: &str,
        limit: Limit,
        rate: Rate,
    ) -> Result<(), Denied> {
        let down = Refuse::new(503, "rate_store");
        let ttl = rate.window;
        // Read once the turn is held: a token is counted at the time it is taken, not at the time it was asked for.
        let now = now_ms();
        let mut known = self.recall(id, now);
        for _ in 0..ATTEMPTS {
            let Some(next) = take(known.map(|s| s.level), rate, now) else {
                return Err(limit.over());
            };
            let written = match known {
                None => windows.create(id, next.milli_tokens, next.at_ms, ttl).await,
                Some(s) => {
                    windows
                        .update(id, next.milli_tokens, next.at_ms, s.version, ttl)
                        .await
                }
            };
            match written {
                Ok(b) => {
                    self.remember(
                        id,
                        Seen {
                            level: next,
                            version: b.version,
                            until_ms: now
                                .saturating_add(i64::try_from(ttl.as_millis()).unwrap_or(0)),
                        },
                        now,
                    );
                    note_admitted();
                    return Ok(());
                }
                Err(Conflict::Failed(_)) => return Err(down),
                Err(Conflict::Moved) => {
                    // The bucket is not as this process had it: read it, and take the token from what it holds.
                    known = match windows.get(id).await {
                        Ok(Some(b)) => Some(Seen {
                            level: Level {
                                milli_tokens: b.milli_tokens,
                                at_ms: b.at_ms,
                            },
                            version: b.version,
                            until_ms: now
                                .saturating_add(i64::try_from(ttl.as_millis()).unwrap_or(0)),
                        }),
                        Ok(None) => None,
                        Err(_) => return Err(down),
                    };
                    if let Some(s) = known {
                        self.remember(id, s, now);
                    } else {
                        self.forget(id);
                    }
                }
            }
        }
        // A bucket that stays contended is a flood on one subject.
        Err(limit.over())
    }

    /// The turn of the bucket `id`. Turns that nobody holds or waits for are dropped when there are many.
    fn turn(&self, id: &str) -> Arc<Mutex<()>> {
        let mut turns = self
            .turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if turns.len() >= SOURCES_MAX && !turns.contains_key(id) {
            turns.retain(|_, t| Arc::strong_count(t) > 1);
        }
        turns.entry(id.to_owned()).or_default().clone()
    }

    fn recall(&self, id: &str, now: i64) -> Option<Seen> {
        let seen = self.seen.lock().ok()?;
        seen.get(id).copied().filter(|s| s.until_ms > now)
    }

    fn remember(&self, id: &str, s: Seen, now: i64) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        if seen.len() >= SEEN_MAX && !seen.contains_key(id) {
            seen.retain(|_, v| v.until_ms > now);
            if seen.len() >= SEEN_MAX {
                return;
            }
        }
        seen.insert(id.to_owned(), s);
    }

    fn forget(&self, id: &str) {
        if let Ok(mut seen) = self.seen.lock() {
            seen.remove(id);
        }
    }
}

/// The source address of a request: the last address of `X-Forwarded-For`, which is the one the forwarder wrote. An
/// IPv4-mapped IPv6 address is the IPv4 address. `None` for a request with no such header or one that holds no address.
pub(crate) fn forwarded_ip(h: &HeaderMap) -> Option<IpAddr> {
    let last = h
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .rfind(|s| !s.is_empty())?;
    ip_of(last)
}

fn ip_of(text: &str) -> Option<IpAddr> {
    let text = text
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(text);
    Some(text.parse::<IpAddr>().ok()?.to_canonical())
}

/// Makes the headers of a request of the outside socket say the client's address as everything here reads it (ADR 0061): what
/// the request holds in `X-Forwarded-For` is the visitor's own and is removed, and the address of `CF-Connecting-IP`, which
/// the edge wrote, takes its place. `false` when the request does not have exactly one such header holding one address: such
/// a request is not served.
pub(crate) fn take_edge_address(h: &mut HeaderMap) -> bool {
    let mut all = h.get_all("cf-connecting-ip").iter();
    let address = match (all.next(), all.next()) {
        (Some(v), None) => v.to_str().ok().and_then(|v| ip_of(v.trim())),
        _ => None,
    };
    h.remove("x-forwarded-for");
    match address.and_then(|a| HeaderValue::from_str(&a.to_string()).ok()) {
        Some(v) => {
            h.insert("x-forwarded-for", v);
            true
        }
        None => false,
    }
}

tokio::task_local! {
    /// Whether a limit has counted the request of this task and admitted it.
    static ADMITTED: Cell<bool>;
}

fn note_admitted() {
    // Outside a request nobody asks.
    let _ = ADMITTED.try_with(|a| a.set(true));
}

/// Runs the handling of a request, and says whether a limit admitted it.
pub(crate) async fn counting<F: Future>(request: F) -> (F::Output, bool) {
    ADMITTED
        .scope(Cell::new(false), async {
            let out = request.await;
            (out, ADMITTED.with(Cell::get))
        })
        .await
}

/// What one source may send on the edge connector's socket, before anything else is read of a request: above the limit of any
/// one route, so that those are met first.
const SOURCE_RATE: Rate = Rate {
    limit: 600,
    window: Duration::from_secs(60),
};
/// The same for the sources of one IPv6 /48 together.
const SOURCE_WIDE_RATE: Rate = Rate {
    limit: 2400,
    window: Duration::from_secs(60),
};
/// What one source may send to the routes of that socket that have no limit of their own and call an actor, which are one
/// limit: `/callback`, `/revoke` and `/userinfo`.
const DIRECT_RATE: Rate = Rate {
    limit: 60,
    window: Duration::from_secs(60),
};
/// The same for the sources of one IPv6 /48 together.
const DIRECT_WIDE_RATE: Rate = Rate {
    limit: 240,
    window: Duration::from_secs(60),
};
/// The kinds of call that go on to an actor. Each has its own total, so that one kind leaves the others their calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// `/token`, where tokens are signed.
    Token,
    /// The pages of a sign-in: `/authorize`, `/callback`, the passkey sign-in and the consent of an agent.
    SignIn,
    /// Every other route that calls an actor.
    Other,
}

const CLASSES: usize = 3;

impl Class {
    /// What all sources together may send of this kind. `/token` takes two calls a second: a call can make two signatures,
    /// so this stays below what signs the tokens of a node and leaves the larger part to the forwarder's socket.
    fn total(self) -> Rate {
        match self {
            Self::Token => per(30, 15),
            Self::SignIn => per(20, 20),
            Self::Other => per(10, 10),
        }
    }

    /// What one source may take of that total, so that one source never uses all of it: an IPv4 address, or for IPv6 the
    /// whole /48. Programs behind one address share it, and one may send a refresh for each of its parallel requests, so the
    /// share of `/token` takes twenty at once.
    fn share(self) -> Rate {
        match self {
            Self::Token => per(20, 20),
            Self::SignIn => per(10, 20),
            Self::Other => per(5, 10),
        }
    }
}

/// `limit` at once, filled again in `secs`.
fn per(limit: u32, secs: u64) -> Rate {
    Rate {
        limit,
        window: Duration::from_secs(secs),
    }
}

/// The requests of one source that are open at once.
const OPEN_MAX: u32 = 24;
/// The same for the sources of one IPv6 /48 together.
const OPEN_WIDE_MAX: u32 = 32;
/// The most sources that are counted at once.
const SOURCES_MAX: usize = 4096;

/// The counts of the edge connector's socket, in the memory of this process. A source is an address, and for IPv6 its /64.
#[derive(Default)]
pub(crate) struct Sources(StdMutex<Held>);

type Buckets = HashMap<Vec<u8>, Level>;

#[derive(Default)]
struct Held {
    every: Buckets,
    every_wide: Buckets,
    direct: Buckets,
    direct_wide: Buckets,
    share: [Buckets; CLASSES],
    total: [Option<Level>; CLASSES],
    open: HashMap<Vec<u8>, u32>,
    open_wide: HashMap<Vec<u8>, u32>,
}

/// One open request of a source, until it is dropped.
pub(crate) struct Open<'a> {
    sources: &'a Sources,
    source: Vec<u8>,
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        if let Ok(mut held) = self.sources.0.lock() {
            leave(&mut held.open, &self.source);
            if let Some(w) = wide_of(&self.source) {
                leave(&mut held.open_wide, w);
            }
        }
    }
}

fn leave(open: &mut HashMap<Vec<u8>, u32>, key: &[u8]) {
    if let Some(n) = open.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            open.remove(key);
        }
    }
}

impl Sources {
    /// Counts a request of the source that the headers name, by its address and, for IPv6, by its /48 too.
    pub(crate) fn admit(&self, headers: &HeaderMap) -> bool {
        forwarded_address(headers).is_none_or(|source| self.admit_at(&source, now_ms()))
    }

    /// Counts a call that is to go on to an actor: for a `direct` route, one that has no limit of its own, against its source
    /// first; then against the source's share of the total of its class, and against that total. The error is the reason for
    /// the audit record.
    pub(crate) fn admit_call(
        &self,
        headers: &HeaderMap,
        class: Class,
        direct: bool,
    ) -> Result<(), &'static str> {
        self.call_at(
            forwarded_address(headers).as_deref(),
            class,
            direct,
            now_ms(),
        )
    }

    fn call_at(
        &self,
        source: Option<&[u8]>,
        class: Class,
        direct: bool,
        now: i64,
    ) -> Result<(), &'static str> {
        if direct && source.is_some_and(|s| !self.direct_at(s, now)) {
            return Err("rate_outside_route_address");
        }
        if source.is_some_and(|s| !self.share_at(s, class, now)) {
            return Err("rate_outside_share");
        }
        if !self.total_at(class, now) {
            return Err("rate_outside_total");
        }
        Ok(())
    }

    /// Takes a place for a request of the source that the headers name; `None` while it holds [`OPEN_MAX`], or its IPv6 /48
    /// holds [`OPEN_WIDE_MAX`].
    pub(crate) fn open(&self, headers: &HeaderMap) -> Option<Open<'_>> {
        let source = forwarded_address(headers)?;
        let mut held = self.0.lock().ok()?;
        if held.open.get(&source).is_some_and(|n| *n >= OPEN_MAX) {
            return None;
        }
        if let Some(w) = wide_of(&source) {
            let n = held.open_wide.entry(w.to_vec()).or_insert(0);
            if *n >= OPEN_WIDE_MAX {
                return None;
            }
            *n += 1;
        }
        *held.open.entry(source.clone()).or_insert(0) += 1;
        Some(Open {
            sources: self,
            source,
        })
    }

    fn admit_at(&self, source: &[u8], now: i64) -> bool {
        let Ok(mut held) = self.0.lock() else {
            return true;
        };
        count(&mut held.every, source, SOURCE_RATE, now)
            && wide_of(source).is_none_or(|w| count(&mut held.every_wide, w, SOURCE_WIDE_RATE, now))
    }

    fn direct_at(&self, source: &[u8], now: i64) -> bool {
        let Ok(mut held) = self.0.lock() else {
            return true;
        };
        count(&mut held.direct, source, DIRECT_RATE, now)
            && wide_of(source)
                .is_none_or(|w| count(&mut held.direct_wide, w, DIRECT_WIDE_RATE, now))
    }

    fn share_at(&self, source: &[u8], class: Class, now: i64) -> bool {
        let Ok(mut held) = self.0.lock() else {
            return true;
        };
        let key = wide_of(source).unwrap_or(source);
        count(&mut held.share[class as usize], key, class.share(), now)
    }

    fn total_at(&self, class: Class, now: i64) -> bool {
        let Ok(mut held) = self.0.lock() else {
            return true;
        };
        match take(held.total[class as usize], class.total(), now) {
            Some(next) => {
                held.total[class as usize] = Some(next);
                true
            }
            None => false,
        }
    }
}

/// The /48 of an IPv6 source: the tag byte and six bytes of the address. An IPv4 source has none.
fn wide_of(source: &[u8]) -> Option<&[u8]> {
    source.get(..7).filter(|_| source.first() == Some(&6))
}

/// Takes one token of the bucket of `key`. With every place taken by a key that is still counted, a further key is not
/// counted here: the limits of the routes and the total bound it.
fn count(buckets: &mut Buckets, key: &[u8], rate: Rate, now: i64) -> bool {
    if buckets.len() >= SOURCES_MAX && !buckets.contains_key(key) {
        let full = u64::from(rate.limit) * TOKEN;
        buckets.retain(|_, l| refilled(Some(*l), rate, now) < full);
        if buckets.len() >= SOURCES_MAX {
            return true;
        }
    }
    match take(buckets.get(key).copied(), rate, now) {
        Some(next) => {
            buckets.insert(key.to_vec(), next);
            true
        }
        None => false,
    }
}

/// The bytes that stand for the source address ([`forwarded_ip`]) in the keyed hash. A tag byte names the family, so no IPv4
/// address makes the bytes of an IPv6 one. An IPv6 address counts as its /64, which is what one subscriber is given.
pub(crate) fn forwarded_address(h: &HeaderMap) -> Option<Vec<u8>> {
    Some(match forwarded_ip(h)? {
        IpAddr::V4(a) => [&[4u8][..], &a.octets()].concat(),
        IpAddr::V6(a) => [&[6u8][..], &prefix64(a)].concat(),
    })
}

fn prefix64(a: Ipv6Addr) -> [u8; 8] {
    let o = a.octets();
    [o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
}

/// The client id of a token or authorization request: the `client_id` parameter, or when there is none the user of a Basic
/// `Authorization` header (RFC 6749 section 2.3.1: form-urlencoded). Only the part before the colon is read, and it is
/// bounded; what follows it is never taken. An id that is not a usable string is empty, which is the bucket of the clients the
/// installation does not declare.
pub(crate) fn client_of(param: &str, authorization: &str) -> String {
    if !param.is_empty() {
        return bounded(param);
    }
    let Some(b64) = authorization
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("basic "))
        .and_then(|_| authorization.get(6..))
    else {
        return String::new();
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return String::new();
    };
    let user = raw.split(|b| *b == b':').next().unwrap_or(&[]);
    let Some(user) = form_decode(user) else {
        return String::new();
    };
    bounded(&user)
}

/// The client id that a client assertion names, to count a request of `private_key_jwt` that sends no `client_id`: its
/// `sub`, which nothing has verified, like the other two. An assertion that names none is empty.
pub(crate) fn client_of_assertion(assertion: &str) -> String {
    let Some(claims) = assertion
        .split('.')
        .nth(1)
        .and_then(|p| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p)
                .ok()
        })
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return String::new();
    };
    claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .map_or_else(String::new, bounded)
}

fn bounded(s: &str) -> String {
    if s.len() > CLIENT_ID_MAX {
        String::new()
    } else {
        s.to_owned()
    }
}

/// `application/x-www-form-urlencoded` of one value: `+` is a space and `%XX` a byte. `None` for a bad escape or text that is
/// not UTF-8.
fn form_decode(b: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = b.get(i + 1..i + 3)?;
                let h = std::str::from_utf8(h).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    const R: Rate = Rate {
        limit: 3,
        window: Duration::from_secs(60),
    };

    fn lv(milli: u64, at: i64) -> Option<Level> {
        Some(Level {
            milli_tokens: milli,
            at_ms: at,
        })
    }

    #[test]
    fn a_bucket_that_is_not_there_is_full_and_takes_a_token() {
        assert_eq!(refilled(None, R, 5), 3000);
        assert_eq!(take(None, R, 5), lv(2000, 5));
    }

    #[test]
    fn a_bucket_gives_its_limit_and_then_refuses_until_it_refills() {
        let mut s = None;
        for i in 0..3 {
            s = take(s, R, 1000 + i);
            assert!(s.is_some(), "token {i}");
        }
        assert_eq!(take(s, R, 1003), None);
        // 3 tokens per 60 s is a token every 20 s.
        assert_eq!(take(s, R, 1000 + 19_999), None);
        let s = take(s, R, 1002 + 20_000).expect("a token has come back");
        assert!(s.milli_tokens < TOKEN);
    }

    #[test]
    fn a_bucket_never_holds_more_than_its_size() {
        assert_eq!(refilled(lv(1500, 0), R, 10 * 60_000), 3000);
        // A limit lowered under a fuller bucket cuts it to the new size.
        assert_eq!(refilled(lv(50_000, 0), R, 0), 3000);
    }

    #[test]
    fn a_clock_that_went_back_adds_nothing_and_does_not_move_the_state_back() {
        let s = lv(500, 10_000);
        assert_eq!(refilled(s, R, 5_000), 500);
        assert_eq!(take(s, R, 5_000), None);
        let s = lv(2500, 10_000);
        let t = take(s, R, 5_000).unwrap();
        assert_eq!(t.at_ms, 10_000);
        assert_eq!(t.milli_tokens, 1500);
    }

    #[test]
    fn a_long_window_and_a_big_limit_do_not_overflow() {
        let r = Rate {
            limit: 100_000,
            window: Duration::from_secs(3600),
        };
        assert_eq!(refilled(lv(0, 0), r, i64::MAX), 100_000_000);
        assert_eq!(refilled(lv(u64::MAX, 0), r, i64::MAX), 100_000_000);
    }

    fn headers(v: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for x in v {
            h.append("x-forwarded-for", HeaderValue::from_str(x).unwrap());
        }
        h
    }

    #[test]
    fn the_address_is_the_last_one_the_forwarder_wrote() {
        let a = forwarded_address(&headers(&["203.0.113.9"])).unwrap();
        assert_eq!(a, [4, 203, 0, 113, 9]);
        // What a client wrote in front is never read.
        let b = forwarded_address(&headers(&["198.51.100.1, 203.0.113.9"])).unwrap();
        assert_eq!(a, b);
        let c = forwarded_address(&headers(&["198.51.100.1", "203.0.113.9"])).unwrap();
        assert_eq!(a, c);
        assert_eq!(forwarded_address(&headers(&["203.0.113.9, "])).unwrap(), a);
    }

    #[test]
    fn an_ipv6_address_counts_as_its_64_and_a_mapped_one_as_ipv4() {
        let a = forwarded_address(&headers(&["2001:db8:1:2:aaaa:bbbb:cccc:dddd"])).unwrap();
        let b = forwarded_address(&headers(&["[2001:db8:1:2::1]"])).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, [6, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]);
        let c = forwarded_address(&headers(&["2001:db8:1:3::1"])).unwrap();
        assert_ne!(a, c);
        assert_eq!(
            forwarded_address(&headers(&["::ffff:203.0.113.9"])).unwrap(),
            [4, 203, 0, 113, 9]
        );
    }

    /// What a person is shown is the whole address, not the /64 that a limit counts.
    #[test]
    fn the_address_of_a_device_is_the_whole_one_in_one_form() {
        for (header, want) in [
            ("198.51.100.1, 203.0.113.9", "203.0.113.9"),
            ("::ffff:203.0.113.9", "203.0.113.9"),
            ("[2001:DB8:0:0::1]", "2001:db8::1"),
            (
                "2001:db8:1:2:aaaa:bbbb:cccc:dddd",
                "2001:db8:1:2:aaaa:bbbb:cccc:dddd",
            ),
        ] {
            let ip = forwarded_ip(&headers(&[header])).unwrap();
            assert_eq!(ip.to_string(), want);
        }
        assert_eq!(forwarded_ip(&headers(&["203.0.113.9:443"])), None);
    }

    #[test]
    fn a_request_with_no_usable_address_has_none() {
        assert_eq!(forwarded_address(&HeaderMap::new()), None);
        for bad in [
            "",
            "unknown",
            "203.0.113.9:443",
            "203.0.113",
            "a, b",
            "999.1.1.1",
        ] {
            assert_eq!(forwarded_address(&headers(&[bad])), None, "{bad:?}");
        }
    }

    /// On the outside socket the address is what the edge wrote, and nothing a visitor wrote in `X-Forwarded-For` is left.
    #[test]
    fn the_address_of_the_edge_replaces_what_the_request_says_of_itself() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (&["203.0.113.9"], Some("203.0.113.9")),
            (&[" 203.0.113.9 "], Some("203.0.113.9")),
            (&["198.51.100.1", "203.0.113.9"], None),
            (&["203.0.113.9", "203.0.113.9"], None),
            (&["198.51.100.1, 203.0.113.9"], None),
            (&["2001:db8::1"], Some("2001:db8::1")),
            (&["unknown"], None),
            (&["203.0.113.9:443"], None),
            (&[""], None),
            (&[], None),
        ];
        for (edge, want) in cases {
            let mut h = headers(&["192.0.2.66", "192.0.2.67"]);
            for v in *edge {
                h.append("cf-connecting-ip", HeaderValue::from_str(v).unwrap());
            }
            assert_eq!(take_edge_address(&mut h), want.is_some(), "{edge:?}");
            assert_eq!(
                forwarded_ip(&h).map(|a| a.to_string()).as_deref(),
                *want,
                "{edge:?}"
            );
            assert!(h.get_all("x-forwarded-for").iter().count() <= 1);
        }
    }

    #[test]
    fn a_source_has_its_count_and_an_ipv6_source_is_its_network() {
        let sources = Sources::default();
        let of = |a: &str| forwarded_address(&headers(&[a])).unwrap();
        let first = of("203.0.113.9");
        assert!((0..600).all(|_| sources.admit_at(&first, 1_000)));
        assert!(!sources.admit_at(&first, 1_000));
        assert!(sources.admit_at(&of("203.0.113.10"), 1_000));
        // A tenth of a second fills one request again.
        assert!(sources.admit_at(&first, 1_100));
        assert!(!sources.admit_at(&first, 1_100));
        assert_eq!(of("2001:db8::1"), of("2001:db8::ffff:1"));
        assert_ne!(of("2001:db8::1"), of("2001:db8:0:1::1"));
    }

    #[test]
    fn the_networks_of_one_48_share_a_larger_count() {
        let sources = Sources::default();
        let of = |n: u32| forwarded_address(&headers(&[&format!("2001:db8:1:{n:x}::1")])).unwrap();
        // Four networks take their own 60 of /callback, /revoke and /userinfo; a fifth finds the 240 of the /48 used up.
        for n in 0..4 {
            assert!((0..60).all(|_| sources.direct_at(&of(n), 1_000)));
            assert!(!sources.direct_at(&of(n), 1_000));
        }
        assert!(!sources.direct_at(&of(4), 1_000));
        let other = forwarded_address(&headers(&["2001:db8:2::1"])).unwrap();
        assert!(sources.direct_at(&other, 1_000));
        // The same for everything that a source sends: 2400.
        for n in 0..4 {
            assert!((0..600).all(|_| sources.admit_at(&of(n), 1_000)));
        }
        assert!(!sources.admit_at(&of(4), 1_000));
        assert!(sources.admit_at(&other, 1_000));
    }

    #[test]
    fn what_goes_on_to_an_actor_has_a_total_by_class_and_a_share_by_source() {
        let sources = Sources::default();
        let token = Class::Token;
        assert!((0..30).all(|_| sources.total_at(token, 1_000)));
        assert!(!sources.total_at(token, 1_000));
        // The other classes have their own.
        assert!((0..20).all(|_| sources.total_at(Class::SignIn, 1_000)));
        assert!(!sources.total_at(Class::SignIn, 1_000));
        assert!((0..10).all(|_| sources.total_at(Class::Other, 1_000)));
        assert!(!sources.total_at(Class::Other, 1_000));
        // Half a second fills one call at /token again, and one second a page of a sign-in.
        assert!(sources.total_at(token, 1_500));
        assert!(!sources.total_at(Class::SignIn, 1_500));
        assert!(sources.total_at(Class::SignIn, 2_000));

        // One source takes its share of a class at once; another source finds the rest.
        let sources = Sources::default();
        let of = |s: &str| forwarded_address(&headers(&[s])).unwrap();
        let (a, b, c) = (of("203.0.113.9"), of("203.0.113.10"), of("203.0.113.11"));
        let call = |s: &[u8], class, now| sources.call_at(Some(s), class, false, now);
        assert!((0..20).all(|_| call(&a, token, 0).is_ok()));
        assert_eq!(call(&a, token, 0), Err("rate_outside_share"));
        assert!((0..10).all(|_| call(&b, token, 0).is_ok()));
        assert_eq!(call(&c, token, 0), Err("rate_outside_total"));
        assert!((0..10).all(|_| call(&a, Class::SignIn, 0).is_ok()));
        assert_eq!(call(&a, Class::SignIn, 0), Err("rate_outside_share"));
        assert!((0..5).all(|_| call(&a, Class::Other, 0).is_ok()));
        assert_eq!(call(&a, Class::Other, 0), Err("rate_outside_share"));
        // A second fills one call of a share at /token again.
        assert_eq!(call(&a, token, 1_000), Ok(()));

        // The networks of one IPv6 /48 have one share.
        let sources = Sources::default();
        let of = |n: u32| forwarded_address(&headers(&[&format!("2001:db8:1:{n:x}::1")])).unwrap();
        assert!((0..20).all(|n| sources.call_at(Some(&of(n)), token, false, 0).is_ok()));
        assert_eq!(
            sources.call_at(Some(&of(20)), token, false, 0),
            Err("rate_outside_share")
        );

        // The routes with no limit of their own are counted first, also when the share refuses.
        let sources = Sources::default();
        let a = forwarded_address(&headers(&["203.0.113.9"])).unwrap();
        assert!(
            (0..60).all(|_| sources.call_at(Some(&a), Class::Other, true, 0)
                != Err("rate_outside_route_address"))
        );
        assert_eq!(
            sources.call_at(Some(&a), Class::Other, true, 0),
            Err("rate_outside_route_address")
        );
    }

    #[test]
    fn a_source_and_its_48_have_their_open_requests() {
        let sources = Sources::default();
        let first = headers(&["203.0.113.9"]);
        let mut open: Vec<_> = (0..24).map(|_| sources.open(&first).unwrap()).collect();
        assert!(sources.open(&first).is_none());
        assert!(sources.open(&headers(&["203.0.113.10"])).is_some());
        open.pop();
        assert!(sources.open(&first).is_some());

        let of = |n: u32| headers(&[&format!("2001:db8:1:{n:x}::1")]);
        let mut wide: Vec<_> = (0..32)
            .map(|i| sources.open(&of(i / 24)).unwrap())
            .collect();
        assert!(sources.open(&of(2)).is_none());
        assert!(sources.open(&headers(&["2001:db8:2::1"])).is_some());
        wide.pop();
        assert!(sources.open(&of(2)).is_some());
    }

    #[test]
    fn the_client_is_the_parameter_or_the_user_of_a_basic_header() {
        assert_eq!(client_of("sluis-cli", ""), "sluis-cli");
        // "sluis-cli:secret"
        assert_eq!(client_of("", "Basic c2x1aXMtY2xpOnNlY3JldA=="), "sluis-cli");
        assert_eq!(client_of("", "basic c2x1aXMtY2xpOnNlY3JldA=="), "sluis-cli");
        // The parameter wins.
        assert_eq!(
            client_of("other", "Basic c2x1aXMtY2xpOnNlY3JldA=="),
            "other"
        );
        // "my%2Dclient:s" and a user with a plus
        assert_eq!(client_of("", "Basic bXklMkRjbGllbnQ6cw=="), "my-client");
        // Not Basic, not base64, no colon, too long: no client.
        assert_eq!(client_of("", "Bearer abc"), "");
        assert_eq!(client_of("", "Basic !!!"), "");
        assert_eq!(client_of("", ""), "");
        assert_eq!(client_of(&"a".repeat(129), ""), "");
        // The sub of a client assertion, {"sub":"my-client"}, and nothing for what is no assertion.
        assert_eq!(
            client_of_assertion("e30.eyJzdWIiOiJteS1jbGllbnQifQ.c2ln"),
            "my-client"
        );
        for none in ["", "e30", "e30.!!!.c2ln", "e30.e30.c2ln", "e30.WzFd.c2ln"] {
            assert_eq!(client_of_assertion(none), "", "{none}");
        }
    }
}
