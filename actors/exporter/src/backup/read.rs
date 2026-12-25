//! Reading every backed-up kind, as store@ holds it: sealed values stay sealed and hashed ones stay hashes
//! (REQ-BACKUP-046). The job reads with the raw store service, because the typed client drops the declared indexes.
//!
//! The store has no read at one point in time, so the **order is a safety property**: the values first, the data key wraps
//! after them, so that the wrap of a value that was read is read after it, and the revocations and deletions last. The
//! tenants of a kind come from the state block's `ListTenants`, and are asked for again at the end: a tenant that appeared
//! meanwhile is read too, in the same order.
//!
//! The items wait in a file of `work/`, not in memory: memory holds one page and, for each item, its address and place.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use atoom_blocks_state::atoom::state::v1alpha1::{ListTenantsRequest, StateServiceClient};
use buffa::Message as _;
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use sluis_backup::{Index, Item};
use sluis_kit::{BACKUP_ARCHIVE_MAX, Client, Transport, refusal_reason};
use sluis_proto::sluis::store::v2alpha1::{
    Consistency, Item as WireItem, ListRequest, StoreServiceClient,
};
use sluis_registry::Scope;

/// The kind of the data key wraps, read after the values.
const WRAPS: &str = "data-key-wrap";
/// The kinds of revocations and deletions, read last.
const LAST: [&str; 4] = [
    "key-revocation",
    "revocation",
    "ssh-revocation",
    "tombstone",
];
/// The items of one page of a listing: few, so that a page of large items stays small.
const PAGE: i32 = 16;
/// The tenants of one page.
const TENANTS_PAGE: i32 = 100;
/// The most bytes of one answer of store@.
const ANSWER_MAX: usize = 8 << 20;
/// How often one walk of a kind starts over because a page token was refused.
const RESTARTS: usize = 5;

/// Why the store was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    /// store@ did not answer, or refused.
    Store,
    /// The page tokens of a kind were refused again and again.
    Unstable,
    /// What was read cannot fit an archive.
    TooLarge,
    /// The file of `work/` failed, or an answer of store@ is not what it says.
    Io,
}

impl From<io::Error> for Fail {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// The items that were read, by kind and address. An item that was read twice is the later one.
pub struct Collected {
    spool: File,
    end: u64,
    bytes: usize,
    kinds: BTreeMap<String, BTreeMap<String, (u64, usize)>>,
}

impl Collected {
    fn new(spool: File, kinds: &[String]) -> Self {
        Self {
            spool,
            end: 0,
            bytes: 0,
            kinds: kinds.iter().map(|k| (k.clone(), BTreeMap::new())).collect(),
        }
    }

    fn put(&mut self, kind: &str, address: String, item: &[u8]) -> Result<(), Fail> {
        self.spool.seek(SeekFrom::Start(self.end))?;
        self.spool.write_all(item)?;
        let entries = self.kinds.get_mut(kind).ok_or(Fail::Io)?;
        if let Some((_, old)) = entries.insert(address, (self.end, item.len())) {
            self.bytes -= old;
        }
        self.bytes += item.len();
        self.end += item.len() as u64;
        // An archive holds each value in base64 and more beside it, so it is never smaller than this.
        if self.bytes > BACKUP_ARCHIVE_MAX {
            return Err(Fail::TooLarge);
        }
        Ok(())
    }

    /// The kinds, each with its items in the order of their addresses.
    pub fn kinds(&self) -> impl Iterator<Item = (&str, Vec<(&str, u64, usize)>)> {
        self.kinds.iter().map(|(k, items)| {
            let items = items
                .iter()
                .map(|(a, (at, len))| (a.as_str(), *at, *len))
                .collect();
            (k.as_str(), items)
        })
    }

    /// The item at `address` that was spooled at `at`.
    pub fn item(mut spool: &File, address: &str, at: u64, len: usize) -> Result<Item, Fail> {
        let mut bytes = vec![0; len];
        spool.seek(SeekFrom::Start(at))?;
        spool.read_exact(&mut bytes)?;
        let w = WireItem::decode_from_slice(&bytes).map_err(|_| Fail::Io)?;
        let expires_at = match w.expires_at.as_option() {
            None => None,
            Some(t) => match serde_json::to_value(t) {
                Ok(serde_json::Value::String(s)) => Some(s),
                _ => return Err(Fail::Io),
            },
        };
        Ok(Item {
            address: address.to_owned(),
            version: w.version,
            value: w.value,
            expires_at,
            indexes: w
                .indexes
                .into_iter()
                .map(|i| Index {
                    name: i.name,
                    value: i.value,
                })
                .collect(),
        })
    }

    /// The spool, for [`Collected::item`].
    pub fn spool(&self) -> io::Result<File> {
        self.spool.try_clone()
    }
}

/// The reader of the store.
pub struct Reader {
    store: StoreServiceClient<Transport>,
    state: StateServiceClient<Transport>,
    boundary: String,
}

fn said(kind: &str, call: &str, e: &ConnectError) -> Fail {
    // The code and the reason: never the message of a refusal, and no value.
    tracing::warn!(kind, call, code = e.code.as_str(), reason = ?refusal_reason(e), "store@ was not read");
    Fail::Store
}

/// Whether a call was refused for its page token: the token is bound to one instance of store@ and lives five minutes.
fn stale(token: &str, e: &ConnectError) -> bool {
    !token.is_empty() && e.code == ErrorCode::InvalidArgument
}

enum Walk {
    Done(BTreeSet<String>),
    Again,
}

impl Reader {
    #[must_use]
    pub fn new(store: &Client, boundary: &str) -> Self {
        let config = store.config().with_default_max_message_size(ANSWER_MAX);
        Self {
            store: StoreServiceClient::new(store.transport(), config.clone()),
            state: StateServiceClient::new(store.transport(), config),
            boundary: boundary.to_owned(),
        }
    }

    /// The items of one kind of one tenant (empty for a kind with none) in `into`, or `false` to start the kind over.
    async fn list(&self, kind: &str, tenant: &str, into: &mut Collected) -> Result<bool, Fail> {
        let mut token = String::new();
        loop {
            let asked = self
                .store
                .list(ListRequest {
                    kind: kind.to_owned(),
                    tenant: tenant.to_owned(),
                    page_size: PAGE,
                    page_token: token.clone(),
                    consistency: Consistency::LINEARIZABLE.into(),
                    ..ListRequest::default()
                })
                .await;
            let page = match asked {
                Ok(p) => p.into_owned(),
                Err(e) if stale(&token, &e) => return Ok(false),
                Err(e) => return Err(said(kind, "list", &e)),
            };
            for item in &page.items {
                let tenant = match item.address.tenant.as_str() {
                    "" => "-",
                    t => t,
                };
                let address = format!("{}/{tenant}/{kind}/{}", self.boundary, item.address.id);
                into.put(kind, address, &item.encode_to_vec())?;
            }
            if page.next_page_token.is_empty() {
                return Ok(true);
            }
            token = page.next_page_token;
        }
    }

    /// Every tenant of a kind, or `None` to start the kind over. A kind with no tenant has the one empty name. Only an
    /// empty token ends the walk: a page may be empty and still go on.
    async fn tenants(&self, kind: &str, scope: Scope) -> Result<Option<BTreeSet<String>>, Fail> {
        if scope == Scope::Boundary {
            return Ok(Some(BTreeSet::from([String::new()])));
        }
        let (mut token, mut all) = (String::new(), BTreeSet::new());
        loop {
            let asked = self
                .state
                .list_tenants(ListTenantsRequest {
                    kind: kind.to_owned(),
                    page_size: TENANTS_PAGE,
                    page_token: token.clone(),
                    ..ListTenantsRequest::default()
                })
                .await;
            let page = match asked {
                Ok(p) => p.into_owned(),
                Err(e) if stale(&token, &e) => return Ok(None),
                Err(e) => return Err(said(kind, "list_tenants", &e)),
            };
            all.extend(page.tenants);
            if page.next_page_token.is_empty() {
                return Ok(Some(all));
            }
            token = page.next_page_token;
        }
    }

    async fn walk(
        &self,
        kind: &str,
        scope: Scope,
        skip: &BTreeSet<String>,
        into: &mut Collected,
    ) -> Result<Walk, Fail> {
        let Some(tenants) = self.tenants(kind, scope).await? else {
            return Ok(Walk::Again);
        };
        let new: BTreeSet<String> = tenants.difference(skip).cloned().collect();
        for tenant in &new {
            if !self.list(kind, tenant, into).await? {
                return Ok(Walk::Again);
            }
        }
        Ok(Walk::Done(new))
    }

    /// Reads the tenants of `kind` that are not in `skip`, and gives their names.
    async fn kind(
        &self,
        kind: &str,
        scope: Scope,
        skip: &BTreeSet<String>,
        into: &mut Collected,
    ) -> Result<BTreeSet<String>, Fail> {
        for _ in 0..=RESTARTS {
            if let Walk::Done(read) = self.walk(kind, scope, skip, into).await? {
                return Ok(read);
            }
            tracing::info!(kind, "a page token was refused; the kind is read again");
        }
        Err(Fail::Unstable)
    }

    /// Every item of the kinds of `kinds` (by segment), spooled into `spool`.
    ///
    /// # Errors
    ///
    /// [`Fail`].
    pub async fn read(&self, kinds: &[String], spool: File) -> Result<Collected, Fail> {
        let mut into = Collected::new(spool, kinds);
        let mut order: Vec<(&str, Scope)> = Vec::with_capacity(kinds.len());
        for k in kinds {
            let row = sluis_registry::kind_by_segment(k).ok_or(Fail::Io)?;
            order.push((row.segment, row.scope));
        }
        // Values, then wraps, then revocations and deletions; the sort keeps the registry's order inside each.
        let phase = |k: &str| {
            if LAST.contains(&k) {
                2
            } else {
                u8::from(k == WRAPS)
            }
        };
        order.sort_by_key(|(k, _)| phase(k));

        let none = BTreeSet::new();
        let mut seen: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (kind, scope) in &order {
            let read = self.kind(kind, *scope, &none, &mut into).await?;
            seen.insert(kind, read);
        }
        // The tenants again. When one appeared, its items are read, and the wraps and the revocations and deletions are
        // read again after them, so that the order holds for what appeared too.
        let mut appeared = false;
        for (kind, scope) in &order {
            let skip = if phase(kind) > 0 && appeared {
                &none
            } else {
                seen.get(kind).unwrap_or(&none)
            };
            let new = self.kind(kind, *scope, skip, &mut into).await?;
            appeared |= phase(kind) < 2 && !new.is_empty();
        }
        Ok(into)
    }
}
