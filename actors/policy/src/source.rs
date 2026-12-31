//! Where the policy comes from: the config kinds `Policy`, `GrantVocabulary`, `KvStore`, `ProgramKeys` and `InstallationMinterTarget`, and the
//! trust domain of the `Boundary`, read through store@ (ADR 0007 "Cedar in a Rust actor"), and the reload that swaps a new set in.
//!
//! store@ has verified the signature of each config document before it serves it (ADR 0005
//! "Configuration loading"). `policy` validates what it is given again against the schema, and
//! refuses a set as a whole: a set that fails leaves the one in force in force.
//!
//! The first working version has no `Watch` (decision D-18), so a reload is a poll: the kinds are
//! read again every [`RELOAD_EVERY`] and the set is rebuilt only when what was read changed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use buffa::Message as _;
use sluis_kit::Client;
use sluis_proto::sluis::config::v2alpha1 as pb;
use sluis_proto::sluis::store::v2alpha1 as sv;
use sluis_store::{Error, Item, Kind, Store, segment_of};

use crate::audit;
use crate::engine::{Engine, Inputs, LoadError, PolicyDoc};
use crate::mint::R2_HOLDER;
use crate::program::{Identity, Program};
use crate::service::Service;

/// How often the config kinds are read again.
pub const RELOAD_EVERY: Duration = Duration::from_secs(30);
/// The most pages of a kind that are read: a kind of more is not a policy, it is a fault.
const PAGES_MAX: usize = 64;

/// The config kind `Policy`: one Cedar file, the id is the file's id.
pub struct PolicyKind;

impl Kind for PolicyKind {
    type Id = String;
    type Value = pb::Policy;
    const NAME: &'static str = "Policy";
}

/// The config kind `GrantVocabulary`: one item, `default`.
pub struct VocabularyKind;

impl Kind for VocabularyKind {
    type Id = String;
    type Value = pb::GrantVocabulary;
    const NAME: &'static str = "GrantVocabulary";
}

/// The config kind `KvStore`: one KV store, the id is its name. Only the groups are read here.
pub struct KvStoreKind;

impl Kind for KvStoreKind {
    type Id = String;
    type Value = pb::KvStore;
    const NAME: &'static str = "KvStore";
}

/// The config kind `ProgramKeys`: one program, the id is its name.
pub struct ProgramKeysKind;

impl Kind for ProgramKeysKind {
    type Id = String;
    type Value = pb::ProgramKeys;
    const NAME: &'static str = "ProgramKeys";
}

/// The config kind `Boundary`: one item, `default`. Only the trust domain is read here.
pub struct BoundaryKind;

impl Kind for BoundaryKind {
    type Id = String;
    type Value = pb::Boundary;
    const NAME: &'static str = "Boundary";
}

/// The config kind `InstallationMinterTarget`: one item per target, the id its name. Only the name and the type are read here.
pub struct MintTargetKind;

impl Kind for MintTargetKind {
    type Id = String;
    type Value = pb::InstallationMinterTarget;
    const NAME: &'static str = "InstallationMinterTarget";
}

/// Why the kinds could not be read: store@ is down, has no such document, or answered something
/// that is not the kind. Never a decision to run without.
#[derive(Debug)]
pub struct Unavailable(pub String);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unavailable {}

/// The store, as `policy` reads the policy documents from it.
pub struct StoreSource {
    boundary: String,
    policies: Store<PolicyKind>,
    vocabulary: Store<VocabularyKind>,
    kv_stores: Store<KvStoreKind>,
    boundaries: Store<BoundaryKind>,
    programs: Store<ProgramKeysKind>,
    mint_targets: Store<MintTargetKind>,
}

fn failed(what: &str, e: &Error) -> Unavailable {
    Unavailable(format!("{what}: {e}"))
}

/// A program, as the engine keeps it.
fn program(p: pb::ProgramKeys) -> Program {
    Program {
        keys: p.keys.into_iter().collect(),
        identities: p
            .identities
            .into_iter()
            .map(|i| Identity {
                cluster: i.cluster,
                namespace: i.namespace,
                service_account: i.service_account,
                open: i.open.into_iter().collect(),
                seal: i.seal.into_iter().collect(),
            })
            .collect(),
    }
}

/// Every item of a config kind.
async fn all<K: Kind>(store: &Store<K>) -> Result<Vec<Item<K>>, Unavailable> {
    let mut out = Vec::new();
    let mut page = None;
    for _ in 0..PAGES_MAX {
        let (items, next) = store
            .list("", page.take())
            .await
            .map_err(|e| failed(K::NAME, &e))?;
        out.extend(items);
        match next {
            Some(t) => page = Some(t),
            None => return Ok(out),
        }
    }
    Err(Unavailable(format!(
        "{}: more pages than a policy has",
        K::NAME
    )))
}

impl StoreSource {
    /// A source over store@ at the socket of `client`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownKind`] when the registry lacks a kind: a build whose registry changed.
    pub fn new(client: &Client, boundary: &str) -> Result<Self, Error> {
        Ok(Self {
            boundary: boundary.to_owned(),
            policies: Store::new(client.clone())?,
            vocabulary: Store::new(client.clone())?,
            kv_stores: Store::new(client.clone())?,
            boundaries: Store::new(client.clone())?,
            programs: Store::new(client.clone())?,
            mint_targets: Store::new(client.clone())?,
        })
    }

    /// Reads the vocabulary, every `Policy` item, the KV stores, the programs, the targets and the trust domain.
    ///
    /// # Errors
    ///
    /// [`Unavailable`] when store@ does not serve them. A boundary with no `Policy` item is a set of
    /// the built-in layer alone, which is valid; a boundary with no vocabulary is not. No `KvStore`
    /// means that no KV store exists, and no `ProgramKeys` that no program has a key.
    pub async fn fetch(&self) -> Result<Inputs, Unavailable> {
        let vocab = self
            .vocabulary
            .get("", "default")
            .await
            .map_err(|e| failed("GrantVocabulary", &e))?;
        let boundary = self
            .boundaries
            .get("", "default")
            .await
            .map_err(|e| failed("Boundary", &e))?;
        // Who is listed is read before the rules: when both change at once, a new right does not meet the old rules.
        let programs = all(&self.programs).await?;
        let policies = all(&self.policies).await?;
        let stores = all(&self.kv_stores).await?;
        // No document means that nobody gets a key, so its absence is no fault.
        let targets = all(&self.mint_targets).await?;
        Ok(inputs(
            &self.boundary,
            vocab.value,
            &boundary.value,
            by_id(programs),
            by_id(policies),
            by_id(stores),
            by_id(targets),
        ))
    }
}

fn by_id<K: Kind<Id = String>>(items: Vec<Item<K>>) -> Vec<(String, K::Value)> {
    items.into_iter().map(|i| (i.id, i.value)).collect()
}

/// The inputs of a set, from the messages of the kinds that were read.
fn inputs(
    boundary: &str,
    vocabulary: pb::GrantVocabulary,
    boundary_document: &pb::Boundary,
    programs: Vec<(String, pb::ProgramKeys)>,
    policies: Vec<(String, pb::Policy)>,
    stores: Vec<(String, pb::KvStore)>,
    targets: Vec<(String, pb::InstallationMinterTarget)>,
) -> Inputs {
    Inputs {
        boundary: boundary.to_owned(),
        policies: policies
            .into_iter()
            .map(|(file, v)| PolicyDoc {
                file,
                cedar: v.cedar,
            })
            .collect(),
        vocabulary: vocabulary.document,
        // planned: the links of the operator and tenant layers (PolicyLink,
        // PredefinedPolicyLink) come with their first writer, exchange (#892).
        links: Vec::new(),
        stores: stores
            .into_iter()
            .map(|(id, v)| (id, v.groups.into_iter().collect()))
            .collect(),
        trust_domain: boundary_document.trust_domain.clone(),
        programs: programs
            .into_iter()
            .map(|(id, v)| (id, program(v)))
            .collect(),
        // A target of a type that this build does not know has no adapter, and is denied as one that nobody named.
        targets: targets
            .into_iter()
            .filter(|(_, v)| v.r2.is_set())
            .map(|(id, _)| (id, R2_HOLDER))
            .collect(),
    }
}

/// The items of the kind `K` among `served`, decoded as store@'s client decodes them.
fn served_of<K: Kind>(served: &sv::ListResponse) -> Result<Vec<(String, K::Value)>, Unavailable> {
    let segment = segment_of(K::NAME);
    served
        .items
        .iter()
        .filter_map(|i| i.address.as_option().map(|a| (a, &i.value)))
        .filter(|(a, _)| a.kind == segment)
        .map(|(a, value)| {
            K::Value::decode_from_slice(value)
                .map(|v| (a.id.clone(), v))
                .map_err(|_| failed(K::NAME, &Error::Decode))
        })
        .collect()
}

/// The one item of a singleton kind among `served`, as [`StoreSource::fetch`] gets it.
fn served_default<K: Kind>(served: &sv::ListResponse) -> Result<K::Value, Unavailable> {
    served_of::<K>(served)?
        .into_iter()
        .find(|(id, _)| id == "default")
        .map(|(_, v)| v)
        .ok_or_else(|| failed(K::NAME, &Error::NotFound))
}

/// [`StoreSource::fetch`] over items that were handed over instead of asked for: what `policy check --items` builds from.
///
/// # Errors
///
/// [`Unavailable`] when a document that policy needs is not among them, or is not its kind's message.
pub fn from_served(boundary: &str, served: &sv::ListResponse) -> Result<Inputs, Unavailable> {
    Ok(inputs(
        boundary,
        served_default::<VocabularyKind>(served)?,
        &served_default::<BoundaryKind>(served)?,
        served_of::<ProgramKeysKind>(served)?,
        served_of::<PolicyKind>(served)?,
        served_of::<KvStoreKind>(served)?,
        served_of::<MintTargetKind>(served)?,
    ))
}

/// What one pass of the reload did.
#[derive(Debug)]
pub enum Reloaded {
    /// What was read is what is in force, or what was already refused.
    Unchanged,
    /// A new set is in force, with this digest.
    Applied(String),
    /// The set was refused; the one in force stays.
    Refused(LoadError),
    /// The kinds could not be read; the set in force stays.
    Unavailable(Unavailable),
}

/// Keeps the service's engine current.
pub struct Reloader {
    source: StoreSource,
    service: Arc<Service>,
    /// The fingerprint of the inputs last built or last refused, so a bad set is reported once.
    last: Mutex<String>,
}

impl Reloader {
    /// A reloader for a service that started with `started` as its inputs.
    #[must_use]
    pub fn new(source: StoreSource, service: Arc<Service>, started: &Inputs) -> Self {
        Self {
            source,
            service,
            last: Mutex::new(started.fingerprint()),
        }
    }

    /// One pass: read, and if it changed, build and swap, or refuse.
    pub async fn once(&self) -> Reloaded {
        let inputs = match self.source.fetch().await {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!(why = %e, "the policy could not be read again; the set in force stays");
                return Reloaded::Unavailable(e);
            }
        };
        let fp = inputs.fingerprint();
        if *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == fp
        {
            return Reloaded::Unchanged;
        }
        let count = inputs.policies.len();
        let outcome = match Engine::build_on_stack(&inputs).await {
            Ok(engine) => {
                let digest = engine.digest().to_owned();
                self.service.swap(engine);
                if let Err(e) = self
                    .service
                    .emitter()
                    .emit(audit::reloaded(&digest, count))
                    .await
                {
                    tracing::error!(code = e.code.as_str(), "the reload could not be audited");
                }
                Reloaded::Applied(digest)
            }
            Err(why) => {
                let in_force = self.service.engine().digest().to_owned();
                tracing::error!(faults = %why, "a policy set was refused; the set in force stays");
                if let Err(e) = self
                    .service
                    .emitter()
                    .emit(audit::reload_refused(&in_force, &why))
                    .await
                {
                    tracing::error!(code = e.code.as_str(), "the refusal could not be audited");
                }
                Reloaded::Refused(why)
            }
        };
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fp;
        outcome
    }

    /// Reads again every `every`, for ever.
    pub async fn run(&self, every: Duration) {
        loop {
            tokio::time::sleep(every).await;
            let _ = self.once().await;
        }
    }
}
