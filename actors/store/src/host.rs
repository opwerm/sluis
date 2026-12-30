//! store@ as the host of atoom's state block (ADR 0066): sluis's rules in the block's hooks.
//!
//! The block holds the mechanics: the address, the class, the TTL, the version, the index and the envelope checks, `List`,
//! `Watch`, the plain config documents and the secrets (atoom 0028, 0031, 0032, 0052). store@ plugs in what is sluis's own (ADR 0005, "Rules"):
//!
//! - [`SluisRules`], the rules hook: the generated matrix of actor, kind and verb, the one writer, the self-scoped ids, the
//!   `create_only` rules of `Lease` and `KeyRevocation`, the purposes of a `DataKeyWrap` id and the sealed grant opened by key@.
//!   While `MaintenanceMode` holds the store closed ([`crate::maintenance`]) they refuse every write before any other rule.
//! - [`SluisValues`], the values hook: [`crate::messages`], each plain kind's message and the purpose of each sealed kind's envelope.
//! - [`crate::config::rules::SetRules`], the config-set hook.
//! - [`AuditEvents`], the events hook: the block's events as sluis's audit facts, `store.start`, `store.refused`, `store.reload` and
//!   `store.reload.refused`.

use std::cell::RefCell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use atoom_blocks_state::atoom::state::v1alpha1::{Declaration, Treatment};
use atoom_blocks_state::files::parse_declaration;
use atoom_blocks_state::hooks::{Allow, Call, Event, Events, Refusal, Rules, Values, Verb};
use atoom_blocks_state::registry::Kind;
use connectrpc::RequestContext;
use connectrpc::error::ErrorCode;
use futures::future::BoxFuture;
use sluis_registry::{Class, Scope};

use crate::audit::{AuditEvent, AuditSink, Auditor};
use crate::config::rules::Declared;
use crate::grant::{self, GrantCache, GrantOpener, OpenError};
use crate::messages;

/// The clock of store@'s rules and of the block. Production passes `SystemTime::now`.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The purposes of a `DataKeyWrap` id, by whether the wrap has a tenant (kinds.yaml: `purposes`). The wraps of a KV store's key,
/// `secret/<store>/<generation>/<recipient>/<maker>`, have none, because no tenant owns a store (ADR 0047), and neither have those of the
/// key of a program outside sluis, `program/<program>.<key>/<generation>/<recipient>/<maker>` (ADR 0093).
const WRAP_PURPOSES_TENANT: &[&str] = &["data", "pseudonym", "evidence", "chain", "credential"];
const WRAP_PURPOSES_BOUNDARY: &[&str] = &["grant", "cookie", "mac", "data", "secret", "program"];

/// The caller of a call, as the socket guard of the kit named it from the transport. No request field says who calls.
#[must_use]
pub fn identify(ctx: &RequestContext) -> Option<String> {
    sluis_kit::peer(ctx.extensions()).map(|p| p.name.to_owned())
}

/// Whether the caller may read the whole document of a config kind (`GetSignedConfig`, [`crate::bridge`]): it may read the kind, and
/// its rule is not bound to its own ids, because a document holds every actor's items.
#[must_use]
pub fn reads_document(caller: &str, kind: &sluis_registry::Kind) -> bool {
    sluis_registry::store_allows(caller, kind.segment, "get")
        && !kind.self_scoped
        && !sluis_registry::store_self_scoped_for(caller, kind.segment, "get")
}

/// The one id of `ReplayGuard` that is not the caller's own: the mark of a client assertion (`private_key_jwt`). session and
/// exchange each authenticate clients, and an assertion is accepted once over both, so both create the mark under one name
/// and the create that comes second is refused. They may do nothing else with it: no read, no listing, and no write that would
/// take a mark away. The block's own flag for a self-scoped kind has no exception, so the declaration of `ReplayGuard` does not
/// set it, and this file's rule is the one that binds the kind (tools/gen/registry, `ownIDsByTheHost`).
fn marks_assertion(caller: &str, kind: &str, verb: Verb, id: &str) -> bool {
    kind == "ReplayGuard"
        && verb == Verb::Create
        && matches!(caller, "session" | "exchange")
        && id
            .strip_prefix("client-assertion/")
            .is_some_and(|hash| !hash.is_empty())
}

/// The verb of the registry's rule table that a call of the serving store@ asks for, or None for a call it answers to nobody
/// (`Describe`, `Count`, `Export`, `Restore`): a new verb is refused until it is named here. The table does have `restore`,
/// for the restore command, which hosts the block itself with rules of its own while store@ is stopped. Naming it here
/// would open it on the socket to whoever the table names.
fn verb_word(v: Verb) -> Option<&'static str> {
    match v {
        Verb::Get => Some("get"),
        Verb::List => Some("list"),
        Verb::Watch => Some("watch"),
        Verb::Create => Some("create"),
        Verb::Update => Some("update"),
        Verb::Delete => Some("delete"),
        Verb::Apply => Some("apply"),
        Verb::ListTenants => Some("list_tenants"),
        _ => None,
    }
}

/// The rules hook: sluis's rules of ADR 0005 on every call and on every operation of a batch.
pub struct SluisRules<G> {
    boundary: String,
    grants: GrantCache<G>,
    clock: Clock,
    declared: Declared,
    closed: bool,
}

impl<G: GrantOpener> SluisRules<G> {
    /// The rules of the boundary `boundary`, opening sealed grants with `grants` (key@), and reading the secret of a client or an
    /// upstream only when the config set in force declares it (`declared`, which [`crate::config::rules::SetRules::recording`]
    /// fills).
    #[must_use]
    pub fn new(boundary: impl Into<String>, grants: G, clock: Clock, declared: Declared) -> Self {
        Self {
            boundary: boundary.into(),
            grants: GrantCache::new(grants),
            clock,
            declared,
            closed: false,
        }
    }

    /// With `closed`, every write is refused ([`crate::maintenance::closed`]). Reads keep their rules.
    #[must_use]
    pub fn closed_for_maintenance(mut self, closed: bool) -> Self {
        self.closed = closed;
        self
    }

    async fn decide(&self, call: Call<'_>) -> Result<Allow, Refusal> {
        // First, so that no rule below can let a write through while a restore is not finished.
        if self.closed && call.verb.writes() {
            return Err(Refusal::new(
                ErrorCode::FailedPrecondition,
                "maintenance",
                "",
            ));
        }
        let caller = call.caller;
        // `Describe`, `Count`, `Export` and `Restore` are answered to no actor ([`verb_word`]), and sluis declares no
        // counter kind yet. This is before anything that asks whether the verb writes.
        let Some(verb) = verb_word(call.verb) else {
            return Err(Refusal::denied("rule"));
        };
        let Some(kind) = call
            .kind
            .and_then(|k| sluis_registry::kind_by_segment(&k.segment))
        else {
            return Err(Refusal::denied("rule"));
        };
        let write = call.verb.writes();
        // Config and secret kinds are read-only to sluis.
        if write && matches!(kind.class, Class::Config | Class::Secret) {
            return Err(Refusal::denied("rule"));
        }
        // The first part of a `DataKeyWrap` id is its purpose, from the closed list of the scope of the wrap.
        if kind.name == "DataKeyWrap"
            && let Some(id) = call.id
        {
            let purpose = id.split('/').next().unwrap_or("");
            let set = if call.tenant.is_empty() {
                WRAP_PURPOSES_BOUNDARY
            } else {
                WRAP_PURPOSES_TENANT
            };
            if !set.contains(&purpose) {
                return Err(Refusal::new(
                    ErrorCode::InvalidArgument,
                    "address",
                    "address.id[0]",
                ));
            }
        }
        if !sluis_registry::store_allows(caller, kind.segment, verb) {
            return Err(Refusal::denied("rule"));
        }
        // A lease's version is its fencing token and only grows (ADR 0005 "Leases"). Every actor has all six verbs on `Lease`,
        // but a delete followed by a create would start the version over at 1, and an apply would take the lease without naming
        // the version it read. So a lease is created once and then taken over by a conditional update, and nothing else.
        if kind.name == "Lease" && matches!(verb, "delete" | "apply") {
            return Err(Refusal::denied("rule"));
        }
        // One lease is declared, the backup job's (kinds.yaml, `Lease`): every other write of a lease is refused. A lease is
        // released by letting it end.
        if kind.name == "Lease"
            && write
            && !(caller == sluis_store::BACKUP_LEASE_HOLDER
                && call.id == Some(sluis_store::BACKUP_LEASE))
        {
            return Err(Refusal::denied("rule"));
        }
        // A revocation only grows (ADR 0041; REQ-KEYS-091): for every caller, key@ included, an update, a delete and an apply of a
        // `KeyRevocation` are refused. The generated rule table says the same (the kind is `create_only` in kinds.yaml), and this
        // check does not depend on it: it is the control, the table is its description.
        if kind.name == "KeyRevocation" && matches!(verb, "update" | "delete" | "apply") {
            return Err(Refusal::denied("rule"));
        }
        if write && !sluis_registry::is_writer(caller, kind.segment) {
            return Err(Refusal::denied("writer"));
        }
        // A rule bound to the caller's own ids: an id must be the caller's, and a listing or a watch sees only those (atoom 0031). The
        // block names an id in every `Get`; one with none would read every actor's items, so it is refused.
        let own = sluis_registry::store_self_scoped_for(caller, kind.segment, verb);
        let allow = match (own, call.id) {
            (false, _) => Allow::Any,
            (true, Some(id)) if id.strip_prefix(caller).is_some_and(|r| r.starts_with('/')) => {
                Allow::Any
            }
            (true, Some(id)) if marks_assertion(caller, kind.name, call.verb, id) => Allow::Any,
            (true, Some(_)) => return Err(Refusal::denied("writer")),
            (true, None) if call.verb == Verb::Get => return Err(Refusal::denied("rule")),
            (true, None) => Allow::OwnIds,
        };
        // The secret of a client or an upstream is read only while the config set declares the item, as store@ of v2.0.0-alpha.1
        // answered: a credential left in the source after its client was removed is not served. The answer is the absent one.
        if kind.class == Class::Secret
            && let Some(id) = call.id
            && self.declared.holds(kind.segment, id) == Some(false)
        {
            return Err(Refusal::new(ErrorCode::NotFound, "absent", ""));
        }
        if write && self.needs_grant(caller, kind, call.tenant) {
            self.grant(call, kind.segment, verb).await?;
        }
        Ok(allow)
    }

    /// Whether a write needs the sealed grant: every write to a tenant-scoped kind, except key@'s own writes of `DataKeyWrap` and
    /// `KeyRevocation` (key@ is the other check there), and `entry`'s bucket of a limit that is no tenant's: a request that has
    /// not signed in holds no grant, and the bucket holds a count and no name (ADR 0036). A bucket of a tenant's own client needs
    /// one.
    fn needs_grant(&self, caller: &str, kind: &sluis_registry::Kind, tenant: &str) -> bool {
        kind.scope == Scope::BoundaryTenant
            && !(caller == "key" && matches!(kind.name, "DataKeyWrap" | "KeyRevocation"))
            && !(caller == "entry" && kind.name == "RateWindow" && tenant.is_empty())
    }

    /// The sealed grant of a write (ADR 0007 "Sealed grants"), opened by key@ and held to the boundary, the caller, the tenant and
    /// the verb, and to the kind when its action is bound to one. key@ that does not answer is `unavailable`: store@ fails closed.
    async fn grant(&self, call: Call<'_>, segment: &str, verb: &str) -> Result<(), Refusal> {
        let denied = || Refusal::new(ErrorCode::PermissionDenied, "grant", "grant");
        if call.authorization.is_empty() {
            return Err(denied());
        }
        let now = (self.clock)();
        match self.grants.open(call.authorization, now).await {
            Ok(g)
                if grant::allows(&g, &self.boundary, call.caller, call.tenant, verb, now)
                    && grant::allows_kind(&g, segment) =>
            {
                Ok(())
            }
            Ok(_) | Err(OpenError::Refused) => Err(denied()),
            Err(OpenError::Unavailable) => Err(Refusal::unavailable("engine")),
        }
    }
}

impl<G: GrantOpener> Rules for SluisRules<G> {
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        Box::pin(self.decide(call))
    }
}

/// The values hook: [`messages::decodes`] for a plain or hashed kind with a message, and the purpose of a sealed kind's envelope
/// (`credential` for `StaffPasskey`, `chain` for `BrowserSession`, `data` for every other), so that a kind is never stored under
/// another's key. The block has checked the envelope's version and size; store@ never opens it.
pub struct SluisValues;

/// The most bytes of a value that the serving store@ takes. An answer is at most 4 MiB, so no item may come near that. The
/// largest legitimate values are those of `VerifierKeyCache`, a key set that exchange read from an issuer (1 MiB at most) with
/// its issuer and time, and of `KvVersion`, 256 KiB of data in its envelope.
pub const ITEM_MAX: usize = 3 << 19;

/// [`SluisValues`] of the serving store@: a value of at most [`ITEM_MAX`] bytes. The restore command keeps [`SluisValues`], so that
/// an archive with an item from before the limit is still restored.
pub struct ServedValues;

impl Values for ServedValues {
    fn check(&self, kind: &Kind, tenant: &str, id: &str, value: &[u8]) -> bool {
        value.len() <= ITEM_MAX && SluisValues.check(kind, tenant, id, value)
    }
}

impl Values for SluisValues {
    fn check(&self, kind: &Kind, tenant: &str, id: &str, value: &[u8]) -> bool {
        if kind.declaration().treatment.as_known() == Some(Treatment::TREATMENT_SEALED) {
            messages::envelope_ok(&kind.segment, value)
        } else {
            messages::decodes(&kind.segment, tenant, id, value) != Some(false)
        }
    }
}

/// The events hook: the block's events as store@'s audit facts (ADR 0005, "Rules" and "The snapshot"). A fact that the audit
/// log cannot take is logged and counted, and never fails a call ([`Auditor`]).
pub struct AuditEvents<A> {
    boundary: String,
    /// The driver of each port of the bootstrap file, which `store.start` names.
    drivers: Vec<(&'static str, String)>,
    audit: Arc<Auditor<A>>,
    /// Whether `store.start` was told: the block's first `Loaded` is the start's, every later one a reload's.
    started: AtomicBool,
    /// The last refused reload (the kind and the rule), so that a document that stays refused is reported once, not at each poll
    /// (ADR 0005, "A failed reload").
    refused: Mutex<Option<(Option<String>, String)>>,
}

impl<A: AuditSink> AuditEvents<A> {
    #[must_use]
    pub fn new(
        boundary: impl Into<String>,
        drivers: Vec<(&'static str, String)>,
        audit: Arc<Auditor<A>>,
    ) -> Self {
        Self {
            boundary: boundary.into(),
            drivers,
            audit,
            started: AtomicBool::new(false),
            refused: Mutex::new(None),
        }
    }

    /// The fact of an event, or None for one store@ does not report.
    fn fact(&self, event: Event) -> Option<AuditEvent> {
        let boundary = ("boundary", self.boundary.clone());
        match event {
            // `store.start` names the documents in force, which the block reports right after it starts.
            Event::Started { .. } => None,
            Event::Loaded { documents } => {
                *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = None;
                let mut fields = vec![boundary];
                let action = if self.started.swap(true, Ordering::SeqCst) {
                    // The whole set in force, not the documents that changed: a reviewer matches the set to the reviewed branch.
                    "store.reload"
                } else {
                    fields.extend(self.drivers.iter().cloned());
                    "store.start"
                };
                Some(AuditEvent {
                    action,
                    failure: false,
                    reason: String::new(),
                    fields,
                    documents,
                    correlation_id: None,
                })
            }
            Event::ConfigRefused { kind, reason } => {
                {
                    let mut last = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
                    let this = (kind.clone(), reason.clone());
                    if last.as_ref() == Some(&this) {
                        return None;
                    }
                    *last = Some(this);
                }
                // The source that does not answer is the engine's failure; anything else is the config's.
                let unreachable = reason.starts_with("the source did not answer")
                    || reason.starts_with("the source answered unchanged");
                let mut fields = vec![boundary];
                if let Some(k) = kind {
                    fields.push(("document", k));
                }
                // The rule broken, as the block words it: never a value.
                fields.push(("why", reason));
                // The journal line beside the failure fact (REQ-DATA-084): the rule broken and the document, never a value.
                tracing::error!(
                    fields = ?fields,
                    "config reload refused: the snapshot in force stays"
                );
                Some(AuditEvent {
                    action: "store.reload.refused",
                    failure: true,
                    reason: if unreachable { "engine" } else { "config" }.to_owned(),
                    fields,
                    documents: Vec::new(),
                    correlation_id: None,
                })
            }
            Event::Refused {
                caller,
                verb,
                kind,
                code,
                reason,
            } => {
                let mut fields = vec![("caller", caller)];
                if let Some(k) = kind {
                    fields.push(("kind", k));
                }
                if let Some(v) = verb {
                    fields.push(("verb", v.as_str().to_owned()));
                }
                fields.push(("code", code.as_str().to_owned()));
                Some(AuditEvent {
                    action: "store.refused",
                    failure: true,
                    reason,
                    fields,
                    documents: Vec::new(),
                    correlation_id: sluis_kit::correlation::current(),
                })
            }
            _ => None,
        }
    }
}

tokio::task_local! {
    /// The refusal that [`held`] keeps back.
    static HELD: RefCell<Option<Event>>;
}

/// Runs `f` with the record of a refused call kept back: it is handed back, not told. For a call that may be asked again, so
/// that only the answer the caller gets leaves a `store.refused`.
pub(crate) async fn held<F: Future>(f: F) -> (F::Output, Option<Event>) {
    HELD.scope(RefCell::new(None), async {
        let out = f.await;
        (out, HELD.with(|h| h.borrow_mut().take()))
    })
    .await
}

impl<A: AuditSink> Events for AuditEvents<A> {
    fn emit(&self, event: Event) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if matches!(event, Event::Refused { .. }) && HELD.try_with(|_| ()).is_ok() {
                HELD.with(|h| *h.borrow_mut() = Some(event));
                return;
            }
            if let Some(fact) = self.fact(event) {
                self.audit.emit(fact).await;
            }
        })
    }
}

/// The declarations store@ merges (ADR 0066): sluis's and audit's, as `just registry-gen` writes them, with the descriptor set
/// of the config messages given to each kind that names a message.
///
/// # Errors
///
/// The block's words for a declaration it cannot read: a defect of the generated files, which `just registry-check` holds.
pub fn declarations() -> Result<Vec<Declaration>, String> {
    use sluis_registry::declaration::{AUDIT, CONFIG_DESCRIPTORS, SLUIS};
    [SLUIS, AUDIT]
        .iter()
        .map(|text| {
            let mut d = parse_declaration(text.as_bytes()).map_err(|e| e.to_string())?;
            for k in &mut d.kinds {
                if !k.message.is_empty() {
                    k.message_descriptors = CONFIG_DESCRIPTORS.to_vec();
                }
            }
            Ok(d)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The serving rules have no word for `Restore` and `Export`, so they refuse them whoever asks, the actor the table
    /// gives `restore` included.
    ///
    /// verifies: REQ-DATA-047
    #[test]
    fn the_serving_store_has_no_word_for_restore_or_export() {
        assert!(sluis_registry::store_allows("store", "person", "restore"));
        for verb in [Verb::Restore, Verb::Export, Verb::Describe, Verb::Count] {
            assert_eq!(verb_word(verb), None, "{}", verb.as_str());
        }
    }
}
