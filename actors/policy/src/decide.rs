//! One decision: the request of an asker becomes a Cedar request and its entities, the person's
//! grant names are found, and Cedar decides (policy.md "What a decision holds", "How a person's
//! grants are found").
//!
//! Fail closed everywhere: a request that cannot be turned into a request of the schema, or whose
//! asker may not ask it, is a denial with a closed word saying which, never a guess.

use std::collections::BTreeSet;

use cedar_policy::Entities;
use connectrpc::error::ErrorCode;
use serde_json::{Map, Value, json};
use sluis_proto::sluis::policy::v2alpha1::{Authentication, DecideRequest};

use crate::engine::{Engine, Reason, uid_of};
use crate::kv::{Place, Target};
use crate::mint::{MINT, Mint};
use crate::node_root;
use crate::program;
use crate::vocab::GrantName;

/// What an action asks about and who may ask it.
struct Spec {
    name: &'static str,
    /// The Cedar types the principal may have.
    principals: &'static [&'static str],
    /// The registry names of the actors that may ask this action. The call graph says who may call
    /// `policy` at all; this says who may ask what.
    askers: &'static [&'static str],
    /// Whether `*` (every tenant of the boundary) is a tenant of the question.
    every_tenant: bool,
    /// Whether the question is about a person's token (their grant names are found first).
    token: bool,
    /// What a KV action is asked about; `None` for every other action. The person's grant names are found first here too.
    kv: Option<Place>,
    /// Whether the question is a workload's about keys of programs ([`crate::program`]).
    program: bool,
    /// Whether the question is a person's about other people (ADR 0098, ADR 0099, ADR 0106): the resource is one of them, named by
    /// an account, or the boundary for [`HOLDS`], [`PEOPLE`] and [`REWRAP_PEOPLE`], which are about everybody. The asker's grant names are found first
    /// here too.
    account: bool,
    /// The most a grant of this action may allow, whatever the asker asks and the registry gives
    /// the asker: an action cannot widen its own grant (ADR 0007 "Sealed grants"). The store verbs
    /// and key operations are those the action's work needs and no more.
    verbs: &'static [&'static str],
    ops: &'static [&'static str],
}

/// What a KV action does under the key of its store: an action that only reads opens and never seals.
const KV_READS: &[&str] = &["open"];
/// An action that changes a secret opens its metadata and seals it anew.
const KV_CHANGES: &[&str] = &["seal", "open"];

/// A KV action (ADR 0047): a person's, asked by `kv`.
///
/// Its grant names the store and no tenant (see [`crate::service`]). It has no store verb, because the kinds of KV have no tenant
/// and store@ asks no grant for them, and never `mac`, which key@ refuses in a grant for a store.
const fn kv_action(name: &'static str, place: Place, ops: &'static [&'static str]) -> Spec {
    Spec {
        name,
        principals: &["Person"],
        askers: &["kv"],
        every_tenant: false,
        token: false,
        kv: Some(place),
        program: false,
        account: false,
        verbs: &[],
        ops,
    }
}

/// An action on keys of programs (ADR 0093, ADR 0110): a workload's, asked by `programs`. Its grant names the keys and has the one
/// operation the action is about, and never `mac`: no program has a keyed hash made.
const fn program_action(name: &'static str, ops: &'static [&'static str]) -> Spec {
    Spec {
        name,
        principals: &[program::WORKLOAD],
        askers: &["programs"],
        every_tenant: false,
        token: false,
        kv: None,
        program: true,
        account: false,
        verbs: &[],
        ops,
    }
}

/// The action that lists who is held: its resource is the boundary.
pub(crate) const HOLDS: &str = "person.holds";

/// The action that lists everybody who has signed in (ADR 0111): about everybody, as [`HOLDS`].
pub(crate) const PEOPLE: &str = "person.list";

/// The action that seals the records of people again after a new generation of a data key (ADR 0115): about everybody, as
/// [`HOLDS`].
pub(crate) const REWRAP_PEOPLE: &str = "person.rewrap";

/// The operator's actions that are about everybody: their resource is the boundary and never an account.
const ABOUT_EVERYBODY: [&str; 3] = [HOLDS, PEOPLE, REWRAP_PEOPLE];

/// The action that holds a person, the one whose allow only tightens.
pub(crate) const HOLD: &str = "person.hold";
/// The action that lists the passkeys of another person (ADR 0106).
pub(crate) const PASSKEYS: &str = "person.passkeys";
/// The action that removes one passkey of another person (ADR 0106).
pub(crate) const PASSKEY_REMOVE: &str = "person.passkey_remove";
/// The action that ends sign-ins and agent sessions of another person.
pub(crate) const SESSION_END: &str = "session.end";
/// The action that reads the sign-ins of another person, and at which programs one ended (ADR 0098, ADR 0108).
pub(crate) const SESSION_LIST: &str = "session.list";
/// The second question about an exchange of an agent's token by the server in front of it (ADR 0097).
const EXCHANGE_AGENT: &str = "token.exchange_agent";

/// An operator's action on another person (ADR 0098, ADR 0099, ADR 0106): a person's, asked by `session`.
///
/// Its grant names the operator's tenant, which is the person's. `open` is for the link from the account to the person
/// and for a hold that is read; only a hold seals, and nothing is applied.
const fn operator_action(
    name: &'static str,
    verbs: &'static [&'static str],
    ops: &'static [&'static str],
) -> Spec {
    Spec {
        name,
        principals: &["Person"],
        askers: &["session"],
        every_tenant: false,
        token: false,
        kv: None,
        program: false,
        account: true,
        verbs,
        ops,
    }
}

/// The actions this build decides: the ones whose facts the contract carries (policy.proto). The
/// others of the schema (`artifact.sign`, `policy.link`) get their facts with their first asker.
const ACTIONS: [Spec; 27] = [
    // A program asks for a key for a target (ADR 0107). The grant gives no verb and no operation: it names the target, and its
    // holder is the adapter (mint.rs).
    Spec {
        name: MINT,
        principals: &["Workload"],
        askers: &["exchange"],
        every_tenant: false,
        token: false,
        kv: None,
        account: false,
        verbs: &[],
        ops: &[],
        program: false,
    },
    // A server in front exchanges an agent's token for the server behind it (ADR 0097 "The second server"): asked beside
    // `token.exchange`, and both must allow. No rule that existed before permits it, so a pair of servers that no rule names
    // is refused. The allow hands out nothing: `exchange` uses no grant of it.
    Spec {
        name: EXCHANGE_AGENT,
        principals: &["Person"],
        askers: &["exchange"],
        every_tenant: false,
        token: true,
        kv: None,
        program: false,
        account: false,
        verbs: &[],
        ops: &[],
    },
    operator_action(SESSION_LIST, &["get"], &["open"]),
    operator_action(SESSION_END, &["delete"], &["open"]),
    // A hold is created under the tenant's data key. A second one writes the same value again, so that a release that is
    // under way does not take it away, and a release does the same before it deletes (`session`).
    operator_action(HOLD, &["create", "update"], &["seal", "open"]),
    operator_action("person.release", &["update", "delete"], &["open"]),
    operator_action(HOLDS, &["list"], &["open"]),
    operator_action(PEOPLE, &["list"], &["open"]),
    // `session` seals every record of people again: it lists, and updates what it listed. Nothing is created or deleted, and
    // store@ takes this grant for the kinds of those records and for no other (actors/store/src/grant.rs).
    operator_action(REWRAP_PEOPLE, &["list", "update"], &["seal", "open"]),
    // `session` opens a passkey by rule, so `open` is for the link alone here. A removal seals nothing and writes nothing: it
    // deletes, and store@ takes this grant for the kind `StaffPasskey` and for no other (actors/store/src/grant.rs).
    operator_action(PASSKEYS, &["list"], &["open"]),
    operator_action(PASSKEY_REMOVE, &["list", "delete"], &["open"]),
    Spec {
        name: "token.issue",
        principals: &["Person"],
        askers: &["session"],
        every_tenant: false,
        token: true,
        kv: None,
        program: false,
        account: false,
        verbs: &["get", "list", "create", "update", "delete", "apply"],
        // No mac: a person's subject is made of no key (ADR 0019), and the boundary's mac key and the tenant's
        // pseudonym key are used by rule alone.
        ops: &["seal", "open"],
    },
    Spec {
        name: "token.exchange",
        principals: &["Person"],
        // `session` asks it too, for the access token of a declared resource (ADR 0021 "Resources"): the pair of the client
        // that asks and the resource client is decided as an exchange between the two is, and always names the requester.
        askers: &["exchange", "session"],
        every_tenant: false,
        token: true,
        kv: None,
        program: false,
        account: false,
        verbs: &["get", "list", "create", "update"],
        ops: &["seal", "open"],
    },
    Spec {
        name: "audit.seal",
        principals: &["Actor"],
        askers: &["writer"],
        every_tenant: false,
        token: false,
        kv: None,
        program: false,
        account: false,
        verbs: &[],
        ops: &["seal"],
    },
    Spec {
        name: "audit.index",
        principals: &["Actor"],
        askers: &["indexer"],
        every_tenant: true,
        token: false,
        kv: None,
        program: false,
        account: false,
        verbs: &[],
        ops: &["open"],
    },
    Spec {
        name: "audit.read",
        principals: &["Actor", "Person"],
        askers: &["reader", "console"],
        every_tenant: true,
        token: false,
        kv: None,
        program: false,
        account: false,
        verbs: &[],
        ops: &["open"],
    },
    kv_action("kv.read", Place::Secret, KV_READS),
    kv_action("kv.list", Place::Folder, KV_READS),
    kv_action("kv.metadata.read", Place::Secret, KV_READS),
    kv_action("kv.write", Place::Secret, KV_CHANGES),
    kv_action("kv.metadata.write", Place::Secret, KV_CHANGES),
    kv_action("kv.delete", Place::Secret, KV_CHANGES),
    kv_action("kv.undelete", Place::Secret, KV_CHANGES),
    kv_action("kv.destroy", Place::Secret, KV_CHANGES),
    kv_action("kv.rewrap", Place::Store, KV_CHANGES),
    program_action(program::OPEN, &["open"]),
    program_action(program::SEAL, &["seal"]),
];

/// The most a request may carry of each repeated or long field.
const ACCOUNTS_MAX: usize = 32;
const REQUIRES_MAX: usize = 64;
const AMR_MAX: usize = 16;
const TEXT_MAX: usize = 256;

/// The caps of an action's grant: the store verbs and key operations it may ever allow.
#[must_use]
pub fn caps(action: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    ACTIONS
        .iter()
        .find(|s| s.name == action)
        .map(|s| (s.verbs, s.ops))
}

/// Whether an allow of the action only tightens, and is handed out even when its record cannot be written
/// (ADR 0099: shutting somebody out does not wait for the audit log).
#[must_use]
pub fn tightening(action: &str) -> bool {
    action == HOLD
}

/// A question that was not decided because it is not one: the Connect code, the closed reason of
/// the `Refusal` detail and the path of the field at fault (contracts.md "Errors"). The asker can
/// tell it from a denial, which is an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub reason: &'static str,
    pub path: &'static str,
}

/// The request does not fit the contract: a missing or malformed field.
pub(crate) const fn invalid(path: &'static str) -> Refused {
    Refused {
        code: ErrorCode::InvalidArgument,
        reason: "schema",
        path,
    }
}

/// The caller is known and may not ask this.
pub(crate) const fn forbidden(path: &'static str) -> Refused {
    Refused {
        code: ErrorCode::PermissionDenied,
        reason: "rule",
        path,
    }
}

/// What Cedar decided about a question that was one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub allow: bool,
    /// The Cedar action.
    pub action: &'static str,
    pub reasons: Vec<Reason>,
    /// For a token or a KV action, the full set of held grant names after the ladder (sorted).
    pub grant_names: Vec<String>,
    /// The tenant a grant would name: the tenant of the question.
    pub tenant: String,
    /// Empty for Cedar's own answer. `evaluation` when Cedar allowed past a policy that errored:
    /// the answer is a denial, and the audit record says why. `unknown_store` for a KV store that the configuration does not
    /// declare: the answer is the denial that a store the person may not use gets, and only the audit record tells them apart.
    /// `account_rule` for a KV question without the person's accounts, while a `forbid` that covers KV names an account.
    pub why: &'static str,
    /// The store and the path of a KV action.
    pub kv: Option<Target>,
    /// The workload and the keys of an action on keys of programs.
    pub program: Option<program::Asked>,
    /// The target of `credential.mint`, when a document names it.
    pub mint: Option<Mint>,
    /// Policies that errored while deciding.
    pub errors: usize,
}

/// A tenant id, or `*` where the action takes every tenant: the part rule of store-api.md "Address
/// encoding", and not the `-` that stands for no tenant.
pub(crate) fn tenant_ok(t: &str, every: bool) -> bool {
    if t == "*" {
        return every;
    }
    (1..=128).contains(&t.len())
        && t != "-"
        && t != "."
        && t != ".."
        && t.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

fn text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= TEXT_MAX && !s.chars().any(char::is_control)
}

fn entity_ref(ty: &str, id: &str) -> Value {
    json!({"__entity": {"type": ty, "id": id}})
}

/// The context of the request as Cedar JSON; `None` for a value that is out of range.
fn context_of(c: Option<&Authentication>) -> Option<Value> {
    let mut m = Map::new();
    if let Some(c) = c {
        if let Some(acr) = &c.acr {
            if !text_ok(acr) {
                return None;
            }
            m.insert("acr".into(), json!(acr));
        }
        // An absent name is unknown (policy.md "Context"): `amr` is sent when the upstream said
        // anything about it, even an empty list.
        if c.amr_present || !c.amr.is_empty() {
            if c.amr.len() > AMR_MAX || !c.amr.iter().all(|a| text_ok(a)) {
                return None;
            }
            m.insert("amr".into(), json!(c.amr));
        }
        if let Some(age) = c.auth_age {
            if age < 0 {
                return None;
            }
            m.insert("auth_age".into(), json!(age));
        }
    }
    Some(Value::Object(m))
}

/// The upstream of an account id, `<upstream>/<claim value>` (policy.md "Entity types"); `None` when it is not one.
pub(crate) fn account_upstream(a: &str) -> Option<&str> {
    let (up, claim) = a.split_once('/')?;
    (text_ok(a) && !up.is_empty() && !claim.is_empty()).then_some(up)
}

fn account_entity(id: &str, upstream: &str, org: &str) -> Value {
    json!({
        "uid": {"type": "Account", "id": id},
        "attrs": {"upstream": upstream, "org": org},
        "parents": [],
    })
}

/// The facts of a person, checked.
struct Person {
    subject: String,
    accounts: Vec<(String, String)>, // (the account id, its upstream)
    state: String,
    /// The tenant the person belongs to. The contract carries it; it is never taken from the
    /// tenant of the question.
    org: String,
    /// The grant names of the access token, for an asker of a KV action that has the token and not the accounts.
    token_grants: Vec<String>,
}

fn person_of(req: &DecideRequest) -> Result<Person, Refused> {
    let p = req.person.as_option().ok_or(invalid("person"))?;
    if !text_ok(&p.subject) {
        return Err(invalid("person.subject"));
    }
    if !text_ok(&p.state) {
        return Err(invalid("person.state"));
    }
    if !tenant_ok(&p.org, false) {
        return Err(invalid("person.org"));
    }
    if p.accounts.len() > ACCOUNTS_MAX {
        return Err(invalid("person.accounts"));
    }
    let mut accounts = Vec::new();
    for a in &p.accounts {
        let up = account_upstream(a).ok_or(invalid("person.accounts"))?;
        if !accounts.iter().any(|(id, _): &(String, String)| id == a) {
            accounts.push((a.clone(), up.to_owned()));
        }
    }
    // They stand in for the accounts and never add to them, so that no question has two sources of what a person holds.
    if p.token_grants.len() > REQUIRES_MAX
        || !p.token_grants.iter().all(|g| text_ok(g))
        || !(p.token_grants.is_empty() || accounts.is_empty())
    {
        return Err(invalid("person.token_grants"));
    }
    Ok(Person {
        subject: p.subject.clone(),
        accounts,
        state: p.state.clone(),
        org: p.org.clone(),
        token_grants: p.token_grants.clone(),
    })
}

/// The kinds of client of the schema (policy.md "Entity types").
const CLIENT_KINDS: [&str; 3] = ["public", "confidential", "exchange"];

impl Engine {
    /// Decides one request of `caller`, a registry name that the transport gave.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the question is not one: an unknown action, a request that does not fit
    /// the contract, an asker that may not ask it. A denial, including an allow that Cedar reached
    /// past an erroring policy, is an answer and not an error.
    pub fn decide(&self, caller: &str, req: &DecideRequest) -> Result<Verdict, Refused> {
        let tenant = req.tenant.as_str();
        let spec = ACTIONS
            .iter()
            .find(|s| s.name == req.action)
            .ok_or(invalid("action"))?;
        if !spec.askers.contains(&caller) {
            return Err(forbidden("action"));
        }
        if spec.program {
            return self.decide_program(spec.name, req);
        }
        // A fact of another question is refused and never left out: the asker would think it was weighed.
        if req.workload.is_set() && spec.name != MINT {
            return Err(invalid("workload"));
        }
        if !req.program_keys.is_empty() {
            return Err(invalid("program_keys"));
        }
        // Root on a node is no principal of the schema: the question is answered apart from every policy, or refused.
        if let Some(node) = node_root::node_of(req) {
            return self.decide_node_root(caller, spec.name, node, req);
        }
        if spec.name == MINT {
            return self.decide_mint(req);
        }
        // `session` has no exchange of its own: without a requester its question would pass the rules that limit one. A
        // question about an agent's exchange is about a pair of servers, so it always names the one that asks.
        if ((spec.name == "token.exchange" && caller == "session") || spec.name == EXCHANGE_AGENT)
            && req.requester.as_option().is_none()
        {
            return Err(forbidden("requester"));
        }
        if !tenant_ok(tenant, spec.every_tenant) {
            return Err(invalid("tenant"));
        }
        let target = kv_target(spec, req)?;
        let p = req.principal.as_option().ok_or(invalid("principal"))?;
        // The resource of a KV action is `kv`, and a second name for it could say something else.
        if req.resource.is_set() == target.is_some() {
            return Err(invalid("resource"));
        }
        let r = req.resource.as_option().cloned().unwrap_or_default();
        if !spec.principals.contains(&p.r#type.as_str()) {
            return Err(invalid("principal.type"));
        }
        let mut entities = vec![json!({
            "uid": {"type": "Boundary", "id": self.boundary}, "attrs": {}, "parents": []})];
        let mut person = None;
        let principal = if p.r#type == "Actor" {
            // An actor asks for itself, as the transport named it.
            if p.id != caller || req.actor.as_option().is_some_and(|a| a.name != caller) {
                return Err(forbidden("principal.id"));
            }
            entities
                .push(json!({"uid": {"type": "Actor", "id": caller}, "attrs": {}, "parents": []}));
            uid_of("Actor", caller)
        } else {
            let pf = person_of(req)?;
            if pf.subject != p.id {
                return Err(invalid("person.subject"));
            }
            // No tenant owns a store, so the tenant of a KV question is the one of the person who asks (REQ-KV-019).
            // The other person is looked for in the tenant of the operator, so that is the tenant of the question too.
            if (target.is_some() || spec.account) && pf.org != tenant {
                return Err(invalid("tenant"));
            }
            if target.is_none() && !pf.token_grants.is_empty() {
                return Err(invalid("person.token_grants"));
            }
            let u = uid_of("Person", &pf.subject);
            person = Some(pf);
            u
        };
        // A store that is not declared has no groups, and is denied below whatever Cedar says.
        let known = target
            .as_ref()
            .is_none_or(|t| self.stores.contains_key(&t.store));
        let (resource_type, resource_id) = match r.r#type.as_str() {
            _ if let Some(t) = &target => {
                let none = BTreeSet::new();
                let groups = self.stores.get(&t.store).unwrap_or(&none);
                entities.extend(t.entities(&self.boundary, groups));
                t.resource()
            }
            // A read is of one log (`<project>/<kind>`), never of the boundary at large: the project and the log kind
            // are two of the three things a binding decides on (ADR 0028 "Access", REQ-AUDIT-073).
            "Boundary" if spec.name == "audit.read" => return Err(invalid("resource.type")),
            "AuditLog" if spec.name == "audit.read" => {
                let (project, kind) = r.id.split_once('/').ok_or(invalid("resource.id"))?;
                if !text_ok(project) || project.contains('/') || !["audit", "usage"].contains(&kind)
                {
                    return Err(invalid("resource.id"));
                }
                entities.push(json!({
                    "uid": {"type": "AuditLog", "id": r.id},
                    "attrs": {"project": project, "kind": kind},
                    "parents": [{"type": "Boundary", "id": self.boundary}],
                }));
                ("AuditLog", r.id.clone())
            }
            // The other person, by the account the operator named (ADR 0098). `policy` is not told whether there is such a
            // person, nor anything about them: an account that nobody has is decided as one that somebody has.
            "Account" if spec.account && !ABOUT_EVERYBODY.contains(&spec.name) => {
                let up = account_upstream(&r.id).ok_or(invalid("resource.id"))?;
                // The operator's own account gets its entity with the operator's, below.
                if person
                    .as_ref()
                    .is_none_or(|p| !p.accounts.iter().any(|(id, _)| *id == r.id))
                {
                    entities.push(account_entity(&r.id, up, tenant));
                }
                ("Account", r.id.clone())
            }
            "Boundary" if spec.account && !ABOUT_EVERYBODY.contains(&spec.name) => {
                return Err(invalid("resource.type"));
            }
            "Boundary" if r.id == self.boundary => ("Boundary", self.boundary.clone()),
            "Boundary" => return Err(invalid("resource.id")),
            "Client" if spec.token => {
                let c = req.client.as_option().ok_or(invalid("client"))?;
                if c.id != r.id || !text_ok(&c.id) || c.id.contains('/') {
                    return Err(invalid("client.id"));
                }
                // An empty or unknown kind is refused, not defaulted: a policy that forbids a
                // kind of client would otherwise miss it.
                if !CLIENT_KINDS.contains(&c.kind.as_str()) {
                    return Err(invalid("client.kind"));
                }
                if c.requires.len() > REQUIRES_MAX {
                    return Err(invalid("client.requires"));
                }
                // A client id carries its boundary (policy.md "Entity types"): `dev/example-app`.
                let id = format!("{}/{}", self.boundary, c.id);
                // A required name the vocabulary does not declare is refused, not left out: a policy that
                // tests `resource.requires.isEmpty()` would otherwise match a client whose only requirement
                // was a typo (REQ-POLICY-010). The config check refuses such a client at load, so a request
                // that carries one is not a client of this configuration.
                let requires: Vec<Value> = c
                    .requires
                    .iter()
                    .map(|n| {
                        self.vocab
                            .parse_name(n)
                            .map(|g| entity_ref("Grant", &g.id()))
                            .ok_or(invalid("client.requires"))
                    })
                    .collect::<Result<_, _>>()?;
                entities.push(json!({
                    "uid": {"type": "Client", "id": id},
                    "attrs": {"kind": c.kind, "requires": requires},
                    "parents": [{"type": "Boundary", "id": self.boundary}],
                }));
                ("Client", id)
            }
            _ => return Err(invalid("resource.type")),
        };
        let (Some(principal), Some(resource), Some(action)) = (
            principal,
            uid_of(resource_type, &resource_id),
            uid_of("Action", spec.name),
        ) else {
            return Err(invalid("request"));
        };

        let mut context = if spec.name == "audit.seal" || spec.name == "audit.index" {
            json!({})
        } else {
            context_of(req.context.as_option()).ok_or(invalid("context"))?
        };
        // The client that asks for an exchange (ADR 0022): a Client entity of the boundary, named in the context.
        // The audience client's own entity is reused when they are the same client.
        if let Some(rq) = req.requester.as_option() {
            if spec.name != "token.exchange" && spec.name != EXCHANGE_AGENT {
                return Err(invalid("requester"));
            }
            if !text_ok(&rq.id) || rq.id.contains('/') {
                return Err(invalid("requester.id"));
            }
            if !CLIENT_KINDS.contains(&rq.kind.as_str()) {
                return Err(invalid("requester.kind"));
            }
            if rq.requires.len() > REQUIRES_MAX {
                return Err(invalid("requester.requires"));
            }
            let id = format!("{}/{}", self.boundary, rq.id);
            if id != resource_id {
                let requires: Vec<Value> = rq
                    .requires
                    .iter()
                    .map(|n| {
                        self.vocab
                            .parse_name(n)
                            .map(|g| entity_ref("Grant", &g.id()))
                            .ok_or(invalid("requester.requires"))
                    })
                    .collect::<Result<_, _>>()?;
                entities.push(json!({
                    "uid": {"type": "Client", "id": id},
                    "attrs": {"kind": rq.kind, "requires": requires},
                    "parents": [{"type": "Boundary", "id": self.boundary}],
                }));
            }
            context["requester"] = entity_ref("Client", &id);
        }

        entities.extend(self.grant_entities.iter().cloned());
        let mut grant_names = Vec::new();
        if let Some(pf) = &person {
            for (id, up) in &pf.accounts {
                // The account's own tenant is the sign-in's; the first version links an account
                // in the tenant of the person (policy.md "Entity types").
                entities.push(account_entity(id, up, &pf.org));
            }
            let held = if spec.kv.is_some() && pf.accounts.is_empty() {
                // What the token says was decided when it was issued. A name that is not in the vocabulary any more gives nothing.
                let named = pf
                    .token_grants
                    .iter()
                    .filter_map(|n| self.vocab.parse_name(n))
                    .collect();
                Some(self.vocab.expand(&named))
            } else if spec.token || spec.kv.is_some() || spec.account {
                Some(
                    self.held_grants(pf, &entities)
                        .map_err(|()| invalid("request"))?,
                )
            } else {
                None
            };
            if let Some(h) = &held {
                grant_names = h.iter().map(GrantName::id).collect();
            }
            entities.push(person_entity(pf, held.as_ref()));
        }
        let entities = self.entities(entities).map_err(|_| invalid("request"))?;
        let e = self
            .evaluate_uids(principal, action, resource, context, &entities)
            .map_err(|_| invalid("request"))?;
        // A policy that errored may have been a forbid, and Cedar skips it: an allow that was
        // reached past an error is not one (ADR 0007: an evaluation that cannot be completed is a
        // denial). That is Cedar's answer, so it is a denial and not an error.
        let past_error = e.allow && e.errors > 0;
        // An allow of a rule that covers every store does not reach one that does not exist. The answer names no rule, so that
        // it is the one of a store that no rule opens to the person.
        // A `forbid` that names an account says nothing about a person whose accounts the asker does not know. It may be about this
        // person, so no KV question passes it.
        let blind = e.allow
            && spec.kv.is_some()
            && person.as_ref().is_some_and(|p| p.accounts.is_empty())
            && self.kv_forbids_accounts;
        let withdrawn = past_error || blind || (e.allow && !known);
        Ok(Verdict {
            allow: e.allow && !withdrawn,
            action: spec.name,
            reasons: if withdrawn { Vec::new() } else { e.reasons },
            grant_names: if withdrawn { Vec::new() } else { grant_names },
            tenant: tenant.to_owned(),
            why: if !known {
                "unknown_store"
            } else if past_error {
                "evaluation"
            } else if blind {
                "account_rule"
            } else {
                ""
            },
            kv: target,
            program: None,
            mint: None,
            errors: e.errors,
        })
    }

    /// The grant names the person holds (policy.md "How a person's grants are found"): `grant.hold`
    /// asked for every grant name of the vocabulary, a sensitive one counted only when a
    /// determining policy names it in full (REQ-POLICY-011), then the ladder.
    fn held_grants(&self, pf: &Person, base: &[Value]) -> Result<BTreeSet<GrantName>, ()> {
        let mut ents = base.to_vec();
        ents.push(person_entity(pf, None));
        let entities: Entities = self.entities(ents).map_err(|_| ())?;
        let principal = uid_of("Person", &pf.subject).ok_or(())?;
        let action = uid_of("Action", "grant.hold").ok_or(())?;
        let mut held = BTreeSet::new();
        for (g, sensitive) in self.vocab.grants() {
            let resource = uid_of("Grant", &g.id()).ok_or(())?;
            let e = self
                .evaluate_uids(
                    principal.clone(),
                    action.clone(),
                    resource,
                    json!({}),
                    &entities,
                )
                .map_err(|_| ())?;
            // A grant name counts as held only on a clean allow: a revocation that errored must not
            // be skipped into a hold.
            if !e.allow || e.errors > 0 {
                continue;
            }
            if sensitive
                && !e
                    .reasons
                    .iter()
                    .any(|r| self.names_in_full(&r.policy_id, &g))
            {
                continue;
            }
            held.insert(g);
        }
        Ok(self.vocab.expand(&held))
    }
}

/// The store and the path of a KV action, checked; `None` for every other action, which may carry none.
fn kv_target(spec: &Spec, req: &DecideRequest) -> Result<Option<Target>, Refused> {
    match (spec.kv, req.kv.as_option()) {
        (None, None) => Ok(None),
        (Some(place), Some(t)) => Target::new(place, &t.store, &t.path)
            .map(Some)
            .map_err(invalid),
        _ => Err(invalid("kv")),
    }
}

fn person_entity(pf: &Person, grants: Option<&BTreeSet<GrantName>>) -> Value {
    let mut attrs = Map::new();
    attrs.insert("org".into(), json!(pf.org));
    attrs.insert("state".into(), json!(pf.state));
    if let Some(g) = grants {
        attrs.insert(
            "grants".into(),
            Value::Array(g.iter().map(|g| entity_ref("Grant", &g.id())).collect()),
        );
    }
    json!({
        "uid": {"type": "Person", "id": pf.subject},
        "attrs": Value::Object(attrs),
        "parents": pf.accounts.iter().map(|(id, _)| json!({"type": "Account", "id": id})).collect::<Vec<_>>(),
    })
}

impl Refused {
    /// A field that does not fit the contract, named by path.
    #[must_use]
    pub const fn schema(path: &'static str) -> Self {
        invalid(path)
    }
}
