//! What `kv` tells the audit log: one record for each call (ADR 0047 "Audit").
//!
//! A call that policy allowed is recorded under its own action, with the outcome, and is not answered before the record is durable. A
//! call that ended before that is `kv.deny`, as far as a record can be made. Both hold the store and the path, which policy's own
//! record of the decision does not, and the decision id that the two records share. None holds a value, a name inside one, its
//! length or a hash of it.

use serde_json::{Map, Value, json};
use sluis_audit::{Action, Decision as Verdict, Event, PolicyRef, Status, Subject};

/// The action of a call that was refused before policy allowed it.
pub const DENY: &str = "kv.deny";

/// OCSF's API Activity class (6003) and the activities used here.
const CLASS_API_ACTIVITY: u32 = 6003;
const CREATE: u32 = 1;
const READ: u32 = 2;
const UPDATE: u32 = 3;
const DELETE: u32 = 4;
const OTHER: u32 = 99;

/// The largest number a record can hold: 2^53-1.
const UINT_MAX: u64 = (1 << 53) - 1;

/// A method of the service, by the names the records use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    /// The Connect method.
    pub operation: &'static str,
    /// The action, which is policy's name for it too.
    pub action: &'static str,
    /// What it does with the store's key.
    pub key_ops: &'static [&'static str],
    activity: u32,
}

pub const GET: Method = Method {
    operation: "Get",
    action: "kv.read",
    key_ops: &["open"],
    activity: READ,
};
pub const GET_METADATA: Method = Method {
    operation: "GetMetadata",
    action: "kv.metadata.read",
    key_ops: &["open"],
    activity: READ,
};
pub const LIST: Method = Method {
    operation: "List",
    action: "kv.list",
    key_ops: &["open"],
    activity: READ,
};
pub const PUT: Method = Method {
    operation: "Put",
    action: "kv.write",
    key_ops: &["open", "seal"],
    activity: CREATE,
};
pub const DELETE_VERSIONS: Method = Method {
    operation: "Delete",
    action: "kv.delete",
    key_ops: &["open", "seal"],
    activity: DELETE,
};
pub const UNDELETE: Method = Method {
    operation: "Undelete",
    action: "kv.undelete",
    key_ops: &["open", "seal"],
    activity: UPDATE,
};
pub const DESTROY: Method = Method {
    operation: "Destroy",
    action: "kv.destroy",
    key_ops: &["open", "seal"],
    activity: DELETE,
};
pub const PUT_METADATA: Method = Method {
    operation: "PutMetadata",
    action: "kv.metadata.write",
    key_ops: &["open", "seal"],
    activity: UPDATE,
};
pub const REWRAP: Method = Method {
    operation: "Rewrap",
    action: "kv.rewrap",
    key_ops: &["open", "seal"],
    activity: UPDATE,
};

/// A call: what was asked, and by which actor.
#[derive(Clone, Debug)]
pub struct Call {
    pub method: Method,
    /// The actor that called, as the transport named it.
    pub caller: &'static str,
    pub store: String,
    /// The secret or the folder.
    pub path: String,
    /// The names have the form of the contract, so a record may hold them.
    pub named: bool,
}

/// Who asked, from a token that verified.
#[derive(Clone, Debug)]
pub struct Who {
    pub subject: String,
    /// The tenant whose key makes the subject's pseudonym: the operator's own.
    pub tenant: String,
    pub client: String,
    pub jti: String,
}

/// What policy decided.
#[derive(Clone, Debug)]
pub struct Decision {
    pub id: String,
    pub digest: String,
    pub policy_ids: Vec<String>,
    pub allowed: bool,
}

/// What a call that was allowed did.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The version that was read or written, or that was asked for.
    pub version: Option<u64>,
    /// The names of a page.
    pub names: Option<usize>,
    /// Of a write.
    pub write: Option<Write>,
    /// Of a change of versions that exist.
    pub versions: Option<Versions>,
    /// Of a change of the settings: the names of those that changed.
    pub settings: Option<Vec<&'static str>>,
    /// Of a rewrap.
    pub rewrap: Option<Rewrap>,
}

/// What a delete, an undelete or a destroy did.
#[derive(Clone, Debug, Default)]
pub struct Versions {
    /// The versions that were named, or all that a secret had that is destroyed as a whole.
    pub named: Vec<u64>,
    /// Those that were changed. A destroy is recorded before it happens: these are the ones it is about to remove.
    pub changed: Vec<u64>,
    /// Of a destroy: whether the whole secret goes.
    pub secret: Option<bool>,
}

/// What a page of a rewrap did.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rewrap {
    pub seen: u32,
    pub rewrapped: u32,
    /// The generation that the page was sealed under; 0 when it had no secret.
    pub generation: u32,
}

/// What a write did.
#[derive(Clone, Debug, Default)]
pub struct Write {
    pub cas: Option<u64>,
    pub check: Check,
    pub replay: bool,
    pub pruned: Vec<u64>,
}

/// What came of the check of `cas`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Check {
    /// The call ended before the check.
    #[default]
    Unchecked,
    /// The caller asked for none.
    None,
    Matched,
    Mismatch,
}

impl Check {
    const fn word(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::None => "none",
            Self::Matched => "matched",
            Self::Mismatch => "mismatch",
        }
    }
}

fn put(m: &mut Map<String, Value>, name: &str, n: Option<u64>) {
    // A number past the limit is only ever one the caller made up, and no version has it.
    if let Some(n) = n.filter(|n| *n <= UINT_MAX) {
        m.insert(name.into(), json!(n));
    }
}

/// Version numbers, without those that only a caller can have made up (as [`put`]).
fn numbers(all: &[u64]) -> Value {
    all.iter()
        .filter(|n| **n <= UINT_MAX)
        .map(u64::to_string)
        .collect()
}

fn event(call: &Call, action: Action, who: Option<&Who>, decision: Option<&Decision>) -> Event {
    let mut o = Map::new();
    if call.named {
        o.insert("kv_store".into(), json!(call.store));
        o.insert("path".into(), json!(call.path));
    }
    if let Some(w) = who {
        o.insert("client".into(), json!(w.client));
        o.insert("jti".into(), json!(w.jti));
    }
    Event {
        action,
        tenant: who.map_or_else(String::new, |w| w.tenant.clone()),
        subject: who.map(|w| Subject {
            tenant: w.tenant.clone(),
            kind: "person".into(),
            value: w.subject.clone(),
        }),
        policy: decision.map(|d| PolicyRef {
            decision_id: d.id.clone(),
            digest: d.digest.clone(),
            policy_ids: d.policy_ids.clone(),
            decision: Some(if d.allowed {
                Verdict::Allowed
            } else {
                Verdict::Denied
            }),
            ..PolicyRef::default()
        }),
        product_object: o,
        caller: call.caller.into(),
        operation: call.method.operation.into(),
        ..Event::default()
    }
}

/// The record of a call that policy allowed; `status_code` is empty on success.
#[must_use]
pub fn done(
    call: &Call,
    who: &Who,
    decision: &Decision,
    facts: &Facts,
    status_code: &str,
) -> Event {
    let action = Action {
        name: call.method.action.into(),
        class_uid: CLASS_API_ACTIVITY,
        activity_id: call.method.activity,
        activity_name: String::new(),
    };
    let mut ev = event(call, action, Some(who), Some(decision));
    let o = &mut ev.product_object;
    put(o, "version", facts.version);
    put(o, "names", facts.names.map(|n| n as u64));
    if let Some(w) = &facts.write {
        put(o, "cas", w.cas);
        o.insert("cas_outcome".into(), json!(w.check.word()));
        o.insert("replay".into(), json!(w.replay));
        if !w.pruned.is_empty() {
            o.insert("pruned".into(), numbers(&w.pruned));
        }
    }
    if let Some(v) = &facts.versions {
        o.insert("versions".into(), numbers(&v.named));
        o.insert("changed".into(), numbers(&v.changed));
        if let Some(whole) = v.secret {
            o.insert("whole".into(), json!(whole));
        }
    }
    if let Some(names) = &facts.settings {
        o.insert("settings".into(), json!(names));
    }
    if let Some(r) = facts.rewrap {
        put(o, "seen", Some(r.seen.into()));
        put(o, "rewrapped", Some(r.rewrapped.into()));
        put(o, "generation", Some(r.generation.into()));
    }
    ev.status = if status_code.is_empty() {
        Status::Success
    } else {
        Status::Failure
    };
    ev.status_code = status_code.into();
    ev
}

/// The record of a call that was refused before policy allowed it.
#[must_use]
pub fn denied(call: &Call, who: Option<&Who>, decision: Option<&Decision>, why: &str) -> Event {
    let action = Action {
        name: DENY.into(),
        class_uid: CLASS_API_ACTIVITY,
        activity_id: OTHER,
        activity_name: "Deny".into(),
    };
    Event {
        status: Status::Failure,
        status_code: why.into(),
        // A refusal is worth more than the name of its subject.
        subject_best_effort: true,
        ..event(call, action, who, decision)
    }
}
