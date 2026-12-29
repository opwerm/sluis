//! Root on a node (ADR 0105): the one question that no policy file has a say in.
//!
//! `session` asks it for a call on its root-only socket. The answer is made here and Cedar is not asked, so no rule of the
//! configuration gives it and no `forbid` takes it away: a mistake in the files must not close the last way in. What it
//! allows is a closed list, and its grant has the caps that the operator's grant of the same action has.

use sluis_proto::sluis::policy::v2alpha1::DecideRequest;

use crate::decide::{
    HOLD, HOLDS, PASSKEY_REMOVE, PASSKEYS, Refused, SESSION_END, SESSION_LIST, Verdict,
    account_upstream, forbidden, invalid, tenant_ok,
};
use crate::engine::{Engine, LAYER_BUILTIN, Reason};

/// The type of the principal. It is no type of the Cedar schema, so a policy cannot name it.
pub const NODE_ROOT: &str = "NodeRoot";

/// The rule that the record of the decision and the answer name.
pub const RULE: &str = "builtin-node-root";

/// The only actor that has a socket for root on its node and asks for it.
const ASKER: &str = "session";

/// What root on a node may do: hold a person, release one, read who is held, end the sessions of a person, read at which
/// programs one ended (`session.list`, ADR 0108), and list the passkeys of a person and remove one (ADR 0106).
const ALLOWED: [&str; 7] = [
    HOLD,
    "person.release",
    HOLDS,
    SESSION_END,
    SESSION_LIST,
    PASSKEYS,
    PASSKEY_REMOVE,
];

/// The most characters of a node name (kits/go/pinrelease, `MaxNodeChars`).
const NODE_MAX: usize = 64;

/// The node whose root asks, when the principal is one.
#[must_use]
pub fn node_of(req: &DecideRequest) -> Option<&str> {
    req.principal
        .as_option()
        .filter(|p| p.r#type == NODE_ROOT)
        .map(|p| p.id.as_str())
}

impl Engine {
    /// Answers `caller`, who asks `action` for root on `node`.
    ///
    /// # Errors
    ///
    /// [`Refused`] for another asker or another action, and for a question that says anything about a person, a client or an
    /// actor: root on a node and a signed-in operator are never one caller.
    pub(crate) fn decide_node_root(
        &self,
        caller: &str,
        action: &'static str,
        node: &str,
        req: &DecideRequest,
    ) -> Result<Verdict, Refused> {
        if caller != ASKER || !ALLOWED.contains(&action) {
            return Err(forbidden("action"));
        }
        for (set, path) in [
            (req.person.is_set(), "person"),
            (req.context.is_set(), "context"),
            (req.client.is_set(), "client"),
            (req.requester.is_set(), "requester"),
            (req.actor.is_set(), "actor"),
            (req.kv.is_set(), "kv"),
            (req.workload.is_set(), "workload"),
        ] {
            if set {
                return Err(invalid(path));
            }
        }
        if !tenant_ok(node, false) || node.len() > NODE_MAX {
            return Err(invalid("principal.id"));
        }
        if !tenant_ok(&req.tenant, false) {
            return Err(invalid("tenant"));
        }
        let r = req.resource.as_option().ok_or(invalid("resource"))?;
        match (r.r#type.as_str(), action == HOLDS) {
            ("Boundary", true) if r.id == self.boundary => {}
            ("Account", false) if account_upstream(&r.id).is_some() => {}
            ("Boundary", true) | ("Account", false) => return Err(invalid("resource.id")),
            _ => return Err(invalid("resource.type")),
        }
        Ok(Verdict {
            allow: true,
            action,
            reasons: vec![Reason {
                policy_id: RULE.to_owned(),
                layer: LAYER_BUILTIN.to_owned(),
                annotations: std::collections::BTreeMap::new(),
            }],
            grant_names: Vec::new(),
            tenant: req.tenant.clone(),
            why: "",
            kv: None,
            program: None,
            mint: None,
            errors: 0,
        })
    }
}
