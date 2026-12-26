//! The rules of the state block while the restore command hosts it. Nothing serves it on a socket, so the caller is always
//! `store`.
//!
//! It may read the kinds it may restore (the rule table's `restore` of `store`). A plan may do nothing else: every write
//! is refused, `Restore` included. An apply may also `Restore` those kinds, and create and update `MaintenanceMode`.

use atoom_blocks_state::hooks::{Allow, Call, Refusal, Rules, Verb};
use connectrpc::RequestContext;
use futures::future::BoxFuture;

use crate::messages::MAINTENANCE_KIND;

/// The one actor of the command.
const ACTOR: &str = "store";

/// The caller of every call of the command's own block.
#[must_use]
pub fn identify(_: &RequestContext) -> Option<String> {
    Some(ACTOR.to_owned())
}

/// The rules hook of the restore command.
pub struct RestoreRules {
    applying: bool,
}

impl RestoreRules {
    /// The rules of `store restore plan`: reads only.
    pub const PLAN: Self = Self { applying: false };
    /// The rules of `store restore apply`.
    pub const APPLY: Self = Self { applying: true };
}

fn decide(applying: bool, call: Call<'_>) -> Result<Allow, Refusal> {
    let Some(kind) = call.kind.filter(|_| call.caller == ACTOR) else {
        return Err(Refusal::denied("rule"));
    };
    let segment = kind.segment.as_str();
    let may = |verb| sluis_registry::store_allows(ACTOR, segment, verb);
    let allowed = match call.verb {
        Verb::Get | Verb::List | Verb::ListTenants => may("restore"),
        Verb::Restore => applying && may("restore"),
        Verb::Create => applying && segment == MAINTENANCE_KIND && may("create"),
        Verb::Update => applying && segment == MAINTENANCE_KIND && may("update"),
        _ => false,
    };
    if allowed {
        Ok(Allow::Any)
    } else {
        Err(Refusal::denied("rule"))
    }
}

impl Rules for RestoreRules {
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        Box::pin(std::future::ready(decide(self.applying, call)))
    }
}

#[cfg(test)]
mod tests {
    use atoom_blocks_state::registry::Registry;

    use super::*;

    const VERBS: [Verb; 12] = [
        Verb::Get,
        Verb::List,
        Verb::Create,
        Verb::Update,
        Verb::Delete,
        Verb::Apply,
        Verb::Watch,
        Verb::Describe,
        Verb::Count,
        Verb::ListTenants,
        Verb::Restore,
        Verb::Export,
    ];

    /// Every verb of every declared kind, under the rules of a plan and of an apply. A plan reads the restorable kinds and
    /// writes nothing. An apply adds `Restore` of them and the create and update of `MaintenanceMode`, and nothing else.
    ///
    /// verifies: REQ-BACKUP-043, REQ-BACKUP-056
    #[test]
    fn a_plan_allows_no_write_and_an_apply_only_what_it_writes() {
        let registry = Registry::merge(&crate::host::declarations().unwrap()).unwrap();
        let mut allowed = [0, 0];
        let mut maintenance = 0;
        for kind in registry.kinds() {
            let restorable =
                sluis_registry::kind_by_segment(&kind.segment).is_some_and(|k| k.backed_up);
            let mode = kind.segment == MAINTENANCE_KIND;
            for verb in VERBS {
                for applying in [false, true] {
                    let call = |caller| Call {
                        caller,
                        verb,
                        kind: Some(kind),
                        tenant: "",
                        id: None,
                        authorization: &[],
                    };
                    assert!(decide(applying, call("kv")).is_err());
                    let ok = decide(applying, call(ACTOR)).is_ok();
                    let read = matches!(verb, Verb::Get | Verb::List | Verb::ListTenants);
                    let written = applying
                        && ((verb == Verb::Restore && restorable)
                            || (mode && matches!(verb, Verb::Create | Verb::Update)));
                    assert_eq!(
                        ok,
                        (read && restorable) || written,
                        "{} {} applying {applying}",
                        kind.segment,
                        verb.as_str()
                    );
                    assert!(applying || !(ok && verb.writes()));
                    allowed[usize::from(applying)] += usize::from(ok);
                    maintenance += usize::from(ok && mode);
                }
            }
        }
        assert!(allowed[0] > 100, "a sweep over nothing");
        assert!(allowed[1] > allowed[0]);
        assert_eq!(maintenance, 2);
    }
}
