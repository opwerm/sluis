//! The rules of the state block while the restore command hosts it. Nothing serves it on a socket, so the caller is always
//! `store`.
//!
//! It may read the kinds it may restore (the rule table's `restore` of `store`) and nothing else. Every write is refused,
//! `Restore` included: a plan writes nothing, and `apply`, which would add `Restore` here, is not built.

use atoom_blocks_state::hooks::{Allow, Call, Refusal, Rules, Verb};
use connectrpc::RequestContext;
use futures::future::BoxFuture;

/// The one actor of the command.
const ACTOR: &str = "store";

/// The caller of every call of the command's own block.
#[must_use]
pub fn identify(_: &RequestContext) -> Option<String> {
    Some(ACTOR.to_owned())
}

/// The rules hook of the restore command.
pub struct RestoreRules;

fn decide(call: Call<'_>) -> Result<Allow, Refusal> {
    let read = matches!(call.verb, Verb::Get | Verb::List | Verb::ListTenants);
    let restored = call
        .kind
        .is_some_and(|k| sluis_registry::store_allows(ACTOR, &k.segment, "restore"));
    if call.caller == ACTOR && read && restored {
        Ok(Allow::Any)
    } else {
        Err(Refusal::denied("rule"))
    }
}

impl Rules for RestoreRules {
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        Box::pin(std::future::ready(decide(call)))
    }
}

#[cfg(test)]
mod tests {
    use atoom_blocks_state::registry::Registry;

    use super::*;

    /// Every verb of every declared kind: only the reads of a kind that the command may restore are allowed.
    ///
    /// verifies: REQ-BACKUP-043
    #[test]
    fn the_rules_allow_reads_of_restorable_kinds_and_no_write() {
        let registry = Registry::merge(&crate::host::declarations().unwrap()).unwrap();
        let verbs = [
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
        let mut allowed = 0;
        for kind in registry.kinds() {
            let restorable =
                sluis_registry::kind_by_segment(&kind.segment).is_some_and(|k| k.backed_up);
            for verb in verbs {
                let ok = decide(Call {
                    caller: ACTOR,
                    verb,
                    kind: Some(kind),
                    tenant: "",
                    id: None,
                    authorization: &[],
                })
                .is_ok();
                let read = matches!(verb, Verb::Get | Verb::List | Verb::ListTenants);
                assert_eq!(ok, read && restorable, "{} {}", kind.segment, verb.as_str());
                assert!(!(ok && verb.writes()));
                allowed += usize::from(ok);
            }
        }
        assert!(allowed > 100, "a sweep over nothing");
    }
}
