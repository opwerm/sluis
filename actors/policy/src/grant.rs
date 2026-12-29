//! The grant of an allow (ADR 0007 "Sealed grants"; build plan D-5): who carries it, for which
//! tenant, what it allows, and for how long. `key@` seals it with purpose `grant`.
//!
//! `policy` narrows and never widens: the grant allows what the asker asked for, cut down to what
//! the registry lets the asker do at all. `key@` and `store@` check the grant again against their
//! own tables, so a mistake here is caught there; this is the first check, not the only one.

use std::time::{Duration, SystemTime};

use buffa_types::google::protobuf::Timestamp;
use sluis_proto::sluis::r#type::v2alpha1::Grant;
use sluis_registry::KeyScope;

/// How long a grant lives: ADR 0007 says about 60 seconds, and `key@` refuses a grant that lives
/// longer than 60 seconds or ends later than 65 seconds from its own clock.
pub const GRANT_LIFE: Duration = Duration::from_secs(60);

/// The verbs of a grant (store-api.md "Verbs"; `watch` is a read of the change log and needs none).
pub const STORE_VERBS: [&str; 6] = ["get", "list", "create", "update", "delete", "apply"];
/// The operations of a grant (D-5: the tenant purposes `data` and `evidence` need one; `mac` and
/// `sign` are named for the grant's later users).
pub const KEY_OPS: [&str; 4] = ["seal", "open", "mac", "sign"];

/// The purposes of the key registry a grant can reach, with the scope of each, by the operation a
/// grant can name. The data keys are the tenant's, the KV store's and the program's, so the boundary
/// `data` key is not among them: a grant never reaches it.
fn purposes(op: &str) -> &'static [(KeyScope, &'static str)] {
    match op {
        "seal" | "open" => &[
            (KeyScope::Tenant, "data"),
            (KeyScope::Tenant, "evidence"),
            (KeyScope::KvStore, "secret"),
            (KeyScope::ProgramKey, "program"),
        ],
        "mac" => &[(KeyScope::Tenant, "pseudonym")],
        "sign" => &[(KeyScope::Boundary, "release-signing")],
        _ => &[],
    }
}

/// The most a holder can do under any grant: the store verbs it has on some tenant-scoped kind, and
/// the key operations it has on some purpose of a tenant, of a KV store or of a program's key (the
/// generated tables of the registry).
#[must_use]
pub fn ceiling(holder: &str) -> (Vec<&'static str>, Vec<&'static str>) {
    let verbs = STORE_VERBS
        .iter()
        .copied()
        .filter(|v| {
            sluis_registry::kinds().iter().any(|k| {
                k.scope == sluis_registry::Scope::BoundaryTenant
                    && sluis_registry::store_allows(holder, k.segment, v)
            })
        })
        .collect();
    let ops = KEY_OPS
        .iter()
        .copied()
        .filter(|op| {
            purposes(op)
                .iter()
                .any(|(scope, p)| sluis_registry::key_allows(holder, *scope, p, op))
        })
        .collect();
    (verbs, ops)
}

/// Why the asker's wishes cannot be a grant: a name that is not a verb or an operation.
#[derive(Debug, PartialEq, Eq)]
pub struct UnknownName;

/// What was asked, cut down to the ceiling, sorted and without repeats.
///
/// # Errors
///
/// [`UnknownName`] when a name is not in `names`: a request for something that does not exist is
/// refused, not narrowed to nothing.
pub fn narrow(
    asked: &[String],
    names: &[&str],
    ceiling: &[&'static str],
) -> Result<Vec<String>, UnknownName> {
    let mut out: Vec<String> = Vec::new();
    for a in asked {
        if !names.contains(&a.as_str()) {
            return Err(UnknownName);
        }
        if ceiling.contains(&a.as_str()) && !out.contains(a) {
            out.push(a.clone());
        }
    }
    out.sort();
    Ok(out)
}

pub use crate::decide::caps;

/// A `SystemTime` as a protobuf timestamp.
#[must_use]
pub fn timestamp(t: SystemTime) -> Timestamp {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    Timestamp {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
        ..Timestamp::default()
    }
}

/// Whom a grant is for: a tenant, KV stores or keys of programs, and never two of them. `key@` seals no
/// grant that names two and uses no key of the one under a grant for another (ADR 0047, ADR 0093).
pub enum Subject<'a> {
    /// The tenant of the question, or `*`.
    Tenant(&'a str),
    /// The names of KV stores, each once and at most 16 (`type.proto`, `Grant`). A decision about a KV
    /// action names one, the store it was about.
    Stores(Vec<String>),
    /// The keys of programs, `<program>.<key>`, each once and at most 64 (`type.proto`, `Grant`).
    ProgramKeys(Vec<String>),
    /// The one target that the holder may hand out a key for (ADR 0107).
    Target(&'a str),
}

/// What a decision puts in its grant.
pub struct Parts<'a> {
    pub boundary: &'a str,
    /// The actor that will carry the grant: the one that asked, from the transport, or the adapter of a target.
    pub holder: &'a str,
    pub subject: Subject<'a>,
    pub store_verbs: Vec<String>,
    pub key_ops: Vec<String>,
    pub decision_id: &'a str,
    pub action: &'a str,
    pub now: SystemTime,
}

/// The grant of a decision. It starts now and ends [`GRANT_LIFE`] later.
#[must_use]
pub fn build(p: Parts<'_>) -> Grant {
    let (mut tenants, mut stores, mut program_keys) = (Vec::new(), Vec::new(), Vec::new());
    let mut mint_target = String::new();
    match p.subject {
        Subject::Tenant(t) => tenants.push(t.to_owned()),
        Subject::Stores(s) => stores = s,
        Subject::ProgramKeys(k) => program_keys = k,
        Subject::Target(t) => t.clone_into(&mut mint_target),
    }
    Grant {
        boundary: p.boundary.to_owned(),
        tenants,
        stores,
        program_keys,
        holder: p.holder.to_owned(),
        store_verbs: p.store_verbs,
        key_ops: p.key_ops,
        issued_at: timestamp(p.now).into(),
        expires_at: timestamp(p.now + GRANT_LIFE).into(),
        decision_id: p.decision_id.to_owned(),
        action: p.action.to_owned(),
        mint_target,
        ..Grant::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_lives_exactly_as_long_as_key_allows() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let g = build(Parts {
            boundary: "dev",
            holder: "session",
            subject: Subject::Tenant("acme"),
            store_verbs: vec!["get".into()],
            key_ops: vec![],
            decision_id: "d",
            action: "token.issue",
            now,
        });
        let (i, e) = (
            g.issued_at.as_option().unwrap(),
            g.expires_at.as_option().unwrap(),
        );
        assert_eq!(e.seconds - i.seconds, 60);
        assert_eq!(e.nanos, i.nanos);
        assert_eq!(g.tenants, ["acme"]);
        assert!(g.stores.is_empty() && g.program_keys.is_empty());
    }

    #[test]
    fn a_grant_for_kv_stores_names_no_tenant() {
        let g = build(Parts {
            boundary: "dev",
            holder: "kv",
            subject: Subject::Stores(vec!["team".into()]),
            store_verbs: vec![],
            key_ops: vec!["open".into()],
            decision_id: "d",
            action: "a",
            now: SystemTime::UNIX_EPOCH,
        });
        assert_eq!(g.stores, ["team"]);
        assert!(g.tenants.is_empty() && g.program_keys.is_empty());
        // kv holds seal and open on the key of a store alone (keys.yaml), so its ceiling has the two from there.
        let (_, ops) = ceiling("kv");
        assert!(ops.contains(&"seal") && ops.contains(&"open"));
        assert!(!sluis_registry::key_allows(
            "kv",
            KeyScope::Tenant,
            "data",
            "open"
        ));
    }

    #[test]
    fn a_grant_for_the_keys_of_programs_names_no_tenant_and_no_store() {
        let g = build(Parts {
            boundary: "dev",
            holder: "programs",
            subject: Subject::ProgramKeys(vec!["photos.root".into(), "photos.index".into()]),
            store_verbs: vec![],
            key_ops: vec!["open".into()],
            decision_id: "d",
            action: "a",
            now: SystemTime::UNIX_EPOCH,
        });
        assert_eq!(g.program_keys, ["photos.root", "photos.index"]);
        assert!(g.tenants.is_empty() && g.stores.is_empty());
        // programs holds seal and open on the key of a program alone (keys.yaml), and `mac` on the pseudonym key as every work
        // actor does.
        assert_eq!(ceiling("programs").1, ["seal", "open", "mac"]);
        for (scope, purpose) in [
            (KeyScope::Tenant, "data"),
            (KeyScope::Tenant, "evidence"),
            (KeyScope::Tenant, "credential"),
            (KeyScope::Boundary, "data"),
            (KeyScope::KvStore, "secret"),
        ] {
            for op in ["seal", "open"] {
                assert!(
                    !sluis_registry::key_allows("programs", scope, purpose, op),
                    "{purpose} {op}"
                );
            }
        }
        // And no other actor holds the key of a program.
        for a in sluis_registry::actors() {
            for op in KEY_OPS {
                assert_eq!(
                    sluis_registry::key_allows(a.name, KeyScope::ProgramKey, "program", op),
                    a.name == "programs" && matches!(op, "seal" | "open"),
                    "{} {op}",
                    a.name
                );
            }
        }
    }

    #[test]
    fn the_ceiling_of_an_actor_is_what_the_registry_gives_it() {
        // session writes tenant kinds and seals and opens under the tenant's data key.
        let (verbs, ops) = ceiling("session");
        assert!(verbs.contains(&"create") && verbs.contains(&"get"));
        assert!(ops.contains(&"seal") && ops.contains(&"open"));
        // an actor of no rule gets nothing, and so does a name that is no actor.
        assert_eq!(ceiling("nobody"), (vec![], vec![]));
        // policy opens under the tenant's data key and never seals under it (keys.yaml).
        let (_, ops) = ceiling("policy");
        assert!(ops.contains(&"open") && !ops.contains(&"seal"));
    }

    /// What the passkey ceremonies of `session` ask a `token.issue` grant for survives the narrowing of the real policy: the
    /// caps of the action cut with the ceiling of the registry, as `service::narrowed` cuts them. A stand-in for policy that
    /// copies what it is asked would not show it if the real one took the verbs away.
    #[test]
    fn the_grant_of_a_sign_in_covers_what_a_passkey_writes() {
        let (cap_verbs, cap_ops) = caps("token.issue").unwrap();
        let (verbs, ops) = ceiling("session");
        let verbs: Vec<&str> = verbs
            .into_iter()
            .filter(|v| cap_verbs.contains(v))
            .collect();
        let ops: Vec<&str> = ops.into_iter().filter(|o| cap_ops.contains(o)).collect();
        let ask = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        // A registration creates a StaffPasskey, updates the Person (the user handle) and seals it; a sign-in updates the
        // StaffPasskey's counter.
        assert_eq!(
            narrow(&ask(&["create", "update"]), &STORE_VERBS, &verbs),
            Ok(ask(&["create", "update"]))
        );
        assert_eq!(
            narrow(&ask(&["seal", "open"]), &KEY_OPS, &ops),
            Ok(ask(&["open", "seal"]))
        );
        // The registry gives session the verbs on both kinds the passkey code writes, and the credential key by rule.
        assert!(sluis_registry::store_allows(
            "session",
            "staff-passkey",
            "create"
        ));
        assert!(sluis_registry::store_allows(
            "session",
            "staff-passkey",
            "update"
        ));
        assert!(sluis_registry::store_allows("session", "person", "update"));
        assert!(sluis_registry::store_allows(
            "session",
            "web-authn-challenge",
            "create"
        ));
        assert!(sluis_registry::key_allows(
            "session",
            sluis_registry::KeyScope::Tenant,
            "credential",
            "seal"
        ));
    }

    #[test]
    fn narrowing_cuts_to_the_ceiling_and_refuses_a_name_that_does_not_exist() {
        let ask = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            narrow(
                &ask(&["update", "get", "get", "delete"]),
                &STORE_VERBS,
                &["get", "update"]
            ),
            Ok(ask(&["get", "update"]))
        );
        assert_eq!(narrow(&ask(&["get"]), &STORE_VERBS, &[]), Ok(vec![]));
        assert_eq!(
            narrow(&ask(&["root"]), &STORE_VERBS, &["get"]),
            Err(UnknownName)
        );
    }
}
