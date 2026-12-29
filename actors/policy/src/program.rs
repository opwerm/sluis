//! A question about the keys of a program (ADR 0093, ADR 0110): may this Kubernetes ServiceAccount open, or seal, with these keys?
//!
//! The `ProgramKeys` documents say who may. They reach Cedar as two attributes of each key, `open` and `seal`, which hold the
//! workloads that its document gives the right to, and which nothing but the documents fills. Two rules of the built-in layer
//! read them: what is listed is permitted, and what is not is forbidden. A `forbid` holds whatever a `permit` of an operator
//! says, so a rule of the configuration can only take away (REQ-KEYS-320).
//!
//! The workload is named here and nowhere else: `policy` makes its SPIFFE ID of the facts in the question and of the trust domain
//! of its own `Boundary`, and the question has no place for an ID that could say something else.

use std::collections::{BTreeMap, BTreeSet};

use connectrpc::error::ErrorCode;
use serde_json::{Value, json};
use sluis_proto::sluis::policy::v2alpha1::DecideRequest;
pub use sluis_store::programid::{KEYS_MAX, Workload};
use sluis_store::programid::{is_name, split};

use crate::decide::{Refused, Verdict, invalid};
use crate::engine::{Engine, Reason, uid_of};

/// The action that opens values.
pub(crate) const OPEN: &str = "program.open";
/// The action that seals values.
pub(crate) const SEAL: &str = "program.seal";

/// The type of the principal of these questions, for the record of the decision.
pub const WORKLOAD: &str = "Workload";

/// How the workload proved itself (ADR 0109): `programs` takes no other proof.
const VERIFIER: &str = "k8s-sa-token";

/// One ServiceAccount of a `ProgramKeys` document, and the keys it may use.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity {
    pub cluster: String,
    pub namespace: String,
    pub service_account: String,
    pub open: BTreeSet<String>,
    pub seal: BTreeSet<String>,
}

impl Identity {
    /// The workload it is.
    #[must_use]
    pub fn workload(&self) -> Workload<'_> {
        Workload {
            cluster: &self.cluster,
            namespace: &self.namespace,
            service_account: &self.service_account,
        }
    }
}

/// One `ProgramKeys` document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program {
    pub keys: BTreeSet<String>,
    /// In order, so that two documents that say the same have one digest.
    pub identities: BTreeSet<Identity>,
}

/// The programs of the configuration, by name.
pub type Programs = BTreeMap<String, Program>;

/// The entity types of this module that a rule may name.
pub const TYPES: [&str; 2] = ["Program", "ProgramKey"];

/// Whether `id` can be the id of an entity of the type `ty` of [`TYPES`]. A rule that names one that cannot be would never match.
#[must_use]
pub fn id_ok(ty: &str, id: &str) -> bool {
    match ty {
        "ProgramKey" => split(id).is_some(),
        _ => is_name(id),
    }
}

/// Whether a document is one that store@ would have loaded.
pub(crate) fn sound(name: &str, p: &Program) -> bool {
    is_name(name)
        && (1..=KEYS_MAX).contains(&p.keys.len())
        && p.keys.iter().all(|k| is_name(k))
        && p.identities.iter().all(|i| {
            i.workload().fault().is_none() && i.open.union(&i.seal).all(|k| p.keys.contains(k))
        })
}

/// The programs as fields of a digest. Each field has its length in the digest and no name holds a comma, so two
/// configurations never give the same fields.
pub(crate) fn fields(trust_domain: &str, programs: &Programs) -> Vec<Vec<u8>> {
    let list = |s: &BTreeSet<String>| {
        s.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(",")
            .into_bytes()
    };
    let mut out = vec![b"trust_domain".to_vec(), trust_domain.as_bytes().to_vec()];
    for (name, p) in programs {
        out.extend([
            b"ProgramKeys".to_vec(),
            name.clone().into_bytes(),
            list(&p.keys),
        ]);
        for i in &p.identities {
            out.extend([
                b"identity".to_vec(),
                i.cluster.clone().into_bytes(),
                i.namespace.clone().into_bytes(),
                i.service_account.clone().into_bytes(),
                list(&i.open),
                list(&i.seal),
            ]);
        }
    }
    out
}

/// What was decided on, for the grant and for the record of the asker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The SPIFFE ID of the workload.
    pub workload: String,
    /// The keys, `<program>.<key>`, in the order of the question.
    pub keys: Vec<String>,
}

impl Engine {
    /// Decides whether a workload may do `action` with every key of the question. One key that it may not use denies the whole
    /// question.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a question that has anything but a workload and 1 to 64 keys, each once, and `unavailable` when the
    /// boundary that was read has no trust domain, because a workload has no name then.
    pub(crate) fn decide_program(
        &self,
        action: &'static str,
        req: &DecideRequest,
    ) -> Result<Verdict, Refused> {
        // The workload and the keys are the whole question. No tenant owns a key of a program.
        for (set, path) in [
            (!req.tenant.is_empty(), "tenant"),
            (req.principal.is_set(), "principal"),
            (req.resource.is_set(), "resource"),
            (req.context.is_set(), "context"),
            (req.person.is_set(), "person"),
            (req.client.is_set(), "client"),
            (req.requester.is_set(), "requester"),
            (req.actor.is_set(), "actor"),
            (req.kv.is_set(), "kv"),
            (!req.grant_store_verbs.is_empty(), "grant_store_verbs"),
        ] {
            if set {
                return Err(invalid(path));
            }
        }
        let w = req.workload.as_option().ok_or(invalid("workload"))?;
        let workload = Workload {
            cluster: &w.cluster,
            namespace: &w.namespace,
            service_account: &w.service_account,
        };
        if let Some((field, _)) = workload.fault() {
            return Err(invalid(match field {
                "cluster" => "workload.cluster",
                "namespace" => "workload.namespace",
                _ => "workload.service_account",
            }));
        }
        if !(1..=KEYS_MAX).contains(&req.program_keys.len()) {
            return Err(invalid("program_keys"));
        }
        let mut keys: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
        for name in &req.program_keys {
            let parts = split(name).ok_or(invalid("program_keys"))?;
            if keys.insert(name, parts).is_some() {
                return Err(invalid("program_keys"));
            }
        }
        let id = workload.id(&self.trust_domain).ok_or(Refused {
            code: ErrorCode::Unavailable,
            reason: "config",
            path: "",
        })?;

        let entities = self
            .entities(self.program_entities(&id, &workload, &keys))
            .map_err(|_| invalid("request"))?;
        let (mut allowed, mut refusing) = (BTreeMap::new(), BTreeMap::new());
        let (mut deny, mut errors) = (false, 0);
        for name in keys.keys() {
            let (Some(principal), Some(act), Some(resource)) = (
                uid_of(WORKLOAD, &id),
                uid_of("Action", action),
                uid_of("ProgramKey", name),
            ) else {
                return Err(invalid("request"));
            };
            let e = self
                .evaluate_uids(principal, act, resource, json!({}), &entities)
                .map_err(|_| invalid("request"))?;
            errors += e.errors;
            deny |= !e.allow;
            let of = if e.allow { &mut allowed } else { &mut refusing };
            of.extend(e.reasons.into_iter().map(|r| (r.policy_id.clone(), r)));
        }
        // As for every other action: a policy that errored may have been a forbid, so an allow past one is a denial.
        let past_error = !deny && errors > 0;
        let reasons: BTreeMap<String, Reason> = match (deny, past_error) {
            (true, _) => refusing,
            (_, true) => BTreeMap::new(),
            _ => allowed,
        };
        Ok(Verdict {
            allow: !deny && !past_error,
            action,
            reasons: reasons.into_values().collect(),
            grant_names: Vec::new(),
            tenant: String::new(),
            why: if past_error { "evaluation" } else { "" },
            kv: None,
            mint: None,
            program: Some(Asked {
                workload: id,
                keys: req.program_keys.clone(),
            }),
            errors,
        })
    }

    /// The workload, the keys that were asked about with who may use them, their programs and the boundary, as Cedar JSON. A
    /// key that no document lists has nobody in either set.
    fn program_entities(
        &self,
        id: &str,
        workload: &Workload<'_>,
        keys: &BTreeMap<&str, (&str, &str)>,
    ) -> Vec<Value> {
        let boundary = json!({"type": "Boundary", "id": self.boundary});
        let mut out = vec![
            json!({"uid": boundary, "attrs": {}, "parents": []}),
            json!({
                "uid": {"type": WORKLOAD, "id": id},
                "attrs": {
                    "verifier": VERIFIER,
                    "cluster": workload.cluster,
                    "namespace": workload.namespace,
                    "service_account": workload.service_account,
                },
                "parents": [],
            }),
        ];
        out.extend(self.grant_entities.iter().cloned());
        let programs: BTreeSet<&str> = keys.values().map(|(program, _)| *program).collect();
        out.extend(programs.into_iter().map(
            |p| json!({"uid": {"type": "Program", "id": p}, "attrs": {}, "parents": [boundary]}),
        ));
        for (name, (program, key)) in keys {
            let of = |right: fn(&Identity) -> &BTreeSet<String>| -> Vec<Value> {
                self.programs
                    .get(*program)
                    .filter(|p| p.keys.contains(*key))
                    .into_iter()
                    .flat_map(|p| &p.identities)
                    .filter(|i| right(i).contains(*key))
                    .filter_map(|i| i.workload().id(&self.trust_domain))
                    .map(|id| json!({"__entity": {"type": WORKLOAD, "id": id}}))
                    .collect()
            };
            out.push(json!({
                "uid": {"type": "ProgramKey", "id": name},
                "attrs": {"open": of(|i| &i.open), "seal": of(|i| &i.seal)},
                "parents": [{"type": "Program", "id": program}],
            }));
        }
        out
    }
}
