//! The question `credential.mint` (ADR 0107): whether a program may have a short-lived key for a target of the installation.
//!
//! It is decided apart from the questions about a person: it has other facts, no tenant and no grant names. The permit of an
//! allow is for the adapter that serves the target, which `policy` reads from the configuration and never from the asker.
//! The workload is named as a question about the keys of a program names it (`program.rs`): the asker gives the facts of the
//! token that it verified, and `policy` alone makes the SPIFFE ID, of them and of the trust domain of its own `Boundary`.

use std::collections::BTreeMap;

use serde_json::json;
use sluis_proto::sluis::policy::v2alpha1::DecideRequest;

use connectrpc::error::ErrorCode;

use crate::decide::{Refused, Verdict, invalid};
use crate::engine::{Engine, uid_of};
use crate::program::{WORKLOAD, Workload};

/// The action.
pub(crate) const MINT: &str = "credential.mint";

/// The targets that have an `InstallationMinterTarget` document, and the adapter that serves each.
pub type Targets = BTreeMap<String, &'static str>;

/// The adapter that serves the buckets of Cloudflare R2.
pub const R2_HOLDER: &str = "adapter-cloudflare";

/// The target of an allow, and the one actor that its grant is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mint {
    pub target: String,
    pub holder: &'static str,
    /// The SPIFFE ID of the workload that asked.
    pub workload: String,
}

/// How the workload proved itself (ADR 0109): `exchange` asks only for a Kubernetes token that it verified.
const VERIFIER: &str = "k8s-sa-token";

/// The name of a target: 1 to 63 characters of a-z, 0-9 and -, and no - at the start.
#[must_use]
pub fn name_ok(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Engine {
    pub(crate) fn decide_mint(&self, req: &DecideRequest) -> Result<Verdict, Refused> {
        // The workload and the target are the whole question. A target belongs to the installation, so no tenant.
        for (set, path) in [
            (!req.tenant.is_empty(), "tenant"),
            (req.principal.is_set(), "principal"),
            (req.person.is_set(), "person"),
            (req.client.is_set(), "client"),
            (req.actor.is_set(), "actor"),
            (req.requester.is_set(), "requester"),
            (req.context.is_set(), "context"),
            (req.kv.is_set(), "kv"),
            // The grant of an allow gives neither, and an asker that wants one asks the wrong question.
            (!req.grant_store_verbs.is_empty(), "grant_store_verbs"),
            (!req.grant_key_ops.is_empty(), "grant_key_ops"),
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
        let r = req.resource.as_option().ok_or(invalid("resource"))?;
        if r.r#type != "MintTarget" {
            return Err(invalid("resource.type"));
        }
        if !name_ok(&r.id) {
            return Err(invalid("resource.id"));
        }
        let id = workload.id(&self.trust_domain).ok_or(Refused {
            code: ErrorCode::Unavailable,
            reason: "config",
            path: "",
        })?;
        let (Some(principal), Some(action), Some(resource)) = (
            uid_of(WORKLOAD, &id),
            uid_of("Action", MINT),
            uid_of("MintTarget", &r.id),
        ) else {
            return Err(invalid("request"));
        };
        let entities = self
            .entities(vec![
                json!({"uid": {"type": "Boundary", "id": self.boundary}, "attrs": {}, "parents": []}),
                json!({
                    "uid": {"type": WORKLOAD, "id": id},
                    "attrs": {
                        "verifier": VERIFIER, "cluster": w.cluster,
                        "namespace": w.namespace, "service_account": w.service_account,
                    },
                    "parents": [],
                }),
                json!({
                    "uid": {"type": "MintTarget", "id": r.id},
                    "attrs": {},
                    "parents": [{"type": "Boundary", "id": self.boundary}],
                }),
            ])
            .map_err(|_| invalid("request"))?;
        let e = self
            .evaluate_uids(principal, action, resource, json!({}), &entities)
            .map_err(|_| invalid("request"))?;
        // A target that no document names is denied, also under a rule for every target. The asker cannot tell it from one
        // that no rule opens; the audit record can.
        let holder = self.targets.get(&r.id).copied();
        let past_error = e.allow && e.errors > 0;
        let allow = e.allow && !past_error && holder.is_some();
        let withdrawn = e.allow && !allow;
        Ok(Verdict {
            allow,
            action: MINT,
            reasons: if withdrawn { Vec::new() } else { e.reasons },
            grant_names: Vec::new(),
            tenant: String::new(),
            why: if holder.is_none() {
                "unknown_target"
            } else if past_error {
                "evaluation"
            } else {
                ""
            },
            kv: None,
            program: None,
            mint: holder.map(|holder| Mint {
                target: r.id.clone(),
                holder,
                workload: id,
            }),
            errors: e.errors,
        })
    }
}
