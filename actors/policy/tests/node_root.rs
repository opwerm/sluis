#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! Root on a node (ADR 0105): what it may ask, that no policy file has a say, and that its question is never an operator's.

mod common;

use std::time::Duration;

use common::{Rig, entity, fresh_mfa, local_inputs, now, open_sealed};
use connectrpc::ErrorCode;
use policy::decide::caps;
use policy::engine::{Engine, Inputs, PolicyDoc};
use policy::node_root::RULE;
use sluis_proto::sluis::policy::v2alpha1::{
    ActorFacts, ClientFacts, DecideRequest, Decision, KvTarget, PersonFacts,
};

const PERSON: &str = "workforce/{{sub:alice}}";
/// The seven questions, each with the type of its resource.
const QUESTIONS: [(&str, &str, &str); 7] = [
    ("person.hold", "Account", PERSON),
    ("person.release", "Account", PERSON),
    ("person.holds", "Boundary", "dev"),
    ("session.end", "Account", PERSON),
    ("session.list", "Account", PERSON),
    ("person.passkeys", "Account", PERSON),
    ("person.passkey_remove", "Account", PERSON),
];

/// Root on `node1` asks `action` about `resource`, and wants every verb and operation there is.
fn ask(action: &str, resource: (&str, &str)) -> DecideRequest {
    let all = |names: &[&str]| names.iter().map(ToString::to_string).collect();
    DecideRequest {
        action: action.into(),
        principal: entity("NodeRoot", "node1").into(),
        resource: entity(resource.0, resource.1).into(),
        tenant: "acme".into(),
        grant_store_verbs: all(&["get", "list", "create", "update", "delete", "apply"]),
        grant_key_ops: all(&["seal", "open", "mac", "sign"]),
        ..DecideRequest::default()
    }
}

fn questions() -> [DecideRequest; 7] {
    QUESTIONS.map(|(action, ty, id)| ask(action, (ty, id)))
}

/// The local installation with these rules in place of its own.
fn rules(cedar: &str) -> Inputs {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: cedar.into(),
    }];
    i
}

/// Neither no rule at all, nor a `forbid` that covers everybody and everything, changes the answer.
///
/// verifies: REQ-SUBJ-077
#[test]
fn no_policy_file_gives_it_or_takes_it_away() {
    for cedar in [
        "@id(\"one\")\npermit (principal is Person, action == Action::\"token.issue\", resource is Client);",
        "@id(\"nobody\")\nforbid (principal, action, resource);",
    ] {
        let e = Engine::build(&rules(cedar)).unwrap_or_else(|e| panic!("{e}"));
        for q in questions() {
            let v = e.decide("session", &q).unwrap();
            assert!(v.allow, "{} under {cedar}", q.action);
            assert_eq!(v.reasons.len(), 1);
            assert_eq!(v.reasons[0].policy_id, RULE);
            assert_eq!(v.reasons[0].layer, "built-in");
            assert_eq!(v.tenant, "acme");
            assert!(v.grant_names.is_empty());
        }
    }
}

/// A policy file cannot even name the principal.
#[test]
fn a_policy_that_names_root_on_a_node_is_refused_at_load() {
    let r = Engine::build(&rules(
        "@id(\"root\")\npermit (principal is NodeRoot, action, resource);",
    ));
    assert!(r.is_err());
}

/// verifies: REQ-SUBJ-077
#[test]
fn every_other_action_and_every_other_peer_is_refused() {
    let e = Engine::build(&local_inputs()).unwrap_or_else(|e| panic!("{e}"));
    for (action, ty, id) in [
        ("token.issue", "Client", "example-app"),
        ("token.exchange", "Client", "example-app"),
        ("person.list", "Boundary", "dev"),
        ("person.rewrap", "Boundary", "dev"),
    ] {
        let r = e.decide("session", &ask(action, (ty, id))).unwrap_err();
        assert_eq!(
            (r.code, r.path),
            (ErrorCode::PermissionDenied, "action"),
            "{action}"
        );
    }
    for (caller, action) in [
        ("exchange", "token.exchange"),
        ("exchange", "token.exchange_agent"),
        ("writer", "audit.seal"),
        ("indexer", "audit.index"),
        ("reader", "audit.read"),
        ("console", "audit.read"),
        ("kv", "kv.read"),
        ("kv", "kv.write"),
        ("kv", "kv.rewrap"),
    ] {
        let r = e
            .decide(caller, &ask(action, ("Boundary", "dev")))
            .unwrap_err();
        assert_eq!(r.path, "action", "{caller} {action}");
    }
    for caller in ["exchange", "kv", "console", "reader", "entry", ""] {
        for q in questions() {
            let r = e.decide(caller, &q).unwrap_err();
            assert_eq!(
                (r.code, r.path),
                (ErrorCode::PermissionDenied, "action"),
                "{caller} {}",
                q.action
            );
        }
    }
}

/// One question never holds both an operator and root, whichever of the two the principal is.
///
/// verifies: REQ-SUBJ-077
#[test]
fn a_question_with_a_person_or_any_other_caller_in_it_is_refused() {
    let e = Engine::build(&local_inputs()).unwrap_or_else(|e| panic!("{e}"));
    let person = PersonFacts {
        subject: "p-1".into(),
        accounts: vec![PERSON.into()],
        state: "live".into(),
        org: "acme".into(),
        ..PersonFacts::default()
    };
    for q in questions() {
        let path = |r: &DecideRequest| e.decide("session", r).unwrap_err().path;
        let mut r = q.clone();
        r.person = person.clone().into();
        assert_eq!(path(&r), "person", "{}", q.action);
        // The other way round: an operator's question that calls itself root's is not one, and neither is root's without a name.
        r.principal = entity("Person", "node1").into();
        assert_eq!(path(&r), "person.subject", "{}", q.action);
        for id in ["", "*", "-", "a/b", "a b", "Node", &"n".repeat(65)] {
            let mut r = q.clone();
            r.principal = entity("NodeRoot", id).into();
            assert_eq!(path(&r), "principal.id", "{} {id}", q.action);
        }
        let mut r = q.clone();
        r.context = fresh_mfa().into();
        assert_eq!(path(&r), "context", "{}", q.action);
        let mut r = q.clone();
        r.client = ClientFacts::default().into();
        assert_eq!(path(&r), "client", "{}", q.action);
        let mut r = q.clone();
        r.requester = ClientFacts::default().into();
        assert_eq!(path(&r), "requester", "{}", q.action);
        let mut r = q.clone();
        r.actor = ActorFacts::default().into();
        assert_eq!(path(&r), "actor", "{}", q.action);
        let mut r = q.clone();
        r.kv = KvTarget::default().into();
        assert_eq!(path(&r), "kv", "{}", q.action);
        for tenant in ["", "*", "-", "a/b"] {
            let mut r = q.clone();
            r.tenant = tenant.into();
            assert_eq!(path(&r), "tenant", "{} {tenant}", q.action);
        }
    }
    for (action, ty, id, want) in [
        ("person.hold", "Boundary", "dev", "resource.type"),
        ("person.hold", "Person", "p-1", "resource.type"),
        ("person.hold", "Account", "no-upstream", "resource.id"),
        ("session.end", "Boundary", "dev", "resource.type"),
        ("session.list", "Boundary", "dev", "resource.type"),
        ("person.holds", "Account", PERSON, "resource.type"),
        ("person.holds", "Boundary", "other", "resource.id"),
        ("person.passkeys", "Boundary", "dev", "resource.type"),
        (
            "person.passkey_remove",
            "Account",
            "no-upstream",
            "resource.id",
        ),
    ] {
        let r = e.decide("session", &ask(action, (ty, id))).unwrap_err();
        assert_eq!(r.path, want, "{action} {ty} {id}");
    }
}

/// The grant is the operator's of the same action: its caps, its tenant and its minute. The record names root on the node.
///
/// verifies: REQ-SUBJ-077
#[tokio::test]
async fn the_grant_is_no_wider_and_no_longer_than_an_operators() {
    let rig = Rig::with(
        "session",
        &rules("@id(\"nobody\")\nforbid (principal, action, resource);"),
    )
    .await;
    for q in questions() {
        let r = rig.client.decide(q.clone()).await.unwrap().into_owned();
        assert_eq!(r.decision, Decision::ALLOW, "{}", q.action);
        let g = open_sealed(&r.sealed_grant);
        let sorted = |names: &[&str]| {
            let mut v: Vec<String> = names.iter().map(ToString::to_string).collect();
            v.sort();
            v
        };
        let (verbs, ops) = caps(&q.action).unwrap();
        assert_eq!(g.store_verbs, sorted(verbs), "{}", q.action);
        assert_eq!(g.key_ops, sorted(ops), "{}", q.action);
        assert_eq!(g.holder, "session");
        assert_eq!(g.tenants, ["acme"]);
        let end = g.expires_at.as_option().unwrap().seconds;
        let start = i64::try_from(
            now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let life = i64::try_from(Duration::from_secs(60).as_secs()).unwrap();
        assert!(end <= start + life, "{} lives {}", q.action, end - start);
    }
    let records = rig.around.spool.of("policy.decide");
    assert_eq!(records.len(), QUESTIONS.len());
    for (r, _) in records {
        let s = &r["unmapped"]["sluis"];
        assert_eq!(s["principal_type"], "NodeRoot");
        assert_eq!(s["node"], "node1");
        assert_eq!(s["layers"], serde_json::json!(["built-in"]));
        assert_eq!(r["metadata"]["tenant_uid"], "acme");
        assert!(r.get("resources").is_none(), "{r}");
        assert!(!r.to_string().contains("alice"), "{r}");
    }
}

/// As for an operator: a hold does not wait for the audit log, and everything else does.
#[tokio::test]
async fn only_the_hold_is_handed_out_without_its_record() {
    let rig = Rig::new("session").await;
    *rig.around.spool.fail.lock().unwrap() = Some(ErrorCode::Unavailable);
    for q in questions() {
        let got = rig.client.decide(q.clone()).await;
        if q.action == "person.hold" {
            assert!(!got.unwrap().into_owned().sealed_grant.is_empty());
        } else {
            assert_eq!(
                got.unwrap_err().code,
                ErrorCode::Unavailable,
                "{}",
                q.action
            );
        }
    }
}
