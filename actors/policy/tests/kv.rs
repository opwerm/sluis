#![allow(refining_impl_trait)] // the generated traits return `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The decisions about the key-value stores (ADR 0047): a rule on a folder, on a store and on a group, the age of the sign-in,
//! the refusals, and what the answer and the audit record say.

mod common;

use common::{Rig, entity, fresh_mfa, kv, local_inputs, local_stores, org, store, token};
use connectrpc::error::ErrorCode;
use policy::decide::Verdict;
use policy::engine::{Engine, Inputs, PolicyDoc};
use policy::kv::Stores;
use policy::source::{Reloaded, Reloader, StoreSource};
use sluis_kit::{dial, refusal_reason};
use sluis_proto::sluis::policy::v2alpha1::{
    Authentication, ClientFacts, DecideRequest, DecideResponse, Decision, KvTarget,
};

/// The actions on a secret or a folder, and the one on a store.
const ON_A_PATH: [&str; 8] = [
    "kv.read",
    "kv.list",
    "kv.metadata.read",
    "kv.write",
    "kv.metadata.write",
    "kv.delete",
    "kv.undelete",
    "kv.destroy",
];
const REWRAP: &str = "kv.rewrap";

const READER: &str = "workforce/u-6001";
const WRITER: &str = "workforce/u-6002";
const ALICE: &str = "workforce/{{sub:alice}}";
const NOBODY: &str = "workforce/u-1001"; // holds the user role of the example app, and no role of KV

/// An installation whose only policy is `rules`, with these stores and their groups.
fn with(rules: &str, stores: &[(&str, &[&str])]) -> Inputs {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: rules.into(),
    }];
    i.stores = stores
        .iter()
        .map(|(s, groups)| {
            (
                (*s).to_owned(),
                groups.iter().map(|g| (*g).to_owned()).collect(),
            )
        })
        .collect::<Stores>();
    i
}

fn engine(i: &Inputs) -> Engine {
    Engine::build(i).unwrap_or_else(|e| panic!("{e}"))
}

fn decide(e: &Engine, req: &DecideRequest) -> Verdict {
    e.decide("kv", req)
        .unwrap_or_else(|r| panic!("{} was refused: {r:?}", req.action))
}

fn allows(e: &Engine, req: &DecideRequest) -> bool {
    decide(e, req).allow
}

/// The request with a sign-in of this age; `None` for one whose age is not known.
fn age(mut r: DecideRequest, age: Option<i64>) -> DecideRequest {
    r.context = Authentication {
        auth_age: age,
        ..Authentication::default()
    }
    .into();
    r
}

/// The path that `action` is asked with: `rewrap` is asked on the store.
fn path_for<'a>(action: &str, path: &'a str) -> &'a str {
    if action == REWRAP { "" } else { path }
}

/// verifies: REQ-KV-004
#[test]
fn a_rule_on_a_folder_covers_every_path_below_it_and_no_neighbour() {
    let e = engine(&with(
        "@id(\"team-a\")\npermit (principal is Person, action, resource in KvNode::\"dev/team/a\");",
        &[("dev", &[]), ("other", &[])],
    ));
    for action in ON_A_PATH {
        for path in ["team/a", "team/a/db", "team/a/x/y/z"] {
            assert!(allows(&e, &kv(action, NOBODY, path)), "{action} {path}");
        }
        for path in [
            "team/ab",
            "team/ab/db",
            "team/a.b",
            "team/A/db",
            "team",
            "a",
            "x/team/a",
            "team/b/a",
        ] {
            assert!(!allows(&e, &kv(action, NOBODY, path)), "{action} {path}");
        }
        // The same path in another store is another path.
        assert!(
            !allows(&e, &store(kv(action, NOBODY, "team/a/db"), "other")),
            "{action}"
        );
    }
    // The rule is on a folder, so it says nothing about the top of the store or the whole store.
    assert!(!allows(&e, &kv("kv.list", NOBODY, "")));
    assert!(!allows(&e, &kv(REWRAP, NOBODY, "")));
}

/// verifies: REQ-KV-004
#[test]
fn a_forbid_on_a_folder_wins_over_a_rule_on_the_store() {
    let e = engine(&with(
        "@id(\"all\")\npermit (principal is Person, action, resource in KvStore::\"dev\");\n\
         @id(\"not-prod\")\nforbid (principal is Person, action, resource in KvNode::\"dev/prod\");",
        &[("dev", &[])],
    ));
    assert!(allows(&e, &kv("kv.read", NOBODY, "production/db")));
    assert!(allows(&e, &kv("kv.list", NOBODY, "")));
    assert!(allows(&e, &kv(REWRAP, NOBODY, "")));
    let v = decide(&e, &kv("kv.read", NOBODY, "prod/db"));
    assert!(!v.allow);
    assert_eq!(v.reasons[0].policy_id, "not-prod");
}

/// verifies: REQ-KV-004
#[test]
fn a_rule_for_one_action_allows_no_other() {
    let all = || ON_A_PATH.into_iter().chain([REWRAP]);
    for ruled in all() {
        let e = engine(&with(
            &format!(
                "@id(\"one\")\npermit (principal is Person, action == Action::\"{ruled}\", resource in KvStore::\"dev\");"
            ),
            &[("dev", &[])],
        ));
        for asked in all() {
            let req = kv(asked, NOBODY, path_for(asked, "a/b"));
            assert_eq!(
                allows(&e, &req),
                asked == ruled,
                "a rule for {ruled}, {asked} asked"
            );
        }
    }
}

/// verifies: REQ-KV-005
#[test]
fn a_rule_on_a_group_covers_every_store_that_names_it_and_no_other() {
    let e = engine(&with(
        "@id(\"infra\")\npermit (principal is Person, action, resource in KvGroup::\"infra\");",
        &[
            ("one", &["infra"]),
            ("two", &["apps", "infra"]),
            ("three", &["apps"]),
            // a store with the name of the group is not in the group
            ("infra", &[]),
        ],
    ));
    for action in ON_A_PATH.into_iter().chain([REWRAP]) {
        let ask = |s: &str| store(kv(action, NOBODY, path_for(action, "a/b")), s);
        assert!(allows(&e, &ask("one")), "{action}");
        assert!(allows(&e, &ask("two")), "{action}");
        assert!(!allows(&e, &ask("three")), "{action}");
        assert!(!allows(&e, &ask("infra")), "{action}");
    }
}

/// verifies: REQ-KV-036
#[test]
fn a_subtree_that_needs_a_recent_sign_in_refuses_an_old_one_and_one_of_unknown_age() {
    let e = engine(&local_inputs());
    for action in ON_A_PATH {
        let ask = |path: &str, a: Option<i64>| decide(&e, &age(kv(action, ALICE, path), a));
        for path in ["restricted", "restricted/db", "restricted/x/y"] {
            for fresh in [0, 300] {
                assert!(ask(path, Some(fresh)).allow, "{action} {path} {fresh}");
            }
            for old in [Some(301), Some(86_400), None] {
                let v = ask(path, old);
                assert!(!v.allow, "{action} {path} {old:?}");
                assert_eq!(v.reasons.len(), 1);
                assert_eq!(v.reasons[0].policy_id, "kv-restricted-fresh");
                assert_eq!(
                    v.reasons[0].annotations.get("step_up").map(String::as_str),
                    Some("max_age=300"),
                    "the asker reads what to ask for from the reason"
                );
            }
        }
        // Outside the subtree the age is not asked about.
        for path in ["restricted2/db", "team/restricted"] {
            assert!(ask(path, None).allow, "{action} {path}");
        }
    }
    // An age below zero is no age: the question is refused.
    let r = e
        .decide("kv", &age(kv("kv.read", ALICE, "restricted/db"), Some(-1)))
        .unwrap_err();
    assert_eq!(r.path, "context");
}

#[test]
fn without_a_kv_rule_nothing_is_allowed() {
    // The local policy with its section on KV cut out, but for the bindings: a role alone opens nothing.
    let mut i = local_inputs();
    let cedar = i.policies[0].cedar.clone();
    let (a, b) = (
        cedar.find("// A reader reads every store").unwrap(),
        cedar.find("// ---- Signing a release").unwrap(),
    );
    i.policies[0].cedar = format!("{}{}", &cedar[..a], &cedar[b..]);
    let e = engine(&i);
    for action in ON_A_PATH.into_iter().chain([REWRAP]) {
        for account in [NOBODY, READER, WRITER, ALICE] {
            let v = decide(&e, &kv(action, account, path_for(action, "a/b")));
            assert!(!v.allow, "{action} {account}");
            assert!(v.reasons.is_empty(), "{action} {account}");
        }
    }
}

#[test]
fn the_roles_of_the_local_installation_allow_what_their_comments_say() {
    let e = engine(&local_inputs());
    let read = ["kv.read", "kv.list", "kv.metadata.read"];
    let write = ["kv.write", "kv.metadata.write", "kv.delete", "kv.undelete"];
    for action in ON_A_PATH.into_iter().chain([REWRAP]) {
        let ask = |account| allows(&e, &kv(action, account, path_for(action, "team/db")));
        assert!(!ask(NOBODY), "{action}");
        assert_eq!(ask(READER), read.contains(&action), "{action}");
        assert_eq!(
            ask(WRITER),
            read.contains(&action) || write.contains(&action),
            "{action}"
        );
        assert!(ask(ALICE), "{action}");
    }
    // The top of the store is a folder like the others.
    assert!(allows(&e, &kv("kv.list", READER, "")));
    // A held person gets nothing, whatever the roles.
    let mut held = kv("kv.read", ALICE, "team/db");
    let mut p = held.person.as_option().unwrap().clone();
    p.state = "held".into();
    held.person = p.into();
    let v = decide(&e, &held);
    assert!(!v.allow);
    assert_eq!(v.reasons[0].policy_id, "builtin-person-not-live");
}

#[test]
fn a_question_that_breaks_the_rules_of_the_contract_is_refused() {
    use ErrorCode::{InvalidArgument as Bad, PermissionDenied as Denied};
    let e = engine(&local_inputs());
    let ok = || kv("kv.read", ALICE, "a/b");
    let mut cases: Vec<(&str, DecideRequest, ErrorCode, &str)> = Vec::new();

    let (long, deep) = ("x".repeat(513), ["s"; 17].join("/"));
    for path in [
        "", "/a", "a/", "a//b", ".", "..", "a/../b", "a/./b", "a b", "a%2Fb", "é", &long, &deep,
    ] {
        for action in ON_A_PATH {
            if action != "kv.list" || !path.is_empty() {
                cases.push(("a bad path", kv(action, ALICE, path), Bad, "kv.path"));
            }
        }
    }
    cases.push(("a rewrap of a path", kv(REWRAP, ALICE, "a"), Bad, "kv.path"));
    for s in ["", "Dev", "dev/a", "d.v", &"x".repeat(33)] {
        cases.push(("a bad store", store(ok(), s), Bad, "kv.store"));
    }

    let mut r = ok();
    r.kv = None::<KvTarget>.into();
    cases.push(("no store and path", r, Bad, "kv"));
    let mut r = token("token.issue", &[NOBODY], "live", fresh_mfa());
    r.kv = ok().kv;
    cases.push(("a store of another action", r, Denied, "action")); // `kv` asks for no token
    let mut r = ok();
    r.resource = entity("KvNode", "dev/other").into();
    cases.push(("a second resource", r, Bad, "resource"));
    let mut r = ok();
    r.principal = entity("Actor", "kv").into();
    cases.push(("kv for itself", r, Bad, "principal.type"));
    let mut r = ok();
    r.tenant = "*".into();
    cases.push(("every tenant", r, Bad, "tenant"));
    cases.push((
        "a person of another tenant",
        org(ok(), "globex"),
        Bad,
        "tenant",
    ));
    let mut r = ok();
    r.requester = ClientFacts {
        id: "sluis-cli".into(),
        kind: "public".into(),
        ..ClientFacts::default()
    }
    .into();
    cases.push(("a requester", r, Bad, "requester"));
    for action in ["kv.login", "kv.sweep", "kv.deny", "kv.everything"] {
        cases.push(("no action of policy", kv(action, ALICE, "a"), Bad, "action"));
    }

    for (what, req, code, path) in cases {
        let r = e.decide("kv", &req).unwrap_err();
        assert_eq!((r.code, r.path), (code, path), "{what}: {req:?}");
    }
    // Only `kv` asks, and only a KV action carries a store.
    for asker in ["session", "exchange", "reader"] {
        let r = e.decide(asker, &ok()).unwrap_err();
        assert_eq!((r.code, r.path), (Denied, "action"), "{asker}");
    }
    let mut r = token("token.issue", &[NOBODY], "live", fresh_mfa());
    r.kv = ok().kv;
    assert_eq!(e.decide("session", &r).unwrap_err().path, "kv");
}

/// What a caller could compare of two answers: everything but the id of the decision and the store it asked about.
fn comparable(mut r: DecideResponse) -> DecideResponse {
    assert!(!r.decision_id.is_empty());
    r.decision_id = String::new();
    r.kv = None::<KvTarget>.into();
    r
}

#[tokio::test]
async fn a_store_that_does_not_exist_gets_the_answer_of_one_the_person_may_not_use() {
    // `blanket` would allow the reader of every store everything there; the closed store has no rule for `NOBODY`.
    let mut i = local_inputs();
    i.policies.push(PolicyDoc {
        file: "blanket".into(),
        cedar: "@id(\"blanket\")\npermit (principal in Account::\"workforce/u-6001\", action == Action::\"kv.read\", resource);".into(),
    });
    i.stores
        .insert("closed".into(), ["elsewhere".into()].into());
    let rig = Rig::with("kv", &i).await;
    let ask = |r: DecideRequest| async { rig.client.decide(r).await.unwrap().into_owned() };

    let closed = comparable(ask(store(kv("kv.read", NOBODY, "a/b"), "closed")).await);
    let absent = comparable(ask(store(kv("kv.read", NOBODY, "a/b"), "absent")).await);
    assert_eq!(closed.decision, Decision::DENY);
    assert_eq!(closed, absent);

    // A rule for every store does not reach one that does not exist, and the answer does not name the rule.
    assert_eq!(
        ask(store(kv("kv.read", READER, "a/b"), "closed"))
            .await
            .decision,
        Decision::ALLOW
    );
    let absent = comparable(ask(store(kv("kv.read", READER, "a/b"), "absent")).await);
    assert_eq!(closed, absent);

    // The operator sees the difference in the audit record.
    let codes: Vec<String> = rig
        .around
        .spool
        .of("policy.decide")
        .iter()
        .map(|(r, _)| r["status_code"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(codes, ["", "unknown_store", "", "unknown_store"]);
}

#[tokio::test]
async fn an_answer_names_the_decision_its_store_and_path_and_carries_no_grant_yet() {
    let rig = Rig::new("kv").await;
    for (account, want) in [(ALICE, Decision::ALLOW), (NOBODY, Decision::DENY)] {
        let r = rig
            .client
            .decide(kv("kv.read", account, "team/db-main"))
            .await
            .unwrap()
            .into_owned();
        assert_eq!(r.decision, want);
        let t = r.kv.as_option().unwrap();
        assert_eq!((t.store.as_str(), t.path.as_str()), ("dev", "team/db-main"));
        // No grant that lacks the name of the store is ever made.
        assert!(r.sealed_grant.is_empty() && r.expires_at.as_option().is_none());

        let records = rig.around.spool.of("policy.decide");
        let (rec, blocking) = records.last().unwrap();
        assert_eq!(
            *blocking,
            want == Decision::ALLOW,
            "an allow is durable before it is answered"
        );
        assert_eq!(rec["policy"]["uid"], r.decision_id.as_str());
        assert_eq!(rec["policy"]["version"], r.digest.as_str());
        assert_eq!(rec["metadata"]["tenant_uid"], "acme");
        assert_eq!(rec["unmapped"]["sluis"]["cedar_action"], "kv.read");
        // The path is in the record of `kv`, which names this decision.
        assert!(!rec.to_string().contains("db-main"), "{rec}");
    }
    assert!(rig.around.keys.sealed.lock().unwrap().is_empty());

    // An allow that cannot be recorded is no allow.
    *rig.around.spool.fail.lock().unwrap() = Some(ErrorCode::Unavailable);
    let e = rig
        .client
        .decide(kv("kv.read", ALICE, "team/db-main"))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert_eq!(refusal_reason(&e).as_deref(), Some("audit"));
}

#[test]
fn a_rule_that_names_a_kv_path_no_request_can_have_is_refused_at_load() {
    let rule = |effect: &str, resource: &str| {
        with(
            &format!(
                "@id(\"slip\")\n{effect} (principal is Person, action == Action::\"kv.read\", resource in {resource});"
            ),
            &[("dev", &[])],
        )
    };
    for bad in [
        "KvNode::\"dev/prod/\"",
        "KvNode::\"dev//prod\"",
        "KvNode::\"/prod\"",
        "KvNode::\"dev\"",
        "KvNode::\"dev/*\"",
        "KvNode::\"dev/a/../b\"",
        "KvStore::\"Dev\"",
        "KvStore::\"dev/prod\"",
        "KvGroup::\"\"",
    ] {
        for effect in ["permit", "forbid"] {
            let e = Engine::build(&rule(effect, bad)).unwrap_err().to_string();
            assert!(
                e.contains("slip: names a KV group, store or path that cannot exist"),
                "{bad}: {e}"
            );
        }
    }
    for good in [
        "KvNode::\"dev/prod\"",
        "KvStore::\"dev\"",
        "KvGroup::\"infra\"",
    ] {
        engine(&rule("forbid", good));
    }
    // In a condition and in a template too.
    for text in [
        "@id(\"slip\")\nforbid (principal is Person, action == Action::\"kv.read\", resource)\nwhen { resource in [KvNode::\"dev/a\", KvNode::\"dev/b/\"] };",
        "@id(\"slip\")\nforbid (principal in ?principal, action == Action::\"kv.read\", resource in KvNode::\"dev/b/\");",
    ] {
        let e = Engine::build(&with(text, &[])).unwrap_err().to_string();
        assert!(e.contains("slip: names a KV"), "{e}");
    }
}

/// verifies: REQ-KV-005
#[tokio::test]
async fn a_store_that_joins_or_leaves_a_group_is_followed_by_the_next_reload() {
    let rig = Rig::new("kv").await;
    rig.around.store.set(&local_inputs());
    let source = StoreSource::new(&dial(&rig.around.store_socket), "dev").unwrap();
    assert_eq!(source.fetch().await.unwrap().stores, local_stores());
    let reloader = Reloader::new(source, rig.service.clone(), &local_inputs());
    assert!(matches!(reloader.once().await, Reloaded::Unchanged));
    let digest = rig.service.engine().digest().to_owned();

    let reads = |s: &'static str| {
        let req = store(kv("kv.read", READER, "a/b"), s);
        allows(&rig.service.engine(), &req)
    };
    assert!(reads("dev") && !reads("second"));

    let mut next = local_inputs();
    next.stores = [
        ("dev".to_owned(), [].into()),
        ("second".to_owned(), ["local".to_owned()].into()),
    ]
    .into();
    rig.around.store.set(&next);
    let Reloaded::Applied(new) = reloader.once().await else {
        panic!("not applied")
    };
    assert_ne!(new, digest, "the stores and their groups are in the digest");
    assert!(!reads("dev") && reads("second"));
}
