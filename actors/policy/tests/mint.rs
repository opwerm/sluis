#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `credential.mint` (ADR 0107): which program may have a key for which target, and for whom the grant is.

mod common;

use common::{Rig, dial_store, entity, local_inputs, open_sealed};
use policy::engine::{Engine, Inputs, PolicyDoc};
use policy::mint::R2_HOLDER;
use policy::source::{Reloaded, Reloader, StoreSource};
use sluis_proto::sluis::policy::v2alpha1::{
    ActorFacts, Authentication, ClientFacts, DecideRequest, Decision, KvTarget, PersonFacts,
    WorkloadFacts,
};

/// The runners of one cluster may have the key of the build cache; nobody else, and nothing else.
const RULE: &str = r#"
@id("cache-for-the-runners")
permit (principal is Workload, action == Action::"credential.mint", resource == MintTarget::"build-cache")
when {
  principal.verifier == "k8s-sa-token" && principal has cluster && principal.cluster == "main" &&
  principal has namespace && principal.namespace == "runners" &&
  principal has service_account && principal.service_account == "runner"
};
"#;

fn with(cedar: &str) -> Inputs {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: cedar.into(),
    }];
    i.targets = ["build-cache", "archive"]
        .map(|t| (t.to_owned(), R2_HOLDER))
        .into();
    i
}

fn ask(cluster: &str, namespace: &str, account: &str, target: &str) -> DecideRequest {
    DecideRequest {
        action: "credential.mint".into(),
        resource: entity("MintTarget", target).into(),
        workload: WorkloadFacts {
            cluster: cluster.into(),
            namespace: namespace.into(),
            service_account: account.into(),
            ..WorkloadFacts::default()
        }
        .into(),
        ..DecideRequest::default()
    }
}

fn good() -> DecideRequest {
    ask("main", "runners", "runner", "build-cache")
}

fn allows(cedar: &str, req: &DecideRequest) -> (bool, &'static str) {
    let e = Engine::build(&with(cedar)).unwrap();
    let v = e.decide("exchange", req).unwrap();
    (v.allow, v.why)
}

#[test]
fn only_the_program_and_the_target_that_a_rule_names() {
    assert_eq!(allows(RULE, &good()), (true, ""));
    for (what, req) in [
        (
            "another cluster",
            ask("spare", "runners", "runner", "build-cache"),
        ),
        (
            "another namespace",
            ask("main", "default", "runner", "build-cache"),
        ),
        (
            "another account",
            ask("main", "runners", "default", "build-cache"),
        ),
        (
            "another target",
            ask("main", "runners", "runner", "archive"),
        ),
    ] {
        assert_eq!(allows(RULE, &req), (false, ""), "{what}");
    }
    // The rules of the local installation, which are all for people, let no program in.
    let mut i = with("");
    i.policies = local_inputs().policies;
    let v = Engine::build(&i)
        .unwrap()
        .decide("exchange", &good())
        .unwrap();
    assert!(!v.allow);
}

#[test]
fn a_target_that_no_document_names_is_denied_under_every_rule() {
    let every = "@id(\"every\")\npermit (principal is Workload, action == Action::\"credential.mint\", resource);";
    assert_eq!(allows(every, &ask("main", "a", "b", "archive")), (true, ""));
    assert_eq!(
        allows(every, &ask("main", "a", "b", "other")),
        (false, "unknown_target")
    );
}

#[test]
fn a_question_that_does_not_fit_is_refused_and_not_decided() {
    let e = Engine::build(&with(RULE)).unwrap();
    let person = PersonFacts {
        subject: "p".into(),
        state: "live".into(),
        org: "acme".into(),
        ..PersonFacts::default()
    };
    let facts = |change: fn(&mut WorkloadFacts)| {
        let mut r = good();
        let mut w = r.workload.as_option().cloned().unwrap();
        change(&mut w);
        r.workload = w.into();
        r
    };
    let but = |change: &dyn Fn(&mut DecideRequest)| {
        let mut r = good();
        change(&mut r);
        r
    };
    for (path, req) in [
        ("tenant", but(&|r| r.tenant = "acme".into())),
        ("tenant", but(&|r| r.tenant = "*".into())),
        ("person", but(&|r| r.person = person.clone().into())),
        ("client", but(&|r| r.client = ClientFacts::default().into())),
        (
            "requester",
            but(&|r| r.requester = ClientFacts::default().into()),
        ),
        ("actor", but(&|r| r.actor = ActorFacts::default().into())),
        (
            "context",
            but(&|r| r.context = Authentication::default().into()),
        ),
        ("kv", but(&|r| r.kv = KvTarget::default().into())),
        (
            "grant_store_verbs",
            but(&|r| r.grant_store_verbs = vec!["get".into()]),
        ),
        (
            "grant_key_ops",
            but(&|r| r.grant_key_ops = vec!["open".into()]),
        ),
        ("workload", but(&|r| r.workload = None.into())),
        ("workload.cluster", facts(|w| w.cluster = String::new())),
        ("workload.namespace", facts(|w| w.namespace = "a/b".into())),
        (
            "workload.service_account",
            facts(|w| w.service_account = "a/b".into()),
        ),
        // The workload is named by policy alone: the question has no place for an ID.
        (
            "principal",
            but(&|r| {
                r.principal = entity(
                    "Workload",
                    "spiffe://sluis.example/k8s/main/ns/runners/sa/runner",
                )
                .into();
            }),
        ),
        (
            "resource.type",
            but(&|r| r.resource = entity("Client", "build-cache").into()),
        ),
        (
            "resource.id",
            but(&|r| r.resource = entity("MintTarget", "a/b").into()),
        ),
    ] {
        let got = e.decide("exchange", &req).unwrap_err();
        assert_eq!(got.path, path);
    }
    for asker in ["session", "kv", "entry", R2_HOLDER] {
        assert_eq!(
            e.decide(asker, &good()).unwrap_err().path,
            "action",
            "{asker}"
        );
    }
    // Facts of a program in a question about a person are no question either.
    let mut r = common::token(
        "token.exchange",
        &["workforce/u-1001"],
        "live",
        common::fresh_mfa(),
    );
    r.workload = good().workload;
    assert_eq!(e.decide("exchange", &r).unwrap_err().path, "workload");
}

/// The asker checked the program and cannot use the grant: it is for the adapter, for this target, and for nothing else.
// verifies: REQ-EXCH-051
#[test]
fn a_rule_that_would_open_targets_without_naming_the_action_refuses_the_set() {
    let broad = [
        "permit (principal, action, resource);",
        "permit (principal is Workload, action, resource);",
        "permit (principal, action, resource in Boundary::\"dev\");",
        "permit (principal is Workload, action, resource is MintTarget);",
        "permit (principal, action, resource == MintTarget::\"build-cache\");",
    ];
    for rule in broad {
        let cedar = format!("{RULE}\n@id(\"broad\")\n{rule}");
        let e = Engine::build(&with(&cedar))
            .err()
            .unwrap_or_else(|| panic!("{rule} loaded"));
        assert!(
            e.to_string()
                .contains("broad: permits credential.mint without naming it"),
            "{rule}: {e}"
        );
        // Without a target nobody gets a key, so the set loads as it did before there were targets.
        let mut none = with(&cedar);
        none.targets.clear();
        assert!(Engine::build(&none).is_ok(), "{rule}");
    }
    // What cannot meet the question stays: a rule about persons, one that names its actions, and any forbid.
    for rule in [
        "permit (principal is Person, action, resource);",
        "permit (principal in Account::\"workforce/u-1\", action, resource);",
        "permit (principal is Workload, action, resource is SigningKey);",
        "permit (principal is Workload, action == Action::\"artifact.sign\", resource);",
        "forbid (principal, action, resource);",
    ] {
        let cedar = format!("{RULE}\n@id(\"narrow\")\n{rule}");
        if let Err(e) = Engine::build(&with(&cedar)) {
            panic!("{rule}: {e}");
        }
    }
}

#[tokio::test]
async fn the_grant_is_for_the_adapter_and_names_the_target_alone() {
    let rig = Rig::with("exchange", &with(RULE)).await;
    let r = rig.client.decide(good()).await.unwrap().into_owned();
    assert_eq!(r.decision, Decision::ALLOW);
    let g = open_sealed(&r.sealed_grant);
    assert_eq!(
        (g.holder.as_str(), g.mint_target.as_str()),
        (R2_HOLDER, "build-cache")
    );
    assert!(g.tenants.is_empty() && g.stores.is_empty());
    assert!(g.store_verbs.is_empty() && g.key_ops.is_empty());
    assert_eq!(g.action, "credential.mint");

    let no = rig
        .client
        .decide(ask("main", "runners", "runner", "archive"))
        .await
        .unwrap()
        .into_owned();
    assert_eq!(no.decision, Decision::DENY);
    assert!(no.sealed_grant.is_empty());

    assert_eq!(
        r.workload_id,
        "spiffe://dev.local.test/k8s/main/ns/runners/sa/runner"
    );

    let records = rig.around.spool.of("policy.decide");
    assert_eq!(records.len(), 2);
    for (rec, _) in &records {
        assert_eq!(rec["unmapped"]["sluis"]["principal_type"], "Workload");
        assert_eq!(rec["unmapped"]["sluis"]["cedar_action"], "credential.mint");
    }
    assert!(records[0].1, "the allow is durable before the grant exists");
}

#[tokio::test]
async fn a_target_that_goes_is_followed_by_the_next_reload() {
    let rig = Rig::with("exchange", &with(RULE)).await;
    rig.around.store.set(&with(RULE));
    let source = StoreSource::new(&dial_store(&rig), "dev").unwrap();
    assert_eq!(source.fetch().await.unwrap().targets, with(RULE).targets);
    let reloader = Reloader::new(source, rig.service.clone(), &with(RULE));
    assert!(matches!(reloader.once().await, Reloaded::Unchanged));
    let mut next = with(RULE);
    next.targets.remove("build-cache");
    rig.around.store.set(&next);
    assert!(matches!(reloader.once().await, Reloaded::Applied(_)));
    let v = rig.service.engine().decide("exchange", &good()).unwrap();
    assert_eq!((v.allow, v.why), (false, "unknown_target"));
}
