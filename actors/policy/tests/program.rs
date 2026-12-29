#![allow(refining_impl_trait)] // the generated traits return `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The decisions about the keys of programs (ADR 0093, ADR 0110): what the documents list and nothing more, all or none over the
//! keys, the refusals, the grant, and what a configuration that was not read comes to.

mod common;

use std::collections::BTreeSet;

use common::{Rig, entity, fresh_mfa, kv, local_inputs, open_sealed, token};
use connectrpc::error::ErrorCode;
use policy::decide::{Refused, Verdict};
use policy::engine::{Engine, Inputs, PolicyDoc};
use policy::program::Program;
use policy::source::{Reloaded, Reloader, StoreSource};
use sluis_kit::{dial, refusal_reason};
use sluis_proto::sluis::policy::v2alpha1::{
    ActorFacts, ClientFacts, DecideRequest, Decision, KvTarget, PersonFacts, WorkloadFacts,
};

const OPEN: &str = "program.open";
const SEAL: &str = "program.seal";
/// The two ServiceAccounts of the local installation: one opens with both keys, the other seals with both and opens with one.
const PHOTOS: &str = "photos";
const KEEPER: &str = "photos-keeper";
const PHOTOS_ID: &str = "spiffe://dev.local.test/k8s/home/ns/photos/sa/photos";
const ROOT: &str = "photos.root";
const INDEX: &str = "photos.index";

const LISTED: &str = "builtin-program-key-listed";
const UNLISTED: &str = "builtin-program-key-unlisted";

/// A ServiceAccount of the namespace `photos` on the cluster `home` asks about these keys.
fn ask(action: &str, account: &str, keys: &[&str]) -> DecideRequest {
    DecideRequest {
        action: action.into(),
        workload: workload("home", "photos", account).into(),
        program_keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        grant_key_ops: vec!["seal".into(), "open".into(), "mac".into()],
        ..DecideRequest::default()
    }
}

fn workload(cluster: &str, namespace: &str, service_account: &str) -> WorkloadFacts {
    WorkloadFacts {
        cluster: cluster.into(),
        namespace: namespace.into(),
        service_account: service_account.into(),
        ..WorkloadFacts::default()
    }
}

/// The local installation with these rules in place of its policy.
fn with(rules: &str) -> Inputs {
    let mut i = local_inputs();
    i.policies = if rules.is_empty() {
        Vec::new()
    } else {
        vec![PolicyDoc {
            file: "rules".into(),
            cedar: rules.into(),
        }]
    };
    i
}

fn engine(i: &Inputs) -> Engine {
    Engine::build(i).unwrap_or_else(|e| panic!("{e}"))
}

fn decide(e: &Engine, req: &DecideRequest) -> Verdict {
    e.decide("programs", req)
        .unwrap_or_else(|r| panic!("{} was refused: {r:?}", req.action))
}

fn reasons(v: &Verdict) -> Vec<&str> {
    v.reasons.iter().map(|r| r.policy_id.as_str()).collect()
}

/// Every question of one key that the two documents of the local installation answer with yes.
const RIGHTS: [(&str, &str, &str); 5] = [
    (OPEN, PHOTOS, ROOT),
    (OPEN, PHOTOS, INDEX),
    (OPEN, KEEPER, INDEX),
    (SEAL, KEEPER, ROOT),
    (SEAL, KEEPER, INDEX),
];

/// With no rule of an operator at all, and with the rules of the local installation, what the document lists is allowed and
/// nothing else is. The example rule of the installation forbids what its document does not list either, and is a second reason.
///
/// verifies: REQ-KEYS-320
#[test]
fn what_the_document_lists_is_allowed_with_no_rule_and_nothing_else_is() {
    for inputs in [with(""), local_inputs()] {
        let e = engine(&inputs);
        for action in [OPEN, SEAL] {
            for account in [PHOTOS, KEEPER, "stranger"] {
                for key in [ROOT, INDEX, "photos.other", "music.root"] {
                    let v = decide(&e, &ask(action, account, &[key]));
                    let want = RIGHTS.contains(&(action, account, key));
                    assert_eq!(v.allow, want, "{action} {account} {key}");
                    let example = (action, account, key) == (OPEN, KEEPER, ROOT)
                        && !inputs.policies.is_empty();
                    let mut because = vec![if want { LISTED } else { UNLISTED }];
                    because.extend(example.then_some("photos-keeper-never-opens-root"));
                    assert_eq!(reasons(&v), because);
                }
            }
        }
        // The same name in another namespace or on another cluster is another workload.
        for other in [
            workload("home", "music", PHOTOS),
            workload("away", "photos", PHOTOS),
        ] {
            let mut r = ask(OPEN, PHOTOS, &[ROOT]);
            r.workload = other.into();
            assert!(!decide(&e, &r).allow);
        }
    }
}

/// The list is the most that anybody has: a rule that permits everything to everybody opens no key that the document does not
/// list, for no identity that it does not list, and gives nobody the other right.
///
/// verifies: REQ-KEYS-320
#[test]
fn a_rule_that_permits_everything_gives_no_right_that_the_document_does_not_list() {
    const EVERYTHING: &str = "@id(\"everything\")\npermit (principal, action, resource);";
    let e = engine(&with(EVERYTHING));
    let mut denied = 0;
    for action in [OPEN, SEAL] {
        for account in [PHOTOS, KEEPER, "stranger"] {
            for key in [ROOT, INDEX, "photos.other", "music.root"] {
                let v = decide(&e, &ask(action, account, &[key]));
                assert_eq!(
                    v.allow,
                    RIGHTS.contains(&(action, account, key)),
                    "{action} {account} {key}"
                );
                if !v.allow {
                    assert_eq!(reasons(&v), [UNLISTED]);
                    denied += 1;
                }
            }
        }
    }
    assert_eq!(denied, 24 - RIGHTS.len());
    // The rule is in force: it is a reason of what is allowed, and it opens other doors.
    let v = decide(&e, &ask(OPEN, PHOTOS, &[ROOT]));
    assert_eq!(reasons(&v), [LISTED, "everything"]);
    assert!(
        e.decide("kv", &kv("kv.read", "workforce/u-1001", "a"))
            .unwrap()
            .allow
    );
    // One that names the key, the program or the workload in full does no more, and neither does one that says the rule is off.
    for rule in [
        "permit (principal, action == Action::\"program.open\", resource == ProgramKey::\"photos.other\");",
        "permit (principal, action, resource in Program::\"music\");",
        "permit (principal == Workload::\"spiffe://dev.local.test/k8s/home/ns/photos/sa/stranger\", action, resource);",
        "permit (principal is Workload, action, resource is ProgramKey) when { !resource.open.contains(principal) };",
    ] {
        let e = engine(&with(&format!("@id(\"r\")\n{rule}")));
        for (account, key) in [
            (PHOTOS, "photos.other"),
            (PHOTOS, "music.root"),
            ("stranger", ROOT),
        ] {
            assert!(!decide(&e, &ask(OPEN, account, &[key])).allow, "{rule}");
        }
    }
    // The id of the built-in rule is taken, so no file can stand in its place.
    let taken = with(&format!(
        "@id(\"{UNLISTED}\")\npermit (principal, action, resource);"
    ));
    assert!(Engine::build(&taken).is_err());
}

/// A key that the document lists for nobody is reached by nobody, and a document with no identity is one whose keys nobody
/// reaches.
#[test]
fn a_key_that_is_taken_out_of_the_document_is_denied() {
    let mut i = with("");
    let p = i.programs.get_mut("photos").unwrap();
    p.keys.remove("index");
    p.identities = p
        .identities
        .iter()
        .cloned()
        .map(|mut i| {
            i.open.remove("index");
            i.seal.remove("index");
            i
        })
        .collect();
    let e = engine(&i);
    assert!(decide(&e, &ask(OPEN, PHOTOS, &[ROOT])).allow);
    assert!(!decide(&e, &ask(OPEN, PHOTOS, &[INDEX])).allow);
    i.programs.get_mut("photos").unwrap().identities.clear();
    assert!(!decide(&engine(&i), &ask(OPEN, PHOTOS, &[ROOT])).allow);
    i.programs.clear();
    assert!(!decide(&engine(&i), &ask(OPEN, PHOTOS, &[ROOT])).allow);
}

/// A rule of the operator takes a right away, by the ID of the workload or by its facts, for a key or for a whole program. The answer
/// names the rule, and not the one of the list: so `programs` can tell the two apart.
#[test]
fn a_rule_of_the_operator_can_only_take_away() {
    for (rule, loses) in [
        (
            format!(
                "forbid (principal == Workload::\"{PHOTOS_ID}\", action == Action::\"program.open\", resource == ProgramKey::\"photos.root\");"
            ),
            vec![(OPEN, PHOTOS, ROOT)],
        ),
        (
            "forbid (principal is Workload, action, resource in Program::\"photos\") when { principal has service_account && principal.service_account == \"photos-keeper\" };".to_owned(),
            vec![(OPEN, KEEPER, INDEX), (SEAL, KEEPER, ROOT), (SEAL, KEEPER, INDEX)],
        ),
        (
            "forbid (principal is Workload, action == Action::\"program.seal\", resource) when { principal has cluster && principal.cluster == \"home\" && principal has namespace && principal.namespace == \"photos\" && principal.verifier == \"k8s-sa-token\" };".to_owned(),
            vec![(SEAL, KEEPER, ROOT), (SEAL, KEEPER, INDEX)],
        ),
        (
            "forbid (principal, action, resource in Boundary::\"dev\");".to_owned(),
            RIGHTS.to_vec(),
        ),
        (
            "forbid (principal, action, resource in Program::\"music\");".to_owned(),
            vec![],
        ),
    ] {
        let e = engine(&with(&format!("@id(\"slip\")\n{rule}")));
        for (action, account, key) in RIGHTS {
            let v = decide(&e, &ask(action, account, &[key]));
            let lost = loses.contains(&(action, account, key));
            assert_eq!(v.allow, !lost, "{rule}: {action} {account} {key}");
            assert_eq!(reasons(&v), [if lost { "slip" } else { LISTED }]);
        }
    }
}

/// The example of the reference: the rule holds when somebody adds the right to the document.
#[test]
fn the_example_rule_holds_when_the_document_is_widened() {
    let widened = |mut i: Inputs| {
        let p = i.programs.get_mut("photos").unwrap();
        p.identities = std::mem::take(&mut p.identities)
            .into_iter()
            .map(|mut i| {
                i.open.insert("root".into());
                i
            })
            .collect();
        engine(&i)
    };
    let question = ask(OPEN, KEEPER, &[ROOT]);
    assert!(decide(&widened(with("")), &question).allow);
    let v = decide(&widened(local_inputs()), &question);
    assert!(!v.allow);
    assert_eq!(reasons(&v), ["photos-keeper-never-opens-root"]);
}

/// verifies: REQ-KEYS-313
#[test]
fn one_key_that_is_denied_denies_the_question() {
    let e = engine(&local_inputs());
    assert!(decide(&e, &ask(OPEN, PHOTOS, &[ROOT, INDEX])).allow);
    for keys in [
        &[ROOT, INDEX, "photos.other"][..],
        &["photos.other", ROOT],
        &[ROOT, "music.root", INDEX],
    ] {
        let v = decide(&e, &ask(OPEN, PHOTOS, keys));
        assert!(!v.allow, "{keys:?}");
        assert_eq!(reasons(&v), [UNLISTED]);
    }
    assert!(!decide(&e, &ask(OPEN, KEEPER, &[INDEX, ROOT])).allow);
    // By a rule of the operator as well: the answer names every rule that denied and none that did not.
    let e = engine(&with(
        "@id(\"no-root\")\nforbid (principal, action == Action::\"program.open\", resource == ProgramKey::\"photos.root\");",
    ));
    let v = decide(&e, &ask(OPEN, PHOTOS, &[INDEX, ROOT, "photos.other"]));
    assert_eq!((v.allow, reasons(&v)), (false, vec![UNLISTED, "no-root"]));
    assert!(decide(&e, &ask(OPEN, PHOTOS, &[INDEX])).allow);
    // Sixty-four keys are one question.
    let mut i = with("");
    let names: BTreeSet<String> = (0..64).map(|n| format!("k{n}")).collect();
    let p = i.programs.get_mut("photos").unwrap();
    p.keys = names.clone();
    p.identities = p
        .identities
        .iter()
        .cloned()
        .map(|mut i| {
            (i.open, i.seal) = (names.clone(), BTreeSet::new());
            i
        })
        .collect();
    let e = engine(&i);
    let mut all: Vec<String> = names.iter().map(|k| format!("photos.{k}")).collect();
    let all_of = |all: &[String]| {
        let mut r = ask(OPEN, PHOTOS, &[]);
        r.program_keys = all.to_vec();
        r
    };
    let v = decide(&e, &all_of(&all));
    assert!(v.allow);
    assert_eq!(v.program.unwrap().keys, all);
    all.push("photos.k64".into());
    assert_eq!(
        e.decide("programs", &all_of(&all)).unwrap_err().path,
        "program_keys"
    );
}

/// A policy that errors may have been a `forbid`, so no allow is reached past one.
#[test]
fn an_allow_past_a_rule_that_errors_is_a_denial() {
    let e = engine(&with(
        "@id(\"overflow\")\nforbid (principal is Workload, action == Action::\"program.open\", resource == ProgramKey::\"photos.root\") when { 9223372036854775807 + 1 == 0 };",
    ));
    let v = decide(&e, &ask(OPEN, PHOTOS, &[INDEX, ROOT]));
    assert_eq!((v.allow, v.why, v.errors), (false, "evaluation", 1));
    assert!(v.reasons.is_empty());
    assert!(decide(&e, &ask(OPEN, PHOTOS, &[INDEX])).allow);
}

#[test]
fn a_question_that_is_not_a_workload_and_its_keys_is_refused() {
    let e = engine(&local_inputs());
    let refused = |r: &DecideRequest| e.decide("programs", r).unwrap_err();
    let good = || ask(OPEN, PHOTOS, &[ROOT]);
    let schema = |path: &'static str| Refused {
        code: ErrorCode::InvalidArgument,
        reason: "schema",
        path,
    };
    type Change = fn(&mut DecideRequest);
    let cases: [(&'static str, Change); 28] = [
        ("tenant", |r| r.tenant = "acme".into()),
        ("tenant", |r| r.tenant = "*".into()),
        ("principal", |r| {
            r.principal = entity("Workload", PHOTOS_ID).into();
        }),
        ("principal", |r| {
            r.principal = entity("NodeRoot", "node-1").into();
        }),
        ("resource", |r| {
            r.resource = entity("ProgramKey", ROOT).into();
        }),
        ("context", |r| r.context = fresh_mfa().into()),
        ("person", |r| r.person = PersonFacts::default().into()),
        ("client", |r| r.client = ClientFacts::default().into()),
        ("requester", |r| r.requester = ClientFacts::default().into()),
        ("actor", |r| r.actor = ActorFacts::default().into()),
        ("kv", |r| r.kv = KvTarget::default().into()),
        ("grant_store_verbs", |r| {
            r.grant_store_verbs = vec!["get".into()];
        }),
        ("workload", |r| r.workload = None.into()),
        ("workload.cluster", |r| {
            r.workload = workload("", "photos", PHOTOS).into();
        }),
        ("workload.cluster", |r| {
            r.workload = workload("home/ns/x", "photos", PHOTOS).into();
        }),
        ("workload.namespace", |r| {
            r.workload = workload("home", "", PHOTOS).into();
        }),
        ("workload.namespace", |r| {
            r.workload = workload("home", "photos/sa/x", PHOTOS).into();
        }),
        ("workload.service_account", |r| {
            r.workload = workload("home", "photos", "").into();
        }),
        ("workload.service_account", |r| {
            r.workload = workload("home", "photos", "..").into();
        }),
        ("program_keys", |r| r.program_keys.clear()),
        ("program_keys", |r| r.program_keys.push(ROOT.into())),
        ("program_keys", |r| r.program_keys.push(String::new())),
        ("program_keys", |r| r.program_keys.push("photos".into())),
        ("program_keys", |r| r.program_keys.push("photos.*".into())),
        ("program_keys", |r| r.program_keys.push("photos.-".into())),
        ("program_keys", |r| r.program_keys.push("-.root".into())),
        ("program_keys", |r| r.program_keys.push("photos.a.b".into())),
        ("program_keys", |r| {
            r.program_keys.push("Photos.root".into())
        }),
    ];
    for (path, change) in cases {
        for action in [OPEN, SEAL] {
            let mut r = good();
            r.action = action.into();
            change(&mut r);
            assert_eq!(refused(&r), schema(path), "{action}");
        }
    }
    // Only `programs` asks.
    for other in ["session", "kv", "exchange", "key", "store", "reader", ""] {
        let r = e.decide(other, &good()).unwrap_err();
        assert_eq!((r.code, r.path), (ErrorCode::PermissionDenied, "action"));
    }
    // And it asks nothing else.
    let mut r = kv("kv.read", "workforce/u-1001", "a");
    assert_eq!(refused(&r).code, ErrorCode::PermissionDenied);
    // Another question carries neither fact.
    r.workload = good().workload;
    assert_eq!(e.decide("kv", &r).unwrap_err(), schema("workload"));
    let mut r = token("token.issue", &["workforce/u-1001"], "live", fresh_mfa());
    r.program_keys = good().program_keys;
    assert_eq!(e.decide("session", &r).unwrap_err(), schema("program_keys"));
    let mut r = DecideRequest {
        action: "person.holds".into(),
        principal: entity("NodeRoot", "node-1").into(),
        resource: entity("Boundary", "dev").into(),
        tenant: "acme".into(),
        ..DecideRequest::default()
    };
    assert!(e.decide("session", &r).unwrap().allow);
    r.workload = good().workload;
    assert_eq!(e.decide("session", &r).unwrap_err(), schema("workload"));
}

/// The answer, the grant and the record of the two actions.
///
/// verifies: REQ-KEYS-313
#[tokio::test]
async fn an_allow_has_one_grant_for_exactly_the_keys_that_were_asked_about() {
    let rig = Rig::new("programs").await;
    for (action, account, op) in [(OPEN, PHOTOS, "open"), (SEAL, KEEPER, "seal")] {
        let r = rig
            .client
            .decide(ask(action, account, &[INDEX, ROOT]))
            .await
            .unwrap()
            .into_owned();
        assert_eq!(r.decision, Decision::ALLOW);
        assert_eq!(
            r.workload_id,
            format!("spiffe://dev.local.test/k8s/home/ns/photos/sa/{account}")
        );
        assert_eq!(r.reasons.len(), 1);
        assert_eq!(r.reasons[0].policy_id, LISTED);
        assert!(r.grant_names.is_empty() && !r.kv.is_set());
        let g = open_sealed(&r.sealed_grant);
        assert_eq!(g.program_keys, [INDEX, ROOT]);
        assert!(g.tenants.is_empty() && g.stores.is_empty() && g.store_verbs.is_empty());
        assert_eq!(g.key_ops, [op], "never the other one, and never mac");
        assert_eq!((g.holder.as_str(), g.action.as_str()), ("programs", action));
        assert_eq!(g.decision_id, r.decision_id);
        let (from, to) = (
            g.issued_at.as_option().unwrap(),
            g.expires_at.as_option().unwrap(),
        );
        assert_eq!(to.seconds - from.seconds, 60);
        assert_eq!(r.expires_at, g.expires_at);

        let records = rig.around.spool.of("policy.decide");
        let (rec, blocking) = records.last().unwrap();
        assert!(*blocking, "an allow is durable before it is answered");
        let sluis = &rec["unmapped"]["sluis"];
        assert_eq!(sluis["principal_type"], "Workload");
        assert_eq!(sluis["cedar_action"], action);
        assert_eq!(rec["policy"]["uid"], r.decision_id.as_str());
        // Who and which key is in the record of `programs`, which names this decision.
        assert!(!rec.to_string().contains("photos"), "{rec}");
    }

    let r = rig
        .client
        .decide(ask(SEAL, PHOTOS, &[ROOT]))
        .await
        .unwrap()
        .into_owned();
    assert_eq!(r.decision, Decision::DENY);
    assert_eq!(r.reasons[0].policy_id, UNLISTED);
    assert_eq!(r.workload_id, PHOTOS_ID);
    assert!(r.sealed_grant.is_empty() && !r.expires_at.is_set());
    assert_eq!(rig.around.keys.sealed.lock().unwrap().len(), 2);

    // A refusal says what asked, and an allow that is not recorded or not sealed is `unavailable`.
    let mut bad = ask(OPEN, PHOTOS, &[ROOT]);
    bad.tenant = "acme".into();
    let e = rig.client.decide(bad).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    let records = rig.around.spool.of("policy.decide");
    let sluis = &records.last().unwrap().0["unmapped"]["sluis"];
    assert_eq!(sluis["principal_type"], "Workload");
    assert_eq!(sluis["path"], "tenant");
    *rig.around.keys.fail.lock().unwrap() = true;
    let e = rig
        .client
        .decide(ask(OPEN, PHOTOS, &[ROOT]))
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, refusal_reason(&e).as_deref()),
        (ErrorCode::Unavailable, Some("keys"))
    );
    *rig.around.spool.fail.lock().unwrap() = Some(ErrorCode::Unavailable);
    let e = rig
        .client
        .decide(ask(OPEN, PHOTOS, &[ROOT]))
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, refusal_reason(&e).as_deref()),
        (ErrorCode::Unavailable, Some("audit"))
    );
}

/// What was not read is `unavailable` and never a denial (0110 "The answers"): without the documents there is no set to answer
/// with, and a boundary without a trust domain names no workload.
///
/// verifies: REQ-KEYS-314
#[tokio::test]
async fn a_configuration_that_was_not_read_is_unavailable_and_never_a_denial() {
    let rig = Rig::new("programs").await;
    rig.around.store.set(&local_inputs());
    let source = || StoreSource::new(&dial(&rig.around.store_socket), "dev").unwrap();
    let reloader = Reloader::new(source(), rig.service.clone(), &local_inputs());
    for kind in ["program-keys", "boundary"] {
        *rig.around.store.without.lock().unwrap() = kind;
        // `serve` opens its socket only after this read succeeds (tests/cli.rs).
        source().fetch().await.unwrap_err();
        // A set that is in force stays, with its programs.
        assert!(matches!(reloader.once().await, Reloaded::Unavailable(_)));
        let r = rig
            .client
            .decide(ask(OPEN, PHOTOS, &[ROOT]))
            .await
            .unwrap()
            .into_owned();
        assert_eq!(r.decision, Decision::ALLOW, "{kind}");
    }

    let mut nameless = local_inputs();
    nameless.trust_domain = String::new();
    let rig = Rig::with("programs", &nameless).await;
    for (account, key) in [(PHOTOS, ROOT), ("stranger", ROOT), (PHOTOS, "music.root")] {
        let e = rig
            .client
            .decide(ask(OPEN, account, &[key]))
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, refusal_reason(&e).as_deref()),
            (ErrorCode::Unavailable, Some("config"))
        );
    }
    assert!(rig.around.keys.sealed.lock().unwrap().is_empty());
}

/// A change of who may use a key, of the keys and of the trust domain is a new set with another digest.
#[tokio::test]
async fn a_change_of_the_documents_is_followed_by_the_next_reload_and_changes_the_digest() {
    let rig = Rig::new("programs").await;
    rig.around.store.set(&local_inputs());
    let source = StoreSource::new(&dial(&rig.around.store_socket), "dev").unwrap();
    assert_eq!(
        source.fetch().await.unwrap().programs,
        local_inputs().programs
    );
    let reloader = Reloader::new(source, rig.service.clone(), &local_inputs());
    assert!(matches!(reloader.once().await, Reloaded::Unchanged));
    let mut digests = BTreeSet::from([rig.service.engine().digest().to_owned()]);
    let opens =
        |account| decide(&rig.service.engine(), &ask(OPEN, account, &["photos.root"])).allow;
    assert!(opens(PHOTOS) && !opens("stranger"));

    type Change = fn(&mut Inputs);
    let changes: [Change; 5] = [
        // The rights move from one identity to another.
        |i| {
            let p = i.programs.get_mut("photos").unwrap();
            p.identities = p
                .identities
                .iter()
                .cloned()
                .map(|mut i| {
                    if i.service_account == PHOTOS {
                        i.service_account = "stranger".into();
                    }
                    i
                })
                .collect();
        },
        |i| {
            i.programs
                .get_mut("photos")
                .unwrap()
                .keys
                .insert("more".into());
        },
        |i| {
            i.programs.insert(
                "music".into(),
                Program {
                    keys: ["root".to_owned()].into(),
                    ..Program::default()
                },
            );
        },
        |i| i.trust_domain = "other.local.test".into(),
        |i| i.programs.clear(),
    ];
    let mut next = local_inputs();
    for (n, change) in changes.into_iter().enumerate() {
        change(&mut next);
        rig.around.store.set(&next);
        let Reloaded::Applied(digest) = reloader.once().await else {
            panic!("change {n} was not applied")
        };
        assert!(digests.insert(digest), "change {n} has a digest of before");
        if n == 0 {
            assert!(!opens(PHOTOS) && opens("stranger"));
        }
    }
    assert!(!opens(PHOTOS) && !opens("stranger"));
}

/// A rule for a program or a key that cannot exist never matches, so a `forbid` with such a name would forbid nothing.
#[test]
fn a_rule_that_names_a_program_or_a_key_no_configuration_can_have_is_refused_at_load() {
    let rule = |effect: &str, resource: &str| {
        with(&format!(
            "@id(\"slip\")\n{effect} (principal is Workload, action == Action::\"program.open\", resource in {resource});"
        ))
    };
    for bad in [
        "ProgramKey::\"root\"",
        "ProgramKey::\"photos/root\"",
        "ProgramKey::\"photos.\"",
        "ProgramKey::\"photos.*\"",
        "ProgramKey::\"photos.a.b\"",
        "ProgramKey::\"photos.-\"",
        "Program::\"Photos\"",
        "Program::\"photos.root\"",
        "Program::\"-\"",
        "Program::\"\"",
    ] {
        for effect in ["permit", "forbid"] {
            let e = Engine::build(&rule(effect, bad)).unwrap_err().to_string();
            assert!(
                e.contains("slip: names a program or a key of a program that cannot exist"),
                "{bad}: {e}"
            );
        }
    }
    // Whether a document declares it is the rule of store@: the kinds are read here one after the other.
    for good in [
        "ProgramKey::\"photos.root\"",
        "Program::\"photos\"",
        "Program::\"music\"",
    ] {
        engine(&rule("forbid", good));
    }
}

/// store@ loads no document that these are about; `policy` does not build on one either.
#[test]
fn a_document_that_store_would_refuse_is_no_set() {
    type Change = fn(&mut Inputs);
    let cases: [Change; 5] = [
        |i| {
            i.programs.insert("-".into(), Program::default());
        },
        |i| {
            i.programs.insert("music".into(), Program::default());
        },
        |i| {
            i.programs
                .get_mut("photos")
                .unwrap()
                .keys
                .insert("a.b".into());
        },
        |i| {
            i.programs.get_mut("photos").unwrap().keys.remove("root");
        },
        |i| {
            let p = i.programs.get_mut("photos").unwrap();
            let mut who = p.identities.pop_first().unwrap();
            who.namespace = "photos/sa/x".into();
            p.identities.insert(who);
        },
    ];
    for (n, change) in cases.into_iter().enumerate() {
        let mut i = local_inputs();
        change(&mut i);
        let e = Engine::build(&i).unwrap_err().to_string();
        assert!(e.contains("ProgramKeys: "), "{n}: {e}");
    }
}
