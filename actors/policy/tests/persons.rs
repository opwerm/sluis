#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The decisions about holding a person (ADR 0099), about their passkeys (ADR 0106) and about the list of the people (ADR 0111): who may
//! do each, what each question may say, and which allow only tightens.

mod common;

use common::Rig;
use connectrpc::ErrorCode;

use common::{entity, fresh_mfa, local_inputs, token};
use policy::decide::{caps, tightening};
use policy::engine::{Engine, Inputs, PolicyDoc};
use sluis_proto::sluis::policy::v2alpha1::{Authentication, DecideRequest, PersonFacts};

const ON_A_PERSON: [&str; 4] = [
    "person.hold",
    "person.release",
    "person.passkeys",
    "person.passkey_remove",
];
const OPERATOR: &str = "workforce/{{sub:alice}}";
const OTHER: &str = "workforce/u-1001";

/// The person of `operator` asks `action` about `resource`.
fn ask(action: &str, operator: &str, resource: (&str, &str)) -> DecideRequest {
    DecideRequest {
        action: action.into(),
        principal: entity("Person", "p-1").into(),
        resource: entity(resource.0, resource.1).into(),
        tenant: "acme".into(),
        context: Authentication {
            auth_age: Some(60),
            ..Authentication::default()
        }
        .into(),
        person: PersonFacts {
            subject: "p-1".into(),
            accounts: vec![operator.into()],
            state: "live".into(),
            org: "acme".into(),
            ..PersonFacts::default()
        }
        .into(),
        ..DecideRequest::default()
    }
}

fn engine(i: &Inputs) -> Engine {
    Engine::build(i).unwrap_or_else(|e| panic!("{e}"))
}

fn allows(e: &Engine, req: &DecideRequest) -> bool {
    e.decide("session", req)
        .unwrap_or_else(|r| panic!("{} was refused: {r:?}", req.action))
        .allow
}

/// The six questions of the person of `operator`.
fn questions(operator: &str) -> [DecideRequest; 6] {
    [
        ask("person.hold", operator, ("Account", OTHER)),
        ask("person.release", operator, ("Account", OTHER)),
        ask("person.holds", operator, ("Boundary", "dev")),
        ask("person.list", operator, ("Boundary", "dev")),
        ask("person.passkeys", operator, ("Account", OTHER)),
        ask("person.passkey_remove", operator, ("Account", OTHER)),
    ]
}

#[test]
fn an_operator_whom_a_rule_names_may_and_nobody_else() {
    let e = engine(&local_inputs());
    for q in questions(OPERATOR) {
        assert!(allows(&e, &q), "{}", q.action);
        let mut held = q.clone();
        held.person.get_or_insert_default().state = "held".into();
        assert!(!allows(&e, &held), "{}", q.action);
    }
    for q in questions(OTHER) {
        assert!(!allows(&e, &q), "{}", q.action);
    }
    // The example keeps one account that nobody can hold.
    let spare = ask(
        "person.hold",
        OPERATOR,
        ("Account", "workforce/spare-operator"),
    );
    assert!(!allows(&e, &spare));
}

/// verifies: REQ-SUBJ-078
#[test]
fn without_a_rule_nobody_may_and_the_rule_of_sign_ins_gives_nothing() {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: "@id(\"sessions\")\npermit (principal is Person, action in [Action::\"session.list\", Action::\"session.end\"], resource is Account);"
            .into(),
    }];
    let e = engine(&i);
    for q in questions(OPERATOR) {
        assert!(!allows(&e, &q), "{}", q.action);
    }
}

/// The rules that were there before 0106 give nobody a passkey, and the right to read them is not the right to remove one.
#[test]
fn the_passkeys_need_a_rule_of_their_own_and_the_list_gives_no_removal() {
    let with = |cedar: &str| {
        let mut i = local_inputs();
        i.policies = vec![PolicyDoc {
            file: "rules".into(),
            cedar: cedar.into(),
        }];
        engine(&i)
    };
    let one = |action| ask(action, OPERATOR, ("Account", OTHER));
    let e = with(
        "@id(\"hold\")\npermit (principal is Person, action in [Action::\"person.hold\", Action::\"person.release\"], resource is Account);",
    );
    assert!(allows(&e, &one("person.hold")));
    assert!(!allows(&e, &one("person.passkeys")));
    assert!(!allows(&e, &one("person.passkey_remove")));
    let e = with(
        "@id(\"list\")\npermit (principal is Person, action == Action::\"person.passkeys\", resource is Account);",
    );
    assert!(allows(&e, &one("person.passkeys")));
    assert!(!allows(&e, &one("person.passkey_remove")));
}

/// The list writes nothing, and the removal creates and changes nothing and seals nothing. That it deletes one kind alone is
/// store@'s rule (actors/store/src/grant.rs).
///
/// verifies: REQ-SUBJ-079
#[test]
fn the_grants_of_the_passkeys_are_narrow() {
    assert_eq!(
        caps("person.passkeys"),
        Some((&["list"][..], &["open"][..]))
    );
    assert_eq!(
        caps("person.passkey_remove"),
        Some((&["list", "delete"][..], &["open"][..]))
    );
}

/// The names and e-mail addresses of everybody need a rule of their own, and the grant of the list reads and writes nothing.
///
/// verifies: REQ-SUBJ-088
#[test]
fn the_list_of_people_is_a_right_of_its_own() {
    let mut i = local_inputs();
    let people = ask("person.list", OPERATOR, ("Boundary", "dev"));
    let holds = ask("person.holds", OPERATOR, ("Boundary", "dev"));
    let with = |i: &mut Inputs, action: &str| {
        i.policies = vec![PolicyDoc {
            file: "rules".into(),
            cedar: format!(
                "@id(\"one\")\npermit (principal is Person, action == Action::\"{action}\", resource is Boundary);"
            ),
        }];
        engine(i)
    };
    let e = with(&mut i, "person.holds");
    assert!(allows(&e, &holds) && !allows(&e, &people));
    let e = with(&mut i, "person.list");
    assert!(allows(&e, &people) && !allows(&e, &holds));
    assert_eq!(caps("person.list"), Some((&["list"][..], &["open"][..])));
}

/// The re-seal of the records of people needs a rule of its own, which no other right of an operator gives, and its grant
/// creates and deletes nothing.
///
/// verifies: REQ-SUBJ-106
#[test]
fn the_re_seal_is_a_right_of_its_own() {
    let rewrap = ask("person.rewrap", OPERATOR, ("Boundary", "dev"));
    assert!(allows(&engine(&local_inputs()), &rewrap));
    assert!(!allows(
        &engine(&local_inputs()),
        &ask("person.rewrap", OTHER, ("Boundary", "dev"))
    ));
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: "@id(\"others\")\npermit (principal is Person, action in [Action::\"person.holds\", Action::\"person.list\"], resource is Boundary);".into(),
    }];
    assert!(!allows(&engine(&i), &rewrap));
    assert_eq!(
        caps("person.rewrap"),
        Some((&["list", "update"][..], &["seal", "open"][..]))
    );
    assert!(!tightening("person.rewrap"));
    for ty in ["Person", "Account"] {
        let r = ask("person.rewrap", OPERATOR, (ty, OTHER));
        let refused = engine(&local_inputs()).decide("session", &r).unwrap_err();
        assert_eq!(refused.path, "resource.type", "{ty}");
    }
}

#[test]
fn the_right_to_hold_can_be_wider_than_the_right_to_release() {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: "@id(\"hold\")\npermit (principal is Person, action == Action::\"person.hold\", resource is Account);".into(),
    }];
    let e = engine(&i);
    assert!(allows(
        &e,
        &ask("person.hold", OTHER, ("Account", OPERATOR))
    ));
    assert!(!allows(
        &e,
        &ask("person.release", OTHER, ("Account", OPERATOR))
    ));
    assert!(!allows(
        &e,
        &ask("person.holds", OTHER, ("Boundary", "dev"))
    ));
}

#[test]
fn a_question_that_is_not_one_is_refused() {
    let e = engine(&local_inputs());
    let path = |r: &DecideRequest, caller: &str| e.decide(caller, r).unwrap_err().path;
    for q in questions(OPERATOR) {
        for caller in ["exchange", "kv", "console"] {
            assert_eq!(path(&q, caller), "action", "{}", q.action);
        }
        let mut r = q.clone();
        r.tenant = "other".into();
        assert_eq!(path(&r, "session"), "tenant", "{}", q.action);
    }
    for action in ON_A_PERSON {
        for ty in ["Person", "Boundary", "Client"] {
            let r = ask(action, OPERATOR, (ty, "dev"));
            assert_eq!(path(&r, "session"), "resource.type", "{action} {ty}");
        }
    }
    for ty in ["Person", "Account", "Client"] {
        for action in ["person.holds", "person.list"] {
            let r = ask(action, OPERATOR, (ty, OTHER));
            assert_eq!(path(&r, "session"), "resource.type", "{action} {ty}");
        }
    }
    for action in ["person.holds", "person.list"] {
        let r = ask(action, OPERATOR, ("Boundary", "other"));
        assert_eq!(path(&r, "session"), "resource.id", "{action}");
    }
}

#[test]
fn only_a_hold_is_handed_out_without_its_record() {
    assert!(tightening("person.hold"));
    for action in [
        "person.release",
        "person.holds",
        "person.list",
        "person.passkeys",
        "person.passkey_remove",
        "session.end",
        "token.issue",
        "token.exchange",
    ] {
        assert!(!tightening(action), "{action}");
    }
}

/// The grant of a hold is handed out although its record is lost. Every other allow is refused when its record fails.
#[tokio::test]
async fn a_hold_is_allowed_while_the_audit_log_is_away_and_nothing_else_is() {
    let rig = Rig::new("session").await;
    let exchange = Rig::new("exchange").await;
    let wanting = |mut r: DecideRequest| {
        r.grant_store_verbs = ["get", "list", "create", "update", "delete"]
            .map(String::from)
            .to_vec();
        r.grant_key_ops = ["seal", "open"].map(String::from).to_vec();
        r
    };
    let [hold, release, holds, people, passkeys, removal] = questions(OPERATOR).map(wanting);
    let end = wanting(ask("session.end", OPERATOR, ("Account", OTHER)));
    let traded = token("token.exchange", &["workforce/u-1001"], "live", fresh_mfa());
    // With the log there, each of them is allowed.
    for (r, asker) in [
        (&release, &rig),
        (&holds, &rig),
        (&people, &rig),
        (&passkeys, &rig),
        (&removal, &rig),
        (&end, &rig),
        (&traded, &exchange),
    ] {
        let got = asker.client.decide(r.clone()).await.unwrap().into_owned();
        assert!(!got.sealed_grant.is_empty(), "{}", r.action);
    }

    *rig.around.spool.fail.lock().unwrap() = Some(ErrorCode::Unavailable);
    *exchange.around.spool.fail.lock().unwrap() = Some(ErrorCode::Unavailable);
    let got = rig.client.decide(hold).await.unwrap().into_owned();
    assert!(!got.sealed_grant.is_empty());
    for (r, asker) in [
        (release, &rig),
        (holds, &rig),
        (people, &rig),
        (passkeys, &rig),
        (removal, &rig),
        (end, &rig),
        (traded, &exchange),
    ] {
        let action = r.action.clone();
        let e = asker.client.decide(r).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable, "{action}");
    }
}
