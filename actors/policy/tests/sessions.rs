#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The decisions about the sign-ins of another person (ADR 0098): who may list and end them, what the question may say, and
//! how far the grant of an answer goes.

mod common;

use common::{entity, local_inputs};
use policy::engine::{Engine, Inputs, PolicyDoc};
use sluis_proto::sluis::policy::v2alpha1::{Authentication, DecideRequest, PersonFacts};

const ACTIONS: [&str; 2] = ["session.list", "session.end"];
const OPERATOR: &str = "workforce/{{sub:alice}}";
const OTHER: &str = "workforce/u-1001";

/// The person of `operator` asks about the person of the account `other`.
fn ask(action: &str, operator: &str, other: &str) -> DecideRequest {
    DecideRequest {
        action: action.into(),
        principal: entity("Person", "p-1").into(),
        resource: entity("Account", other).into(),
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

/// verifies: REQ-SESS-006
#[test]
fn an_operator_whom_a_rule_names_may_and_nobody_else() {
    let e = engine(&local_inputs());
    for action in ACTIONS {
        // Whoever the other person is: an account that nobody has, one that holds nothing, and the operator's own.
        for other in [OTHER, "workforce/nobody-has-this", OPERATOR] {
            assert!(
                allows(&e, &ask(action, OPERATOR, other)),
                "{action} {other}"
            );
        }
        // The user role of the example app, and no rule of sessions: the same person as a principal or as the other.
        assert!(!allows(&e, &ask(action, OTHER, OPERATOR)), "{action}");
        assert!(!allows(&e, &ask(action, OTHER, OTHER)), "{action}");
        // A held operator does nothing.
        let mut held = ask(action, OPERATOR, OTHER);
        held.person.get_or_insert_default().state = "held".into();
        assert!(!allows(&e, &held), "{action}");
    }
}

/// verifies: REQ-SESS-006
#[test]
fn without_a_rule_nobody_may() {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: "@id(\"tokens\")\npermit (principal is Person, action == Action::\"token.issue\", resource is Client);"
            .into(),
    }];
    let e = engine(&i);
    for action in ACTIONS {
        assert!(!allows(&e, &ask(action, OPERATOR, OTHER)), "{action}");
    }
}

/// verifies: REQ-SESS-006
#[test]
fn a_rule_may_ask_for_a_recent_sign_in_of_the_operator_and_name_the_other_person() {
    let mut i = local_inputs();
    i.policies = vec![PolicyDoc {
        file: "rules".into(),
        cedar: "@id(\"all\")\npermit (principal is Person, action in [Action::\"session.list\", Action::\"session.end\"], resource is Account);\n\
                @id(\"fresh\")\n@step_up(\"max_age=300\")\nforbid (principal is Person, action == Action::\"session.end\", resource is Account)\n\
                unless { context has auth_age && context.auth_age <= 300 };\n\
                @id(\"not-that-one\")\nforbid (principal is Person, action, resource == Account::\"workforce/u-2001\");"
            .into(),
    }];
    let e = engine(&i);
    let age = |action: &str, age: Option<i64>| {
        let mut r = ask(action, OPERATOR, OTHER);
        r.context = Authentication {
            auth_age: age,
            ..Authentication::default()
        }
        .into();
        r
    };
    assert!(allows(&e, &age("session.end", Some(300))));
    assert!(!allows(&e, &age("session.end", Some(301))));
    assert!(!allows(&e, &age("session.end", None)));
    assert!(allows(&e, &age("session.list", Some(301))));
    for action in ACTIONS {
        assert!(
            !allows(&e, &ask(action, OPERATOR, "workforce/u-2001")),
            "{action}"
        );
    }
}

/// verifies: REQ-SESS-006
#[test]
fn a_question_that_is_not_one_is_refused() {
    let e = engine(&local_inputs());
    let good = ask("session.end", OPERATOR, OTHER);
    let path = |r: &DecideRequest, caller: &str| e.decide(caller, r).unwrap_err().path;
    for caller in ["exchange", "kv", "console"] {
        assert_eq!(path(&good, caller), "action");
    }
    for other in ["", "workforce", "/u-1001", "workforce/"] {
        let mut r = good.clone();
        r.resource = entity("Account", other).into();
        assert_eq!(path(&r, "session"), "resource.id", "{other:?}");
    }
    for ty in ["Person", "Boundary", "Client"] {
        let mut r = good.clone();
        r.resource = entity(ty, "dev").into();
        assert_eq!(path(&r, "session"), "resource.type", "{ty}");
    }
    let mut r = good.clone();
    r.resource = Default::default();
    assert_eq!(path(&r, "session"), "resource");
    let mut r = good.clone();
    r.tenant = "other".into();
    assert_eq!(path(&r, "session"), "tenant");
}
