//! What `session` does not tell yet, in one place. The contract has a way to say "unknown" for each of these, and this file says it.
//!
//! When a call of `session` gives one of them, its function here goes, and the caller reads the answer. planned: issue 960.

use sluis_proto::sluis::console::v2alpha1 as api;
use sluis_proto::sluis::sessions::v2alpha1 as sessions;

/// Who the operator is: their accounts, name and address, when they proved who they are, and until when that is fresh.
///
/// The token names the operator by a random id, and no call gives the rest. A page then shows no name, and offers a new sign-in before
/// an action (`fresh_until` is absent).
#[must_use]
pub fn operator() -> api::WhoAmIResponse {
    api::WhoAmIResponse::default()
}

/// Whether an account is one of the operator's own. `false` until the operator's accounts are known: a page then offers what `session`
/// refuses (`REASON_SELF`).
#[must_use]
pub const fn is_operator(_account: &str) -> bool {
    false
}

/// A person who is not in the list of the people. One of whom nothing is kept yet and one who does not exist look the same until a call
/// for one person by account exists, so the answer is the account alone, and whether they are blocked is unknown.
#[must_use]
pub fn not_listed(account: &str) -> api::Person {
    api::Person {
        account: account.to_owned(),
        ..api::Person::default()
    }
}

/// A program by its client id. Its name is not known, and a page shows the id.
#[must_use]
pub fn program(client: &str) -> api::Program {
    api::Program {
        client: client.to_owned(),
        ..api::Program::default()
    }
}

/// What a scope lets an agent do. The text that the person was shown is not known, and a page shows the scope.
#[must_use]
pub fn permission(scope: &str, changes: bool) -> api::Permission {
    api::Permission {
        scope: scope.to_owned(),
        changes,
        ..api::Permission::default()
    }
}

/// How many sessions of programs are under a sign-in of a list. A list has one entry for each program and does not say how many sessions
/// it has, so this is the least there can be. The answer of a Prepare has the number itself.
#[must_use]
pub fn sessions_of(s: &sessions::SignIn) -> u32 {
    u32::try_from(s.applications.len()).unwrap_or(u32::MAX)
}

/// Whether a sign-in of a list has ended already, with sessions left under it. A list has only live ones until it says so.
#[must_use]
pub const fn has_ended(_s: &sessions::SignIn) -> bool {
    false
}
