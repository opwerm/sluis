//! The answers of `session` in the words of the contract. Nothing is decided and nothing is left out in silence here: what `session` does
//! not say is "unknown" in the answer.

use std::collections::{BTreeSet, HashMap};

use buffa_types::google::protobuf::Timestamp;
use connectrpc::ConnectError;
use sluis_proto::sluis::console::v2alpha1 as api;
use sluis_proto::sluis::console::v2alpha1::__buffa::oneof::prepare_end_request::Target;
use sluis_proto::sluis::console::v2alpha1::Reason;
use sluis_proto::sluis::persons::v2alpha1 as persons;
use sluis_proto::sluis::session::v2alpha1 as session;
use sluis_proto::sluis::sessions::v2alpha1 as sessions;

use crate::refuse::refuse;

/// Who the operator is, and the installation that they are signed in at.
#[must_use]
pub fn who_am_i(me: session::OperatorResponse, installation: &str) -> api::WhoAmIResponse {
    api::WhoAmIResponse {
        accounts: me.accounts,
        name: me.name,
        email: me.email,
        proved_at: me.proved_at,
        fresh_until: me.fresh_until,
        ends_at: me.ends_at,
        installation: installation.to_owned(),
        ..api::WhoAmIResponse::default()
    }
}

/// Whether an account is one of the operator's own. `session` refuses to block it, and a page offers no such action.
fn is_operator(me: &session::OperatorResponse, account: &str) -> bool {
    me.accounts.iter().any(|a| a == account)
}

/// A block, with the name of the operator who set it: the first of their accounts that `name_of` knows.
fn hold(
    h: persons::HeldPerson,
    me: &session::OperatorResponse,
    name_of: impl Fn(&str) -> Option<String>,
) -> api::Hold {
    let held_by_name = h
        .held_by
        .iter()
        .find_map(|a| {
            name_of(a)
                .or_else(|| is_operator(me, a).then(|| me.name.clone()))
                .filter(|n| !n.is_empty())
        })
        .unwrap_or_default();
    api::Hold {
        held_at: h.held_at,
        reason: h.reason,
        held_by: h.held_by,
        held_by_name,
        held_by_node: h.held_by_node,
        ..api::Hold::default()
    }
}

/// Somebody who has signed in. `hold` is absent when they are not blocked, and when by whom and why is unknown.
fn person(
    p: persons::KnownPerson,
    hold: Option<api::Hold>,
    me: &session::OperatorResponse,
) -> api::Person {
    api::Person {
        you: is_operator(me, &p.person),
        blocked: if p.held {
            api::Blocked::BLOCKED_YES
        } else {
            api::Blocked::BLOCKED_NO
        }
        .into(),
        hold: hold.filter(|_| p.held).into(),
        account: p.person,
        name: p.name,
        email: p.email,
        seen_at: p.seen_at,
        ..api::Person::default()
    }
}

/// One person, with the block when it could be read. Who set it is named when it was the operator who asks: another name would be a
/// look at another person, with a record of its own, for each reading of this page.
#[must_use]
pub fn one_person(
    p: persons::KnownPerson,
    holds: Option<persons::ListHoldsResponse>,
    me: &session::OperatorResponse,
    as_of: Timestamp,
) -> api::GetPersonResponse {
    let hold = holds
        .unwrap_or_default()
        .holds
        .into_iter()
        .find(|h| h.person == p.person)
        .map(|h| hold(h, me, |_| None));
    api::GetPersonResponse {
        person: person(p, hold, me).into(),
        as_of: as_of.into(),
        ..api::GetPersonResponse::default()
    }
}

/// The people of a list, with the blocks when they could be read. `holds` is `None` when the operator may not read them, or they could
/// not be read: by whom and why somebody is blocked is unknown then, and that they are is not.
#[must_use]
pub fn people(
    list: persons::ListPeopleResponse,
    holds: Option<persons::ListHoldsResponse>,
    me: &session::OperatorResponse,
    as_of: Timestamp,
) -> api::ListPeopleResponse {
    let names: HashMap<String, String> = list
        .people
        .iter()
        .filter(|p| !p.name.is_empty())
        .map(|p| (p.person.clone(), p.name.clone()))
        .collect();
    let mut holds: HashMap<String, api::Hold> = holds
        .unwrap_or_default()
        .holds
        .into_iter()
        .map(|h| {
            (
                h.person.clone(),
                hold(h, me, |account| names.get(account).cloned()),
            )
        })
        .collect();
    let people = list
        .people
        .into_iter()
        .map(|p| {
            let hold = holds.remove(&p.person);
            person(p, hold, me)
        })
        .collect();
    api::ListPeopleResponse {
        people,
        more: list.more,
        unnamed: list.unnamed,
        unreadable: list.unreadable,
        as_of: as_of.into(),
        ..api::ListPeopleResponse::default()
    }
}

fn number(i: usize) -> u32 {
    u32::try_from(i + 1).unwrap_or(u32::MAX)
}

/// A program with the name that people are shown. The name is empty when `session` has none, and a page shows the client id then.
fn program(client: String, name: String) -> api::Program {
    api::Program {
        client,
        name,
        ..api::Program::default()
    }
}

fn program_use(a: sessions::Application) -> api::ProgramUse {
    api::ProgramUse {
        program: program(a.client, a.name).into(),
        renewed_at: a.refreshed_at,
        ..api::ProgramUse::default()
    }
}

/// A sign-in as `session` lists it. `number` is its place in the list, and 0 in the answer of a Prepare.
fn sign_in(s: sessions::SignIn, number: u32, sessions: u32) -> api::SignIn {
    let ended = s.ended;
    api::SignIn {
        number,
        ended,
        sessions,
        proof: if ended {
            api::Proof::PROOF_UNSPECIFIED
        } else if s.passkey {
            api::Proof::PROOF_PASSKEY
        } else {
            api::Proof::PROOF_PROVIDER
        }
        .into(),
        started_at: s.started_at,
        ends_at: s.ends_at,
        proved_at: s.proved_at,
        programs: s.applications.into_iter().map(program_use).collect(),
        ..api::SignIn::default()
    }
}

fn agent(a: sessions::AgentSession, number: u32) -> api::Agent {
    // The texts belong to the scopes by their place. A list of another length says of no scope which text is its own, and the text of
    // another scope would be worse than none.
    let mut texts = a.scope_texts;
    if texts.len() != a.scopes.len() {
        texts = vec![String::new(); a.scopes.len()];
    }
    let may = a
        .scopes
        .into_iter()
        .zip(texts)
        .map(|(scope, text)| api::Permission {
            changes: a.changing_scopes.contains(&scope),
            scope,
            text,
            ..api::Permission::default()
        })
        .collect();
    api::Agent {
        number,
        program: program(a.client, a.name).into(),
        service: program(a.resource_client, a.resource_name).into(),
        may,
        allowed_at: a.started_at,
        ends_at: a.ends_at,
        renewed_at: a.refreshed_at,
        ..api::Agent::default()
    }
}

/// The sign-ins and agents of a person. A number is the place in the list, as `session` counts it.
#[must_use]
pub fn sign_ins(r: sessions::ListResponse, as_of: Timestamp) -> api::ListSignInsResponse {
    api::ListSignInsResponse {
        sign_ins: r
            .sign_ins
            .into_iter()
            .enumerate()
            .map(|(i, s)| {
                let n = s.application_sessions;
                sign_in(s, number(i), n)
            })
            .collect(),
        agents: r
            .agents
            .into_iter()
            .enumerate()
            .map(|(i, a)| agent(a, number(i)))
            .collect(),
        list: r.list,
        more_sign_ins: r.more,
        more_programs: r.more_applications,
        more_agents: r.more_agents,
        unreadable: r.unreadable,
        as_of: as_of.into(),
        ..api::ListSignInsResponse::default()
    }
}

fn passkey(p: persons::Passkey) -> api::Passkey {
    api::Passkey {
        id: p.id,
        added_at: p.added_at,
        last_used_at: p.last_used_at,
        kind: match p.class.as_str() {
            "hardware" => api::PasskeyKind::PASSKEY_KIND_HARDWARE,
            "synced" => api::PasskeyKind::PASSKEY_KIND_SYNCED,
            _ => api::PasskeyKind::PASSKEY_KIND_UNSPECIFIED,
        }
        .into(),
        model: p.model,
        ..api::Passkey::default()
    }
}

/// The passkeys of a person.
#[must_use]
pub fn passkeys(r: persons::ListPasskeysResponse, as_of: Timestamp) -> api::ListPasskeysResponse {
    api::ListPasskeysResponse {
        passkeys: r.passkeys.into_iter().map(passkey).collect(),
        as_of: as_of.into(),
        ..api::ListPasskeysResponse::default()
    }
}

/// The programs that were to be told that access ended.
#[must_use]
pub fn logouts(r: sessions::ListLogoutsResponse, as_of: Timestamp) -> api::ListLogoutsResponse {
    api::ListLogoutsResponse {
        logouts: r
            .logouts
            .into_iter()
            .map(|l| api::Logout {
                program: program(l.client, l.name).into(),
                told: match l.state.as_str() {
                    "told" => api::Told::TOLD_YES,
                    "not_reached" => api::Told::TOLD_NOT_YET,
                    "given_up" => api::Told::TOLD_GIVEN_UP,
                    "no_address" => api::Told::TOLD_NO_ADDRESS,
                    _ => api::Told::TOLD_UNSPECIFIED,
                }
                .into(),
                ended_at: l.ended_at,
                decided_at: l.decided_at,
                next_at: l.next_attempt,
                attempts: l.attempts,
                ..api::Logout::default()
            })
            .collect(),
        more: r.more,
        as_of: as_of.into(),
        ..api::ListLogoutsResponse::default()
    }
}

/// What an operator asks to end.
///
/// # Errors
///
/// `REASON_INVALID` when nothing is named: neither everything nor one number. `session` reads a 0 as "not named" too, and a request that
/// names nothing must not come near one that ends everything.
pub fn end_of(r: api::PrepareEndRequest) -> Result<session::PrepareEndRequest, ConnectError> {
    let mut out = session::PrepareEndRequest {
        person: r.person,
        list: r.list,
        ..session::PrepareEndRequest::default()
    };
    match r.target {
        Some(Target::All(true)) => out.all = true,
        Some(Target::SignIn(n)) if n > 0 => out.session = n,
        Some(Target::Agent(n)) if n > 0 => out.agent = n,
        _ => return Err(refuse(Reason::REASON_INVALID)),
    }
    Ok(out)
}

/// What would end.
#[must_use]
pub fn prepared_end(r: session::PrepareEndResponse) -> api::PrepareEndResponse {
    let under = r
        .sign_ins
        .iter()
        .filter_map(|s| s.sign_in.as_option())
        .flat_map(|s| &s.applications);
    let clients: BTreeSet<&str> = under
        .chain(&r.applications)
        .map(|a| a.client.as_str())
        .collect();
    let programs_end = u32::try_from(clients.len()).unwrap_or(u32::MAX);
    api::PrepareEndResponse {
        programs_end,
        handle: r.handle,
        expires_at: r.expires_at,
        sign_ins: r
            .sign_ins
            .into_iter()
            .map(|e| {
                sign_in(
                    e.sign_in.into_option().unwrap_or_default(),
                    0,
                    e.applications,
                )
            })
            .collect(),
        agents: r.agents.into_iter().map(|a| agent(a, 0)).collect(),
        programs: r.applications.into_iter().map(program_use).collect(),
        sessions_end: r.applications_end,
        sign_ins_stay: r.sign_ins_stay,
        agents_stay: r.agents_stay,
        sessions_stay: r.applications_stay,
        more: r.more,
        tokens_work_for: r.tokens_work_for,
        ..api::PrepareEndResponse::default()
    }
}

/// What has ended.
#[must_use]
pub fn ended(r: &session::ConfirmEndResponse) -> api::ConfirmEndResponse {
    api::ConfirmEndResponse {
        sign_ins_ended: r.sign_ins_ended,
        agents_ended: r.agent_sessions_ended,
        sessions_ended: r.applications_ended,
        sessions_not_shown: r.applications_not_shown,
        left: r.left,
        incomplete: r.incomplete,
        ..api::ConfirmEndResponse::default()
    }
}

/// The passkey that would go.
#[must_use]
pub fn prepared_passkey(
    r: session::PrepareRemovePasskeyResponse,
) -> api::PrepareRemovePasskeyResponse {
    api::PrepareRemovePasskeyResponse {
        handle: r.handle,
        expires_at: r.expires_at,
        passkey: r.passkey.into_option().map(passkey).into(),
        passkeys_stay: r.passkeys_stay,
        ..api::PrepareRemovePasskeyResponse::default()
    }
}
