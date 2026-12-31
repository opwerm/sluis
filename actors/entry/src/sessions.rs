//! The routes of an operator's services over another person, `SessionsService` (ADR 0098) and `PersonsService` (ADR 0099):
//! `POST /<service>/<Method>`, the Connect protocol's unary call with the JSON codec, as the routes of `KvService` are.
//!
//! `entry` parses the body against the closed list of the method's request, builds the typed request, passes the
//! `Authorization` header on as it came and calls `session`. It vouches for nothing in that header: `session` verifies the
//! token and asks `policy`. No account, handle, reason or token of a request is logged or recorded here.

use connectrpc::ConnectError;
use connectrpc::client::CallOptions;
use serde_json::Value;
use sluis_proto::sluis::persons::v2alpha1 as persons;
use sluis_proto::sluis::persons::v2alpha1::PersonsServiceClient;
use sluis_proto::sluis::sessions::v2alpha1 as pb;
use sluis_proto::sluis::sessions::v2alpha1::SessionsServiceClient;

use crate::kv::{object, typed};
use crate::params::Bad;
use crate::routes;

/// What every path of the service of sign-ins begins with.
const SESSIONS: &str = "/sluis.sessions.v2alpha1.SessionsService/";
/// What every path of the service of holds, passkeys and the re-seal begins with.
const PERSONS: &str = "/sluis.persons.v2alpha1.PersonsService/";

// The routes of the two services, as the audit record names them: `entry.<route>`. The sweep of the audit catalogue reads
// the names from these lines.
const SESSIONS_ROUTE: &str = "sessions_api";
const PERSONS_ROUTE: &str = "persons_api";

/// The largest body of a call: an account and the sealed handle of a list of at most 50 sign-ins, or an account and the
/// reason of a hold or the id of a passkey.
pub(crate) const BODY_MAX: usize = 16 * 1024;

/// The clients of the two services, both on the socket of `session`.
pub(crate) struct Clients {
    pub(crate) sessions: SessionsServiceClient<sluis_kit::Transport>,
    pub(crate) persons: PersonsServiceClient<sluis_kit::Transport>,
}

/// A method of the services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    List,
    End,
    ListLogouts,
    Hold,
    Release,
    ListHolds,
    ListPasskeys,
    RemovePasskey,
    Rewrap,
}

/// The route of a path of one of the services, as the audit record names it, and the method the path names, if the service
/// has it. A path of neither service is none.
pub(crate) fn route(path: &str) -> Option<(&'static str, Option<Method>)> {
    if let Some(name) = path.strip_prefix(SESSIONS) {
        let method = match name {
            "List" => Some(Method::List),
            "End" => Some(Method::End),
            "ListLogouts" => Some(Method::ListLogouts),
            _ => None,
        };
        return Some((SESSIONS_ROUTE, method));
    }
    let method = match path.strip_prefix(PERSONS)? {
        "Hold" => Some(Method::Hold),
        "Release" => Some(Method::Release),
        "ListHolds" => Some(Method::ListHolds),
        "ListPasskeys" => Some(Method::ListPasskeys),
        "RemovePasskey" => Some(Method::RemovePasskey),
        "Rewrap" => Some(Method::Rewrap),
        _ => None,
    };
    Some((PERSONS_ROUTE, method))
}

impl Method {
    const fn names(self) -> &'static [&'static str] {
        match self {
            Self::List => routes::SESSIONS_API_LIST,
            Self::End => routes::SESSIONS_API_END,
            Self::ListLogouts => routes::SESSIONS_API_LIST_LOGOUTS,
            Self::Hold => routes::PERSONS_API_HOLD,
            Self::Release => routes::PERSONS_API_RELEASE,
            Self::ListHolds => routes::PERSONS_API_LIST_HOLDS,
            Self::ListPasskeys => routes::PERSONS_API_LIST_PASSKEYS,
            Self::RemovePasskey => routes::PERSONS_API_REMOVE_PASSKEY,
            Self::Rewrap => routes::PERSONS_API_REWRAP,
        }
    }
}

/// A request of the services, typed.
#[derive(Debug)]
pub(crate) enum Request {
    List(pb::ListRequest),
    End(pb::EndRequest),
    ListLogouts(pb::ListLogoutsRequest),
    Hold(persons::HoldRequest),
    Release(persons::ReleaseRequest),
    ListHolds(persons::ListHoldsRequest),
    ListPasskeys(persons::ListPasskeysRequest),
    RemovePasskey(persons::RemovePasskeyRequest),
    Rewrap(persons::RewrapRequest),
}

/// The request of the body.
pub(crate) fn request(method: Method, raw: &[u8]) -> Result<Request, Bad> {
    let v: Value = object(raw, method.names())?;
    Ok(match method {
        Method::List => Request::List(typed(v)?),
        Method::End => Request::End(typed(v)?),
        Method::ListLogouts => Request::ListLogouts(typed(v)?),
        Method::Hold => Request::Hold(typed(v)?),
        Method::Release => Request::Release(typed(v)?),
        Method::ListHolds => Request::ListHolds(typed(v)?),
        Method::ListPasskeys => Request::ListPasskeys(typed(v)?),
        Method::RemovePasskey => Request::RemovePasskey(typed(v)?),
        Method::Rewrap => Request::Rewrap(typed(v)?),
    })
}

/// Calls `session` and gives its answer as JSON.
pub(crate) async fn call(
    clients: &Clients,
    request: Request,
    opts: CallOptions,
) -> Result<Vec<u8>, ConnectError> {
    let json = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| ConnectError::internal("reply"));
    let Clients { sessions, persons } = clients;
    match request {
        Request::List(r) => json(serde_json::to_vec(
            &sessions.list_with_options(r, opts).await?.into_owned(),
        )),
        Request::End(r) => json(serde_json::to_vec(
            &sessions.end_with_options(r, opts).await?.into_owned(),
        )),
        Request::ListLogouts(r) => json(serde_json::to_vec(
            &sessions
                .list_logouts_with_options(r, opts)
                .await?
                .into_owned(),
        )),
        Request::Hold(r) => json(serde_json::to_vec(
            &persons.hold_with_options(r, opts).await?.into_owned(),
        )),
        Request::Release(r) => json(serde_json::to_vec(
            &persons.release_with_options(r, opts).await?.into_owned(),
        )),
        Request::ListHolds(r) => json(serde_json::to_vec(
            &persons.list_holds_with_options(r, opts).await?.into_owned(),
        )),
        Request::ListPasskeys(r) => json(serde_json::to_vec(
            &persons
                .list_passkeys_with_options(r, opts)
                .await?
                .into_owned(),
        )),
        Request::RemovePasskey(r) => json(serde_json::to_vec(
            &persons
                .remove_passkey_with_options(r, opts)
                .await?
                .into_owned(),
        )),
        Request::Rewrap(r) => json(serde_json::to_vec(
            &persons.rewrap_with_options(r, opts).await?.into_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(method: Method, body: &str) -> Bad {
        request(method, body.as_bytes()).unwrap_err()
    }

    #[test]
    fn a_request_is_read_by_the_closed_list_of_its_method() {
        let Ok(Request::End(q)) = request(
            Method::End,
            br#"{"person":"workforce/x","session":2,"list":"a.b"}"#,
        ) else {
            panic!("not an end");
        };
        assert_eq!(
            (q.person.as_str(), q.session, q.list.as_str(), q.all),
            ("workforce/x", 2, "a.b", false)
        );
        assert_eq!(
            bad(Method::List, r#"{"person":"a","all":true}"#),
            Bad::Unknown
        );
        assert_eq!(bad(Method::End, r#"{"subject":"a"}"#), Bad::Unknown);
        assert_eq!(
            bad(Method::End, r#"{"person":"a","person":"b"}"#),
            Bad::Duplicate
        );
        assert_eq!(bad(Method::End, r#"{"session":-1}"#), Bad::Syntax);
        assert_eq!(bad(Method::End, "[]"), Bad::Syntax);
        assert_eq!(
            bad(Method::ListLogouts, r#"{"person":"a","all":true}"#),
            Bad::Unknown
        );
        assert_eq!(
            bad(Method::Release, r#"{"person":"a","reason":"b"}"#),
            Bad::Unknown
        );
        assert_eq!(bad(Method::ListHolds, r#"{"person":"a"}"#), Bad::Unknown);
        assert_eq!(
            bad(Method::ListPasskeys, r#"{"person":"a","passkey":"b"}"#),
            Bad::Unknown
        );
        assert_eq!(
            bad(Method::RemovePasskey, r#"{"person":"a","passkey":["b"]}"#),
            Bad::Syntax
        );
    }

    #[test]
    fn a_path_names_its_route_and_its_method() {
        assert_eq!(
            route("/sluis.persons.v2alpha1.PersonsService/Hold"),
            Some(("persons_api", Some(Method::Hold)))
        );
        // The list of the people is for the console on the node, and has no way in from outside (ADR 0111).
        assert_eq!(
            route("/sluis.persons.v2alpha1.PersonsService/ListPeople"),
            Some(("persons_api", None))
        );
        assert_eq!(
            route("/sluis.sessions.v2alpha1.SessionsService/Hold"),
            Some(("sessions_api", None))
        );
        assert_eq!(
            route("/sluis.sessions.v2alpha1.SessionsService/ListLogouts"),
            Some(("sessions_api", Some(Method::ListLogouts)))
        );
        assert_eq!(route("/sluis.kv.v2alpha1.KvService/Get"), None);
    }
}
