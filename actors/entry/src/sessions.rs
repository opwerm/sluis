//! The routes of `SessionsService` (ADR 0098): `POST /sluis.sessions.v2alpha1.SessionsService/<Method>`, the Connect
//! protocol's unary call with the JSON codec, as the routes of `KvService` are.
//!
//! `entry` parses the body against the closed list of the method's request, builds the typed request, passes the
//! `Authorization` header on as it came and calls `session`. It vouches for nothing in that header: `session` verifies the
//! token and asks `policy`. No account, handle or token of a request is logged or recorded here.

use connectrpc::ConnectError;
use connectrpc::client::CallOptions;
use serde_json::Value;
use sluis_proto::sluis::sessions::v2alpha1 as pb;
use sluis_proto::sluis::sessions::v2alpha1::SessionsServiceClient;

use crate::kv::{object, typed};
use crate::params::Bad;
use crate::routes;

/// What every path of the service begins with.
pub(crate) const PREFIX: &str = "/sluis.sessions.v2alpha1.SessionsService/";

/// The largest body of a call: an account and the sealed handle of a list of at most 50 sign-ins.
pub(crate) const BODY_MAX: usize = 16 * 1024;

type Client = SessionsServiceClient<sluis_kit::Transport>;

/// A method of the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    List,
    End,
}

impl Method {
    /// The method of a path below [`PREFIX`].
    pub(crate) fn of(name: &str) -> Option<Self> {
        Some(match name {
            "List" => Self::List,
            "End" => Self::End,
            _ => return None,
        })
    }

    const fn names(self) -> &'static [&'static str] {
        match self {
            Self::List => routes::SESSIONS_API_LIST,
            Self::End => routes::SESSIONS_API_END,
        }
    }
}

/// A request of the service, typed.
#[derive(Debug)]
pub(crate) enum Request {
    List(pb::ListRequest),
    End(pb::EndRequest),
}

/// The request of the body.
pub(crate) fn request(method: Method, raw: &[u8]) -> Result<Request, Bad> {
    let v: Value = object(raw, method.names())?;
    Ok(match method {
        Method::List => Request::List(typed(v)?),
        Method::End => Request::End(typed(v)?),
    })
}

/// Calls `session` and gives its answer as JSON.
pub(crate) async fn call(
    client: &Client,
    request: Request,
    opts: CallOptions,
) -> Result<Vec<u8>, ConnectError> {
    let json = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| ConnectError::internal("reply"));
    match request {
        Request::List(r) => json(serde_json::to_vec(
            &client.list_with_options(r, opts).await?.into_owned(),
        )),
        Request::End(r) => json(serde_json::to_vec(
            &client.end_with_options(r, opts).await?.into_owned(),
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
    }
}
