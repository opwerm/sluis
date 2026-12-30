//! The API of the console (ADR 0111, contracts.md "The API of the console"): `POST /api/sluis.console.v2alpha1.<service>/<method>` on the
//! console front, the Connect protocol's unary call with the JSON codec.
//!
//! `entry` parses the body against the closed list of the method's request, builds the typed request and calls `console`. It passes on the
//! two cookies of the console, and the headers with which `console` decides that one of its own pages calls. It vouches for none of them, and
//! hands on no other cookie. From the answer it relays `Set-Cookie`, and from a refusal the `reason` when it is a word of the contract.

use connectrpc::ConnectError;
use connectrpc::client::{CallOptions, UnaryResponse};
use http::header::{COOKIE, HeaderName, HeaderValue, ORIGIN, SET_COOKIE};
use http::{HeaderMap, Method as HttpMethod};
use serde_json::Value;
use sluis_kit::refusal_reason;
use sluis_proto::sluis::console::v2alpha1 as pb;
use sluis_proto::sluis::console::v2alpha1::{OperatorServiceClient, PeopleServiceClient, Reason};

use crate::known::Known;
use crate::kv::{object, typed};
use crate::params::Bad;
use crate::refuse::Refuse;
use crate::routes;

/// What the paths of the API begin with. Nothing below it is a page.
const API: &str = "/api";
const OPERATOR: &str = "/api/sluis.console.v2alpha1.OperatorService/";
const PEOPLE: &str = "/api/sluis.console.v2alpha1.PeopleService/";

// The two routes of the front, as the audit record names them: `entry.<route>`. The sweep of the audit catalogue reads the names from
// these lines.
pub(crate) const API_ROUTE: &str = "console_api";
pub(crate) const PAGE_ROUTE: &str = "console_page";

/// The largest body of a call: an account and a sealed handle, which names at most what one Prepare showed.
pub(crate) const BODY_MAX: usize = 64 * 1024;
/// The largest answer of `console` that is read: 1000 people and 1000 blocks, each at most 1.5 MiB.
pub(crate) const ANSWER_MAX: usize = 4 << 20;
/// The largest answer in JSON, which writes the names of the fields.
const REPLY_MAX: usize = 8 << 20;

/// The version of the contract, as a bundle names it in the header `Sluis-Console-Api`.
const VERSION: &str = "1";
const VERSION_HEADER: HeaderName = HeaderName::from_static("sluis-console-api");
const FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
/// The cookies of the console: of the sign-in, and of one that is under way.
const COOKIES: [&str; 2] = ["__Host-sluis_console", "__Host-sluis_console_signin"];
/// The longest cookie value, as on the identity front.
const COOKIE_MAX: usize = 4096;

/// The clients of the two services, both on the socket of `console`.
pub(crate) struct Clients {
    pub(crate) operator: OperatorServiceClient<sluis_kit::Transport>,
    pub(crate) people: PeopleServiceClient<sluis_kit::Transport>,
}

/// Whether a path is under the prefix of the API, and so never a page.
pub(crate) fn is_api(path: &str) -> bool {
    path.strip_prefix(API)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The methods of the two services: the name in the path, the closed list of the request, and the call.
macro_rules! methods {
    ($(($variant:ident, $prefix:ident, $list:ident, $request:ident, $client:ident, $call:ident)),+ $(,)?) => {
        /// A method of the services.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Method { $($variant),+ }

        impl Method {
            /// The method that a path names, if a service has it.
            pub(crate) fn of(path: &str) -> Option<Self> {
                $(if path.strip_prefix($prefix) == Some(stringify!($variant)) { return Some(Self::$variant); })+
                None
            }

            const fn names(self) -> &'static [&'static str] {
                match self { $(Self::$variant => routes::$list),+ }
            }

            #[cfg(test)]
            const ALL: &'static [(&'static str, &'static str, &'static [&'static str])] =
                &[$(($prefix, stringify!($variant), routes::$list)),+];
        }

        /// A request of the services, typed.
        #[derive(Debug)]
        pub(crate) enum Request { $($variant(pb::$request)),+ }

        /// The request of the body.
        pub(crate) fn request(method: Method, raw: &[u8]) -> Result<Request, Bad> {
            let v: Value = object(raw, method.names())?;
            Ok(match method { $(Method::$variant => Request::$variant(typed(v)?)),+ })
        }

        /// Calls `console`. Its answer as JSON, with the cookies that it sets.
        pub(crate) async fn call(clients: &Clients, request: Request, opts: CallOptions) -> Result<(Vec<u8>, Vec<HeaderValue>), Refuse> {
            let opts = opts.with_max_message_size(ANSWER_MAX);
            match request {
                $(Request::$variant(r) => {
                    let got = clients.$client.$call(r, opts).await.map_err(|e| refused(&e))?;
                    let cookies = set_cookies(&got);
                    json(&got.into_owned()).map(|b| (b, cookies))
                })+
            }
        }
    };
}

methods! {
    (StartSignIn, OPERATOR, CONSOLE_START_SIGN_IN, StartSignInRequest, operator, start_sign_in_with_options),
    (FinishSignIn, OPERATOR, CONSOLE_FINISH_SIGN_IN, FinishSignInRequest, operator, finish_sign_in_with_options),
    (WhoAmI, OPERATOR, CONSOLE_NONE, WhoAmIRequest, operator, who_am_i_with_options),
    (SignOut, OPERATOR, CONSOLE_NONE, SignOutRequest, operator, sign_out_with_options),
    (ListPeople, PEOPLE, CONSOLE_NONE, ListPeopleRequest, people, list_people_with_options),
    (GetPerson, PEOPLE, CONSOLE_PERSON, GetPersonRequest, people, get_person_with_options),
    (ListSignIns, PEOPLE, CONSOLE_PERSON, ListSignInsRequest, people, list_sign_ins_with_options),
    (ListPasskeys, PEOPLE, CONSOLE_PERSON, ListPasskeysRequest, people, list_passkeys_with_options),
    (ListLogouts, PEOPLE, CONSOLE_PERSON, ListLogoutsRequest, people, list_logouts_with_options),
    (PrepareEnd, PEOPLE, CONSOLE_PREPARE_END, PrepareEndRequest, people, prepare_end_with_options),
    (ConfirmEnd, PEOPLE, CONSOLE_CONFIRM, ConfirmEndRequest, people, confirm_end_with_options),
    (PrepareHold, PEOPLE, CONSOLE_PREPARE_HOLD, PrepareHoldRequest, people, prepare_hold_with_options),
    (ConfirmHold, PEOPLE, CONSOLE_CONFIRM, ConfirmHoldRequest, people, confirm_hold_with_options),
    (Release, PEOPLE, CONSOLE_PERSON, ReleaseRequest, people, release_with_options),
    (PrepareRemovePasskey, PEOPLE, CONSOLE_PREPARE_REMOVE_PASSKEY, PrepareRemovePasskeyRequest, people, prepare_remove_passkey_with_options),
    (ConfirmRemovePasskey, PEOPLE, CONSOLE_CONFIRM, ConfirmRemovePasskeyRequest, people, confirm_remove_passkey_with_options),
}

/// The JSON of an answer. One that is too large is an error, never a part of one.
fn json<T: serde::Serialize>(reply: &T) -> Result<Vec<u8>, Refuse> {
    serde_json::to_vec(reply)
        .ok()
        .filter(|b| b.len() <= REPLY_MAX)
        .ok_or(Refuse::new(500, "reply"))
}

fn set_cookies<T>(r: &UnaryResponse<T>) -> Vec<HeaderValue> {
    r.headers().get_all(SET_COOKIE).iter().cloned().collect()
}

/// What `entry` refuses by itself before it counts the call or reads its body. `console` decides both again, and with the origin of the
/// pages, which `entry` does not know.
///
/// # Errors
///
/// 403 when the browser says that a page of another origin calls, and 400 with `REASON_REFRESH` for a bundle of another version: the closed
/// lists of this file are of this version, so a call of another one would be told that its fields are wrong.
pub(crate) fn admit(h: &HeaderMap) -> Result<(), Refuse> {
    if h.get_all(&FETCH_SITE)
        .iter()
        .any(|v| v.as_bytes() != b"same-origin")
    {
        return Err(
            Refuse::new(403, "cross_site").with_page_reason(name_of(Reason::REASON_NOT_ALLOWED))
        );
    }
    let mut versions = h.get_all(&VERSION_HEADER).iter();
    if versions.next().map(HeaderValue::as_bytes) != Some(VERSION.as_bytes())
        || versions.next().is_some()
    {
        return Err(
            Refuse::new(400, "console_version").with_page_reason(name_of(Reason::REASON_REFRESH))
        );
    }
    Ok(())
}

/// What `console` gets of the headers of a request.
pub(crate) struct Passed {
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
    /// The cookie of the sign-in, when there is exactly one that can be one. Nobody has looked into it.
    pub(crate) sign_in: Option<String>,
}

/// The headers that `console` gets of the request: where the call comes from, the version, and the cookies of the console as they came. A
/// cookie of another name stays here: the browser sends what other programs of the host's name set too.
///
/// A value that no cookie of sluis has (too long, or with another character) is handed on as an empty one. It is not a reason to refuse
/// the call here: then a browser that has such a cookie could not even begin a sign-in, and nobody but `console` can take the cookie away.
/// For the same reason a cookie that is there twice is handed on twice. `console` takes both as no sign-in.
pub(crate) fn passed(h: &HeaderMap) -> Passed {
    let mut headers = Vec::new();
    for name in [ORIGIN, FETCH_SITE, VERSION_HEADER] {
        for v in h.get_all(&name) {
            headers.push((name.clone(), v.clone()));
        }
    }
    let mut ours: [Vec<&str>; 2] = [Vec::new(), Vec::new()];
    for v in h.get_all(COOKIE) {
        for pair in v.as_bytes().split(|b| *b == b';') {
            let pair = pair.trim_ascii();
            for (name, values) in COOKIES.iter().zip(&mut ours) {
                let Some(value) = pair
                    .strip_prefix(name.as_bytes())
                    .and_then(|rest| rest.strip_prefix(b"="))
                else {
                    continue;
                };
                // Two say that there is more than one, and a third says nothing more.
                if values.len() < 2 {
                    let value = std::str::from_utf8(value).ok().filter(|v| {
                        v.len() <= COOKIE_MAX && v.bytes().all(|b| b.is_ascii_graphic())
                    });
                    values.push(value.unwrap_or_default());
                }
            }
        }
    }
    let pairs: Vec<String> = COOKIES
        .iter()
        .zip(&ours)
        .flat_map(|(name, values)| values.iter().map(move |v| format!("{name}={v}")))
        .collect();
    if let Ok(v) = HeaderValue::from_str(&pairs.join("; "))
        && !pairs.is_empty()
    {
        headers.push((COOKIE, v));
    }
    let sign_in = match ours[0][..] {
        [one] if !one.is_empty() => Some(one.to_owned()),
        _ => None,
    };
    Passed { headers, sign_in }
}

/// Learns from what `console` said to a call which sign-ins `session` accepts ([`crate::known`]). `sign_in` is the cookie of the call.
pub(crate) fn learn(
    known: &Known,
    method: Method,
    sign_in: Option<&str>,
    got: &Result<(Vec<u8>, Vec<HeaderValue>), Refuse>,
) {
    match (method, got) {
        // Neither needs a sign-in, so the answer says nothing of the cookie that came with the call.
        (Method::StartSignIn, _) | (Method::FinishSignIn, Err(_)) => {}
        (Method::FinishSignIn, Ok((_, cookies))) => {
            if let Some(new) = cookies.iter().find_map(new_sign_in) {
                known.accepted(new);
            }
        }
        (Method::SignOut, Ok(_)) => {
            if let Some(c) = sign_in {
                known.ended(c);
            }
        }
        (_, Ok(_)) => {
            if let Some(c) = sign_in {
                known.accepted(c);
            }
        }
        (_, Err(e)) => {
            if let Some(c) = sign_in
                && e.page_reason() == Some(name_of(Reason::REASON_SIGNED_OUT))
            {
                known.ended(c);
            }
        }
    }
}

/// The value of the sign-in's cookie in a `Set-Cookie`, unless it takes the cookie away.
fn new_sign_in(set_cookie: &HeaderValue) -> Option<&str> {
    let (pair, _) = set_cookie.to_str().ok()?.split_once(';')?;
    pair.strip_prefix(COOKIES[0])?
        .strip_prefix('=')
        .filter(|v| !v.is_empty())
}

/// Every reason of the contract. A value that is added there is added here, which a test holds.
const REASONS: [Reason; 12] = [
    Reason::REASON_SIGNED_OUT,
    Reason::REASON_SIGN_IN_AGAIN,
    Reason::REASON_NOT_ALLOWED,
    Reason::REASON_GONE,
    Reason::REASON_OUTDATED,
    Reason::REASON_SELF,
    Reason::REASON_INVALID,
    Reason::REASON_REFRESH,
    Reason::REASON_SIGN_IN_FAILED,
    Reason::REASON_BUSY,
    Reason::REASON_UNAVAILABLE,
    Reason::REASON_FAILED,
];

fn name_of(r: Reason) -> &'static str {
    buffa::Enumeration::proto_name(&r)
}

/// A refusal of `console`, with its reason when it is one of the contract. Any other word, such as one of the guard of a socket, stays
/// inside, and the page gets the reason of the status.
fn refused(e: &ConnectError) -> Refuse {
    let r = Refuse::rpc(e.code);
    match refusal_reason(e).and_then(|w| REASONS.into_iter().map(name_of).find(|n| *n == w)) {
        Some(reason) => r.with_page_reason(reason),
        None => r,
    }
}

/// The reason of a refusal that names none: one that `entry` made, or a fault on the way to `console`.
pub(crate) fn reason_of(status: u16) -> &'static str {
    name_of(match status {
        400 => Reason::REASON_INVALID,
        429 => Reason::REASON_BUSY,
        503 | 504 => Reason::REASON_UNAVAILABLE,
        _ => Reason::REASON_FAILED,
    })
}

/// The methods of a page.
pub(crate) const PAGE_METHODS: [HttpMethod; 2] = [HttpMethod::GET, HttpMethod::HEAD];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sluis_kit::refusal;

    use super::*;
    use crate::known::Counted;
    use connectrpc::error::ErrorCode;
    use sluis_store::ratebound::Rate;

    const PROTO: &str = include_str!("../../../proto/sluis/console/v2alpha1/console.proto");

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.append(*n, HeaderValue::from_bytes(v.as_bytes()).unwrap());
        }
        h
    }

    /// Every method of the contract has a path, on the prefix of its own service, and nothing else has one.
    #[test]
    fn the_methods_are_those_of_the_contract() {
        let mut want = BTreeSet::new();
        let mut service = "";
        for l in PROTO.lines() {
            if let Some(s) = l.strip_prefix("service ") {
                service = s.trim_end_matches(" {");
            }
            if let Some(m) = l.trim().strip_prefix("rpc ") {
                want.insert(format!(
                    "/api/sluis.console.v2alpha1.{service}/{}",
                    m.split('(').next().unwrap()
                ));
            }
        }
        let have: BTreeSet<String> = Method::ALL
            .iter()
            .map(|(p, m, _)| format!("{p}{m}"))
            .collect();
        assert_eq!(have, want);
        for path in &have {
            assert!(Method::of(path).is_some() && is_api(path), "{path}");
        }
        for path in [
            "/api",
            "/api/",
            "/api/sluis.console.v2alpha1.PeopleService/",
            "/api/sluis.console.v2alpha1.PeopleService/StartSignIn",
            "/api/sluis.console.v2alpha1.PeopleService/listPeople",
            "/api/sluis.console.v2alpha1.PeopleService/ListPeople/",
            "/api/sluis.persons.v2alpha1.PersonsService/Hold",
        ] {
            assert!(Method::of(path).is_none() && is_api(path), "{path}");
        }
        assert!(!is_api("/apis") && !is_api("/") && !is_api("/people"));
    }

    #[test]
    fn the_lists_are_the_fields_of_the_contract() {
        for (_, method, list) in Method::ALL {
            let want: BTreeSet<&str> = list.iter().copied().collect();
            assert_eq!(
                routes::fields_of(PROTO, &format!("{method}Request")),
                want.iter().map(|s| (*s).to_owned()).collect(),
                "{method}"
            );
        }
    }

    #[test]
    fn a_request_is_read_by_the_closed_list_of_its_method() {
        use pb::__buffa::oneof::prepare_end_request::Target;
        let Ok(Request::PrepareEnd(q)) = request(
            Method::PrepareEnd,
            br#"{"person":"workforce/x","signIn":2,"list":"a.b"}"#,
        ) else {
            panic!("not an end");
        };
        assert_eq!((q.person.as_str(), q.list.as_str()), ("workforce/x", "a.b"));
        assert!(matches!(q.target, Some(Target::SignIn(2))));
        let bad = |m, body: &str| request(m, body.as_bytes()).unwrap_err();
        assert_eq!(bad(Method::WhoAmI, r#"{"person":"a"}"#), Bad::Unknown);
        assert_eq!(
            bad(Method::PrepareEnd, r#"{"all":true,"all":false}"#),
            Bad::Duplicate
        );
        assert_eq!(
            bad(Method::PrepareEnd, r#"{"all":true,"agent":1}"#),
            Bad::Syntax,
            "two targets"
        );
        assert_eq!(bad(Method::PrepareEnd, r#"{"agent":-1}"#), Bad::Syntax);
        assert_eq!(
            bad(Method::ConfirmEnd, r#"{"person":"a","all":true}"#),
            Bad::Unknown
        );
        assert_eq!(bad(Method::ListPeople, "[]"), Bad::Syntax);
        assert_eq!(bad(Method::ListPeople, ""), Bad::Syntax);
    }

    #[test]
    fn the_version_is_the_one_of_the_contract() {
        assert!(PROTO.contains(&format!(
            "The header `Sluis-Console-Api: {VERSION}` is on every call"
        )));
    }

    #[test]
    fn every_reason_of_the_contract_passes_and_no_other_word() {
        let mut want = BTreeSet::new();
        let body = PROTO
            .split("enum Reason {")
            .nth(1)
            .unwrap()
            .split("\n}")
            .next()
            .unwrap();
        for l in body.lines() {
            if let Some((name, _)) = l.trim().split_once(" = ")
                && name != "REASON_UNSPECIFIED"
            {
                want.insert(name);
            }
        }
        let have: BTreeSet<&str> = REASONS.into_iter().map(name_of).collect();
        assert_eq!(have, want);
        for name in want {
            let r = refused(&refusal(ErrorCode::PermissionDenied, name, "a.field"));
            assert_eq!((r.status, r.page_reason()), (403, Some(name)));
        }
        for word in [
            "",
            "call_graph",
            "REASON_UNSPECIFIED",
            "REASON_OTHER",
            "\"}",
        ] {
            let r = refused(&refusal(ErrorCode::PermissionDenied, word, "a.field"));
            assert_eq!((r.status, r.page_reason()), (403, None), "{word}");
        }
    }

    #[test]
    fn another_site_and_another_version_are_refused_here_too() {
        let v = ("sluis-console-api", "1");
        assert!(admit(&headers(&[v])).is_ok());
        assert!(admit(&headers(&[v, ("sec-fetch-site", "same-origin")])).is_ok());
        for site in ["cross-site", "same-site", "none", ""] {
            let r = admit(&headers(&[v, ("sec-fetch-site", site)])).unwrap_err();
            assert_eq!(
                (r.status, r.page_reason()),
                (403, Some("REASON_NOT_ALLOWED")),
                "{site}"
            );
        }
        let two = headers(&[
            v,
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "cross-site"),
        ]);
        assert_eq!(admit(&two).unwrap_err().status, 403);
        for bad in [
            &[][..],
            &[("sluis-console-api", "2")],
            &[("sluis-console-api", "")],
            &[v, v],
        ] {
            let r = admit(&headers(bad)).unwrap_err();
            assert_eq!(
                (r.status, r.page_reason()),
                (400, Some("REASON_REFRESH")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn only_the_cookies_of_the_console_are_passed_on() {
        let h = headers(&[
            (
                "cookie",
                "a=1; __Host-sluis_console=ab.c; __Host-sluis_session=secret",
            ),
            ("cookie", "x=\u{e9}; __Host-sluis_console_signin=s.v"),
            ("origin", "https://console.example.org"),
            ("sluis-console-api", "1"),
            ("authorization", "Bearer x"),
            ("x-forwarded-for", "192.0.2.1"),
        ]);
        let passed_as_map = |h: &HeaderMap| -> HeaderMap {
            let mut m = HeaderMap::new();
            for (n, v) in passed(h).headers {
                m.append(n, v);
            }
            m
        };
        let out = passed_as_map(&h);
        assert_eq!(
            out.get(COOKIE).unwrap(),
            "__Host-sluis_console=ab.c; __Host-sluis_console_signin=s.v"
        );
        assert_eq!(out.get(ORIGIN).unwrap(), "https://console.example.org");
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(passed(&h).sign_in.as_deref(), Some("ab.c"));
        let none = passed(&headers(&[("cookie", "a=1")]));
        assert!(none.headers.is_empty() && none.sign_in.is_none());
        // A repeat goes on as a repeat, so that `console` sees it and takes the cookie away.
        let two = passed_as_map(&headers(&[
            (
                "cookie",
                "__Host-sluis_console=a.b; __Host-sluis_console=a.c",
            ),
            ("origin", "https://a.example"),
            ("origin", "https://b.example"),
        ]));
        assert_eq!(two.get_all(ORIGIN).iter().count(), 2);
        assert_eq!(
            two.get(COOKIE).unwrap(),
            "__Host-sluis_console=a.b; __Host-sluis_console=a.c"
        );
        // What cannot be a cookie of sluis goes on as an empty one: there is one, and it is no good. No call is refused for it here.
        let (long, longest) = ("a".repeat(4097), "a".repeat(4096));
        let empty = "__Host-sluis_console=";
        for (cookie, want, sign_in) in [
            (format!("{empty}{long}"), empty.to_owned(), None),
            (format!("{empty}a b"), empty.to_owned(), None),
            (format!("{empty}\u{e9}"), empty.to_owned(), None),
            (empty.to_owned(), empty.to_owned(), None),
            (
                format!("{empty}a; ").repeat(5),
                format!("{empty}a; {empty}a"),
                None,
            ),
            (
                format!("{empty}{longest}"),
                format!("{empty}{longest}"),
                Some(longest.as_str()),
            ),
        ] {
            let got = passed(&headers(&[("cookie", &cookie)]));
            assert_eq!(got.headers.len(), 1);
            assert_eq!(got.headers[0].1, want.as_str());
            assert_eq!(got.sign_in.as_deref(), sign_in);
        }
    }

    /// Only an answer that needed the sign-in, and the cookie of a new one, make a sign-in known.
    #[test]
    fn a_sign_in_is_known_when_session_has_accepted_it() {
        let rate = Rate::per_minute(1000);
        let is = |k: &Known, c: &str| k.count(c, rate, 0) == Counted::Admitted;
        let ok = |cookies: &[&'static str]| {
            Ok((
                Vec::new(),
                cookies
                    .iter()
                    .map(|c| HeaderValue::from_static(c))
                    .collect(),
            ))
        };
        let refused =
            |r: Reason| Err(Refuse::rpc(ErrorCode::Unauthenticated).with_page_reason(name_of(r)));
        let k = Known::new();
        // None of these says that the cookie of the call is good.
        learn(&k, Method::StartSignIn, Some("c"), &ok(&[]));
        learn(&k, Method::FinishSignIn, Some("c"), &ok(&[]));
        learn(&k, Method::SignOut, Some("c"), &ok(&[]));
        learn(&k, Method::WhoAmI, None, &ok(&[]));
        learn(
            &k,
            Method::ListPeople,
            Some("c"),
            &refused(Reason::REASON_NOT_ALLOWED),
        );
        assert!(!is(&k, "c"));
        learn(&k, Method::ListPeople, Some("c"), &ok(&[]));
        assert!(is(&k, "c"));
        // A refusal of the call is none of the sign-in, but the one that says so.
        learn(
            &k,
            Method::ListPeople,
            Some("c"),
            &refused(Reason::REASON_NOT_ALLOWED),
        );
        assert!(is(&k, "c"));
        learn(
            &k,
            Method::ListPeople,
            Some("c"),
            &refused(Reason::REASON_SIGNED_OUT),
        );
        assert!(!is(&k, "c"));
        learn(&k, Method::WhoAmI, Some("c"), &ok(&[]));
        learn(
            &k,
            Method::SignOut,
            Some("c"),
            &refused(Reason::REASON_UNAVAILABLE),
        );
        assert!(is(&k, "c"));
        learn(&k, Method::SignOut, Some("c"), &ok(&[]));
        assert!(!is(&k, "c"));
        let new = [
            "__Host-sluis_console=n; Path=/",
            "__Host-sluis_console_signin=; Path=/",
        ];
        learn(
            &k,
            Method::FinishSignIn,
            Some("old"),
            &refused(Reason::REASON_SIGN_IN_FAILED),
        );
        assert!(!is(&k, "old") && !is(&k, "n"));
        learn(&k, Method::FinishSignIn, None, &ok(&new));
        assert!(is(&k, "n") && !is(&k, ""));
    }
}
