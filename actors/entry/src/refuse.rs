//! Uniform refusals at the edge (contracts.md "Uniform refusals at the edge").
//!
//! Every refusal that `entry` makes, and every error an actor behind it returns, becomes one fixed
//! body per HTTP status. Nothing from inside reaches it: not the reason, not the field path, not a
//! message. The reason goes to the audit record. The correlation id is in the
//! `Atoom-Correlation-Id` header of the response.
//!
//! The route decides the form of the body ([`Form::of`]), and nothing else does: the OAuth endpoints
//! answer as RFC 6749 section 5.2 says, and every other route with RFC 9457 problem details, whose
//! `type` is an address of the page docs/reference/problems.md.

use connectrpc::error::ErrorCode;

/// What every problem `type` begins with; the word of the problem follows. The address of a word never changes its meaning.
const PROBLEMS: &str = "https://sluis.id/problems/";

/// One kind of problem: everything that is fixed for its status.
struct Problem {
    status: u16,
    /// The last part of the `type`, and the heading of the page.
    word: &'static str,
    title: &'static str,
    /// The Connect code of a refusal that `entry` itself makes on a route of a Connect service.
    code: &'static str,
}

const fn problem(
    status: u16,
    word: &'static str,
    title: &'static str,
    code: &'static str,
) -> Problem {
    Problem {
        status,
        word,
        title,
        code,
    }
}

/// The answer to a status that has no row in [`TABLE`].
const SERVER_ERROR: Problem = problem(500, "server-error", "Server error", "internal");

/// Every status that a refusal can have, once.
const TABLE: [Problem; 13] = [
    problem(
        400,
        "invalid-request",
        "Invalid request",
        "invalid_argument",
    ),
    problem(401, "unauthenticated", "Not authorised", "unauthenticated"),
    problem(403, "forbidden", "Not authorised", "permission_denied"),
    problem(404, "not-found", "Not found", "not_found"),
    problem(
        405,
        "method-not-allowed",
        "Method not allowed",
        "unimplemented",
    ),
    problem(409, "conflict", "Conflict", "aborted"),
    problem(413, "too-large", "Request too large", "invalid_argument"),
    problem(
        415,
        "unsupported-media-type",
        "Unsupported media type",
        "invalid_argument",
    ),
    problem(
        429,
        "rate-limited",
        "Too many requests",
        "resource_exhausted",
    ),
    SERVER_ERROR,
    problem(501, "not-implemented", "Not implemented", "unimplemented"),
    problem(503, "unavailable", "Unavailable", "unavailable"),
    problem(
        504,
        "deadline-exceeded",
        "Deadline exceeded",
        "deadline_exceeded",
    ),
];

fn row(status: u16) -> &'static Problem {
    TABLE
        .iter()
        .find(|p| p.status == status)
        .unwrap_or(&SERVER_ERROR)
}

/// The form of the refusals of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    /// `error` and `error_description` (RFC 6749 section 5.2, which RFC 7009 section 2.2.1 and RFC 8628 section 3.2 take over).
    OAuth,
    /// Problem details (RFC 9457).
    Problem,
    /// Problem details with `code`, the Connect code, for the clients of a Connect service.
    Connect,
    /// As [`Form::Connect`], and with `reason`, a word of the contract of the console, for its pages. No other route tells a reason.
    Console,
}

impl Form {
    /// The form of a route, by the name the audit record has for it. A path that is no route has the name "".
    pub(crate) fn of(route: &str) -> Self {
        match route {
            "token" | "device_authorization" | "revoke" => Self::OAuth,
            "kv" | "search" | "sessions_api" | "persons_api" => Self::Connect,
            crate::console::API_ROUTE => Self::Console,
            _ => Self::Problem,
        }
    }

    pub(crate) const fn content_type(self) -> &'static str {
        match self {
            Self::OAuth => "application/json",
            Self::Problem | Self::Connect | Self::Console => "application/problem+json",
        }
    }
}

/// A refusal: the HTTP status, the reason for the audit record, and the methods to offer on a 405.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refuse {
    pub status: u16,
    /// From a closed list of this crate (a field path or a code, never a value).
    pub reason: &'static str,
    /// The `Allow` header of a 405.
    pub allow: Option<&'static str>,
    /// The Connect code of an error that an actor returned: two codes can have one status.
    code: Option<&'static str>,
    /// A `grant_type` this boundary does not serve, which has an `error` of its own (RFC 6749 section 5.2).
    unsupported_grant: bool,
    /// The reason that a page of the console gets ([`Form::Console`]): a name of the contract's enumeration.
    page: Option<&'static str>,
}

impl Refuse {
    pub(crate) const fn new(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            allow: None,
            code: None,
            unsupported_grant: false,
            page: None,
        }
    }

    /// The same refusal with a reason for a page of the console.
    pub(crate) const fn with_page_reason(self, reason: &'static str) -> Self {
        Self {
            page: Some(reason),
            ..self
        }
    }

    #[cfg(test)]
    pub(crate) const fn page_reason(&self) -> Option<&'static str> {
        self.page
    }

    pub(crate) const fn unsupported_grant() -> Self {
        Self {
            unsupported_grant: true,
            ..Self::new(400, "grant_type")
        }
    }

    pub(crate) const fn method(allow: &'static str) -> Self {
        Self {
            allow: Some(allow),
            ..Self::new(405, "method")
        }
    }

    /// An error returned by an actor behind `entry`, by the table of contracts.md "Connect codes".
    pub(crate) fn rpc(code: ErrorCode) -> Self {
        let (status, reason) = match code {
            ErrorCode::InvalidArgument => (400, "rpc_invalid_argument"),
            ErrorCode::FailedPrecondition => (400, "rpc_failed_precondition"),
            ErrorCode::Unauthenticated => (401, "rpc_unauthenticated"),
            ErrorCode::PermissionDenied => (403, "rpc_permission_denied"),
            ErrorCode::NotFound => (404, "rpc_not_found"),
            ErrorCode::AlreadyExists => (409, "rpc_already_exists"),
            ErrorCode::Aborted => (409, "rpc_aborted"),
            ErrorCode::ResourceExhausted => (429, "rpc_resource_exhausted"),
            ErrorCode::Unimplemented => (501, "rpc_unimplemented"),
            ErrorCode::Unavailable => (503, "rpc_unavailable"),
            ErrorCode::DeadlineExceeded => (504, "rpc_deadline_exceeded"),
            // Any other code is a fault of sluis, and the answer does not say which.
            _ => return Self::new(500, "rpc_internal"),
        };
        Self {
            code: Some(code.as_str()),
            ..Self::new(status, reason)
        }
    }
}

/// The fixed body of a refusal in the form of its route. It is made of the words of this file and of nothing else.
pub(crate) fn body(r: &Refuse, form: Form) -> String {
    let p = row(r.status);
    match form {
        Form::OAuth => {
            let (error, description) = oauth(r);
            format!(r#"{{"error":"{error}","error_description":"{description}"}}"#)
        }
        Form::Problem => problem_details(p, ""),
        Form::Connect => {
            let code = r.code.unwrap_or(p.code);
            problem_details(p, &format!(r#""code":"{code}","#))
        }
        Form::Console => {
            let code = r.code.unwrap_or(p.code);
            let reason = r.page.unwrap_or(crate::console::reason_of(p.status));
            problem_details(p, &format!(r#""code":"{code}","reason":"{reason}","#))
        }
    }
}

fn problem_details(p: &Problem, first: &str) -> String {
    let Problem {
        status,
        word,
        title,
        ..
    } = p;
    format!(r#"{{{first}"status":{status},"title":"{title}","type":"{PROBLEMS}{word}"}}"#)
}

/// `error` and `error_description` of a refusal at an OAuth endpoint. RFC 6749 section 5.2 has no code for a server that
/// cannot answer now, so the two of the authorization endpoint (section 4.1.2.1) are used.
fn oauth(r: &Refuse) -> (&'static str, &'static str) {
    if r.unsupported_grant {
        return ("unsupported_grant_type", "unsupported grant type");
    }
    match r.status {
        400 | 405 | 413 | 415 => ("invalid_request", "invalid request"),
        401 => ("invalid_client", "not authorised"),
        403 => ("access_denied", "not authorised"),
        429 | 503 | 504 => ("temporarily_unavailable", "try again later"),
        _ => ("server_error", "server error"),
    }
}

/// The status a body is sent with: one with a row of its own, or 500.
pub(crate) fn status_of(status: u16) -> u16 {
    row(status).status
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::*;

    fn parsed(r: &Refuse, form: Form) -> Value {
        serde_json::from_str(&body(r, form)).unwrap()
    }

    /// Every status has one body, which names an address of the site. `error` is OAuth's and is not in it.
    #[test]
    fn a_problem_has_its_type_title_and_status_and_nothing_else() {
        for p in &TABLE {
            assert_eq!(
                parsed(&Refuse::new(p.status, "any"), Form::Problem),
                json!({
                    "status": p.status,
                    "title": p.title,
                    "type": format!("https://sluis.id/problems/{}", p.word),
                })
            );
            assert_eq!(status_of(p.status), p.status);
        }
        let words: BTreeSet<_> = TABLE.iter().map(|p| p.word).collect();
        let statuses: BTreeSet<_> = TABLE.iter().map(|p| p.status).collect();
        assert_eq!((words.len(), statuses.len()), (TABLE.len(), TABLE.len()));
        assert_eq!(status_of(418), 500);
        let unknown = Refuse::new(418, "any");
        assert_eq!(
            body(&unknown, Form::Problem),
            body(&Refuse::new(500, "any"), Form::Problem)
        );
    }

    /// The page explains every `type` that is sent, with its status, and no other: a heading for each, and a row of the table.
    /// The addresses redirect to the headings (site/astro.config.mjs, checked by site/scripts/check-built.sh).
    ///
    /// verifies: REQ-SEC-052
    #[test]
    fn the_page_has_a_heading_and_a_row_for_every_type_and_no_other() {
        let page = include_str!("../../../docs/reference/problems.md");
        let headings: Vec<_> = page
            .lines()
            .filter_map(|l| l.strip_prefix("### "))
            .collect();
        let words: Vec<_> = TABLE.iter().map(|p| p.word).collect();
        assert_eq!(headings, words, "the headings of the page");
        let rows: Vec<_> = page
            .lines()
            .filter(|l| l.starts_with("| [`"))
            .map(|l| l.split(" | ").take(2).collect::<Vec<_>>().join(" | "))
            .collect();
        let want: Vec<_> = TABLE
            .iter()
            .map(|p| format!("| [`{PROBLEMS}{0}`](#{0}) | {1}", p.word, p.status))
            .collect();
        assert_eq!(rows, want, "the rows of the table");
    }

    #[test]
    fn an_oauth_refusal_has_the_two_members_of_the_standard() {
        for (status, error) in [
            (400, "invalid_request"),
            (401, "invalid_client"),
            (403, "access_denied"),
            (404, "server_error"),
            (405, "invalid_request"),
            (409, "server_error"),
            (413, "invalid_request"),
            (415, "invalid_request"),
            (429, "temporarily_unavailable"),
            (500, "server_error"),
            (501, "server_error"),
            (503, "temporarily_unavailable"),
            (504, "temporarily_unavailable"),
        ] {
            let v = parsed(&Refuse::new(status, "any"), Form::OAuth);
            assert_eq!(v["error"], error, "{status}");
            assert!(v["error_description"].is_string(), "{status}");
            assert_eq!(v.as_object().unwrap().len(), 2, "{status}");
        }
        let v = parsed(&Refuse::unsupported_grant(), Form::OAuth);
        assert_eq!(v["error"], "unsupported_grant_type");
        assert_eq!(v.as_object().unwrap().len(), 2);
    }

    /// `entry`'s own refusal has the code of its status; an actor's error has the code the actor gave.
    #[test]
    fn a_connect_refusal_names_a_code_for_every_status() {
        for p in &TABLE {
            let v = parsed(&Refuse::new(p.status, "any"), Form::Connect);
            assert_eq!(v["code"], p.code, "{}", p.status);
            assert_eq!(v.as_object().unwrap().len(), 4, "{}", p.status);
        }
        for (code, status, word) in [
            (ErrorCode::InvalidArgument, 400, "invalid_argument"),
            (ErrorCode::FailedPrecondition, 400, "failed_precondition"),
            (ErrorCode::Unauthenticated, 401, "unauthenticated"),
            (ErrorCode::PermissionDenied, 403, "permission_denied"),
            (ErrorCode::NotFound, 404, "not_found"),
            (ErrorCode::AlreadyExists, 409, "already_exists"),
            (ErrorCode::Aborted, 409, "aborted"),
            (ErrorCode::ResourceExhausted, 429, "resource_exhausted"),
            (ErrorCode::Unimplemented, 501, "unimplemented"),
            (ErrorCode::Unavailable, 503, "unavailable"),
            (ErrorCode::DeadlineExceeded, 504, "deadline_exceeded"),
            (ErrorCode::Internal, 500, "internal"),
            (ErrorCode::DataLoss, 500, "internal"),
        ] {
            let v = parsed(&Refuse::rpc(code), Form::Connect);
            assert_eq!((&v["code"], &v["status"]), (&json!(word), &json!(status)));
        }
    }

    /// A page of the console always gets a reason, and no other route tells one, whatever the refusal holds.
    #[test]
    fn only_the_console_is_told_a_reason() {
        for (status, reason) in [
            (400, "REASON_INVALID"),
            (404, "REASON_FAILED"),
            (405, "REASON_FAILED"),
            (413, "REASON_FAILED"),
            (415, "REASON_FAILED"),
            (429, "REASON_BUSY"),
            (500, "REASON_FAILED"),
            (501, "REASON_FAILED"),
            (503, "REASON_UNAVAILABLE"),
            (504, "REASON_UNAVAILABLE"),
        ] {
            let v = parsed(&Refuse::new(status, "any"), Form::Console);
            assert_eq!(v["reason"], reason, "{status}");
            assert_eq!(v["code"], row(status).code, "{status}");
            assert_eq!(v.as_object().unwrap().len(), 5, "{status}");
        }
        let told = Refuse::rpc(ErrorCode::FailedPrecondition).with_page_reason("REASON_SELF");
        let v = parsed(&told, Form::Console);
        assert_eq!(
            (&v["reason"], &v["code"]),
            (&json!("REASON_SELF"), &json!("failed_precondition"))
        );
        for form in [Form::OAuth, Form::Problem, Form::Connect] {
            assert!(!body(&told, form).contains("REASON"), "{form:?}");
        }
        assert_eq!(Form::of("console_api"), Form::Console);
        for route in [
            "",
            "health",
            "console_page",
            "kv",
            "search",
            "sessions_api",
            "persons_api",
            "token",
            "authorize",
        ] {
            assert_ne!(Form::of(route), Form::Console, "{route}");
        }
    }

    #[test]
    fn the_codes_map_as_contracts_md_says() {
        let table = [
            (ErrorCode::InvalidArgument, 400),
            (ErrorCode::Unauthenticated, 401),
            (ErrorCode::PermissionDenied, 403),
            (ErrorCode::NotFound, 404),
            (ErrorCode::AlreadyExists, 409),
            (ErrorCode::Aborted, 409),
            (ErrorCode::FailedPrecondition, 400),
            (ErrorCode::ResourceExhausted, 429),
            (ErrorCode::DeadlineExceeded, 504),
            (ErrorCode::Unimplemented, 501),
            (ErrorCode::Unavailable, 503),
            (ErrorCode::Internal, 500),
            (ErrorCode::DataLoss, 500),
        ];
        for (c, s) in table {
            assert_eq!(Refuse::rpc(c).status, s, "{c:?}");
        }
    }
}
