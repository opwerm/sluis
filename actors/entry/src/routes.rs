//! The closed parameter lists of the routes, one per contract message (contracts.md "Surfaces":
//! "validates each request against closed parameter lists generated from these contracts and from
//! the standards"). A test reads the `.proto` files and fails when a list and its message differ,
//! so a field added to a contract cannot be forgotten here.
//!
//! The routes themselves are the table of [`Route`] below: every path `entry` serves, with its methods, the name the audit
//! record has for it, and the door it is behind.

use http::Method;

use crate::{console, kv, search, sessions};

/// Who may reach a route besides the people and programs at home. A row cannot be written without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Door {
    /// Served to the internet too.
    Outside,
    /// Served at home only.
    HomeOnly,
}

/// The socket a request came in on. Each admits one peer and reads the client's address from one header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Socket {
    /// `<boundary>.sock` and the sockets of the other fronts: the forwarder's, which serves every row.
    Forwarder,
    /// `<boundary>-outside.sock`: the edge connector's, which serves the rows of [`Door::Outside`] alone.
    Outside,
}

impl Socket {
    /// The registry name of the one peer the socket admits, which is the caller of its audit records.
    pub(crate) const fn caller(self) -> &'static str {
        match self {
            Self::Forwarder => "harness-forwarder",
            Self::Outside => "edge-connector",
        }
    }
}

/// The paths of a row.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Pattern {
    /// This path and no other.
    Exact(&'static str),
    /// Every path that begins with this.
    Prefix(&'static str),
    /// A well-known name of the discovery document, alone or with an issuer's path after it ([`discovery_suffix`]).
    Discovery,
    /// `/credentials/<target>` ([`target_of`]).
    Credentials,
    /// The console's API ([`console::is_api`]).
    ConsoleApi,
    /// Every path that no row above it took.
    Any,
}

impl Pattern {
    fn matches(self, path: &str) -> bool {
        match self {
            Self::Exact(p) => path == p,
            Self::Prefix(p) => path.starts_with(p),
            Self::Discovery => discovery_suffix(path).is_some(),
            Self::Credentials => target_of(path).is_some(),
            Self::ConsoleApi => console::is_api(path),
            Self::Any => true,
        }
    }
}

/// One row of the route table.
#[derive(Debug)]
pub(crate) struct Row {
    /// The front that serves it; `None` is every front.
    pub front: Option<Front>,
    pub path: Pattern,
    /// The methods it serves, and the `Allow` header of the 405 that every other gets.
    pub methods: &'static [Method],
    pub allow: &'static str,
    /// The route as the audit record names it: `entry.<name>` of docs/architecture/audit-actions.yaml.
    pub name: &'static str,
    pub door: Door,
}

/// Makes [`Route`], the list of its variants and the row of each from one list, so that a route without a row, and a row
/// without a door, do not compile. A path is matched against the rows in the order they are written.
macro_rules! routes {
    ($($route:ident: $front:expr, $path:expr, [$($method:ident),+] $allow:literal, route: $name:expr, $door:ident;)+) => {
        /// A route of `entry`. `handler::route` matches on it without a wildcard, so a new row needs its code too.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Route { $($route),+ }

        impl Route {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$route),+];

            pub(crate) const fn row(self) -> &'static Row {
                match self {
                    $(Self::$route => const {
                        &Row {
                            front: $front,
                            path: $path,
                            methods: &[$(Method::$method),+],
                            allow: $allow,
                            name: $name,
                            door: Door::$door,
                        }
                    }),+
                }
            }
        }
    };
}

const IDENTITY: Option<Front> = Some(Front::Identity);
const AUDIT: Option<Front> = Some(Front::Audit);
const CONSOLE: Option<Front> = Some(Front::Console);

use Pattern::{Any, ConsoleApi, Credentials, Discovery, Exact, Prefix};

routes! {
    // The liveness probe of every front.
    Health: None, Exact("/healthz"), [GET, HEAD] "GET, HEAD", route: "health", HomeOnly;
    Authorize: IDENTITY, Exact("/authorize"), [GET, POST] "GET, POST", route: "authorize", Outside;
    Callback: IDENTITY, Exact("/callback"), [GET] "GET", route: "callback", Outside;
    // The two routes that add a passkey are served at home only. A passkey belongs to the name of the site, so a person who
    // is away cannot add one. Opening these two to one person for a short time would be built in `Route::find`.
    PasskeysAdd: IDENTITY, Exact("/passkeys/add"), [GET] "GET", route: "passkeys_add", HomeOnly;
    PasskeysRegister: IDENTITY, Exact("/passkeys/register"), [POST] "POST", route: "passkeys_register", HomeOnly;
    // A sign-in with a passkey that exists, a step of `/authorize`.
    PasskeysSignin: IDENTITY, Exact("/passkeys/signin"), [POST] "POST", route: "passkeys_signin", Outside;
    Token: IDENTITY, Exact("/token"), [POST] "POST", route: "token", Outside;
    Device: IDENTITY, Exact("/device"), [GET, POST] "GET, POST", route: "device", Outside;
    DeviceDecision: IDENTITY, Exact("/device/decision"), [POST] "POST", route: "device_decision", Outside;
    AgentConsent: IDENTITY, Exact("/login/agent-consent"), [POST] "POST", route: "agent_consent", Outside;
    Signout: IDENTITY, Exact("/signout"), [GET, POST] "GET, POST", route: "signout", Outside;
    Sessions: IDENTITY, Exact("/sessions"), [GET, POST] "GET, POST", route: "sessions", Outside;
    EndSession: IDENTITY, Exact("/end_session"), [GET, POST] "GET, POST", route: "end_session", Outside;
    DeviceAuthorization: IDENTITY, Exact("/device_authorization"), [POST] "POST", route: "device_authorization", Outside;
    Userinfo: IDENTITY, Exact("/userinfo"), [GET, POST] "GET, POST", route: "userinfo", Outside;
    Revoke: IDENTITY, Exact("/revoke"), [POST] "POST", route: "revoke", Outside;
    Discovery: IDENTITY, Discovery, [GET, HEAD] "GET, HEAD", route: "discovery", Outside;
    Jwks: IDENTITY, Exact("/jwks"), [GET, HEAD] "GET, HEAD", route: "jwks", Outside;
    // What answers with a secret value or changes another person's rights stays at home.
    Credentials: IDENTITY, Credentials, [GET] "GET", route: "credentials", HomeOnly;
    Kv: IDENTITY, Prefix(kv::PREFIX), [POST] "POST", route: "kv", HomeOnly;
    SessionsApi: IDENTITY, Prefix(sessions::SESSIONS), [POST] "POST", route: "sessions_api", HomeOnly;
    PersonsApi: IDENTITY, Prefix(sessions::PERSONS), [POST] "POST", route: "persons_api", HomeOnly;
    // The audit front and the console's host.
    Search: AUDIT, Exact(search::PATH), [POST] "POST", route: "search", HomeOnly;
    ConsoleApi: CONSOLE, ConsoleApi, [POST] "POST", route: console::API_ROUTE, HomeOnly;
    ConsolePage: CONSOLE, Any, [GET, HEAD] "GET, HEAD", route: console::PAGE_ROUTE, HomeOnly;
}

impl Route {
    /// The route of `path` on `front` as `socket` serves it: the first row that takes the path. `None` is a path that this
    /// socket does not serve, which is answered alike whether another socket serves it or none does.
    pub(crate) fn find(socket: Socket, front: Front, path: &str) -> Option<Self> {
        let route = Self::ALL.iter().copied().find(|r| {
            let row = r.row();
            row.front.is_none_or(|f| f == front) && row.path.matches(path)
        })?;
        match (socket, route.row().door) {
            (Socket::Forwarder, _) | (Socket::Outside, Door::Outside) => Some(route),
            (Socket::Outside, Door::HomeOnly) => None,
        }
    }
}

/// The two well-known names of the discovery document: OpenID Connect Discovery 1.0 section 4 and RFC 8414 section 3. The
/// document is the same at both (it is the OpenID Provider Metadata, which carries the Authorization Server Metadata's
/// members that sluis serves).
const DISCOVERY_NAMES: [&str; 2] = [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
];

/// What follows a well-known name in `path`: `Some("")` for the name itself, `Some("/rest")` for the name with a path
/// inserted after it (RFC 8414 section 3.1: the name goes between the host and the issuer's path), `None` for any other
/// path. Whether the inserted path is the issuer's is decided against the issuer, which only the store knows.
pub(crate) fn discovery_suffix(path: &str) -> Option<&str> {
    DISCOVERY_NAMES.iter().find_map(|name| {
        path.strip_prefix(name)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// The name of the target in the path of a request for a storage key, `/credentials/<target>`, when it has the shape of one: 1 to 63
/// characters of a-z, 0-9 and -, and no - at the start (the id of an `InstallationMinterTarget`). Any other path is no route.
pub(crate) fn target_of(path: &str) -> Option<&str> {
    path.strip_prefix("/credentials/").filter(|t| {
        (1..=63).contains(&t.len())
            && !t.starts_with('-')
            && t.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

/// Which set of routes an instance serves (0028 "The audit front": the same executable, with the
/// route table of the audit contracts and an instance name of its own).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Front {
    /// The identity front: sign-in, token, exchange, discovery and the key set.
    Identity,
    /// The audit front: the reader's Search.
    Audit,
    /// The front of the console's host: the files of its pages, and its API under `/api/` (ADR 0027, ADR 0111).
    Console,
}

/// `grant_type` of RFC 8693 section 2.1.
pub(crate) const GRANT_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// `grant_type` of RFC 8628 section 3.4.
pub(crate) const GRANT_DEVICE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// `AuthorizeRequest`: RFC 6749 section 4.1.1, RFC 7636 section 4.3, OpenID Connect Core 3.1.2.1.
pub(crate) const AUTHORIZE: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "prompt",
    "max_age",
    "acr_values",
    // Defined by OpenID Connect Core sections 6 and 7.2.1 and not served: `session` answers each with its error
    // (3.1.2.6), once it knows the client and the redirect_uri, so the answer can go to the client.
    "request",
    "request_uri",
    "registration",
    // A hint about who the person is (OpenID Connect Core 3.1.2.1): `session` holds the sign-in to its subject.
    "id_token_hint",
    // The one parameter that may repeat (RFC 8707 section 2): `session` answers several with `invalid_target`.
    "resource",
];

/// The names that `/authorize` refuses. Every other name that is not on [`AUTHORIZE`] is ignored and counted, as RFC 6749
/// section 3.1 asks ("The authorization server MUST ignore unrecognized request parameters"): `display`, `ui_locales`,
/// `claims_locales`, `login_hint` and `claims` (`claims_parameter_supported` is false in discovery) among them. A name
/// is refused here when it narrows or binds what is issued, so that ignoring it would hand the client something other
/// than what it asked for and it might not notice. The names of the IANA OAuth Parameters registry (read 2026-11-07)
/// that are used in an authorization request and are of this kind:
///
/// - `audience` (what Keycloak and Auth0 call it) sets the audience of a token (REQ-ISO-029). `resource` (RFC 8707) does
///   too and is on [`AUTHORIZE`]: `session` serves it for a declared resource and refuses every other;
/// - `authorization_details` (RFC 9396) asks for fine-grained permissions in the token;
/// - `dpop_jkt` (RFC 9449 section 10) binds the code, and so the token, to a key: ignoring it gives a bearer token.
///
/// The rest of the registry is a hint (`display`, `login_hint`, ...), a request for something `session` answers itself
/// (`request`, `request_uri`, `registration`, `acr_values`, `max_age`), a claim of a request object, or belongs to a
/// protocol sluis does not speak (OpenID for Verifiable Presentations, OpenID Federation); the OpenID Foundation's
/// OIDCC modules send none of the three names above, nor `resource`. `vtr` (RFC 8485) is a request for an assurance level like
/// `acr_values`, and the ID token shows whether it was met. POST and GET share this list.
pub(crate) const AUTHORIZE_REFUSED: &[&str] = &["audience", "authorization_details", "dpop_jkt"];

/// The names `/callback` recognises: the fields of `CallbackRequest` without `cookie` and `session_cookie`,
/// which are headers, and `error_uri` (RFC 6749 section 4.1.2.1), which no contract field carries. They keep
/// their checks (a repeat is refused). `/callback` is the route where the upstream answers sluis
/// as a client, and a client MUST ignore any other response parameter (RFC 6749 section 4.1.2):
/// `session_state` of Keycloak, and what Entra and Google add, are dropped. Every other route is
/// a request to sluis and keeps its closed list.
pub(crate) const CALLBACK: &[&str] = &[
    "code",
    "state",
    "error",
    "error_description",
    "error_uri",
    "iss",
];

/// `TokenRequest` for `authorization_code`: RFC 6749 section 4.1.3 and RFC 7636 section 4.5.
/// `authorization` is a header.
pub(crate) const TOKEN_CODE: &[&str] = &[
    "grant_type",
    "code",
    "redirect_uri",
    "code_verifier",
    "client_id",
    "client_secret",
    "client_assertion_type",
    "client_assertion",
    "resource",
];

/// `TokenRequest` for `refresh_token`: RFC 6749 section 6.
pub(crate) const TOKEN_REFRESH: &[&str] = &[
    "grant_type",
    "refresh_token",
    "scope",
    "client_id",
    "client_secret",
    "client_assertion_type",
    "client_assertion",
    "resource",
];

/// `TokenRequest` for the `device_code` grant: RFC 8628 section 3.4 and `client_secret` of RFC 6749 section 2.3.1.
pub(crate) const TOKEN_DEVICE: &[&str] = &[
    "grant_type",
    "device_code",
    "client_id",
    "client_secret",
    "client_assertion_type",
    "client_assertion",
];

/// `DeviceAuthorizationRequest`: RFC 8628 section 3.1 and `client_secret` of RFC 6749 section 2.3.1. `authorization` and
/// `user_agent` are headers, and `address` is the one that the forwarder wrote ([`crate::limit::forwarded_ip`]): a parameter
/// of one of these names is refused as unknown, so a device cannot say where it is.
pub(crate) const DEVICE_AUTHORIZATION: &[&str] = &[
    "client_id",
    "scope",
    "client_secret",
    "client_assertion_type",
    "client_assertion",
    "resource",
];

/// `DevicePageRequest` without `session_cookie`, which is a header: the approval page takes nothing from its link, so a user
/// code never travels in one.
pub(crate) const DEVICE_PAGE: &[&str] = &[];

/// `DeviceLookupRequest` without the two cookies: the code a person typed and the token of the page's form.
pub(crate) const DEVICE_LOOKUP: &[&str] = &["user_code", "csrf"];

/// `DeviceDecisionRequest` without the two cookies. The user code is not a parameter: session takes the one the page showed.
pub(crate) const DEVICE_DECISION: &[&str] = &["decision", "csrf"];

/// `AgentConsentDecisionRequest` without the two cookies: the answer of the consent page. `s0` to `s15` are its
/// checkboxes, each the name of one scope, and together they are the field `chosen`.
pub(crate) const AGENT_CONSENT: &[&str] = &[
    "decision", "csrf", "pending", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
    "s10", "s11", "s12", "s13", "s14", "s15",
];

/// The names of the checkboxes of [`AGENT_CONSENT`].
pub(crate) fn agent_consent_boxes() -> &'static [&'static str] {
    &AGENT_CONSENT[3..]
}

/// `SignOutPageRequest` without `session_cookie`, which is a header: the page takes nothing from its link.
pub(crate) const SIGNOUT_PAGE: &[&str] = &[];

/// `SignOutRequest` without the two cookies: the token of the page's form and the button pressed on a page that a client
/// started. Whose session ends is what the cookies say.
pub(crate) const SIGNOUT: &[&str] = &["csrf", "decision"];

/// `SessionsPageRequest` without `session_cookie`, which is a header: the page takes nothing from its link, so no name of a
/// session ever travels in one.
pub(crate) const SESSIONS_PAGE: &[&str] = &[];

/// `SessionsEndRequest` without the two cookies: the token of the page's form, the sealed list of the page and the button
/// pressed. Whose sign-ins end is what the cookies say.
pub(crate) const SESSIONS_END: &[&str] = &["csrf", "entries", "end"];

/// `EndSessionRequest` without `session_cookie`, which is a header, and `cross_site`, which the edge reads from the request:
/// the parameters of OpenID Connect RP-Initiated Logout 1.0 section 2. Every other name is ignored, as at `/authorize`: a
/// browser brings the request, and a person who is sent here to sign out should not end at an error for a name that sluis
/// does not know. `logout_hint` and `ui_locales` are among them: sluis signs out the session of the browser, whoever the
/// hint names, and its pages are in one language.
pub(crate) const END_SESSION: &[&str] = &[
    "id_token_hint",
    "client_id",
    "post_logout_redirect_uri",
    "state",
];

/// The field of the form of sluis's own page that sends a post from another site on from sluis's origin. It says that the
/// request has been sent on once, so a browser that does not send `Sec-Fetch-Site` does not get that page again.
pub(crate) const END_SESSION_CONTINUED: &str = "continue";

/// `TokenExchangeRequest`: RFC 8693 section 2.1, and `client_secret` of RFC 6749 section 2.3.1.
/// `authorization` is a header.
pub(crate) const TOKEN_EXCHANGE: &[&str] = &[
    "grant_type",
    "subject_token",
    "subject_token_type",
    "audience",
    "resource",
    "scope",
    "requested_token_type",
    "client_id",
    "actor_token",
    "actor_token_type",
    "client_secret",
    "client_assertion_type",
    "client_assertion",
];

/// `UserInfoRequest`: the UserInfo endpoint takes no parameter. The access token is the bearer token of the `Authorization`
/// header (RFC 6750 section 2.1), the only field of the contract and a header; it is never in the query (section 2.3 allows it
/// and says it SHOULD NOT be used, because a URL ends up in logs), and the route takes no body (section 2.2).
pub(crate) const USERINFO: &[&str] = &[];

/// `RevokeRequest`: RFC 7009 section 2.1 and `client_secret` of RFC 6749 section 2.3.1. `authorization` is a header.
pub(crate) const REVOKE: &[&str] = &[
    "token",
    "token_type_hint",
    "client_id",
    "client_secret",
    "client_assertion_type",
    "client_assertion",
];

/// `PasskeyAddRequest` has no field: the client whose admission a registration is decided on is the one `SignInMethods` names
/// (owner decision 10 of 2026-11-08), so the route takes nothing from the request, and `client_id`, like any name, is refused as
/// unknown. The route is a GET: the person is sent to the upstream again.
pub(crate) const PASSKEYS_ADD: &[&str] = &[];

/// `PasskeyRegisterRequest` without `cookie`, which is a header: the browser's answer to the registration page. The route reads
/// no `Authorization` and no other credential (REQ-REG-051).
pub(crate) const PASSKEYS_REGISTER: &[&str] = &["response"];

/// `PasskeySignInRequest` without `cookie`, `signin_cookie` and `session_cookie`, which are headers: the browser's answer to the
/// sign-in page.
pub(crate) const PASSKEYS_SIGNIN: &[&str] = &["response"];

/// The longest `response` of `/passkeys/register` and `/passkeys/signin`, in bytes after decoding: the answer of a registration
/// page is the JSON of a credential, and the attestation statement of a TPM or a security key carries a certificate chain, which
/// can pass the [`crate::params`] bound of one value. It is `session`'s `maxPasskeyResponse` (a test reads that file), and it fits the form
/// bound of 32 KiB with room for the percent-encoding of the JSON's punctuation. Every other value keeps its bound.
pub(crate) const PASSKEY_RESPONSE_MAX: usize = 24 * 1024;

/// `SearchRequest` of the reader (0028 "The audit front"): the body of the call, by the proto names.
pub(crate) const SEARCH: &[&str] = &[
    "tenants",
    "project",
    "q",
    "action",
    "status_code",
    "status_id",
    "actor_uid",
    "trace_id",
    "record_id",
    "from_ms",
    "to_ms",
    "page_size",
    "page_token",
];

/// The requests of `KvService` (ADR 0081), by the proto names; `Authorization` and `Idempotency-Key` are headers.
pub(crate) const KV_GET: &[&str] = &["store", "path", "version"];
pub(crate) const KV_PUT: &[&str] = &["store", "path", "data", "cas", "request_id"];
pub(crate) const KV_LIST: &[&str] = &["store", "folder", "page_size", "page_token"];
pub(crate) const KV_DELETE: &[&str] = &["store", "path", "versions", "if_match"];
pub(crate) const KV_UNDELETE: &[&str] = &["store", "path", "versions", "if_match"];
pub(crate) const KV_DESTROY: &[&str] = &["store", "path", "versions", "secret", "if_match"];
pub(crate) const KV_GET_METADATA: &[&str] = &["store", "path"];
pub(crate) const KV_PUT_METADATA: &[&str] = &[
    "store",
    "path",
    "max_versions",
    "cas_required",
    "delete_version_after",
    "custom_metadata",
    "if_match",
];
/// `CustomMetadata`, the one message inside a request.
pub(crate) const KV_CUSTOM_METADATA: &[&str] = &["pairs"];
pub(crate) const KV_REWRAP: &[&str] = &["store", "page_size", "page_token"];

/// The requests of `SessionsService` (ADR 0098, ADR 0108), by the proto names; `Authorization` is a header.
pub(crate) const SESSIONS_API_LIST: &[&str] = &["person"];
pub(crate) const SESSIONS_API_END: &[&str] = &["person", "all", "session", "list", "agent"];
pub(crate) const SESSIONS_API_LIST_LOGOUTS: &[&str] = &["person"];

/// The requests of `PersonsService` (ADR 0099, ADR 0106, ADR 0115), by the proto names; `Authorization` is a header.
pub(crate) const PERSONS_API_HOLD: &[&str] = &["person", "reason"];
pub(crate) const PERSONS_API_RELEASE: &[&str] = &["person"];
pub(crate) const PERSONS_API_LIST_HOLDS: &[&str] = &[];
pub(crate) const PERSONS_API_LIST_PASSKEYS: &[&str] = &["person"];
pub(crate) const PERSONS_API_REMOVE_PASSKEY: &[&str] = &["person", "passkey"];
pub(crate) const PERSONS_API_REWRAP: &[&str] = &["page_size", "page_token"];

/// The requests of the console's `OperatorService` and `PeopleService` (ADR 0111), by the proto names; the cookies are headers.
pub(crate) const CONSOLE_NONE: &[&str] = &[];
pub(crate) const CONSOLE_START_SIGN_IN: &[&str] = &["again"];
pub(crate) const CONSOLE_FINISH_SIGN_IN: &[&str] = &["code", "state", "iss"];
pub(crate) const CONSOLE_PERSON: &[&str] = &["person"];
pub(crate) const CONSOLE_PREPARE_END: &[&str] = &["person", "all", "sign_in", "agent", "list"];
pub(crate) const CONSOLE_PREPARE_HOLD: &[&str] = &["person", "reason"];
pub(crate) const CONSOLE_PREPARE_REMOVE_PASSKEY: &[&str] = &["person", "passkey"];
pub(crate) const CONSOLE_CONFIRM: &[&str] = &["person", "handle"];

#[cfg(test)]
pub(crate) use tests::fields as fields_of;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const SESSION: &str = include_str!("../../../proto/sluis/session/v2alpha1/session.proto");
    const EXCHANGE: &str = include_str!("../../../proto/sluis/exchange/v2alpha1/exchange.proto");
    const READER: &str = include_str!("../../../proto/sluis/reader/v2alpha1/reader.proto");
    const KV: &str = include_str!("../../../proto/sluis/kv/v2alpha1/kv.proto");
    const SESSIONS: &str = include_str!("../../../proto/sluis/sessions/v2alpha1/sessions.proto");
    const PERSONS: &str = include_str!("../../../proto/sluis/persons/v2alpha1/persons.proto");

    /// The field names of `message <name> { ... }`: the identifier before ` = <number>;`.
    pub(crate) fn fields(proto: &str, name: &str) -> BTreeSet<String> {
        let start = proto
            .find(&format!("message {name} {{"))
            .unwrap_or_else(|| panic!("no message {name}"));
        let body = &proto[start..];
        // A message with no field is closed on its own line.
        if body.lines().next().is_some_and(|l| l.ends_with("{}")) {
            return BTreeSet::new();
        }
        let body = &body[..body.find("\n}").expect("an unclosed message")];
        body.lines()
            .filter_map(|l| {
                let l = l.split("//").next()?.trim();
                let (decl, _) = l.split_once(" = ")?;
                decl.split_whitespace().last().map(str::to_owned)
            })
            .collect()
    }

    /// The names of the table are the `entry.*` actions of the audit catalogue, both ways: `connection` (a refused peer)
    /// and `unrouted` (a path that is no route) are the two that no row has.
    #[test]
    fn the_route_table_and_the_audit_actions_name_the_same_routes() {
        const ACTIONS: &str = include_str!("../../../docs/architecture/audit-actions.yaml");
        let listed: BTreeSet<&str> = ACTIONS
            .split("name: entry.")
            .skip(1)
            .map(|s| {
                let end = s.find(|c: char| !(c.is_ascii_lowercase() || c == '_'));
                &s[..end.unwrap_or(s.len())]
            })
            .collect();
        let mut table: BTreeSet<&str> = Route::ALL.iter().map(|r| r.row().name).collect();
        assert_eq!(table.len(), Route::ALL.len(), "a name is on two rows");
        table.extend(["connection", "unrouted"]);
        assert_eq!(table, listed);
    }

    /// The doors, written out once more: a route that goes to the internet is a change of this list too.
    #[test]
    fn the_routes_behind_the_outside_door_are_these() {
        let outside: Vec<&str> = Route::ALL
            .iter()
            .filter(|r| r.row().door == Door::Outside)
            .map(|r| r.row().name)
            .collect();
        assert_eq!(
            outside,
            [
                "authorize",
                "callback",
                "passkeys_signin",
                "token",
                "device",
                "device_decision",
                "agent_consent",
                "signout",
                "sessions",
                "end_session",
                "device_authorization",
                "userinfo",
                "revoke",
                "discovery",
                "jwks",
            ]
        );
    }

    #[test]
    fn allow_names_the_methods_of_the_row() {
        for r in Route::ALL {
            let methods: Vec<&str> = r.row().methods.iter().map(http::Method::as_str).collect();
            assert_eq!(r.row().allow, methods.join(", "), "{r:?}");
        }
    }

    fn set(list: &[&str], extra: &[&str]) -> BTreeSet<String> {
        list.iter().chain(extra).map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_lists_are_the_fields_of_the_contracts() {
        // `passkey_marker` and `session_cookie` are cookies: a parameter of such a name is ignored and counted like any other.
        // `outside` is what entry says of the socket, and no parameter.
        assert_eq!(
            fields(SESSION, "AuthorizeRequest"),
            set(AUTHORIZE, &["passkey_marker", "session_cookie", "outside"])
        );
        // `cookie`, `session_cookie` and `authorization` are headers; every other field is a parameter.
        // `error_uri` is recognised and dropped: no contract field carries it.
        assert_eq!(
            &fields(SESSION, "CallbackRequest") | &set(&["error_uri"], &[]),
            set(CALLBACK, &["cookie", "session_cookie", "outside"])
        );
        let token = [TOKEN_CODE, TOKEN_REFRESH, TOKEN_DEVICE].concat();
        assert_eq!(
            fields(SESSION, "TokenRequest"),
            set(&token, &["authorization", "outside"])
        );
        // The address and the user-agent of a device are what the forwarder and the header say, never a parameter.
        assert_eq!(
            fields(SESSION, "DeviceAuthorizationRequest"),
            set(
                DEVICE_AUTHORIZATION,
                &["authorization", "address", "user_agent"]
            )
        );
        assert_eq!(
            fields(SESSION, "DevicePageRequest"),
            set(DEVICE_PAGE, &["session_cookie"])
        );
        assert_eq!(
            fields(SESSION, "DeviceLookupRequest"),
            set(DEVICE_LOOKUP, &["form_cookie", "session_cookie"])
        );
        assert_eq!(
            fields(SESSION, "DeviceDecisionRequest"),
            set(DEVICE_DECISION, &["form_cookie", "session_cookie"])
        );
        // The checkboxes are one repeated field; the other three names are fields of their own.
        assert_eq!(
            fields(SESSION, "AgentConsentDecisionRequest"),
            set(
                &AGENT_CONSENT[..3],
                &["chosen", "form_cookie", "session_cookie"]
            )
        );
        let boxes: Vec<String> = (0..16).map(|i| format!("s{i}")).collect();
        assert_eq!(agent_consent_boxes(), boxes);
        assert_eq!(
            fields(SESSION, "SignOutPageRequest"),
            set(SIGNOUT_PAGE, &["session_cookie"])
        );
        assert_eq!(
            fields(SESSION, "SignOutRequest"),
            set(SIGNOUT, &["form_cookie", "session_cookie"])
        );
        assert_eq!(
            fields(SESSION, "SessionsPageRequest"),
            set(SESSIONS_PAGE, &["session_cookie"])
        );
        assert_eq!(
            fields(SESSION, "SessionsEndRequest"),
            set(SESSIONS_END, &["form_cookie", "session_cookie"])
        );
        assert_eq!(
            fields(SESSION, "EndSessionRequest"),
            set(END_SESSION, &["session_cookie", "cross_site"])
        );
        assert_eq!(
            fields(EXCHANGE, "TokenExchangeRequest"),
            set(TOKEN_EXCHANGE, &["authorization"])
        );
        assert_eq!(
            fields(SESSION, "UserInfoRequest"),
            set(USERINFO, &["authorization"])
        );
        assert_eq!(
            fields(SESSION, "RevokeRequest"),
            set(REVOKE, &["authorization"])
        );
        assert_eq!(fields(SESSION, "PasskeyAddRequest"), set(PASSKEYS_ADD, &[]));
        assert_eq!(
            fields(SESSION, "PasskeyRegisterRequest"),
            set(PASSKEYS_REGISTER, &["cookie"])
        );
        assert_eq!(
            fields(SESSION, "PasskeySignInRequest"),
            set(
                PASSKEYS_SIGNIN,
                &["cookie", "signin_cookie", "session_cookie", "outside"]
            )
        );
        assert_eq!(fields(READER, "SearchRequest"), set(SEARCH, &[]));
        for (name, list) in [
            ("GetRequest", KV_GET),
            ("PutRequest", KV_PUT),
            ("ListRequest", KV_LIST),
            ("DeleteRequest", KV_DELETE),
            ("UndeleteRequest", KV_UNDELETE),
            ("DestroyRequest", KV_DESTROY),
            ("GetMetadataRequest", KV_GET_METADATA),
            ("PutMetadataRequest", KV_PUT_METADATA),
            ("CustomMetadata", KV_CUSTOM_METADATA),
            ("RewrapRequest", KV_REWRAP),
        ] {
            assert_eq!(fields(KV, name), set(list, &[]), "{name}");
        }
        for (name, list) in [
            ("ListRequest", SESSIONS_API_LIST),
            ("EndRequest", SESSIONS_API_END),
            ("ListLogoutsRequest", SESSIONS_API_LIST_LOGOUTS),
        ] {
            assert_eq!(fields(SESSIONS, name), set(list, &[]), "{name}");
        }
        for (name, list) in [
            ("HoldRequest", PERSONS_API_HOLD),
            ("ReleaseRequest", PERSONS_API_RELEASE),
            ("ListHoldsRequest", PERSONS_API_LIST_HOLDS),
            ("ListPasskeysRequest", PERSONS_API_LIST_PASSKEYS),
            ("RemovePasskeyRequest", PERSONS_API_REMOVE_PASSKEY),
            ("RewrapRequest", PERSONS_API_REWRAP),
        ] {
            assert_eq!(fields(PERSONS, name), set(list, &[]), "{name}");
        }
    }

    /// The bound of the answer is the bound `session` applies to it: a value entry lets through is not refused for its size by
    /// `session`, and one it refuses is not one `session` would take.
    #[test]
    fn the_bound_of_the_registration_answer_is_the_one_session_applies() {
        const PASSKEY: &str = include_str!("../../session/internal/sessiond/passkey.go");
        let line = PASSKEY
            .lines()
            .find(|l| l.trim_start().starts_with("maxPasskeyResponse"))
            .expect("session's bound");
        let kib: usize = line
            .split('=')
            .nth(1)
            .and_then(|r| r.split("//").next())
            .and_then(|r| r.split('*').next())
            .and_then(|n| n.trim().parse().ok())
            .expect("a number of KiB");
        assert_eq!(PASSKEY_RESPONSE_MAX, kib * 1024);
        const { assert!(PASSKEY_RESPONSE_MAX < crate::params::FORM_MAX) };
    }

    #[test]
    fn a_refused_name_is_not_a_field_of_the_authorize_contract() {
        for n in AUTHORIZE_REFUSED {
            assert!(!AUTHORIZE.contains(n), "{n} is read and refused");
        }
    }

    #[test]
    fn the_field_reader_reads_a_message() {
        let f = fields(SESSION, "CallbackRequest");
        assert!(
            f.contains("cookie") && f.contains("iss") && f.len() == 8,
            "{f:?}"
        );
    }
}
