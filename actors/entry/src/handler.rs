//! The routes. Each handler parses against the closed list of its contract, calls the actor that
//! owns the step through the generated client, and turns the typed answer into HTTP. It decides
//! nothing about sign-in, tokens or sessions.

use std::time::Duration;

use bytes::Bytes;
use connectrpc::client::CallOptions;
use http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HeaderName,
    HeaderValue, LOCATION, PRAGMA, RETRY_AFTER, SET_COOKIE, USER_AGENT, WWW_AUTHENTICATE,
};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Incoming};
use sluis_kit::{Client, correlation, dial};
use sluis_proto::sluis::console::v2alpha1::{OperatorServiceClient, PeopleServiceClient};
use sluis_proto::sluis::exchange::v2alpha1::{
    ExchangeServiceClient, KeyRequest, TokenExchangeRequest,
};
use sluis_proto::sluis::kv::v2alpha1::KvServiceClient;
use sluis_proto::sluis::persons::v2alpha1::PersonsServiceClient;
use sluis_proto::sluis::reader::v2alpha1::ReaderServiceClient;
use sluis_proto::sluis::session::v2alpha1::{
    AgentConsentDecisionRequest, AuthorizeRequest, CallbackRequest, DeviceAuthorizationRequest,
    DeviceDecisionRequest, DeviceLookupRequest, DevicePageRequest, EndSessionRequest,
    PasskeyAddRequest, PasskeyRegisterRequest, PasskeySignInRequest, RevokeRequest,
    SessionServiceClient, SessionsEndRequest, SessionsPageRequest, SignOutPageRequest,
    SignOutRequest, TokenRequest, UserInfoRequest,
};
use sluis_proto::sluis::sessions::v2alpha1::SessionsServiceClient;
use sluis_proto::sluis::r#type::v2alpha1::HttpReply;

use crate::Sockets;
use crate::audit::{Auditor, Request};
use crate::bundle::{Bundle, File};
use crate::console;
use crate::discovery::Source;
use crate::kv;
use crate::limit::{
    Class, Limit, Limiter, Sources, client_of, client_of_assertion, counting, forwarded_ip,
    take_edge_address,
};
use crate::params::{Bad, FORM_MAX, Params, QUERY_MAX};
use crate::refusals::{Refusal, Refusals};
use crate::refuse::{self, Form, Refuse};
use crate::routes::{self, Front, Route, Socket, discovery_suffix, target_of};
use crate::search;
use crate::sessions;

/// The route name of the liveness probe. An answered probe writes no audit record (S-3); a refused one is audited as
/// `entry.health`, which the audit catalogue of an installation lists.
const HEALTH_ROUTE: &str = "health";

/// The whole request, from the first byte read to the last written.
const REQUEST: Duration = Duration::from_secs(30);
/// The deadline of a call to session or exchange: a little less, so the actor answers first.
const CALL: Duration = Duration::from_secs(25);
/// The largest `HttpReply` body entry will relay.
const REPLY_MAX: usize = 1 << 20;
/// The name of the sign-in cookie whose value goes to session in `CallbackRequest.cookie`.
/// `CallbackRequest` says "the sluis sign-in cookie" and no record names it: session sets it
/// through `Set-Cookie` of its reply, so session must use this name (a `__Host-` cookie).
const SIGNIN_COOKIE: &str = "__Host-sluis_signin";
/// The name of the cookie that holds the sealed ceremony of a passkey, from the registration page or the sign-in page to its
/// answer. `session` sets it (`CeremonyCookie`, SameSite=Strict); `/passkeys/register` and `/passkeys/signin` hand it to session,
/// the second together with the sign-in cookie, whose pending sign-in the ceremony is for. `/callback` does not read it.
const CEREMONY_COOKIE: &str = "__Host-sluis_ceremony";
/// The name of the marker that a passkey was registered or used in this browser (`PasskeyCookie` of `session`). `/authorize` hands
/// its value to session in `AuthorizeRequest.passkey_marker`.
const PASSKEY_COOKIE: &str = "__Host-sluis_passkey";
/// The name of the cookie that holds the browser's sessions, sealed (`SessionCookie` of `session`, ADR 0059). `/authorize`,
/// `/callback` and `/passkeys/signin` hand its value to session in `session_cookie`. A browser with a value that cannot be read has
/// no session and signs in, so on the three routes it is no value and never a refusal.
const SESSION_COOKIE: &str = "__Host-sluis_session";
/// The name of the cookie that holds the sealed binding of a form of sluis (`FormCookie` of `session`, SameSite=Strict), which
/// the posts of the pages of sluis hand to session.
const FORM_COOKIE: &str = "__Host-sluis_form";
/// The longest `Authorization` or cookie value.
const HEADER_VALUE_MAX: usize = 4096;
/// The header of the request id of a change (contracts.md "Idempotency").
const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// The longest request id of `kv` (kv.proto, `PutRequest.request_id`).
const IDEMPOTENCY_KEY_MAX: usize = 64;
/// How much of the `User-Agent` of a device is handed to session (`maxUserAgent` of `session`, which cuts it again).
const USER_AGENT_MAX: usize = 256;

/// Headers of an `HttpReply` that `entry` relays (`type.proto`); any other is a refused reply.
const RELAYED: [HeaderName; 7] = [
    LOCATION,
    SET_COOKIE,
    CONTENT_TYPE,
    CACHE_CONTROL,
    PRAGMA,
    WWW_AUTHENTICATE,
    RETRY_AFTER,
];

pub(crate) type Reply = Response<Full<Bytes>>;

/// What [`State::outside_door`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutsideDoor {
    Open,
    NotDeclared,
    NotForDevelopment,
}

pub(crate) struct State {
    front: Front,
    session: SessionServiceClient<sluis_kit::Transport>,
    exchange: ExchangeServiceClient<sluis_kit::Transport>,
    kv: KvServiceClient<sluis_kit::Transport>,
    /// The operator's services of `session`, on the same socket as its sign-in service.
    operator: sessions::Clients,
    reader: ReaderServiceClient<sluis_kit::Transport>,
    console: console::Clients,
    /// The files of the console's pages: on the console front, and on no other.
    bundle: Option<Bundle>,
    docs: Source,
    limiter: Limiter,
    /// The count per source of the edge connector's socket.
    sources: Sources,
    refusals: Refusals,
    audit: Auditor,
}

impl State {
    /// Whether the `Boundary` gets a socket for the edge connector (ADR 0061): it declares `edge: cloudflare`, and it is for
    /// development, the one environment that the socket serves for now (REQ-DEPLOY-047).
    pub(crate) async fn outside_door(&self) -> Result<OutsideDoor, Refuse> {
        let (edge, environment) = self.docs.edge().await?;
        Ok(match (edge.as_str(), environment.as_str()) {
            ("cloudflare", "development") => OutsideDoor::Open,
            ("cloudflare", _) => OutsideDoor::NotForDevelopment,
            _ => OutsideDoor::NotDeclared,
        })
    }

    /// A connection from a uid that the socket does not admit was dropped: audit the refusal.
    pub(crate) async fn refuse_peer(&self, peer: &str) {
        self.audit
            .request(Request {
                caller: peer,
                route: "connection",
                method: &Method::CONNECT,
                status: 403,
                reason: "peer",
                grant: "",
                ignored: None,
                more: None,
                correlation: &crate::ids::new_correlation_id(),
            })
            .await;
    }

    /// Ends the window of the refusals that share a record, and writes that record for each kind that has one. It took `window`.
    pub(crate) async fn end_refusals(&self, window: Duration) {
        for (r, n) in self.refusals.end() {
            self.audit
                .request(Request {
                    caller: r.socket.caller(),
                    route: r.route,
                    method: &r.method,
                    status: r.status,
                    reason: r.reason,
                    grant: "",
                    ignored: None,
                    more: Some((n, window)),
                    // The record is of many requests, so its id is its own.
                    correlation: &crate::ids::new_correlation_id(),
                })
                .await;
        }
    }

    pub(crate) fn new(front: Front, s: &Sockets, bundle: Option<Bundle>, audit: Auditor) -> Self {
        let session: Client = dial(&s.session);
        let exchange: Client = dial(&s.exchange);
        let kv: Client = dial(&s.kv);
        let reader: Client = dial(&s.reader);
        let console: Client = dial(&s.console);
        Self {
            front,
            session: SessionServiceClient::new(session.transport(), session.config()),
            operator: sessions::Clients {
                sessions: SessionsServiceClient::new(session.transport(), session.config()),
                persons: PersonsServiceClient::new(session.transport(), session.config()),
            },
            exchange: ExchangeServiceClient::new(exchange.transport(), exchange.config()),
            kv: KvServiceClient::new(kv.transport(), kv.config()),
            reader: ReaderServiceClient::new(reader.transport(), reader.config()),
            console: console::Clients {
                operator: OperatorServiceClient::new(console.transport(), console.config()),
                people: PeopleServiceClient::new(console.transport(), console.config()),
            },
            bundle,
            docs: Source::new(&s.store),
            limiter: Limiter::new(s),
            sources: Sources::default(),
            refusals: Refusals::default(),
            audit,
        }
    }
}

/// What a handler learned that the audit record carries.
#[derive(Default)]
struct Trace {
    route: &'static str,
    grant: &'static str,
    /// How many parameters `/authorize` read and ignored: a number, never a name.
    ignored: Option<usize>,
    /// A limit has counted the request and admitted it. Only the console front says so: there the refusals of the others share records.
    counted: bool,
}

/// An answer, relayed or made here.
enum Done {
    Relay(HttpReply),
    Json {
        body: Bytes,
        /// `Cache-Control` of a public document.
        public: bool,
    },
    /// An answer of `console` as JSON, with the cookies that it sets.
    Console {
        body: Bytes,
        cookies: Vec<HeaderValue>,
    },
    /// A file of the console's pages.
    File(File),
}

/// Handles one request of `socket`: the correlation id, the route, the audit record, the security headers.
pub(crate) async fn handle(
    state: &State,
    socket: Socket,
    mut req: http::Request<Incoming>,
) -> Reply {
    // Before anything reads an address: on the outside socket it is the edge's word and nobody else's. There a request is
    // refused before its route is looked for when it has no such address, when its source has sent too much, or when its
    // source has too many requests open. The place of a request is held until this function ends.
    let mut _open = None;
    let early = match socket {
        Socket::Forwarder => None,
        Socket::Outside if !take_edge_address(req.headers_mut()) => {
            Some(Refuse::new(400, "edge_address"))
        }
        Socket::Outside if !state.sources.admit(req.headers()) => {
            Some(Refuse::new(429, "rate_outside_address"))
        }
        Socket::Outside => {
            _open = state.sources.open(req.headers());
            _open
                .is_none()
                .then(|| Refuse::new(429, "open_outside_address"))
        }
    };
    // contracts.md "Every call": entry makes the id and a client cannot choose it.
    let id = crate::ids::new_correlation_id();
    let method = req.method().clone();
    correlation::scope(Some(id.clone()), async {
        let mut trace = Trace::default();
        let (outcome, admitted) = match early {
            Some(refusal) => (Err(refusal), false),
            None => {
                let (outcome, admitted) = counting(tokio::time::timeout(
                    REQUEST,
                    // On the heap: the future of the routes is large, and each wrapper around it would copy it on the stack.
                    Box::pin(route(state, socket, req, &mut trace)),
                ))
                .await;
                let outcome = outcome.unwrap_or(Err(Refuse::new(504, "request_timeout")));
                (outcome, admitted)
            }
        };
        let (reply, status, reason, relax) = match outcome.and_then(finish) {
            Ok((r, relax)) => {
                let s = r.status().as_u16();
                (r, s, "", relax)
            }
            Err(r) => (
                // The one place where the form of a refusal is chosen: by the route, whoever refused and why.
                refused(r, Form::of(trace.route)),
                refuse::status_of(r.status),
                r.reason,
                crate::headers::Relax::None,
            ),
        };
        let route = if trace.route.is_empty() {
            "unrouted"
        } else {
            trace.route
        };
        // S-3 (ADR 0030): an answered health probe is not an audit fact, or an idle installation would write
        // a record every few seconds. A health request that is refused (a wrong method, a query, a body) is
        // not a probe, and a refused connection never reaches here; both stay audited. A file of the console's pages is the same for
        // everybody and says nothing of who asked, so an answered one is no fact either: anybody could make the records of it. What
        // the page then does is a call of the API, and each of those has its record.
        let answered = matches!(route, HEALTH_ROUTE | console::PAGE_ROUTE) && status == 200;
        // Some records are shared: the first of a kind have one each, and past them they are a number in the record of the
        // window. On the console front that is a refusal that no limit has admitted. On the edge connector's socket it is what a
        // limit refused, and what no limit admitted and was refused or is a public document.
        let shared = !answered
            && match socket {
                Socket::Forwarder => state.front == Front::Console && !trace.counted,
                Socket::Outside => {
                    status == 429
                        || (!admitted && (status >= 400 || matches!(route, "discovery" | "jwks")))
                }
            };
        let own = !shared
            || state
                .refusals
                .note(Refusal::new(socket, route, status, reason, &method));
        if !answered && own {
            state
                .audit
                .request(Request {
                    // Each socket serves one peer: it is what `entry` can say of where a request came from. The address of the
                    // person behind it is personal data, and arrives only in a header that the caller writes.
                    caller: socket.caller(),
                    route,
                    method: &method,
                    status,
                    reason,
                    grant: trace.grant,
                    ignored: trace.ignored,
                    more: None,
                    correlation: &id,
                })
                .await;
        }
        crate::headers::secure(reply, &id, state.front, trace.route, &relax)
    })
    .await
}

fn refused(r: Refuse, form: Form) -> Reply {
    let status = refuse::status_of(r.status);
    let mut resp = Response::new(Full::new(Bytes::from(refuse::body(&r, form))));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(form.content_type()));
    if let Some(a) = r.allow {
        h.insert(ALLOW, HeaderValue::from_static(a));
    }
    if status == 429 {
        h.insert(http::header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    resp
}

/// Builds the HTTP answer of a finished call, and the policy it needs beyond the strict one. An actor asks for one in one of
/// two ways, and not both: `HttpReply.form_post_origin`, the web origin that a form_post page posts to (it becomes the
/// `form-action` of that page's policy, so it must be an origin and nothing else), or `HttpReply.page`, a word of the closed
/// table of [`crate::pages`] (an HTML 200 only). Anything else is a server error, never a repair.
fn finish(done: Done) -> Result<(Reply, crate::headers::Relax), Refuse> {
    match done {
        Done::Json { body, public } => {
            let mut resp = Response::new(Full::new(body));
            let h = resp.headers_mut();
            h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if public {
                // The same policy as v1 (docs/reference/sluis/endpoints.md "Hardening"): five
                // minutes, so a removed key leaves every cache that honours the header.
                h.insert(
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=300"),
                );
                // Public read-only documents: a browser verifier may fetch them (CORS, no credentials).
                h.insert(
                    http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("*"),
                );
            }
            Ok((resp, crate::headers::Relax::None))
        }
        Done::Console { body, cookies } => {
            let mut resp = Response::new(Full::new(body));
            let h = resp.headers_mut();
            h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            for c in cookies {
                h.append(SET_COOKIE, c);
            }
            Ok((resp, crate::headers::Relax::None))
        }
        Done::File(f) => {
            let mut resp = Response::new(Full::new(f.body));
            let h = resp.headers_mut();
            h.insert(CONTENT_TYPE, HeaderValue::from_static(f.content_type));
            if f.hashed {
                // The name changes with the content. Everything else is `no-store`, the page above all: it names the files.
                h.insert(
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                );
            }
            Ok((resp, crate::headers::Relax::None))
        }
        Done::Relay(r) => {
            let origin = r.form_post_origin.clone();
            if !origin.is_empty() && crate::headers::form_post_policy(&origin).is_none() {
                return Err(Refuse::new(500, "reply"));
            }
            let page = if r.page.is_empty() {
                None
            } else {
                Some(crate::pages::page_of(&r.page).ok_or(Refuse::new(500, "reply"))?)
            };
            if page.is_some() && !origin.is_empty() {
                return Err(Refuse::new(500, "reply"));
            }
            let reply = relay(r)?;
            if page.is_some() && !crate::pages::is_html_ok(&reply) {
                return Err(Refuse::new(500, "reply"));
            }
            let relax = match (page, origin.is_empty()) {
                (Some(page), _) => crate::headers::Relax::Page(page),
                (None, false) => crate::headers::Relax::FormPost(origin),
                (None, true) => crate::headers::Relax::None,
            };
            Ok((reply, relax))
        }
    }
}

/// An `HttpReply` as HTTP. A reply entry cannot relay exactly is a server error, never a repair:
/// a status outside 200 to 599, a header off the list or with an unusable value, a body over 1 MiB.
fn relay(r: HttpReply) -> Result<Reply, Refuse> {
    let bad = Refuse::new(500, "reply");
    let status = u16::try_from(r.status)
        .ok()
        .filter(|s| (200..=599).contains(s))
        .and_then(|s| StatusCode::from_u16(s).ok())
        .ok_or(bad)?;
    if r.body.len() > REPLY_MAX {
        return Err(bad);
    }
    let mut resp = Response::new(Full::new(Bytes::from(r.body)));
    *resp.status_mut() = status;
    for h in &r.headers {
        let name =
            HeaderName::from_bytes(h.name.to_ascii_lowercase().as_bytes()).map_err(|_| bad)?;
        if !RELAYED.contains(&name) {
            return Err(bad);
        }
        let value = HeaderValue::from_bytes(h.value.as_bytes()).map_err(|_| bad)?;
        if name == SET_COOKIE {
            resp.headers_mut().append(name, value);
        } else if resp.headers_mut().insert(name, value).is_some() {
            return Err(bad);
        }
    }
    Ok(resp)
}

fn bad(b: Bad) -> Refuse {
    Refuse::new(400, b.reason())
}

fn opts() -> CallOptions {
    CallOptions::default().with_timeout(CALL)
}

fn rpc(e: &connectrpc::ConnectError) -> Refuse {
    // The reason of the Refusal detail would be a value from another actor's list; the audit
    // record keeps the code only, which is enough to find the actor's own record by correlation id.
    Refuse::rpc(e.code)
}

/// The methods a route serves, and `Allow` for the 405: both are the row's.
fn method_ok(m: &Method, route: Route) -> Result<(), Refuse> {
    let row = route.row();
    if row.methods.contains(m) {
        Ok(())
    } else {
        Err(Refuse::method(row.allow))
    }
}

/// A request with a body where the route takes none.
fn no_body(body: &Incoming) -> Result<(), Refuse> {
    if body.is_end_stream() {
        Ok(())
    } else {
        Err(Refuse::new(400, "body"))
    }
}

/// The bounds of the edge connector's socket on what it passes on to an actor, before a bucket is written or an actor is
/// called. The public documents come from what `entry` holds and are not counted.
fn outside_bounds(
    state: &State,
    route: Route,
    method: &Method,
    headers: &HeaderMap,
) -> Result<(), Refuse> {
    if matches!(route, Route::Health | Route::Discovery | Route::Jwks) {
        return Ok(());
    }
    // A request of a method that the route does not serve goes nowhere, and takes nothing of what all share.
    method_ok(method, route)?;
    let direct = matches!(route, Route::Callback | Route::Revoke | Route::Userinfo);
    let class = match route {
        Route::Token => Class::Token,
        Route::Authorize | Route::Callback | Route::PasskeysSignin | Route::AgentConsent => {
            Class::SignIn
        }
        _ => Class::Other,
    };
    state
        .sources
        .admit_call(headers, class, direct)
        .map_err(|reason| Refuse::new(429, reason))
}

async fn route(
    state: &State,
    socket: Socket,
    req: http::Request<Incoming>,
    trace: &mut Trace,
) -> Result<Done, Refuse> {
    let (parts, body) = req.into_parts();
    let query = parts.uri.query().unwrap_or("");
    let path = parts.uri.path();
    // The table of routes says which paths there are and which the socket serves (`routes::Route`); what each does is here.
    let route = Route::find(socket, state.front, path).ok_or(Refuse::new(404, "route"))?;
    trace.route = route.row().name;
    if socket == Socket::Outside {
        outside_bounds(state, route, &parts.method, &parts.headers)?;
    }
    match route {
        Route::Authorize => {
            // GET with the parameters in the query, or POST with them in a form body (OpenID Connect Core section
            // 3.1.2.1: an authorization endpoint MUST support both). A POST with a query is a request with two
            // sources for its parameters, and is refused as the token endpoint refuses it.
            method_ok(&parts.method, route)?;
            // The source address is counted before a byte of the body is read (ADR 0036): a request past the bound costs
            // nothing but the refusal.
            state
                .limiter
                .address(Limit::AuthorizeAddress, &parts.headers)
                .await?;
            let raw = if parts.method == Method::POST {
                if !query.is_empty() {
                    return Err(Refuse::new(400, "unknown_parameter"));
                }
                read_form(&parts.headers, body).await?
            } else {
                no_body(&body)?;
                query.to_owned()
            };
            let limit = if parts.method == Method::POST {
                FORM_MAX
            } else {
                QUERY_MAX
            };
            // Every name is read, bounded and checked for a repeat, whether it is ignored or not. `resource` alone may
            // repeat: session refuses several with `invalid_target`, and it can tell the client by a redirect.
            let all = Params::parse_repeating(&raw, limit, "resource").map_err(bad)?;
            if routes::AUTHORIZE_REFUSED.iter().any(|n| all.has(n)) {
                return Err(Refuse::new(400, "refused_parameter"));
            }
            // The names that are not on the list are ignored, and only their number is audited.
            let (p, ignored) = all.keeping(routes::AUTHORIZE);
            trace.ignored = Some(ignored);
            // The client is counted once the request is known to be well formed; the address was counted before.
            state
                .limiter
                .client(
                    Limit::AuthorizeClient,
                    socket,
                    &client_of(&p.get("client_id"), ""),
                )
                .await?;
            let r = AuthorizeRequest {
                resource: p.all("resource"),
                outside: socket == Socket::Outside,
                response_type: p.get("response_type"),
                client_id: p.get("client_id"),
                redirect_uri: p.get("redirect_uri"),
                scope: p.get("scope"),
                state: p.get("state"),
                nonce: p.get("nonce"),
                code_challenge: p.get("code_challenge"),
                code_challenge_method: p.get("code_challenge_method"),
                response_mode: p.get("response_mode"),
                prompt: p.get("prompt"),
                max_age: p.get("max_age"),
                acr_values: p.get("acr_values"),
                request: p.get("request"),
                request_uri: p.get("request_uri"),
                registration: p.get("registration"),
                id_token_hint: p.get("id_token_hint"),
                // A hint and nothing more, so a cookie header that cannot be read is no marker, and not a refusal: /authorize
                // has served such a request always.
                passkey_marker: cookie_named(&parts.headers, PASSKEY_COOKIE).unwrap_or_default(),
                session_cookie: cookie_named(&parts.headers, SESSION_COOKIE).unwrap_or_default(),
                ..AuthorizeRequest::default()
            };
            let reply = state
                .session
                .authorize_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::Callback => {
            method_ok(&parts.method, route)?;
            no_body(&body)?;
            // The upstream answers sluis as a client: unknown response parameters are dropped,
            // unread and unlogged (RFC 6749 section 4.1.2). Only the fields below are passed on.
            let p =
                Params::parse_ignoring_unknown(query, QUERY_MAX, routes::CALLBACK).map_err(bad)?;
            let r = CallbackRequest {
                code: p.get("code"),
                state: p.get("state"),
                error: p.get("error"),
                error_description: p.get("error_description"),
                iss: p.get("iss"),
                cookie: cookie_named(&parts.headers, SIGNIN_COOKIE)?,
                session_cookie: cookie_named(&parts.headers, SESSION_COOKIE).unwrap_or_default(),
                outside: socket == Socket::Outside,
                ..CallbackRequest::default()
            };
            let reply = state
                .session
                .callback_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::PasskeysAdd => {
            // The person is sent to the upstream to authenticate again; nothing is written. The route takes no parameter: the client
            // whose admission the registration is decided on is the operator's pin in SignInMethods.
            method_ok(&parts.method, route)?;
            state
                .limiter
                .address(Limit::RecoveryAddress, &parts.headers)
                .await?;
            no_body(&body)?;
            // A page of another site can make a browser load this URL as an image or a script and start a sign-in the person did
            // not ask for. Only a navigation may come from another site; a browser says so in Fetch Metadata, which a page cannot
            // forge or leave out. A client that sends none (a command line tool) is not refused.
            if cross_site_subresource(&parts.headers) {
                return Err(Refuse::new(403, "fetch_site"));
            }
            Params::parse(query, QUERY_MAX)
                .and_then(|p| p.only(routes::PASSKEYS_ADD))
                .map_err(bad)?;
            let r = PasskeyAddRequest::default();
            let reply = state
                .session
                .passkey_add_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::PasskeysRegister => {
            method_ok(&parts.method, route)?;
            state
                .limiter
                .address(Limit::RecoveryAddress, &parts.headers)
                .await?;
            // The answer of the registration page: one form field, and the cookie that holds the ceremony. The route reads no
            // Authorization and no token: a factor is added by the person who has just signed in again, never by a bearer
            // (REQ-REG-051). The header is not read, so it cannot reach `session`.
            if !query.is_empty() {
                return Err(Refuse::new(400, "unknown_parameter"));
            }
            let raw = read_form(&parts.headers, body).await?;
            let p =
                Params::parse_with_long(&raw, FORM_MAX, "response", routes::PASSKEY_RESPONSE_MAX)
                    .and_then(|p| p.only(routes::PASSKEYS_REGISTER))
                    .map_err(bad)?;
            let r = PasskeyRegisterRequest {
                response: p.get("response"),
                cookie: cookie_named(&parts.headers, CEREMONY_COOKIE)?,
                ..PasskeyRegisterRequest::default()
            };
            let reply = state
                .session
                .passkey_register_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::PasskeysSignin => {
            method_ok(&parts.method, route)?;
            // A step of the sign-in that `/authorize` began, so it is counted with `/authorize` and not with the recovery routes,
            // whose bound is for something a person does once.
            state
                .limiter
                .address(Limit::AuthorizeAddress, &parts.headers)
                .await?;
            // Only the page's own form posts here. The ceremony cookie is SameSite=Strict, so a post from another site has none;
            // this refuses it, and one from another host of the same site, before the body is read. The page's `Origin` is `null`
            // (Referrer-Policy: no-referrer), so it is Fetch Metadata that is read; a client that sends none is not refused.
            if other_origin(&parts.headers) {
                return Err(Refuse::new(403, "fetch_site"));
            }
            if !query.is_empty() {
                return Err(Refuse::new(400, "unknown_parameter"));
            }
            let raw = read_form(&parts.headers, body).await?;
            let p =
                Params::parse_with_long(&raw, FORM_MAX, "response", routes::PASSKEY_RESPONSE_MAX)
                    .and_then(|p| p.only(routes::PASSKEYS_SIGNIN))
                    .map_err(bad)?;
            let r = PasskeySignInRequest {
                response: p.get("response"),
                cookie: cookie_named(&parts.headers, CEREMONY_COOKIE)?,
                signin_cookie: cookie_named(&parts.headers, SIGNIN_COOKIE)?,
                session_cookie: cookie_named(&parts.headers, SESSION_COOKIE).unwrap_or_default(),
                outside: socket == Socket::Outside,
                ..PasskeySignInRequest::default()
            };
            let reply = state
                .session
                .passkey_sign_in_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::Token => {
            method_ok(&parts.method, route)?;
            state
                .limiter
                .address(Limit::TokenAddress, &parts.headers)
                .await?;
            token(state, socket, &parts.headers, query, body, trace).await
        }
        Route::Device => {
            method_ok(&parts.method, route)?;
            if parts.method == Method::GET {
                device_page(state, &parts.headers, query, &body).await
            } else {
                device_lookup(state, &parts.headers, query, body).await
            }
        }
        Route::DeviceDecision => {
            method_ok(&parts.method, route)?;
            device_decision(state, &parts.headers, query, body).await
        }
        Route::AgentConsent => {
            method_ok(&parts.method, route)?;
            agent_consent(state, &parts.headers, query, body).await
        }
        Route::Signout => {
            method_ok(&parts.method, route)?;
            if parts.method == Method::GET {
                sign_out_page(state, &parts.headers, query, &body).await
            } else {
                sign_out(state, &parts.headers, query, body).await
            }
        }
        Route::Sessions => {
            method_ok(&parts.method, route)?;
            if parts.method == Method::GET {
                sessions_page(state, &parts.headers, query, &body).await
            } else {
                sessions_end(state, &parts.headers, query, body).await
            }
        }
        Route::EndSession => {
            // OpenID Connect RP-Initiated Logout 1.0 section 2: the OP MUST support both GET and POST.
            method_ok(&parts.method, route)?;
            end_session(state, &parts.method, &parts.headers, query, body).await
        }
        Route::DeviceAuthorization => {
            // RFC 8628 section 3.1: POST, the parameters in a form body.
            method_ok(&parts.method, route)?;
            // Every request that is served writes an item, so the address is counted before the body is read (REQ-AUTHN-118).
            state
                .limiter
                .address(Limit::DeviceAddress, &parts.headers)
                .await?;
            device_authorization(state, &parts.headers, query, body).await
        }
        Route::Userinfo => {
            // GET or POST (OpenID Connect Core section 5.3.1). The access token is in the Authorization header and nowhere
            // else: a query is refused, so a token in a URL never reaches a log of sluis as a parameter, and so is a body.
            method_ok(&parts.method, route)?;
            no_body(&body)?;
            Params::parse(query, QUERY_MAX)
                .and_then(|p| p.only(routes::USERINFO))
                .map_err(bad)?;
            let r = UserInfoRequest {
                authorization: authorization(&parts.headers)?,
                ..UserInfoRequest::default()
            };
            let reply = state
                .session
                .user_info_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::Revoke => {
            // RFC 7009 section 2.1: POST, the parameters in a form body and never the query (a token in a URL is logged).
            method_ok(&parts.method, route)?;
            revoke(state, &parts.headers, query, body).await
        }
        Route::Health => {
            method_ok(&parts.method, route)?;
            health(query, &body)
        }
        Route::Discovery => {
            method_ok(&parts.method, route)?;
            let which = Document::Discovery(discovery_suffix(path).unwrap_or_default());
            public_document(state, query, &body, which).await
        }
        Route::Jwks => {
            method_ok(&parts.method, route)?;
            public_document(state, query, &body, Document::KeySet).await
        }
        Route::Credentials => {
            // Where a program fetches a storage key (ADR 0107), as every AWS SDK asks a container credentials endpoint: a GET, with
            // the content of the token file as the `Authorization` header. One route for every target: which one was asked is what
            // `exchange` records, under the same correlation id.
            let target = target_of(path).ok_or(Refuse::new(404, "route"))?;
            method_ok(&parts.method, route)?;
            state
                .limiter
                .address(Limit::CredentialsAddress, &parts.headers)
                .await?;
            if !query.is_empty() {
                return Err(Refuse::new(400, "unknown_parameter"));
            }
            no_body(&body)?;
            let r = KeyRequest {
                target: target.to_owned(),
                authorization: authorization(&parts.headers)?,
                ..KeyRequest::default()
            };
            let reply = state
                .exchange
                .key_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        Route::Kv => {
            // One route for the service: which method was asked is what `kv` records, under the same correlation id.
            let method = path
                .strip_prefix(kv::PREFIX)
                .and_then(kv::Method::of)
                .ok_or(Refuse::new(404, "route"))?;
            method_ok(&parts.method, route)?;
            // Counted before a byte of the body is read and before `kv` is asked. `entry` reads nothing of the token, so the
            // address is all there is to count by, and one bucket holds every method (REQ-SEC-051).
            state
                .limiter
                .address(Limit::KvAddress, &parts.headers)
                .await?;
            kv_call(state, method, &parts.headers, query, body).await
        }
        Route::SessionsApi | Route::PersonsApi => {
            let method = sessions::method(path).ok_or(Refuse::new(404, "route"))?;
            method_ok(&parts.method, route)?;
            // Counted before a byte of the body is read, by the address alone, as for `kv` (REQ-SEC-051).
            state
                .limiter
                .address(Limit::SessionsAddress, &parts.headers)
                .await?;
            sessions_call(state, method, &parts.headers, query, body).await
        }
        Route::Search => {
            method_ok(&parts.method, route)?;
            audit_search(state, &parts.headers, query, body).await
        }
        Route::ConsoleApi => {
            let method = console::Method::of(path).ok_or(Refuse::new(404, "route"))?;
            method_ok(&parts.method, route)?;
            console::admit(&parts.headers)?;
            let passed = console::passed(&parts.headers);
            // Counted before a byte of the body is read, by the sign-in when `session` has accepted it before, and by the address
            // otherwise.
            state
                .limiter
                .console(&parts.headers, passed.sign_in.as_deref())
                .await?;
            trace.counted = true;
            console_call(state, method, &parts.headers, passed, query, body).await
        }
        Route::ConsolePage => {
            method_ok(&parts.method, route)?;
            no_body(&body)?;
            // The query is the page's own to read, as `/callback` does, and nothing here looks at it.
            let bundle = state.bundle.as_ref().ok_or(Refuse::new(500, "bundle"))?;
            let file = bundle.get(path).ok_or(Refuse::new(404, "file"))?;
            Ok(Done::File(file.clone()))
        }
    }
}

/// The liveness probe of the process, which the forwarder's health check asks for. It answers that `entry` is
/// serving and reads nothing, so it calls no other actor and a probe cannot make one audit a refusal. The
/// readiness of the actors behind `entry` (REQ-OBS-009) is not part of it.
fn health(query: &str, body: &Incoming) -> Result<Done, Refuse> {
    no_body(body)?;
    Params::parse(query, QUERY_MAX)
        .and_then(|p| p.only(&[]))
        .map_err(bad)?;
    Ok(Done::Json {
        body: Bytes::from_static(b"{\"status\":\"ok\"}"),
        public: false,
    })
}

/// The reader's `Search` as the Connect protocol's unary call with the JSON codec: the body is the closed
/// `SearchRequest`, the answer is the typed `SearchResponse` as JSON. Who may read what is the reader's, which
/// `policy` and key@ back; `entry` only parses.
async fn audit_search(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    // The call takes no query string.
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let raw = read_json(headers, body, search::BODY_MAX).await?;
    let req = search::request(&raw, routes::SEARCH).map_err(bad)?;
    let reply = state
        .reader
        .search_with_options(req, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Json {
        body: Bytes::from(search::response(&reply.into_owned())),
        public: false,
    })
}

/// The body of a call of a Connect contract with the JSON codec, at most `max` bytes. The media type is checked before a byte
/// is read, and so is a declared length.
async fn read_json(headers: &HeaderMap, body: Incoming, max: usize) -> Result<Bytes, Refuse> {
    if !is_json(headers) {
        return Err(Refuse::new(415, "content_type"));
    }
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > max) {
        return Err(Refuse::new(413, "body_size"));
    }
    Ok(Limited::new(body, max)
        .collect()
        .await
        .map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                Refuse::new(413, "body_size")
            } else {
                Refuse::new(400, "body")
            }
        })?
        .to_bytes())
}

/// A call of `KvService` (ADR 0081). The `Authorization` header goes to `kv` as it came: `entry` reads nothing of the token and
/// vouches for nothing, so a request with none, or with a bad one, is `kv`'s to refuse and to record.
async fn kv_call(
    state: &State,
    method: kv::Method,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let token = authorization(headers)?;
    let key = idempotency_key(headers)?;
    let raw = read_json(headers, body, method.body_max()).await?;
    let request = kv::request(method, &raw, key).map_err(bad)?;
    let mut options = opts();
    if !token.is_empty() {
        options = options.with_header(AUTHORIZATION, token.as_str());
    }
    let reply = kv::call(&state.kv, request, options)
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Json {
        body: Bytes::from(reply),
        public: false,
    })
}

/// A call of one of the operator's services (ADR 0098, ADR 0099). The `Authorization` header goes to `session` as it came, as a call of `kv` does.
async fn sessions_call(
    state: &State,
    method: sessions::Method,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let token = authorization(headers)?;
    let raw = read_json(headers, body, sessions::BODY_MAX).await?;
    let request = sessions::request(method, &raw).map_err(bad)?;
    let mut options = opts();
    if !token.is_empty() {
        options = options.with_header(AUTHORIZATION, token.as_str());
    }
    let reply = sessions::call(&state.operator, request, options)
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Json {
        body: Bytes::from(reply),
        public: false,
    })
}

/// A call of the console's API (ADR 0111). The cookies of the console and the headers that say where the call comes from go to `console`,
/// which decides.
async fn console_call(
    state: &State,
    method: console::Method,
    headers: &HeaderMap,
    passed: console::Passed,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let raw = read_json(headers, body, console::BODY_MAX).await?;
    let request = console::request(method, &raw).map_err(bad)?;
    let opts = opts().with_headers(passed.headers);
    let got = console::call(&state.console, request, opts).await;
    let sign_in = passed.sign_in.as_deref();
    console::learn(&state.limiter.known, method, sign_in, &got);
    let (body, cookies) = got?;
    Ok(Done::Console {
        body: Bytes::from(body),
        cookies,
    })
}

/// The `Idempotency-Key` header: at most one, of visible ASCII and no longer than a request id of `kv`, which checks its form.
fn idempotency_key(h: &HeaderMap) -> Result<Option<&str>, Refuse> {
    let mut it = h.get_all(IDEMPOTENCY_KEY).iter();
    let Some(v) = it.next() else {
        return Ok(None);
    };
    v.to_str()
        .ok()
        .filter(|v| !v.is_empty() && v.len() <= IDEMPOTENCY_KEY_MAX && it.next().is_none())
        .map(Some)
        .ok_or(Refuse::new(400, "idempotency_key"))
}

/// `application/json`, optionally with `charset=utf-8` (the Connect protocol's JSON codec).
fn is_json(h: &HeaderMap) -> bool {
    let mut it = h.get_all(CONTENT_TYPE).iter();
    let (Some(v), None) = (it.next(), it.next()) else {
        return false;
    };
    let Ok(v) = v.to_str() else { return false };
    let v = v.to_ascii_lowercase();
    let mut parts = v.split(';').map(str::trim);
    parts.next() == Some("application/json") && parts.all(|p| p == "charset=utf-8")
}

/// The public document a route serves; the discovery document carries what followed its well-known name.
enum Document<'a> {
    Discovery(&'a str),
    KeySet,
}

async fn public_document(
    state: &State,
    query: &str,
    body: &Incoming,
    which: Document<'_>,
) -> Result<Done, Refuse> {
    no_body(body)?;
    // The closed list is empty: these documents take no parameter.
    Params::parse(query, QUERY_MAX)
        .and_then(|p| p.only(&[]))
        .map_err(bad)?;
    let docs = state.docs.get().await?;
    Ok(Done::Json {
        body: match which {
            // KeyRevocation was unreadable when the pair was built: no key set that might list a revoked key.
            Document::KeySet => docs.jwks.ok_or(Refuse::new(503, "key_revocation"))?,
            // A path after the well-known name is the issuer's own or nothing: an issuer with no path has no
            // path-inserted location, and another path is another issuer's.
            Document::Discovery(inserted)
                if inserted.is_empty() || inserted == docs.issuer_path =>
            {
                docs.discovery
            }
            Document::Discovery(_) => return Err(Refuse::new(404, "route")),
        },
        public: true,
    })
}

/// Whether the request came from another site and is not a navigation (Fetch Metadata, W3C): `Sec-Fetch-Site: cross-site` with a
/// `Sec-Fetch-Mode` other than `navigate`, or with none. Same-site, same-origin and `none` (typed in the address bar) pass.
fn cross_site_subresource(h: &HeaderMap) -> bool {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok());
    get("sec-fetch-site") == Some("cross-site") && get("sec-fetch-mode") != Some("navigate")
}

/// Whether the browser says that a page of another origin made the request: a `Sec-Fetch-Site` that is anything but `same-origin`.
fn other_origin(h: &HeaderMap) -> bool {
    h.get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() != b"same-origin")
}

/// The value of the cookie `name`, if the browser sent it. Other cookies are not ours, and a repeat of the name is refused.
fn cookie_named(h: &HeaderMap, name: &str) -> Result<String, Refuse> {
    let mut found: Option<String> = None;
    for v in h.get_all(COOKIE) {
        let v = v.to_str().map_err(|_| Refuse::new(400, "cookie"))?;
        for pair in v.split(';') {
            let Some((n, val)) = pair.trim().split_once('=') else {
                continue;
            };
            if n != name {
                continue;
            }
            let ok = val.len() <= HEADER_VALUE_MAX && val.bytes().all(|b| b.is_ascii_graphic());
            if !ok || found.replace(val.to_owned()).is_some() {
                return Err(Refuse::new(400, "cookie"));
            }
        }
    }
    Ok(found.unwrap_or_default())
}

/// `application/x-www-form-urlencoded`, optionally with `charset=utf-8` (RFC 6749 section 3.2).
fn is_form(h: &HeaderMap) -> bool {
    let mut it = h.get_all(CONTENT_TYPE).iter();
    let (Some(v), None) = (it.next(), it.next()) else {
        return false;
    };
    let Ok(v) = v.to_str() else { return false };
    let v = v.to_ascii_lowercase();
    let mut parts = v.split(';').map(str::trim);
    parts.next() == Some("application/x-www-form-urlencoded") && parts.all(|p| p == "charset=utf-8")
}

/// The printable ASCII of the `User-Agent` header, at most [`USER_AGENT_MAX`] of it. It is shown to a person and decides nothing,
/// so a header that is absent, long or strange is no reason to refuse a request.
fn user_agent(h: &HeaderMap) -> String {
    h.get(USER_AGENT).map_or_else(String::new, |v| {
        v.as_bytes()
            .iter()
            .filter(|b| matches!(b, 0x20..=0x7e))
            .take(USER_AGENT_MAX)
            .map(|b| char::from(*b))
            .collect()
    })
}

/// The client authentication methods of the token endpoint (RFC 8414 section 2). RFC 8414 has one list for the
/// endpoint and none per grant, so the list is the union: `none` is what a public client uses for `authorization_code`
/// and `refresh_token`, and `client_secret_basic` (from [`authorization`]), `client_secret_post` (the `client_secret`
/// field) and `private_key_jwt` (the two `client_assertion` fields) are what a confidential client uses for all three
/// grants, `session` and `exchange` each checking the secret or the assertion (REQ-CLIENT-042, REQ-EXCH-018,
/// REQ-CLIENT-058). The revocation endpoint takes the same list. Discovery advertises exactly these, so a method added
/// to the parsing below is added here. A test holds each to a grant.
pub(crate) const TOKEN_ENDPOINT_AUTH_METHODS: [&str; 4] = [
    "none",
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
];

/// The algorithms of a client assertion (`private_key_jwt`), which discovery advertises for both endpoints.
pub(crate) const CLIENT_ASSERTION_ALGS: [&str; 2] = ["ES256", "ES384"];

/// The longest client assertion that is carried (`kits/go/clientauth` holds the same bound).
const ASSERTION_MAX: usize = 4096;

/// `client_assertion_type` and `client_assertion` of a request (RFC 7521 section 4.2). entry checks neither the type nor
/// the assertion; `session` and `exchange` do, and refuse two methods in one request. What the contract cannot carry is
/// refused here: an empty string is an absent field, so a parameter of a client's authentication that is present and
/// empty beside an assertion would be read as not sent (RFC 6749 section 2.3: one method per request). So is an
/// assertion longer than one can be.
fn assertion(p: &Params) -> Result<(String, String), Refuse> {
    const NAMES: [&str; 2] = ["client_assertion_type", "client_assertion"];
    let empty = |name: &str| p.has(name) && p.get(name).is_empty();
    let asserted = NAMES.iter().any(|n| p.has(n));
    if asserted && (NAMES.iter().any(|n| empty(n)) || empty("client_secret")) {
        return Err(Refuse::new(400, "client_authentication"));
    }
    let [kind, value] = NAMES.map(|n| p.get(n));
    if value.len() > ASSERTION_MAX || kind.len() > ASSERTION_MAX {
        return Err(Refuse::new(400, "client_authentication"));
    }
    Ok((kind, value))
}

/// The `Authorization` header, which RFC 6749 section 2.3.1 uses for `client_secret_basic`.
fn authorization(h: &HeaderMap) -> Result<String, Refuse> {
    let mut it = h.get_all(AUTHORIZATION).iter();
    let Some(v) = it.next() else {
        return Ok(String::new());
    };
    let v = v
        .to_str()
        .ok()
        // A header that is present and empty is a method that the contract cannot carry (an empty string is an absent
        // field), so it is refused and not read as no authentication (RFC 6749 section 2.3: one method per request).
        .filter(|v| !v.is_empty() && v.len() <= HEADER_VALUE_MAX && it.next().is_none());
    v.map(str::to_owned)
        .ok_or(Refuse::new(400, "authorization"))
}

/// The body of a form post: `application/x-www-form-urlencoded` (RFC 6749 section 3.2), at most [`FORM_MAX`] bytes, valid
/// UTF-8. The media type is checked before a byte is read, and so is a declared length.
async fn read_form(headers: &HeaderMap, body: Incoming) -> Result<String, Refuse> {
    if !is_form(headers) {
        return Err(Refuse::new(415, "content_type"));
    }
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > FORM_MAX) {
        return Err(Refuse::new(413, "body_size"));
    }
    let raw = Limited::new(body, FORM_MAX)
        .collect()
        .await
        .map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                Refuse::new(413, "body_size")
            } else {
                Refuse::new(400, "body")
            }
        })?
        .to_bytes();
    String::from_utf8(raw.to_vec()).map_err(|_| Refuse::new(400, "parameter_syntax"))
}

/// The revocation endpoint (RFC 7009): the closed list of parameters and the client's authentication go to session, which
/// decides everything else. The answer is session's, so a 200 for a token it did not revoke is the same 200 as for one it did.
async fn revoke(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let raw = read_form(headers, body).await?;
    let p = Params::parse(&raw, FORM_MAX)
        .and_then(|p| p.only(routes::REVOKE))
        .map_err(bad)?;
    let (client_assertion_type, client_assertion) = assertion(&p)?;
    let r = RevokeRequest {
        client_assertion_type,
        client_assertion,
        token: p.get("token"),
        token_type_hint: p.get("token_type_hint"),
        client_id: p.get("client_id"),
        client_secret: p.get("client_secret"),
        authorization: authorization(headers)?,
        ..RevokeRequest::default()
    };
    let reply = state
        .session
        .revoke_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The device authorization endpoint (RFC 8628 section 3.1): the closed list of parameters and the client's authentication, as
/// at `/revoke`, and what the approval page will show of the device, its address and its user-agent. session decides.
async fn device_authorization(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let raw = read_form(headers, body).await?;
    let p = Params::parse_repeating(&raw, FORM_MAX, "resource")
        .and_then(|p| p.only(routes::DEVICE_AUTHORIZATION))
        .map_err(bad)?;
    let (client_assertion_type, client_assertion) = assertion(&p)?;
    let r = DeviceAuthorizationRequest {
        client_assertion_type,
        client_assertion,
        client_id: p.get("client_id"),
        scope: p.get("scope"),
        resource: p.all("resource"),
        client_secret: p.get("client_secret"),
        authorization: authorization(headers)?,
        address: forwarded_ip(headers).map_or_else(String::new, |a| a.to_string()),
        user_agent: user_agent(headers),
        ..DeviceAuthorizationRequest::default()
    };
    let reply = state
        .session
        .device_authorization_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The approval page (RFC 8628 section 3.3): no parameter, so no link carries a user code. It may begin a sign-in, so it is
/// counted with `/authorize`, and a page of another site cannot make a browser load it as an image or a script.
async fn device_page(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: &Incoming,
) -> Result<Done, Refuse> {
    state
        .limiter
        .address(Limit::AuthorizeAddress, headers)
        .await?;
    no_body(body)?;
    if cross_site_subresource(headers) {
        return Err(Refuse::new(403, "fetch_site"));
    }
    Params::parse(query, QUERY_MAX)
        .and_then(|p| p.only(routes::DEVICE_PAGE))
        .map_err(bad)?;
    let r = DevicePageRequest {
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        ..DevicePageRequest::default()
    };
    let reply = state
        .session
        .device_page_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The sign-out page: no parameter. A page of another site cannot make a browser load it as an image or a script.
async fn sign_out_page(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: &Incoming,
) -> Result<Done, Refuse> {
    state
        .limiter
        .address(Limit::AuthorizeAddress, headers)
        .await?;
    no_body(body)?;
    if cross_site_subresource(headers) {
        return Err(Refuse::new(403, "fetch_site"));
    }
    Params::parse(query, QUERY_MAX)
        .and_then(|p| p.only(routes::SIGNOUT_PAGE))
        .map_err(bad)?;
    let r = SignOutPageRequest {
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        ..SignOutPageRequest::default()
    };
    let reply = state
        .session
        .sign_out_page_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The page of a person's sign-ins: no parameter. A page of another site cannot make a browser load it as an image or a
/// script.
async fn sessions_page(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: &Incoming,
) -> Result<Done, Refuse> {
    state
        .limiter
        .address(Limit::AuthorizeAddress, headers)
        .await?;
    no_body(body)?;
    if cross_site_subresource(headers) {
        return Err(Refuse::new(403, "fetch_site"));
    }
    Params::parse(query, QUERY_MAX)
        .and_then(|p| p.only(routes::SESSIONS_PAGE))
        .map_err(bad)?;
    let r = SessionsPageRequest {
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        ..SessionsPageRequest::default()
    };
    let reply = state
        .session
        .sessions_page_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The post of that page.
async fn sessions_end(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    let p = page_post(
        state,
        Limit::AuthorizeAddress,
        headers,
        query,
        body,
        routes::SESSIONS_END,
    )
    .await?;
    let r = SessionsEndRequest {
        csrf: p.get("csrf"),
        form_cookie: cookie_named(headers, FORM_COOKIE)?,
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        entries: p.get("entries"),
        end: p.get("end"),
        ..SessionsEndRequest::default()
    };
    let reply = state
        .session
        .sessions_end_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// A sign-out that a client starts (OpenID Connect RP-Initiated Logout 1.0): the parameters in the query of a GET or in the
/// form of a POST. It ends nothing: session answers with the page on which the person confirms, and that page posts to
/// `/signout`. So a page of another origin may send the browser here, by a link or by a form of its own, and no origin is
/// refused except a subresource load.
///
/// A POST of another site comes without the session cookie, which is SameSite=Lax. It is not answered as "not signed in":
/// session is told so and gives a page whose form posts the same values from sluis's own origin.
async fn end_session(
    state: &State,
    method: &Method,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    state
        .limiter
        .address(Limit::AuthorizeAddress, headers)
        .await?;
    let post = method == Method::POST;
    let p = if post {
        if !query.is_empty() {
            return Err(Refuse::new(400, "unknown_parameter"));
        }
        let raw = read_form(headers, body).await?;
        Params::parse(&raw, FORM_MAX)
    } else {
        no_body(&body)?;
        if cross_site_subresource(headers) {
            return Err(Refuse::new(403, "fetch_site"));
        }
        Params::parse(query, QUERY_MAX)
    }
    .map_err(bad)?;
    let continued = post && p.has(routes::END_SESSION_CONTINUED);
    // Every name was read, bounded and checked for a repeat; the ones that are not on the list are ignored.
    let (p, _) = p.keeping(routes::END_SESSION);
    let session_cookie = cookie_named(headers, SESSION_COOKIE).unwrap_or_default();
    // A browser that sends no Sec-Fetch-Site says nothing about the origin, so its post without the cookie is taken as one
    // that may have come from another site.
    let same_origin = headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"same-origin");
    let r = EndSessionRequest {
        id_token_hint: p.get("id_token_hint"),
        client_id: p.get("client_id"),
        post_logout_redirect_uri: p.get("post_logout_redirect_uri"),
        state: p.get("state"),
        cross_site: post && session_cookie.is_empty() && !same_origin && !continued,
        session_cookie,
        ..EndSessionRequest::default()
    };
    let reply = state
        .session
        .end_session_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The post of the sign-out page.
async fn sign_out(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    let p = page_post(
        state,
        Limit::AuthorizeAddress,
        headers,
        query,
        body,
        routes::SIGNOUT,
    )
    .await?;
    let r = SignOutRequest {
        csrf: p.get("csrf"),
        form_cookie: cookie_named(headers, FORM_COOKIE)?,
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        decision: p.get("decision"),
        ..SignOutRequest::default()
    };
    let reply = state
        .session
        .sign_out_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The form of a post of a page of sluis: only the page's own form posts here. The address is counted first, then a post
/// that a page of another origin made is refused (Fetch Metadata; session holds it to the form cookie, which is
/// SameSite=Strict, and to the token besides), and only then is the body read.
async fn page_post(
    state: &State,
    limit: Limit,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
    names: &[&str],
) -> Result<Params, Refuse> {
    state.limiter.address(limit, headers).await?;
    if other_origin(headers) {
        return Err(Refuse::new(403, "fetch_site"));
    }
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let raw = read_form(headers, body).await?;
    Params::parse(&raw, FORM_MAX)
        .and_then(|p| p.only(names))
        .map_err(bad)
}

/// The user code a person typed. It is counted against its own bucket before session is asked about it.
async fn device_lookup(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    let p = page_post(
        state,
        Limit::DeviceEntryAddress,
        headers,
        query,
        body,
        routes::DEVICE_LOOKUP,
    )
    .await?;
    state.limiter.user_code(&p.get("user_code")).await?;
    let r = DeviceLookupRequest {
        user_code: p.get("user_code"),
        csrf: p.get("csrf"),
        form_cookie: cookie_named(headers, FORM_COOKIE)?,
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        ..DeviceLookupRequest::default()
    };
    let reply = state
        .session
        .device_lookup_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The person's answer to what the page showed.
async fn device_decision(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    let p = page_post(
        state,
        Limit::DeviceEntryAddress,
        headers,
        query,
        body,
        routes::DEVICE_DECISION,
    )
    .await?;
    let r = DeviceDecisionRequest {
        decision: p.get("decision"),
        csrf: p.get("csrf"),
        form_cookie: cookie_named(headers, FORM_COOKIE)?,
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        ..DeviceDecisionRequest::default()
    };
    let reply = state
        .session
        .device_decision_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

/// The person's answer to the consent page of an agent client. A checkbox that is not checked is not posted; which scope a
/// box stands for is its value, and session holds the values to what the page offered.
async fn agent_consent(
    state: &State,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
) -> Result<Done, Refuse> {
    let p = page_post(
        state,
        Limit::AuthorizeAddress,
        headers,
        query,
        body,
        routes::AGENT_CONSENT,
    )
    .await?;
    let r = AgentConsentDecisionRequest {
        decision: p.get("decision"),
        csrf: p.get("csrf"),
        pending: p.get("pending"),
        chosen: routes::agent_consent_boxes()
            .iter()
            .filter(|n| p.has(n))
            .map(|n| p.get(n))
            .collect(),
        form_cookie: cookie_named(headers, FORM_COOKIE)?,
        session_cookie: cookie_named(headers, SESSION_COOKIE).unwrap_or_default(),
        ..AgentConsentDecisionRequest::default()
    };
    let reply = state
        .session
        .agent_consent_decision_with_options(r, opts())
        .await
        .map_err(|e| rpc(&e))?;
    Ok(Done::Relay(reply.into_owned()))
}

async fn token(
    state: &State,
    socket: Socket,
    headers: &HeaderMap,
    query: &str,
    body: Incoming,
    trace: &mut Trace,
) -> Result<Done, Refuse> {
    // The parameters of the token endpoint are in the body (RFC 6749 section 3.2), never the query.
    if !query.is_empty() {
        return Err(Refuse::new(400, "unknown_parameter"));
    }
    let raw = read_form(headers, body).await?;
    let raw = raw.as_str();
    // `resource` may repeat for the grants that pass it to session; every other name at most once.
    let p = Params::parse_repeating(raw, FORM_MAX, "resource").map_err(bad)?;
    // The client is counted whatever the grant, once the form is well formed: its id in the form or the user of a Basic header.
    let basic = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mut counted = client_of(&p.get("client_id"), basic);
    if counted.is_empty() {
        counted = client_of_assertion(&p.get("client_assertion"));
    }
    state
        .limiter
        .client(Limit::TokenClient, socket, &counted)
        .await?;
    // One grant type, sent once, from the closed list; each grant has a closed list of its own.
    match p.get("grant_type").as_str() {
        "authorization_code" => {
            trace.grant = "authorization_code";
            let p = p.only(routes::TOKEN_CODE).map_err(bad)?;
            let (client_assertion_type, client_assertion) = assertion(&p)?;
            let r = TokenRequest {
                client_assertion_type,
                client_assertion,
                grant_type: p.get("grant_type"),
                code: p.get("code"),
                redirect_uri: p.get("redirect_uri"),
                code_verifier: p.get("code_verifier"),
                resource: p.all("resource"),
                client_id: p.get("client_id"),
                client_secret: p.get("client_secret"),
                authorization: authorization(headers)?,
                outside: socket == Socket::Outside,
                ..TokenRequest::default()
            };
            let reply = state
                .session
                .token_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        "refresh_token" => {
            trace.grant = "refresh_token";
            let p = p.only(routes::TOKEN_REFRESH).map_err(bad)?;
            let (client_assertion_type, client_assertion) = assertion(&p)?;
            let r = TokenRequest {
                client_assertion_type,
                client_assertion,
                grant_type: p.get("grant_type"),
                refresh_token: p.get("refresh_token"),
                scope: p.get("scope"),
                resource: p.all("resource"),
                client_id: p.get("client_id"),
                client_secret: p.get("client_secret"),
                authorization: authorization(headers)?,
                outside: socket == Socket::Outside,
                ..TokenRequest::default()
            };
            let reply = state
                .session
                .token_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        routes::GRANT_DEVICE => {
            trace.grant = "device_code";
            let p = p.only(routes::TOKEN_DEVICE).map_err(bad)?;
            let (client_assertion_type, client_assertion) = assertion(&p)?;
            let r = TokenRequest {
                client_assertion_type,
                client_assertion,
                grant_type: p.get("grant_type"),
                device_code: p.get("device_code"),
                client_id: p.get("client_id"),
                client_secret: p.get("client_secret"),
                authorization: authorization(headers)?,
                outside: socket == Socket::Outside,
                ..TokenRequest::default()
            };
            let reply = state
                .session
                .token_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        routes::GRANT_EXCHANGE => {
            trace.grant = "token_exchange";
            // The contract of exchange holds one `resource`.
            p.once("resource").map_err(bad)?;
            let p = p.only(routes::TOKEN_EXCHANGE).map_err(bad)?;
            // A client uses one authentication method in a request (RFC 6749 section 2.3). The
            // credentials go to exchange, which checks them; entry reads no secret and logs none.
            let authorization = authorization(headers)?;
            let (client_assertion_type, client_assertion) = assertion(&p)?;
            if !authorization.is_empty() && (p.has("client_secret") || !client_assertion.is_empty())
            {
                return Err(Refuse::new(400, "client_authentication"));
            }
            let r = TokenExchangeRequest {
                client_assertion_type,
                client_assertion,
                grant_type: p.get("grant_type"),
                subject_token: p.get("subject_token"),
                subject_token_type: p.get("subject_token_type"),
                audience: p.get("audience"),
                resource: p.get("resource"),
                scope: p.get("scope"),
                requested_token_type: p.get("requested_token_type"),
                client_id: p.get("client_id"),
                actor_token: p.get("actor_token"),
                actor_token_type: p.get("actor_token_type"),
                authorization,
                client_secret: p.get("client_secret"),
                ..TokenExchangeRequest::default()
            };
            let reply = state
                .exchange
                .token_with_options(r, opts())
                .await
                .map_err(|e| rpc(&e))?;
            Ok(Done::Relay(reply.into_owned()))
        }
        // Absent, repeated (refused above), or a grant this boundary does not serve.
        "" if !p.has("grant_type") => Err(Refuse::new(400, "grant_type")),
        _ => Err(Refuse::unsupported_grant()),
    }
}
