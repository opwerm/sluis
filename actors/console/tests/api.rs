#![allow(refining_impl_trait)] // the generated traits return `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `console` over its real Unix socket, with in-process fakes of `store@` and `session` (test code only; every call between them is
//! Connect over `proto/`). The test process is `entry` for the console and `console` for the fakes.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use connectrpc::client::CallOptions;
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream,
};
use console::config::Config;
use console::owner::Session;
use console::service::Service;
use http::HeaderMap;
use sluis_kit::{Allow, Identities, ServerConfig, Transport, dial, refusal, refusal_reason};
use sluis_proto::sluis::config::v2alpha1::{Boundary, InstallationClient};
use sluis_proto::sluis::console::v2alpha1 as api;
use sluis_proto::sluis::console::v2alpha1::__buffa::oneof::prepare_end_request::Target;
use sluis_proto::sluis::console::v2alpha1::{OperatorServiceClient, PeopleServiceClient};
use sluis_proto::sluis::persons::v2alpha1 as persons;
use sluis_proto::sluis::persons::v2alpha1::{PersonsService, PersonsServiceExt};
use sluis_proto::sluis::session::v2alpha1 as session;
use sluis_proto::sluis::session::v2alpha1::{ConsoleService, ConsoleServiceExt};
use sluis_proto::sluis::sessions::v2alpha1 as sessions;
use sluis_proto::sluis::sessions::v2alpha1::{SessionsService, SessionsServiceExt};
use sluis_proto::sluis::store::v2alpha1::{
    GetRequest, GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, Item, ListRequest,
    ListResponse, ListTenantsRequest, ListTenantsResponse, StoreService, StoreServiceExt,
    WatchRequest, WatchResponse, WriteRequest, WriteResponse,
};
use sluis_proto::sluis::r#type::v2alpha1::Address;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const ISSUER: &str = "https://sluis.example.org";
const ORIGIN: &str = "https://console.example.org";
const COOKIE: &str = "abc.the-cookie";
const TOKEN: &str = "the.operator.token";
const SET_COOKIE: &str =
    "__Host-sluis_console=new.cookie; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900";

// ---------------------------------------------------------------- the fakes

#[derive(Clone, Debug)]
struct Seen {
    method: &'static str,
    authorization: Option<String>,
    request: String,
    /// The time that the call was told it has.
    told: Option<Duration>,
}

#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<Seen>>,
    /// ConfirmEnd works until this long before its deadline and then answers with what it did, as `session` does.
    margin: Mutex<Option<Duration>>,
    /// What `session` refuses, by method.
    errors: Mutex<HashMap<&'static str, (ErrorCode, &'static str)>>,
    /// A method that never answers.
    hangs: Mutex<Option<&'static str>>,
    set_cookie: Mutex<Option<String>>,
    people: Mutex<persons::ListPeopleResponse>,
    holds: Mutex<persons::ListHoldsResponse>,
    /// Who the operator is.
    me: Mutex<session::OperatorResponse>,
    /// The person of GetPerson.
    one: Mutex<session::GetPersonResponse>,
    not_ended: Mutex<bool>,
    client: Mutex<String>,
    store_fails: Mutex<bool>,
    store_hangs: Mutex<bool>,
    store_gets: Mutex<usize>,
}

impl Fake {
    async fn note(
        &self,
        ctx: &RequestContext,
        method: &'static str,
        request: String,
    ) -> Result<(), ConnectError> {
        self.seen.lock().unwrap().push(Seen {
            method,
            authorization: ctx
                .headers()
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned()),
            request,
            told: ctx
                .headers()
                .get("connect-timeout-ms")
                .and_then(|v| v.to_str().unwrap().parse().ok())
                .map(Duration::from_millis),
        });
        let hangs = *self.hangs.lock().unwrap() == Some(method);
        if hangs {
            std::future::pending::<()>().await;
        }
        let margin = *self.margin.lock().unwrap();
        if let (Some(margin), "ConfirmEnd") = (margin, method) {
            tokio::time::sleep_until((ctx.deadline().unwrap() - margin).into()).await;
        }
        match self.errors.lock().unwrap().get(method) {
            Some((code, word)) => Err(refusal(*code, word, "a.secret.field")),
            None => Ok(()),
        }
    }

    fn methods(&self) -> Vec<&'static str> {
        self.seen.lock().unwrap().iter().map(|s| s.method).collect()
    }

    fn refuse(&self, method: &'static str, code: ErrorCode, word: &'static str) {
        self.errors.lock().unwrap().insert(method, (code, word));
    }
}

fn at(seconds: i64) -> Timestamp {
    Timestamp {
        seconds,
        ..Timestamp::default()
    }
}

struct FakeSession(Arc<Fake>);

/// One method of a fake: it notes the call and gives a fixed answer.
macro_rules! fake {
    ($name:ident, $method:literal, $req:ty, $res:ty, $answer:expr) => {
        async fn $name(
            &self,
            ctx: RequestContext,
            r: ServiceRequest<'_, $req>,
        ) -> ServiceResult<$res> {
            self.0
                .note(&ctx, $method, format!("{:?}", r.to_owned_message()))
                .await?;
            #[allow(clippy::redundant_closure_call)]
            Response::ok($answer(&self.0))
        }
    };
}

impl ConsoleService for FakeSession {
    fake!(
        console_sign_in,
        "ConsoleSignIn",
        session::ConsoleSignInRequest,
        session::ConsoleSignInResponse,
        |f: &Fake| session::ConsoleSignInResponse {
            set_cookie: f
                .set_cookie
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| SET_COOKIE.into()),
            ..Default::default()
        }
    );
    fake!(
        operator_token,
        "OperatorToken",
        session::OperatorTokenRequest,
        session::OperatorTokenResponse,
        |_: &Fake| session::OperatorTokenResponse {
            access_token: TOKEN.into(),
            ..Default::default()
        }
    );
    fake!(
        operator,
        "Operator",
        session::OperatorRequest,
        session::OperatorResponse,
        |f: &Fake| f.me.lock().unwrap().clone()
    );
    fake!(
        console_sign_out,
        "ConsoleSignOut",
        session::ConsoleSignOutRequest,
        session::ConsoleSignOutResponse,
        |f: &Fake| session::ConsoleSignOutResponse {
            not_ended: *f.not_ended.lock().unwrap(),
            ..Default::default()
        }
    );
    fake!(
        get_person,
        "GetPerson",
        session::GetPersonRequest,
        session::GetPersonResponse,
        |f: &Fake| f.one.lock().unwrap().clone()
    );
    fake!(
        prepare_end,
        "PrepareEnd",
        session::PrepareEndRequest,
        session::PrepareEndResponse,
        |_: &Fake| session::PrepareEndResponse {
            handle: "h.end".into(),
            expires_at: at(300).into(),
            sign_ins: vec![session::EndingSignIn {
                sign_in: a_sign_in().into(),
                applications: 5,
                ..Default::default()
            }],
            agents: vec![an_agent()],
            applications: vec![program("wiki"), program("phone")],
            applications_end: 7,
            sign_ins_stay: 1,
            agents_stay: 2,
            applications_stay: 3,
            more: true,
            tokens_work_for: buffa_types::google::protobuf::Duration {
                seconds: 600,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
    );
    fake!(
        confirm_end,
        "ConfirmEnd",
        session::ConfirmEndRequest,
        session::ConfirmEndResponse,
        |_: &Fake| session::ConfirmEndResponse {
            sign_ins_ended: 1,
            applications_ended: 2,
            agent_sessions_ended: 3,
            left: 4,
            incomplete: true,
            applications_not_shown: 5,
            ..Default::default()
        }
    );
    fake!(
        prepare_hold,
        "PrepareHold",
        session::PrepareHoldRequest,
        session::PrepareHoldResponse,
        |_: &Fake| session::PrepareHoldResponse {
            handle: "h.hold".into(),
            expires_at: at(300).into(),
            ..Default::default()
        }
    );
    fake!(
        confirm_hold,
        "ConfirmHold",
        session::ConfirmHoldRequest,
        session::ConfirmHoldResponse,
        |_: &Fake| session::ConfirmHoldResponse {
            already_held: true,
            record_missing: true,
            ..Default::default()
        }
    );
    fake!(
        prepare_remove_passkey,
        "PrepareRemovePasskey",
        session::PrepareRemovePasskeyRequest,
        session::PrepareRemovePasskeyResponse,
        |_: &Fake| session::PrepareRemovePasskeyResponse {
            handle: "h.key".into(),
            expires_at: at(300).into(),
            passkey: a_passkey("hardware").into(),
            passkeys_stay: 2,
            ..Default::default()
        }
    );
    fake!(
        confirm_remove_passkey,
        "ConfirmRemovePasskey",
        session::ConfirmRemovePasskeyRequest,
        session::ConfirmRemovePasskeyResponse,
        |_: &Fake| session::ConfirmRemovePasskeyResponse {
            incomplete: true,
            left: 2,
            ..Default::default()
        }
    );
}

fn the_operator() -> session::OperatorResponse {
    session::OperatorResponse {
        accounts: vec!["other/7".into(), "workforce/alice".into()],
        name: "Alice".into(),
        email: "alice@example.org".into(),
        proved_at: at(100).into(),
        fresh_until: at(1000).into(),
        ends_at: at(9000).into(),
        ..Default::default()
    }
}

fn program(client: &str) -> sessions::Application {
    sessions::Application {
        client: client.into(),
        refreshed_at: at(30).into(),
        name: format!("The {client}"),
        ..Default::default()
    }
}

fn a_sign_in() -> sessions::SignIn {
    sessions::SignIn {
        started_at: at(10).into(),
        ends_at: at(90).into(),
        proved_at: at(20).into(),
        passkey: true,
        applications: vec![program("mail"), program("wiki")],
        application_sessions: 3,
        ..Default::default()
    }
}

fn an_agent() -> sessions::AgentSession {
    sessions::AgentSession {
        client: "helper".into(),
        resource_client: "mail".into(),
        scopes: vec!["mail.read".into(), "mail.send".into()],
        started_at: at(11).into(),
        ends_at: at(91).into(),
        refreshed_at: at(31).into(),
        changing_scopes: vec!["mail.send".into()],
        name: "The helper".into(),
        resource_name: "The mail".into(),
        scope_texts: vec!["Read your mail".into(), "Send mail as you".into()],
        ..Default::default()
    }
}

fn a_passkey(class: &str) -> persons::Passkey {
    persons::Passkey {
        id: "k".repeat(52),
        added_at: at(5).into(),
        class: class.into(),
        model: "a-model".into(),
        ..Default::default()
    }
}

fn a_logout(state: &str) -> sessions::Logout {
    sessions::Logout {
        client: "mail".into(),
        state: state.into(),
        attempts: 3,
        ended_at: at(40).into(),
        decided_at: at(41).into(),
        next_attempt: at(42).into(),
        name: "The mail".into(),
        ..Default::default()
    }
}

struct FakeSessions(Arc<Fake>);
impl SessionsService for FakeSessions {
    fake!(
        list,
        "List",
        sessions::ListRequest,
        sessions::ListResponse,
        |_: &Fake| sessions::ListResponse {
            sign_ins: vec![
                a_sign_in(),
                sessions::SignIn {
                    passkey: false,
                    ..a_sign_in()
                },
                // An ending that was cut off: the times are gone with the sign-in, and one session of a program is left.
                sessions::SignIn {
                    ended: true,
                    applications: vec![program("mail")],
                    application_sessions: 1,
                    ..Default::default()
                }
            ],
            agents: vec![
                an_agent(),
                // The configuration says nothing of this one any more, and one text is missing: whose it is cannot be known.
                sessions::AgentSession {
                    name: String::new(),
                    resource_name: String::new(),
                    scope_texts: vec!["Send mail as you".into()],
                    ..an_agent()
                }
            ],
            list: "l.ist".into(),
            more: true,
            more_applications: true,
            more_agents: true,
            unreadable: true,
            ..Default::default()
        }
    );
    fake!(
        end,
        "End",
        sessions::EndRequest,
        sessions::EndResponse,
        |_: &Fake| { sessions::EndResponse::default() }
    );
    fake!(
        list_logouts,
        "ListLogouts",
        sessions::ListLogoutsRequest,
        sessions::ListLogoutsResponse,
        |_: &Fake| sessions::ListLogoutsResponse {
            logouts: ["told", "not_reached", "given_up", "no_address", "new"]
                .map(a_logout)
                .into(),
            more: true,
            ..Default::default()
        }
    );
}

struct FakePersons(Arc<Fake>);
impl PersonsService for FakePersons {
    fake!(
        hold,
        "Hold",
        persons::HoldRequest,
        persons::HoldResponse,
        |_: &Fake| { persons::HoldResponse::default() }
    );
    fake!(
        release,
        "Release",
        persons::ReleaseRequest,
        persons::ReleaseResponse,
        |_: &Fake| persons::ReleaseResponse {
            not_held: true,
            ..Default::default()
        }
    );
    fake!(
        list_holds,
        "ListHolds",
        persons::ListHoldsRequest,
        persons::ListHoldsResponse,
        |f: &Fake| f.holds.lock().unwrap().clone()
    );
    fake!(
        list_passkeys,
        "ListPasskeys",
        persons::ListPasskeysRequest,
        persons::ListPasskeysResponse,
        |_: &Fake| persons::ListPasskeysResponse {
            passkeys: ["hardware", "synced", "new"].map(a_passkey).into(),
            ..Default::default()
        }
    );
    fake!(
        remove_passkey,
        "RemovePasskey",
        persons::RemovePasskeyRequest,
        persons::RemovePasskeyResponse,
        |_: &Fake| persons::RemovePasskeyResponse::default()
    );
    fake!(
        list_people,
        "ListPeople",
        persons::ListPeopleRequest,
        persons::ListPeopleResponse,
        |f: &Fake| f.people.lock().unwrap().clone()
    );
    fake!(
        rewrap,
        "Rewrap",
        persons::RewrapRequest,
        persons::RewrapResponse,
        |_: &Fake| persons::RewrapResponse::default()
    );
}

struct FakeStore(Arc<Fake>);
impl StoreService for FakeStore {
    async fn get(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, GetRequest>,
    ) -> ServiceResult<GetResponse> {
        *self.0.store_gets.lock().unwrap() += 1;
        let hangs = *self.0.store_hangs.lock().unwrap();
        if hangs {
            std::future::pending::<()>().await;
        }
        if *self.0.store_fails.lock().unwrap() {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let (kind, id) = (r.address.kind.to_string(), r.address.id.to_string());
        let value = match (kind.as_str(), id.as_str()) {
            ("boundary", "default") => Boundary {
                issuer: ISSUER.into(),
                console_client: self.0.client.lock().unwrap().clone(),
                ..Boundary::default()
            }
            .encode_to_vec(),
            ("installation-client", "console") => InstallationClient {
                id: "console".into(),
                redirects: vec![format!("{ORIGIN}/callback")],
                ..InstallationClient::default()
            }
            .encode_to_vec(),
            _ => return Err(refusal(ErrorCode::NotFound, "absent", "")),
        };
        let address = Address {
            kind,
            id,
            ..Address::default()
        };
        Response::ok(GetResponse {
            item: Item {
                address: address.into(),
                version: 1,
                value,
                ..Item::default()
            }
            .into(),
            ..GetResponse::default()
        })
    }
    async fn list(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        Err(refusal(ErrorCode::PermissionDenied, "reader", ""))
    }
    async fn write(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, WriteRequest>,
    ) -> ServiceResult<WriteResponse> {
        Err(refusal(ErrorCode::PermissionDenied, "writer", ""))
    }
    async fn watch(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, WatchRequest>,
    ) -> ServiceResult<ServiceStream<WatchResponse>> {
        Err(refusal(ErrorCode::PermissionDenied, "reader", ""))
    }
    async fn list_tenants(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ListTenantsRequest>,
    ) -> ServiceResult<ListTenantsResponse> {
        Err(refusal(ErrorCode::PermissionDenied, "reader", ""))
    }
    async fn get_signed_config(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetSignedConfigRequest>,
    ) -> ServiceResult<GetSignedConfigResponse> {
        Err(refusal(ErrorCode::PermissionDenied, "reader", ""))
    }
}

// ---------------------------------------------------------------- the rig

struct Rig {
    dir: tempfile::TempDir,
    _stop: Vec<tokio::sync::oneshot::Sender<()>>,
    fake: Arc<Fake>,
    operator: OperatorServiceClient<Transport>,
    people: PeopleServiceClient<Transport>,
}

async fn serve(
    socket: &Path,
    actor: &'static str,
    caller: &'static str,
    router: Router,
    stop: &mut Vec<tokio::sync::oneshot::Sender<()>>,
) {
    let me = rustix::process::geteuid().as_raw();
    let ids = Identities::with(0, move |u| (u == me).then_some((caller, 0)));
    let cfg = ServerConfig {
        actor,
        boundary: "dev".into(),
        socket: socket.to_path_buf(),
        mode: 0o660,
        socket_gid: None,
        // The real rule: the registry has the edge from the caller to the actor.
        allow: Allow::CallGraph,
        default_deadline: Duration::from_secs(5),
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    stop.push(tx);
    let done = async move {
        let _ = rx.await;
    };
    tokio::spawn(sluis_kit::serve_with(cfg, router, done, ids));
    for _ in 0..300 {
        if socket.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("socket {} did not appear", socket.display());
}

async fn up() -> Rig {
    up_with(Duration::from_secs(5)).await
}

async fn up_with(limit: Duration) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| -> PathBuf { dir.path().join(name) };
    let fake = Arc::new(Fake::default());
    *fake.client.lock().unwrap() = "console".into();
    *fake.me.lock().unwrap() = the_operator();
    *fake.one.lock().unwrap() = session::GetPersonResponse {
        person: known(PERSON, "Bob", false).into(),
        ..Default::default()
    };
    let mut stop = Vec::new();
    let store = Arc::new(FakeStore(Arc::clone(&fake))).register(Router::new());
    serve(&at("store.sock"), "store", "console", store, &mut stop).await;
    let r = ConsoleServiceExt::register(Arc::new(FakeSession(Arc::clone(&fake))), Router::new());
    let r = SessionsServiceExt::register(Arc::new(FakeSessions(Arc::clone(&fake))), r);
    let r = PersonsServiceExt::register(Arc::new(FakePersons(Arc::clone(&fake))), r);
    serve(&at("session.sock"), "session", "console", r, &mut stop).await;
    let svc = Service::new(
        Config::new(&dial(&at("store.sock"))).unwrap(),
        Session::with_limit(&at("session.sock"), limit),
    );
    serve(
        &at("console.sock"),
        "console",
        "entry",
        console::run::router(svc),
        &mut stop,
    )
    .await;
    let c = dial(&at("console.sock"));
    Rig {
        fake,
        operator: OperatorServiceClient::new(c.transport(), c.config()),
        people: PeopleServiceClient::new(c.transport(), c.config()),
        dir,
        _stop: stop,
    }
}

/// The headers of a page of the console.
fn page() -> CallOptions {
    CallOptions::default()
        .with_header("origin", ORIGIN)
        .with_header("sec-fetch-site", "same-origin")
        .with_header("sluis-console-api", "1")
}

/// The headers of a page of an operator who is signed in.
fn signed_in() -> CallOptions {
    page().with_header("cookie", format!("other=1; __Host-sluis_console={COOKIE}"))
}

const PERSON: &str = "workforce/bob";

fn finish(state: &str) -> api::FinishSignInRequest {
    api::FinishSignInRequest {
        code: "the-code".into(),
        state: state.into(),
        iss: ISSUER.into(),
        ..Default::default()
    }
}

type Outcome = Result<(HeaderMap, String), ConnectError>;

/// Calls every method of the contract with the same options.
async fn every(rig: &Rig, o: impl Fn() -> CallOptions) -> Vec<(&'static str, Outcome)> {
    macro_rules! call {
        ($client:expr, $method:ident, $req:expr) => {
            $client.$method($req, o()).await.map(|r| {
                let h = r.headers().clone();
                (h, format!("{:?}", r.into_owned()))
            })
        };
    }
    let (s, p) = (&rig.operator, &rig.people);
    let person = || PERSON.to_owned();
    vec![
        (
            "StartSignIn",
            call!(
                s,
                start_sign_in_with_options,
                api::StartSignInRequest::default()
            ),
        ),
        (
            "FinishSignIn",
            call!(s, finish_sign_in_with_options, finish("a")),
        ),
        (
            "WhoAmI",
            call!(s, who_am_i_with_options, api::WhoAmIRequest::default()),
        ),
        (
            "SignOut",
            call!(s, sign_out_with_options, api::SignOutRequest::default()),
        ),
        (
            "ListPeople",
            call!(
                p,
                list_people_with_options,
                api::ListPeopleRequest::default()
            ),
        ),
        (
            "GetPerson",
            call!(
                p,
                get_person_with_options,
                api::GetPersonRequest {
                    person: person(),
                    ..Default::default()
                }
            ),
        ),
        (
            "ListSignIns",
            call!(
                p,
                list_sign_ins_with_options,
                api::ListSignInsRequest {
                    person: person(),
                    ..Default::default()
                }
            ),
        ),
        (
            "ListPasskeys",
            call!(
                p,
                list_passkeys_with_options,
                api::ListPasskeysRequest {
                    person: person(),
                    ..Default::default()
                }
            ),
        ),
        (
            "ListLogouts",
            call!(
                p,
                list_logouts_with_options,
                api::ListLogoutsRequest {
                    person: person(),
                    ..Default::default()
                }
            ),
        ),
        (
            "PrepareEnd",
            call!(
                p,
                prepare_end_with_options,
                api::PrepareEndRequest {
                    person: person(),
                    target: Some(Target::All(true)),
                    ..Default::default()
                }
            ),
        ),
        (
            "ConfirmEnd",
            call!(
                p,
                confirm_end_with_options,
                api::ConfirmEndRequest {
                    person: person(),
                    handle: "h".into(),
                    ..Default::default()
                }
            ),
        ),
        (
            "PrepareHold",
            call!(
                p,
                prepare_hold_with_options,
                api::PrepareHoldRequest {
                    person: person(),
                    reason: "left".into(),
                    ..Default::default()
                }
            ),
        ),
        (
            "ConfirmHold",
            call!(
                p,
                confirm_hold_with_options,
                api::ConfirmHoldRequest {
                    person: person(),
                    handle: "h".into(),
                    ..Default::default()
                }
            ),
        ),
        (
            "Release",
            call!(
                p,
                release_with_options,
                api::ReleaseRequest {
                    person: person(),
                    ..Default::default()
                }
            ),
        ),
        (
            "PrepareRemovePasskey",
            call!(
                p,
                prepare_remove_passkey_with_options,
                api::PrepareRemovePasskeyRequest {
                    person: person(),
                    passkey: "k".into(),
                    ..Default::default()
                }
            ),
        ),
        (
            "ConfirmRemovePasskey",
            call!(
                p,
                confirm_remove_passkey_with_options,
                api::ConfirmRemovePasskeyRequest {
                    person: person(),
                    handle: "h".into(),
                    ..Default::default()
                }
            ),
        ),
    ]
}

fn reason<T: std::fmt::Debug>(r: Result<T, ConnectError>) -> String {
    refusal_reason(&r.unwrap_err()).unwrap()
}

// ---------------------------------------------------------------- the tests

/// [`every`] is every method of the contract, so a new one cannot be left out of the tests below.
#[tokio::test]
async fn the_tests_call_every_method_of_the_contract() {
    let proto = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../proto/sluis/console/v2alpha1/console.proto"
    ))
    .unwrap();
    let want: BTreeSet<String> = proto
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("rpc ")?
                .split_once('(')
                .map(|(n, _)| n.to_owned())
        })
        .collect();
    let have: BTreeSet<String> = every(&up().await, page)
        .await
        .into_iter()
        .map(|(n, _)| n.to_owned())
        .collect();
    assert_eq!(have, want);
}

/// A call that no page of the console's host sent is refused by every method before `session` hears of it.
///
/// verifies: REQ-SEC-003, REQ-SEC-015
#[tokio::test]
async fn a_page_of_another_host_reaches_nothing() {
    let rig = up().await;
    let cookie = || format!("__Host-sluis_console={COOKIE}");
    let other: [fn(CallOptions) -> CallOptions; 4] = [
        |o| o,
        |o| o.with_header("origin", "https://other.example"),
        |o| o.with_header("origin", "null"),
        |o| {
            o.with_header("origin", ORIGIN)
                .with_header("sec-fetch-site", "cross-site")
        },
    ];
    for with in other {
        let o = || {
            with(
                CallOptions::default()
                    .with_header("cookie", cookie())
                    .with_header("sluis-console-api", "1"),
            )
        };
        for (method, r) in every(&rig, o).await {
            assert_eq!(reason(r), "REASON_NOT_ALLOWED", "{method}");
        }
    }
    let old = || {
        CallOptions::default()
            .with_header("cookie", cookie())
            .with_header("origin", ORIGIN)
    };
    for (method, r) in every(&rig, old).await {
        assert_eq!(reason(r), "REASON_REFRESH", "{method}");
    }
    assert_eq!(rig.fake.methods(), Vec::<&str>::new());
}

/// The pages are files that `entry` serves. The actor has no page at any address, so there is no markup to put something into.
///
/// verifies: REQ-UX-033
#[tokio::test]
async fn the_actor_has_no_page() {
    let rig = up().await;
    let list = "/sluis.console.v2alpha1.PeopleService/ListPeople";
    for (method, path) in [
        ("GET", "/"),
        ("GET", "/index.html"),
        ("GET", "/callback?code=a&state=b"),
        ("GET", "/people/%3Chtml%3E"),
        ("GET", list),
        ("POST", list),
        ("POST", "/"),
    ] {
        let mut s = tokio::net::UnixStream::connect(rig.dir.path().join("console.sock"))
            .await
            .unwrap();
        s.write_all(
            format!("{method} {path} HTTP/1.1\r\nHost: console\r\nAccept: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        let got = String::from_utf8_lossy(&got).to_ascii_lowercase();
        assert!(got.starts_with("http/1.1 4"), "{method} {path}: {got}");
        assert!(!got.contains("text/html"), "{method} {path}: {got}");
        let (_, body) = got.split_once("\r\n\r\n").unwrap();
        assert!(!body.contains('<'), "{method} {path}: {got}");
    }
}

/// Without a cookie `session` is not asked, so nobody can make the console work for them.
#[tokio::test]
async fn nobody_is_signed_out_and_costs_session_nothing() {
    let rig = up().await;
    let two = || {
        page().with_header(
            "cookie",
            "__Host-sluis_console=a.b; __Host-sluis_console=a.c",
        )
    };
    let odd = || page().with_header("cookie", "__Host-sluis_console=\"a b\"");
    for o in [&page as &dyn Fn() -> CallOptions, &two, &odd] {
        for (method, r) in every(&rig, o).await {
            match method {
                "StartSignIn" | "SignOut" => assert!(r.is_ok(), "{method}"),
                "FinishSignIn" => assert_eq!(reason(r), "REASON_SIGN_IN_FAILED"),
                _ => assert_eq!(reason(r), "REASON_SIGNED_OUT", "{method}"),
            }
        }
    }
    assert_eq!(rig.fake.methods(), Vec::<&str>::new());
    // The declaration of the console was read once, two items, and not for each call.
    assert_eq!(*rig.fake.store_gets.lock().unwrap(), 2);
}

/// Every method that needs an operator gets a token for its own call and calls `session` with it. The token and the cookie are in no
/// answer, and no answer is kept.
#[tokio::test]
async fn each_call_has_a_token_of_its_own_and_the_browser_never_sees_it() {
    let rig = up().await;
    let got = every(&rig, signed_in).await;
    let mut tokens = 0;
    for (method, r) in got {
        if method == "FinishSignIn" {
            assert_eq!(reason(r), "REASON_SIGN_IN_FAILED");
            continue;
        }
        let (h, body) = r.unwrap_or_else(|e| panic!("{method}: {e:?}"));
        assert_eq!(h.get("cache-control").unwrap(), "no-store", "{method}");
        let all = format!("{h:?}{body}");
        assert!(
            !all.contains(TOKEN) && !all.contains(COOKIE),
            "{method}: {all}"
        );
        // What a page asks about the operator alone needs no token.
        if !matches!(method, "StartSignIn" | "SignOut" | "WhoAmI") {
            tokens += 1;
        }
        assert_eq!(
            h.contains_key("set-cookie"),
            matches!(method, "StartSignIn" | "SignOut"),
            "{method}"
        );
    }
    let seen = rig.fake.seen.lock().unwrap().clone();
    let asked: Vec<&Seen> = seen
        .iter()
        .filter(|s| s.method == "OperatorToken")
        .collect();
    assert_eq!(asked.len(), tokens);
    for s in &seen {
        if matches!(s.method, "OperatorToken" | "Operator" | "ConsoleSignOut") {
            assert_eq!(s.authorization, None, "{}", s.method);
            assert!(s.request.contains(COOKIE), "{}", s.method);
        } else {
            assert_eq!(
                s.authorization.as_deref(),
                Some("Bearer the.operator.token"),
                "{}",
                s.method
            );
            assert!(!s.request.contains(COOKIE), "{}", s.method);
        }
    }
    let owner: Vec<&str> = seen
        .iter()
        .map(|s| s.method)
        .filter(|m| *m != "OperatorToken")
        .collect();
    assert_eq!(
        owner,
        [
            "Operator",
            "ConsoleSignOut",
            "Operator",
            "ListPeople",
            "Operator",
            "GetPerson",
            "List",
            "ListPasskeys",
            "ListLogouts",
            "PrepareEnd",
            "ConfirmEnd",
            "PrepareHold",
            "ConfirmHold",
            "Release",
            "PrepareRemovePasskey",
            "ConfirmRemovePasskey"
        ],
        "and none of the calls that end or block in one step"
    );
}

/// When `session` gives no token, its owner's call is not made, and the page hears why in the words of the contract.
#[tokio::test]
async fn without_a_token_nothing_is_called() {
    use ErrorCode as C;
    let rig = up().await;
    for (code, word, want) in [
        (C::Unauthenticated, "cookie", "REASON_SIGNED_OUT"),
        (C::PermissionDenied, "step_up", "REASON_SIGN_IN_AGAIN"),
        (C::PermissionDenied, "rule", "REASON_NOT_ALLOWED"),
        (C::FailedPrecondition, "audience", "REASON_FAILED"),
        (C::Unavailable, "store", "REASON_UNAVAILABLE"),
    ] {
        rig.fake.refuse("OperatorToken", code, word);
        for (method, r) in every(&rig, signed_in).await {
            if matches!(
                method,
                "StartSignIn" | "SignOut" | "FinishSignIn" | "WhoAmI"
            ) {
                continue;
            }
            let e = r.unwrap_err();
            assert_eq!(refusal_reason(&e).unwrap(), want, "{method}");
            assert!(!format!("{e:?}").contains("secret.field"), "{e:?}");
        }
    }
    let about_a_person: Vec<&str> = rig
        .fake
        .methods()
        .into_iter()
        .filter(|m| !matches!(*m, "OperatorToken" | "Operator" | "ConsoleSignOut"))
        .collect();
    assert_eq!(about_a_person, Vec::<&str>::new());
}

/// When `session` does not say who the operator is, nobody is, and no list says that a person is not the operator.
#[tokio::test]
async fn without_the_operator_nobody_is_shown() {
    use ErrorCode as C;
    let rig = up().await;
    for (code, word, want) in [
        (C::Unauthenticated, "cookie", "REASON_SIGNED_OUT"),
        (C::PermissionDenied, "step_up", "REASON_SIGN_IN_AGAIN"),
        (C::PermissionDenied, "rule", "REASON_NOT_ALLOWED"),
        (C::Unavailable, "store", "REASON_UNAVAILABLE"),
    ] {
        rig.fake.refuse("Operator", code, word);
        for (method, r) in every(&rig, signed_in).await {
            if matches!(method, "WhoAmI" | "ListPeople" | "GetPerson") {
                let e = r.unwrap_err();
                assert_eq!(refusal_reason(&e).unwrap(), want, "{method}");
                assert!(!format!("{e:?}").contains("secret.field"), "{e:?}");
            }
        }
    }
    let seen = rig.fake.methods();
    assert!(!seen.contains(&"ListPeople") && !seen.contains(&"GetPerson"));
}

/// What `session` refuses with the token in hand reaches the page as a reason, and as nothing else.
#[tokio::test]
async fn a_refusal_of_the_owner_has_its_reason() {
    use ErrorCode as C;
    let rig = up().await;
    for (method, code, word, want) in [
        (
            "ConfirmEnd",
            C::FailedPrecondition,
            "handle",
            "REASON_OUTDATED",
        ),
        ("ConfirmHold", C::FailedPrecondition, "self", "REASON_SELF"),
        (
            "PrepareHold",
            C::InvalidArgument,
            "reason",
            "REASON_INVALID",
        ),
        (
            "PrepareRemovePasskey",
            C::NotFound,
            "passkey",
            "REASON_GONE",
        ),
        ("Release", C::NotFound, "person", "REASON_NOT_ALLOWED"),
        // Nobody has signed in with this account, or the operator may not list people: a page is not told which.
        ("GetPerson", C::NotFound, "person", "REASON_NOT_ALLOWED"),
        (
            "GetPerson",
            C::PermissionDenied,
            "rule",
            "REASON_NOT_ALLOWED",
        ),
        (
            "PrepareEnd",
            C::PermissionDenied,
            "step_up",
            "REASON_SIGN_IN_AGAIN",
        ),
        (
            "ListPeople",
            C::PermissionDenied,
            "rule",
            "REASON_NOT_ALLOWED",
        ),
    ] {
        rig.fake.refuse(method, code, word);
        let r = every(&rig, signed_in)
            .await
            .into_iter()
            .find(|(m, _)| *m == method)
            .unwrap()
            .1;
        let e = r.unwrap_err();
        assert_eq!(refusal_reason(&e).unwrap(), want, "{method}");
        assert!(
            !format!("{e:?}").contains(TOKEN) && !format!("{e:?}").contains("secret.field"),
            "{e:?}"
        );
    }
}

fn header_values(h: &HeaderMap, name: &str) -> Vec<String> {
    h.get_all(name)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// The whole way: StartSignIn gives the address and the cookie, FinishSignIn takes both back and redeems the code with the verifier that
/// never left the browser's cookie.
///
/// verifies: REQ-SEC-041
#[tokio::test]
async fn an_operator_signs_in() {
    let rig = up().await;
    let started = rig
        .operator
        .start_sign_in_with_options(api::StartSignInRequest::default(), page())
        .await
        .unwrap();
    let set = header_values(started.headers(), "set-cookie");
    assert_eq!(set.len(), 1);
    let flow = set[0].split_once(';').unwrap().0.to_owned();
    let (state, verifier) = flow.split_once('=').unwrap().1.split_once('.').unwrap();
    let url = started.into_owned().url;
    assert!(
        url.starts_with("https://sluis.example.org/authorize?"),
        "{url}"
    );
    assert!(
        url.contains(&format!("&state={state}&")) && !url.contains(verifier),
        "{url}"
    );

    // The state of somebody else's sign-in is refused, and the code is not used up.
    let o = || page().with_header("cookie", flow.clone());
    let wrong = "b".repeat(43);
    assert_eq!(
        reason(
            rig.operator
                .finish_sign_in_with_options(finish(&wrong), o())
                .await
        ),
        "REASON_SIGN_IN_FAILED"
    );
    assert_eq!(rig.fake.methods(), Vec::<&str>::new());

    let done = rig
        .operator
        .finish_sign_in_with_options(finish(state), o())
        .await
        .unwrap();
    assert_eq!(
        header_values(done.headers(), "set-cookie"),
        [
            SET_COOKIE.to_owned(),
            "__Host-sluis_console_signin=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
                .to_owned()
        ]
    );
    let seen = rig.fake.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    for part in ["the-code", verifier, "https://console.example.org/callback"] {
        assert!(seen[0].request.contains(part), "{part}");
    }
}

/// A code that `session` refuses sets no cookie, and neither does an answer of `session` that is no cookie of the console.
#[tokio::test]
async fn a_failed_sign_in_sets_no_cookie() {
    use ErrorCode as C;
    let rig = up().await;
    let state = "s".repeat(43);
    let o = || {
        page().with_header(
            "cookie",
            format!("__Host-sluis_console_signin={state}.{}", "v".repeat(43)),
        )
    };
    let run = || {
        rig.operator
            .finish_sign_in_with_options(finish(&state), o())
    };
    for (code, word, want) in [
        (C::PermissionDenied, "sign_in", "REASON_SIGN_IN_FAILED"),
        (C::PermissionDenied, "step_up", "REASON_SIGN_IN_AGAIN"),
        (C::Unavailable, "store", "REASON_UNAVAILABLE"),
        (C::FailedPrecondition, "console", "REASON_FAILED"),
    ] {
        rig.fake.refuse("ConsoleSignIn", code, word);
        let e = run().await.unwrap_err();
        assert_eq!(refusal_reason(&e).unwrap(), want);
        assert!(!e.response_headers().contains_key("set-cookie"));
    }
    rig.fake.errors.lock().unwrap().clear();
    *rig.fake.set_cookie.lock().unwrap() =
        Some("__Host-sluis_session=a.b; Path=/; Secure; HttpOnly; SameSite=Strict".into());
    assert_eq!(reason(run().await), "REASON_FAILED");
}

/// Signing out ends the sign-in at `session`, takes both cookies away, and points at the page of sluis that ends the rest. It is the
/// same for the browser when policy gives no right to end the sign-in, and when there is none.
#[tokio::test]
async fn an_operator_signs_out() {
    let rig = up().await;
    for (options, not_ended, asked) in [
        (signed_in(), false, vec!["ConsoleSignOut"]),
        (signed_in(), true, vec!["ConsoleSignOut"]),
        (page(), false, vec![]),
    ] {
        rig.fake.seen.lock().unwrap().clear();
        *rig.fake.not_ended.lock().unwrap() = not_ended;
        let r = rig
            .operator
            .sign_out_with_options(api::SignOutRequest::default(), options)
            .await
            .unwrap();
        assert_eq!(
            header_values(r.headers(), "set-cookie"),
            [
                "__Host-sluis_console=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
                "__Host-sluis_console_signin=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            ]
        );
        assert_eq!(r.into_owned().url, "https://sluis.example.org/signout");
        assert_eq!(rig.fake.methods(), asked);
    }
}

/// When `session` does not end the sign-in, the page hears it, and the browser keeps the cookie with which the operator tries again.
#[tokio::test]
async fn a_sign_out_that_did_not_happen_is_not_said_to_have() {
    let rig = up().await;
    rig.fake
        .refuse("ConsoleSignOut", ErrorCode::Unavailable, "store");
    let e = rig
        .operator
        .sign_out_with_options(api::SignOutRequest::default(), signed_in())
        .await
        .unwrap_err();
    assert_eq!(refusal_reason(&e).unwrap(), "REASON_UNAVAILABLE");
    assert!(!e.response_headers().contains_key("set-cookie"));
}

/// Who the operator is comes from `session`, and the installation from its configuration.
#[tokio::test]
async fn who_am_i_names_the_operator_and_the_installation() {
    let rig = up().await;
    let ask = || {
        rig.operator
            .who_am_i_with_options(api::WhoAmIRequest::default(), signed_in())
    };
    let r = ask().await.unwrap().into_owned();
    assert_eq!(
        (
            r.installation.as_str(),
            r.name.as_str(),
            r.email.as_str(),
            r.accounts.as_slice()
        ),
        (
            "sluis.example.org",
            "Alice",
            "alice@example.org",
            ["other/7".to_owned(), "workforce/alice".to_owned()].as_slice()
        )
    );
    assert_eq!(
        (
            r.proved_at.seconds,
            r.fresh_until.seconds,
            r.ends_at.seconds
        ),
        (100, 1000, 9000)
    );

    // What `session` does not know stays unknown, and is not "now" or empty in another way.
    *rig.fake.me.lock().unwrap() = session::OperatorResponse::default();
    let r = ask().await.unwrap().into_owned();
    assert!(
        r.accounts.is_empty()
            && r.fresh_until.is_unset()
            && r.proved_at.is_unset()
            && r.ends_at.is_unset()
    );
}

fn known(person: &str, name: &str, held: bool) -> persons::KnownPerson {
    persons::KnownPerson {
        person: person.into(),
        name: name.into(),
        email: format!("{name}@example.org"),
        seen_at: at(1).into(),
        held,
        ..Default::default()
    }
}

/// The list of the people has the blocks when the operator may read them. When they cannot be read, that somebody is blocked stays, and
/// by whom is unknown.
#[tokio::test]
async fn the_people_and_their_blocks() {
    let rig = up().await;
    let list = || {
        rig.people
            .list_people_with_options(api::ListPeopleRequest::default(), signed_in())
    };
    *rig.fake.people.lock().unwrap() = persons::ListPeopleResponse {
        people: vec![
            known("workforce/alice", "Alice", false),
            known("workforce/bob", "Bob", false),
        ],
        more: true,
        unnamed: 3,
        unreadable: 4,
        ..Default::default()
    };
    let r = list().await.unwrap().into_owned();
    assert!(r.more && r.unnamed == 3 && r.unreadable == 4 && r.as_of.is_set());
    assert!(
        !rig.fake.methods().contains(&"ListHolds"),
        "nobody is blocked, so nobody is asked about"
    );
    let alice = &r.people[0];
    assert_eq!(
        (
            alice.account.as_str(),
            alice.name.as_str(),
            alice.email.as_str()
        ),
        ("workforce/alice", "Alice", "Alice@example.org")
    );
    assert_eq!(alice.blocked, api::Blocked::BLOCKED_NO);
    assert_eq!(
        (alice.you, r.people[1].you),
        (true, false),
        "a page offers the operator no block of themself"
    );
    assert!(
        alice.sign_ins.is_none() && alice.agents.is_none(),
        "unknown, and not 0"
    );

    rig.fake.people.lock().unwrap().people[1].held = true;
    *rig.fake.holds.lock().unwrap() = persons::ListHoldsResponse {
        holds: vec![persons::HeldPerson {
            person: "workforce/bob".into(),
            held_by: vec!["nobody/7".into(), "workforce/alice".into()],
            held_at: at(50).into(),
            reason: "left the company".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    // Held between the two readings: who is listed as not blocked has no block.
    let late = persons::HeldPerson {
        person: "workforce/alice".into(),
        ..Default::default()
    };
    rig.fake.holds.lock().unwrap().holds.push(late);
    let r = list().await.unwrap().into_owned();
    let bob = &r.people[1];
    assert_eq!(bob.blocked, api::Blocked::BLOCKED_YES);
    assert!(r.people[0].hold.is_unset());
    assert_eq!(
        (
            bob.hold.reason.as_str(),
            bob.hold.held_by_name.as_str(),
            bob.hold.held_by.len()
        ),
        ("left the company", "Alice", 2)
    );

    rig.fake
        .refuse("ListHolds", ErrorCode::PermissionDenied, "rule");
    let r = list().await.unwrap().into_owned();
    assert_eq!(r.people[1].blocked, api::Blocked::BLOCKED_YES);
    assert!(r.people[1].hold.is_unset());
}

/// One person is one question about that person, and never the list of everybody.
#[tokio::test]
async fn one_person() {
    let rig = up().await;
    let get = |p: &str| {
        let q = api::GetPersonRequest {
            person: p.into(),
            ..Default::default()
        };
        rig.people.get_person_with_options(q, signed_in())
    };
    let is = |p: persons::KnownPerson| {
        *rig.fake.one.lock().unwrap() = session::GetPersonResponse {
            person: p.into(),
            ..Default::default()
        };
    };
    assert_eq!(reason(get("").await), "REASON_INVALID");
    assert_eq!(rig.fake.methods(), ["OperatorToken"]);

    let bob = get(PERSON).await.unwrap().into_owned();
    assert_eq!(
        (
            bob.person.account.as_str(),
            bob.person.name.as_str(),
            bob.person.email.as_str(),
            bob.person.seen_at.seconds
        ),
        (PERSON, "Bob", "Bob@example.org", 1)
    );
    assert_eq!(bob.person.blocked, api::Blocked::BLOCKED_NO);
    assert!(!bob.person.you && bob.person.hold.is_unset() && bob.as_of.is_set());
    let seen = rig.fake.seen.lock().unwrap().clone();
    assert!(seen.last().unwrap().request.contains(PERSON));
    assert!(
        !seen
            .iter()
            .any(|s| matches!(s.method, "ListPeople" | "ListHolds"))
    );

    is(known("workforce/alice", "Alice", false));
    let alice = get("workforce/alice").await.unwrap().into_owned();
    assert!(alice.person.you);

    // Blocked: by whom and why, and the name of who set it only when that is the operator who asks.
    is(known(PERSON, "Bob", true));
    let block = |person: &str, by: &str| persons::HeldPerson {
        person: person.into(),
        held_by: vec![by.into()],
        held_at: at(50).into(),
        reason: format!("the reason of {person}"),
        ..Default::default()
    };
    for (by, name) in [("workforce/alice", "Alice"), ("workforce/carol", "")] {
        *rig.fake.holds.lock().unwrap() = persons::ListHoldsResponse {
            holds: vec![block("workforce/mallory", by), block(PERSON, by)],
            ..Default::default()
        };
        let bob = get(PERSON).await.unwrap().into_owned().person;
        assert_eq!(bob.blocked, api::Blocked::BLOCKED_YES);
        assert_eq!(
            (
                bob.hold.reason.as_str(),
                bob.hold.held_by_name.as_str(),
                bob.hold.held_by.as_slice()
            ),
            (
                "the reason of workforce/bob",
                name,
                [by.to_owned()].as_slice()
            )
        );
    }
    rig.fake
        .refuse("ListHolds", ErrorCode::PermissionDenied, "rule");
    let bob = get(PERSON).await.unwrap().into_owned().person;
    assert_eq!(bob.blocked, api::Blocked::BLOCKED_YES);
    assert!(bob.hold.is_unset(), "by whom and why is unknown");

    // An answer without a person is a fault, and not somebody who is not blocked.
    *rig.fake.one.lock().unwrap() = session::GetPersonResponse::default();
    assert_eq!(reason(get(PERSON).await), "REASON_FAILED");
}

#[tokio::test]
async fn the_sign_ins_agents_passkeys_and_logouts_of_a_person() {
    let rig = up().await;
    let q = api::ListSignInsRequest {
        person: PERSON.into(),
        ..Default::default()
    };
    let r = rig
        .people
        .list_sign_ins_with_options(q, signed_in())
        .await
        .unwrap()
        .into_owned();
    assert_eq!(r.list, "l.ist");
    assert!(
        r.more_sign_ins && r.more_programs && r.more_agents && r.unreadable && r.as_of.is_set()
    );
    let numbers: Vec<u32> = r.sign_ins.iter().map(|s| s.number).collect();
    assert_eq!(
        numbers,
        [1, 2, 3],
        "the numbers are the places in the list of session"
    );
    let s = &r.sign_ins[0];
    assert_eq!(s.proof, api::Proof::PROOF_PASSKEY);
    assert_eq!(r.sign_ins[1].proof, api::Proof::PROOF_PROVIDER);
    assert_eq!((s.ended, s.sessions), (false, 3));
    let e = &r.sign_ins[2];
    assert_eq!((e.ended, e.sessions, e.programs.len()), (true, 1, 1));
    assert_eq!(
        e.proof,
        api::Proof::PROOF_UNSPECIFIED,
        "nothing says how the person of an ended sign-in proved who they are"
    );
    assert!(e.started_at.is_unset() && e.ends_at.is_unset() && e.proved_at.is_unset());
    assert_eq!(
        (s.started_at.seconds, s.ends_at.seconds, s.proved_at.seconds),
        (10, 90, 20)
    );
    assert_eq!(
        (
            s.programs.len(),
            s.programs[1].program.client.as_str(),
            s.programs[1].renewed_at.seconds
        ),
        (2, "wiki", 30)
    );
    assert_eq!(s.programs[1].program.name, "The wiki");
    let a = &r.agents[0];
    assert_eq!(
        (
            a.number,
            a.program.client.as_str(),
            a.program.name.as_str(),
            a.service.client.as_str(),
            a.service.name.as_str()
        ),
        (1, "helper", "The helper", "mail", "The mail")
    );
    assert_eq!(
        (
            a.allowed_at.seconds,
            a.ends_at.seconds,
            a.renewed_at.seconds
        ),
        (11, 91, 31)
    );
    let may = |a: &api::Agent| -> Vec<(String, String, bool)> {
        a.may
            .iter()
            .map(|p| (p.scope.clone(), p.text.clone(), p.changes))
            .collect()
    };
    let one = |scope: &str, text: &str, changes| (scope.to_owned(), text.to_owned(), changes);
    assert_eq!(
        may(a),
        [
            one("mail.read", "Read your mail", false),
            one("mail.send", "Send mail as you", true)
        ]
    );
    let gone = &r.agents[1];
    assert!(gone.program.name.is_empty() && gone.service.name.is_empty());
    assert_eq!(
        may(gone),
        [one("mail.read", "", false), one("mail.send", "", true)],
        "no text rather than that of another scope, and every scope is there"
    );

    let q = api::ListPasskeysRequest {
        person: PERSON.into(),
        ..Default::default()
    };
    let r = rig
        .people
        .list_passkeys_with_options(q, signed_in())
        .await
        .unwrap()
        .into_owned();
    use api::PasskeyKind as K;
    let kinds: Vec<_> = r.passkeys.iter().map(|p| p.kind).collect();
    assert_eq!(
        kinds,
        [
            K::PASSKEY_KIND_HARDWARE,
            K::PASSKEY_KIND_SYNCED,
            K::PASSKEY_KIND_UNSPECIFIED
        ]
    );
    assert!(
        r.passkeys[0].last_used_at.is_unset()
            && r.passkeys[0].added_at.seconds == 5
            && r.as_of.is_set()
    );

    let q = api::ListLogoutsRequest {
        person: PERSON.into(),
        ..Default::default()
    };
    let r = rig
        .people
        .list_logouts_with_options(q, signed_in())
        .await
        .unwrap()
        .into_owned();
    use api::Told as T;
    let told: Vec<_> = r.logouts.iter().map(|l| l.told).collect();
    assert_eq!(
        told,
        [
            T::TOLD_YES,
            T::TOLD_NOT_YET,
            T::TOLD_GIVEN_UP,
            T::TOLD_NO_ADDRESS,
            T::TOLD_UNSPECIFIED
        ]
    );
    let l = &r.logouts[0];
    assert_eq!(
        (
            l.ended_at.seconds,
            l.decided_at.seconds,
            l.next_at.seconds,
            l.attempts
        ),
        (40, 41, 42, 3)
    );
    assert_eq!(
        (l.program.client.as_str(), l.program.name.as_str()),
        ("mail", "The mail")
    );
    assert!(r.more && r.as_of.is_set());
}

/// What a page asks to end reaches `session` as that and nothing wider, and a request that names nothing ends nothing.
#[tokio::test]
async fn an_ending_names_what_ends() {
    let rig = up().await;
    let run = |target: Option<Target>| {
        let q = api::PrepareEndRequest {
            person: PERSON.into(),
            target,
            list: "l.ist".into(),
            ..Default::default()
        };
        rig.people.prepare_end_with_options(q, signed_in())
    };
    for nothing in [
        None,
        Some(Target::All(false)),
        Some(Target::SignIn(0)),
        Some(Target::Agent(0)),
    ] {
        assert_eq!(reason(run(nothing).await), "REASON_INVALID");
    }
    assert!(!rig.fake.methods().contains(&"PrepareEnd"));
    for (target, want) in [
        (Target::All(true), (true, 0, 0)),
        (Target::SignIn(2), (false, 2, 0)),
        (Target::Agent(3), (false, 0, 3)),
    ] {
        run(Some(target)).await.unwrap();
        let last = rig.fake.seen.lock().unwrap().last().unwrap().clone();
        let q = session::PrepareEndRequest {
            person: PERSON.into(),
            list: "l.ist".into(),
            all: want.0,
            session: want.1,
            agent: want.2,
            ..Default::default()
        };
        assert_eq!(last.request, format!("{q:?}"));
    }

    let r = run(Some(Target::All(true))).await.unwrap().into_owned();
    assert_eq!(
        (r.handle.as_str(), r.expires_at.seconds, r.more),
        ("h.end", 300, true)
    );
    assert_eq!(
        (
            r.sign_ins[0].number,
            r.sign_ins[0].sessions,
            r.agents[0].number
        ),
        (0, 5, 0)
    );
    // mail and wiki under the sign-in, wiki again and phone beside it: three programs.
    assert_eq!(
        (r.programs_end, r.sessions_end, r.programs.len()),
        (3, 7, 2)
    );
    assert_eq!((r.sign_ins_stay, r.agents_stay, r.sessions_stay), (1, 2, 3));
    assert_eq!(r.tokens_work_for.seconds, 600);
    assert_eq!(
        (
            r.programs[0].program.name.as_str(),
            r.agents[0].program.name.as_str(),
            r.agents[0].may[1].text.as_str()
        ),
        ("The wiki", "The helper", "Send mail as you")
    );

    let q = api::ConfirmEndRequest {
        person: PERSON.into(),
        handle: "h.end".into(),
        ..Default::default()
    };
    let r = rig
        .people
        .confirm_end_with_options(q, signed_in())
        .await
        .unwrap()
        .into_owned();
    assert_eq!(
        (
            r.sign_ins_ended,
            r.sessions_ended,
            r.agents_ended,
            r.left,
            r.incomplete,
            r.sessions_not_shown
        ),
        (1, 2, 3, 4, true, 5)
    );
}

#[tokio::test]
async fn a_block_and_a_passkey_take_two_steps() {
    let rig = up().await;
    let o = signed_in;
    let q = api::PrepareHoldRequest {
        person: PERSON.into(),
        reason: "left".into(),
        ..Default::default()
    };
    let r = rig
        .people
        .prepare_hold_with_options(q, o())
        .await
        .unwrap()
        .into_owned();
    assert_eq!((r.handle.as_str(), r.expires_at.seconds), ("h.hold", 300));
    let q = api::ConfirmHoldRequest {
        person: PERSON.into(),
        handle: r.handle,
        ..Default::default()
    };
    let r = rig
        .people
        .confirm_hold_with_options(q, o())
        .await
        .unwrap()
        .into_owned();
    assert!(r.already_held && r.record_missing);
    let q = api::PrepareRemovePasskeyRequest {
        person: PERSON.into(),
        passkey: "kkkkkkkk".into(),
        ..Default::default()
    };
    let r = rig
        .people
        .prepare_remove_passkey_with_options(q, o())
        .await
        .unwrap()
        .into_owned();
    assert_eq!(
        (r.handle.as_str(), r.passkey.id.len(), r.passkeys_stay),
        ("h.key", 52, 2)
    );
    let q = api::ConfirmRemovePasskeyRequest {
        person: PERSON.into(),
        handle: r.handle,
        ..Default::default()
    };
    let r = rig
        .people
        .confirm_remove_passkey_with_options(q, o())
        .await
        .unwrap()
        .into_owned();
    assert!(r.incomplete && r.passkeys_left == 2);
    let q = api::ReleaseRequest {
        person: PERSON.into(),
        ..Default::default()
    };
    assert!(
        rig.people
            .release_with_options(q, o())
            .await
            .unwrap()
            .into_owned()
            .not_held
    );
    let seen = rig.fake.seen.lock().unwrap().clone();
    for (method, part) in [
        ("PrepareHold", "left"),
        ("ConfirmHold", "h.hold"),
        ("PrepareRemovePasskey", "kkkkkkkk"),
        ("ConfirmRemovePasskey", "h.key"),
        ("Release", PERSON),
    ] {
        let s = seen.iter().find(|s| s.method == method).unwrap();
        assert!(
            s.request.contains(part) && s.request.contains(PERSON),
            "{method}: {}",
            s.request
        );
    }
}

/// `session` that hangs holds a page for the limit and no longer.
#[tokio::test]
async fn a_session_that_hangs_is_unavailable() {
    let rig = up_with(Duration::from_millis(200)).await;
    for method in ["OperatorToken", "Operator", "ListPeople"] {
        *rig.fake.hangs.lock().unwrap() = Some(method);
        let r = tokio::time::timeout(
            Duration::from_secs(3),
            rig.people
                .list_people_with_options(api::ListPeopleRequest::default(), signed_in()),
        )
        .await
        .expect("the console waited longer than its limit");
        assert_eq!(reason(r), "REASON_UNAVAILABLE", "{method}");
    }
}

/// Every call of `session` is told the console's own limit, also when the page's call has more time.
#[tokio::test]
async fn session_is_told_the_limit_of_the_console() {
    let limit = Duration::from_secs(5);
    let rig = up_with(limit).await;
    every(&rig, || signed_in().with_timeout(Duration::from_secs(60))).await;
    let seen = rig.fake.seen.lock().unwrap().clone();
    assert!(seen.len() > 20, "{}", seen.len());
    for s in seen {
        assert!(
            s.told.is_some_and(|t| t <= limit),
            "{}: {:?}",
            s.method,
            s.told
        );
    }
}

/// An ending that does not get ready is told as one that is incomplete, with its numbers. The times are a tenth of the real ones: `entry`
/// gives 2.5 s, the console 2 s, and `session` stops 0.3 s before the end.
#[tokio::test]
async fn a_long_ending_says_what_it_did() {
    let rig = up_with(Duration::from_secs(2)).await;
    *rig.fake.margin.lock().unwrap() = Some(Duration::from_millis(300));
    let q = api::ConfirmEndRequest {
        person: PERSON.into(),
        handle: "h.end".into(),
        ..Default::default()
    };
    let r = rig
        .people
        .confirm_end_with_options(q, signed_in().with_timeout(Duration::from_millis(2500)))
        .await
        .unwrap()
        .into_owned();
    assert!(r.incomplete);
    assert_eq!((r.sign_ins_ended, r.left), (1, 4));
}

/// The three limits of a long ending are in three programs, and hold only in their order: `session` stops, then the console gives up, then
/// `entry` does. Whoever changes one of them comes here, and looks at the other two.
#[test]
fn the_limits_of_session_console_and_entry_are_in_order() {
    let number = |file: &str, before: &str, after: &str| -> u64 {
        let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(file);
        let text = std::fs::read_to_string(&at).unwrap();
        let found: Vec<_> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix(before)?.strip_suffix(after))
            .collect();
        assert_eq!(found.len(), 1, "{before:?} in {file}");
        found[0].parse().unwrap()
    };
    let secs = ("Duration = Duration::from_secs(", ");");
    let entry = |name: &str| {
        number(
            "entry/src/handler.rs",
            &format!("const {name}: {}", secs.0),
            secs.1,
        )
    };
    let margin = number(
        "session/internal/sessiond/signins.go",
        "requestMargin = ",
        " * time.Second",
    );
    let console = console::owner::CALL.as_secs();
    let (call, request) = (entry("CALL"), entry("REQUEST"));
    assert_eq!((margin, console, call, request), (3, 20, 25, 30));
    // The answer of `session` has the margin to get to the console, and that of the console has a second at least to get to `entry`.
    assert!(margin >= 1 && console > margin, "session stops first");
    assert!(console < call, "the console gives up before entry");
    assert!(call < request, "entry answers itself");
}

/// Callers of a store@ that hangs hear so after one time limit, and not each after the limit of all before it.
#[tokio::test]
async fn a_store_that_hangs_holds_each_caller_for_one_limit() {
    let rig = up().await;
    *rig.fake.store_hangs.lock().unwrap() = true;
    let limit = Duration::from_millis(400);
    let config = Config::new(&dial(&rig.dir.path().join("store.sock")))
        .unwrap()
        .with_limit(limit);
    let begun = std::time::Instant::now();
    let c = &config;
    let all = tokio::join!(
        c.console(),
        c.console(),
        c.console(),
        c.console(),
        c.console(),
        c.console(),
        c.console(),
        c.console()
    );
    let took = begun.elapsed();
    let all: [_; 8] = all.into();
    for r in all {
        assert_eq!(reason(r), "REASON_UNAVAILABLE");
    }
    assert!(took >= limit && took < 3 * limit, "{took:?}");
    // The next one reads again, and gets its answer when the store@ is back.
    *rig.fake.store_hangs.lock().unwrap() = false;
    assert_eq!(config.console().await.unwrap().origin, ORIGIN);
}

/// A cookie of the console that is no good does not stop a new sign-in, and the browser loses it. A good one stays where it is.
#[tokio::test]
async fn a_bad_cookie_is_taken_away_when_a_sign_in_begins() {
    let rig = up().await;
    let gone = "__Host-sluis_console=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";
    let bad = [
        "__Host-sluis_console=a.b; __Host-sluis_console=a.c",
        "__Host-sluis_console=",
        "__Host-sluis_console=not good",
    ];
    for cookie in bad {
        let o = || page().with_header("cookie", cookie);
        assert_eq!(
            reason(
                rig.operator
                    .who_am_i_with_options(api::WhoAmIRequest::default(), o())
                    .await
            ),
            "REASON_SIGNED_OUT",
            "{cookie}"
        );
        let started = rig
            .operator
            .start_sign_in_with_options(api::StartSignInRequest::default(), o())
            .await
            .unwrap();
        let set = header_values(started.headers(), "set-cookie");
        assert_eq!(set.len(), 2, "{cookie}");
        assert!(set[0].starts_with("__Host-sluis_console_signin="));
        assert_eq!(set[1], gone, "{cookie}");
    }
    let started = rig
        .operator
        .start_sign_in_with_options(api::StartSignInRequest::default(), signed_in())
        .await
        .unwrap();
    assert_eq!(header_values(started.headers(), "set-cookie").len(), 1);
    assert_eq!(rig.fake.methods(), Vec::<&str>::new());
}

/// An installation that declares no console has none, whoever asks. A store@ that does not answer is not that.
#[tokio::test]
async fn an_installation_without_a_console_serves_nothing() {
    let rig = up().await;
    *rig.fake.store_fails.lock().unwrap() = true;
    for (method, r) in every(&rig, signed_in).await {
        assert_eq!(reason(r), "REASON_UNAVAILABLE", "{method}");
    }
    *rig.fake.store_fails.lock().unwrap() = false;
    rig.fake.client.lock().unwrap().clear();
    for (method, r) in every(&rig, signed_in).await {
        let e = r.unwrap_err();
        assert_eq!(
            (e.code, refusal_reason(&e).unwrap().as_str()),
            (ErrorCode::Unimplemented, "REASON_FAILED"),
            "{method}"
        );
    }
    assert_eq!(rig.fake.methods(), Vec::<&str>::new());
}
