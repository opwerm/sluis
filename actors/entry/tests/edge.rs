#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `entry` over its real Unix socket, with in-process fake `session`, `exchange`, `store@` and
//! audit transport servers (test code only; every call between them is Connect over `proto/`).
//! The fakes name the test process as the caller `entry` through the kit's test identities.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use buffa::Message as _;
use connectrpc::error::ErrorCode;
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream};
use entry::{Config, Front, Outside, Sockets};
use serde_json::Value;
use sluis_kit::{Allow, Identities, ServerConfig, refusal};
use sluis_proto::atoom::transport::v1alpha1::{
    AckRequest, AckResponse, EmitRequest, EmitResponse, ReceiveRequest, ReceiveResponse,
    TransportService, TransportServiceExt,
};
use sluis_proto::sluis::config::v2alpha1::{
    Boundary, InstallationClient, KeyPlan, NodeSlotMap, RateBound, RateLimit, SlotKey,
};
use sluis_proto::sluis::console::v2alpha1 as consolepb;
use sluis_proto::sluis::console::v2alpha1::{
    OperatorService, OperatorServiceExt, PeopleService, PeopleServiceExt,
};
use sluis_proto::sluis::entry::v2alpha1::RateWindow;
use sluis_proto::sluis::exchange::v2alpha1::{
    ExchangeService, ExchangeServiceExt, KeyRequest, TokenExchangeRequest,
};
use sluis_proto::sluis::key::v2alpha1::KeyRevocation;
use sluis_proto::sluis::key::v2alpha1::{
    KeyService, KeyServiceExt, MacRequest, MacResponse, OpenGrantRequest, OpenGrantResponse,
    OpenRequest, OpenResponse, PublicKeyRequest, PublicKeyResponse, PutCertificateRequest,
    PutCertificateResponse, SealGrantRequest, SealGrantResponse, SealRequest, SealResponse,
    SignRequest, SignResponse, TokenKeyRequest, TokenKeyResponse,
};
use sluis_proto::sluis::kv::v2alpha1 as kvpb;
use sluis_proto::sluis::kv::v2alpha1::{KvService, KvServiceExt};
use sluis_proto::sluis::persons::v2alpha1 as personspb;
use sluis_proto::sluis::persons::v2alpha1::{PersonsService, PersonsServiceExt};
use sluis_proto::sluis::reader::v2alpha1::{
    Hit, ReaderService, ReaderServiceExt, SearchRequest, SearchResponse,
};
use sluis_proto::sluis::session::v2alpha1::{
    AgentConsentDecisionRequest, AuthorizeRequest, CallbackRequest, DeviceAuthorizationRequest,
    DeviceDecisionRequest, DeviceLookupRequest, DevicePageRequest, EndSessionRequest,
    PasskeyAddRequest, PasskeyRegisterRequest, PasskeySignInRequest, RevokeRequest, SessionService,
    SessionServiceExt, SessionsEndRequest, SessionsPageRequest, SignOutPageRequest, SignOutRequest,
    TokenRequest, UserInfoRequest,
};
use sluis_proto::sluis::sessions::v2alpha1 as sessionspb;
use sluis_proto::sluis::sessions::v2alpha1::{SessionsService, SessionsServiceExt};
use sluis_proto::sluis::signer::v2alpha1::{SigningKey, SigningRing};
use sluis_proto::sluis::store::v2alpha1::{
    GetRequest, GetResponse, GetSignedConfigRequest, GetSignedConfigResponse, Item, ListRequest,
    ListResponse, StoreService, StoreServiceExt, Verb, WatchRequest, WatchResponse, WriteRequest,
    WriteResponse,
};
use sluis_proto::sluis::r#type::v2alpha1::{Address, Header, HttpReply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ISSUER: &str = "https://sluis.dev.local.test";

// ---------------------------------------------------------------- the fakes

#[derive(Default)]
struct Calls {
    authorize: Vec<AuthorizeRequest>,
    callback: Vec<CallbackRequest>,
    token: Vec<TokenRequest>,
    userinfo: Vec<UserInfoRequest>,
    revoke: Vec<RevokeRequest>,
    device: Vec<DeviceAuthorizationRequest>,
    device_page: Vec<DevicePageRequest>,
    sign_out_page: Vec<SignOutPageRequest>,
    sign_out: Vec<SignOutRequest>,
    sessions_page: Vec<SessionsPageRequest>,
    sessions_end: Vec<SessionsEndRequest>,
    end_session: Vec<EndSessionRequest>,
    device_lookup: Vec<DeviceLookupRequest>,
    device_decision: Vec<DeviceDecisionRequest>,
    agent_consent: Vec<AgentConsentDecisionRequest>,
    passkey_add: Vec<PasskeyAddRequest>,
    passkey_register: Vec<PasskeyRegisterRequest>,
    passkey_signin: Vec<PasskeySignInRequest>,
    exchange: Vec<TokenExchangeRequest>,
    /// The requests for a storage key.
    key: Vec<KeyRequest>,
    search: Vec<SearchRequest>,
    /// Every call of `kv`: the method and the request, and the `Authorization` header it came with.
    kv: Vec<(String, Option<String>)>,
    sessions: Vec<(String, Option<String>)>,
    /// The calls at `console`: the method, the request and the headers.
    console: Vec<(&'static str, String, http::HeaderMap)>,
}

#[derive(Default)]
struct Fake {
    calls: Mutex<Calls>,
    /// The reply of the next call; `None` is a plain 200.
    reply: Mutex<Option<HttpReply>>,
    /// The error of the next call.
    error: Mutex<Option<(ErrorCode, &'static str)>>,
    store_fails: Mutex<bool>,
    /// The kids `KeyRevocation` lists, and whether reading the kind fails.
    revoked: Mutex<Vec<String>>,
    revocations_fail: Mutex<bool>,
    store_gets: Mutex<usize>,
    /// A key that the ring lists in addition, once a test has written it.
    extra_kid: Mutex<Option<String>>,
    /// The key set of a production boundary, whose KeyPlan lists the RSA key of the ring alone.
    production: std::sync::atomic::AtomicBool,
    /// An RS256 key of the ring: its kid and its state. `None` is a ring with none.
    rsa: Mutex<Option<(String, String)>>,
    /// The issuer of the `Boundary` that store@ holds; `None` is [`ISSUER`].
    issuer: Mutex<Option<String>>,
    /// `Boundary.device_verification_client`; empty, the default, is the approval page off.
    device_client: Mutex<String>,
    /// `Boundary.edge`; empty, the default, is no edge declared.
    edge: Mutex<String>,
    emitted: Mutex<Vec<Value>>,
    /// The `RateBound` item that store@ holds; `None` is no document (every limit is its default).
    rate_bound: Mutex<Option<RateBound>>,
    /// The ids of the `InstallationClient` items; `None` is `sluis-cli`, `app-a` and `app-b`.
    clients: Mutex<Option<Vec<String>>>,
    /// The `RateWindow` items: id -> (value as stored, version, ttl of the last write).
    windows: Mutex<Windows>,
    /// Every write of a `RateWindow`: (verb, id).
    window_writes: Mutex<Vec<(String, String)>>,
    /// Reads of an `RateWindow` that is not there: the refusal store@ audits.
    window_misses: Mutex<usize>,
    /// store@ fails every call that touches `RateWindow`.
    windows_fail: Mutex<bool>,
    /// store@ answers no write of a `RateWindow`.
    windows_hang: Mutex<bool>,
    /// key@ fails every call.
    key_fails: Mutex<bool>,
    macs: Mutex<Vec<MacRequest>>,
}

/// The `RateWindow` items: id -> (value, version, ttl).
type Windows = std::collections::BTreeMap<String, (Vec<u8>, u64, Duration)>;

/// The key of the keyed hash the fake key@ makes: a test value, not a real key.
const MAC_KEY: &[u8] = b"a test key of the fake key service, 48 bytes long...";

fn fake_mac(label: &str, input: &[u8]) -> Vec<u8> {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, MAC_KEY);
    let mut msg = u16::try_from(label.len()).unwrap().to_be_bytes().to_vec();
    msg.extend_from_slice(label.as_bytes());
    msg.extend_from_slice(input);
    aws_lc_rs::hmac::sign(&key, &msg).as_ref().to_vec()
}

impl Fake {
    fn answer(&self) -> ServiceResult<HttpReply> {
        if let Some((code, reason)) = *self.error.lock().unwrap() {
            return Err(refusal(code, reason, "secret.field.path"));
        }
        let r = self.reply.lock().unwrap().clone().unwrap_or(HttpReply {
            status: 200,
            body: b"ok".to_vec(),
            ..HttpReply::default()
        });
        Response::ok(r)
    }
}

struct FakeSession(Arc<Fake>);
impl SessionService for FakeSession {
    async fn authorize(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, AuthorizeRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .authorize
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn callback(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, CallbackRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .callback
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn token(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, TokenRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .token
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn user_info(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, UserInfoRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .userinfo
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn revoke(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, RevokeRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .revoke
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn device_authorization(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, DeviceAuthorizationRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .device
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn device_page(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, DevicePageRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .device_page
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn device_lookup(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, DeviceLookupRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .device_lookup
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn device_decision(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, DeviceDecisionRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .device_decision
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn agent_consent_decision(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, AgentConsentDecisionRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .agent_consent
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn sign_out_page(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, SignOutPageRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .sign_out_page
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn sign_out(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, SignOutRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .sign_out
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn sessions_page(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, SessionsPageRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .sessions_page
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn sessions_end(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, SessionsEndRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .sessions_end
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn end_session(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, EndSessionRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .end_session
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn passkey_add(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, PasskeyAddRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .passkey_add
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn passkey_register(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, PasskeyRegisterRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .passkey_register
            .push(r.to_owned_message());
        self.0.answer()
    }
    async fn passkey_sign_in(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, PasskeySignInRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .passkey_signin
            .push(r.to_owned_message());
        self.0.answer()
    }
}

struct FakeReader(Arc<Fake>);
impl ReaderService for FakeReader {
    async fn search(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, SearchRequest>,
    ) -> ServiceResult<SearchResponse> {
        self.0
            .calls
            .lock()
            .unwrap()
            .search
            .push(r.to_owned_message());
        if let Some((code, reason)) = *self.0.error.lock().unwrap() {
            return Err(refusal(code, reason, "secret.field.path"));
        }
        Response::ok(SearchResponse {
            hits: vec![Hit {
                tenant: "acme".into(),
                seq: 7,
                time_ms: 1_700_000_000_000,
                action: "signer.sign".into(),
                record: "{\"a\":1}".into(),
                ..Hit::default()
            }],
            next_page_token: vec![9, 9],
            ..SearchResponse::default()
        })
    }
}

struct FakeKv(Arc<Fake>);

impl FakeKv {
    /// Records the call, then answers the error a test asked for.
    fn seen(&self, ctx: &RequestContext, what: String) -> Result<(), connectrpc::ConnectError> {
        let auth = ctx
            .header("authorization")
            .map(|v| v.to_str().unwrap().to_owned());
        self.0.calls.lock().unwrap().kv.push((what, auth));
        match *self.0.error.lock().unwrap() {
            Some((code, reason)) => Err(refusal(code, reason, "secret.field.path")),
            None => Ok(()),
        }
    }
}

struct FakeSessions(Arc<Fake>);

impl FakeSessions {
    /// Records the call, then answers the error a test asked for.
    fn seen(&self, ctx: &RequestContext, what: String) -> Result<(), connectrpc::ConnectError> {
        let auth = ctx
            .header("authorization")
            .map(|v| v.to_str().unwrap().to_owned());
        self.0.calls.lock().unwrap().sessions.push((what, auth));
        match *self.0.error.lock().unwrap() {
            Some((code, reason)) => Err(refusal(code, reason, "person")),
            None => Ok(()),
        }
    }
}

impl SessionsService for FakeSessions {
    async fn list(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, sessionspb::ListRequest>,
    ) -> ServiceResult<sessionspb::ListResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(sessionspb::ListResponse {
            list: "handle".into(),
            ..sessionspb::ListResponse::default()
        })
    }
    async fn end(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, sessionspb::EndRequest>,
    ) -> ServiceResult<sessionspb::EndResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(sessionspb::EndResponse::default())
    }
    async fn list_logouts(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, sessionspb::ListLogoutsRequest>,
    ) -> ServiceResult<sessionspb::ListLogoutsResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(sessionspb::ListLogoutsResponse {
            logouts: vec![sessionspb::Logout {
                client: "app-a".into(),
                state: "not_reached".into(),
                attempts: 3,
                ..sessionspb::Logout::default()
            }],
            more: true,
            ..sessionspb::ListLogoutsResponse::default()
        })
    }
}

/// The calls of `PersonsService` are recorded with those of the sessions service: one socket, one actor.
struct FakePersons(FakeSessions);

impl PersonsService for FakePersons {
    async fn hold(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::HoldRequest>,
    ) -> ServiceResult<personspb::HoldResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::HoldResponse {
            record_missing: true,
            ..personspb::HoldResponse::default()
        })
    }
    async fn release(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::ReleaseRequest>,
    ) -> ServiceResult<personspb::ReleaseResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::ReleaseResponse::default())
    }
    async fn list_holds(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::ListHoldsRequest>,
    ) -> ServiceResult<personspb::ListHoldsResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::ListHoldsResponse::default())
    }
    async fn list_passkeys(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::ListPasskeysRequest>,
    ) -> ServiceResult<personspb::ListPasskeysResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::ListPasskeysResponse::default())
    }
    async fn remove_passkey(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::RemovePasskeyRequest>,
    ) -> ServiceResult<personspb::RemovePasskeyResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::RemovePasskeyResponse {
            incomplete: true,
            left: 2,
            ..personspb::RemovePasskeyResponse::default()
        })
    }
    async fn list_people(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::ListPeopleRequest>,
    ) -> ServiceResult<personspb::ListPeopleResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::ListPeopleResponse::default())
    }
    async fn rewrap(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, personspb::RewrapRequest>,
    ) -> ServiceResult<personspb::RewrapResponse> {
        self.0.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(personspb::RewrapResponse::default())
    }
}

impl KvService for FakeKv {
    async fn get(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::GetRequest>,
    ) -> ServiceResult<kvpb::GetResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::GetResponse {
            data: br#"{"a":"b"}"#.to_vec(),
            ..kvpb::GetResponse::default()
        })
    }
    async fn put(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::PutRequest>,
    ) -> ServiceResult<kvpb::PutResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::PutResponse::default())
    }
    async fn list(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::ListRequest>,
    ) -> ServiceResult<kvpb::ListResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::ListResponse::default())
    }
    async fn delete(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::DeleteRequest>,
    ) -> ServiceResult<kvpb::DeleteResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::DeleteResponse::default())
    }
    async fn undelete(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::UndeleteRequest>,
    ) -> ServiceResult<kvpb::UndeleteResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::UndeleteResponse::default())
    }
    async fn destroy(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::DestroyRequest>,
    ) -> ServiceResult<kvpb::DestroyResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::DestroyResponse::default())
    }
    async fn get_metadata(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::GetMetadataRequest>,
    ) -> ServiceResult<kvpb::GetMetadataResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::GetMetadataResponse::default())
    }
    async fn put_metadata(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::PutMetadataRequest>,
    ) -> ServiceResult<kvpb::PutMetadataResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::PutMetadataResponse::default())
    }
    async fn rewrap(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, kvpb::RewrapRequest>,
    ) -> ServiceResult<kvpb::RewrapResponse> {
        self.seen(&ctx, format!("{:?}", r.to_owned_message()))?;
        Response::ok(kvpb::RewrapResponse::default())
    }
}

struct FakeExchange(Arc<Fake>);
impl ExchangeService for FakeExchange {
    async fn token(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, TokenExchangeRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0
            .calls
            .lock()
            .unwrap()
            .exchange
            .push(r.to_owned_message());
        self.0.answer()
    }

    async fn key(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, KeyRequest>,
    ) -> ServiceResult<HttpReply> {
        self.0.calls.lock().unwrap().key.push(r.to_owned_message());
        self.0.answer()
    }
}

/// A P-384 SubjectPublicKeyInfo with made-up coordinates (a test key, not a real one).
/// The SubjectPublicKeyInfo of an RSA-2048 key with the exponent 65537 whose modulus is 256 bytes of `fill` (top bit set).
fn rsa_spki(fill: u8) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82,
        0x01, 0x01, 0x00,
    ];
    v.extend(std::iter::repeat_n(fill, 256));
    v.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
    v
}

fn spki() -> Vec<u8> {
    let mut v = vec![
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
    ];
    v.extend(std::iter::repeat_n(7u8, 48));
    v.extend(std::iter::repeat_n(9u8, 48));
    v
}

struct FakeStore(Arc<Fake>);
impl StoreService for FakeStore {
    async fn get(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, GetRequest>,
    ) -> ServiceResult<GetResponse> {
        if r.address.kind == "rate-window" {
            if *self.0.windows_fail.lock().unwrap() {
                return Err(refusal(ErrorCode::Unavailable, "engine", ""));
            }
            let id = r.address.id.to_string();
            let held = self.0.windows.lock().unwrap().get(&id).cloned();
            let Some((value, version, _)) = held else {
                *self.0.window_misses.lock().unwrap() += 1;
                return Err(refusal(ErrorCode::NotFound, "absent", ""));
            };
            return Response::ok(GetResponse {
                item: Some(Item {
                    address: Some(Address {
                        kind: "rate-window".into(),
                        id,
                        ..Address::default()
                    })
                    .into(),
                    version,
                    value,
                    ..Item::default()
                })
                .into(),
                ..GetResponse::default()
            });
        }
        *self.0.store_gets.lock().unwrap() += 1;
        if *self.0.store_fails.lock().unwrap() {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let kind = r.address.kind.to_string();
        let value = match kind.as_str() {
            "boundary" => Boundary {
                issuer: self
                    .0
                    .issuer
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| ISSUER.into()),
                device_verification_client: self.0.device_client.lock().unwrap().clone(),
                edge: self.0.edge.lock().unwrap().clone(),
                environment: if self.0.production.load(std::sync::atomic::Ordering::SeqCst) {
                    "production".into()
                } else {
                    "development".into()
                },
                ..Boundary::default()
            }
            .encode_to_vec(),
            "key-plan" if self.0.production.load(std::sync::atomic::Ordering::SeqCst) => KeyPlan {
                slot_map: vec![NodeSlotMap {
                    node: "node-a".into(),
                    slots: vec![SlotKey {
                        purpose: "token-signing-rs256".into(),
                        public_key: rsa_spki(0xC3),
                        ..SlotKey::default()
                    }],
                    ..NodeSlotMap::default()
                }],
                ..KeyPlan::default()
            }
            .encode_to_vec(),
            // It lists no key, which a development boundary takes for the keys of a software driver.
            "key-plan" => KeyPlan::default().encode_to_vec(),
            "signing-ring" => {
                let mut keys = vec![
                    SigningKey {
                        key_id: "kid-1".into(),
                        algorithm: "ES384".into(),
                        state: "active".into(),
                        spki_der: spki(),
                        node: "node-a".into(),
                        ..SigningKey::default()
                    },
                    SigningKey {
                        key_id: "kid-revoked".into(),
                        algorithm: "ES384".into(),
                        state: "revoked".into(),
                        spki_der: spki(),
                        ..SigningKey::default()
                    },
                ];
                if let Some(kid) = self.0.extra_kid.lock().unwrap().clone() {
                    keys.push(SigningKey {
                        key_id: kid,
                        algorithm: "ES384".into(),
                        state: "active".into(),
                        spki_der: spki(),
                        node: "node-b".into(),
                        ..SigningKey::default()
                    });
                }
                if let Some((kid, state)) = self.0.rsa.lock().unwrap().clone() {
                    keys.push(SigningKey {
                        key_id: kid,
                        algorithm: "RS256".into(),
                        state,
                        spki_der: rsa_spki(0xC3),
                        // A chain in the ring is for the ES384 key: the RSA entry must not carry it.
                        x5c: vec![vec![1, 2, 3]],
                        node: "node-a".into(),
                        ..SigningKey::default()
                    });
                }
                SigningRing {
                    keys,
                    ..SigningRing::default()
                }
                .encode_to_vec()
            }
            _ => return Err(refusal(ErrorCode::NotFound, "absent", "")),
        };
        Response::ok(GetResponse {
            item: Some(Item {
                address: Some(Address {
                    kind,
                    id: "default".into(),
                    ..Address::default()
                })
                .into(),
                version: 1,
                value,
                ..Item::default()
            })
            .into(),
            ..GetResponse::default()
        })
    }
    async fn list(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, ListRequest>,
    ) -> ServiceResult<ListResponse> {
        if r.kind == "rate-bound" || r.kind == "installation-client" {
            if *self.0.store_fails.lock().unwrap() {
                return Err(refusal(ErrorCode::Unavailable, "engine", ""));
            }
            let items = if r.kind == "rate-bound" {
                self.0
                    .rate_bound
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|b| Item {
                        address: Some(Address {
                            kind: "rate-bound".into(),
                            id: "default".into(),
                            ..Address::default()
                        })
                        .into(),
                        version: 1,
                        value: b.encode_to_vec(),
                        ..Item::default()
                    })
                    .collect()
            } else {
                let ids =
                    self.0.clients.lock().unwrap().clone().unwrap_or_else(|| {
                        ["sluis-cli", "app-a", "app-b"].map(String::from).to_vec()
                    });
                ids.into_iter()
                    .map(|id| Item {
                        address: Some(Address {
                            kind: "installation-client".into(),
                            id,
                            ..Address::default()
                        })
                        .into(),
                        version: 1,
                        value: InstallationClient {
                            kind: "public".into(),
                            ..InstallationClient::default()
                        }
                        .encode_to_vec(),
                        ..Item::default()
                    })
                    .collect()
            };
            return Response::ok(ListResponse {
                items,
                ..ListResponse::default()
            });
        }
        if r.kind != "key-revocation" {
            return Err(refusal(ErrorCode::Unimplemented, "unsupported", ""));
        }
        if *self.0.store_fails.lock().unwrap() || *self.0.revocations_fail.lock().unwrap() {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let items = self
            .0
            .revoked
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, kid)| Item {
                address: Some(Address {
                    kind: "key-revocation".into(),
                    id: format!("kid/{i}"),
                    ..Address::default()
                })
                .into(),
                version: 1,
                value: KeyRevocation {
                    target_kind: "kid".into(),
                    target: kid.clone(),
                    reason_code: "compromise".into(),
                    ..KeyRevocation::default()
                }
                .encode_to_vec(),
                ..Item::default()
            })
            .collect();
        Response::ok(ListResponse {
            items,
            ..ListResponse::default()
        })
    }
    async fn write(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, WriteRequest>,
    ) -> ServiceResult<WriteResponse> {
        // Only the buckets of the limiter are written, one operation at a time, and the whole call is atomic.
        let w = r.to_owned_message();
        let [op] = w.operations.as_slice() else {
            return Err(refusal(ErrorCode::Unimplemented, "unsupported", ""));
        };
        let a = op.address.as_option().unwrap();
        if a.kind != "rate-window" {
            return Err(refusal(ErrorCode::Unimplemented, "unsupported", ""));
        }
        if *self.0.windows_fail.lock().unwrap() {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        let hang = *self.0.windows_hang.lock().unwrap();
        if hang {
            std::future::pending::<()>().await;
        }
        // A bucket has no tenant: the address says so with the empty tenant on the wire.
        assert_eq!(a.tenant, "", "a bucket of the core has no tenant");
        let ttl = op.ttl.as_option().map_or(Duration::ZERO, |d| {
            Duration::new(u64::try_from(d.seconds).unwrap(), 0)
        });
        assert!(
            !ttl.is_zero() && ttl <= Duration::from_secs(3600),
            "a bucket is written with a ttl of at most an hour: {ttl:?}"
        );
        let mut held = self.0.windows.lock().unwrap();
        let verb = op.verb.as_known().unwrap();
        self.0
            .window_writes
            .lock()
            .unwrap()
            .push((format!("{verb:?}"), a.id.clone()));
        let version = match (verb, held.get(&a.id)) {
            (Verb::CREATE, None) => 1,
            (Verb::CREATE, Some(_)) => {
                return Err(refusal(ErrorCode::AlreadyExists, "exists", ""));
            }
            (Verb::UPDATE, Some((_, v, _))) if *v == op.if_version => v + 1,
            (Verb::UPDATE, _) => return Err(refusal(ErrorCode::Aborted, "version", "")),
            _ => return Err(refusal(ErrorCode::Unimplemented, "unsupported", "")),
        };
        held.insert(a.id.clone(), (op.value.clone(), version, ttl));
        Response::ok(WriteResponse {
            items: vec![Item {
                address: Some(a.clone()).into(),
                version,
                value: op.value.clone(),
                ..Item::default()
            }],
            ..WriteResponse::default()
        })
    }
    async fn list_tenants(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, sluis_proto::sluis::store::v2alpha1::ListTenantsRequest>,
    ) -> ServiceResult<sluis_proto::sluis::store::v2alpha1::ListTenantsResponse> {
        Err(connectrpc::ConnectError::new(
            connectrpc::error::ErrorCode::Unimplemented,
            "not served by this fake",
        ))
    }

    async fn get_signed_config(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetSignedConfigRequest>,
    ) -> ServiceResult<GetSignedConfigResponse> {
        Err(connectrpc::ConnectError::new(
            connectrpc::error::ErrorCode::Unimplemented,
            "not served by this fake",
        ))
    }

    async fn watch(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, WatchRequest>,
    ) -> ServiceResult<ServiceStream<WatchResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

struct FakeSpool(Arc<Fake>);
impl TransportService for FakeSpool {
    async fn emit(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, EmitRequest>,
    ) -> ServiceResult<EmitResponse> {
        let rec: Value = serde_json::from_slice(r.message.payload).unwrap();
        self.0.emitted.lock().unwrap().push(rec);
        Response::ok(EmitResponse::default())
    }
    async fn receive(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ReceiveRequest>,
    ) -> ServiceResult<ServiceStream<ReceiveResponse>> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn ack(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, AckRequest>,
    ) -> ServiceResult<AckResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

struct FakeKey(Arc<Fake>);
impl KeyService for FakeKey {
    async fn mac(
        &self,
        _: RequestContext,
        r: ServiceRequest<'_, MacRequest>,
    ) -> ServiceResult<MacResponse> {
        self.0.macs.lock().unwrap().push(r.to_owned_message());
        if *self.0.key_fails.lock().unwrap() {
            return Err(refusal(ErrorCode::Unavailable, "engine", ""));
        }
        Response::ok(MacResponse {
            mac: fake_mac(r.label, r.input),
            ..MacResponse::default()
        })
    }
    async fn seal(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, SealRequest>,
    ) -> ServiceResult<SealResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn open(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, OpenRequest>,
    ) -> ServiceResult<OpenResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn seal_grant(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, SealGrantRequest>,
    ) -> ServiceResult<SealGrantResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn open_grant(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, OpenGrantRequest>,
    ) -> ServiceResult<OpenGrantResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn sign(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, SignRequest>,
    ) -> ServiceResult<SignResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn public_key(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, PublicKeyRequest>,
    ) -> ServiceResult<PublicKeyResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn put_certificate(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, PutCertificateRequest>,
    ) -> ServiceResult<PutCertificateResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
    async fn token_key(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, TokenKeyRequest>,
    ) -> ServiceResult<TokenKeyResponse> {
        Err(refusal(ErrorCode::Unimplemented, "unsupported", ""))
    }
}

// ---------------------------------------------------------------- the harness

struct Up {
    _dir: tempfile::TempDir,
    fake: Arc<Fake>,
    socket: PathBuf,
    _stop: Vec<tokio::sync::oneshot::Sender<()>>,
}

async fn wait_for(path: &Path) {
    for _ in 0..300 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("socket {} did not appear", path.display());
}

fn fake_server(
    socket: &Path,
    actor: &'static str,
    router: Router,
    stop: &mut Vec<tokio::sync::oneshot::Sender<()>>,
) {
    let me = rustix::process::geteuid().as_raw();
    let ids = Identities::with(0, move |u| (u == me).then_some(("entry", 0)));
    let cfg = ServerConfig {
        actor,
        boundary: "dev".into(),
        socket: socket.to_path_buf(),
        mode: 0o660,
        socket_gid: None,
        allow: Allow::Exact("entry"),
        default_deadline: Duration::from_secs(5),
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    stop.push(tx);
    tokio::spawn(sluis_kit::serve_with(
        cfg,
        router,
        async move {
            let _ = rx.await;
        },
        ids,
    ));
}

/// The uid table of a test: this process is `name` in uid block `block`.
type Table = Box<dyn Fn(u32) -> Option<(&'static str, u32)> + Send + Sync>;

fn me_as(name: &'static str, block: u32) -> Table {
    let me = rustix::process::geteuid().as_raw();
    Box::new(move |u| (u == me).then_some((name, block)))
}

async fn up() -> Up {
    up_as(me_as("harness-forwarder", 0)).await
}

async fn up_as(table: Table) -> Up {
    up_front(table, Front::Identity).await
}

/// A window that no test lives to see the end of.
const LONG: Duration = Duration::from_secs(3600);

async fn up_front(table: Table, front: Front) -> Up {
    up_window(table, front, LONG).await
}

/// `window` is the time in which refusals share a record.
async fn up_window(table: Table, front: Front, window: Duration) -> Up {
    up_declaring(table, front, window, None).await
}

/// With `edge`, `entry` is told of the connector's socket and the `Boundary` declares that edge. The socket is waited for when
/// the edge is `cloudflare`.
async fn up_declaring(table: Table, front: Front, window: Duration, edge: Option<&str>) -> Up {
    up_prepared(table, front, window, edge, |_| {}).await
}

/// `prepare` is given the folder of the sockets before anything is started.
async fn up_prepared(
    table: Table,
    front: Front,
    window: Duration,
    edge: Option<&str>,
    prepare: impl FnOnce(&Path),
) -> Up {
    up_in(
        table,
        front,
        window,
        edge,
        false,
        Outside::new(None),
        prepare,
    )
    .await
}

/// [`up_prepared`] with the environment of the `Boundary`, which is set before `entry` starts.
async fn up_in(
    table: Table,
    front: Front,
    window: Duration,
    edge: Option<&str>,
    production: bool,
    outside: Outside,
    prepare: impl FnOnce(&Path),
) -> Up {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    prepare(d);
    let fake = Arc::new(Fake::default());
    if let Some(e) = edge {
        *fake.edge.lock().unwrap() = e.to_owned();
    }
    fake.production
        .store(production, std::sync::atomic::Ordering::SeqCst);
    let mut stop = Vec::new();
    let sockets = Sockets {
        session: d.join("session.sock"),
        exchange: d.join("exchange.sock"),
        store: d.join("store.sock"),
        audit: d.join("emit.sock"),
        reader: d.join("reader.sock"),
        key: d.join("key.sock"),
        kv: d.join("kv.sock"),
        console: d.join("console.sock"),
    };
    fake_server(
        &sockets.console,
        "console",
        OperatorServiceExt::register(
            Arc::new(FakeConsole(fake.clone())),
            PeopleServiceExt::register(Arc::new(FakeConsole(fake.clone())), Router::new()),
        ),
        &mut stop,
    );
    fake_server(
        &sockets.kv,
        "kv",
        Arc::new(FakeKv(fake.clone())).register(Router::new()),
        &mut stop,
    );
    fake_server(
        &sockets.key,
        "key",
        Arc::new(FakeKey(fake.clone())).register(Router::new()),
        &mut stop,
    );
    fake_server(
        &sockets.reader,
        "reader",
        Arc::new(FakeReader(fake.clone())).register(Router::new()),
        &mut stop,
    );
    fake_server(
        &sockets.session,
        "session",
        Arc::new(FakePersons(FakeSessions(fake.clone()))).register(
            Arc::new(FakeSessions(fake.clone()))
                .register(Arc::new(FakeSession(fake.clone())).register(Router::new())),
        ),
        &mut stop,
    );
    fake_server(
        &sockets.exchange,
        "exchange",
        Arc::new(FakeExchange(fake.clone())).register(Router::new()),
        &mut stop,
    );
    fake_server(
        &sockets.store,
        "store",
        Arc::new(FakeStore(fake.clone())).register(Router::new()),
        &mut stop,
    );
    fake_server(
        &sockets.audit,
        "transport",
        Arc::new(FakeSpool(fake.clone())).register(Router::new()),
        &mut stop,
    );
    let socket = d.join("entry.sock");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    stop.push(tx);
    let mut cfg = config(&socket, &sockets, 0o600);
    cfg.front = front;
    if edge.is_some() {
        cfg.outside = Some(outside);
    }
    if front == Front::Console {
        bundle(&d.join("bundle"));
        cfg.bundle = Some(d.join("bundle"));
    }
    tokio::spawn(entry::serve_with(
        cfg,
        async move {
            let _ = rx.await;
        },
        0,
        table,
        window,
    ));
    for s in [
        &sockets.reader,
        &sockets.session,
        &sockets.exchange,
        &sockets.store,
        &sockets.audit,
        &sockets.key,
        &socket,
    ] {
        wait_for(s).await;
    }
    if edge == Some("cloudflare") && !production {
        wait_for(&d.join("dev-outside.sock")).await;
    }
    Up {
        _dir: dir,
        fake,
        socket,
        _stop: stop,
    }
}

fn config(socket: &Path, sockets: &Sockets, mode: u32) -> Config {
    Config {
        boundary: "dev".into(),
        front: Front::Identity,
        socket: socket.to_path_buf(),
        socket_mode: mode,
        socket_gid: None,
        outside: None,
        sockets: sockets.clone(),
        release: "0.0.0-test".into(),
        bundle: None,
    }
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn h(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// One HTTP/1.1 request over the socket, then the whole answer.
async fn http(up: &Up, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Resp {
    http_at(&up.socket, method, target, headers, body).await
}

async fn http_at(
    socket: &Path,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let mut s = tokio::net::UnixStream::connect(socket).await.unwrap();
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: sluis.dev.local.test\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    // A limit against a hang, and above what `entry` allows one request (30 s), so that a slow machine gets `entry`'s own
    // answer, which the test then judges.
    let _ = tokio::time::timeout(Duration::from_secs(60), s.read_to_end(&mut raw))
        .await
        .unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a complete head");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .map(|l| {
            let (k, v) = l.split_once(':').unwrap();
            (k.to_ascii_lowercase(), v.trim().to_owned())
        })
        .collect();
    Resp {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

/// The answer of `/jwks`, asked again for at most a minute while it is 503: `entry` fails closed when a read of the store
/// takes too long, which a loaded machine can cause. Every other answer is returned at once.
async fn key_set(up: &Up) -> Resp {
    let until = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let r = http(up, "GET", "/jwks", &[], b"").await;
        if r.status != 503 || std::time::Instant::now() >= until {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

async fn post_token(up: &Up, body: &str) -> Resp {
    http(up, "POST", "/token", &[FORM], body.as_bytes()).await
}

fn reply(status: i32, headers: &[(&str, &str)]) -> HttpReply {
    HttpReply {
        status,
        headers: headers
            .iter()
            .map(|(n, v)| Header {
                name: (*n).into(),
                value: (*v).into(),
                ..Header::default()
            })
            .collect(),
        body: b"{}".to_vec(),
        ..HttpReply::default()
    }
}

const AUTHORIZE_Q: &str = "response_type=code&client_id=sluis-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcb&scope=openid+groups&state=st&nonce=no&code_challenge=cc&code_challenge_method=S256";

// ---------------------------------------------------------------- the tests

/// `console` as `entry` sees it: it keeps what it gets and answers with cookies.
struct FakeConsole(Arc<Fake>);

macro_rules! fake_console {
    ($($service:ident: $(($name:ident, $method:literal, $req:ident, $resp:ident)),+;)+) => {
        $(impl $service for FakeConsole {
            $(async fn $name(
                &self,
                ctx: RequestContext,
                r: ServiceRequest<'_, consolepb::$req>,
            ) -> ServiceResult<consolepb::$resp> {
                self.0.calls.lock().unwrap().console.push((
                    $method,
                    format!("{:?}", r.to_owned_message()),
                    ctx.headers().clone(),
                ));
                if let Some((code, reason)) = *self.0.error.lock().unwrap() {
                    return Err(refusal(code, reason, "secret.field.path"));
                }
                Response::ok(consolepb::$resp::default()).map(|a| {
                    a.with_header(http::header::SET_COOKIE, "__Host-sluis_console=a.b; Path=/")
                        .with_header(http::header::SET_COOKIE, "__Host-sluis_console_signin=; Path=/")
                        .with_header("x-inside", "1")
                })
            })+
        })+
    };
}

fake_console! {
    OperatorService:
        (start_sign_in, "StartSignIn", StartSignInRequest, StartSignInResponse),
        (finish_sign_in, "FinishSignIn", FinishSignInRequest, FinishSignInResponse),
        (who_am_i, "WhoAmI", WhoAmIRequest, WhoAmIResponse),
        (sign_out, "SignOut", SignOutRequest, SignOutResponse);
    PeopleService:
        (list_people, "ListPeople", ListPeopleRequest, ListPeopleResponse),
        (get_person, "GetPerson", GetPersonRequest, GetPersonResponse),
        (list_sign_ins, "ListSignIns", ListSignInsRequest, ListSignInsResponse),
        (list_passkeys, "ListPasskeys", ListPasskeysRequest, ListPasskeysResponse),
        (list_logouts, "ListLogouts", ListLogoutsRequest, ListLogoutsResponse),
        (prepare_end, "PrepareEnd", PrepareEndRequest, PrepareEndResponse),
        (confirm_end, "ConfirmEnd", ConfirmEndRequest, ConfirmEndResponse),
        (prepare_hold, "PrepareHold", PrepareHoldRequest, PrepareHoldResponse),
        (confirm_hold, "ConfirmHold", ConfirmHoldRequest, ConfirmHoldResponse),
        (release, "Release", ReleaseRequest, ReleaseResponse),
        (prepare_remove_passkey, "PrepareRemovePasskey", PrepareRemovePasskeyRequest, PrepareRemovePasskeyResponse),
        (confirm_remove_passkey, "ConfirmRemovePasskey", ConfirmRemovePasskeyRequest, ConfirmRemovePasskeyResponse);
}

const HTML: &str = "<!doctype html><title>console</title>";
const SCRIPT: &str = "/assets/app-0123456789abcdef.js";

/// A bundle as the build of the pages writes one.
fn bundle(dir: &Path) {
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), HTML).unwrap();
    std::fs::write(dir.join(&SCRIPT[1..]), "console.log(1)").unwrap();
    std::fs::write(dir.join("third-party-licences.txt"), "MIT").unwrap();
}

#[tokio::test]
async fn authorize_is_routed_to_session_with_every_field_of_its_closed_list() {
    let up = up().await;
    *up.fake.reply.lock().unwrap() = Some(reply(
        302,
        &[
            ("Location", "https://idp.example.com/auth"),
            ("Set-Cookie", "a=1; Secure"),
            ("set-cookie", "b=2; Secure"),
        ],
    ));
    let r = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&prompt=login&max_age=0"),
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 302);
    assert_eq!(r.h("location"), Some("https://idp.example.com/auth"));
    assert_eq!(r.all("set-cookie"), ["a=1; Secure", "b=2; Secure"]);
    let calls = up.fake.calls.lock().unwrap();
    let a = &calls.authorize[0];
    assert_eq!(
        (
            a.client_id.as_str(),
            a.scope.as_str(),
            a.code_challenge_method.as_str(),
            a.prompt.as_str(),
            a.max_age.as_str()
        ),
        ("sluis-cli", "openid groups", "S256", "login", "0")
    );
    assert_eq!(a.redirect_uri, "http://127.0.0.1:9/cb");
}

/// An `id_token_hint` is a parameter of `/authorize` and reaches `session` as it was sent; a repeat is refused. What it means
/// is `session`'s (its tests hold the sign-in to the hint's person).
#[tokio::test]
async fn id_token_hint_reaches_session_and_is_not_repeated() {
    let up = up().await;
    let hint = "eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJzIn0.c2ln";
    let q = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&id_token_hint={hint}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(q.status, 200);
    assert_eq!(
        up.fake.calls.lock().unwrap().authorize[0].id_token_hint,
        hint
    );
    let r = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&id_token_hint={hint}&id_token_hint={hint}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(up.fake.calls.lock().unwrap().authorize.len(), 1);
}

#[tokio::test]
async fn every_response_has_the_security_headers_and_a_fresh_correlation_id() {
    let up = up().await;
    let a = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}"),
        &[("Atoom-Correlation-Id", "chosen-by-client")],
        b"",
    )
    .await;
    let b = http(&up, "GET", "/nope", &[], b"").await;
    for r in [&a, &b] {
        assert!(
            r.h("content-security-policy")
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        assert_eq!(r.h("x-frame-options"), Some("DENY"));
        assert_eq!(r.h("referrer-policy"), Some("no-referrer"));
        assert_eq!(r.h("x-content-type-options"), Some("nosniff"));
        assert!(
            r.h("strict-transport-security")
                .unwrap()
                .starts_with("max-age=")
        );
        assert_eq!(r.h("cache-control"), Some("no-store"));
        assert!(
            r.all("set-cookie").is_empty(),
            "entry sets no cookie of its own"
        );
    }
    let (ia, ib) = (
        a.h("atoom-correlation-id").unwrap(),
        b.h("atoom-correlation-id").unwrap(),
    );
    assert_ne!(ia, "chosen-by-client");
    assert_ne!(ia, ib);
    assert_eq!(ia.len(), 36);
}

/// Every kind of response `entry` sends has the headers of a page, once each and with their values: a restrictive content
/// security policy (nothing inline but the form_post page's one script, by its hash; framing, `base-uri` and `object-src`
/// refused), HSTS of a year with `includeSubDomains`, no referrer, no sniffing and no framing. The kinds are an error page
/// and a redirect from `session`, the form_post page, a token and its refusal, the two public documents, the health probe,
/// every refusal of `entry` itself and of an actor behind it, a reply `entry` cannot relay (an actor cannot set a security
/// header: it is a 500 that has them), and the audit front. A header an actor asks for does not change one.
///
/// verifies: REQ-SEC-004
#[tokio::test]
async fn every_kind_of_response_has_the_headers_of_a_page() {
    let up = up().await;
    let authorize = format!("/authorize?{AUTHORIZE_Q}");
    let mut seen: Vec<(String, Resp)> = Vec::new();
    let mut take = |what: &str, r: Resp| seen.push((what.to_owned(), r));

    let set = |r: Option<HttpReply>| *up.fake.reply.lock().unwrap() = r;
    set(Some(reply(
        400,
        &[("Content-Type", "text/html; charset=utf-8")],
    )));
    take(
        "an error page",
        http(&up, "GET", &authorize, &[], b"").await,
    );
    set(Some(reply(
        302,
        &[("Location", "http://127.0.0.1:9/cb?code=c")],
    )));
    take("a redirect", http(&up, "GET", &authorize, &[], b"").await);
    set(Some(form_post_page("https://app.example.test")));
    take(
        "a form_post page",
        http(&up, "GET", &authorize, &[], b"").await,
    );
    set(Some(reply(200, &[("Content-Type", "application/json")])));
    take(
        "a token",
        post_token(&up, "grant_type=refresh_token&refresh_token=r").await,
    );
    set(Some(reply(
        401,
        &[
            ("Content-Type", "application/json"),
            ("WWW-Authenticate", "Basic realm=\"sluis\""),
        ],
    )));
    take(
        "a token refusal",
        post_token(&up, "grant_type=refresh_token&refresh_token=r").await,
    );
    // An actor that asks for a header of the page, or for one that is not on the list, gets a 500 that carries the page's.
    set(Some(reply(
        200,
        &[("Content-Security-Policy", "default-src *")],
    )));
    take(
        "a hostile reply",
        http(&up, "GET", &authorize, &[], b"").await,
    );
    set(None);
    for (what, code) in [
        ("an actor's refusal", ErrorCode::PermissionDenied),
        ("an actor that is unavailable", ErrorCode::Unavailable),
        ("an actor that is late", ErrorCode::DeadlineExceeded),
        ("an actor that fails", ErrorCode::Internal),
    ] {
        *up.fake.error.lock().unwrap() = Some((code, "x"));
        take(what, http(&up, "GET", &authorize, &[], b"").await);
    }
    *up.fake.error.lock().unwrap() = None;
    for (what, method, target, headers, body) in [
        (
            "discovery",
            "GET",
            "/.well-known/openid-configuration",
            vec![],
            &b""[..],
        ),
        ("the key set", "GET", "/jwks", vec![], &b""[..]),
        (
            "the OAuth discovery name",
            "GET",
            "/.well-known/oauth-authorization-server",
            vec![],
            &b""[..],
        ),
        ("a health probe", "GET", "/healthz", vec![], &b""[..]),
        ("a head request", "HEAD", "/jwks", vec![], &b""[..]),
        (
            "an unknown parameter",
            "GET",
            "/authorize?a=1",
            vec![],
            &b""[..],
        ),
        ("no route", "GET", "/nope", vec![], &b""[..]),
        ("a wrong method", "DELETE", "/jwks", vec![], &b""[..]),
        (
            "a wrong media type",
            "POST",
            "/token",
            vec![("Content-Type", "text/plain")],
            &b"a"[..],
        ),
    ] {
        take(what, http(&up, method, target, &headers, body).await);
    }
    *up.fake.store_fails.lock().unwrap() = true;
    take(
        "a store that fails",
        http(&up, "GET", "/jwks", &[], b"").await,
    );
    let audit = audit_front().await;
    take(
        "an audit search",
        http(
            &audit,
            "POST",
            SEARCH,
            &[JSON],
            br#"{"tenants":["acme"],"page_size":5}"#,
        )
        .await,
    );
    take(
        "an audit refusal",
        http(&audit, "GET", "/authorize", &[], b"").await,
    );

    assert!(seen.len() >= 22, "{}", seen.len());
    let mut statuses: Vec<u16> = seen.iter().map(|(_, r)| r.status).collect();
    statuses.sort_unstable();
    statuses.dedup();
    for want in [200, 302, 400, 401, 403, 404, 405, 415, 500, 503, 504] {
        assert!(
            statuses.contains(&want),
            "no response of status {want}: {statuses:?}"
        );
    }
    for (what, r) in &seen {
        let one = |name: &str| {
            let v = r.all(name);
            assert_eq!(v.len(), 1, "{what}: {name} is sent {} times", v.len());
            v[0].to_owned()
        };
        let csp = one("content-security-policy");
        assert!(csp.contains("frame-ancestors 'none'"), "{what}: {csp}");
        assert!(csp.contains("base-uri 'none'"), "{what}: {csp}");
        assert!(
            csp.contains("object-src 'none'") || csp.contains("default-src 'none'"),
            "{what}: {csp}"
        );
        assert!(
            csp.starts_with("default-src 'self'") || csp.starts_with("default-src 'none'"),
            "{what}: {csp}"
        );
        for weak in ["unsafe-eval", "script-src 'unsafe-inline'", " *", "http:"] {
            assert!(!csp.contains(weak), "{what}: {csp} holds {weak}");
        }
        // The only inline script a policy allows is a hash: the form_post page's.
        if let Some(at) = csp.find("script-src") {
            assert!(
                csp[at..].starts_with("script-src 'sha256-"),
                "{what}: {csp}"
            );
            assert_eq!(what, "a form_post page", "{what} may not carry a script");
        }
        let hsts = one("strict-transport-security");
        assert_eq!(hsts, "max-age=31536000; includeSubDomains", "{what}");
        assert_eq!(one("referrer-policy"), "no-referrer", "{what}");
        assert_eq!(one("x-content-type-options"), "nosniff", "{what}");
        assert_eq!(one("x-frame-options"), "DENY", "{what}");
        assert!(!one("cache-control").is_empty(), "{what}");
        assert!(r.all("access-control-allow-origin").len() <= 1, "{what}");
    }
}

/// A repeated, badly escaped or oversized parameter is refused before any actor is called, whether its name is one of
/// the list or not (`Params::read` is the same for every name). A name off the list is not one of these: it is ignored
/// (`an_unknown_parameter_is_ignored_and_counted`).
///
/// verifies: REQ-AUTHN-037
#[tokio::test]
async fn a_repeated_parameter_is_refused_before_any_actor_is_called() {
    let up = up().await;
    let dup = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&state=again"),
        &[],
        b"",
    )
    .await;
    // The repeat of a name that the route ignores is refused as well, even when the two spellings differ.
    let dup_ignored = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&extra=1&%65xtra=2"),
        &[],
        b"",
    )
    .await;
    let bad = http(&up, "GET", "/authorize?state=%zz", &[], b"").await;
    let bad_ignored = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&extra=%zz"),
        &[],
        b"",
    )
    .await;
    let control = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&extra=a%0ab"),
        &[],
        b"",
    )
    .await;
    let long = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&extra={}", "a".repeat(9000)),
        &[],
        b"",
    )
    .await;
    for r in [&dup, &dup_ignored, &bad, &bad_ignored, &control, &long] {
        assert_eq!(r.status, 400);
    }
    // The same body for every refusal of a status, whatever the reason.
    assert_eq!(dup.body, bad.body);
    assert_eq!(dup.body, dup_ignored.body);
    let text = dup_ignored.text();
    assert!(!text.contains("extra") && !text.contains("state"), "{text}");
    let calls = up.fake.calls.lock().unwrap();
    assert!(calls.authorize.is_empty() && calls.callback.is_empty());
    drop(calls);
    let reasons: Vec<String> = up
        .fake
        .emitted
        .lock()
        .unwrap()
        .iter()
        .map(|r| r["status_code"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        reasons,
        [
            "duplicate_parameter",
            "duplicate_parameter",
            "parameter_syntax",
            "parameter_syntax",
            "parameter_syntax",
            "parameter_size"
        ]
    );
}

/// The OpenID Foundation's module `oidcc-ensure-request-with-unknown-parameter-succeeds` adds `extra=foobar` to the
/// request and expects the sign-in to complete (RFC 6749 section 3.1). `oidcc-claims-essential` adds a `claims` JSON
/// object. Both succeed, in a query and in a form, session gets the request without them, and the audit record holds
/// their number and no name or value.
///
/// verifies: REQ-AUTHN-012, REQ-AUTHN-011
#[tokio::test]
async fn an_unknown_parameter_is_ignored_and_counted() {
    let up = up().await;
    let claims = "claims=%7B%22userinfo%22%3A%7B%22name%22%3A%7B%22essential%22%3Atrue%7D%7D%7D";
    let name = "x-unlikely-name-7f3a9c";
    let value = "unlikely-value-5be1d2";
    let extra = format!("extra=foobar&{claims}&display=page&{name}={value}");
    let plain = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    let query = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&{extra}"),
        &[],
        b"",
    )
    .await;
    let form = http(
        &up,
        "POST",
        "/authorize",
        &[FORM],
        format!("{AUTHORIZE_Q}&{extra}").as_bytes(),
    )
    .await;
    assert_eq!((plain.status, query.status, form.status), (200, 200, 200));
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.authorize.len(), 3);
        assert_eq!(c.authorize[0], c.authorize[1]);
        assert_eq!(c.authorize[0], c.authorize[2]);
    }
    let recs = up.fake.emitted.lock().unwrap().clone();
    assert_eq!(recs.len(), 3, "{recs:?}");
    let counts: Vec<u64> = recs
        .iter()
        .map(|r| {
            r["unmapped"]["sluis"]["ignored_parameters"]
                .as_u64()
                .unwrap()
        })
        .collect();
    assert_eq!(counts, [0, 4, 4]);
    let all = serde_json::to_string(&recs).unwrap();
    for secret in [
        "extra",
        "foobar",
        name,
        value,
        "claims",
        "display",
        "essential",
    ] {
        assert!(
            !all.contains(secret),
            "{secret} is in the audit record: {all}"
        );
    }
}

/// No name in a request turns on the nonce option: `pkce=nonce` and the names a client might guess are not on the list, so
/// session gets the request as it gets one without them, in a query and in a form, and the setting is read from the
/// client's declaration alone.
///
/// verifies: REQ-AUTHN-109
#[tokio::test]
async fn no_parameter_of_a_request_can_turn_on_the_nonce_option() {
    let up = up().await;
    let guess =
        "pkce=nonce&skip_pkce=true&require_pkce=false&code_verifier_required=0&pkce_mode=nonce";
    http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    let query = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&{guess}"),
        &[],
        b"",
    )
    .await;
    let form = http(
        &up,
        "POST",
        "/authorize",
        &[FORM],
        format!("{AUTHORIZE_Q}&{guess}").as_bytes(),
    )
    .await;
    assert_eq!((query.status, form.status), (200, 200));
    let c = up.fake.calls.lock().unwrap();
    assert_eq!(c.authorize.len(), 3);
    assert_eq!(c.authorize[0], c.authorize[1]);
    assert_eq!(c.authorize[0], c.authorize[2]);
}

/// verifies: REQ-AUTHN-078
#[tokio::test]
async fn callback_drops_unknown_parameters_and_still_refuses_a_repeated_known_one() {
    // The upstream answers sluis as a client: RFC 6749 section 4.1.2 says to ignore a response
    // parameter that is not recognised (Keycloak sends session_state). Requests to sluis keep
    // their closed lists (REQ-AUTHN-012).
    let up = up().await;
    let ok = http(
        &up,
        "GET",
        "/callback?code=abc&state=st&session_state=sess9&iss=https%3A%2F%2Fidp.example.com\
         &error_uri=https%3A%2F%2Fidp.example.com%2Fe&arbitrary_extra=zz&cookie=injected",
        &[("Cookie", "__Host-sluis_signin=cv123")],
        b"",
    )
    .await;
    assert_eq!(ok.status, 200);
    for q in [
        "/callback?code=a&code=b&state=st",
        "/callback?code=a&state=s&state=t",
        "/callback?code=a&state=s&error_uri=x&error_uri=y",
        "/callback?code=a&session_state=%zz",
    ] {
        let r = http(&up, "GET", q, &[], b"").await;
        assert_eq!(r.status, 400, "{q}");
        let text = r.text();
        assert!(!text.contains("code") && !text.contains("state"), "{text}");
    }
    let authorize = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&session_state=x&session_state=x"),
        &[],
        b"",
    )
    .await;
    // `/authorize` ignores a name it does not know, as the callback does, but it does not skip the check of a repeat.
    assert_eq!(authorize.status, 400);
    let c = up.fake.calls.lock().unwrap();
    assert!(c.authorize.is_empty());
    // Only the contract's fields arrive, and the cookie is the header's, never a parameter's.
    assert_eq!(c.callback.len(), 1);
    let r = &c.callback[0];
    assert_eq!(
        (
            r.code.as_str(),
            r.state.as_str(),
            r.iss.as_str(),
            r.cookie.as_str()
        ),
        ("abc", "st", "https://idp.example.com", "cv123")
    );
}

/// No online certificate status responder is served: the paths an OCSP client would use (RFC 6960, appendix A.1) and the
/// usual status paths are unrouted, until a decision to run one is recorded.
///
/// verifies: REQ-PKI-008
#[tokio::test]
async fn there_is_no_certificate_status_responder() {
    let up = up().await;
    let ocsp = ("Content-Type", "application/ocsp-request");
    for (method, path) in [
        ("POST", "/"),
        ("POST", "/ocsp"),
        ("GET", "/ocsp/MEgwRjBEMEIwQDAJBgUrDgMCGgUA"),
        ("GET", "/status"),
        ("GET", "/ca/status"),
    ] {
        let r = http(&up, method, path, &[ocsp], b"\x30\x00").await;
        assert_ne!(r.status, 200, "{method} {path}");
        if path != "/" {
            assert_eq!(r.status, 404, "{method} {path}");
        }
    }
}

/// A resource indicator (RFC 8707) reaches session from the sign-in, the code and refresh grants and the device
/// authorization with every value as it was sent: session decides whether it is one declared resource and answers
/// `invalid_target`, so entry picks no value and drops none. It is no parameter of the poll of a device, the exchange takes
/// one, and `audience` stays refused.
///
/// verifies: REQ-CLIENT-024
#[tokio::test]
async fn a_resource_indicator_is_passed_to_session_whole() {
    let up = up().await;
    let one = "https://rs.example.test/";
    let sent = "resource=https%3A%2F%2Frs.example.test%2F";
    let two = format!("{sent}&resource=");
    let r = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&{two}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    for grant in [
        "grant_type=authorization_code&code=c&redirect_uri=u&code_verifier=v&client_id=sluis-cli",
        "grant_type=refresh_token&refresh_token=r",
    ] {
        let r = post_token(&up, &format!("{grant}&{two}")).await;
        assert_eq!(r.status, 200, "{grant}: {}", r.text());
    }
    let r = http(
        &up,
        "POST",
        "/device_authorization",
        &[FORM],
        format!("client_id=app&{two}").as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.authorize[0].resource, [one, ""]);
        assert_eq!(c.token[0].resource, [one, ""]);
        assert_eq!(c.token[1].resource, [one, ""]);
        assert_eq!(c.device[0].resource, [one, ""]);
    }

    let device = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=d";
    let exchange =
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=jwt";
    for (body, reason) in [
        (format!("{device}&{sent}"), "unknown_parameter"),
        (format!("{exchange}&{two}"), "duplicate_parameter"),
    ] {
        let r = post_token(&up, &body).await;
        assert_eq!(r.status, 400, "{body}: {}", r.text());
        assert!(!r.text().contains("rs.example.test"));
        assert_eq!(last_record(&up)["status_code"], reason, "{body}");
    }
    for target in [
        format!("/authorize?{AUTHORIZE_Q}&audience=rs-example"),
        format!("/authorize?{AUTHORIZE_Q}&{sent}&audience=rs-example"),
    ] {
        let r = http(&up, "GET", &target, &[], b"").await;
        assert_eq!(r.status, 400, "{target}");
        assert_eq!(last_record(&up)["status_code"], "refused_parameter");
    }
    let c = up.fake.calls.lock().unwrap();
    assert_eq!(
        (c.authorize.len(), c.token.len(), c.exchange.len()),
        (1, 2, 0)
    );
}

/// The UserInfo route hands the `Authorization` header to session and nothing else of the request, for a GET and for a POST
/// (OpenID Connect Core section 5.3.1), and relays the answer with its `WWW-Authenticate` challenge (RFC 6750 section 3), which
/// entry does not make: an answer made here would not carry one.
///
/// verifies: REQ-TOKEN-008
#[tokio::test]
async fn userinfo_hands_the_bearer_header_to_session_and_relays_its_answer() {
    let up = up().await;
    for method in ["GET", "POST"] {
        let r = http(
            &up,
            method,
            "/userinfo",
            &[("Authorization", "Bearer abc.def-ghi")],
            b"",
        )
        .await;
        assert_eq!(r.status, 200, "{method}");
    }
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.userinfo.len(), 2);
        assert!(
            c.userinfo
                .iter()
                .all(|u| u.authorization == "Bearer abc.def-ghi")
        );
    }
    *up.fake.reply.lock().unwrap() = Some(reply(
        401,
        &[
            ("Content-Type", "application/json"),
            (
                "WWW-Authenticate",
                "Bearer realm=\"sluis\", error=\"invalid_token\"",
            ),
        ],
    ));
    let r = http(
        &up,
        "GET",
        "/userinfo",
        &[("Authorization", "Bearer x")],
        b"",
    )
    .await;
    assert_eq!(r.status, 401);
    assert_eq!(
        r.h("www-authenticate"),
        Some("Bearer realm=\"sluis\", error=\"invalid_token\"")
    );
    assert_eq!(r.h("cache-control"), Some("no-store"));
    // A request with no header is session's to answer (a 401 with a challenge and no error), and entry passes on an empty one.
    *up.fake.reply.lock().unwrap() = None;
    assert_eq!(http(&up, "GET", "/userinfo", &[], b"").await.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().userinfo[3].authorization, "");
}

/// The access token is in the header and nowhere else. A token in the query (RFC 6750 section 2.3 allows it and says it
/// SHOULD NOT be used: a URL is logged), a body of any kind (section 2.2 takes a form body, which is not served), another
/// parameter, two `Authorization` headers and a method other than GET and POST are refused before session is asked, and each
/// refusal is audited as the UserInfo route with a closed reason that holds no part of the token.
///
/// verifies: REQ-SEC-038
#[tokio::test]
async fn userinfo_takes_the_token_from_the_header_alone() {
    let up = up().await;
    let auth = ("Authorization", "Bearer secret-token-value");
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, &str, Vec<(&str, &str)>, &[u8], u16, &str)> = vec![
        (
            "a token in the query",
            "GET",
            vec![],
            &b""[..],
            400,
            "unknown_parameter",
        ),
        (
            "a token in a form body",
            "POST",
            vec![FORM],
            &b"access_token=secret-token-value"[..],
            400,
            "body",
        ),
        (
            "two headers",
            "GET",
            vec![auth, auth],
            &b""[..],
            400,
            "authorization",
        ),
        ("a method", "PUT", vec![auth], &b""[..], 405, "method"),
    ];
    for (what, method, headers, body, status, reason) in cases {
        let target = if what == "a token in the query" {
            "/userinfo?access_token=secret-token-value"
        } else {
            "/userinfo"
        };
        let before = up.fake.emitted.lock().unwrap().len();
        let r = http(&up, method, target, &headers, body).await;
        assert_eq!(r.status, status, "{what}");
        if status == 405 {
            assert_eq!(r.h("allow"), Some("GET, POST"));
        }
        let recs = up.fake.emitted.lock().unwrap().clone();
        assert_eq!(recs.len(), before + 1, "{what}: one record");
        let rec = recs.last().unwrap();
        assert_eq!(rec["status_code"], reason, "{what}");
        assert!(
            !rec.to_string().contains("secret-token-value"),
            "{what}: {rec}"
        );
        assert!(!r.text().contains("secret-token-value"), "{what}");
    }
    assert!(
        up.fake.calls.lock().unwrap().userinfo.is_empty(),
        "session was asked"
    );
}

/// The revocation route takes a form post and nothing else: the parameters of RFC 7009 and the client's authentication go to
/// session as they came, and its answer comes back as it is, so a 200 for a token session did not revoke is the same 200 as for
/// one it did. A query (a token in a URL is logged), a GET, another media type, a parameter off the list, a repeated one and a
/// second `Authorization` header are refused before session is asked, with a closed reason that holds no part of the token.
///
/// verifies: REQ-TOKEN-009
#[tokio::test]
async fn revoke_takes_a_form_post_and_hands_it_to_session() {
    let up = up().await;
    let body =
        "token=the-token&token_type_hint=refresh_token&client_id=app&client_secret=s3%2Bcret";
    let r = http(
        &up,
        "POST",
        "/revoke",
        &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
        body.as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200);
    {
        let c = up.fake.calls.lock().unwrap();
        let q = &c.revoke[0];
        assert_eq!(
            (
                q.token.as_str(),
                q.token_type_hint.as_str(),
                q.client_id.as_str(),
                q.client_secret.as_str(),
                q.authorization.as_str()
            ),
            (
                "the-token",
                "refresh_token",
                "app",
                "s3+cret",
                "Basic Zm9vOmJhcg=="
            )
        );
    }
    assert_eq!(r.h("cache-control"), Some("no-store"));
    #[allow(clippy::type_complexity)]
    let refused: Vec<(&str, &str, &str, Vec<(&str, &str)>, &[u8], u16, &str)> = vec![
        ("a GET", "GET", "/revoke", vec![], &b""[..], 405, "method"),
        (
            "a token in the query",
            "POST",
            "/revoke?token=the-token",
            vec![FORM],
            &b"client_id=app"[..],
            400,
            "unknown_parameter",
        ),
        (
            "another media type",
            "POST",
            "/revoke",
            vec![("Content-Type", "application/json")],
            &b"{\"token\":\"the-token\"}"[..],
            415,
            "content_type",
        ),
        (
            "a parameter off the list",
            "POST",
            "/revoke",
            vec![FORM],
            &b"token=the-token&resource=x"[..],
            400,
            "unknown_parameter",
        ),
        (
            "a repeated token",
            "POST",
            "/revoke",
            vec![FORM],
            &b"token=the-token&token=another"[..],
            400,
            "duplicate_parameter",
        ),
        (
            "two authorizations",
            "POST",
            "/revoke",
            vec![
                FORM,
                ("Authorization", "Basic YQ=="),
                ("Authorization", "Basic Yg=="),
            ],
            &b"token=the-token"[..],
            400,
            "authorization",
        ),
    ];
    for (what, method, target, headers, body, status, reason) in refused {
        let before = up.fake.emitted.lock().unwrap().len();
        let r = http(&up, method, target, &headers, body).await;
        assert_eq!(r.status, status, "{what}");
        let recs = up.fake.emitted.lock().unwrap().clone();
        assert_eq!(recs.len(), before + 1, "{what}: one record");
        let rec = recs.last().unwrap();
        assert_eq!(rec["status_code"], reason, "{what}");
        assert!(!rec.to_string().contains("the-token"), "{what}: {rec}");
        assert!(!r.text().contains("the-token"), "{what}");
    }
    assert_eq!(up.fake.calls.lock().unwrap().revoke.len(), 1);
}

/// The device authorization route takes a form post and nothing else, as `/revoke` does. What session is told of the device is
/// what the forwarder wrote and the header of the request: the whole address, in one form, and the printable part of the
/// user-agent, cut. A device cannot say where it is with a parameter, and no refusal holds a value of the request.
#[tokio::test]
async fn device_authorization_takes_a_form_post_and_hands_the_facts_of_the_request_to_session() {
    let up = up().await;
    const PATH: &str = "/device_authorization";
    let long = "x".repeat(3000);
    for (headers, address, agent) in [
        (
            vec![
                (XFF, "198.51.100.1, 203.0.113.9"),
                ("User-Agent", "example-cli/1.2 (linux)"),
            ],
            "203.0.113.9",
            "example-cli/1.2 (linux)",
        ),
        (
            vec![(XFF, "2001:DB8:1:2:0:0:0:7"), ("User-Agent", "a\tb\u{e9}c")],
            "2001:db8:1:2::7",
            "abc",
        ),
        (vec![("User-Agent", long.as_str())], "", &long[..256]),
        (vec![], "", ""),
    ] {
        let mut headers = headers;
        headers.extend([FORM, ("Authorization", "Basic Zm9vOmJhcg==")]);
        let body = b"client_id=app&scope=openid+groups&client_secret=s3%2Bcret";
        let r = http(&up, "POST", PATH, &headers, body).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.h("cache-control"), Some("no-store"));
        let c = up.fake.calls.lock().unwrap();
        let want = DeviceAuthorizationRequest {
            client_id: "app".into(),
            scope: "openid groups".into(),
            client_secret: "s3+cret".into(),
            authorization: "Basic Zm9vOmJhcg==".into(),
            address: address.into(),
            user_agent: agent.into(),
            ..DeviceAuthorizationRequest::default()
        };
        assert_eq!(c.device.last(), Some(&want));
    }
    let served = up.fake.calls.lock().unwrap().device.len();

    let r = http(&up, "GET", PATH, &[], b"").await;
    assert_eq!((r.status, r.h("allow")), (405, Some("POST")));
    let json = ("Content-Type", "application/json");
    for (what, target, kind, body, status, reason) in [
        (
            "a query",
            "/device_authorization?client_id=the-client",
            FORM,
            "scope=openid",
            400,
            "unknown_parameter",
        ),
        (
            "another media type",
            PATH,
            json,
            "{\"client_id\":\"the-client\"}",
            415,
            "content_type",
        ),
        (
            "an address in the form",
            PATH,
            FORM,
            "client_id=the-client&address=198.51.100.1",
            400,
            "unknown_parameter",
        ),
        (
            "a user-agent in the form",
            PATH,
            FORM,
            "client_id=the-client&user_agent=x",
            400,
            "unknown_parameter",
        ),
        (
            "an audience",
            PATH,
            FORM,
            "client_id=the-client&audience=x",
            400,
            "unknown_parameter",
        ),
        (
            "a repeated client",
            PATH,
            FORM,
            "client_id=the-client&client_id=the-client",
            400,
            "duplicate_parameter",
        ),
    ] {
        let r = http(&up, "POST", target, &[kind], body.as_bytes()).await;
        assert_eq!(r.status, status, "{what}");
        assert!(!r.text().contains("the-client"), "{what}");
        let rec = last_record(&up);
        assert_eq!(rec["status_code"], reason, "{what}");
        assert!(!rec.to_string().contains("the-client"), "{what}: {rec}");
    }
    assert_eq!(up.fake.calls.lock().unwrap().device.len(), served);
}

/// A poll goes to session with the device code and the client's authentication, and with nothing that belongs to another
/// grant. The audit record names the grant by a word and holds no part of the code, nor does the record of the request for the
/// codes hold the address or the user-agent.
#[tokio::test]
async fn a_poll_of_a_device_goes_to_session_and_no_record_holds_what_the_device_sent() {
    let up = up().await;
    let grant = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
    let body = format!("{grant}&device_code=the-item.the-secret&client_id=app&client_secret=s");
    assert_eq!(post_token(&up, &body).await.status, 200);
    let want = TokenRequest {
        grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
        device_code: "the-item.the-secret".into(),
        client_id: "app".into(),
        client_secret: "s".into(),
        ..TokenRequest::default()
    };
    assert_eq!(up.fake.calls.lock().unwrap().token, [want]);
    let rec = last_record(&up);
    assert_eq!(rec["metadata"]["event_code"], "entry.token");
    assert_eq!(rec["unmapped"]["sluis"]["grant_type"], "device_code");

    for more in [
        "&scope=openid",
        "&code=c",
        "&refresh_token=r",
        "&user_code=u",
    ] {
        let r = post_token(&up, &format!("{body}{more}")).await;
        assert_eq!(r.status, 400, "{more}");
    }
    let other = "grant_type=refresh_token&refresh_token=r&device_code=the-secret";
    assert_eq!(post_token(&up, other).await.status, 400);
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 1);

    let headers = [FORM, (XFF, A), ("User-Agent", "the-agent")];
    let r = http(
        &up,
        "POST",
        "/device_authorization",
        &headers,
        b"client_id=app",
    )
    .await;
    assert_eq!(r.status, 200);
    let rec = last_record(&up);
    assert_eq!(rec["metadata"]["event_code"], "entry.device_authorization");
    let all = serde_json::to_string(&*up.fake.emitted.lock().unwrap()).unwrap();
    for sent in ["the-item", "the-secret", "the-agent", A] {
        assert!(!all.contains(sent), "{sent} is in the audit records");
    }
}

/// There is no introspection endpoint: a token of any installation sent to `/introspect` is answered as an unrouted
/// path, and the refusal is audited as a route that does not exist.
///
/// verifies: REQ-SEC-011
#[tokio::test]
async fn there_is_no_introspection_endpoint() {
    let up = up().await;
    for method in ["GET", "POST"] {
        let r = http(&up, method, "/introspect", &[FORM], b"token=abc").await;
        assert_eq!(r.status, 404, "{method}");
    }
    let recs = up.fake.emitted.lock().unwrap().clone();
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert!(
        recs.iter()
            .all(|r| r["metadata"]["event_code"] == "entry.unrouted" && r["status_code"] == "route")
    );
}

/// verifies: REQ-UX-006
#[tokio::test]
async fn an_error_from_an_actor_shows_nothing_of_its_reason() {
    let up = up().await;
    *up.fake.error.lock().unwrap() = Some((ErrorCode::PermissionDenied, "audience-globex-refused"));
    let denied = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    assert_eq!(denied.status, 403);
    let text = denied.text();
    assert!(
        !text.contains("globex") && !text.contains("secret") && !text.contains("refused"),
        "{text}"
    );
    // The reason is in the audit record of the refusal, under the same correlation id, and nowhere in the body.
    let recs = up.fake.emitted.lock().unwrap().clone();
    let rec = recs
        .iter()
        .find(|r| r["metadata"]["correlation_uid"].as_str() == denied.h("atoom-correlation-id"))
        .expect("the audit record of the refusal");
    assert_eq!(rec["status_code"], "rpc_permission_denied");
    assert!(
        !text.contains("rpc_permission_denied"),
        "the body names the reason: {text}"
    );
    *up.fake.error.lock().unwrap() = Some((ErrorCode::Unavailable, "x"));
    assert_eq!(
        http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"")
            .await
            .status,
        503
    );
    *up.fake.error.lock().unwrap() = Some((ErrorCode::Internal, "x"));
    let internal = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    assert_eq!(internal.status, 500);
    // A refusal of entry's own and one from inside have the same body for the same status.
    let own = http(&up, "GET", "/authorize?state=%zz", &[], b"").await;
    *up.fake.error.lock().unwrap() = Some((ErrorCode::InvalidArgument, "bound"));
    let inner = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    assert_eq!((own.status, inner.status), (400, 400));
    assert_eq!(own.body, inner.body);
}

/// Every error an actor can return, with the status and the Connect code of the answer.
const ACTOR_ERRORS: [(ErrorCode, u16, &str); 12] = [
    (ErrorCode::InvalidArgument, 400, "invalid_argument"),
    (ErrorCode::FailedPrecondition, 400, "failed_precondition"),
    (ErrorCode::Unauthenticated, 401, "unauthenticated"),
    (ErrorCode::PermissionDenied, 403, "permission_denied"),
    (ErrorCode::NotFound, 404, "not_found"),
    (ErrorCode::AlreadyExists, 409, "already_exists"),
    (ErrorCode::Aborted, 409, "aborted"),
    (ErrorCode::ResourceExhausted, 429, "resource_exhausted"),
    (ErrorCode::Internal, 500, "internal"),
    (ErrorCode::Unimplemented, 501, "unimplemented"),
    (ErrorCode::Unavailable, 503, "unavailable"),
    (ErrorCode::DeadlineExceeded, 504, "deadline_exceeded"),
];

/// The members of a JSON body, sorted.
fn members(r: &Resp) -> Vec<String> {
    let v: Value = serde_json::from_slice(&r.body).expect("a JSON body");
    let mut names: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    names.sort();
    names
}

/// A client of an OAuth endpoint reads one form of error, whoever refuses it and at whichever step: a method, the media type,
/// the size, a parameter, a limit, or an actor that fails. The body has the two members of the standard and no other, and the
/// headers stay.
///
/// verifies: REQ-SEC-053
#[tokio::test]
async fn every_refusal_at_an_oauth_endpoint_has_the_form_of_the_standard() {
    let up = up().await;
    let refused = |r: &Resp, status: u16, error: &str, what: &str| {
        assert_eq!(r.status, status, "{what}");
        assert_eq!(r.h("content-type"), Some("application/json"), "{what}");
        assert_eq!(r.h("cache-control"), Some("no-store"), "{what}");
        assert_eq!(members(r), ["error", "error_description"], "{what}");
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["error"], error, "{what}");
        let retry = (status == 429).then_some("5");
        assert_eq!(r.h("retry-after"), retry, "{what}");
        assert!(!r.text().contains("secret"), "{what}: {}", r.text());
    };
    let big = vec![b'a'; 40_000];
    for (path, form) in [
        ("/token", "grant_type=refresh_token&refresh_token=r"),
        ("/device_authorization", "client_id=app-a"),
        ("/revoke", "token=t"),
    ] {
        let r = http(&up, "GET", path, &[], b"").await;
        refused(&r, 405, "invalid_request", path);
        assert_eq!(r.h("allow"), Some("POST"), "{path}");
        let r = http(&up, "POST", path, &[JSON], b"{}").await;
        refused(&r, 415, "invalid_request", path);
        let r = http(&up, "POST", path, &[FORM], &big).await;
        refused(&r, 413, "invalid_request", path);
        let query = format!("{path}?secret=1");
        let r = http(&up, "POST", &query, &[FORM], form.as_bytes()).await;
        refused(&r, 400, "invalid_request", path);
        for (code, status, _) in ACTOR_ERRORS {
            *up.fake.error.lock().unwrap() = Some((code, "secret"));
            let r = http(&up, "POST", path, &[FORM], form.as_bytes()).await;
            let error = match status {
                400 => "invalid_request",
                401 => "invalid_client",
                403 => "access_denied",
                429 | 503 | 504 => "temporarily_unavailable",
                _ => "server_error",
            };
            refused(&r, status, error, &format!("{path} {code:?}"));
        }
        *up.fake.error.lock().unwrap() = None;
        *up.fake.reply.lock().unwrap() = Some(reply(200, &[("X-Internal", "secret")]));
        let r = http(&up, "POST", path, &[FORM], form.as_bytes()).await;
        refused(&r, 500, "server_error", path);
        *up.fake.reply.lock().unwrap() = None;
    }
    let r = post_token(&up, "grant_type=password").await;
    refused(&r, 400, "unsupported_grant_type", "a grant");
}

/// Everywhere else a refusal is problem details, whose `type` is an address of the site. `error` is not in it. On a Connect
/// service every one also has the Connect code, whether `entry` refused or the service did.
///
/// verifies: REQ-SEC-052
#[tokio::test]
async fn every_other_refusal_is_problem_details_and_a_connect_service_adds_the_code() {
    fn problem(r: &Resp, status: u16, code: Option<&str>, what: &str) {
        assert_eq!(r.status, status, "{what}");
        let form = Some("application/problem+json");
        assert_eq!(r.h("content-type"), form, "{what}");
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["status"], status, "{what}");
        assert_eq!(v["code"].as_str(), code, "{what}");
        let kind = v["type"].as_str().unwrap();
        assert!(
            kind.starts_with("https://sluis.id/problems/"),
            "{what}: {kind}"
        );
        let all: &[&str] = match code {
            Some(_) => &["code", "status", "title", "type"],
            None => &["status", "title", "type"],
        };
        assert_eq!(members(r), all, "{what}");
    }
    let up = up().await;
    let authorize = format!("/authorize?{AUTHORIZE_Q}");
    for (method, target, body, status) in [
        ("GET", "/nope", &b""[..], 404),
        ("GET", "/authorize?state=%zz", b"", 400),
        ("DELETE", "/jwks", b"", 405),
        ("GET", "/userinfo?access_token=secret", b"", 400),
        ("POST", "/healthz", b"", 405),
        ("POST", "/signout", b"", 415),
    ] {
        let r = http(&up, method, target, &[], body).await;
        problem(&r, status, None, target);
    }
    for (code, status, _) in ACTOR_ERRORS {
        *up.fake.error.lock().unwrap() = Some((code, "secret"));
        let r = http(&up, "GET", &authorize, &[], b"").await;
        problem(&r, status, None, &format!("authorize {code:?}"));
    }
    let audit = audit_front().await;
    let kv = kv_path("Get");
    let sessions = sessions_path("List");
    let persons = "/sluis.persons.v2alpha1.PersonsService/ListHolds";
    let big = vec![b' '; 20_000];
    for (up, path, body) in [
        (&up, kv.as_str(), &br#"{"store":"dev"}"#[..]),
        (&up, &sessions, br#"{"person":"workforce/x"}"#),
        (&up, persons, b"{}"),
        (&audit, SEARCH, br#"{"tenants":["acme"]}"#),
    ] {
        *up.fake.error.lock().unwrap() = None;
        let r = http(up, "GET", path, &[], b"").await;
        problem(&r, 405, Some("unimplemented"), path);
        assert_eq!(r.h("allow"), Some("POST"), "{path}");
        let r = http(up, "POST", path, &[FORM], b"a=b").await;
        problem(&r, 415, Some("invalid_argument"), path);
        let r = http(up, "POST", path, &[JSON], &big).await;
        problem(&r, 413, Some("invalid_argument"), path);
        let r = http(up, "POST", path, &[JSON], b"{").await;
        problem(&r, 400, Some("invalid_argument"), path);
        for (code, status, word) in ACTOR_ERRORS {
            *up.fake.error.lock().unwrap() = Some((code, "secret"));
            let r = http(up, "POST", path, &[JSON], body).await;
            problem(&r, status, Some(word), &format!("{path} {code:?}"));
        }
    }
    // A method that a service does not have is one of its refusals too.
    for path in [kv_path("Export"), sessions_path("Export")] {
        let r = http(&up, "POST", &path, &[JSON], b"{}").await;
        problem(&r, 404, Some("not_found"), &path);
    }
}

#[tokio::test]
async fn a_reply_entry_cannot_relay_exactly_is_a_server_error() {
    let up = up().await;
    for bad in [
        reply(302, &[("X-Internal", "leak")]),
        reply(302, &[("Content-Security-Policy", "default-src *")]),
        reply(99, &[]),
        reply(700, &[]),
        reply(200, &[("Content-Type", "a"), ("content-type", "b")]),
        reply(200, &[("Location", "bad\r\nvalue")]),
    ] {
        *up.fake.reply.lock().unwrap() = Some(bad);
        let r = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
        assert_eq!(r.status, 500);
        assert!(!r.text().contains("leak"));
        assert!(r.h("x-internal").is_none());
    }
}

#[tokio::test]
async fn methods_and_paths_are_closed() {
    let up = up().await;
    let r = http(&up, "PUT", "/authorize", &[FORM], b"a=1").await;
    assert_eq!((r.status, r.h("allow")), (405, Some("GET, POST")));
    let r = http(&up, "GET", "/token", &[], b"").await;
    assert_eq!((r.status, r.h("allow")), (405, Some("POST")));
    assert_eq!(http(&up, "DELETE", "/jwks", &[], b"").await.status, 405);
    assert_eq!(http(&up, "OPTIONS", "/token", &[], b"").await.status, 405);
    for path in [
        "/",
        "/jwks/",
        "/JWKS",
        "/authorize/",
        "//authorize",
        "/sluis.session.v2alpha1.SessionService/Token",
        "/sluis.store.v2alpha1.StoreService/Get",
    ] {
        assert_eq!(http(&up, "GET", path, &[], b"").await.status, 404, "{path}");
    }
    let c = up.fake.calls.lock().unwrap();
    assert!(c.authorize.is_empty() && c.token.is_empty());
}

/// The authorization endpoint takes its parameters in the query of a GET or in the form body of a POST, and the request
/// that session gets is the same (OpenID Connect Core section 3.1.2.1). A POST with a query has two sources and is refused,
/// like a GET with a body; the media type, the size and the syntax of the body are checked as the token endpoint checks its
/// own, and the list of names is the same closed list.
#[tokio::test]
async fn authorize_takes_a_form_post_as_it_takes_a_query() {
    let up = up().await;
    let got = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    let posted = http(&up, "POST", "/authorize", &[FORM], AUTHORIZE_Q.as_bytes()).await;
    assert_eq!((got.status, posted.status), (200, 200));
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.authorize.len(), 2);
        assert_eq!(c.authorize[0], c.authorize[1], "a POST is the same request");
    }
    let charset = (
        "Content-Type",
        "application/x-www-form-urlencoded; charset=utf-8",
    );
    #[allow(clippy::type_complexity)]
    let refused: [(&str, &str, &[(&str, &str)], Vec<u8>, u16); 11] = [
        (
            "a POST with a query",
            "/authorize?state=x",
            &[FORM],
            AUTHORIZE_Q.into(),
            400,
        ),
        ("a GET with a body", "", &[FORM], AUTHORIZE_Q.into(), 400),
        (
            "the wrong media type",
            "/authorize",
            &[("Content-Type", "text/plain")],
            AUTHORIZE_Q.into(),
            415,
        ),
        ("no media type", "/authorize", &[], AUTHORIZE_Q.into(), 415),
        (
            "JSON",
            "/authorize",
            &[("Content-Type", "application/json")],
            b"{}".to_vec(),
            415,
        ),
        (
            "an audience",
            "/authorize",
            &[FORM],
            format!("{AUTHORIZE_Q}&audience=rs-example").into(),
            400,
        ),
        (
            "a repeated parameter",
            "/authorize",
            &[FORM],
            format!("{AUTHORIZE_Q}&state=again").into(),
            400,
        ),
        (
            "a bad escape",
            "/authorize",
            &[FORM],
            b"state=%zz".to_vec(),
            400,
        ),
        (
            "bytes that are not UTF-8",
            "/authorize",
            &[FORM],
            b"state=%ff&a=\xff".to_vec(),
            400,
        ),
        (
            "a body over the limit",
            "/authorize",
            &[FORM],
            format!("state={}", "a".repeat(40_000)).into(),
            413,
        ),
        (
            "a charset it does not know",
            "/authorize",
            &[(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=latin-1",
            )],
            AUTHORIZE_Q.into(),
            415,
        ),
    ];
    for (what, target, headers, body, want) in refused {
        let (method, target) = if what == "a GET with a body" {
            ("GET", format!("/authorize?{AUTHORIZE_Q}"))
        } else {
            ("POST", target.to_owned())
        };
        let r = http(&up, method, &target, headers, &body).await;
        assert_eq!(r.status, want, "{what}");
    }
    let r = http(
        &up,
        "POST",
        "/authorize",
        &[charset],
        AUTHORIZE_Q.as_bytes(),
    )
    .await;
    assert_eq!(
        r.status, 200,
        "charset=utf-8 is the one charset of the format"
    );
    assert_eq!(
        up.fake.calls.lock().unwrap().authorize.len(),
        3,
        "a refused request reached session"
    );
}

/// `display`, `ui_locales`, `claims_locales`, `login_hint` and `claims` are parameters of OpenID Connect Core section
/// 3.1.2.1 and 5.5 that an OP may ignore (discovery says `claims_parameter_supported` is false). `/authorize` ignores
/// them, in a query and in a form, and session gets the request without them; a repeat is refused as for any parameter.
/// The parameters that narrow or bind what is issued and that sluis does not serve are refused (`audience`,
/// `authorization_details`, `dpop_jkt`), in a query and in a form. (`request`,
/// `request_uri` and `registration` are answered by `session` with the errors of section 3.1.2.6.)
///
/// verifies: REQ-AUTHN-036
#[tokio::test]
async fn authorize_ignores_the_hints_and_refuses_what_it_cannot_ignore() {
    let up = up().await;
    let hints = "display=page&ui_locales=de+en&claims_locales=de&login_hint=alice%40example.test&claims=%7B%7D";
    let plain = http(&up, "GET", &format!("/authorize?{AUTHORIZE_Q}"), &[], b"").await;
    let query = http(
        &up,
        "GET",
        &format!("/authorize?{AUTHORIZE_Q}&{hints}"),
        &[],
        b"",
    )
    .await;
    let form = http(
        &up,
        "POST",
        "/authorize",
        &[FORM],
        format!("{AUTHORIZE_Q}&{hints}").as_bytes(),
    )
    .await;
    assert_eq!((plain.status, query.status, form.status), (200, 200, 200));
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.authorize.len(), 3);
        assert_eq!(c.authorize[0], c.authorize[1]);
        assert_eq!(c.authorize[0], c.authorize[2]);
    }
    for name in [
        "display",
        "ui_locales",
        "claims_locales",
        "login_hint",
        "claims",
    ] {
        let r = http(
            &up,
            "GET",
            &format!("/authorize?{AUTHORIZE_Q}&{name}=a&{name}=a"),
            &[],
            b"",
        )
        .await;
        assert_eq!(r.status, 400, "a repeated {name}");
    }
    // The parameters that narrow or bind what is issued are refused, in a query and in a form, each of them.
    let refused = [
        "audience=api-example-test",
        "authorization_details=%5B%7B%22type%22%3A%22payment-example%22%7D%5D",
        "dpop_jkt=0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
    ];
    for param in refused {
        for (method, target, body) in [
            (
                "GET",
                format!("/authorize?{AUTHORIZE_Q}&{param}"),
                String::new(),
            ),
            (
                "POST",
                "/authorize".to_owned(),
                format!("{AUTHORIZE_Q}&{param}"),
            ),
        ] {
            let headers: &[(&str, &str)] = if method == "POST" { &[FORM] } else { &[] };
            let r = http(&up, method, &target, headers, body.as_bytes()).await;
            assert_eq!(r.status, 400, "{method} {param}");
            let value = param.split_once('=').unwrap().1;
            assert!(!r.text().contains(value), "{method} {param}");
        }
    }
    {
        let recs = up.fake.emitted.lock().unwrap().clone();
        let n = recs
            .iter()
            .filter(|r| r["status_code"] == "refused_parameter")
            .count();
        assert_eq!(n, 2 * refused.len(), "{recs:?}");
    }
    assert_eq!(up.fake.calls.lock().unwrap().authorize.len(), 3);
}

#[tokio::test]
async fn token_is_dispatched_by_grant_type() {
    let up = up().await;
    let r = post_token(&up, "grant_type=authorization_code&code=c1&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcb&code_verifier=v&client_id=sluis-cli").await;
    assert_eq!(r.status, 200);
    let r = post_token(&up, "grant_type=refresh_token&refresh_token=r1&scope=openid&client_id=sluis-cli&client_secret=s").await;
    assert_eq!(r.status, 200);
    let ex = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=jwt&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&audience=example-app&client_id=sluis-cli";
    assert_eq!(post_token(&up, ex).await.status, 200);
    let c = up.fake.calls.lock().unwrap();
    assert_eq!(c.token.len(), 2);
    assert_eq!(
        (c.token[0].code.as_str(), c.token[0].code_verifier.as_str()),
        ("c1", "v")
    );
    assert_eq!(
        (
            c.token[1].refresh_token.as_str(),
            c.token[1].client_secret.as_str()
        ),
        ("r1", "s")
    );
    assert_eq!(c.exchange.len(), 1);
    assert_eq!(
        (
            c.exchange[0].audience.as_str(),
            c.exchange[0].subject_token.as_str()
        ),
        ("example-app", "jwt")
    );
}

/// verifies: REQ-AUTHN-036, REQ-AUTHN-015, REQ-AUTHN-012
#[tokio::test]
async fn token_refuses_what_its_grant_does_not_list() {
    let up = up().await;
    for body in [
        "",
        "grant_type=password&username=a&password=b",
        "grant_type=",
        "grant_type=authorization_code&grant_type=refresh_token",
        "grant_type=authorization_code&code=c&unknown=1",
        // a field of another grant
        "grant_type=authorization_code&code=c&refresh_token=r",
        "grant_type=refresh_token&refresh_token=r&code=c",
        "grant_type=refresh_token&refresh_token=r&audience=a",
        "code=c",
    ] {
        let r = post_token(&up, body).await;
        assert_eq!(r.status, 400, "{body}");
        assert!(!r.text().contains("password"));
    }
    // An unserved grant is `unsupported_grant_type`; a missing one is `invalid_request`.
    for body in [
        "grant_type=password&username=a",
        "grant_type=",
        "grant_type=authorization_codes",
    ] {
        let r = post_token(&up, body).await;
        assert_eq!(r.status, 400);
        assert!(r.text().contains("\"unsupported_grant_type\""), "{body}");
    }
    let missing = post_token(&up, "code=c").await;
    assert!(missing.text().contains("\"invalid_request\""));
    let ex_with_code = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t&code=c";
    assert_eq!(post_token(&up, ex_with_code).await.status, 400);
    // the query string takes no parameter on the token endpoint
    assert_eq!(
        http(
            &up,
            "POST",
            "/token?grant_type=refresh_token",
            &[FORM],
            b"grant_type=refresh_token&refresh_token=r"
        )
        .await
        .status,
        400
    );
    let c = up.fake.calls.lock().unwrap();
    assert!(c.token.is_empty() && c.exchange.is_empty());
}

#[tokio::test]
async fn token_checks_the_media_type_and_the_size() {
    let up = up().await;
    let body = "grant_type=refresh_token&refresh_token=r";
    assert_eq!(
        http(
            &up,
            "POST",
            "/token",
            &[("Content-Type", "application/json")],
            body.as_bytes()
        )
        .await
        .status,
        415
    );
    assert_eq!(
        http(&up, "POST", "/token", &[], body.as_bytes())
            .await
            .status,
        415
    );
    assert_eq!(
        http(
            &up,
            "POST",
            "/token",
            &[(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=latin1"
            )],
            body.as_bytes()
        )
        .await
        .status,
        415
    );
    assert_eq!(
        http(
            &up,
            "POST",
            "/token",
            &[(
                "content-type",
                "Application/X-WWW-Form-Urlencoded; charset=UTF-8"
            )],
            body.as_bytes()
        )
        .await
        .status,
        200
    );
    let big = format!(
        "grant_type=refresh_token&refresh_token={}",
        "a".repeat(40_000)
    );
    assert_eq!(post_token(&up, &big).await.status, 413);
    // a value at the per-value bound is read
    let many = format!("grant_type=refresh_token&scope={}", "b".repeat(8192));
    assert_eq!(post_token(&up, &many).await.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 2);
}

#[tokio::test]
async fn client_authentication_by_header_or_form_reaches_session_and_exchange() {
    let up = up().await;
    let r = http(
        &up,
        "POST",
        "/token",
        &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
        b"grant_type=authorization_code&code=c",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        up.fake.calls.lock().unwrap().token[0].authorization,
        "Basic Zm9vOmJhcg=="
    );
    // Exchange takes the header (client_secret_basic) ...
    let ex = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t";
    let r = http(
        &up,
        "POST",
        "/token",
        &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
        ex.as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200);
    // ... or the form field (client_secret_post).
    let post = format!("{ex}&client_id=app&client_secret=s3cret%2B%3D");
    assert_eq!(post_token(&up, &post).await.status, 200);
    let c = up.fake.calls.lock().unwrap();
    assert_eq!(c.exchange.len(), 2);
    assert_eq!(c.exchange[0].authorization, "Basic Zm9vOmJhcg==");
    assert_eq!(c.exchange[0].client_secret, "");
    assert_eq!(c.exchange[1].authorization, "");
    assert_eq!(
        (
            c.exchange[1].client_id.as_str(),
            c.exchange[1].client_secret.as_str()
        ),
        ("app", "s3cret+=")
    );
}

#[tokio::test]
async fn every_advertised_client_authentication_method_is_accepted_by_a_grant() {
    // RFC 8414 lists the methods of the endpoint, not of a grant: `none` is what a public client uses for
    // authorization_code and refresh_token, the secret methods are what a confidential client uses for those two and
    // for the token-exchange grant. A method that discovery advertises and no grant takes would be a lie, and a method
    // that is added needs a case.
    let up = up().await;
    let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
    let doc: Value = serde_json::from_slice(&d.body).unwrap();
    let methods: Vec<String> = doc["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_owned())
        .collect();
    let ex = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t";
    for m in &methods {
        match m.as_str() {
            "none" => {
                let code = "grant_type=authorization_code&code=c&client_id=app";
                assert_eq!(post_token(&up, code).await.status, 200);
                let refresh = "grant_type=refresh_token&refresh_token=r&client_id=app";
                assert_eq!(post_token(&up, refresh).await.status, 200);
                let c = up.fake.calls.lock().unwrap();
                assert_eq!(c.token.len(), 2);
                for t in &c.token {
                    assert_eq!(
                        (t.authorization.as_str(), t.client_secret.as_str()),
                        ("", "")
                    );
                }
            }
            "client_secret_basic" => {
                let r = http(
                    &up,
                    "POST",
                    "/token",
                    &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
                    ex.as_bytes(),
                )
                .await;
                assert_eq!(r.status, 200);
                {
                    let c = up.fake.calls.lock().unwrap();
                    assert_eq!(
                        c.exchange.last().unwrap().authorization,
                        "Basic Zm9vOmJhcg=="
                    );
                }
                // The code and the refresh grants hand the header to session as it came.
                let code = "grant_type=authorization_code&code=c";
                let refresh = "grant_type=refresh_token&refresh_token=r";
                for body in [code, refresh] {
                    let r = http(
                        &up,
                        "POST",
                        "/token",
                        &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
                        body.as_bytes(),
                    )
                    .await;
                    assert_eq!(r.status, 200, "{body}");
                }
                let c = up.fake.calls.lock().unwrap();
                for t in c.token.iter().rev().take(2) {
                    assert_eq!(t.authorization, "Basic Zm9vOmJhcg==");
                    assert_eq!(t.client_secret, "");
                }
            }
            "client_secret_post" => {
                let post = format!("{ex}&client_id=app&client_secret=s");
                assert_eq!(post_token(&up, &post).await.status, 200);
                {
                    let c = up.fake.calls.lock().unwrap();
                    assert_eq!(c.exchange.last().unwrap().client_secret, "s");
                }
                let code = "grant_type=authorization_code&code=c&client_id=app&client_secret=s";
                let refresh =
                    "grant_type=refresh_token&refresh_token=r&client_id=app&client_secret=s";
                for body in [code, refresh] {
                    assert_eq!(post_token(&up, body).await.status, 200, "{body}");
                }
                let c = up.fake.calls.lock().unwrap();
                for t in c.token.iter().rev().take(2) {
                    assert_eq!(
                        (
                            t.client_id.as_str(),
                            t.client_secret.as_str(),
                            t.authorization.as_str()
                        ),
                        ("app", "s", "")
                    );
                }
            }
            "private_key_jwt" => {
                for body in [
                    ex,
                    "grant_type=authorization_code&code=c",
                    "grant_type=refresh_token&refresh_token=r",
                ] {
                    let form = format!("{body}&{ASSERTED}");
                    assert_eq!(post_token(&up, &form).await.status, 200, "{body}");
                }
                let c = up.fake.calls.lock().unwrap();
                let x = c.exchange.last().unwrap();
                assert_eq!(
                    (
                        x.client_assertion_type.as_str(),
                        x.client_assertion.as_str()
                    ),
                    (ASSERTION_TYPE, "a.b.c")
                );
                for t in c.token.iter().rev().take(2) {
                    assert_eq!(
                        (
                            t.client_assertion_type.as_str(),
                            t.client_assertion.as_str()
                        ),
                        (ASSERTION_TYPE, "a.b.c")
                    );
                }
            }
            other => {
                panic!("discovery advertises {other}, and no case shows a grant that accepts it")
            }
        }
    }
    assert_eq!(methods.len(), 4);
}

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The two parameters of private_key_jwt as a form carries them. entry reads neither; session and exchange do.
const ASSERTED: &str = "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=a.b.c";

/// The revocation and the device authorization carry an assertion to session as the token endpoint does, and what the
/// contract cannot carry is refused before any actor is called: a parameter of the authentication that is present and
/// empty, one sent twice, an assertion longer than one can be, and in an exchange an assertion beside a header.
///
/// verifies: REQ-CLIENT-058
#[tokio::test]
async fn a_client_assertion_is_carried_to_the_actor_or_refused_at_the_edge() {
    let up = up().await;
    for (path, body) in [
        ("/revoke", "token=t"),
        ("/device_authorization", "scope=openid"),
        (
            "/token",
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=d",
        ),
    ] {
        let form = format!("{body}&{ASSERTED}");
        let r = http(&up, "POST", path, &[FORM], form.as_bytes()).await;
        assert_eq!(r.status, 200, "{path}");
    }
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.revoke[0].client_assertion, "a.b.c");
        assert_eq!(c.revoke[0].client_assertion_type, ASSERTION_TYPE);
        assert_eq!(c.device[0].client_assertion, "a.b.c");
        assert_eq!(c.device[0].client_assertion_type, ASSERTION_TYPE);
        assert_eq!(c.token[0].client_assertion, "a.b.c");
        assert_eq!(c.token[0].client_assertion_type, ASSERTION_TYPE);
    }
    let ex = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t";
    let code = "grant_type=authorization_code&code=c";
    let long = "a".repeat(4097);
    for form in [
        format!("{code}&{ASSERTED}&client_secret="),
        format!("{code}&client_assertion=&client_assertion_type="),
        format!("{code}&client_assertion_type=x&client_assertion="),
        format!("{code}&client_assertion={long}"),
        format!("{code}&{ASSERTED}&client_assertion=d.e.f"),
        format!("{ex}&{ASSERTED}&client_secret="),
    ] {
        assert_eq!(post_token(&up, &form).await.status, 400, "{form}");
    }
    for form in [
        format!("{ex}&{ASSERTED}"),
        format!("{ex}&{ASSERTED}&client_secret=s"),
    ] {
        let r = http(
            &up,
            "POST",
            "/token",
            &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
            form.as_bytes(),
        )
        .await;
        assert_eq!(r.status, 400, "{form}");
    }
    let c = up.fake.calls.lock().unwrap();
    assert_eq!((c.token.len(), c.exchange.len()), (1, 0));
}

#[tokio::test]
async fn an_authorization_header_that_is_present_and_empty_is_refused() {
    // An empty header must not read as "no authentication": it would hide a second method beside client_secret.
    let up = up().await;
    let ex = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t&client_id=sluis-cli";
    for form in [ex.to_owned(), format!("{ex}&client_secret=s")] {
        let r = http(
            &up,
            "POST",
            "/token",
            &[FORM, ("Authorization", "")],
            form.as_bytes(),
        )
        .await;
        assert_eq!(r.status, 400);
        assert!(r.text().contains("invalid_request"));
    }
    assert!(up.fake.calls.lock().unwrap().exchange.is_empty());
}

#[tokio::test]
async fn two_client_authentication_methods_in_one_exchange_are_refused_at_the_edge() {
    // RFC 6749 section 2.3: a client uses one method per request. Even an empty secret is a second method.
    let up = up().await;
    let ex = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t";
    for form in [
        format!("{ex}&client_secret=s"),
        format!("{ex}&client_secret="),
    ] {
        let r = http(
            &up,
            "POST",
            "/token",
            &[FORM, ("Authorization", "Basic Zm9vOmJhcg==")],
            form.as_bytes(),
        )
        .await;
        assert_eq!(r.status, 400);
        assert!(r.text().contains("invalid_request"));
        assert!(!r.text().contains("Zm9v") && !r.text().contains("=s"));
    }
    assert!(up.fake.calls.lock().unwrap().exchange.is_empty());
}

#[tokio::test]
async fn callback_passes_the_signin_cookie_and_only_that_cookie() {
    let up = up().await;
    let r = http(
        &up,
        "GET",
        "/callback?code=abc&state=st&iss=https%3A%2F%2Fidp.example.com",
        &[("Cookie", "other=1; __Host-sluis_signin=cv123; more=2")],
        b"",
    )
    .await;
    assert_eq!(r.status, 200);
    let r = http(
        &up,
        "GET",
        "/callback?error=access_denied&state=st",
        &[],
        b"",
    )
    .await;
    assert_eq!(r.status, 200);
    let dup = http(
        &up,
        "GET",
        "/callback?code=abc",
        &[("Cookie", "__Host-sluis_signin=a; __Host-sluis_signin=b")],
        b"",
    )
    .await;
    assert_eq!(dup.status, 400);
    let c = up.fake.calls.lock().unwrap();
    assert_eq!(c.callback.len(), 2);
    assert_eq!(
        (
            c.callback[0].cookie.as_str(),
            c.callback[0].code.as_str(),
            c.callback[0].iss.as_str()
        ),
        ("cv123", "abc", "https://idp.example.com")
    );
    assert_eq!(
        (c.callback[1].cookie.as_str(), c.callback[1].error.as_str()),
        ("", "access_denied")
    );
}

/// verifies: REQ-AUTHN-012, REQ-KEYS-016
#[tokio::test]
async fn discovery_and_the_key_set_are_built_from_the_store_and_cacheable() {
    let up = up().await;
    let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
    assert_eq!(d.status, 200);
    assert_eq!(d.h("cache-control"), Some("public, max-age=300"));
    assert_eq!(d.h("content-type"), Some("application/json"));
    let doc: Value = serde_json::from_slice(&d.body).unwrap();
    assert_eq!(doc["issuer"], ISSUER);
    assert_eq!(doc["jwks_uri"], format!("{ISSUER}/jwks"));
    assert_eq!(
        doc["token_endpoint_auth_methods_supported"],
        serde_json::json!([
            "none",
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt"
        ])
    );
    for member in [
        "token_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
    ] {
        assert_eq!(
            doc[member],
            serde_json::json!(["ES256", "ES384"]),
            "{member}"
        );
    }
    // The revocation endpoint authenticates the client as the token endpoint does (REQ-TOKEN-009).
    assert_eq!(
        doc["revocation_endpoint_auth_methods_supported"],
        doc["token_endpoint_auth_methods_supported"]
    );
    let k = http(&up, "GET", "/jwks", &[], b"").await;
    assert_eq!(k.status, 200);
    assert_eq!(k.h("cache-control"), Some("public, max-age=300"));
    let set: Value = serde_json::from_slice(&k.body).unwrap();
    assert_eq!(
        set["keys"].as_array().unwrap().len(),
        1,
        "a revoked key is not published"
    );
    assert_eq!(set["keys"][0]["kid"], "kid-1");
    assert_eq!(set["keys"][0]["crv"], "P-384");
    assert_eq!(set["keys"][0]["alg"], "ES384");
    // HEAD is answered like GET without a body; a parameter is refused; a repeat reads the store once.
    let h = http(&up, "HEAD", "/jwks", &[], b"").await;
    assert_eq!((h.status, h.body.len()), (200, 0));
    assert_eq!(http(&up, "GET", "/jwks?x=1", &[], b"").await.status, 400);
    assert_eq!(
        *up.fake.store_gets.lock().unwrap(),
        3,
        "one Boundary, one KeyPlan and one SigningRing read"
    );
}

/// The discovery document that `entry` serves lists what `entry` serves. It is the golden file, with the issuer of this
/// test; every endpoint in it is a route that reaches the actor behind (and no other endpoint field is in it); each
/// grant it lists is dispatched to its actor and a grant it does not list is refused; and `/authorize` hands `request`,
/// `request_uri` and `registration` to `session` to be answered as not supported, as `request_uri_parameter_supported: false`
/// says. What the document says of the behaviour of `session` (response types and modes, PKCE, `iss`, subject type, ID token
/// algorithm, scopes) is held to the same file by `session`'s tests.
///
/// verifies: REQ-AUTHN-006
#[tokio::test]
async fn the_served_discovery_document_lists_what_entry_serves_and_no_more() {
    let up = up().await;
    let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
    assert_eq!(d.status, 200);
    let doc: Value = serde_json::from_slice(&d.body).unwrap();
    let golden: Value = serde_json::from_str(
        &include_str!("testdata/discovery.json").replace("https://sluis.example.test", ISSUER),
    )
    .unwrap();
    assert_eq!(doc, golden, "the served document is the golden file");
    // The OAuth name serves the same document, so what the golden says is true at both locations.
    let oauth = http(
        &up,
        "GET",
        "/.well-known/oauth-authorization-server",
        &[],
        b"",
    )
    .await;
    assert_eq!((oauth.status, &oauth.body), (200, &d.body));

    // The endpoint fields are exactly these routes, and each URL is the issuer and the path of a route that answers.
    let urls: Vec<(&str, &str)> = doc
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.ends_with("_endpoint") || k.ends_with("_uri"))
        .filter(|(k, _)| !k.ends_with("_supported"))
        .map(|(k, v)| (k.as_str(), v.as_str().unwrap()))
        .collect();
    // Sorted: the member order of a parsed object depends on the features of the workspace build.
    let mut names: Vec<&str> = urls.iter().map(|(k, _)| *k).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "authorization_endpoint",
            "end_session_endpoint",
            "jwks_uri",
            "revocation_endpoint",
            "token_endpoint",
            "userinfo_endpoint"
        ],
        "an endpoint field without a route behind it (or the reverse) is an untruth"
    );
    let path = |url: &str| url.strip_prefix(ISSUER).unwrap().to_owned();
    for (name, url) in urls {
        let path = path(url);
        match name {
            "authorization_endpoint" => {
                let r = http(&up, "GET", &format!("{path}?{AUTHORIZE_Q}"), &[], b"").await;
                assert_eq!(r.status, 200, "{name}");
                assert_eq!(up.fake.calls.lock().unwrap().authorize.len(), 1);
            }
            "token_endpoint" => {
                let r = post_token(&up, "grant_type=refresh_token&refresh_token=r").await;
                assert_eq!((r.status, path.as_str()), (200, "/token"), "{name}");
            }
            "jwks_uri" => {
                let r = http(&up, "GET", &path, &[], b"").await;
                assert_eq!(r.status, 200, "{name}");
                assert!(serde_json::from_slice::<Value>(&r.body).unwrap()["keys"].is_array());
            }
            "userinfo_endpoint" => {
                let r = http(&up, "GET", &path, &[("Authorization", "Bearer t")], b"").await;
                assert_eq!((r.status, path.as_str()), (200, "/userinfo"), "{name}");
                assert_eq!(up.fake.calls.lock().unwrap().userinfo.len(), 1);
            }
            "revocation_endpoint" => {
                let r = http(&up, "POST", &path, &[FORM], b"token=t&client_id=app").await;
                assert_eq!((r.status, path.as_str()), (200, "/revoke"), "{name}");
                assert_eq!(up.fake.calls.lock().unwrap().revoke.len(), 1);
            }
            "end_session_endpoint" => {
                let r = http(&up, "GET", &path, &[], b"").await;
                assert_eq!((r.status, path.as_str()), (200, "/end_session"), "{name}");
                assert_eq!(up.fake.calls.lock().unwrap().end_session.len(), 1);
            }
            other => panic!("{other} is listed and no case shows the route behind it"),
        }
    }
    // What other providers list and this one does not serve is not in the document and not routed.
    for (field, route) in [
        ("introspection_endpoint", "/introspect"),
        ("registration_endpoint", "/register"),
        ("pushed_authorization_request_endpoint", "/par"),
    ] {
        assert!(doc.get(field).is_none(), "{field}");
        for method in ["GET", "POST"] {
            let r = http(&up, method, route, &[FORM], b"token=t").await;
            assert_eq!(r.status, 404, "{method} {route}");
        }
    }
    // With no verification client the approval page is off, and the device authorization grant is served and not listed: a
    // client that found it here would start a sign-in that cannot end.
    assert!(doc.get("device_authorization_endpoint").is_none());
    let form = b"client_id=app&scope=openid";
    let r = http(&up, "POST", "/device_authorization", &[FORM], form).await;
    assert_eq!(r.status, 200);

    // Each grant the document lists reaches its actor; each that it does not list is refused before any actor.
    let before = {
        let c = up.fake.calls.lock().unwrap();
        (c.token.len(), c.exchange.len())
    };
    let listed: Vec<&str> = doc["grant_types_supported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect();
    for (n, grant) in listed.iter().enumerate() {
        let enc = grant.replace(':', "%3A");
        let body = match *grant {
            "authorization_code" => format!("grant_type={enc}&code=c&client_id=app"),
            "refresh_token" => format!("grant_type={enc}&refresh_token=r&client_id=app"),
            "urn:ietf:params:oauth:grant-type:token-exchange" => {
                format!("grant_type={enc}&subject_token=t&client_id=app")
            }
            other => panic!("{other} is listed and no case shows a request that reaches its actor"),
        };
        assert_eq!(post_token(&up, &body).await.status, 200, "{grant}");
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(
            (c.token.len() - before.0, c.exchange.len() - before.1),
            match n {
                0 => (1, 0),
                1 => (2, 0),
                _ => (2, 1),
            },
            "{grant}"
        );
    }
    assert_eq!(listed.len(), 3);
    assert!(!listed.contains(&"urn:ietf:params:oauth:grant-type:device_code"));
    for grant in [
        "client_credentials",
        "password",
        "implicit",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "urn:ietf:params:oauth:grant-type:saml2-bearer",
    ] {
        assert!(!listed.contains(&grant), "{grant}");
        let r = post_token(&up, &format!("grant_type={}", grant.replace(':', "%3A"))).await;
        assert_eq!(r.status, 400, "{grant}");
        assert!(r.text().contains("\"unsupported_grant_type\""), "{grant}");
    }
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(
            (c.token.len(), c.exchange.len()),
            (before.0 + 2, before.1 + 1)
        );
    }

    // request_uri_parameter_supported is false because /authorize serves no request_uri: entry passes the parameter to
    // session, which answers request_uri_not_supported at the client's redirect (its test holds that side).
    assert_eq!(doc["request_uri_parameter_supported"], false);
    for (param, sent, want) in [
        (
            "request_uri",
            "https%3A%2F%2Frp.example.test%2Fr",
            "https://rp.example.test/r",
        ),
        ("request", "eyJ", "eyJ"),
        ("registration", "%7B%7D", "{}"),
    ] {
        let before = up.fake.calls.lock().unwrap().authorize.len();
        let r = http(
            &up,
            "GET",
            &format!("/authorize?{AUTHORIZE_Q}&{param}={sent}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(r.status, 200, "{param}");
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.authorize.len(), before + 1, "{param}");
        let a = &c.authorize[before];
        let got = [&a.request, &a.request_uri, &a.registration];
        // Exactly the parameter that was sent arrived, with its decoded value, and in its own field.
        let at = ["request", "request_uri", "registration"]
            .iter()
            .position(|n| *n == param)
            .unwrap();
        for (i, v) in got.iter().enumerate() {
            assert_eq!(**v, if i == at { want } else { "" }, "{param}: field {i}");
        }
    }
    // The list of scopes is the document's: only what carries something today (session's test holds it to the scopes it grants).
    assert_eq!(doc["scopes_supported"], serde_json::json!(["openid"]));
}

/// The discovery document is served at the OpenID name and at the OAuth name (OpenID Connect Discovery 1.0 section 4,
/// RFC 8414 section 3), and at the path-inserted form of each for an issuer that has a path (RFC 8414 section 3.1:
/// the name goes between the host and the path). The path must be the issuer's own, byte for byte: an issuer with no
/// path has no inserted location, and the path of another issuer, a prefix of it, a longer one, another case and a
/// trailing slash are not found. Every location answers as the first does: GET and HEAD, public, no parameter.
///
/// verifies: REQ-AUTHN-029
#[tokio::test]
async fn discovery_is_served_at_both_well_known_names_and_the_path_inserted_ones() {
    const NAMES: [&str; 2] = [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ];
    // (issuer, the path after the well-known name that is served, paths that are not)
    let issuers: [(&str, &str, &[&str]); 4] = [
        (
            ISSUER,
            "",
            &["/", "/tenant-a", "/tenant-a/v2", "/.well-known", "x"],
        ),
        (
            "https://sluis.example.test:8443/tenant-a/v2",
            "/tenant-a/v2",
            &[
                "/",
                "/tenant-a",
                "/tenant-a/",
                "/tenant-a/v2/",
                "/tenant-a/v2/x",
                "/tenant-a/v3",
                "/Tenant-a/v2",
                "/v2",
                "//tenant-a/v2",
            ],
        ),
        (
            "https://sluis.example.test/Tenant%2FA/%7e",
            "/Tenant%2FA/%7e",
            &["/Tenant/A/~", "/tenant%2fa/%7e", "/Tenant%2FA/~"],
        ),
        (
            "https://Sluis.Example.TEST:443/a",
            "/a",
            &["/A", "/a/", "/a/b"],
        ),
    ];
    for (issuer, path, wrong) in issuers {
        let up = up().await;
        *up.fake.issuer.lock().unwrap() = Some(issuer.into());
        let first = http(&up, "GET", NAMES[0], &[], b"").await;
        assert_eq!(first.status, 200, "{issuer}");
        for name in NAMES {
            // Without a path (the name itself) and with the issuer's path inserted, when it has one.
            let mut served = vec![name.to_owned()];
            if !path.is_empty() {
                served.push(format!("{name}{path}"));
            }
            for target in served {
                let r = http(&up, "GET", &target, &[], b"").await;
                assert_eq!(r.status, 200, "{issuer} {target}");
                assert_eq!(r.body, first.body, "{issuer} {target}: the same document");
                assert_eq!(r.h("cache-control"), Some("public, max-age=300"));
                assert_eq!(r.h("access-control-allow-origin"), Some("*"));
                assert_eq!(r.h("content-type"), Some("application/json"));
                let h = http(&up, "HEAD", &target, &[], b"").await;
                assert_eq!((h.status, h.body.len()), (200, 0), "{target}");
                // The document, as for the first name: a parameter, a body and another method are refused.
                assert_eq!(
                    http(&up, "GET", &format!("{target}?x=1"), &[], b"")
                        .await
                        .status,
                    400,
                    "{target}"
                );
                let p = http(&up, "POST", &target, &[FORM], b"a=b").await;
                assert_eq!(
                    (p.status, p.h("allow")),
                    (405, Some("GET, HEAD")),
                    "{target}"
                );
            }
            for suffix in wrong {
                let target = format!("{name}{suffix}");
                let r = http(&up, "GET", &target, &[], b"").await;
                assert_eq!(r.status, 404, "{issuer} {target}");
                assert!(!r.text().contains("tenant") && !r.text().contains("issuer"));
            }
        }
        // Another name that starts like a well-known name is not one.
        for target in [
            "/.well-known/openid-configurationx",
            "/.well-known/oauth-authorization-serverx",
            "/.well-known/oauth-protected-resource",
            "/.well-known/openid-configuration.json",
        ] {
            assert_eq!(
                http(&up, "GET", target, &[], b"").await.status,
                404,
                "{target}"
            );
        }
    }
    // The audit front serves neither name.
    let audit = up_front(me_as("harness-forwarder", 0), Front::Audit).await;
    for name in NAMES {
        assert_eq!(
            http(&audit, "GET", name, &[], b"").await.status,
            404,
            "{name}"
        );
    }
}

/// The issuer in the discovery document is the boundary's issuer as written, whatever its form (a port, a path, capitals,
/// an escape), and an issuer that cannot be one is refused, not repaired. `session` and `exchange` put the same string in
/// `iss`; `session`'s test holds that side for the same issuers.
///
/// verifies: REQ-AUTHN-030
#[tokio::test]
async fn the_served_issuer_is_the_boundarys_issuer_byte_for_byte() {
    const ISSUERS: [&str; 3] = [
        "https://Sluis.Example.TEST:8443/tenant-a/v2",
        "https://sluis.example.test:443",
        "https://sluis.example.test/Tenant%2FA/%7e",
    ];
    for iss in ISSUERS {
        let up = up().await;
        *up.fake.issuer.lock().unwrap() = Some(iss.into());
        let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
        assert_eq!(d.status, 200, "{iss}");
        let doc: Value = serde_json::from_slice(&d.body).unwrap();
        assert_eq!(doc["issuer"].as_str().unwrap().as_bytes(), iss.as_bytes());
        assert!(
            d.text().contains(&format!("\"issuer\":\"{iss}\"")),
            "{}",
            d.text()
        );
        for endpoint in [
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
            "revocation_endpoint",
        ] {
            assert!(
                doc[endpoint]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("{iss}/")),
                "{endpoint}"
            );
        }
    }
    for bad in ["https://sluis.example.test/", "http://sluis.example.test"] {
        let up = up().await;
        *up.fake.issuer.lock().unwrap() = Some(bad.into());
        let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
        assert_eq!(d.status, 503, "{bad}: the issuer is not made right");
        assert!(!d.text().contains("sluis.example.test"));
    }
}

/// Every entry of the key set that `entry` serves carries `kid`, `kty`, `alg` and `use`, with the key's own value in
/// each, for every published key and not only the first.
///
/// verifies: REQ-KEYS-006
#[tokio::test]
async fn every_entry_of_the_served_key_set_carries_kid_kty_alg_use() {
    let up = up().await;
    *up.fake.extra_kid.lock().unwrap() = Some("kid-2".into());
    let r = http(&up, "GET", "/jwks", &[], b"").await;
    assert_eq!(r.status, 200);
    let set: Value = serde_json::from_slice(&r.body).unwrap();
    let keys = set["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "{set}");
    for (entry, kid) in keys.iter().zip(["kid-1", "kid-2"]) {
        assert_eq!(
            (
                entry["kid"].as_str(),
                entry["kty"].as_str(),
                entry["alg"].as_str(),
                entry["use"].as_str()
            ),
            (Some(kid), Some("EC"), Some("ES384"), Some("sig")),
            "{entry}"
        );
    }
}

/// `entry` serves a key of the ring only when the `KeyPlan` lists it for its node.
///
/// verifies: REQ-KEYS-335
#[tokio::test]
async fn a_key_of_the_ring_that_the_plan_does_not_list_is_not_in_the_key_set() {
    let up = up().await;
    up.fake
        .production
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let kid = sluis_store::tokenkeys::thumbprint("RS256", &rsa_spki(0xC3)).unwrap();
    *up.fake.rsa.lock().unwrap() = Some((kid.clone(), "active".into()));
    *up.fake.extra_kid.lock().unwrap() = Some("kid-unlisted".into());
    let k = http(&up, "GET", "/jwks", &[], b"").await;
    assert_eq!(k.status, 200);
    let set: Value = serde_json::from_slice(&k.body).unwrap();
    let keys = set["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{set}");
    assert_eq!(keys[0]["kid"], kid.as_str());
}

/// verifies: REQ-KEYS-107
#[tokio::test]
async fn a_revoked_kid_is_not_in_the_published_key_set() {
    let up = up().await;
    // The ring lists `kid-1` as active; a person has revoked it. The set that is served lacks it, and the
    // discovery document is unchanged.
    up.fake.revoked.lock().unwrap().push("kid-1".into());
    let k = http(&up, "GET", "/jwks", &[], b"").await;
    assert_eq!(k.status, 200);
    let set: Value = serde_json::from_slice(&k.body).unwrap();
    assert_eq!(set, serde_json::json!({ "keys": [] }));
    let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
    assert_eq!(d.status, 200);
}

/// verifies: REQ-KEYS-090
/// The key of a node that is down leaves the key set that `entry` serves without that node: the ring still lists node A's
/// key as active, because A's `signer` writes nothing while it is down, and node B's `key@` has written the revocation
/// that an operator's declaration asked for. The set lacks A's key and keeps B's, so B goes on signing.
#[tokio::test]
async fn the_key_of_a_node_that_is_down_leaves_the_key_set_when_another_node_revokes_it() {
    let up = up().await;
    let kids = |body: &[u8]| -> Vec<String> {
        let v: Value = serde_json::from_slice(body).unwrap();
        v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    // `kid-1` is node A's key; node B's key joins the ring.
    *up.fake.extra_kid.lock().unwrap() = Some("kid-node-b".into());
    tokio::time::sleep(sluis_store::KEY_SET_CACHE + Duration::from_millis(200)).await;
    let k = key_set(&up).await;
    assert_eq!(k.status, 200);
    assert_eq!(kids(&k.body), ["kid-1", "kid-node-b"]);
    // Node A is down and its ring entry stays active; the item that node B's key@ wrote is all that changes.
    up.fake.revoked.lock().unwrap().push("kid-1".into());
    tokio::time::sleep(sluis_store::KEY_SET_CACHE + Duration::from_millis(200)).await;
    let k = key_set(&up).await;
    assert_eq!(k.status, 200);
    assert_eq!(
        kids(&k.body),
        ["kid-node-b"],
        "node A's key left, node B's stays"
    );
}

/// verifies: REQ-KEYS-089
#[tokio::test]
async fn a_key_written_to_the_ring_is_in_the_key_set_within_the_shared_cache_time() {
    // `signer` holds back the first token of a key that skipped the lead time for this long (plus a
    // margin), because `entry` serves the key set it built for this long.
    let up = up().await;
    let kids = |body: &[u8]| -> Vec<String> {
        let v: Value = serde_json::from_slice(body).unwrap();
        v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        kids(&http(&up, "GET", "/jwks", &[], b"").await.body),
        ["kid-1"]
    );
    *up.fake.extra_kid.lock().unwrap() = Some("kid-new".into());
    assert_eq!(
        kids(&http(&up, "GET", "/jwks", &[], b"").await.body),
        ["kid-1"],
        "the built set is kept, so the key is not listed yet"
    );
    tokio::time::sleep(sluis_store::KEY_SET_CACHE + Duration::from_millis(200)).await;
    assert_eq!(
        kids(&http(&up, "GET", "/jwks", &[], b"").await.body),
        ["kid-1", "kid-new"]
    );
}

/// verifies: REQ-KEYS-107
#[tokio::test]
async fn a_key_revocation_that_cannot_be_read_fails_the_key_set_closed() {
    let up = up().await;
    *up.fake.revocations_fail.lock().unwrap() = true;
    let r = http(&up, "GET", "/jwks", &[], b"").await;
    assert_eq!(r.status, 503);
    assert!(r.h("cache-control") != Some("public, max-age=300"));
    // The discovery document names no key, so it is served.
    let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
    assert_eq!(d.status, 200);
}

#[tokio::test]
async fn without_the_store_the_documents_fail_closed() {
    let up = up().await;
    *up.fake.store_fails.lock().unwrap() = true;
    for p in ["/jwks", "/.well-known/openid-configuration"] {
        let r = http(&up, "GET", p, &[], b"").await;
        assert_eq!(r.status, 503);
        assert!(r.h("cache-control") != Some("public, max-age=300"));
        assert!(!r.text().contains("engine"));
    }
}

#[tokio::test]
async fn every_request_is_audited_without_repeating_what_the_caller_sent() {
    let up = up().await;
    let secret = "s3cr3t-value-123";
    let ok = post_token(
        &up,
        &format!("grant_type=refresh_token&refresh_token={secret}"),
    )
    .await;
    let refused = http(
        &up,
        "GET",
        &format!("/authorize?{secret}=1&{secret}=2"),
        &[],
        b"",
    )
    .await;
    let missing = http(&up, "GET", "/no/such/path", &[], b"").await;
    let recs = up.fake.emitted.lock().unwrap().clone();
    assert_eq!(recs.len(), 3, "{recs:?}");
    let find = |code: &str| {
        recs.iter()
            .find(|r| r["metadata"]["event_code"] == code)
            .unwrap_or_else(|| panic!("{code}"))
    };
    let t = find("entry.token");
    assert_eq!(
        t["metadata"]["correlation_uid"].as_str(),
        ok.h("atoom-correlation-id")
    );
    assert_eq!(t["unmapped"]["sluis"]["grant_type"], "refresh_token");
    assert_eq!(t["unmapped"]["sluis"]["http_status"], 200);
    assert_eq!(t["class_uid"], 6003);
    // The route is the operation, and the only peer `entry` serves is the source: the address of the person behind the forwarder
    // is not known to it and not recorded (ADR 0030, "The OCSF attributes a class requires").
    assert_eq!(t["api"], serde_json::json!({"operation": "token"}));
    assert_eq!(
        t["src_endpoint"],
        serde_json::json!({"name": "harness-forwarder"})
    );
    let a = find("entry.authorize");
    assert_eq!(a["status_code"], "duplicate_parameter");
    assert_eq!(a["status_id"], 2);
    assert_eq!(
        a["metadata"]["correlation_uid"].as_str(),
        refused.h("atoom-correlation-id")
    );
    let u = find("entry.unrouted");
    assert_eq!(u["status_code"], "route");
    assert_eq!(
        u["metadata"]["correlation_uid"].as_str(),
        missing.h("atoom-correlation-id")
    );
    let all = serde_json::to_string(&recs).unwrap();
    assert!(
        !all.contains(secret) && !all.contains("/no/such/path"),
        "{all}"
    );
}

/// S-3 (ADR 0030): an answered health probe writes no audit record, however often it comes and whatever was audited
/// before it; every other request writes exactly one, whether it succeeds, is refused here, is refused by the actor
/// behind, or finds no route; and a health request that is refused is not a probe and is audited.
///
/// verifies: REQ-AUDIT-161
#[tokio::test]
async fn a_health_probe_is_not_audited_and_a_real_call_is() {
    let up = up().await;
    let records = |up: &Up| up.fake.emitted.lock().unwrap().len();
    let probe = async |up: &Up| {
        for method in ["GET", "HEAD"] {
            let r = http(up, method, "/healthz", &[], b"").await;
            assert_eq!(r.status, 200, "{method}");
            assert!(r.h("atoom-correlation-id").is_some());
        }
    };
    for _ in 0..3 {
        probe(&up).await;
    }
    assert!(
        up.fake.emitted.lock().unwrap().is_empty(),
        "{:?}",
        up.fake.emitted.lock().unwrap()
    );

    // Every other request is audited once, the order of the probes among them changing nothing.
    let code = "grant_type=authorization_code&code=c&client_id=app";
    let authorize = format!("/authorize?{AUTHORIZE_Q}");
    #[allow(clippy::type_complexity)]
    let calls: [(&str, &str, &str, &[(&str, &str)], &[u8], u16); 13] = [
        ("answered", "GET", "/jwks", &[], b"", 200),
        (
            "discovery",
            "GET",
            "/.well-known/openid-configuration",
            &[],
            b"",
            200,
        ),
        (
            "discovery",
            "GET",
            "/.well-known/oauth-authorization-server",
            &[],
            b"",
            200,
        ),
        ("authorize", "GET", authorize.as_str(), &[], b"", 200),
        ("callback", "GET", "/callback?code=c&state=s", &[], b"", 200),
        ("token", "POST", "/token", &[FORM], code.as_bytes(), 200),
        ("an unknown parameter", "GET", "/jwks?x=1", &[], b"", 400),
        ("a wrong method", "DELETE", "/jwks", &[], b"", 405),
        ("no route", "GET", "/no/such/path", &[], b"", 404),
        (
            "a readiness path is no route",
            "GET",
            "/readyz",
            &[],
            b"",
            404,
        ),
        (
            "a wrong media type",
            "POST",
            "/token",
            &[],
            code.as_bytes(),
            415,
        ),
        (
            "a refused health request: method",
            "POST",
            "/healthz",
            &[],
            b"",
            405,
        ),
        (
            "a refused health request: query",
            "GET",
            "/healthz?x=1",
            &[],
            b"",
            400,
        ),
    ];
    for (n, (what, method, path, headers, body, status)) in calls.into_iter().enumerate() {
        let before = records(&up);
        let r = http(&up, method, path, headers, body).await;
        assert_eq!(r.status, status, "{what}");
        assert_eq!(records(&up), before + 1, "{what}: one record");
        let rec = up.fake.emitted.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            rec["metadata"]["correlation_uid"].as_str(),
            r.h("atoom-correlation-id"),
            "{what}: the record is of this request ({n})"
        );
        probe(&up).await;
        assert_eq!(
            records(&up),
            before + 1,
            "{what}: the probes after it add none"
        );
    }
    // A health request with a body is refused and audited too; so is a call that the actor behind refuses.
    let before = records(&up);
    assert_eq!(http(&up, "GET", "/healthz", &[], b"x=1").await.status, 400);
    *up.fake.error.lock().unwrap() = Some((ErrorCode::Internal, "x"));
    assert_eq!(http(&up, "GET", &authorize, &[], b"").await.status, 500);
    assert_eq!(records(&up), before + 2);
    let recs = up.fake.emitted.lock().unwrap().clone();
    let health: Vec<&Value> = recs
        .iter()
        .filter(|r| r["metadata"]["event_code"] == "entry.health")
        .collect();
    assert_eq!(health.len(), 3, "{health:?}");
    assert!(health.iter().all(|r| r["status_id"] == 2));
}

#[tokio::test]
async fn the_socket_has_the_asked_for_mode() {
    use std::os::unix::fs::PermissionsExt;
    let up = up().await;
    let mode = std::fs::metadata(&up.socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// verifies: REQ-AUDIT-188
///
/// A peer whose uid the registry does not know is refused, and the record names it `unknown`: no name is made up for it, and no
/// address or uid is written.
#[tokio::test]
async fn a_peer_the_registry_does_not_know_is_audited_as_unknown() {
    let up = up_as(Box::new(|_| None)).await;
    let mut s = tokio::net::UnixStream::connect(&up.socket).await.unwrap();
    let _ = s
        .write_all(b"GET /jwks HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await;
    assert!(raw.is_empty(), "a stranger got an answer");
    for _ in 0..200 {
        if !up.fake.emitted.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let recs = up.fake.emitted.lock().unwrap().clone();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["status_code"], "peer");
    assert_eq!(recs[0]["src_endpoint"]["name"], "unknown");
}

/// verifies: REQ-AUDIT-188
#[tokio::test]
async fn only_the_forwarder_of_this_boundary_is_served() {
    for (name, block) in [("session", 0), ("entry", 0), ("harness-forwarder", 1)] {
        let up = up_as(me_as(name, block)).await;
        let mut s = tokio::net::UnixStream::connect(&up.socket).await.unwrap();
        let _ = s
            .write_all(b"GET /jwks HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await;
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await;
        assert!(raw.is_empty(), "{name}@{block} got an answer");
        // The refusal is audited, with no value of the connection.
        for _ in 0..200 {
            if !up.fake.emitted.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let recs = up.fake.emitted.lock().unwrap().clone();
        assert_eq!(recs.len(), 1, "{name}@{block}");
        assert_eq!(recs[0]["metadata"]["event_code"], "entry.connection");
        assert_eq!(recs[0]["status_code"], "peer");
        // A connection from a peer that is not the forwarder names the peer by its registry name, `unknown` for a uid the
        // registry does not know, and never an address.
        assert_eq!(recs[0]["api"]["operation"], "connection");
        let who = recs[0]["src_endpoint"]["name"].as_str().unwrap();
        assert!(who == name || who == "unknown", "{who} for {name}@{block}");
        assert_eq!(recs[0]["status_id"], 2);
        assert_eq!(
            *up.fake.store_gets.lock().unwrap(),
            0,
            "no actor was called"
        );
    }
    // The right peer is served.
    let up = up().await;
    assert_eq!(http(&up, "GET", "/jwks", &[], b"").await.status, 200);
}

#[tokio::test]
async fn a_socket_mode_that_gives_anything_to_others_is_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let sockets = Sockets::under(dir.path(), "dev");
    for mode in [0o666, 0o662, 0o601, 0o777, 0o4660, 0o1660] {
        let socket = dir.path().join(format!("e{mode:o}.sock"));
        let err = entry::serve_with(
            config(&socket, &sockets, mode),
            std::future::pending(),
            0,
            me_as("harness-forwarder", 0),
            LONG,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("socket mode"), "{mode:o}: {err}");
        assert!(!socket.exists(), "{mode:o}");
    }
    let mut cfg = config(&dir.path().join("g0.sock"), &sockets, 0o660);
    cfg.socket_gid = Some(0);
    let err = entry::serve_with(
        cfg,
        std::future::pending(),
        0,
        me_as("harness-forwarder", 0),
        LONG,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("group 0"), "{err}");
}

/// A form_post page as `session` makes it: an HTML 200 that names the web origin of the redirect_uri it posts to.
fn form_post_page(origin: &str) -> HttpReply {
    HttpReply {
        form_post_origin: origin.into(),
        ..reply(200, &[("Content-Type", "text/html; charset=utf-8")])
    }
}

/// The page that posts a code to the client gets a policy that allows its one script by the script's hash, and a
/// `form-action` of the origin of the redirect_uri of that response, which differs from one response to the next.
/// Nothing else gets the relaxed policy: not HTML with no origin, not another status, type or route. An origin that is
/// more than an origin is a server error, and the answer is the same fixed body.
///
/// verifies: REQ-AUTHN-059, REQ-AUTHN-079
#[tokio::test]
async fn a_form_post_page_gets_a_form_action_of_its_own_origin_and_nothing_else_does() {
    let up = up().await;
    let q = format!("/authorize?{AUTHORIZE_Q}&response_mode=form_post");
    for (origin, route) in [
        ("https://app.example.test", q.as_str()),
        ("http://127.0.0.1:43210", "/callback?code=c"),
        ("https://[2001:db8::7]:8443", q.as_str()),
    ] {
        *up.fake.reply.lock().unwrap() = Some(form_post_page(origin));
        let r = http(&up, "GET", route, &[], b"").await;
        assert_eq!(r.status, 200, "{origin}");
        let csp = r.h("content-security-policy").unwrap();
        assert!(
            csp.contains("script-src 'sha256-") && !csp.contains("unsafe-inline"),
            "{csp}"
        );
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(
            csp.ends_with(&format!("; form-action {origin}")),
            "{origin}: {csp}"
        );
        assert_eq!(csp.matches("form-action").count(), 1, "{csp}");
        assert!(!csp.contains("'self'"), "{csp}");
    }
    let strict = |r: &Resp| {
        let csp = r.h("content-security-policy").unwrap();
        assert!(
            csp.contains("form-action 'self'") && !csp.contains("script-src"),
            "{csp}"
        );
    };
    // HTML with no origin, JSON on the same route, an error page, and HTML on the token route keep the strict policy.
    let page = |ct: &str| reply(200, &[("Content-Type", ct)]);
    *up.fake.reply.lock().unwrap() = Some(page("text/html; charset=utf-8"));
    strict(&http(&up, "GET", &q, &[], b"").await);
    *up.fake.reply.lock().unwrap() = Some(HttpReply {
        form_post_origin: "https://app.example.test".into(),
        ..page("application/json")
    });
    strict(&http(&up, "GET", &q, &[], b"").await);
    *up.fake.reply.lock().unwrap() = Some(HttpReply {
        form_post_origin: "https://app.example.test".into(),
        ..reply(400, &[("Content-Type", "text/html")])
    });
    strict(&http(&up, "GET", &q, &[], b"").await);
    *up.fake.reply.lock().unwrap() = Some(form_post_page("https://app.example.test"));
    strict(&post_token(&up, "grant_type=refresh_token&refresh_token=r").await);
    // An origin that is more than an origin is not repaired.
    let hostile = [
        "https://app.example.test; script-src *",
        "https://app.example.test/cb",
        "https://app.example.test https://evil.example.test",
        "*",
    ];
    let mut bodies = Vec::new();
    for origin in hostile {
        *up.fake.reply.lock().unwrap() = Some(form_post_page(origin));
        let r = http(&up, "GET", &q, &[], b"").await;
        assert_eq!(r.status, 500, "{origin}");
        assert!(!r.text().contains("evil"), "{origin}");
        strict(&r);
        bodies.push(r.body);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
}

/// The registration page as `session` makes it: an HTML 200 that names its page word.
fn passkey_page(word: &str) -> HttpReply {
    HttpReply {
        page: word.into(),
        ..reply(200, &[("Content-Type", "text/html; charset=utf-8")])
    }
}

/// The registration page gets the policy of its word, which allows its one script by hash, posts to this origin only and loads
/// nothing. Only the closed table gives a policy: an unknown word, a word on a reply that is not an HTML 200, a word together
/// with a form_post origin are server errors with the same fixed body; and a word on a route other than `/callback` does not
/// relax anything.
///
/// verifies: REQ-AUTHN-018
#[tokio::test]
async fn the_registration_page_gets_the_policy_of_its_word_and_nothing_else_does() {
    let up = up().await;
    *up.fake.reply.lock().unwrap() = Some(passkey_page("passkey"));
    let r = http(&up, "GET", "/callback?code=c&state=s", &[], b"").await;
    assert_eq!(r.status, 200);
    let csp = r.h("content-security-policy").unwrap();
    assert!(
        csp.starts_with("default-src 'none'; script-src 'sha256-"),
        "{csp}"
    );
    assert!(csp.ends_with("form-action 'self'"), "{csp}");
    assert!(
        !csp.contains("unsafe-inline") && !csp.contains("connect-src"),
        "{csp}"
    );
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(r.h("x-frame-options"), Some("DENY"));

    let strict = |r: &Resp| {
        let csp = r.h("content-security-policy").unwrap();
        assert!(
            csp.contains("form-action 'self'") && !csp.contains("script-src"),
            "{csp}"
        );
    };
    // The same reply on another route relaxes nothing.
    let form = [FORM];
    let r = http(&up, "POST", "/passkeys/register", &form, b"response=x").await;
    assert_eq!(r.status, 200);
    strict(&r);
    let r = http(&up, "GET", "/passkeys/add", &[], b"").await;
    strict(&r);
    // A word that is not in the table, or is not exactly the word.
    let mut bodies = Vec::new();
    for word in [
        "Passkey",
        "passkey ",
        " passkey",
        "passkeys",
        "form_post",
        "none",
        "*",
        "passkey\n",
    ] {
        *up.fake.reply.lock().unwrap() = Some(passkey_page(word));
        let r = http(&up, "GET", "/callback?code=c&state=s", &[], b"").await;
        assert_eq!(r.status, 500, "{word:?}");
        strict(&r);
        bodies.push(r.body);
    }
    // A word on a reply that is not an HTML 200, and a word with a form_post origin.
    for bad in [
        HttpReply {
            page: "passkey".into(),
            ..reply(200, &[("Content-Type", "application/json")])
        },
        HttpReply {
            page: "passkey".into(),
            ..reply(400, &[("Content-Type", "text/html")])
        },
        HttpReply {
            form_post_origin: "https://app.example.test".into(),
            ..passkey_page("passkey")
        },
    ] {
        *up.fake.reply.lock().unwrap() = Some(bad);
        let r = http(&up, "GET", "/callback?code=c&state=s", &[], b"").await;
        assert_eq!(r.status, 500);
        strict(&r);
        bodies.push(r.body);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
}

/// `/passkeys/add` takes a GET and no parameter at all: the client whose admission the registration is decided on is the
/// operator's pin in SignInMethods, so a request cannot choose it. `client_id`, and any other name, is refused as unknown before
/// session is called, and session has no field to receive one.
///
/// verifies: REQ-AUTHN-018, REQ-REG-052
#[tokio::test]
async fn passkeys_add_is_a_get_with_no_parameter() {
    let up = up().await;
    let r = http(&up, "GET", "/passkeys/add", &[], b"").await;
    assert_eq!(r.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().passkey_add.len(), 1);
    for (method, target, status) in [
        ("GET", "/passkeys/add?client_id=sluis-cli", 400),
        ("GET", "/passkeys/add?client_id=", 400),
        ("GET", "/passkeys/add?client_id=a&client_id=b", 400),
        ("GET", "/passkeys/add?redirect_uri=x", 400),
        ("GET", "/passkeys/add?state=s", 400),
        ("GET", "/passkeys/add?prompt=none", 400),
        ("GET", "/passkeys/add?x", 400),
        ("GET", "/passkeys/add?%zz", 400),
        ("POST", "/passkeys/add", 405),
        ("PUT", "/passkeys/add", 405),
        ("GET", "/passkeys/add/", 404),
        ("GET", "/passkeys", 404),
    ] {
        let r = http(&up, method, target, &[], b"").await;
        assert_eq!(r.status, status, "{method} {target}");
    }
    let n = up.fake.calls.lock().unwrap().passkey_add.len();
    assert_eq!(n, 1, "a refused request reached session");
    // Fetch Metadata: another site may send the person here by a navigation and by nothing else.
    for (site, mode, status) in [
        ("cross-site", "no-cors", 403),
        ("cross-site", "cors", 403),
        ("cross-site", "websocket", 403),
        ("cross-site", "navigate", 200),
        ("same-site", "no-cors", 200),
        ("same-origin", "cors", 200),
        ("none", "navigate", 200),
    ] {
        let r = http(
            &up,
            "GET",
            "/passkeys/add",
            &[("Sec-Fetch-Site", site), ("Sec-Fetch-Mode", mode)],
            b"",
        )
        .await;
        assert_eq!(r.status, status, "{site} {mode}");
    }
    let r = http(
        &up,
        "GET",
        "/passkeys/add",
        &[("Sec-Fetch-Site", "cross-site")],
        b"",
    )
    .await;
    assert_eq!(r.status, 403, "cross-site and no mode");
    // A client that sends no Fetch Metadata is not refused.
    assert_eq!(
        http(&up, "GET", "/passkeys/add", &[], b"").await.status,
        200
    );
    assert_eq!(up.fake.calls.lock().unwrap().passkey_add.len(), 1 + 4 + 1);
    let r = http(&up, "GET", "/passkeys/add", &[], b"x").await;
    assert_eq!(r.status, 400, "a body");
}

/// `/passkeys/register` takes a POST of a form with the one field, and the cookie, and reads no `Authorization`: a bearer token
/// on the request neither reaches session nor changes what is sent (REQ-REG-051).
///
/// verifies: REQ-REG-051, REQ-AUTHN-018
#[tokio::test]
async fn passkeys_register_takes_one_field_and_the_cookie_and_reads_no_authorization() {
    let up = up().await;
    let cookie = (
        "Cookie",
        "other=1; __Host-sluis_ceremony=ceremony-1; more=2",
    );
    let r = http(
        &up,
        "POST",
        "/passkeys/register",
        &[FORM, cookie, ("Authorization", "Bearer an.access.token")],
        b"response=%7B%22id%22%3A%22a-b_c%22%7D",
    )
    .await;
    assert_eq!(r.status, 200);
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.passkey_register.len(), 1);
        let m = &c.passkey_register[0];
        assert_eq!(
            (m.response.as_str(), m.cookie.as_str()),
            ("{\"id\":\"a-b_c\"}", "ceremony-1")
        );
        // Nothing of the header is in what session was sent.
        assert!(!format!("{m:?}").contains("access.token"));
    }
    // The cookie may be missing: session refuses it with its page.
    let r = http(&up, "POST", "/passkeys/register", &[FORM], b"response=x").await;
    assert_eq!(r.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().passkey_register[1].cookie, "");
    // Each route reads its own cookie: the sign-in cookie is not the ceremony's, and the ceremony's is not the sign-in's.
    let r = http(
        &up,
        "POST",
        "/passkeys/register",
        &[FORM, ("Cookie", "__Host-sluis_signin=pending-1")],
        b"response=x",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().passkey_register[2].cookie, "");
    let r = http(
        &up,
        "GET",
        "/callback?code=c&state=s",
        &[("Cookie", "__Host-sluis_ceremony=ceremony-1")],
        b"",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        up.fake
            .calls
            .lock()
            .unwrap()
            .callback
            .last()
            .unwrap()
            .cookie,
        ""
    );
    for (method, target, headers, body, status) in [
        ("GET", "/passkeys/register", vec![], "", 405),
        ("PUT", "/passkeys/register", vec![FORM], "response=x", 405),
        (
            "POST",
            "/passkeys/register?response=x",
            vec![FORM],
            "response=x",
            400,
        ),
        ("POST", "/passkeys/register", vec![], "response=x", 415),
        (
            "POST",
            "/passkeys/register",
            vec![("Content-Type", "application/json")],
            "{}",
            415,
        ),
        (
            "POST",
            "/passkeys/register",
            vec![FORM],
            "response=x&response=y",
            400,
        ),
        (
            "POST",
            "/passkeys/register",
            vec![FORM],
            "response=x&client_id=c",
            400,
        ),
        (
            "POST",
            "/passkeys/register",
            vec![FORM],
            "response=x&cookie=y",
            400,
        ),
        ("POST", "/passkeys/register", vec![FORM], "token=x", 400),
        (
            "POST",
            "/passkeys/register",
            vec![FORM],
            "response=%zz",
            400,
        ),
        (
            "POST",
            "/passkeys/register",
            vec![
                FORM,
                ("Cookie", "__Host-sluis_ceremony=a; __Host-sluis_ceremony=b"),
            ],
            "response=x",
            400,
        ),
    ] {
        let r = http(&up, method, target, &headers, body.as_bytes()).await;
        assert_eq!(r.status, status, "{method} {target} {body}");
    }
    // The answer of a TPM or a security key carries a certificate chain and can pass the 8 KiB of any other value: this one may
    // be 24 KiB, as session's bound is, and the body 32 KiB. A value over its bound is refused before session is called.
    let big = format!("response={}", "a".repeat(24 * 1024));
    assert_eq!(
        http(&up, "POST", "/passkeys/register", &[FORM], big.as_bytes())
            .await
            .status,
        200
    );
    let too_big = format!("response={}", "a".repeat(24 * 1024 + 1));
    assert_eq!(
        http(
            &up,
            "POST",
            "/passkeys/register",
            &[FORM],
            too_big.as_bytes()
        )
        .await
        .status,
        400
    );
    let huge = format!("response={}", "a".repeat(40 * 1024));
    assert_eq!(
        http(&up, "POST", "/passkeys/register", &[FORM], huge.as_bytes())
            .await
            .status,
        413
    );
    // The long bound is for the one field: the cookie keeps its own bound, and no other route takes a longer value.
    let long_cookie = format!("__Host-sluis_ceremony={}", "a".repeat(4097));
    assert_eq!(
        http(
            &up,
            "POST",
            "/passkeys/register",
            &[FORM, ("Cookie", long_cookie.as_str())],
            b"response=x"
        )
        .await
        .status,
        400
    );
    let long_token = format!(
        "grant_type=refresh_token&refresh_token={}",
        "a".repeat(8 * 1024 + 1)
    );
    assert_eq!(post_token(&up, &long_token).await.status, 400);
    assert_eq!(up.fake.calls.lock().unwrap().passkey_register.len(), 4);
}

/// The sign-in page gets the policy of its word on `/authorize` and nowhere else, and the two words do not stand in for each
/// other: each page's script is allowed on the route that serves the page.
///
/// verifies: REQ-AUTHN-020
#[tokio::test]
async fn the_sign_in_page_gets_the_policy_of_its_word_on_authorize_alone() {
    let up = up().await;
    let csp = |r: &Resp| r.h("content-security-policy").unwrap().to_owned();
    let authorize = format!("/authorize?{AUTHORIZE_Q}");

    *up.fake.reply.lock().unwrap() = Some(passkey_page("passkey-signin"));
    let r = http(&up, "GET", &authorize, &[], b"").await;
    assert_eq!(r.status, 200);
    let signin = csp(&r);
    assert!(
        signin.starts_with("default-src 'none'; script-src 'sha256-"),
        "{signin}"
    );
    assert!(signin.ends_with("form-action 'self'"), "{signin}");
    assert!(
        !signin.contains("unsafe-inline") && !signin.contains("connect-src"),
        "{signin}"
    );
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(r.h("x-frame-options"), Some("DENY"));
    assert_eq!(r.h("referrer-policy"), Some("no-referrer"));

    // On every other route the reply has the strict policy, and so has the registration page on this one.
    let r = http(&up, "GET", "/callback?code=c&state=s", &[], b"").await;
    assert!(!csp(&r).contains("script-src"), "{}", csp(&r));
    let r = http(&up, "POST", "/passkeys/signin", &[FORM], b"response=x").await;
    assert!(!csp(&r).contains("script-src"), "{}", csp(&r));
    *up.fake.reply.lock().unwrap() = Some(passkey_page("passkey"));
    let r = http(&up, "GET", &authorize, &[], b"").await;
    assert!(!csp(&r).contains("script-src"), "{}", csp(&r));
    let r = http(&up, "GET", "/callback?code=c&state=s", &[], b"").await;
    assert_ne!(csp(&r), signin, "each page has the hash of its own script");
}

/// A sign-in with a passkey can end in a form_post page, as `/callback` can: the page gets the policy with the origin it posts to.
///
/// verifies: REQ-AUTHN-079
#[tokio::test]
async fn passkeys_signin_may_answer_with_a_form_post_page() {
    let up = up().await;
    *up.fake.reply.lock().unwrap() = Some(HttpReply {
        form_post_origin: "https://app.example.test".into(),
        ..reply(200, &[("Content-Type", "text/html; charset=utf-8")])
    });
    let r = http(&up, "POST", "/passkeys/signin", &[FORM], b"response=x").await;
    assert_eq!(r.status, 200);
    let csp = r.h("content-security-policy").unwrap();
    assert!(
        csp.ends_with("form-action https://app.example.test"),
        "{csp}"
    );
}

/// `/authorize` hands the marker cookie to session, and only the cookie: a parameter of that name is one entry does not know. A
/// cookie header that cannot be read is no marker and refuses nothing.
///
/// verifies: REQ-AUTHN-020
#[tokio::test]
async fn authorize_hands_the_passkey_marker_to_session() {
    let up = up().await;
    let last = || {
        let c = up.fake.calls.lock().unwrap();
        c.authorize.last().unwrap().passkey_marker.clone()
    };
    let authorize = format!("/authorize?{AUTHORIZE_Q}");
    for (cookie, want) in [
        ("a=b; __Host-sluis_passkey=1; c=d", "1"),
        ("__Host-sluis_signin=1; __Host-sluis_ceremony=1", ""),
        ("__Host-sluis_passkey=1; __Host-sluis_passkey=1", ""),
        ("__Host-sluis_passkey=caf\u{e9}", ""),
        ("sluis_passkey=1", ""),
    ] {
        let r = http(&up, "GET", &authorize, &[("Cookie", cookie)], b"").await;
        assert_eq!(r.status, 200, "{cookie}");
        assert_eq!(last(), want, "{cookie}");
    }
    let r = http(&up, "GET", &authorize, &[], b"").await;
    assert_eq!((r.status, last().as_str()), (200, ""));
    let named = format!("{authorize}&passkey_marker=1");
    let r = http(&up, "GET", &named, &[], b"").await;
    assert_eq!((r.status, last().as_str()), (200, ""));
}

/// The three routes of a sign-in hand the session cookie to session as it is, and no other cookie in its place. One that cannot be
/// read is no session and refuses nothing: the person signs in. A parameter of that name is not the cookie. What session sets or
/// clears goes to the browser as session wrote it.
#[tokio::test]
async fn the_session_cookie_goes_to_session_and_back() {
    let up = up().await;
    let last = || {
        let c = up.fake.calls.lock().unwrap();
        [
            c.authorize.last().map(|r| r.session_cookie.clone()),
            c.callback.last().map(|r| r.session_cookie.clone()),
            c.passkey_signin.last().map(|r| r.session_cookie.clone()),
        ]
    };
    let set = "__Host-sluis_session=id.new; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=43200";
    *up.fake.reply.lock().unwrap() = Some(reply(200, &[("Set-Cookie", set)]));
    let authorize = format!("/authorize?{AUTHORIZE_Q}");
    let long = format!("__Host-sluis_session={}", "a".repeat(4097));
    for (cookie, want) in [
        ("a=b; __Host-sluis_session=id.env-1_x; c=d", "id.env-1_x"),
        (
            "__Host-sluis_signin=p.1; __Host-sluis_ceremony=c.1; __Host-sluis_passkey=1",
            "",
        ),
        ("__Host-sluis_session=a; __Host-sluis_session=b", ""),
        ("sluis_session=a; __Host-sluis_sessions=b", ""),
        ("__Host-sluis_session=a b", ""),
        (long.as_str(), ""),
        ("", ""),
    ] {
        for (method, target, headers, body) in [
            ("GET", authorize.as_str(), vec![("Cookie", cookie)], ""),
            (
                "GET",
                "/callback?code=c&state=s",
                vec![("Cookie", cookie)],
                "",
            ),
            (
                "POST",
                "/passkeys/signin",
                vec![FORM, ("Cookie", cookie)],
                "response=x",
            ),
        ] {
            let r = http(&up, method, target, &headers, body.as_bytes()).await;
            assert_eq!(r.status, 200, "{target} {cookie}");
            assert_eq!(r.h("set-cookie"), Some(set), "{target}");
        }
        let want = Some(want.to_owned());
        assert_eq!(last(), [want.clone(), want.clone(), want], "{cookie}");
    }
    let named = format!("{authorize}&session_cookie=forged");
    assert_eq!(http(&up, "GET", &named, &[], b"").await.status, 200);
    let named = "/callback?code=c&state=s&session_cookie=forged";
    assert_eq!(http(&up, "GET", named, &[], b"").await.status, 200);
    let form = b"response=x&session_cookie=forged";
    let r = http(&up, "POST", "/passkeys/signin", &[FORM], form).await;
    assert_eq!(r.status, 400);
    assert_eq!(last(), [const { Some(String::new()) }; 3]);
}

/// `/passkeys/signin` takes a POST of a form with the one field and the two cookies, from a page of this origin, and reads no
/// `Authorization`.
///
/// verifies: REQ-AUTHN-020, REQ-AUTHN-024
#[tokio::test]
async fn passkeys_signin_takes_one_field_and_two_cookies_from_this_origin() {
    let up = up().await;
    let calls = || up.fake.calls.lock().unwrap().passkey_signin.len();
    let cookie = (
        "Cookie",
        "other=1; __Host-sluis_ceremony=ceremony-1; __Host-sluis_signin=pending-1; __Host-sluis_passkey=1",
    );
    let r = http(
        &up,
        "POST",
        "/passkeys/signin",
        &[
            FORM,
            cookie,
            ("Authorization", "Bearer an.access.token"),
            ("Origin", "null"),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        b"response=%7B%22id%22%3A%22a-b_c%22%7D",
    )
    .await;
    assert_eq!(r.status, 200);
    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.passkey_signin.len(), 1);
        let m = &c.passkey_signin[0];
        assert_eq!(
            (
                m.response.as_str(),
                m.cookie.as_str(),
                m.signin_cookie.as_str()
            ),
            ("{\"id\":\"a-b_c\"}", "ceremony-1", "pending-1")
        );
        assert!(!format!("{m:?}").contains("access.token"));
    }
    // The cookies may be missing: session refuses the request with its page, the same for every reason.
    let r = http(&up, "POST", "/passkeys/signin", &[FORM], b"response=x").await;
    assert_eq!((r.status, calls()), (200, 2));

    let post = "/passkeys/signin";
    let twice = "__Host-sluis_signin=a; __Host-sluis_signin=b";
    for (method, target, headers, body, status) in [
        ("GET", post, vec![], "", 405),
        ("PUT", post, vec![FORM], "response=x", 405),
        (
            "POST",
            "/passkeys/signin?response=x",
            vec![FORM],
            "response=x",
            400,
        ),
        ("POST", "/passkeys/signin/", vec![FORM], "response=x", 404),
        ("POST", post, vec![], "response=x", 415),
        ("POST", post, vec![FORM], "response=x&response=y", 400),
        ("POST", post, vec![FORM], "response=x&signin_cookie=y", 400),
        ("POST", post, vec![FORM], "response=x&client_id=c", 400),
        ("POST", post, vec![FORM], "response=%zz", 400),
        (
            "POST",
            post,
            vec![FORM, ("Cookie", twice)],
            "response=x",
            400,
        ),
        // A page of another origin: another site, another host of this site, and a request that no page made.
        (
            "POST",
            post,
            vec![FORM, ("Sec-Fetch-Site", "cross-site")],
            "response=x",
            403,
        ),
        (
            "POST",
            post,
            vec![FORM, ("Sec-Fetch-Site", "same-site")],
            "response=x",
            403,
        ),
        (
            "POST",
            post,
            vec![FORM, ("Sec-Fetch-Site", "none")],
            "response=x",
            403,
        ),
    ] {
        let r = http(&up, method, target, &headers, body.as_bytes()).await;
        assert_eq!(r.status, status, "{method} {target} {headers:?} {body}");
    }
    assert_eq!(calls(), 2, "a refused request reached session");
    // The bounds are those of the registration's answer.
    for (len, status) in [(24 * 1024, 200), (24 * 1024 + 1, 400), (40 * 1024, 413)] {
        let body = format!("response={}", "a".repeat(len));
        let r = http(&up, "POST", post, &[FORM], body.as_bytes()).await;
        assert_eq!(r.status, status, "{len}");
    }
}

/// Each of the passkey routes is one audit action named after it, with the status and no value of the request.
///
/// verifies: REQ-AUDIT-114
#[tokio::test]
async fn the_passkey_routes_are_audited_as_their_own_actions() {
    let up = up().await;
    http(
        &up,
        "POST",
        "/passkeys/signin",
        &[FORM, ("Cookie", "__Host-sluis_signin=cookie-secret")],
        b"response=answer-secret",
    )
    .await;
    http(&up, "GET", "/passkeys/add?secret-client=1", &[], b"").await;
    http(
        &up,
        "POST",
        "/passkeys/register",
        &[FORM, ("Cookie", "__Host-sluis_ceremony=cookie-secret")],
        b"response=answer-secret",
    )
    .await;
    http(
        &up,
        "GET",
        "/passkeys/add?client_id=a&client_id=b",
        &[],
        b"",
    )
    .await;
    let emitted = up.fake.emitted.lock().unwrap().clone();
    let all = serde_json::to_string(&emitted).unwrap();
    for secret in ["secret-client", "cookie-secret", "answer-secret"] {
        assert!(!all.contains(secret), "{secret} is in the audit records");
    }
    let names: Vec<&str> = emitted
        .iter()
        .filter_map(|r| r["metadata"]["event_code"].as_str())
        .collect();
    assert_eq!(
        names
            .iter()
            .filter(|n| n.starts_with("entry.passkeys_"))
            .copied()
            .collect::<Vec<_>>(),
        [
            "entry.passkeys_signin",
            "entry.passkeys_add",
            "entry.passkeys_register",
            "entry.passkeys_add"
        ]
    );
}

// ---------------------------------------------------------------- the device approval page

/// With a verification client the discovery document names the endpoint and the grant (RFC 8628 section 4).
#[tokio::test]
async fn discovery_names_the_device_grant_when_there_is_a_page_to_approve_on() {
    let up = up().await;
    *up.fake.device_client.lock().unwrap() = "sluis-cli".into();
    let r = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
    let doc: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        doc["device_authorization_endpoint"],
        format!("{ISSUER}/device_authorization")
    );
    assert!(
        doc["grant_types_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "urn:ietf:params:oauth:grant-type:device_code")
    );
}

/// The page takes no parameter, so no link carries a user code; the posts take the closed list and the two cookies.
///
/// verifies: REQ-AUTHN-116
#[tokio::test]
async fn the_device_page_takes_no_parameter_and_hands_its_cookies_to_session() {
    let up = up().await;
    let cookies = (
        "Cookie",
        "__Host-sluis_session=sess; __Host-sluis_form=form; other=x",
    );
    assert_eq!(
        http(&up, "GET", "/device", &[cookies], b"").await.status,
        200
    );
    for target in ["/device?user_code=BBBB-BBBB", "/device?x=1", "/device?x"] {
        assert_eq!(
            http(&up, "GET", target, &[], b"").await.status,
            400,
            "{target}"
        );
    }
    let r = http(
        &up,
        "GET",
        "/device",
        &[
            ("Sec-Fetch-Site", "cross-site"),
            ("Sec-Fetch-Mode", "no-cors"),
        ],
        b"",
    )
    .await;
    assert_eq!(r.status, 403);
    let r = http(
        &up,
        "POST",
        "/device",
        &[FORM, cookies],
        b"user_code=bbbb-bbbb&csrf=t",
    )
    .await;
    assert_eq!(r.status, 200);
    let r = http(
        &up,
        "POST",
        "/device/decision",
        &[FORM, cookies],
        b"decision=approve&csrf=t",
    )
    .await;
    assert_eq!(r.status, 200);
    for (target, body) in [
        // The code a decision is about is the one the page showed, never a field.
        (
            "/device/decision",
            "decision=approve&csrf=t&user_code=BBBB-BBBB",
        ),
        ("/device", "user_code=BBBB-BBBB&csrf=t&decision=approve"),
        ("/device?csrf=t", "user_code=BBBB-BBBB"),
    ] {
        assert_eq!(
            http(&up, "POST", target, &[FORM], body.as_bytes())
                .await
                .status,
            400,
            "{target} {body}"
        );
    }
    assert_eq!(
        http(&up, "GET", "/device/decision", &[], b"").await.status,
        405
    );
    let c = up.fake.calls.lock().unwrap();
    assert_eq!(
        (
            c.device_page.len(),
            c.device_lookup.len(),
            c.device_decision.len()
        ),
        (1, 1, 1)
    );
    assert_eq!(c.device_page[0].session_cookie, "sess");
    let l = &c.device_lookup[0];
    assert_eq!(
        (
            l.user_code.as_str(),
            l.csrf.as_str(),
            l.form_cookie.as_str(),
            l.session_cookie.as_str()
        ),
        ("bbbb-bbbb", "t", "form", "sess")
    );
    let d = &c.device_decision[0];
    assert_eq!(
        (
            d.decision.as_str(),
            d.csrf.as_str(),
            d.form_cookie.as_str(),
            d.session_cookie.as_str()
        ),
        ("approve", "t", "form", "sess")
    );
}

/// A post that a page of another site or another host made never reaches session.
///
/// verifies: REQ-AUTHN-116
#[tokio::test]
async fn a_cross_site_post_of_the_device_page_is_refused() {
    let up = up().await;
    for site in ["cross-site", "same-site", "none"] {
        for (target, body) in [
            ("/device", "user_code=BBBB-BBBB&csrf=t"),
            ("/device/decision", "decision=approve&csrf=t"),
        ] {
            let r = http(
                &up,
                "POST",
                target,
                &[FORM, ("Sec-Fetch-Site", site)],
                body.as_bytes(),
            )
            .await;
            assert_eq!(r.status, 403, "{site} {target}");
        }
    }
    let c = up.fake.calls.lock().unwrap();
    assert!(c.device_lookup.is_empty() && c.device_decision.is_empty());
}

/// The answer of the consent page: a post of the page itself, the closed list of its parameters, each once, the checked
/// boxes as `chosen` in the order of the page, and the two cookies. There is no GET.
#[tokio::test]
async fn the_answer_of_the_consent_page_is_a_post_with_a_closed_list() {
    let up = up().await;
    let cookies = (
        "Cookie",
        "__Host-sluis_session=sess; __Host-sluis_form=form; other=x",
    );
    let target = "/login/agent-consent";
    let r = http(
        &up,
        "POST",
        target,
        &[FORM, cookies],
        b"csrf=t&pending=p&s2=example.write&s0=example.read&decision=allow",
    )
    .await;
    assert_eq!(r.status, 200);
    for body in [
        "decision=deny&csrf=t&pending=p&s16=x",
        "decision=deny&csrf=t&pending=p&chosen=x",
        "decision=deny&csrf=t&pending=p&session_cookie=x",
        "decision=deny&csrf=t&pending=p&s0=a&s0=b",
        "decision=deny&decision=allow&csrf=t&pending=p",
    ] {
        assert_eq!(
            http(&up, "POST", target, &[FORM, cookies], body.as_bytes())
                .await
                .status,
            400,
            "{body}"
        );
    }
    let query = "/login/agent-consent?decision=allow";
    assert_eq!(
        http(&up, "POST", query, &[FORM, cookies], b"csrf=t")
            .await
            .status,
        400
    );
    for site in ["cross-site", "same-site", "none"] {
        let headers = [FORM, cookies, ("Sec-Fetch-Site", site)];
        let r = http(&up, "POST", target, &headers, b"decision=allow&csrf=t").await;
        assert_eq!(r.status, 403, "{site}");
    }
    assert_eq!(http(&up, "GET", target, &[cookies], b"").await.status, 405);

    let c = up.fake.calls.lock().unwrap();
    assert_eq!(c.agent_consent.len(), 1);
    let d = &c.agent_consent[0];
    assert_eq!(
        (
            d.decision.as_str(),
            d.csrf.as_str(),
            d.pending.as_str(),
            d.form_cookie.as_str(),
            d.session_cookie.as_str()
        ),
        ("allow", "t", "p", "form", "sess")
    );
    assert_eq!(d.chosen, ["example.read", "example.write"]);
}

/// The entries of one user code are bounded whoever makes them, and the posts of one address are too. The refusal says
/// nothing of whether the code exists: session is not asked.
///
/// verifies: REQ-AUTHN-118
#[tokio::test]
async fn the_guesses_of_a_user_code_are_limited_per_address_and_per_code() {
    let enter = async |up: &Up, addr: &str, code: &str| {
        let body = format!("user_code={code}&csrf=t");
        http(up, "POST", "/device", &[FORM, (XFF, addr)], body.as_bytes()).await
    };
    let up = up().await;
    // One code, typed in several ways, from several addresses: five.
    for (i, code) in [
        "BCDF-GHJK",
        "bcdf-ghjk",
        "BCDFGHJK",
        "bcdf+ghjk",
        "B-C-D-F-G-H-J-K",
    ]
    .into_iter()
    .enumerate()
    {
        let r = enter(&up, &format!("198.51.100.{i}"), code).await;
        assert_eq!(r.status, 200, "{code}");
    }
    let r = enter(&up, "198.51.100.99", "BCDFGHJK").await;
    assert_eq!(r.status, 429);
    assert_eq!(last_record(&up)["status_code"], "rate_device_user_code");
    assert_eq!(enter(&up, "198.51.100.99", "BBBBBBBB").await.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().device_lookup.len(), 6);
    for m in up.fake.macs.lock().unwrap().iter() {
        if m.label == "sluis-rate-user-code-v1" {
            assert_eq!(m.purpose, "mac");
        }
    }
    let ids = format!(
        "{:?}",
        up.fake.windows.lock().unwrap().keys().collect::<Vec<_>>()
    );
    assert!(!ids.contains("BCDF"), "{ids}");

    // One address, many codes: ten posts a minute, the decision among them.
    let up = up_with(|b| b.device_entry_address = lim(3, 3600)).await;
    let got = [
        enter(&up, A, "BBBBBBBB").await,
        enter(&up, A, "CCCCCCCC").await,
        http(
            &up,
            "POST",
            "/device/decision",
            &[FORM, (XFF, A)],
            b"decision=deny&csrf=t",
        )
        .await,
        enter(&up, A, "DDDDDDDD").await,
    ];
    assert_eq!(statuses(&got), [200, 200, 200, 429]);
    assert_eq!(last_record(&up)["status_code"], "rate_device_entry_address");
}

// ---------------------------------------------------------------- the audit front

const JSON: (&str, &str) = ("Content-Type", "application/json");
const SEARCH: &str = "/sluis.reader.v2alpha1.ReaderService/Search";

async fn audit_front() -> Up {
    up_front(me_as("harness-forwarder", 0), Front::Audit).await
}

#[tokio::test]
async fn the_audit_front_routes_search_to_the_reader_and_nothing_else() {
    let up = audit_front().await;
    let body =
        br#"{"tenants":["acme"],"action":"signer.sign","from_ms":"1700000000000","page_size":5}"#;
    let r = http(&up, "POST", SEARCH, &[JSON], body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.h("content-type"), Some("application/json"));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["hits"][0]["tenant"], "acme");
    assert_eq!(v["hits"][0]["seq"], "7");
    assert_eq!(v["hits"][0]["timeMs"], "1700000000000");
    assert_eq!(v["nextPageToken"], "CQk=");
    // The reader got the typed request, with the 64-bit integer read from its string.
    let seen = up.fake.calls.lock().unwrap().search.clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].tenants, ["acme"]);
    assert_eq!(
        (seen[0].action.as_str(), seen[0].from_ms, seen[0].page_size),
        ("signer.sign", 1_700_000_000_000, 5)
    );
    // The call is audited as the route `search`.
    let emitted = up.fake.emitted.lock().unwrap().clone();
    assert!(
        emitted
            .iter()
            .any(|e| e["metadata"]["event_code"] == "entry.search")
    );
    // The identity front's routes do not exist here, and this route does not exist there.
    for path in [
        "/authorize",
        "/token",
        "/jwks",
        "/.well-known/openid-configuration",
        "/search",
    ] {
        assert_eq!(http(&up, "GET", path, &[], b"").await.status, 404, "{path}");
    }
    let identity = up_as(me_as("harness-forwarder", 0)).await;
    assert_eq!(
        http(&identity, "POST", SEARCH, &[JSON], body).await.status,
        404
    );
    assert!(identity.fake.calls.lock().unwrap().search.is_empty());
}

#[tokio::test]
async fn the_audit_front_refuses_what_the_contract_does_not_have() {
    let up = audit_front().await;
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a [u8], u16);
    let cases: [Case; 8] = [
        ("GET", SEARCH, &[], b"", 405),
        ("POST", SEARCH, &[FORM], b"tenants=acme", 415),
        ("POST", SEARCH, &[JSON], br#"{"tenant":"acme"}"#, 400),
        ("POST", SEARCH, &[JSON], br#"{"tenants":"acme"}"#, 400),
        ("POST", SEARCH, &[JSON], b"[]", 400),
        ("POST", SEARCH, &[JSON], b"{", 400),
        (
            "POST",
            "/sluis.reader.v2alpha1.ReaderService/Search?x=1",
            &[JSON],
            b"{}",
            400,
        ),
        (
            "POST",
            "/sluis.reader.v2alpha1.ReaderService/Export",
            &[JSON],
            b"{}",
            404,
        ),
    ];
    for (m, path, h, body, want) in cases {
        let r = http(&up, m, path, h, body).await;
        assert_eq!(r.status, want, "{m} {path}: {}", r.text());
    }
    assert!(
        up.fake.calls.lock().unwrap().search.is_empty(),
        "a refused request reached the reader"
    );
    let big = vec![b' '; 20_000];
    assert_eq!(http(&up, "POST", SEARCH, &[JSON], &big).await.status, 413);
}

#[tokio::test]
async fn an_error_from_the_reader_shows_nothing_of_its_reason() {
    let up = audit_front().await;
    *up.fake.error.lock().unwrap() = Some((ErrorCode::PermissionDenied, "grant"));
    let r = http(&up, "POST", SEARCH, &[JSON], br#"{"tenants":["acme"]}"#).await;
    assert_eq!(r.status, 403);
    assert!(
        !r.text().contains("grant") && !r.text().contains("secret"),
        "{}",
        r.text()
    );
    *up.fake.error.lock().unwrap() = Some((ErrorCode::Unavailable, "engine"));
    assert_eq!(
        http(&up, "POST", SEARCH, &[JSON], br#"{"tenants":["acme"]}"#)
            .await
            .status,
        503
    );
}

/// Discovery lists RS256 in `id_token_signing_alg_values_supported` only while the ring holds an active RS256 key that
/// `KeyRevocation` does not list, and the key set lists the RSA key in every published state, as an RSA entry with `n` and
/// `e` and no `x5c`. With no RSA key, a pre-published, a retiring or a revoked one, the document says ES384 alone. The cases
/// are those of the shared vectors (`kits/conformance/token/signing-alg-vectors.json`, "discovery"), among them revocations
/// that cannot be read: the key set is withheld, and the document does not promise RS256.
///
/// verifies: REQ-AUTHN-108
#[tokio::test]
async fn discovery_lists_rs256_only_while_an_rs256_key_is_active() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../kits/conformance/token/signing-alg-vectors.json"
    ))
    .unwrap();
    let cases = vectors["discovery"]["vectors"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for case in cases {
        let up = up().await;
        if let Some(state) = case["rs256_key"].as_str() {
            *up.fake.rsa.lock().unwrap() = Some(("-rsa-kid".into(), state.into()));
        }
        if case["revoked"].as_bool().unwrap() {
            up.fake.revoked.lock().unwrap().push("-rsa-kid".into());
        }
        let readable = match case["revocations"].as_str().unwrap() {
            "readable" => true,
            "unreadable" => false,
            other => panic!("revocations {other}: {case}"),
        };
        *up.fake.revocations_fail.lock().unwrap() = !readable;
        let d = http(&up, "GET", "/.well-known/openid-configuration", &[], b"").await;
        assert_eq!(d.status, 200, "{case}");
        let doc: Value = serde_json::from_slice(&d.body).unwrap();
        assert_eq!(
            doc["id_token_signing_alg_values_supported"], case["listed"],
            "{case}"
        );
        let k = http(&up, "GET", "/jwks", &[], b"").await;
        match case["key_set"].as_str().unwrap() {
            "withheld" => {
                assert_eq!(k.status, 503, "{case}");
                continue;
            }
            "served" => assert_eq!(k.status, 200, "{case}"),
            other => panic!("key_set {other}: {case}"),
        }
        let set: Value = serde_json::from_slice(&k.body).unwrap();
        let rsa: Vec<&Value> = set["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| k["kty"] == "RSA")
            .collect();
        assert_eq!(
            !rsa.is_empty(),
            case["rsa_in_key_set"].as_bool().unwrap(),
            "{case}"
        );
        for k in rsa {
            assert_eq!(
                (k["kid"].as_str(), k["alg"].as_str(), k["e"].as_str()),
                (Some("-rsa-kid"), Some("RS256"), Some("AQAB"))
            );
            assert!(k.get("x5c").is_none(), "{k}");
            assert_eq!(k["n"].as_str().map(str::len), Some(342));
        }
        // The EC key is in every one of them, whatever the RSA key does.
        assert_eq!(set["keys"][0]["kid"], "kid-1", "{case}");
    }
}

// ---------------------------------------------------------------- the limits (ADR 0036, decision H7)

type Field = buffa::MessageField<RateLimit, buffa::Inline<RateLimit>>;

/// `n` requests in `secs` seconds: a window so long that no bucket refills during a test.
fn lim(n: u32, secs: i64) -> Field {
    buffa::MessageField::some(RateLimit {
        limit: n,
        window: buffa::MessageField::some(buffa_types::google::protobuf::Duration {
            seconds: secs,
            nanos: 0,
            ..Default::default()
        }),
        ..RateLimit::default()
    })
}

/// An `up()` whose store@ holds the `RateBound` that `f` makes from the empty document.
async fn up_with(f: impl FnOnce(&mut RateBound)) -> Up {
    let up = up().await;
    let mut b = RateBound::default();
    f(&mut b);
    *up.fake.rate_bound.lock().unwrap() = Some(b);
    up
}

const XFF: &str = "X-Forwarded-For";
const A: &str = "203.0.113.9";
const B: &str = "203.0.113.10";

fn token_body(client: &str) -> String {
    format!(
        "grant_type=authorization_code&code=c&redirect_uri=u&code_verifier=v&client_id={client}"
    )
}

async fn token_from(up: &Up, addr: &str, client: &str) -> Resp {
    http(
        up,
        "POST",
        "/token",
        &[FORM, (XFF, addr)],
        token_body(client).as_bytes(),
    )
    .await
}

async fn authorize_from(up: &Up, addr: &str, client: &str) -> Resp {
    let q = AUTHORIZE_Q.replace("client_id=sluis-cli", &format!("client_id={client}"));
    http(up, "GET", &format!("/authorize?{q}"), &[(XFF, addr)], b"").await
}

fn statuses(rs: &[Resp]) -> Vec<u16> {
    rs.iter().map(|r| r.status).collect()
}

/// The last audit record, and the reason it names.
fn last_record(up: &Up) -> Value {
    up.fake.emitted.lock().unwrap().last().unwrap().clone()
}

/// verifies: REQ-SEC-043, REQ-SEC-024
///
/// A flood on `/token` from one address is refused after the limit, with no call to `session` for what is refused, and
/// another address is not refused for it.
#[tokio::test]
async fn a_flood_on_token_from_one_address_is_refused_after_its_limit() {
    let up = up_with(|b| b.token_address = lim(3, 3600)).await;
    let mut got = Vec::new();
    for _ in 0..6 {
        got.push(token_from(&up, A, "app-a").await);
    }
    assert_eq!(statuses(&got), [200, 200, 200, 429, 429, 429]);
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 3);
    // The refusal is 429 with Retry-After.
    assert_eq!(got[3].h("retry-after"), Some("5"));
    assert_eq!(got[3].h("content-type"), Some("application/json"));
    // Another address has its own bucket.
    assert_eq!(token_from(&up, B, "app-a").await.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 4);
}

/// verifies: REQ-SEC-043
#[tokio::test]
async fn a_flood_on_authorize_from_one_address_is_refused_after_its_limit() {
    let up = up_with(|b| b.authorize_address = lim(2, 3600)).await;
    let mut got = Vec::new();
    for _ in 0..4 {
        got.push(authorize_from(&up, A, "app-a").await);
    }
    assert_eq!(statuses(&got), [200, 200, 429, 429]);
    assert_eq!(up.fake.calls.lock().unwrap().authorize.len(), 2);
    assert_eq!(authorize_from(&up, B, "app-a").await.status, 200);
    // A POST is the same endpoint and the same bucket.
    let r = http(
        &up,
        "POST",
        "/authorize",
        &[FORM, (XFF, A)],
        AUTHORIZE_Q.as_bytes(),
    )
    .await;
    assert_eq!(r.status, 429);
    // The answer of the sign-in page is a step of the same sign-in, and is counted with it.
    let signin = |addr| {
        let up = &up;
        async move {
            let form = [FORM, (XFF, addr)];
            http(up, "POST", "/passkeys/signin", &form, b"response=x").await
        }
    };
    assert_eq!(signin(A).await.status, 429);
    assert_eq!(up.fake.calls.lock().unwrap().passkey_signin.len(), 0);
    // B has sent one request of its two.
    assert_eq!(signin(B).await.status, 200);
    assert_eq!(authorize_from(&up, B, "app-a").await.status, 429);
}

/// verifies: REQ-SEC-044
///
/// The recovery routes (the two of passkey registration) share one bucket for a source address, and it does not touch the
/// buckets of `/token` and `/authorize`.
#[tokio::test]
async fn a_flood_on_the_recovery_routes_is_refused_after_its_limit() {
    let up = up_with(|b| b.recovery_address = lim(3, 3600)).await;
    let register = |addr: &'static str| {
        let up = &up;
        async move {
            http(
                up,
                "POST",
                "/passkeys/register",
                &[FORM, (XFF, addr)],
                b"response=%7B%7D",
            )
            .await
        }
    };
    let add = |addr: &'static str| {
        let up = &up;
        async move { http(up, "GET", "/passkeys/add", &[(XFF, addr)], b"").await }
    };
    let got = [
        add(A).await,
        register(A).await,
        add(A).await,
        register(A).await,
        add(A).await,
    ];
    assert_eq!(statuses(&got), [200, 200, 200, 429, 429]);
    {
        let calls = up.fake.calls.lock().unwrap();
        assert_eq!(
            (calls.passkey_add.len(), calls.passkey_register.len()),
            (2, 1)
        );
    }
    assert_eq!(add(B).await.status, 200);
    // The other endpoints of the same address are untouched.
    assert_eq!(token_from(&up, A, "app-a").await.status, 200);
    assert_eq!(authorize_from(&up, A, "app-a").await.status, 200);
}

/// verifies: REQ-AUTHN-118
///
/// Device authorizations have a bucket of their own for a source address: 10 a minute until `RateBound` says otherwise. A
/// request past it is refused before session is asked, whoever the client is, and polls are counted by the limits of `/token`.
/// It is the part of the requirement that needs no approval page: the entries of a user code are not there to be limited yet.
#[tokio::test]
async fn a_flood_of_device_authorizations_is_refused_after_its_limit() {
    let device = async |up: &Up, addr: &str, client: &str| {
        let form = [FORM, (XFF, addr)];
        let body = format!("client_id={client}&scope=openid");
        http(up, "POST", "/device_authorization", &form, body.as_bytes()).await
    };
    let up = up().await;
    for i in 0..10 {
        let client = ["app-a", "app-b"][i % 2];
        assert_eq!(device(&up, A, client).await.status, 200, "request {i}");
    }
    assert_eq!(device(&up, A, "app-a").await.status, 429);
    assert_eq!(last_record(&up)["status_code"], "rate_device_address");
    assert_eq!(up.fake.calls.lock().unwrap().device.len(), 10);
    assert_eq!(device(&up, B, "app-a").await.status, 200);
    assert_eq!(token_from(&up, A, "app-a").await.status, 200);

    let up = up_with(|b| b.device_address = lim(2, 3600)).await;
    let got = [
        device(&up, A, "app-a").await,
        device(&up, A, "app-a").await,
        device(&up, A, "app-a").await,
    ];
    assert_eq!(statuses(&got), [200, 200, 429]);
    let poll = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=c&client_id=app-a";
    let r = http(&up, "POST", "/token", &[FORM, (XFF, A)], poll.as_bytes()).await;
    assert_eq!(r.status, 200, "a poll is not a device authorization");
}

/// verifies: REQ-SEC-021, REQ-SEC-024
///
/// A client's loop is refused after its limit, and the limit of one client does not refuse another.
#[tokio::test]
async fn a_limit_of_one_client_does_not_refuse_another_on_token() {
    // Each request comes from its own address, so only the client's bucket can refuse.
    let up = up_with(|b| b.token_client = lim(3, 3600)).await;
    let mut got = Vec::new();
    for i in 0..5 {
        got.push(token_from(&up, &format!("198.51.100.{i}"), "app-a").await);
    }
    assert_eq!(statuses(&got), [200, 200, 200, 429, 429]);
    assert_eq!(got[3].h("retry-after"), Some("5"));
    // Another client has its own bucket, whatever the first one has spent.
    for i in 0..3 {
        let r = token_from(&up, &format!("198.51.100.{}", 100 + i), "app-b").await;
        assert_eq!(r.status, 200, "app-b, request {i}");
    }
    assert_eq!(token_from(&up, "198.51.100.200", "app-b").await.status, 429);
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 6);
    let rec = last_record(&up);
    assert_eq!(rec["status_code"], "rate_token_client");
}

/// verifies: REQ-SEC-021
///
/// A client that authenticates with a Basic header is the same client as one that names itself in the form.
#[tokio::test]
async fn a_client_of_a_basic_header_is_counted_as_the_client_of_a_form() {
    let up = up_with(|b| b.token_client = lim(2, 3600)).await;
    // "app-a:secret"
    let basic = "Basic YXBwLWE6c2VjcmV0";
    let by_header = |addr: String| {
        let up = &up;
        async move {
            http(
                up,
                "POST",
                "/token",
                &[FORM, (XFF, &addr), ("Authorization", basic)],
                b"grant_type=authorization_code&code=c&redirect_uri=u&code_verifier=v",
            )
            .await
        }
    };
    assert_eq!(by_header("198.51.100.1".into()).await.status, 200);
    assert_eq!(token_from(&up, "198.51.100.2", "app-a").await.status, 200);
    assert_eq!(by_header("198.51.100.3".into()).await.status, 429);
    assert_eq!(token_from(&up, "198.51.100.4", "app-a").await.status, 429);
    assert_eq!(token_from(&up, "198.51.100.5", "app-b").await.status, 200);
}

/// verifies: REQ-SEC-042
#[tokio::test]
async fn a_limit_of_one_client_does_not_refuse_another_on_authorize() {
    let up = up_with(|b| b.authorize_client = lim(2, 3600)).await;
    let mut got = Vec::new();
    for i in 0..4 {
        got.push(authorize_from(&up, &format!("198.51.100.{i}"), "app-a").await);
    }
    assert_eq!(statuses(&got), [200, 200, 429, 429]);
    assert_eq!(
        authorize_from(&up, "198.51.100.50", "app-b").await.status,
        200
    );
    assert_eq!(
        authorize_from(&up, "198.51.100.51", "app-b").await.status,
        200
    );
    assert_eq!(
        authorize_from(&up, "198.51.100.52", "app-b").await.status,
        429
    );
    assert_eq!(up.fake.calls.lock().unwrap().authorize.len(), 4);
    assert_eq!(last_record(&up)["status_code"], "rate_authorize_client");
}

/// verifies: REQ-SEC-021, REQ-SEC-042
///
/// A request cannot make a bucket by naming a client the installation does not declare: all of them share one, and it is
/// not the bucket of a client that is declared.
#[tokio::test]
async fn clients_the_installation_does_not_declare_share_one_bucket() {
    let up = up_with(|b| b.token_client = lim(3, 3600)).await;
    let mut got = Vec::new();
    for i in 0..5 {
        got.push(token_from(&up, "198.51.100.1", &format!("made-up-{i}")).await);
    }
    assert_eq!(statuses(&got), [200, 200, 200, 429, 429]);
    // A declared client is unaffected, and nothing was written under the name of an undeclared client.
    assert_eq!(token_from(&up, "198.51.100.2", "app-a").await.status, 200);
    let ids: Vec<String> = up.fake.windows.lock().unwrap().keys().cloned().collect();
    assert!(ids.iter().all(|id| !id.contains("made-up")), "{ids:?}");
    assert!(ids.contains(&"token-client/other".to_owned()), "{ids:?}");
    assert!(ids.contains(&"token-client/c/app-a".to_owned()), "{ids:?}");
}

/// verifies: REQ-SEC-043, REQ-SEC-021
///
/// The address is counted before the client: a source past its own bound cannot spend the bucket of a client, so it does not
/// refuse the client's requests from other addresses.
#[tokio::test]
async fn a_source_past_its_bound_does_not_spend_the_bucket_of_a_client() {
    let up = up_with(|b| {
        b.token_address = lim(2, 3600);
        b.token_client = lim(3, 3600);
    })
    .await;
    for _ in 0..10 {
        let _ = token_from(&up, A, "app-a").await;
    }
    // The address was admitted twice, so the client was charged twice, and no more.
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 2);
    assert_eq!(token_from(&up, B, "app-a").await.status, 200);
    assert_eq!(token_from(&up, "203.0.113.11", "app-a").await.status, 429);
}

/// verifies: REQ-SEC-045, REQ-SEC-048, REQ-SEC-024
///
/// A refusal discloses nothing: the same fixed answer for every limit of routes of one form, whoever spent it, and no
/// name of a client, no address and no word of the limit in it. The audit record names the limit, as a denial, and holds no
/// address and no client.
#[tokio::test]
async fn a_refusal_discloses_nothing_and_is_audited_as_a_denial() {
    let up = up_with(|b| {
        b.token_address = lim(1, 3600);
        b.authorize_address = lim(1, 3600);
        b.recovery_address = lim(1, 3600);
        b.device_address = lim(1, 3600);
        b.token_client = lim(1, 3600);
        b.authorize_client = lim(1, 3600);
    })
    .await;
    // One of each kind of refusal.
    let _ = token_from(&up, A, "app-a").await;
    let by_token_address = token_from(&up, A, "app-a").await;
    let by_token_client = token_from(&up, B, "app-a").await;
    let _ = authorize_from(&up, A, "app-b").await;
    let by_authorize_address = authorize_from(&up, A, "app-b").await;
    let by_authorize_client = authorize_from(&up, B, "app-b").await;
    let _ = http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await;
    let by_recovery = http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await;
    let form = [FORM, (XFF, A)];
    let device = b"client_id=app-a";
    let _ = http(&up, "POST", "/device_authorization", &form, device).await;
    let by_device = http(&up, "POST", "/device_authorization", &form, device).await;
    // The form is the route's, which the caller knows; within a form there is one body for every limit.
    let (oauth, problem) = ("application/json", "application/problem+json");
    let all = [
        (&by_token_address, oauth, &by_token_address.body),
        (&by_token_client, oauth, &by_token_address.body),
        (&by_device, oauth, &by_token_address.body),
        (&by_authorize_address, problem, &by_authorize_address.body),
        (&by_authorize_client, problem, &by_authorize_address.body),
        (&by_recovery, problem, &by_authorize_address.body),
    ];
    for (r, form, body) in all {
        assert_eq!(r.status, 429);
        assert_eq!(&r.body, body, "one body for every limit");
        assert_eq!(r.h("retry-after"), Some("5"));
        assert_eq!(r.h("content-type"), Some(form));
        let text = r.text();
        for secret in [
            "app-a",
            "app-b",
            "203.0.113",
            "token",
            "authorize",
            "recovery",
            "address",
            "client",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        for (k, v) in &r.headers {
            for secret in ["app-a", "app-b", "203.0.113"] {
                assert!(!v.contains(secret) && !k.contains(secret), "{k}: {v}");
            }
        }
    }
    // The audit records: a failure, with the word of the limit, and nothing the caller sent.
    let recs = up.fake.emitted.lock().unwrap().clone();
    let denials: Vec<(&str, &str)> = recs
        .iter()
        .filter(|r| {
            r["status_code"]
                .as_str()
                .is_some_and(|c| c.starts_with("rate_"))
        })
        .map(|r| {
            (
                r["api"]["operation"].as_str().unwrap(),
                r["status_code"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        denials,
        [
            ("token", "rate_token_address"),
            ("token", "rate_token_client"),
            ("authorize", "rate_authorize_address"),
            ("authorize", "rate_authorize_client"),
            ("passkeys_add", "rate_recovery_address"),
            ("device_authorization", "rate_device_address"),
        ]
    );
    for r in recs.iter().filter(|r| {
        r["status_code"]
            .as_str()
            .is_some_and(|c| c.starts_with("rate_"))
    }) {
        assert_eq!(r["status_id"], 2, "a denial is a failure");
        assert_eq!(r["unmapped"]["sluis"]["http_status"], 429);
        let text = r.to_string();
        for secret in ["app-a", "app-b", "203.0.113"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
}

/// verifies: REQ-SEC-027
///
/// A bucket of a source address is named by a keyed hash made at key@ with the `mac` purpose, and the address is in no id and
/// no item: not in the clear, not in the bytes key@ was asked to hash with a label of another use.
#[tokio::test]
async fn a_rate_window_id_is_a_mac_output_and_the_source_address_is_not_in_the_item() {
    let up = up_with(|b| b.token_address = lim(5, 3600)).await;
    assert_eq!(token_from(&up, A, "app-a").await.status, 200);
    let macs = up.fake.macs.lock().unwrap().clone();
    assert!(!macs.is_empty());
    for m in &macs {
        assert_eq!(
            (m.purpose.as_str(), m.tenant.as_str(), m.label.as_str()),
            ("mac", "", "sluis-rate-address-v1")
        );
        // The family and the four bytes of the address: what key@ hashes, and the only thing that holds them.
        assert_eq!(m.input, [4, 203, 0, 113, 9]);
        assert!(m.epoch.is_empty());
    }
    let expected = fake_mac("sluis-rate-address-v1", &[4, 203, 0, 113, 9]);
    let hex: String = expected[..16].iter().map(|b| format!("{b:02x}")).collect();
    let held = up.fake.windows.lock().unwrap().clone();
    let id = format!("token-address/{hex}");
    assert!(held.contains_key(&id), "{id} not in {:?}", held.keys());
    for (id, (value, _, _)) in &held {
        assert!(!id.contains("203") && !id.contains("113"), "{id}");
        assert!(
            !value.windows(4).any(|w| w == [203, 0, 113, 9]),
            "the address is in the item of {id}"
        );
        let item = RateWindow::decode_from_slice(value).unwrap();
        if id.starts_with("token-address/") {
            assert_eq!(item.milli_tokens, 4000, "one of five tokens is taken");
        }
    }
}

/// verifies: REQ-SEC-027
///
/// The address of a person is the one the forwarder wrote: what a client sent in front of it is never read, so a request
/// cannot choose its bucket (or leave one) by writing the header itself. A request that carries no usable address is not
/// counted against an address, and a peer that is not the forwarder is not served at all, whatever it writes.
#[tokio::test]
async fn a_forwarded_address_is_honoured_only_as_the_forwarder_wrote_it() {
    let up = up_with(|b| b.token_address = lim(2, 3600)).await;
    // Whatever the client wrote first, the address is the last one: the same bucket.
    for (i, lead) in ["198.51.100.1", "198.51.100.2", "not an address"]
        .iter()
        .enumerate()
    {
        let r = http(
            &up,
            "POST",
            "/token",
            &[FORM, (XFF, &format!("{lead}, {A}"))],
            token_body("app-a").as_bytes(),
        )
        .await;
        assert_eq!(r.status, [200, 200, 429][i], "request {i}");
    }
    // The same address in two fields of the header is the same address.
    let r = http(
        &up,
        "POST",
        "/token",
        &[FORM, (XFF, "198.51.100.9"), (XFF, A)],
        token_body("app-a").as_bytes(),
    )
    .await;
    assert_eq!(r.status, 429);
    // No address, an unusable one: no bucket of an address, so no refusal of this kind, and nothing written.
    let before = up.fake.window_writes.lock().unwrap().len();
    for h in [vec![], vec![(XFF, "unknown")], vec![(XFF, "")]] {
        let mut headers = vec![FORM];
        headers.extend(h);
        for _ in 0..4 {
            let r = http(
                &up,
                "POST",
                "/token",
                &headers,
                token_body("app-a").as_bytes(),
            )
            .await;
            assert_eq!(r.status, 200);
        }
    }
    let after: Vec<(String, String)> = up.fake.window_writes.lock().unwrap()[before..].to_vec();
    assert!(
        after.iter().all(|(_, id)| id.starts_with("token-client/")),
        "{after:?}"
    );
    // A peer that is not the forwarder gets nothing, however it spells the header, and makes no bucket.
    let other = up_as(me_as("session", 0)).await;
    let mut s = tokio::net::UnixStream::connect(&other.socket)
        .await
        .unwrap();
    let _ = s
        .write_all(
            b"POST /token HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Forwarded-For: 203.0.113.99\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await;
    assert!(
        raw.is_empty(),
        "a peer that is not the forwarder got an answer"
    );
    assert!(other.fake.windows.lock().unwrap().is_empty());
    assert!(other.fake.macs.lock().unwrap().is_empty());
}

/// verifies: REQ-SEC-047
///
/// With no `RateBound` document every limit is its default; the document replaces the limits it names and no others.
#[tokio::test]
async fn the_limits_are_the_defaults_until_signed_config_names_them() {
    // No document: the recovery default is 30 requests, and the thirty-first is refused.
    let up = up().await;
    for i in 0..30 {
        let r = http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await;
        assert_eq!(r.status, 200, "request {i}");
    }
    assert_eq!(
        http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"")
            .await
            .status,
        429
    );
    // A document that names the recovery limit only: the others stay at their defaults, which a handful of requests does not
    // reach.
    let up = up_with(|b| b.recovery_address = lim(2, 3600)).await;
    let got = [
        http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await,
        http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await,
        http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await,
    ];
    assert_eq!(statuses(&got), [200, 200, 429]);
    for _ in 0..10 {
        assert_eq!(token_from(&up, A, "app-a").await.status, 200);
    }
    // A value past what the release allows never lifts a bound (the loader refuses it; entry holds it anyway).
    let up = up_with(|b| b.recovery_address = lim(u32::MAX, 86_400)).await;
    let r = http(&up, "GET", "/passkeys/add", &[(XFF, A)], b"").await;
    assert_eq!(r.status, 200);
    let (value, _, ttl) = up
        .fake
        .windows
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        ttl,
        Duration::from_secs(3600),
        "the window is held to an hour"
    );
    let item = RateWindow::decode_from_slice(&value).unwrap();
    assert_eq!(
        item.milli_tokens,
        100_000 * 1000 - 1000,
        "the limit is held to 100000"
    );
}

/// verifies: REQ-SEC-021, REQ-SEC-043
///
/// A request refused for an empty bucket writes nothing: the flood past the limit costs a refusal and no stored state, and a
/// bucket that was not there is created, never read first (a read of an absent item is a refusal store@ audits).
#[tokio::test]
async fn a_refused_request_writes_nothing_and_the_first_request_reads_nothing() {
    let up = up_with(|b| b.token_address = lim(3, 3600)).await;
    for _ in 0..50 {
        let _ = token_from(&up, A, "app-a").await;
    }
    let writes = up.fake.window_writes.lock().unwrap().clone();
    let address: Vec<&(String, String)> = writes
        .iter()
        .filter(|(_, id)| id.starts_with("token-address/"))
        .collect();
    // One create and two updates for three admits, and nothing for the forty-seven refusals.
    assert_eq!(
        address.iter().map(|(v, _)| v.as_str()).collect::<Vec<_>>(),
        ["CREATE", "UPDATE", "UPDATE"]
    );
    assert_eq!(*up.fake.window_misses.lock().unwrap(), 0);
}

/// verifies: REQ-SEC-043, REQ-SEC-021
///
/// Requests at the same moment, on the same bucket, are admitted no more than the limit: a write that finds the bucket moved
/// reads it and takes its token from what it holds.
#[tokio::test]
async fn concurrent_requests_on_one_bucket_are_admitted_no_more_than_its_limit() {
    let up = Arc::new(up_with(|b| b.token_address = lim(5, 3600)).await);
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let up = up.clone();
        tasks.push(tokio::spawn(async move {
            token_from(&up, A, "app-a").await.status
        }));
    }
    let mut ok = 0;
    for t in tasks {
        if t.await.unwrap() == 200 {
            ok += 1;
        }
    }
    assert_eq!(ok, 5);
    assert_eq!(up.fake.calls.lock().unwrap().token.len(), 5);
}

/// verifies: REQ-SEC-049
///
/// With a store that answers no write, the requests that wait for one bucket are refused together, each within its own limit,
/// and not one after the other.
#[tokio::test]
async fn a_store_that_hangs_refuses_the_waiting_requests_together() {
    let up = up().await;
    assert_eq!(token_from(&up, A, "app-a").await.status, 200);
    *up.fake.windows_hang.lock().unwrap() = true;
    let started = std::time::Instant::now();
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let socket = up.socket.clone();
        calls.spawn(async move {
            let body = token_body("app-a");
            http_at(
                &socket,
                "POST",
                "/token",
                &[FORM, (XFF, A)],
                body.as_bytes(),
            )
            .await
            .status
        });
    }
    assert_eq!(calls.join_all().await, [503; 20]);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(8), "{took:?}");
    assert_eq!(last_record(&up)["status_code"], "rate_store");
}

/// verifies: REQ-SEC-049
///
/// A limiter that cannot read or write its bucket does not let the request through unbounded: it is refused with 503, in the
/// same fixed words as every other 503, and audited with its reason.
#[tokio::test]
async fn a_limiter_that_cannot_reach_its_store_or_its_key_fails_closed() {
    let up = up().await;
    *up.fake.windows_fail.lock().unwrap() = true;
    let r = token_from(&up, A, "app-a").await;
    assert_eq!(r.status, 503);
    assert_eq!(last_record(&up)["status_code"], "rate_store");
    assert!(up.fake.calls.lock().unwrap().token.is_empty());
    *up.fake.windows_fail.lock().unwrap() = false;
    *up.fake.key_fails.lock().unwrap() = true;
    let r = token_from(&up, A, "app-a").await;
    assert_eq!(r.status, 503);
    assert_eq!(last_record(&up)["status_code"], "rate_key");
    // Without an address the key is not asked, and the client bucket is all there is.
    let r = http(
        &up,
        "POST",
        "/token",
        &[FORM],
        token_body("app-a").as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200);
    // The routes that are not limited do not need the limiter at all.
    assert_eq!(http(&up, "GET", "/jwks", &[], b"").await.status, 200);
}

/// The sign-out page takes nothing from its link, and its post hands session the token of the form and the two cookies and
/// nothing else.
///
/// verifies: REQ-SESS-057
#[tokio::test]
async fn sign_out_is_a_page_and_a_post_of_its_own_form() {
    let up = up().await;
    let cookies = (
        "Cookie",
        "__Host-sluis_session=sess; __Host-sluis_form=form; other=x",
    );
    assert_eq!(
        http(&up, "GET", "/signout", &[cookies], b"").await.status,
        200
    );
    for target in ["/signout?csrf=t", "/signout?x"] {
        assert_eq!(
            http(&up, "GET", target, &[], b"").await.status,
            400,
            "{target}"
        );
    }
    let r = http(&up, "POST", "/signout", &[FORM, cookies], b"csrf=t").await;
    assert_eq!(r.status, 200);
    for (target, body) in [
        ("/signout", "csrf=t&session_id=another"),
        ("/signout?csrf=t", "csrf=t"),
    ] {
        let r = http(&up, "POST", target, &[FORM, cookies], body.as_bytes()).await;
        assert_eq!(r.status, 400, "{target} {body}");
    }
    for site in ["cross-site", "same-site", "none"] {
        let headers = [FORM, cookies, ("Sec-Fetch-Site", site)];
        let r = http(&up, "POST", "/signout", &headers, b"csrf=t").await;
        assert_eq!(r.status, 403, "{site}");
    }
    let c = up.fake.calls.lock().unwrap();
    assert_eq!((c.sign_out_page.len(), c.sign_out.len()), (1, 1));
    assert_eq!(c.sign_out[0].decision, "");
    assert_eq!(c.sign_out_page[0].session_cookie, "sess");
    let p = &c.sign_out[0];
    assert_eq!(
        (
            p.csrf.as_str(),
            p.form_cookie.as_str(),
            p.session_cookie.as_str()
        ),
        ("t", "form", "sess")
    );
}

/// The page of a person's sign-ins takes nothing from its link, its post hands session the token, the sealed list, the button
/// and the two cookies and nothing else, and a post of another origin does not reach session.
///
/// verifies: REQ-SESS-006
#[tokio::test]
async fn the_sessions_page_is_a_page_and_a_post_of_its_own_form() {
    let up = up().await;
    let cookies = (
        "Cookie",
        "__Host-sluis_session=sess; __Host-sluis_form=form; other=x",
    );
    let r = http(&up, "GET", "/sessions", &[cookies], b"").await;
    assert_eq!(r.status, 200);
    for target in ["/sessions?end=everywhere", "/sessions?x"] {
        assert_eq!(
            http(&up, "GET", target, &[], b"").await.status,
            400,
            "{target}"
        );
    }
    let body = b"csrf=t&entries=id.env&end=1";
    let r = http(&up, "POST", "/sessions", &[FORM, cookies], body).await;
    assert_eq!(r.status, 200);
    for (target, body) in [
        ("/sessions", "csrf=t&end=1&session_id=another"),
        ("/sessions?end=1", "csrf=t"),
        ("/sessions", "csrf=t&end=1&end=everywhere"),
    ] {
        let r = http(&up, "POST", target, &[FORM, cookies], body.as_bytes()).await;
        assert_eq!(r.status, 400, "{target} {body}");
    }
    for site in ["cross-site", "same-site", "none"] {
        let headers = [FORM, cookies, ("Sec-Fetch-Site", site)];
        let r = http(&up, "POST", "/sessions", &headers, b"csrf=t").await;
        assert_eq!(r.status, 403, "{site}");
    }
    let large = vec![b'a'; 33 * 1024];
    let r = http(&up, "POST", "/sessions", &[FORM, cookies], &large).await;
    assert!(r.status == 400 || r.status == 413, "{}", r.status);
    assert_eq!(http(&up, "PUT", "/sessions", &[], b"").await.status, 405);
    let c = up.fake.calls.lock().unwrap();
    assert_eq!((c.sessions_page.len(), c.sessions_end.len()), (1, 1));
    assert_eq!(c.sessions_page[0].session_cookie, "sess");
    let p = &c.sessions_end[0];
    assert_eq!(
        (
            p.csrf.as_str(),
            p.entries.as_str(),
            p.end.as_str(),
            p.form_cookie.as_str(),
            p.session_cookie.as_str()
        ),
        ("t", "id.env", "1", "form", "sess")
    );
}

/// A client starts a sign-out by a GET or by a post of its own origin. Session gets the four parameters and the session
/// cookie, never `logout_hint` or `ui_locales`, and is told of a post that came without the cookie from another origin.
///
/// verifies: REQ-SESS-020
#[tokio::test]
async fn end_session_takes_its_parameters_from_any_origin_and_refuses_the_rest() {
    let up = up().await;
    let session = ("Cookie", "__Host-sluis_session=sess; other=x");
    let cross = ("Sec-Fetch-Site", "cross-site");
    let navigate = ("Sec-Fetch-Mode", "navigate");
    let form = "id_token_hint=h.i.j&client_id=app&post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fbye&state=s";

    let target =
        format!("/end_session?{form}&logout_hint=a&ui_locales=nl&other=1&csrf=t&decision=sign_out");
    let r = http(&up, "GET", &target, &[session, cross, navigate], b"").await;
    assert_eq!(r.status, 200);
    // A post of another site has no Lax cookie; the same post with no Fetch Metadata may have come from one.
    for headers in [&[FORM, cross, navigate][..], &[FORM][..]] {
        let r = http(&up, "POST", "/end_session", headers, form.as_bytes()).await;
        assert_eq!(r.status, 200);
    }
    // The post of sluis's own page is same-origin and says that it was sent on.
    let sent_on = format!("{form}&continue=1");
    let own = ("Sec-Fetch-Site", "same-origin");
    for headers in [&[FORM, own][..], &[FORM][..]] {
        let r = http(&up, "POST", "/end_session", headers, sent_on.as_bytes()).await;
        assert_eq!(r.status, 200);
    }
    let r = http(&up, "POST", "/end_session", &[FORM, session, cross], b"").await;
    assert_eq!(r.status, 200);

    for (target, body) in [
        ("/end_session?state=a&state=b", None),
        ("/end_session?logout_hint=a&logout_hint=b", None),
        ("/end_session?id_token_hint=a&id_token_hint=a", None),
        ("/end_session?other=a&other=a", None),
        ("/end_session", Some("client_id=a&client_id=a")),
        ("/end_session?state=a", Some("state=a")),
    ] {
        let method = if body.is_some() { "POST" } else { "GET" };
        let headers: &[(&str, &str)] = if body.is_some() { &[FORM] } else { &[] };
        let r = http(
            &up,
            method,
            target,
            headers,
            body.unwrap_or_default().as_bytes(),
        )
        .await;
        assert_eq!(r.status, 400, "{method} {target} {body:?}");
    }
    // Another site cannot make a browser load it as an image or a script.
    let r = http(
        &up,
        "GET",
        "/end_session",
        &[cross, ("Sec-Fetch-Mode", "no-cors")],
        b"",
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(http(&up, "PUT", "/end_session", &[], b"").await.status, 405);

    {
        let c = up.fake.calls.lock().unwrap();
        assert_eq!(c.end_session.len(), 6);
        let first = &c.end_session[0];
        assert_eq!(
            (
                first.id_token_hint.as_str(),
                first.client_id.as_str(),
                first.post_logout_redirect_uri.as_str(),
                first.state.as_str(),
                first.session_cookie.as_str(),
            ),
            ("h.i.j", "app", "https://app.example.test/bye", "s", "sess")
        );
        let crossed: Vec<bool> = c.end_session.iter().map(|r| r.cross_site).collect();
        assert_eq!(crossed, [false, true, true, false, false, false]);
        assert!(c.sign_out.is_empty());
    }
    // No record of a request, served or refused, holds the hint.
    let records = format!("{:?}", up.fake.emitted.lock().unwrap());
    assert!(!records.contains("h.i.j"), "{records}");
    // The button of the confirmation page reaches session with the post of that page.
    let r = http(
        &up,
        "POST",
        "/signout",
        &[FORM, own],
        b"csrf=t&decision=stay",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().sign_out[0].decision, "stay");
}

// ---------------------------------------------------------------- /credentials/<target>

/// A program asks for a storage key as an AWS SDK does (ADR 0107): a GET with its token as the header and no word before it. The
/// token goes to `exchange` as it came, and neither it nor the target is in the record of `entry`.
#[tokio::test]
async fn a_request_for_a_storage_key_goes_to_exchange_as_it_came() {
    let up = up().await;
    let token = ("Authorization", "not.checked.here");
    let r = http(&up, "GET", "/credentials/build-cache", &[token], b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    // Without a token the call still goes to exchange, which refuses it and records the refusal.
    http(&up, "GET", "/credentials/b2", &[], b"").await;
    let seen = up.fake.calls.lock().unwrap().key.clone();
    let seen: Vec<_> = seen
        .iter()
        .map(|k| (k.target.as_str(), k.authorization.as_str()))
        .collect();
    assert_eq!(seen, [("build-cache", "not.checked.here"), ("b2", "")]);
    let rec = last_record(&up);
    assert_eq!(rec["metadata"]["event_code"], "entry.credentials");
    let all = serde_json::to_string(&*up.fake.emitted.lock().unwrap()).unwrap();
    assert!(!all.contains("not.checked") && !all.contains("build-cache"));
}

#[tokio::test]
async fn what_is_no_request_for_a_storage_key_ends_at_the_edge() {
    let up = up().await;
    let long = format!("/credentials/{}", "a".repeat(64));
    let two = [("Authorization", "a"), ("Authorization", "b")];
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], u16);
    let cases: [Case; 11] = [
        ("GET", "/credentials", &[], 404),
        ("GET", "/credentials/", &[], 404),
        ("GET", "/credentials/a/b", &[], 404),
        ("GET", "/credentials/-a", &[], 404),
        ("GET", "/credentials/A", &[], 404),
        ("GET", "/credentials/a%2fb", &[], 404),
        ("GET", "/credentials/..", &[], 404),
        ("GET", &long, &[], 404),
        ("POST", "/credentials/a", &[], 405),
        ("GET", "/credentials/a?role=x", &[], 400),
        ("GET", "/credentials/a", &two, 400),
    ];
    for (m, path, h, want) in cases {
        let r = http(&up, m, path, h, b"").await;
        assert_eq!(r.status, want, "{m} {path}: {}", r.text());
    }
    assert!(up.fake.calls.lock().unwrap().key.is_empty());
}

/// The answer of `exchange` to a program over its limit reaches it with the time to wait.
// verifies: REQ-EXCH-050
#[tokio::test]
async fn the_limit_of_a_caller_reaches_the_program_with_the_time_to_wait() {
    let up = up().await;
    *up.fake.reply.lock().unwrap() = Some(reply(429, &[("Retry-After", "1")]));
    let r = http(&up, "GET", "/credentials/build-cache", &[], b"").await;
    assert_eq!(
        (r.status, r.h("retry-after")),
        (429, Some("1")),
        "{}",
        r.text()
    );
}

/// Every target is one bucket for a source address, and another address is not refused for it.
#[tokio::test]
async fn a_flood_for_storage_keys_from_one_address_is_refused_after_its_limit() {
    let up = up_with(|b| b.credentials_address = lim(2, 3600)).await;
    let mut got = Vec::new();
    for t in ["a", "b", "c"] {
        let path = format!("/credentials/{t}");
        got.push(http(&up, "GET", &path, &[(XFF, A)], b"").await);
    }
    assert_eq!(statuses(&got), [200, 200, 429]);
    assert_eq!(got[2].h("retry-after"), Some("5"));
    let rec = last_record(&up);
    assert_eq!(rec["status_code"], "rate_credentials_address");
    let other = http(&up, "GET", "/credentials/a", &[(XFF, B)], b"").await;
    assert_eq!(other.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().key.len(), 3);
}

// ---------------------------------------------------------------- KvService

const KV: &str = "/sluis.kv.v2alpha1.KvService/";

fn kv_path(method: &str) -> String {
    format!("{KV}{method}")
}

#[tokio::test]
async fn kv_gets_the_typed_request_and_the_authorization_header_as_it_came() {
    let up = up().await;
    let auth = ("Authorization", "Bearer not-checked-here");
    let r = http(
        &up,
        "POST",
        &kv_path("Get"),
        &[JSON, auth],
        br#"{"store":"dev","path":"a/b","version":"2"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["data"], "eyJhIjoiYiJ9");
    let seen = up.fake.calls.lock().unwrap().kv.clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].0.contains("a/b"), "{}", seen[0].0);
    assert_eq!(seen[0].1.as_deref(), Some("Bearer not-checked-here"));
    // Without a header the call still goes to kv, which refuses it and records the refusal.
    let r = http(
        &up,
        "POST",
        &kv_path("List"),
        &[JSON],
        br#"{"store":"dev"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(up.fake.calls.lock().unwrap().kv[1].1, None);
    for method in [
        "Delete",
        "Undelete",
        "Destroy",
        "GetMetadata",
        "PutMetadata",
        "Rewrap",
    ] {
        let r = http(
            &up,
            "POST",
            &kv_path(method),
            &[JSON],
            br#"{"store":"dev"}"#,
        )
        .await;
        assert_eq!(r.status, 200, "{method}: {}", r.text());
    }
    let emitted = up.fake.emitted.lock().unwrap().clone();
    assert!(
        emitted
            .iter()
            .any(|e| e["metadata"]["event_code"] == "entry.kv")
    );
    let all = serde_json::to_string(&emitted).unwrap();
    assert!(!all.contains("not-checked-here"), "{all}");
}

#[tokio::test]
async fn the_idempotency_key_of_a_put_becomes_its_request_id() {
    let up = up().await;
    let key = ("Idempotency-Key", "0123456789abcdef");
    let body = br#"{"store":"dev","path":"a","data":"e30="}"#;
    let r = http(&up, "POST", &kv_path("Put"), &[JSON, key], body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(
        up.fake.calls.lock().unwrap().kv[0]
            .0
            .contains("0123456789abcdef")
    );
    let other = br#"{"store":"dev","path":"a","data":"e30=","request_id":"another-id-here-000"}"#;
    let r = http(&up, "POST", &kv_path("Put"), &[JSON, key], other).await;
    assert_eq!(r.status, 400);
    assert_eq!(up.fake.calls.lock().unwrap().kv.len(), 1);
}

#[tokio::test]
async fn kv_refuses_at_the_edge_what_the_contract_does_not_have() {
    let up = up().await;
    let get = kv_path("Get");
    let query = format!("{get}?x=1");
    let export = kv_path("Export");
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a [u8], u16);
    let cases: [Case; 8] = [
        ("GET", &get, &[], b"", 405),
        ("POST", &get, &[FORM], b"store=dev", 415),
        ("POST", &get, &[JSON], br#"{"token":"x"}"#, 400),
        ("POST", &get, &[JSON], br#"{"store":"a","store":"b"}"#, 400),
        ("POST", &get, &[JSON], b"{", 400),
        ("POST", &query, &[JSON], b"{}", 400),
        ("POST", &export, &[JSON], b"{}", 404),
        (
            "POST",
            &get,
            &[
                JSON,
                ("Authorization", "Bearer a"),
                ("Authorization", "Bearer b"),
            ],
            b"{}",
            400,
        ),
    ];
    for (m, path, h, body, want) in cases {
        let r = http(&up, m, path, h, body).await;
        assert_eq!(r.status, want, "{m} {path}: {}", r.text());
    }
    assert!(up.fake.calls.lock().unwrap().kv.is_empty());
    // A Put takes the largest value; every other call is small.
    let big = vec![b' '; 20_000];
    assert_eq!(http(&up, "POST", &get, &[JSON], &big).await.status, 413);
    let data = "A".repeat((256 * 1024_usize).div_ceil(3) * 4);
    let put = format!(r#"{{"store":"dev","path":"a","data":"{data}","request_id":"r"}}"#);
    let r = http(&up, "POST", &kv_path("Put"), &[JSON], put.as_bytes()).await;
    assert_eq!(r.status, 200, "{}", r.text());
}

#[tokio::test]
async fn an_error_from_kv_shows_the_code_and_nothing_of_its_reason() {
    let up = up().await;
    for (code, status, word) in [
        (ErrorCode::FailedPrecondition, 400, "failed_precondition"),
        (ErrorCode::InvalidArgument, 400, "invalid_argument"),
        (ErrorCode::Unavailable, 503, "unavailable"),
        (ErrorCode::Aborted, 409, "aborted"),
    ] {
        *up.fake.error.lock().unwrap() = Some((code, "cas"));
        let r = http(&up, "POST", &kv_path("Get"), &[JSON], br#"{"store":"dev"}"#).await;
        assert_eq!(r.status, status);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["code"], word, "{}", r.text());
        assert!(
            !r.text().contains("cas") && !r.text().contains("secret"),
            "{}",
            r.text()
        );
    }
}

/// entry reads the JSON of the KV service itself: its refusal holds no value of the request.
#[tokio::test]
async fn an_unreadable_json_request_of_kv_is_not_echoed() {
    let up = up().await;
    for body in [
        br#""made-up-secret!""#.as_slice(),
        br#"{"store":"dev","path":"a","data":"made-up-secret!"}"#,
        br#"{"store":"dev","version":"made-up-secret!"}"#,
        br#"{"made-up-secret!":1}"#,
        br#"{"store":made-up-secret!}"#,
    ] {
        let r = http(&up, "POST", &kv_path("Put"), &[JSON], body).await;
        assert_eq!(r.status, 400, "{}", r.text());
        assert!(!r.text().contains("made-up"), "{}", r.text());
    }
    assert!(up.fake.calls.lock().unwrap().kv.is_empty());
}

#[tokio::test]
async fn the_audit_front_has_no_route_to_kv() {
    let up = audit_front().await;
    let r = http(&up, "POST", &kv_path("Get"), &[JSON], br#"{"store":"dev"}"#).await;
    assert_eq!(r.status, 404);
    assert!(up.fake.calls.lock().unwrap().kv.is_empty());
}

async fn kv_from(up: &Up, addr: &str, method: &str) -> Resp {
    let h = [JSON, (XFF, addr)];
    http(up, "POST", &kv_path(method), &h, br#"{"store":"dev"}"#).await
}

/// verifies: REQ-SEC-051, REQ-SEC-045, REQ-SEC-048
///
/// Every method of the service is one bucket for a source address. A request past it is refused without a call to `kv`,
/// and another address is not refused for it.
#[tokio::test]
async fn a_flood_on_kv_from_one_address_is_refused_after_its_limit() {
    let up = up_with(|b| {
        b.kv_address = lim(3, 3600);
        b.token_address = lim(1, 3600);
    })
    .await;
    let mut got = Vec::new();
    for method in ["Get", "List", "GetMetadata", "Get", "List"] {
        got.push(kv_from(&up, A, method).await);
    }
    assert_eq!(statuses(&got), [200, 200, 200, 429, 429]);
    assert_eq!(up.fake.calls.lock().unwrap().kv.len(), 3);
    assert_eq!(got[3].h("retry-after"), Some("5"));
    assert_eq!(got[3].h("content-type"), Some("application/problem+json"));
    let rec = last_record(&up);
    assert_eq!(rec["status_code"], "rate_kv_address");
    assert_eq!(rec["api"]["operation"], "kv");
    assert!(!rec.to_string().contains("203.0.113"), "{rec}");
    assert_eq!(kv_from(&up, B, "Get").await.status, 200);
    assert_eq!(up.fake.calls.lock().unwrap().kv.len(), 4);
    // `/token` has a bucket of its own, and its refusal has the form of an OAuth endpoint.
    assert_eq!(token_from(&up, A, "app-a").await.status, 200);
    let other = token_from(&up, A, "app-a").await;
    assert_eq!(other.status, 429);
    assert_eq!(other.h("content-type"), Some("application/json"));
}

/// verifies: REQ-SEC-051
///
/// With no document an address has 600 calls a minute; a `RateBound` that names a lower limit is applied, as the other
/// tests of the limit do. A path the service does not have, and a method it does not take, are not counted.
#[tokio::test]
async fn only_a_call_of_kv_is_counted() {
    let up = up_with(|b| b.kv_address = lim(1, 3600)).await;
    for _ in 0..3 {
        assert_eq!(kv_from(&up, A, "Export").await.status, 404);
        let r = http(&up, "GET", &kv_path("Get"), &[(XFF, A)], b"").await;
        assert_eq!(r.status, 405);
    }
    assert!(up.fake.windows.lock().unwrap().is_empty());
    assert_eq!(kv_from(&up, A, "Get").await.status, 200);
    assert_eq!(kv_from(&up, A, "Get").await.status, 429);
}

/// verifies: REQ-SEC-051, REQ-SEC-021
///
/// The address is counted before the body is read: a request past the bound that declares a body and sends none of it is
/// answered at once.
#[tokio::test]
async fn a_refused_kv_call_is_answered_before_its_body_is_read() {
    let up = up_with(|b| b.kv_address = lim(1, 3600)).await;
    assert_eq!(kv_from(&up, A, "Get").await.status, 200);
    let mut s = tokio::net::UnixStream::connect(&up.socket).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: sluis.dev.local.test\r\nConnection: close\r\n\
         Content-Type: application/json\r\n{XFF}: {A}\r\nContent-Length: 100\r\n\r\n",
        kv_path("Put")
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut first = [0; 12];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut first))
        .await
        .expect("an answer before the body")
        .unwrap();
    assert_eq!(&first, b"HTTP/1.1 429");
    assert_eq!(up.fake.calls.lock().unwrap().kv.len(), 1);
}

// ---------------------------------------------------------------- SessionsService

fn sessions_path(method: &str) -> String {
    format!("/sluis.sessions.v2alpha1.SessionsService/{method}")
}

/// verifies: REQ-SESS-006
///
/// The call reaches `session` typed, with the `Authorization` header as it came. What the contract does not have is
/// refused at the edge, and the audit front has no route to the service.
#[tokio::test]
async fn the_sessions_service_is_routed_as_kv_is() {
    let up = up().await;
    let auth = ("Authorization", "Bearer not-checked-here");
    let list = br#"{"person":"workforce/x"}"#;
    let r = http(&up, "POST", &sessions_path("List"), &[JSON, auth], list).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["list"], "handle");
    let end = br#"{"person":"workforce/x","session":1,"list":"handle"}"#;
    let r = http(&up, "POST", &sessions_path("End"), &[JSON], end).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let seen = up.fake.calls.lock().unwrap().sessions.clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].0.contains("workforce/x"), "{}", seen[0].0);
    assert_eq!(seen[0].1.as_deref(), Some("Bearer not-checked-here"));
    assert_eq!(seen[1].1, None);
    let emitted = up.fake.emitted.lock().unwrap().clone();
    assert!(
        emitted
            .iter()
            .any(|e| e["metadata"]["event_code"] == "entry.sessions_api")
    );
    let all = serde_json::to_string(&emitted).unwrap();
    assert!(!all.contains("not-checked-here"), "{all}");
    assert!(!all.contains("workforce/x"), "{all}");

    let path = sessions_path("End");
    let query = format!("{path}?x=1");
    let export = sessions_path("Export");
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a [u8], u16);
    let big = vec![b' '; 20_000];
    let cases: [Case; 8] = [
        ("GET", &path, &[], b"", 405),
        ("POST", &path, &[FORM], b"person=a", 415),
        ("POST", &path, &[JSON], br#"{"subject":"a"}"#, 400),
        (
            "POST",
            &path,
            &[JSON],
            br#"{"person":"a","person":"b"}"#,
            400,
        ),
        ("POST", &query, &[JSON], b"{}", 400),
        ("POST", &export, &[JSON], b"{}", 404),
        ("POST", &path, &[JSON], &big, 413),
        (
            "POST",
            &path,
            &[
                JSON,
                ("Authorization", "Bearer a"),
                ("Authorization", "Bearer b"),
            ],
            b"{}",
            400,
        ),
    ];
    for (m, path, h, body, want) in cases {
        let r = http(&up, m, path, h, body).await;
        assert_eq!(r.status, want, "{m} {path}: {}", r.text());
    }
    assert_eq!(up.fake.calls.lock().unwrap().sessions.len(), 2);

    *up.fake.error.lock().unwrap() = Some((ErrorCode::PermissionDenied, "rule"));
    let r = http(&up, "POST", &sessions_path("List"), &[JSON], list).await;
    assert_eq!(r.status, 403);
    assert!(!r.text().contains("rule"), "{}", r.text());

    let audit = audit_front().await;
    let r = http(&audit, "POST", &sessions_path("List"), &[JSON], list).await;
    assert_eq!(r.status, 404);
    assert!(audit.fake.calls.lock().unwrap().sessions.is_empty());
}

/// verifies: REQ-SESS-068
///
/// Which programs were told is asked the same way, and the answer of `session` goes back as it is.
#[tokio::test]
async fn the_list_of_told_programs_is_a_call_of_the_sessions_service() {
    let up = up().await;
    let auth = ("Authorization", "Bearer not-checked-here");
    let path = sessions_path("ListLogouts");
    let body = br#"{"person":"workforce/x"}"#;
    let r = http(&up, "POST", &path, &[JSON, auth], body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["more"], true, "{v}");
    let first = &v["logouts"][0];
    assert_eq!(first["client"], "app-a", "{v}");
    assert_eq!(first["state"], "not_reached", "{v}");
    assert_eq!(first["attempts"], 3, "{v}");
    let seen = up.fake.calls.lock().unwrap().sessions.clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1.as_deref(), Some("Bearer not-checked-here"));
    let r = http(&up, "POST", &path, &[JSON], br#"{"sid":"a"}"#).await;
    assert_eq!(r.status, 400);
}

/// The calls of the persons service reach `session` typed, its answer goes back as it is, the reason of a hold is in no
/// record of the edge, and both services share one bucket for a source address.
#[tokio::test]
async fn the_persons_service_is_routed_and_shares_the_limit_of_the_sessions_service() {
    let up = up_with(|b| b.sessions_address = lim(6, 3600)).await;
    let path = |m: &str| format!("/sluis.persons.v2alpha1.PersonsService/{m}");
    let auth = ("Authorization", "Bearer not-checked-here");
    let h = [JSON, auth, (XFF, A)];
    let hold = br#"{"person":"workforce/x","reason":"seen on a train"}"#;
    let r = http(&up, "POST", &path("Hold"), &h, hold).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["recordMissing"], true, "{v}");
    let release = br#"{"person":"workforce/x"}"#;
    let r = http(&up, "POST", &path("Release"), &h, release).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = http(&up, "POST", &path("ListHolds"), &h, b"{}").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = http(&up, "POST", &path("ListPasskeys"), &h, release).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let remove = br#"{"person":"workforce/x","passkey":"abcdefgh"}"#;
    let r = http(&up, "POST", &path("RemovePasskey"), &h, remove).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["incomplete"], true, "{v}");
    assert_eq!(v["left"], 2, "{v}");
    let seen = up.fake.calls.lock().unwrap().sessions.clone();
    assert_eq!(seen.len(), 5);
    assert!(seen[4].0.contains("abcdefgh"), "{}", seen[4].0);
    assert!(seen[0].0.contains("seen on a train"), "{}", seen[0].0);
    assert_eq!(seen[0].1.as_deref(), Some("Bearer not-checked-here"));
    let emitted = up.fake.emitted.lock().unwrap().clone();
    assert!(
        emitted
            .iter()
            .any(|e| e["metadata"]["event_code"] == "entry.persons_api")
    );
    let all = serde_json::to_string(&emitted).unwrap();
    assert!(!all.contains("train"), "{all}");
    assert!(!all.contains("workforce/x"), "{all}");

    let r = http(&up, "POST", &path("Hold"), &h, br#"{"subject":"a"}"#).await;
    assert_eq!(r.status, 400);
    // The sixth call was the last of the bucket, whichever service it names.
    let r = http(&up, "POST", &sessions_path("List"), &h, b"{}").await;
    assert_eq!(r.status, 429);
}

/// verifies: REQ-SEC-051, REQ-SEC-045, REQ-SEC-021
///
/// The service has a bucket of its own for a source address, counted before the body is read.
#[tokio::test]
async fn a_flood_on_the_sessions_service_from_one_address_is_refused_after_its_limit() {
    let up = up_with(|b| {
        b.sessions_address = lim(2, 3600);
        b.kv_address = lim(1, 3600);
    })
    .await;
    let h = [JSON, (XFF, A)];
    let mut got = Vec::new();
    for method in ["List", "End"] {
        got.push(http(&up, "POST", &sessions_path(method), &h, b"{}").await);
    }
    assert_eq!(statuses(&got), [200, 200]);
    let mut s = tokio::net::UnixStream::connect(&up.socket).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: sluis.dev.local.test\r\nConnection: close\r\n\
         Content-Type: application/json\r\n{XFF}: {A}\r\nContent-Length: 100\r\n\r\n",
        sessions_path("End")
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut first = [0; 12];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut first))
        .await
        .expect("an answer before the body")
        .unwrap();
    assert_eq!(&first, b"HTTP/1.1 429");
    assert_eq!(up.fake.calls.lock().unwrap().sessions.len(), 2);
    let rec = last_record(&up);
    assert_eq!(rec["status_code"], "rate_sessions_address");
    assert_eq!(rec["api"]["operation"], "sessions_api");
    // The bucket of `kv` is another one.
    assert_eq!(kv_from(&up, A, "Get").await.status, 200);
}

// ---------------------------------------------------------------- the console front

async fn console_front() -> Up {
    up_front(me_as("harness-forwarder", 0), Front::Console).await
}

const VERSION: (&str, &str) = ("Sluis-Console-Api", "1");
const ORIGIN: (&str, &str) = ("Origin", "https://console.dev.local.test");
const SAME: (&str, &str) = ("Sec-Fetch-Site", "same-origin");
const LIST_PEOPLE: &str = "/api/sluis.console.v2alpha1.PeopleService/ListPeople";
const PREPARE_END: &str = "/api/sluis.console.v2alpha1.PeopleService/PrepareEnd";

fn console_calls(up: &Up) -> Vec<(&'static str, String, http::HeaderMap)> {
    up.fake.calls.lock().unwrap().console.clone()
}

/// The member `reason` of a refusal, and that nothing else of the inside is in it.
fn page_reason(r: &Resp) -> String {
    assert!(!r.text().contains("secret.field.path"), "{}", r.text());
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(r.h("content-type"), Some("application/problem+json"));
    v["reason"].as_str().unwrap_or("").to_owned()
}

/// The files of the bundle, the page for every other address, and the headers of each.
///
/// verifies: REQ-SEC-004
#[tokio::test]
async fn the_console_front_serves_the_bundle_and_the_page_for_every_other_address() {
    let up = console_front().await;
    let csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; \
               connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    let page = "text/html; charset=utf-8";
    let cases = [
        ("/", page, HTML, "no-store"),
        ("/index.html", page, HTML, "no-store"),
        ("/callback?code=a&state=b&iss=c", page, HTML, "no-store"),
        ("/people/workforce%2Fx", page, HTML, "no-store"),
        (
            SCRIPT,
            "text/javascript; charset=utf-8",
            "console.log(1)",
            "public, max-age=31536000, immutable",
        ),
        (
            "/third-party-licences.txt",
            "text/plain; charset=utf-8",
            "MIT",
            "no-store",
        ),
        // Nothing of these is a name of the table, so each is the page and never a file or a list of files.
        ("/assets", page, HTML, "no-store"),
        (
            "/people/../third-party-licences.txt",
            page,
            HTML,
            "no-store",
        ),
        ("/../../../../etc/passwd", page, HTML, "no-store"),
        ("/%2e%2e/%2e%2e/etc/passwd", page, HTML, "no-store"),
        ("//etc/passwd", page, HTML, "no-store"),
    ];
    for (path, content_type, body, cache) in cases {
        let r = http(&up, "GET", path, &[], b"").await;
        assert_eq!((r.status, r.text().as_str()), (200, body), "{path}");
        assert_eq!(r.all("content-type"), [content_type], "{path}");
        assert_eq!(r.all("cache-control"), [cache], "{path}");
        assert_eq!(r.all("content-security-policy"), [csp], "{path}");
        assert_eq!(r.all("x-content-type-options"), ["nosniff"], "{path}");
        assert_eq!(r.all("referrer-policy"), ["no-referrer"], "{path}");
        assert!(
            r.h("strict-transport-security")
                .is_some_and(|v| v.contains("includeSubDomains")),
            "{path}"
        );
        assert_eq!(r.h("set-cookie"), None, "{path}");
    }
    let head = http(&up, "HEAD", "/", &[], b"").await;
    assert_eq!((head.status, head.body.len()), (200, 0));
    // The files are the same for everybody, so an answered one makes no record and no call.
    assert!(up.fake.emitted.lock().unwrap().is_empty());
    assert!(console_calls(&up).is_empty());

    // Below the assets there is a file or nothing: a page of an older bundle hears that its script is gone.
    for path in [
        "/assets/app-fedcba9876543210.js",
        "/assets/",
        "/assets/../third-party-licences.txt",
    ] {
        let r = http(&up, "GET", path, &[], b"").await;
        assert_eq!(r.status, 404, "{path}");
        assert_eq!(r.h("content-type"), Some("application/problem+json"));
        assert_eq!(r.h("cache-control"), Some("no-store"), "{path}");
        assert_eq!(last_record(&up)["status_code"], "file");
    }
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let r = http(&up, method, "/", &[], b"").await;
        assert_eq!(r.status, 405, "{method}");
        assert_eq!(r.h("allow"), Some("GET, HEAD"));
        assert_eq!(r.h("content-security-policy"), Some(csp));
    }
    // A page is asked for without a body.
    let r = http(&up, "GET", "/", &[], b"x").await;
    assert_eq!(r.status, 400);
    let rec = last_record(&up);
    assert_eq!(rec["metadata"]["event_code"], "entry.console_page");
    assert_eq!(http(&up, "GET", "/healthz", &[], b"").await.status, 200);
}

/// Every method of the two services reaches `console` under its own name, with the cookies of the console and the headers it decides with,
/// and with nothing else of the browser. Its cookies come back.
#[tokio::test]
async fn the_api_of_the_console_is_handed_on_with_its_own_cookies_only() {
    let up = console_front().await;
    let proto = include_str!("../../../proto/sluis/console/v2alpha1/console.proto");
    let mut service = "";
    let mut want = Vec::new();
    for l in proto.lines() {
        if let Some(s) = l.strip_prefix("service ") {
            service = s.trim_end_matches(" {");
        }
        if let Some(m) = l.trim().strip_prefix("rpc ") {
            let m = m.split('(').next().unwrap();
            want.push(m.to_owned());
            let path = format!("/api/sluis.console.v2alpha1.{service}/{m}");
            let h = [
                JSON,
                VERSION,
                ORIGIN,
                SAME,
                (
                    "Cookie",
                    "other=1; __Host-sluis_console=c.d; __Host-sluis=no",
                ),
                ("Cookie", "__Host-sluis_console_signin=s.v"),
                ("Authorization", "Bearer not-for-the-console"),
                ("X-Other", "1"),
            ];
            let r = http(&up, "POST", &path, &h, b"{}").await;
            assert_eq!(r.status, 200, "{path}: {}", r.text());
            assert_eq!(r.all("content-type"), ["application/json"]);
            assert_eq!(r.all("cache-control"), ["no-store"]);
            assert_eq!(
                r.all("set-cookie"),
                [
                    "__Host-sluis_console=a.b; Path=/",
                    "__Host-sluis_console_signin=; Path=/"
                ]
            );
            assert_eq!(r.h("x-inside"), None);
        }
    }
    assert_eq!(want.len(), 16);
    let calls = console_calls(&up);
    assert_eq!(calls.iter().map(|c| c.0).collect::<Vec<_>>(), want);
    for (method, _, h) in &calls {
        assert_eq!(
            h["cookie"], "__Host-sluis_console=c.d; __Host-sluis_console_signin=s.v",
            "{method}"
        );
        assert_eq!(h["origin"], ORIGIN.1, "{method}");
        assert_eq!(h["sec-fetch-site"], "same-origin", "{method}");
        assert_eq!(h["sluis-console-api"], "1", "{method}");
        assert!(
            !h.contains_key("authorization") && !h.contains_key("x-other"),
            "{method}"
        );
    }
    // The records name the route. The cookies, and who was asked about, are in none.
    let body = br#"{"person":"workforce/x","signIn":2,"list":"a.b"}"#;
    let r = http(
        &up,
        "POST",
        PREPARE_END,
        &[JSON, VERSION, ORIGIN, SAME],
        body,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(console_calls(&up)[16].1.contains("workforce/x"));
    let emitted = up.fake.emitted.lock().unwrap().clone();
    assert_eq!(emitted.len(), 17);
    assert!(
        emitted
            .iter()
            .all(|e| e["metadata"]["event_code"] == "entry.console_api")
    );
    let all = serde_json::to_string(&emitted).unwrap();
    for word in ["workforce/x", "c.d", "s.v", "not-for-the-console"] {
        assert!(!all.contains(word), "{word}: {all}");
    }
}

/// What a form, a link, an image or a page of another host can send reaches nothing.
///
/// verifies: REQ-SEC-040, REQ-SEC-015
#[tokio::test]
async fn the_console_front_refuses_what_is_no_call_of_its_pages() {
    let up = console_front().await;
    let good: [(&str, &str); 4] = [JSON, VERSION, ORIGIN, SAME];
    let query = format!("{LIST_PEOPLE}?x=1");
    let big = vec![b' '; 70_000];
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a [(&'a str, &'a str)],
        &'a [u8],
        u16,
        &'a str,
    );
    let cases: [Case; 17] = [
        ("GET", LIST_PEOPLE, &good, b"", 405, "REASON_FAILED"),
        ("HEAD", LIST_PEOPLE, &good, b"", 405, ""),
        ("PUT", LIST_PEOPLE, &good, b"{}", 405, "REASON_FAILED"),
        ("OPTIONS", LIST_PEOPLE, &good, b"", 405, "REASON_FAILED"),
        (
            "POST",
            LIST_PEOPLE,
            &[FORM, VERSION, ORIGIN, SAME],
            b"a=b",
            415,
            "REASON_FAILED",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &[("Content-Type", "text/plain"), VERSION, ORIGIN, SAME],
            b"{}",
            415,
            "REASON_FAILED",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &[VERSION, ORIGIN, SAME],
            b"{}",
            415,
            "REASON_FAILED",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &[JSON, ORIGIN, SAME],
            b"{}",
            400,
            "REASON_REFRESH",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &[JSON, ("Sluis-Console-Api", "2"), ORIGIN, SAME],
            b"{}",
            400,
            "REASON_REFRESH",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &[JSON, VERSION, ORIGIN, ("Sec-Fetch-Site", "same-site")],
            b"{}",
            403,
            "REASON_NOT_ALLOWED",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &[JSON, VERSION, ORIGIN, ("Sec-Fetch-Site", "none")],
            b"{}",
            403,
            "REASON_NOT_ALLOWED",
        ),
        (
            "POST",
            LIST_PEOPLE,
            &good,
            br#"{"person":"a"}"#,
            400,
            "REASON_INVALID",
        ),
        ("POST", LIST_PEOPLE, &good, b"", 400, "REASON_INVALID"),
        ("POST", LIST_PEOPLE, &good, &big, 413, "REASON_FAILED"),
        ("POST", &query, &good, b"{}", 400, "REASON_INVALID"),
        (
            "POST",
            "/api/sluis.persons.v2alpha1.PersonsService/Hold",
            &good,
            b"{}",
            404,
            "REASON_FAILED",
        ),
        ("GET", "/api", &[], b"", 404, "REASON_FAILED"),
    ];
    for (i, (m, path, h, body, status, reason)) in cases.into_iter().enumerate() {
        let r = http(&up, m, path, h, body).await;
        assert_eq!(r.status, status, "{i} {m} {path}: {}", r.text());
        assert_eq!(r.h("cache-control"), Some("no-store"), "{i}");
        if m != "HEAD" {
            assert_eq!(page_reason(&r), reason, "{i} {m} {path}");
        }
    }
    assert!(console_calls(&up).is_empty());
}

/// The reason of a refusal of `console` passes on this front when it is a word of the contract. Any other word stays inside, and no other
/// front ever answers with one.
#[tokio::test]
async fn a_reason_passes_on_the_console_front_only_and_only_from_the_contract() {
    let up = console_front().await;
    let good = [JSON, VERSION, ORIGIN, SAME];
    let cases = [
        (
            ErrorCode::Unauthenticated,
            "REASON_SIGNED_OUT",
            401,
            "REASON_SIGNED_OUT",
        ),
        (
            ErrorCode::PermissionDenied,
            "REASON_SIGN_IN_AGAIN",
            403,
            "REASON_SIGN_IN_AGAIN",
        ),
        (ErrorCode::NotFound, "REASON_GONE", 404, "REASON_GONE"),
        (
            ErrorCode::ResourceExhausted,
            "REASON_BUSY",
            429,
            "REASON_BUSY",
        ),
        (
            ErrorCode::PermissionDenied,
            "call_graph",
            403,
            "REASON_FAILED",
        ),
        (
            ErrorCode::PermissionDenied,
            "REASON_UNSPECIFIED",
            403,
            "REASON_FAILED",
        ),
        (ErrorCode::Unavailable, "engine", 503, "REASON_UNAVAILABLE"),
    ];
    for (code, word, status, want) in cases {
        *up.fake.error.lock().unwrap() = Some((code, word));
        let r = http(&up, "POST", LIST_PEOPLE, &good, b"{}").await;
        assert_eq!(r.status, status, "{word}");
        assert_eq!(page_reason(&r), want, "{word}");
        assert!(want == word || !r.text().contains(word), "{}", r.text());
        assert_eq!(r.h("retry-after"), (status == 429).then_some("5"), "{word}");
    }
    let other = up_as(me_as("harness-forwarder", 0)).await;
    *other.fake.error.lock().unwrap() = Some((ErrorCode::NotFound, "REASON_GONE"));
    let r = http(
        &other,
        "POST",
        &sessions_path("List"),
        &[JSON],
        br#"{"person":"a"}"#,
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(!r.text().contains("REASON"), "{}", r.text());
}

/// One bucket for an address over every method, counted before the body is read. The pages stay there, and `console` hears of no refused
/// call.
///
/// verifies: REQ-SEC-051
#[tokio::test]
async fn a_flood_on_the_api_of_the_console_from_one_address_is_refused_after_its_limit() {
    let up = console_front().await;
    let bound = RateBound {
        console_address: lim(2, 3600),
        ..RateBound::default()
    };
    *up.fake.rate_bound.lock().unwrap() = Some(bound);
    let from = |a: &'static str| [JSON, VERSION, ORIGIN, SAME, (XFF, a)];
    let who = "/api/sluis.console.v2alpha1.OperatorService/WhoAmI";
    assert_eq!(
        http(&up, "POST", LIST_PEOPLE, &from(A), b"{}").await.status,
        200
    );
    assert_eq!(http(&up, "POST", who, &from(A), b"{}").await.status, 200);
    // The body is not JSON, and that is not looked at any more.
    let r = http(&up, "POST", who, &from(A), b"{{").await;
    assert_eq!((r.status, r.h("retry-after")), (429, Some("5")));
    assert_eq!(page_reason(&r), "REASON_BUSY");
    assert_eq!(last_record(&up)["status_code"], "rate_console_address");
    assert_eq!(http(&up, "GET", "/", &from(A)[4..], b"").await.status, 200);
    assert_eq!(
        http(&up, "POST", LIST_PEOPLE, &from(B), b"{}").await.status,
        200
    );
    assert_eq!(console_calls(&up).len(), 3);
}

/// A stranger behind the address of an operator empties the bucket of the address. The operator goes on working, because `session` has
/// accepted their sign-in, and a cookie that nobody accepted opens nothing.
///
/// verifies: REQ-SEC-054
#[tokio::test]
async fn a_stranger_at_the_same_address_does_not_lock_an_operator_out() {
    let up = console_front().await;
    let who = "/api/sluis.console.v2alpha1.OperatorService/WhoAmI";
    let finish = "/api/sluis.console.v2alpha1.OperatorService/FinishSignIn";
    *up.fake.rate_bound.lock().unwrap() = Some(RateBound {
        console_address: lim(3, 3600),
        ..RateBound::default()
    });
    let call = async |path: &str, cookie: Option<&str>| {
        let cookie = cookie.map(|c| format!("__Host-sluis_console={c}"));
        let mut h = vec![JSON, VERSION, ORIGIN, SAME, (XFF, A)];
        if let Some(c) = &cookie {
            h.push(("Cookie", c));
        }
        http(&up, "POST", path, &h, b"{}").await.status
    };
    // The operator, and a new sign-in, whose cookie the fake sets: `a.b`.
    assert_eq!(call(who, Some("op.1")).await, 200);
    assert_eq!(call(finish, None).await, 200);
    // The stranger, until the address has nothing left.
    *up.fake.error.lock().unwrap() = Some((ErrorCode::Unauthenticated, "REASON_SIGNED_OUT"));
    assert_eq!(call(who, Some("str.1")).await, 401);
    assert_eq!(call(who, Some("str.1")).await, 429);
    assert_eq!(call(who, None).await, 429);
    *up.fake.error.lock().unwrap() = None;
    assert_eq!(call(who, Some("str.2")).await, 429);

    // Each sign-in has the same limit for itself, over every method.
    for cookie in ["op.1", "a.b"] {
        for path in [LIST_PEOPLE, who, LIST_PEOPLE] {
            assert_eq!(call(path, Some(cookie)).await, 200, "{cookie}");
        }
        assert_eq!(call(who, Some(cookie)).await, 429, "{cookie}");
        assert_eq!(last_record(&up)["status_code"], "rate_console_sign_in");
    }
    assert_eq!(up.fake.calls.lock().unwrap().console.len(), 9);
    // No bucket of the store names a sign-in, and no record holds a cookie.
    let all = serde_json::to_string(&*up.fake.emitted.lock().unwrap()).unwrap();
    for word in ["op.1", "a.b", "str.1"] {
        assert!(!all.contains(word), "{word}");
    }
}

/// After a sign-out, and after a refusal that says "signed out", the cookie counts by the address, as any other.
///
/// verifies: REQ-SEC-054
#[tokio::test]
async fn a_sign_in_that_has_ended_counts_by_the_address_again() {
    let up = console_front().await;
    let who = "/api/sluis.console.v2alpha1.OperatorService/WhoAmI";
    let out = "/api/sluis.console.v2alpha1.OperatorService/SignOut";
    *up.fake.rate_bound.lock().unwrap() = Some(RateBound {
        console_address: lim(3, 3600),
        ..RateBound::default()
    });
    let call = async |path: &str| {
        let h = [
            JSON,
            VERSION,
            ORIGIN,
            SAME,
            (XFF, A),
            ("Cookie", "__Host-sluis_console=op.1"),
        ];
        http(&up, "POST", path, &h, b"{}").await.status
    };
    assert_eq!(call(who).await, 200, "by the address");
    assert_eq!(call(out).await, 200, "by the sign-in");
    assert_eq!(call(who).await, 200, "by the address, and known again");
    *up.fake.error.lock().unwrap() = Some((ErrorCode::Unauthenticated, "REASON_SIGNED_OUT"));
    assert_eq!(call(who).await, 401, "by the sign-in, which has ended");
    assert_eq!(call(who).await, 401, "by the address, the last one");
    assert_eq!(call(who).await, 429);
    assert_eq!(last_record(&up)["status_code"], "rate_console_address");
}

/// What the console front refuses before a limit admits it has a few records and then one with a number, so that nobody can fill the audit
/// log for nothing. The calls that a limit has admitted keep a record each.
///
/// verifies: REQ-SEC-055
#[tokio::test]
async fn many_refusals_before_the_count_make_one_record() {
    let table = || me_as("harness-forwarder", 0);
    let mut up = up_window(table(), Front::Console, LONG).await;
    let records = |up: &Up| up.fake.emitted.lock().unwrap().clone();
    let from = (XFF, A);
    for _ in 0..30 {
        let r = http(&up, "POST", LIST_PEOPLE, &[JSON, from], b"{}").await;
        assert_eq!(
            (r.status, page_reason(&r).as_str()),
            (400, "REASON_REFRESH")
        );
    }
    assert_eq!(records(&up).len(), 10);
    // Each kind has its own few: the cross-site call, the unknown method, the wrong one, and those of the pages.
    let cross = [
        JSON,
        VERSION,
        ORIGIN,
        ("Sec-Fetch-Site", "cross-site"),
        from,
    ];
    for _ in 0..12 {
        http(&up, "POST", LIST_PEOPLE, &cross, b"{}").await;
        http(&up, "POST", "/api/x", &[from], b"{}").await;
        http(&up, "DELETE", LIST_PEOPLE, &[from], b"").await;
        http(&up, "PUT", LIST_PEOPLE, &[from], b"").await;
        http(&up, "POST", "/", &[from], b"").await;
        http(&up, "GET", "/assets/x", &[from], b"").await;
        http(&up, "POST", "/healthz", &[from], b"").await;
    }
    // DELETE and PUT are one kind, so these are six.
    assert_eq!(records(&up).len(), 10 + 6 * 10);
    // An operator's calls are neither limited nor left out of the log.
    for _ in 0..12 {
        let r = http(
            &up,
            "POST",
            LIST_PEOPLE,
            &[JSON, VERSION, ORIGIN, SAME, from],
            b"{}",
        )
        .await;
        assert_eq!(r.status, 200);
    }
    let before = records(&up);
    assert_eq!(before.len(), 70 + 12);
    assert!(
        before
            .iter()
            .all(|r| r["unmapped"]["sluis"]["suppressed"].is_null())
    );

    // The stop ends the window: what was counted has its record.
    drop(up._stop.pop());
    let after = until(&up, 82 + 7).await;
    let mut sums: Vec<_> = after[82..]
        .iter()
        .map(|r| {
            let own = &r["unmapped"]["sluis"];
            assert_eq!(own["window_s"], 3600);
            assert_eq!(r["status_id"], 2, "a failure");
            (
                own["route"].as_str().unwrap().to_owned(),
                r["status_code"].as_str().unwrap().to_owned(),
                own["suppressed"].as_u64().unwrap(),
            )
        })
        .collect();
    sums.sort();
    let want = [
        ("console_api", "console_version", 20),
        ("console_api", "cross_site", 2),
        ("console_api", "method", 14),
        ("console_api", "route", 2),
        ("console_page", "file", 2),
        ("console_page", "method", 2),
        ("health", "method", 2),
    ];
    assert_eq!(sums, want.map(|(a, b, n)| (a.to_owned(), b.to_owned(), n)));
}

/// Waits for `n` records.
async fn until(up: &Up, n: usize) -> Vec<Value> {
    for _ in 0..500 {
        let recs = up.fake.emitted.lock().unwrap().clone();
        if recs.len() >= n {
            return recs;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "{} records and not {n}",
        up.fake.emitted.lock().unwrap().len()
    );
}

/// The window ends by itself too, and the identity front has a record for each refusal as before.
///
/// verifies: REQ-SEC-055
#[tokio::test]
async fn the_window_of_the_refusals_ends_by_the_clock_and_is_the_console_fronts_alone() {
    let window = Duration::from_secs(1);
    let up = up_window(me_as("harness-forwarder", 0), Front::Console, window).await;
    // Many at once, so that some window has more than its few.
    for _ in 0..200 {
        http(&up, "GET", "/api", &[], b"").await;
    }
    let mut seen = 0;
    for _ in 0..500 {
        let recs = up.fake.emitted.lock().unwrap().clone();
        seen = recs
            .iter()
            .map(|r| r["unmapped"]["sluis"]["suppressed"].as_u64().unwrap_or(1))
            .sum();
        if seen == 200 {
            assert!(recs.len() < 200, "{} records", recs.len());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(seen, 200, "every refusal is in a record");

    let up = up_window(me_as("harness-forwarder", 0), Front::Identity, window).await;
    for _ in 0..30 {
        assert_eq!(http(&up, "GET", "/nowhere", &[], b"").await.status, 404);
    }
    assert_eq!(up.fake.emitted.lock().unwrap().len(), 30);
}

/// A cookie that no sluis set, or two of one name, do not stop the way to a new sign-in: `console` hears that there is one and takes it
/// away.
#[tokio::test]
async fn a_bad_cookie_reaches_the_console_as_an_empty_one() {
    let up = console_front().await;
    let start = "/api/sluis.console.v2alpha1.OperatorService/StartSignIn";
    let empty = "__Host-sluis_console=";
    let long = format!("{empty}{}", "a".repeat(4097));
    let two = format!("{empty}a.b; {empty}a.c");
    for (cookie, want) in [(&long, empty), (&two, two.as_str())] {
        let h = [JSON, VERSION, ORIGIN, SAME, ("Cookie", cookie.as_str())];
        assert_eq!(http(&up, "POST", start, &h, b"{}").await.status, 200);
        assert_eq!(console_calls(&up).last().unwrap().2["cookie"], want);
    }
}

/// The identity front and the audit front know nothing of the console, and the console front nothing of them.
#[tokio::test]
async fn no_other_front_has_the_console_and_the_console_has_no_other_route() {
    let good = [JSON, VERSION, ORIGIN, SAME];
    for front in [Front::Identity, Front::Audit] {
        let up = up_front(me_as("harness-forwarder", 0), front).await;
        for path in ["/", "/index.html", SCRIPT, "/people"] {
            assert_eq!(http(&up, "GET", path, &[], b"").await.status, 404, "{path}");
        }
        assert_eq!(
            http(&up, "POST", LIST_PEOPLE, &good, b"{}").await.status,
            404
        );
        assert!(console_calls(&up).is_empty());
    }
    let up = console_front().await;
    for path in ["/token", "/revoke", SEARCH, &sessions_path("List")] {
        let r = http(&up, "POST", path, &good, b"{}").await;
        assert_eq!(r.status, 405, "{path}");
    }
    for path in ["/authorize", "/.well-known/openid-configuration", "/jwks"] {
        assert_eq!(
            http(&up, "GET", path, &[], b"").await.text(),
            HTML,
            "{path}"
        );
    }
}

/// A console front without a bundle does not start, and no other front takes one.
#[tokio::test]
async fn a_front_starts_only_with_the_bundle_that_is_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let s = |n: &str| d.join(n);
    let sockets = Sockets {
        session: s("a"),
        exchange: s("b"),
        store: s("c"),
        audit: s("d"),
        reader: s("e"),
        key: s("f"),
        kv: s("g"),
        console: s("h"),
    };
    bundle(&s("bundle"));
    let cases = [
        (Front::Console, None),
        (Front::Console, Some(s("nothing"))),
        (Front::Identity, Some(s("bundle"))),
        (Front::Audit, Some(s("bundle"))),
    ];
    for (front, at) in cases {
        let socket = s("entry.sock");
        let mut cfg = config(&socket, &sockets, 0o600);
        cfg.front = front;
        cfg.bundle = at;
        let done = entry::serve_with(
            cfg,
            std::future::pending(),
            0,
            me_as("harness-forwarder", 0),
            LONG,
        );
        let got = tokio::time::timeout(Duration::from_secs(5), done).await;
        assert!(got.expect("it does not start").is_err(), "{front:?}");
        assert!(!socket.exists(), "{front:?}");
    }
}

// ---------------------------------------------------------------- the outside socket (ADR 0061)

const CF: &str = "CF-Connecting-IP";

/// One request for each row of the route table: the name its audit record has, the front that serves it, a request that
/// reaches it, and whether the outside socket serves it. The names are held against the audit catalogue, which `entry`'s own
/// tests hold against the table, so a new row fails a test here until it has its case and its answer about the door.
struct Case {
    route: &'static str,
    front: Front,
    method: &'static str,
    target: &'static str,
    outside: bool,
}

const fn case(
    route: &'static str,
    front: Front,
    method: &'static str,
    target: &'static str,
    outside: bool,
) -> Case {
    Case {
        route,
        front,
        method,
        target,
        outside,
    }
}

const ID: Front = Front::Identity;

#[rustfmt::skip]
const CASES: &[Case] = &[
    case("health", ID, "GET", "/healthz", false),
    case("authorize", ID, "GET", "/authorize?client_id=sluis-cli", true),
    case("callback", ID, "GET", "/callback?code=c&state=s", true),
    case("passkeys_add", ID, "GET", "/passkeys/add", false),
    case("passkeys_register", ID, "POST", "/passkeys/register", false),
    case("passkeys_signin", ID, "POST", "/passkeys/signin", true),
    case("token", ID, "POST", "/token", true),
    case("device", ID, "GET", "/device", true),
    case("device_decision", ID, "POST", "/device/decision", true),
    case("agent_consent", ID, "POST", "/login/agent-consent", true),
    case("signout", ID, "GET", "/signout", true),
    case("sessions", ID, "GET", "/sessions", true),
    case("end_session", ID, "GET", "/end_session", true),
    case("device_authorization", ID, "POST", "/device_authorization", true),
    case("userinfo", ID, "GET", "/userinfo", true),
    case("revoke", ID, "POST", "/revoke", true),
    case("discovery", ID, "GET", "/.well-known/openid-configuration", true),
    case("jwks", ID, "GET", "/jwks", true),
    case("credentials", ID, "GET", "/credentials/some-target", false),
    case("kv", ID, "POST", "/sluis.kv.v2alpha1.KvService/Get", false),
    case("sessions_api", ID, "POST", "/sluis.sessions.v2alpha1.SessionsService/List", false),
    case("persons_api", ID, "POST", "/sluis.persons.v2alpha1.PersonsService/ListHolds", false),
    case("search", Front::Audit, "POST", "/sluis.reader.v2alpha1.ReaderService/Search", false),
    case("console_api", Front::Console, "POST", "/api/sluis.console.v2alpha1.OperatorService/Nothing", false),
    case("console_page", Front::Console, "GET", "/", false),
];

/// An identity front with the outside socket, where this process is the edge connector; and the path of that socket.
async fn up_outside() -> (Up, PathBuf) {
    let up = up_declaring(me_as("edge-connector", 0), ID, LONG, Some("cloudflare")).await;
    let socket = up.socket.with_file_name("dev-outside.sock");
    (up, socket)
}

/// verifies: REQ-SEC-056
#[test]
fn every_route_has_a_case_for_the_two_doors() {
    const ACTIONS: &str = include_str!("../../../docs/architecture/audit-actions.yaml");
    let listed: std::collections::BTreeSet<&str> = ACTIONS
        .split("name: entry.")
        .skip(1)
        .map(|s| {
            let end = s.find(|c: char| !(c.is_ascii_lowercase() || c == '_'));
            &s[..end.unwrap_or(s.len())]
        })
        .collect();
    let mut cases: std::collections::BTreeSet<&str> = CASES.iter().map(|c| c.route).collect();
    assert_eq!(cases.len(), CASES.len(), "a route has two cases");
    // A refused peer and a path that is no route have no row.
    cases.extend(["connection", "unrouted"]);
    assert_eq!(cases, listed);
}

/// The control of the cases: on the forwarder's socket each reaches its own row, so that a refusal of the same request on the
/// outside socket says something.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn the_forwarders_socket_serves_every_case() {
    for front in [ID, Front::Audit, Front::Console] {
        let up = up_front(me_as("harness-forwarder", 0), front).await;
        for c in CASES.iter().filter(|c| c.front == front) {
            let r = http(&up, c.method, c.target, &[], b"").await;
            // An answered health probe and an answered page of the console write no record (S-3).
            if matches!(c.route, "health" | "console_page") {
                assert_eq!(r.status, 200, "{}", c.route);
            } else {
                let code = format!("entry.{}", c.route);
                assert_eq!(
                    last_record(&up)["metadata"]["event_code"],
                    code.as_str(),
                    "{}",
                    c.route
                );
            }
        }
    }
}

/// verifies: REQ-SEC-056
#[tokio::test]
async fn the_outside_socket_serves_the_outside_routes_and_no_other() {
    let (up, outside) = up_outside().await;
    for c in CASES {
        let before = up.fake.emitted.lock().unwrap().len();
        let r = http_at(&outside, c.method, c.target, &[(CF, A)], b"").await;
        let recs = up.fake.emitted.lock().unwrap().clone();
        assert_eq!(recs.len(), before + 1, "{}: one record", c.route);
        let rec = recs.last().unwrap();
        assert_eq!(rec["src_endpoint"]["name"], "edge-connector", "{}", c.route);
        if c.outside {
            let code = format!("entry.{}", c.route);
            assert_eq!(rec["metadata"]["event_code"], code.as_str(), "{}", c.route);
        } else {
            assert_eq!(r.status, 404, "{}", c.route);
            assert_eq!(
                rec["metadata"]["event_code"], "entry.unrouted",
                "{}",
                c.route
            );
            assert_eq!(rec["status_code"], "route", "{}", c.route);
        }
    }
    let calls = up.fake.calls.lock().unwrap();
    assert!(calls.passkey_add.is_empty() && calls.passkey_register.is_empty());
    assert!(calls.key.is_empty() && calls.search.is_empty() && calls.console.is_empty());
    assert!(calls.kv.is_empty() && calls.sessions.is_empty());
}

/// A path that is served at home only is answered outside as a path that is nowhere, whatever the method: no `Allow`, no
/// other status, header or byte, beside the id of the request.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn a_home_only_path_answers_outside_as_an_unknown_path_does() {
    let (_up, outside) = up_outside().await;
    let bare = |r: Resp| {
        let id = r.h("atoom-correlation-id").unwrap().to_owned();
        let headers: Vec<(String, String)> = r
            .headers
            .iter()
            .filter(|(k, _)| k != "atoom-correlation-id" && k != "date")
            .cloned()
            .collect();
        (r.status, headers, r.text().replace(&id, ""))
    };
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
        let unknown = bare(http_at(&outside, method, "/nowhere", &[(CF, A)], b"").await);
        assert_eq!(unknown.0, 404);
        for c in CASES.iter().filter(|c| !c.outside) {
            // The console's page takes every path of its own front, and none of the identity front's.
            let got = bare(http_at(&outside, method, c.target, &[(CF, A)], b"").await);
            assert_eq!(got, unknown, "{method} {}", c.target);
        }
    }
}

/// The address that `session` is told, for a `POST /device_authorization` with these headers.
async fn address_of(up: &Up, socket: &Path, headers: &[(&str, &str)]) -> String {
    let mut all = vec![FORM];
    all.extend_from_slice(headers);
    let r = http_at(
        socket,
        "POST",
        "/device_authorization",
        &all,
        b"client_id=sluis-cli",
    )
    .await;
    assert_eq!(r.status, 200, "{headers:?}");
    let calls = up.fake.calls.lock().unwrap();
    calls.device.last().unwrap().address.clone()
}

/// verifies: REQ-SEC-057
#[tokio::test]
async fn outside_the_address_is_the_edges_and_a_forwarded_one_is_ignored() {
    let (up, outside) = up_outside().await;
    assert_eq!(address_of(&up, &outside, &[(CF, A), (XFF, B)]).await, A);
    assert_eq!(address_of(&up, &outside, &[(XFF, B), (CF, A)]).await, A);
}

/// With no address of the edge, with two, or with a value that is not one address, a request on the outside socket is not
/// served: a forwarded address does not stand in. The answer is the same for all, and no actor behind is called.
///
/// verifies: REQ-SEC-057
#[tokio::test]
async fn outside_a_request_without_one_address_of_the_edge_is_refused() {
    let (up, outside) = up_outside().await;
    let cases: &[&[(&str, &str)]] = &[
        &[],
        &[(XFF, B)],
        &[(CF, "not-an-address"), (XFF, B)],
        &[(CF, "")],
        &[(CF, "203.0.113.9:443")],
        &[(CF, "203.0.113.9, 203.0.113.10")],
        &[(CF, A), (CF, A)],
        &[(CF, A), (CF, B)],
    ];
    let mut answers = std::collections::BTreeSet::new();
    for headers in cases {
        let mut all = vec![FORM];
        all.extend_from_slice(headers);
        let r = http_at(
            &outside,
            "POST",
            "/device_authorization",
            &all,
            b"client_id=sluis-cli",
        )
        .await;
        assert_eq!(r.status, 400, "{headers:?}");
        let id = r.h("atoom-correlation-id").unwrap().to_owned();
        answers.insert(r.text().replace(&id, ""));
        assert_eq!(
            last_record(&up)["status_code"],
            "edge_address",
            "{headers:?}"
        );
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert!(up.fake.calls.lock().unwrap().device.is_empty());
}

/// verifies: REQ-SEC-057
#[tokio::test]
async fn at_home_the_address_is_the_forwarded_one_and_the_edges_header_is_ignored() {
    // The same declared edge, on the forwarder's socket.
    let up = up_declaring(me_as("harness-forwarder", 0), ID, LONG, Some("cloudflare")).await;
    let home = up.socket.clone();
    assert_eq!(address_of(&up, &home, &[(CF, A), (XFF, B)]).await, B);
    assert_eq!(address_of(&up, &home, &[(CF, A)]).await, "");
}

/// A limit by address outside counts the edge's address: a forged `X-Forwarded-For` neither escapes it nor spends another's
/// (ADR 0061).
///
/// verifies: REQ-SEC-057
#[tokio::test]
async fn a_limit_by_address_outside_counts_the_edges_address() {
    let (up, outside) = up_outside().await;
    *up.fake.rate_bound.lock().unwrap() = Some(RateBound {
        token_address: lim(2, 3600),
        ..RateBound::default()
    });
    let body = token_body("sluis-cli");
    let send = async |headers: &[(&str, &str)]| {
        let mut all = vec![FORM];
        all.extend_from_slice(headers);
        http_at(&outside, "POST", "/token", &all, body.as_bytes())
            .await
            .status
    };
    assert_eq!(send(&[(CF, A), (XFF, "198.51.100.1")]).await, 200);
    assert_eq!(send(&[(CF, A), (XFF, "198.51.100.2")]).await, 200);
    assert_eq!(send(&[(CF, A), (XFF, "198.51.100.3")]).await, 429);
    assert_eq!(send(&[(CF, B), (XFF, A)]).await, 200);
    assert_eq!(send(&[(XFF, B)]).await, 400);
}

/// Each socket admits its one peer, by the uid the kernel says, and no other: the forwarder is a stranger outside, and the
/// connector is a stranger at home.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn each_socket_serves_its_own_peer_and_refuses_every_other() {
    for (name, block, outside_serves, home_serves) in [
        ("edge-connector", 0, true, false),
        ("harness-forwarder", 0, false, true),
        ("edge-connector", 1, false, false),
        ("entry", 0, false, false),
    ] {
        let up = up_declaring(me_as(name, block), ID, LONG, Some("cloudflare")).await;
        let outside = up.socket.with_file_name("dev-outside.sock");
        for (socket, serves) in [(&outside, outside_serves), (&up.socket, home_serves)] {
            let mut s = tokio::net::UnixStream::connect(socket).await.unwrap();
            let _ = s
                .write_all(b"GET /jwks HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await;
            let mut raw = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(60), s.read_to_end(&mut raw)).await;
            assert_eq!(!raw.is_empty(), serves, "{name}@{block} on {socket:?}");
            if !serves {
                for _ in 0..200 {
                    if last_is_refused_peer(&up) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(last_is_refused_peer(&up), "{name}@{block} on {socket:?}");
            }
        }
    }
}

fn last_is_refused_peer(up: &Up) -> bool {
    up.fake.emitted.lock().unwrap().last().is_some_and(|r| {
        r["metadata"]["event_code"] == "entry.connection" && r["status_code"] == "peer"
    })
}

/// A watch on the outside socket opens a connection as the connector and closes it without a request. That is no request and
/// no refusal: it writes no audit record.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn a_connection_that_asks_nothing_writes_no_record() {
    let (up, outside) = up_outside().await;
    for _ in 0..3 {
        drop(tokio::net::UnixStream::connect(&outside).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The socket still serves, and the record of that request is the only one.
    assert_eq!(
        http_at(&outside, "GET", "/jwks", &[(CF, A)], b"")
            .await
            .status,
        200
    );
    let recs = up.fake.emitted.lock().unwrap().clone();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["metadata"]["event_code"], "entry.jwks");
}

/// No socket for the connector unless the unit asks for it and the `Boundary` declares `edge: cloudflare`; and it has the
/// mode of the other socket.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn the_outside_socket_is_there_for_the_declared_edge_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    for edge in [None, Some(""), Some("forwarder")] {
        let up = up_declaring(me_as("harness-forwarder", 0), ID, LONG, edge).await;
        // With the flag, `entry` asks the store for the edge at its start: wait for that, and for what would follow it.
        for _ in 0..300 {
            if edge.is_none() || *up.fake.store_gets.lock().unwrap() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(http(&up, "GET", "/healthz", &[], b"").await.status, 200);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !up.socket.with_file_name("dev-outside.sock").exists(),
            "{edge:?}"
        );
    }
    let (_up, outside) = up_outside().await;
    assert_eq!(
        http_at(&outside, "GET", "/jwks", &[(CF, A)], b"")
            .await
            .status,
        200
    );
    let mode = std::fs::metadata(&outside).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A `Boundary` that declares `edge: cloudflare` and is not for development gets no socket for the connector, and the first
/// socket serves as always (REQ-DEPLOY-047).
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn outside_development_there_is_no_outside_socket() {
    let table = me_as("harness-forwarder", 0);
    let pace = Outside::new(None);
    let up = up_in(table, ID, LONG, Some("cloudflare"), true, pace, |_| {}).await;
    for _ in 0..300 {
        if *up.fake.store_gets.lock().unwrap() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(http(&up, "GET", "/jwks", &[], b"").await.status, 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!up.socket.with_file_name("dev-outside.sock").exists());
}

/// The pace of the readings and of the tries of the outside socket, short enough for a test to wait several of them.
const PACE: Duration = Duration::from_millis(200);

/// [`up_both`] with the readings and tries at [`PACE`].
async fn up_paced(prepare: impl FnOnce(&Path)) -> (Up, PathBuf, Arc<AtomicBool>) {
    let connector = Arc::new(AtomicBool::new(false));
    let flag = connector.clone();
    let me = rustix::process::geteuid().as_raw();
    let table: Table = Box::new(move |u| {
        let name = if flag.load(Ordering::SeqCst) {
            "edge-connector"
        } else {
            "harness-forwarder"
        };
        (u == me).then_some((name, 0))
    });
    let pace = Outside {
        socket_gid: None,
        retry: PACE,
        recheck: PACE,
    };
    let up = up_in(table, ID, LONG, Some("cloudflare"), false, pace, prepare).await;
    let outside = up.socket.with_file_name("dev-outside.sock");
    (up, outside, connector)
}

async fn wait_gone(path: &Path) {
    for _ in 0..300 {
        if !path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("socket {} did not go", path.display());
}

/// The status of `/jwks` on the socket of the edge connector.
async fn jwks_outside(outside: &Path, connector: &AtomicBool) -> u16 {
    connector.store(true, Ordering::SeqCst);
    let status = http_at(outside, "GET", "/jwks", &[(CF, A)], b"")
        .await
        .status;
    connector.store(false, Ordering::SeqCst);
    status
}

/// A socket that could not be made is made only if the `Boundary` still allows it: one that has changed meanwhile gets
/// none, until it changes back.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn a_boundary_that_changed_while_the_outside_socket_could_not_be_made_gets_none() {
    let (up, outside, connector) =
        up_paced(|d| std::fs::write(d.join("dev-outside.sock"), b"in the way").unwrap()).await;
    for _ in 0..300 {
        if *up.fake.store_gets.lock().unwrap() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(PACE).await;
    up.fake.production.store(true, Ordering::SeqCst);
    tokio::time::sleep(PACE * 3).await;
    std::fs::remove_file(&outside).unwrap();
    tokio::time::sleep(PACE * 5).await;
    assert!(!outside.exists());
    assert_eq!(http(&up, "GET", "/jwks", &[], b"").await.status, 200);

    up.fake.production.store(false, Ordering::SeqCst);
    wait_for(&outside).await;
    assert_eq!(jwks_outside(&outside, &connector).await, 200);
}

/// A change of either field of the `Boundary` closes the socket of the edge connector with its connections, and a change
/// back opens it again; the first socket serves all along.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn a_changed_boundary_closes_the_outside_socket_and_a_change_back_opens_it() {
    let (up, outside, connector) = up_paced(|_| {}).await;
    for field in ["environment", "edge"] {
        wait_for(&outside).await;
        assert_eq!(jwks_outside(&outside, &connector).await, 200, "{field}");
        // A connection in the middle of its request head.
        connector.store(true, Ordering::SeqCst);
        let mut held = tokio::net::UnixStream::connect(&outside).await.unwrap();
        held.write_all(b"GET /jwks HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        connector.store(false, Ordering::SeqCst);

        if field == "environment" {
            up.fake.production.store(true, Ordering::SeqCst);
        } else {
            *up.fake.edge.lock().unwrap() = String::new();
        }
        wait_gone(&outside).await;
        let mut rest = Vec::new();
        // Well before the limit on a request head would end it.
        tokio::time::timeout(Duration::from_secs(2), held.read_to_end(&mut rest))
            .await
            .expect("the held connection is closed")
            .ok();
        assert!(rest.is_empty(), "{field}");
        assert!(tokio::net::UnixStream::connect(&outside).await.is_err());
        assert_eq!(http(&up, "GET", "/jwks", &[], b"").await.status, 200);

        up.fake.production.store(false, Ordering::SeqCst);
        *up.fake.edge.lock().unwrap() = "cloudflare".to_owned();
    }
    wait_for(&outside).await;
    assert_eq!(jwks_outside(&outside, &connector).await, 200);
}

/// While the `Boundary` cannot be read an open socket stays as it is, and it is read again once it can be.
///
/// verifies: REQ-SEC-056
#[tokio::test]
async fn an_open_outside_socket_stays_while_the_boundary_cannot_be_read() {
    let (up, outside, connector) = up_paced(|_| {}).await;
    assert_eq!(jwks_outside(&outside, &connector).await, 200);
    *up.fake.store_fails.lock().unwrap() = true;
    tokio::time::sleep(PACE * 5).await;
    assert!(outside.exists());
    assert!(tokio::net::UnixStream::connect(&outside).await.is_ok());
    assert_eq!(http(&up, "GET", "/healthz", &[], b"").await.status, 200);

    up.fake.production.store(true, Ordering::SeqCst);
    *up.fake.store_fails.lock().unwrap() = false;
    wait_gone(&outside).await;
    assert_eq!(http(&up, "GET", "/healthz", &[], b"").await.status, 200);
}

/// An identity front with the outside socket, where this process is the forwarder, or the connector while the flag is set:
/// the peer is read when a connection is accepted.
async fn up_both() -> (Up, PathBuf, Arc<AtomicBool>) {
    let connector = Arc::new(AtomicBool::new(false));
    let flag = connector.clone();
    let me = rustix::process::geteuid().as_raw();
    let table: Table = Box::new(move |u| {
        let name = if flag.load(Ordering::SeqCst) {
            "edge-connector"
        } else {
            "harness-forwarder"
        };
        (u == me).then_some((name, 0))
    });
    let up = up_declaring(table, ID, LONG, Some("cloudflare")).await;
    let outside = up.socket.with_file_name("dev-outside.sock");
    (up, outside, connector)
}

/// What arrives outside takes nothing from the limit of a client at home: each socket has its own count per client, and one
/// for the clients that are not declared. The counts by address are one set.
///
/// verifies: REQ-SEC-058
#[tokio::test]
async fn a_client_limit_used_up_outside_still_admits_the_client_at_home() {
    let (up, outside, connector) = up_both().await;
    *up.fake.rate_bound.lock().unwrap() = Some(RateBound {
        token_client: lim(2, 3600),
        authorize_client: lim(2, 3600),
        ..RateBound::default()
    });
    for client in ["sluis-cli", "no-such-client"] {
        let body = token_body(client);
        connector.store(true, Ordering::SeqCst);
        for want in [200, 200, 429] {
            let r = http_at(
                &outside,
                "POST",
                "/token",
                &[FORM, (CF, A)],
                body.as_bytes(),
            )
            .await;
            assert_eq!(r.status, want, "{client}");
        }
        connector.store(false, Ordering::SeqCst);
        for want in [200, 200, 429] {
            assert_eq!(token_from(&up, A, client).await.status, want, "{client}");
        }
    }
}

fn records(up: &Up) -> Vec<Value> {
    up.fake.emitted.lock().unwrap().clone()
}

/// The event code, the reason and the number left out of each record from `from` on that stands for several requests.
fn sums(up: &Up, from: usize) -> Vec<(String, String, u64)> {
    let mut out: Vec<_> = records(up)[from..]
        .iter()
        .filter_map(|r| {
            let own = &r["unmapped"]["sluis"];
            Some((
                own["route"].as_str()?.to_owned(),
                r["status_code"].as_str().unwrap_or("").to_owned(),
                own["suppressed"].as_u64()?,
            ))
        })
        .collect();
    out.sort();
    out
}

/// Outside, what no limit admitted and what a limit refused has a record each for the first ten of a kind in a window, and
/// then a number; what a limit admitted keeps every record.
///
/// verifies: REQ-SEC-055
#[tokio::test]
async fn outside_the_records_of_what_no_limit_admitted_are_shared() {
    let (mut up, outside) = up_outside().await;
    *up.fake.rate_bound.lock().unwrap() = Some(RateBound {
        token_client: lim(5, 3600),
        ..RateBound::default()
    });
    let count = |up: &Up| records(up).len();
    for (method, target, headers) in [
        ("GET", "/nowhere", &[(CF, A)][..]),
        ("GET", "/jwks", &[(CF, A)][..]),
        ("GET", "/.well-known/openid-configuration", &[(CF, A)][..]),
        ("GET", "/jwks", &[][..]),
    ] {
        let before = count(&up);
        for _ in 0..25 {
            http_at(&outside, method, target, headers, b"").await;
        }
        assert_eq!(count(&up) - before, 10, "{target} {headers:?}");
    }
    // Admitted by the limit of the route: every one has its record. The refusals of that limit are shared.
    let before = count(&up);
    let body = token_body("sluis-cli");
    for i in 0..20 {
        // A source of its own each, so that the limit met is the client's and not a source's share.
        let address = format!("198.51.100.{i}");
        let r = http_at(
            &outside,
            "POST",
            "/token",
            &[FORM, (CF, &address)],
            body.as_bytes(),
        )
        .await;
        assert_eq!(r.status, if i < 5 { 200 } else { 429 }, "{i}");
    }
    assert_eq!(count(&up) - before, 5 + 10);
    // The stop ends the window: what was counted has its record.
    let before = count(&up);
    drop(up._stop.pop());
    for _ in 0..500 {
        if sums(&up, before).len() == 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let want = [
        ("discovery", "", 15),
        ("jwks", "", 15),
        ("token", "rate_token_client", 5),
        ("unrouted", "edge_address", 15),
        ("unrouted", "route", 15),
    ];
    assert_eq!(
        sums(&up, before),
        want.map(|(r, s, n)| (r.to_owned(), s.to_owned(), n))
    );
    for r in &records(&up)[before..] {
        assert_eq!(r["src_endpoint"]["name"], "edge-connector");
        assert_eq!(r["unmapped"]["sluis"]["window_s"], 3600);
    }
}

/// At home nothing is shared on the identity front.
///
/// verifies: REQ-SEC-055
#[tokio::test]
async fn at_home_every_request_keeps_its_record() {
    let up = up_declaring(me_as("harness-forwarder", 0), ID, LONG, Some("cloudflare")).await;
    for target in ["/nowhere", "/jwks"] {
        let before = records(&up).len();
        for _ in 0..25 {
            http(&up, "GET", target, &[], b"").await;
        }
        assert_eq!(records(&up).len() - before, 25, "{target}");
    }
}

/// One source has a count of all it sends outside, whatever it asks for; another is served.
///
/// verifies: REQ-SEC-058
#[tokio::test]
async fn outside_a_source_that_sends_too_much_is_refused_before_its_route() {
    let (_up, outside) = up_outside().await;
    let status = async |address: &str| {
        http_at(&outside, "GET", "/nowhere", &[(CF, address)], b"")
            .await
            .status
    };
    // The count fills while it is used, so the refusal comes somewhat after the limit.
    let mut refused = false;
    for _ in 0..5000 {
        if status(A).await == 429 {
            refused = true;
            break;
        }
    }
    assert!(refused);
    assert_eq!(status(B).await, 404);
}

/// With no room for a further connection of the connector, the forwarder's socket answers, and the connector's is served again
/// when one ends.
///
/// verifies: REQ-SEC-058
#[tokio::test]
async fn home_answers_with_the_connections_of_the_connector_at_their_cap() {
    let (up, outside, connector) = up_both().await;
    connector.store(true, Ordering::SeqCst);
    let mut held = Vec::new();
    // More than the cap, each with a request that does not end.
    for _ in 0..140 {
        let mut s = tokio::net::UnixStream::connect(&outside).await.unwrap();
        s.write_all(b"GET /jwks HTTP/1.1\r\n").await.unwrap();
        held.push(s);
    }
    let mut next = tokio::net::UnixStream::connect(&outside).await.unwrap();
    next.write_all(
        b"GET /jwks HTTP/1.1\r\nHost: x\r\nCF-Connecting-IP: 203.0.113.9\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    let waited = tokio::time::timeout(Duration::from_secs(1), next.read_to_end(&mut raw)).await;
    assert!(waited.is_err(), "served past the cap: {raw:?}");
    connector.store(false, Ordering::SeqCst);
    assert_eq!(http(&up, "GET", "/healthz", &[], b"").await.status, 200);
    connector.store(true, Ordering::SeqCst);
    drop(held);
    tokio::time::timeout(Duration::from_secs(60), next.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    assert!(raw.starts_with(b"HTTP/1.1 200"), "{raw:?}");
}

/// A socket for the connector that cannot be made does not stop the forwarder's.
///
/// verifies: REQ-SEC-058
#[tokio::test]
async fn home_is_served_when_the_outside_socket_cannot_be_made() {
    // A directory with a file in it stands where the socket would.
    let up = up_prepared(
        me_as("harness-forwarder", 0),
        ID,
        LONG,
        Some("cloudflare"),
        |d| {
            let path = d.join("dev-outside.sock");
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("x"), b"").unwrap();
        },
    )
    .await;
    let path = up.socket.with_file_name("dev-outside.sock");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(http(&up, "GET", "/healthz", &[], b"").await.status, 200);
    assert!(path.is_dir());
}

/// What the edge connector's socket passes on to an actor is bounded for all sources together; past it the answer is 429
/// outside, and the same client is served at home.
///
/// verifies: REQ-SEC-059
#[tokio::test]
async fn outside_the_calls_of_all_sources_have_one_bound_and_home_has_none_of_it() {
    let (up, outside, connector) = up_both().await;
    let body = token_body("sluis-cli");
    connector.store(true, Ordering::SeqCst);
    let mut served = 0;
    let mut last = None;
    // The count fills while it is used, so the refusal can come somewhat after the bound.
    for i in 0..200 {
        let address = format!("203.0.113.{}", i % 50);
        let r = http_at(
            &outside,
            "POST",
            "/token",
            &[FORM, (CF, &address)],
            body.as_bytes(),
        )
        .await;
        if r.status != 200 {
            last = Some(r);
            break;
        }
        served += 1;
    }
    let refused = last.expect("a refusal");
    assert_eq!(refused.status, 429);
    assert!(served >= 20, "{served}");
    assert_eq!(refused.h("retry-after"), Some("5"));
    assert_eq!(last_record(&up)["status_code"], "rate_outside_total");
    // The public documents go to no actor.
    assert_eq!(
        http_at(&outside, "GET", "/jwks", &[(CF, A)], b"")
            .await
            .status,
        200
    );
    connector.store(false, Ordering::SeqCst);
    assert_eq!(token_from(&up, A, "sluis-cli").await.status, 200);
}

/// Twenty refreshes that a proxy sends at once, from one address, are all served.
///
/// verifies: REQ-SEC-059, REQ-SEC-060
#[tokio::test]
async fn outside_twenty_refreshes_at_once_from_one_source_are_all_served() {
    let (_up, outside, connector) = up_both().await;
    connector.store(true, Ordering::SeqCst);
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let outside = outside.clone();
        calls.spawn(async move {
            http_at(
                &outside,
                "POST",
                "/token",
                &[FORM, (CF, A)],
                b"grant_type=refresh_token&refresh_token=r&client_id=sluis-cli",
            )
            .await
            .status
        });
    }
    assert_eq!(calls.join_all().await, [200; 20]);
}

/// One source takes at most its share of that bound, requests that are not well formed included: another source is served after
/// the first is refused.
///
/// verifies: REQ-SEC-059
#[tokio::test]
async fn outside_one_source_takes_only_its_share_of_the_bound() {
    let (up, outside, connector) = up_both().await;
    connector.store(true, Ordering::SeqCst);
    let mut passed = 0;
    let mut last = None;
    for _ in 0..60 {
        let r = http_at(
            &outside,
            "POST",
            "/token",
            &[FORM, (CF, "203.0.113.1")],
            b"%zz&&=",
        )
        .await;
        if r.status == 429 {
            last = Some(r);
            break;
        }
        passed += 1;
    }
    last.expect("a refusal");
    assert!((20..30).contains(&passed), "{passed}");
    assert_eq!(last_record(&up)["status_code"], "rate_outside_share");
    let other = http_at(
        &outside,
        "POST",
        "/token",
        &[FORM, (CF, "203.0.113.2")],
        token_body("sluis-cli").as_bytes(),
    )
    .await;
    assert_eq!(other.status, 200);
}

/// One source holds twenty-four requests open outside, and no more; another source is served meanwhile.
///
/// verifies: REQ-SEC-060
#[tokio::test]
async fn outside_a_source_with_slow_requests_does_not_stop_another() {
    let (up, outside) = up_outside().await;
    let mut held = Vec::new();
    // Twenty-four over three kinds of call, each within the source's share of its kind.
    let paths = [("/token", 18), ("/revoke", 5), ("/authorize", 1)];
    for path in paths.iter().flat_map(|(p, n)| std::iter::repeat_n(p, *n)) {
        let mut s = tokio::net::UnixStream::connect(&outside).await.unwrap();
        // The head is whole and the body never comes.
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\n{CF}: {A}\r\n{}: {}\r\nContent-Length: 10\r\n\r\n",
            FORM.0, FORM.1
        );
        s.write_all(head.as_bytes()).await.unwrap();
        held.push(s);
    }
    let status = async |address: &str| {
        http_at(&outside, "GET", "/jwks", &[(CF, address)], b"")
            .await
            .status
    };
    let mut seen = 0;
    for _ in 0..300 {
        seen = status(A).await;
        if seen == 429 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(seen, 429);
    assert_eq!(last_record(&up)["status_code"], "open_outside_address");
    assert_eq!(status(B).await, 200);
    // A place is free again when a request ends.
    drop(held);
    for _ in 0..300 {
        seen = status(A).await;
        if seen == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(seen, 200);
}
