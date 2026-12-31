//! The bridge (ADR 0066, Q1 B): `sluis.store.v2alpha1.StoreService` mapped onto the state block, so that the Rust and Go actors
//! and both kits keep calling store@ as they did while they move to atoom's clients (S4, S5). S6 deletes it, and no release is
//! tagged while it exists.
//!
//! Each call is the block's own call, with the caller's context: the block names the caller, asks sluis's hooks and reports a
//! refusal to the events hook, so the bridge adds no rule and no fact of its own. It maps the messages field by field (the two
//! contracts differ only in the order of an address's fields, the name of the grant's field and the counter of an item) and the
//! values the block serves in their raw form back into the messages sluis's readers decode: a secret of `UpstreamSecret` or
//! `InstallationClientSecret` (atoom 0032 serves its bytes), and a `Policy` or a `GrantVocabulary` (an opaque document's
//! payload).
//!
//! The one exception is `GetSignedConfig`, which the block has no longer (atoom 0052) and sluis's contract keeps until a version of
//! it allows the removal (ADR 0071, "Follow-ups"). It serves nothing: the bridge refuses every call itself, with the answers the
//! block gave, in the same order, and tells the events hook each refusal, as the block does.

use std::sync::Arc;

use atoom_blocks_state::StateBlock;
use atoom_blocks_state::atoom::common::v1alpha1::IndexEntry as StateIndexEntry;
use atoom_blocks_state::atoom::state::v1alpha1 as st;
use atoom_blocks_state::atoom::state::v1alpha1::StateService as _;
use atoom_blocks_state::hooks::{Event, Events, Verb};
use buffa::Message as _;
use bytes::Bytes;
use connectrpc::error::ErrorCode;
use connectrpc::{
    ConnectError, HasMessageView, RequestContext, Response, ServiceRequest, ServiceResult,
    ServiceStream,
};
use futures::StreamExt as _;
use sluis_proto::atoom::common::v1alpha1::IndexEntry;
use sluis_proto::sluis::config::v2alpha1 as pb;
use sluis_proto::sluis::store::v2alpha1 as sv;
use sluis_proto::sluis::r#type::v2alpha1::Address;
use sluis_registry::Class;

use crate::host;

/// The most bytes of items that one page of a listing holds, but for a single item that is larger: an answer is read up to 4 MiB,
/// and no count of items keeps a page under that.
const PAGE_BYTES: usize = 3 << 20;
/// The items of a page when the request names no number: the block's default.
const PAGE_DEFAULT: i32 = 100;

/// About how many bytes an item takes in an answer.
fn item_size(i: &st::Item) -> usize {
    let address = i
        .address
        .as_option()
        .map_or(0, |a| a.kind.len() + a.tenant.len() + a.id.len());
    let indexes: usize = i
        .indexes
        .iter()
        .map(|e| e.name.len() + e.value.len() + 8)
        .sum();
    address + i.value.len() + indexes + 64
}

/// How many of the first items fit a page: one at least.
fn fitting(items: &[st::Item]) -> usize {
    let mut size = 0;
    items
        .iter()
        .take_while(|i| {
            size += item_size(i);
            size <= PAGE_BYTES
        })
        .count()
        .max(1)
}

/// `sluis.store.v2alpha1.StoreService` over the block.
pub struct Bridge {
    block: Arc<StateBlock>,
    events: Box<dyn Events>,
}

impl Bridge {
    /// The block's `List` as it is, with the record of a refusal kept back ([`host::held`]).
    async fn list_once(
        &self,
        ctx: &RequestContext,
        req: &st::ListRequest,
    ) -> (Result<st::ListResponse, ConnectError>, Option<Event>) {
        let body = wire(req);
        let view = match view_of::<st::ListRequest>(&body) {
            Ok(v) => v,
            Err(e) => return (Err(e), None),
        };
        let (answer, refused) = host::held(
            self.block
                .list(ctx.clone(), ServiceRequest::from_parts(&view, &body)),
        )
        .await;
        (answer.map(|r| r.body), refused)
    }

    /// The block's `List`, with a page that ends by size too. The page is asked for again with fewer items when it holds too many
    /// bytes: the token of the answer is then the one of the shorter page.
    ///
    /// It is also asked for again when the block has no answer, because the answer of its driver has the same bound and a page of
    /// large items passes it. The block says the same of a driver that is down, so a page of one item is asked for first: without
    /// an answer to that too, the store is taken as down and is not asked again. A walk that ends in a page leaves no record of a
    /// refusal, and one that fails leaves one.
    async fn list_sized(
        &self,
        ctx: &RequestContext,
        mut req: st::ListRequest,
    ) -> Result<st::ListResponse, ConnectError> {
        let mut one: Option<st::ListResponse> = None;
        loop {
            let asked = if req.page_size == 0 {
                PAGE_DEFAULT
            } else {
                req.page_size
            };
            let (answer, refused) = self.list_once(ctx, &req).await;
            let failed = match answer {
                Ok(got) => {
                    let fits = fitting(&got.items);
                    if got.items.len() <= fits {
                        return Ok(got);
                    }
                    req.page_size = i32::try_from(fits).unwrap_or(1);
                    continue;
                }
                Err(e) => e,
            };
            if failed.code == ErrorCode::Unavailable && asked > 1 {
                if one.is_none() {
                    let mut small = req.clone();
                    small.page_size = 1;
                    one = self.list_once(ctx, &small).await.0.ok();
                }
                if let Some(page) = one.take() {
                    req.page_size = asked / 4 + 1;
                    if req.page_size <= 1 || req.page_size >= asked {
                        return Ok(page);
                    }
                    one = Some(page);
                    continue;
                }
            }
            if let Some(event) = refused {
                self.events.emit(event).await;
            }
            return Err(failed);
        }
    }

    /// The bridge onto `block`. `events` hears the refusals of `GetSignedConfig`, the one call the block does not answer; the
    /// block tells its own hook every other one.
    #[must_use]
    pub fn new(block: Arc<StateBlock>, events: impl Events) -> Self {
        Self {
            block,
            events: Box::new(events),
        }
    }

    /// The refusal of a `GetSignedConfig`: told to the events hook, then answered with its `Refusal` detail.
    async fn refuse_signed_config(&self, caller: &str, r: SignedConfigRefusal) -> ConnectError {
        self.events
            .emit(Event::Refused {
                caller: caller.to_owned(),
                verb: r.kind.map(|_| Verb::Get),
                kind: r.kind.map(str::to_owned),
                code: r.code,
                reason: r.reason.to_owned(),
            })
            .await;
        atoom_common::refusal::new(r.code, r.reason, r.path)
    }
}

/// Why a `GetSignedConfig` is refused: the Connect code, the reason, the path of the field at fault and the name of the kind, when
/// the call names one.
struct SignedConfigRefusal {
    code: ErrorCode,
    reason: &'static str,
    path: &'static str,
    kind: Option<&'static str>,
}

/// The refusal of a `GetSignedConfig` by `caller` for the kind `segment`. It is a read of the kind first: an unknown kind and one that
/// is not a config kind are refused at the kind, then a caller that may not read the whole document ([`host::reads_document`]), and
/// only a reader learns that no configuration is signed, so there is no signed document to give (`unsigned`; ADR 0071).
fn signed_config_refusal(caller: &str, segment: &str) -> SignedConfigRefusal {
    let Some(kind) = sluis_registry::kind_by_segment(segment) else {
        return SignedConfigRefusal {
            code: ErrorCode::InvalidArgument,
            reason: "address",
            path: "kind",
            kind: None,
        };
    };
    let (code, reason, path) = if kind.class != Class::Config {
        (ErrorCode::InvalidArgument, "address", "kind")
    } else if !host::reads_document(caller, kind) {
        (ErrorCode::PermissionDenied, "rule", "")
    } else {
        (ErrorCode::FailedPrecondition, "unsigned", "kind")
    };
    SignedConfigRefusal {
        code,
        reason,
        path,
        kind: Some(kind.name),
    }
}

/// The request as the block's handler takes it: its wire bytes and their view.
fn wire<M: HasMessageView>(m: &M) -> Bytes {
    Bytes::from(m.encode_to_vec())
}

fn view_of<'a, M: HasMessageView>(body: &'a Bytes) -> Result<M::View<'a>, ConnectError> {
    M::decode_view(body).map_err(|_| ConnectError::new(ErrorCode::Internal, "bridge"))
}

fn to_state_address(a: &Address) -> st::Address {
    st::Address {
        tenant: a.tenant.clone(),
        kind: a.kind.clone(),
        id: a.id.clone(),
        ..st::Address::default()
    }
}

fn to_sluis_address(a: &st::Address) -> Address {
    Address {
        kind: a.kind.clone(),
        tenant: a.tenant.clone(),
        id: a.id.clone(),
        ..Address::default()
    }
}

/// The value as sluis's readers decode it: the message of a secret kind or of an opaque config kind, built from the raw bytes
/// the block serves; any other value as it is.
fn sluis_value(a: &st::Address, value: Vec<u8>) -> Vec<u8> {
    match a.kind.as_str() {
        "installation-client-secret" => pb::InstallationClientSecret {
            client: a.id.clone(),
            secret: value,
            ..pb::InstallationClientSecret::default()
        }
        .encode_to_vec(),
        "upstream-secret" => pb::UpstreamSecret {
            upstream: a.id.clone(),
            secret: value,
            ..pb::UpstreamSecret::default()
        }
        .encode_to_vec(),
        "minter-secret" => pb::MinterSecret {
            parent: a.id.clone(),
            secret: value,
            ..pb::MinterSecret::default()
        }
        .encode_to_vec(),
        "policy" => pb::Policy {
            id: a.id.clone(),
            cedar: String::from_utf8_lossy(&value).into_owned(),
            ..pb::Policy::default()
        }
        .encode_to_vec(),
        "grant-vocabulary" => pb::GrantVocabulary {
            document: value,
            ..pb::GrantVocabulary::default()
        }
        .encode_to_vec(),
        _ => value,
    }
}

pub(crate) fn to_sluis_item(i: st::Item) -> sv::Item {
    let address = i.address.as_option().cloned().unwrap_or_default();
    sv::Item {
        address: to_sluis_address(&address).into(),
        version: i.version,
        value: if i.value.is_empty() {
            i.value
        } else {
            sluis_value(&address, i.value)
        },
        expires_at: i.expires_at,
        indexes: i
            .indexes
            .into_iter()
            .map(|e| IndexEntry {
                name: e.name,
                value: e.value,
                ..IndexEntry::default()
            })
            .collect(),
        ..sv::Item::default()
    }
}

#[allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; the concrete type is fine
impl sv::StoreService for Bridge {
    async fn get(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, sv::GetRequest>,
    ) -> ServiceResult<sv::GetResponse> {
        let r = request.to_owned_message();
        let req = st::GetRequest {
            address: r
                .address
                .as_option()
                .map(to_state_address)
                .unwrap_or_default()
                .into(),
            consistency: r.consistency.to_i32().into(),
            if_none_match: r.if_none_match,
            ..st::GetRequest::default()
        };
        let body = wire(&req);
        let view = view_of::<st::GetRequest>(&body)?;
        let got = self
            .block
            .get(ctx, ServiceRequest::from_parts(&view, &body))
            .await?
            .body;
        Response::ok(sv::GetResponse {
            unchanged: got.unchanged,
            item: got.item.into_option().map(to_sluis_item).into(),
            provenance: got
                .provenance
                .into_iter()
                .map(|p| sv::Provenance {
                    field_path: p.field_path,
                    layer: p.layer.to_i32().into(),
                    version: p.version,
                    ..sv::Provenance::default()
                })
                .collect(),
            ..sv::GetResponse::default()
        })
    }

    async fn list(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, sv::ListRequest>,
    ) -> ServiceResult<sv::ListResponse> {
        let r = request.to_owned_message();
        let req = st::ListRequest {
            kind: r.kind,
            tenant: r.tenant,
            index: r.index,
            index_value: r.index_value,
            page_size: r.page_size,
            page_token: r.page_token,
            consistency: r.consistency.to_i32().into(),
            ..st::ListRequest::default()
        };
        let got = self.list_sized(&ctx, req).await?;
        Response::ok(sv::ListResponse {
            items: got.items.into_iter().map(to_sluis_item).collect(),
            next_page_token: got.next_page_token,
            resume_point: got.resume_point,
            log_epoch: got.log_epoch,
            ..sv::ListResponse::default()
        })
    }

    async fn write(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, sv::WriteRequest>,
    ) -> ServiceResult<sv::WriteResponse> {
        let r = request.to_owned_message();
        let req = st::WriteRequest {
            operations: r
                .operations
                .into_iter()
                .map(|o| st::Operation {
                    verb: o.verb.to_i32().into(),
                    address: o
                        .address
                        .as_option()
                        .map(to_state_address)
                        .unwrap_or_default()
                        .into(),
                    value: o.value,
                    if_version: o.if_version,
                    ttl: o.ttl,
                    indexes: o
                        .indexes
                        .into_iter()
                        .map(|e| StateIndexEntry {
                            name: e.name,
                            value: e.value,
                            ..StateIndexEntry::default()
                        })
                        .collect(),
                    ..st::Operation::default()
                })
                .collect(),
            // sluis's sealed grant, which the rules hook opens (atoom 0028 Q9 A).
            authorization: r.grant,
            ..st::WriteRequest::default()
        };
        let body = wire(&req);
        let view = view_of::<st::WriteRequest>(&body)?;
        let got = self
            .block
            .write(ctx, ServiceRequest::from_parts(&view, &body))
            .await?
            .body;
        Response::ok(sv::WriteResponse {
            items: got.items.into_iter().map(to_sluis_item).collect(),
            ..sv::WriteResponse::default()
        })
    }

    async fn watch(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, sv::WatchRequest>,
    ) -> ServiceResult<ServiceStream<sv::WatchResponse>> {
        let r = request.to_owned_message();
        let req = st::WatchRequest {
            kind: r.kind,
            tenant: r.tenant,
            resume_point: r.resume_point,
            log_epoch: r.log_epoch,
            ..st::WatchRequest::default()
        };
        let body = wire(&req);
        let view = view_of::<st::WatchRequest>(&body)?;
        let stream = self
            .block
            .watch(ctx, ServiceRequest::from_parts(&view, &body))
            .await?
            .body;
        Response::stream_ok(stream.map(|m| {
            m.map(|w| sv::WatchResponse {
                resume_point: w.resume_point,
                r#type: w.r#type.to_i32().into(),
                item: w.item.into_option().map(to_sluis_item).into(),
                log_epoch: w.log_epoch,
                caught_up: w.caught_up,
                ..sv::WatchResponse::default()
            })
        }))
    }

    async fn list_tenants(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, sv::ListTenantsRequest>,
    ) -> ServiceResult<sv::ListTenantsResponse> {
        let r = request.to_owned_message();
        let req = st::ListTenantsRequest {
            kind: r.kind,
            page_size: r.page_size,
            page_token: r.page_token,
            ..st::ListTenantsRequest::default()
        };
        let body = wire(&req);
        let view = view_of::<st::ListTenantsRequest>(&body)?;
        let got = self
            .block
            .list_tenants(ctx, ServiceRequest::from_parts(&view, &body))
            .await?
            .body;
        Response::ok(sv::ListTenantsResponse {
            tenants: got.tenants,
            next_page_token: got.next_page_token,
            ..sv::ListTenantsResponse::default()
        })
    }

    async fn get_signed_config(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, sv::GetSignedConfigRequest>,
    ) -> ServiceResult<sv::GetSignedConfigResponse> {
        // The caller is named from the transport, as the block names it; a call with no caller is refused.
        let (caller, refusal) = match host::identify(&ctx) {
            Some(caller) => {
                let r = signed_config_refusal(&caller, &request.to_owned_message().kind);
                (caller, r)
            }
            None => (
                "unknown".to_owned(),
                SignedConfigRefusal {
                    code: ErrorCode::PermissionDenied,
                    reason: "rule",
                    path: "",
                    kind: None,
                },
            ),
        };
        Err(self.refuse_signed_config(&caller, refusal).await)
    }
}
