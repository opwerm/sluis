//! `KvService`: `Get`, `Put`, `List` and `GetMetadata`. The other methods answer `unimplemented`.
//!
//! What a caller learns from a refusal: before policy allowed the call, nothing about the store, the path or the rules. A store that
//! no document declares, a path that holds nothing and a path that a rule closes all give `permission_denied` with one word. Once
//! policy allowed the action on the path, a missing secret is `not_found`.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use connectrpc::error::ErrorCode;
use connectrpc::{ConnectError, RequestContext, Response, ServiceRequest, ServiceResult};
use sluis_audit::Emitter;
use sluis_kit::{correlation, refusal, refusal_reason};
use sluis_proto::sluis::kv::v2alpha1 as pb;
use sluis_proto::sluis::kv::v2alpha1::KvService;
use sluis_proto::sluis::policy::v2alpha1::{
    Authentication, DecideRequest, Decision as Verdict, EntityRef, KvTarget, PersonFacts,
};

use crate::audit::{self, Call, Check, Decision, Facts, Method, Who, Write};
use crate::config::Config;
use crate::names::{child, folder_ok, invalid, path_ok, request_id_ok, store_ok};
use crate::page::{self, Bound};
use crate::ports::{CALL, Ports, down, failed, integrity};
use crate::secrets::{Refused, Secrets};
use crate::table::{self, INCARNATION};
use crate::{json, token};

/// How often a `Put` that lost to another write reads again, and how often a read does that lost to a write.
const PUT_TRIES: u32 = 5;
const GET_TRIES: u32 = 3;
/// The pause before a `Put` tries again, times the number of the try.
const PAUSE: Duration = Duration::from_millis(10);
/// The names of a page: without a number, and at most.
const NAMES_DEFAULT: usize = 100;
const NAMES_MAX: usize = 500;
/// The most pages of secrets that one listing reads: past the 10,000 secrets a store may hold (ADR 0047), with room for short pages.
const READS_MAX: usize = 400;

/// The service.
#[derive(Clone)]
pub struct Service(Arc<Inner>);

struct Inner {
    config: Config,
    ports: Ports,
    secrets: Secrets,
    audit: Emitter,
    now: fn() -> SystemTime,
}

/// A call that policy allowed.
struct Allowed {
    who: Who,
    decision: Decision,
    /// The sealed grant, which names the one store.
    grant: Vec<u8>,
}

/// A caller whose token verified.
struct Person {
    who: Who,
    claims: token::Claims,
}

fn absent(what: &str) -> ConnectError {
    refusal(ErrorCode::NotFound, "absent", what)
}

fn conflict(reason: &str, field: &str) -> ConnectError {
    refusal(ErrorCode::FailedPrecondition, reason, field)
}

/// The closed word of an error, for a record.
fn reason(e: &ConnectError) -> String {
    refusal_reason(e).unwrap_or_else(|| e.code.as_str().to_owned())
}

fn seconds(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A call as the transport and the message name it.
fn call(
    ctx: &RequestContext,
    method: Method,
    store: &str,
    path: &str,
    named: Result<(), ConnectError>,
) -> (Call, Result<(), ConnectError>) {
    let call = Call {
        method,
        // The guard of the kit lets no call without a peer reach here.
        caller: sluis_kit::peer(ctx.extensions()).map_or("unknown", |p| p.name),
        store: store.to_owned(),
        path: path.to_owned(),
        named: named.is_ok(),
    };
    (call, named)
}

/// The names of a request about one secret.
fn secret_names(store: &str, path: &str) -> Result<(), ConnectError> {
    if !store_ok(store) {
        return Err(invalid("store"));
    }
    if !path_ok(path) {
        return Err(invalid("path"));
    }
    Ok(())
}

/// The bearer token of the call, as `entry` passed it on.
fn bearer(ctx: &RequestContext) -> Option<String> {
    let header = ctx.header("authorization")?.to_str().ok()?;
    token::bearer(header).map(str::to_owned)
}

impl Service {
    #[must_use]
    pub fn new(config: Config, ports: Ports, audit: Emitter, now: fn() -> SystemTime) -> Self {
        Self(Arc::new(Inner {
            config,
            secrets: Secrets::new(ports.clone()),
            ports,
            audit,
            now,
        }))
    }
}

impl Inner {
    /// Who asks, from the token; the second part of the error is the word of the record.
    async fn person(&self, bearer: Option<String>) -> Result<Person, (ConnectError, String)> {
        let refused = |why: &str| {
            (
                refusal(ErrorCode::Unauthenticated, "token", ""),
                why.to_owned(),
            )
        };
        let Some(raw) = bearer else {
            return Err(refused("no_token"));
        };
        let trust = self.config.trust().await.map_err(|e| {
            let why = reason(&e);
            (e, why)
        })?;
        let now = i64::try_from(seconds((self.now)())).unwrap_or(i64::MAX);
        let claims = token::verify(&raw, &trust.keys, &trust.issuer, now).map_err(refused)?;
        Ok(Person {
            who: Who {
                subject: claims.subject.clone(),
                tenant: trust.tenant,
                client: claims.client.clone(),
                jti: claims.jti.clone(),
            },
            claims,
        })
    }

    /// Asks policy about the call.
    async fn decide(&self, call: &Call, p: &Person) -> Result<(Decision, Vec<u8>), ConnectError> {
        let now = i64::try_from(seconds((self.now)())).unwrap_or(i64::MAX);
        let req = DecideRequest {
            action: call.method.action.into(),
            principal: EntityRef {
                r#type: "Person".into(),
                id: p.who.subject.clone(),
                ..EntityRef::default()
            }
            .into(),
            tenant: p.who.tenant.clone(),
            context: Authentication {
                acr: p.claims.acr.clone(),
                amr: p.claims.amr.clone().unwrap_or_default(),
                amr_present: p.claims.amr.is_some(),
                auth_age: p.claims.auth_time.map(|t| now.saturating_sub(t).max(0)),
                ..Authentication::default()
            }
            .into(),
            person: PersonFacts {
                subject: p.who.subject.clone(),
                // `exchange` issues a token to a live person only, and the token is the one thing `kv` knows about them.
                state: "live".into(),
                org: p.who.tenant.clone(),
                token_grants: p.claims.groups.clone(),
                ..PersonFacts::default()
            }
            .into(),
            kv: KvTarget {
                store: call.store.clone(),
                path: call.path.clone(),
                ..KvTarget::default()
            }
            .into(),
            // The operations of the store's key that the method needs: the grant holds what is asked for and no more.
            grant_key_ops: call.method.key_ops.iter().map(|&o| o.into()).collect(),
            ..DecideRequest::default()
        };
        let res = tokio::time::timeout(CALL, self.ports.policy.decide(req))
            .await
            .map_err(|_| down("policy"))?
            .map_err(|e| failed("policy", &e))?
            .into_owned();
        // A decision with no id cannot be named in the record of the call, and an allow with no grant opens nothing.
        let allowed = res.decision == Verdict::ALLOW;
        if res.decision_id.is_empty() || (allowed && res.sealed_grant.is_empty()) {
            return Err(down("policy"));
        }
        let decision = Decision {
            id: res.decision_id,
            digest: res.digest,
            policy_ids: res.reasons.into_iter().map(|r| r.policy_id).collect(),
            allowed,
        };
        Ok((decision, res.sealed_grant))
    }

    /// The token, the form of the request and policy, in this order. A call that ends here has its `kv.deny` record, as far as one can
    /// be made.
    async fn allow(
        &self,
        call: &Call,
        bearer: Option<String>,
        form: Result<(), ConnectError>,
    ) -> Result<Allowed, ConnectError> {
        let p = match self.person(bearer).await {
            Ok(p) => p,
            Err((e, why)) => {
                self.deny(call, None, None, &why).await;
                return Err(e);
            }
        };
        if let Err(e) = form {
            self.deny(call, Some(&p.who), None, &reason(&e)).await;
            return Err(e);
        }
        match self.decide(call, &p).await {
            Ok((decision, grant)) if decision.allowed => Ok(Allowed {
                who: p.who,
                decision,
                grant,
            }),
            Ok((decision, _)) => {
                self.deny(call, Some(&p.who), Some(&decision), "rule").await;
                Err(refusal(ErrorCode::PermissionDenied, "rule", ""))
            }
            Err(e) => {
                self.deny(call, Some(&p.who), None, &reason(&e)).await;
                Err(e)
            }
        }
    }

    async fn deny(&self, call: &Call, who: Option<&Who>, decision: Option<&Decision>, why: &str) {
        journal(call, decision, why);
        let ev = audit::denied(call, who, decision, why);
        let sent = tokio::time::timeout(CALL, self.audit.emit(ev)).await;
        if !matches!(sent, Ok(Ok(()))) {
            tracing::warn!("a refused call could not be audited");
        }
    }

    /// Records a call that was allowed, and only then lets its answer go: no value leaves, and no write is confirmed, without a
    /// durable record (ADR 0047 "Audit"). A write that could not be recorded has happened, and its repeat with the same request id
    /// finds it and is recorded.
    async fn finish<T>(
        &self,
        call: &Call,
        a: &Allowed,
        facts: &Facts,
        result: Result<T, ConnectError>,
    ) -> Result<T, ConnectError> {
        let code = result.as_ref().err().map(reason).unwrap_or_default();
        journal(call, Some(&a.decision), &code);
        let ev = audit::done(call, &a.who, &a.decision, facts, &code);
        match tokio::time::timeout(CALL, self.audit.emit_blocking(ev)).await {
            Ok(Ok(())) => result,
            Ok(Err(e)) => {
                tracing::error!(
                    code = e.code.as_str(),
                    "an allowed call could not be audited"
                );
                Err(down("audit"))
            }
            Err(_) => {
                tracing::error!("the audit transport did not answer in time");
                Err(down("audit"))
            }
        }
    }

    async fn get(
        &self,
        call: &Call,
        a: &Allowed,
        version: u64,
        facts: &mut Facts,
    ) -> Result<pb::GetResponse, ConnectError> {
        facts.version = (version > 0).then_some(version);
        let at = self.secrets.place(&call.store, &call.path).await?;
        for _ in 0..GET_TRIES {
            let Some(s) = self.secrets.load(&at, &a.grant).await? else {
                return Err(absent("path"));
            };
            let now = (self.now)();
            let Some(row) = table::row(&s.secret, version) else {
                return Err(absent("version"));
            };
            facts.version = Some(row.version);
            if table::state(row, now) != pb::VersionState::VERSION_STATE_LIVE {
                return Err(absent("version"));
            }
            // A write may have removed the version after the table was read: the table that is read next says so.
            if let Some(data) = self.secrets.value(&at, row.version, &a.grant).await? {
                return Ok(pb::GetResponse {
                    data,
                    info: table::info(row, now).into(),
                    custom_metadata: s.secret.custom_metadata.clone(),
                    ..pb::GetResponse::default()
                });
            }
        }
        Err(integrity("kv-version"))
    }

    async fn metadata(
        &self,
        call: &Call,
        a: &Allowed,
        facts: &mut Facts,
    ) -> Result<pb::GetMetadataResponse, ConnectError> {
        let (store, at) = tokio::try_join!(
            self.config.kv_store(&call.store),
            self.secrets.place(&call.store, &call.path),
        )?;
        let Some(s) = self.secrets.load(&at, &a.grant).await? else {
            return Err(absent("path"));
        };
        facts.version = Some(s.secret.current_version);
        Ok(pb::GetMetadataResponse {
            metadata: table::metadata(&s.secret, &store, (self.now)()).into(),
            ..pb::GetMetadataResponse::default()
        })
    }

    async fn put(
        &self,
        call: &Call,
        a: &Allowed,
        q: &pb::PutRequest,
        facts: &mut Facts,
    ) -> Result<pb::PutResponse, ConnectError> {
        let w = facts.write.insert(Write {
            cas: q.cas,
            ..Write::default()
        });
        let answer = |row: &pb::KvVersionRow, now| pb::PutResponse {
            info: table::info(row, now).into(),
            ..pb::PutResponse::default()
        };
        let (store, at) = tokio::try_join!(
            self.config.kv_store(&call.store),
            self.secrets.place(&call.store, &call.path),
        )?;
        let mut incarnation = [0; INCARNATION];
        aws_lc_rs::rand::fill(&mut incarnation)
            .map_err(|_| refusal(ErrorCode::Internal, "random", ""))?;
        for n in 1..=PUT_TRIES {
            let before = self.secrets.load(&at, &a.grant).await?;
            let secret = before.as_ref().map(|b| &b.secret);
            // The repeat comes before the check: the first write moved the current version on (ADR 0085).
            if let Some(row) = secret.and_then(|s| table::made_by(s, &q.request_id)) {
                facts.version = Some(row.version);
                if row.destroyed {
                    // Nothing is left to compare with.
                    return Err(conflict("request_id", "request_id"));
                }
                match self.secrets.value(&at, row.version, &a.grant).await? {
                    Some(data) if data == q.data => {
                        w.replay = true;
                        return Ok(answer(row, (self.now)()));
                    }
                    Some(_) => return Err(conflict("request_id", "request_id")),
                    // Removed since the table was read.
                    None => continue,
                }
            }
            let current = secret.map_or(0, |s| s.current_version);
            w.check = match q.cas {
                None if store.cas_required || secret.is_some_and(|s| s.cas_required) => {
                    return Err(conflict("cas_required", "cas"));
                }
                None => Check::None,
                Some(cas) if cas == current => Check::Matched,
                Some(_) => {
                    w.check = Check::Mismatch;
                    return Err(conflict("cas", "cas"));
                }
            };
            let next = table::next(
                secret,
                &store,
                (&call.store, &call.path),
                &q.request_id,
                incarnation,
                (self.now)(),
            );
            let wrote = self
                .secrets
                .write(
                    &at,
                    before.as_ref(),
                    &next.secret,
                    &q.data,
                    &next.removed,
                    &a.grant,
                )
                .await;
            match wrote {
                Ok(()) => {
                    facts.version = Some(next.secret.current_version);
                    w.pruned = next.pruned;
                    let row = table::row(&next.secret, 0).ok_or_else(|| integrity("kv-secret"))?;
                    return Ok(answer(row, (self.now)()));
                }
                Err(Refused::Failed(e)) => return Err(e),
                Err(Refused::Conflict) => tokio::time::sleep(PAUSE * n).await,
            }
        }
        Err(refusal(ErrorCode::Aborted, "version", ""))
    }

    async fn list(
        &self,
        call: &Call,
        a: &Allowed,
        q: &pb::ListRequest,
        facts: &mut Facts,
    ) -> Result<pb::ListResponse, ConnectError> {
        let size = match usize::try_from(q.page_size) {
            Ok(0) => NAMES_DEFAULT,
            Ok(n) => n.min(NAMES_MAX),
            Err(_) => return Err(invalid("page_size")),
        };
        let bound = Bound {
            store: &call.store,
            folder: &call.path,
            subject: &a.who.subject,
        };
        let now = seconds((self.now)());
        let last = if q.page_token.is_empty() {
            String::new()
        } else {
            page::read(&self.secrets, bound, &q.page_token, now).await?
        };
        let folder = self.secrets.folder(&call.store, &call.path).await?;
        // The index gives the secrets of every depth in the order of their ids, so every page is made from all of them. The set holds
        // one name more than the page, which says that there is a next one.
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut any = false;
        let mut next = String::new();
        let mut whole = false;
        for _ in 0..READS_MAX {
            let (paths, more) = self
                .secrets
                .below(&call.store, &folder, next, &a.grant)
                .await?;
            for p in &paths {
                let name = child(&call.path, p).ok_or_else(|| integrity("kv-secret"))?;
                any = true;
                if name > last {
                    names.insert(name);
                }
                if names.len() > size + 1 {
                    names.pop_last();
                }
            }
            next = more;
            if next.is_empty() {
                whole = true;
                break;
            }
        }
        if !whole {
            return Err(refusal(ErrorCode::ResourceExhausted, "bound", "folder"));
        }
        if !any {
            return Err(absent("folder"));
        }
        let more = names.len() > size;
        let names: Vec<String> = names.into_iter().take(size).collect();
        facts.names = Some(names.len());
        let next_page_token = match names.last() {
            Some(last) if more => page::make(&self.secrets, bound, last, now).await?,
            _ => Vec::new(),
        };
        Ok(pb::ListResponse {
            names,
            next_page_token,
            ..pb::ListResponse::default()
        })
    }
}

/// One line of the journal for each call. It names the path with policy's decision id, which policy's own record does not, and no
/// value.
fn journal(call: &Call, decision: Option<&Decision>, code: &str) {
    let (store, path) = if call.named {
        (call.store.as_str(), call.path.as_str())
    } else {
        ("", "")
    };
    tracing::info!(
        action = call.method.action,
        store,
        path,
        decision = decision.map_or("", |d| d.id.as_str()),
        outcome = if code.is_empty() { "ok" } else { code },
        "kv"
    );
}

/// A method of a later step.
fn later<T>() -> ServiceResult<T> {
    Err(refusal(ErrorCode::Unimplemented, "method", ""))
}

impl KvService for Service {
    async fn get(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::GetRequest>,
    ) -> ServiceResult<pb::GetResponse> {
        let q = request.to_owned_message();
        let names = secret_names(&q.store, &q.path);
        let (call, form) = call(&ctx, audit::GET, &q.store, &q.path, names);
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let mut facts = Facts::default();
        let r = self.0.get(&call, &a, q.version, &mut facts).await;
        Response::ok(self.0.finish(&call, &a, &facts, r).await?)
    }

    async fn put(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::PutRequest>,
    ) -> ServiceResult<pb::PutResponse> {
        let q = request.to_owned_message();
        let names = secret_names(&q.store, &q.path);
        let (call, named) = call(&ctx, audit::PUT, &q.store, &q.path, names);
        let form = named.and_then(|()| {
            if !request_id_ok(&q.request_id) {
                Err(invalid("request_id"))
            } else if q.data.len() > json::VALUE_MAX {
                Err(refusal(ErrorCode::InvalidArgument, "bound", "data"))
            } else if !json::object_ok(&q.data) {
                Err(invalid("data"))
            } else {
                Ok(())
            }
        });
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let inner = Arc::clone(&self.0);
        // A task of its own: a caller that hangs up ends its handler, and a write that happened would then have no record.
        let work = async move {
            let mut facts = Facts::default();
            let r = inner.put(&call, &a, &q, &mut facts).await;
            inner.finish(&call, &a, &facts, r).await
        };
        let id = correlation::get(ctx.extensions());
        let done = tokio::spawn(correlation::scope(id, work))
            .await
            .map_err(|_| refusal(ErrorCode::Internal, "task", ""))?;
        Response::ok(done?)
    }

    async fn list(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::ListRequest>,
    ) -> ServiceResult<pb::ListResponse> {
        let q = request.to_owned_message();
        let names = if !store_ok(&q.store) {
            Err(invalid("store"))
        } else if !folder_ok(&q.folder) {
            Err(invalid("folder"))
        } else {
            Ok(())
        };
        let (call, form) = call(&ctx, audit::LIST, &q.store, &q.folder, names);
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let mut facts = Facts::default();
        let r = self.0.list(&call, &a, &q, &mut facts).await;
        Response::ok(self.0.finish(&call, &a, &facts, r).await?)
    }

    async fn get_metadata(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::GetMetadataRequest>,
    ) -> ServiceResult<pb::GetMetadataResponse> {
        let q = request.to_owned_message();
        let names = secret_names(&q.store, &q.path);
        let (call, form) = call(&ctx, audit::GET_METADATA, &q.store, &q.path, names);
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let mut facts = Facts::default();
        let r = self.0.metadata(&call, &a, &mut facts).await;
        Response::ok(self.0.finish(&call, &a, &facts, r).await?)
    }

    async fn delete(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, pb::DeleteRequest>,
    ) -> ServiceResult<pb::DeleteResponse> {
        later()
    }

    async fn undelete(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, pb::UndeleteRequest>,
    ) -> ServiceResult<pb::UndeleteResponse> {
        later()
    }

    async fn destroy(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, pb::DestroyRequest>,
    ) -> ServiceResult<pb::DestroyResponse> {
        later()
    }

    async fn put_metadata(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, pb::PutMetadataRequest>,
    ) -> ServiceResult<pb::PutMetadataResponse> {
        later()
    }

    async fn rewrap(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, pb::RewrapRequest>,
    ) -> ServiceResult<pb::RewrapResponse> {
        later()
    }
}
