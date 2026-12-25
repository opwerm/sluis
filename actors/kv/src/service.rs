//! `KvService`.
//!
//! What a caller learns from a refusal: before policy allowed the call, nothing about the store, the path or the rules. A store that
//! no document declares, a path that holds nothing and a path that a rule closes all give `permission_denied` with one word. Once
//! policy allowed the action on the path, a missing secret is `not_found`.

#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use connectrpc::error::ErrorCode;
use connectrpc::{ConnectError, RequestContext, Response, ServiceRequest, ServiceResult};
use sluis_audit::Emitter;
use sluis_kit::{correlation, refusal, refusal_reason};
use sluis_proto::sluis::kv::v2alpha1 as pb;
use sluis_proto::sluis::kv::v2alpha1::{KvSecret, KvService};
use sluis_proto::sluis::policy::v2alpha1::{
    Authentication, DecideRequest, Decision as Verdict, EntityRef, KvTarget, PersonFacts,
};

use crate::audit::{self, Call, Check, Decision, Facts, Method, Versions, Who, Write};
use crate::config::Config;
use crate::names::{child, folder_ok, invalid, path_ok, request_id_ok, store_ok};
use crate::page::{self, Bound};
use crate::ports::{CALL, Ports, down, failed, integrity};
use crate::secrets::{PAGE, Place, Refused, Rewrapped, Secrets, Stored};
use crate::table::{self, Changed, INCARNATION, KEPT_MAX, PRUNE_MAX};
use crate::{json, token};

/// How often a change that lost to another one reads again, and how often a read does that lost to a write.
const PUT_TRIES: u32 = 5;
const GET_TRIES: u32 = 3;
/// The pause before a change tries again, times the number of the try.
const PAUSE: Duration = Duration::from_millis(10);
/// The most versions that one call names, and the longest etag (kv.proto).
const VERSIONS_MAX: usize = 100;
const ETAG_MAX: usize = 64;
/// The bounds of the settings (kv.proto): the pairs, the bytes of a name and of a value, and a hundred years in seconds.
const PAIRS_MAX: usize = 64;
const PAIR_NAME_MAX: usize = 128;
const PAIR_VALUE_MAX: usize = 512;
const HIDE_AFTER_MAX_S: i64 = 100 * 365 * 24 * 60 * 60;
/// The secrets of a page of a rewrap: without a number, at most, and those that are read at once.
const REWRAP_DEFAULT: usize = 50;
const REWRAP_MAX: usize = 200;
const REWRAP_READ: usize = 8;
/// After this time a page of a rewrap ends with the secrets it has done, so that the answer is there before the caller's deadline.
const REWRAP_TIME: Duration = Duration::from_secs(10);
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

/// What a delete or an undelete makes of the table of a secret.
type Change = fn(&KvSecret, &[u64], SystemTime) -> Result<Changed<u64>, ConnectError>;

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

/// The etag that a caller has read; empty is none.
fn etag_form(if_match: &str) -> Result<(), ConnectError> {
    if if_match.len() > ETAG_MAX {
        return Err(invalid("if_match"));
    }
    Ok(())
}

/// The versions that a call names, each once and in its order.
fn versions_form(versions: &[u64], if_match: &str) -> Result<Vec<u64>, ConnectError> {
    if versions.is_empty() || versions.len() > VERSIONS_MAX || versions.contains(&0) {
        return Err(invalid("versions"));
    }
    etag_form(if_match)?;
    let mut seen = BTreeSet::new();
    Ok(versions
        .iter()
        .copied()
        .filter(|v| seen.insert(*v))
        .collect())
}

fn destroy_form(q: &pb::DestroyRequest) -> Result<Vec<u64>, ConnectError> {
    if !q.secret {
        return versions_form(&q.versions, &q.if_match);
    }
    if !q.versions.is_empty() {
        return Err(invalid("versions"));
    }
    if q.if_match.is_empty() {
        return Err(invalid("if_match"));
    }
    etag_form(&q.if_match).map(|()| Vec::new())
}

fn settings_form(q: &pb::PutMetadataRequest) -> Result<(), ConnectError> {
    if q.if_match.is_empty() {
        return Err(invalid("if_match"));
    }
    etag_form(&q.if_match)?;
    if q.max_versions.is_some_and(|n| n > KEPT_MAX) {
        return Err(invalid("max_versions"));
    }
    if q.delete_version_after.as_option().is_some_and(|d| {
        !(0..=HIDE_AFTER_MAX_S).contains(&d.seconds) || !(0..1_000_000_000).contains(&d.nanos)
    }) {
        return Err(invalid("delete_version_after"));
    }
    if q.custom_metadata.as_option().is_some_and(|c| {
        c.pairs.len() > PAIRS_MAX
            || c.pairs
                .iter()
                .any(|(k, v)| k.len() > PAIR_NAME_MAX || v.len() > PAIR_VALUE_MAX)
    }) {
        return Err(refusal(
            ErrorCode::InvalidArgument,
            "bound",
            "custom_metadata",
        ));
    }
    Ok(())
}

/// Whether the secret is still the one that the caller has read; without an etag there is no check.
fn matches(secret: &KvSecret, mark: &str, if_match: &str) -> Result<(), ConnectError> {
    if if_match.is_empty() || if_match == table::etag(secret, mark) {
        Ok(())
    } else {
        Err(conflict("etag", "if_match"))
    }
}

/// What these versions are now. One that the table does not hold any more has no value either.
fn infos(secret: &KvSecret, versions: &[u64], now: SystemTime) -> Vec<pb::VersionInfo> {
    let info = |v: &u64| {
        table::row(secret, *v).map_or_else(
            || pb::VersionInfo {
                version: *v,
                state: pb::VersionState::VERSION_STATE_DESTROYED.into(),
                ..pb::VersionInfo::default()
            },
            |r| table::info(r, now),
        )
    };
    versions.iter().map(info).collect()
}

/// A change that lost to other changes each time.
fn contended() -> ConnectError {
    refusal(ErrorCode::Aborted, "version", "")
}

/// Runs a change in a task of its own: a caller that hangs up ends its handler, and a change that happened would then have no record.
async fn apart<T: Send + 'static>(
    ctx: &RequestContext,
    work: impl Future<Output = Result<T, ConnectError>> + Send + 'static,
) -> Result<T, ConnectError> {
    let id = correlation::get(ctx.extensions());
    tokio::spawn(correlation::scope(id, work))
        .await
        .map_err(|_| refusal(ErrorCode::Internal, "task", ""))?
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
        self.record(call, a, facts, &code).await?;
        result
    }

    /// The durable record of a call that was allowed; `code` is empty for a success.
    async fn record(
        &self,
        call: &Call,
        a: &Allowed,
        facts: &Facts,
        code: &str,
    ) -> Result<(), ConnectError> {
        journal(call, Some(&a.decision), code);
        let ev = audit::done(call, &a.who, &a.decision, facts, code);
        match tokio::time::timeout(CALL, self.audit.emit_blocking(ev)).await {
            Ok(Ok(())) => Ok(()),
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
            let Some(secret) = self.secrets.load(&at, &a.grant).await?.secret else {
                return Err(absent("path"));
            };
            let now = (self.now)();
            let Some(row) = table::row(&secret, version) else {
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
                    custom_metadata: secret.custom_metadata.clone(),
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
        let (store, at, mark) = tokio::try_join!(
            self.config.kv_store(&call.store),
            self.secrets.place(&call.store, &call.path),
            self.config.etag_mark(),
        )?;
        let Some(secret) = self.secrets.load(&at, &a.grant).await?.secret else {
            return Err(absent("path"));
        };
        facts.version = Some(secret.current_version);
        Ok(pb::GetMetadataResponse {
            metadata: table::metadata(&secret, &store, mark, (self.now)()).into(),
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
            let secret = before.secret.as_ref();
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
                    &before,
                    &next.secret,
                    Some(&q.data),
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
        Err(contended())
    }

    /// Hides versions or brings them back: `change` gives the table after it, and refuses what cannot be.
    async fn mark(
        &self,
        call: &Call,
        a: &Allowed,
        (versions, if_match): (&[u64], &str),
        facts: &mut Facts,
        change: Change,
    ) -> Result<Vec<pb::VersionInfo>, ConnectError> {
        let touched = facts.versions.insert(Versions {
            named: versions.to_vec(),
            ..Versions::default()
        });
        let (at, mark) = tokio::try_join!(
            self.secrets.place(&call.store, &call.path),
            self.config.etag_mark(),
        )?;
        for n in 1..=PUT_TRIES {
            let before = self.secrets.load(&at, &a.grant).await?;
            let now = (self.now)();
            let secret = before.secret.as_ref().ok_or_else(|| absent("path"))?;
            if versions.iter().any(|v| table::row(secret, *v).is_none()) {
                return Err(absent("version"));
            }
            let next = change(secret, versions, now)?;
            // The state that is asked for comes before the check, so that a repeat succeeds (kv.proto, "Safe repeats").
            if !next.what.is_empty() {
                matches(secret, mark, if_match)?;
                match self
                    .secrets
                    .write(&at, &before, &next.secret, None, &[], &a.grant)
                    .await
                {
                    Ok(()) => touched.changed = next.what,
                    Err(Refused::Failed(e)) => return Err(e),
                    Err(Refused::Conflict) => {
                        tokio::time::sleep(PAUSE * n).await;
                        continue;
                    }
                }
            }
            return Ok(infos(&next.secret, versions, now));
        }
        Err(contended())
    }

    /// Destroys versions, or with `q.secret` everything there is. store@ takes so many operations at once, so a long table goes in
    /// steps, and each step is whole: its values are gone and its rows say so. A call that ends between two steps is repeated.
    ///
    /// `recorded` says that the call has its record, which comes before the first step: a destroy that cannot be recorded does not
    /// happen (ADR 0047 "Audit"). When the destroy fails after that, a second record says so.
    async fn destroy(
        &self,
        call: &Call,
        a: &Allowed,
        (q, versions): (&pb::DestroyRequest, &[u64]),
        facts: &mut Facts,
        recorded: &mut bool,
    ) -> Result<pb::DestroyResponse, ConnectError> {
        facts.versions = Some(Versions {
            named: versions.to_vec(),
            changed: Vec::new(),
            secret: Some(q.secret),
        });
        let (at, mark) = tokio::try_join!(
            self.secrets.place(&call.store, &call.path),
            self.config.etag_mark(),
        )?;
        let mut if_match = q.if_match.clone();
        let (mut gone, mut lost) = (Vec::new(), 0);
        loop {
            let before = self.secrets.load(&at, &a.grant).await?;
            let secret = before.secret.as_ref().ok_or_else(|| absent("path"))?;
            let answer = |secret: &KvSecret| pb::DestroyResponse {
                versions: infos(secret, versions, (self.now)()),
                ..pb::DestroyResponse::default()
            };
            let all: Vec<u64> = if q.secret {
                // Between two steps too: what another caller wrote since the etag is not destroyed.
                matches(secret, mark, &if_match)?;
                secret.versions.iter().map(|r| r.version).collect()
            } else {
                versions.to_vec()
            };
            // After the first step, a version that a write dropped from the table is as gone as it was to be.
            if gone.is_empty() && all.iter().any(|v| table::row(secret, *v).is_none()) {
                return Err(absent("version"));
            }
            let held = |v: &u64| table::row(secret, *v).is_some_and(|r| !r.destroyed);
            let left: Vec<u64> = all.iter().copied().filter(held).collect();
            if !q.secret {
                if left.is_empty() {
                    return Ok(answer(secret));
                }
                if gone.is_empty() {
                    matches(secret, mark, &if_match)?;
                }
            }
            if !*recorded {
                facts.versions = Some(Versions {
                    named: all,
                    changed: left.clone(),
                    secret: Some(q.secret),
                });
                self.record(call, a, facts, "").await?;
                *recorded = true;
            }
            let step = &left[..left.len().min(PRUNE_MAX)];
            let last = step.len() == left.len();
            let after = if last && q.secret {
                table::buried(secret, (self.now)())
            } else {
                table::destroy(secret, step).secret
            };
            let wrote = self
                .secrets
                .write(&at, &before, &after, None, step, &a.grant)
                .await;
            if wrote.is_ok() {
                gone.extend_from_slice(step);
            }
            // For the second record, if there is one: what is gone, and not what was to go.
            if let Some(v) = &mut facts.versions {
                v.changed.clone_from(&gone);
            }
            match wrote {
                Ok(()) if last => return Ok(answer(&after)),
                Ok(()) => if_match = table::etag(&after, mark),
                Err(Refused::Failed(e)) => return Err(e),
                Err(Refused::Conflict) => {
                    lost += 1;
                    if lost == PUT_TRIES {
                        return Err(contended());
                    }
                    tokio::time::sleep(PAUSE * lost).await;
                }
            }
        }
    }

    async fn put_metadata(
        &self,
        call: &Call,
        a: &Allowed,
        q: &pb::PutMetadataRequest,
        facts: &mut Facts,
    ) -> Result<pb::PutMetadataResponse, ConnectError> {
        facts.settings = Some(Vec::new());
        let (store, at, mark) = tokio::try_join!(
            self.config.kv_store(&call.store),
            self.secrets.place(&call.store, &call.path),
            self.config.etag_mark(),
        )?;
        if store.cas_required && q.cas_required == Some(false) {
            return Err(conflict("cas_required", "cas_required"));
        }
        for n in 1..=PUT_TRIES {
            let before = self.secrets.load(&at, &a.grant).await?;
            let now = (self.now)();
            let secret = before.secret.as_ref().ok_or_else(|| absent("path"))?;
            facts.version = Some(secret.current_version);
            let next = table::settings(secret, q, now);
            if !next.what.is_empty() {
                matches(secret, mark, &q.if_match)?;
                match self
                    .secrets
                    .write(&at, &before, &next.secret, None, &[], &a.grant)
                    .await
                {
                    Ok(()) => facts.settings = Some(next.what),
                    Err(Refused::Failed(e)) => return Err(e),
                    Err(Refused::Conflict) => {
                        tokio::time::sleep(PAUSE * n).await;
                        continue;
                    }
                }
            }
            return Ok(pb::PutMetadataResponse {
                metadata: table::metadata(&next.secret, &store, mark, now).into(),
                ..pb::PutMetadataResponse::default()
            });
        }
        Err(contended())
    }

    /// One page of a rewrap: the secrets of a store in the order of the index, each with its values.
    async fn rewrap(
        &self,
        call: &Call,
        a: &Allowed,
        q: &pb::RewrapRequest,
        facts: &mut Facts,
    ) -> Result<pb::RewrapResponse, ConnectError> {
        let size = match usize::try_from(q.page_size) {
            Ok(0) => REWRAP_DEFAULT,
            Ok(n) => n.min(REWRAP_MAX),
            Err(_) => return Err(invalid("page_size")),
        };
        let bound = Bound {
            store: &call.store,
            folder: page::REWRAP,
            subject: &a.who.subject,
        };
        let now = seconds((self.now)());
        let mut next = if q.page_token.is_empty() {
            String::new()
        } else {
            page::read(&self.secrets, bound, &q.page_token, now).await?
        };
        // The top of the store is above every secret.
        let top = self.secrets.folder(&call.store, "").await?;
        let page = facts.rewrap.insert(audit::Rewrap::default());
        let (began, mut secrets) = (Instant::now(), 0);
        loop {
            let read = (REWRAP_READ.min(size - secrets), next);
            let (found, more) = self
                .secrets
                .below(&call.store, &top, read, &a.grant)
                .await?;
            for (at, stored) in found {
                if page.generation == 0 {
                    page.generation = self.secrets.newest(&at, &a.grant).await?;
                }
                let mut done = Rewrapped::default();
                let r = self
                    .rewrap_one(&at, stored, page.generation, &a.grant, &mut done)
                    .await;
                page.seen += done.seen;
                page.rewrapped += done.moved;
                r?;
                secrets += 1;
            }
            next = more;
            if next.is_empty() || secrets >= size || began.elapsed() >= REWRAP_TIME {
                break;
            }
        }
        let next_page_token = if next.is_empty() {
            Vec::new()
        } else {
            page::make(&self.secrets, bound, &next, now).await?
        };
        Ok(pb::RewrapResponse {
            versions_seen: page.seen,
            versions_rewrapped: page.rewrapped,
            next_page_token,
            generation: page.generation,
            ..pb::RewrapResponse::default()
        })
    }

    async fn rewrap_one(
        &self,
        at: &Place,
        mut stored: Stored,
        newest: u32,
        grant: &[u8],
        done: &mut Rewrapped,
    ) -> Result<(), ConnectError> {
        for n in 1..=PUT_TRIES {
            match self.secrets.rewrap(at, &stored, newest, grant, done).await {
                Ok(()) => return Ok(()),
                Err(Refused::Failed(e)) => return Err(e),
                Err(Refused::Conflict) => tokio::time::sleep(PAUSE * n).await,
            }
            stored = self.secrets.load(at, grant).await?;
        }
        Err(contended())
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
            let (found, more) = self
                .secrets
                .below(&call.store, &folder, (PAGE, next), &a.grant)
                .await?;
            for (at, _) in &found {
                let name = child(&call.path, &at.path).ok_or_else(|| integrity("kv-secret"))?;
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
        let work = async move {
            let mut facts = Facts::default();
            let r = inner.put(&call, &a, &q, &mut facts).await;
            inner.finish(&call, &a, &facts, r).await
        };
        Response::ok(apart(&ctx, work).await?)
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
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::DeleteRequest>,
    ) -> ServiceResult<pb::DeleteResponse> {
        let q = request.to_owned_message();
        let change = |s: &KvSecret, v: &[u64], now| Ok(table::delete(s, v, now));
        let named = (q.store, q.path, q.versions, q.if_match);
        Response::ok(pb::DeleteResponse {
            versions: self
                .mark(&ctx, audit::DELETE_VERSIONS, named, change)
                .await?,
            ..pb::DeleteResponse::default()
        })
    }

    async fn undelete(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::UndeleteRequest>,
    ) -> ServiceResult<pb::UndeleteResponse> {
        let q = request.to_owned_message();
        let change = |s: &KvSecret, v: &[u64], now| {
            // One that is gone cannot come back, and half of what was asked for is not done.
            if v.iter()
                .any(|v| table::row(s, *v).is_some_and(|r| r.destroyed))
            {
                return Err(conflict("destroyed", "versions"));
            }
            Ok(table::undelete(s, v, now))
        };
        let named = (q.store, q.path, q.versions, q.if_match);
        Response::ok(pb::UndeleteResponse {
            versions: self.mark(&ctx, audit::UNDELETE, named, change).await?,
            ..pb::UndeleteResponse::default()
        })
    }

    async fn destroy(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::DestroyRequest>,
    ) -> ServiceResult<pb::DestroyResponse> {
        let q = request.to_owned_message();
        let names = secret_names(&q.store, &q.path);
        let (call, named) = call(&ctx, audit::DESTROY, &q.store, &q.path, names);
        let (versions, form) = parted(named.and_then(|()| destroy_form(&q)));
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let inner = Arc::clone(&self.0);
        let work = async move {
            let (mut facts, mut recorded) = (Facts::default(), false);
            let r = inner
                .destroy(&call, &a, (&q, &versions), &mut facts, &mut recorded)
                .await;
            if recorded && r.is_ok() {
                return r;
            }
            inner.finish(&call, &a, &facts, r).await
        };
        Response::ok(apart(&ctx, work).await?)
    }

    async fn put_metadata(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::PutMetadataRequest>,
    ) -> ServiceResult<pb::PutMetadataResponse> {
        let q = request.to_owned_message();
        let names = secret_names(&q.store, &q.path);
        let (call, named) = call(&ctx, audit::PUT_METADATA, &q.store, &q.path, names);
        let form = named.and_then(|()| settings_form(&q));
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let inner = Arc::clone(&self.0);
        let work = async move {
            let mut facts = Facts::default();
            let r = inner.put_metadata(&call, &a, &q, &mut facts).await;
            inner.finish(&call, &a, &facts, r).await
        };
        Response::ok(apart(&ctx, work).await?)
    }

    async fn rewrap(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, pb::RewrapRequest>,
    ) -> ServiceResult<pb::RewrapResponse> {
        let q = request.to_owned_message();
        let names = store_ok(&q.store)
            .then_some(())
            .ok_or_else(|| invalid("store"));
        // The whole store: policy and the record have the empty path.
        let (call, form) = call(&ctx, audit::REWRAP, &q.store, "", names);
        let a = self.0.allow(&call, bearer(&ctx), form).await?;
        let inner = Arc::clone(&self.0);
        let work = async move {
            let mut facts = Facts::default();
            let r = inner.rewrap(&call, &a, &q, &mut facts).await;
            inner.finish(&call, &a, &facts, r).await
        };
        Response::ok(apart(&ctx, work).await?)
    }
}

impl Service {
    /// A delete or an undelete: the names, the versions and the etag of the request, and what it makes of the table.
    async fn mark(
        &self,
        ctx: &RequestContext,
        method: Method,
        (store, path, versions, if_match): (String, String, Vec<u64>, String),
        change: Change,
    ) -> Result<Vec<pb::VersionInfo>, ConnectError> {
        let (call, named) = call(ctx, method, &store, &path, secret_names(&store, &path));
        let (versions, form) = parted(named.and_then(|()| versions_form(&versions, &if_match)));
        let a = self.0.allow(&call, bearer(ctx), form).await?;
        let inner = Arc::clone(&self.0);
        let work = async move {
            let mut facts = Facts::default();
            let named = (versions.as_slice(), if_match.as_str());
            let r = inner.mark(&call, &a, named, &mut facts, change).await;
            inner.finish(&call, &a, &facts, r).await
        };
        apart(ctx, work).await
    }
}

/// The versions of a request that is in form, and the form for [`Inner::allow`], which judges it after the token.
fn parted(versions: Result<Vec<u64>, ConnectError>) -> (Vec<u64>, Result<(), ConnectError>) {
    match versions {
        Ok(v) => (v, Ok(())),
        Err(e) => (Vec::new(), Err(e)),
    }
}
