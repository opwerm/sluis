//! The two services of the contract. Every method about a person is the same four steps: the checks of the call, the operator's token,
//! what `session` says to it, and the answer in the words of the contract. What is about the operator alone needs no token: `session`
//! answers to the cookie.

#![allow(refining_impl_trait)] // the generated traits return `impl Encodable`; a concrete type is fine

use std::time::SystemTime;

use buffa_types::google::protobuf::Timestamp;
use connectrpc::{ConnectError, RequestContext, Response, ServiceRequest, ServiceResult};
use sluis_kit::refusal_reason;
use sluis_proto::sluis::console::v2alpha1 as api;
use sluis_proto::sluis::console::v2alpha1::{OperatorService, PeopleService, Reason};
use sluis_proto::sluis::persons::v2alpha1 as persons;
use sluis_proto::sluis::session::v2alpha1 as session;
use sluis_proto::sluis::sessions::v2alpha1 as sessions;

use crate::checks::{self, COOKIE};
use crate::config::{Config, Console};
use crate::owner::{Session, Token, wait};
use crate::people;
use crate::refuse::refuse;
use crate::signin::{self, FLOW_COOKIE};

/// The operator API.
pub struct Service {
    config: Config,
    session: Session,
}

/// A refusal is logged with the method and the reason, both of closed lists. Who asked, about whom and with what is in the audit records
/// of `session`, which decided it.
fn told<T>(method: &'static str, r: Result<T, ConnectError>) -> Result<T, ConnectError> {
    if let Err(e) = &r {
        tracing::info!(
            method,
            reason = refusal_reason(e).as_deref().unwrap_or(""),
            "refused"
        );
    }
    r
}

/// The answer, which nothing between here and the page may keep.
fn answer<T>(r: T) -> ServiceResult<T> {
    Ok(Response::new(r).with_header(http::header::CACHE_CONTROL, "no-store"))
}

fn now() -> Timestamp {
    SystemTime::now().into()
}

impl Service {
    /// A service over the declaration and `session`.
    #[must_use]
    pub const fn new(config: Config, session: Session) -> Self {
        Self { config, session }
    }

    /// The checks that every call passes first. The console of the installation.
    async fn page(&self, ctx: &RequestContext) -> Result<Console, ConnectError> {
        let console = self.config.console().await?;
        checks::page(ctx.headers(), &console)?;
        Ok(console)
    }

    /// The checks, and then the token of the operator who calls.
    async fn operator(&self, ctx: &RequestContext) -> Result<Token, ConnectError> {
        self.page(ctx).await?;
        self.session
            .token(checks::cookie(ctx.headers(), COOKIE))
            .await
    }

    /// Who the operator is who calls. What marks a person as the operator comes from here, so a call that needs it fails without it: a page
    /// that does not know would offer the operator to block themself.
    async fn me(&self, ctx: &RequestContext) -> Result<session::OperatorResponse, ConnectError> {
        self.session
            .operator(checks::cookie(ctx.headers(), COOKIE))
            .await
    }

    /// Who blocked whom and why, when somebody is blocked. `None` when the operator may not see it, or it cannot be read.
    async fn holds(&self, any: bool, token: &Token) -> Option<persons::ListHoldsResponse> {
        if !any {
            return None;
        }
        let s = &self.session;
        wait(
            s.persons
                .list_holds_with_options(persons::ListHoldsRequest::default(), token.options()),
        )
        .await
        .ok()
        .map(|r| r.into_owned())
    }

    /// One person by account. Of an account that nobody has signed in with `session` says so, and the page hears "not allowed".
    async fn one(
        &self,
        ctx: &RequestContext,
        token: &Token,
        account: String,
    ) -> Result<api::GetPersonResponse, ConnectError> {
        if account.is_empty() {
            return Err(refuse(Reason::REASON_INVALID));
        }
        let me = self.me(ctx).await?;
        let as_of = now();
        let s = &self.session;
        let q = session::GetPersonRequest {
            person: account,
            ..session::GetPersonRequest::default()
        };
        let got = wait(s.console.get_person_with_options(q, token.options()))
            .await?
            .into_owned();
        // An answer without a person says nothing, and above all not that nobody is blocked.
        let person = got
            .person
            .into_option()
            .ok_or_else(|| refuse(Reason::REASON_FAILED))?;
        let holds = self.holds(person.held, token).await;
        Ok(people::one_person(person, holds, &me, as_of))
    }

    /// The people, with who blocked them and why when somebody is blocked and the operator may see it.
    async fn list(
        &self,
        ctx: &RequestContext,
        token: &Token,
    ) -> Result<api::ListPeopleResponse, ConnectError> {
        let me = self.me(ctx).await?;
        // The time before the call: what is shown is at least as new as this.
        let as_of = now();
        let s = &self.session;
        let list = wait(
            s.persons
                .list_people_with_options(persons::ListPeopleRequest::default(), token.options()),
        )
        .await?
        .into_owned();
        let holds = self.holds(list.people.iter().any(|p| p.held), token).await;
        Ok(people::people(list, holds, &me, as_of))
    }

    /// The end of the sign-in at the console: at `session`, and then in the browser. The console of the installation.
    async fn end_sign_in(&self, ctx: &RequestContext) -> Result<Console, ConnectError> {
        let console = self.page(ctx).await?;
        self.session
            .sign_out(checks::cookie(ctx.headers(), COOKIE))
            .await?;
        Ok(console)
    }

    async fn finish(
        &self,
        ctx: &RequestContext,
        r: api::FinishSignInRequest,
    ) -> Result<String, ConnectError> {
        let console = self.page(ctx).await?;
        let flow = checks::cookie(ctx.headers(), FLOW_COOKIE);
        let verifier = signin::returned(&console, flow.as_deref(), &r)?;
        self.session
            .sign_in(r.code, console.redirect, verifier)
            .await
    }
}

/// One method of `PeopleService`: the operator's token, a call of `session` with it, and the answer.
macro_rules! with_token {
    ($self:ident, $ctx:ident, $method:literal, |$token:ident| $body:expr) => {{
        let r = async {
            let $token = $self.operator(&$ctx).await?;
            $body
        }
        .await;
        answer(told($method, r)?)
    }};
}

impl OperatorService for Service {
    async fn start_sign_in(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::StartSignInRequest>,
    ) -> ServiceResult<api::StartSignInResponse> {
        let again = r.to_owned_message().again;
        let started = told(
            "StartSignIn",
            self.page(&ctx).await.and_then(|c| signin::start(&c, again)),
        )?;
        let out = api::StartSignInResponse {
            url: started.url,
            ..api::StartSignInResponse::default()
        };
        // A cookie of the console that is no good, or is there twice, would stay in the way of the new sign-in: the browser loses it. A good
        // one stays, because the operator may still turn back.
        let bad = checks::bad_cookie(ctx.headers(), COOKIE);
        answer(out).map(|a| {
            let a = a.with_header(http::header::SET_COOKIE, started.set_cookie);
            if bad {
                a.with_header(http::header::SET_COOKIE, signin::forget(COOKIE))
            } else {
                a
            }
        })
    }

    async fn finish_sign_in(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::FinishSignInRequest>,
    ) -> ServiceResult<api::FinishSignInResponse> {
        let cookie = told(
            "FinishSignIn",
            self.finish(&ctx, r.to_owned_message()).await,
        )?;
        answer(api::FinishSignInResponse::default()).map(|a| {
            a.with_header(http::header::SET_COOKIE, cookie)
                .with_header(http::header::SET_COOKIE, signin::forget(FLOW_COOKIE))
        })
    }

    async fn who_am_i(
        &self,
        ctx: RequestContext,
        _: ServiceRequest<'_, api::WhoAmIRequest>,
    ) -> ServiceResult<api::WhoAmIResponse> {
        let r = async {
            let console = self.page(&ctx).await?;
            // `session` refuses this as it refuses a token: that it answers says that somebody is signed in and may use the console.
            let me = self.me(&ctx).await?;
            Ok(people::who_am_i(me, console.installation()))
        }
        .await;
        answer(told("WhoAmI", r)?)
    }

    async fn sign_out(
        &self,
        ctx: RequestContext,
        _: ServiceRequest<'_, api::SignOutRequest>,
    ) -> ServiceResult<api::SignOutResponse> {
        // When `session` cannot end the sign-in, the browser keeps its cookie: without it nobody could try again, and the sign-in would
        // go on for whoever has a copy.
        let console = told("SignOut", self.end_sign_in(&ctx).await)?;
        let out = api::SignOutResponse {
            url: format!("{}/signout", console.issuer.trim_end_matches('/')),
            ..api::SignOutResponse::default()
        };
        answer(out).map(|a| {
            a.with_header(http::header::SET_COOKIE, signin::forget(COOKIE))
                .with_header(http::header::SET_COOKIE, signin::forget(FLOW_COOKIE))
        })
    }
}

impl PeopleService for Service {
    async fn list_people(
        &self,
        ctx: RequestContext,
        _: ServiceRequest<'_, api::ListPeopleRequest>,
    ) -> ServiceResult<api::ListPeopleResponse> {
        with_token!(self, ctx, "ListPeople", |token| self
            .list(&ctx, &token)
            .await)
    }

    async fn get_person(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::GetPersonRequest>,
    ) -> ServiceResult<api::GetPersonResponse> {
        let account = r.to_owned_message().person;
        with_token!(self, ctx, "GetPerson", |token| self
            .one(&ctx, &token, account)
            .await)
    }

    async fn list_sign_ins(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ListSignInsRequest>,
    ) -> ServiceResult<api::ListSignInsResponse> {
        let q = sessions::ListRequest {
            person: r.to_owned_message().person,
            ..sessions::ListRequest::default()
        };
        with_token!(self, ctx, "ListSignIns", |token| {
            let as_of = now();
            let s = &self.session;
            let got = wait(s.sessions.list_with_options(q, token.options()))
                .await?
                .into_owned();
            Ok(people::sign_ins(got, as_of))
        })
    }

    async fn list_passkeys(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ListPasskeysRequest>,
    ) -> ServiceResult<api::ListPasskeysResponse> {
        let q = persons::ListPasskeysRequest {
            person: r.to_owned_message().person,
            ..persons::ListPasskeysRequest::default()
        };
        with_token!(self, ctx, "ListPasskeys", |token| {
            let as_of = now();
            let s = &self.session;
            let got = wait(s.persons.list_passkeys_with_options(q, token.options()))
                .await?
                .into_owned();
            Ok(people::passkeys(got, as_of))
        })
    }

    async fn list_logouts(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ListLogoutsRequest>,
    ) -> ServiceResult<api::ListLogoutsResponse> {
        let q = sessions::ListLogoutsRequest {
            person: r.to_owned_message().person,
            ..sessions::ListLogoutsRequest::default()
        };
        with_token!(self, ctx, "ListLogouts", |token| {
            let as_of = now();
            let s = &self.session;
            let got = wait(s.sessions.list_logouts_with_options(q, token.options()))
                .await?
                .into_owned();
            Ok(people::logouts(got, as_of))
        })
    }

    async fn prepare_end(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::PrepareEndRequest>,
    ) -> ServiceResult<api::PrepareEndResponse> {
        let q = r.to_owned_message();
        with_token!(self, ctx, "PrepareEnd", |token| {
            let q = people::end_of(q)?;
            let s = &self.session;
            wait(s.console.prepare_end_with_options(q, token.options()))
                .await
                .map(|r| people::prepared_end(r.into_owned()))
        })
    }

    async fn confirm_end(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ConfirmEndRequest>,
    ) -> ServiceResult<api::ConfirmEndResponse> {
        let r = r.to_owned_message();
        let q = session::ConfirmEndRequest {
            person: r.person,
            handle: r.handle,
            ..session::ConfirmEndRequest::default()
        };
        with_token!(self, ctx, "ConfirmEnd", |token| {
            let s = &self.session;
            wait(s.console.confirm_end_with_options(q, token.options()))
                .await
                .map(|r| people::ended(&r.into_owned()))
        })
    }

    async fn prepare_hold(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::PrepareHoldRequest>,
    ) -> ServiceResult<api::PrepareHoldResponse> {
        let r = r.to_owned_message();
        let q = session::PrepareHoldRequest {
            person: r.person,
            reason: r.reason,
            ..session::PrepareHoldRequest::default()
        };
        with_token!(self, ctx, "PrepareHold", |token| {
            let s = &self.session;
            let got = wait(s.console.prepare_hold_with_options(q, token.options()))
                .await?
                .into_owned();
            Ok(api::PrepareHoldResponse {
                handle: got.handle,
                expires_at: got.expires_at,
                ..api::PrepareHoldResponse::default()
            })
        })
    }

    async fn confirm_hold(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ConfirmHoldRequest>,
    ) -> ServiceResult<api::ConfirmHoldResponse> {
        let r = r.to_owned_message();
        let q = session::ConfirmHoldRequest {
            person: r.person,
            handle: r.handle,
            ..session::ConfirmHoldRequest::default()
        };
        with_token!(self, ctx, "ConfirmHold", |token| {
            let s = &self.session;
            let got = wait(s.console.confirm_hold_with_options(q, token.options()))
                .await?
                .into_owned();
            Ok(api::ConfirmHoldResponse {
                already_held: got.already_held,
                record_missing: got.record_missing,
                ..api::ConfirmHoldResponse::default()
            })
        })
    }

    async fn release(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ReleaseRequest>,
    ) -> ServiceResult<api::ReleaseResponse> {
        let q = persons::ReleaseRequest {
            person: r.to_owned_message().person,
            ..persons::ReleaseRequest::default()
        };
        with_token!(self, ctx, "Release", |token| {
            let s = &self.session;
            let got = wait(s.persons.release_with_options(q, token.options()))
                .await?
                .into_owned();
            Ok(api::ReleaseResponse {
                not_held: got.not_held,
                ..api::ReleaseResponse::default()
            })
        })
    }

    async fn prepare_remove_passkey(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::PrepareRemovePasskeyRequest>,
    ) -> ServiceResult<api::PrepareRemovePasskeyResponse> {
        let r = r.to_owned_message();
        let q = session::PrepareRemovePasskeyRequest {
            person: r.person,
            passkey: r.passkey,
            ..session::PrepareRemovePasskeyRequest::default()
        };
        with_token!(self, ctx, "PrepareRemovePasskey", |token| {
            let s = &self.session;
            wait(
                s.console
                    .prepare_remove_passkey_with_options(q, token.options()),
            )
            .await
            .map(|r| people::prepared_passkey(r.into_owned()))
        })
    }

    async fn confirm_remove_passkey(
        &self,
        ctx: RequestContext,
        r: ServiceRequest<'_, api::ConfirmRemovePasskeyRequest>,
    ) -> ServiceResult<api::ConfirmRemovePasskeyResponse> {
        let r = r.to_owned_message();
        let q = session::ConfirmRemovePasskeyRequest {
            person: r.person,
            handle: r.handle,
            ..session::ConfirmRemovePasskeyRequest::default()
        };
        with_token!(self, ctx, "ConfirmRemovePasskey", |token| {
            let s = &self.session;
            let got = wait(
                s.console
                    .confirm_remove_passkey_with_options(q, token.options()),
            )
            .await?
            .into_owned();
            Ok(api::ConfirmRemovePasskeyResponse {
                incomplete: got.incomplete,
                passkeys_left: got.left,
                ..api::ConfirmRemovePasskeyResponse::default()
            })
        })
    }
}
