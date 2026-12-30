//! `session`, the actor that owns the people, their sign-ins and their passkeys, and the token with which the console acts there.
//!
//! The console says nothing about who the operator is. It hands over the cookie, `session` answers with a token of the operator that
//! lives for minutes, and each call about a person carries it. `session` checks it as the token of anybody. Who the operator is, and the
//! end of their sign-in, are the two answers that `session` gives to the cookie itself.

use std::future::Future;
use std::path::Path;
use std::time::Duration;

use connectrpc::ConnectError;
use connectrpc::client::CallOptions;
use http::HeaderValue;
use sluis_kit::{Transport, dial};
use sluis_proto::sluis::console::v2alpha1::Reason;
use sluis_proto::sluis::persons::v2alpha1::PersonsServiceClient;
use sluis_proto::sluis::session::v2alpha1::{
    ConsoleServiceClient, ConsoleSignInRequest, ConsoleSignOutRequest, OperatorRequest,
    OperatorResponse, OperatorTokenRequest,
};
use sluis_proto::sluis::sessions::v2alpha1::SessionsServiceClient;

use crate::refuse::{of_session, of_sign_in, refuse};
use crate::signin;

/// How long `session` may take for one call. It is told this limit, and stops the work that can be long (an ending of many sign-ins) a
/// few seconds before it, to answer with what it did and what is left. So the limits have an order: `session` stops first, then the
/// console gives up, then `entry` does (its `CALL`). In another order the page hears "unavailable" about work that was done, and the
/// work is cut off. A call of `entry` with less time left than this lowers what `session` is told.
pub const CALL: Duration = Duration::from_secs(20);

/// The clients of the services of `session`, all on its one socket.
#[derive(Clone)]
pub struct Session {
    pub(crate) console: ConsoleServiceClient<Transport>,
    pub(crate) sessions: SessionsServiceClient<Transport>,
    pub(crate) persons: PersonsServiceClient<Transport>,
}

/// A token of the operator, for one call of a page. It has no `Debug` and no `Display`, so that no log line and no error can hold it by
/// accident, and the header it becomes is marked sensitive.
pub struct Token(HeaderValue);

impl Token {
    /// The options of a call that is made with the token.
    pub(crate) fn options(&self) -> CallOptions {
        CallOptions::default().with_header(http::header::AUTHORIZATION, self.0.clone())
    }
}

impl Session {
    /// The clients over the socket of `session`. Nothing is dialled until the first call.
    #[must_use]
    pub fn new(socket: &Path) -> Self {
        Self::with_limit(socket, CALL)
    }

    /// [`Self::new`] with another time limit, for a test.
    #[must_use]
    pub fn with_limit(socket: &Path, call: Duration) -> Self {
        let c = dial(socket);
        // The limit is of the clients and not of each call, so that no call can be made without it.
        let config = || c.config().with_default_timeout(call);
        Self {
            console: ConsoleServiceClient::new(c.transport(), config()),
            sessions: SessionsServiceClient::new(c.transport(), config()),
            persons: PersonsServiceClient::new(c.transport(), config()),
        }
    }

    /// The token of the operator whose cookie this is.
    ///
    /// # Errors
    ///
    /// `REASON_SIGNED_OUT` without a cookie, and then `session` is not asked. Otherwise what `session` says: the sign-in has ended, is
    /// too weak, or this person may not use the console.
    pub async fn token(&self, cookie: Option<String>) -> Result<Token, ConnectError> {
        let Some(cookie) = cookie else {
            return Err(refuse(Reason::REASON_SIGNED_OUT));
        };
        let r = OperatorTokenRequest {
            cookie,
            ..OperatorTokenRequest::default()
        };
        let t = wait(self.console.operator_token(r)).await?.into_owned();
        let mut h = HeaderValue::from_maybe_shared(format!("Bearer {}", t.access_token))
            .map_err(|_| refuse(Reason::REASON_FAILED))?;
        h.set_sensitive(true);
        Ok(Token(h))
    }

    /// Who the operator is whose cookie this is. No token is made for it.
    ///
    /// # Errors
    ///
    /// As [`Self::token`].
    pub async fn operator(&self, cookie: Option<String>) -> Result<OperatorResponse, ConnectError> {
        let Some(cookie) = cookie else {
            return Err(refuse(Reason::REASON_SIGNED_OUT));
        };
        let r = OperatorRequest {
            cookie,
            ..OperatorRequest::default()
        };
        wait(self.console.operator(r)).await.map(|r| r.into_owned())
    }

    /// Ends the sign-in at the console, so that a copy of its cookie works no more. Without a cookie there is none, and `session` is not
    /// asked. A sign-in that policy gives no right to end (`not_ended`) gives no token either, and the browser loses its cookie as after
    /// any other sign-out.
    ///
    /// # Errors
    ///
    /// When `session` did not answer. The sign-in may still be there, and then nobody may be told that it has ended.
    pub async fn sign_out(&self, cookie: Option<String>) -> Result<(), ConnectError> {
        let Some(cookie) = cookie else {
            return Ok(());
        };
        let r = ConsoleSignOutRequest {
            cookie,
            ..ConsoleSignOutRequest::default()
        };
        let got = wait(self.console.console_sign_out(r)).await?;
        if got.into_owned().not_ended {
            tracing::warn!("policy gave no right to end a sign-in at the console");
        }
        Ok(())
    }

    /// Redeems the code of a sign-in. The value of the `Set-Cookie` header for the browser.
    ///
    /// # Errors
    ///
    /// `REASON_SIGN_IN_AGAIN` when the sign-in was too weak, so that another one helps; `REASON_SIGN_IN_FAILED` for every other refusal
    /// of the code or of the person.
    pub async fn sign_in(
        &self,
        code: String,
        redirect_uri: String,
        code_verifier: String,
    ) -> Result<String, ConnectError> {
        let r = ConsoleSignInRequest {
            code,
            redirect_uri,
            code_verifier,
            ..ConsoleSignInRequest::default()
        };
        let got = self
            .console
            .console_sign_in(r)
            .await
            .map_err(|e| of_sign_in(&e))?
            .into_owned();
        if signin::is_console_cookie(&got.set_cookie) {
            Ok(got.set_cookie)
        } else {
            tracing::error!("session gave no cookie of the console");
            Err(refuse(Reason::REASON_FAILED))
        }
    }
}

/// The answer of a call of `session`, or the refusal of the contract for the one it gave.
pub(crate) async fn wait<T>(
    call: impl Future<Output = Result<T, ConnectError>>,
) -> Result<T, ConnectError> {
    call.await.map_err(|e| of_session(&e))
}
