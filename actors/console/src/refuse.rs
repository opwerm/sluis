//! The reasons of the contract (`sluis.console.v2alpha1.Reason`), each with its one Connect code, and what a refusal of `session`
//! becomes.
//!
//! The reason travels as the word of the `Refusal` detail. `entry` takes it from there, for this service alone, and writes the
//! `Problem` of the contract. The text of an error of `session` goes no further than this file.

use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use sluis_kit::{refusal, refusal_reason};
use sluis_proto::sluis::console::v2alpha1::Reason;

/// The Connect code of a reason. Its HTTP status is the one that the contract names beside the reason.
const fn code(reason: Reason) -> ErrorCode {
    match reason {
        Reason::REASON_SIGNED_OUT => ErrorCode::Unauthenticated,
        Reason::REASON_SIGN_IN_AGAIN
        | Reason::REASON_NOT_ALLOWED
        | Reason::REASON_SIGN_IN_FAILED => ErrorCode::PermissionDenied,
        Reason::REASON_GONE => ErrorCode::NotFound,
        Reason::REASON_OUTDATED | Reason::REASON_SELF | Reason::REASON_REFRESH => {
            ErrorCode::FailedPrecondition
        }
        Reason::REASON_INVALID => ErrorCode::InvalidArgument,
        Reason::REASON_BUSY => ErrorCode::ResourceExhausted,
        Reason::REASON_UNAVAILABLE => ErrorCode::Unavailable,
        Reason::REASON_FAILED | Reason::REASON_UNSPECIFIED => ErrorCode::Internal,
    }
}

/// The refusal with a reason, and nothing else.
#[must_use]
pub fn refuse(reason: Reason) -> ConnectError {
    refusal(code(reason), buffa::Enumeration::proto_name(&reason), "")
}

/// The installation declares no console.
#[must_use]
pub fn no_console() -> ConnectError {
    refusal(
        ErrorCode::Unimplemented,
        buffa::Enumeration::proto_name(&Reason::REASON_FAILED),
        "",
    )
}

/// What a refusal of `session` is for a page. `session` has more words than the contract, and tells in some of them more than a page
/// may hear: that a person does not exist is said as "not allowed".
#[must_use]
pub fn of_session(e: &ConnectError) -> ConnectError {
    let word = refusal_reason(e);
    let reason = match (e.code, word.as_deref()) {
        (ErrorCode::Unauthenticated, _) => Reason::REASON_SIGNED_OUT,
        (ErrorCode::PermissionDenied, Some("step_up")) => Reason::REASON_SIGN_IN_AGAIN,
        // The guard of the socket refused the console itself: the installation is wrong, and no operator can help it.
        (ErrorCode::PermissionDenied, Some("caller" | "call_graph")) => Reason::REASON_FAILED,
        (ErrorCode::PermissionDenied, _) | (ErrorCode::NotFound, Some("person")) => {
            Reason::REASON_NOT_ALLOWED
        }
        (ErrorCode::NotFound, Some("session" | "passkey")) => Reason::REASON_GONE,
        (ErrorCode::FailedPrecondition, Some("handle" | "list")) => Reason::REASON_OUTDATED,
        (ErrorCode::FailedPrecondition, Some("self")) => Reason::REASON_SELF,
        // Another change came between the reading and the write: the page reads again.
        (ErrorCode::Aborted, _) => Reason::REASON_OUTDATED,
        (ErrorCode::InvalidArgument, _) => Reason::REASON_INVALID,
        (ErrorCode::ResourceExhausted, _) => Reason::REASON_BUSY,
        (ErrorCode::Unavailable | ErrorCode::DeadlineExceeded | ErrorCode::Canceled, _) => {
            Reason::REASON_UNAVAILABLE
        }
        _ => Reason::REASON_FAILED,
    };
    if matches!(reason, Reason::REASON_UNAVAILABLE | Reason::REASON_FAILED) {
        // The code and the word are from closed lists; the message is not read.
        tracing::warn!(
            code = e.code.as_str(),
            word = word.as_deref().unwrap_or(""),
            "session did not do a call"
        );
    }
    refuse(reason)
}

/// What a refusal of `session` to redeem a code is for a page. One that another sign-in can help is told apart, and nothing else is.
#[must_use]
pub fn of_sign_in(e: &ConnectError) -> ConnectError {
    match (e.code, refusal_reason(e).as_deref()) {
        (ErrorCode::PermissionDenied, Some("step_up" | "caller" | "call_graph")) => of_session(e),
        (
            ErrorCode::PermissionDenied | ErrorCode::InvalidArgument | ErrorCode::Unauthenticated,
            _,
        ) => refuse(Reason::REASON_SIGN_IN_FAILED),
        _ => of_session(e),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a failed unwrap in a test is the failure
    use super::*;

    /// The status that the contract names beside each reason.
    #[test]
    fn a_reason_has_the_status_of_the_contract() {
        for (reason, status) in [
            (Reason::REASON_SIGNED_OUT, 401),
            (Reason::REASON_SIGN_IN_AGAIN, 403),
            (Reason::REASON_NOT_ALLOWED, 403),
            (Reason::REASON_GONE, 404),
            (Reason::REASON_OUTDATED, 400),
            (Reason::REASON_SELF, 400),
            (Reason::REASON_INVALID, 400),
            (Reason::REASON_REFRESH, 400),
            (Reason::REASON_SIGN_IN_FAILED, 403),
            (Reason::REASON_BUSY, 429),
            (Reason::REASON_UNAVAILABLE, 503),
            (Reason::REASON_FAILED, 500),
        ] {
            let e = refuse(reason);
            assert_eq!(e.code.http_status().as_u16(), status, "{reason:?}");
            assert_eq!(refusal_reason(&e).unwrap(), format!("{reason:?}"));
        }
        assert_eq!(no_console().code.http_status().as_u16(), 501);
    }

    #[test]
    fn every_word_of_session_has_its_reason() {
        use ErrorCode as C;
        for (code, word, want) in [
            (C::Unauthenticated, "cookie", "REASON_SIGNED_OUT"),
            (C::Unauthenticated, "token", "REASON_SIGNED_OUT"),
            (C::PermissionDenied, "step_up", "REASON_SIGN_IN_AGAIN"),
            (C::PermissionDenied, "rule", "REASON_NOT_ALLOWED"),
            (C::PermissionDenied, "client", "REASON_NOT_ALLOWED"),
            (C::PermissionDenied, "caller", "REASON_FAILED"),
            (C::PermissionDenied, "call_graph", "REASON_FAILED"),
            (C::NotFound, "person", "REASON_NOT_ALLOWED"),
            (C::NotFound, "session", "REASON_GONE"),
            (C::NotFound, "passkey", "REASON_GONE"),
            (C::NotFound, "", "REASON_FAILED"),
            (C::FailedPrecondition, "handle", "REASON_OUTDATED"),
            (C::FailedPrecondition, "list", "REASON_OUTDATED"),
            (C::FailedPrecondition, "self", "REASON_SELF"),
            (C::FailedPrecondition, "console", "REASON_FAILED"),
            (C::FailedPrecondition, "audience", "REASON_FAILED"),
            (C::FailedPrecondition, "confirmation", "REASON_FAILED"),
            (C::Aborted, "hold", "REASON_OUTDATED"),
            (C::InvalidArgument, "reason", "REASON_INVALID"),
            (C::ResourceExhausted, "", "REASON_BUSY"),
            (C::Unavailable, "store", "REASON_UNAVAILABLE"),
            (C::DeadlineExceeded, "", "REASON_UNAVAILABLE"),
            (C::Internal, "claims", "REASON_FAILED"),
            (C::Unimplemented, "", "REASON_FAILED"),
        ] {
            let e = of_session(&refusal(code, word, "a.field"));
            assert_eq!(refusal_reason(&e).unwrap(), want, "{code:?} {word}");
            assert!(!format!("{e:?}").contains("a.field"), "{e:?}");
        }
    }

    #[test]
    fn a_code_that_is_refused_is_a_failed_sign_in() {
        use ErrorCode as C;
        for (code, word, want) in [
            (C::PermissionDenied, "sign_in", "REASON_SIGN_IN_FAILED"),
            (C::PermissionDenied, "rule", "REASON_SIGN_IN_FAILED"),
            (C::InvalidArgument, "code", "REASON_SIGN_IN_FAILED"),
            (C::PermissionDenied, "step_up", "REASON_SIGN_IN_AGAIN"),
            (C::PermissionDenied, "caller", "REASON_FAILED"),
            (C::FailedPrecondition, "console", "REASON_FAILED"),
            (C::Unavailable, "store", "REASON_UNAVAILABLE"),
        ] {
            let e = of_sign_in(&refusal(code, word, ""));
            assert_eq!(refusal_reason(&e).unwrap(), want, "{code:?} {word}");
        }
    }
}
