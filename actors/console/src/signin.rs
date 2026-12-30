//! The operator's sign-in at the console: the authorization code flow with PKCE (RFC 7636, S256) at sluis itself.
//!
//! `StartSignIn` makes a `state` and a verifier, puts both in a cookie of the console's host and gives the address of the sign-in. sluis
//! sends the browser back to the page `/callback`, which posts what came with it to `FinishSignIn`.
//!
//! - **The cookie is not sealed.** Its values are random, no script of a page can read it, and it is sent to no other host
//!   (`__Host-`, `HttpOnly`, `Secure`, `SameSite=Strict`). Whoever can read it or set it has the browser. So the console needs no right to a
//!   key.
//! - **`state`** ties the answer to the browser that asked: a code that somebody else sends the operator is refused, so nobody is signed
//!   in as another person without knowing it (REQ-SEC-003).
//! - **`iss`** must be there and be sluis (RFC 9207), which sends it with every answer.
//! - **There is no nonce.** It ties an ID token to a request, and the console gets none: `session` redeems the code and gives a cookie.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connectrpc::ConnectError;
use sluis_proto::sluis::console::v2alpha1::{FinishSignInRequest, Reason};

use crate::checks::COOKIE;
use crate::config::Console;
use crate::refuse::refuse;

/// The cookie of a sign-in that is under way.
pub const FLOW_COOKIE: &str = "__Host-sluis_console_signin";
/// How long a sign-in may take: the person can have to find a key first.
const FLOW_SECONDS: u32 = 600;
/// The length of 32 bytes in base64url.
const RANDOM_LEN: usize = 43;
/// The longest code that is passed on.
const CODE_MAX: usize = 512;

/// The attributes of both cookies. `__Host-` needs `Secure`, `Path=/` and no `Domain`.
const ATTRIBUTES: &str = "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=";

/// A sign-in that begins.
pub struct Started {
    /// Where the browser goes.
    pub url: String,
    /// The `Set-Cookie` of the sign-in under way.
    pub set_cookie: String,
}

/// 32 random bytes in base64url.
fn random() -> Result<String, ConnectError> {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| refuse(Reason::REASON_FAILED))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

fn is_random(s: &str) -> bool {
    s.len() == RANDOM_LEN && is_url_safe(s)
}

fn is_url_safe(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A value in a query. All but the unreserved characters of RFC 3986 are escaped.
fn escaped(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Begins a sign-in. `again` asks sluis for a new proof of who the person is, whatever sign-in the browser has (`prompt=login`).
///
/// # Errors
///
/// `REASON_FAILED` when the system gives no random bytes.
pub fn start(console: &Console, again: bool) -> Result<Started, ConnectError> {
    let (state, verifier) = (random()?, random()?);
    let challenge = URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()));
    let mut url = format!(
        "{}/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid&state={state}&code_challenge={challenge}&code_challenge_method=S256",
        console.issuer.trim_end_matches('/'),
        escaped(&console.client),
        escaped(&console.redirect),
    );
    if again {
        url.push_str("&prompt=login");
    }
    Ok(Started {
        url,
        set_cookie: format!("{FLOW_COOKIE}={state}.{verifier}{ATTRIBUTES}{FLOW_SECONDS}"),
    })
}

/// What came back to `/callback` is the answer to the sign-in that this browser began. The verifier for the code.
///
/// # Errors
///
/// `REASON_SIGN_IN_FAILED`: there is no sign-in under way, or the state, the issuer or the code is not right. Which one is not said.
pub fn returned(
    console: &Console,
    flow: Option<&str>,
    r: &FinishSignInRequest,
) -> Result<String, ConnectError> {
    let failed = || refuse(Reason::REASON_SIGN_IN_FAILED);
    let (state, verifier) = flow.and_then(|f| f.split_once('.')).ok_or_else(failed)?;
    if !is_random(state) || !is_random(verifier) {
        return Err(failed());
    }
    verify_slices_are_equal(state.as_bytes(), r.state.as_bytes()).map_err(|_| failed())?;
    if r.iss != console.issuer {
        return Err(failed());
    }
    if r.code.is_empty() || r.code.len() > CODE_MAX || !r.code.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(failed());
    }
    Ok(verifier.to_owned())
}

/// The `Set-Cookie` that takes a cookie of the console away.
#[must_use]
pub fn forget(name: &str) -> String {
    format!("{name}={ATTRIBUTES}0")
}

/// A `Set-Cookie` of `session` is one of the console's cookie with the attributes that keep it here. `session` makes it, so another one
/// is a fault, and is not passed on.
#[must_use]
pub fn is_console_cookie(set_cookie: &str) -> bool {
    let mut parts = set_cookie.split(';').map(str::trim);
    let named = parts
        .next()
        .and_then(|p| p.split_once('='))
        .is_some_and(|(n, v)| n == COOKIE && !v.is_empty());
    let rest: Vec<&str> = parts.collect();
    named
        && ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"]
            .iter()
            .all(|a| rest.contains(a))
        && set_cookie
            .bytes()
            .all(|b| b == b' ' || b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a failed unwrap in a test is the failure
    use super::*;
    use sluis_kit::refusal_reason;

    fn console() -> Console {
        Console::new(
            "https://sluis.example.org",
            "console",
            &["https://console.example.org/callback".into()],
        )
        .unwrap()
    }

    fn flow(s: &Started) -> String {
        let (name, rest) = s.set_cookie.split_once('=').unwrap();
        assert_eq!(name, FLOW_COOKIE);
        rest.split_once(';').unwrap().0.to_owned()
    }

    #[test]
    fn a_sign_in_begins_with_pkce_and_a_state() {
        let s = start(&console(), false).unwrap();
        let (state, verifier) = {
            let f = flow(&s);
            let (a, b) = f.split_once('.').unwrap();
            (a.to_owned(), b.to_owned())
        };
        let challenge =
            URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()));
        assert_eq!(
            s.url,
            format!(
                "https://sluis.example.org/authorize?response_type=code&client_id=console&redirect_uri=https%3A%2F%2Fconsole.example.org%2Fcallback\
                 &scope=openid&state={state}&code_challenge={challenge}&code_challenge_method=S256"
            )
        );
        assert!(!s.url.contains(&verifier));
        assert!(
            s.set_cookie
                .ends_with("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=600"),
            "{}",
            s.set_cookie
        );
        assert!(!s.set_cookie.contains("Domain"));
        // Each sign-in has its own.
        assert_ne!(flow(&s), flow(&start(&console(), false).unwrap()));
        assert_ne!(state, verifier);
    }

    #[test]
    fn again_asks_for_a_new_proof() {
        assert!(!start(&console(), false).unwrap().url.contains("prompt"));
        assert!(
            start(&console(), true)
                .unwrap()
                .url
                .ends_with("&prompt=login")
        );
    }

    #[test]
    fn an_answer_belongs_to_the_sign_in_of_this_browser() {
        let c = console();
        let f = flow(&start(&c, false).unwrap());
        let (state, verifier) = f.split_once('.').unwrap();
        let good = FinishSignInRequest {
            code: "abc.DEF-1".into(),
            state: state.into(),
            iss: c.issuer.clone(),
            ..FinishSignInRequest::default()
        };
        assert_eq!(returned(&c, Some(&f), &good).unwrap(), verifier);
        let refused = |flow: Option<&str>, r: &FinishSignInRequest, why: &str| {
            let e = returned(&c, flow, r).unwrap_err();
            assert_eq!(
                refusal_reason(&e).unwrap(),
                "REASON_SIGN_IN_FAILED",
                "{why}"
            );
        };
        refused(None, &good, "no cookie");
        let other = flow(&start(&c, false).unwrap());
        refused(Some(&other), &good, "the state of another browser");
        refused(Some(state), &good, "half a cookie");
        refused(
            Some("."),
            &FinishSignInRequest {
                state: String::new(),
                ..good.clone()
            },
            "an empty state",
        );
        refused(
            Some(&format!("a.{verifier}")),
            &FinishSignInRequest {
                state: "a".into(),
                ..good.clone()
            },
            "a short state",
        );
        refused(Some(&format!("{state}.a")), &good, "a short verifier");
        for iss in [
            "",
            "https://sluis.example.org/",
            "https://other.example.org",
        ] {
            refused(
                Some(&f),
                &FinishSignInRequest {
                    iss: iss.into(),
                    ..good.clone()
                },
                iss,
            );
        }
        for code in [
            String::new(),
            "a b".into(),
            "a\n".into(),
            "é".into(),
            "a".repeat(CODE_MAX + 1),
        ] {
            refused(
                Some(&f),
                &FinishSignInRequest {
                    code: code.clone(),
                    ..good.clone()
                },
                &code,
            );
        }
    }

    #[test]
    fn only_the_cookie_of_the_console_is_passed_on() {
        assert!(is_console_cookie(
            "__Host-sluis_console=ab.c; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900"
        ));
        for bad in [
            "",
            "__Host-sluis_console=; Path=/; Secure; HttpOnly; SameSite=Strict",
            "__Host-sluis_session=ab.c; Path=/; Secure; HttpOnly; SameSite=Strict",
            "__Host-sluis_console=ab.c; Path=/; Secure; SameSite=Strict",
            "__Host-sluis_console=ab.c; Path=/; HttpOnly; SameSite=Strict",
            "__Host-sluis_console=ab.c; Path=/; Secure; HttpOnly; SameSite=Lax",
            "__Host-sluis_console=ab.c; Secure; HttpOnly; SameSite=Strict",
            "__Host-sluis_console=ab.c; Path=/; Secure; HttpOnly; SameSite=Strict\r\nX: y",
        ] {
            assert!(!is_console_cookie(bad), "{bad:?}");
        }
        assert_eq!(
            forget(COOKIE),
            "__Host-sluis_console=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        );
    }
}
