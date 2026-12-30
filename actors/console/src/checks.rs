//! What every call must have before anything is done for it (REQ-SEC-003, REQ-SEC-016): the page that sends it is one of the
//! console's own host, and is of this version of the contract.
//!
//! `entry` passes these headers on as they came and vouches for none of them. It refuses a method that is not POST and a body that is
//! not JSON itself, so a form of another site does not get this far.

use connectrpc::ConnectError;
use http::HeaderMap;
use sluis_proto::sluis::console::v2alpha1::Reason;

use crate::config::Console;
use crate::refuse::refuse;

/// The header with the version of the contract that a bundle was built for.
pub const VERSION_HEADER: &str = "sluis-console-api";
/// The version that this program serves.
pub const VERSION: &str = "1";
/// The cookie of a sign-in at the console. `session` seals it and sets its attributes.
pub const COOKIE: &str = "__Host-sluis_console";
/// The largest value of a cookie that is read, as `entry` and `session` have it.
const COOKIE_MAX: usize = 4096;

/// The value of a header that is there exactly once.
fn one<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    let mut all = h.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => Some(v.as_bytes()),
        _ => None,
    }
}

/// Refuses a call that no page of the console sent, and one of a bundle of another version.
///
/// # Errors
///
/// - `REASON_NOT_ALLOWED`: the `Origin` is absent, is there twice or is not the console's, or the browser says in `Sec-Fetch-Site`
///   that the call comes from elsewhere. A browser sends `Origin` with every POST. One without `Sec-Fetch-Site` is an old browser.
/// - `REASON_REFRESH`: the version is absent or another one. It is looked at second, so a page of another host learns nothing.
pub fn page(h: &HeaderMap, console: &Console) -> Result<(), ConnectError> {
    if one(h, "origin") != Some(console.origin.as_bytes()) {
        return Err(refuse(Reason::REASON_NOT_ALLOWED));
    }
    if h.contains_key("sec-fetch-site") && one(h, "sec-fetch-site") != Some(b"same-origin") {
        return Err(refuse(Reason::REASON_NOT_ALLOWED));
    }
    if one(h, VERSION_HEADER) != Some(VERSION.as_bytes()) {
        return Err(refuse(Reason::REASON_REFRESH));
    }
    Ok(())
}

/// The value of a cookie of the request. `None` when it is absent, is there twice, or is nothing that sluis set: a value has only the
/// characters of base64url and dots.
///
/// Two values of one name mean that something other than the console set one of them, and nobody can say which is right.
#[must_use]
pub fn cookie(h: &HeaderMap, name: &str) -> Option<String> {
    match values(h, name)[..] {
        [one] => std::str::from_utf8(one)
            .ok()
            .filter(|v| shape(v))
            .map(str::to_owned),
        _ => None,
    }
}

/// Whether the browser sends a cookie of this name that [`cookie`] does not read. It sends it with every call until somebody takes it away,
/// and `entry` hands on a value that no cookie of sluis has as an empty one.
#[must_use]
pub fn bad_cookie(h: &HeaderMap, name: &str) -> bool {
    !values(h, name).is_empty() && cookie(h, name).is_none()
}

/// The values of the cookies of a name, as they came.
fn values<'a>(h: &'a HeaderMap, name: &str) -> Vec<&'a [u8]> {
    h.get_all(http::header::COOKIE)
        .iter()
        .flat_map(|header| header.as_bytes().split(|b| *b == b';'))
        .filter_map(|pair| {
            pair.trim_ascii()
                .strip_prefix(name.as_bytes())?
                .strip_prefix(b"=")
        })
        .collect()
}

fn shape(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= COOKIE_MAX
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a failed unwrap in a test is the failure
    use super::*;
    use http::HeaderValue;
    use sluis_kit::refusal_reason;

    const ORIGIN: &str = "https://console.example.org";

    fn console() -> Console {
        Console::new(
            "https://sluis.example.org",
            "console",
            &["https://console.example.org/callback".into()],
        )
        .unwrap()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.append(*n, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn reason(pairs: &[(&'static str, &str)]) -> Option<String> {
        page(&headers(pairs), &console())
            .err()
            .map(|e| refusal_reason(&e).unwrap())
    }

    #[test]
    fn a_page_of_the_console_passes() {
        assert_eq!(
            reason(&[
                ("origin", ORIGIN),
                ("sec-fetch-site", "same-origin"),
                (VERSION_HEADER, "1")
            ]),
            None
        );
        // An old browser does not say where a call comes from.
        assert_eq!(reason(&[("origin", ORIGIN), (VERSION_HEADER, "1")]), None);
    }

    #[test]
    fn a_page_of_another_host_does_not() {
        let not = Some("REASON_NOT_ALLOWED".to_owned());
        let v = (VERSION_HEADER, "1");
        assert_eq!(reason(&[v]), not, "no Origin");
        assert_eq!(
            reason(&[("origin", ORIGIN), ("origin", ORIGIN), v]),
            not,
            "two"
        );
        for other in [
            "null",
            "",
            "http://console.example.org",
            "https://console.example.org:8443",
            "https://console.example.org/",
            "https://sluis.example.org",
            "https://a.console.example.org",
            "https://console.example.org.attacker.example",
            "HTTPS://CONSOLE.EXAMPLE.ORG",
        ] {
            assert_eq!(reason(&[("origin", other), v]), not, "{other}");
        }
        for site in ["cross-site", "same-site", "none", "", "Same-Origin"] {
            assert_eq!(
                reason(&[("origin", ORIGIN), ("sec-fetch-site", site), v]),
                not,
                "{site}"
            );
        }
        assert_eq!(
            reason(&[
                ("origin", ORIGIN),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-site", "cross-site"),
                v
            ]),
            not,
            "both"
        );
        // It is not told that its version is wrong as well.
        assert_eq!(reason(&[("origin", "https://other.example")]), not);
    }

    #[test]
    fn a_bundle_of_another_version_is_told_to_load_again() {
        let again = Some("REASON_REFRESH".to_owned());
        assert_eq!(reason(&[("origin", ORIGIN)]), again);
        for v in ["", "0", "2", "1 ", "01"] {
            assert_eq!(
                reason(&[("origin", ORIGIN), (VERSION_HEADER, v)]),
                again,
                "{v:?}"
            );
        }
        assert_eq!(
            reason(&[
                ("origin", ORIGIN),
                (VERSION_HEADER, "1"),
                (VERSION_HEADER, "2")
            ]),
            again
        );
    }

    #[test]
    fn a_cookie_is_read_once_and_only_in_its_shape() {
        let headers = |lines: &[&str]| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append("cookie", HeaderValue::from_bytes(l.as_bytes()).unwrap());
            }
            h
        };
        let get = |lines: &[&str]| cookie(&headers(lines), COOKIE);
        let bad_one = |lines: &[&str]| bad_cookie(&headers(lines), COOKIE);
        assert_eq!(
            get(&["__Host-sluis_console=ab.C-_9"]).as_deref(),
            Some("ab.C-_9")
        );
        assert_eq!(
            get(&["x=1; __Host-sluis_console=ab.c", "y=2"]).as_deref(),
            Some("ab.c")
        );
        assert!(!bad_one(&["x=1; __Host-sluis_console=ab.c", "y=2"]));
        // There is none.
        for none in [
            &["x=1"][..],
            &["__Host-sluis_console"],
            &["sluis_console=ab.c"],
            &["__host-sluis_console=ab.c"],
            &["__Host-sluis_console_signin=ab.c"],
        ] {
            assert_eq!((get(none), bad_one(none)), (None, false), "{none:?}");
        }
        // There is one, or two, and it is no good.
        for bad in [
            &["__Host-sluis_console="][..],
            &["__Host-sluis_console=ab.c; __Host-sluis_console=ab.c"],
            &["__Host-sluis_console=ab.c", "__Host-sluis_console=ab.d"],
            &["__Host-sluis_console=\"ab.c\""],
            &["__Host-sluis_console=a b"],
            &["__Host-sluis_console=a=b"],
            &["__Host-sluis_console=\u{e9}"],
        ] {
            assert_eq!((get(bad), bad_one(bad)), (None, true), "{bad:?}");
        }
        assert!(get(&[&format!("{COOKIE}={}", "a".repeat(COOKIE_MAX))]).is_some());
        assert_eq!(
            get(&[&format!("{COOKIE}={}", "a".repeat(COOKIE_MAX + 1))]),
            None
        );
    }
}
