//! The pages whose policy is not the strict one. A reply of `session` names its page with `HttpReply.page`, and `entry` gives the
//! policy of the word from the closed table below, on the one route that serves the page; a word the table does not hold is a
//! server error, never a guess, so a compromised or confused `session` cannot ask for a looser policy than the table allows.
//!
//! The two pages of a passkey, the registration page and the sign-in page, need one inline script each. It is allowed by its
//! SHA-256 hash (CSP Level 3 `script-src` hash-source), never by `'unsafe-inline'`, and a page holds no other script. The script
//! holds no data: the options of the ceremony are in an attribute of the form, as text. The page posts a form to this origin and
//! loads nothing, so everything else is denied: `default-src 'none'`, which leaves `connect-src` at none as well, and
//! `form-action 'self'`. The link of the sign-in page to the upstream is a navigation, which no directive here limits.
//! Both pages also have the one style sheet of the pages of `session`, allowed by its hash in the same way.

/// A page with a policy of its own.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Page {
    /// The Content-Security-Policy of the page.
    pub(crate) policy: &'static str,
    /// The route that serves it. On any other route the reply has the strict policy, under which the page's script does not run.
    pub(crate) route: &'static str,
}

/// The page word of the registration page.
pub(crate) const PAGE_PASSKEY: &str = "passkey";

/// The page word of the sign-in page.
pub(crate) const PAGE_PASSKEY_SIGNIN: &str = "passkey-signin";

/// The one inline script of the registration page, byte for byte: the text between `<script>` and `</script>`. `session` builds
/// the page (actors/session/internal/sessiond/passkey_routes.go, `passkeyScript`) and a Go test there compares the hash in
/// [`CSP_PASSKEY`] with the hash of the script it serves. A change of the text changes the hash: the test
/// `each_policy_holds_the_hash_of_its_script` fails until both agree.
#[cfg(test)]
const PASSKEY_SCRIPT: &str = "(function(){var f=document.forms[0],m=document.getElementById(\"message\");f.addEventListener(\"submit\",function(e){e.preventDefault();if(!window.PublicKeyCredential||!PublicKeyCredential.parseCreationOptionsFromJSON){m.textContent=\"This browser cannot make a passkey.\";return}var o;try{o=PublicKeyCredential.parseCreationOptionsFromJSON(JSON.parse(f.dataset.options))}catch(x){m.textContent=\"The passkey could not be started.\";return}navigator.credentials.create({publicKey:o}).then(function(c){f.elements.response.value=JSON.stringify(c.toJSON());f.submit()},function(){m.textContent=\"The passkey was not made. You can try again.\"})})})();";

/// The one inline script of the sign-in page, as [`PASSKEY_SCRIPT`] (passkey_signin.go, `passkeySigninScript`).
#[cfg(test)]
const PASSKEY_SIGNIN_SCRIPT: &str = "(function(){var f=document.forms[0],m=document.getElementById(\"message\");f.addEventListener(\"submit\",function(e){e.preventDefault();if(!window.PublicKeyCredential||!PublicKeyCredential.parseRequestOptionsFromJSON){m.textContent=\"This browser cannot use a passkey here. Use the other way to sign in.\";return}var o;try{o=PublicKeyCredential.parseRequestOptionsFromJSON(JSON.parse(f.dataset.options))}catch(x){m.textContent=\"The passkey could not be started. Use the other way to sign in.\";return}navigator.credentials.get({publicKey:o}).then(function(c){f.elements.response.value=JSON.stringify(c.toJSON());f.submit()},function(){m.textContent=\"The passkey was not used. You can try again, or use the other way to sign in.\"})})})();";

/// The policy of the registration page.
pub(crate) const CSP_PASSKEY: &str = "default-src 'none'; script-src 'sha256-ItJ88/dToB9XgzbCO8XUWMJ2VcXw8QjxEUZGe6QfvH0='; \
style-src 'sha256-+4DVFhz/P+dwYukxdbEZJGNpGxwYBfqBM3HEOzGT2sc='; \
frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The policy of the sign-in page.
pub(crate) const CSP_PASSKEY_SIGNIN: &str = "default-src 'none'; script-src 'sha256-kTq6li+TvmU9tEV7Hd4E1TngZcE3NMS/0XM7+RHCw8A='; \
style-src 'sha256-+4DVFhz/P+dwYukxdbEZJGNpGxwYBfqBM3HEOzGT2sc='; \
frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The page of a page word, or `None` for a word `entry` does not know.
pub(crate) fn page_of(word: &str) -> Option<&'static Page> {
    match word {
        PAGE_PASSKEY => Some(&Page {
            policy: CSP_PASSKEY,
            route: "callback",
        }),
        PAGE_PASSKEY_SIGNIN => Some(&Page {
            policy: CSP_PASSKEY_SIGNIN,
            route: "authorize",
        }),
        _ => None,
    }
}

/// Whether a response is an HTML 200: only such a reply may carry a page word.
pub(crate) fn is_html_ok(resp: &crate::handler::Reply) -> bool {
    resp.status() == http::StatusCode::OK
        && resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().starts_with("text/html"))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{SHA256, digest};
    use base64::Engine as _;

    use super::*;

    /// verifies: REQ-AUTHN-018, REQ-AUTHN-020
    #[test]
    fn each_policy_holds_the_hash_of_its_script() {
        for (name, policy, script) in [
            ("CSP_PASSKEY", CSP_PASSKEY, PASSKEY_SCRIPT),
            (
                "CSP_PASSKEY_SIGNIN",
                CSP_PASSKEY_SIGNIN,
                PASSKEY_SIGNIN_SCRIPT,
            ),
        ] {
            let hash = base64::engine::general_purpose::STANDARD
                .encode(digest(&SHA256, script.as_bytes()).as_ref());
            assert!(
                policy.contains(&format!("script-src 'sha256-{hash}';")),
                "the script changed: put script-src 'sha256-{hash}' in {name}"
            );
        }
    }

    /// Each policy allows nothing inline but the one hash, loads nothing, and posts only to this origin.
    ///
    /// verifies: REQ-AUTHN-018, REQ-AUTHN-020
    #[test]
    fn each_policy_allows_one_script_and_nothing_else() {
        for policy in [CSP_PASSKEY, CSP_PASSKEY_SIGNIN] {
            let dirs: Vec<&str> = policy.split(';').map(str::trim).collect();
            assert!(!policy.contains("unsafe-inline"), "{policy}");
            assert!(!policy.contains("unsafe-eval"), "{policy}");
            assert!(dirs.contains(&"default-src 'none'"), "{policy}");
            assert!(dirs.contains(&"form-action 'self'"), "{policy}");
            assert!(dirs.contains(&"frame-ancestors 'none'"), "{policy}");
            assert!(dirs.contains(&"base-uri 'none'"), "{policy}");
            assert!(
                !dirs.iter().any(|d| d.starts_with("connect-src")
                    || d.starts_with("img-src")
                    || d.starts_with("frame-src")),
                "{policy}"
            );
            // One style sheet, by its hash. A test of `session` compares the hash with the sheet the page has.
            let styles: Vec<&&str> = dirs.iter().filter(|d| d.starts_with("style-src")).collect();
            assert!(
                matches!(styles.as_slice(), [s] if s.starts_with("style-src 'sha256-") && s.split(' ').count() == 2),
                "{policy}"
            );
            assert_eq!(
                dirs.iter().filter(|d| d.starts_with("script-src")).count(),
                1
            );
        }
    }

    #[test]
    fn only_a_known_word_has_a_policy_on_its_own_route() {
        let of = |w: &str| page_of(w).map(|p| (p.policy, p.route));
        assert_eq!(of(PAGE_PASSKEY), Some((CSP_PASSKEY, "callback")));
        assert_eq!(
            of(PAGE_PASSKEY_SIGNIN),
            Some((CSP_PASSKEY_SIGNIN, "authorize"))
        );
        for w in [
            "",
            "Passkey",
            "passkey ",
            "passkeys",
            "passkey_signin",
            "form_post",
            "none",
            "*",
        ] {
            assert_eq!(of(w), None, "{w:?}");
        }
    }
}
