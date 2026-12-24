//! The names of a request (kv.proto "Names"), checked before anything is asked of another actor.

use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use sluis_kit::refusal;

/// The most characters of the name of a store.
const STORE_MAX: usize = 32;
/// The most segments of a path, and the most bytes in all.
const SEGMENTS_MAX: usize = 16;
const PATH_MAX: usize = 512;
/// The length of a request id.
const REQUEST_ID: std::ops::RangeInclusive<usize> = 16..=64;

/// The name of a store: 1 to 32 characters of `a-z`, `0-9`, `-` and `_`, and not `-` alone, which stands for no scope
/// (ADR 0086).
#[must_use]
pub fn store_ok(s: &str) -> bool {
    s != "-"
        && (1..=STORE_MAX).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

/// A path: 1 to 16 segments of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, joined by `/`, at most 512 bytes in all, and no segment
/// that is empty, `.` or `..`.
#[must_use]
pub fn path_ok(p: &str) -> bool {
    p.len() <= PATH_MAX
        && p.split('/').count() <= SEGMENTS_MAX
        && p.split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// A folder: a path, or empty for the top of the store.
#[must_use]
pub fn folder_ok(p: &str) -> bool {
    p.is_empty() || path_ok(p)
}

/// The id a client chose for one write: 16 to 64 characters of `A-Z`, `a-z`, `0-9` and `-`.
#[must_use]
pub fn request_id_ok(s: &str) -> bool {
    REQUEST_ID.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A request that does not fit the contract: the path of the field, never its value.
#[must_use]
pub fn invalid(path: &str) -> ConnectError {
    refusal(ErrorCode::InvalidArgument, "schema", path)
}

/// The folders above a path, the top of the store first: `""`, `a` and `a/b` for `a/b/c`.
#[must_use]
pub fn ancestors(path: &str) -> Vec<&str> {
    let mut out = vec![""];
    out.extend(path.match_indices('/').map(|(at, _)| &path[..at]));
    out
}

/// The name directly below `folder` that `path` is or lies under: the last segment of a secret of the folder, or the next
/// segment with a `/` behind it for a secret deeper down. `None` for a path that is not below the folder.
#[must_use]
pub fn child(folder: &str, path: &str) -> Option<String> {
    let rest = if folder.is_empty() {
        path
    } else {
        path.strip_prefix(folder)?.strip_prefix('/')?
    };
    match rest.split_once('/') {
        Some((first, _)) => Some(format!("{first}/")),
        None if rest.is_empty() => None,
        None => Some(rest.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// verifies: REQ-KV-013
    #[test]
    fn a_path_has_at_most_16_segments_and_512_bytes() {
        let segments = |n: usize| vec!["s"; n].join("/");
        assert!(path_ok(&segments(16)));
        assert!(!path_ok(&segments(17)));
        assert!(path_ok(&"x".repeat(512)));
        assert!(!path_ok(&"x".repeat(513)));
    }

    #[test]
    fn a_name_outside_the_contract_is_refused() {
        for ok in ["a", "Team/a.b_c-9", ".hidden", "a/...", "-/_"] {
            assert!(path_ok(ok), "{ok}");
        }
        for bad in [
            "", "/", "/a", "a/", "a//b", ".", "a/..", "a/./b", "a b", "a\n", "é", "a@b", "a%2f",
        ] {
            assert!(!path_ok(bad), "{bad:?}");
        }
        assert!(folder_ok("") && folder_ok("a/b") && !folder_ok("a/"));
        for ok in ["dev", "a-b_9", "a-b", "-a", "--", &"x".repeat(32)] {
            assert!(store_ok(ok), "{ok}");
        }
        for bad in ["", "-", "Dev", "a.b", "a/b", &"x".repeat(33)] {
            assert!(!store_ok(bad), "{bad:?}");
        }
        for ok in ["0123456789abcdef", &"A-".repeat(32)] {
            assert!(request_id_ok(ok), "{ok}");
        }
        for bad in ["", "0123456789abcde", &"a".repeat(65), "0123456789abcde_"] {
            assert!(!request_id_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_folders_above_a_path_and_the_name_below_a_folder() {
        assert_eq!(ancestors("a"), [""]);
        assert_eq!(ancestors("a/b/c"), ["", "a", "a/b"]);
        assert_eq!(child("", "a").as_deref(), Some("a"));
        assert_eq!(child("", "a/b").as_deref(), Some("a/"));
        assert_eq!(child("a", "a/b/c").as_deref(), Some("b/"));
        assert_eq!(child("a/b", "a/b/c").as_deref(), Some("c"));
        assert_eq!(child("a", "ab/c"), None);
        assert_eq!(child("a", "a"), None);
    }
}
