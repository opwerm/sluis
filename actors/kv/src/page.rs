//! The page token of a listing: opaque, bound to the folder and to the person, and good for a quarter of an hour (contracts.md
//! "Pagination"). It says the last name that was given, so `kv` keeps nothing between two pages.
//!
//! The bytes are the expiry (8 bytes, seconds, big-endian), the last name, and a keyed hash over both with the store, the folder and
//! the subject. The holder of a token learns nothing from it: the last name is one they were given.
//!
//! The token of a rewrap has the same form. In place of the folder it has [`REWRAP`], and in place of the last name store@'s own page
//! token, which is good for five minutes.

use connectrpc::ConnectError;

use crate::names::invalid;
use crate::secrets::{PAGE_LABEL, Secrets};

/// How long a token is good for, in seconds.
const TTL_S: u64 = 15 * 60;
/// The length of the keyed hash at the end.
const TAG: usize = 48;
/// The longest token: the expiry, a page token of store@ (a name is shorter), and the hash.
const TOKEN_MAX: usize = 8 + 2048 + TAG;
/// What a token of a rewrap has for its folder. No folder has this name, so no listing takes the token, and no rewrap a listing's.
pub const REWRAP: &str = "//rewrap";

/// What a token is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Bound<'a> {
    pub store: &'a str,
    pub folder: &'a str,
    pub subject: &'a str,
}

/// The input of the hash: each part with its length in front, so no two lists of parts give one input.
fn input(b: Bound<'_>, expires: [u8; 8], last: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [
        b.store.as_bytes(),
        b.folder.as_bytes(),
        b.subject.as_bytes(),
        &expires,
        last,
    ] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// The token of the page after `last`, at `now` (seconds since the epoch).
///
/// # Errors
///
/// `unavailable` when key@ does not answer.
pub async fn make(
    secrets: &Secrets,
    b: Bound<'_>,
    last: &str,
    now: u64,
) -> Result<Vec<u8>, ConnectError> {
    let expires = now.saturating_add(TTL_S).to_be_bytes();
    let tag = secrets
        .mac(PAGE_LABEL, input(b, expires, last.as_bytes()))
        .await?;
    Ok([&expires, last.as_bytes(), &tag].concat())
}

/// The last name that a token names.
///
/// # Errors
///
/// `invalid_argument` for a token that is not one, is another person's or another folder's, or is too old; `unavailable` when key@
/// does not answer.
pub async fn read(
    secrets: &Secrets,
    b: Bound<'_>,
    token: &[u8],
    now: u64,
) -> Result<String, ConnectError> {
    let bad = || invalid("page_token");
    let (expires, last, tag) = split(token).ok_or_else(bad)?;
    let want = secrets.mac(PAGE_LABEL, input(b, expires, last)).await?;
    aws_lc_rs::constant_time::verify_slices_are_equal(&want, tag).map_err(|_| bad())?;
    if u64::from_be_bytes(expires) <= now {
        return Err(bad());
    }
    String::from_utf8(last.to_vec()).map_err(|_| bad())
}

fn split(token: &[u8]) -> Option<([u8; 8], &[u8], &[u8])> {
    if token.len() > TOKEN_MAX {
        return None;
    }
    let (expires, rest) = token.split_first_chunk::<8>()?;
    let (last, tag) = rest.split_at(rest.len().checked_sub(TAG)?);
    (!last.is_empty()).then_some((*expires, last, tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_has_three_parts() {
        let token = [&[0; 8][..], b"db", &[9; TAG]].concat();
        assert_eq!(split(&token), Some(([0; 8], &b"db"[..], &[9; TAG][..])));
        for bad in [
            &token[..7],
            &token[..8 + TAG],
            &[][..],
            &vec![0; TOKEN_MAX + 1],
        ] {
            assert_eq!(split(bad), None);
        }
    }

    #[test]
    fn the_hash_tells_every_part_from_every_other() {
        let b = |store, folder, subject| Bound {
            store,
            folder,
            subject,
        };
        let all = [
            input(b("dev", "a", "p-1"), [0; 8], b"x"),
            input(b("dev", "a", "p-2"), [0; 8], b"x"),
            input(b("dev", "ap", "-1"), [0; 8], b"x"),
            input(b("deva", "", "p-1"), [0; 8], b"x"),
            input(b("dev", "a", "p-1"), [1; 8], b"x"),
            input(b("dev", "a", "p-1"), [0; 8], b"y"),
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(all.iter().skip(i + 1).all(|o| o != a));
        }
    }
}
