//! Canonical JSON (RFC 8785): the header, the manifest and every item have exactly one spelling.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Bytes, as JSON has them here: standard base64 with padding, the Protobuf JSON mapping.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct B64(pub Vec<u8>);

impl Serialize for B64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64(&self.0))
    }
}

impl<'de> Deserialize<'de> for B64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = std::borrow::Cow::<'de, str>::deserialize(d)?;
        unbase64(&s)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("not base64"))
    }
}

pub fn base64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

/// Reads standard base64, in its one canonical spelling.
pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

pub fn base64url(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            // Writing to a String does not fail.
            let _ = write!(s, "{x:02x}");
            s
        })
}

pub fn is_sha384_hex(s: &str) -> bool {
    s.len() == 96 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The canonical bytes of `v`, or None when it has no canonical form (a number past 2^53).
pub fn canonical<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).ok()
}

/// Reads `b` as a `T` in its canonical form. Another spelling of the same value (a space, another order, an escape that is not
/// needed, a key twice) is refused, so that what was checked and what a second reader sees are the same.
pub fn parse<T: DeserializeOwned + Serialize>(b: &[u8]) -> Result<T, &'static str> {
    let v: T = serde_json::from_slice(b).map_err(|_| "is not the JSON of this format")?;
    if canonical(&v).as_deref() == Some(b) {
        Ok(v)
    } else {
        Err("is not canonical JSON (RFC 8785)")
    }
}
