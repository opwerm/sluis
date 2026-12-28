//! The private keys of a pair (ADR 0101) in one file: a recovery pair that is held in software, or the pair that
//! `store restore pair` makes for one restore.
//!
//! The content is one JSON object in canonical form (RFC 8785) with no line end, at most 4 KiB, with these members and no
//! other: `version` 1, `mlkem1024_seed` (64 octets, the seed of FIPS 203), `p384_private` (48 octets, big-endian),
//! `mlkem1024` (1,568 octets) and `p384` (97 octets, an uncompressed point), the octets in standard base64 with padding.
//! It is the content of ritueel's file of a recovery pair in software, which is locked with a passphrase. [`read`] takes
//! octets and not a path, so that it also reads what `sluis-recovery` opens.
//!
//! No refusal holds a part of the content, not even the name of a member that is not known.

use std::fmt;

use anyhow::anyhow;
use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::rand;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use sluis_backup::pair::{AgreeError, PairKey, PairRecipient};
use sluis_kit::cli::Refused;
use zeroize::Zeroizing;

use super::source::P384Key;

/// The most octets of the content.
const MAX: usize = 4 * 1024;
const SEED: usize = 64;
const SCALAR: usize = 48;
const POINT: usize = 97;
const ENCAPSULATION_KEY: usize = 1568;

/// The members with octets and their lengths, in the order of the canonical form. `version` stands after them.
const MEMBERS: [(&str, usize); 4] = [
    ("mlkem1024", ENCAPSULATION_KEY),
    ("mlkem1024_seed", SEED),
    ("p384", POINT),
    ("p384_private", SCALAR),
];

const TOO_LARGE: &str = "is larger than 4 KiB";
const NOT_CANONICAL: &str = "is not canonical JSON (RFC 8785) of the members of a pair";
const VERSION: &str = "has another version than 1";
const REPEATED: &str = "has a member twice";
const UNKNOWN: &str = "has a member that a pair file does not have";
const MISSING: &str = "lacks a member";
const SCALAR_RANGE: &str = "has a p384_private that is zero or not below the order of the curve";
const OTHER_P384: &str = "has a p384 that is not the public half of its p384_private";
const OTHER_MLKEM: &str = "has an mlkem1024 that is not the public half of its mlkem1024_seed";

fn refused(why: &str) -> anyhow::Error {
    Refused(format!("--identity: the pair file {why}")).into()
}

/// What agrees with the P-384 half of a pair.
type Agree =
    Box<dyn Fn(&[u8; POINT]) -> Result<Zeroizing<Vec<u8>>, AgreeError> + Send + Sync + 'static>;

/// A pair in software, with both private halves. It has no `Debug`.
pub(super) struct Pair {
    pub(super) key: PairKey<Agree>,
    pub(super) recipient: PairRecipient,
    /// The P-384 half alone: what was closed to it before there was a pair is opened with it, as key@ does.
    pub(super) half: P384Key,
}

impl Pair {
    fn of(seed: &[u8; SEED], half: P384Key) -> anyhow::Result<Self> {
        let private = half.shared();
        let point = private
            .compute_public_key()
            .map_err(|_| anyhow!("the public half of the pair cannot be made"))?;
        let agree: Agree = Box::new(move |peer| {
            agreement::agree(
                &private,
                UnparsedPublicKey::new(&ECDH_P384, peer),
                AgreeError::from("the key agreement failed"),
                |secret| Ok(Zeroizing::new(secret.to_vec())),
            )
        });
        let key = PairKey::new(seed, point.as_ref(), agree)
            .map_err(|_| anyhow!("the pair cannot be made of its halves"))?;
        let recipient = PairRecipient::from_bytes(key.public().as_bytes())
            .map_err(|_| anyhow!("the public half of the pair cannot be read"))?;
        Ok(Self {
            key,
            recipient,
            half,
        })
    }
}

/// Whether a file is meant as a pair file: it begins as the canonical JSON object does. No key file in DER or PEM begins so.
pub(super) fn is_pair_file(file: &[u8]) -> bool {
    file.first() == Some(&b'{')
}

/// The members of the object as they stand in the file. Nothing is copied: a string that would have to be is refused.
#[derive(Default)]
struct Members<'a> {
    version: Option<Value>,
    octets: [Option<&'a str>; MEMBERS.len()],
    repeated: bool,
    unknown: bool,
}

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members<'de>, A::Error> {
                let mut m = Members::default();
                while let Some(name) = map.next_key::<&'de str>()? {
                    if let Some(i) = MEMBERS.iter().position(|(n, _)| *n == name) {
                        m.repeated |= m.octets[i].replace(map.next_value()?).is_some();
                    } else if name == "version" {
                        m.repeated |= m.version.replace(map.next_value()?).is_some();
                    } else {
                        map.next_value::<IgnoredAny>()?;
                        m.unknown = true;
                    }
                }
                Ok(m)
            }
        }
        d.deserialize_map(Object)
    }
}

/// The one spelling of the content, of the base64 of its members in the order of [`MEMBERS`].
fn spelled(octets: [&str; MEMBERS.len()]) -> Zeroizing<Vec<u8>> {
    // Room for all of it from the start: a buffer that grows leaves a copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX + 64));
    for (i, ((name, _), text)) in MEMBERS.iter().zip(octets).enumerate() {
        out.push(if i == 0 { b'{' } else { b',' });
        for part in ["\"", name, "\":\"", text, "\""] {
            out.extend_from_slice(part.as_bytes());
        }
    }
    out.extend_from_slice(b",\"version\":1}");
    out
}

/// The octets of a member, which must have its length.
fn decoded(i: usize, text: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let (name, len) = MEMBERS[i];
    let mut out = Zeroizing::new(Vec::with_capacity(base64::decoded_len_estimate(text.len())));
    if STANDARD.decode_vec(text, &mut out).is_err() || out.len() != len {
        return Err(refused(&format!(
            "has a member {name} that is not {len} octets in base64 with padding"
        )));
    }
    Ok(out)
}

/// Reads the content of a pair file.
///
/// # Errors
///
/// [`Refused`], each with its own words: larger than 4 KiB; not canonical; another version; a repeated, unknown or missing
/// member; a member of another length; a P-384 private key of zero or not below the order of the curve; a public half that
/// is not that of its private one.
pub(super) fn read(content: &[u8]) -> anyhow::Result<Pair> {
    if content.len() > MAX {
        return Err(refused(TOO_LARGE));
    }
    // No canonical spelling of the members has an escape. The JSON reader would write such a string to a buffer of its own.
    if content.contains(&b'\\') {
        return Err(refused(NOT_CANONICAL));
    }
    let members: Members<'_> =
        serde_json::from_slice(content).map_err(|_| refused(NOT_CANONICAL))?;
    // The version first: another one may have other members.
    if members.version.as_ref().is_some_and(|v| *v != 1) {
        return Err(refused(VERSION));
    }
    if members.repeated {
        return Err(refused(REPEATED));
    }
    if members.unknown {
        return Err(refused(UNKNOWN));
    }
    let (Some(_), [Some(mlkem), Some(seed), Some(point), Some(scalar)]) =
        (&members.version, members.octets)
    else {
        return Err(refused(MISSING));
    };
    if *spelled([mlkem, seed, point, scalar]) != *content {
        return Err(refused(NOT_CANONICAL));
    }
    let (mlkem, seed) = (decoded(0, mlkem)?, decoded(1, seed)?);
    let (point, scalar) = (decoded(2, point)?, decoded(3, scalar)?);

    let private =
        PrivateKey::from_private_key(&ECDH_P384, &scalar).map_err(|_| refused(SCALAR_RANGE))?;
    let mut raw = Zeroizing::new([0; SEED]);
    raw.copy_from_slice(&seed);
    let pair = Pair::of(&raw, P384Key::of(private)?)?;
    let public = pair.key.public();
    if public.p384() != point.as_slice() {
        return Err(refused(OTHER_P384));
    }
    if public.mlkem1024() != mlkem.as_slice() {
        return Err(refused(OTHER_MLKEM));
    }
    Ok(pair)
}

/// Makes a pair from random octets of the library's generator, each half of its own, and gives the content of its file.
///
/// # Errors
///
/// The generator or the library failed.
pub(super) fn make() -> anyhow::Result<(Zeroizing<Vec<u8>>, Pair)> {
    let no_random = |_| anyhow!("the random generator failed");
    let mut seed = Zeroizing::new([0; SEED]);
    rand::fill(&mut *seed).map_err(no_random)?;
    let mut scalar = Zeroizing::new([0; SCALAR]);
    let mut private = None;
    // A value of zero or not below the order is thrown away. One in 2^190 is, so the bound is for a broken library.
    for _ in 0..8 {
        rand::fill(&mut *scalar).map_err(no_random)?;
        private = PrivateKey::from_private_key(&ECDH_P384, &*scalar).ok();
        if private.is_some() {
            break;
        }
    }
    let private = private.ok_or_else(|| anyhow!("no P-384 key can be made"))?;
    let made = Pair::of(&seed, P384Key::of(private)?)?;
    let public = made.key.public();
    let (mlkem, seed) = (text(public.mlkem1024())?, text(&*seed)?);
    let (point, scalar) = (text(public.p384())?, text(&*scalar)?);
    let content = spelled([&mlkem, &seed, &point, &scalar]);
    // What is written is what a restore reads.
    let read = read(&content)?;
    Ok((content, read))
}

/// The base64 of octets, in a buffer that has its length from the start.
fn text(octets: &[u8]) -> anyhow::Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(vec![0; octets.len().div_ceil(3) * 4]);
    STANDARD
        .encode_slice(octets, &mut out)
        .map_err(|_| anyhow!("the pair file cannot be written"))?;
    String::from_utf8(std::mem::take(&mut *out))
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("the pair file cannot be written"))
}

#[cfg(test)]
mod tests;
