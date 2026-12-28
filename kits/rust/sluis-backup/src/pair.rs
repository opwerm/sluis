//! The wrap for a pair of an ML-KEM-1024 key and a P-384 key (ADR 0101), of an archive key and of a data key: whoever wants to open one
//! must break both. The form is atoom's, and its Go twin is `SealPair` and `OpenPair` of key@'s package `wrap`;
//! `tests/testdata/key/pair-wrap-vectors.json` holds both to the same octets.
//!
//! exporter@'s backup job wraps an archive key with this module under a `BackupPlan` of pairs. The wraps of data keys that
//! key@ makes and opens are its Go twin's. A restore opens and makes the wraps of both kinds of keys with this module.

pub use atoom_key_pair::{AgreeError, Private as PairKey};
use atoom_key_pair::{ENCAPSULATED_SIZE, OVERHEAD, P384_SIZE, Public};
use zeroize::Zeroizing;

use crate::Labels;
use crate::datakey::{DataKey, WrapContext};
use crate::error::{Error, Result};
use crate::header::Stanza;
use crate::key::{ArchiveKey, KEY, Recipient, archive, binding};
use crate::sluis::LABELS;

/// The length of the joined public pair: the ML-KEM-1024 encapsulation key, then the uncompressed P-384 point.
pub const PAIR_PUBLIC_LEN: usize = atoom_key_pair::PUBLIC_SIZE;
/// The method of a wrap for a pair: the name of atoom's form, which is bound into every wrap of it.
pub const PAIR_METHOD: &str = atoom_key_pair::FORM;
/// What the sender adds: the ML-KEM ciphertext, then an ephemeral P-384 point.
pub(crate) const ENC: usize = ENCAPSULATED_SIZE;
/// A 32-byte key and the tag of AES-256-GCM.
pub(crate) const WRAPPED: usize = KEY + OVERHEAD;

/// A recipient by the two public keys of its pair.
#[derive(Clone, Debug)]
pub struct PairRecipient {
    public: Public,
    label: String,
}

impl PairRecipient {
    /// The recipient of both public halves in one piece, 1,665 bytes: the ML-KEM-1024 encapsulation key, then the uncompressed P-384
    /// point.
    ///
    /// # Errors
    ///
    /// One of the halves is not a public key of its kind.
    pub fn from_bytes(public: &[u8]) -> Result<Self> {
        let public = Public::parse(public).map_err(|_| {
            Error::Header("a recipient's key is not a pair of an ML-KEM-1024 and a P-384 key")
        })?;
        let label = public.label();
        Ok(Self { public, label })
    }

    /// The label of the pair: SHA-256 over both public halves, 52 characters of lower-case base32. With another half it is another one.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether `stanza` is a wrap of [`PAIR_METHOD`] for this pair. An [`crate::Identity`] asks it first, and does the key agreement for
    /// no other.
    #[must_use]
    pub fn is_recipient_of(&self, stanza: &Stanza) -> bool {
        stanza.method() == PAIR_METHOD && stanza.recipient() == self.label
    }
}

impl Recipient for PairRecipient {
    fn wrap(&self, labels: &Labels, key: &ArchiveKey, boundary: &str) -> Result<Stanza> {
        let context = archive(labels, boundary, &self.label);
        let made = seal(labels.wrap, &context, self, key.as_bytes())?;
        Stanza::new(PAIR_METHOD, &self.label, made.enc, made.wrapped)
    }
}

/// Unwraps the archive key of a stanza of [`PAIR_METHOD`] with the pair `key`, whose P-384 half is behind a function, so in a card or in
/// another process. The function is asked for one key agreement, and for none when the stanza is of another method or recipient.
///
/// # Errors
///
/// [`Error::Recipient`]: the stanza is for another pair. [`Error::Unwrap`]: other labels or another boundary, or a changed wrap.
/// [`Error::Agree`]: the key agreement failed.
pub fn open_pair<A>(
    labels: &Labels,
    stanza: &Stanza,
    boundary: &str,
    key: &PairKey<A>,
) -> Result<ArchiveKey>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    if stanza.method() != PAIR_METHOD {
        return Err(Error::Unwrap);
    }
    let context = archive(labels, boundary, stanza.recipient());
    open(labels.wrap, &context, key, stanza.enc(), stanza.wrapped()).map(ArchiveKey)
}

/// A wrap of a data key for a pair. Neither part is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairWrap {
    /// The ML-KEM ciphertext and an ephemeral P-384 point, 1,665 bytes.
    pub enc: Vec<u8>,
    /// The sealed key, 48 bytes.
    pub wrapped: Vec<u8>,
}

/// Wraps a data key for a pair, whose label `context.recipient` must be.
///
/// # Errors
///
/// [`Error::Recipient`]: the context names another recipient. The library failed, or a part of the context is too long.
pub fn wrap_data_key_for_pair(
    recipient: &PairRecipient,
    key: &DataKey,
    context: &WrapContext<'_>,
) -> Result<PairWrap> {
    seal(LABELS.wrap, context, recipient, key.as_bytes())
}

/// Opens a wrap of a data key with the pair `key`, whose label `context.recipient` must be, as [`open_pair`] does for an archive key.
///
/// # Errors
///
/// [`Error::Recipient`]: the context names another recipient. [`Error::Unwrap`]: another context, or a changed wrap.
/// [`Error::Agree`]: the key agreement failed.
pub fn open_data_key_with_pair<A>(
    key: &PairKey<A>,
    enc: &[u8],
    wrapped: &[u8],
    context: &WrapContext<'_>,
) -> Result<DataKey>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    open(LABELS.wrap, context, key, enc, wrapped).map(DataKey::from_bytes)
}

/// The one wrap for a pair of an archive key and of a data key.
fn seal(
    prefix: &str,
    context: &WrapContext<'_>,
    recipient: &PairRecipient,
    key: &[u8; KEY],
) -> Result<PairWrap> {
    if context.recipient != recipient.label {
        return Err(Error::Recipient);
    }
    let made = recipient
        .public
        .seal(&binding(prefix, context)?, key)
        .map_err(refusal)?;
    Ok(PairWrap {
        enc: made.encapsulated,
        wrapped: made.sealed,
    })
}

/// The opening of [`seal`]. What is not of the form is refused before the P-384 half is asked.
fn open<A>(
    prefix: &str,
    context: &WrapContext<'_>,
    pair: &PairKey<A>,
    enc: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY]>>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    if context.recipient != pair.public().label() {
        return Err(Error::Recipient);
    }
    if enc.len() != ENC || wrapped.len() != WRAPPED {
        return Err(Error::Unwrap);
    }
    let opened = pair
        .open(&binding(prefix, context)?, enc, wrapped)
        .map_err(refusal)?;
    // `opened` is wiped when it is dropped, on the way out of either branch.
    if opened.len() != KEY {
        return Err(Error::Unwrap);
    }
    let mut key = Zeroizing::new([0; KEY]);
    key.copy_from_slice(&opened);
    Ok(key)
}

/// atoom's error as one of this crate. A key agreement that failed stays apart from a wrap that does not open.
fn refusal(e: atoom_key_pair::Error) -> Error {
    match e {
        atoom_key_pair::Error::Open => Error::Unwrap,
        atoom_key_pair::Error::Agree(why) => Error::Agree(why),
        // A key or a binding of a size that this module does not give, or a library that failed.
        _ => Error::Crypto,
    }
}

/// Whether `s` has the form of a pair's label: SHA-256 in unpadded lower-case base32, in its one spelling. The last of the 52
/// characters holds one bit of the digest, so it is `a` or `q`.
#[must_use]
pub fn is_label(s: &str) -> bool {
    s.len() == 52
        && s.bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7'))
        && s.ends_with(['a', 'q'])
}

#[cfg(test)]
mod tests;
