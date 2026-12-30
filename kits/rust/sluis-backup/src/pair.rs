//! The wrap for a pair of an ML-KEM-1024 key and a P-384 key (ADR 0101), of an archive key and of a data key: whoever wants to open one
//! must break both. The forms are atoom's.
//!
//! An archive key has the form without a maker ([`PAIR_METHOD`]): exporter@'s backup job makes it with public keys alone. A data key has the
//! form that proves its maker ([`DATA_KEY_FORM`]): it opens only under the pair that sealed it. The Go twin of that one is `SealPair` and
//! `OpenPair` of key@'s package `wrap`, and `tests/testdata/key/pair-wrap-vectors.json` holds both to the same octets. A restore opens
//! both, and makes wraps of data keys.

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
/// The method of a wrap of an archive key for a pair: the name of atoom's form, which is bound into every wrap of it.
pub const PAIR_METHOD: &str = atoom_key_pair::FORM;
/// The form of a wrap of a data key, as a `DataKeyWrap` says it. It is the one form that is made and opened.
pub const DATA_KEY_FORM: &str = atoom_key_pair::FORM_PROVEN;
/// The form of the item that stands for a data key itself. It holds no key.
pub const DATA_KEY_ITEM_FORM: &str = "sluis-data-key-v1";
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

/// Wraps a data key, as the pair `maker`, for a pair, whose label `context.recipient` must be. The maker's P-384 half is asked for one
/// agreement.
///
/// # Errors
///
/// [`Error::Recipient`]: the context names another recipient. [`Error::Agree`]: the key agreement failed. The library failed, or a part of
/// the context is too long.
pub fn wrap_data_key_for_pair<A>(
    maker: &PairKey<A>,
    recipient: &PairRecipient,
    key: &DataKey,
    context: &WrapContext<'_>,
) -> Result<PairWrap>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    if context.recipient != recipient.label {
        return Err(Error::Recipient);
    }
    let made = maker
        .seal_to(
            &recipient.public,
            &binding(LABELS.wrap, context)?,
            key.as_bytes(),
        )
        .map_err(refusal)?;
    Ok(made.into())
}

/// Opens a wrap of a data key that the pair `maker` made, with the pair `key`, whose label `context.recipient` must be. The caller takes the
/// maker from a configuration that it trusts and never from where the wrap lies. The P-384 half is asked for two agreements, and for none
/// when a part has another length.
///
/// # Errors
///
/// [`Error::Recipient`]: the context names another recipient. [`Error::Unwrap`]: another context, another maker, or a changed wrap.
/// [`Error::Agree`]: the key agreement failed.
pub fn open_data_key_with_pair<A>(
    key: &PairKey<A>,
    maker: &PairRecipient,
    enc: &[u8],
    wrapped: &[u8],
    context: &WrapContext<'_>,
) -> Result<DataKey>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    fits(context, key, enc, wrapped)?;
    let opened = key
        .open_from(&maker.public, &binding(LABELS.wrap, context)?, enc, wrapped)
        .map_err(refusal)?;
    sized(&opened).map(DataKey::from_bytes)
}

/// The wrap of an archive key.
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
    Ok(made.into())
}

impl From<atoom_key_pair::Sealed> for PairWrap {
    fn from(made: atoom_key_pair::Sealed) -> Self {
        Self {
            enc: made.encapsulated,
            wrapped: made.sealed,
        }
    }
}

/// The opening of [`seal`].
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
    fits(context, pair, enc, wrapped)?;
    let opened = pair
        .open(&binding(prefix, context)?, enc, wrapped)
        .map_err(refusal)?;
    sized(&opened)
}

/// What is not of the form, or is for another pair, is refused before the P-384 half is asked.
fn fits<A>(context: &WrapContext<'_>, pair: &PairKey<A>, enc: &[u8], wrapped: &[u8]) -> Result<()>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    if context.recipient != pair.public().label() {
        return Err(Error::Recipient);
    }
    if enc.len() != ENC || wrapped.len() != WRAPPED {
        return Err(Error::Unwrap);
    }
    Ok(())
}

/// The key that was opened, which the caller's buffer wipes when it is dropped.
fn sized(opened: &[u8]) -> Result<Zeroizing<[u8; KEY]>> {
    if opened.len() != KEY {
        return Err(Error::Unwrap);
    }
    let mut key = Zeroizing::new([0; KEY]);
    key.copy_from_slice(opened);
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
