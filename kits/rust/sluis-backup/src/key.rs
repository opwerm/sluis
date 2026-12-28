//! The archive key, the keys made from it, and who wraps and unwraps it.

use aws_lc_rs::aead::{AES_256_GCM, RandomizedNonceKey};
use aws_lc_rs::{hkdf, hmac};
use zeroize::Zeroizing;

use crate::datakey::WrapContext;
use crate::error::{Error, Result};
use crate::header::Stanza;
use crate::{FORMAT_VERSION, Labels};

pub(crate) const KEY: usize = 32;

/// The key of one archive. It is made for that archive: [`crate::Builder::seal`] takes it and it cannot be copied, so one key does
/// not encrypt two archives. It is wiped when it is dropped.
pub struct ArchiveKey(pub(crate) Zeroizing<[u8; KEY]>);

impl std::fmt::Debug for ArchiveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ArchiveKey(..)")
    }
}

impl ArchiveKey {
    /// A new key from the library's random generator.
    ///
    /// # Errors
    ///
    /// The generator failed.
    pub fn generate() -> Result<Self> {
        let mut k = Zeroizing::new([0; KEY]);
        aws_lc_rs::rand::fill(&mut *k)?;
        Ok(Self(k))
    }

    /// A key that another component made, such as key@, or that an [`Identity`] unwrapped.
    #[must_use]
    pub fn from_bytes(key: [u8; KEY]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// The bytes of the key, for a [`Recipient`] to wrap.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY] {
        &self.0
    }

    fn derive<const N: usize>(
        &self,
        labels: &Labels,
        salt: &[u8],
        what: &str,
    ) -> Result<Zeroizing<[u8; N]>> {
        let info = format!("{}/v{FORMAT_VERSION} {what}", labels.format);
        expand(salt, &*self.0, info.as_bytes())
    }

    pub(crate) fn header_key(&self, labels: &Labels, salt: &[u8]) -> Result<hmac::Key> {
        let k = self.derive::<48>(labels, salt, "header")?;
        Ok(hmac::Key::new(hmac::HMAC_SHA384, &*k))
    }

    /// The key of the chunks. The library makes the nonce of each one: no caller may give it (ADR 0006).
    pub(crate) fn payload_key(&self, labels: &Labels, salt: &[u8]) -> Result<RandomizedNonceKey> {
        let k = self.derive::<KEY>(labels, salt, "payload")?;
        Ok(RandomizedNonceKey::new(&AES_256_GCM, &*k)?)
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA384 (RFC 5869).
fn expand<const N: usize>(salt: &[u8], secret: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    hkdf::Salt::new(hkdf::HKDF_SHA384, salt)
        .extract(secret)
        .expand(&[info], Len(N))?
        .fill(&mut *out)?;
    Ok(out)
}

/// Whoever can wrap an archive key: a public pair, or a component that wraps, such as key@.
pub trait Recipient {
    /// Wraps `key`, the key of an archive of `boundary` with the labels `labels`.
    ///
    /// # Errors
    ///
    /// The wrap failed.
    fn wrap(&self, labels: &Labels, key: &ArchiveKey, boundary: &str) -> Result<Stanza>;
}

/// The holder of a recipient's private keys: a card, a cloud key, or keys in software.
pub trait Identity {
    /// Unwraps the archive key of `stanza`, of an archive of `boundary` with the labels `labels`; None when the stanza is not for
    /// this holder, or is of a method that it does not know. It says so before it uses a key: what such a stanza holds is
    /// not for it ([`crate::pair::PairRecipient::is_recipient_of`]).
    ///
    /// # Errors
    ///
    /// The stanza is for this holder and cannot be opened.
    fn open(&self, labels: &Labels, stanza: &Stanza, boundary: &str) -> Result<Option<ArchiveKey>>;
}

/// Wraps `key` for each recipient, in order.
///
/// # Errors
///
/// A wrap failed.
pub fn wrap_for(
    labels: &Labels,
    key: &ArchiveKey,
    boundary: &str,
    recipients: &[&dyn Recipient],
) -> Result<Vec<Stanza>> {
    recipients
        .iter()
        .map(|r| r.wrap(labels, key, boundary))
        .collect()
}

/// What the wrap of an archive key is bound to, as key@ binds a data key: the boundary, no tenant, the purpose, the
/// generation (an archive key has one) and the recipient.
pub(crate) fn archive<'a>(
    labels: &'a Labels,
    boundary: &'a str,
    recipient: &'a str,
) -> WrapContext<'a> {
    WrapContext {
        boundary,
        tenant: "-",
        purpose: labels.purpose,
        generation: 1,
        recipient,
    }
}

/// What a wrap is bound to: the prefix, then the parts of the context, each text behind its length.
pub(crate) fn binding(prefix: &str, context: &WrapContext<'_>) -> Result<Vec<u8>> {
    let mut info = prefix.as_bytes().to_vec();
    let text = |info: &mut Vec<u8>, s: &str| -> Result<()> {
        let len = u16::try_from(s.len()).map_err(|_| Error::Crypto)?;
        info.extend(len.to_be_bytes());
        info.extend(s.as_bytes());
        Ok(())
    };
    let tenant = if context.tenant.is_empty() {
        "-"
    } else {
        context.tenant
    };
    text(&mut info, context.boundary)?;
    text(&mut info, tenant)?;
    text(&mut info, context.purpose)?;
    info.extend(context.generation.to_be_bytes());
    text(&mut info, context.recipient)?;
    Ok(info)
}

/// Whether `s` has the form of a recipient's fingerprint under any method: 1 to 128 characters of base64url.
pub(crate) fn is_recipient(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}
