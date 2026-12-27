//! The archive key, the keys made from it, and its wrap for a recipient.

use aws_lc_rs::aead::{AES_256_GCM, RandomizedNonceKey};
use aws_lc_rs::agreement::{
    ECDH_P384, ParsedPublicKey, ParsedPublicKeyFormat, PrivateKey, UnparsedPublicKey, agree,
};
use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrap};
use aws_lc_rs::{digest, hkdf, hmac};
use zeroize::Zeroizing;

use crate::datakey::WrapContext;
use crate::error::{Error, Result};
use crate::header::Stanza;
use crate::json::base64url;
use crate::{FORMAT_VERSION, Labels};

/// The method of a wrap for a P-384 key: the scheme in which key@ wraps a data key (ADR 0006 "DataKeyWrap").
pub const P384_METHOD: &str = "ECDH-P384-HKDF-SHA384-A256KW";
/// The SubjectPublicKeyInfo of an uncompressed P-384 point: this prefix length, then the point.
const SPKI: usize = 120;
const POINT: usize = 97;
pub(crate) const KEY: usize = 32;
/// A 32-byte key under AES key wrap (RFC 3394).
const WRAPPED: usize = KEY + 8;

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

/// Whoever can wrap an archive key: a public key, or a component that wraps, such as key@.
pub trait Recipient {
    /// Wraps `key`, the key of an archive of `boundary` with the labels `labels`.
    ///
    /// # Errors
    ///
    /// The wrap failed.
    fn wrap(&self, labels: &Labels, key: &ArchiveKey, boundary: &str) -> Result<Stanza>;
}

/// The holder of a recipient's private key: a card, a cloud key, or a key in software.
pub trait Identity {
    /// Unwraps the archive key of `stanza`, of an archive of `boundary` with the labels `labels`; None when the stanza is not for
    /// this key, or is of a method that this holder does not know. It says so before it uses the key: what such a stanza holds is
    /// not for it ([`P384Recipient::is_recipient_of`]).
    ///
    /// # Errors
    ///
    /// The stanza is for this key and cannot be opened.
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

/// A recipient by its P-384 public key.
#[derive(Clone, Debug)]
pub struct P384Recipient {
    point: Vec<u8>,
    thumbprint: String,
}

impl P384Recipient {
    /// The recipient of a public key in SubjectPublicKeyInfo (DER), as a `BackupPlan` lists it.
    ///
    /// # Errors
    ///
    /// Not a P-384 public key.
    pub fn from_spki(der: &[u8]) -> Result<Self> {
        let bad = Error::Header("a recipient's key is not a P-384 public key");
        if der.len() != SPKI {
            return Err(bad);
        }
        match ParsedPublicKey::try_from(UnparsedPublicKey::new(&ECDH_P384, der)) {
            Ok(k) if k.format() == ParsedPublicKeyFormat::X509 => {}
            _ => return Err(bad),
        }
        let point = der[SPKI - POINT..].to_vec();
        let thumbprint = thumbprint(&point);
        Ok(Self { point, thumbprint })
    }

    /// The RFC 7638 thumbprint of the key.
    #[must_use]
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Whether `stanza` is a wrap of [`P384_METHOD`] for this key. An [`Identity`] asks it first, and does the ECDH for no other.
    #[must_use]
    pub fn is_recipient_of(&self, stanza: &Stanza) -> bool {
        stanza.method() == P384_METHOD && stanza.recipient() == self.thumbprint
    }
}

impl Recipient for P384Recipient {
    fn wrap(&self, labels: &Labels, key: &ArchiveKey, boundary: &str) -> Result<Stanza> {
        let ephemeral = PrivateKey::generate(&ECDH_P384)?;
        let context = archive(labels, boundary, &self.thumbprint);
        let (enc, wrapped) = wrap_key(labels.wrap, &context, &ephemeral, self, key.as_bytes())?;
        Stanza::new(P384_METHOD, &self.thumbprint, enc, wrapped)
    }
}

/// Unwraps the archive key of a stanza of [`P384_METHOD`] from the shared secret that the recipient's private key makes with
/// [`Stanza::enc`], a SEC1 uncompressed point. The private key stays in its key store: only the ECDH is done there.
///
/// # Errors
///
/// [`Error::Unwrap`]: another secret, labels, boundary or recipient, or a changed wrap.
pub fn open_p384(
    labels: &Labels,
    stanza: &Stanza,
    boundary: &str,
    secret: &[u8],
) -> Result<ArchiveKey> {
    if stanza.method() != P384_METHOD || stanza.wrapped().len() != WRAPPED {
        return Err(Error::Unwrap);
    }
    let context = archive(labels, boundary, stanza.recipient());
    unwrap_key(labels.wrap, &context, secret, stanza.wrapped()).map(ArchiveKey)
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

/// Wraps `key` for `recipient` with the ephemeral key `ephemeral`; returns the ephemeral public point and the wrap. The one
/// wrap of an archive key and of a data key.
pub(crate) fn wrap_key(
    prefix: &str,
    context: &WrapContext<'_>,
    ephemeral: &PrivateKey,
    recipient: &P384Recipient,
    key: &[u8; KEY],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let enc = ephemeral.compute_public_key()?.as_ref().to_vec();
    let peer = UnparsedPublicKey::new(&ECDH_P384, &recipient.point);
    let wrapped = agree(ephemeral, peer, Error::Crypto, |secret| {
        let mut out = vec![0; WRAPPED];
        kek(prefix, context, secret)?.wrap(key, &mut out)?;
        Ok(out)
    })?;
    Ok((enc, wrapped))
}

/// The unwrap of [`wrap_key`], from the shared secret.
pub(crate) fn unwrap_key(
    prefix: &str,
    context: &WrapContext<'_>,
    secret: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY]>> {
    if wrapped.len() != WRAPPED {
        return Err(Error::Unwrap);
    }
    let mut key = Zeroizing::new([0; KEY]);
    // The library wants room for the whole wrapped key.
    let mut out = Zeroizing::new([0; WRAPPED]);
    let plain = kek(prefix, context, secret)?
        .unwrap(wrapped, &mut *out)
        .map_err(|_| Error::Unwrap)?;
    if plain.len() != KEY {
        return Err(Error::Unwrap);
    }
    key.copy_from_slice(plain);
    Ok(key)
}

/// The key-encryption key of a wrap of [`P384_METHOD`], bound to its context.
fn kek(prefix: &str, context: &WrapContext<'_>, secret: &[u8]) -> Result<AesKek> {
    let k = expand::<KEY>(&[], secret, &binding(prefix, context)?)?;
    Ok(AesKek::new(&AES_256, &*k)?)
}

/// What a wrap of either method is bound to: the prefix, then the parts of the context, each text behind its length.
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

/// The RFC 7638 thumbprint of a SEC1 uncompressed P-384 point.
fn thumbprint(point: &[u8]) -> String {
    let (x, y) = point[1..].split_at((POINT - 1) / 2);
    let jwk = format!(
        r#"{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}}"#,
        base64url(x),
        base64url(y)
    );
    base64url(digest::digest(&digest::SHA256, jwk.as_bytes()).as_ref())
}

/// Whether `s` has the form of a recipient's fingerprint under any method: 1 to 128 characters of base64url. A thumbprint is one.
pub(crate) fn is_recipient(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

/// Whether `s` has the form of a thumbprint: SHA-256 in unpadded base64url, in its one spelling.
pub(crate) fn is_thumbprint(s: &str) -> bool {
    use base64::Engine;
    s.len() == 43
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .is_ok()
}
