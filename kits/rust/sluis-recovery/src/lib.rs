//! Opens ritueel's file `recovery-software.age`, version 1: a recovery pair in software that is locked with a passphrase
//! (<https://github.com/opwerm/ritueel/blob/main/docs/reference/recovery-software.md>). ADR 0102 has the decision and the reasons.
//!
//! The file is of the format `age` (<https://age-encryption.org/v1>), and this crate reads the one form of it that ritueel writes: one
//! recipient of the type `scrypt`, not armoured, at most 8 KiB. Any other age file is refused, also one that `age` opens. It never
//! writes such a file, and it does not know what the content means.
//!
//! **scrypt and ChaCha20-Poly1305 are outside the approved set of ADR 0006.** They are a named exception for this file alone, so only
//! `store restore prepare` uses this crate, on the operator's machine. All primitives are those of AWS-LC.
//!
//! [`open`] judges what can be judged without the passphrase before it asks for it. No octet of the content is returned before the
//! whole file was checked.
#![deny(clippy::undocumented_unsafe_blocks, unsafe_op_in_unsafe_fn)]

mod memory;
mod scrypt;

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hkdf::{self, HKDF_SHA256};
use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use zeroize::Zeroizing;

use scrypt::Cost;

/// The most octets of the file.
const FILE_MAX: usize = 8 * 1024;
/// The most octets of the content. The format cuts a content into chunks of 64 KiB, so here there is always one, the last.
const CONTENT_MAX: usize = 4 * 1024;
/// The least work factor. The greatest is that of [`Cost`].
const LEAST: u32 = 18;

const PASSPHRASE_MIN_CHARACTERS: usize = 15;
const PASSPHRASE_MAX: usize = 1024;

const VERSION_LINE: &[u8] = b"age-encryption.org/v1";
const ARMOUR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const SCRYPT_LABEL: &[u8] = b"age-encryption.org/v1/scrypt";

const SALT: usize = 16;
const TAG: usize = 16;
const FILE_KEY: usize = 16;
const WRAPPED: usize = FILE_KEY + TAG;
const MAC: usize = 32;
const NONCE: usize = 16;

/// Why a file was not opened. No text holds a part of the file, of the passphrase or of the content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the recovery file is larger than 8 KiB")]
    TooLarge,
    #[error("the recovery file is armoured, and only the binary file that ritueel writes is read")]
    Armoured,
    #[error("the recovery file is not of version 1 of the age format")]
    Version,
    #[error("the recovery file has a first recipient that is not a passphrase (scrypt)")]
    Recipient,
    #[error("the recovery file has more than one recipient")]
    Recipients,
    #[error("the recovery file has a scrypt line without exactly a salt and a work factor")]
    Arguments,
    #[error("the recovery file has a salt that is not 16 octets in canonical base64")]
    Salt,
    #[error("the recovery file has a work factor that is not a decimal number in its short form")]
    WorkFactor,
    #[error(
        "the recovery file has a wrapped file key that is not 32 octets in canonical base64 on one line"
    )]
    WrappedKey,
    #[error(
        "the recovery file has a header that does not end with a line of its MAC, 32 octets in canonical base64"
    )]
    MacLine,
    #[error("the recovery file is cut short: its content is not whole")]
    CutShort,
    #[error("the recovery file has an empty content")]
    Empty,
    #[error("the recovery file has a content of more than 4 KiB")]
    ContentTooLarge,
    #[error("the recovery file is locked too weakly: scrypt needs a work factor of at least 18")]
    TooWeak,
    #[error(
        "the recovery file asks for more than is spent on opening it: scrypt with a work factor of at most 22"
    )]
    TooCostly,
    /// Seen before the passphrase is asked for.
    #[error(
        "opening the recovery file takes a little more than {} MiB of memory, and {} MiB are available", .needed >> 20, .available >> 20
    )]
    TooLittleMemory { needed: u64, available: u64 },
    #[error(
        "the passphrase cannot be that of a recovery file: it has 15 characters to 1024 octets of UTF-8 and no control character"
    )]
    Passphrase,
    /// The library failed for want of memory, so nothing is known about the passphrase.
    #[error(
        "the recovery file was not opened: the {} MiB of memory for it could not be had; the passphrase was not tried", .needed >> 20
    )]
    NoMemory { needed: u64 },
    #[error(
        "the recovery file does not open: a wrong passphrase, or its salt, work factor or wrapped file key was changed"
    )]
    NotOpened,
    #[error("the recovery file is damaged: the passphrase is right, and the header was changed")]
    HeaderDamaged,
    #[error(
        "the recovery file is damaged: the passphrase is right, and the content was changed or cut off"
    )]
    ContentDamaged,
    #[error("the cryptographic library failed")]
    Library,
}

impl From<Unspecified> for Error {
    fn from(_: Unspecified) -> Self {
        Self::Library
    }
}

/// Opens the file and gives its content. `ask` gives the passphrase, as UTF-8 without the end of its line. It is called once, and only
/// for a file whose form and cost are accepted. The passphrase is used as it is: nothing is trimmed or normalised.
///
/// # Errors
///
/// An [`Error`], or the error of `ask`.
pub fn open<E: From<Error>>(
    file: &[u8],
    ask: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, E>,
) -> Result<Zeroizing<Vec<u8>>, E> {
    open_from(file, LEAST, memory::available, ask)
}

/// [`open`] from another least work factor and with another view of the memory, for the tests.
fn open_from<E: From<Error>>(
    file: &[u8],
    least: u32,
    available: impl FnOnce() -> Option<u64>,
    ask: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, E>,
) -> Result<Zeroizing<Vec<u8>>, E> {
    let sealed = Sealed::read(file, least)?;
    let needed = sealed.cost.memory();
    if let Some(available) = available().filter(|octets| *octets < needed) {
        return Err(Error::TooLittleMemory { needed, available }.into());
    }
    let passphrase = ask()?;
    if !may_be_a_passphrase(&passphrase) {
        return Err(Error::Passphrase.into());
    }
    Ok(sealed.open(&passphrase)?)
}

/// ritueel's rule for a passphrase, but for one part: ritueel also takes no format character (the category Cf), and here such a passphrase
/// is only a wrong one.
fn may_be_a_passphrase(octets: &[u8]) -> bool {
    octets.len() <= PASSPHRASE_MAX
        && std::str::from_utf8(octets).is_ok_and(|text| {
            text.chars().count() >= PASSPHRASE_MIN_CHARACTERS && !text.chars().any(char::is_control)
        })
}

/// A file whose form and cost are accepted. Nothing in it is authentic yet.
struct Sealed<'a> {
    salt: [u8; SALT],
    cost: Cost,
    /// The file key, sealed under the key that scrypt gives.
    wrapped: [u8; WRAPPED],
    /// What the MAC covers: the header, up to and with the three hyphens of its last line.
    header: &'a [u8],
    mac: [u8; MAC],
    payload: Payload<'a>,
}

impl<'a> Sealed<'a> {
    fn read(file: &'a [u8], least: u32) -> Result<Self, Error> {
        if file.len() > FILE_MAX {
            return Err(Error::TooLarge);
        }
        if file.starts_with(ARMOUR) {
            return Err(Error::Armoured);
        }
        let (version, rest) = line(file).ok_or(Error::Version)?;
        if version != VERSION_LINE {
            return Err(Error::Version);
        }

        let (stanza, rest) = line(rest).ok_or(Error::Recipient)?;
        let mut arguments = stanza
            .strip_prefix(b"-> ")
            .ok_or(Error::Recipient)?
            .split(|c| *c == b' ');
        if arguments.next() != Some(b"scrypt") {
            return Err(Error::Recipient);
        }
        let (Some(salt), Some(factor), None) =
            (arguments.next(), arguments.next(), arguments.next())
        else {
            return Err(Error::Arguments);
        };
        let salt = decoded(salt).ok_or(Error::Salt)?;
        let factor = work_factor(factor).ok_or(Error::WorkFactor)?;
        // One line: 32 octets are 43 characters, and a stanza ends with its first line of fewer than 64.
        let (wrapped, rest) = line(rest).ok_or(Error::WrappedKey)?;
        let wrapped = decoded(wrapped).ok_or(Error::WrappedKey)?;

        if rest.starts_with(b"->") {
            return Err(Error::Recipients);
        }
        let (mac, after) = mac_line(rest).ok_or(Error::MacLine)?;
        let header = &file[..file.len() - rest.len() + MAC_MARK.len()];
        let payload = Payload::read(after)?;

        if factor < least {
            return Err(Error::TooWeak);
        }
        let cost = Cost::of(factor).ok_or(Error::TooCostly)?;
        Ok(Self {
            salt,
            cost,
            wrapped,
            header,
            mac,
            payload,
        })
    }

    fn open(&self, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let file_key = self.file_key(passphrase)?;
        check_header(&file_key, self.header, &self.mac)?;
        self.payload.open(&file_key)
    }

    fn file_key(&self, passphrase: &[u8]) -> Result<FileKey, Error> {
        let mut salt = [0; scrypt::SALT];
        let (label, own) = salt.split_at_mut(SCRYPT_LABEL.len());
        label.copy_from_slice(SCRYPT_LABEL);
        own.copy_from_slice(&self.salt);
        let key = scrypt::derive(passphrase, &salt, self.cost).ok_or(Error::NoMemory {
            needed: self.cost.memory(),
        })?;
        let key = UnboundKey::new(&CHACHA20_POLY1305, &key[..])?;
        let mut buffer = Zeroizing::new(self.wrapped);
        let opened = unsealed(key, [0; 12], &mut buffer[..]).ok_or(Error::NotOpened)?;
        let mut file_key = Zeroizing::new([0; FILE_KEY]);
        file_key.copy_from_slice(opened);
        Ok(file_key)
    }
}

type FileKey = Zeroizing<[u8; FILE_KEY]>;

/// What stands after the header: a nonce and one chunk, sealed.
struct Payload<'a> {
    nonce: &'a [u8; NONCE],
    chunk: &'a [u8],
}

impl<'a> Payload<'a> {
    fn read(octets: &'a [u8]) -> Result<Self, Error> {
        let (nonce, chunk) = octets.split_first_chunk().ok_or(Error::CutShort)?;
        match chunk.len().checked_sub(TAG) {
            None => Err(Error::CutShort),
            Some(0) => Err(Error::Empty),
            Some(content) if content > CONTENT_MAX => Err(Error::ContentTooLarge),
            Some(_) => Ok(Self { nonce, chunk }),
        }
    }

    /// The content. It is opened as the first chunk that is also the last, so a file that was cut at the end of a chunk does not open,
    /// and neither does one with something after its end.
    fn open(&self, file_key: &FileKey) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key: UnboundKey = derived(file_key, self.nonce, b"payload", &CHACHA20_POLY1305)?;
        // The number of the chunk, 11 octets, and 1 for the last one.
        let mut nonce = [0; 12];
        nonce[11] = 1;
        let mut content = Zeroizing::new(self.chunk.to_vec());
        let len = unsealed(key, nonce, &mut content)
            .ok_or(Error::ContentDamaged)?
            .len();
        content.truncate(len);
        Ok(content)
    }
}

/// Compares the MAC of the header, in constant time.
fn check_header(file_key: &FileKey, header: &[u8], mac: &[u8; MAC]) -> Result<(), Error> {
    let key: hmac::Key = derived(file_key, b"", b"header", hmac::HMAC_SHA256)?;
    hmac::verify(&key, header, mac).map_err(|_| Error::HeaderDamaged)
}

/// A key that HKDF-SHA-256 makes of the file key.
fn derived<L: hkdf::KeyType, K: for<'k> From<hkdf::Okm<'k, L>>>(
    file_key: &FileKey,
    salt: &[u8],
    info: &[u8],
    length: L,
) -> Result<K, Error> {
    let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(&file_key[..]);
    Ok(K::from(prk.expand(&[info], length)?))
}

/// Opens in place what ChaCha20-Poly1305 sealed; `None` when it was not sealed so.
fn unsealed(key: UnboundKey, nonce: [u8; 12], buffer: &mut [u8]) -> Option<&mut [u8]> {
    let nonce = Nonce::assume_unique_for_key(nonce);
    LessSafeKey::new(key)
        .open_in_place(nonce, Aad::empty(), buffer)
        .ok()
}

/// The first line, without its end, and what stands after it. A line ends with a line feed alone.
fn line(octets: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = octets.iter().position(|c| *c == b'\n')?;
    Some((&octets[..end], &octets[end + 1..]))
}

const MAC_MARK: &[u8] = b"---";

/// The MAC of the last line of a header, and what stands after the line.
fn mac_line(octets: &[u8]) -> Option<([u8; MAC], &[u8])> {
    let (line, after) = line(octets)?;
    let mac = line.strip_prefix(MAC_MARK)?.strip_prefix(b" ")?;
    Some((decoded(mac)?, after))
}

/// N octets in base64 without padding. Another spelling of the same octets is refused.
fn decoded<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    STANDARD_NO_PAD.decode(text).ok()?.try_into().ok()
}

/// A decimal number without a sign and without leading zeros. One that is too large for the type is far too costly anyway.
fn work_factor(text: &[u8]) -> Option<u32> {
    if !matches!(text.first(), Some(b'1'..=b'9')) || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?;
    Some(text.parse().unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests;
