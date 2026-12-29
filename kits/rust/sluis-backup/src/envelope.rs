//! The sealed envelope of an item in the store, opened under its data key (`docs/reference/store-api.md`): `0x01 |
//! purpose | u32 generation | 12-byte nonce | ciphertext | tag`, AES-256-GCM, bound to the item's full address.

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use zeroize::Zeroizing;

use crate::datakey::DataKey;
use crate::error::{Error, Result};

const VERSION: u8 = 0x01;
const PREFIX: &[u8] = b"sluis-seal-v1";
/// Version, purpose and generation.
const HEADER: usize = 6;
const TAG: usize = 16;

/// The code of the purpose of an audit record.
pub const EVIDENCE: u8 = 2;
/// The code of the purpose of a KV secret.
pub const SECRET: u8 = 7;
/// The code of the purpose of a value of a program outside sluis. The store holds none; the program keeps it.
pub const PROGRAM: u8 = 8;

/// The address an envelope is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Address<'a> {
    pub boundary: &'a str,
    /// Empty, or `-`, when the address has none.
    pub tenant: &'a str,
    pub kind: &'a str,
    pub id: &'a str,
}

/// The clear header of an envelope. It is not authenticated until the envelope is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub purpose: u8,
    pub generation: u32,
}

/// Reads the header: the purpose and the generation say which data key opens the envelope.
///
/// # Errors
///
/// [`Error::Envelope`]: too short, or another version.
pub fn envelope_header(envelope: &[u8]) -> Result<EnvelopeHeader> {
    match envelope {
        [VERSION, purpose, a, b, c, d, rest @ ..] if rest.len() >= NONCE_LEN + TAG => {
            Ok(EnvelopeHeader {
                purpose: *purpose,
                generation: u32::from_be_bytes([*a, *b, *c, *d]),
            })
        }
        _ => Err(Error::Envelope),
    }
}

/// Opens an envelope of `purpose` at `address`.
///
/// # Errors
///
/// [`Error::Envelope`]: another key, purpose or address, or a changed byte.
pub fn open_envelope(
    key: &DataKey,
    envelope: &[u8],
    purpose: u8,
    address: &Address<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    let header = envelope_header(envelope)?;
    if header.purpose != purpose {
        return Err(Error::Envelope);
    }
    let mut aad = PREFIX.to_vec();
    aad.extend([VERSION, header.purpose]);
    aad.extend(header.generation.to_be_bytes());
    let tenant = if address.tenant.is_empty() {
        "-"
    } else {
        address.tenant
    };
    for part in [address.boundary, tenant, address.kind, address.id] {
        let len = u16::try_from(part.len()).map_err(|_| Error::Envelope)?;
        aad.extend(len.to_be_bytes());
        aad.extend(part.as_bytes());
    }
    let (nonce, sealed) = envelope[HEADER..].split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Envelope)?;
    let mut text = Zeroizing::new(sealed.to_vec());
    let len = RandomizedNonceKey::new(&AES_256_GCM, key.as_bytes())?
        .open_in_place(nonce, Aad::from(aad), &mut text)
        .map_err(|_| Error::Envelope)?
        .len();
    text.truncate(len);
    Ok(text)
}
