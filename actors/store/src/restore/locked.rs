//! A private key file that is locked with a passphrase: PKCS#8 `EncryptedPrivateKeyInfo` (RFC 5958, section 3) with
//! PBES2 (RFC 8018, section 6.2), PBKDF2 and AES-256-CBC, in PEM or DER.
//!
//! The scheme and its cost are judged when the file is read, before a passphrase is asked for: nothing weaker than the
//! floor is opened, and a file cannot ask for more time than the ceiling. No other key derivation is accepted: scrypt is
//! outside the approved set of ADR 0006.
//!
//! The formats are read by RustCrypto's `pkcs8` and `pkcs5`. PBKDF2 and AES are `aws-lc-rs`'s.

use std::num::NonZeroU32;

use aws_lc_rs::cipher::{AES_256, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2;
use pkcs8::EncryptedPrivateKeyInfoRef;
use pkcs8::der::asn1::AnyRef;
use pkcs8::der::{Decode as _, Tag, Tagged as _, pem};
use pkcs8::pkcs5::pbes2;
use sluis_kit::cli::Refused;
use zeroize::Zeroizing;

/// The least and the most rounds of PBKDF2.
const PBKDF2_MIN_ROUNDS: u32 = 600_000;
const PBKDF2_MAX_ROUNDS: u32 = 10_000_000;
/// The key of AES-256.
const KEY_LEN: usize = 32;

const NOT_ACCEPTED: &str = "--identity: the key file is locked in a way that is not accepted: PKCS#8 with PBES2, PBKDF2 and \
                            AES-256-CBC is needed";
const TOO_WEAK: &str = "--identity: the key file is locked too weakly: PBKDF2 needs HMAC-SHA-256 or stronger and 600000 \
                        rounds";
const TOO_COSTLY: &str = "--identity: the key file asks for more than is spent on opening it: at most 10000000 rounds of \
                          PBKDF2";
const NOT_OPENED: &str =
    "--identity: the key file does not open: a wrong passphrase, or no P-384 private key inside";

/// A locked key file whose scheme is accepted.
pub(super) struct Locked {
    algorithm: pbkdf2::Algorithm,
    rounds: NonZeroU32,
    salt: Vec<u8>,
    iv: [u8; 16],
    ciphertext: Vec<u8>,
}

/// Whether the bytes of a key file say that it is locked, whatever its scheme. An unlocked PKCS#8 key begins with its
/// version number; a locked one begins with the identifier of its encryption.
pub(super) fn is_locked(file: &[u8]) -> bool {
    if file.starts_with(b"-----BEGIN ") {
        return file.starts_with(b"-----BEGIN ENCRYPTED ");
    }
    AnyRef::from_der(file)
        .is_ok_and(|any| any.tag() == Tag::Sequence && any.value().first() == Some(&0x30))
}

impl Locked {
    /// Reads a locked key file and judges its scheme.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a file that is not of the accepted form, or whose cost is below the floor or above the ceiling.
    pub(super) fn read(file: &[u8]) -> Result<Self, Refused> {
        let refused = |why: &str| Refused(why.into());
        let decoded;
        let der = if file.starts_with(b"-----BEGIN ") {
            let (label, der) = pem::decode_vec(file).map_err(|_| refused(NOT_ACCEPTED))?;
            if label != "ENCRYPTED PRIVATE KEY" {
                return Err(refused(NOT_ACCEPTED));
            }
            decoded = der;
            &decoded[..]
        } else {
            file
        };
        let info = EncryptedPrivateKeyInfoRef::from_der(der).map_err(|_| refused(NOT_ACCEPTED))?;
        let parameters = info
            .encryption_algorithm
            .pbes2()
            .ok_or_else(|| refused(NOT_ACCEPTED))?;
        let pbes2::EncryptionScheme::Aes256Cbc { iv } = parameters.encryption else {
            return Err(refused(NOT_ACCEPTED));
        };
        if parameters
            .kdf
            .key_length()
            .is_some_and(|n| usize::from(n) != KEY_LEN)
        {
            return Err(refused(NOT_ACCEPTED));
        }
        let pbes2::Kdf::Pbkdf2(kdf) = &parameters.kdf else {
            return Err(refused(NOT_ACCEPTED));
        };
        let (algorithm, rounds) = pbkdf2_cost(kdf.prf, kdf.iteration_count)?;
        Ok(Self {
            algorithm,
            rounds,
            salt: kdf.salt.as_ref().to_vec(),
            iv,
            ciphertext: info.encrypted_data.as_bytes().to_vec(),
        })
    }

    /// The private key in the file, in PKCS#8 DER. It is wiped when it is dropped, and so is the key derived from the
    /// passphrase.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the passphrase does not open the file.
    pub(super) fn open(&self, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, Refused> {
        let not_opened = || Refused(NOT_OPENED.into());
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        pbkdf2::derive(
            self.algorithm,
            self.rounds,
            &self.salt,
            passphrase,
            &mut key[..],
        );
        let cipher = UnboundCipherKey::new(&AES_256, &key[..])
            .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
            .map_err(|_| not_opened())?;
        let mut buffer = Zeroizing::new(self.ciphertext.clone());
        let len = cipher
            .decrypt(
                &mut buffer,
                DecryptionContext::Iv128(FixedLength::from(self.iv)),
            )
            .map_err(|_| not_opened())?
            .len();
        buffer.truncate(len);
        Ok(buffer)
    }

    /// The sentence of a wrong passphrase, for a file that opens to something else than the key that is wanted.
    pub(super) fn not_opened() -> Refused {
        Refused(NOT_OPENED.into())
    }
}

fn pbkdf2_cost(
    prf: pbes2::Pbkdf2Prf,
    rounds: u32,
) -> Result<(pbkdf2::Algorithm, NonZeroU32), Refused> {
    let refused = |why: &str| Refused(why.into());
    let algorithm = match prf {
        pbes2::Pbkdf2Prf::HmacWithSha256 => pbkdf2::PBKDF2_HMAC_SHA256,
        pbes2::Pbkdf2Prf::HmacWithSha384 => pbkdf2::PBKDF2_HMAC_SHA384,
        pbes2::Pbkdf2Prf::HmacWithSha512 => pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return Err(refused(TOO_WEAK)),
    };
    if rounds > PBKDF2_MAX_ROUNDS {
        return Err(refused(TOO_COSTLY));
    }
    NonZeroU32::new(rounds)
        .filter(|_| rounds >= PBKDF2_MIN_ROUNDS)
        .map(|rounds| (algorithm, rounds))
        .ok_or_else(|| refused(TOO_WEAK))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aws_lc_rs::agreement::{ECDH_P384, PrivateKey};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;

    /// A throw-away key, made and locked for these tests alone; its passphrase is `throw-away passphrase`.
    ///
    /// Made with OpenSSL 3.5.5:
    /// `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 | openssl pkcs8 -topk8 -v2 aes-256-cbc
    /// -v2prf hmacWithSHA256 -iter 600000`, the body of its PEM here.
    const BY_OPENSSL_PBKDF2: &str = "MIIBJTBgBgkqhkiG9w0BBQ0wUzAyBgkqhkiG9w0BBQwwJQQQMOYKm8sjQJU3Qqsp6OccWgIDCSfAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBBcy/HmnQqJx1DpRbbUuTGiBIHAGF2OlpToLX2B+BL0eqF+qciEcYlkw7bMjirEHfNhCZwAItQS54pONZvY91hEii8jN5mgetpBG8ruwhhdEJp8oj0FbT1LMw5epfBSkQZL9EgtBFimTqL/vK0SocOnHzv8zABuByjimOlS/W9j+rdQo4ghrIKrnUpUUlVXgu9WPGig92+/h1gV4YJ7MIq7yW9MX9bDqMflWBuycZldI0XHlyJFXbZfrzKXb5nOShyqEcny0KdDH8BBLcbOL3im0WR9";

    /// The same, locked with scrypt at N=131072, r=8, p=1, which is not accepted. The file was put together from `openssl kdf SCRYPT` (with `maxmem_bytes`), `openssl enc -aes-256-cbc` and
    /// `openssl asn1parse -genconf`.
    const BY_OPENSSL_SCRYPT: &str = "MIIBDTBYBgkqhkiG9w0BBQ0wSzAqBgkrBgEEAdpHBAswHQQQpPDH/3UYD6877vh4bnLtNgIDAgAAAgEIAgEBMB0GCWCGSAFlAwQBKgQQqT29MkaE6jXaoTEIEkVS9gSBsLI5TkRVLoHdrhuEgUGL2D8pVKnKJT4HXAGDH3GT+axJkGUpMlm18ur6VpFXaOg//+R+RlLl1XJHbylQPwN/2aLG07zBlsEaWl5rfleVjkP9xrEc4eRCD8ujOg4MCwoJ+uBP6FXJmBQueRQod4S9GGEnQLdQTEe+bFuwixd+lxSB6KnuUJkuQJCu+5WiM7nJK+h3B6Wm3k89RqA5KnXOBwF5jpEuwiH8avd6wcrHThC0";

    const PASSPHRASE: &[u8] = b"throw-away passphrase";

    fn opens(vector: &str) {
        let der = STANDARD.decode(vector).unwrap();
        let armoured =
            pkcs8::der::pem::encode_string("ENCRYPTED PRIVATE KEY", pkcs8::LineEnding::LF, &der)
                .unwrap();
        for file in [&der[..], armoured.as_bytes()] {
            assert!(is_locked(file));
            let locked = Locked::read(file).unwrap();
            let key = locked.open(PASSPHRASE).unwrap();
            PrivateKey::from_private_key_der(&ECDH_P384, &key).unwrap();
            let why = locked.open(b"another").unwrap_err();
            assert_eq!(why.0, NOT_OPENED);
        }
    }

    /// verifies: REQ-BACKUP-088
    #[test]
    fn a_file_of_openssl_with_pbkdf2_opens() {
        opens(BY_OPENSSL_PBKDF2);
    }

    /// verifies: REQ-BACKUP-088
    #[test]
    fn a_file_of_openssl_with_scrypt_is_refused() {
        let der = STANDARD.decode(BY_OPENSSL_SCRYPT).unwrap();
        let armoured =
            pkcs8::der::pem::encode_string("ENCRYPTED PRIVATE KEY", pkcs8::LineEnding::LF, &der)
                .unwrap();
        for file in [&der[..], armoured.as_bytes()] {
            assert!(is_locked(file));
            let why = Locked::read(file).err().map(|e| e.0);
            assert_eq!(why.as_deref(), Some(NOT_ACCEPTED));
        }
    }

    #[test]
    fn pbkdf2_needs_its_hash_and_its_rounds() {
        use pbes2::Pbkdf2Prf::{
            HmacWithSha1, HmacWithSha224, HmacWithSha256, HmacWithSha384, HmacWithSha512,
        };
        let why = |prf, rounds| pbkdf2_cost(prf, rounds).err().map(|e| e.0);
        for prf in [HmacWithSha256, HmacWithSha384, HmacWithSha512] {
            assert_eq!(why(prf, 600_000), None);
            assert_eq!(why(prf, 10_000_000), None);
            assert_eq!(why(prf, 599_999).as_deref(), Some(TOO_WEAK));
            assert_eq!(why(prf, 0).as_deref(), Some(TOO_WEAK));
            assert_eq!(why(prf, 10_000_001).as_deref(), Some(TOO_COSTLY));
        }
        for prf in [HmacWithSha1, HmacWithSha224] {
            assert_eq!(why(prf, 1_000_000).as_deref(), Some(TOO_WEAK));
        }
    }
}
