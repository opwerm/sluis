//! Opens an archive with a **test** key held in a file, and prints a line for each item:
//! `{"address":..,"expires_at":..,"indexes":[[name,value]],"value":..,"version":..}`, the bytes in base64. For the local
//! smokes (`just local-backup-smoke`, `just local-restore-smoke`), which make the key themselves and throw it away.
//!
//! The key is a P-384 private key in PKCS#8, or the pair file of `store restore pair` (ADR 0101), which begins with `{`.
//! It is no tool for a real archive: a recipient's private key stays in its key store.
//!
//! ```text
//! cargo run -p sluis-backup --example open-with-test-key -- KEY ARCHIVE
//! ```

use std::error::Error as StdError;
use std::io::{Write, stdout};

use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sluis_backup::pair::{AgreeError, PairKey, PairRecipient, open_pair};
use sluis_backup::sluis::LABELS;
use sluis_backup::{ArchiveKey, Error, Identity, Labels, P384Recipient, Reader, Stanza, open_p384};
use zeroize::Zeroizing;

struct TestKey {
    key: PrivateKey,
    recipient: P384Recipient,
}

impl Identity for TestKey {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        // Of another recipient or another method: the reader asks the next.
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        let ephemeral = UnparsedPublicKey::new(&ECDH_P384, stanza.enc());
        agreement::agree(&self.key, ephemeral, Error::Unwrap, |secret| {
            open_p384(labels, stanza, boundary, secret).map(Some)
        })
    }
}

/// What agrees with the P-384 half of a pair.
type Agree = Box<dyn Fn(&[u8; 97]) -> Result<Zeroizing<Vec<u8>>, AgreeError>>;

struct TestPair {
    key: PairKey<Agree>,
    recipient: PairRecipient,
}

impl Identity for TestPair {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        open_pair(labels, stanza, boundary, &self.key).map(Some)
    }
}

/// The pair of a pair file: its seed and its P-384 private half. The smokes made the file a moment ago with
/// `store restore pair`, so it is not judged as `store restore` judges one.
fn pair_of(file: &[u8]) -> Result<TestPair, Box<dyn StdError>> {
    let json: serde_json::Value = serde_json::from_slice(file)?;
    let octets = |name: &str| -> Result<Zeroizing<Vec<u8>>, Box<dyn StdError>> {
        let text = json[name].as_str().ok_or("the pair file lacks a member")?;
        Ok(Zeroizing::new(STANDARD.decode(text)?))
    };
    let seed: [u8; 64] = octets("mlkem1024_seed")?
        .as_slice()
        .try_into()
        .map_err(|_| "the seed has another length")?;
    let scalar: [u8; 48] = octets("p384_private")?
        .as_slice()
        .try_into()
        .map_err(|_| "the P-384 private key has another length")?;
    let half = atoom_key_pair::Software::new(&scalar)?;
    let point = half.public_key();
    let agree: Agree = Box::new(move |peer| half.agree(peer));
    let key = PairKey::new(&seed, &point, agree)?;
    let recipient = PairRecipient::from_bytes(key.public().as_bytes())?;
    Ok(TestPair { key, recipient })
}

fn print(archive: std::fs::File, identity: &dyn Identity) -> Result<(), Box<dyn StdError>> {
    let mut reader = Reader::new(archive, &LABELS, identity)?;
    let mut out = stdout().lock();
    while let Some(item) = reader.next_item()? {
        let indexes: Vec<_> = item
            .indexes
            .iter()
            .map(|i| (i.name.as_str(), STANDARD.encode(&i.value)))
            .collect();
        let line = serde_json::json!({
            "address": item.address,
            "expires_at": item.expires_at,
            "indexes": indexes,
            "value": STANDARD.encode(&item.value),
            "version": item.version,
        });
        writeln!(out, "{line}")?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn StdError>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(key), Some(archive), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: open-with-test-key KEY ARCHIVE".into());
    };
    let key = Zeroizing::new(std::fs::read(key)?);
    let archive = std::fs::File::open(archive)?;
    if key.first() == Some(&b'{') {
        return print(archive, &pair_of(&key)?);
    }
    let key = PrivateKey::from_private_key_der(&ECDH_P384, &key)
        .map_err(|_| "the key is not a P-384 private key in PKCS#8")?;
    let public = key.compute_public_key()?;
    let der: PublicKeyX509Der<'_> = public.as_der()?;
    let recipient = P384Recipient::from_spki(der.as_ref())?;
    print(archive, &TestKey { key, recipient })
}
