//! Opens an archive with a **test** key held in a file, and prints a line for each item:
//! `{"address":..,"expires_at":..,"indexes":[[name,value]],"value":..,"version":..}`, the bytes in base64. For the local
//! smokes (`just local-backup-smoke`, `just local-restore-smoke`), which make the key themselves and throw it away.
//!
//! It is no tool for a real archive: a recipient's private key stays in its key store.
//!
//! ```text
//! cargo run -p sluis-backup --example open-with-test-key -- KEY.pkcs8.der ARCHIVE
//! ```

use std::error::Error as StdError;
use std::io::{Write, stdout};

use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sluis_backup::sluis::LABELS;
use sluis_backup::{ArchiveKey, Error, Identity, Labels, P384Recipient, Reader, Stanza, open_p384};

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

fn main() -> Result<(), Box<dyn StdError>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(key), Some(archive), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: open-with-test-key KEY.pkcs8.der ARCHIVE".into());
    };
    let key = PrivateKey::from_private_key_der(&ECDH_P384, &std::fs::read(key)?)
        .map_err(|_| "the key is not a P-384 private key in PKCS#8")?;
    let public = key.compute_public_key()?;
    let der: PublicKeyX509Der<'_> = public.as_der()?;
    let recipient = P384Recipient::from_spki(der.as_ref())?;
    let archive = std::fs::File::open(archive)?;
    let mut reader = Reader::new(archive, &LABELS, &TestKey { key, recipient })?;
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
