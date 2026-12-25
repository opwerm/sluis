//! Opens an archive with a **test** key held in a file, and prints a line for each item: `{"address":..,"value":..}`, the
//! value in base64. For the local smoke (`just local-backup-smoke`), which makes the key itself and throws it away.
//!
//! It is no tool for a real archive: a recipient's private key stays in its key store.
//!
//! ```text
//! cargo run -p sluis-backup --example open-with-test-key -- KEY.pkcs8.der ARCHIVE
//! ```

use std::error::Error as StdError;
use std::io::{Write, stdout};

use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sluis_backup::sluis::LABELS;
use sluis_backup::{ArchiveKey, Error, Identity, Labels, Reader, Stanza, open_p384};

struct TestKey(PrivateKey);

impl Identity for TestKey {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        let secret = agreement::agree(
            &self.0,
            UnparsedPublicKey::new(&ECDH_P384, stanza.enc()),
            Error::Unwrap,
            |s| Ok(s.to_vec()),
        )?;
        // A stanza of another recipient does not open: the reader asks the next.
        Ok(open_p384(labels, stanza, boundary, &secret).ok())
    }
}

fn main() -> Result<(), Box<dyn StdError>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(key), Some(archive), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: open-with-test-key KEY.pkcs8.der ARCHIVE".into());
    };
    let key = PrivateKey::from_private_key_der(&ECDH_P384, &std::fs::read(key)?)
        .map_err(|_| "the key is not a P-384 private key in PKCS#8")?;
    let archive = std::fs::File::open(archive)?;
    let mut reader = Reader::new(archive, &LABELS, &TestKey(key))?;
    let mut out = stdout().lock();
    while let Some(item) = reader.next_item()? {
        let line =
            serde_json::json!({"address": item.address, "value": STANDARD.encode(&item.value)});
        writeln!(out, "{line}")?;
    }
    Ok(())
}
