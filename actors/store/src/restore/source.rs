//! Where an archive comes from, and the key that opens it. Both are behind a trait, so that a bucket and a card can
//! follow the folder and the key file.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use sluis_backup::{ArchiveKey, Error, Identity, Labels, Stanza, open_p384};
use sluis_kit::cli::{Refused, Usage};
use zeroize::Zeroizing;

use super::locked::{self, Locked};

/// The end of the name of an archive, as the backup job writes it.
pub const SUFFIX: &str = ".sluis-backup";

/// The archives of a boundary.
pub trait ArchiveSource {
    /// The name of the newest archive of `boundary`, or None when there is none. Names begin with the time.
    ///
    /// # Errors
    ///
    /// The source cannot be listed.
    fn newest(&self, boundary: &str) -> anyhow::Result<Option<String>>;

    /// The archive `name` of `boundary`, with its size.
    ///
    /// # Errors
    ///
    /// There is no such archive, or it cannot be read.
    fn open(&self, boundary: &str, name: &str) -> anyhow::Result<(u64, Box<dyn Read>)>;
}

/// A folder laid out as the directory of the backup job's blob driver: `<boundary>/<name>`.
pub struct Folder(PathBuf);

impl Folder {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self(root)
    }
}

impl ArchiveSource for Folder {
    fn newest(&self, boundary: &str) -> anyhow::Result<Option<String>> {
        let dir = self.0.join(boundary);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut newest = None;
        for entry in entries {
            let entry = entry?;
            if let Ok(name) = entry.file_name().into_string()
                && is_name(&name)
                && entry.file_type()?.is_file()
                && newest.as_ref().is_none_or(|n| *n < name)
            {
                newest = Some(name);
            }
        }
        Ok(newest)
    }

    fn open(&self, boundary: &str, name: &str) -> anyhow::Result<(u64, Box<dyn Read>)> {
        if !is_name(name) {
            return Err(Usage("--archive: not the file name of an archive".into()).into());
        }
        let file = std::fs::File::open(self.0.join(boundary).join(name)).map_err(|e| {
            Usage(format!(
                "--from: the archive cannot be opened ({})",
                e.kind()
            ))
        })?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(Refused("the archive is not a regular file".into()).into());
        }
        Ok((meta.len(), Box::new(file)))
    }
}

/// A file name, never a path: it is printed and joined to the folder.
fn is_name(name: &str) -> bool {
    name.ends_with(SUFFIX)
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

/// The private key of a recipient, held in a file: a test key, or the backup recovery key on the operator's machine.
pub struct KeyFile(PrivateKey);

/// The largest key file that is read: a P-384 key, locked or not, is far smaller.
const KEY_FILE_MAX: u64 = 64 * 1024;

impl KeyFile {
    /// Reads a P-384 private key in unlocked PKCS#8 DER, for `plan` and `apply`: they run on a node, where the recovery
    /// key is never used, so a file that is locked with a passphrase is refused and no passphrase is asked for.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is locked, or holds no such key. Nothing of its content is in the error.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let file = contents(path)?;
        if locked::is_locked(&file) {
            return Err(Refused(
                "--identity: the key file is locked with a passphrase; plan and apply run on a node, where the recovery \
                 key is never used, and only `store restore prepare` opens such a file"
                    .into(),
            )
            .into());
        }
        Self::unlocked(&file)
    }

    /// Reads a P-384 private key for `prepare`: unlocked PKCS#8 DER, or a file that is locked with a passphrase, in PEM
    /// or DER. `ask` gives the passphrase; it is called once, and only for a locked file whose scheme is accepted.
    ///
    /// # Errors
    ///
    /// As [`KeyFile::read`] for an unlocked file. [`Refused`] for a scheme or a cost that is not accepted and for a
    /// passphrase that does not open the file, and the error of `ask`.
    pub fn unlock(
        path: &Path,
        ask: impl FnOnce() -> anyhow::Result<Zeroizing<Vec<u8>>>,
    ) -> anyhow::Result<Self> {
        let file = contents(path)?;
        if !locked::is_locked(&file) {
            return Self::unlocked(&file);
        }
        let sealed = locked::Locked::read(&file)?;
        let der = sealed.open(&ask()?)?;
        PrivateKey::from_private_key_der(&ECDH_P384, &der)
            .map(Self)
            .map_err(|_| Locked::not_opened().into())
    }

    fn unlocked(der: &[u8]) -> anyhow::Result<Self> {
        PrivateKey::from_private_key_der(&ECDH_P384, der)
            .map(Self)
            .map_err(|_| Usage("--identity: not a P-384 private key in PKCS#8 DER".into()).into())
    }
}

/// The bytes of a key file, in a buffer that never grows and is wiped when it is dropped.
fn contents(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let cannot = |e: std::io::Error| {
        Usage(format!(
            "--identity: the file cannot be read ({})",
            e.kind()
        ))
    };
    let file = std::fs::File::open(path).map_err(cannot)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_FILE_MAX as usize + 1));
    file.take(KEY_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    if bytes.len() as u64 > KEY_FILE_MAX {
        return Err(Usage("--identity: the file is too large for a key file".into()).into());
    }
    Ok(bytes)
}

impl KeyFile {
    /// The key, for the wraps of data keys (`restore prepare`).
    pub(super) fn private(&self) -> &PrivateKey {
        &self.0
    }
}

impl Identity for KeyFile {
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
            |s| Ok(zeroize::Zeroizing::new(s.to_vec())),
        )?;
        // A stanza of another recipient does not open: the reader asks the next.
        Ok(open_p384(labels, stanza, boundary, &secret).ok())
    }
}
