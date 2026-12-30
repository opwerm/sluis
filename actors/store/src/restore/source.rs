//! Where an archive comes from, and the key that opens it. Both are behind a trait, so that a bucket and a card can
//! follow the folder and the key file.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use sluis_backup::datakey::{DataKey, WrapContext};
use sluis_backup::pair::{
    PairRecipient, PairWrap, open_data_key_with_pair, open_pair, wrap_data_key_for_pair,
};
use sluis_backup::{ArchiveKey, Error, Identity, Labels, Stanza};
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;
use zeroize::Zeroizing;

use super::pairfile::{self, Pair};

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

/// The private keys of a recipient, held in a file: a pair of an ML-KEM-1024 key and a P-384 key (ADR 0101) that was made
/// for one restore, or the backup recovery key on the operator's machine. It has no `Debug`.
pub struct KeyFile(Box<Pair>);

/// The largest key file that is read: a pair, locked or not, is far smaller.
const KEY_FILE_MAX: u64 = 64 * 1024;

impl KeyFile {
    /// Reads a pair file, for `plan` and `apply`: they run on a node, where the recovery key is never used, so a file that
    /// is locked with a passphrase is refused and no passphrase is asked for. The first octets tell the kind of the file,
    /// never its name.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is locked, or holds no pair. Nothing of its content is in the error.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let file = contents(path)?;
        if is_age_file(&file) {
            return Err(Refused(
                "--identity: the key file is locked with a passphrase; plan and apply run on a node, where the recovery \
                 key is never used, and only `store restore prepare` opens such a file"
                    .into(),
            )
            .into());
        }
        Self::pair(&file)
    }

    /// Reads a pair for `prepare`: what [`KeyFile::read`] takes, or ritueel's locked file (ADR 0102). `ask` gives the
    /// passphrase; it is called once, and only for a locked file whose scheme is accepted.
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
        if is_age_file(&file) {
            return Self::pair(&recovery_file(&file, ask)?);
        }
        Self::pair(&file)
    }

    fn pair(content: &[u8]) -> anyhow::Result<Self> {
        if is_one_key(content) {
            return Err(Refused(
                "--identity: the file holds one private key, and this release does not take a P-384 key alone: give the \
                 file of a pair of an ML-KEM-1024 and a P-384 key"
                    .into(),
            )
            .into());
        }
        if !pairfile::is_pair_file(content) {
            return Err(Usage("--identity: not the file of a pair".into()).into());
        }
        Ok(Self(Box::new(pairfile::read(content)?)))
    }

    /// The label of the pair: its name in a document, and the one under which data key wraps for it stand.
    #[must_use]
    pub fn label(&self) -> &str {
        self.0.recipient.label()
    }

    /// Opens a data key wrap that the pair `maker` made for this one.
    ///
    /// # Errors
    ///
    /// As [`open_data_key_with_pair`].
    pub(super) fn open_wrap(
        &self,
        maker: &PairRecipient,
        wrap: &DataKeyWrap,
        context: &WrapContext<'_>,
    ) -> Result<DataKey, Error> {
        open_data_key_with_pair(
            &self.0.key,
            maker,
            &wrap.ephemeral_public,
            &wrap.wrapped_key,
            context,
        )
    }

    /// Wraps a data key for `recipient`, with this pair as the maker.
    ///
    /// # Errors
    ///
    /// As [`wrap_data_key_for_pair`].
    pub(super) fn wrap(
        &self,
        recipient: &PairRecipient,
        key: &DataKey,
        context: &WrapContext<'_>,
    ) -> Result<PairWrap, Error> {
        wrap_data_key_for_pair(&self.0.key, recipient, key, context)
    }
}

/// Whether a file is a private key in PKCS#8 or SEC1, locked or not, in DER or PEM. An earlier release took a P-384 key alone
/// in such a file. What key a locked one holds is not known, and no passphrase is asked to tell.
fn is_one_key(file: &[u8]) -> bool {
    /// The tag of an ASN.1 SEQUENCE.
    const SEQUENCE: u8 = 0x30;
    file.first() == Some(&SEQUENCE)
        || (file.starts_with(b"-----BEGIN ")
            && file
                .split(|c| *c == b'\n')
                .next()
                .is_some_and(|line| line.trim_ascii().ends_with(b"PRIVATE KEY-----")))
}

/// Whether a file says that it is of the format `age`, of any version, binary or armoured. Which of them is opened is for
/// [`recovery_file`] to say.
fn is_age_file(file: &[u8]) -> bool {
    file.starts_with(b"age-encryption.org/")
        || file.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}

/// The content of ritueel's locked file of a recovery pair. This is the only use of `sluis-recovery` (ADR 0102), and only
/// `prepare` comes here.
fn recovery_file(
    file: &[u8],
    ask: impl FnOnce() -> anyhow::Result<Zeroizing<Vec<u8>>>,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    sluis_recovery::open(file, ask).map_err(|e: anyhow::Error| {
        match e.downcast::<sluis_recovery::Error>() {
            Ok(why) => Refused(format!("--identity: {why}")).into(),
            Err(e) => e,
        }
    })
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

impl Identity for KeyFile {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        // Of another recipient: the reader asks the next, and the key is not used.
        if !self.0.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        open_pair(labels, stanza, boundary, &self.0.key).map(Some)
    }
}
