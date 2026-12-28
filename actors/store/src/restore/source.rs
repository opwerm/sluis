//! Where an archive comes from, and the key that opens it. Both are behind a trait, so that a bucket and a card can
//! follow the folder and the key file.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::anyhow;
use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
use sluis_backup::datakey::{DataKey, WrapContext, open_data_key};
use sluis_backup::pair::{PAIR_METHOD, open_data_key_with_pair, open_pair};
use sluis_backup::{ArchiveKey, Error, Identity, Labels, P384Recipient, Stanza, open_p384};
use sluis_kit::cli::{Refused, Usage};
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;
use sluis_store::revocation::thumbprint_label;
use zeroize::Zeroizing;

use super::locked::{self, Locked};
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

/// The private key of a recipient, held in a file: a key made for one restore, or the backup recovery key on the
/// operator's machine. It is a P-384 key, or a pair of an ML-KEM-1024 key and a P-384 key (ADR 0101). It has no `Debug`.
pub struct KeyFile(Held);

enum Held {
    P384(P384Key),
    Pair(Box<Pair>),
}

/// The largest key file that is read: a P-384 key, locked or not, and a pair are far smaller.
const KEY_FILE_MAX: u64 = 64 * 1024;

impl KeyFile {
    /// Reads a P-384 private key in unlocked PKCS#8 DER or a pair file, for `plan` and `apply`: they run on a node, where
    /// the recovery key is never used, so a file that is locked with a passphrase is refused and no passphrase is asked for.
    /// The first octets tell the kind of the file, never its name.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is locked, or holds no such key. Nothing of its content is in the error.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let file = contents(path)?;
        if pairfile::is_pair_file(&file) {
            return Self::pair(&file);
        }
        if locked::is_locked(&file) || is_age_file(&file) {
            return Err(Refused(
                "--identity: the key file is locked with a passphrase; plan and apply run on a node, where the recovery \
                 key is never used, and only `store restore prepare` opens such a file"
                    .into(),
            )
            .into());
        }
        Self::unlocked(&file)
    }

    /// Reads a private key for `prepare`: what [`KeyFile::read`] takes, a P-384 key that is locked with a passphrase, in PEM or
    /// DER, or a pair in ritueel's locked file (ADR 0102). `ask` gives the passphrase; it is called once, and only for a locked
    /// file whose scheme is accepted.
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
        if pairfile::is_pair_file(&file) {
            return Self::pair(&file);
        }
        if is_age_file(&file) {
            return Self::pair(&recovery_file(&file, ask)?);
        }
        if !locked::is_locked(&file) {
            return Self::unlocked(&file);
        }
        let sealed = locked::Locked::read(&file)?;
        let der = sealed.open(&ask()?)?;
        Self::of(
            PrivateKey::from_private_key_der(&ECDH_P384, &der).map_err(|_| Locked::not_opened())?,
        )
    }

    fn unlocked(der: &[u8]) -> anyhow::Result<Self> {
        Self::of(
            PrivateKey::from_private_key_der(&ECDH_P384, der)
                .map_err(|_| Usage("--identity: not a P-384 private key in PKCS#8 DER".into()))?,
        )
    }

    fn of(key: PrivateKey) -> anyhow::Result<Self> {
        Ok(Self(Held::P384(P384Key::of(key)?)))
    }

    fn pair(content: &[u8]) -> anyhow::Result<Self> {
        Ok(Self(Held::Pair(Box::new(pairfile::read(content)?))))
    }

    /// The name of the key in a document: the thumbprint of a P-384 key, the label of a pair.
    #[must_use]
    pub fn name(&self) -> &str {
        match &self.0 {
            Held::P384(key) => key.recipient.thumbprint(),
            Held::Pair(pair) => pair.recipient.label(),
        }
    }

    /// The label of a pair; `None` for a P-384 key.
    #[must_use]
    pub fn pair_label(&self) -> Option<&str> {
        match &self.0 {
            Held::P384(_) => None,
            Held::Pair(pair) => Some(pair.recipient.label()),
        }
    }

    /// The labels under which data key wraps for this key stand, in the order in which key@ looks for them: a pair's own,
    /// and then that of its P-384 half, for what was wrapped before there was a pair.
    pub(super) fn wrap_labels(&self) -> impl Iterator<Item = &str> {
        let (pair, half) = match &self.0 {
            Held::P384(key) => (None, key),
            Held::Pair(pair) => (Some(pair.recipient.label()), &pair.half),
        };
        pair.into_iter().chain([half.label.as_str()])
    }

    /// Opens a data key wrap that stands under `context.recipient`, a label of [`KeyFile::wrap_labels`]. The form that the
    /// wrap names says how, and it must be the one of the label; `None` when it is not, and then no private key was used.
    pub(super) fn open_wrap(
        &self,
        wrap: &DataKeyWrap,
        context: &WrapContext<'_>,
    ) -> Option<Result<DataKey, Error>> {
        let (enc, wrapped) = (&wrap.ephemeral_public, &wrap.wrapped_key);
        let half = match &self.0 {
            Held::Pair(pair) if context.recipient == pair.recipient.label() => {
                return (wrap.form == PAIR_METHOD)
                    .then(|| open_data_key_with_pair(&pair.key, enc, wrapped, context));
            }
            Held::Pair(pair) => &pair.half,
            Held::P384(key) => key,
        };
        (wrap.form.is_empty() && context.recipient == half.label)
            .then(|| open_data_key(&half.key, enc, wrapped, context))
    }
}

/// A P-384 private key and its public half, by which it knows what is closed to it.
pub(super) struct P384Key {
    /// Shared with the pair that it is a half of, so that there is one key in memory.
    key: Arc<PrivateKey>,
    recipient: P384Recipient,
    /// The label of its data key wraps.
    label: String,
}

impl P384Key {
    pub(super) fn of(key: PrivateKey) -> anyhow::Result<Self> {
        let public = key
            .compute_public_key()
            .map_err(|_| anyhow!("the public key of --identity cannot be made"))?;
        let der: PublicKeyX509Der<'_> = public
            .as_der()
            .map_err(|_| anyhow!("the public key of --identity cannot be written"))?;
        let recipient = P384Recipient::from_spki(der.as_ref())
            .map_err(|_| anyhow!("the public key of --identity cannot be read"))?;
        let label = thumbprint_label(recipient.thumbprint())
            .ok_or_else(|| anyhow!("a thumbprint is not one"))?;
        let key = Arc::new(key);
        Ok(Self {
            key,
            recipient,
            label,
        })
    }

    pub(super) fn shared(&self) -> Arc<PrivateKey> {
        Arc::clone(&self.key)
    }

    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        // Of another recipient or another method: the reader asks the next, and the key is not used.
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        let ephemeral = UnparsedPublicKey::new(&ECDH_P384, stanza.enc());
        agreement::agree(&self.key, ephemeral, Error::Unwrap, |secret| {
            open_p384(labels, stanza, boundary, secret).map(Some)
        })
    }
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
        match &self.0 {
            Held::P384(key) => key.open(labels, stanza, boundary),
            Held::Pair(pair) if pair.recipient.is_recipient_of(stanza) => {
                open_pair(labels, stanza, boundary, &pair.key).map(Some)
            }
            // An archive from before the plan named pairs was closed to the P-384 half alone.
            Held::Pair(pair) => pair.half.open(labels, stanza, boundary),
        }
    }
}
