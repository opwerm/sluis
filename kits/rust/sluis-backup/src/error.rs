use std::io;

/// Why an archive was not written, or was refused. The text names a kind, a line or a rule, never a value of an item.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the archive cannot be read or written: {0}")]
    Io(#[from] io::Error),
    #[error("not a backup archive of this program")]
    NotAnArchive,
    /// Another version of the format, as the archive names it (REQ-BACKUP-044).
    #[error("the archive has format version {0}, and this release supports version 1")]
    Version(String),
    #[error("the header of the archive: {0}")]
    Header(&'static str),
    /// A recipient of the archive is a P-384 key alone, the method of the releases before the pairs (ADR 0101).
    #[error(
        "the archive was made by an older release: restore it with the store program of that release"
    )]
    OlderMethod,
    /// With the recipients that the header lists, each with its method. The header is not authenticated without a key.
    #[error("no key that was given is a recipient of the archive, which lists: {0}")]
    NoKey(String),
    #[error(
        "the key cannot be unwrapped: the wrap was changed, or it was made for another boundary or key"
    )]
    Unwrap,
    /// A wrap for a pair is asked for, or is to be opened, with another pair than its context names.
    #[error("the wrap is for another recipient than the key that was given")]
    Recipient,
    /// The holder of a pair's P-384 half gave no shared secret, in the holder's own words. So a card that did not answer is not
    /// taken for a wrap that was changed.
    #[error("the P-384 key of the pair made no key agreement: {0}")]
    Agree(#[source] atoom_key_pair::AgreeError),
    #[error("the header of the archive was changed")]
    HeaderMac,
    #[error(
        "chunk {0} of the archive cannot be opened: it was changed, moved or cut off, or it is of another archive"
    )]
    Chunk(u64),
    #[error("the tar of the archive: {0}")]
    Tar(&'static str),
    #[error("the manifest of the archive: {0}")]
    Manifest(&'static str),
    /// The manifest's `read_until` is before its `created_at`.
    #[error("the manifest of the archive: read_until is earlier than created_at")]
    ReadWindow,
    #[error("the file of the kind {kind}: {rule}")]
    File { kind: String, rule: &'static str },
    #[error("the kind {kind}, line {line}: {rule}")]
    Item {
        kind: String,
        line: u64,
        rule: &'static str,
    },
    #[error("the envelope cannot be opened: it was changed, or it is of another key or address")]
    Envelope,
    /// The cryptographic library failed, which it does for no input of an archive.
    #[error("the cryptographic library failed")]
    Crypto,
}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Crypto
    }
}

impl Error {
    /// The name of the refusal, as the vectors of the format use it (`kits/conformance/backup`).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::NotAnArchive => "not-an-archive",
            Self::Version(_) => "version",
            Self::Header(_) => "header",
            Self::OlderMethod => "older-method",
            Self::NoKey(_) => "no-key",
            Self::Unwrap => "unwrap",
            Self::Recipient => "recipient",
            Self::Agree(_) => "agree",
            Self::HeaderMac => "header-mac",
            Self::Chunk(_) => "chunk",
            Self::Tar(_) => "tar",
            Self::Manifest(_) => "manifest",
            Self::ReadWindow => "read-window",
            Self::File { .. } => "file",
            Self::Item { .. } => "item",
            Self::Envelope => "envelope",
            Self::Crypto => "crypto",
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
