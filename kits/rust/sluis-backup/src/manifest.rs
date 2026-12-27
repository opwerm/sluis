//! The manifest: what the archive holds and where it came from (REQ-BACKUP-050).

use serde::{Deserialize, Serialize};

use crate::FORMAT_VERSION;
use crate::error::{Error, Result};
use crate::header::RECIPIENTS_MAX;
use crate::item::{instant, valid_part, valid_time};
use crate::json;
use crate::key::is_recipient;
use crate::tar::FILE_MAX;

/// The largest manifest.
pub const MANIFEST_MAX: u64 = 1024 * 1024;

/// The manifest of an archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// The boundary the archive was taken from.
    pub boundary: String,
    /// The SHA-384 of the config snapshot in force, in lower-case hex.
    pub config_digest: String,
    /// When the reading of the store began, as RFC 3339 in UTC: everything acknowledged before it is in the archive.
    pub created_at: String,
    /// One file for each kind, sorted by kind.
    pub files: Vec<File>,
    pub format_version: u32,
    /// When the last item was read, in the form of `created_at` and not before it.
    pub read_until: String,
    /// The fingerprints of the recipients, in the order of the header.
    pub recipients: Vec<String>,
    /// The release that wrote the archive.
    pub release: String,
    /// The version of the schemas of the kinds, which decides how each value is read.
    pub schema_version: String,
}

/// The file of one kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// The size of the file.
    pub bytes: u64,
    /// The items of the kind, one on each line.
    pub items: u64,
    /// The kind, as it stands in an address.
    pub kind: String,
    /// The SHA-384 of the file, in lower-case hex.
    pub sha384: String,
}

/// The one field that is read of a manifest of any version.
#[derive(Deserialize)]
struct Versioned {
    format_version: u64,
}

impl Manifest {
    /// Reads a manifest: its version first, so that one of another version is refused by that version and not for its form.
    pub(crate) fn parse(b: &[u8]) -> Result<Self> {
        let v: Versioned =
            serde_json::from_slice(b).map_err(|_| Error::Manifest("names no format version"))?;
        if v.format_version != u64::from(FORMAT_VERSION) {
            return Err(Error::Version(v.format_version.to_string()));
        }
        let m: Self = json::parse(b).map_err(Error::Manifest)?;
        m.check()?;
        Ok(m)
    }

    pub(crate) fn check(&self) -> Result<()> {
        let no = |rule| Err(Error::Manifest(rule));
        if !valid_part(&self.boundary) {
            return no("the boundary is not the name of one");
        }
        if !json::is_sha384_hex(&self.config_digest) {
            return no("the config digest is not a SHA-384");
        }
        if !valid_time(&self.created_at) {
            return no("created_at is not a time in UTC");
        }
        if !valid_time(&self.read_until) {
            return no("read_until is not a time in UTC");
        }
        if instant(&self.read_until) < instant(&self.created_at) {
            return Err(Error::ReadWindow);
        }
        let name =
            |s: &str| (1..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic());
        if !name(&self.release) || !name(&self.schema_version) {
            return no("the release or the schema version is not a name");
        }
        // The manifest has no methods. They are the header's recipients, which the header holds to the rules of their methods.
        if !(1..=RECIPIENTS_MAX).contains(&self.recipients.len())
            || !self.recipients.iter().all(|r| is_recipient(r))
        {
            return no("the recipients are not 1 to 16 fingerprints");
        }
        for (i, f) in self.files.iter().enumerate() {
            if !valid_part(&f.kind) || f.kind.len() > 64 {
                return no("a kind is not the name of one");
            }
            if i > 0 && self.files[i - 1].kind >= f.kind {
                return no("the kinds are not sorted, or one is there twice");
            }
            // A line is never empty, so a file has more bytes than lines.
            if !json::is_sha384_hex(&f.sha384)
                || f.bytes > FILE_MAX
                || f.items > f.bytes
                || (f.items == 0) != (f.bytes == 0)
            {
                return no("the count, the size or the digest of a kind is not one");
            }
        }
        Ok(())
    }
}
