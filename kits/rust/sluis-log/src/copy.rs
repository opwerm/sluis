//! The check of a downloaded copy of one log: a folder that holds `checkpoints/<size>` and `tile/entries/...`, as the log
//! lies below its prefix. A copy has no `checkpoint` pointer, so the newest state is the largest checkpoint of the history.
//!
//! [`check`] takes that checkpoint, verifies its signature with the log key and its origin, reads every entry bundle up to
//! its size and compares the root it computes. It does not check that older checkpoints are prefixes of the newest
//! (`sluis audit verify` does), and a shorter copy that is otherwise whole passes: the caller shows the size.

use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use crate::entry::{self, TILE};
use crate::merkle::{Range, leaf_hash};
use crate::note::{self, Checkpoint, LogKey};

/// The most bytes of a checkpoint: the limit of a signed note.
const NOTE_MAX: u64 = 1_000_000;
/// The most bytes of a bundle: 256 entries of 65,535 octets, each with its length.
const BUNDLE_MAX: u64 = TILE * (2 + 0xffff);

/// Why a copy is refused. Each is a closed word and a position; none carries a value of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The folder or a file of it cannot be read.
    Read(ErrorKind),
    /// The folder holds no checkpoint.
    NoCheckpoint,
    /// The largest checkpoint does not verify.
    Checkpoint(note::Error),
    /// The checkpoint names another log.
    Origin,
    /// The checkpoint states another size than its name.
    Size,
    /// No bundle holds the entries from this one on.
    BundleMissing(u64),
    /// The bundle that starts at this entry is cut short, too large or does not hold its entries.
    BundleFormat(u64),
    /// The entries do not make the tree that the checkpoint signs.
    Root,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(kind) => write!(f, "copy.read: {kind}"),
            Self::NoCheckpoint => f.write_str("checkpoint.missing"),
            Self::Checkpoint(e) => write!(f, "{e}"),
            Self::Origin => f.write_str("checkpoint.origin"),
            Self::Size => f.write_str("checkpoint.size"),
            Self::BundleMissing(at) => write!(f, "bundle.missing: {at}"),
            Self::BundleFormat(at) => write!(f, "bundle.format: {at}"),
            Self::Root => f.write_str("tree.root"),
        }
    }
}

impl std::error::Error for Error {}

/// The largest size that `<dir>/checkpoints/` holds. A name that is not a size in its one decimal spelling is not a
/// checkpoint and is passed over.
///
/// # Errors
///
/// [`Error::NoCheckpoint`] when there is none, [`Error::Read`] when the folder cannot be listed.
pub fn largest_size(dir: &Path) -> Result<u64, Error> {
    let entries = match std::fs::read_dir(dir.join("checkpoints")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(Error::NoCheckpoint),
        Err(e) => return Err(Error::Read(e.kind())),
    };
    let mut largest = None;
    for e in entries {
        let name = e.map_err(|e| Error::Read(e.kind()))?.file_name();
        let size = name
            .to_str()
            .and_then(|n| n.parse::<u64>().ok().filter(|s| s.to_string() == n));
        largest = largest.max(size);
    }
    largest.ok_or(Error::NoCheckpoint)
}

/// Reads a file of at most `max` bytes; `None` when there is none.
fn read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, Error> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Read(e.kind())),
    };
    let mut out = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| Error::Read(e.kind()))?;
    if out.len() as u64 > max {
        return Err(Error::Read(ErrorKind::FileTooLarge));
    }
    Ok(Some(out))
}

/// Checks the copy in `dir` with the log key and the origin the log's checkpoints name, and returns the largest checkpoint
/// when every entry it signs is there and makes its root. `each` is given every entry as it is read, in order, so that the
/// bytes a caller uses are the bytes that were checked; what it was given is to be used only after `Ok`.
///
/// # Errors
///
/// [`Error`]. Nothing of the copy is to be used then.
pub fn check(
    dir: &Path,
    key: &LogKey,
    origin: &str,
    mut each: impl FnMut(&[u8]),
) -> Result<Checkpoint, Error> {
    let size = largest_size(dir)?;
    let note =
        read(&dir.join(format!("checkpoints/{size}")), NOTE_MAX)?.ok_or(Error::NoCheckpoint)?;
    let head = key.open(&note).map_err(Error::Checkpoint)?;
    if head.origin != origin {
        return Err(Error::Origin);
    }
    if head.size != size {
        return Err(Error::Size);
    }
    let mut range = Range::new();
    for n in 0..size.div_ceil(TILE) {
        let first = n * TILE;
        let width = TILE.min(size - first);
        let (data, full) = match read(&dir.join(entry::bundle_path(n, width)), BUNDLE_MAX)? {
            Some(data) => (data, false),
            None => (
                read(&dir.join(entry::bundle_path(n, TILE)), BUNDLE_MAX)?
                    .ok_or(Error::BundleMissing(first))?,
                true,
            ),
        };
        for e in entry::bundle_entries(&data, width, full).ok_or(Error::BundleFormat(first))? {
            range.append(leaf_hash(e));
            each(e);
        }
    }
    if range.root() != head.root {
        return Err(Error::Root);
    }
    Ok(head)
}
