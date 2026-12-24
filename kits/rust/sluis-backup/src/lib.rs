//! The backup archive (ADR 0010; the format is specified in `docs/reference/backup-archive.md`).
//!
//! An archive is a tar of a manifest and one file for each backed-up kind, encrypted as a whole under a key that is made for that
//! archive and wrapped for several recipients.
//!
//! - [`Builder`] takes the items of the kinds, in order, and [`Builder::seal`] writes the archive. The archive key and its wraps
//!   ([`Stanza`]) are given to it, so whoever may wrap decides how: [`Recipient`] is the trait, and [`P384Recipient`] wraps for a
//!   public key as key@ wraps a data key.
//! - [`Reader`] opens an archive with an [`Identity`], the holder of one recipient's private key, and gives the items back. It
//!   needs no store, no configuration and no registry. [`verify`] reads an archive to its end and keeps nothing.
//!
//! Both sides stream: they hold one chunk, one item and the manifest, never the archive.
//!
//! **An item that [`Reader::next_item`] returns is authentic and not yet complete.** Its bytes are what the writer wrote, but
//! that the archive is whole, with the counts and the digests of its manifest, is known only when `next_item` returns `None`.
//! Whoever writes what it reads runs [`verify`] over the archive first (REQ-BACKUP-003).

mod chunks;
mod error;
mod header;
mod item;
mod json;
mod key;
mod manifest;
mod reader;
mod tar;
mod writer;

pub use error::Error;
pub use header::{Header, RECIPIENTS_MAX, Stanza};
pub use item::{Index, Item, LINE_MAX};
pub use key::{ArchiveKey, Identity, P384_METHOD, P384Recipient, Recipient, open_p384, wrap_for};
pub use manifest::{File, Manifest};
pub use reader::{Reader, Verified, verify};
pub use writer::{About, Builder, Sealed};

/// The version of the format, as the first line of an archive and its manifest name it.
pub const FORMAT_VERSION: u32 = 1;

/// The plaintext of every chunk but the last, in bytes.
pub const CHUNK: usize = 64 * 1024;

#[cfg(test)]
mod tests;
