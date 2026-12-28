//! The backup archive (ADR 0010; the format is specified in `docs/reference/backup-archive.md`).
//!
//! An archive is a tar of a manifest and one file for each backed-up kind, encrypted as a whole under a key that is made for that
//! archive and wrapped for several recipients.
//!
//! - [`Builder`] takes the items of the kinds, one kind after the other in any order, and [`Builder::seal`] writes the archive. The
//!   archive key and its wraps ([`Stanza`]) are given to it, so whoever may wrap decides how: [`Recipient`] is the trait, and
//!   [`P384Recipient`] wraps for a public key as key@ wraps a data key.
//! - [`Reader`] opens an archive with an [`Identity`], the holder of one recipient's private key, and gives the items back. It
//!   needs no store, no configuration and no registry. [`verify`] reads an archive to its end and keeps nothing.
//!
//! Both sides stream: they hold one chunk, one item and the manifest, never the archive.
//!
//! - [`File::of`] gives what the manifest says of a kind for a set of items, so that what a store holds can be compared with what
//!   it should hold.
//!
//! The wrap of an archive key is key@'s wrap of a data key, so this crate has both, and the envelope that such a key
//! seals: [`datakey`] and [`envelope`], for a restore on the operator's machine.
//!
//! [`pair`] has a second wrap of both keys, for a pair of an ML-KEM-1024 key and a P-384 key (ADR 0101). The backup job of exporter@
//! makes it under a `BackupPlan` of pairs, and `store restore` opens it and makes it for a new node.
//!
//! The mechanics know no program: the caller gives the [`Labels`] and the kinds. sluis's own are in [`sluis`].
//!
//! **An archive is not one moment.** The store has no read at one point in time, so each item is right by itself, and all of them
//! were read between the manifest's `created_at` and `read_until`. A writer reads the values first, the data key wraps after them,
//! and the revocations and deletions last ([`sluis::READ_ORDER`]); a restore replays the audit facts from `created_at`.
//!
//! **An item that [`Reader::next_item`] returns is authentic and not yet complete.** Its bytes are what the writer wrote, but
//! that the archive is whole, with the counts and the digests of its manifest, is known only when `next_item` returns `None`.
//! Whoever writes what it reads runs [`verify`] over the archive first (REQ-BACKUP-003).

mod chunks;
pub mod datakey;
pub mod envelope;
mod error;
mod header;
mod item;
mod json;
mod key;
mod labels;
mod manifest;
pub mod pair;
mod reader;
pub mod sluis;
mod tar;
mod writer;

pub use error::Error;
pub use header::{Header, RECIPIENTS_MAX, Stanza};
pub use item::{Index, Item, LINE_MAX};
pub use key::{ArchiveKey, Identity, P384_METHOD, P384Recipient, Recipient, open_p384, wrap_for};
pub use labels::Labels;
pub use manifest::{File, Manifest};
pub use reader::{Reader, Verified, verify};
pub use writer::{About, Builder, Sealed};

/// The version of the format, as the first line of an archive and its manifest name it.
pub const FORMAT_VERSION: u32 = 1;

/// The plaintext of every chunk but the last, in bytes.
pub const CHUNK: usize = 64 * 1024;

#[cfg(test)]
mod tests;
