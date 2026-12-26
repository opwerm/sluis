//! The files of a `tlog-tiles` log as the copy reads them: their paths, a checkpoint without its signature, and the
//! hashes that tie an entry bundle and a tile to a root. The hash rules are `tlog_core`'s (RFC 6962 section 2.1).

use std::collections::HashMap;

use signed_note::Note;
use tlog_checkpoint::CheckpointText;
use tlog_core::{Hash, HashReader, TlogError, node_hash, split_stored_hash_index, tree_hash};

/// The entries of a bundle and the hashes of a tile (C2SP tlog-tiles).
pub const WIDTH: u64 = 256;
/// The levels of the tree that one level of tiles spans.
const HEIGHT: u8 = 8;
const HASH: usize = 32;

/// What a checkpoint states. The signature is not checked: exporter@ has no log key, and a reader of the copy checks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
}

/// Reads the text of a signed note as a checkpoint.
#[must_use]
pub fn checkpoint(note: &[u8]) -> Option<Checkpoint> {
    let note = Note::from_bytes(note).ok()?;
    let text = CheckpointText::from_bytes(note.text()).ok()?;
    Some(Checkpoint {
        origin: text.origin().to_owned(),
        size: text.size(),
        root: text.hash().0,
    })
}

/// `x001/x234/067` for 1234067 (C2SP tlog-tiles, "Merkle Tree").
fn index(mut n: u64) -> String {
    let mut s = format!("{:03}", n % 1000);
    while n >= 1000 {
        n /= 1000;
        s = format!("x{:03}/{s}", n % 1000);
    }
    s
}

fn partial(mut path: String, width: u64) -> String {
    if width < WIDTH {
        path.push_str(&format!(".p/{width}"));
    }
    path
}

/// The path of entry bundle `n` below the log's prefix.
#[must_use]
pub fn bundle_path(n: u64, width: u64) -> String {
    partial(format!("tile/entries/{}", index(n)), width)
}

/// The path of hash tile `n` of level `level` below the log's prefix.
#[must_use]
pub fn tile_path(level: u8, n: u64, width: u64) -> String {
    partial(format!("tile/{level}/{}", index(n)), width)
}

/// The width of tile (or bundle, at level 0) `n` of level `level` in a tree of `size`; 0 when the tree has none.
#[must_use]
pub fn width(size: u64, level: u8, n: u64) -> u64 {
    count(size, level).saturating_sub(n * WIDTH).min(WIDTH)
}

/// The hashes that level `level` of the tiles holds in a tree of `size`.
#[must_use]
pub fn count(size: u64, level: u8) -> u64 {
    let shift = u32::from(level) * u32::from(HEIGHT);
    size.checked_shr(shift).unwrap_or(0)
}

/// The entries of a bundle: each is a two-octet length and the entry.
#[must_use]
pub fn entries(mut b: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?]));
        out.push(b.get(2..2 + n)?);
        b = &b[2 + n..];
    }
    Some(out)
}

/// The hashes of a tile of exactly `width` hashes.
#[must_use]
pub fn hashes(tile: &[u8], width: u64) -> Option<Vec<Hash>> {
    if tile.len() as u64 != width * HASH as u64 {
        return None;
    }
    Some(
        tile.as_chunks::<HASH>()
            .0
            .iter()
            .map(|c| Hash(*c))
            .collect(),
    )
}

/// The root of a whole subtree of a power of two of hashes.
#[must_use]
pub fn subtree_root(hashes: &[Hash]) -> Option<Hash> {
    match hashes.len() {
        0 => None,
        1 => Some(hashes[0]),
        n if n.is_power_of_two() => Some(node_hash(
            subtree_root(&hashes[..n / 2])?,
            subtree_root(&hashes[n / 2..])?,
        )),
        _ => None,
    }
}

/// The tiles that the root of a tree of `size` is computed from, as (level, index).
#[must_use]
pub fn root_tiles(size: u64) -> Vec<(u8, u64)> {
    let mut out: Vec<(u8, u64)> = tlog_core::tree_hash_indexes(size)
        .into_iter()
        .map(|i| {
            let (level, n) = split_stored_hash_index(i);
            let first = n << (level % HEIGHT);
            (level / HEIGHT, first / WIDTH)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Tiles held in memory, by (level, index).
#[derive(Default)]
pub struct Tiles(pub HashMap<(u8, u64), Vec<Hash>>);

impl HashReader for Tiles {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|i| {
                let (level, n) = split_stored_hash_index(*i);
                let below = level % HEIGHT;
                let first = n << below;
                let tile = self
                    .0
                    .get(&(level / HEIGHT, first / WIDTH))
                    .ok_or(TlogError::BadMath)?;
                let at = usize::try_from(first % WIDTH).map_err(|_| TlogError::BadMath)?;
                tile.get(at..at + (1 << below))
                    .and_then(subtree_root)
                    .ok_or(TlogError::BadMath)
            })
            .collect()
    }
}

impl Tiles {
    /// The root of the first `size` entries, from the tiles held.
    #[must_use]
    pub fn root(&self, size: u64) -> Option<[u8; 32]> {
        tree_hash(size, self).ok().map(|h| h.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// verifies: REQ-BACKUP-078
    #[test]
    fn paths_follow_tlog_tiles() {
        assert_eq!(bundle_path(0, 256), "tile/entries/000");
        assert_eq!(bundle_path(1234, 3), "tile/entries/x001/234.p/3");
        assert_eq!(tile_path(1, 1_234_067, 256), "tile/1/x001/x234/067");
        assert_eq!(width(600, 0, 2), 88);
        assert_eq!(width(600, 1, 0), 2);
        assert_eq!(width(600, 2, 0), 0);
    }

    /// The root that the tiles give is the one `tlog_core` gives from all stored hashes, at sizes around the edges of
    /// a tile.
    ///
    /// verifies: REQ-BACKUP-078
    #[test]
    fn the_root_from_tiles_is_the_root_of_the_tree() {
        struct Stored(Vec<Hash>);
        impl HashReader for Stored {
            fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
                indexes
                    .iter()
                    .map(|i| {
                        usize::try_from(*i)
                            .ok()
                            .and_then(|i| self.0.get(i).copied())
                            .ok_or(TlogError::BadMath)
                    })
                    .collect()
            }
        }
        let mut stored = Stored(Vec::new());
        let mut leaves = Vec::new();
        for n in 0..700u64 {
            let leaf = tlog_core::record_hash(&n.to_be_bytes());
            let more = tlog_core::stored_hashes_for_record_hash(n, leaf, &stored).unwrap();
            stored.0.extend(more);
            leaves.push(leaf);
            let size = n + 1;
            if ![1, 2, 255, 256, 257, 511, 512, 513, 700].contains(&size) {
                continue;
            }
            let mut tiles = Tiles::default();
            for t in 0..size.div_ceil(WIDTH) {
                let at = usize::try_from(t * WIDTH).unwrap();
                let w = usize::try_from(width(size, 0, t)).unwrap();
                tiles.0.insert((0, t), leaves[at..at + w].to_vec());
            }
            let above: Vec<Hash> = leaves
                .as_chunks::<256>()
                .0
                .iter()
                .map(|c| subtree_root(c).unwrap())
                .collect();
            if !above.is_empty() {
                tiles.0.insert((1, 0), above);
            }
            let want = tree_hash(size, &stored).unwrap().0;
            assert_eq!(tiles.root(size), Some(want), "size {size}");
            assert!(root_tiles(size).iter().all(|k| tiles.0.contains_key(k)));
        }
    }
}
