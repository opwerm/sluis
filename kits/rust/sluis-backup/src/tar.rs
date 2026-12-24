//! The tar (POSIX.1-1988 ustar), in one spelling: regular files, mode 0600, no owner, time zero. Every header follows from a name
//! and a size, so the reader builds the header it expects and compares: it parses nothing but the size of the manifest.

use crate::error::{Error, Result};

pub const BLOCK: usize = 512;
/// The largest file of a tar: eleven octal digits.
pub const FILE_MAX: u64 = (1 << 33) - 1;
/// The two blocks of zeros that end a tar.
pub const END: [u8; 2 * BLOCK] = [0; 2 * BLOCK];
/// The first file.
pub const MANIFEST: &str = "manifest.json";

const SIZE: std::ops::Range<usize> = 124..136;
const CHECKSUM: std::ops::Range<usize> = 148..156;

/// The header of the file `dir/name`, or `name` when `dir` is empty.
pub fn header(dir: &str, name: &str, size: u64) -> Result<[u8; BLOCK]> {
    if name.len() > 100 || dir.len() > 155 || size > FILE_MAX {
        return Err(Error::Tar(
            "a file has a name or a size that a tar cannot hold",
        ));
    }
    let mut h = [0; BLOCK];
    let mut put = |at: usize, s: &str| h[at..at + s.len()].copy_from_slice(s.as_bytes());
    put(0, name);
    put(100, "0000600");
    put(108, "0000000");
    put(116, "0000000");
    put(124, &format!("{size:011o}"));
    put(136, "00000000000");
    put(148, "        ");
    put(156, "0");
    put(257, "ustar");
    put(263, "00");
    put(329, "0000000");
    put(337, "0000000");
    put(345, dir);
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    Ok(h)
}

/// The size a header names; what else it says is for the caller to compare with [`header`].
pub fn size(h: &[u8; BLOCK]) -> Option<u64> {
    let s = std::str::from_utf8(&h[SIZE]).ok()?.strip_suffix('\0')?;
    s.bytes()
        .all(|c| c.is_ascii_digit())
        .then(|| u64::from_str_radix(s, 8).ok())?
}

/// The zeros after a file of `size` bytes, up to a whole block.
pub fn padding(size: u64) -> usize {
    // The remainder is below 512.
    #[allow(clippy::cast_possible_truncation)]
    let rest = (size % BLOCK as u64) as usize;
    (BLOCK - rest) % BLOCK
}
