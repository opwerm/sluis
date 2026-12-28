//! scrypt (RFC 7914) with r = 8 and p = 1, from AWS-LC. `aws-lc-rs` does not offer it, so this is one call of `aws-lc-sys`. All `unsafe`
//! code of the crate is here, only octets cross the border, and no pointer leaves this file.
#![allow(unsafe_code)]

use aws_lc_sys::EVP_PBE_scrypt;
use zeroize::Zeroizing;

/// The length of the salt: the label of the format and the 16 octets of the file.
pub(crate) const SALT: usize = 44;
/// The length of the key.
pub(crate) const KEY: usize = 32;

/// The greatest work factor.
const MOST: u32 = 22;
const R: u64 = 8;
const P: u64 = 1;
/// The octets of one block of scrypt.
const BLOCK: u64 = 128 * R;

/// N, the cost of one derivation. It is a power of two of at most 2^22, so nothing that is computed from it overflows.
#[derive(Clone, Copy)]
pub(crate) struct Cost(u64);

impl Cost {
    /// The cost of a work factor, the logarithm of N; `None` when it is 0 or above 22.
    pub(crate) fn of(factor: u32) -> Option<Self> {
        (1..=MOST).contains(&factor).then(|| Self(1 << factor))
    }

    /// The memory that AWS-LC takes, in octets: N blocks, p blocks and one more, in one allocation.
    pub(crate) const fn memory(self) -> u64 {
        BLOCK * (self.0 + P + 1)
    }
}

/// Derives the key, into memory that is not moved afterwards. `None` when AWS-LC could not get the memory: with a [`Cost`] no
/// parameter is invalid.
pub(crate) fn derive(
    passphrase: &[u8],
    salt: &[u8; SALT],
    cost: Cost,
) -> Option<Zeroizing<Vec<u8>>> {
    // AWS-LC refuses what needs more than this limit. It counts whole blocks, so one block more is margin enough. Without a limit it
    // would take its own, 32 MiB.
    let limit = usize::try_from(cost.memory() + BLOCK).ok()?;
    let mut key = Zeroizing::new(vec![0; KEY]);
    // SAFETY: each pointer is that of a slice, an array or a vector that lives longer than the call, with its own length beside it, and
    // AWS-LC keeps none of them. It reads the passphrase and the salt and writes `key.len()` octets to `key`, which nothing else refers
    // to. The pointer of an empty passphrase is not null, and with the length 0 it is not read.
    let done = unsafe {
        EVP_PBE_scrypt(
            passphrase.as_ptr().cast(),
            passphrase.len(),
            salt.as_ptr(),
            salt.len(),
            cost.0,
            R,
            P,
            limit,
            key.as_mut_ptr(),
            key.len(),
        )
    };
    (done == 1).then_some(key)
}
