//! A data key of key@ (ADR 0006 "DataKeyWrap"; ADR 0086 for a KV store's): what its wrap is bound to, and its two uses
//! outside key@, opening an envelope ([`crate::envelope`]) and making a keyed hash. [`crate::pair`] has the wrap itself.
//!
//! What a restore does on the operator's machine: it opens the wraps with a pair that the operator holds, and wraps the
//! data keys again for the new node. The bytes are what key@ makes; `tests/testdata/key` holds both to them.

use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::key::KEY;

/// What a wrap is bound to, and what therefore has to be given again to open it.
#[derive(Clone, Copy, Debug)]
pub struct WrapContext<'a> {
    /// The installation.
    pub boundary: &'a str,
    /// The tenant of the key; the name of the store for a KV store's key; empty, or `-`, for a key of the boundary.
    pub tenant: &'a str,
    pub purpose: &'a str,
    pub generation: u32,
    /// The label of the recipient pair, as the wrap's address names it.
    pub recipient: &'a str,
}

/// A data key in the clear. It is wiped when it is dropped, and it prints no byte of itself.
pub struct DataKey(Zeroizing<[u8; KEY]>);

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(..)")
    }
}

impl DataKey {
    /// A key that another component holds, or that [`crate::pair::open_data_key_with_pair`] opened.
    #[must_use]
    pub fn from_bytes(key: Zeroizing<[u8; KEY]>) -> Self {
        Self(key)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY] {
        &self.0
    }

    /// The keyed hash that key@ calls `Mac`: HMAC-SHA384 of the u16 length of `label`, `label` and `input`.
    ///
    /// # Errors
    ///
    /// The label is longer than a u16 counts.
    pub fn mac(&self, label: &str, input: &[u8]) -> Result<[u8; 48]> {
        let len = u16::try_from(label.len()).map_err(|_| Error::Crypto)?;
        let mut h = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA384, &*self.0));
        h.update(&len.to_be_bytes());
        h.update(label.as_bytes());
        h.update(input);
        h.sign().as_ref().try_into().map_err(|_| Error::Crypto)
    }
}

#[cfg(test)]
mod tests;
