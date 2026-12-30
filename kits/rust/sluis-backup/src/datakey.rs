//! A data key of key@ (ADR 0006 "DataKeyWrap"; ADR 0086 for a KV store's): what its wrap is bound to, and its two uses
//! outside key@, opening an envelope ([`crate::envelope`]) and making a keyed hash. [`crate::pair`] has the wrap itself.
//!
//! What a restore does on the operator's machine: it opens the wraps with a pair that the operator holds, and wraps the
//! data keys again for the new node. The bytes are what key@ makes; `tests/testdata/key` holds both to them.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::key::{KEY, binding};
use crate::sluis::LABELS;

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

/// What starts the input of a check. The one of [`DataKey::mac`] starts with the length of a label of at most 1,024 octets, so no
/// caller of key@'s `Mac` can ask for a check.
const CHECK_PREFIX: &[u8] = b"\xff\xffsluis-data-key-check-v1";

/// What the check of an item of a data key covers beside the context: where the item is and what it holds. The item of the data
/// key itself has neither part of a wrap, and its context names no recipient.
#[derive(Clone, Copy, Debug)]
pub struct CheckedItem<'a> {
    pub id: &'a str,
    pub form: &'a str,
    pub ephemeral: &'a [u8],
    pub wrapped: &'a [u8],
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

    /// The check of an item of this data key, as key@ makes it (its package `wrap`): HMAC-SHA-384 under the data key over
    /// [`CHECK_PREFIX`], then the binding of the context, the id, the form and the two parts of the wrap, each after its length as
    /// u32. Only who holds the data key can make it.
    ///
    /// # Errors
    ///
    /// A part is longer than its length counts.
    pub fn check(&self, context: &WrapContext<'_>, item: &CheckedItem<'_>) -> Result<[u8; 48]> {
        let mut h = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA384, &*self.0));
        h.update(CHECK_PREFIX);
        let context = binding(LABELS.wrap, context)?;
        for part in [
            &context,
            item.id.as_bytes(),
            item.form.as_bytes(),
            item.ephemeral,
            item.wrapped,
        ] {
            let len = u32::try_from(part.len()).map_err(|_| Error::Crypto)?;
            h.update(&len.to_be_bytes());
            h.update(part);
        }
        h.sign().as_ref().try_into().map_err(|_| Error::Crypto)
    }

    /// Whether `check` is the check of the item under this data key.
    #[must_use]
    pub fn checks(&self, context: &WrapContext<'_>, item: &CheckedItem<'_>, check: &[u8]) -> bool {
        self.check(context, item)
            .is_ok_and(|want| verify_slices_are_equal(&want, check).is_ok())
    }
}

#[cfg(test)]
mod tests;
