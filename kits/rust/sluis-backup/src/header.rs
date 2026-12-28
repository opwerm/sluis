//! The header: the salt, and the archive key wrapped for each recipient. It is in clear and authenticated under the archive key.

use std::io::Read;

use aws_lc_rs::hmac;
use serde::{Deserialize, Serialize};

use crate::chunks::Source;
use crate::error::{Error, Result};
use crate::item::valid_part;
use crate::json::{self, B64};
use crate::key::{ArchiveKey, Identity, is_recipient};
use crate::pair::{self, PAIR_METHOD};
use crate::{FORMAT_VERSION, Labels};

/// The most recipients of an archive.
pub const RECIPIENTS_MAX: usize = 16;
/// The longest header line, with its newline.
const HEADER_MAX: usize = 64 * 1024;
/// The longest `enc` and `wrapped` of a recipient of a method that this release does not know.
const UNKNOWN_FIELD_MAX: usize = 4096;
/// The method of a recipient that is a P-384 key alone. The releases before the pairs wrote it; this one neither writes nor opens it, and
/// knows the name to refuse the archive by it.
const OLDER_METHOD: &str = "ECDH-P384-HKDF-SHA384-A256KW";
/// The salt of the key derivation.
pub(crate) const SALT: usize = 32;
/// HMAC-SHA384 in standard base64.
const MAC_LINE: usize = 64;

/// The archive key, wrapped for one recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stanza {
    /// What the sender adds for the recipient: for [`PAIR_METHOD`] the ML-KEM ciphertext and an ephemeral P-384 point. Empty when the
    /// method has none.
    enc: B64,
    /// How the key was wrapped. A reader passes over a stanza whose method it does not know.
    method: String,
    /// The recipient's fingerprint: for [`PAIR_METHOD`] the label of the pair.
    recipient: String,
    /// The wrapped key.
    wrapped: B64,
}

impl Stanza {
    /// A stanza of the method `method` for the recipient with the fingerprint `recipient`. A stanza of a method other than
    /// [`PAIR_METHOD`] can be made, and [`crate::Builder::seal`] does not write it.
    ///
    /// # Errors
    ///
    /// A field outside the bounds of the format.
    pub fn new(method: &str, recipient: &str, enc: Vec<u8>, wrapped: Vec<u8>) -> Result<Self> {
        let s = Self {
            enc: B64(enc),
            method: method.to_owned(),
            recipient: recipient.to_owned(),
            wrapped: B64(wrapped),
        };
        s.check()?;
        Ok(s)
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    #[must_use]
    pub fn enc(&self) -> &[u8] {
        &self.enc.0
    }

    #[must_use]
    pub fn wrapped(&self) -> &[u8] {
        &self.wrapped.0
    }

    /// Whether this release knows the method, and so may write it.
    pub(crate) fn is_known(&self) -> bool {
        self.method == PAIR_METHOD
    }

    /// The rules of the method that is known are its own. Those of any other method only bound what is passed over or refused.
    fn check(&self) -> Result<()> {
        let method = (1..=64).contains(&self.method.len())
            && self
                .method
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-');
        if !method {
            return Err(Error::Header("a recipient's method is not a name"));
        }
        // Both parts of this one have one length each.
        if self.method == PAIR_METHOD {
            if !pair::is_label(&self.recipient) {
                return Err(Error::Header("a recipient is not the label of a pair"));
            }
            if self.enc.0.len() != pair::ENC || self.wrapped.0.len() != pair::WRAPPED {
                return Err(Error::Header("a key wrapped for a pair has another length"));
            }
            return Ok(());
        }
        if !is_recipient(&self.recipient) {
            return Err(Error::Header("a recipient is not a fingerprint"));
        }
        if self.enc.0.len() > UNKNOWN_FIELD_MAX
            || self.wrapped.0.is_empty()
            || self.wrapped.0.len() > UNKNOWN_FIELD_MAX
        {
            return Err(Error::Header("a wrapped key is outside its bounds"));
        }
        Ok(())
    }
}

/// The header of an archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    boundary: String,
    recipients: Vec<Stanza>,
    salt: B64,
}

impl Header {
    pub(crate) fn new(boundary: &str, recipients: Vec<Stanza>) -> Result<Self> {
        let mut salt = vec![0; SALT];
        aws_lc_rs::rand::fill(&mut salt)?;
        let h = Self {
            boundary: boundary.to_owned(),
            recipients,
            salt: B64(salt),
        };
        h.check()?;
        Ok(h)
    }

    /// The boundary the archive was taken from.
    #[must_use]
    pub fn boundary(&self) -> &str {
        &self.boundary
    }

    /// The archive key, wrapped for each recipient.
    #[must_use]
    pub fn recipients(&self) -> &[Stanza] {
        &self.recipients
    }

    pub(crate) fn salt(&self) -> &[u8] {
        &self.salt.0
    }

    pub(crate) fn fingerprints(&self) -> Vec<String> {
        self.recipients
            .iter()
            .map(|s| s.recipient.clone())
            .collect()
    }

    /// The recipients with their methods, for the refusal of a key that is none of them. After `check`, so each is a short name.
    fn listed(&self) -> String {
        let all: Vec<_> = self
            .recipients
            .iter()
            .map(|s| format!("{} ({})", s.recipient, s.method))
            .collect();
        all.join(", ")
    }

    fn check(&self) -> Result<()> {
        if !valid_part(&self.boundary) {
            return Err(Error::Header("the boundary is not the name of one"));
        }
        if self.salt.0.len() != SALT {
            return Err(Error::Header("the salt is not 32 bytes"));
        }
        if !(1..=RECIPIENTS_MAX).contains(&self.recipients.len()) {
            return Err(Error::Header("an archive has 1 to 16 recipients"));
        }
        for (i, s) in self.recipients.iter().enumerate() {
            s.check()?;
            if self.recipients[..i]
                .iter()
                .any(|o| o.recipient == s.recipient)
            {
                return Err(Error::Header("a recipient is listed twice"));
            }
        }
        Ok(())
    }

    /// The three lines of the header, the last its MAC.
    pub(crate) fn encode(&self, labels: &Labels, key: &ArchiveKey) -> Result<Vec<u8>> {
        let mut out = format!("{}{FORMAT_VERSION}\n", magic(labels)).into_bytes();
        out.extend(json::canonical(self).ok_or(Error::Header("has no canonical form"))?);
        out.push(b'\n');
        let mac = hmac::sign(&key.header_key(labels, self.salt())?, &out);
        out.extend(json::base64(mac.as_ref()).into_bytes());
        out.push(b'\n');
        Ok(out)
    }

    /// Reads the header, opens the archive key with `identity` and checks the header with it.
    pub(crate) fn read<R: Read>(
        src: &mut Source<R>,
        labels: &Labels,
        identity: &dyn Identity,
    ) -> Result<(Self, ArchiveKey)> {
        let magic = magic(labels);
        let mut signed = src.line(magic.len() + 11)?.ok_or(Error::NotAnArchive)?;
        let version = std::str::from_utf8(&signed)
            .ok()
            .and_then(|l| l.strip_prefix(&magic))
            .filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
            .ok_or(Error::NotAnArchive)?;
        if version != FORMAT_VERSION.to_string() {
            return Err(Error::Version(version.to_owned()));
        }
        signed.push(b'\n');

        let line = src
            .line(HEADER_MAX)?
            .ok_or(Error::Header("is cut off or too long"))?;
        let header: Self = json::parse(&line).map_err(Error::Header)?;
        header.check()?;
        // Before a key is used, and also when another recipient of the archive could open it: no release wrote both methods into one.
        if header.recipients.iter().any(|s| s.method == OLDER_METHOD) {
            return Err(Error::OlderMethod);
        }
        signed.extend(line);
        signed.push(b'\n');
        let mac = src
            .line(MAC_LINE + 1)?
            .filter(|l| l.len() == MAC_LINE)
            .and_then(|l| json::unbase64(std::str::from_utf8(&l).ok()?))
            .ok_or(Error::Header("has no MAC"))?;

        let key = header
            .recipients
            .iter()
            .find_map(|s| identity.open(labels, s, &header.boundary).transpose())
            .ok_or_else(|| Error::NoKey(header.listed()))??;
        hmac::verify(&key.header_key(labels, header.salt())?, &signed, &mac)
            .map_err(|_| Error::HeaderMac)?;
        Ok((header, key))
    }
}

/// The start of the first line; the version follows.
fn magic(labels: &Labels) -> String {
    format!("{}/v", labels.format)
}
