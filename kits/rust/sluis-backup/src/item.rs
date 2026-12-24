//! An item as a line of its kind's file.

use serde::{Deserialize, Serialize};

use crate::json::{self, B64};

/// The longest line of an item, without its newline: 4 MiB. It bounds what a reader holds.
pub const LINE_MAX: usize = 4 * 1024 * 1024;
const PART_MAX: usize = 128;
const ADDRESS_MAX: usize = 300;

/// An item as store@ holds it: a sealed value is still sealed, and a hashed one still a hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// `<boundary>/<tenant | ->/<kind>/<id>`.
    pub address: String,
    /// The version store@ counts, from 1.
    pub version: u64,
    /// The kind's Protobuf message, or its envelope.
    pub value: Vec<u8>,
    /// When the item expires, as RFC 3339 in UTC (the Protobuf JSON mapping of a Timestamp).
    pub expires_at: Option<String>,
    /// The entries of the declared indexes.
    pub indexes: Vec<Index>,
}

/// One entry of a declared index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Index {
    pub name: String,
    pub value: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    indexes: Vec<LineIndex>,
    value: B64,
    /// A 64-bit number is a string in JSON (the Protobuf JSON mapping).
    version: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LineIndex {
    name: String,
    value: B64,
}

impl Item {
    /// The line of the item in the file of `kind` of an archive of `boundary`, without its newline.
    pub(crate) fn line(&self, boundary: &str, kind: &str) -> Result<Vec<u8>, &'static str> {
        let mut indexes = self.indexes.clone();
        indexes.sort();
        let line = Line {
            address: self.address.clone(),
            expires_at: self.expires_at.clone(),
            indexes: indexes
                .into_iter()
                .map(|i| LineIndex {
                    name: i.name,
                    value: B64(i.value),
                })
                .collect(),
            value: B64(self.value.clone()),
            version: self.version.to_string(),
        };
        line.check(boundary, kind)?;
        let b = json::canonical(&line).ok_or("has no canonical form")?;
        if b.len() > LINE_MAX {
            return Err("is longer than 4 MiB");
        }
        Ok(b)
    }

    pub(crate) fn parse(line: &[u8], boundary: &str, kind: &str) -> Result<Self, &'static str> {
        let l: Line = json::parse(line)?;
        let version = l.check(boundary, kind)?;
        Ok(Self {
            address: l.address,
            version,
            value: l.value.0,
            expires_at: l.expires_at,
            indexes: l
                .indexes
                .into_iter()
                .map(|i| Index {
                    name: i.name,
                    value: i.value.0,
                })
                .collect(),
        })
    }
}

impl Line {
    /// Checks the rules of a line and gives its version.
    fn check(&self, boundary: &str, kind: &str) -> Result<u64, &'static str> {
        if !valid_address(&self.address) {
            return Err("the address is not one");
        }
        let mut parts = self.address.split('/');
        if parts.next() != Some(boundary) || parts.nth(1) != Some(kind) {
            return Err("the address is of another boundary or kind");
        }
        if !self.expires_at.as_deref().is_none_or(valid_time) {
            return Err("expires_at is not a time in UTC");
        }
        let entries = |i: usize| (&self.indexes[i].name, &self.indexes[i].value.0);
        if (1..self.indexes.len()).any(|i| entries(i - 1) >= entries(i)) {
            return Err("the indexes are not sorted, or one is there twice");
        }
        match self.version.parse::<u64>() {
            Ok(v) if v > 0 && v.to_string() == self.version => Ok(v),
            _ => Err("the version is not a number from 1"),
        }
    }
}

/// A part of an address: 1 to 128 lower-case letters, digits, `-`, `_` and `.`, never `.` or `..` (store-api.md "Address").
pub fn valid_part(p: &str) -> bool {
    (1..=PART_MAX).contains(&p.len())
        && p != "."
        && p != ".."
        && p.bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

/// `<boundary>/<tenant | ->/<kind>/<id>`; a part of an id may hold single colons between two parts.
pub fn valid_address(a: &str) -> bool {
    let parts: Vec<&str> = a.split('/').collect();
    a.len() <= ADDRESS_MAX
        && parts.len() >= 4
        && parts[..3].iter().all(|p| valid_part(p))
        && parts[3..]
            .iter()
            .all(|p| p.len() <= PART_MAX && p.split(':').all(valid_part))
}

/// What orders two times that [`valid_time`] accepts: the text to the second, which has one width, and the fraction in
/// nanoseconds. The texts themselves do not sort, since `Z` comes after `.`.
pub(crate) fn instant(s: &str) -> (&str, u32) {
    let s = s.strip_suffix('Z').unwrap_or(s);
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    (whole, format!("{fraction:0<9}").parse().unwrap_or(0))
}

/// A time as the Protobuf JSON mapping writes a Timestamp: `2026-12-24T17:00:00Z`, with 3, 6 or 9 digits of a fraction when it has
/// one, and no more than it needs.
pub fn valid_time(s: &str) -> bool {
    let Some(s) = s.strip_suffix('Z').filter(|s| s.is_ascii()) else {
        return false;
    };
    let (whole, fraction) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    let form = whole.len() == 19
        && whole.bytes().enumerate().all(|(i, c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            _ => c.is_ascii_digit(),
        });
    if !form {
        return false;
    }
    let n = |r: std::ops::Range<usize>| whole[r].parse::<u32>().unwrap_or(u32::MAX);
    let (year, month, day) = (n(0..4), n(5..7), n(8..10));
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    year > 0
        && (1..=days).contains(&day)
        && n(11..13) < 24
        && n(14..16) < 60
        && n(17..19) < 60
        && fraction.is_none_or(|f| {
            matches!(f.len(), 3 | 6 | 9)
                && f.bytes().all(|c| c.is_ascii_digit())
                && !f.ends_with("000")
        })
}
