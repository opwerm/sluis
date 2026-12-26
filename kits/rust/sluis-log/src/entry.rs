//! The entries of a log and the records in them, as the writer makes them (actors/writer/internal/writerd/
//! entry.go, tree.go).
//!
//! - **Paths** (C2SP tlog-tiles): an entry bundle is `tile/entries/<N>`, with `N` as groups of three
//!   digits led by `x`, and a bundle that is not full is `<N>.p/<W>`. A bundle holds up to 256 entries,
//!   each with a two-octet length before it.
//! - **An entry** is RFC 8785 canonical JSON of one of two kinds: a `record` entry, which is the clear
//!   envelope of a record and the record sealed under its tenant's evidence key, and a `seal` entry,
//!   which ends a batch and holds no tenant data (0029, "Sealing").
//! - **A record that names no tenant** has no `metadata.tenant_uid` in its envelope either, as audit's writer
//!   writes it: it is sealed under the scope's own evidence key at the address `[scope, "-", kind, id]`, and it
//!   is filed under the scope's own tenant, the operator's ([audit 0025]). sluis's own writer gave such a record
//!   the boundary's default tenant instead, so a log may hold both forms. [`RecordEntry::filed_under`] says
//!   which tenant an entry is filed under.
//!
//! [audit 0025]: https://github.com/truvity/audit/blob/master/docs/decisions/0025-a-record-with-no-tenant.md
//! - **The record** is what key@ opens. The envelope is a projection of it that the writer computed
//!   before sealing, so a reader that opens the record checks that the two agree and catches a writer
//!   that lies in the envelope (0029, "Encryption and crypto-shredding"). [`Opened::check`] does.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

/// The height of every tile of a `tlog-tiles` log: 256 hashes or entries.
pub const TILE: u64 = 256;

/// The kind of the address a record is sealed at; the id is [`seal_id`]. key@ binds the boundary, the
/// tenant, the kind and the id into the envelope (writerd.SealKind).
pub const SEAL_KIND: &str = "audit-entry";

/// The id of the address a record is sealed at: `<project>/<kind>/<log>/<record id>` (writerd.SealID).
#[must_use]
pub fn seal_id(project: &str, kind: &str, log: &str, uid: &str) -> String {
    format!("{project}/{kind}/{log}/{uid}")
}

/// The path of an entry bundle below the log's prefix: `tile/entries/<N>`, and `<N>.p/<W>` for a bundle
/// of `width` entries when that is fewer than a full tile.
#[must_use]
pub fn bundle_path(mut n: u64, width: u64) -> String {
    let mut s = format!("{:03}", n % 1000);
    while n >= 1000 {
        n /= 1000;
        s = format!("x{:03}/{s}", n % 1000);
    }
    let mut p = format!("tile/entries/{s}");
    if width < TILE {
        p.push_str(&format!(".p/{width}"));
    }
    p
}

/// Reads the entries of a bundle: each is a two-octet length and the entry.
///
/// # Errors
///
/// `None` when the bundle is cut short.
#[must_use]
pub fn parse_bundle(mut b: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?]));
        out.push(b.get(2..2 + n)?);
        b = &b[2 + n..];
    }
    Some(out)
}

/// The first `width` entries of the bundle that starts at entry `first`, read from its own path or, with `full`, from the
/// path of the full bundle that stands in for it (C2SP tlog-tiles: a client falls back to the full bundle when a partial
/// one is gone). A bundle read from its own path holds exactly its entries; a full one holds at least that many.
///
/// # Errors
///
/// `None` when the bundle is cut short or does not hold that many entries.
#[must_use]
pub fn bundle_entries(data: &[u8], width: u64, full: bool) -> Option<Vec<&[u8]>> {
    let mut bundle = parse_bundle(data)?;
    let width = usize::try_from(width).ok()?;
    if bundle.len() < width || (!full && bundle.len() != width) {
        return None;
    }
    bundle.truncate(width);
    Some(bundle)
}

/// An entry of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The end of a batch. It holds no record.
    Seal,
    /// A record, sealed.
    Record(RecordEntry),
}

/// The envelope of a record entry, and the record sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordEntry {
    /// The record id, `metadata.uid`.
    pub uid: String,
    /// The tenant the envelope names, `metadata.tenant_uid`; empty when it names none (audit 0025). It is
    /// the tenant of the seal address: an empty one is the `-` of the scope's own key.
    pub tenant: String,
    /// `time`, in milliseconds.
    pub time_ms: i64,
    /// `class_uid`.
    pub class_uid: i64,
    /// `activity_id`.
    pub activity_id: i64,
    /// `status_id`.
    pub status_id: i64,
    /// `actor.user.type_id`.
    pub actor_type_id: i64,
    /// The writer's stamp, in milliseconds.
    pub recorded_ms: i64,
    /// The envelope key@ made.
    pub sealed: Vec<u8>,
}

impl RecordEntry {
    /// The tenant the entry is filed under in the index: the tenant its envelope names, or, for an entry that
    /// names none, `operator`, the scope's own tenant (audit 0025; in sluis the boundary's default tenant).
    /// `None` when the entry names no tenant and the boundary declares no operator's tenant.
    #[must_use]
    pub fn filed_under<'a>(&'a self, operator: &'a str) -> Option<&'a str> {
        if !self.tenant.is_empty() {
            Some(&self.tenant)
        } else if !operator.is_empty() {
            Some(operator)
        } else {
            None
        }
    }
}

/// Why an entry or a record is not what the writer makes. A closed word; never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The entry is not canonical JSON of a known kind.
    Entry,
    /// The record is not a record of the sluis form.
    Record,
    /// The record and the envelope of its entry disagree.
    Envelope,
}

impl Error {
    /// The word for logs and refusals.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Entry => "entry.format",
            Self::Record => "record.format",
            Self::Envelope => "envelope.disagrees",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

impl std::error::Error for Error {}

fn int(v: &Value, path: &[&str]) -> Option<i64> {
    get(v, path)?.as_i64()
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    get(v, path)?.as_str()
}

fn get<'a>(mut v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    for k in path {
        v = v.get(k)?;
    }
    Some(v)
}

/// Reads an entry of the log.
///
/// # Errors
///
/// [`Error::Entry`] for anything the writer does not make.
pub fn parse_entry(bytes: &[u8]) -> Result<Entry, Error> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| Error::Entry)?;
    match text(&v, &["entry"]) {
        Some("seal") => Ok(Entry::Seal),
        Some("record") => {
            let sealed = STANDARD
                .decode(text(&v, &["sealed"]).ok_or(Error::Entry)?)
                .map_err(|_| Error::Entry)?;
            let n = |p: &[&str]| int(&v, p).ok_or(Error::Entry);
            let s = |p: &[&str]| text(&v, p).filter(|s| !s.is_empty()).ok_or(Error::Entry);
            // A record that names no tenant has no member (audit 0025); a member that is there must name one.
            let tenant = match get(&v, &["metadata", "tenant_uid"]) {
                None => String::new(),
                Some(_) => s(&["metadata", "tenant_uid"])?.to_owned(),
            };
            Ok(Entry::Record(RecordEntry {
                uid: s(&["metadata", "uid"])?.to_owned(),
                tenant,
                time_ms: n(&["time"])?,
                class_uid: n(&["class_uid"])?,
                activity_id: n(&["activity_id"])?,
                status_id: n(&["status_id"])?,
                actor_type_id: n(&["actor", "user", "type_id"])?,
                recorded_ms: n(&["writer", "recorded_at"])?,
                sealed,
            }))
        }
        _ => Err(Error::Entry),
    }
}

/// A record key@ opened, with the entry it came from.
pub struct Opened {
    value: Value,
}

impl Opened {
    /// Reads the plaintext key@ returned as a record.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] when it is not JSON.
    pub fn parse(plaintext: &[u8]) -> Result<Self, Error> {
        let value: Value = serde_json::from_slice(plaintext).map_err(|_| Error::Record)?;
        value
            .is_object()
            .then_some(Self { value })
            .ok_or(Error::Record)
    }

    /// Checks that the record and the clear envelope of its entry agree on every field the envelope
    /// projects, and that the record names this boundary (`metadata.log_name`, which the writer checks
    /// against the log). A record that names a tenant must name the one it was routed to, so an envelope
    /// that names none may not stand for a record that names one. A record that names none was routed to
    /// the operator's own tenant: sluis's writer states that tenant in the envelope, and audit's writer
    /// states none (audit 0025).
    ///
    /// # Errors
    ///
    /// [`Error::Envelope`] on any disagreement, [`Error::Record`] when a field is missing.
    pub fn check(&self, e: &RecordEntry, boundary: &str) -> Result<(), Error> {
        let v = &self.value;
        let agree = int(v, &["time"]) == Some(e.time_ms)
            && int(v, &["class_uid"]) == Some(e.class_uid)
            && int(v, &["activity_id"]) == Some(e.activity_id)
            && int(v, &["status_id"]) == Some(e.status_id)
            && int(v, &["actor", "user", "type_id"]) == Some(e.actor_type_id)
            && text(v, &["metadata", "uid"]) == Some(e.uid.as_str())
            && text(v, &["metadata", "tenant_uid"]).is_none_or(|t| t == e.tenant);
        if !agree {
            return Err(Error::Envelope);
        }
        if text(v, &["metadata", "log_name"]) != Some(boundary) {
            return Err(Error::Envelope);
        }
        Ok(())
    }

    /// The text at a path of members of the record; `None` when there is none.
    #[must_use]
    pub fn text(&self, path: &[&str]) -> Option<&str> {
        text(&self.value, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = r#"{"activity_id":3,"actor":{"user":{"type_id":3,"uid":"key@dev"}},"class_uid":6003,"metadata":{"event_code":"key.open","log_name":"dev","product":{"name":"sluis"},"tenant_uid":"acme","uid":"01950000-0000-7000-8000-000000000001"},"status_id":1,"time":1793750400000}"#;

    fn envelope() -> RecordEntry {
        RecordEntry {
            uid: "01950000-0000-7000-8000-000000000001".into(),
            tenant: "acme".into(),
            time_ms: 1_793_750_400_000,
            class_uid: 6003,
            activity_id: 3,
            status_id: 1,
            actor_type_id: 3,
            recorded_ms: 0,
            sealed: Vec::new(),
        }
    }

    /// An entry whose clear envelope differs from the record in one field each is refused, and the
    /// envelope that agrees is accepted.
    ///
    /// verifies: REQ-AUDIT-153
    #[test]
    fn an_envelope_that_differs_from_the_record_in_one_field_is_refused() {
        let opened = Opened::parse(RECORD.as_bytes()).unwrap();
        assert_eq!(opened.check(&envelope(), "dev"), Ok(()));
        type Lie = Box<dyn Fn(&mut RecordEntry)>;
        let lies: [(&str, Lie); 7] = [
            ("time", Box::new(|e| e.time_ms += 1)),
            ("class_uid", Box::new(|e| e.class_uid += 1)),
            ("activity_id", Box::new(|e| e.activity_id += 1)),
            ("status_id", Box::new(|e| e.status_id += 1)),
            ("actor type_id", Box::new(|e| e.actor_type_id += 1)),
            ("metadata.uid", Box::new(|e| e.uid.push('x'))),
            (
                "metadata.tenant_uid",
                Box::new(|e| e.tenant = "globex".into()),
            ),
        ];
        for (field, lie) in lies {
            let mut e = envelope();
            lie(&mut e);
            assert_eq!(opened.check(&e, "dev"), Err(Error::Envelope), "{field}");
        }
        // The record names this boundary: the same record under another boundary's log is refused.
        assert_eq!(
            opened.check(&envelope(), "prod"),
            Err(Error::Envelope),
            "metadata.log_name"
        );
    }

    /// An entry of a record that names no tenant has no `metadata.tenant_uid` (audit 0025): it is read, it is
    /// filed under the operator's tenant, and an entry that names one is filed under its own. A member that
    /// is there and names nobody is not the writer's form.
    #[test]
    fn an_entry_that_names_no_tenant_is_filed_under_the_operators_tenant() {
        let entry = |md: &str| {
            format!(
                r#"{{"activity_id":3,"actor":{{"user":{{"type_id":3,"uid":"key@dev"}}}},"class_uid":6003,"entry":"record","metadata":{{{md}"uid":"u1"}},"sealed":"AAAA","status_id":1,"time":1,"writer":{{"recorded_at":2}}}}"#
            )
        };
        let Ok(Entry::Record(none)) = parse_entry(entry("").as_bytes()) else {
            panic!("an entry that names no tenant is refused")
        };
        assert_eq!(none.tenant, "");
        assert_eq!(none.filed_under("acme"), Some("acme"));
        assert_eq!(none.filed_under(""), None);
        let Ok(Entry::Record(named)) = parse_entry(entry(r#""tenant_uid":"globex","#).as_bytes())
        else {
            panic!("an entry that names a tenant is refused")
        };
        assert_eq!(named.filed_under("acme"), Some("globex"));
        for bad in [
            r#""tenant_uid":"","#,
            r#""tenant_uid":null,"#,
            r#""tenant_uid":7,"#,
        ] {
            assert_eq!(
                parse_entry(entry(bad).as_bytes()),
                Err(Error::Entry),
                "{bad}"
            );
        }
    }

    /// The record of an envelope that names no tenant must name none either; one that names none matches an
    /// envelope of either form.
    #[test]
    fn an_envelope_that_names_no_tenant_does_not_stand_for_a_record_that_names_one() {
        let named = Opened::parse(RECORD.as_bytes()).unwrap();
        let mut e = envelope();
        e.tenant = String::new();
        assert_eq!(named.check(&e, "dev"), Err(Error::Envelope));
        let none = RECORD.replace(r#""tenant_uid":"acme","#, "");
        let none = Opened::parse(none.as_bytes()).unwrap();
        assert_eq!(none.check(&e, "dev"), Ok(()));
        assert_eq!(none.check(&envelope(), "dev"), Ok(()));
    }

    #[test]
    fn bundle_paths_follow_tlog_tiles() {
        assert_eq!(bundle_path(0, 256), "tile/entries/000");
        assert_eq!(bundle_path(7, 3), "tile/entries/007.p/3");
        assert_eq!(bundle_path(1234, 256), "tile/entries/x001/234");
        assert_eq!(
            bundle_path(1_234_067, 12),
            "tile/entries/x001/x234/067.p/12"
        );
    }

    #[test]
    fn a_bundle_is_length_prefixed_and_a_cut_one_is_refused() {
        let b = [0, 2, b'a', b'b', 0, 1, b'c'];
        assert_eq!(parse_bundle(&b), Some(vec![&b"ab"[..], &b"c"[..]]));
        assert_eq!(parse_bundle(&b[..5]), None);
        assert_eq!(parse_bundle(&[]), Some(vec![]));
    }
}
