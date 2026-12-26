//! The row of the search index for a record that was opened and checked against its entry ([`Opened::check`]).

use aws_lc_rs::digest;
use sluis_log::entry::{Error, Opened, RecordEntry};
use sluis_proto::atoom::index::v1alpha2::Row;

use crate::columns;

/// The row of the index for this record: the fixed columns of the index port, the columns of the declaration
/// ([`crate::columns`]) and the record once, as the entry. `tenant` is the
/// tenant the entry is filed under ([`RecordEntry::filed_under`]). `plaintext` is the bytes key@ opened,
/// which are kept as they are (RFC 8785 bytes; nothing re-encodes a record).
///
/// # Errors
///
/// [`Error::Record`] when a column the writer requires is missing.
pub fn row(
    record: &Opened,
    e: &RecordEntry,
    tenant: &str,
    seq: u64,
    plaintext: Vec<u8>,
) -> Result<Row, Error> {
    let req = |p: &[&str]| {
        record
            .text(p)
            .filter(|s| !s.is_empty())
            .ok_or(Error::Record)
    };
    // The hash of the record is the SHA-384 of its bytes, the digest 0006 fixes for hashes.
    let hash = digest::digest(&digest::SHA384, &plaintext)
        .as_ref()
        .to_vec();
    let mut row = Row {
        tenant: tenant.to_owned(),
        hash,
        seq: i64::try_from(seq).map_err(|_| Error::Record)?,
        time_ms: e.time_ms,
        entry_id: e.uid.clone(),
        entry: plaintext,
        ..Row::default()
    };
    let (col_text, col_int) = (columns::text, columns::int);
    let c = &mut row.columns;
    c.insert(columns::RECORDED_MS.into(), col_int(e.recorded_ms));
    c.insert(
        columns::BOUNDARY.into(),
        col_text(req(&["metadata", "log_name"])?),
    );
    c.insert(
        columns::ACTION.into(),
        col_text(req(&["metadata", "event_code"])?),
    );
    c.insert(columns::CLASS_UID.into(), col_int(e.class_uid));
    c.insert(columns::ACTIVITY_ID.into(), col_int(e.activity_id));
    c.insert(columns::STATUS_ID.into(), col_int(e.status_id));
    c.insert(
        columns::ACTOR_UID.into(),
        col_text(req(&["actor", "user", "uid"])?),
    );
    c.insert(columns::ACTOR_TYPE_ID.into(), col_int(e.actor_type_id));
    c.insert(
        columns::PRODUCT.into(),
        col_text(req(&["metadata", "product", "name"])?),
    );
    // An optional text the record leaves out is no column: a match on it finds nothing, as an empty value did before.
    for (name, path) in [
        (columns::STATUS_CODE, &["status_code"][..]),
        (columns::TRACE_ID, &["metadata", "correlation_uid"][..]),
    ] {
        let found = record.text(path).unwrap_or_default();
        if !found.is_empty() {
            c.insert(name.into(), col_text(found));
        }
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const RECORD_VECTORS: &str =
        include_str!("../../../kits/conformance/audit/record-vectors.json");

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    /// verifies: REQ-AUDIT-004
    #[test]
    fn the_hash_of_a_record_is_the_sha384_of_its_canonical_bytes() {
        let f: Value = serde_json::from_str(RECORD_VECTORS).unwrap();
        let cases = f["cases"].as_array().unwrap();
        assert!(!cases.is_empty(), "no record vectors");
        for c in cases {
            let text = c["expected"].as_str().unwrap();
            let rec: Value = serde_json::from_str(text).unwrap();
            let int = |p: &str| rec.pointer(p).and_then(Value::as_i64).unwrap();
            let string = |p: &str| rec.pointer(p).and_then(Value::as_str);
            let e = RecordEntry {
                uid: string("/metadata/uid").unwrap().to_owned(),
                tenant: string("/metadata/tenant_uid")
                    .unwrap_or_default()
                    .to_owned(),
                time_ms: int("/time"),
                class_uid: int("/class_uid"),
                activity_id: int("/activity_id"),
                status_id: int("/status_id"),
                actor_type_id: int("/actor/user/type_id"),
                recorded_ms: 0,
                sealed: Vec::new(),
            };
            let opened = Opened::parse(text.as_bytes()).unwrap();
            let row = row(&opened, &e, "operator", 1, text.as_bytes().to_vec()).unwrap();
            assert_eq!(
                hex(&row.hash),
                c["sha384"].as_str().unwrap(),
                "{}",
                c["name"]
            );
        }
    }
}
