//! The vectors in `tests/testdata/key`, which the Go tests of key@ read too. Their keys are public test data. Those of the wrap of a data
//! key are read in `crate::pair`.

use serde_json::Value;
use zeroize::Zeroizing;

use super::{CheckedItem, DataKey, WrapContext};
use crate::envelope::{Address, EVIDENCE, EnvelopeHeader, SECRET, envelope_header, open_envelope};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "{s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text<'a>(v: &'a Value, member: &str) -> &'a str {
    v[member]
        .as_str()
        .unwrap_or_else(|| panic!("no member {member}"))
}

fn key(hex: &str) -> DataKey {
    DataKey::from_bytes(Zeroizing::new(unhex(hex).try_into().unwrap()))
}

#[test]
fn the_sealed_record_opens_at_its_own_address_only() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../../tests/testdata/key/record-vector.json"
    ))
    .unwrap();
    let record = &v["record"];
    let key = key(text(&v, "data_key"));
    let envelope = unhex(text(record, "envelope"));
    assert_eq!(
        envelope_header(&envelope).unwrap(),
        EnvelopeHeader {
            purpose: EVIDENCE,
            generation: 1
        }
    );
    let at = Address {
        boundary: text(&v, "installation"),
        tenant: text(record, "tenant"),
        kind: text(record, "kind"),
        id: text(record, "id"),
    };
    let plain = open_envelope(&key, &envelope, EVIDENCE, &at).unwrap();
    assert_eq!(plain.as_slice(), text(record, "plaintext").as_bytes());

    for other in [
        Address {
            boundary: "stage",
            ..at
        },
        Address { tenant: "", ..at },
        Address {
            kind: "kv-secret",
            ..at
        },
        Address { id: "p", ..at },
    ] {
        assert!(open_envelope(&key, &envelope, EVIDENCE, &other).is_err());
    }
    assert!(open_envelope(&key, &envelope, SECRET, &at).is_err());
    for i in 0..envelope.len() {
        let mut changed = envelope.clone();
        changed[i] ^= 1;
        assert!(
            open_envelope(&key, &changed, EVIDENCE, &at).is_err(),
            "byte {i}"
        );
    }
    assert!(envelope_header(&envelope[..33]).is_err());
}

#[test]
fn every_mac_of_the_vectors_is_made() {
    let macs: Value = serde_json::from_str(include_str!(
        "../../../../../tests/testdata/key/mac-vectors.json"
    ))
    .unwrap();
    let cases = macs["cases"].as_array().unwrap();
    assert!(cases.iter().any(|c| c.get("kv_id").is_some()));
    for case in cases {
        let tag = key(text(case, "key"))
            .mac(text(case, "label"), &unhex(text(case, "input")))
            .unwrap();
        assert_eq!(tag.as_slice(), unhex(text(case, "mac")), "{}", case["name"]);
    }
}

/// Neither language made these vectors; the Go tests of key@ read them too.
///
/// verifies: REQ-KEYS-338
#[test]
fn the_checks_of_the_vectors() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../../tests/testdata/key/data-key-check-vectors.json"
    ))
    .unwrap();
    let checks = v["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 4);
    for c in checks {
        let (ephemeral, wrapped) = (unhex(text(c, "ephemeral")), unhex(text(c, "wrapped")));
        let context = WrapContext {
            boundary: text(c, "boundary"),
            tenant: text(c, "tenant"),
            purpose: text(c, "purpose"),
            generation: u32::try_from(c["generation"].as_u64().unwrap()).unwrap(),
            recipient: text(c, "recipient"),
        };
        let item = CheckedItem {
            id: text(c, "id"),
            form: text(c, "form"),
            ephemeral: &ephemeral,
            wrapped: &wrapped,
        };
        let (key, want) = (key(text(c, "data_key")), unhex(text(c, "check")));
        let name = text(c, "name");
        assert_eq!(
            key.check(&context, &item).unwrap().as_slice(),
            want,
            "{name}"
        );
        assert!(key.checks(&context, &item, &want), "{name}");
        assert!(!key.checks(&context, &item, &want[..47]), "{name}");
        assert!(!key.checks(&context, &item, &[]), "{name}");
        let other = CheckedItem { id: "x", ..item };
        assert!(!key.checks(&context, &other, &want), "{name}");
    }
}
