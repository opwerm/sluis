//! The vectors in `tests/testdata/key`, which the Go tests of key@ read too. Their keys are public test data.

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{DataKey, WrapContext, open_data_key, wrap_data_key};
use crate::envelope::{Address, EVIDENCE, SECRET, envelope_header, open_envelope};
use crate::key::{P384Recipient, wrap_key};
use crate::sluis::LABELS;
use crate::{Error, envelope::EnvelopeHeader};

/// The SubjectPublicKeyInfo of an uncompressed P-384 point, up to the point.
const SPKI_PREFIX: &str = "3076301006072a8648ce3d020106052b81040022036200";

fn wraps() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../tests/testdata/key/kv-wrap-vector.json"
    ))
    .unwrap()
}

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

fn private(scalar: &str) -> PrivateKey {
    PrivateKey::from_private_key(&ECDH_P384, &unhex(scalar)).unwrap()
}

/// The KV store's wrap, at the top of the file, and the two of `wraps`: the tenant's and the boundary's.
fn all(v: &Value) -> Vec<(Value, WrapContext<'_>)> {
    let mut out = vec![(v.clone(), context(v, v, "scope"))];
    for w in v["wraps"].as_array().unwrap() {
        out.push((w.clone(), context(v, w, "tenant")));
    }
    assert_eq!(out.len(), 3);
    out
}

fn context<'a>(v: &'a Value, w: &'a Value, tenant: &str) -> WrapContext<'a> {
    WrapContext {
        boundary: text(v, "installation"),
        tenant: text(w, tenant),
        purpose: text(w, "purpose"),
        generation: u32::try_from(w["generation"].as_u64().unwrap()).unwrap(),
        recipient: text(w, "recipient"),
    }
}

fn recipient(v: &Value) -> P384Recipient {
    let spki = [unhex(SPKI_PREFIX), unhex(text(v, "recipient_public"))].concat();
    P384Recipient::from_spki(&spki).unwrap()
}

#[test]
fn the_wraps_of_key_at_open_and_are_made_again_byte_for_byte() {
    let v = wraps();
    let holder = private(text(&v, "recipient_private"));
    let to = recipient(&v);
    for (w, c) in all(&v) {
        let ephemeral = unhex(text(&w, "ephemeral_public"));
        let wrapped = unhex(text(&w, "wrapped_key"));
        let key = open_data_key(&holder, &ephemeral, &wrapped, &c).unwrap();
        assert_eq!(key.as_bytes().as_slice(), unhex(text(&w, "data_key")));
        let (enc, again) = wrap_key(
            LABELS.wrap,
            &c,
            &private(text(&w, "ephemeral_private")),
            &to,
            key.as_bytes(),
        )
        .unwrap();
        assert_eq!((enc, again), (ephemeral, wrapped));
    }
}

#[test]
fn a_wrap_opens_at_its_own_context_only() {
    let v = wraps();
    let holder = private(text(&v, "recipient_private"));
    let c = context(&v, &v, "scope");
    let ephemeral = unhex(text(&v, "ephemeral_public"));
    let wrapped = unhex(text(&v, "wrapped_key"));
    for other in [
        WrapContext {
            boundary: "stage",
            ..c
        },
        WrapContext { tenant: "", ..c },
        WrapContext {
            purpose: "mac",
            ..c
        },
        WrapContext { generation: 2, ..c },
        WrapContext {
            recipient: "another",
            ..c
        },
    ] {
        let got = open_data_key(&holder, &ephemeral, &wrapped, &other);
        assert!(matches!(got, Err(Error::Unwrap)), "{other:?}");
    }
    let mut changed = wrapped.clone();
    changed[0] ^= 1;
    assert!(open_data_key(&holder, &ephemeral, &changed, &c).is_err());
    let stranger = PrivateKey::generate(&ECDH_P384).unwrap();
    assert!(open_data_key(&stranger, &ephemeral, &wrapped, &c).is_err());
}

#[test]
fn a_new_wrap_opens_with_the_recipient_s_key() {
    let v = wraps();
    let holder = private(text(&v, "recipient_private"));
    let c = context(&v, &v, "scope");
    let key = DataKey::from_bytes(Zeroizing::new([7; 32]));
    let made = wrap_data_key(&recipient(&v), &key, &c).unwrap();
    let opened = open_data_key(&holder, &made.ephemeral, &made.wrapped, &c).unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    assert_ne!(made, wrap_data_key(&recipient(&v), &key, &c).unwrap());
    assert_eq!(format!("{opened:?}"), "DataKey(..)");
}

#[test]
fn the_sealed_record_opens_at_its_own_address_only() {
    let v = wraps();
    let holder = private(text(&v, "recipient_private"));
    let record = &v["record"];
    let (w, c) = all(&v)
        .into_iter()
        .find(|(w, _)| w["name"] == record["wrap"])
        .unwrap();
    let key = open_data_key(
        &holder,
        &unhex(text(&w, "ephemeral_public")),
        &unhex(text(&w, "wrapped_key")),
        &c,
    )
    .unwrap();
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
        let key: [u8; 32] = unhex(text(case, "key")).try_into().unwrap();
        let tag = DataKey::from_bytes(Zeroizing::new(key))
            .mac(text(case, "label"), &unhex(text(case, "input")))
            .unwrap();
        assert_eq!(tag.as_slice(), unhex(text(case, "mac")), "{}", case["name"]);
    }
}
