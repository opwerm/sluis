//! The Protobuf message of a plain or hashed kind (`sluis.<writer>.v2alpha1.<Kind>`), when the
//! contracts have one, and the sealed envelope check.

/// The sealed envelope's version byte (store-api.md "The sealed envelope").
const ENVELOPE_VERSION: u8 = 0x01;
/// The purpose byte of a stored item: `data`, the purpose of every sealed kind but four.
const PURPOSE_DATA: u8 = 0x01;
/// The purpose byte of `chain`, the purpose of the kind `BrowserSession` (ADR 0059): it is sealed as the facts of a chain are.
const PURPOSE_CHAIN: u8 = 0x05;
/// The purpose byte of `credential`, the purpose of the kind `StaffPasskey` and of no other (ADR 0006, "Data keys").
const PURPOSE_CREDENTIAL: u8 = 0x06;
/// The purpose byte of `secret`, the purpose of the two kinds of a KV store and of no other (ADR 0047).
const PURPOSE_SECRET: u8 = 0x07;
/// The segment of the one kind whose value is sealed under `chain`. A `SessionChain` is a hashed kind that holds a sealed field.
const CHAIN_KIND: &str = "browser-session";
/// The segment of the one kind that is sealed under `credential`.
const CREDENTIAL_KIND: &str = "staff-passkey";
/// The segments of the kinds that are sealed under `secret`: `KvSecret` and `KvVersion`.
const KV_SECRET_KIND: &str = "kv-secret";
const KV_VERSION_KIND: &str = "kv-version";
/// version (1) + purpose (1) + generation (4) + nonce (12) + tag (16).
const ENVELOPE_MIN: usize = 34;

/// Whether `value` has the header and the size of an envelope of the kind with the segment `segment`: the purpose is
/// `credential` for `StaffPasskey`, `chain` for `BrowserSession`, `secret` for `KvSecret` and `KvVersion`, and `data` for every
/// other sealed kind, so a kind is never stored under another's key. store@ never opens it.
#[must_use]
pub fn envelope_ok(segment: &str, value: &[u8]) -> bool {
    let purpose = match segment {
        CREDENTIAL_KIND => PURPOSE_CREDENTIAL,
        CHAIN_KIND => PURPOSE_CHAIN,
        KV_SECRET_KIND | KV_VERSION_KIND => PURPOSE_SECRET,
        _ => PURPOSE_DATA,
    };
    value.len() >= ENVELOPE_MIN && value[0] == ENVELOPE_VERSION && value[1] == purpose
}

#[cfg(test)]
fn decodes_as<M: buffa::Message>(bytes: &[u8]) -> bool {
    M::decode_from_slice(bytes).is_ok()
}

/// The reasons of a `KeyRevocation` (key.proto): a closed list.
const REVOCATION_REASONS: [&str; 4] = ["compromise", "suspicion", "lost-board", "drill"];

/// A `KeyRevocation` item is valid when its message decodes, names one of the four target kinds, a target of that
/// kind's form, a reason of the closed list and a time, when its id is the one that names the target, and when its
/// tenant is empty for a kid, a recipient and a purpose and set for a generation. The kind is
/// create only (ADR 0041), so an item that is wrong cannot be corrected later: it is refused at the write.
fn key_revocation_ok(tenant: &str, id: &str, bytes: &[u8]) -> bool {
    use sluis_proto::sluis::key::v2alpha1::KeyRevocation;
    let Ok(m) = <KeyRevocation as buffa::Message>::decode_from_slice(bytes) else {
        return false;
    };
    if !REVOCATION_REASONS.contains(&m.reason_code.as_str()) || m.revoked_at.as_option().is_none() {
        return false;
    }
    let want = match m.target_kind.as_str() {
        // The label of a pair, as the KeyPlan lists it, has no upper case: it stands in the id as it is.
        "recipient" if sluis_backup::pair::is_label(&m.target) => {
            Some(format!("recipient/{}", m.target))
        }
        "kid" | "recipient" => sluis_store::revocation::thumbprint_label(&m.target)
            .map(|l| format!("{}/{l}", m.target_kind)),
        "purpose" => atoom_blocks_state::address::valid_part(&m.target)
            .then(|| format!("purpose/{}", m.target)),
        "generation" => m
            .target
            .split_once('/')
            .is_some_and(|(p, n)| {
                atoom_blocks_state::address::valid_part(p)
                    && !n.is_empty()
                    && !n.starts_with('0')
                    && n.bytes().all(|b| b.is_ascii_digit())
            })
            .then(|| format!("generation/{}", m.target)),
        _ => None,
    };
    // A revocation of a boundary's key, purpose or recipient has no tenant (the address carries `-`); only a data key
    // generation is a tenant's, and it needs one. A wrong place would be a revocation that no reader finds.
    let tenant_ok = tenant.is_empty() != (m.target_kind == "generation");
    tenant_ok && want.is_some_and(|w| w == id)
}

/// The largest level of a bucket, in thousandths of a token: the release's largest limit (`sluis_store::ratebound::LIMIT_MAX`).
const RATE_WINDOW_MAX: u64 = 100_000 * 1000;

/// A `RateWindow` item is valid when its message decodes and its level is no more than the release's largest bucket. The id
/// is `<limit>/<subject>`: a store id, which the address check already holds to its form.
fn rate_window_ok(_tenant: &str, _id: &str, bytes: &[u8]) -> bool {
    use sluis_proto::sluis::entry::v2alpha1::RateWindow;
    <RateWindow as buffa::Message>::decode_from_slice(bytes)
        .is_ok_and(|m| m.milli_tokens <= RATE_WINDOW_MAX && m.at_ms >= 0)
}

/// The segment of `MaintenanceMode`, and the id of its one item, which has no tenant.
pub const MAINTENANCE_KIND: &str = "maintenance-mode";
pub const MAINTENANCE_ID: &str = "default";

/// Whether the bytes of the `MaintenanceMode` item say that writes are served. Anything else is closed: another state, one
/// that this release does not know, none at all, and bytes that are not the message.
#[must_use]
pub fn maintenance_open(bytes: &[u8]) -> bool {
    use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};
    <MaintenanceMode as buffa::Message>::decode_from_slice(bytes)
        .is_ok_and(|m| m.state.as_known() == Some(MaintenanceState::MAINTENANCE_STATE_OPEN))
}

/// A `MaintenanceMode` item is valid at its one address, with a state this release knows and one that is set.
fn maintenance_ok(tenant: &str, id: &str, bytes: &[u8]) -> bool {
    use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};
    tenant.is_empty()
        && id == MAINTENANCE_ID
        && <MaintenanceMode as buffa::Message>::decode_from_slice(bytes).is_ok_and(|m| {
            matches!(
                m.state.as_known(),
                Some(
                    MaintenanceState::MAINTENANCE_STATE_OPEN
                        | MaintenanceState::MAINTENANCE_STATE_RESTORING
                )
            )
        })
}

/// The kinds whose Protobuf message is in `sluis-proto`, by segment.
//
// planned: every other durable and temp kind that is plain or hashed is passed as bytes today, because
// `sluis-proto` holds no message for it yet (its writer's contract adds it).
type Check = fn(&str, &str, &[u8]) -> bool;
const MAPPED: &[(&str, Check)] = &[
    ("key-revocation", key_revocation_ok),
    (MAINTENANCE_KIND, maintenance_ok),
    ("rate-window", rate_window_ok),
];

/// Whether the bytes are the kind's message (and, for a kind that has rules of its own, a valid one for the tenant and the id). None
/// when the contracts have no message for the kind yet: the bytes are then passed on as they are.
#[must_use]
pub fn decodes(segment: &str, tenant: &str, id: &str, bytes: &[u8]) -> Option<bool> {
    MAPPED
        .iter()
        .find(|(s, _)| *s == segment)
        .map(|(_, check)| check(tenant, id, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as _;
    use sluis_proto::atoom::common::v1alpha1::Refusal;

    fn item(kind: &str, target: &str, reason: &str, time: bool) -> Vec<u8> {
        use buffa::Message as _;
        use sluis_proto::sluis::key::v2alpha1::KeyRevocation;
        KeyRevocation {
            target_kind: kind.into(),
            target: target.into(),
            reason_code: reason.into(),
            revoked_at: if time {
                buffa::MessageField::some(buffa_types::google::protobuf::Timestamp {
                    seconds: 1_793_800_000,
                    ..Default::default()
                })
            } else {
                buffa::MessageField::none()
            },
            ..KeyRevocation::default()
        }
        .encode_to_vec()
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../tests/testdata/keyrevocation/ids.json"
        ))
        .unwrap()
    }

    /// verifies: REQ-KEYS-091
    /// The id of an item is the one that names its target, with the encoding of the shared vectors (which key@ in Go and
    /// the readers to come in Rust hold to): the label of a kid or a recipient is the lower-case base32 of its
    /// thumbprint, and a recipient that is named by the label of its pair stands in the id as it is.
    #[test]
    fn a_key_revocation_is_valid_only_under_the_id_that_names_its_target() {
        let v = vectors();
        let ids = v["ids"].as_array().unwrap();
        assert!(ids.len() >= 10, "a sweep over nothing proves nothing");
        for c in ids {
            let (kind, target, id) = (
                c["target_kind"].as_str().unwrap(),
                c["target"].as_str().unwrap(),
                c["id"].as_str().unwrap(),
            );
            let bytes = item(kind, target, "compromise", true);
            let tenant = if kind == "generation" { "t1" } else { "" };
            assert_eq!(
                decodes("key-revocation", tenant, id, &bytes),
                Some(true),
                "{kind} {target}"
            );
            // Another id, and a reason outside the list, and no time, are refused: the item cannot be corrected later.
            assert_eq!(
                decodes("key-revocation", tenant, "kid/other", &bytes),
                Some(false),
                "{id}"
            );
            assert_eq!(
                decodes(
                    "key-revocation",
                    tenant,
                    id,
                    &item(kind, target, "because", true)
                ),
                Some(false)
            );
            assert_eq!(
                decodes(
                    "key-revocation",
                    tenant,
                    id,
                    &item(kind, target, "drill", false)
                ),
                Some(false)
            );
            // The tenant is the other way round: a generation with none, and any other target in a tenant, are refused.
            let other = if kind == "generation" { "" } else { "t1" };
            assert_eq!(
                decodes("key-revocation", other, id, &bytes),
                Some(false),
                "{kind} {target} in tenant {other:?}"
            );
            if kind == "kid" || kind == "recipient" && target.len() == 43 {
                assert_eq!(
                    sluis_store::revocation::thumbprint_label(target).as_deref(),
                    id.split_once('/').map(|x| x.1)
                );
            }
        }
        for c in v["refused"].as_array().unwrap() {
            let (kind, target) = (
                c["target_kind"].as_str().unwrap(),
                c["target"].as_str().unwrap(),
            );
            for id in [format!("{kind}/{target}"), format!("{kind}/x")] {
                assert_eq!(
                    decodes(
                        "key-revocation",
                        "",
                        &id,
                        &item(kind, target, "compromise", true)
                    ),
                    Some(false),
                    "{} {id}",
                    c["name"]
                );
            }
        }
        assert_eq!(
            decodes("key-revocation", "", "kid/x", &[0xff, 0xff]),
            Some(false)
        );
        for reason in ["compromise", "suspicion", "lost-board", "drill"] {
            assert_eq!(
                decodes(
                    "key-revocation",
                    "",
                    "purpose/mac",
                    &item("purpose", "mac", reason, true)
                ),
                Some(true)
            );
        }
    }

    /// verifies: REQ-DATA-051
    #[test]
    fn only_the_state_open_opens_the_store() {
        use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};
        let of = |state: MaintenanceState| {
            MaintenanceMode {
                state: state.into(),
                mark: "m".into(),
                ..MaintenanceMode::default()
            }
            .encode_to_vec()
        };
        let open = of(MaintenanceState::MAINTENANCE_STATE_OPEN);
        let restoring = of(MaintenanceState::MAINTENANCE_STATE_RESTORING);
        let unset = of(MaintenanceState::MAINTENANCE_STATE_UNSPECIFIED);
        assert!(maintenance_open(&open));
        // Field 1 with the value 9: a state of a later release.
        for closed in [&restoring[..], &unset, &[], &[0x08, 0x09], &[0xff, 0xff]] {
            assert!(!maintenance_open(closed), "{closed:?}");
        }
        let ok = |tenant, id, b: &[u8]| decodes(MAINTENANCE_KIND, tenant, id, b);
        assert_eq!(ok("", MAINTENANCE_ID, &open), Some(true));
        assert_eq!(ok("", MAINTENANCE_ID, &restoring), Some(true));
        assert_eq!(ok("", MAINTENANCE_ID, &unset), Some(false));
        assert_eq!(ok("", "other", &open), Some(false));
        assert_eq!(ok("t1", MAINTENANCE_ID, &open), Some(false));
    }

    /// verifies: REQ-KEYS-263
    #[test]
    fn the_envelope_header_and_size() {
        let mut e = vec![0u8; 34];
        e[0] = 1;
        e[1] = 1;
        assert!(envelope_ok("person", &e));
        assert!(!envelope_ok("person", &e[..33]));
        e[0] = 2;
        assert!(!envelope_ok("person", &e));
        e[0] = 1;
        e[1] = 2; // evidence: not a purpose of a stored item
        assert!(!envelope_ok("person", &e));
        assert!(!envelope_ok("person", &[]));
        // The credential purpose is the one purpose of the kind StaffPasskey, and that kind takes no other.
        e[1] = 6;
        assert!(envelope_ok("staff-passkey", &e));
        assert!(!envelope_ok("person", &e));
        e[1] = 1;
        assert!(!envelope_ok("staff-passkey", &e));
        assert!(!envelope_ok("staff-passkey", &[]));
        // And `chain` is the one purpose of the kind BrowserSession.
        assert!(!envelope_ok("browser-session", &e));
        e[1] = 6;
        assert!(!envelope_ok("browser-session", &e));
        e[1] = 5;
        assert!(envelope_ok("browser-session", &e));
        assert!(!envelope_ok("person", &e));
        assert!(!envelope_ok("staff-passkey", &e));
    }

    /// The registry says which key seals a kind (`sealed_under` in kinds.yaml); the two kinds of a KV store take `secret` and
    /// nothing else, and no other sealed kind takes it.
    ///
    /// verifies: REQ-KV-002
    #[test]
    fn the_secret_purpose_is_of_the_kv_kinds_alone() {
        let mut e = vec![0u8; 34];
        e[0] = 1;
        let mut kinds = 0;
        for k in sluis_registry::kinds() {
            if k.treatment != "sealed" {
                continue;
            }
            let kv = k.segment == KV_SECRET_KIND || k.segment == KV_VERSION_KIND;
            kinds += usize::from(kv);
            for purpose in 0..=8 {
                e[1] = purpose;
                if kv || purpose == PURPOSE_SECRET {
                    assert_eq!(
                        envelope_ok(k.segment, &e),
                        kv && purpose == PURPOSE_SECRET,
                        "{} with the purpose {purpose}",
                        k.segment
                    );
                }
            }
            // 8 is the purpose of a value that a program outside sluis keeps, and no kind of the store holds one.
            e[1] = 8;
            assert!(!envelope_ok(k.segment, &e), "{}", k.segment);
        }
        assert_eq!(kinds, 2, "both kinds are in the registry and sealed");
    }

    #[test]
    fn a_decoder_accepts_its_message_and_refuses_other_bytes() {
        let m = Refusal {
            reason: "x".into(),
            ..Refusal::default()
        }
        .encode_to_vec();
        assert!(decodes_as::<Refusal>(&m));
        assert!(!decodes_as::<Refusal>(&[0xff, 0xff, 0xff]));
        assert_eq!(decodes("person", "", "x", &m), None);
    }
}
