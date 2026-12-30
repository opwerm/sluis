//! Which token-signing keys count (ADR 0101, amended 2026-12-30). The slot map of the `KeyPlan` names the token-signing keys of
//! each node. A key of the ring counts only when the slot map lists it for its node, under the purpose of its algorithm. The
//! ring says when a key is in use, and it says no more than that.
//!
//! In a boundary whose environment is `development` an algorithm for which the slot map lists no key at all is not checked,
//! because a software key is made at the first start. Everywhere else such an algorithm has no key.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sluis_proto::sluis::config::v2alpha1::{Boundary, KeyPlan};
use sluis_proto::sluis::signer::v2alpha1::SigningRing;

use crate::Kind;

/// The environment in which a key that no slot map lists may sign.
const DEVELOPMENT: &str = "development";
/// The state of a key that left the key set. Its entry holds no key.
const DROPPED: &str = "dropped";

/// The kind `KeyPlan`.
pub struct KeyPlanKind;

impl Kind for KeyPlanKind {
    type Id = &'static str;
    type Value = KeyPlan;
    const NAME: &'static str = "KeyPlan";
}

/// The purpose of the keys that sign tokens with an algorithm (docs/architecture/keys.yaml).
fn purpose(algorithm: &str) -> Option<&'static str> {
    match algorithm {
        "ES384" => Some("token-signing"),
        "RS256" => Some("token-signing-rs256"),
        _ => None,
    }
}

/// A SubjectPublicKeyInfo of a P-384 key starts with these 23 bytes (RFC 5480 section 2.1.1), then the uncompressed point.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];
/// A SubjectPublicKeyInfo of an RSA-2048 key starts with these 33 bytes (RFC 8017 appendix A.1.1), then the modulus.
const RSA_SPKI_PREFIX: [u8; 33] = [
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01,
    0x00,
];
/// The public exponent 65537, the end of the SubjectPublicKeyInfo of an RSA-2048 key.
const RSA_SPKI_SUFFIX: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// The RFC 7638 thumbprint, base64url, of the public key of an algorithm: a P-384 key for ES384, an RSA-2048 key with the
/// exponent 65537 for RS256. `None` for any other key or algorithm.
#[must_use]
pub fn thumbprint(algorithm: &str, spki: &[u8]) -> Option<String> {
    let jwk = match algorithm {
        "ES384" => {
            let point = spki.strip_prefix(&P384_SPKI_PREFIX[..])?;
            if point.len() != 97 || point[0] != 0x04 {
                return None;
            }
            let (x, y) = point[1..].split_at(48);
            format!(
                r#"{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(x),
                URL_SAFE_NO_PAD.encode(y)
            )
        }
        "RS256" => {
            let n = spki
                .strip_prefix(&RSA_SPKI_PREFIX[..])?
                .strip_suffix(&RSA_SPKI_SUFFIX[..])?;
            if n.len() != 256 || n[0] & 0x80 == 0 {
                return None;
            }
            format!(
                r#"{{"e":"AQAB","kty":"RSA","n":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(n)
            )
        }
        _ => return None,
    };
    Some(URL_SAFE_NO_PAD.encode(digest(&SHA256, jwk.as_bytes())))
}

/// One DER element: its tag, its whole encoding and its content, and what follows it. Definite lengths of up to 4 bytes.
#[allow(clippy::type_complexity)]
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (bytes, rest) = rest.split_at(n);
        (
            bytes.iter().fold(0, |a, b| (a << 8) | usize::from(*b)),
            rest,
        )
    };
    if rest.len() < len {
        return None;
    }
    let (content, after) = rest.split_at(len);
    Some((tag, &der[..der.len() - after.len()], content, after))
}

/// The SubjectPublicKeyInfo of an X.509 certificate (RFC 5280 section 4.1).
fn certificate_key(der: &[u8]) -> Option<&[u8]> {
    let (0x30, _, certificate, []) = element(der)? else {
        return None;
    };
    let (0x30, _, tbs, _) = element(certificate)? else {
        return None;
    };
    // The version has the tag [0] and is absent in a certificate of version 1.
    let (tag, _, _, after) = element(tbs)?;
    let mut rest = if tag == 0xa0 { after } else { tbs };
    // The serial number, the algorithm, the issuer, the validity and the subject.
    for tag in [0x02, 0x30, 0x30, 0x30, 0x30] {
        let (t, _, _, after) = element(rest)?;
        if t != tag {
            return None;
        }
        rest = after;
    }
    let (0x30, key, _, _) = element(rest)? else {
        return None;
    };
    Some(key)
}

/// The token-signing keys that the configuration names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenKeys {
    listed: HashSet<(String, &'static str, Vec<u8>)>,
    unchecked: Vec<&'static str>,
}

impl TokenKeys {
    /// The keys that the slot map of a `KeyPlan` lists for signing tokens.
    #[must_use]
    pub fn of(plan: &KeyPlan, boundary: &Boundary) -> Self {
        let mut keys = Self::default();
        for node in &plan.slot_map {
            for slot in &node.slots {
                for algorithm in ["ES384", "RS256"] {
                    if purpose(algorithm) == Some(slot.purpose.as_str()) {
                        keys.listed
                            .insert((node.node.clone(), algorithm, slot.public_key.clone()));
                    }
                }
            }
        }
        if boundary.environment == DEVELOPMENT {
            keys.unchecked = ["ES384", "RS256"]
                .into_iter()
                .filter(|a| !keys.listed.iter().any(|(_, l, _)| l == a))
                .collect();
        }
        keys
    }

    /// Whether a key of a node may sign tokens with an algorithm.
    #[must_use]
    pub fn lists(&self, node: &str, algorithm: &str, spki: &[u8]) -> bool {
        self.unchecked.contains(&algorithm)
            || self
                .listed
                .iter()
                .any(|(n, a, k)| n == node && *a == algorithm && k == spki)
    }

    /// The algorithms whose keys are not checked, because this is a development boundary and the slot map lists none.
    #[must_use]
    pub fn unchecked(&self) -> &[&'static str] {
        &self.unchecked
    }

    /// The ring with only the keys that count, and the `key_id` of each entry that was left out as it stands in the ring.
    ///
    /// A key counts when the slot map lists it for its node and its algorithm, and its `key_id` is the thumbprint of the key, the
    /// name that `KeyRevocation` uses too. Of an algorithm that is not checked neither is asked. A key that is there twice counts
    /// once. The certificate chain of a key stays only when its first certificate is for this key. The entry of a dropped key holds
    /// no key and goes without a word.
    #[must_use]
    pub fn ring(&self, mut ring: SigningRing) -> (SigningRing, Vec<String>) {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        ring.keys.retain_mut(|k| {
            if k.state == DROPPED {
                return false;
            }
            let counts = self.unchecked.contains(&k.algorithm.as_str())
                || (self.lists(&k.node, &k.algorithm, &k.spki_der)
                    && thumbprint(&k.algorithm, &k.spki_der).is_some_and(|t| t == k.key_id));
            if !counts || !seen.insert(k.key_id.clone()) {
                out.push(k.key_id.clone());
                return false;
            }
            if k.x5c
                .first()
                .is_some_and(|c| certificate_key(c) != Some(k.spki_der.as_slice()))
            {
                k.x5c.clear();
            }
            true
        });
        (ring, out)
    }
}

/// [`TokenKeys::ring`] for a reader that reads the ring again and again: it logs an entry that was left out when the
/// list of them changes, and not at each read.
#[derive(Debug, Default)]
pub struct RingCheck {
    last: Mutex<Option<(Vec<String>, Vec<&'static str>)>>,
}

/// So much of a `key_id` of the ring is logged: a thumbprint has 43 characters, and an unknown name can be longer.
const LOGGED: usize = 43;
/// So many entries are named in one line.
const NAMED: usize = 8;

impl RingCheck {
    /// The ring with only the keys that the configuration names.
    #[must_use]
    pub fn ring(&self, ring: SigningRing, plan: &KeyPlan, boundary: &Boundary) -> SigningRing {
        let keys = TokenKeys::of(plan, boundary);
        let (ring, out) = keys.ring(ring);
        let now = Some((out, keys.unchecked));
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if *last != now {
            if let Some((out, unchecked)) = &now {
                if !out.is_empty() {
                    let named: Vec<String> = out
                        .iter()
                        .take(NAMED)
                        .map(|k| k.chars().take(LOGGED).collect())
                        .collect();
                    tracing::error!(alert = "signing-key-not-listed", count = out.len(), key_ids = ?named,
                        "the ring holds keys that the slot map of the KeyPlan does not list for their node: no token they signed is accepted");
                }
                if !unchecked.is_empty() {
                    tracing::warn!(algorithms = ?unchecked,
                        "the slot map of the KeyPlan lists no token-signing key: the keys of the ring are not checked, which only a development boundary allows");
                }
            }
            *last = now;
        }
        ring
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sluis_proto::sluis::config::v2alpha1::{NodeSlotMap, SlotKey};
    use sluis_proto::sluis::signer::v2alpha1::SigningKey;

    /// The published keys of the known answers that every builder of the key set is held to.
    fn vectors() -> Vec<SigningKey> {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/testdata/key/keyset-vectors.json"
        ))
        .unwrap();
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        v["published"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let k = c;
                let algorithm = k["algorithm"].as_str().unwrap();
                let spki_der = hex(k["spki"].as_str().unwrap());
                SigningKey {
                    key_id: thumbprint(algorithm, &spki_der).unwrap(),
                    algorithm: algorithm.into(),
                    spki_der,
                    x5c: k["x5c"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|c| hex(c.as_str().unwrap()))
                        .collect(),
                    state: "active".into(),
                    node: "board-a".into(),
                    ..SigningKey::default()
                }
            })
            .collect()
    }

    fn of(algorithm: &str) -> Vec<SigningKey> {
        let mut seen = HashSet::new();
        vectors()
            .into_iter()
            .filter(|k| k.algorithm == algorithm && seen.insert(k.key_id.clone()))
            .collect()
    }

    fn plan(keys: &[(&str, &str, &SigningKey)]) -> KeyPlan {
        KeyPlan {
            slot_map: keys
                .iter()
                .map(|(node, purpose, k)| NodeSlotMap {
                    node: (*node).into(),
                    slots: vec![SlotKey {
                        slot: "9a".into(),
                        purpose: (*purpose).into(),
                        public_key: k.spki_der.clone(),
                        ..SlotKey::default()
                    }],
                    ..NodeSlotMap::default()
                })
                .collect(),
            ..KeyPlan::default()
        }
    }

    fn boundary(environment: &str) -> Boundary {
        Boundary {
            environment: environment.into(),
            ..Boundary::default()
        }
    }

    fn ring(keys: Vec<SigningKey>) -> SigningRing {
        SigningRing {
            keys,
            ..SigningRing::default()
        }
    }

    /// verifies: REQ-KEYS-335
    #[test]
    fn a_key_counts_only_when_the_slot_map_lists_it_for_its_node_and_its_algorithm() {
        let (ec, rsa) = (of("ES384"), of("RS256"));
        let (mine, other) = (&ec[0], &ec[1]);
        let p = plan(&[
            ("board-a", "token-signing", mine),
            ("board-a", "token-signing-rs256", &rsa[0]),
            ("board-a", "pin-release", other),
        ]);
        for environment in ["production", "staging", "", "development"] {
            let keys = TokenKeys::of(&p, &boundary(environment));
            assert!(keys.unchecked().is_empty(), "{environment}");
            let good = ring(vec![mine.clone(), rsa[0].clone()]);
            assert_eq!(keys.ring(good.clone()), (good, vec![]), "{environment}");

            let edits: [(&str, SigningKey); 6] = [
                ("a key of another purpose", other.clone()),
                (
                    "a listed key at another node",
                    SigningKey {
                        node: "board-b".into(),
                        ..mine.clone()
                    },
                ),
                (
                    "a listed key at no node",
                    SigningKey {
                        node: String::new(),
                        ..mine.clone()
                    },
                ),
                (
                    "a listed key under another name",
                    SigningKey {
                        key_id: other.key_id.clone(),
                        ..mine.clone()
                    },
                ),
                (
                    "a listed name over another key",
                    SigningKey {
                        spki_der: other.spki_der.clone(),
                        ..mine.clone()
                    },
                ),
                (
                    "another algorithm",
                    SigningKey {
                        algorithm: "RS256".into(),
                        ..mine.clone()
                    },
                ),
            ];
            for (what, k) in edits {
                let id = k.key_id.clone();
                let (left, out) = keys.ring(ring(vec![k, rsa[0].clone()]));
                assert_eq!(left.keys, vec![rsa[0].clone()], "{environment}: {what}");
                assert_eq!(out, vec![id], "{environment}: {what}");
            }
        }
    }

    /// verifies: REQ-KEYS-336
    #[test]
    fn without_a_listed_key_only_a_development_boundary_takes_the_ring_as_it_is() {
        let (ec, rsa) = (of("ES384"), of("RS256"));
        let r = ring(vec![ec[0].clone(), rsa[0].clone()]);
        for environment in ["production", "staging", "", "Development"] {
            let keys = TokenKeys::of(&KeyPlan::default(), &boundary(environment));
            assert!(keys.ring(r.clone()).0.keys.is_empty(), "{environment}");
        }
        let keys = TokenKeys::of(&KeyPlan::default(), &boundary("development"));
        assert_eq!(keys.unchecked(), ["ES384", "RS256"]);
        assert_eq!(keys.ring(r.clone()), (r.clone(), vec![]));
        // Nothing of a key is compared then, its name too.
        let mut named = r.clone();
        named.keys[0].key_id = ec[1].key_id.clone();
        assert_eq!(keys.ring(named.clone()), (named.clone(), vec![]));
        let p = plan(&[("board-a", "token-signing", &ec[0])]);
        let checked = TokenKeys::of(&p, &boundary("development"));
        assert_eq!(checked.ring(named).1, vec![ec[1].key_id.clone()]);

        // One listed algorithm is checked, and the other is not.
        let p = plan(&[("board-a", "token-signing-rs256", &rsa[1])]);
        let keys = TokenKeys::of(&p, &boundary("development"));
        assert_eq!(keys.unchecked(), ["ES384"]);
        let (left, out) = keys.ring(r);
        assert_eq!(left.keys, vec![ec[0].clone()]);
        assert_eq!(out, vec![rsa[0].key_id.clone()]);
    }

    #[test]
    fn a_key_counts_once_and_a_dropped_one_goes_without_a_word() {
        let ec = of("ES384");
        let keys = TokenKeys::of(
            &plan(&[("board-a", "token-signing", &ec[0])]),
            &boundary("production"),
        );
        let dropped = SigningKey {
            state: DROPPED.into(),
            spki_der: vec![],
            ..ec[1].clone()
        };
        let (left, out) = keys.ring(ring(vec![dropped, ec[0].clone(), ec[0].clone()]));
        assert_eq!(left.keys, vec![ec[0].clone()]);
        assert_eq!(out, vec![ec[0].key_id.clone()]);
    }

    /// verifies: REQ-KEYS-337
    #[test]
    fn a_chain_stays_only_with_the_key_of_its_first_certificate() {
        let with = vectors()
            .into_iter()
            .find(|k| !k.x5c.is_empty())
            .expect("a key with a chain");
        assert_eq!(
            certificate_key(&with.x5c[0]),
            Some(with.spki_der.as_slice())
        );
        let keys = TokenKeys::of(
            &plan(&[("board-a", "token-signing", &with)]),
            &boundary("production"),
        );
        assert_eq!(keys.ring(ring(vec![with.clone()])).0.keys[0], with);

        let mut chains = vec![
            with.x5c[1..].to_vec(),
            vec![vec![]],
            vec![with.spki_der.clone()],
        ];
        // Whatever is cut off or changed in the lengths, no chain is taken and nothing panics.
        for cut in 0..with.x5c[0].len() {
            chains.push(vec![with.x5c[0][..cut].to_vec()]);
        }
        let mut longer = with.x5c[0].clone();
        longer.push(0);
        chains.push(vec![longer]);
        for x5c in chains {
            let k = SigningKey {
                x5c,
                ..with.clone()
            };
            let (left, out) = keys.ring(ring(vec![k]));
            assert!(out.is_empty());
            assert!(left.keys[0].x5c.is_empty());
        }
        for at in 0..with.x5c[0].len().min(64) {
            for value in [0x00, 0x7f, 0x80, 0x84, 0xff] {
                let mut c = with.x5c[0].clone();
                c[at] = value;
                let _ = certificate_key(&c);
            }
        }
    }

    #[test]
    fn the_name_of_a_key_is_the_one_of_the_rfc() {
        // RFC 7638 section 3.1 gives this thumbprint for its example key.
        assert!(
            of("RS256")
                .iter()
                .any(|k| k.key_id == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
        let ec = of("ES384");
        assert_eq!(thumbprint("RS256", &ec[0].spki_der), None);
        assert_eq!(thumbprint("ES256", &ec[0].spki_der), None);
        assert_eq!(thumbprint("ES384", &ec[0].spki_der[1..]), None);
        assert_eq!(thumbprint("ES384", &[]), None);
    }
}
