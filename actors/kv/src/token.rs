//! The access token of a call: a JWT of this boundary's issuer for the audience `kv` (RFC 9068; ADR 0020, "The claims of a
//! token"). `entry` passes the header on and vouches for nothing in it, so the token is checked here, by the rules that `exchange`
//! holds the tokens of the boundary to: one signature with ES384 by a published key that is not revoked, the type `at+jwt`, the
//! issuer, the one audience and the times. A token of an agent session, with `act` or `scope` (ADR 0097), is refused: KV is no
//! resource that is declared for agents.

use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use sluis_proto::sluis::signer::v2alpha1::SigningRing;

/// The client id of KV: the one audience whose tokens are taken (ADR 0051).
pub const AUDIENCE: &str = "kv";
/// The longest token that is read.
const TOKEN_MAX: usize = 16 << 10;
/// The leeway for the clocks of the two sides, on `iat` and `nbf`. `exp` has none.
const SKEW_S: i64 = 30;
/// The states of a key of the ring that the published key set holds (`entry`, discovery.rs).
const PUBLISHED: [&str; 3] = ["pre-published", "active", "retiring"];
/// What the SubjectPublicKeyInfo of a P-384 key starts with (RFC 5480), up to the marker of an uncompressed point.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// A key that signs access tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    kid: String,
    /// The uncompressed point, 97 bytes.
    point: Vec<u8>,
}

/// The keys of the ring that an access token may be signed with: ES384, published, and a P-384 key.
#[must_use]
pub fn keys(ring: &SigningRing) -> Vec<Key> {
    ring.keys
        .iter()
        .filter(|k| {
            k.algorithm == "ES384" && !k.key_id.is_empty() && PUBLISHED.contains(&k.state.as_str())
        })
        .filter_map(|k| {
            let point = k.spki_der.strip_prefix(&P384_SPKI_PREFIX[..])?;
            (point.len() == 97 && point[0] == 0x04).then(|| Key {
                kid: k.key_id.clone(),
                point: point.to_vec(),
            })
        })
        .collect()
}

/// What the token says about who asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    /// The person's own subject.
    pub subject: String,
    /// The client the token was issued to.
    pub client: String,
    /// The id of the token, which names it in the audit record.
    pub jti: String,
    /// The grant names that policy found when the token was issued.
    pub groups: Vec<String>,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    /// `None` when the upstream said nothing about it.
    pub amr: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    typ: String,
    #[serde(default)]
    kid: String,
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Payload {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    jti: String,
    client_id: String,
    auth_time: Option<i64>,
    acr: Option<String>,
    amr: Option<Vec<String>>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    act: bool,
    #[serde(default, deserialize_with = "present")]
    scope: bool,
}

/// That a claim is there, whatever it holds: a `null` is there too.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(d).map(|_| true)
}

/// The token of an `Authorization` header (RFC 6750, section 2.1), or `None` when it holds none.
#[must_use]
pub fn bearer(header: &str) -> Option<&str> {
    let (scheme, token) = header.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Checks the token at `now` (seconds since the epoch) and returns what it says.
///
/// # Errors
///
/// The closed word of the audit record: `signature`, `claims`, `audience` or `expired`. The caller of the service is told none of them.
pub fn verify(raw: &str, keys: &[Key], issuer: &str, now: i64) -> Result<Claims, &'static str> {
    const SIGNATURE: &str = "signature";
    const CLAIMS: &str = "claims";
    if raw.len() > TOKEN_MAX || issuer.is_empty() {
        return Err(SIGNATURE);
    }
    let (signed, signature) = raw.rsplit_once('.').ok_or(SIGNATURE)?;
    let (header, payload) = signed.split_once('.').ok_or(SIGNATURE)?;
    if payload.contains('.') {
        return Err(SIGNATURE);
    }
    let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).map_err(|_| SIGNATURE);
    let h: Header = serde_json::from_slice(&decode(header)?).map_err(|_| SIGNATURE)?;
    // RFC 9068, section 4: the type keeps an ID token from being taken for an access token. RFC 7515, section 4.1.11: an extension
    // that is critical and not understood refuses the token, and none is understood here.
    if h.alg != "ES384" || h.typ != "at+jwt" || h.crit.is_some() {
        return Err(SIGNATURE);
    }
    let signature = decode(signature)?;
    let by = keys.iter().find(|k| k.kid == h.kid).ok_or(SIGNATURE)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &by.point)
        .verify(signed.as_bytes(), &signature)
        .map_err(|_| SIGNATURE)?;
    // Nothing of the payload is read before this line.
    let p: Payload = serde_json::from_slice(&decode(payload)?).map_err(|_| CLAIMS)?;
    let agent = p.act || p.scope;
    if p.iss != issuer || p.sub.is_empty() || p.jti.is_empty() || p.client_id.is_empty() || agent {
        return Err(CLAIMS);
    }
    if p.aud != AUDIENCE {
        return Err("audience");
    }
    if p.exp <= now {
        return Err("expired");
    }
    let early = |t: i64| t > now.saturating_add(SKEW_S);
    if early(p.iat) || p.nbf.is_some_and(early) || p.auth_time.is_some_and(|t| t < 0) {
        return Err(CLAIMS);
    }
    Ok(Claims {
        subject: p.sub,
        client: p.client_id,
        jti: p.jti,
        groups: p.groups,
        auth_time: p.auth_time,
        acr: p.acr,
        amr: p.amr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use serde_json::{Value, json};
    use sluis_proto::sluis::signer::v2alpha1::SigningKey;

    const ISSUER: &str = "https://sluis.example";
    const NOW: i64 = 1_800_000_000;

    fn pair() -> EcdsaKeyPair {
        EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap()
    }

    fn ring_key(kid: &str, state: &str, algorithm: &str, p: &EcdsaKeyPair) -> SigningKey {
        let mut spki = P384_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(p.public_key().as_ref());
        SigningKey {
            key_id: kid.into(),
            algorithm: algorithm.into(),
            state: state.into(),
            spki_der: spki,
            ..SigningKey::default()
        }
    }

    fn ring(keys: Vec<SigningKey>) -> SigningRing {
        SigningRing {
            keys,
            ..SigningRing::default()
        }
    }

    fn token(p: &EcdsaKeyPair, header: &Value, payload: &Value) -> String {
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let signed = format!("{}.{}", enc(header), enc(payload));
        let sig = p.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    fn header() -> Value {
        json!({"alg": "ES384", "typ": "at+jwt", "kid": "k1"})
    }

    fn payload() -> Value {
        json!({"iss": ISSUER, "sub": "p-1", "aud": "kv", "exp": NOW + 600, "iat": NOW, "jti": "j-1", "client_id": "sluis-cli",
               "auth_time": NOW - 60, "acr": "mfa", "amr": ["pwd"], "groups": ["dev:kv:reader"]})
    }

    /// The object with one member set, or removed for null.
    fn with(mut v: Value, name: &str, to: Value) -> Value {
        let o = v.as_object_mut().unwrap();
        if to.is_null() {
            o.remove(name);
        } else {
            o.insert(name.into(), to);
        }
        v
    }

    #[test]
    fn a_token_of_the_boundary_for_kv_is_taken_and_says_who_asks() {
        let p = pair();
        let ks = keys(&ring(vec![ring_key("k1", "active", "ES384", &p)]));
        let c = verify(&token(&p, &header(), &payload()), &ks, ISSUER, NOW).unwrap();
        assert_eq!(
            (c.subject.as_str(), c.client.as_str(), c.jti.as_str()),
            ("p-1", "sluis-cli", "j-1")
        );
        assert_eq!(c.groups, ["dev:kv:reader"]);
        assert_eq!(
            (c.auth_time, c.acr.as_deref()),
            (Some(NOW - 60), Some("mfa"))
        );
        assert_eq!(c.amr, Some(vec!["pwd".to_owned()]));
        // A token that says nothing about the sign-in is a token still, and holds nothing without groups.
        let bare = ["auth_time", "acr", "amr", "groups"]
            .iter()
            .fold(payload(), |v, n| with(v, n, Value::Null));
        let c = verify(&token(&p, &header(), &bare), &ks, ISSUER, NOW).unwrap();
        assert_eq!(
            (c.groups.len(), c.auth_time, c.acr, c.amr),
            (0, None, None, None)
        );
    }

    #[test]
    fn a_token_with_one_thing_wrong_is_refused() {
        let p = pair();
        let ks = keys(&ring(vec![ring_key("k1", "active", "ES384", &p)]));
        for (name, to, why) in [
            ("alg", json!("ES256"), "signature"),
            ("alg", json!("none"), "signature"),
            ("typ", json!("JWT"), "signature"),
            ("typ", Value::Null, "signature"),
            ("kid", json!("k2"), "signature"),
            ("kid", Value::Null, "signature"),
            ("crit", json!(["exp"]), "signature"),
        ] {
            let t = token(&p, &with(header(), name, to.clone()), &payload());
            assert_eq!(verify(&t, &ks, ISSUER, NOW), Err(why), "{name} {to}");
        }
        for (name, to, why) in [
            ("iss", json!("https://other.example"), "claims"),
            ("aud", json!("example-app"), "audience"),
            ("aud", json!(["kv"]), "claims"),
            ("aud", Value::Null, "claims"),
            ("sub", json!(""), "claims"),
            ("jti", Value::Null, "claims"),
            ("client_id", Value::Null, "claims"),
            ("exp", json!(NOW), "expired"),
            ("exp", Value::Null, "claims"),
            ("iat", json!(NOW + 31), "claims"),
            ("nbf", json!(NOW + 31), "claims"),
            ("groups", json!("dev:kv:reader"), "claims"),
            // A token of an agent session, whatever the claim holds.
            ("act", json!({"sub": "sluis-cli"}), "claims"),
            ("scope", json!("example.read"), "claims"),
            ("scope", json!(""), "claims"),
        ] {
            let t = token(&p, &header(), &with(payload(), name, to.clone()));
            assert_eq!(verify(&t, &ks, ISSUER, NOW), Err(why), "{name} {to}");
        }
        // `with` removes a member for null, so the claim that is there and holds nothing is made here.
        for name in ["act", "scope"] {
            let mut v = payload();
            v[name] = Value::Null;
            assert_eq!(
                verify(&token(&p, &header(), &v), &ks, ISSUER, NOW),
                Err("claims"),
                "{name}"
            );
        }
        let good = token(&p, &header(), &payload());
        // Another key under the same id, a changed payload, no signature, and text that is no token.
        assert_eq!(
            verify(&token(&pair(), &header(), &payload()), &ks, ISSUER, NOW),
            Err("signature")
        );
        let parts: Vec<&str> = good.split('.').collect();
        let other = URL_SAFE_NO_PAD.encode(with(payload(), "sub", json!("p-2")).to_string());
        for bad in [
            format!("{}.{other}.{}", parts[0], parts[2]),
            format!("{}.{}.", parts[0], parts[1]),
            format!("{good}.x"),
            "abc".into(),
            String::new(),
            "a".repeat(TOKEN_MAX + 1),
        ] {
            assert_eq!(verify(&bad, &ks, ISSUER, NOW), Err("signature"));
        }
        // A boundary that names no issuer has no token.
        assert_eq!(verify(&good, &ks, "", NOW), Err("signature"));
    }

    /// The claims that session really puts into the token of an agent session (the shared vectors, which session's tests hold
    /// to a token of a redeemed code) are refused, also when the audience is KV's.
    #[test]
    fn the_token_session_issues_for_an_agent_is_refused() {
        let p = pair();
        let ks = keys(&ring(vec![ring_key("k1", "active", "ES384", &p)]));
        let v: Value = serde_json::from_str(include_str!(
            "../../../tests/testdata/token/agent-token-vectors.json"
        ))
        .unwrap();
        // Also the token that a server in front got by an exchange for the server behind it.
        for (claims, scope) in v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| (&v["claims"], &case["scope"]))
            .chain([(&v["exchanged"], &v["exchanged"]["scope"])])
        {
            for audience in [claims["aud"].clone(), json!(AUDIENCE)] {
                let mut c = payload();
                for (name, value) in claims.as_object().unwrap() {
                    c[name] = value.clone();
                }
                c["iss"] = json!(ISSUER);
                c["aud"] = audience;
                c["scope"] = scope.clone();
                assert_eq!(
                    verify(&token(&p, &header(), &c), &ks, ISSUER, NOW),
                    Err("claims")
                );
            }
        }
    }

    #[test]
    fn only_a_published_es384_key_signs_a_token() {
        let p = pair();
        let t = token(&p, &header(), &payload());
        for (state, algorithm, ok) in [
            ("pre-published", "ES384", true),
            ("active", "ES384", true),
            ("retiring", "ES384", true),
            ("dropped", "ES384", false),
            ("", "ES384", false),
            ("active", "RS256", false),
        ] {
            let ks = keys(&ring(vec![ring_key("k1", state, algorithm, &p)]));
            assert_eq!(
                verify(&t, &ks, ISSUER, NOW).is_ok(),
                ok,
                "{state} {algorithm}"
            );
        }
    }

    #[test]
    fn the_header_holds_a_bearer_token_or_none() {
        assert_eq!(bearer("Bearer a.b.c"), Some("a.b.c"));
        assert_eq!(bearer("bearer a.b.c"), Some("a.b.c"));
        for none in ["", "Bearer", "Bearer ", "Basic abc", "a.b.c"] {
            assert_eq!(bearer(none), None, "{none:?}");
        }
    }
}
