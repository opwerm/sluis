//! The id of a KV secret's item, which hides its path (ADR 0047 "Storage and encryption"):
//! `<store>.<base32(Mac(PATH_LABEL, hashed(store, path)))>`. `kv` asks key@ for the hash; a restore, which holds the
//! boundary's `mac` key, makes it itself (`sluis_backup::datakey::DataKey::mac`).

/// The label of the keyed hash of a secret's path, under the key purpose `mac`.
pub const PATH_LABEL: &str = "sluis-kv-path-v1";

/// The input of a keyed hash of a name in a store. The name of a store holds no zero byte, so two pairs never give one
/// input.
#[must_use]
pub fn hashed(store: &str, name: &str) -> Vec<u8> {
    [store.as_bytes(), &[0], name.as_bytes()].concat()
}

/// The id of the secret whose path has the keyed hash `tag`.
#[must_use]
pub fn secret_id(store: &str, tag: &[u8]) -> String {
    format!("{store}.{}", base32(tag))
}

/// Base32 of RFC 4648 in lower case and without padding: the characters an id may have, and the same id for the same
/// hash.
#[must_use]
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut held, mut bits) = (0u32, 0u32);
    for b in bytes {
        held = (held << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(held >> bits & 31) as usize]));
        }
        held &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(held << (5 - bits) & 31) as usize]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_lower_case_base32_without_padding() {
        for (plain, coded) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(base32(plain.as_bytes()), coded);
        }
        assert_eq!(base32(&[0xff; 48]).len(), 77);
    }

    #[test]
    fn the_input_of_a_hash_keeps_the_store_and_the_name_apart() {
        assert_ne!(hashed("a", "b/c"), hashed("a", "b"));
        assert_ne!(hashed("ab", "c"), hashed("a", "bc"));
    }

    /// The id in the vectors that the Go tests of key@ read too (`tests/testdata/key/mac-vectors.json`).
    #[test]
    fn the_id_of_the_vectors_is_made() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/testdata/key/mac-vectors.json"
        ))
        .unwrap();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c.get("kv_id").is_some())
            .unwrap();
        let text = |m: &str| case[m].as_str().unwrap();
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        assert_eq!(text("label"), PATH_LABEL);
        assert_eq!(unhex(text("input")), hashed("team", "db/password"));
        assert_eq!(secret_id("team", &unhex(text("mac"))), text("kv_id"));
    }
}
