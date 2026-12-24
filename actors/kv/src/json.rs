//! What a value may be: one JSON object in UTF-8 whose names are not repeated (kv.proto, `PutRequest.data`).
//!
//! The value is stored byte for byte, so it is only read here, never written again. A name that occurs twice in one object is
//! refused at every depth, because two readers would not agree on which one counts.

use std::collections::HashSet;
use std::fmt;

use serde::de::{Deserializer as _, MapAccess, Visitor};
use serde_json::value::RawValue;

/// The largest value: 256 KiB (ADR 0047, "Storage and encryption").
pub const VALUE_MAX: usize = 256 << 10;
/// The deepest nesting that is read; a value past it is refused, so that no value can exhaust the stack.
const DEPTH_MAX: usize = 64;

/// The members of one object: the names once each, with the text of each value.
struct Members<'a>(Vec<&'a RawValue>);

struct ObjectVisitor;

impl<'de> Visitor<'de> for ObjectVisitor {
    type Value = Members<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut names = HashSet::new();
        let mut values = Vec::new();
        while let Some((name, value)) = map.next_entry::<String, &'de RawValue>()? {
            if !names.insert(name) {
                return Err(serde::de::Error::custom("repeated"));
            }
            values.push(value);
        }
        Ok(Members(values))
    }
}

fn object(text: &str) -> Option<Members<'_>> {
    let mut d = serde_json::Deserializer::from_str(text);
    let members = d.deserialize_map(ObjectVisitor).ok()?;
    d.end().ok()?;
    Some(members)
}

fn value_ok(text: &str, depth: usize) -> bool {
    if depth > DEPTH_MAX {
        return false;
    }
    match text.trim_start().as_bytes().first() {
        Some(b'{') => {
            object(text).is_some_and(|m| m.0.iter().all(|v| value_ok(v.get(), depth + 1)))
        }
        Some(b'[') => serde_json::from_str::<Vec<&RawValue>>(text)
            .is_ok_and(|a| a.iter().all(|v| value_ok(v.get(), depth + 1))),
        // The syntax of a scalar was read with the object or the list it is in.
        _ => depth > 1,
    }
}

/// Whether the bytes are one JSON object in UTF-8 with no repeated name. Why not is not said: a message could quote the value.
#[must_use]
pub fn object_ok(data: &[u8]) -> bool {
    std::str::from_utf8(data)
        .is_ok_and(|text| text.trim_start().starts_with('{') && value_ok(text, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_one_object_whose_names_are_not_repeated() {
        for ok in [
            r"{}",
            " {\n\"a\": 1 } ",
            r#"{"a":{"x":1},"b":{"x":[{"x":null},true,"s"]}}"#,
            r#"{"n":1e999}"#,
            r#"{"é":"ü"}"#,
        ] {
            assert!(object_ok(ok.as_bytes()), "{ok}");
        }
        for bad in [
            "",
            "null",
            "1",
            r#""text""#,
            "[]",
            r#"[{"a":1}]"#,
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"a":{"b":1,"b":1}}"#,
            r#"{"a":[{"b":1,"b":1}]}"#,
            r#"{"a":1} {}"#,
            r#"{"a":1"#,
            r#"{"a":01}"#,
            r#"{"a":}"#,
            r"{'a':1}",
            "\u{feff}{}",
        ] {
            assert!(!object_ok(bad.as_bytes()), "{bad}");
        }
        assert!(!object_ok(b"{\"a\":\"\xff\"}"), "not UTF-8");
    }

    #[test]
    fn a_value_that_is_nested_too_deep_is_refused_and_does_not_exhaust_the_stack() {
        let nested = |n: usize| format!("{{\"a\":{}{}}}", "[".repeat(n), "]".repeat(n));
        assert!(object_ok(nested(60).as_bytes()));
        assert!(!object_ok(nested(65).as_bytes()));
        assert!(!object_ok(nested(100_000).as_bytes()));
    }
}
