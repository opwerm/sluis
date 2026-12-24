#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The KV stores and groups that the rules of a Policy text name, as store@ reads them without a Cedar parser, against the parser:
//! every row of `kits/conformance/policy/kv-name-vectors.json` is parsed here by `cedar-policy`, and the names it says must be the
//! entities of the policies. store@'s reader (actors/store/src/config/kvnames.rs) reads the same rows, so the two cannot differ on
//! a text that Cedar accepts (REQ-KV-040, policy.md "KV stores and paths").

use std::{collections::BTreeSet, str::FromStr as _};

use cedar_policy::PolicySet;
use serde_json::Value;

const VECTORS: &str = include_str!("../../../kits/conformance/policy/kv-name-vectors.json");

/// `(rule, store or group, name)`.
type Names = BTreeSet<(String, &'static str, String)>;

fn collect(rule: &str, j: &Value, out: &mut Names) {
    match j {
        Value::Object(m) => {
            if let (Some(Value::String(ty)), Some(Value::String(id))) = (m.get("type"), m.get("id"))
            {
                let (what, name) = match ty.as_str() {
                    "KvGroup" => ("group", id.as_str()),
                    "KvStore" => ("store", id.as_str()),
                    "KvNode" => ("store", id.split('/').next().unwrap()),
                    _ => ("", ""),
                };
                if !what.is_empty() {
                    out.insert((rule.to_owned(), what, name.to_owned()));
                }
            }
            m.values().for_each(|v| collect(rule, v, out));
        }
        Value::Array(a) => a.iter().for_each(|v| collect(rule, v, out)),
        _ => {}
    }
}

/// verifies: REQ-KV-040
#[test]
fn cedar_finds_the_kv_names_of_every_vector_as_the_vectors_say() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(
        cases.len() >= 20,
        "{} rows: the vectors lost a case",
        cases.len()
    );
    for c in cases {
        let (name, cedar) = (c["name"].as_str().unwrap(), c["cedar"].as_str().unwrap());
        let set =
            PolicySet::from_str(cedar).unwrap_or_else(|e| panic!("{name}: Cedar refuses it: {e}"));
        let mut got = Names::new();
        for p in set.policies() {
            collect(
                p.annotation("id").unwrap_or_default(),
                &p.to_json().unwrap(),
                &mut got,
            );
        }
        for t in set.templates() {
            collect(
                t.annotation("id").unwrap_or_default(),
                &t.to_json().unwrap(),
                &mut got,
            );
        }
        let want: Names = c["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| {
                (
                    n["rule"].as_str().unwrap().to_owned(),
                    if n["what"] == "store" {
                        "store"
                    } else {
                        "group"
                    },
                    n["name"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(got, want, "{name}");
    }
}
