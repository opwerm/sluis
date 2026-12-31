//! The KV stores and groups, and the programs and their keys, that the rules of a Policy document name, for the one rule of the
//! set that needs them: a rule for one that no `KvStore` or `ProgramKeys` document declares never matches, so a `forbid` that
//! names one forbids nothing and a `permit` allows nothing (policy.md "KV stores and paths" and "Keys of programs",
//! REQ-KV-040). `policy` cannot refuse it, because it reads the kinds one after the other and would refuse a set while it
//! changes; store@ has the whole set in hand.
//!
//! store@ does not parse Cedar (see [`super::stepup`], whose lexer this uses). What it looks for is an entity, `Type::"id"`, of
//! one of the three KV types, the two of programs or `MintTarget`, and the `@id` of the statement that holds it. The reader is held to the parser by shared vectors:
//! `kits/conformance/policy/kv-name-vectors.json` is checked against `cedar-policy` by the policy actor's tests and read here by the
//! tests below.

use super::stepup::Lexer;

/// What a rule names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Named {
    /// A store, as `KvStore::"<store>"` or as the first part of `KvNode::"<store>/<path>"`.
    Store,
    /// A group, as `KvGroup::"<group>"`.
    Group,
    /// A program, as `Program::"<program>"`.
    Program,
    /// A key of a program, as `ProgramKey::"<program>.<key>"`.
    ProgramKey,
    /// A target of an `InstallationMinterTarget` document, as `MintTarget::"<target>"` (ADR 0107): the same rule for the same reason.
    Target,
}

/// One thing that a rule names.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuleName {
    /// The `@id` of the rule; empty when it has none, which `policy` refuses.
    pub rule: String,
    pub what: Named,
    pub name: String,
}

/// Every KV store, group, program, key of a program and target that a rule of `cedar` names, in the order of the rules.
pub fn names(cedar: &str) -> Vec<RuleName> {
    let mut out = Vec::new();
    let mut s = Lexer::new(cedar);
    // The statement being read: its `@id`, and what it names.
    let mut id = String::new();
    let mut found: Vec<(Named, String)> = Vec::new();
    while let Some(c) = s.peek() {
        if c.is_ascii_alphabetic() || c == '_' {
            if let Some((ty, name)) = s.entity() {
                match ty.as_str() {
                    "KvGroup" => found.push((Named::Group, name)),
                    "KvStore" => found.push((Named::Store, name)),
                    "Program" => found.push((Named::Program, name)),
                    "ProgramKey" => found.push((Named::ProgramKey, name)),
                    "MintTarget" => found.push((Named::Target, name)),
                    "KvNode" => found.push((
                        Named::Store,
                        name.split('/').next().unwrap_or_default().to_owned(),
                    )),
                    _ => {}
                }
            }
            continue;
        }
        s.step();
        match c {
            '/' if s.peek() == Some('/') => s.line(),
            '"' => {
                s.string();
            }
            '@' => {
                s.space();
                if s.ident() == "id"
                    && let Some(v) = s.annotation_value()
                {
                    id = v;
                }
            }
            ';' => {
                let rule = std::mem::take(&mut id);
                out.extend(found.drain(..).map(|(what, name)| RuleName {
                    rule: rule.clone(),
                    what,
                    name,
                }));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Named, RuleName, names};

    fn named(rule: &str, what: Named, name: &str) -> RuleName {
        RuleName {
            rule: rule.into(),
            what,
            name: name.into(),
        }
    }

    #[test]
    fn the_names_of_the_local_policy_are_read() {
        let text = include_str!("../../../../tests/installations/local/config/policy.cedar");
        let mut got = names(text);
        got.dedup();
        assert!(got.contains(&named("kv-read", Named::Group, "local")));
        assert!(got.contains(&named("kv-write", Named::Store, "dev")));
        assert!(got.contains(&named("kv-restricted-fresh", Named::Store, "dev")));
    }

    /// Every row of the vectors that `cedar-policy` confirms (actors/policy/tests/kv_name_vectors.rs).
    #[test]
    fn the_reader_finds_what_cedar_finds() {
        const VECTORS: &str =
            include_str!("../../../../kits/conformance/policy/kv-name-vectors.json");
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(
            cases.len() >= 20,
            "{} rows: the vectors lost a case",
            cases.len()
        );
        for c in cases {
            let mut got = names(c["cedar"].as_str().unwrap());
            got.sort();
            got.dedup();
            let mut want: Vec<RuleName> = c["names"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| {
                    let what = match n["what"].as_str().unwrap() {
                        "store" => Named::Store,
                        "group" => Named::Group,
                        "program" => Named::Program,
                        "program key" => Named::ProgramKey,
                        other => panic!("{other}"),
                    };
                    named(
                        n["rule"].as_str().unwrap(),
                        what,
                        n["name"].as_str().unwrap(),
                    )
                })
                .collect();
            want.sort();
            assert_eq!(got, want, "{}", c["name"]);
        }
    }

    #[test]
    fn text_that_is_not_cedar_does_not_panic() {
        for cedar in [
            "",
            "KvStore",
            "KvStore:",
            "KvStore::",
            "KvStore::\"",
            "KvStore::\"a\"",
            "KvStore::\"\\q\";",
            "ProgramKey::\"photos.root\"",
            "@id(",
            "é KvStore::é;",
            "::::",
            "/",
        ] {
            assert_eq!(names(cedar), [], "{cedar}");
        }
    }
}
