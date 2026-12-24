//! What a KV action asks about (ADR 0047): a store of the configuration, and a path in it as a chain of Cedar entities.
//!
//! Every prefix of a path is a node, `<store>/<prefix>`, in the node above it, and the first one is in its store. That makes a
//! rule on a folder hold for everything below it (Cedar's `in`), by whole segments: `team/ab` is not below `team/a`. The nodes
//! exist for one decision and are stored nowhere. A store is in the boundary and in the groups its `KvStore` document names.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

/// The stores of the configuration: the name of each, with the groups its document names.
pub type Stores = BTreeMap<String, BTreeSet<String>>;

/// The bounds of the names (kv.proto "Names"; config.proto `KvStore`).
const NAME_MAX: usize = 32;
const SEGMENTS_MAX: usize = 16;
const PATH_MAX: usize = 512;

/// What a KV action is asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// A secret: the path is required.
    Secret,
    /// A folder: an empty path is the top of the store.
    Folder,
    /// The whole store: a path is refused.
    Store,
}

/// The store and the path of one question, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub store: String,
    /// Empty for the store itself.
    pub path: String,
}

/// The name of a store or of a group: 1 to 32 characters of `a-z`, `0-9`, `-` and `_`.
#[must_use]
pub fn name_ok(s: &str) -> bool {
    (1..=NAME_MAX).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

/// The name of a store: a name, and not `-` alone, which stands for no scope (ADR 0086). A group may have that name.
#[must_use]
pub fn store_ok(s: &str) -> bool {
    s != "-" && name_ok(s)
}

/// A path: 1 to 16 segments of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, joined by `/`, at most 512 bytes in all, and no segment
/// that is empty, `.` or `..`.
#[must_use]
pub fn path_ok(p: &str) -> bool {
    p.len() <= PATH_MAX
        && p.split('/').count() <= SEGMENTS_MAX
        && p.split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Whether `id` can be the id of an entity of the KV type `ty`. A rule that names one that cannot be would never match, and
/// a `forbid` that never matches forbids nothing.
#[must_use]
pub fn id_ok(ty: &str, id: &str) -> bool {
    match ty {
        "KvNode" => id
            .split_once('/')
            .is_some_and(|(store, path)| store_ok(store) && path_ok(path)),
        "KvStore" => store_ok(id),
        _ => name_ok(id),
    }
}

/// The entity types of KV.
pub const TYPES: [&str; 3] = ["KvGroup", "KvStore", "KvNode"];

impl Target {
    /// The target of a question about `place`.
    ///
    /// # Errors
    ///
    /// The path of the field at fault, for a name outside the rules of the contract or a path that does not go with the action.
    pub fn new(place: Place, store: &str, path: &str) -> Result<Self, &'static str> {
        if !store_ok(store) {
            return Err("kv.store");
        }
        let fits = match place {
            Place::Secret => path_ok(path),
            Place::Folder => path.is_empty() || path_ok(path),
            Place::Store => path.is_empty(),
        };
        if !fits {
            return Err("kv.path");
        }
        Ok(Self {
            store: store.to_owned(),
            path: path.to_owned(),
        })
    }

    /// The type and the id of the resource entity.
    #[must_use]
    pub fn resource(&self) -> (&'static str, String) {
        if self.path.is_empty() {
            ("KvStore", self.store.clone())
        } else {
            ("KvNode", format!("{}/{}", self.store, self.path))
        }
    }

    /// The store with its parents, and the node of every prefix of the path, as Cedar JSON. The boundary's own entity is the
    /// caller's to add.
    #[must_use]
    pub fn entities(&self, boundary: &str, groups: &BTreeSet<String>) -> Vec<Value> {
        let entity = |ty: &str, id: &str, parents: Vec<Value>| json!({"uid": {"type": ty, "id": id}, "attrs": {}, "parents": parents});
        let uid = |ty: &str, id: &str| json!({"type": ty, "id": id});
        let mut out: Vec<Value> = groups
            .iter()
            .map(|g| entity("KvGroup", g, Vec::new()))
            .collect();
        let mut above = vec![uid("Boundary", boundary)];
        above.extend(groups.iter().map(|g| uid("KvGroup", g)));
        out.push(entity("KvStore", &self.store, above));
        let mut parent = uid("KvStore", &self.store);
        let mut id = self.store.clone();
        for segment in self.path.split('/').filter(|s| !s.is_empty()) {
            id = format!("{id}/{segment}");
            out.push(entity("KvNode", &id, vec![parent]));
            parent = uid("KvNode", &id);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_and_a_path_follow_the_rules_of_the_contract() {
        for ok in ["a", "dev", "a-b_9", &"x".repeat(32)] {
            assert!(name_ok(ok), "{ok}");
        }
        for bad in ["", "Dev", "a/b", "a.b", "a b", "é", &"x".repeat(33)] {
            assert!(!name_ok(bad), "{bad:?}");
        }
        // "-" is a group's name but no store's (ADR 0086).
        assert!(name_ok("-") && !store_ok("-"));
        assert!(store_ok("-a") && store_ok("a-b"));
        assert!(!id_ok("KvStore", "-") && !id_ok("KvNode", "-/a") && id_ok("KvGroup", "-"));
        assert_eq!(Target::new(Place::Store, "-", ""), Err("kv.store"));
        let sixteen = ["s"; 16].join("/");
        let long = |n: usize| "x".repeat(n);
        for ok in [
            "a",
            "Team/a.b_c-9",
            "a/.../b",
            ".hidden",
            &sixteen,
            &long(512),
        ] {
            assert!(path_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            ".",
            "a/./b",
            "a/../b",
            "..",
            "a b",
            "a\\b",
            "a%2Fb",
            "a\0",
            "é",
            &["s"; 17].join("/"),
            &long(513),
        ] {
            assert!(!path_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_target_has_the_path_its_action_needs() {
        use Place::{Folder, Secret, Store};
        for (place, path, want) in [
            (Secret, "a/b", Ok(("KvNode", "dev/a/b"))),
            (Secret, "", Err("kv.path")),
            (Folder, "a", Ok(("KvNode", "dev/a"))),
            (Folder, "", Ok(("KvStore", "dev"))),
            (Folder, "a/", Err("kv.path")),
            (Store, "", Ok(("KvStore", "dev"))),
            (Store, "a", Err("kv.path")),
        ] {
            let got = Target::new(place, "dev", path).map(|t| t.resource());
            assert_eq!(
                got,
                want.map(|(t, i)| (t, i.to_owned())),
                "{place:?} {path:?}"
            );
        }
        assert_eq!(Target::new(Secret, "De/v", "a"), Err("kv.store"));
    }

    #[test]
    fn a_path_is_a_chain_of_nodes_up_to_the_store_its_groups_and_the_boundary() {
        let t = Target::new(Place::Secret, "dev", "a/b/c").unwrap();
        let chain: Vec<(String, Vec<String>)> = t
            .entities("dev", &BTreeSet::from(["infra".to_owned()]))
            .iter()
            .map(|e| {
                let id = |u: &Value| {
                    format!(
                        "{}:{}",
                        u["type"].as_str().unwrap(),
                        u["id"].as_str().unwrap()
                    )
                };
                (
                    id(&e["uid"]),
                    e["parents"].as_array().unwrap().iter().map(id).collect(),
                )
            })
            .collect();
        let want = [
            ("KvGroup:infra", vec![]),
            ("KvStore:dev", vec!["Boundary:dev", "KvGroup:infra"]),
            ("KvNode:dev/a", vec!["KvStore:dev"]),
            ("KvNode:dev/a/b", vec!["KvNode:dev/a"]),
            ("KvNode:dev/a/b/c", vec!["KvNode:dev/a/b"]),
        ];
        let want: Vec<(String, Vec<String>)> = want
            .into_iter()
            .map(|(e, p)| (e.to_owned(), p.into_iter().map(str::to_owned).collect()))
            .collect();
        assert_eq!(chain, want);
    }
}
