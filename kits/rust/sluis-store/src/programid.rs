//! The names of the keys that sluis keeps for other programs, and of the workloads that use them (ADR 0093, ADR 0110).
//! store@ holds the configuration to them when it loads, and `policy` when it is asked, so they stand in one place.

/// The most keys of one program, of one question to `policy` and of one grant.
pub const KEYS_MAX: usize = 64;

/// The most identities that one `ProgramKeys` document lists.
pub const IDENTITIES_MAX: usize = 64;

/// The most clusters that `ProgramTrust` names.
pub const ISSUERS_MAX: usize = 64;

/// The name of a program, and of one of its keys: 1 to 32 characters of a-z, 0-9, `-` and `_`, and not `-` alone, which
/// stands for no scope.
#[must_use]
pub fn is_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s != "-"
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// The program and the key of the full name of a key, `<program>.<key>`. Neither part can hold a dot, so a name is read in one
/// way only.
#[must_use]
pub fn split(name: &str) -> Option<(&str, &str)> {
    name.split_once('.')
        .filter(|(program, key)| is_name(program) && is_name(key))
}

/// A Kubernetes ServiceAccount of a cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Workload<'a> {
    /// The name of the cluster, as `ProgramTrust` gives it.
    pub cluster: &'a str,
    /// The namespace.
    pub namespace: &'a str,
    /// The name of the ServiceAccount.
    pub service_account: &'a str,
}

impl Workload<'_> {
    /// The first field that names nothing which can exist, and why. A namespace is a DNS label and a ServiceAccount a DNS
    /// subdomain (RFC 1123), as the API server holds them; a cluster is one address part.
    #[must_use]
    pub fn fault(&self) -> Option<(&'static str, &'static str)> {
        if !(1..=128).contains(&self.cluster.len())
            || matches!(self.cluster, "." | "..")
            || !self.cluster.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
            })
        {
            return Some((
                "cluster",
                "is not the name of a cluster: lower-case letters, digits, '-', '_' and '.', at most 128",
            ));
        }
        if !dns_label(self.namespace) {
            return Some((
                "namespace",
                "is not a namespace: lower-case letters, digits and '-', at most 63, with a letter or a digit at both ends",
            ));
        }
        if self.service_account.len() > 253 || !self.service_account.split('.').all(dns_part) {
            return Some((
                "service_account",
                "is not the name of a ServiceAccount: lower-case letters, digits, '-' and '.', at most 253, with a letter or a digit at both ends of each part",
            ));
        }
        None
    }

    /// The SPIFFE ID of the workload, `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<name>` (ADR 0022), as
    /// `ServiceAccountID` of `kits/go/subject` makes it. `None` for a trust domain or a workload that cannot exist.
    #[must_use]
    pub fn id(&self, trust_domain: &str) -> Option<String> {
        let domain = (1..=255).contains(&trust_domain.len())
            && trust_domain.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
            });
        (domain && self.fault().is_none()).then(|| {
            format!(
                "spiffe://{trust_domain}/k8s/{}/ns/{}/sa/{}",
                self.cluster, self.namespace, self.service_account
            )
        })
    }
}

/// One part of a DNS subdomain. The API server bounds the whole name only, not each part.
fn dns_part(s: &str) -> bool {
    let end = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    s.bytes().all(|c| end(c) || c == b'-')
        && s.bytes().next().is_some_and(end)
        && s.bytes().next_back().is_some_and(end)
}

fn dns_label(s: &str) -> bool {
    s.len() <= 63 && dns_part(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_the_form_of_a_kv_store_and_a_key_has_two() {
        let long = "a".repeat(32);
        for good in ["photos", "a", "_", "--", "-a", "0_-9", &long] {
            assert!(is_name(good), "{good}");
            let full = format!("{good}.{good}");
            assert_eq!(split(&full), Some((good, good)));
        }
        let over = "a".repeat(33);
        for bad in [
            "",
            "-",
            "Photos",
            "a.b",
            "a/b",
            "a b",
            "*",
            "f\u{f6}to",
            &over,
        ] {
            assert!(!is_name(bad), "{bad}");
            assert_eq!(split(&format!("{bad}.root")), None, "{bad}");
            assert_eq!(split(&format!("photos.{bad}")), None, "{bad}");
        }
        assert_eq!(split("photos"), None);
    }

    /// The vectors of the Go builder, which `exchange` names its workloads with.
    #[test]
    fn the_id_of_a_workload_is_the_one_go_makes() {
        const VECTORS: &str = include_str!("../../../conformance/token/sub-vectors.json");
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let cases = v["service_account"].as_array().unwrap();
        assert!(cases.len() >= 10, "the vectors lost a case");
        for c in cases {
            let text = |k: &str| c[k].as_str().unwrap_or_default();
            let w = Workload {
                cluster: text("cluster"),
                namespace: text("namespace"),
                service_account: text("name_of"),
            };
            assert_eq!(
                w.id(text("trust_domain")).unwrap_or_default(),
                text("sub"),
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn a_workload_has_names_that_the_api_server_gives() {
        let of = |cluster, namespace, service_account| {
            Workload {
                cluster,
                namespace,
                service_account,
            }
            .fault()
            .map(|(field, _)| field)
        };
        let (label, subdomain) = ("a".repeat(63), "a".repeat(253));
        assert_eq!(of("home", "photos", "photos-keeper"), None);
        assert_eq!(of("home.example_1", &label, &subdomain), None);
        assert_eq!(of("home", "photos", "a.b-c.0"), None);
        let (cluster, label, subdomain) = ("a".repeat(129), "a".repeat(64), "a".repeat(254));
        for bad in ["", ".", "..", "Home", "a/b", "a b", &cluster] {
            assert_eq!(of(bad, "n", "s"), Some("cluster"), "{bad}");
        }
        for bad in ["", "-a", "a-", "a.b", "a_b", "A", "a/b", &label] {
            assert_eq!(of("home", bad, "s"), Some("namespace"), "{bad}");
        }
        for bad in [
            "", ".", "a.", ".a", "a..b", "a.-b", "a_b", "A", "a:b", &subdomain,
        ] {
            assert_eq!(of("home", "n", bad), Some("service_account"), "{bad}");
        }
    }
}
