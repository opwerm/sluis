//! The bootstrap file of store@ (docs/reference/bootstrap-file.md, schema v1).
//!
//! Read under the strict YAML profile, decoded with unknown keys refused, and checked: names,
//! durations and the four destinations. No configuration is signed, so the file pins no key: a
//! `publishers` block of an earlier release is read and IGNORED, and store@ says so at start. An
//! error names a path, never a value.

use std::collections::HashSet;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::yaml::{self, Value};

/// The `$id` of the schema (bootstrap-file.md "Schema and validation").
pub const SCHEMA_ID: &str = "https://sluis.id/schema/bootstrap/v1/bootstrap.schema.json";
/// The default of `start_timeout`.
const START_TIMEOUT_DEFAULT: Duration = Duration::from_secs(30);

/// The keys of the file and of a destination: closed lists, which are the whole of what the file can hold
/// (bootstrap-file.md "Keys"). A key that is not listed is refused by place, and `docs/reference/bootstrap-file.md`
/// is checked against these lists by a test.
pub(crate) const TOP_KEYS: &[&str] = &[
    "$schema",
    "boundary",
    "start_timeout",
    "config_source",
    "secret_source",
    "durable",
    "temp",
    "publishers",
];
pub(crate) const DESTINATION_KEYS: &[&str] = &["driver", "socket"];

/// What store@ logs at start, as a warning, when the file still has a `publishers` block. The block of an earlier
/// release stays in schema v1 so that the file is still read (ADR 0004), but nothing is checked against its keys, and an
/// operator must not read its presence as signing being enforced (record 0071).
pub const PUBLISHERS_IGNORED: &str = "bootstrap: the publishers block is IGNORED: configuration is no longer \
     signature-checked (record 0071); store@ trusts the source it reads, and no key in this block is used. Delete the \
     block from the bootstrap file.";

/// A destination: the driver of a port and the socket where store@ reaches it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    pub driver: String,
    pub socket: PathBuf,
}

/// The bootstrap file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bootstrap {
    pub boundary: String,
    pub start_timeout: Duration,
    /// Whether the file sets `start_timeout`; when it does not, the value is the built-in default
    /// (`sluis config explain` says which).
    pub start_timeout_set: bool,
    pub config_source: Destination,
    pub secret_source: Destination,
    pub durable: Destination,
    pub temp: Destination,
    /// Whether the file still has a `publishers` block, which is read and ignored ([`PUBLISHERS_IGNORED`]).
    pub publishers_ignored: bool,
}

impl Bootstrap {
    /// The warning store@ logs at start: [`PUBLISHERS_IGNORED`] when the file still has a `publishers` block.
    #[must_use]
    pub fn warning(&self) -> Option<&'static str> {
        self.publishers_ignored.then_some(PUBLISHERS_IGNORED)
    }
}

/// Why the file was refused: a path or a place and a rule, never a value.
#[derive(Debug, PartialEq, Eq)]
pub struct BootstrapError(pub String);

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BootstrapError {}

fn err<T>(path: &str, rule: &str) -> Result<T, BootstrapError> {
    Err(BootstrapError(format!("{path}: {rule}")))
}

impl Bootstrap {
    /// The destinations with the name of their port, in the order of the file.
    #[must_use]
    pub fn destinations(&self) -> [(&'static str, &Destination); 4] {
        [
            ("config_source", &self.config_source),
            ("secret_source", &self.secret_source),
            ("durable", &self.durable),
            ("temp", &self.temp),
        ]
    }

    /// Reads the file at `path`. The file must belong to root or to `own_uid`, and no one but its
    /// owner may write it (bootstrap-file.md "Where it lives").
    ///
    /// # Errors
    ///
    /// [`BootstrapError`] for an unreadable or writable-by-others file and for every rule of
    /// [`Bootstrap::parse`].
    pub fn load(path: &Path, own_uid: u32) -> Result<Self, BootstrapError> {
        Self::load_with(path, Some(own_uid))
    }

    /// As [`Bootstrap::load`], with the owner rule only when `own_uid` is given. `sluis config check` reads the file
    /// on a CI runner or a workstation, where the file belongs to whoever checked it out: who owns it on the host is a
    /// check of the installation, not of the file (#1419). Every other rule holds.
    ///
    /// # Errors
    ///
    /// As [`Bootstrap::load`].
    pub fn load_with(path: &Path, own_uid: Option<u32>) -> Result<Self, BootstrapError> {
        use std::os::unix::fs::OpenOptionsExt as _;
        // NONBLOCK: the open of a FIFO returns at once, and `is_file` below refuses it, so a FIFO cannot hang a start
        // or a check.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(path)
            .map_err(|e| {
                BootstrapError(format!("bootstrap: cannot open the file ({})", e.kind()))
            })?;
        // The checks are on the open file, so the file checked is the file read.
        let meta = file.metadata().map_err(|e| {
            BootstrapError(format!("bootstrap: cannot stat the file ({})", e.kind()))
        })?;
        if !meta.is_file() {
            return err("bootstrap", "not a regular file");
        }
        if let Some(own_uid) = own_uid
            && meta.uid() != 0
            && meta.uid() != own_uid
        {
            return err("bootstrap", "owner must be root or the uid of store@");
        }
        if meta.mode() & 0o022 != 0 {
            return err("bootstrap", "mode allows a write by group or others");
        }
        let mut text = String::new();
        file.by_ref()
            .take(yaml::DOCUMENT_MAX as u64 + 1)
            .read_to_string(&mut text)
            .map_err(|e| {
                BootstrapError(format!("bootstrap: cannot read the file ({})", e.kind()))
            })?;
        Self::parse(&text)
    }

    /// Parses and checks the text of a bootstrap file.
    ///
    /// # Errors
    ///
    /// [`BootstrapError`] naming the path of the field at fault.
    pub fn parse(text: &str) -> Result<Self, BootstrapError> {
        let doc = yaml::parse(text).map_err(|e| BootstrapError(format!("bootstrap: {e}")))?;
        // The schema first (REQ-DATA-038): nothing below decodes a document the generated schema refuses. The decoder keeps
        // its own checks, which are the same or stricter, and adds the ones a schema cannot state.
        sluis_schema::validate(sluis_schema::BOOTSTRAP, &doc.to_json()).map_err(|e| {
            BootstrapError(if e.path.is_empty() {
                format!("bootstrap: {}", e.rule)
            } else {
                e.to_string()
            })
        })?;
        let Value::Map(top) = doc else {
            return err("bootstrap", "must be a mapping");
        };
        let mut m = Fields::new("", top, TOP_KEYS)?;
        if let Some(v) = m.take("$schema") {
            match v {
                Value::String(s) if s == SCHEMA_ID => {}
                _ => return err("$schema", "must name the schema of bootstrap v1"),
            }
        }
        let boundary = name(m.require("boundary")?, "boundary")?;
        let start_timeout_set = m.entries.iter().any(|(k, _)| k == "start_timeout");
        let start_timeout = match m.take("start_timeout") {
            Some(v) => duration(v, "start_timeout")?,
            None => START_TIMEOUT_DEFAULT,
        };
        let config_source = destination(m.require("config_source")?, "config_source")?;
        let secret_source = destination(m.require("secret_source")?, "secret_source")?;
        let durable = destination(m.require("durable")?, "durable")?;
        let temp = destination(m.require("temp")?, "temp")?;
        // An earlier release's block: read, never checked and never used (record 0071).
        let publishers_ignored = m.take("publishers").is_some();

        let b = Bootstrap {
            boundary,
            start_timeout,
            start_timeout_set,
            config_source,
            secret_source,
            durable,
            temp,
            publishers_ignored,
        };
        let mut sockets = HashSet::new();
        for (port, d) in b.destinations() {
            if !sockets.insert(d.socket.clone()) {
                return err(port, "shares a socket path with another destination");
            }
        }
        Ok(b)
    }
}

/// A mapping with its keys checked against a closed list; each key is taken once.
struct Fields {
    path: String,
    entries: Vec<(String, Value)>,
}

impl Fields {
    fn new(
        path: &str,
        entries: Vec<(String, Value)>,
        allowed: &[&str],
    ) -> Result<Self, BootstrapError> {
        for (k, _) in &entries {
            if !allowed.contains(&k.as_str()) {
                // A key is a name of the schema's author, but an unknown one is the file's own
                // text: name its place, not the key.
                return err(&child(path, "<key>"), "unknown key");
            }
        }
        Ok(Self {
            path: path.to_owned(),
            entries,
        })
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        let i = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(i).1)
    }

    fn require(&mut self, key: &str) -> Result<Value, BootstrapError> {
        self.take(key)
            .map_or_else(|| err(&child(&self.path, key), "required"), Ok)
    }
}

fn child(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

/// A boundary: lower-case kebab-case, 1 to 32 characters, starting with a letter.
fn name(v: Value, path: &str) -> Result<String, BootstrapError> {
    let Value::String(s) = v else {
        return err(path, "must be a string");
    };
    let mut chars = s.chars();
    let ok = chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && s.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(s)
    } else {
        err(
            path,
            "must be lower-case kebab-case, 1 to 32 characters, starting with a letter",
        )
    }
}

/// One whole number and one unit of `s`, `m`, `h` or `d` (bootstrap-file.md "Durations").
pub(crate) fn duration(v: Value, path: &str) -> Result<Duration, BootstrapError> {
    let Value::String(s) = v else {
        return err(path, "not a duration string");
    };
    let Some(unit) = s.chars().last() else {
        return err(path, "not a duration string");
    };
    let digits = &s[..s.len() - unit.len_utf8()];
    let per = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return err(path, "not a duration string"),
    };
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return err(path, "not a duration string");
    }
    let n: u64 = digits
        .parse()
        .map_err(|_| BootstrapError(format!("{path}: not a duration string")))?;
    if n == 0 {
        return err(path, "must be above zero");
    }
    Ok(Duration::from_secs(n * per))
}

/// A destination of the port `path`; the drivers of a port are the ones `install::DRIVERS` declares for it.
fn destination(v: Value, path: &str) -> Result<Destination, BootstrapError> {
    let Value::Map(entries) = v else {
        return err(path, "must be a mapping");
    };
    let mut m = Fields::new(path, entries, DESTINATION_KEYS)?;
    let driver = match m.require("driver")? {
        Value::String(s) if crate::install::declared(path, &s).is_some() => s,
        Value::String(_) => {
            return err(
                &child(path, "driver"),
                "not a driver of this port in schema v1",
            );
        }
        _ => return err(&child(path, "driver"), "must be a string"),
    };
    let socket = match m.require("socket")? {
        Value::String(s) if s.starts_with('/') && !s.contains('\0') => PathBuf::from(s),
        _ => return err(&child(path, "socket"), "must be an absolute path"),
    };
    Ok(Destination { driver, socket })
}

#[cfg(test)]
mod tests {
    use sluis_registry::Class;

    use super::*;

    /// tests/installations/local/bootstrap.yaml, the example of bootstrap-file.md.
    const LOCAL: &str = include_str!("../../../tests/installations/local/bootstrap.yaml");

    fn local(replace: &[(&str, &str)]) -> String {
        replace.iter().fold(LOCAL.to_owned(), |t, (a, b)| {
            assert!(t.contains(a), "the vector does not hold {a:?}");
            t.replacen(a, b, 1)
        })
    }

    fn refusal(text: &str) -> String {
        Bootstrap::parse(text).expect_err("must be refused").0
    }

    #[test]
    fn the_local_example_is_read() {
        let b = Bootstrap::parse(LOCAL).unwrap();
        assert_eq!(b.boundary, "dev");
        assert_eq!(b.start_timeout, Duration::from_secs(30));
        assert_eq!(b.durable.driver, "rqlite");
        assert_eq!(
            b.durable.socket,
            Path::new("/run/sluis/store/dev/durable.sock")
        );
    }

    /// No configuration is signed, so the file pins no key. A file of an earlier release that still has the block of
    /// publishers is read (schema v1 never accepts less, ADR 0004), the block is ignored, and the start-up warning says
    /// plainly that it is ignored and that configuration is not signature-checked, so that an operator who kept the
    /// block does not take it for signing being enforced (record 0071). A file without the block has no warning.
    #[test]
    fn a_publishers_block_is_read_ignored_and_said_to_be_ignored() {
        assert!(!LOCAL.contains("publishers"));
        let new = Bootstrap::parse(LOCAL).unwrap();
        assert!(!new.publishers_ignored);
        assert_eq!(new.warning(), None);

        let old = format!(
            "{LOCAL}publishers:\n  - kid: publisher-1\n    public_key: x\n    spki_sha384: y\n    co_signs: [policy]\n"
        );
        let b = Bootstrap::parse(&old).expect("a file of an earlier release is still read");
        assert!(b.publishers_ignored);
        // Nothing of the block reaches the rest of the file: it reads as the file without it.
        assert_eq!(
            Bootstrap {
                publishers_ignored: false,
                ..b.clone()
            },
            new
        );
        let w = b.warning().expect("a warning at start");
        assert_eq!(w, PUBLISHERS_IGNORED);
        assert!(w.contains("publishers block is IGNORED"), "{w}");
        assert!(
            w.contains("configuration is no longer signature-checked"),
            "{w}"
        );
        assert!(w.contains("record 0071"), "{w}");
        // The warning names no value of the file.
        assert!(!w.contains("publisher-1"), "{w}");
        // The reference page shows the warning word for word, so an operator who searches for it finds why.
        assert!(
            include_str!("../../../docs/reference/bootstrap-file.md").contains(PUBLISHERS_IGNORED),
            "docs/reference/bootstrap-file.md must quote PUBLISHERS_IGNORED"
        );
    }

    /// verifies: REQ-DATA-038, REQ-OPS-002
    #[test]
    fn the_schema_refuses_a_file_before_the_decoder_reads_it() {
        // The decoder checks the drivers by port, in the order of the file, so it would name `config_source.driver` first.
        // The schema is applied before it and names the relative socket of `temp`: the document never reached the decoder.
        let both = local(&[
            ("driver: file", "driver: appconfig"),
            (
                "socket: /run/sluis/store/dev/temp.sock",
                "socket: temp.sock",
            ),
        ]);
        assert_eq!(
            refusal(&both),
            "temp.socket: not in the form the schema requires"
        );
        // The same file without the schema's fault reaches the decoder, which names the driver.
        let only_driver = local(&[("driver: file", "driver: appconfig")]);
        assert_eq!(
            refusal(&only_driver),
            "config_source.driver: not a driver of this port in schema v1"
        );
        // An unknown key, a wrong type and a document that is not a mapping are the schema's, by path and never by value.
        for (text, want) in [
            (
                local(&[("boundary: dev", "boundary: dev\nsecret-name: x")]),
                "<key>: unknown key",
            ),
            (
                local(&[("boundary: dev", "boundary: 12")]),
                "boundary: must be a string",
            ),
            (
                local(&[("start_timeout: 30s", "start_timeout: 30")]),
                "start_timeout: must be a string",
            ),
            ("- a\n".to_owned(), "bootstrap: must be a mapping"),
        ] {
            assert_eq!(refusal(&text), want);
        }
    }

    #[test]
    fn start_timeout_defaults_and_follows_the_duration_grammar() {
        let b = Bootstrap::parse(&local(&[("start_timeout: 30s\n", "")])).unwrap();
        assert_eq!(b.start_timeout, Duration::from_secs(30));
        for (v, secs) in [
            ("900s", 900),
            ("15m", 900),
            ("12h", 43200),
            ("30d", 2_592_000),
        ] {
            let b = Bootstrap::parse(&local(&[("30s", v)])).unwrap();
            assert_eq!(b.start_timeout, Duration::from_secs(secs), "{v}");
        }
        for v in [
            "30", "\"30 s\"", "30S", "15M", "PT30S", "P1D", "1.5s", "1h30m", "2w", "-1s", "0s",
        ] {
            let e = refusal(&local(&[("30s", v)]));
            assert!(e.starts_with("start_timeout:"), "{v}: {e}");
        }
    }

    /// verifies: REQ-OPS-010
    #[test]
    fn an_unknown_key_is_refused_by_place_and_the_error_shows_no_value() {
        let e = refusal(&local(&[(
            "start_timeout: 30s",
            "start_timeout: 30s\nsecret-name: x",
        )]));
        assert_eq!(e, "<key>: unknown key");
        assert!(!e.contains("secret"));
        let e = refusal(&local(&[(
            "driver: rqlite, socket: /run/sluis/store/dev/durable.sock",
            "driver: rqlite, socket: /a.sock, extra: 1",
        )]));
        assert_eq!(e, "durable.<key>: unknown key");
    }

    #[test]
    fn required_keys_names_drivers_and_sockets_are_checked() {
        assert_eq!(
            refusal(&local(&[("boundary: dev\n", "")])),
            "boundary: required"
        );
        assert!(refusal(&local(&[("boundary: dev", "boundary: Dev")])).starts_with("boundary:"));
        assert!(refusal(&local(&[("boundary: dev", "boundary: 1dev")])).starts_with("boundary:"));
        let long = "a".repeat(33);
        assert!(
            refusal(&local(&[("boundary: dev", &format!("boundary: {long}"))]))
                .starts_with("boundary:")
        );
        assert_eq!(
            refusal(&local(&[("driver: file", "driver: appconfig")])),
            "config_source.driver: not a driver of this port in schema v1"
        );
        assert_eq!(
            refusal(&local(&[(
                "socket: /run/sluis/store/dev/temp.sock",
                "socket: temp.sock"
            )])),
            "temp.socket: not in the form the schema requires"
        );
        assert_eq!(
            refusal(&local(&[(
                "/run/sluis/store/dev/temp.sock",
                "/run/sluis/store/dev/durable.sock"
            )])),
            "temp: shares a socket path with another destination"
        );
        assert!(
            refusal(&local(&[(
                "$schema: https://sluis.id/schema/bootstrap/v1/bootstrap.schema.json",
                "$schema: https://example.com/other.json"
            )]))
            .starts_with("$schema:")
        );
    }

    /// verifies: REQ-DATA-087
    #[test]
    fn the_file_holds_the_boundary_a_destination_for_each_class_and_the_sockets() {
        // One destination for each of the four storage classes, in the order of the file. The match has no wildcard, so
        // a fifth class does not compile until it names its port, and the expected ports are derived from the classes
        // the registry's kinds have, not written out by hand.
        let port = |c: Class| match c {
            Class::Config => "config_source",
            Class::Secret => "secret_source",
            Class::Durable => "durable",
            Class::Temp => "temp",
        };
        let b = Bootstrap::parse(LOCAL).unwrap();
        let ports: Vec<_> = b.destinations().iter().map(|(p, _)| *p).collect();
        let mut want: Vec<&str> = sluis_registry::kinds()
            .iter()
            .map(|k| port(k.class))
            .collect();
        want.sort_unstable();
        want.dedup();
        let mut got = ports.clone();
        got.sort_unstable();
        assert_eq!(got, want, "one port for each class the registry has");
        assert_eq!(ports.len(), 4);
        // Each destination is a driver and the socket where store@ reaches it, and no two share a socket.
        for (name, d) in b.destinations() {
            assert!(!d.driver.is_empty(), "{name}");
            assert!(d.socket.is_absolute(), "{name}");
        }
        let sockets: HashSet<_> = b.destinations().iter().map(|(_, d)| &d.socket).collect();
        assert_eq!(sockets.len(), 4);
        assert_eq!(b.boundary, "dev");

        // A file that lacks any one of them is refused, by the path of what is missing.
        let line = |key: &str| {
            LOCAL
                .lines()
                .find(|l| l.starts_with(&format!("{key}:")))
                .map(|l| format!("{l}\n"))
                .unwrap()
        };
        let vectors = [
            (line("boundary"), "boundary: required"),
            (line("config_source"), "config_source: required"),
            (line("secret_source"), "secret_source: required"),
            (line("durable"), "durable: required"),
            (line("temp"), "temp: required"),
        ];
        for (gone, want) in vectors {
            assert_eq!(refusal(&local(&[(&gone, "")])), want);
        }
        // A destination lacks its driver or its socket.
        assert_eq!(
            refusal(&local(&[(
                "driver: rqlite, socket: /run/sluis/store/dev/durable.sock",
                "socket: /run/sluis/store/dev/durable.sock"
            )])),
            "durable.driver: required"
        );
        assert_eq!(
            refusal(&local(&[(
                "durable: { driver: rqlite, socket: /run/sluis/store/dev/durable.sock }",
                "durable: { driver: rqlite }"
            )])),
            "durable.socket: required"
        );
        // One destination for a class: a list of two, or the class named twice, is refused.
        let two = local(&[(
            "durable: { driver: rqlite, socket: /run/sluis/store/dev/durable.sock }",
            "durable: [{ driver: rqlite, socket: /a.sock }, { driver: rqlite, socket: /b.sock }]",
        )]);
        assert_eq!(refusal(&two), "durable: must be a mapping");
        let twice = local(&[(
            "temp: {",
            "durable: { driver: rqlite, socket: /a.sock }\ntemp: {",
        )]);
        assert!(
            refusal(&twice).starts_with("bootstrap:"),
            "{}",
            refusal(&twice)
        );
    }

    /// verifies: REQ-DATA-088
    #[test]
    fn a_field_that_carries_a_secret_is_refused_by_place_and_its_value_is_never_shown() {
        // The file holds no credential because its keys are a closed list that has no place for one, not because a
        // scan finds secrets: a key of any other name is refused, wherever it stands, and the error names the place.
        let value = "sentinel-credential-value-7f3a";
        let names = [
            "password",
            "token",
            "secret",
            "client_secret",
            "access_key_id",
            "secret_access_key",
            "api_key",
            "private_key",
            "credentials",
            "bearer",
            "rqlite_password",
        ];
        for name in names {
            let top = local(&[(
                "start_timeout: 30s\n",
                &format!("start_timeout: 30s\n{name}: {value}\n"),
            )]);
            let in_destination = local(&[(
                "socket: /run/sluis/store/dev/durable.sock }",
                &format!("socket: /run/sluis/store/dev/durable.sock, {name}: {value} }}"),
            )]);
            for (text, want) in [
                (top, "<key>: unknown key"),
                (in_destination, "durable.<key>: unknown key"),
            ] {
                let e = refusal(&text);
                assert_eq!(e, want, "{name}");
                assert!(!e.contains(value) && !e.contains(name), "{name}: {e}");
            }
        }

        // The keys the file does have take a value of a fixed shape, and a value that is not of that shape is refused
        // by place without being shown. This is not secret detection: `socket` (any absolute path), `kid` and
        // `boundary` (a kebab-case name) are free text within their shape, and a credential written in that shape would
        // pass. The cases below prove "not of the shape", never "not a secret"; what keeps a credential out of the
        // file is the closed key lists, pinned against the documented keys in the next test.
        let secret_shaped = "AKIAIOSFODNN7EXAMPLEsecret/value+with=chars";
        for (from, to, path) in [
            (
                "boundary: dev",
                format!("boundary: {secret_shaped}"),
                "boundary",
            ),
            (
                "driver: rqlite, socket: /run/sluis/store/dev/durable.sock",
                format!("driver: {secret_shaped}, socket: /a.sock"),
                "durable.driver",
            ),
            (
                "socket: /run/sluis/store/dev/temp.sock",
                format!("socket: {secret_shaped}"),
                "temp.socket",
            ),
            (
                "start_timeout: 30s",
                format!("start_timeout: {secret_shaped}"),
                "start_timeout",
            ),
        ] {
            let e = refusal(&local(&[(from, &to)]));
            assert!(e.starts_with(&format!("{path}:")), "{path}: {e}");
            assert!(
                !e.contains(secret_shaped) && !e.contains("AKIA"),
                "{path}: {e}"
            );
        }
    }

    /// The first column of the table under the heading `heading` of the reference page: the keys it documents.
    fn documented(heading: &str) -> Vec<String> {
        const PAGE: &str = include_str!("../../../docs/reference/bootstrap-file.md");
        let mut lines = PAGE.lines().skip_while(|l| *l != heading).skip(1);
        let mut keys: Vec<String> = Vec::new();
        for l in lines.by_ref() {
            if l.starts_with('#') {
                break;
            }
            // A row: `| `key` | ...`. The header and the rule start with another character.
            if let Some(rest) = l.strip_prefix("| `")
                && let Some((key, _)) = rest.split_once('`')
            {
                keys.push(key.to_owned());
            }
        }
        keys.sort();
        keys
    }

    /// verifies: REQ-DATA-088
    #[test]
    fn the_keys_the_file_can_hold_are_exactly_the_documented_ones() {
        // The lists that the parser refuses everything else against are the keys the reference page documents, so a key
        // added to the code (a `secret_ref`, a `token_file`) fails here until the page and a reviewer name it.
        let sorted = |l: &[&str]| {
            let mut v: Vec<String> = l.iter().map(|k| (*k).to_owned()).collect();
            v.sort();
            v
        };
        for (heading, list) in [
            ("## Keys", TOP_KEYS),
            ("### The four destinations", DESTINATION_KEYS),
        ] {
            let docs = documented(heading);
            assert!(!docs.is_empty(), "{heading}: the page documents no key");
            assert_eq!(docs, sorted(list), "{heading}");
        }
        // A key outside the lists is refused, and the lists are what the parser reads.
        assert_eq!(
            refusal(&local(&[(
                "boundary: dev\n",
                "boundary: dev\nsecret_ref: x\n"
            )])),
            "<key>: unknown key"
        );
    }

    /// verifies: REQ-DATA-089
    #[test]
    fn a_file_that_another_uid_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.yaml");
        std::fs::write(&path, LOCAL).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let set =
            |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();

        set(0o640);
        assert!(Bootstrap::load(&path, me).is_ok());
        for mode in [0o660, 0o606, 0o666, 0o622] {
            set(mode);
            let e = Bootstrap::load(&path, me).unwrap_err().0;
            assert_eq!(
                e, "bootstrap: mode allows a write by group or others",
                "{mode:o}"
            );
        }
        set(0o640);
        // Owned by a uid that is neither root nor store@'s own.
        if me == 0 {
            eprintln!("SKIP: the owner check needs a test uid other than root");
        } else {
            let e = Bootstrap::load(&path, me.wrapping_add(1)).unwrap_err().0;
            assert_eq!(e, "bootstrap: owner must be root or the uid of store@");
        }
        let e = Bootstrap::load(&dir.path().join("missing.yaml"), me)
            .unwrap_err()
            .0;
        assert!(e.starts_with("bootstrap: cannot open"), "{e}");
    }
}
