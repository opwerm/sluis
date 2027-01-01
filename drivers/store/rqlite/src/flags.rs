//! The flags of the driver, and how they become its settings.
//!
//! atoom has the same flags in its feature `cli`, which also links the telemetry library of its own program. This host sends no
//! telemetry, so it takes the library without that feature and declares the flags itself, with the same names and defaults.

use std::time::Duration;

use anyhow::Context;
use atoom_store_rqlite::config::{Settings, parse_duration};
use atoom_store_rqlite::export::DEFAULT_MAX_DURATION;
use clap::{Arg, ArgAction, ArgMatches, Command};

/// Adds the driver's flags to the command line. They are global, so they may stand before or after the subcommand.
pub fn flags(cmd: Command) -> Command {
    let value = |name: &'static str, value: &'static str, help: &'static str| {
        Arg::new(name)
            .long(name)
            .value_name(value)
            .global(true)
            .help(help)
    };
    cmd.arg(value(
        "rqlite-url",
        "URL",
        "rqlite's client API, http://HOST:PORT (plain, or with basic authentication)",
    ))
    .arg(
        value(
            "namespace",
            "NS",
            "The port this driver serves: durable or temp",
        )
        .value_parser(["durable", "temp"]),
    )
    .arg(
        value(
            "sweep-interval",
            "DURATION",
            "How often the leader's driver frees expired items, e.g. 30s",
        )
        .default_value("30s"),
    )
    .arg(
        value(
            "changelog-retention",
            "DURATION",
            "How long change-log rows are kept, e.g. 1h; at most 7d. A watcher that was away longer lists again",
        )
        .default_value("1h"),
    )
    .arg(
        Arg::new("allow-restore")
            .long("allow-restore")
            .global(true)
            .action(ArgAction::SetTrue)
            .help("Serve Restore, which writes items at the versions they had. Whoever reaches the socket can then name a version: turn it on for a restore or a move"),
    )
    .arg(
        value(
            "export-max-duration",
            "DURATION",
            "The longest one Export may take, e.g. 1h: a longer one is ended and its copy dropped",
        )
        .default_value("1h"),
    )
    .arg(value(
        "basic-auth-file",
        "FILE",
        "A file holding user:password for rqlite's basic authentication",
    ))
}

/// Reads the flags of [`flags`]. An error names the flag and never its value.
pub fn settings(m: &ArgMatches) -> anyhow::Result<Settings> {
    let get = |name: &str| m.get_one::<String>(name);
    let url = get("rqlite-url").context("--rqlite-url is required")?;
    let ns = get("namespace").context("--namespace is required")?;
    // The one rule for a secret in a file: one line end is cut, and what is left is one line.
    let auth = get("basic-auth-file")
        .map(|path| {
            atoom_common::secretfile::read(path)
                .map_err(anyhow::Error::from)
                .and_then(|s| String::from_utf8(s).map_err(|_| anyhow::anyhow!("not text")))
                .context("--basic-auth-file")
        })
        .transpose()?;
    let duration = |name: &str| -> anyhow::Result<Duration> {
        parse_duration(get(name).map_or("", String::as_str)).with_context(|| format!("--{name}"))
    };
    let mut settings = Settings::new(
        url,
        ns,
        auth.as_deref(),
        duration("sweep-interval")?,
        duration("changelog-retention")?,
    )?;
    settings.driver = settings
        .driver
        .with_allow_restore(m.get_flag("allow-restore"))
        .with_export_max_duration(
            // 0 means the default, as for the other durations.
            Some(duration("export-max-duration")?)
                .filter(|d| !d.is_zero())
                .unwrap_or(DEFAULT_MAX_DURATION),
        );
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEEDED: [&str; 5] = [
        "t",
        "--rqlite-url",
        "http://127.0.0.1:1",
        "--namespace",
        "durable",
    ];

    fn read(more: &[&str]) -> anyhow::Result<Settings> {
        settings(&flags(Command::new("t")).try_get_matches_from(NEEDED.iter().chain(more))?)
    }

    #[test]
    fn the_defaults_are_thirty_seconds_an_hour_and_no_restore() {
        let s = read(&[]).unwrap();
        assert_eq!(s.sweep_interval, Duration::from_secs(30));
        assert_eq!(s.retention, Duration::from_secs(3600));
        assert!(!s.driver.allows_restore());
    }

    #[test]
    fn every_flag_is_read() {
        let s = read(&[
            "--sweep-interval",
            "5s",
            "--changelog-retention",
            "2h",
            "--allow-restore",
        ])
        .unwrap();
        assert_eq!(s.sweep_interval, Duration::from_secs(5));
        assert_eq!(s.retention, Duration::from_secs(7200));
        assert!(s.driver.allows_restore());
    }

    #[test]
    fn a_missing_or_bad_flag_is_refused_by_its_name_and_not_its_value() {
        let of = |args: &[&str]| {
            let m = flags(Command::new("t")).try_get_matches_from(args).unwrap();
            format!("{:#}", settings(&m).err().expect("refused"))
        };
        assert_eq!(of(&["t"]), "--rqlite-url is required");
        assert_eq!(of(&NEEDED[..3]), "--namespace is required");
        for (flag, value) in [
            ("--sweep-interval", "soon"),
            ("--changelog-retention", "169h"),
            ("--export-max-duration", "never"),
            ("--basic-auth-file", "/nonexistent/secret-name"),
        ] {
            let mut args = NEEDED.to_vec();
            args.extend([flag, value]);
            let e = of(&args);
            assert!(e.starts_with(flag), "{e}");
            assert!(!e.contains(value), "{e}");
        }
    }

    #[test]
    fn a_zero_duration_is_the_default() {
        let s = read(&[
            "--sweep-interval",
            "0",
            "--changelog-retention",
            "0s",
            "--export-max-duration",
            "0",
        ])
        .unwrap();
        assert_eq!(s.sweep_interval, Duration::from_secs(30));
        assert_eq!(s.retention, Duration::from_secs(3600));
    }

    #[test]
    fn the_credential_file_is_one_line_and_one_line_end_is_cut() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth");
        let with = |content: &str| {
            std::fs::write(&path, content).unwrap();
            read(&["--basic-auth-file", path.to_str().unwrap()])
        };
        for good in ["user:password", "user:password\n", "user:password\r\n"] {
            assert!(with(good).is_ok(), "{good:?}");
        }
        for bad in ["", "\n", "user:password\n\n", "user:\nword\n"] {
            let e = format!("{:#}", with(bad).err().expect("refused"));
            assert!(e.starts_with("--basic-auth-file: "), "{e}");
            assert!(!e.contains("password"), "{e}");
        }
    }
}
