#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The `store` executable: `check` on the example bootstrap file of the local installation, and
//! the exit codes of cli.md.

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair};

const LOCAL: &str = include_str!("../../../tests/installations/local/bootstrap.yaml");

fn store(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_store"))
        .args(args)
        .output()
        .unwrap()
}

fn write_bootstrap(dir: &Path, text: &str, mode: u32) -> String {
    let path = dir.join("dev.yaml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path.to_str().unwrap().to_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn check_exits_3_and_names_each_unreachable_socket() {
    let dir = tempfile::tempdir().unwrap();
    // The example's sockets (/run/sluis/store/dev/...) do not exist where the tests run.
    let file = write_bootstrap(dir.path(), LOCAL, 0o640);
    let key = dir.path().join("no-key.sock");
    let transport = dir.path().join("no-emit.sock");
    let o = store(&[
        "check",
        "--bootstrap",
        &file,
        "--key-socket",
        key.to_str().unwrap(),
        "--transport-socket",
        transport.to_str().unwrap(),
    ]);
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(3), "{err}");
    for socket in [
        "config-source.sock",
        "secret-source.sock",
        "durable.sock",
        "temp.sock",
        "no-emit.sock",
    ] {
        assert!(err.contains(socket), "{socket} is not named: {err}");
    }
    // key@ starts after store@ (its Init reads store@), so it is a warning here, not a failure.
    assert!(err.contains("WARN") && err.contains("no-key.sock"), "{err}");
    assert!(o.stdout.is_empty());
}

#[test]
fn check_passes_with_a_warning_when_only_key_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = LOCAL.to_owned();
    let mut _listeners = Vec::new();
    for name in ["config-source", "secret-source", "durable", "temp"] {
        let sock = dir.path().join(format!("{name}.sock"));
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
        _listeners.push(UnixListener::bind(&sock).unwrap());
    }
    let transport = dir.path().join("emit.sock");
    _listeners.push(UnixListener::bind(&transport).unwrap());
    let file = write_bootstrap(dir.path(), &text, 0o600);
    let o = store(&[
        "check",
        "--bootstrap",
        &file,
        "--key-socket",
        dir.path().join("no-key.sock").to_str().unwrap(),
        "--transport-socket",
        transport.to_str().unwrap(),
    ]);
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(err.contains("WARN"), "{err}");
    assert!(err.contains("no-key.sock"), "{err}");
}

#[test]
fn check_passes_when_every_socket_answers_so_it_does_not_fail_on_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = LOCAL.to_owned();
    let mut _listeners = Vec::new();
    for name in ["config-source", "secret-source", "durable", "temp"] {
        let sock = dir.path().join(format!("{name}.sock"));
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
        _listeners.push(UnixListener::bind(&sock).unwrap());
    }
    let key = dir.path().join("key.sock");
    _listeners.push(UnixListener::bind(&key).unwrap());
    let transport = dir.path().join("emit.sock");
    _listeners.push(UnixListener::bind(&transport).unwrap());
    let file = write_bootstrap(dir.path(), &text, 0o600);
    let o = store(&[
        "check",
        "--bootstrap",
        &file,
        "--key-socket",
        key.to_str().unwrap(),
        "--transport-socket",
        transport.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
}

#[test]
fn check_refuses_a_file_another_uid_can_write_and_a_file_that_is_not_the_schema() {
    let dir = tempfile::tempdir().unwrap();
    let file = write_bootstrap(dir.path(), LOCAL, 0o664);
    let o = store(&["check", "--bootstrap", &file]);
    assert_eq!(o.status.code(), Some(3));
    assert!(
        stderr(&o).contains("mode allows a write by group or others"),
        "{}",
        stderr(&o)
    );

    let bad = LOCAL.replace("boundary: dev", "boundary: dev\nsurprise: 1");
    let file = write_bootstrap(dir.path(), &bad, 0o600);
    let o = store(&["check", "--bootstrap", &file]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("unknown key"), "{}", stderr(&o));
    assert!(
        !stderr(&o).contains("surprise"),
        "an error never shows the value"
    );
}

/// The exit codes of `store restore plan`: 2 for input it cannot act on, 1 for a driver that does not answer. Neither
/// or both of `--prepared` and `--without-log` is such input.
///
/// verifies: REQ-BACKUP-082
#[test]
fn restore_plan_tells_a_usage_error_from_a_driver_that_does_not_answer() {
    let dir = tempfile::tempdir().unwrap();
    let file = write_bootstrap(dir.path(), LOCAL, 0o600);
    let key = dir.path().join("identity.der");
    // A P-384 key of this run, in the form the flag takes.
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    std::fs::write(&key, pkcs8.as_ref()).unwrap();
    let not_a_key = dir.path().join("not-a-key.der");
    std::fs::write(&not_a_key, b"not a key").unwrap();
    let plan = |identity: &Path, expect: &str| {
        store(&[
            "restore",
            "plan",
            "--bootstrap",
            &file,
            "--from",
            dir.path().to_str().unwrap(),
            "--identity",
            identity.to_str().unwrap(),
            "--expect-sha384",
            expect,
            "--without-log",
        ])
    };
    let expect = "0".repeat(96);

    assert_eq!(store(&["restore"]).status.code(), Some(2));
    assert_eq!(store(&["restore", "apply"]).status.code(), Some(2));
    // `apply` takes the flags of `plan` and the plan digest, which it needs.
    let apply = |extra: &[&str]| {
        let mut args = vec![
            "restore",
            "apply",
            "--bootstrap",
            &file,
            "--from",
            dir.path().to_str().unwrap(),
            "--identity",
            key.to_str().unwrap(),
            "--expect-sha384",
            &expect,
        ];
        args.push("--without-log");
        args.extend_from_slice(extra);
        store(&args)
    };
    // Whether the audit log was read is the operator's choice: one of the two, and not both.
    let chosen = |extra: &[&str]| {
        let mut args = vec![
            "restore",
            "plan",
            "--bootstrap",
            &file,
            "--from",
            dir.path().to_str().unwrap(),
            "--identity",
            key.to_str().unwrap(),
            "--expect-sha384",
            &expect,
        ];
        args.extend_from_slice(extra);
        store(&args)
    };
    let both = [
        "--without-log",
        "--prepared",
        "x",
        "--expect-prepared-sha384",
        &expect,
    ];
    for flags in [&[][..], &both[..], &both[1..3]] {
        let o = chosen(flags);
        assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    }
    let o = apply(&[]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    let o = apply(&["--plan-digest", "ABC"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("--plan-digest"), "{}", stderr(&o));
    let o = apply(&["--plan-digest", &expect]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let o = plan(&key, "ABC");
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    for identity in [&dir.path().join("no-such.der"), &not_a_key] {
        let o = plan(identity, &expect);
        assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
        assert!(stderr(&o).contains("--identity"), "{}", stderr(&o));
    }
    // The example's driver sockets do not exist where the tests run.
    assert_eq!(
        store(&["restore", "plan", "--output", "json"])
            .status
            .code(),
        Some(2)
    );
    let o = plan(&key, &expect);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(o.stdout.is_empty());
}

#[test]
fn check_without_a_file_and_version_and_unknown_commands() {
    let o = store(&["check"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("--bootstrap"));
    let o = store(&["version"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("store "));
    assert_eq!(store(&["frobnicate"]).status.code(), Some(2));
    // The old driver command is gone from every host: an unknown command, a usage error.
    assert_eq!(store(&["conformance"]).status.code(), Some(2));
}

#[test]
fn serve_refuses_to_start_when_a_driver_does_not_come_up() {
    let dir = tempfile::tempdir().unwrap();
    let text = LOCAL.replace("start_timeout: 30s", "start_timeout: 1s");
    let file = write_bootstrap(dir.path(), &text, 0o600);
    let sock = dir.path().join("store.sock");
    let o = store(&[
        "serve",
        "--bootstrap",
        &file,
        "--socket",
        sock.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("not started within 1s"),
        "{}",
        stderr(&o)
    );
    assert!(!sock.exists(), "nothing was served");
}

/// Drivers that take a connection and answer nothing: whether a restore is half done cannot be told, so nothing is served.
///
/// verifies: REQ-DATA-051
#[test]
fn serve_refuses_to_start_when_maintenance_mode_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = LOCAL.replace("start_timeout: 30s", "start_timeout: 1s");
    let mut _listeners = Vec::new();
    for name in ["config-source", "secret-source", "durable", "temp"] {
        let sock = dir.path().join(format!("{name}.sock"));
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
        _listeners.push(UnixListener::bind(&sock).unwrap());
    }
    let transport = dir.path().join("emit.sock");
    _listeners.push(UnixListener::bind(&transport).unwrap());
    let file = write_bootstrap(dir.path(), &text, 0o600);
    let sock = dir.path().join("store.sock");
    let o = store(&[
        "serve",
        "--bootstrap",
        &file,
        "--socket",
        sock.to_str().unwrap(),
        "--transport-socket",
        transport.to_str().unwrap(),
    ]);
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(3), "{err}");
    assert!(err.contains("maintenance mode cannot be read"), "{err}");
    assert!(!sock.exists(), "nothing was served");
}

/// A temp store holds rotation state, leases and replay guards: `serve` refuses a temp binding whose driver declares `lossy`
/// durability before it starts the block (ADR 0005, "Drivers"; ADR 0066), names the binding and the store, and serves
/// nothing. The block refuses a lossy durable binding itself; the temp class is store@'s own check (`run.rs`,
/// `temp_is_strict`), reached here through the executable because it is not public.
#[test]
fn serve_refuses_a_temp_store_that_declares_lossy_durability() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = LOCAL.replace("start_timeout: 30s", "start_timeout: 5s");
    let mut _listeners = Vec::new();
    for name in ["config-source", "secret-source"] {
        let sock = dir.path().join(format!("{name}.sock"));
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
        _listeners.push(UnixListener::bind(&sock).unwrap());
    }
    // The durable and temp ports are atoom's memory store, which declares lossy durability. The durable one must answer:
    // store@ reads `MaintenanceMode` from it before it looks at the temp one.
    let rt = tokio::runtime::Runtime::new().unwrap();
    for name in ["durable", "temp"] {
        let sock = dir.path().join(format!("{name}.sock"));
        text = text.replace(
            &format!("/run/sluis/store/dev/{name}.sock"),
            sock.to_str().unwrap(),
        );
        let served = sock.clone();
        rt.spawn(async move {
            atoom_store_memory::MemoryEngine::new()
                .serve(&served, std::future::pending())
                .await
        });
        for _ in 0..300 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    let transport = dir.path().join("emit.sock");
    _listeners.push(UnixListener::bind(&transport).unwrap());
    let file = write_bootstrap(dir.path(), &text, 0o600);
    let sock = dir.path().join("store.sock");
    let o = store(&[
        "serve",
        "--bootstrap",
        &file,
        "--socket",
        sock.to_str().unwrap(),
        "--key-socket",
        dir.path().join("no-key.sock").to_str().unwrap(),
        "--transport-socket",
        transport.to_str().unwrap(),
    ]);
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(3), "{err}");
    assert!(
        err.contains("temp: the store \"memory\" declares lossy durability"),
        "{err}"
    );
    assert!(!sock.exists(), "nothing was served");
}
