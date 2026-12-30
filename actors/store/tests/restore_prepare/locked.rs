//! How `prepare` asks for the passphrase of a locked recovery file, and what `--identity` is not. The command asks on the
//! terminal alone; the tests of the command start it in a session of its own with `setsid`, with no terminal or with a
//! pseudo-terminal, so that it can never reach the terminal of whoever runs the tests.
//!
//! The locked file is ritueel's, as in the tests of [`super::recovery`], and each opening takes 256 MiB. A file of one
//! private key, locked or not, is of an older release and is refused by name.

use std::cell::Cell;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey};
use aws_lc_rs::encoding::{AsDer as _, EcPrivateKeyRfc5915Der, Pkcs8V1Der};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};
use sluis_kit::cli::{Refused, Usage};
use store::restore::input::Input;
use store::restore::source::KeyFile;
use zeroize::Zeroizing;

use super::pairs::Case;
use super::recovery::{locked, pair, passphrase};
use super::{BOUNDARY, Lost, plan_file, sha384};

const PROMPT: &str = "Passphrase of the key file: ";

pub(super) fn written(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

pub(super) fn answer(passphrase: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(passphrase.as_bytes().to_vec()))
}

pub(super) fn never() -> anyhow::Result<Zeroizing<Vec<u8>>> {
    panic!("the passphrase was asked for")
}

pub(super) fn refusal(r: anyhow::Result<KeyFile>) -> String {
    let e = r.map(|_| ()).unwrap_err();
    assert!(e.downcast_ref::<Refused>().is_some(), "{e:?}");
    let said = format!("{e:#} {e:?}");
    assert!(!said.contains(&passphrase()), "{said}");
    e.to_string()
}

/// The document without what is made at random for each wrap.
pub(super) fn without_wraps(mut input: Input) -> Vec<u8> {
    input.archive_stanza = None;
    for a in &mut input.add {
        a.value.clear();
    }
    input.to_bytes().unwrap()
}

/// verifies: REQ-BACKUP-096
#[test]
fn a_wrong_passphrase_is_refused_after_one_question() {
    let dir = tempfile::tempdir().unwrap();
    let path = written(dir.path(), "key", &locked());
    let asked = Cell::new(0);
    let why = refusal(KeyFile::unlock(&path, || {
        asked.set(asked.get() + 1);
        answer("another passphrase")
    }));
    assert!(why.contains("wrong passphrase"), "{why}");
    assert!(!why.contains("another"), "{why}");
    assert_eq!(asked.get(), 1);
}

#[test]
fn a_file_far_larger_than_a_key_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = written(dir.path(), "key", &vec![0; 64 * 1024 + 1]);
    let e = KeyFile::unlock(&path, never).map(|_| ()).unwrap_err();
    assert!(e.downcast_ref::<Usage>().is_some(), "{e:?}");
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let text = STANDARD.encode(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
    .into_bytes()
}

/// The files that an older release took as `--identity`: a P-384 key alone, each in DER and in PEM. No key is read and no
/// passphrase is asked for: what a locked one holds is not known, and it would not be taken.
#[test]
fn a_file_of_one_private_key_is_refused_by_name_without_a_question() {
    let private = PrivateKey::generate(&ECDH_P384).unwrap();
    let pkcs8: Pkcs8V1Der<'_> = private.as_der().unwrap();
    let sec1: EcPrivateKeyRfc5915Der<'_> = private.as_der().unwrap();
    // The beginning of a locked key in PKCS#8 (RFC 5958): two sequences and the identifier of PBES2.
    let locked = [
        0x30, 0x0f, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d,
        0x04, 0x00,
    ];
    let dir = tempfile::tempdir().unwrap();
    let why = "--identity: the file holds one private key, and this release does not take a P-384 key alone: give the \
               file of a pair of an ML-KEM-1024 and a P-384 key";
    for (label, der) in [
        ("PRIVATE KEY", pkcs8.as_ref()),
        ("EC PRIVATE KEY", sec1.as_ref()),
        ("ENCRYPTED PRIVATE KEY", &locked),
    ] {
        for file in [der.to_vec(), pem(label, der)] {
            let path = written(dir.path(), "key", &file);
            assert_eq!(refusal(KeyFile::unlock(&path, never)), why, "{label}");
            assert_eq!(refusal(KeyFile::read(&path)), why, "{label}");
        }
    }
    assert_refused_on_a_node(&pem("PRIVATE KEY", pkcs8.as_ref()), why);

    // Another file is no pair, and is not said to be a key.
    for file in [
        &b""[..],
        b"not a key",
        b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
    ] {
        let path = written(dir.path(), "key", file);
        let e = KeyFile::unlock(&path, never).map(|_| ()).unwrap_err();
        assert!(e.downcast_ref::<Usage>().is_some(), "{e:?}");
        assert_eq!(e.to_string(), "--identity: not the file of a pair");
    }
}

/// `store`, started by `setsid` as the leader of a new session.
pub(super) fn in_a_new_session(args: &[&str]) -> Command {
    let mut c = Command::new("setsid");
    c.arg("--wait");
    if args.first() == Some(&"--ctty") {
        c.arg("--ctty");
    }
    c.arg(env!("CARGO_BIN_EXE_store"))
        .args(args.iter().filter(|a| **a != "--ctty"));
    c
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The files and the flags of one `prepare` with a recovery key.
pub(super) struct Commanded {
    dir: tempfile::TempDir,
    pub(super) args: Vec<String>,
    pub(super) out: PathBuf,
}

impl Commanded {
    /// With the locked file as `--identity`, over an archive that its pair opens. The case holds the folder of the archive.
    fn new() -> (Case, Self) {
        let c = Case::recovered_by(pair());
        let archive = c.archive_for(&c.recovery().recipient);
        let commanded = Self::with(&c.lost, &archive, &locked());
        (c, commanded)
    }

    /// With this file as `--identity`, over an archive that is in the folder already.
    pub(super) fn with(lost: &Lost, archive: &[u8], identity: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        // The name says nothing about what the file holds.
        let identity = written(dir.path(), "recovery", identity);
        let out = dir.path().join("prepared.json");
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let args = [
            "restore",
            "prepare",
            "--boundary",
            BOUNDARY,
            "--from",
            &text(lost.w.folder.path()),
            "--identity",
            &text(&identity),
            "--key-plan",
            &text(&plan_file(dir.path(), &[&lost.w.node])),
            "--expect-sha384",
            &sha384(archive),
            "--without-log",
            "--out",
            &text(&out),
        ]
        .map(str::to_owned)
        .to_vec();
        Self { dir, args, out }
    }

    pub(super) fn args(&self) -> Vec<&str> {
        self.args.iter().map(String::as_str).collect()
    }
}

/// verifies: REQ-BACKUP-089
#[tokio::test]
async fn without_a_terminal_no_passphrase_is_taken_from_anywhere() {
    let (_case, commanded) = Commanded::new();
    let passphrase = passphrase();
    // The right passphrase everywhere it is not read: the environment, standard input and a file beside the key.
    written(commanded.dir.path(), "passphrase", passphrase.as_bytes());
    let mut command = in_a_new_session(&commanded.args());
    for name in [
        "PASSPHRASE",
        "STORE_PASSPHRASE",
        "SLUIS_PASSPHRASE",
        "OPENSSL_PASSPHRASE",
    ] {
        command.env(name, &passphrase);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The command may end before it is written: that nobody reads it is the point.
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{passphrase}\n").as_bytes());
    let out = child.wait_with_output().unwrap();
    let said = said(&out);
    assert_eq!(out.status.code(), Some(3), "{said}");
    let no_terminal =
        "--identity: the key file is locked, and there is no terminal to ask its passphrase on";
    assert!(said.contains(no_terminal), "{said}");
    assert!(!said.contains(&passphrase), "{said}");
    assert!(!commanded.out.exists());

    // There is no argument for it.
    for flag in ["--passphrase", "--identity-passphrase"] {
        let args = [&commanded.args()[..], &[flag, &passphrase]].concat();
        let out = in_a_new_session(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}");
        assert!(!commanded.out.exists());
    }
}

/// `plan` and `apply` as commands, with a bootstrap file that loads: they refuse the file with these words before they dial
/// anything.
pub(super) fn assert_refused_on_a_node(identity: &[u8], why: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let bootstrap = written(
        dir.path(),
        "bootstrap.yaml",
        include_bytes!("../../../../tests/installations/local/bootstrap.yaml"),
    );
    std::fs::set_permissions(&bootstrap, std::fs::Permissions::from_mode(0o640)).unwrap();
    let identity = written(dir.path(), "key", identity);
    let digest = "0".repeat(96);
    let plan_digest = ["--plan-digest", digest.as_str()];
    for (command, more) in [("plan", &[][..]), ("apply", &plan_digest[..])] {
        let args = [
            "restore",
            command,
            "--bootstrap",
            bootstrap.to_str().unwrap(),
            "--from",
            dir.path().to_str().unwrap(),
            "--identity",
            identity.to_str().unwrap(),
            "--expect-sha384",
            &digest,
            "--without-log",
        ];
        let args = [&args[..], more].concat();
        let out = in_a_new_session(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = said(&out);
        assert_eq!(out.status.code(), Some(3), "{command}: {said}");
        assert!(said.contains(why), "{said}");
    }
}

/// Runs the command on a pseudo-terminal of its own, types `keys` when it asks, and gives how it ended with everything
/// the terminal showed and everything the command printed. The terminal is checked to echo again afterwards.
pub(super) fn on_a_terminal(args: &[&str], keys: &[u8]) -> (Option<i32>, String, String) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = File::options()
        .read(true)
        .write(true)
        .open(std::ffi::OsStr::from_bytes(name.as_bytes()))
        .unwrap();
    let echoes = || {
        let modes = tcgetattr(&terminal).unwrap().local_modes;
        modes.contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG)
    };
    assert!(echoes());

    let mut master = File::from(master);
    let mut reader = master.try_clone().unwrap();
    let (send, shown) = mpsc::channel();
    // Ends when the last handle of the terminal is closed, at the end of this function.
    std::thread::spawn(move || {
        let mut buffer = [0; 256];
        while let Ok(n @ 1..) = reader.read(&mut buffer) {
            if send.send(buffer[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let args = [&["--ctty"][..], args].concat();
    let mut child = in_a_new_session(&args)
        .env("STORE_PASSPHRASE", passphrase())
        .stdin(Stdio::from(terminal.try_clone().unwrap()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut screen = Vec::new();
    let until = Instant::now() + Duration::from_secs(60);
    while !String::from_utf8_lossy(&screen).contains(PROMPT) {
        let left = until.saturating_duration_since(Instant::now());
        match shown.recv_timeout(left) {
            Ok(more) => screen.extend(more),
            Err(e) => {
                let _ = child.kill();
                panic!("no question: {e}");
            }
        }
    }
    assert!(!echoes(), "the question is asked with the echo on");
    master.write_all(keys).unwrap();
    let out = child.wait_with_output().unwrap();
    while let Ok(more) = shown.recv_timeout(Duration::from_millis(200)) {
        screen.extend(more);
    }
    assert!(echoes(), "the terminal is not put back");
    (
        out.status.code(),
        String::from_utf8_lossy(&screen).into_owned(),
        said(&out),
    )
}

/// verifies: REQ-BACKUP-089, REQ-BACKUP-096
#[tokio::test]
async fn the_passphrase_is_typed_on_the_terminal_without_echo() {
    let (_case, commanded) = Commanded::new();
    let passphrase = passphrase();

    // A wrong one, with the right one in the environment.
    let (code, screen, said) = on_a_terminal(&commanded.args(), b"not the passphrase\r");
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("wrong passphrase"), "{said}");
    assert!(!screen.contains("not the"), "{screen}");
    assert_eq!(screen.matches(PROMPT).count(), 1, "{screen}");
    assert!(!commanded.out.exists());

    // Ctrl-C.
    let (code, screen, said) = on_a_terminal(&commanded.args(), b"half\x03");
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("no passphrase was given"), "{said}");
    assert!(!screen.contains("half"), "{screen}");
    assert!(!commanded.out.exists());

    // The right one, typed with a mistake that is taken back and a line that is cleared.
    let typed = format!("junk\x15{passphrase}é\x7f\r");
    let (code, screen, said) = on_a_terminal(&commanded.args(), typed.as_bytes());
    assert_eq!(code, Some(0), "{said}");
    assert!(!screen.contains(&passphrase), "{screen}");
    assert!(!said.contains(&passphrase), "{said}");
    let document = std::fs::read(&commanded.out).unwrap();
    assert!(said.contains(&sha384(&document)), "{said}");
}
