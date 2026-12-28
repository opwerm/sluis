//! A recovery key file that is locked with a passphrase: `prepare` opens it and `plan` and `apply` refuse it. The command
//! asks on the terminal alone; the tests of the command start it in a session of its own with `setsid`, with no terminal
//! or with a pseudo-terminal, so that it can never reach the terminal of whoever runs the tests.

use std::cell::Cell;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use aws_lc_rs::cipher::{AES_256, EncryptionContext, PaddedBlockEncryptingKey, UnboundCipherKey};
use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2;
use pkcs8::der::Encode as _;
use pkcs8::der::asn1::OctetStringRef;
use pkcs8::pkcs5::{EncryptionScheme, pbes1, pbes2};
use pkcs8::{EncryptedPrivateKeyInfoRef, LineEnding};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};
use sluis_kit::cli::{Refused, Usage};
use store::restore::input::Input;
use store::restore::prepare::{self, Request};
use store::restore::source::{Folder, KeyFile};
use zeroize::Zeroizing;

use super::{BOUNDARY, Key, Lost, RELEASE, sha384};

const PASSPHRASE: &str = "throw-away passphrase";
const PROMPT: &str = "Passphrase of the key file: ";
const SALT: [u8; 16] = [7; 16];
const IV: [u8; 16] = [9; 16];

fn pkcs8_of(key: &Key) -> Vec<u8> {
    let der: Pkcs8V1Der<'_> = key.0.as_der().unwrap();
    der.as_ref().to_vec()
}

/// `plain` encrypted with AES-256-CBC under `secret`.
fn encrypted(plain: &[u8], secret: [u8; 32]) -> Vec<u8> {
    let key = UnboundCipherKey::new(&AES_256, &secret).unwrap();
    let mut buffer = plain.to_vec();
    PaddedBlockEncryptingKey::cbc_pkcs7(key)
        .unwrap()
        .less_safe_encrypt(&mut buffer, EncryptionContext::Iv128(FixedLength::from(IV)))
        .unwrap();
    buffer
}

fn file(scheme: EncryptionScheme, data: &[u8]) -> Vec<u8> {
    EncryptedPrivateKeyInfoRef {
        encryption_algorithm: scheme,
        encrypted_data: OctetStringRef::new(data).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn pbes2_of(kdf: pbes2::Kdf, encryption: pbes2::EncryptionScheme) -> EncryptionScheme {
    EncryptionScheme::Pbes2(pbes2::Parameters { kdf, encryption })
}

fn pbkdf2_kdf(prf: pbes2::Pbkdf2Prf, rounds: u32) -> pbes2::Kdf {
    pbes2::Pbkdf2Params {
        salt: pbes2::Salt::new(SALT).unwrap(),
        iteration_count: rounds,
        key_length: None,
        prf,
    }
    .into()
}

/// scrypt, which is not accepted, at a cost that others commonly use.
fn scrypt_kdf() -> pbes2::Kdf {
    pbes2::ScryptParams {
        salt: pbes2::Salt::new(SALT).unwrap(),
        cost_parameter: 1 << 17,
        block_size: 8,
        parallelization: 1,
        key_length: None,
    }
    .into()
}

const CBC: pbes2::EncryptionScheme = pbes2::EncryptionScheme::Aes256Cbc { iv: IV };

/// The key locked with PBKDF2-HMAC-SHA-256 at the floor, in DER.
fn locked_pbkdf2(key: &Key) -> Vec<u8> {
    let mut secret = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        600_000.try_into().unwrap(),
        &SALT,
        PASSPHRASE.as_bytes(),
        &mut secret,
    );
    let data = encrypted(&pkcs8_of(key), secret);
    let kdf = pbkdf2_kdf(pbes2::Pbkdf2Prf::HmacWithSha256, 600_000);
    file(pbes2_of(kdf, CBC), &data)
}

fn pem(der: &[u8]) -> Vec<u8> {
    pkcs8::der::pem::encode_string("ENCRYPTED PRIVATE KEY", LineEnding::LF, der)
        .unwrap()
        .into_bytes()
}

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
    assert!(!said.contains(PASSPHRASE), "{said}");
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

/// verifies: REQ-BACKUP-088
#[tokio::test]
async fn a_locked_key_file_gives_the_document_of_the_unlocked_key() {
    let lost = Lost::new();
    let dir = tempfile::tempdir().unwrap();
    let plain = written(dir.path(), "plain.der", &pkcs8_of(&lost.w.recovery));
    let unlocked = KeyFile::unlock(&plain, never).unwrap();
    // One archive for every run: the digest of the archive is in the document.
    let archive = lost.archive();
    let run = |identity: &KeyFile, rewrap| {
        prepare::prepare(&Request {
            boundary: BOUNDARY,
            source: &Folder::new(PathBuf::from(lost.w.folder.path())),
            archive: None,
            identity,
            expect_sha384: &sha384(&archive),
            rewrap,
            log: None,
            release: RELEASE,
        })
        .unwrap()
        .input
    };
    let same = run(&unlocked, None).to_bytes().unwrap();
    assert_eq!(run(&unlocked, Some(lost.rewrap())).add.len(), 3);
    let wrapped = without_wraps(run(&unlocked, Some(lost.rewrap())));

    let by_pbkdf2 = locked_pbkdf2(&lost.w.recovery);
    for (name, bytes) in [
        ("pbkdf2.der", by_pbkdf2.clone()),
        ("pbkdf2.pem", pem(&by_pbkdf2)),
    ] {
        let path = written(dir.path(), name, &bytes);
        let asked = Cell::new(0);
        let identity = KeyFile::unlock(&path, || {
            asked.set(asked.get() + 1);
            answer(PASSPHRASE)
        })
        .unwrap();
        assert_eq!(asked.get(), 1, "{name}");
        assert_eq!(run(&identity, None).to_bytes().unwrap(), same, "{name}");
        let got = without_wraps(run(&identity, Some(lost.rewrap())));
        assert_eq!(got, wrapped, "{name}");
    }
}

/// verifies: REQ-BACKUP-088
#[test]
fn a_wrong_passphrase_is_refused_after_one_question() {
    let dir = tempfile::tempdir().unwrap();
    let path = written(dir.path(), "key.pem", &pem(&locked_pbkdf2(&Key::new())));
    let asked = Cell::new(0);
    let why = refusal(KeyFile::unlock(&path, || {
        asked.set(asked.get() + 1);
        answer("another")
    }));
    assert!(why.contains("wrong passphrase"), "{why}");
    assert!(!why.contains("another"), "{why}");
    assert_eq!(asked.get(), 1);
}

/// A file that does not open with a weaker or a costlier scheme than accepted is refused before the question.
#[test]
fn another_scheme_or_cost_is_refused_without_a_question() {
    use pbes2::EncryptionScheme as Cipher;
    use pbes2::Pbkdf2Prf::{HmacWithSha1, HmacWithSha256};

    let data = [0; 32];
    let of = |kdf, cipher| file(pbes2_of(kdf, cipher), &data);
    let pbes1 = EncryptionScheme::Pbes1(pbes1::Algorithm {
        encryption: pbes1::EncryptionScheme::PbeWithSha1AndDesCbc,
        parameters: pbes1::Parameters {
            salt: [1; 8],
            iteration_count: 60_000,
        },
    });
    let cases = [
        ("pbes1", file(pbes1, &data), "not accepted"),
        (
            "sha1",
            of(pbkdf2_kdf(HmacWithSha1, 600_000), CBC),
            "too weakly",
        ),
        (
            "few rounds",
            of(pbkdf2_kdf(HmacWithSha256, 599_999), CBC),
            "too weakly",
        ),
        ("scrypt", of(scrypt_kdf(), CBC), "not accepted"),
        (
            "many rounds",
            of(pbkdf2_kdf(HmacWithSha256, 10_000_001), CBC),
            "more than is spent",
        ),
        (
            "aes-128",
            of(
                pbkdf2_kdf(HmacWithSha256, 600_000),
                Cipher::Aes128Cbc { iv: IV },
            ),
            "not accepted",
        ),
        (
            "aes-gcm",
            of(
                pbkdf2_kdf(HmacWithSha256, 600_000),
                Cipher::Aes256Gcm { nonce: [9; 12] },
            ),
            "not accepted",
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    for (name, der, word) in cases {
        for bytes in [pem(&der), der] {
            let path = written(dir.path(), "key", &bytes);
            let why = refusal(KeyFile::unlock(&path, never));
            assert!(why.contains(word), "{name}: {why}");
        }
    }
}

#[test]
fn a_file_far_larger_than_a_key_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = written(dir.path(), "key", &vec![0; 64 * 1024 + 1]);
    let e = KeyFile::unlock(&path, never).map(|_| ()).unwrap_err();
    assert!(e.downcast_ref::<Usage>().is_some(), "{e:?}");
}

/// `plan` and `apply` read their key with this: they run on a node, where the recovery key is never used.
#[test]
fn a_locked_file_is_refused_where_no_passphrase_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let key = Key::new();
    let der = locked_pbkdf2(&key);
    for bytes in [pem(&der), der] {
        let why = refusal(KeyFile::read(&written(dir.path(), "key", &bytes)));
        assert!(why.contains("plan and apply run on a node"), "{why}");
    }
    assert!(KeyFile::read(&written(dir.path(), "plain", &pkcs8_of(&key))).is_ok());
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

/// The files and the flags of one `prepare` with a locked recovery key.
pub(super) struct Commanded {
    dir: tempfile::TempDir,
    pub(super) args: Vec<String>,
    pub(super) out: PathBuf,
}

impl Commanded {
    fn new(lost: &Lost) -> Self {
        let identity = pem(&locked_pbkdf2(&lost.w.recovery));
        Self::with(lost, &lost.archive(), &identity)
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
    let lost = Lost::new();
    let commanded = Commanded::new(&lost);
    // The right passphrase everywhere it is not read: the environment, standard input and a file beside the key.
    written(commanded.dir.path(), "passphrase", PASSPHRASE.as_bytes());
    let mut command = in_a_new_session(&commanded.args());
    for name in [
        "PASSPHRASE",
        "STORE_PASSPHRASE",
        "SLUIS_PASSPHRASE",
        "OPENSSL_PASSPHRASE",
    ] {
        command.env(name, PASSPHRASE);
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
        .write_all(format!("{PASSPHRASE}\n").as_bytes());
    let out = child.wait_with_output().unwrap();
    let said = said(&out);
    assert_eq!(out.status.code(), Some(3), "{said}");
    let no_terminal =
        "--identity: the key file is locked, and there is no terminal to ask its passphrase on";
    assert!(said.contains(no_terminal), "{said}");
    assert!(!said.contains(PASSPHRASE), "{said}");
    assert!(!commanded.out.exists());

    // There is no argument for it.
    for flag in ["--passphrase", "--identity-passphrase"] {
        let args = [&commanded.args()[..], &[flag, PASSPHRASE]].concat();
        let out = in_a_new_session(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}");
        assert!(!commanded.out.exists());
    }
}

/// `plan` and `apply` as commands, with a bootstrap file that loads: they refuse the file before they dial anything.
#[test]
fn plan_and_apply_refuse_a_locked_key_file() {
    assert_refused_on_a_node(&pem(&locked_pbkdf2(&Key::new())));
}

pub(super) fn assert_refused_on_a_node(identity: &[u8]) {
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
        assert!(said.contains("plan and apply run on a node"), "{said}");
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
        .env("STORE_PASSPHRASE", PASSPHRASE)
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

/// verifies: REQ-BACKUP-088, REQ-BACKUP-089
#[tokio::test]
async fn the_passphrase_is_typed_on_the_terminal_without_echo() {
    let lost = Lost::new();
    let commanded = Commanded::new(&lost);

    // A wrong one, with the right one in the environment.
    let (code, screen, said) = on_a_terminal(&commanded.args(), b"not it\r");
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("wrong passphrase"), "{said}");
    assert!(!screen.contains("not it"), "{screen}");
    assert_eq!(screen.matches(PROMPT).count(), 1, "{screen}");
    assert!(!commanded.out.exists());

    // Ctrl-C.
    let (code, screen, said) = on_a_terminal(&commanded.args(), b"half\x03");
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("no passphrase was given"), "{said}");
    assert!(!screen.contains("half"), "{screen}");
    assert!(!commanded.out.exists());

    // The right one, typed with a mistake that is taken back and a line that is cleared.
    let typed = format!("junk\x15{PASSPHRASE}é\x7f\r");
    let (code, screen, said) = on_a_terminal(&commanded.args(), typed.as_bytes());
    assert_eq!(code, Some(0), "{said}");
    assert!(!screen.contains(PASSPHRASE), "{screen}");
    assert!(!said.contains(PASSPHRASE), "{said}");
    let document = std::fs::read(&commanded.out).unwrap();
    assert!(said.contains(&sha384(&document)), "{said}");
}
