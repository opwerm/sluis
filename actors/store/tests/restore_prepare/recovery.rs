//! ritueel's locked file of a recovery pair (ADR 0102): `prepare` opens it and uses the pair as that of an unlocked pair file,
//! and `plan` and `apply` refuse it. The form of the file and each of its refusals are tested in the crate `sluis-recovery`.
//!
//! The files have the work factor 18, so each opening here takes 256 MiB.

use std::cell::Cell;

use aws_lc_rs::agreement::ECDH_P384;
use serde_json::Value;

use super::locked::{
    Commanded, answer, assert_refused_on_a_node, in_a_new_session, never, on_a_terminal, refusal,
    without_wraps, written,
};
use super::pairs::{Case, Pair};
use super::*;

const LOCKED: &str =
    include_str!("../../../../tests/testdata/key/recovery-pair/pair-leading-zero.age.b64");
const CONTENT: &str =
    include_str!("../../../../tests/testdata/key/recovery-pair/content-leading-zero.json");
const MANIFEST: &str = include_str!("../../../../tests/testdata/key/recovery-pair/manifest.json");

fn locked() -> Vec<u8> {
    STANDARD.decode(LOCKED.trim()).unwrap()
}

/// The test passphrase of ritueel's vectors.
fn passphrase() -> String {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    manifest["passphrase"].as_str().unwrap().to_owned()
}

/// The pair of the file, made of the private halves of its content.
fn pair() -> Pair {
    let content: Value = serde_json::from_str(CONTENT).unwrap();
    let member = |name: &str| STANDARD.decode(content[name].as_str().unwrap()).unwrap();
    let half = PrivateKey::from_private_key(&ECDH_P384, &member("p384_private")).unwrap();
    Pair::of(member("mlkem1024_seed").try_into().unwrap(), &Key(half))
}

/// verifies: REQ-BACKUP-096
#[tokio::test]
async fn the_locked_file_of_a_pair_gives_the_document_of_the_unlocked_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = written(dir.path(), "unlocked", CONTENT.as_bytes());
    let unlocked = KeyFile::unlock(&path, never).unwrap();
    // The name says nothing about what the file holds.
    let path = written(dir.path(), "recovery.pem", &locked());
    let asked = Cell::new(0);
    let identity = KeyFile::unlock(&path, || {
        asked.set(asked.get() + 1);
        answer(&passphrase())
    })
    .unwrap();
    assert_eq!(asked.get(), 1);

    let c = Case::recovered_by(pair());
    assert_eq!(identity.pair_label(), Some(c.recovery.label().as_str()));
    let archive = c.archive_for(&c.recovery.recipient);
    let run = |identity| c.make(identity, &archive, Some(c.rewrap())).unwrap();
    let document = run(&identity);
    assert_eq!(document.add.len(), KEYS.len());
    assert_eq!(without_wraps(document), without_wraps(run(&unlocked)));
}

/// What the crate refuses is a refusal of the command, with the flag, and what the question answers stays as it is.
#[test]
fn a_recovery_file_that_is_not_accepted_is_a_refusal_of_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let file = locked();
    let after = file.windows(4).position(|w| w == b" 18\n").unwrap();
    let mut weaker = file.clone();
    weaker[after + 2] = b'7';
    let armoured = [b"-----BEGIN AGE ENCRYPTED FILE-----\n", LOCKED.as_bytes()].concat();
    let version = [b"age-encryption.org/v2", &file[21..]].concat();
    for (name, file, word) in [
        ("weaker", &weaker, "locked too weakly"),
        ("armoured", &armoured, "is armoured"),
        ("version", &version, "is not of version 1 of the age format"),
    ] {
        let why = refusal(KeyFile::unlock(&written(dir.path(), "key", file), never));
        assert!(why.starts_with("--identity: the recovery file "), "{why}");
        assert!(why.contains(word), "{name}: {why}");
    }

    let path = written(dir.path(), "key", &file);
    let why = refusal(KeyFile::unlock(&path, || answer("too short")));
    assert!(why.contains("15 characters to 1024 octets"), "{why}");
    let no_terminal = || Err(Refused("there is no terminal".into()).into());
    let why = refusal(KeyFile::unlock(&path, no_terminal));
    assert_eq!(why, "there is no terminal");
}

/// `plan` and `apply` read their key with [`KeyFile::read`], which has nobody to ask for a passphrase.
///
/// verifies: REQ-BACKUP-099
#[test]
fn plan_and_apply_refuse_the_locked_file_of_a_pair() {
    let dir = tempfile::tempdir().unwrap();
    let armoured = [b"-----BEGIN AGE ENCRYPTED FILE-----\n", LOCKED.as_bytes()].concat();
    let version = [b"age-encryption.org/v2", &locked()[21..]].concat();
    for file in [&locked(), &armoured, &version] {
        let why = refusal(KeyFile::read(&written(dir.path(), "key", file)));
        assert!(why.contains("plan and apply run on a node"), "{why}");
    }
    assert_refused_on_a_node(&locked());
}

/// The label is not on standard output, which holds one JSON object; and without a terminal nothing opens the locked file.
///
/// verifies: REQ-BACKUP-089
#[tokio::test]
async fn the_label_of_the_pair_is_on_standard_error() {
    let c = Case::recovered_by(pair());
    let archive = c.archive_for(&c.recovery.recipient);
    let run = |identity: &[u8]| {
        let commanded = Commanded::with(&c.lost, &archive, identity);
        in_a_new_session(&[&commanded.args()[..], &["--output", "json"]].concat())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let out = run(CONTENT.as_bytes());
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains(c.recovery.label().as_str()), "{said}");
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(answer["prepared_sha384"].is_string(), "{answer}");

    let out = run(&locked());
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(said.contains("there is no terminal"), "{said}");
}

/// The command on a pseudo-terminal: the label of the pair is shown, also before an archive that is refused.
///
/// verifies: REQ-BACKUP-089, REQ-BACKUP-096
#[tokio::test]
async fn the_passphrase_of_a_recovery_file_is_typed_on_the_terminal() {
    let c = Case::recovered_by(pair());
    let archive = c.archive_for(&c.recovery.recipient);
    let shown = format!(
        "--identity is the pair with the label {}",
        c.recovery.label()
    );
    let typed = format!("{}\r", passphrase());

    let commanded = Commanded::with(&c.lost, &archive, &locked());
    let (code, screen, said) =
        on_a_terminal(&commanded.args(), b"another passphrase than that one\r");
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("wrong passphrase"), "{said}");
    assert!(!said.contains(&shown), "{said}");
    assert!(!screen.contains("another passphrase"), "{screen}");
    assert!(!commanded.out.exists());

    let (code, screen, said) = on_a_terminal(&commanded.args(), typed.as_bytes());
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains(&shown), "{said}");
    assert!(!screen.contains(&passphrase()), "{screen}");
    assert!(!said.contains(&passphrase()), "{said}");
    let document = std::fs::read(&commanded.out).unwrap();
    assert!(said.contains(&sha384(&document)), "{said}");

    // An archive that is closed to another pair.
    let archive = c.archive_for(&Pair::over(&Key::new()).recipient);
    let commanded = Commanded::with(&c.lost, &archive, &locked());
    let (code, _, said) = on_a_terminal(&commanded.args(), typed.as_bytes());
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains(&shown), "{said}");
    assert!(
        said.contains("no key that was given is a recipient"),
        "{said}"
    );
}
