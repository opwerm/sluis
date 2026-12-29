//! The tests of `store restore prepare`, over the world of the plan's tests: an archive whose data keys have wraps for
//! the recovery key and for the node that is lost, and a new node.

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use buffa::Message as _;
use sluis_backup::datakey::{DataKey, WrapContext};
use sluis_backup::pair::{PAIR_METHOD, open_data_key_with_pair, wrap_data_key_for_pair};
use sluis_backup::sluis::LABELS;
use sluis_backup::{ArchiveKey, Error, Identity as _, Index, Item, Stanza, verify};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;
use sluis_store::revocation::thumbprint_label;
use store::restore::input::Input;
use store::restore::prepare::{self, Made, Request, Rewrap};
use store::restore::rollforward::Logs;
use store::restore::source::{Folder, KeyFile};
use zeroize::Zeroizing;

use super::{BOUNDARY, Content, Key, RELEASE, World, sha384, thumbprint};

mod locked;
mod log;
mod pairs;
mod recovery;

/// The data key that sluis keeps for a program. No configuration names the program, in the archive or in the target.
pub(super) const PROGRAM_KEY: [u8; 32] = [0xa4; 32];

/// The data keys of the archives here: the tenant in the address, the name in the id, the tenant of the wrap's context,
/// the purpose and the key.
const KEYS: [(&str, &str, &str, &str, [u8; 32]); 4] = [
    ("acme", "data", "acme", "data", [0xa1; 32]),
    ("-", "mac", "-", "mac", [0xa2; 32]),
    ("-", "secret/dev", "dev", "secret", [0xa3; 32]),
    (
        "-",
        "program/photos.root",
        "photos.root",
        "program",
        PROGRAM_KEY,
    ),
];

fn context<'a>(tenant: &'a str, purpose: &'a str, recipient: &'a str) -> WrapContext<'a> {
    WrapContext {
        boundary: BOUNDARY,
        tenant,
        purpose,
        generation: 1,
        recipient,
    }
}

/// The wrap of one data key for `holder`, as key@ writes it.
pub(super) fn wrap_item(of: usize, holder: &Key) -> Item {
    let (tenant, name, scope, purpose, key) = KEYS[of];
    wrap_of(tenant, name, scope, purpose, key, holder)
}

pub(super) fn wrap_of(
    tenant: &str,
    name: &str,
    scope: &str,
    purpose: &str,
    key: [u8; 32],
    holder: &Key,
) -> Item {
    let to = holder.label();
    let made = wrap_data_key_for_pair(
        &holder.recipient,
        &DataKey::from_bytes(Zeroizing::new(key)),
        &context(scope, purpose, &to),
    )
    .unwrap();
    item_of(tenant, name, &to, PAIR_METHOD, made.enc, made.wrapped)
}

/// The label under which the wrap of a P-384 key alone stands. It looks as the label of a pair does.
fn older_label() -> String {
    thumbprint_label(&thumbprint()).unwrap()
}

/// The wrap of one data key for a P-384 key alone, as an older release wrote it: no form, a point and a key of 40 octets.
fn older_wrap(of: usize, to: &str) -> Item {
    let (tenant, name, ..) = KEYS[of];
    item_of(tenant, name, to, "", vec![4; 97], vec![7; 40])
}

/// The item of a wrap with these fields, right or wrong.
fn item_of(tenant: &str, name: &str, to: &str, form: &str, enc: Vec<u8>, wrapped: Vec<u8>) -> Item {
    let purpose = name.split('/').next().unwrap();
    let value = DataKeyWrap {
        purpose: purpose.to_owned(),
        generation: 1,
        recipient: to.to_owned(),
        ephemeral_public: enc,
        wrapped_key: wrapped,
        form: form.to_owned(),
        ..DataKeyWrap::default()
    };
    let index = |name: &str, value: &str| Index {
        name: name.to_owned(),
        value: value.as_bytes().to_vec(),
    };
    Item {
        address: format!("{BOUNDARY}/{tenant}/data-key-wrap/{name}/1/{to}"),
        version: 1,
        value: value.encode_to_vec(),
        expires_at: None,
        indexes: vec![index("by_purpose", purpose), index("by_recipient", to)],
    }
}

/// Adds items to the content, in the order an archive has them.
pub(super) fn add(content: &mut Content, items: impl IntoIterator<Item = Item>) {
    for i in items {
        let kind = i.address.split('/').nth(2).unwrap().to_owned();
        content.items.entry(kind).or_default().push(i);
    }
    for of_kind in content.items.values_mut() {
        of_kind.sort_by(|a, b| a.address.cmp(&b.address));
    }
}

/// A lost node: the world, the archive of its data keys and the two pairs of the new node.
pub(super) struct Lost {
    pub(super) w: World,
    pub(super) content: Content,
    pub(super) node: Key,
    pub(super) transport: Key,
}

impl Lost {
    pub(super) fn new() -> Self {
        let w = World::new();
        let mut content = Content::default();
        for of in 0..KEYS.len() {
            add(
                &mut content,
                [wrap_item(of, &w.recovery), wrap_item(of, &w.node)],
            );
        }
        Self {
            w,
            content,
            node: Key::new(),
            transport: Key::new(),
        }
    }

    pub(super) fn rewrap(&self) -> Rewrap {
        Rewrap {
            node: self.node.recipient.clone(),
            archive: self.transport.recipient.clone(),
        }
    }

    /// An archive of the content for the recovery key, put where `prepare` reads it.
    pub(super) fn archive(&self) -> Vec<u8> {
        let archive = self.content.write(&self.w.recovery, false);
        self.w.put_archive(BOUNDARY, &archive);
        archive
    }

    pub(super) fn prepare(
        &self,
        identity: &Key,
        boundary: &str,
        expect: &str,
        rewrap: Option<Rewrap>,
    ) -> anyhow::Result<Input> {
        self.make(identity, boundary, expect, rewrap, None)
            .map(|made| made.input)
    }

    pub(super) fn make(
        &self,
        identity: &Key,
        boundary: &str,
        expect: &str,
        rewrap: Option<Rewrap>,
        log: Option<&Logs>,
    ) -> anyhow::Result<Made> {
        self.make_with(&held(identity), boundary, expect, rewrap, log)
    }

    pub(super) fn make_with(
        &self,
        identity: &KeyFile,
        boundary: &str,
        expect: &str,
        rewrap: Option<Rewrap>,
        log: Option<&Logs>,
    ) -> anyhow::Result<Made> {
        let folder = Folder::new(PathBuf::from(self.w.folder.path()));
        prepare::prepare(&Request {
            boundary,
            source: &folder,
            archive: None,
            identity,
            expect_sha384: expect,
            rewrap,
            log,
            release: RELEASE,
        })
    }
}

fn key_file(dir: &Path, key: &Key) -> PathBuf {
    // The name says nothing about what the file holds.
    let path = dir.join("identity.der");
    std::fs::write(&path, key.file()).unwrap();
    path
}

#[track_caller]
fn words(r: anyhow::Result<Input>) -> String {
    match r {
        Ok(input) => panic!("a document was made: {input:?}"),
        Err(e) => {
            assert!(e.downcast_ref::<Refused>().is_some(), "{e:?}");
            e.to_string()
        }
    }
}

/// Everything secret of the keys above, in the spellings a document or an error could hold.
fn assert_no_key(text: &str) {
    for (.., key) in KEYS {
        for spelt in [
            STANDARD.encode(key),
            URL_SAFE_NO_PAD.encode(key),
            key.iter().map(|b| format!("{b:02x}")).collect(),
        ] {
            assert!(!text.contains(&spelt), "{text}");
        }
    }
}

/// Opens a stored wrap, or one that a document adds, with the pair of its recipient.
fn opened(holder: &Key, value: &[u8], scope: &str) -> (String, Vec<u8>) {
    let held = DataKeyWrap::decode_from_slice(value).unwrap();
    let to = holder.label();
    assert_eq!(
        (held.form.as_str(), &held.recipient, held.generation),
        (PAIR_METHOD, &to, 1)
    );
    let key = open_data_key_with_pair(
        &holder.pair,
        &held.ephemeral_public,
        &held.wrapped_key,
        &context(scope, &held.purpose, &to),
    )
    .unwrap();
    (held.purpose, key.as_bytes().to_vec())
}

/// verifies: REQ-BACKUP-047
#[tokio::test]
async fn every_data_key_is_wrapped_for_the_new_node() {
    let lost = Lost::new();
    let archive = lost.archive();
    let input = lost
        .prepare(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
        )
        .unwrap();

    assert_eq!(input.archive_sha384, sha384(&archive));
    let to = lost.node.label();
    assert_eq!(input.node_thumbprint.as_ref(), Some(&to));
    assert_eq!(input.add.len(), KEYS.len());
    for (tenant, name, scope, purpose, key) in KEYS {
        let address = format!("{BOUNDARY}/{tenant}/data-key-wrap/{name}/1/{to}");
        let item = input.add.iter().find(|a| a.address == address).unwrap();
        assert_eq!(
            opened(&lost.node, &STANDARD.decode(&item.value).unwrap(), scope),
            (purpose.to_owned(), key.to_vec())
        );
        let indexes: Vec<_> = item.indexes.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(indexes, ["by_purpose", "by_recipient"]);
    }
    // The archive key, for the key of the board alone.
    let stanza = input.archive_stanza.clone().unwrap();
    assert_eq!(stanza.recipient(), lost.transport.label());
    assert!(
        lost.transport
            .open(&LABELS, &stanza, BOUNDARY)
            .unwrap()
            .is_some()
    );
    assert!(
        lost.node
            .open(&LABELS, &stanza, BOUNDARY)
            .unwrap()
            .is_none()
    );
    assert_no_key(&String::from_utf8(input.to_bytes().unwrap()).unwrap());
}

/// A wrap is made with a new ephemeral key each time, as key@ makes one, so two documents with wraps differ in their
/// wraps and in nothing else. Without them a document is the same byte for byte.
#[tokio::test]
async fn two_runs_give_one_document_but_for_the_random_parts_of_the_wraps() {
    let lost = Lost::new();
    let archive = lost.archive();
    let run = |rewrap| {
        lost.prepare(&lost.w.recovery, BOUNDARY, &sha384(&archive), rewrap)
            .unwrap()
    };
    assert_eq!(run(None).to_bytes().unwrap(), run(None).to_bytes().unwrap());

    let without_wraps = |mut input: Input| {
        input.archive_stanza = None;
        for a in &mut input.add {
            a.value.clear();
        }
        input.to_bytes().unwrap()
    };
    let (one, two) = (run(Some(lost.rewrap())), run(Some(lost.rewrap())));
    assert_ne!(one, two);
    assert_eq!(without_wraps(one), without_wraps(two));
}

/// verifies: REQ-BACKUP-047
#[tokio::test]
async fn a_node_that_already_has_a_wrap_gets_none() {
    let mut lost = Lost::new();
    add(
        &mut lost.content,
        [0, 1, 3].map(|of| wrap_item(of, &lost.node)),
    );
    let archive = lost.archive();
    let input = lost
        .prepare(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
        )
        .unwrap();
    assert_eq!(input.add.len(), 1);
    assert!(input.add[0].address.contains("secret/dev"));
}

/// The key of `--identity`, as `prepare`, `plan` and `apply` hold it.
fn held(key: &Key) -> KeyFile {
    let dir = tempfile::tempdir().unwrap();
    KeyFile::read(&key_file(dir.path(), key)).unwrap()
}

/// The archive of the vectors has a stanza of an unknown method first, with no `enc`, and the restore key's after it.
///
/// verifies: REQ-BACKUP-090
#[test]
fn a_key_file_passes_over_a_recipient_of_an_unknown_method() {
    let (dir, v) = super::vectors();
    let archive = &super::vector_archives(&dir, &v)["unknown-method"];
    let open = |name: &str| {
        let key = held(&super::vector_key(&v, name));
        verify(archive.as_slice(), &LABELS, &key)
    };
    open("restore").unwrap();
    let why = open("stranger").unwrap_err();
    assert!(matches!(why, Error::NoKey(_)), "{why}");
    assert!(why.to_string().contains("(ANOTHER-METHOD)"), "{why}");
}

/// verifies: REQ-BACKUP-047
#[tokio::test]
async fn prepare_refuses_a_wrong_key_digest_boundary_or_archive() {
    let lost = Lost::new();
    let archive = lost.archive();
    let digest = sha384(&archive);
    let refused = |identity: &Key, boundary: &str, expect: &str| {
        let why = words(lost.prepare(identity, boundary, expect, Some(lost.rewrap())));
        assert_no_key(&why);
        why
    };
    let why = refused(&Key::new(), BOUNDARY, &digest);
    assert!(why.contains("no key that was given"), "{why}");
    let why = refused(&lost.w.recovery, BOUNDARY, &sha384(b"another"));
    assert!(why.contains("--expect-sha384"), "{why}");

    let mut changed = archive.clone();
    *changed.last_mut().unwrap() ^= 1;
    lost.w.put_archive(BOUNDARY, &changed);
    refused(&lost.w.recovery, BOUNDARY, &sha384(&changed));
    lost.w.put_archive(BOUNDARY, &archive[..archive.len() / 2]);
    refused(&lost.w.recovery, BOUNDARY, &digest);

    // The same archive in the folder of another boundary.
    lost.w.put_archive("stage", &archive);
    refused(&lost.w.recovery, "stage", &digest);
}

/// A key that opens the archive and not one of its data keys: nothing is made for a part of the keys.
#[tokio::test]
async fn prepare_refuses_an_identity_that_cannot_open_every_data_key() {
    let lost = Lost::new();
    let archive = lost.content.write(&lost.w.operator, false);
    lost.w.put_archive(BOUNDARY, &archive);
    let why = words(lost.prepare(
        &lost.w.operator,
        BOUNDARY,
        &sha384(&archive),
        Some(lost.rewrap()),
    ));
    assert!(
        why.ends_with("by purpose: data 1, mac 1, program 1, secret 1"),
        "{why}"
    );
}

fn store(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_store"))
        .args(args)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), said)
}

/// A thumbprint that begins with a hyphen, as one in 64 does.
const HYPHEN_THUMBPRINT: &str = "-AECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// What is said of a thumbprint where a label is taken.
const NOT_A_THUMBPRINT: &str = "the thumbprint of a P-384 key alone, which this release does not take: give the label of a pair";

/// `--without-recipient` on `plan` and `apply` takes the label of a pair. The thumbprint of a P-384 key, also one that begins
/// with a hyphen, is refused by name.
#[test]
fn a_recipient_is_named_by_the_label_of_its_pair_and_not_by_a_thumbprint() {
    let label = Key::new().label();
    let parse = |command: &str, more: &[&str]| {
        let mut args = vec![
            "restore",
            command,
            "--from",
            "d",
            "--identity",
            "k",
            "--expect-sha384",
            "0",
            "--without-log",
        ];
        if command == "apply" {
            args.extend(["--plan-digest", "0"]);
        }
        args.extend(more);
        store::restore::command().try_get_matches_from(args)
    };
    let joined = format!("--without-recipient={HYPHEN_THUMBPRINT}");
    let plain = thumbprint();
    let not_one = "not the label of a pair: 52 characters of base32";
    for command in ["plan", "apply"] {
        let matches = parse(command, &["--without-recipient", &label]).unwrap();
        let (_, args) = matches.subcommand().unwrap();
        let got: Vec<&String> = args.get_many("without-recipient").unwrap().collect();
        assert_eq!(got, [&label], "{command}");
        for (more, why) in [
            (
                &["--without-recipient", HYPHEN_THUMBPRINT][..],
                NOT_A_THUMBPRINT,
            ),
            (&[&joined], NOT_A_THUMBPRINT),
            (&["--without-recipient", &plain], NOT_A_THUMBPRINT),
            (&["--without-recipient", &label[1..]], not_one),
            // A forgotten value names its own flag.
            (&["--without-recipient", "--archive", "a"], not_one),
            (&["--without-recipient", "--without-log"], not_one),
        ] {
            let said = parse(command, more).unwrap_err().to_string();
            let why = format!("for '--without-recipient <LABEL>': {why}");
            assert!(said.contains(&why), "{said}");
        }
    }
}

/// The command: no bootstrap file and no socket, one new file that only its owner reads.
#[tokio::test]
async fn the_command_needs_no_bootstrap_and_writes_one_new_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let lost = Lost::new();
    let archive = lost.archive();
    let dir = tempfile::tempdir().unwrap();
    let path = |p: &Path| p.to_str().unwrap().to_owned();
    let identity = path(&key_file(dir.path(), &lost.w.recovery));
    // What `key check` prints, and the joined octets.
    let node = dir.path().join("node.pub");
    std::fs::write(&node, URL_SAFE_NO_PAD.encode(lost.node.public()) + "\n").unwrap();
    let transport = dir.path().join("transport.pub");
    std::fs::write(&transport, lost.transport.public()).unwrap();
    let out = dir.path().join("prepared.json");
    let (label, other) = (lost.node.label(), Key::new().label());
    let sha = sha384(&archive);
    let (from, node, transport, out_arg) = (
        path(lost.w.folder.path()),
        path(&node),
        path(&transport),
        path(&out),
    );
    let base = [
        "restore",
        "prepare",
        "--boundary",
        BOUNDARY,
        "--from",
        &from,
        "--identity",
        &identity,
        "--expect-sha384",
        &sha,
        "--out",
        &out_arg,
    ];
    let with = |more: &[&str]| store(&[&base[..], more].concat());
    let keys = [
        "--without-log",
        "--for-node",
        &node,
        "--for-archive",
        &transport,
        "--for-node-thumbprint",
    ];

    // The choice about the log is not taken for the operator, and the three flags of the node are one.
    let (code, said) = with(&[]);
    assert_eq!(code, Some(2), "{said}");
    let (code, said) = with(&["--without-log", "--for-node", &node]);
    assert_eq!(code, Some(2), "{said}");
    // Another pair's label.
    let (code, said) = with(&[&keys[..], &[&other]].concat());
    assert_eq!(code, Some(3), "{said}");
    assert!(
        said.contains(
            "--for-node holds a pair with another label than --for-node-thumbprint gives"
        ),
        "{said}"
    );
    // A thumbprint, one that begins with a hyphen: in both spellings it is taken as the value, and refused by name.
    for spelled in [
        [&keys[..], &[HYPHEN_THUMBPRINT]].concat(),
        [
            &keys[..keys.len() - 1],
            &[&format!("--for-node-thumbprint={HYPHEN_THUMBPRINT}")],
        ]
        .concat(),
    ] {
        let (code, said) = with(&spelled);
        assert_eq!(code, Some(2), "{said}");
        let why = format!("for '--for-node-thumbprint <LABEL>': {NOT_A_THUMBPRINT}");
        assert!(said.contains(&why), "{said}");
    }
    // A forgotten value names its own flag, not the one that was taken for it.
    for more in [
        &["--log-key", "a.key"][..],
        &["--without-log"],
        &["another"],
    ] {
        let (code, said) = with(&[&keys[..], more].concat());
        assert_eq!(code, Some(2), "{said}");
        assert!(
            said.contains("for '--for-node-thumbprint <LABEL>': not the label of a pair"),
            "{said}"
        );
    }
    assert!(!out.exists());

    let all = [&keys[..], &[&label]].concat();
    let (code, said) = with(&all);
    assert_eq!(code, Some(0), "{said}");
    let written = std::fs::read(&out).unwrap();
    assert!(said.contains(&sha384(&written)), "{said}");
    assert_no_key(&said);
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        Input::read(&out, &sha384(&written)).unwrap().add.len(),
        KEYS.len()
    );
    assert!(Input::read(&out, &sha).is_err());

    let (code, said) = with(&all);
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("never written over"), "{said}");
    assert_eq!(std::fs::read(&out).unwrap(), written);
}
