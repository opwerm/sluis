//! The tests of `store restore prepare`, over the world of the plan's tests: an archive whose data keys have wraps for
//! the recovery key and for the node that is lost, and a new node.

use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::agreement::PrivateKey;
use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use buffa::Message as _;
use sluis_backup::datakey::{DataKey, WrapContext, open_data_key, wrap_data_key};
use sluis_backup::sluis::LABELS;
use sluis_backup::{
    ArchiveKey, Error, Identity as _, Index, Item, P384_METHOD, P384Recipient, Recipient as _,
    Stanza, verify,
};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::DataKeyWrap;
use sluis_store::revocation::thumbprint_label;
use store::restore::input::Input;
use store::restore::prepare::{self, Made, Request, Rewrap};
use store::restore::rollforward::Logs;
use store::restore::source::{Folder, KeyFile};
use zeroize::Zeroizing;

use super::{BOUNDARY, Content, Key, RELEASE, World, sha384};

mod locked;
mod log;
mod pairs;
mod recovery;

/// The data keys of the archives here: the tenant in the address, the name in the id, the tenant of the wrap's context,
/// the purpose and the key.
const KEYS: [(&str, &str, &str, &str, [u8; 32]); 3] = [
    ("acme", "data", "acme", "data", [0xa1; 32]),
    ("-", "mac", "-", "mac", [0xa2; 32]),
    ("-", "secret/dev", "dev", "secret", [0xa3; 32]),
];

pub(super) fn label(k: &Key) -> String {
    thumbprint_label(k.recipient().thumbprint()).unwrap()
}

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
    let to = label(holder);
    let made = wrap_data_key(
        &holder.recipient(),
        &DataKey::from_bytes(Zeroizing::new(key)),
        &context(scope, purpose, &to),
    )
    .unwrap();
    let value = DataKeyWrap {
        purpose: purpose.to_owned(),
        generation: 1,
        recipient: to.clone(),
        ephemeral_public: made.ephemeral,
        wrapped_key: made.wrapped,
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
        indexes: vec![index("by_purpose", purpose), index("by_recipient", &to)],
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

/// A lost node: the world, the archive of its data keys and the two keys of the new node.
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
            node: self.node.recipient(),
            archive: self.transport.recipient(),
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
        let dir = tempfile::tempdir().unwrap();
        let identity = KeyFile::read(&key_file(dir.path(), identity)).unwrap();
        let folder = Folder::new(PathBuf::from(self.w.folder.path()));
        prepare::prepare(&Request {
            boundary,
            source: &folder,
            archive: None,
            identity: &identity,
            expect_sha384: expect,
            rewrap,
            log,
            release: RELEASE,
        })
    }
}

fn key_file(dir: &Path, key: &Key) -> PathBuf {
    let der: Pkcs8V1Der<'_> = key.0.as_der().unwrap();
    let path = dir.join("identity.der");
    std::fs::write(&path, der.as_ref()).unwrap();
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

/// Opens the wrap a document adds, with the private key of its recipient.
fn opened(private: &PrivateKey, value: &str, scope: &str, to: &str) -> (String, Vec<u8>) {
    let held = DataKeyWrap::decode_from_slice(&STANDARD.decode(value).unwrap()).unwrap();
    assert_eq!((held.recipient.as_str(), held.generation), (to, 1));
    let key = open_data_key(
        private,
        &held.ephemeral_public,
        &held.wrapped_key,
        &context(scope, &held.purpose, to),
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
    assert_eq!(
        input.node_thumbprint.as_deref(),
        Some(lost.node.recipient().thumbprint())
    );
    assert_eq!(input.add.len(), KEYS.len());
    let to = label(&lost.node);
    for (tenant, name, scope, purpose, key) in KEYS {
        let address = format!("{BOUNDARY}/{tenant}/data-key-wrap/{name}/1/{to}");
        let item = input.add.iter().find(|a| a.address == address).unwrap();
        assert_eq!(
            opened(&lost.node.0, &item.value, scope, &to),
            (purpose.to_owned(), key.to_vec())
        );
        let indexes: Vec<_> = item.indexes.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(indexes, ["by_purpose", "by_recipient"]);
    }
    // The archive key, for the key of the board alone.
    let stanza = input.archive_stanza.clone().unwrap();
    assert_eq!(stanza.recipient(), lost.transport.recipient().thumbprint());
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
        (0..2).map(|of| wrap_item(of, &lost.node)),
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

/// verifies: REQ-BACKUP-090
#[test]
fn a_key_file_is_used_for_its_own_stanza_alone_and_says_when_that_does_not_open() {
    let (mine, other) = (Key::new(), Key::new());
    let key = ArchiveKey::generate().unwrap();
    let wrap = |k: &Key| k.recipient().wrap(&LABELS, &key, BOUNDARY).unwrap();
    let file = held(&mine);
    let own = wrap(&mine);
    let opened = file.open(&LABELS, &own, BOUNDARY).unwrap().unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());

    let me = mine.recipient().thumbprint().to_owned();
    let of = |method: &str, to: &str, enc: &[u8], wrapped: &[u8]| {
        let s = Stanza::new(method, to, enc.to_vec(), wrapped.to_vec()).unwrap();
        file.open(&LABELS, &s, BOUNDARY)
    };
    // With an `enc` that is no point a key agreement would fail, so none is done.
    let not_mine = other.recipient().thumbprint().to_owned();
    assert!(of(P384_METHOD, &not_mine, b"", &[1]).unwrap().is_none());
    assert!(of("LATER-METHOD", &me, b"", &[1]).unwrap().is_none());
    let theirs = wrap(&other);
    assert!(file.open(&LABELS, &theirs, BOUNDARY).unwrap().is_none());

    // Its own stanza, damaged: no key that is missing, but a wrap that does not open.
    let mut wrapped = own.wrapped().to_vec();
    wrapped[0] ^= 1;
    for r in [
        of(P384_METHOD, &me, own.enc(), &wrapped),
        of(P384_METHOD, &me, own.enc(), &wrapped[1..]),
        of(P384_METHOD, &me, &own.enc()[1..], own.wrapped()),
        of(P384_METHOD, &me, theirs.enc(), own.wrapped()),
        file.open(&LABELS, &own, "stage"),
    ] {
        assert!(matches!(r, Err(Error::Unwrap)), "{r:?}");
    }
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

/// A wrap of the form of a pair, or of one this build does not know, is not opened as the older form, though its other
/// fields would open.
#[tokio::test]
async fn prepare_refuses_a_wrap_of_another_form() {
    for form in ["atoom-key-pair-v1", "atoom-key-pair-v9"] {
        let mut lost = Lost::new();
        for item in lost.content.items.get_mut("data-key-wrap").unwrap() {
            let mut wrap = DataKeyWrap::decode_from_slice(&item.value).unwrap();
            wrap.form = form.to_owned();
            item.value = wrap.encode_to_vec();
        }
        let archive = lost.archive();
        let why = words(lost.prepare(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
        ));
        assert!(
            why.contains("a form that this restore does not open"),
            "{why}"
        );
        assert_no_key(&why);
    }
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
        why.ends_with("by purpose: data 1, mac 1, secret 1"),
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

/// `--without-recipient` on `plan` and `apply` takes a thumbprint that begins with a hyphen.
#[test]
fn a_recipient_thumbprint_may_begin_with_a_hyphen() {
    let label = thumbprint_label(HYPHEN_THUMBPRINT).unwrap();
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
    for command in ["plan", "apply"] {
        for more in [&["--without-recipient", HYPHEN_THUMBPRINT][..], &[&joined]] {
            let matches = parse(command, more).unwrap();
            let (_, args) = matches.subcommand().unwrap();
            let got: Vec<&String> = args.get_many("without-recipient").unwrap().collect();
            assert_eq!(got, [&label], "{command} {more:?}");
        }
        for more in [
            &["--without-recipient", "--archive", "a"][..],
            &["--without-recipient", "--without-log"],
        ] {
            let said = parse(command, more).unwrap_err().to_string();
            assert!(
                said.contains(
                    "for '--without-recipient <LABEL>': neither a recipient label nor a thumbprint"
                ),
                "{said}"
            );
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
    // What `key check` prints, and the SubjectPublicKeyInfo as openssl writes it.
    let node = dir.path().join("node.pub");
    std::fs::write(&node, URL_SAFE_NO_PAD.encode(lost.node.spki()) + "\n").unwrap();
    let transport = dir.path().join("transport.pub");
    std::fs::write(&transport, lost.transport.spki()).unwrap();
    let out = dir.path().join("prepared.json");
    let thumbprint: P384Recipient = lost.node.recipient();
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
    // Another key's thumbprint, one that begins with a hyphen: in both spellings it is taken as the value.
    for spelled in [
        [&keys[..], &[HYPHEN_THUMBPRINT]].concat(),
        [
            &keys[..keys.len() - 1],
            &[&format!("--for-node-thumbprint={HYPHEN_THUMBPRINT}")],
        ]
        .concat(),
    ] {
        let (code, said) = with(&spelled);
        assert_eq!(code, Some(3), "{said}");
        assert!(said.contains("another thumbprint"), "{said}");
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
            said.contains("for '--for-node-thumbprint <T>': not a thumbprint"),
            "{said}"
        );
    }
    assert!(!out.exists());

    let all = [&keys[..], &[thumbprint.thumbprint()]].concat();
    let (code, said) = with(&all);
    assert_eq!(code, Some(0), "{said}");
    let written = std::fs::read(&out).unwrap();
    assert!(said.contains(&sha384(&written)), "{said}");
    assert_no_key(&said);
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(Input::read(&out, &sha384(&written)).unwrap().add.len(), 3);
    assert!(Input::read(&out, &sha).is_err());

    let (code, said) = with(&all);
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("never written over"), "{said}");
    assert_eq!(std::fs::read(&out).unwrap(), written);
}
