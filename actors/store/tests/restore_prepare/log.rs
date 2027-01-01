//! The roll-forward of `store restore prepare` (ADR 0091), over logs made here: records sealed under the evidence keys
//! that the archive holds wraps of, in a signed tree as the writer files them.

use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, RandomizedNonceKey};
use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use serde_json::{Value, json};
use sluis_backup::Item;
use sluis_backup::datakey::DataKey;
use sluis_log::entry::{SEAL_KIND, bundle_path, seal_id};
use sluis_log::merkle::{Range, leaf_hash};
use sluis_log::note::LogKey;
use sluis_proto::sluis::key::v2alpha1::KeyRevocation;
use sluis_store::kvid::{PATH_LABEL, hashed, secret_id};
use sluis_store::revocation::thumbprint_label;
use store::restore::prepare::{Made, Withdrawn, withdrawn_text};
use store::restore::rollforward::Logs;
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::{Lost, add, assert_no_key, key_file, plan_file, store, wrap_of, wrap_of_generation};
use crate::{BOUNDARY, Key, sha384, thumbprint};

const ORIGIN: &str = "example.test/dev/sluis/audit/main";
/// The id of the log, which is the name of the folder that holds its copy.
const LOG: &str = "main";
/// The creation time of the archives of these tests, and a time after it.
const CREATED_MS: i64 = 1_798_131_600_000;
const AFTER_MS: i64 = CREATED_MS + 3_600_000;
/// The DER prefix of a P-256 `SubjectPublicKeyInfo` (RFC 5480), up to the point.
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The evidence keys of the tenants that the archive knows: one of its own, and one of a tenant.
const EVIDENCE: [(&str, [u8; 32]); 2] = [("-", [0xe1; 32]), ("acme", [0xe2; 32])];
/// The second generation of the evidence key of the tenant `acme`, after a rotation.
const ROTATED: [u8; 32] = [0xe3; 32];
/// The `mac` key of the archive, as [`super::KEYS`] has it.
const MAC: [u8; 32] = [0xa2; 32];

struct Signer {
    pair: EcdsaKeyPair,
    spki: Vec<u8>,
}

impl Signer {
    fn new() -> Self {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let spki = [&SPKI_P256_PREFIX[..], pair.public_key().as_ref()].concat();
        Self { pair, spki }
    }

    fn id(&self) -> [u8; 4] {
        digest::digest(&digest::SHA256, &self.spki).as_ref()[..4]
            .try_into()
            .unwrap()
    }

    /// The verifier key, as `--log-key` takes it.
    fn text(&self) -> String {
        let hex: String = self.id().iter().map(|b| format!("{b:02x}")).collect();
        let data = STANDARD.encode([&[0x02u8][..], &self.spki].concat());
        format!("{ORIGIN}+{hex}+{data}")
    }

    fn note(&self, size: u64, root: &[u8]) -> Vec<u8> {
        let text = format!("{ORIGIN}\n{size}\n{}\n", STANDARD.encode(root));
        let sig = self
            .pair
            .sign(&SystemRandom::new(), text.as_bytes())
            .unwrap();
        let blob = [&self.id()[..], sig.as_ref()].concat();
        format!("{text}\n\u{2014} {ORIGIN} {}\n", STANDARD.encode(blob)).into_bytes()
    }
}

/// One record of a test.
#[derive(Clone)]
struct Record {
    tenant: &'static str,
    at_ms: i64,
    action: &'static str,
    /// `class_uid` and `activity_id`, which the entry shows in clear: 4 is a delete.
    class: u16,
    activity: u8,
    /// `status_id`: 1 is a success, 2 a failure.
    status: u8,
    release: &'static str,
    /// The generation of the evidence key that the record is sealed under.
    generation: u8,
    members: Value,
}

fn record(tenant: &'static str, action: &'static str, members: Value) -> Record {
    Record {
        tenant,
        at_ms: AFTER_MS,
        action,
        class: if action == "key.wrap.remove" {
            3004
        } else {
            6003
        },
        activity: if ["kv.delete", "key.wrap.remove"].contains(&action) {
            4
        } else {
            1
        },
        status: 1,
        release: "2.0.0",
        generation: 1,
        members,
    }
}

/// The key a record of the tenant is sealed under; a tenant that the archive does not know has one of its own.
fn evidence(tenant: &str) -> DataKey {
    let key = EVIDENCE
        .iter()
        .find(|(t, _)| *t == tenant)
        .map_or([0xee; 32], |(_, k)| *k);
    DataKey::from_bytes(Zeroizing::new(key))
}

/// The envelope of a record, bound to its address.
fn seal(tenant: &str, generation: u8, uid: &str, text: &[u8]) -> Vec<u8> {
    let id = seal_id("sluis", "audit", LOG, uid);
    let header = [1u8, sluis_backup::envelope::EVIDENCE, 0, 0, 0, generation];
    let key = match generation {
        1 => evidence(tenant),
        _ => DataKey::from_bytes(Zeroizing::new(ROTATED)),
    };
    let mut aad = [&b"sluis-seal-v1"[..], &header].concat();
    for part in [BOUNDARY, tenant, SEAL_KIND, &id] {
        aad.extend(u16::try_from(part.len()).unwrap().to_be_bytes());
        aad.extend(part.as_bytes());
    }
    let mut sealed = text.to_vec();
    let nonce = RandomizedNonceKey::new(&AES_256_GCM, key.as_bytes())
        .unwrap()
        .seal_in_place_append_tag(Aad::from(aad), &mut sealed)
        .unwrap();
    [&header[..], nonce.as_ref(), &sealed].concat()
}

/// The entry of the log for a record.
fn entry(n: usize, r: &Record) -> Vec<u8> {
    let uid = format!("01950000-0000-7000-8000-{n:012}");
    let mut metadata = json!({
        "uid": uid, "log_name": BOUNDARY, "event_code": r.action,
        "product": { "name": "sluis", "version": r.release },
    });
    let mut clear = json!({ "uid": uid });
    if r.tenant != "-" {
        metadata["tenant_uid"] = json!(r.tenant);
        clear["tenant_uid"] = json!(r.tenant);
    }
    let text = json!({
        "time": r.at_ms, "class_uid": r.class, "activity_id": r.activity, "status_id": r.status, "actor": { "user": { "type_id": 3 } },
        "metadata": metadata, "unmapped": { "sluis": r.members },
    });
    let sealed = seal(r.tenant, r.generation, &uid, text.to_string().as_bytes());
    json!({
        "entry": "record", "time": r.at_ms, "class_uid": r.class, "activity_id": r.activity, "status_id": r.status,
        "actor": { "user": { "type_id": 3 } }, "metadata": clear, "sealed": STANDARD.encode(sealed),
        "writer": { "instance": "w", "recorded_at": r.at_ms },
    })
    .to_string()
    .into_bytes()
}

fn write(dir: &Path, path: &str, data: &[u8]) {
    let p = dir.join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

/// A copy of a log of the records, with a checkpoint of all of them, in a folder named by the log's id.
struct Copy {
    root: TempDir,
}

impl Copy {
    fn new(signer: &Signer, records: &[Record]) -> Self {
        let root = TempDir::new().unwrap();
        let copy = Self { root };
        let dir = copy.dir();
        let (mut bundle, mut range) = (Vec::new(), Range::new());
        for (n, r) in records.iter().enumerate() {
            let e = entry(n, r);
            bundle.extend(u16::try_from(e.len()).unwrap().to_be_bytes());
            range.append(leaf_hash(&e));
            bundle.extend(e);
        }
        let size = records.len() as u64;
        write(&dir, &bundle_path(0, size), &bundle);
        write(
            &dir,
            &format!("checkpoints/{size}"),
            &signer.note(size, &range.root()),
        );
        copy
    }

    fn dir(&self) -> PathBuf {
        self.root.path().join(LOG)
    }

    fn logs(&self, signer: &Signer) -> Logs {
        Logs {
            dirs: vec![self.dir()],
            keys: vec![LogKey::parse(&signer.text()).unwrap()],
        }
    }
}

/// The id of a KV secret's item.
fn kv_id(store: &str, path: &str) -> String {
    let tag = DataKey::from_bytes(Zeroizing::new(MAC))
        .mac(PATH_LABEL, &hashed(store, path))
        .unwrap();
    secret_id(store, &tag)
}

fn item(address: String) -> Item {
    Item {
        address,
        version: 1,
        value: b"sealed".to_vec(),
        expires_at: None,
        indexes: Vec::new(),
    }
}

/// The archive of a lost node, with the evidence keys and the items of two KV secrets. Returns the addresses of the
/// secret that the log deletes.
fn lost() -> (Lost, Vec<u8>, Vec<String>) {
    let mut lost = Lost::new();
    for (tenant, key) in EVIDENCE {
        add(
            &mut lost.content,
            [&lost.w.recovery, &lost.w.node].map(|holder| {
                let maker = &lost.w.node;
                wrap_of(tenant, "evidence", tenant, "evidence", key, holder, maker)
            }),
        );
    }
    let gone = kv_id("dev", "db/password");
    let kept = kv_id("dev", "api/token");
    let secret = format!("{BOUNDARY}/-/kv-secret/{gone}");
    let version = format!("{BOUNDARY}/-/kv-version/{gone}.1");
    add(
        &mut lost.content,
        [
            item(secret.clone()),
            item(version.clone()),
            item(format!("{BOUNDARY}/-/kv-secret/{kept}")),
        ],
    );
    let archive = lost.archive();
    (lost, archive, vec![secret, version])
}

fn completed(archive: &[u8]) -> Record {
    record(
        "-",
        "backup.completed",
        json!({ "sha384": sha384(archive) }),
    )
}

fn kv(path: &str) -> Value {
    json!({ "kv_store": "dev", "path": path })
}

fn revoke(kid: &str) -> Value {
    json!({ "written": [kid], "already": [], "pending": [], "unknown": [], "reason": "compromised" })
}

fn make(lost: &Lost, archive: &[u8], logs: &Logs) -> anyhow::Result<Made> {
    lost.make(
        &lost.w.recovery,
        BOUNDARY,
        &sha384(archive),
        Some(lost.rewrap()),
        Some(logs),
    )
}

#[track_caller]
fn why(r: anyhow::Result<Made>) -> String {
    match r {
        Ok(made) => panic!("a document was made: {:?}", made.input),
        Err(e) => {
            let e = e.to_string();
            assert_no_key(&e);
            e
        }
    }
}

/// What was revoked and deleted since the archive is in the document; what was written is only said.
///
/// verifies: REQ-BACKUP-034, REQ-BACKUP-064, REQ-BACKUP-083
#[tokio::test]
async fn the_log_since_the_archive_revokes_withholds_and_lists() {
    let (lost, archive, gone) = lost();
    let kid = thumbprint();
    let signer = Signer::new();
    let mut before = record("acme", "kv.delete", kv("api/token"));
    before.at_ms = CREATED_MS - 120_000;
    let records = [
        before,
        completed(&archive),
        record("-", "key.revoke", revoke(&kid)),
        record("acme", "kv.delete", kv("db/password")),
        record("acme", "kv.write", kv("api/token")),
        record("acme", "kv.delete", kv("never/there")),
        record("acme", "session.signin", json!({})),
        record("acme", "session.signin", json!({})),
        record("newco", "kv.write", kv("new/secret")),
    ];
    let copy = Copy::new(&signer, &records);
    let made = make(&lost, &archive, &copy.logs(&signer)).unwrap();
    let input = &made.input;

    assert!(!input.without_log);
    assert_eq!(input.withhold, gone);
    assert_eq!(input.logs.len(), 1);
    assert_eq!(
        (input.logs[0].origin.as_str(), input.logs[0].size),
        (ORIGIN, records.len() as u64)
    );
    let label = thumbprint_label(&kid).unwrap();
    let address = format!("{BOUNDARY}/-/key-revocation/kid/{label}");
    assert!(
        input.add.iter().any(|a| a.address == address),
        "{:?}",
        input.add
    );
    let said = made.findings.unwrap().to_text();
    for line in [
        "keys to revoke: 1",
        "secrets withheld, to write again: 2",
        "  dev/db/password (deleted)",
        "  dev/never/there (deleted, not in the archive)",
        "  dev/api/token",
        "sign-ins since: 2",
        "of the tenant newco that the archive has no key of: 1",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    // A path is said to the operator and is not in the document.
    let document = String::from_utf8(input.to_bytes().unwrap()).unwrap();
    for path in ["db/password", "api/token", "never/there", "newco"] {
        assert!(!document.contains(path), "{document}");
    }
    assert_no_key(&document);
    assert_no_key(&said);
}

/// A node that was withdrawn since the archive is withdrawn in the document too, by the label of its pair, also when the declaration
/// named no key and when its delivery stopped half way. A log that names something else there is refused.
///
/// verifies: REQ-BACKUP-114
#[tokio::test]
async fn the_log_since_the_archive_withdraws_a_node() {
    const LABEL: &str = "wjgghbj62gvqm4cmda277jtyslkavo5536hifl5m2hrzi6p5j2aa";
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let withdrawal = |label: &str| {
        json!({
            "kids": [], "written": [], "already": [], "pending": [], "unknown": [], "recipients": [label],
            "pending_recipients": [label], "reason": "lost-board",
        })
    };
    let read = |label: &str| {
        let records = [
            completed(&archive),
            record("-", "key.revoke", withdrawal(label)),
        ];
        make(&lost, &archive, &Copy::new(&signer, &records).logs(&signer))
    };
    let made = read(LABEL).unwrap();
    let address = format!("{BOUNDARY}/-/key-revocation/recipient/{LABEL}");
    let added = made.input.add.iter().find(|a| a.address == address);
    let added = added.expect("the withdrawal is not in the document");
    let value = STANDARD.decode(&added.value).unwrap();
    let item = KeyRevocation::decode_from_slice(&value).unwrap();
    assert_eq!(
        (item.target_kind.as_str(), item.target.as_str()),
        ("recipient", LABEL)
    );
    assert_eq!(item.reason_code, "lost-board");
    let said = made.findings.unwrap();
    for line in [
        "keys to revoke: 0",
        "nodes to withdraw, by the label of their pair: 1",
        &format!("  {LABEL} (lost-board)"),
    ] {
        assert!(said.to_text().contains(line), "{line}: {}", said.to_text());
    }
    assert_eq!(said.to_json()["nodes_withdrawn"][0]["recipient"], LABEL);

    let said = why(read(&LABEL.to_uppercase()));
    assert!(said.contains("no pair's label"), "{said}");
}

/// The item of the withdrawal of a node, with a value that nothing reads.
fn withdrawal_item(label: &str) -> Item {
    item(format!("{BOUNDARY}/-/key-revocation/recipient/{label}"))
}

/// The record of the withdrawal of a node.
fn withdrawal(label: &str) -> Record {
    record(
        "-",
        "key.revoke",
        json!({
            "kids": [], "written": [], "already": [], "pending": [], "unknown": [], "recipients": [label],
            "reason": "lost-board",
        }),
    )
}

/// A node whose pair was withdrawn gets no wraps: no node would make one for it, and it would open nothing. The archive or the log
/// says so, and an item that does not decode counts.
///
/// verifies: REQ-BACKUP-115
#[tokio::test]
async fn a_new_node_with_a_withdrawn_pair_is_refused() {
    let (mut lost, archive, _) = lost();
    let label = lost.node.label();
    let signer = Signer::new();
    let records = [completed(&archive), withdrawal(&label)];
    let said = why(make(
        &lost,
        &archive,
        &Copy::new(&signer, &records).logs(&signer),
    ));
    let refusal =
        |by: &str| format!("--for-node is the pair {label}, which was withdrawn, as {by} says");
    assert!(said.contains(&refusal("the audit log")), "{said}");

    add(&mut lost.content, [withdrawal_item(&label)]);
    let archive = lost.archive();
    let make = |rewrap| lost.make(&lost.w.recovery, BOUNDARY, &sha384(&archive), rewrap, None);
    let said = why(make(Some(lost.rewrap())));
    assert!(said.contains(&refusal("an item of the archive")), "{said}");
    // The other way round it would name a node that the archive has no wrap of.
    assert_eq!(make(None).unwrap().withdrawn, []);
}

/// The archive keeps the wraps of a stolen node until the operator names it. So `prepare` says which nodes were withdrawn, how many
/// wraps stay, and whether the log says so or an item alone, which proves nothing. It leaves nothing out by itself.
///
/// verifies: REQ-BACKUP-115
#[tokio::test]
async fn the_wraps_of_a_withdrawn_node_that_stay_are_named() {
    let (mut lost, archive, _) = lost();
    let signer = Signer::new();
    let stolen = lost.w.node.label();
    let named = |by_log| Withdrawn {
        label: stolen.clone(),
        // For each of the four data keys and the two evidence keys, that for itself and that for the recovery key.
        wraps: 12,
        by_log,
    };
    // Nobody was withdrawn.
    let made = make(
        &lost,
        &archive,
        &Copy::new(&signer, &[completed(&archive)]).logs(&signer),
    )
    .unwrap();
    assert_eq!(made.withdrawn, []);
    assert_eq!(withdrawn_text(&made.withdrawn), "");

    // The log says so.
    let records = [completed(&archive), withdrawal(&stolen)];
    let made = make(&lost, &archive, &Copy::new(&signer, &records).logs(&signer)).unwrap();
    assert_eq!(made.withdrawn, [named(true)]);
    let text = withdrawn_text(&made.withdrawn);
    assert!(
        text.contains(&format!("  {stolen}: 12 (the audit log says so)\n")),
        "{text}"
    );
    assert!(text.contains("--without-recipient LABEL"), "{text}");

    // An item of the archive says so. One for the recovery key and one for a pair without a wrap say nothing of use.
    add(
        &mut lost.content,
        [&stolen, &lost.w.recovery.label(), &Key::new().label()]
            .map(|label| withdrawal_item(label)),
    );
    let archive = lost.archive();
    let made = lost
        .make(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
            None,
        )
        .unwrap();
    assert_eq!(made.withdrawn, [named(false)]);
    let text = withdrawn_text(&made.withdrawn);
    assert!(
        text.contains(&format!("  {stolen}: 12 (only an item of the archive says")),
        "{text}"
    );
    // The document is the same as without the items.
    assert!(made.input.withhold.is_empty());
    assert!(
        made.input
            .add
            .iter()
            .all(|a| !a.address.contains("key-revocation"))
    );

    // Both: the log comes first, whatever the labels are.
    add(&mut lost.content, {
        let (holder, maker) = (Key::new(), Key::new());
        let (tenant, key) = EVIDENCE[0];
        let wrap = wrap_of(tenant, "evidence", tenant, "evidence", key, &holder, &maker);
        [
            wrap,
            withdrawal_item(&holder.label()),
            withdrawal_item(&maker.label()),
        ]
    });
    let archive = lost.archive();
    let records = [completed(&archive), withdrawal(&stolen)];
    let made = make(&lost, &archive, &Copy::new(&signer, &records).logs(&signer)).unwrap();
    assert_eq!(made.withdrawn.len(), 3);
    assert_eq!(made.withdrawn[0], named(true));

    // A long list does not fill the screen.
    let of = |n: u64| Withdrawn {
        label: format!("pair-{n}"),
        wraps: n,
        by_log: false,
    };
    let text = withdrawn_text(&(0..25).map(of).collect::<Vec<_>>());
    assert!(
        text.contains("  pair-19: 19 (") && text.contains("  and 5 more\n"),
        "{text}"
    );
    assert!(!text.contains("pair-20"), "{text}");
}

/// verifies: REQ-BACKUP-083
#[tokio::test]
async fn prepare_refuses_a_log_that_is_changed_cut_short_or_signed_otherwise() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let records = [
        record("acme", "kv.write", kv("api/token")),
        completed(&archive),
    ];

    let copy = Copy::new(&signer, &records);
    assert!(make(&lost, &archive, &copy.logs(&signer)).is_ok());
    let said = why(make(&lost, &archive, &copy.logs(&Signer::new())));
    assert!(said.contains("signed by no key"), "{said}");

    let bundle = copy.dir().join(bundle_path(0, 2));
    let mut changed = std::fs::read(&bundle).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(&bundle, changed).unwrap();
    let said = why(make(&lost, &archive, &copy.logs(&signer)));
    assert!(said.contains("does not verify"), "{said}");

    // A shorter log, of which everything verifies, without the record of the backup.
    let short = Copy::new(&signer, &records[..1]);
    let said = why(make(&lost, &archive, &short.logs(&signer)));
    assert!(said.contains("does not cover the archive"), "{said}");
    let other = Copy::new(&signer, &[completed(b"another archive")]);
    let said = why(make(&lost, &archive, &other.logs(&signer)));
    assert!(said.contains("does not cover the archive"), "{said}");
}

#[tokio::test]
async fn prepare_refuses_a_log_that_it_cannot_act_on() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let refused = |records: &[Record]| {
        let copy = Copy::new(&signer, records);
        why(make(&lost, &archive, &copy.logs(&signer)))
    };

    let said = refused(&[completed(&archive), record("acme", "kv.purge", json!({}))]);
    assert!(said.contains("does not know"), "{said}");
    let mut newer = record("acme", "session.signin", json!({}));
    newer.release = "2.1.0";
    let said = refused(&[completed(&archive), newer]);
    assert!(
        said.contains("of the release 2.1.0, which is newer than this program ("),
        "{said}"
    );
    let mut nameless = record("acme", "session.signin", json!({}));
    nameless.release = "not a version";
    let said = refused(&[completed(&archive), nameless]);
    assert!(said.contains("names no release"), "{said}");
    let said = refused(&[completed(&archive), record("-", "key.revoke", json!({}))]);
    assert!(
        said.contains("does not say what its action needs"),
        "{said}"
    );

    // The folder is not the log's id, so no record opens.
    let copy = Copy::new(&signer, &[completed(&archive)]);
    let renamed = copy.root.path().join("copy");
    std::fs::rename(copy.dir(), &renamed).unwrap();
    let mut logs = copy.logs(&signer);
    logs.dirs = vec![renamed];
    let said = why(make(&lost, &archive, &logs));
    assert!(said.contains("named by the"), "{said}");
}

/// The command takes the folder of the copy and the file of its key, and writes no document for a log that it refuses.
///
/// verifies: REQ-BACKUP-083
#[tokio::test]
async fn the_command_reads_a_copy_of_the_log() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let dir = TempDir::new().unwrap();
    let path = |p: &Path| p.to_str().unwrap().to_owned();
    let identity = path(&key_file(dir.path(), &lost.w.recovery));
    let plan = path(&plan_file(dir.path(), &[&lost.w.node]));
    let key = dir.path().join("log.key");
    std::fs::write(&key, signer.text() + "\n").unwrap();
    let out = dir.path().join("prepared.json");
    let sha = sha384(&archive);
    let (from, key, out_arg) = (path(lost.w.folder.path()), path(&key), path(&out));
    let base = [
        "restore",
        "prepare",
        "--boundary",
        BOUNDARY,
        "--from",
        &from,
        "--identity",
        &identity,
        "--key-plan",
        &plan,
        "--expect-sha384",
        &sha,
        "--out",
        &out_arg,
    ];
    let with = |more: &[&str]| store(&[&base[..], more].concat());

    // A version of this release, so that the records are not of a newer one.
    let mut done = completed(&archive);
    done.release = sluis_version::VERSION;
    let stolen = lost.w.node.label();
    let mut withdrawn = withdrawal(&stolen);
    withdrawn.release = sluis_version::VERSION;
    let copy = Copy::new(&signer, &[done, withdrawn]);
    let log = path(&copy.dir());

    for usage in [
        &["--log", &log][..],
        &["--log-key", &key],
        &["--log", &log, "--log-key", &key, "--without-log"],
    ] {
        let (code, said) = with(usage);
        assert_eq!(code, Some(2), "{usage:?}: {said}");
    }
    let empty = TempDir::new().unwrap();
    let (code, said) = with(&["--log", &path(empty.path()), "--log-key", &key]);
    assert_eq!(code, Some(3), "{said}");
    assert!(!out.exists());

    let (code, said) = with(&["--log", &log, "--log-key", &key]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("keys to revoke: 0"), "{said}");
    assert!(!said.contains("without the audit log"), "{said}");
    assert!(
        said.contains(&format!("  {stolen}: 12 (the audit log says so)")),
        "{said}"
    );
    assert!(out.exists());

    std::fs::remove_file(&out).unwrap();
    let (code, said) = with(&["--log", &log, "--log-key", &key, "--output", "json"]);
    assert_eq!(code, Some(0), "{said}");
    let told = said.lines().find(|l| l.starts_with('{')).unwrap();
    let told: Value = serde_json::from_str(told).unwrap();
    assert_eq!(
        told["withdrawn_with_wraps"],
        json!([{ "recipient": stolen, "wraps": 12, "by_log": true }])
    );
}

/// The removal of a wrap for a recipient that the KeyPlan does not list withdraws nothing: the tenant keeps its keys and
/// its items, and a record of it that cannot be opened is not said to be a possible deletion.
///
/// verifies: REQ-KEYS-299
#[tokio::test]
async fn a_removed_wrap_is_not_an_erasure() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let removed = json!({ "purpose": "data", "generation": 1, "recipient": "a".repeat(52) });
    let with = [
        completed(&archive),
        record("acme", "key.wrap.remove", removed.clone()),
        record("-", "key.wrap.remove", removed.clone()),
        record("newco", "key.wrap.remove", removed),
    ];
    let of = |records: &[Record]| {
        let copy = Copy::new(&signer, records);
        make(&lost, &archive, &copy.logs(&signer)).unwrap()
    };
    let (made, plain) = (of(&with), of(&with[..1]));
    assert_eq!(made.input.withhold, plain.input.withhold);
    let added = |m: &Made| {
        m.input
            .add
            .iter()
            .map(|a| a.address.clone())
            .collect::<Vec<_>>()
    };
    assert!(!added(&plain).is_empty());
    assert_eq!(added(&made), added(&plain));
    let findings = made.findings.unwrap().to_json();
    assert_eq!(findings["unopened"], json!({ "newco": 1 }));
    assert_eq!(findings["possible_withdrawals"], json!({}));
}

/// The record of an operator, or of root on a node, who removed the passkey `id`. The pair of class and activity is the one that
/// every refresh of a token has too.
fn removal(tenant: &'static str, id: &str) -> Record {
    Record {
        class: 3002,
        activity: 99,
        ..record(tenant, "person.passkey_remove", json!({ "passkey": id }))
    }
}

/// [`lost`] with passkeys in the archive, at these addresses after the boundary.
fn lost_with_passkeys(passkeys: &[&str]) -> (Lost, Vec<u8>) {
    let (mut lost, ..) = lost();
    add(
        &mut lost.content,
        passkeys
            .iter()
            .map(|a| item(format!("{BOUNDARY}/{a}")))
            .collect::<Vec<_>>(),
    );
    let archive = lost.archive();
    (lost, archive)
}

/// A passkey that was removed after the archive is withheld: that one, of that tenant. One that is not in the archive is no
/// error, and a removal that was refused withholds nothing.
///
/// verifies: REQ-BACKUP-108
#[tokio::test]
async fn a_passkey_that_was_removed_after_the_archive_is_withheld() {
    let (lost, archive) = lost_with_passkeys(&[
        "acme/staff-passkey/stolen",
        "acme/staff-passkey/kept",
        "globex/staff-passkey/stolen",
    ]);
    let signer = Signer::new();
    let mut before = removal("acme", "kept");
    before.at_ms = CREATED_MS - 120_000;
    let mut refused = removal("acme", "kept");
    refused.status = 2;
    let mut nameless = removal("acme", "kept");
    nameless.status = 2;
    nameless.members = json!({});
    let records = [
        before,
        completed(&archive),
        removal("acme", "stolen"),
        removal("acme", "stolen"),
        removal("acme", "gone-before"),
        refused,
        nameless,
    ];
    let copy = Copy::new(&signer, &records);
    let made = make(&lost, &archive, &copy.logs(&signer)).unwrap();
    assert_eq!(
        made.input.withhold,
        [format!("{BOUNDARY}/acme/staff-passkey/stolen")]
    );
    let findings = made.findings.unwrap();
    let said = findings.to_text();
    for line in [
        "passkeys withheld, which an operator removed: 2\n",
        "  acme/gone-before (not in the archive)\n",
        "  acme/stolen\n",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    assert_eq!(
        findings.to_json()["passkeys_removed"],
        json!([
            { "tenant": "acme", "passkey": "gone-before", "items": 0 },
            { "tenant": "acme", "passkey": "stolen", "items": 1 },
        ])
    );
}

/// A removal that does not say which passkey, and one of a release that this program does not know, refuse the log.
///
/// verifies: REQ-BACKUP-108
#[tokio::test]
async fn a_removal_that_is_not_understood_refuses_the_log() {
    let (lost, archive) = lost_with_passkeys(&["acme/staff-passkey/stolen"]);
    let signer = Signer::new();
    let mut nameless = removal("acme", "stolen");
    nameless.members = json!({});
    let mut newer = removal("acme", "stolen");
    newer.release = "2.1.0";
    for (r, want) in [
        (nameless, "does not say what its action needs"),
        (newer, "of the release 2.1.0, which is newer"),
    ] {
        let copy = Copy::new(&signer, &[completed(&archive), r]);
        let said = why(make(&lost, &archive, &copy.logs(&signer)));
        assert!(said.contains(want), "{said}");
    }
}

/// Every refresh of a token looks like a removal when it cannot be opened. It is said to be a possible one only where the
/// archive has a passkey of the tenant that could have been removed.
///
/// verifies: REQ-BACKUP-108
#[tokio::test]
async fn an_unopened_record_is_a_possible_removal_only_where_there_is_a_passkey() {
    let (lost, archive) = lost_with_passkeys(&["newco/staff-passkey/k1"]);
    let signer = Signer::new();
    let refresh = |tenant| Record {
        class: 3002,
        activity: 99,
        ..record(tenant, "session.refresh", json!({}))
    };
    let records = [completed(&archive), refresh("newco"), refresh("other")];
    let copy = Copy::new(&signer, &records);
    let findings = make(&lost, &archive, &copy.logs(&signer))
        .unwrap()
        .findings
        .unwrap();
    let json = findings.to_json();
    assert_eq!(json["unopened"], json!({ "newco": 1, "other": 1 }));
    assert_eq!(json["possible_withdrawals"], json!({ "newco": 1 }));
    let said = findings.to_text();
    assert!(
        said.contains("compare the secrets and the passkeys with that tenant"),
        "{said}"
    );
}

/// A tenant that is newer than the archive has no key there, so its records are not opened. One that may be a deletion
/// is said as such, by the class and activity that its entry shows.
#[tokio::test]
async fn a_record_that_is_not_opened_and_may_withdraw_is_said() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let records = [
        completed(&archive),
        record("newco", "kv.delete", kv("db/password")),
        record("newco", "kv.write", kv("new/secret")),
        record("other", "kv.write", kv("new/secret")),
    ];
    let copy = Copy::new(&signer, &records);
    let findings = make(&lost, &archive, &copy.logs(&signer))
        .unwrap()
        .findings
        .unwrap();
    let json = findings.to_json();
    assert_eq!(json["unopened"], json!({ "newco": 2, "other": 1 }));
    assert_eq!(json["possible_withdrawals"], json!({ "newco": 1 }));
    let said = findings.to_text();
    assert!(
        said.contains("of those of the tenant newco, 1 may be deletions or revocations"),
        "{said}"
    );
    assert!(!said.contains("tenant other, "), "{said}");
}

/// The record of the rotation of the evidence key of `acme` to generation 2, and a deletion that is sealed under the new key.
fn after_a_rotation(archive: &[u8]) -> [Record; 4] {
    let rotation = record(
        "acme",
        "key.store_key.rotate",
        json!({ "purpose": "evidence", "generation": 2 }),
    );
    let mut delete = record("acme", "kv.delete", kv("db/password"));
    delete.generation = 2;
    [
        completed(archive),
        rotation,
        record("acme", "kv.write", kv("api/token")),
        delete,
    ]
}

/// An archive from before a rotation of an evidence key cannot open what was recorded after it, and that record can hold a
/// withdrawal: the log is refused, and the refusal says which key is missing and what to do.
///
/// verifies: REQ-BACKUP-085
#[tokio::test]
async fn an_archive_from_before_a_rotation_of_an_evidence_key_is_refused_with_the_way_out() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let copy = Copy::new(&signer, &after_a_rotation(&archive));
    let said = why(make(&lost, &archive, &copy.logs(&signer)));
    for part in [
        "generation 2 of the data key of the purpose evidence of the tenant acme",
        "the newest generation that the archive has is 1",
        "use an archive taken after the rotation",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

/// An archive from after the rotation has both generations, and a log with records under both makes a document.
///
/// verifies: REQ-BACKUP-085
#[tokio::test]
async fn an_archive_from_after_a_rotation_of_an_evidence_key_reads_both_generations() {
    let (mut lost, _, gone) = lost();
    add(
        &mut lost.content,
        [&lost.w.recovery, &lost.w.node].map(|holder| {
            let maker = &lost.w.node;
            wrap_of_generation(
                2, "acme", "evidence", "acme", "evidence", ROTATED, holder, maker,
            )
        }),
    );
    let archive = lost.archive();
    let signer = Signer::new();
    let copy = Copy::new(&signer, &after_a_rotation(&archive));
    let made = make(&lost, &archive, &copy.logs(&signer)).unwrap();
    assert_eq!(made.input.withhold, gone);
    let findings = made.findings.unwrap();
    let said = findings.to_text();
    for line in [
        "other data keys that were rotated: 1\n  purpose evidence of tenant acme, generation 2\n",
        "  dev/api/token\n",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    assert_eq!(
        findings.to_json()["data_keys_rotated"],
        json!([{ "key": "purpose evidence of tenant acme", "generation": 2 }])
    );
}

/// A generation that was retired after the archive comes back with it: the findings name the key, the tenant and the
/// generation, and say when it was retired as compromised.
///
/// verifies: REQ-BACKUP-085
#[tokio::test]
async fn a_retired_generation_of_a_data_key_is_listed_to_be_retired_again() {
    let (lost, archive, _) = lost();
    let signer = Signer::new();
    let retired = |members: Value| record("acme", "key.data_key.retire", members);
    let copy = Copy::new(
        &signer,
        &[
            completed(&archive),
            retired(
                json!({ "purpose": "data", "generation": 1, "compromised": false, "values_moved": true }),
            ),
            retired(
                json!({ "purpose": "chain", "generation": 2, "compromised": true, "values_moved": false }),
            ),
        ],
    );
    let findings = make(&lost, &archive, &copy.logs(&signer))
        .unwrap()
        .findings
        .unwrap();
    let said = findings.to_text();
    for line in [
        "data key generations that were retired, which an older archive brings back: retire them again, after their values are moved: 2\n",
        "  first move the values again until a run moves nothing (sluis kv rewrap, sluis persons rewrap, the program itself), and only then retire",
        "  purpose chain of tenant acme, generation 2 (compromised)\n",
        "  purpose data of tenant acme, generation 1\n",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    assert_eq!(
        findings.to_json()["data_key_generations_retired"],
        json!([
            { "key": "purpose chain of tenant acme", "generation": 2, "compromised": true },
            { "key": "purpose data of tenant acme", "generation": 1, "compromised": false },
        ])
    );
}

/// Two records of rotations of one key name the newest generation, in either order.
///
/// verifies: REQ-BACKUP-085
#[tokio::test]
async fn two_rotations_of_one_key_name_the_newest_generation_in_either_order() {
    for order in [[2, 3], [3, 2]] {
        let (lost, archive, _) = lost();
        let signer = Signer::new();
        let [first, second] = order.map(|generation| {
            record(
                "acme",
                "key.store_key.rotate",
                json!({ "purpose": "data", "generation": generation }),
            )
        });
        let copy = Copy::new(&signer, &[completed(&archive), first, second]);
        let findings = make(&lost, &archive, &copy.logs(&signer))
            .unwrap()
            .findings
            .unwrap();
        let said = findings.to_text();
        let line =
            "other data keys that were rotated: 1\n  purpose data of tenant acme, generation 3\n";
        assert!(said.contains(line), "{order:?}: {said}");
        assert_eq!(
            findings.to_json()["data_keys_rotated"],
            json!([{ "key": "purpose data of tenant acme", "generation": 3 }]),
            "{order:?}"
        );
    }
}

/// An archive with two generations of an evidence key, and a record under a third: the refusal names the newest generation that
/// the archive has.
///
/// verifies: REQ-BACKUP-085
#[tokio::test]
async fn a_record_under_a_third_generation_names_the_newest_one_of_the_archive() {
    let (mut lost, _, _) = lost();
    add(
        &mut lost.content,
        [&lost.w.recovery, &lost.w.node].map(|holder| {
            let maker = &lost.w.node;
            wrap_of_generation(
                2, "acme", "evidence", "acme", "evidence", ROTATED, holder, maker,
            )
        }),
    );
    let archive = lost.archive();
    let signer = Signer::new();
    let mut delete = record("acme", "kv.delete", kv("db/password"));
    delete.generation = 3;
    let copy = Copy::new(&signer, &[completed(&archive), delete]);
    let said = why(make(&lost, &archive, &copy.logs(&signer)));
    for part in [
        "generation 3 of the data key of the purpose evidence of the tenant acme",
        "the newest generation that the archive has is 2",
        "use an archive taken after the rotation",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

/// A repair of a revocation (`original_id` beside the members of the fact) revokes in a restore as the fact itself would.
///
/// verifies: REQ-BACKUP-064
#[tokio::test]
async fn a_repaired_revocation_in_the_log_revokes() {
    let (lost, archive, _) = lost();
    let kid = thumbprint();
    let signer = Signer::new();
    let mut members = revoke(&kid);
    members["original_id"] = json!("018f0000-0000-7000-8000-000000000001");
    let records = [completed(&archive), record("-", "key.revoke", members)];
    let made = make(&lost, &archive, &Copy::new(&signer, &records).logs(&signer)).unwrap();
    let label = thumbprint_label(&kid).unwrap();
    let address = format!("{BOUNDARY}/-/key-revocation/kid/{label}");
    assert!(
        made.input.add.iter().any(|a| a.address == address),
        "{:?}",
        made.input.add
    );
}
