#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `store restore plan` and `apply` over atoom's memory store: the config is loaded by the block as the command loads it,
//! the archives are the vectors of `kits/conformance/backup` and ones written here, and the target is read back to see what
//! was written. A failure of a driver is made by a driver in front of the memory store, so that the program has no hook for
//! a test.

mod common;

#[path = "restore_apply/mod.rs"]
mod restore_apply;
#[path = "restore_board/mod.rs"]
mod restore_board;
#[path = "restore_prepare/mod.rs"]
mod restore_prepare;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use atoom_blocks_state::Binding;
use atoom_blocks_state::atoom::state::v1alpha1::{StateServiceClient, StateServiceExt as _};
use atoom_source::atoom::source::v1alpha1::SourceServiceExt as _;
use atoom_store::atoom::store::v1alpha1::{ItemServiceClient, Put, QueryRequest, TransactRequest};
use atoom_store_memory::MemoryEngine;
use aws_lc_rs::agreement::{self, ECDH_P384, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::digest::{SHA384, digest};
use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use aws_lc_rs::rand;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use buffa::Message as _;
use buffa_types::google::protobuf::Timestamp;
use common::{BOUNDARY, Parts, put_raw};
use connectrpc::Router;
use connectrpc::error::ErrorCode;
use sluis_backup::pair::{
    AgreeError, DATA_KEY_FORM, DATA_KEY_ITEM_FORM, PairKey, PairRecipient, open_pair,
};
use sluis_backup::sluis::{LABELS, SCHEMA_VERSION, backed_up_kinds};
use sluis_backup::{
    About, ArchiveKey, Builder, Error, Identity, Item, Labels, Recipient, Stanza, wrap_for,
};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::{DataKeyWrap, KeyRevocation};
use sluis_proto::sluis::store::v2alpha1::{MaintenanceMode, MaintenanceState};
use sluis_store::revocation::thumbprint_label;
use store::config::rules::SetRules;
use store::restore::plan::{Plan, Request, plan};
use store::restore::source::Folder;
use store::restore::target::{self, Target};
use zeroize::Zeroizing;

const RELEASE: &str = "v2.0.0";
const NAME: &str = "0000000001-ab.sluis-backup";
const PAST: &str = "2020-01-01T00:00:00Z";

/// The clock of a plan, in seconds: after [`PAST`].
const NOW: u64 = 1_900_000_000;

/// What agrees with the P-384 half of a pair.
type Agree = Box<dyn Fn(&[u8; 97]) -> Result<Zeroizing<Vec<u8>>, AgreeError>>;

/// A recipient's pair in software, made for one test. It does not come from the program, which reads only its file.
struct Key {
    seed: [u8; 64],
    /// The private key of the P-384 half, big-endian.
    scalar: Vec<u8>,
    pair: PairKey<Agree>,
    recipient: PairRecipient,
}

impl Key {
    fn new() -> Self {
        let mut seed = [0; 64];
        rand::fill(&mut seed).unwrap();
        let private = PrivateKey::generate(&ECDH_P384).unwrap();
        let scalar: EcPrivateKeyBin<'_> = private.as_be_bytes().unwrap();
        Self::of(seed, scalar.as_ref())
    }

    fn of(seed: [u8; 64], scalar: &[u8]) -> Self {
        let private = PrivateKey::from_private_key(&ECDH_P384, scalar).unwrap();
        let point = private.compute_public_key().unwrap();
        let agree: Agree = Box::new(move |peer| {
            let peer = UnparsedPublicKey::new(&ECDH_P384, peer);
            agreement::agree(&private, peer, AgreeError::from("no agreement"), |secret| {
                Ok(Zeroizing::new(secret.to_vec()))
            })
        });
        let pair = PairKey::new(&seed, point.as_ref(), agree).unwrap();
        let recipient = PairRecipient::from_bytes(pair.public().as_bytes()).unwrap();
        Self {
            seed,
            scalar: scalar.to_vec(),
            pair,
            recipient,
        }
    }

    fn label(&self) -> String {
        self.recipient.label().to_owned()
    }

    /// Both public halves in one piece.
    fn public(&self) -> Vec<u8> {
        self.pair.public().as_bytes().to_vec()
    }

    /// The content of its file, as `--identity` takes it.
    fn file(&self) -> String {
        let b64 = |of: &[u8]| STANDARD.encode(of);
        let public = self.pair.public();
        format!(
            "{{\"mlkem1024\":\"{}\",\"mlkem1024_seed\":\"{}\",\"p384\":\"{}\",\"p384_private\":\"{}\",\"version\":1}}",
            b64(public.mlkem1024()),
            b64(&self.seed),
            b64(public.p384()),
            b64(&self.scalar),
        )
    }
}

/// The thumbprint of a key that nobody has: 32 random octets, as RFC 7638 writes them.
fn thumbprint() -> String {
    let mut of = [0; 32];
    rand::fill(&mut of).unwrap();
    URL_SAFE_NO_PAD.encode(of)
}

impl Identity for Key {
    fn open(
        &self,
        labels: &Labels,
        stanza: &Stanza,
        boundary: &str,
    ) -> Result<Option<ArchiveKey>, Error> {
        if !self.recipient.is_recipient_of(stanza) {
            return Ok(None);
        }
        open_pair(labels, stanza, boundary, &self.pair).map(Some)
    }
}

/// The value of a data key wrap for a pair that stands under `id`: whole as far as a plan sees it, and with `inside` in place
/// of a wrapped key, so that nothing opens it.
fn wrap_value(id: &str, inside: &[u8]) -> Vec<u8> {
    let mut parts = id.rsplitn(4, '/');
    let (maker, label) = (parts.next().unwrap(), parts.next().unwrap());
    let generation = parts.next().unwrap();
    let purpose = parts.next().unwrap().split('/').next().unwrap();
    let mut wrapped_key = inside.to_vec();
    wrapped_key.resize(48, 0);
    DataKeyWrap {
        purpose: purpose.to_owned(),
        generation: generation.parse().unwrap(),
        recipient: label.to_owned(),
        maker: maker.to_owned(),
        ephemeral_public: vec![4; 1665],
        wrapped_key,
        form: DATA_KEY_FORM.to_owned(),
        ..DataKeyWrap::default()
    }
    .encode_to_vec()
}

/// The value of the item of a data key that stands at `address`, with a check that nothing here can compare.
fn key_value(address: &str) -> Vec<u8> {
    let mut parts = address.splitn(4, '/').nth(3).unwrap().split('/');
    DataKeyWrap {
        purpose: parts.next().unwrap().to_owned(),
        generation: parts.next_back().unwrap().parse().unwrap(),
        form: DATA_KEY_ITEM_FORM.to_owned(),
        check: vec![9; 48],
        ..DataKeyWrap::default()
    }
    .encode_to_vec()
}

/// What an archive of a test holds, and what its manifest says.
struct Content {
    boundary: &'static str,
    release: &'static str,
    schema: &'static str,
    kinds: Vec<String>,
    items: BTreeMap<String, Vec<Item>>,
}

impl Default for Content {
    fn default() -> Self {
        Self {
            boundary: BOUNDARY,
            release: RELEASE,
            schema: SCHEMA_VERSION,
            kinds: backed_up_kinds(),
            items: BTreeMap::new(),
        }
    }
}

impl Content {
    fn with(items: &[(&str, &str, Option<&str>)]) -> Self {
        let mut c = Self::default();
        for (tenant_id, value, expires) in items {
            let mut parts = tenant_id.splitn(3, '/');
            let (tenant, kind, id) = (
                parts.next().unwrap(),
                parts.next().unwrap(),
                parts.next().unwrap(),
            );
            // A sealed kind is given an envelope of its own purpose with the value behind it, or a plan refuses it.
            let sealed =
                sluis_registry::kind_by_segment(kind).is_some_and(|k| k.treatment == "sealed");
            let mut bytes = if sealed {
                common::sealed_for(kind)
            } else {
                Vec::new()
            };
            if kind == "data-key-wrap" {
                bytes = wrap_value(id, value.as_bytes());
            } else {
                bytes.extend_from_slice(value.as_bytes());
            }
            c.items.entry(kind.to_owned()).or_default().push(Item {
                address: format!("{BOUNDARY}/{tenant}/{kind}/{id}"),
                version: 3,
                value: bytes,
                expires_at: expires.map(str::to_owned),
                indexes: Vec::new(),
            });
        }
        // Each data key has its own item beside its wraps.
        let wraps = c.items.entry("data-key-wrap".to_owned()).or_default();
        let keys: BTreeSet<String> = wraps
            .iter()
            .filter_map(|i| Some(i.address.rsplitn(3, '/').nth(2)?.to_owned()))
            .collect();
        wraps.extend(keys.into_iter().map(|address| Item {
            version: 3,
            value: key_value(&address),
            expires_at: None,
            indexes: Vec::new(),
            address,
        }));
        for of_kind in c.items.values_mut() {
            of_kind.sort_by(|a, b| a.address.cmp(&b.address));
        }
        c
    }

    fn write(&self, to: &Key, reverse: bool) -> Vec<u8> {
        self.write_for(&[&to.recipient], reverse)
    }

    fn write_for(&self, to: &[&dyn Recipient], reverse: bool) -> Vec<u8> {
        let mut b = Builder::new(
            LABELS,
            self.boundary,
            self.kinds.clone(),
            Cursor::new(Vec::new()),
        )
        .unwrap();
        let mut order = self.kinds.clone();
        if reverse {
            order.reverse();
        }
        for kind in &order {
            b.kind(kind).unwrap();
            for item in self.items.get(kind).into_iter().flatten() {
                b.item(item).unwrap();
            }
        }
        let key = ArchiveKey::generate().unwrap();
        let wraps = wrap_for(&LABELS, &key, self.boundary, to).unwrap();
        let about = About {
            release: self.release.to_owned(),
            created_at: "2026-12-24T17:00:00Z".to_owned(),
            read_until: "2026-12-24T17:00:01Z".to_owned(),
            config_digest: hex(digest(&SHA384, b"another config").as_ref()),
            schema_version: self.schema.to_owned(),
        };
        let mut out = Vec::new();
        b.seal(about, key, wraps, &mut out).unwrap();
        out
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha384(bytes: &[u8]) -> String {
    hex(digest(&SHA384, bytes).as_ref())
}

/// A target of the local installation whose `KeyPlan` lists a node's pair and the recovery pair of its `BackupPlan`.
struct World {
    /// The name of the installation that is restored into.
    boundary: &'static str,
    parts: Parts,
    node: Key,
    recovery: Key,
    /// The key the archives of a test are made for.
    operator: Key,
    folder: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let (parts, node, recovery) = (Parts::new(), Key::new(), Key::new());
        let w = World {
            boundary: BOUNDARY,
            parts,
            node,
            recovery,
            operator: Key::new(),
            folder: tempfile::tempdir().unwrap(),
        };
        w.key_plan(&[&w.node], &[&w.recovery]);
        w.backup_plan(&w.recovery);
        w
    }

    /// Sets the nodes and the recovery keys of the `KeyPlan`, which are its recipients in this order.
    fn key_plan(&self, nodes: &[&Key], recovery: &[&Key]) {
        self.key_plan_of(nodes, recovery, &[nodes, recovery].concat());
    }

    /// [`World::key_plan`], with the recipients in another order.
    fn key_plan_of(&self, nodes: &[&Key], recovery: &[&Key], recipients: &[&Key]) {
        let labels: Vec<_> = recipients.iter().map(|k| k.label()).collect();
        let public = |of: &[&Key]| -> Vec<String> {
            of.iter().map(|k| STANDARD.encode(k.public())).collect()
        };
        self.parts.docs.edit("key-plan", |v| {
            v["default"]["recipients"] = labels.into();
            v["default"]["node_keys"] = public(nodes).into();
            v["default"]["recovery_keys"] = public(recovery).into();
        });
    }

    /// Sets the recovery key of the `BackupPlan`.
    fn backup_plan(&self, recovery: &Key) {
        let recovery = STANDARD.encode(recovery.public());
        self.parts.docs.edit("backup-plan", |v| {
            v["default"]["recipients"][1]["public_key"] = recovery.into();
        });
    }

    async fn target(&self) -> Target {
        let p = &self.parts;
        let source = atoom_socket::in_process(
            atoom_source_file::service::Service(
                atoom_source_file::Dir::open(p.docs.path()).unwrap(),
            )
            .router(),
        );
        let secrets = atoom_socket::in_process(Arc::clone(&p.secrets).register(Router::new()));
        let durable = atoom_socket::in_process(p.durable.clone().router());
        let temp = atoom_socket::in_process(p.temp.clone().router());
        let config = target::load(
            self.boundary,
            Binding::new(durable.clone()).allow_lossy_for_durable(),
            Binding::new(temp.clone()),
            source,
            secrets,
        )
        .await
        .unwrap();
        Target {
            boundary: self.boundary.to_owned(),
            durable,
            temp,
            config,
        }
    }

    fn put_archive(&self, boundary: &str, archive: &[u8]) {
        let dir = self.folder.path().join(boundary);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(NAME), archive).unwrap();
    }

    /// Plans `archive` with `identity`, expecting the digest `expect`, at the time `now`.
    async fn plan_with(
        &self,
        archive: &[u8],
        identity: &dyn Identity,
        expect: &str,
        now: u64,
    ) -> anyhow::Result<Plan> {
        let target = self.target().await;
        self.plan_on(&target, archive, identity, expect, now).await
    }

    /// [`World::plan_with`] over a target that was loaded before.
    async fn plan_on(
        &self,
        target: &Target,
        archive: &[u8],
        identity: &dyn Identity,
        expect: &str,
        now: u64,
    ) -> anyhow::Result<Plan> {
        self.put_archive(self.boundary, archive);
        let folder = Folder::new(PathBuf::from(self.folder.path()));
        plan(
            target,
            &Request {
                source: &folder,
                archive: None,
                identity,
                expect_sha384: expect,
                release: RELEASE,
                now: UNIX_EPOCH + Duration::from_secs(now),
                prepared: None,
                without: &BTreeSet::new(),
            },
        )
        .await
    }

    async fn plan_of(&self, archive: &[u8]) -> anyhow::Result<Plan> {
        self.plan_with(archive, &self.operator, &sha384(archive), NOW)
            .await
    }

    async fn plan(&self, content: &Content) -> anyhow::Result<Plan> {
        self.plan_of(&content.write(&self.operator, false)).await
    }

    /// Everything both stores hold, as the port shows it.
    async fn held(&self) -> Vec<(Vec<u8>, Vec<u8>, u64)> {
        let mut out = held(&self.parts.durable).await;
        out.extend(held(&self.parts.temp).await);
        out
    }
}

async fn held(engine: &MemoryEngine) -> Vec<(Vec<u8>, Vec<u8>, u64)> {
    let c = atoom_socket::in_process(engine.clone().router());
    ItemServiceClient::new(c.transport(), c.config())
        .query(QueryRequest {
            page_size: 500,
            linearizable: true,
            ..QueryRequest::default()
        })
        .await
        .unwrap()
        .into_owned()
        .items
        .into_iter()
        .map(|i| (i.key, i.value, i.version))
        .collect()
}

/// The words of a refusal; anything else than a refusal fails the test.
#[track_caller]
fn refusal(r: anyhow::Result<Plan>) -> String {
    let e = match r {
        Ok(p) => panic!("a plan was made: {}", p.to_text()),
        Err(e) => e,
    };
    assert!(e.downcast_ref::<Refused>().is_some(), "{e:?}");
    e.to_string()
}

fn row<'a>(p: &'a Plan, kind: &str) -> &'a store::restore::plan::Row {
    p.kinds.iter().find(|r| r.kind == kind).unwrap()
}

// ---- the vectors ----

fn vectors() -> (PathBuf, serde_json::Value) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kits/conformance/backup");
    let v = serde_json::from_slice(&std::fs::read(dir.join("archive-vectors.json")).unwrap());
    (dir, v.unwrap())
}

fn vector_archives(dir: &std::path::Path, v: &serde_json::Value) -> BTreeMap<String, Vec<u8>> {
    v["archives"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            let bytes = match a["file"].as_str() {
                Some(f) => std::fs::read(dir.join(f)).unwrap(),
                None => STANDARD.decode(a["base64"].as_str().unwrap()).unwrap(),
            };
            (a["name"].as_str().unwrap().to_owned(), bytes)
        })
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector_key(v: &serde_json::Value, name: &str) -> Key {
    let member = |of: &str| unhex(v["keys"][name][of].as_str().unwrap());
    Key::of(
        member("mlkem1024_seed").try_into().unwrap(),
        &member("private"),
    )
}

/// The golden vectors are vectors of the format: their values are no envelopes, a person has indexes there that the kind
/// does not declare and a version above what a driver takes, and their revocation is no message. So they open and pass
/// every check of a plan but the last one, what the store would take, which says so.
///
/// verifies: REQ-BACKUP-003, REQ-BACKUP-043, REQ-BACKUP-069
#[tokio::test]
async fn the_golden_archives_open_and_are_refused_only_for_what_the_store_would_not_take() {
    let (dir, v) = vectors();
    let archives = vector_archives(&dir, &v);
    for name in ["small", "written-by-rust"] {
        let w = World::new();
        let archive = &archives[name];
        let why = refusal(
            w.plan_with(archive, &vector_key(&v, "restore"), &sha384(archive), NOW)
                .await,
        );
        assert!(
            why.starts_with("the archive holds items that the store would refuse")
                && why.ends_with("by kind: key-revocation 1, person 2"),
            "{name}: {why}"
        );
        assert!(w.held().await.is_empty());
    }
}

/// verifies: REQ-BACKUP-043, REQ-BACKUP-069
#[tokio::test]
async fn a_good_archive_is_planned_against_an_empty_target() {
    let w = World::new();
    let thumbprint = thumbprint();
    let id = format!("kid/{}", thumbprint_label(&thumbprint).unwrap());
    let revocation = KeyRevocation {
        target_kind: "kid".to_owned(),
        target: thumbprint,
        reason_code: "drill".to_owned(),
        revoked_at: Some(Timestamp {
            seconds: 1,
            ..Timestamp::default()
        })
        .into(),
        ..KeyRevocation::default()
    };
    let mut content = Content::with(&[
        ("acme/person/a", "one", None),
        ("zed/person/b", "two", None),
    ]);
    content.items.insert(
        "key-revocation".to_owned(),
        vec![Item {
            address: format!("{BOUNDARY}/-/key-revocation/{id}"),
            version: 1,
            value: revocation.encode_to_vec(),
            expires_at: None,
            indexes: Vec::new(),
        }],
    );
    let p = w.plan(&content).await.unwrap();
    assert_eq!(p.kinds.len(), backed_up_kinds().len());
    assert_eq!(row(&p, "person").items, 2);
    assert_eq!(row(&p, "person").tenants, 2);
    assert_eq!(row(&p, "key-revocation").items, 1);
    assert_eq!(row(&p, "tombstone").items, 0);
    assert!(row(&p, "tombstone").in_archive);
    assert!(!p.resume);
    // Withdrawals come after the values they take back.
    let at = |k: &str| p.kinds.iter().position(|r| r.kind == k).unwrap();
    assert!(at("data-key-wrap") < at("person") && at("person") < at("key-revocation"));
    assert!(w.held().await.is_empty());
}

/// What is said of an archive with a recipient that is a P-384 key alone.
const OLDER_ARCHIVE: &str =
    "the archive was made by an older release: restore it with the store program of that release";

/// An archive of an older release is among them, and is refused by name.
///
/// verifies: REQ-BACKUP-003, REQ-BACKUP-044
#[tokio::test]
async fn each_refused_vector_is_refused() {
    let (dir, v) = vectors();
    let archives = vector_archives(&dir, &v);
    let (mut refused, mut older) = (0, 0);
    // One target for every case: a plan writes nothing to it.
    let w = World::new();
    let target = w.target().await;
    for case in v["cases"].as_array().unwrap() {
        if case["want"].is_null() {
            continue;
        }
        let mut bytes = Vec::new();
        for part in case["parts"].as_array().into_iter().flatten() {
            if let Some(of) = part["of"].as_str() {
                let at = |k: &str| usize::try_from(part[k].as_u64().unwrap_or(0)).unwrap();
                bytes.extend_from_slice(&archives[of][at("from")..at("to")]);
            }
            bytes.extend(unhex(part["hex"].as_str().unwrap_or_default()));
        }
        let key = vector_key(&v, case["key"].as_str().unwrap());
        let why = refusal(w.plan_on(&target, &bytes, &key, &sha384(&bytes), NOW).await);
        assert!(!why.contains("SHA-384 that"), "{}: {why}", case["name"]);
        if case["want"] == "older-method" {
            assert_eq!(why, OLDER_ARCHIVE, "{}", case["name"]);
            older += 1;
        }
        refused += 1;
    }
    assert!(refused > 50, "{refused}");
    assert!(older > 3, "{older}");
    assert!(w.held().await.is_empty());
}

// ---- the digest ----

/// verifies: REQ-BACKUP-043
#[tokio::test]
async fn the_plan_digest_depends_on_no_clock_and_no_order() {
    let content = Content::with(&[
        ("acme/person/a", "one", None),
        ("acme/person/b", "two", Some(PAST)),
        ("zed/person/c", "three", None),
    ]);
    let w = World::new();
    let archive = content.write(&w.operator, false);
    let digest = sha384(&archive);
    let before = w
        .plan_with(&archive, &w.operator, &digest, 1_000_000_000)
        .await
        .unwrap();
    let after = w
        .plan_with(&archive, &w.operator, &digest, NOW)
        .await
        .unwrap();
    assert_eq!(before.digest, after.digest);
    // What has expired is told, and is no part of the digest.
    assert_eq!(row(&before, "person").expired, 0);
    assert_eq!(row(&after, "person").expired, 1);
    assert_eq!(
        row(&before, "person").expected_sha384,
        row(&before, "person").sha384
    );
    assert_ne!(
        row(&after, "person").expected_sha384,
        row(&after, "person").sha384
    );

    // The KeyPlan in another order is the same plan; another KeyPlan is not.
    w.key_plan_of(&[&w.node], &[&w.recovery], &[&w.recovery, &w.node]);
    let turned = w
        .plan_with(&archive, &w.operator, &digest, NOW)
        .await
        .unwrap();
    assert_eq!(turned.digest, after.digest);
    w.key_plan(&[&w.node], &[]);
    let other = w
        .plan_with(&archive, &w.operator, &digest, NOW)
        .await
        .unwrap();
    assert_ne!(other.digest, after.digest);

    // The kinds added in another order give the same rows.
    let reversed = w.plan_of(&content.write(&w.operator, true)).await.unwrap();
    assert_eq!(reversed.kinds, other.kinds);
}

// ---- the refusals ----

/// verifies: REQ-BACKUP-069
#[tokio::test]
async fn an_archive_with_another_digest_than_the_one_given_is_refused() {
    let w = World::new();
    let archive = Content::default().write(&w.operator, false);
    let why = refusal(
        w.plan_with(&archive, &w.operator, &sha384(b"another"), NOW)
            .await,
    );
    assert!(why.contains("--expect-sha384"), "{why}");
}

/// verifies: REQ-BACKUP-010
#[tokio::test]
async fn an_archive_of_another_boundary_is_refused() {
    let w = World::new();
    let content = Content {
        boundary: "prod",
        ..Content::default()
    };
    let why = refusal(w.plan(&content).await);
    assert!(why.contains("another boundary"), "{why}");
}

/// verifies: REQ-BACKUP-010
#[tokio::test]
async fn an_unknown_schema_version_an_unknown_kind_and_a_newer_release_are_refused() {
    let w = World::new();
    let content = Content {
        schema: "v3alpha1",
        ..Content::default()
    };
    let why = refusal(w.plan(&content).await);
    assert!(why.contains("schema version v3alpha1"), "{why}");

    let mut content = Content::default();
    content.kinds.push("session".to_owned());
    let why = refusal(w.plan(&content).await);
    assert!(why.contains("the kind session"), "{why}");

    for (release, newer) in [
        ("v2.0.1", true),
        ("v2.1.0-alpha.1", true),
        ("v2.0.0", false),
        ("v2.0.0-alpha.3", false),
        ("1.9.0", false),
    ] {
        let content = Content {
            release,
            ..Content::default()
        };
        match w.plan(&content).await {
            Ok(_) => assert!(!newer, "{release}"),
            Err(e) => assert!(
                newer && e.to_string().contains("is newer than"),
                "{release}: {e}"
            ),
        }
    }
    let content = Content {
        release: "next",
        ..Content::default()
    };
    assert!(refusal(w.plan(&content).await).contains("is not a version"));
}

/// The address of the wrap that a pair made for itself.
fn wrap(tenant: &str, name: &str, key: &Key) -> String {
    let label = key.label();
    format!("{tenant}/data-key-wrap/{name}/1/{label}/{label}")
}

/// verifies: REQ-BACKUP-011
#[tokio::test]
async fn a_data_key_that_only_the_recovery_key_opens_is_refused() {
    let w = World::new();
    let node = wrap("acme", "data", &w.node);
    let recovery = wrap("acme", "data", &w.recovery);
    let grant = wrap("-", "grant", &w.node);
    let store_key = wrap("-", "secret/dev", &w.node);
    let ok = Content::with(&[
        (&node, "w", None),
        (&recovery, "w", None),
        (&grant, "w", None),
        (&store_key, "w", None),
    ]);
    let p = w.plan(&ok).await.unwrap();
    assert_eq!(
        p.data_keys,
        BTreeMap::from([
            ("data".to_owned(), 1),
            ("grant".to_owned(), 1),
            ("secret".to_owned(), 1),
        ])
    );

    let chain = wrap("acme", "chain", &w.recovery);
    let other = wrap("zed", "data", &Key::new());
    let closed = Content::with(&[(&node, "w", None), (&chain, "w", None), (&other, "w", None)]);
    let why = refusal(w.plan(&closed).await);
    assert!(
        why.starts_with("data keys with no wrap") && why.ends_with(": acme/chain/1, zed/data/1"),
        "{why}"
    );

    // Without a BackupPlan the recovery key cannot be told from a node's.
    w.parts.docs.set("backup-plan", b"{}");
    let why = refusal(w.plan(&ok).await);
    assert!(why.contains("no BackupPlan"), "{why}");
    assert!(w.held().await.is_empty());
}

/// verifies: REQ-BACKUP-010
#[tokio::test]
async fn a_kv_item_of_a_store_that_the_target_does_not_configure_is_refused() {
    let w = World::new();
    let ok = Content::with(&[
        ("-/kv-secret/dev.abc", "s", None),
        ("-/kv-version/dev.abc.1", "v", None),
    ]);
    w.plan(&ok).await.unwrap();
    let lost = Content::with(&[
        ("-/kv-secret/payroll.abc", "s", None),
        ("-/kv-version/payroll.abc.1", "v", None),
        ("-/kv-version/dev.abc.1", "v", None),
    ]);
    let why = refusal(w.plan(&lost).await);
    assert!(
        why.starts_with("2 items") && !why.contains("payroll"),
        "{why}"
    );
}

/// verifies: REQ-BACKUP-067
#[tokio::test]
async fn a_target_that_holds_an_item_is_refused_and_left_as_it_is() {
    for (durable, key) in [
        (true, "dev/acme/person/p1"),
        (false, "dev/-/replay-guard/r1"),
    ] {
        let w = World::new();
        let engine = if durable {
            &w.parts.durable
        } else {
            &w.parts.temp
        };
        put_raw(engine, key, b"held").await;
        let before = w.held().await;
        let why = refusal(w.plan(&Content::default()).await);
        let class = if durable { "durable" } else { "temp" };
        assert!(
            why.ends_with(&format!("its {class} store holds items")),
            "{why}"
        );
        assert_eq!(w.held().await, before);
    }
}

/// An item past its expiry is absent to every read of the store port (atoom's store port, "Time to live"), so a target
/// whose only item has expired is empty to a plan. A restore that came to write at its address would be told `TAKEN`.
///
/// verifies: REQ-BACKUP-067
#[tokio::test]
async fn an_expired_item_is_absent_and_the_target_is_empty() {
    let w = World::new();
    let c = atoom_socket::in_process(w.parts.durable.clone().router());
    ItemServiceClient::new(c.transport(), c.config())
        .transact(TransactRequest {
            puts: vec![Put {
                key: b"dev/acme/person/p1".to_vec(),
                value: b"old".to_vec(),
                expires_at: Timestamp {
                    seconds: 1,
                    ..Timestamp::default()
                }
                .into(),
                ..Put::default()
            }],
            ..TransactRequest::default()
        })
        .await
        .unwrap();
    assert!(!w.plan(&Content::default()).await.unwrap().resume);
}

// ---- maintenance ----

fn mode(state: MaintenanceState, plan_digest: &str) -> Vec<u8> {
    MaintenanceMode {
        state: state.into(),
        plan_digest: plan_digest.to_owned(),
        ..MaintenanceMode::default()
    }
    .encode_to_vec()
}

/// verifies: REQ-BACKUP-067
#[tokio::test]
async fn a_restore_of_the_same_plan_is_a_resume_and_of_another_is_refused() {
    let restoring = MaintenanceState::MAINTENANCE_STATE_RESTORING;
    let item = "dev/-/maintenance-mode/default";
    let content = Content::with(&[("acme/person/a", "one", None)]);
    let first = World::new();
    let archive = content.write(&first.operator, false);
    let digest = first.plan_of(&archive).await.unwrap().digest;

    // The same archive, target and node keys, with a part written.
    let w = first;
    put_raw(&w.parts.durable, item, &mode(restoring, &digest)).await;
    put_raw(&w.parts.durable, "dev/acme/person/a", b"one").await;
    let before = w.held().await;
    let p = w.plan_of(&archive).await.unwrap();
    assert!(p.resume && p.digest == digest);
    assert!(p.to_text().contains("a resume"));
    assert_eq!(p.to_json()["target"]["state"], "restoring");
    assert_eq!(w.held().await, before);

    for (bytes, words) in [
        (mode(restoring, "0"), "of another plan"),
        (
            mode(MaintenanceState::MAINTENANCE_STATE_OPEN, "0"),
            "no restore under way",
        ),
        (vec![0xff, 0xff], "no restore under way"),
    ] {
        let w = World::new();
        put_raw(&w.parts.durable, item, &bytes).await;
        let before = w.held().await;
        let why = refusal(w.plan(&content).await);
        assert!(why.contains(words), "{why}");
        assert_eq!(w.held().await, before);
    }
}

// ---- what is printed ----

/// verifies: REQ-BACKUP-043
#[tokio::test]
async fn a_kind_the_archive_lacks_is_listed_as_empty() {
    let mut content = Content::default();
    content.kinds.retain(|k| k != "person");
    let w = World::new();
    let p = w.plan(&content).await.unwrap();
    let person = row(&p, "person");
    assert!(!person.in_archive && person.items == 0);
    assert!(
        p.to_text()
            .contains("  person: empty (not in the archive)\n")
    );
    assert!(
        p.to_text()
            .contains("warning: the config of the target differs")
    );
}

/// verifies: REQ-BACKUP-043
#[tokio::test]
async fn the_output_holds_no_value_no_tenant_and_no_person() {
    let w = World::new();
    let wrapped = wrap("tenant-seeded", "data", &w.node);
    let content = Content::with(&[
        (
            "tenant-seeded/person/person-seeded",
            "value-seeded",
            Some(PAST),
        ),
        ("-/kv-secret/dev.path-seeded", "value-seeded", None),
        (&wrapped, "value-seeded", None),
    ]);
    let p = w.plan(&content).await.unwrap();
    let out = format!("{}{}", p.to_text(), p.to_json());
    println!("{}", p.to_text());
    for seeded in ["seeded", &STANDARD.encode("value-seeded")] {
        assert!(!out.contains(seeded), "{seeded}");
    }
    assert!(out.contains(&p.digest));
}

// ---- the block of the command ----

/// The block the command hosts has no write: not an operation of `Write`, and not `Restore`.
///
/// verifies: REQ-BACKUP-043
#[tokio::test]
async fn the_block_of_the_command_refuses_every_write() {
    use atoom_blocks_state::atoom::state::v1alpha1::{
        Address, Item as StateItem, Operation, RestoreRequest, Verb, WriteRequest,
    };
    let w = World::new();
    let p = &w.parts;
    let source = atoom_socket::in_process(
        atoom_source_file::service::Service(atoom_source_file::Dir::open(p.docs.path()).unwrap())
            .router(),
    );
    let o = target::options(
        BOUNDARY,
        Binding::new(atoom_socket::in_process(p.durable.clone().router()))
            .allow_lossy_for_durable(),
        Binding::new(atoom_socket::in_process(p.temp.clone().router())),
        source,
        atoom_socket::in_process(Arc::clone(&p.secrets).register(Router::new())),
        SetRules::new(BOUNDARY),
    )
    .unwrap();
    let block = Arc::new(Box::pin(atoom_blocks_state::start(o)).await.unwrap());
    let c = atoom_socket::in_process(Arc::clone(&block).register(Router::new()));
    let client = StateServiceClient::new(c.transport(), c.config());
    let address = Address {
        tenant: "acme".into(),
        kind: "person".into(),
        id: "p1".into(),
        ..Address::default()
    };
    for verb in [Verb::CREATE, Verb::UPDATE, Verb::DELETE, Verb::APPLY] {
        let request = WriteRequest {
            operations: vec![Operation {
                verb: verb.into(),
                address: address.clone().into(),
                value: common::sealed(),
                if_version: u64::from(verb == Verb::UPDATE || verb == Verb::DELETE),
                ..Operation::default()
            }],
            ..WriteRequest::default()
        };
        let e = client.write(request).await.expect_err("refused");
        assert_eq!(e.code, ErrorCode::PermissionDenied, "{e:?}");
    }
    let request = RestoreRequest {
        items: vec![StateItem {
            address: address.into(),
            version: 1,
            value: common::sealed(),
            ..StateItem::default()
        }],
        ..RestoreRequest::default()
    };
    let e = client.restore(request).await.expect_err("refused");
    assert_eq!(e.code, ErrorCode::PermissionDenied, "{e:?}");
    assert!(w.held().await.is_empty());
}
