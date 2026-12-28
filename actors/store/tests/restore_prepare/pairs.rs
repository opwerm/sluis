//! A restore with pairs of an ML-KEM-1024 and a P-384 key (ADR 0101): an archive of pairs, an older archive for a node
//! with a pair, and a store that has older and pair wraps side by side. Each goes through `prepare`, `plan` and `apply`,
//! and every data key is then opened with the new node's pair. Then what is refused.

use std::collections::BTreeSet;
use std::time::{Duration, UNIX_EPOCH};

use atoom_store_memory::MemoryEngine;
use aws_lc_rs::agreement::{self, ECDH_P384, UnparsedPublicKey};
use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use sluis_backup::pair::{
    AgreeError, PairKey, PairRecipient, open_data_key_with_pair, wrap_data_key_for_pair,
};
use sluis_backup::{Identity, Recipient};
use store::restore::input::{Added, FORMAT, FORMAT_PAIRS, MAX, MAX_PAIRS};
use store::restore::plan::{self, Plan};
use store::restore::prepare::NodeKey;
use store::restore::prepared::Prepared;

use super::super::restore_apply::{Audit, run_with};
use super::super::{NOW, refusal};
use super::*;

const PAIR: &str = "atoom-key-pair-v1";

/// What agrees with the P-384 half of a pair.
type Agree = Box<dyn Fn(&[u8; 97]) -> Result<Zeroizing<Vec<u8>>, AgreeError>>;

/// The private key of a P-384 key, 48 octets.
fn scalar(of: &Key) -> Vec<u8> {
    let private: EcPrivateKeyBin<'_> = of.0.as_be_bytes().unwrap();
    private.as_ref().to_vec()
}

/// A pair in software, made for one test. It does not come from the program, which reads only its file.
pub(super) struct Pair {
    seed: [u8; 64],
    half: Key,
    key: PairKey<Agree>,
    pub(super) recipient: PairRecipient,
}

impl Pair {
    fn new() -> Self {
        Self::over(&Key::new())
    }

    /// A pair whose P-384 half is this key: a board that had the key before it had a pair.
    pub(super) fn over(half: &Key) -> Self {
        let mut seed = [0; 64];
        aws_lc_rs::rand::fill(&mut seed).unwrap();
        Self::of(seed, half)
    }

    pub(super) fn of(seed: [u8; 64], half: &Key) -> Self {
        let copy = || PrivateKey::from_private_key(&ECDH_P384, &scalar(half)).unwrap();
        let private = copy();
        let agree: Agree = Box::new(move |peer| {
            let peer = UnparsedPublicKey::new(&ECDH_P384, peer);
            agreement::agree(&private, peer, AgreeError::from("no agreement"), |secret| {
                Ok(Zeroizing::new(secret.to_vec()))
            })
        });
        let half = Key(copy());
        let point = half.0.compute_public_key().unwrap();
        let key = PairKey::new(&seed, point.as_ref(), agree).unwrap();
        let recipient = PairRecipient::from_bytes(key.public().as_bytes()).unwrap();
        Self {
            seed,
            half,
            key,
            recipient,
        }
    }

    pub(super) fn label(&self) -> String {
        self.recipient.label().to_owned()
    }

    fn public(&self) -> Vec<u8> {
        self.key.public().as_bytes().to_vec()
    }

    /// The content of its file.
    fn file(&self) -> String {
        let b64 = |of: &[u8]| STANDARD.encode(of);
        let public = self.key.public();
        format!(
            "{{\"mlkem1024\":\"{}\",\"mlkem1024_seed\":\"{}\",\"p384\":\"{}\",\"p384_private\":\"{}\",\"version\":1}}",
            b64(public.mlkem1024()),
            b64(&self.seed),
            b64(public.p384()),
            b64(&scalar(&self.half)),
        )
    }

    /// It, as `prepare`, `plan` and `apply` read it from `--identity`.
    fn held(&self) -> KeyFile {
        let dir = tempfile::tempdir().unwrap();
        // The name says nothing about what the file holds.
        let path = dir.path().join("identity.der");
        std::fs::write(&path, self.file()).unwrap();
        KeyFile::read(&path).unwrap()
    }

    /// The wrap of a data key of [`KEYS`] for it, as key@ writes it.
    pub(super) fn wrap_item(&self, of: usize) -> Item {
        let (_, _, scope, purpose, key) = KEYS[of];
        let to = self.label();
        let made = wrap_data_key_for_pair(
            &self.recipient,
            &DataKey::from_bytes(Zeroizing::new(key)),
            &context(scope, purpose, &to),
        )
        .unwrap();
        item_of(of, &to, PAIR, made.enc, made.wrapped)
    }

    /// Opens a stored wrap for it.
    fn opens(&self, value: &[u8], scope: &str) -> Vec<u8> {
        let held = DataKeyWrap::decode_from_slice(value).unwrap();
        assert_eq!((held.form.as_str(), &held.recipient), (PAIR, &self.label()));
        open_data_key_with_pair(
            &self.key,
            &held.ephemeral_public,
            &held.wrapped_key,
            &context(scope, &held.purpose, &held.recipient),
        )
        .unwrap()
        .as_bytes()
        .to_vec()
    }
}

/// The item of a wrap with these fields, right or wrong.
fn item_of(of: usize, to: &str, form: &str, enc: Vec<u8>, wrapped: Vec<u8>) -> Item {
    let (tenant, name, _, purpose, _) = KEYS[of];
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

/// The wrap in `item`, changed.
fn changed(item: &Item, change: impl FnOnce(&mut DataKeyWrap)) -> Item {
    let mut wrap = DataKeyWrap::decode_from_slice(&item.value).unwrap();
    change(&mut wrap);
    Item {
        value: wrap.encode_to_vec(),
        ..item.clone()
    }
}

/// Sets a `KeyPlan` of pairs.
fn key_plan(w: &World, nodes: &[&Pair], recovery: &[&Pair]) {
    let labels: Vec<String> = nodes.iter().chain(recovery).map(|p| p.label()).collect();
    let keys =
        |of: &[&Pair]| -> Vec<String> { of.iter().map(|p| STANDARD.encode(p.public())).collect() };
    w.parts.docs.edit("key-plan", |v| {
        v["default"]["recipients"] = labels.into();
        v["default"]["node_keys"] = keys(nodes).into();
        v["default"]["recovery_keys"] = keys(recovery).into();
    });
}

/// Sets a `BackupPlan` of pairs.
fn backup_plan(w: &World, restore: &Pair, recovery: &Pair) {
    w.parts.docs.edit("backup-plan", |v| {
        for (i, pair) in [restore, recovery].into_iter().enumerate() {
            v["default"]["recipients"][i]["public_key"] = STANDARD.encode(pair.public()).into();
        }
    });
}

/// A lost node of which the recovery key is a pair, and the two pairs of the new node.
pub(super) struct Case {
    pub(super) lost: Lost,
    pub(super) recovery: Pair,
    lost_node: Pair,
    node: Pair,
    transport: Pair,
}

impl Case {
    /// What the archive has is empty: a test adds the wraps.
    fn new() -> Self {
        let mut lost = Lost::new();
        lost.content = Content::default();
        lost.w.parts.durable = MemoryEngine::new().with_allow_restore(true);
        Self {
            recovery: Pair::over(&lost.w.recovery),
            lost_node: Pair::over(&lost.w.node),
            lost,
            node: Pair::new(),
            transport: Pair::new(),
        }
    }

    /// Every data key has a pair wrap for the recovery key and one for the lost node.
    fn of_pairs() -> Self {
        Self::new().with_pair_wraps()
    }

    /// As [`Case::of_pairs`], with this recovery key.
    pub(super) fn recovered_by(recovery: Pair) -> Self {
        let new = Self::new();
        Self { recovery, ..new }.with_pair_wraps()
    }

    fn with_pair_wraps(mut self) -> Self {
        for of in 0..KEYS.len() {
            let wraps = [self.recovery.wrap_item(of), self.lost_node.wrap_item(of)];
            add(&mut self.lost.content, wraps);
        }
        self
    }

    /// Every data key has the two wraps for P-384 keys.
    fn older() -> Self {
        let mut c = Self::new();
        for of in 0..KEYS.len() {
            let wraps = [
                wrap_item(of, &c.lost.w.recovery),
                wrap_item(of, &c.lost.w.node),
            ];
            add(&mut c.lost.content, wraps);
        }
        c
    }

    /// As [`Case::older`], and the first data key has pair wraps too: the rotation to pairs was not at its end.
    fn both() -> Self {
        let mut c = Self::older();
        let wraps = [c.recovery.wrap_item(0), c.lost_node.wrap_item(0)];
        add(&mut c.lost.content, wraps);
        c
    }

    pub(super) fn archive_for(&self, to: &dyn Recipient) -> Vec<u8> {
        let archive = self.lost.content.write_for(&[to], false);
        self.lost.w.put_archive(BOUNDARY, &archive);
        archive
    }

    pub(super) fn make<K: NodeKey>(
        &self,
        identity: &KeyFile,
        archive: &[u8],
        rewrap: Option<Rewrap<K>>,
    ) -> anyhow::Result<Input> {
        self.lost.w.put_archive(BOUNDARY, archive);
        let folder = Folder::new(PathBuf::from(self.lost.w.folder.path()));
        prepare::prepare(&Request {
            boundary: BOUNDARY,
            source: &folder,
            archive: None,
            identity,
            expect_sha384: &sha384(archive),
            rewrap,
            log: None,
            release: RELEASE,
        })
        .map(|made| made.input)
    }

    pub(super) fn rewrap(&self) -> Rewrap<PairRecipient> {
        let copy = |p: &Pair| PairRecipient::from_bytes(&p.public()).unwrap();
        Rewrap {
            node: copy(&self.node),
            archive: copy(&self.transport),
        }
    }

    /// The two plans after the loss: the new node and the recovery key, all pairs.
    fn replaced(&self) {
        key_plan(&self.lost.w, &[&self.node], &[&self.recovery]);
        backup_plan(&self.lost.w, &Pair::new(), &self.recovery);
    }

    async fn plan(
        &self,
        archive: &[u8],
        identity: &dyn Identity,
        input: Option<&Input>,
        without: &[String],
    ) -> anyhow::Result<Plan> {
        self.lost.w.put_archive(BOUNDARY, archive);
        let target = self.lost.w.target().await;
        let folder = Folder::new(PathBuf::from(self.lost.w.folder.path()));
        plan::plan(
            &target,
            &plan::Request {
                source: &folder,
                archive: None,
                identity,
                expect_sha384: &sha384(archive),
                release: RELEASE,
                now: UNIX_EPOCH + Duration::from_secs(NOW),
                prepared: input.map(document).as_ref(),
                without: &without.iter().cloned().collect(),
            },
        )
        .await
    }

    /// The wraps that the store has, by address, after an `apply` of the plan.
    async fn applied(
        &self,
        archive: &[u8],
        identity: &dyn Identity,
        input: Option<&Input>,
        without: &[String],
    ) -> (Vec<(String, Vec<u8>)>, Vec<serde_json::Value>) {
        let p = self.plan(archive, identity, input, without).await.unwrap();
        let audit = Audit::up().await;
        let left_out: BTreeSet<String> = without.iter().cloned().collect();
        let report = run_with(
            &self.lost.w,
            None,
            archive,
            &p.digest,
            &audit.sock,
            identity,
            input.map(document).as_ref(),
            &left_out,
        )
        .await
        .unwrap();
        assert_eq!(report.withdrawals, p.withdrawals);
        let held = self.lost.w.held().await;
        let wraps = held
            .into_iter()
            .map(|(key, value, _)| (String::from_utf8(key).unwrap(), value))
            .filter(|(key, _)| key.contains("/data-key-wrap/"))
            .collect();
        let facts = audit.facts();
        assert_eq!(facts.len(), 2);
        let facts = facts
            .into_iter()
            .map(|(fact, _)| fact["unmapped"]["sluis"].clone())
            .collect();
        (wraps, facts)
    }

    /// `prepare` with the recovery key, `plan` and `apply` with the pair made on the board: each data key then opens with
    /// the new node's pair, and the wraps of the archive are there as they were.
    async fn goes_round(&self, identity: &KeyFile, archive: &[u8]) -> Input {
        let input = self.make(identity, archive, Some(self.rewrap())).unwrap();
        assert_eq!(input.format, FORMAT_PAIRS);
        assert_eq!(input.identity_thumbprint, identity.name());
        assert_eq!(input.node_thumbprint, Some(self.node.label()));
        assert_eq!(input.add.len(), KEYS.len());
        assert_no_key(&String::from_utf8(input.to_bytes().unwrap()).unwrap());
        // Through a file, as the operator copies it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prepared.json");
        let digest = input.write_new(&path).unwrap();
        assert_eq!(Input::read(&path, &digest).unwrap(), input);

        self.replaced();
        let board = self.transport.held();
        let (held, facts) = self.applied(archive, &board, Some(&input), &[]).await;
        for (tenant, name, scope, _, key) in KEYS {
            let address = format!(
                "{BOUNDARY}/{tenant}/data-key-wrap/{name}/1/{}",
                self.node.label()
            );
            let (_, value) = held.iter().find(|(k, _)| *k == address).unwrap();
            assert_eq!(self.node.opens(value, scope), key);
        }
        let of_archive = &self.lost.content.items["data-key-wrap"];
        for item in of_archive {
            assert!(held.contains(&(item.address.clone(), item.value.clone())));
        }
        assert_eq!(held.len(), of_archive.len() + KEYS.len());
        for fact in &facts {
            assert_eq!(fact["node_thumbprint"], self.node.label());
            assert_eq!(fact["wraps_added"], 3);
        }
        input
    }
}

fn document(input: &Input) -> Prepared {
    Prepared {
        input: input.clone(),
        sha384: sha384(&input.to_bytes().unwrap()),
    }
}

/// verifies: REQ-BACKUP-091
#[tokio::test]
async fn an_archive_of_pairs_is_restored_for_a_new_node() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery.recipient);
    let input = c.goes_round(&c.recovery.held(), &archive).await;
    // The archive key is closed to the pair of the board alone, and to both halves of it.
    let stanza = input.archive_stanza.unwrap();
    assert_eq!(stanza.method(), PAIR);
    assert_eq!(stanza.recipient(), c.transport.label());
    let open = |k: &KeyFile| k.open(&LABELS, &stanza, BOUNDARY).unwrap().is_some();
    assert!(open(&c.transport.held()));
    assert!(!open(&c.node.held()));
    assert!(!open(&held(&c.transport.half)));
}

/// An installation of P-384 keys that is moved to pairs when its node is lost: with the P-384 recovery key, and with the
/// pair that this key became a half of.
///
/// verifies: REQ-BACKUP-091
#[tokio::test]
async fn an_older_archive_is_restored_for_a_node_with_a_pair() {
    let c = Case::older();
    let archive = c.lost.archive();
    c.goes_round(&held(&c.lost.w.recovery), &archive).await;
    let c = Case::older();
    let archive = c.lost.archive();
    c.goes_round(&c.recovery.held(), &archive).await;
}

/// verifies: REQ-BACKUP-091
#[tokio::test]
async fn a_store_with_older_and_pair_wraps_is_restored() {
    let c = Case::both();
    let archive = c.archive_for(&c.recovery.recipient);
    c.goes_round(&c.recovery.held(), &archive).await;
}

/// A node that has its pair wrap already gets none, and a wrap for its P-384 half alone is not one.
#[tokio::test]
async fn a_node_with_a_pair_is_told_by_its_label() {
    let mut c = Case::of_pairs();
    let have = c.node.wrap_item(0);
    add(&mut c.lost.content, [have, wrap_item(1, &c.node.half)]);
    let archive = c.archive_for(&c.recovery.recipient);
    let input = c
        .make(&c.recovery.held(), &archive, Some(c.rewrap()))
        .unwrap();
    let added: Vec<&str> = input.add.iter().map(|a| a.address.as_str()).collect();
    assert_eq!(added.len(), 2);
    assert!(added[0].contains("/mac/") && added[1].contains("/secret/dev/"));
}

/// The document is of the form `/2` when something in it is of a pair, and of `/1` when nothing is.
///
/// verifies: REQ-BACKUP-095
#[tokio::test]
async fn the_form_of_a_document_says_whether_something_in_it_is_of_a_pair() {
    let c = Case::both();
    let older = c.lost.archive();
    let none = None::<Rewrap>;
    // Nothing is wrapped, and the key that read the archive is a P-384 key.
    let input = c.make(&held(&c.lost.w.recovery), &older, none).unwrap();
    assert_eq!(input.format, FORMAT);
    // The same with a pair: its label is in the document.
    let input = c.make(&c.recovery.held(), &older, None::<Rewrap>).unwrap();
    assert_eq!(input.format, FORMAT_PAIRS);

    let archive = c.archive_for(&c.recovery.recipient);
    let good = c
        .make(&c.recovery.held(), &archive, Some(c.rewrap()))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prepared.json");
    let read = |input: &Input| {
        let bytes = input.to_bytes().unwrap();
        std::fs::write(&path, &bytes).unwrap();
        Input::read(&path, &sha384(&bytes))
    };
    // One thing of a pair at a time, in a document that says it has none.
    let bare = Input {
        format: FORMAT.to_owned(),
        identity_thumbprint: c.lost.w.recovery.recipient().thumbprint().to_owned(),
        node_thumbprint: None,
        archive_stanza: None,
        add: Vec::new(),
        ..good.clone()
    };
    assert_eq!(read(&bare).unwrap(), bare);
    for of_a_pair in [
        Input {
            identity_thumbprint: good.identity_thumbprint.clone(),
            ..bare.clone()
        },
        Input {
            node_thumbprint: good.node_thumbprint.clone(),
            ..bare.clone()
        },
        Input {
            archive_stanza: good.archive_stanza.clone(),
            ..bare.clone()
        },
        Input {
            add: good.add[..1].to_vec(),
            ..bare.clone()
        },
    ] {
        let why = words(read(&of_a_pair));
        assert!(
            why.ends_with("restore-input/1, and something in it is of a pair"),
            "{why}"
        );
        let named = Input {
            format: FORMAT_PAIRS.to_owned(),
            ..of_a_pair
        };
        assert_eq!(read(&named).unwrap(), named);
    }
    let why = words(read(&Input {
        format: FORMAT_PAIRS.to_owned(),
        ..bare.clone()
    }));
    assert!(
        why.ends_with("restore-input/2, and nothing in it is of a pair"),
        "{why}"
    );
    let why = words(read(&Input {
        format: "restore-input/3".to_owned(),
        ..good
    }));
    assert!(why.contains("not a document of the form"), "{why}");
}

/// What a wrap takes in an archive and in a document, measured: the largest archive gives a document below the limit. The
/// limit of the older form is as it was, and nothing is written that the board would refuse for its size.
#[tokio::test]
async fn a_document_of_the_largest_archive_is_below_the_limit() {
    let archive_max = 8 << 20;
    assert_eq!((MAX, MAX_PAIRS), (8 << 20, 64 << 20));
    let holder = Key::new();
    let with = |n: usize| {
        let mut content = Content::default();
        let items = (0..n).map(|i| {
            let mut item = wrap_item(0, &holder);
            item.address = item.address.replace("/acme/", &format!("/t{i:05}/"));
            item
        });
        add(&mut content, items);
        content.write(&holder, false).len()
    };
    let older = (with(400) - with(200)) / 200;
    let node = Pair::new();
    let item = node.wrap_item(0);
    let indexes: Vec<(&str, &[u8])> = item
        .indexes
        .iter()
        .map(|i| (i.name.as_str(), i.value.as_slice()))
        .collect();
    let added = Added::new(item.address.clone(), &item.value, &indexes);
    let line = serde_json::to_vec(&added).unwrap().len();
    // The numbers that docs/reference/backup-archive.md gives.
    assert!((540..600).contains(&older), "{older}");
    assert!((2600..2800).contains(&line), "{line}");
    let worst = archive_max / older * (line + 1);
    assert!(worst < usize::try_from(MAX_PAIRS).unwrap(), "{worst}");

    let c = Case::both();
    let archive = c.lost.archive();
    let mut input = c
        .make(&held(&c.lost.w.recovery), &archive, None::<Rewrap>)
        .unwrap();
    input.withhold = (0..90_000)
        .map(|i| format!("{BOUNDARY}/-/kv-secret/dev.{i:080}"))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prepared.json");
    let why = input.write_new(&path).unwrap_err().to_string();
    assert_eq!(why, "the prepared document is larger than 8 MiB");
    assert!(!path.exists());
    let bytes = input.to_bytes().unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let why = words(Input::read(&path, &sha384(&bytes)));
    assert_eq!(why, "the prepared document is larger than 8 MiB");
    // As much is taken when it is of a pair, up to the other limit.
    input.identity_thumbprint = c.recovery.label();
    input.format = FORMAT_PAIRS.to_owned();
    let path = dir.path().join("pairs.json");
    let digest = input.write_new(&path).unwrap();
    assert_eq!(Input::read(&path, &digest).unwrap(), input);
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(MAX_PAIRS + 1).unwrap();
    let why = words(Input::read(&path, &digest));
    assert_eq!(why, "the prepared document is larger than 64 MiB");
}

/// What is closed to pairs is not closed again to a P-384 key alone: not the archive, and not a data key.
///
/// verifies: REQ-BACKUP-094
#[tokio::test]
async fn what_is_closed_to_pairs_gets_no_wrap_for_a_p384_key_alone() {
    let c = Case::both();
    let archive = c.archive_for(&c.recovery.recipient);
    let why = words(c.make(&c.recovery.held(), &archive, Some(c.lost.rewrap())));
    assert!(why.starts_with("the archive is closed to pairs"), "{why}");

    // An archive for P-384 keys, of a store in which each data key has a pair wrap alone.
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery.half.recipient());
    let why = words(c.make(&c.recovery.held(), &archive, Some(c.lost.rewrap())));
    assert!(why.contains("is wrapped for pairs only"), "{why}");
    // Of a store in which each has an older wrap too, that wrap is no worse than the ones that are there.
    let c = Case::both();
    let archive = c.archive_for(&c.recovery.half.recipient());
    c.make(&c.recovery.held(), &archive, Some(c.lost.rewrap()))
        .unwrap();
}

/// The board does not trust the document: it refuses the same.
///
/// verifies: REQ-BACKUP-094
#[tokio::test]
async fn the_board_refuses_a_document_that_undoes_a_pair() {
    let c = Case::of_pairs();
    let w = &c.lost.w;
    let archive = c.archive_for(&c.recovery.recipient);
    c.replaced();
    let good = c
        .make(&c.recovery.held(), &archive, Some(c.rewrap()))
        .unwrap();
    let board = c.transport.held();
    c.plan(&archive, &board, Some(&good), &[]).await.unwrap();

    // A node and an archive key of two forms.
    let mut input = good.clone();
    input.node_thumbprint = Some(c.node.half.recipient().thumbprint().to_owned());
    input.add.clear();
    let why = refusal(c.plan(&archive, &board, Some(&input), &[]).await);
    assert!(why.contains("one is a pair and one is not"), "{why}");

    // Both of the older form, for an archive of pairs. The key of the archive is wrapped as an older `prepare` would.
    let older = c.lost.archive();
    let of_older = c.make(&c.recovery.held(), &older, None::<Rewrap>).unwrap();
    let mut input = Input {
        archive_sha384: sha384(&archive),
        ..of_older
    };
    let key = c
        .recovery
        .held()
        .open(&LABELS, &stanza_of(&archive), BOUNDARY)
        .unwrap()
        .unwrap();
    input.archive_stanza = Some(
        c.lost
            .transport
            .recipient()
            .wrap(&LABELS, &key, BOUNDARY)
            .unwrap(),
    );
    let why = refusal(
        c.plan(&archive, &held(&c.lost.transport), Some(&input), &[])
            .await,
    );
    assert!(why.contains("the archive is closed to pairs"), "{why}");

    // An archive for P-384 keys whose data keys have pair wraps alone, and an added wrap for a P-384 node.
    w.recipients(&[&c.lost.node, &w.recovery]);
    let mut input = c.make(&c.recovery.held(), &older, None::<Rewrap>).unwrap();
    input.node_thumbprint = Some(c.lost.node.recipient().thumbprint().to_owned());
    let item = wrap_item(0, &c.lost.node);
    input.add = vec![added(&item)];
    let why = refusal(c.plan(&older, &held(&w.recovery), Some(&input), &[]).await);
    assert!(why.contains("wrapped for pairs only"), "{why}");
}

/// An item as a document adds it.
fn added(item: &Item) -> Added {
    let indexes: Vec<(&str, &[u8])> = item
        .indexes
        .iter()
        .map(|i| (i.name.as_str(), i.value.as_slice()))
        .collect();
    Added::new(item.address.clone(), &item.value, &indexes)
}

/// The first wrap of the archive key in the header.
fn stanza_of(archive: &[u8]) -> Stanza {
    struct First(std::cell::RefCell<Option<Stanza>>);
    impl Identity for First {
        fn open(
            &self,
            _: &sluis_backup::Labels,
            stanza: &Stanza,
            _: &str,
        ) -> Result<Option<ArchiveKey>, Error> {
            self.0.borrow_mut().get_or_insert_with(|| stanza.clone());
            Ok(None)
        }
    }
    let first = First(std::cell::RefCell::new(None));
    assert!(verify(archive, &LABELS, &first).is_err());
    first.0.into_inner().unwrap()
}

/// A wrap is opened as the form that it names, under the label of that form, and as nothing else. No length decides.
///
/// verifies: REQ-BACKUP-093
#[tokio::test]
async fn prepare_opens_a_wrap_by_its_form() {
    let c = Case::new();
    let r = &c.recovery;
    let (pair, older) = (r.wrap_item(0), wrap_item(0, &r.half));
    let renamed = |item: &Item, form: &str| changed(item, |w| w.form = form.to_owned());
    // The fields of one form under the label of the other, with the form of the label and with their own.
    let moved = |item: &Item, to: &str, form: &str| {
        let w = DataKeyWrap::decode_from_slice(&item.value).unwrap();
        item_of(0, to, form, w.ephemeral_public, w.wrapped_key)
    };
    let not_opened = "a form that this restore does not open with --identity";
    for (what, wraps, why) in [
        (
            "a pair wrap that names no form",
            vec![renamed(&pair, "")],
            not_opened,
        ),
        (
            "a pair wrap of a later form",
            vec![renamed(&pair, "atoom-key-pair-v9")],
            "\"atoom-key-pair-v9\"",
        ),
        (
            "an older wrap that names the pair",
            vec![renamed(&older, PAIR)],
            not_opened,
        ),
        (
            "a pair wrap under the label of the half",
            vec![moved(&pair, &label(&r.half), PAIR)],
            not_opened,
        ),
        (
            "a pair wrap that is changed",
            vec![changed(&pair, |w| w.wrapped_key[0] ^= 1)],
            "does not open with --identity",
        ),
        (
            "a pair wrap with the lengths of the older form",
            vec![moved(&older, &r.label(), PAIR)],
            "does not open with --identity",
        ),
        // The wrap under the label of the pair decides, as in key@: the older one beside it is not tried.
        (
            "a later form beside a good older wrap",
            vec![renamed(&pair, "atoom-key-pair-v9"), older.clone()],
            "\"atoom-key-pair-v9\"",
        ),
    ] {
        let mut content = Content::default();
        add(&mut content, wraps);
        let archive = content.write_for(&[&r.recipient], false);
        let said = words(c.make(&r.held(), &archive, Some(c.rewrap())));
        assert!(said.contains(why), "{what}: {said}");
        assert_no_key(&said);
    }
    // A pair is not opened by its P-384 half alone.
    let mut content = Content::default();
    add(&mut content, [pair]);
    let archive = content.write_for(&[&r.half.recipient()], false);
    let said = words(c.make(&held(&r.half), &archive, Some(c.rewrap())));
    assert!(said.ends_with("by purpose: data 1"), "{said}");
}

/// The board holds an added wrap to the form of its node's key.
///
/// verifies: REQ-BACKUP-094
#[tokio::test]
async fn the_board_refuses_an_added_wrap_that_is_not_of_the_form_of_the_node() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery.recipient);
    c.replaced();
    let good = c
        .make(&c.recovery.held(), &archive, Some(c.rewrap()))
        .unwrap();
    let board = c.transport.held();
    let to = c.node.label();
    let item = c.node.wrap_item(0);
    for (what, wrong, why) in [
        (
            "a short enc",
            changed(&item, |w| w.ephemeral_public.truncate(1664)),
            "not of the form",
        ),
        (
            "a key of another length",
            changed(&item, |w| w.wrapped_key.truncate(40)),
            "not of the form",
        ),
        (
            "the lengths of the older form",
            item_of(0, &to, PAIR, vec![4; 97], vec![0; 40]),
            "not of the form",
        ),
        (
            "the older form",
            item_of(0, &to, "", vec![4; 97], vec![0; 40]),
            "not of the form",
        ),
        (
            "no form, and the lengths of a pair",
            changed(&item, |w| w.form.clear()),
            "not of the form",
        ),
        (
            "a later form",
            changed(&item, |w| w.form = "atoom-key-pair-v9".into()),
            "\"atoom-key-pair-v9\"",
        ),
    ] {
        let mut input = good.clone();
        let at = input
            .add
            .iter()
            .position(|a| a.address == wrong.address)
            .unwrap();
        input.add[at] = added(&wrong);
        let said = refusal(c.plan(&archive, &board, Some(&input), &[]).await);
        assert!(said.contains(why), "{what}: {said}");
    }
}

/// The node of the document is one that the `KeyPlan` lists by that name.
#[tokio::test]
async fn a_pair_that_is_no_node_of_the_target_is_refused() {
    let c = Case::of_pairs();
    let w = &c.lost.w;
    let archive = c.archive_for(&c.recovery.recipient);
    let input = c
        .make(&c.recovery.held(), &archive, Some(c.rewrap()))
        .unwrap();
    let board = c.transport.held();
    let recovery = c.recovery.held();
    let refused = async |input: &Input| {
        let me = if input.archive_stanza.is_some() {
            &board
        } else {
            &recovery
        };
        let why = refusal(c.plan(&archive, me, Some(input), &[]).await);
        assert!(why.contains("target's KeyPlan does not list"), "{why}");
    };
    // Another node, and the recovery key.
    c.replaced();
    c.plan(&archive, &board, Some(&input), &[]).await.unwrap();
    key_plan(w, &[&Pair::new()], &[&c.recovery]);
    refused(&input).await;
    c.replaced();
    for name in [&c.recovery, &Pair::new()].map(Pair::label) {
        let mut input = input.clone();
        input.node_thumbprint = Some(name);
        input.add.clear();
        refused(&input).await;
    }
    // The P-384 half of a pair that is listed is no node by itself.
    let mut half = c
        .make(&c.recovery.held(), &archive, None::<Rewrap>)
        .unwrap();
    half.node_thumbprint = Some(c.node.half.recipient().thumbprint().to_owned());
    refused(&half).await;
    // Nor is it by the label of its wraps, which looks like the label of a pair.
    half.node_thumbprint = Some(label(&c.node.half));
    half.format = FORMAT_PAIRS.to_owned();
    refused(&half).await;
    // And a pair is no node of a KeyPlan that lists its half.
    w.recipients(&[&c.node.half, &w.recovery]);
    refused(&input).await;
    refused(&half).await;
}

/// Without the document: which wraps of an archive a node of the target can open is said as key@ would open them.
///
/// verifies: REQ-BACKUP-043
#[tokio::test]
async fn every_data_key_needs_a_wrap_that_the_node_can_open() {
    let c = Case::new();
    let (w, node) = (&c.lost.w, &c.node);
    let (pair, older) = (node.wrap_item(0), wrap_item(0, &node.half));
    let board = c.transport.held();
    let planned = async |wraps: &[&Item]| {
        let mut content = Content::default();
        add(&mut content, wraps.iter().copied().cloned());
        let archive = content.write_for(&[&c.transport.recipient], false);
        c.plan(&archive, &board, None, &[]).await
    };
    let named = |item: &Item, form: &str| changed(item, |w| w.form = form.to_owned());
    let short = changed(&older, |w| w.wrapped_key.truncate(39));
    let (later, bare) = (named(&pair, "atoom-key-pair-v9"), named(&pair, ""));
    let (of_recovery, half_of_recovery) = (c.recovery.wrap_item(0), wrap_item(0, &c.recovery.half));
    let of_pair = named(&older, PAIR);

    c.replaced();
    for good in [
        &[&pair][..],
        &[&older],
        &[&pair, &older],
        &[&pair, &of_recovery],
        // What key@ does not look at does not matter.
        &[&pair, &short],
    ] {
        planned(good).await.unwrap();
    }
    for bad in [
        &[&of_recovery][..],
        &[&half_of_recovery],
        &[&later],
        &[&bare],
        &[&of_pair],
        &[&short],
        // key@ takes the first wrap that it finds, that of its pair.
        &[&later, &older],
        &[&bare, &older],
    ] {
        let why = refusal(planned(bad).await);
        assert!(
            why.contains("data keys with no wrap") && why.ends_with("data 1"),
            "{why}"
        );
    }

    // A KeyPlan that names the P-384 half: nothing says that the node has a pair.
    w.recipients(&[&node.half, &w.recovery]);
    planned(&[&older]).await.unwrap();
    planned(&[&pair, &older]).await.unwrap();
    for bad in [&[&pair][..], &[&of_pair]] {
        let why = refusal(planned(bad).await);
        assert!(why.contains("data keys with no wrap"), "{why}");
    }
}

/// The BackupPlan and the KeyPlan may be of two forms while an installation moves to pairs: the recovery key of one is no
/// node in the other.
#[tokio::test]
async fn a_recovery_key_is_no_node_when_the_plans_are_of_two_forms() {
    let c = Case::new();
    let w = &c.lost.w;
    let of_recovery = [c.recovery.wrap_item(0), wrap_item(0, &c.recovery.half)];
    let mut content = Content::default();
    add(&mut content, of_recovery);
    let archive = content.write_for(&[&c.transport.recipient], false);
    let board = c.transport.held();
    // A KeyPlan of pairs and a BackupPlan of P-384 keys: that of the half, and that of another key.
    key_plan(w, &[&c.node], &[&c.recovery]);
    let why = refusal(c.plan(&archive, &board, None, &[]).await);
    assert!(why.contains("data keys with no wrap"), "{why}");
    let other = STANDARD.encode(Key::new().spki());
    w.parts.docs.edit("backup-plan", |v| {
        v["default"]["recipients"][1]["public_key"] = other.into();
    });
    let why = refusal(c.plan(&archive, &board, None, &[]).await);
    assert!(why.contains("data keys with no wrap"), "{why}");
    // A KeyPlan of P-384 keys and a BackupPlan of pairs.
    w.recipients(&[&c.node.half, &w.recovery]);
    backup_plan(w, &Pair::new(), &c.recovery);
    let why = refusal(c.plan(&archive, &board, None, &[]).await);
    assert!(why.contains("data keys with no wrap"), "{why}");
}

/// A stolen node that has older and pair wraps has two labels, and both are named.
///
/// verifies: REQ-BACKUP-087
#[tokio::test]
async fn both_kinds_of_wraps_of_a_stolen_node_are_left_out() {
    let mut c = Case::both();
    for of in 0..KEYS.len() {
        let kept = c.node.wrap_item(of);
        add(&mut c.lost.content, [kept, wrap_item(of, &c.node.half)]);
    }
    let archive = c.archive_for(&c.recovery.recipient);
    c.replaced();
    let me = c.recovery.held();
    let stolen = [c.lost_node.label(), label(&c.lost_node.half)];
    assert_ne!(stolen[0], stolen[1]);
    // As the operator gives them: the label of the pair, and the thumbprint of the half.
    assert_eq!(plan::recipient_label(&stolen[0]).as_ref(), Some(&stolen[0]));
    assert_eq!(
        plan::recipient_label(c.lost_node.half.recipient().thumbprint()).as_ref(),
        Some(&stolen[1])
    );
    // One name leaves out one kind.
    let one = c
        .plan(&archive, &me, None, &stolen[..1])
        .await
        .unwrap()
        .withdrawals;
    assert_eq!(one.wraps_left_out, 1);

    let (held, facts) = c.applied(&archive, &me, None, &stolen).await;
    for name in &stolen {
        assert!(!held.iter().any(|(key, _)| key.ends_with(name)));
    }
    // 3 + 1 of the recovery key, 3 + 3 of the node that is kept.
    assert_eq!(held.len(), 10);
    let mut sorted = stolen.clone();
    sorted.sort();
    for fact in &facts {
        assert_eq!(fact["without_recipients"], serde_json::json!(sorted));
        assert_eq!(fact["wraps_left_out"], 4);
    }

    // A listed pair and the recovery pair keep the wraps under both of their labels.
    for (pair, why) in [
        (&c.node, "take it out of the KeyPlan first"),
        (&c.recovery, "backup recovery key"),
    ] {
        for name in [pair.label(), label(&pair.half)] {
            let said = refusal(c.plan(&archive, &me, None, &[name]).await);
            assert!(said.contains(why), "{said}");
        }
    }
    let said = refusal(c.plan(&archive, &me, None, &[Pair::new().label()]).await);
    assert!(said.contains("no data key wrap of the archive"), "{said}");
    // With the two of the new node in place of them, nothing is left that a node could open.
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery.recipient);
    c.replaced();
    let said = refusal(
        c.plan(&archive, &c.recovery.held(), None, &[c.lost_node.label()])
            .await,
    );
    assert!(said.contains("data keys with no wrap"), "{said}");
}

const UNLISTED: &str = "data key wraps for recipients that the target's KeyPlan does not list:\n";

/// The digest of the plan as the form `restore-plan/2` has it, made here from its parts alone.
fn digest_of(p: &Plan, recipients: &[String]) -> String {
    let kinds: Vec<_> = p
        .kinds
        .iter()
        .map(|r| {
            serde_json::json!({"kind": r.kind, "items": r.items, "tenants": r.tenants, "sha384": r.sha384})
        })
        .collect();
    let covered = serde_json::json!({
        "format": "restore-plan/2",
        "archive_sha384": p.sha384,
        "target": {
            "boundary": BOUNDARY,
            "release": RELEASE,
            "config_digest": p.config_digest,
            "recipients": recipients,
        },
        "kinds": kinds,
        "prepared_sha384": p.withdrawals.prepared_sha384,
        "without_log": p.withdrawals.without_log,
        "without_recipients": p.withdrawals.without_recipients,
    });
    sha384(&serde_json_canonicalizer::to_vec(&covered).unwrap())
}

/// The plan shows whose wraps would be written although the `KeyPlan` does not list them. So the label of a stolen node
/// that was forgotten is seen, and a node that broke keeps its wraps. The digest does not cover it.
///
/// verifies: REQ-BACKUP-087
#[tokio::test]
async fn the_plan_shows_the_wraps_of_recipients_that_are_not_listed() {
    let mut c = Case::both();
    for of in 0..KEYS.len() {
        let kept = c.node.wrap_item(of);
        add(&mut c.lost.content, [kept, wrap_item(of, &c.node.half)]);
    }
    let archive = c.archive_for(&c.recovery.recipient);
    c.replaced();
    let me = c.recovery.held();
    let (pair, older) = (c.lost_node.label(), label(&c.lost_node.half));
    let mut recipients = vec![c.node.label(), c.recovery.label()];
    recipients.sort();

    // A node that broke: nothing is refused, and both of its labels are shown.
    let broken = c.plan(&archive, &me, None, &[]).await.unwrap();
    let both = [(pair.clone(), 1), (older.clone(), 3)].into();
    assert_eq!(broken.unlisted, both);
    assert_eq!(
        broken.to_json()["unlisted_recipients"],
        serde_json::json!(both)
    );
    let said = broken.to_text();
    assert!(said.contains(UNLISTED), "{said}");
    assert!(said.contains(&format!("  {pair}: 1\n")), "{said}");
    assert!(said.contains(&format!("  {older}: 3\n")), "{said}");
    assert!(
        said.contains("give every label of it to --without-recipient"),
        "{said}"
    );
    assert!(!said.contains("more recipients"), "{said}");
    assert_eq!(broken.digest, digest_of(&broken, &recipients));

    // A stolen node of which only the pair was named: the other label is shown.
    let one = c
        .plan(&archive, &me, None, std::slice::from_ref(&pair))
        .await
        .unwrap();
    assert_eq!(one.unlisted, [(older.clone(), 3)].into());
    let said = one.to_text();
    assert!(
        said.contains(&format!("{UNLISTED}  {older}: 3\n")),
        "{said}"
    );
    assert_eq!(one.digest, digest_of(&one, &recipients));

    // Both named: nothing is left to show.
    let none = c.plan(&archive, &me, None, &[pair, older]).await.unwrap();
    assert!(none.unlisted.is_empty());
    assert!(!none.to_text().contains(UNLISTED));
    assert_eq!(none.to_json().get("unlisted_recipients"), None);
    assert_eq!(none.digest, digest_of(&none, &recipients));
}

/// A recovery key is not shown, also when the `KeyPlan` does not list it.
#[tokio::test]
async fn a_recovery_key_is_no_recipient_that_is_not_listed() {
    let c = Case::older();
    let archive = c.archive_for(&c.recovery.recipient);
    c.lost.w.recipients(&[&c.lost.w.node]);
    let p = c
        .plan(&archive, &c.recovery.held(), None, &[])
        .await
        .unwrap();
    assert!(p.unlisted.is_empty(), "{:?}", p.unlisted);
}

/// The text names 16 labels in their order and counts the others; the JSON has all.
#[tokio::test]
async fn the_text_of_a_plan_names_sixteen_recipients_that_are_not_listed() {
    let mut c = Case::older();
    c.lost.w.recipients(&[&c.lost.w.node, &c.lost.w.recovery]);
    let mut gone: Vec<String> = Vec::new();
    for more in [16, 3] {
        for _ in 0..more {
            let key = Key::new();
            gone.push(label(&key));
            add(&mut c.lost.content, [wrap_item(0, &key)]);
        }
        gone.sort();
        let archive = c.archive_for(&c.recovery.recipient);
        let p = c
            .plan(&archive, &c.recovery.held(), None, &[])
            .await
            .unwrap();
        let shown: String = gone[..16].iter().map(|l| format!("  {l}: 1\n")).collect();
        let rest = gone.len() - 16;
        let end = if rest == 0 {
            "  a node that broke".to_owned()
        } else {
            format!("  and {rest} more recipients\n")
        };
        let said = p.to_text();
        assert!(said.contains(&format!("{UNLISTED}{shown}{end}")), "{said}");
        let json = p.to_json();
        let all = json["unlisted_recipients"].as_object().unwrap();
        assert!(all.keys().eq(&gone), "{all:?}");
    }
}

/// A pair file opens what is closed to it and to its P-384 half, and looks at the method and the recipient first.
///
/// verifies: REQ-BACKUP-090
#[test]
fn a_pair_file_is_used_for_its_own_stanzas_alone() {
    let (mine, other) = (Pair::new(), Pair::new());
    let file = mine.held();
    assert_eq!(file.name(), mine.label());
    let key = ArchiveKey::generate().unwrap();
    let own = mine.recipient.wrap(&LABELS, &key, BOUNDARY).unwrap();
    let half = mine.half.recipient().wrap(&LABELS, &key, BOUNDARY).unwrap();
    for stanza in [&own, &half] {
        let opened = file.open(&LABELS, stanza, BOUNDARY).unwrap().unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
    }
    let of = |method: &str, to: &str, enc: &[u8], wrapped: &[u8]| {
        let s = Stanza::new(method, to, enc.to_vec(), wrapped.to_vec()).unwrap();
        file.open(&LABELS, &s, BOUNDARY)
    };
    // With a point of zeros, or with none, a key agreement would fail, so none is done.
    let me = mine.label();
    let (enc, sealed) = (&[0; 1665][..], &[0; 48][..]);
    let not_half = other.half.recipient().thumbprint().to_owned();
    for (method, to, enc, sealed) in [
        (PAIR, other.label(), enc, sealed),
        ("atoom-key-pair-v9", me.clone(), b"", &[1]),
        (P384_METHOD, not_half, b"", &[1]),
    ] {
        assert!(of(method, &to, enc, sealed).unwrap().is_none(), "{method}");
    }
    assert!(of(PAIR, &me, enc, sealed).is_err());

    // Its own stanza, damaged: no key that is missing, but a wrap that does not open.
    let mut wrapped = own.wrapped().to_vec();
    wrapped[0] ^= 1;
    let mut other_enc = own.enc().to_vec();
    other_enc[0] ^= 1;
    for r in [
        of(PAIR, &me, own.enc(), &wrapped),
        of(PAIR, &me, &other_enc, own.wrapped()),
        file.open(&LABELS, &own, "stage"),
    ] {
        assert!(matches!(r, Err(Error::Unwrap)), "{r:?}");
    }
}

/// `store restore pair` and the two public keys of `store restore prepare`, as an operator runs them.
///
/// verifies: REQ-BACKUP-091, REQ-BACKUP-094
#[tokio::test]
async fn the_commands_make_a_pair_and_take_public_pairs() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let out = path("restore.pair");
    let make = |more: &[&str]| store(&[&["restore", "pair", "--out", &out][..], more].concat());
    let (code, said) = make(&["more"]);
    assert_eq!(code, Some(2), "{said}");
    let (code, said) = make(&[]);
    assert_eq!(code, Some(0), "{said}");
    let line = |name: &str| {
        let line = said.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.trim().to_owned()
    };
    let (public, named) = (line("pair public key:"), line("pair label:"));
    assert!(said.contains("delete it afterwards"), "{said}");
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let written = std::fs::read(&out).unwrap();
    let file: serde_json::Value = serde_json::from_slice(&written).unwrap();
    for secret in ["mlkem1024_seed", "p384_private"] {
        assert!(!said.contains(file[secret].as_str().unwrap()));
    }
    let raw = URL_SAFE_NO_PAD.decode(&public).unwrap();
    assert_eq!(raw.len(), 1665);
    assert_eq!(PairRecipient::from_bytes(&raw).unwrap().label(), named);
    assert_eq!(KeyFile::read(Path::new(&out)).unwrap().name(), named);
    // The file is not written over, and a second pair is another one.
    let (code, said) = make(&[]);
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("never written over"), "{said}");
    assert_eq!(std::fs::read(&out).unwrap(), written);

    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery.recipient);
    let (from, sha) = (c.lost.w.folder.path().to_str().unwrap(), sha384(&archive));
    std::fs::write(path("recovery"), c.recovery.file()).unwrap();
    let node = c.node.public();
    for (name, content) in [
        ("raw", node.clone()),
        ("url", (URL_SAFE_NO_PAD.encode(&node) + "\r\n").into_bytes()),
        ("std", (STANDARD.encode(&node) + "\n").into_bytes()),
        ("long", (STANDARD.encode(&node) + "\n\n\n").into_bytes()),
        ("short", node[..1664].to_vec()),
        ("der", c.lost.node.spki()),
        ("transport", public.into_bytes()),
    ] {
        std::fs::write(path(name), content).unwrap();
    }
    let prepare = |to: &str, node: &str, archive: &str, typed: &str| {
        store(&[
            "restore",
            "prepare",
            "--boundary",
            BOUNDARY,
            "--from",
            from,
            "--identity",
            &path("recovery"),
            "--expect-sha384",
            &sha,
            "--without-log",
            "--for-node",
            &path(node),
            "--for-archive",
            &path(archive),
            "--for-node-thumbprint",
            typed,
            "--out",
            &path(to),
        ])
    };
    let me = c.node.label();
    for form in ["raw", "url", "std"] {
        let (code, said) = prepare(&format!("of-{form}"), form, "transport", &me);
        assert_eq!(code, Some(0), "{form}: {said}");
        assert_no_key(&said);
        let made = std::fs::read(path(&format!("of-{form}"))).unwrap();
        let made: Input = serde_json::from_slice(&made).unwrap();
        assert_eq!((made.format.as_str(), made.add.len()), (FORMAT_PAIRS, 3));
        assert_eq!(made.archive_stanza.unwrap().recipient(), named);
    }
    let older = c.lost.node.recipient().thumbprint().to_owned();
    let half = c.node.half.recipient().thumbprint().to_owned();
    let neither = "not a P-384 public key or a public pair";
    for (node, archive, typed, code, why) in [
        ("long", "transport", &me, 2, neither),
        ("short", "transport", &me, 2, neither),
        ("raw", "transport", &named, 3, "another thumbprint"),
        // The thumbprint of the half does not name the pair.
        ("raw", "transport", &half, 3, "another thumbprint"),
        ("raw", "der", &me, 3, "not of one form"),
        ("der", "transport", &older, 3, "not of one form"),
        ("der", "der", &older, 3, "the archive is closed to pairs"),
    ] {
        let (got, said) = prepare("none", node, archive, typed);
        assert_eq!(got, Some(code), "{node} {archive}: {said}");
        assert!(said.contains(why), "{node} {archive}: {said}");
        assert!(!Path::new(&path("none")).exists());
    }
}
