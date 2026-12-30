//! A restore with pairs of an ML-KEM-1024 and a P-384 key (ADR 0101), from the loss of a node to its new one: `prepare`, `plan`
//! and `apply`, and every data key is then opened with the new node's pair. Then what an older release left: the data key
//! wraps of an older form are left out and counted, and its archives, documents and keys are refused by name. Items that no node
//! made are in [`super::unknown_items`].

use std::time::{Duration, UNIX_EPOCH};

use atoom_store_memory::MemoryEngine;
use sluis_backup::pair::PairRecipient;
use sluis_backup::{Identity, Recipient};
use store::restore::input::{Added, FORMAT, MAX};
use store::restore::plan::{self, Plan};
use store::restore::prepared::Prepared;

use super::super::restore_apply::{Audit, run_with};
use super::super::{NOW, OLDER_ARCHIVE, refusal, unhex, vector_archives, vector_key, vectors};
use super::*;

/// The wrap in `item`, changed.
fn changed(item: &Item, change: impl FnOnce(&mut DataKeyWrap)) -> Item {
    let mut wrap = DataKeyWrap::decode_from_slice(&item.value).unwrap();
    change(&mut wrap);
    Item {
        value: wrap.encode_to_vec(),
        ..item.clone()
    }
}

/// A lost node whose durable store serves `Restore`.
pub(super) struct Case {
    pub(super) lost: Lost,
}

impl Case {
    /// What the archive has is empty: a test adds the wraps.
    pub(super) fn new() -> Self {
        let mut lost = Lost::new();
        lost.content = Content::default();
        lost.w.parts.durable = MemoryEngine::new().with_allow_restore(true);
        Self { lost }
    }

    /// Every data key has a wrap for the recovery key and one for the lost node.
    pub(super) fn of_pairs() -> Self {
        Self::new().with_wraps()
    }

    /// As [`Case::of_pairs`], with this recovery key.
    pub(super) fn recovered_by(recovery: Key) -> Self {
        let mut c = Self::new();
        c.lost.w.recovery = recovery;
        c.with_wraps()
    }

    fn with_wraps(mut self) -> Self {
        for of in 0..KEYS.len() {
            let node = &self.lost.w.node;
            let wraps = [
                key_item(of),
                wrap_item(of, &self.lost.w.recovery, node),
                wrap_item(of, node, node),
            ];
            add(&mut self.lost.content, wraps);
        }
        self
    }

    /// Every data key has two wraps of older releases too: for the P-384 key that the lost node had before it was a pair, and
    /// for the recovery pair in the first form. Gives the label of that of the node.
    fn with_older_wraps(mut self) -> (Self, String) {
        let node = older_label();
        for of in 0..KEYS.len() {
            let wraps = [
                older_wrap(of, &node),
                first_pair_wrap(of, &self.lost.w.recovery),
            ];
            add(&mut self.lost.content, wraps);
        }
        (self, node)
    }

    pub(super) fn recovery(&self) -> &Key {
        &self.lost.w.recovery
    }

    fn lost_node(&self) -> &Key {
        &self.lost.w.node
    }

    pub(super) fn archive_for(&self, to: &dyn Recipient) -> Vec<u8> {
        let archive = self.lost.content.write_for(&[to], false);
        self.lost.w.put_archive(BOUNDARY, &archive);
        archive
    }

    pub(super) fn make(
        &self,
        identity: &KeyFile,
        archive: &[u8],
        rewrap: Option<Rewrap>,
    ) -> anyhow::Result<Made> {
        self.lost.w.put_archive(BOUNDARY, archive);
        self.lost
            .make_with(identity, BOUNDARY, &sha384(archive), rewrap, None)
    }

    /// The document of the recovery key for the new node.
    pub(super) fn prepared(&self, archive: &[u8]) -> Input {
        self.make(&held(self.recovery()), archive, Some(self.lost.rewrap()))
            .unwrap()
            .input
    }

    /// The two plans after the loss: the new node and the recovery key.
    pub(super) fn replaced(&self) {
        let w = &self.lost.w;
        w.key_plan(&[&self.lost.node], &[&w.recovery]);
        w.backup_plan(&w.recovery);
    }

    pub(super) async fn plan(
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

    /// What an `apply` of the plan reports, the wraps that the store then has, by address, and the audit facts.
    pub(super) async fn applied(
        &self,
        archive: &[u8],
        identity: &dyn Identity,
        input: Option<&Input>,
        without: &[String],
    ) -> Applied {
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
        Applied {
            text: report.to_text(),
            json: report.to_json(),
            wraps,
            facts,
        }
    }

    /// `prepare` with the recovery key, `plan` and `apply` with the pair made on the board: each data key then opens with
    /// the new node's pair, the wraps for pairs of the archive are there as they were, and there is no other.
    async fn goes_round(&self, archive: &[u8]) -> (Input, Applied) {
        let input = self.prepared(archive);
        assert_eq!(input.format, FORMAT);
        assert_eq!(input.identity_thumbprint, self.recovery().label());
        assert_eq!(input.node_thumbprint, Some(self.lost.node.label()));
        assert_eq!(input.add.len(), KEYS.len());
        assert_no_key(&String::from_utf8(input.to_bytes().unwrap()).unwrap());
        // Through a file, as the operator copies it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prepared.json");
        let digest = input.write_new(&path).unwrap();
        assert_eq!(Input::read(&path, &digest).unwrap(), input);

        self.replaced();
        let board = held(&self.lost.transport);
        let applied = self.applied(archive, &board, Some(&input), &[]).await;
        for (tenant, name, scope, purpose, key) in KEYS {
            let address = format!(
                "{BOUNDARY}/{tenant}/data-key-wrap/{name}/1/{}/{}",
                self.lost.node.label(),
                self.recovery().label()
            );
            let (_, value) = applied.wraps.iter().find(|(k, _)| *k == address).unwrap();
            assert_eq!(
                opened(&self.lost.node, self.recovery(), value, scope),
                (purpose.to_owned(), key.to_vec())
            );
        }
        let of_archive: Vec<&Item> = self.lost.content.items["data-key-wrap"]
            .iter()
            .filter(|i| {
                let wrap = DataKeyWrap::decode_from_slice(&i.value).unwrap();
                [DATA_KEY_FORM, DATA_KEY_ITEM_FORM].contains(&wrap.form.as_str())
            })
            .collect();
        for item in &of_archive {
            let one = (item.address.clone(), item.value.clone());
            assert!(applied.wraps.contains(&one));
        }
        assert_eq!(applied.wraps.len(), of_archive.len() + KEYS.len());
        for fact in &applied.facts {
            assert_eq!(fact["node_thumbprint"], self.lost.node.label());
            assert_eq!(fact["wraps_added"], KEYS.len());
        }
        (input, applied)
    }
}

/// What an `apply` left and said.
pub(super) struct Applied {
    text: String,
    json: serde_json::Value,
    pub(super) wraps: Vec<(String, Vec<u8>)>,
    facts: Vec<serde_json::Value>,
}

fn document(input: &Input) -> Prepared {
    Prepared {
        input: input.clone(),
        sha384: sha384(&input.to_bytes().unwrap()),
    }
}

/// An item as a document adds it.
pub(super) fn added(item: &Item) -> Added {
    let indexes: Vec<(&str, &[u8])> = item
        .indexes
        .iter()
        .map(|i| (i.name.as_str(), i.value.as_slice()))
        .collect();
    Added::new(item.address.clone(), &item.value, &indexes)
}

/// verifies: REQ-BACKUP-091
#[tokio::test]
async fn an_archive_of_pairs_is_restored_for_a_new_node() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    let (input, applied) = c.goes_round(&archive).await;
    // The archive key is closed to the pair of the board alone.
    let stanza = input.archive_stanza.unwrap();
    assert_eq!(stanza.method(), PAIR_METHOD);
    assert_eq!(stanza.recipient(), c.lost.transport.label());
    let open = |k: &Key| held(k).open(&LABELS, &stanza, BOUNDARY).unwrap().is_some();
    assert!(open(&c.lost.transport));
    assert!(!open(&c.lost.node));
    // Nothing is said of older wraps when there is none.
    assert_eq!(applied.json["older_wraps_left_out"], 0);
    assert!(!applied.text.contains("older"), "{}", applied.text);
}

/// A store that an older release wrote may still have its wraps. A restore does not write them, and says
/// how many there are in each of its three steps.
///
/// verifies: REQ-BACKUP-091, REQ-BACKUP-106
#[tokio::test]
async fn the_older_wraps_of_an_archive_are_left_out_and_counted() {
    let (c, _) = Case::of_pairs().with_older_wraps();
    let archive = c.archive_for(&c.recovery().recipient);
    let recovery = held(c.recovery());
    let made = c.make(&recovery, &archive, Some(c.lost.rewrap())).unwrap();
    assert_eq!(made.older_wraps_left_out, 8);

    c.replaced();
    let board = held(&c.lost.transport);
    let p = c
        .plan(&archive, &board, Some(&made.input), &[])
        .await
        .unwrap();
    let w = &p.withdrawals;
    assert_eq!((w.older_wraps_left_out, w.wraps_left_out), (8, 0));
    let row = p.kinds.iter().find(|r| r.kind == "data-key-wrap").unwrap();
    assert_eq!((row.items, row.left_out, row.to_write()), (20, 8, 16));
    assert_ne!(row.expected_sha384, row.sha384);
    let said = p.to_text();
    assert!(said.contains("older data key wraps left out: 8;"), "{said}");
    assert_eq!(p.to_json()["withdrawals"]["older_wraps_left_out"], 8);
    // Their labels are of no recipient that the operator has to look at: the lost node's pair alone is shown.
    assert!(p.unlisted.keys().eq([&c.lost_node().label()]));

    let (_, applied) = c.goes_round(&archive).await;
    assert_eq!(applied.wraps.len(), 16);
    assert_eq!(applied.json["older_wraps_left_out"], 8);
    let line = "older data key wraps left out: 8";
    assert!(applied.text.contains(line), "{}", applied.text);

    // The command says it too, as text and as JSON.
    let dir = tempfile::tempdir().unwrap();
    let (identity, from) = (key_file(dir.path(), c.recovery()), c.lost.w.folder.path());
    let plan = plan_file(dir.path(), &[c.lost_node()]);
    let sha = sha384(&archive);
    let prepare = |out: &str, more: &[&str]| {
        let out = dir.path().join(out);
        let base = [
            "restore",
            "prepare",
            "--boundary",
            BOUNDARY,
            "--from",
            from.to_str().unwrap(),
            "--identity",
            identity.to_str().unwrap(),
            "--key-plan",
            plan.to_str().unwrap(),
            "--expect-sha384",
            &sha,
            "--without-log",
            "--out",
            out.to_str().unwrap(),
        ];
        let (code, said) = store(&[&base[..], more].concat());
        assert_eq!(code, Some(0), "{said}");
        said
    };
    let said = prepare("text", &[]);
    let line = "older data key wraps in the archive: 8; a restore leaves them out";
    assert!(said.contains(line), "{said}");
    let said = prepare("json", &["--output", "json"]);
    assert!(said.contains("\"older_wraps_left_out\":8"), "{said}");
}

/// A data key that has older wraps alone cannot be restored with this release, and the refusal says what can.
///
/// verifies: REQ-BACKUP-106
#[tokio::test]
async fn a_data_key_with_older_wraps_alone_is_refused_with_what_to_do() {
    let mut c = Case::of_pairs();
    add(
        &mut c.lost.content,
        [
            Item {
                address: format!("{BOUNDARY}/zed/data-key-wrap/data/1/{}", older_label()),
                ..older_wrap(0, &older_label())
            },
            older_wrap(1, &older_label()),
        ],
    );
    let archive = c.archive_for(&c.recovery().recipient);
    let hint = "spoiled: zed/data/1; the archive has 2 older wraps, which this release \
                does not open: restore it with the store program of the release that made them";
    let why = refusal(c.plan(&archive, &held(c.recovery()), None, &[]).await);
    assert!(
        why.starts_with("data keys with no wrap that a node") && why.ends_with(hint),
        "{why}"
    );
    let why = words(
        c.make(&held(c.recovery()), &archive, Some(c.lost.rewrap()))
            .map(|m| m.input),
    );
    assert!(
        why.starts_with("data keys with no wrap that --identity can open: zed/data/1; the archive has 2 older wraps")
            && why.contains("the store program of the release that made them"),
        "{why}"
    );
}

/// `prepare` refuses the archive of an older release by its name, also for a key that is none of its recipients; `plan` does
/// so in [`super::super::each_refused_vector_is_refused`].
///
/// verifies: REQ-BACKUP-105
#[test]
fn prepare_refuses_an_archive_of_an_older_release_by_name() {
    let (dir, v) = vectors();
    let archives = vector_archives(&dir, &v);
    let c = Case::new();
    for name in ["older-method", "older-method-beside-a-pair"] {
        for key in ["restore", "stranger"] {
            let made = c.make(&held(&vector_key(&v, key)), &archives[name], None);
            assert_eq!(words(made.map(|m| m.input)), OLDER_ARCHIVE, "{name} {key}");
        }
    }
}

/// A document has the one form, and every key in it is a pair. That of an older release is refused by the name of its form.
///
/// verifies: REQ-BACKUP-095
#[tokio::test]
async fn a_document_of_an_older_release_or_of_a_key_alone_is_refused_by_name() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    let good = c.prepared(&archive);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prepared.json");
    let read = |input: &Input| {
        let bytes = input.to_bytes().unwrap();
        std::fs::write(&path, &bytes).unwrap();
        Input::read(&path, &sha384(&bytes))
    };
    assert_eq!(good.format, "restore-input/3");
    assert_eq!(read(&good).unwrap(), good);
    // Nothing is wrapped: the form is the same.
    let bare = c.make(&held(c.recovery()), &archive, None).unwrap().input;
    assert_eq!(bare.format, FORMAT);
    assert_eq!(read(&bare).unwrap(), bare);

    for (format, why) in [
        (
            "restore-input/1",
            "--prepared: a document of the form restore-input/1, which an older release made: make it again with `store \
             restore prepare` of this release",
        ),
        (
            "restore-input/2",
            "--prepared: a document of the form restore-input/2, which an older release made: make it again with `store \
             restore prepare` of this release",
        ),
        (
            "restore-input/4",
            "--prepared: not a document of the form restore-input/3",
        ),
    ] {
        let input = Input {
            format: format.to_owned(),
            ..good.clone()
        };
        assert_eq!(words(read(&input)), why);
    }
    // One key at a time that is no pair, in a document that says it is of this form.
    let stanza = Stanza::new(
        "ECDH-P384-HKDF-SHA384-A256KW",
        &thumbprint(),
        vec![4; 97],
        vec![0; 40],
    )
    .unwrap();
    for input in [
        Input {
            identity_thumbprint: thumbprint(),
            ..good.clone()
        },
        Input {
            node_thumbprint: Some(thumbprint()),
            ..good.clone()
        },
        Input {
            archive_stanza: Some(stanza),
            ..good.clone()
        },
    ] {
        assert_eq!(
            words(read(&input)),
            "--prepared: the document names a key that is not a pair, which this release does not take"
        );
    }
}

/// What a wrap takes in an archive and in a document, measured: the largest archive gives a document below the limit, and
/// nothing is written that the board would refuse for its size.
#[tokio::test]
async fn a_document_of_the_largest_archive_is_below_the_limit() {
    let archive_max = 8 << 20;
    assert_eq!(MAX, 64 << 20);
    let holder = Key::new();
    let with = |n: usize, of_one: &dyn Fn() -> Item| {
        let mut content = Content::default();
        let items = (0..n).map(|i| {
            let mut item = of_one();
            item.address = item.address.replace("/acme/", &format!("/t{i:05}/"));
            item
        });
        add(&mut content, items);
        content.write(&holder, false).len()
    };
    // Each data key of the archive has at least one wrap for a pair, or `prepare` refuses it, and gets one new wrap.
    let wrap = || wrap_item(0, &holder, &holder);
    let in_archive = (with(400, &wrap) - with(200, &wrap)) / 200;
    let of_key = (with(400, &|| key_item(0)) - with(200, &|| key_item(0))) / 200;
    // Three boards and one recovery key: each board wraps for itself and for the recovery key. Five data keys for each tenant.
    let tenants = archive_max / (5 * (6 * in_archive + of_key));
    let line = serde_json::to_vec(&added(&wrap_item(0, &holder, &holder)))
        .unwrap()
        .len();
    // The numbers that docs/reference/backup-archive.md gives.
    assert!((2700..2900).contains(&in_archive), "{in_archive}");
    assert!((2700..2900).contains(&line), "{line}");
    assert!((90..100).contains(&tenants), "{tenants}");
    let worst = archive_max / in_archive * (line + 1);
    assert!(worst < usize::try_from(MAX).unwrap() / 4, "{worst}");

    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    let mut input = c.prepared(&archive);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prepared.json");
    let max = usize::try_from(MAX).unwrap();
    let too_large = "the prepared document is larger than 64 MiB";
    let rest = input.to_bytes().unwrap().len() + 2;
    input.withhold = vec!["x".repeat(max - rest + 1)];
    assert_eq!(input.to_bytes().unwrap().len(), max + 1);
    assert_eq!(input.write_new(&path).unwrap_err().to_string(), too_large);
    assert!(!path.exists());
    let bytes = input.to_bytes().unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(words(Input::read(&path, &sha384(&bytes))), too_large);
    // One octet less is written and read.
    input.withhold[0].pop();
    let path = dir.path().join("largest.json");
    let digest = input.write_new(&path).unwrap();
    assert_eq!(Input::read(&path, &digest).unwrap(), input);
}

/// A wrap is opened as the form that it names, under the label of the pair, and as nothing else. No length decides.
///
/// verifies: REQ-BACKUP-093
#[tokio::test]
async fn prepare_opens_a_wrap_by_its_form() {
    let c = Case::new();
    let r = c.recovery();
    let by = c.lost_node();
    let (pair, older) = (wrap_item(0, r, by), older_wrap(0, &older_label()));
    let renamed = |item: &Item, form: &str| changed(item, |w| w.form = form.to_owned());
    // The fields of one wrap under the label of another recipient.
    let moved = |item: &Item, to: &str, form: &str| {
        let w = DataKeyWrap::decode_from_slice(&item.value).unwrap();
        let ends = [to, &by.label()];
        item_of(
            "acme",
            "data",
            ends,
            form,
            w.ephemeral_public,
            w.wrapped_key,
        )
    };
    let closed = "data keys with no wrap that --identity can open: acme/data/1";
    let not_opened = "can open: acme/data/1; the archive has wraps for --identity that no node of --key-plan made, that do not open or";
    for (what, wraps, why) in [
        (
            "a pair wrap that names no form",
            vec![renamed(&pair, "")],
            closed,
        ),
        (
            "a pair wrap of a later form",
            vec![renamed(&pair, "atoom-key-pair-v9")],
            not_opened,
        ),
        (
            "an older wrap that names the pair",
            vec![renamed(&older, DATA_KEY_FORM)],
            closed,
        ),
        (
            "a pair wrap under another label",
            vec![moved(&pair, &older_label(), DATA_KEY_FORM)],
            closed,
        ),
        (
            "a pair wrap that is changed",
            vec![changed(&pair, |w| w.wrapped_key[0] ^= 1)],
            not_opened,
        ),
        (
            "a pair wrap with the lengths of the older form",
            vec![moved(&older, &r.label(), DATA_KEY_FORM)],
            not_opened,
        ),
        (
            "a wrap for the pair in the first form",
            vec![first_pair_wrap(0, r)],
            closed,
        ),
        (
            "that one at the address of a wrap by a node",
            vec![{
                let old = DataKeyWrap::decode_from_slice(&first_pair_wrap(0, r).value).unwrap();
                let (to, by) = (r.label(), by.label());
                item_of(
                    "acme",
                    "data",
                    [&to, &by],
                    DATA_KEY_FORM,
                    old.ephemeral_public,
                    old.wrapped_key,
                )
            }],
            not_opened,
        ),
        (
            "a later form beside an older wrap",
            vec![renamed(&pair, "atoom-key-pair-v9"), older.clone()],
            not_opened,
        ),
    ] {
        let mut content = Content::default();
        add(&mut content, wraps.into_iter().chain([key_item(0)]));
        let archive = content.write_for(&[&r.recipient], false);
        let made = c.make(&held(r), &archive, Some(c.lost.rewrap()));
        let said = words(made.map(|m| m.input));
        assert!(said.contains(why), "{what}: {said}");
        assert_no_key(&said);
    }
}

/// The board holds an added wrap to the form of a pair by a pair. One of an older form is refused by name.
///
/// verifies: REQ-BACKUP-094
#[tokio::test]
async fn the_board_refuses_an_added_wrap_that_is_not_of_the_form_of_a_pair() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    c.replaced();
    let good = c.prepared(&archive);
    let board = held(&c.lost.transport);
    c.plan(&archive, &board, Some(&good), &[]).await.unwrap();
    let (to, by) = (c.lost.node.label(), c.recovery().label());
    let item = wrap_item(0, &c.lost.node, c.recovery());
    let older = "the prepared document adds a data key wrap of an older form, which this release does not write";
    let at = |form: &str, enc: usize, wrapped: usize| {
        let (enc, wrapped) = (vec![4; enc], vec![0; wrapped]);
        item_of("acme", "data", [&to, &by], form, enc, wrapped)
    };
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
            at(DATA_KEY_FORM, 97, 40),
            "not of the form",
        ),
        ("the form for a P-384 key alone", at("", 97, 40), older),
        (
            "the first form for a pair",
            at(PAIR_METHOD, 1665, 48),
            older,
        ),
        (
            "another maker than its address names",
            changed(&item, |w| w.maker = to.clone()),
            "not of the form",
        ),
        (
            "no maker",
            changed(&item, |w| w.maker.clear()),
            "not of the form",
        ),
        (
            "no form, and the lengths of a pair",
            changed(&item, |w| w.form.clear()),
            older,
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
    let archive = c.archive_for(&c.recovery().recipient);
    let input = c.prepared(&archive);
    let board = held(&c.lost.transport);
    let refused = async |input: &Input| {
        let why = refusal(c.plan(&archive, &board, Some(input), &[]).await);
        assert!(why.contains("target's KeyPlan does not list"), "{why}");
    };
    // Another node, and the recovery key.
    c.replaced();
    c.plan(&archive, &board, Some(&input), &[]).await.unwrap();
    w.key_plan(&[&Key::new()], &[c.recovery()]);
    refused(&input).await;
    c.replaced();
    for name in [c.recovery().label(), Key::new().label(), older_label()] {
        let mut input = input.clone();
        input.node_thumbprint = Some(name);
        input.add.clear();
        refused(&input).await;
    }
}

/// Without the document: which wraps of an archive a node of the target can open is said as key@ would open them.
///
/// verifies: REQ-BACKUP-043
#[tokio::test]
async fn every_data_key_needs_a_wrap_that_the_node_can_open() {
    let c = Case::new();
    let node = &c.lost.node;
    // An older wrap stands under a label of its own, and here also under that of the pair.
    let (pair, older) = (wrap_item(0, node, node), older_wrap(0, &older_label()));
    let same = older_wrap(0, &node.label());
    let board = held(&c.lost.transport);
    let planned = async |wraps: &[&Item]| {
        let mut content = Content::default();
        let wraps = wraps.iter().copied().cloned();
        add(&mut content, wraps.chain([key_item(0)]));
        let archive = content.write_for(&[&c.lost.transport.recipient], false);
        c.plan(&archive, &board, None, &[]).await
    };
    let named = |item: &Item, form: &str| changed(item, |w| w.form = form.to_owned());
    let short = changed(&older, |w| w.wrapped_key.truncate(39));
    let (later, bare) = (named(&pair, "atoom-key-pair-v9"), named(&pair, ""));
    let of_recovery = wrap_item(0, c.recovery(), node);
    let of_pair = named(&same, DATA_KEY_FORM);
    // By the lost node, which the plan lists no more, and by the recovery key without a document.
    let (by_lost, by_recovery) = (
        wrap_item(0, node, c.lost_node()),
        wrap_item(0, node, c.recovery()),
    );

    c.replaced();
    for good in [
        &[&pair][..],
        &[&pair, &older],
        &[&pair, &of_recovery],
        // What key@ does not look at does not matter.
        &[&pair, &short],
    ] {
        planned(good).await.unwrap();
    }
    for (bad, older_wraps) in [
        (&[&of_recovery][..], 0),
        (&[&later], 0),
        (&[&by_lost], 0),
        (&[&by_recovery], 0),
        (&[&by_lost, &by_recovery, &of_recovery], 0),
        (&[&of_pair], 1),
        (&[&older], 1),
        (&[&same], 1),
        (&[&bare], 1),
        (&[&short], 1),
        (&[&later, &older], 1),
        (&[&bare, &older], 2),
        (&[&of_recovery, &older], 1),
    ] {
        let why = refusal(planned(bad).await);
        let end = match older_wraps {
            0 => ": acme/data/1".to_owned(),
            n => format!(": acme/data/1; the archive has {n} older wraps, which this release"),
        };
        assert!(why.contains("data keys with no wrap"), "{why}");
        if older_wraps == 0 {
            assert!(why.ends_with(&end), "{why}");
        } else {
            assert!(why.contains(&end), "{why}");
        }
    }
}

/// The BackupPlan and the KeyPlan may name two recovery keys while one is replaced: neither is a node.
#[tokio::test]
async fn a_recovery_key_is_no_node_when_the_plans_name_two() {
    let c = Case::new();
    let w = &c.lost.w;
    let mut content = Content::default();
    add(
        &mut content,
        [key_item(0), wrap_item(0, c.recovery(), &c.lost.node)],
    );
    let archive = content.write_for(&[&c.lost.transport.recipient], false);
    let board = held(&c.lost.transport);
    let refused = async || {
        let why = refusal(c.plan(&archive, &board, None, &[]).await);
        assert!(why.contains("data keys with no wrap"), "{why}");
    };
    // The KeyPlan's alone.
    w.key_plan(&[&c.lost.node], &[c.recovery()]);
    w.backup_plan(&Key::new());
    refused().await;
    // The BackupPlan's alone, and the KeyPlan lists it as a node.
    w.key_plan(&[&c.lost.node, c.recovery()], &[]);
    w.backup_plan(c.recovery());
    refused().await;
}

/// The older wraps of a stolen node are left out as every older wrap is. So the label of its pair is all that the operator
/// names, and the label of an older wrap is a mistake.
///
/// verifies: REQ-BACKUP-087
#[tokio::test]
async fn a_stolen_node_is_named_by_the_label_of_its_pair_alone() {
    let (mut c, older) = Case::of_pairs().with_older_wraps();
    for of in 0..KEYS.len() {
        let kept = [&c.lost.node, c.recovery()].map(|to| wrap_item(of, to, &c.lost.node));
        add(&mut c.lost.content, kept);
    }
    let archive = c.archive_for(&c.recovery().recipient);
    c.replaced();
    let me = held(c.recovery());
    let stolen = c.lost_node().label();
    for names in [vec![older.clone()], vec![stolen.clone(), older.clone()]] {
        let said = refusal(c.plan(&archive, &me, None, &names).await);
        assert!(
            said.contains("that no data key wrap for a pair in the archive is for or by"),
            "{said}"
        );
    }

    let one = [stolen.clone()];
    let applied = c.applied(&archive, &me, None, &one).await;
    for name in [&stolen, &older] {
        assert!(!applied.wraps.iter().any(|(key, _)| key.contains(name)));
    }
    // For each data key its item, and the wraps of the node that is kept for itself and for the recovery key.
    assert_eq!(applied.wraps.len(), 12);
    for fact in &applied.facts {
        assert_eq!(fact["without_recipients"], serde_json::json!(one));
        assert_eq!(fact["wraps_left_out"], 8);
    }
}

const UNLISTED: &str = "data key wraps for or by pairs that the target's KeyPlan does not list:\n";

/// The digest of the plan as the form `restore-plan/4` has it, made here from its parts alone.
fn digest_of(p: &Plan, recipients: &[String]) -> String {
    let kinds: Vec<_> = p
        .kinds
        .iter()
        .map(|r| {
            serde_json::json!({"kind": r.kind, "items": r.items, "tenants": r.tenants, "sha384": r.sha384})
        })
        .collect();
    let covered = serde_json::json!({
        "format": "restore-plan/4",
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
        "older_wraps_left_out": 8,
        "unreadable_wraps_left_out": 0,
        "keys_left_out": 0,
    });
    sha384(&serde_json_canonicalizer::to_vec(&covered).unwrap())
}

/// The plan shows whose wraps would be written although the `KeyPlan` does not list them. So a stolen node that was forgotten
/// is seen, and a node that broke keeps its wraps. The digest does not cover it; it covers the number of older wraps.
///
/// verifies: REQ-BACKUP-087
#[tokio::test]
async fn the_plan_shows_the_wraps_of_recipients_that_are_not_listed() {
    let (mut c, _) = Case::of_pairs().with_older_wraps();
    for of in 0..KEYS.len() {
        let kept = [&c.lost.node, c.recovery()].map(|to| wrap_item(of, to, &c.lost.node));
        add(&mut c.lost.content, kept);
    }
    let archive = c.archive_for(&c.recovery().recipient);
    c.replaced();
    let me = held(c.recovery());
    let lost = c.lost_node().label();
    let mut recipients = vec![c.lost.node.label(), c.recovery().label()];
    recipients.sort();

    // A node that broke: nothing is refused, and its label is shown.
    let broken = c.plan(&archive, &me, None, &[]).await.unwrap();
    // Those for itself and those for the recovery key.
    let shown = [(lost.clone(), 8)].into();
    assert_eq!(broken.unlisted, shown);
    assert_eq!(
        broken.to_json()["unlisted_recipients"],
        serde_json::json!(shown)
    );
    let said = broken.to_text();
    assert!(said.contains(&format!("{UNLISTED}  {lost}: 8\n")), "{said}");
    assert!(
        said.contains("for a stolen node, give its label to --without-recipient"),
        "{said}"
    );
    assert!(!said.contains("more pairs"), "{said}");
    assert_eq!(broken.digest, digest_of(&broken, &recipients));

    // Named: nothing is left to show.
    let none = c.plan(&archive, &me, None, &[lost]).await.unwrap();
    assert!(none.unlisted.is_empty());
    assert!(!none.to_text().contains(UNLISTED));
    assert_eq!(none.to_json().get("unlisted_recipients"), None);
    assert_eq!(none.digest, digest_of(&none, &recipients));
}

/// A recovery key is not shown, also when the `KeyPlan` does not list it.
#[tokio::test]
async fn a_recovery_key_is_no_recipient_that_is_not_listed() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    c.lost.w.key_plan(&[c.lost_node()], &[]);
    let p = c
        .plan(&archive, &held(c.recovery()), None, &[])
        .await
        .unwrap();
    assert!(p.unlisted.is_empty(), "{:?}", p.unlisted);
}

/// The text names 16 labels in their order and counts the others; the JSON has all.
#[tokio::test]
async fn the_text_of_a_plan_names_sixteen_recipients_that_are_not_listed() {
    let mut c = Case::of_pairs();
    let mut gone: Vec<String> = Vec::new();
    for more in [16, 3] {
        for _ in 0..more {
            let key = Key::new();
            gone.push(key.label());
            add(&mut c.lost.content, [wrap_item(0, &key, &key)]);
        }
        gone.sort();
        let archive = c.archive_for(&c.recovery().recipient);
        let p = c
            .plan(&archive, &held(c.recovery()), None, &[])
            .await
            .unwrap();
        let shown: String = gone[..16].iter().map(|l| format!("  {l}: 1\n")).collect();
        let rest = gone.len() - 16;
        let end = if rest == 0 {
            "  a node that broke".to_owned()
        } else {
            format!("  and {rest} more pairs\n")
        };
        let said = p.to_text();
        assert!(said.contains(&format!("{UNLISTED}{shown}{end}")), "{said}");
        let json = p.to_json();
        let all = json["unlisted_recipients"].as_object().unwrap();
        assert!(all.keys().eq(&gone), "{all:?}");
    }
}

/// A pair file opens what is closed to it, and looks at the method and the recipient first.
///
/// verifies: REQ-BACKUP-090
#[test]
fn a_pair_file_is_used_for_its_own_stanza_alone_and_says_when_that_does_not_open() {
    let (mine, other) = (Key::new(), Key::new());
    let file = held(&mine);
    assert_eq!(file.label(), mine.label());
    let key = ArchiveKey::generate().unwrap();
    let wrap = |k: &Key| k.recipient.wrap(&LABELS, &key, BOUNDARY).unwrap();
    let (own, theirs) = (wrap(&mine), wrap(&other));
    let opened = file.open(&LABELS, &own, BOUNDARY).unwrap().unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    assert!(file.open(&LABELS, &theirs, BOUNDARY).unwrap().is_none());

    let of = |method: &str, to: &str, enc: &[u8], wrapped: &[u8]| {
        let s = Stanza::new(method, to, enc.to_vec(), wrapped.to_vec()).unwrap();
        file.open(&LABELS, &s, BOUNDARY)
    };
    // With a point of zeros, or with none, a key agreement would fail, so none is done.
    let me = mine.label();
    let (enc, sealed) = (&[0; 1665][..], &[0; 48][..]);
    for (method, to, enc, sealed) in [
        (PAIR_METHOD, other.label(), enc, sealed),
        ("atoom-key-pair-v9", me.clone(), b"", &[1]),
    ] {
        assert!(of(method, &to, enc, sealed).unwrap().is_none(), "{method}");
    }
    assert!(of(PAIR_METHOD, &me, enc, sealed).is_err());

    // Its own stanza, damaged: no key that is missing, but a wrap that does not open.
    let mut wrapped = own.wrapped().to_vec();
    wrapped[0] ^= 1;
    let mut other_enc = own.enc().to_vec();
    other_enc[0] ^= 1;
    for r in [
        of(PAIR_METHOD, &me, own.enc(), &wrapped),
        of(PAIR_METHOD, &me, &other_enc, own.wrapped()),
        of(PAIR_METHOD, &me, theirs.enc(), own.wrapped()),
        file.open(&LABELS, &own, "stage"),
    ] {
        assert!(matches!(r, Err(Error::Unwrap)), "{r:?}");
    }
}

/// `store restore pair` and the two public pairs of `store restore prepare`, as an operator runs them. The public key of a
/// P-384 key, which an older release took, is refused by name for each of them.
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
    assert_eq!(KeyFile::read(Path::new(&out)).unwrap().label(), named);
    // The file is not written over, and a second pair is another one.
    let (code, said) = make(&[]);
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("never written over"), "{said}");
    assert_eq!(std::fs::read(&out).unwrap(), written);

    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    let (from, sha) = (c.lost.w.folder.path().to_str().unwrap(), sha384(&archive));
    std::fs::write(path("recovery"), c.recovery().file()).unwrap();
    plan_file(dir.path(), &[c.lost_node()]);
    let node = c.lost.node.public();
    // The SubjectPublicKeyInfo of the node's P-384 half, as `key check` of an older release and openssl wrote it.
    let spki = [
        unhex("3076301006072a8648ce3d020106052b81040022036200"),
        node[1568..].to_vec(),
    ]
    .concat();
    assert_eq!(spki.len(), 120);
    for (name, content) in [
        ("raw", node.clone()),
        ("url", (URL_SAFE_NO_PAD.encode(&node) + "\r\n").into_bytes()),
        ("std", (STANDARD.encode(&node) + "\n").into_bytes()),
        ("long", (STANDARD.encode(&node) + "\n\n\n").into_bytes()),
        ("short", node[..1664].to_vec()),
        ("alone-der", spki.clone()),
        (
            "alone-url",
            (URL_SAFE_NO_PAD.encode(&spki) + "\n").into_bytes(),
        ),
        ("alone-std", (STANDARD.encode(&spki) + "\n").into_bytes()),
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
            "--key-plan",
            &path("key-plan.jws"),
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
    let me = c.lost.node.label();
    for form in ["raw", "url", "std"] {
        let (code, said) = prepare(&format!("of-{form}"), form, "transport", &me);
        assert_eq!(code, Some(0), "{form}: {said}");
        assert_no_key(&said);
        let made = std::fs::read(path(&format!("of-{form}"))).unwrap();
        let made: Input = serde_json::from_slice(&made).unwrap();
        assert_eq!((made.format.as_str(), made.add.len()), (FORMAT, KEYS.len()));
        assert_eq!(made.archive_stanza.unwrap().recipient(), named);
    }
    let alone = |flag: &str| {
        format!(
            "--{flag}: the file holds a P-384 key alone, which this release does not take: give the public pair of an \
             ML-KEM-1024 and a P-384 key"
        )
    };
    for (node, archive, typed, code, why) in [
        (
            "long",
            "transport",
            &me,
            2,
            "--for-node: not a public pair".to_owned(),
        ),
        (
            "short",
            "transport",
            &me,
            2,
            "--for-node: not a public pair".to_owned(),
        ),
        (
            "raw",
            "short",
            &me,
            2,
            "--for-archive: not a public pair".to_owned(),
        ),
        ("raw", "transport", &named, 3, "another label".to_owned()),
        ("alone-der", "transport", &me, 3, alone("for-node")),
        ("alone-url", "transport", &me, 3, alone("for-node")),
        ("alone-std", "transport", &me, 3, alone("for-node")),
        ("raw", "alone-der", &me, 3, alone("for-archive")),
        ("raw", "alone-url", &me, 3, alone("for-archive")),
        ("raw", "alone-std", &me, 3, alone("for-archive")),
    ] {
        let (got, said) = prepare("none", node, archive, typed);
        assert_eq!(got, Some(code), "{node} {archive}: {said}");
        assert!(said.contains(&why), "{node} {archive}: {said}");
        assert!(!Path::new(&path("none")).exists());
    }
}

/// A value that a program kept while the node was lost opens under the key that the restored node holds. No configuration of the
/// target names the program, and the plan counts its key among those that a restore keeps.
///
/// verifies: REQ-KEYS-319
#[tokio::test]
async fn a_value_of_a_program_opens_on_the_restored_node() {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, RandomizedNonceKey};
    use sluis_backup::envelope::{Address, PROGRAM, SECRET, open_envelope};

    let id = format!("photos.root.{}", "a".repeat(77));
    // As key@ seals it, before the backup.
    let header = [1u8, PROGRAM, 0, 0, 0, 1];
    let mut aad = [&b"sluis-seal-v1"[..], &header].concat();
    for part in [BOUNDARY, "-", "program-key", &id] {
        aad.extend(u16::try_from(part.len()).unwrap().to_be_bytes());
        aad.extend(part.as_bytes());
    }
    let mut sealed = b"a value".to_vec();
    let nonce = RandomizedNonceKey::new(&AES_256_GCM, &PROGRAM_KEY)
        .unwrap()
        .seal_in_place_append_tag(Aad::from(aad), &mut sealed)
        .unwrap();
    let value = [&header[..], nonce.as_ref(), &sealed].concat();

    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    let (input, applied) = c.goes_round(&archive).await;
    // The target holds the restored items now; the plan is asked of an empty one.
    let fresh = Case::of_pairs();
    fresh.lost.w.put_archive(BOUNDARY, &archive);
    fresh.lost.w.key_plan(&[&c.lost.node], &[c.recovery()]);
    let board = held(&c.lost.transport);
    let said = fresh
        .plan(&archive, &board, Some(&input), &[])
        .await
        .unwrap()
        .to_text();
    assert!(said.contains("data keys for program: 1,"), "{said}");
    let address = format!(
        "{BOUNDARY}/-/data-key-wrap/program/photos.root/1/{}/{}",
        c.lost.node.label(),
        c.recovery().label()
    );
    let (_, wrap) = applied.wraps.iter().find(|(k, _)| *k == address).unwrap();
    let (purpose, key) = opened(&c.lost.node, c.recovery(), wrap, "photos.root");
    assert_eq!(purpose, "program");
    let key = DataKey::from_bytes(Zeroizing::new(key.try_into().unwrap()));
    let at = |id| Address {
        boundary: BOUNDARY,
        tenant: "",
        kind: "program-key",
        id,
    };
    let text = open_envelope(&key, &value, PROGRAM, &at(&id)).unwrap();
    assert_eq!(text.as_slice(), b"a value");
    assert!(open_envelope(&key, &value, SECRET, &at(&id)).is_err());
    let other = id.replace("root", "index");
    assert!(open_envelope(&key, &value, PROGRAM, &at(&other)).is_err());
}
