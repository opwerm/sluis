//! Items of an archive that no node of the `KeyPlan` made, or that are not as key@ writes them. The new node gets only the data keys
//! that a node of the plan made.

use std::path::Path;

use super::super::refusal;
use super::pairs::{Case, added};
use super::*;

/// What a restore leaves of a data key: its item, the two wraps of the lost node and the one for the new node.
const HELD: usize = 4;

/// Another key than those of [`KEYS`].
const ANOTHER: [u8; 32] = [0xee; 32];

/// A wrap of [`ANOTHER`] for `to` that `by` made, under the name of the maker `named`.
fn wrap_by(of: usize, to: &Key, by: &Key, named: &Key) -> Item {
    let (tenant, name, scope, purpose, _) = KEYS[of];
    let made = wrap_of(tenant, name, scope, purpose, ANOTHER, to, by);
    let wrap = DataKeyWrap::decode_from_slice(&made.value).unwrap();
    let item = item_of(
        tenant,
        name,
        [&to.label(), &named.label()],
        DATA_KEY_FORM,
        wrap.ephemeral_public,
        wrap.wrapped_key,
    );
    checked(item, scope, purpose, ANOTHER)
}

/// The item of the second generation of a data key.
fn next_key(of: usize, key: [u8; 32]) -> Item {
    let (tenant, name, ..) = KEYS[of];
    let mut item = key_item_of(tenant, name, "", "", key);
    item.address = item.address.replace("/1", "/2");
    generation(item, 2)
}

/// The item with another generation in its value.
fn generation(mut item: Item, generation: u32) -> Item {
    let mut value = DataKeyWrap::decode_from_slice(&item.value).unwrap();
    value.generation = generation;
    item.value = value.encode_to_vec();
    item
}

impl Case {
    /// Takes the item of a data key away.
    fn without_item(&mut self, of: usize) {
        self.without(&key_item(of).address);
    }

    fn without(&mut self, gone: &str) {
        for of_kind in self.lost.content.items.values_mut() {
            of_kind.retain(|i| i.address != gone);
        }
    }
}

/// The document of the recovery key for the new node, and what `prepare` found.
fn made(c: &Case) -> anyhow::Result<Made> {
    let archive = c.archive_for(&c.recovery().recipient);
    c.make(&held(c.recovery()), &archive, Some(c.lost.rewrap()))
}

fn why(c: &Case) -> String {
    let why = words(made(c).map(|m| m.input));
    assert_no_key(&why);
    why
}

/// The keys that a document gives the new node, by the place in [`KEYS`].
fn given(c: &Case, input: &Input) -> Vec<Vec<u8>> {
    KEYS.iter()
        .map(|(tenant, name, scope, ..)| {
            let address = format!(
                "{BOUNDARY}/{tenant}/data-key-wrap/{name}/1/{}/{}",
                c.lost.node.label(),
                c.recovery().label()
            );
            let item = input.add.iter().find(|a| a.address == address).unwrap();
            let value = STANDARD.decode(&item.value).unwrap();
            opened(&c.lost.node, c.recovery(), &value, scope).1
        })
        .collect()
}

/// Beside the wrap of a node, one by an unknown pair is passed over and counted: under a name of its own, under that of the recovery
/// key, and under that of a node of the plan.
///
/// verifies: REQ-BACKUP-109
#[test]
fn a_wrap_by_an_unknown_pair_is_passed_over() {
    let mut c = Case::of_pairs();
    let (them, second) = (Key::new(), Key::new());
    // A second node of the plan, which had made no wrap for the recovery key yet.
    c.lost.makers.push(second.recipient.clone());
    for of in 0..KEYS.len() {
        let to = &c.lost.w.recovery;
        let wraps = [&them, to, &second].map(|named| wrap_by(of, to, &them, named));
        add(&mut c.lost.content, wraps);
    }
    let made = made(&c).unwrap();
    assert_eq!(made.wraps_passed_over, 12);
    let want: Vec<Vec<u8>> = KEYS.iter().map(|k| k.4.to_vec()).collect();
    assert_eq!(given(&c, &made.input), want);
}

/// Alone, a wrap by an unknown pair gives no key, and the data key is refused by name.
///
/// verifies: REQ-BACKUP-109
#[test]
fn a_wrap_by_an_unknown_pair_alone_is_refused() {
    let them = Key::new();
    let hint = "can open: acme/data/1; the archive has wraps for --identity that no node of --key-plan made, that do not open or";
    for named in 0..3 {
        let mut c = Case::of_pairs();
        let (node, to) = (&c.lost.w.node, &c.lost.w.recovery);
        let genuine = wrap_item(0, to, node).address;
        let wrap = wrap_by(0, to, &them, [&them, to, node][named]);
        for of_kind in c.lost.content.items.values_mut() {
            of_kind.retain(|i| i.address != genuine);
        }
        add(&mut c.lost.content, [wrap]);
        let why = why(&c);
        assert!(why.contains(hint), "{named}: {why}");
    }
}

/// The recovery key is no node: a wrap that it made for itself is not opened.
#[test]
fn a_wrap_by_the_recovery_key_for_itself_is_no_wrap_by_a_node() {
    let mut c = Case::of_pairs();
    let to = &c.lost.w.recovery;
    let own = wrap_by(0, to, to, to);
    add(&mut c.lost.content, [own]);
    assert_eq!(made(&c).unwrap().wraps_passed_over, 1);
}

/// Two nodes of the plan made wraps that hold two keys: the item of the data key says which one it is, whichever is read first.
///
/// verifies: REQ-BACKUP-109
#[test]
fn of_two_keys_the_item_says_which() {
    for _ in 0..4 {
        let mut c = Case::of_pairs();
        let second = Key::new();
        c.lost.makers.push(second.recipient.clone());
        let same = wrap_item(1, &c.lost.w.recovery, &second);
        add(&mut c.lost.content, [same]);
        assert_eq!(made(&c).unwrap().wraps_passed_over, 0);
        let other = wrap_by(0, &c.lost.w.recovery, &second, &second);
        add(&mut c.lost.content, [other]);
        let made = made(&c).unwrap();
        assert_eq!(made.wraps_passed_over, 1);
        assert_eq!(given(&c, &made.input)[0], KEYS[0].4);
    }
}

/// Every wrap that is added has the check of a holder of the data key, for its own address.
///
/// verifies: REQ-KEYS-338
#[test]
fn an_added_wrap_has_its_check() {
    let c = Case::of_pairs();
    let input = made(&c).unwrap().input;
    for (.., scope, purpose, key) in KEYS {
        let id = format!("/{purpose}/");
        let added = input.add.iter().find(|a| a.address.contains(&id)).unwrap();
        let item = Item {
            address: added.address.clone(),
            version: 1,
            value: STANDARD.decode(&added.value).unwrap(),
            expires_at: None,
            indexes: vec![],
        };
        assert_eq!(checked(item.clone(), scope, purpose, key), item);
    }
}

/// The item of a key that has no wrap, and wraps without the item of their key: neither stops a restore nor is written, and the plan
/// says how many there are.
///
/// verifies: REQ-BACKUP-111
#[tokio::test]
async fn an_item_without_wraps_and_wraps_without_an_item_are_left_out() {
    let mut c = Case::of_pairs();
    c.without_item(1);
    add(&mut c.lost.content, [next_key(0, ANOTHER)]);

    let archive = c.archive_for(&c.recovery().recipient);
    let input = c.prepared(&archive);
    assert_eq!(input.add.len(), KEYS.len() - 1);
    c.replaced();
    let board = held(&c.lost.transport);
    let p = c.plan(&archive, &board, Some(&input), &[]).await.unwrap();
    assert_eq!((p.keys_without_item, p.keys_without_wrap), (1, 1));
    assert_eq!(p.data_keys.values().sum::<u64>(), KEYS.len() as u64 - 1);
    let said = p.to_text();
    for line in [
        "data keys without the item of the key itself: 1;",
        "data keys with no wrap at all in the archive: 1;",
    ] {
        assert!(said.contains(line), "{said}");
    }
    let applied = c.applied(&archive, &board, Some(&input), &[]).await;
    assert_eq!(applied.wraps.len(), HELD * (KEYS.len() - 1));
    let left: Vec<&String> = applied.wraps.iter().map(|(a, _)| a).collect();
    assert!(
        left.iter()
            .all(|a| !a.contains("/mac/") && !a.contains("/data/2")),
        "{left:?}"
    );
}

/// What is neither a data key nor a wrap: at no address of one, or with a value that does not decode or is not of the address. None stops the restore, and none is written.
///
/// verifies: REQ-BACKUP-111
#[tokio::test]
async fn what_is_no_data_key_is_left_out() {
    let mut c = Case::of_pairs();
    let at = |id: &str, value: &[u8]| Item {
        address: format!("{BOUNDARY}/acme/data-key-wrap/{id}"),
        version: 1,
        value: value.to_vec(),
        expires_at: None,
        indexes: vec![],
    };
    let (node, them) = (c.lost.w.node.label(), Key::new().label());
    let whole = wrap_item(0, &c.lost.w.recovery, &c.lost.w.node);
    let bad = [
        at("data/1x", b""),
        at("data/01", &key_item(0).value),
        at("data/1/a/b/c", b"x"),
        at("data", b""),
        at(&format!("data/1/{them}/{node}"), &[0xff; 3]),
        at(&format!("data/1/{them}/{them}"), &whole.value),
        at("data/9", b"not a key"),
    ];
    let n = bad.len() as u64;
    c.without(&whole.address);
    let second = Key::new();
    c.lost.makers.push(second.recipient.clone());
    let genuine = wrap_item(0, &c.lost.w.recovery, &second);
    add(&mut c.lost.content, [genuine]);
    add(&mut c.lost.content, bad);

    let archive = c.archive_for(&c.recovery().recipient);
    let input = c.prepared(&archive);
    assert_eq!(input.add.len(), KEYS.len());
    c.replaced();
    let board = held(&c.lost.transport);
    let p = c.plan(&archive, &board, Some(&input), &[]).await.unwrap();
    assert_eq!(p.withdrawals.unreadable_wraps_left_out, n);
    let said = p.to_text();
    let line = format!("neither a data key nor a wrap: {n};");
    assert!(said.contains(&line), "{said}");
    let applied = c.applied(&archive, &board, Some(&input), &[]).await;
    assert_eq!(applied.wraps.len(), HELD * KEYS.len());
}

/// An unknown data key, with a wrap of the right form for every pair: `prepare` names it, and the operator leaves it out.
///
/// verifies: REQ-BACKUP-111
#[tokio::test]
async fn an_unknown_data_key_is_named_and_left_out() {
    let mut c = Case::of_pairs();
    let them = Key::new();
    let (node, to) = (&c.lost.w.node, &c.lost.w.recovery);
    let next = |to: &Key| {
        let mut item = wrap_by(0, to, &them, node);
        item.address = item.address.replace("/data/1/", "/data/2/");
        generation(item, 2)
    };
    let items = [next_key(0, ANOTHER), next(to), next(node)];
    add(&mut c.lost.content, items);
    let why = why(&c);
    assert!(
        why.contains("that --identity can open: acme/data/2;") && why.contains("--without-key"),
        "{why}"
    );

    c.lost.without_keys.insert("acme/data/2".to_owned());
    let archive = c.archive_for(&c.recovery().recipient);
    let input = c.prepared(&archive);
    assert_eq!(
        input.without_keys,
        [format!("{BOUNDARY}/acme/data-key-wrap/data/2")]
    );
    assert_eq!(input.add.len(), KEYS.len());
    c.replaced();
    let board = held(&c.lost.transport);
    let p = c.plan(&archive, &board, Some(&input), &[]).await.unwrap();
    assert_eq!(p.withdrawals.keys_left_out, 1);
    let applied = c.applied(&archive, &board, Some(&input), &[]).await;
    assert_eq!(applied.wraps.len(), HELD * KEYS.len());
    assert!(applied.wraps.iter().all(|(a, _)| !a.contains("/data/2")));

    // The board takes the names of the document at their word, and no other.
    for (without, say) in [
        (
            vec!["acme/data-key-wrap/data/3"],
            "that the archive does not have",
        ),
        (
            vec!["acme/data-key-wrap/data/2/a/b"],
            "at no address of one",
        ),
        (vec!["acme/kv-secret/data/2"], "at no address of one"),
        (vec!["acme/data-key-wrap/data/2"; 2], "a data key twice"),
    ] {
        let mut other = input.clone();
        other.without_keys = without.iter().map(|a| format!("{BOUNDARY}/{a}")).collect();
        let why = refusal(c.plan(&archive, &board, Some(&other), &[]).await);
        assert!(why.contains(say), "{without:?}: {why}");
    }
}

/// `--without-key` names a data key that the archive has, or it is a mistake of the operator.
#[test]
fn a_data_key_that_is_not_there_cannot_be_left_out() {
    let mut c = Case::of_pairs();
    c.lost.without_keys.insert("acme/data/9".to_owned());
    let why = why(&c);
    assert!(why.contains("\"acme/data/9\""), "{why}");
    for (name, ok) in [
        ("acme/data/1", true),
        ("-/mac/1", true),
        ("-/secret/dev/1", true),
        ("-/secret/1", false),
        ("acme/data/01", false),
        ("acme/data/0", false),
        ("acme/data/1/x/y", false),
        ("/data/1", false),
        ("data", false),
        ("", false),
    ] {
        assert_eq!(prepare::is_data_key(name), ok, "{name}");
    }
}

/// More keys that no wrap opens than a refusal names: all their names go to a new file, which the next run reads.
///
/// verifies: REQ-BACKUP-112
#[test]
fn the_names_of_all_closed_keys_are_written_to_a_file() {
    let mut c = Case::of_pairs();
    let them = Key::new();
    let names: BTreeSet<String> = (2..32).map(|g| format!("acme/data/{g}")).collect();
    for g in 2..32 {
        let items = [key_item(0), wrap_by(0, c.recovery(), &them, &them)].map(|mut item| {
            item.address = item.address.replace("/data/1", &format!("/data/{g}"));
            generation(item, g)
        });
        add(&mut c.lost.content, items);
    }
    let folder = c.lost.w.folder.path().join("names");
    c.lost.closed_keys = Some(folder.clone());
    let said = why(&c);
    assert!(said.contains(" and 10 more"), "{said}");
    let read = prepare::read_names(&folder).unwrap();
    assert_eq!(read.iter().cloned().collect::<BTreeSet<_>>(), names);
    // It is never written over.
    let said = why(&c);
    assert!(said.contains("--closed-keys: the file exists"), "{said}");

    c.lost.without_keys = read.into_iter().collect();
    let made = made(&c).unwrap();
    assert_eq!(made.input.add.len(), KEYS.len());
    assert_eq!(made.input.without_keys.len(), names.len());

    std::fs::write(&folder, "acme/data/2\nacme\n").unwrap();
    let said = prepare::read_names(&folder).unwrap_err().to_string();
    assert!(said.contains("line 2 is not a data key"), "{said}");
}

/// The nodes still have their keys, so nothing is wrapped anew. The names of the keys that `plan` would refuse are written all the same,
/// and then the plan refuses nothing. A key that a node can open is not one of them, though `--identity` has no wrap of it.
///
/// verifies: REQ-BACKUP-112
#[tokio::test]
async fn the_names_are_written_without_a_new_node() {
    let mut c = Case::of_pairs();
    let them = Key::new();
    let mut names = BTreeSet::new();
    for g in 2..32 {
        let items = [key_item(0), wrap_by(0, c.recovery(), &them, &them)].map(|mut item| {
            item.address = item.address.replace("/data/1", &format!("/data/{g}"));
            generation(item, g)
        });
        add(&mut c.lost.content, items);
        names.insert(format!("acme/data/{g}"));
    }
    c.without(&wrap_item(0, &c.lost.w.recovery, &c.lost.w.node).address);
    let archive = c.archive_for(&c.recovery().recipient);
    let expect = sha384(&archive);
    let prepare = |c: &Case| c.lost.prepare(c.recovery(), BOUNDARY, &expect, None);
    prepare(&c).unwrap();

    let file = c.lost.w.folder.path().join("names");
    c.lost.closed_keys = Some(file.clone());
    let said = prepare(&c).unwrap_err().to_string();
    assert!(
        said.contains("a node of --key-plan can open") && said.contains(" and 10 more"),
        "{said}"
    );
    let read = prepare::read_names(&file).unwrap();
    assert_eq!(read.iter().cloned().collect::<BTreeSet<_>>(), names);

    c.lost.without_keys = read.into_iter().collect();
    c.lost.closed_keys = Some(c.lost.w.folder.path().join("none"));
    let input = prepare(&c).unwrap();
    assert_eq!(input.without_keys.len(), names.len());
    assert!(!c.lost.w.folder.path().join("none").exists());
    let recovery = held(c.recovery());
    let p = c
        .plan(&archive, &recovery, Some(&input), &[])
        .await
        .unwrap();
    assert_eq!(p.withdrawals.keys_left_out, names.len() as u64);
}

/// With the plan of other nodes no data key opens. That is a wrong flag, so no names are written: read back, they would leave out every key.
///
/// verifies: REQ-BACKUP-112
#[test]
fn a_wrong_key_plan_writes_no_names() {
    let mut c = Case::of_pairs();
    c.lost.makers = vec![Key::new().recipient];
    let file = c.lost.w.folder.path().join("names");
    c.lost.closed_keys = Some(file.clone());
    let said = why(&c);
    assert!(said.contains("is not the one of the archive"), "{said}");
    let archive = c.archive_for(&c.recovery().recipient);
    let said = c
        .lost
        .prepare(c.recovery(), BOUNDARY, &sha384(&archive), None)
        .unwrap_err()
        .to_string();
    assert!(said.contains("is not the one of the archive"), "{said}");
    assert!(!file.exists());
}

/// A field of the item of a key says something else than its address. The restore writes it as the address says.
///
/// verifies: REQ-BACKUP-113
#[tokio::test]
async fn the_item_of_a_key_says_what_its_address_says() {
    type Change = fn(&mut DataKeyWrap);
    let changes: [(&str, Change); 3] = [
        ("purpose", |w| w.purpose = "mac".to_owned()),
        ("generation", |w| w.generation = 7),
        ("maker", |w| w.maker = "node-9".to_owned()),
    ];
    for (what, change) in changes {
        let mut c = Case::of_pairs();
        let right = key_item(0);
        for items in c.lost.content.items.values_mut() {
            for item in items.iter_mut().filter(|i| i.address == right.address) {
                let mut wrap = DataKeyWrap::decode_from_slice(&item.value).unwrap();
                change(&mut wrap);
                item.value = wrap.encode_to_vec();
            }
        }
        let archive = c.archive_for(&c.recovery().recipient);
        let input = c.prepared(&archive);
        assert_eq!(input.add.len(), KEYS.len(), "{what}");
        c.replaced();
        let board = held(&c.lost.transport);
        let p = c.plan(&archive, &board, Some(&input), &[]).await.unwrap();
        assert_eq!(p.withdrawals.wraps_put_right, 1, "{what}");
        assert_eq!(p.withdrawals.unreadable_wraps_left_out, 0, "{what}");
    }
}

/// Good items have an end date, no index rows or an undeclared one, or a version that the store does not take. The restore writes them
/// as key@ does, counts them, and leaves nothing out.
///
/// verifies: REQ-BACKUP-113
#[tokio::test]
async fn items_with_what_key_never_gives_them_are_put_right() {
    type Change = fn(&mut Item);
    let changes: [(&str, Change); 5] = [
        ("an end date that has passed", |i| {
            i.expires_at = Some("2026-01-01T00:00:00Z".to_owned());
        }),
        ("an end date to come", |i| {
            i.expires_at = Some("2099-01-01T00:00:00Z".to_owned());
        }),
        ("no index rows", |i| i.indexes.clear()),
        ("an index row that is not declared", |i| {
            i.indexes[0].name = "by_nothing".to_owned();
        }),
        ("a version above the highest", |i| i.version = (1 << 62) + 1),
    ];
    let clean = Case::of_pairs();
    let archive = clean.archive_for(&clean.recovery().recipient);
    let recovery = held(clean.recovery());
    let p = clean.plan(&archive, &recovery, None, &[]).await.unwrap();
    assert_eq!(p.withdrawals.wraps_put_right, 0);
    for (what, change) in changes {
        let mut c = Case::of_pairs();
        let mut changed = 0;
        for items in c.lost.content.items.values_mut() {
            for item in items
                .iter_mut()
                .filter(|i| i.address.contains("/data-key-wrap/data/1"))
            {
                change(item);
                changed += 1;
            }
        }
        assert!(changed > 1);
        let archive = c.archive_for(&c.recovery().recipient);
        let recovery = held(c.recovery());
        let p = c.plan(&archive, &recovery, None, &[]).await.unwrap();
        assert_eq!(p.withdrawals.wraps_put_right, changed, "{what}");
        assert_eq!(p.withdrawals.unreadable_wraps_left_out, 0, "{what}");
        let applied = c.applied(&archive, &recovery, None, &[]).await;
        // No wrap is added for a new node.
        assert_eq!(applied.wraps.len(), (HELD - 1) * KEYS.len(), "{what}");
    }
}

/// Something else stands at the address of a data key's item, and genuine wraps beside it: values may be sealed under the key, so it is
/// not left out unasked.
///
/// verifies: REQ-BACKUP-111
#[tokio::test]
async fn a_spoiled_item_stops_the_restore_until_the_operator_decides() {
    for spoiled in [vec![], vec![1, 2, 3], {
        let mut value = DataKeyWrap::decode_from_slice(&key_item(0).value).unwrap();
        value.check.clear();
        value.encode_to_vec()
    }] {
        let mut c = Case::of_pairs();
        c.without_item(0);
        let mut item = key_item(0);
        item.value = spoiled;
        add(&mut c.lost.content, [item]);
        let said = why(&c);
        assert!(said.contains("own item is spoiled"), "{said}");
        assert!(said.contains(": acme/data/1;"), "{said}");
        // The board says it too, of an archive that was not prepared for a new node.
        let archive = c.archive_for(&c.recovery().recipient);
        let recovery = held(c.recovery());
        let why = refusal(c.plan(&archive, &recovery, None, &[]).await);
        assert!(why.contains("spoiled: acme/data/1"), "{why}");

        c.lost.without_keys.insert("acme/data/1".to_owned());
        assert_eq!(made(&c).unwrap().input.add.len(), KEYS.len() - 1);
    }
    // One of another key's check opens nothing, and nothing says that it is spoiled.
    let mut c = Case::of_pairs();
    c.without_item(0);
    let (tenant, name, scope, purpose, _) = KEYS[0];
    let theirs = key_item_of(tenant, name, scope, purpose, ANOTHER);
    add(&mut c.lost.content, [theirs]);
    let why = why(&c);
    assert!(why.contains("or that hold another key"), "{why}");
}

/// There is a wrap at the address of the new node's one already, as from a restore before this one: that of the document replaces it.
///
/// verifies: REQ-BACKUP-111
#[tokio::test]
async fn a_wrap_at_the_address_of_a_new_one_is_replaced() {
    let mut c = Case::of_pairs();
    let them = Key::new();
    let items = [
        wrap_by(0, &c.lost.node, &them, c.recovery()),
        wrap_item(1, &c.lost.node, c.recovery()),
    ];
    add(&mut c.lost.content, items);
    let archive = c.archive_for(&c.recovery().recipient);
    let input = c.prepared(&archive);
    let want: Vec<Vec<u8>> = KEYS.iter().map(|k| k.4.to_vec()).collect();
    assert_eq!(given(&c, &input), want);
    c.replaced();
    let board = held(&c.lost.transport);
    let applied = c.applied(&archive, &board, Some(&input), &[]).await;
    assert_eq!(applied.wraps.len(), HELD * KEYS.len());
    for a in &input.add {
        let want = (a.address.clone(), STANDARD.decode(&a.value).unwrap());
        assert!(applied.wraps.contains(&want));
    }
}

/// The document comes to the board as a file. The board takes wraps for the one node by the one pair that opened the archive, and that
/// pair must be a recovery key of the plan, as key@ will ask.
///
/// verifies: REQ-BACKUP-110
#[tokio::test]
async fn the_board_takes_wraps_by_the_pair_of_the_document_alone() {
    let c = Case::of_pairs();
    let archive = c.archive_for(&c.recovery().recipient);
    let good = c.prepared(&archive);
    c.replaced();
    let board = held(&c.lost.transport);
    let p = c.plan(&archive, &board, Some(&good), &[]).await.unwrap();
    let said = p.to_text();
    let line = format!("names the pair that made them, {}", c.recovery().label());
    assert!(said.contains(&line), "{said}");

    let them = Key::new();
    let mut other = good.clone();
    other.add[0] = added(&wrap_by(0, &c.lost.node, &them, &them));
    let why = refusal(c.plan(&archive, &board, Some(&other), &[]).await);
    assert!(why.contains("or by another than its identity"), "{why}");
    // The document names them as its identity too.
    other.identity_thumbprint = them.label();
    for (of, a) in other.add.iter_mut().enumerate() {
        *a = added(&wrap_by(of, &c.lost.node, &them, &them));
    }
    let why = refusal(c.plan(&archive, &board, Some(&other), &[]).await);
    assert!(
        why.contains("recovery_keys of the target's KeyPlan"),
        "{why}"
    );
}

/// `--key-plan` takes the document of the configuration, and says what is wrong with another file.
#[test]
fn the_makers_are_the_nodes_of_a_key_plan_document() {
    let dir = tempfile::tempdir().unwrap();
    let (one, two) = (Key::new(), Key::new());
    let read = |path: &Path| prepare::read_makers(path);
    let makers = read(&plan_file(dir.path(), &[&one, &two])).unwrap();
    let labels: Vec<&str> = makers.iter().map(PairRecipient::label).collect();
    assert_eq!(labels, [one.label(), two.label()]);

    let public = STANDARD.encode(one.public());
    for (what, document, why) in [
        ("no JSON", "x".to_owned(), "not a KeyPlan document"),
        ("no item", "{}".to_owned(), "not a KeyPlan document"),
        (
            "no list",
            r#"{"default":{"node_keys":"x"}}"#.to_owned(),
            "not a KeyPlan document",
        ),
        (
            "no node",
            r#"{"default":{"recipients":[]}}"#.to_owned(),
            "lists no node",
        ),
        (
            "a key that is no pair",
            format!(r#"{{"default":{{"node_keys":["{public}","AAAA"]}}}}"#),
            "node_keys[1] is not a public pair",
        ),
        (
            "too large",
            format!(r#"{{"default":{{}},"x":"{}"}}"#, "x".repeat(1 << 20)),
            "not a KeyPlan document",
        ),
    ] {
        let path = dir.path().join("bad");
        std::fs::write(&path, document).unwrap();
        let said = read(&path).unwrap_err().to_string();
        assert!(said.contains(why), "{what}: {said}");
    }
    let said = read(&dir.path().join("none")).unwrap_err().to_string();
    assert!(said.contains("cannot be read"), "{said}");
}
