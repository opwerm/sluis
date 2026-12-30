//! What `plan` and `apply` take of a prepared document, and what they refuse of one. The board holds no key that could
//! check a document against the audit log, so it takes additions of two kinds, and KV items and passkeys to withhold, and nothing
//! else.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use sluis_backup::{Identity, Item};
use sluis_kit::cli::Refused;
use sluis_proto::sluis::key::v2alpha1::KeyRevocation;
use sluis_store::revocation::thumbprint_label;
use store::restore::input::{Added, FORMAT, Input};
use store::restore::plan::{Plan, Request, plan};
use store::restore::prepared::Prepared;
use store::restore::source::Folder;

use super::common::{BOUNDARY, sealed_for};
use super::restore_apply::{Audit, run_with};
use super::restore_prepare::{Lost, add, wrap_item};
use super::{Key, NOW, RELEASE, World, sha384, thumbprint};

const SECRET: &str = "dev/-/kv-secret/dev.abc";
const VERSION: &str = "dev/-/kv-version/dev.abc.1";
const KEPT: &str = "dev/-/kv-secret/dev.kept";
const PASSKEY: &str = "dev/acme/staff-passkey/stolen";
const PASSKEY_KEPT: &str = "dev/acme/staff-passkey/kept";

/// An item of the archive with a sealed value of its kind.
fn held(address: &str) -> Item {
    Item {
        address: address.to_owned(),
        version: 1,
        value: sealed_for(address.split('/').nth(2).unwrap()),
        expires_at: None,
        indexes: Vec::new(),
    }
}

/// A lost node with two KV secrets, its archive and what `prepare` made of it for the new node, which the `KeyPlan`
/// now lists.
async fn ready() -> (Lost, Vec<u8>, Input) {
    ready_with(Vec::new()).await
}

/// [`ready`] with more items in the archive.
async fn ready_with(more: Vec<Item>) -> (Lost, Vec<u8>, Input) {
    let mut lost = Lost::new();
    add(&mut lost.content, more);
    lost.w.parts.durable = atoom_store_memory::MemoryEngine::new().with_allow_restore(true);
    add(&mut lost.content, [SECRET, VERSION, KEPT].map(held));
    let archive = lost.archive();
    let input = lost
        .prepare(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
        )
        .unwrap();
    lost.w.key_plan(&[&lost.node], &[&lost.w.recovery]);
    (lost, archive, input)
}

/// A revocation of a new key id, as `prepare` adds one.
fn revocation() -> (String, Added) {
    let kid = thumbprint();
    revocation_of("kid", &kid, &thumbprint_label(&kid).unwrap())
}

/// The revocation of a target, whose id has the label.
fn revocation_of(kind: &str, target: &str, label: &str) -> (String, Added) {
    let address = format!("{BOUNDARY}/-/key-revocation/{kind}/{label}");
    let value = KeyRevocation {
        target_kind: kind.to_owned(),
        target: target.to_owned(),
        reason_code: "compromise".to_owned(),
        revoked_at: buffa::MessageField::some(buffa_types::google::protobuf::Timestamp {
            seconds: 1_793_800_000,
            ..Default::default()
        }),
        ..KeyRevocation::default()
    }
    .encode_to_vec();
    let index = format!("{kind}/{target}");
    let added = Added::new(address.clone(), &value, &[("by_target", index.as_bytes())]);
    (address, added)
}

fn document(input: Input) -> Prepared {
    let sha384 = sha384(&input.to_bytes().unwrap());
    Prepared { input, sha384 }
}

async fn planned(
    w: &World,
    archive: &[u8],
    identity: &dyn Identity,
    prepared: Option<&Prepared>,
) -> anyhow::Result<Plan> {
    planned_without(w, archive, identity, prepared, &[]).await
}

/// [`planned`] with the recipients of `without` left out.
async fn planned_without(
    w: &World,
    archive: &[u8],
    identity: &dyn Identity,
    prepared: Option<&Prepared>,
    without: &[&Key],
) -> anyhow::Result<Plan> {
    let without = without.iter().map(|k| k.label()).collect();
    let target = w.target().await;
    w.put_archive(BOUNDARY, archive);
    let folder = Folder::new(PathBuf::from(w.folder.path()));
    plan(
        &target,
        &Request {
            source: &folder,
            archive: None,
            identity,
            expect_sha384: &sha384(archive),
            release: RELEASE,
            now: UNIX_EPOCH + Duration::from_secs(NOW),
            prepared,
            without: &without,
        },
    )
    .await
}

fn row<'a>(p: &'a Plan, kind: &str) -> &'a store::restore::plan::Row {
    p.kinds.iter().find(|r| r.kind == kind).unwrap()
}

/// verifies: REQ-BACKUP-047, REQ-BACKUP-108, REQ-BACKUP-114
#[tokio::test]
async fn a_document_wraps_for_the_new_node_revokes_and_withholds() {
    let (lost, archive, mut input) = ready_with([PASSKEY, PASSKEY_KEPT].map(held).to_vec()).await;
    let (revoked, added) = revocation();
    input.add.push(added);
    // A node that was withdrawn, by the label of its pair.
    let stolen = Key::new().label();
    let (withdrawn, added) = revocation_of("recipient", &stolen, &stolen);
    input.add.push(added);
    input.add.sort_by(|a, b| a.address.cmp(&b.address));
    input.withhold = [SECRET, VERSION, PASSKEY].map(str::to_owned).to_vec();
    // Revocations and withheld items are what a read log gives.
    input.without_log = false;
    let doc = document(input);
    // The identity is the board's: the document's stanza is for it, the header's is not.
    let p = planned(&lost.w, &archive, &lost.transport, Some(&doc))
        .await
        .unwrap();
    assert!(
        planned(&lost.w, &archive, &lost.transport, None)
            .await
            .is_err()
    );
    let again = planned(&lost.w, &archive, &lost.transport, Some(&doc))
        .await
        .unwrap();
    assert_eq!(p.digest, again.digest);

    let w = &p.withdrawals;
    assert_eq!((w.wraps_added, w.revocations_added, w.withheld), (4, 2, 3));
    assert!(!w.without_log);
    assert_eq!(w.prepared_sha384.as_deref(), Some(doc.sha384.as_str()));
    assert_eq!(row(&p, "kv-secret").to_write(), 1);
    assert_eq!(row(&p, "kv-version").to_write(), 0);
    assert_eq!(row(&p, "key-revocation").to_write(), 2);
    assert_eq!(row(&p, "staff-passkey").to_write(), 1);
    let said = format!("{}{}", p.to_text(), p.to_json());
    assert!(
        said.contains("2 items of the KV service and 1 passkeys withheld"),
        "{said}"
    );
    for address in [SECRET, VERSION, KEPT, PASSKEY, PASSKEY_KEPT, &revoked] {
        assert!(!said.contains(address), "{said}");
    }

    let audit = Audit::up().await;
    let report = run_with(
        &lost.w,
        None,
        &archive,
        &p.digest,
        &audit.sock,
        &lost.transport,
        Some(&doc),
        &BTreeSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(report.withdrawals, p.withdrawals);
    let held: Vec<String> = lost
        .w
        .held()
        .await
        .into_iter()
        .map(|(key, ..)| String::from_utf8(key).unwrap())
        .collect();
    assert!(held.iter().any(|k| k == KEPT) && held.contains(&revoked));
    assert!(held.contains(&withdrawn));
    assert!(held.iter().any(|k| k == PASSKEY_KEPT));
    assert!(
        !held
            .iter()
            .any(|k| [SECRET, VERSION, PASSKEY].contains(&k.as_str()))
    );
    let to = lost.node.label();
    assert_eq!(
        held.iter()
            .filter(|k| k.contains("/data-key-wrap/") && k.contains(&format!("/{to}/")))
            .count(),
        4
    );
    let facts = audit.facts();
    assert_eq!(facts.len(), 2);
    for (fact, _) in &facts {
        let said = &fact["unmapped"]["sluis"];
        assert_eq!(said["prepared_sha384"], doc.sha384.as_str());
        assert_eq!(said["node_thumbprint"], lost.node.label());
        assert_eq!(said["wraps_added"], 4);
        assert_eq!(said["revocations_added"], 2);
        assert_eq!(said["withheld"], 3);
        assert_eq!(said["without_log"], false);
    }
}

/// What the archive has already is not written over: a revocation is left as it is. A wrap at the address of an added
/// one is replaced: what the added one holds is known.
#[tokio::test]
async fn what_the_archive_has_is_not_added_again() {
    let (address, added) = revocation();
    let held = Item {
        address,
        version: 1,
        value: STANDARD.decode(&added.value).unwrap(),
        expires_at: None,
        indexes: Vec::new(),
    };
    let (lost, archive, mut input) = ready_with(vec![held]).await;
    input.add.push(added);
    let p = planned(
        &lost.w,
        &archive,
        &lost.transport,
        Some(&document(input.clone())),
    )
    .await
    .unwrap();
    let w = &p.withdrawals;
    assert_eq!((w.revocations_added, w.revocations_held), (0, 1));
    assert_eq!(row(&p, "key-revocation").to_write(), 1);

    // An archive in which the new node has a wrap already, and a document that adds that wrap.
    let key = Key::new();
    let (mut lost, _, _) = ready().await;
    let held = wrap_item(0, &key, &lost.w.recovery);
    add(&mut lost.content, [held.clone()]);
    lost.node = key;
    lost.w.key_plan(&[&lost.node], &[&lost.w.recovery]);
    let archive = lost.archive();
    let mut input = lost
        .prepare(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
        )
        .unwrap();
    let added = input.add.iter().find(|a| a.address == held.address);
    let again = added.unwrap().clone();
    let p = planned(
        &lost.w,
        &archive,
        &lost.transport,
        Some(&document(input.clone())),
    )
    .await
    .unwrap();
    // It takes the place of the one of the archive.
    let wraps = row(&p, "data-key-wrap");
    assert_eq!((wraps.left_out, wraps.added), (1, 4));
    input.add.push(again);
    let e = planned(&lost.w, &archive, &lost.transport, Some(&document(input)))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("adds an item twice"), "{e}");
}

/// A document withholds nothing but KV items and passkeys, also when the archive has the item: without a person's hold the
/// person would be let in, and without a person's sessions or keys more is lost than the log says.
///
/// verifies: REQ-BACKUP-047, REQ-BACKUP-108
#[tokio::test]
async fn the_board_refuses_to_withhold_another_kind() {
    let others = [
        "dev/acme/person/p1",
        "dev/acme/person-hold/p1",
        "dev/acme/upstream-link/l1",
    ];
    let (lost, archive, mut input) = ready_with(others.map(held).to_vec()).await;
    input.without_log = false;
    let wrap = lost.content.items["data-key-wrap"][0].address.clone();
    planned(
        &lost.w,
        &archive,
        &lost.transport,
        Some(&document(input.clone())),
    )
    .await
    .unwrap();
    for address in others.into_iter().chain([wrap.as_str()]) {
        let mut input = input.clone();
        input.withhold = vec![address.to_owned()];
        let e = planned(&lost.w, &archive, &lost.transport, Some(&document(input)))
            .await
            .expect_err(address);
        assert!(e.downcast_ref::<Refused>().is_some(), "{address}: {e:?}");
        assert!(
            e.to_string()
                .contains("neither of the KV service nor a passkey"),
            "{address}: {e}"
        );
    }
}

/// verifies: REQ-BACKUP-047
#[tokio::test]
async fn the_board_refuses_a_document_that_does_more_than_it_may() {
    let (lost, archive, input) = ready().await;
    let refused = async |what: &str, change: &dyn Fn(&mut Input)| {
        let mut input = input.clone();
        change(&mut input);
        let e = planned(&lost.w, &archive, &lost.transport, Some(&document(input)))
            .await
            .expect_err(what);
        assert!(e.downcast_ref::<Refused>().is_some(), "{what}: {e:?}");
        let why = e.to_string();
        for part in ["dev.abc", "dev/-/", "acme", "ghost"] {
            assert!(!why.contains(part), "{what}: {why}");
        }
        why
    };

    refused("another archive", &|i| i.archive_sha384 = sha384(b"x")).await;
    refused("another boundary", &|i| i.boundary = "stage".into()).await;
    refused("a person", &|i| {
        i.add
            .push(Added::new("dev/acme/person/ghost".into(), b"x", &[]));
    })
    .await;
    refused("a wrap twice", &|i| {
        let a = i.add[0].clone();
        i.add.push(a);
    })
    .await;
    refused("a wrap of no data key of the archive", &|i| {
        let to = lost.node.label();
        let mut a = i
            .add
            .iter()
            .find(|a| a.address.contains("/acme/"))
            .unwrap()
            .clone();
        a.address = format!("{BOUNDARY}/ghost/data-key-wrap/data/1/{to}");
        i.add.push(a);
    })
    .await;
    refused("a wrap whose value is for another key", &|i| {
        let to = lost.w.node.label();
        let a = &mut i.add[0];
        let at = a.address.rfind('/').unwrap();
        a.address = format!("{}/{to}", &a.address[..at]);
    })
    .await;
    refused("a wrap whose value is of another generation", &|i| {
        let a = &mut i.add[0];
        a.address = a.address.replace("/1/", "/2/");
    })
    .await;
    refused("a wrap with no index", &|i| i.add[0].indexes.clear()).await;
    // Each form that an added wrap can have is in `restore_prepare/pairs.rs`.
    refused("a node that the KeyPlan does not list", &|i| {
        i.node_thumbprint = Some(Key::new().label());
    })
    .await;
    refused("the recovery key as the node", &|i| {
        i.node_thumbprint = Some(lost.w.recovery.label());
    })
    .await;
    refused("wraps and no node", &|i| i.node_thumbprint = None).await;
    refused("a revocation with no index", &|i| {
        let (_, mut a) = revocation();
        a.indexes.clear();
        i.add.push(a);
    })
    .await;
    refused("a revocation at another address", &|i| {
        let (_, mut a) = revocation();
        a.address = revocation().0;
        i.add.push(a);
    })
    .await;
    refused("a recipient that is no pair's label", &|i| {
        let kid = thumbprint();
        let label = thumbprint_label(&kid).unwrap();
        i.add.push(revocation_of("recipient", &kid, &label).1);
    })
    .await;
    refused("to withhold a person", &|i| {
        i.withhold.push("dev/acme/person/ghost".into());
    })
    .await;
    refused("to withhold what is not there", &|i| {
        i.withhold.push("dev/-/kv-secret/dev.ghost".into());
    })
    .await;
    refused("to withhold twice", &|i| {
        i.withhold = vec![SECRET.into(), SECRET.into()];
    })
    .await;
    assert_eq!(input.format, FORMAT);
}

/// An archive of which every data key has a wrap for two nodes and the recovery key. The first node was stolen: the
/// `KeyPlan` lists the second alone.
fn stolen() -> (Lost, Key, Vec<u8>) {
    let mut lost = Lost::new();
    lost.w.parts.durable = atoom_store_memory::MemoryEngine::new().with_allow_restore(true);
    let kept = Key::new();
    for of in 0..4 {
        let wraps = [&kept, &lost.w.recovery].map(|holder| wrap_item(of, holder, &kept));
        add(&mut lost.content, wraps);
    }
    let archive = lost.archive();
    lost.w.key_plan(&[&kept], &[&lost.w.recovery]);
    (lost, kept, archive)
}

/// verifies: REQ-BACKUP-087
#[tokio::test]
async fn the_wraps_of_a_stolen_node_are_left_out() {
    let (lost, kept, archive) = stolen();
    let (w, stolen) = (&lost.w, &lost.w.node);
    let whole = planned(w, &archive, &w.operator, None).await;
    // The archive here is for the recovery key.
    assert!(whole.is_err());
    let whole = planned(w, &archive, &w.recovery, None).await.unwrap();
    assert_eq!(row(&whole, "data-key-wrap").to_write(), 20);
    assert!(whole.withdrawals.without_recipients.is_empty());

    let p = planned_without(w, &archive, &w.recovery, None, &[stolen])
        .await
        .unwrap();
    assert_ne!(p.digest, whole.digest);
    let wraps = row(&p, "data-key-wrap");
    // Those for it, and those that it made for the recovery key.
    assert_eq!((wraps.left_out, wraps.to_write()), (8, 12));
    assert_ne!(wraps.expected_sha384, wraps.sha384);
    assert_eq!(p.withdrawals.without_recipients, [stolen.label()]);
    assert_eq!(p.withdrawals.wraps_left_out, 8);
    let said = p.to_text();
    assert!(said.contains("--without-recipient: 8;"), "{said}");

    let audit = Audit::up().await;
    let without = BTreeSet::from([stolen.label()]);
    let report = run_with(
        w,
        None,
        &archive,
        &p.digest,
        &audit.sock,
        &w.recovery,
        None,
        &without,
    )
    .await
    .unwrap();
    assert_eq!(report.withdrawals, p.withdrawals);
    let held: Vec<String> = w
        .held()
        .await
        .into_iter()
        .map(|(key, ..)| String::from_utf8(key).unwrap())
        .filter(|k| k.contains("/data-key-wrap/"))
        .collect();
    // For each data key its item, and the wraps that the kept node made for itself and for the recovery key.
    assert_eq!(held.len(), 12);
    assert!(!held.iter().any(|k| k.contains(&stolen.label())));
    let own = format!("/{0}/{0}", kept.label());
    assert_eq!(held.iter().filter(|k| k.ends_with(&own)).count(), 4);
    let facts = audit.facts();
    assert_eq!(facts.len(), 2);
    for (fact, _) in &facts {
        let said = &fact["unmapped"]["sluis"];
        assert_eq!(
            said["without_recipients"],
            serde_json::json!([stolen.label()])
        );
        assert_eq!(said["wraps_left_out"], 8);
    }
}

/// With a prepared document: the wraps for and by the lost node are left out and those for the new node are added.
#[tokio::test]
async fn a_stolen_node_is_left_out_beside_a_prepared_document() {
    let (lost, archive, input) = ready().await;
    let doc = document(input);
    let p = planned_without(
        &lost.w,
        &archive,
        &lost.transport,
        Some(&doc),
        &[&lost.w.node],
    )
    .await
    .unwrap();
    let wraps = row(&p, "data-key-wrap");
    assert_eq!((wraps.added, wraps.left_out, wraps.to_write()), (4, 8, 8));
}

/// verifies: REQ-BACKUP-087
#[tokio::test]
async fn a_restore_refuses_to_leave_out_what_is_not_a_stolen_node() {
    let (lost, kept, archive) = stolen();
    let w = &lost.w;
    let refused = async |without: &[&Key]| {
        let e = planned_without(w, &archive, &w.recovery, None, without)
            .await
            .unwrap_err();
        assert!(e.downcast_ref::<Refused>().is_some(), "{e:?}");
        e.to_string()
    };
    let why = refused(&[&kept]).await;
    assert!(why.contains("take it out of the KeyPlan first"), "{why}");
    let why = refused(&[&w.recovery]).await;
    assert!(why.contains("backup recovery key"), "{why}");
    let why = refused(&[&w.node, &Key::new()]).await;
    assert!(why.contains("that no data key wrap for a pair"), "{why}");

    // A new node that has no wrap: the stolen node's were the only ones that a node could open.
    w.key_plan(&[&Key::new()], &[&w.recovery]);
    let why = refused(&[&w.node]).await;
    assert!(why.contains("data keys with no wrap"), "{why}");
}
