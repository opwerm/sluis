//! What `plan` and `apply` take of a prepared document, and what they refuse of one. The board holds no key that could
//! check a document against the audit log, so it takes additions of two kinds and KV items to withhold, and nothing else.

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
use store::restore::plan::{Plan, Request, plan, recipient_label};
use store::restore::prepared::Prepared;
use store::restore::source::Folder;

use super::common::{BOUNDARY, sealed};
use super::restore_apply::{Audit, run_with};
use super::restore_prepare::{Lost, add, label, wrap_item};
use super::{Key, NOW, RELEASE, World, sha384};

const SECRET: &str = "dev/-/kv-secret/dev.abc";
const VERSION: &str = "dev/-/kv-version/dev.abc.1";
const KEPT: &str = "dev/-/kv-secret/dev.kept";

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
    let mut secret = sealed();
    secret[1] = 7;
    add(
        &mut lost.content,
        [SECRET, VERSION, KEPT].map(|address| Item {
            address: address.to_owned(),
            version: 1,
            value: secret.clone(),
            expires_at: None,
            indexes: Vec::new(),
        }),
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
    lost.w.recipients(&[&lost.node, &lost.w.recovery]);
    (lost, archive, input)
}

/// A revocation of a new key id, as `prepare` adds one.
fn revocation() -> (String, Added) {
    let kid = Key::new().recipient().thumbprint().to_owned();
    let address = format!(
        "{BOUNDARY}/-/key-revocation/kid/{}",
        thumbprint_label(&kid).unwrap()
    );
    let value = KeyRevocation {
        target_kind: "kid".to_owned(),
        target: kid.clone(),
        reason_code: "compromise".to_owned(),
        revoked_at: buffa::MessageField::some(buffa_types::google::protobuf::Timestamp {
            seconds: 1_793_800_000,
            ..Default::default()
        }),
        ..KeyRevocation::default()
    }
    .encode_to_vec();
    let index = format!("kid/{kid}");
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
    let without = without.iter().map(|k| label(k)).collect();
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

/// verifies: REQ-BACKUP-047
#[tokio::test]
async fn a_document_wraps_for_the_new_node_revokes_and_withholds() {
    let (lost, archive, mut input) = ready().await;
    let (revoked, added) = revocation();
    input.add.push(added);
    input.withhold = vec![SECRET.to_owned(), VERSION.to_owned()];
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
    assert_eq!((w.wraps_added, w.revocations_added, w.withheld), (3, 1, 2));
    assert!(!w.without_log);
    assert_eq!(w.prepared_sha384.as_deref(), Some(doc.sha384.as_str()));
    assert_eq!(row(&p, "kv-secret").to_write(), 1);
    assert_eq!(row(&p, "kv-version").to_write(), 0);
    assert_eq!(row(&p, "key-revocation").to_write(), 1);
    let said = format!("{}{}", p.to_text(), p.to_json());
    for address in [SECRET, VERSION, KEPT, &revoked] {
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
    assert!(!held.iter().any(|k| k == SECRET || k == VERSION));
    let to = label(&lost.node);
    assert_eq!(
        held.iter()
            .filter(|k| k.contains("/data-key-wrap/") && k.ends_with(&to))
            .count(),
        3
    );
    let facts = audit.facts();
    assert_eq!(facts.len(), 2);
    for (fact, _) in &facts {
        let said = &fact["unmapped"]["sluis"];
        assert_eq!(said["prepared_sha384"], doc.sha384.as_str());
        assert_eq!(said["node_thumbprint"], lost.node.recipient().thumbprint());
        assert_eq!(said["wraps_added"], 3);
        assert_eq!(said["revocations_added"], 1);
        assert_eq!(said["withheld"], 2);
        assert_eq!(said["without_log"], false);
    }
}

/// What the archive has already is not written over: a revocation is left as it is, a wrap is refused.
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
    let held = wrap_item(0, &key);
    let (mut lost, _, _) = ready().await;
    add(&mut lost.content, [held.clone()]);
    lost.node = key;
    lost.w.recipients(&[&lost.node, &lost.w.recovery]);
    let archive = lost.archive();
    let mut input = lost
        .prepare(
            &lost.w.recovery,
            BOUNDARY,
            &sha384(&archive),
            Some(lost.rewrap()),
        )
        .unwrap();
    let indexes: Vec<(&str, &[u8])> = held
        .indexes
        .iter()
        .map(|i| (i.name.as_str(), i.value.as_slice()))
        .collect();
    input
        .add
        .push(Added::new(held.address.clone(), &held.value, &indexes));
    let e = planned(&lost.w, &archive, &lost.transport, Some(&document(input)))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("has already"), "{e}");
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
        let to = label(&lost.node);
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
        let to = label(&lost.w.node);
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
    refused("a wrap of another form", &|i| {
        use base64::Engine as _;
        use buffa::Message as _;

        let b64 = base64::engine::general_purpose::STANDARD;
        let mut wrap = sluis_proto::sluis::key::v2alpha1::DataKeyWrap::decode_from_slice(
            &b64.decode(&i.add[0].value).unwrap(),
        )
        .unwrap();
        wrap.form = "atoom-key-pair-v1".to_owned();
        i.add[0].value = b64.encode(wrap.encode_to_vec());
    })
    .await;
    refused("a node that the KeyPlan does not list", &|i| {
        i.node_thumbprint = Some(Key::new().recipient().thumbprint().to_owned());
    })
    .await;
    refused("the recovery key as the node", &|i| {
        i.node_thumbprint = Some(lost.w.recovery.recipient().thumbprint().to_owned());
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
    add(&mut lost.content, (0..3).map(|of| wrap_item(of, &kept)));
    let archive = lost.archive();
    lost.w.recipients(&[&kept, &lost.w.recovery]);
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
    assert_eq!(row(&whole, "data-key-wrap").to_write(), 9);
    assert!(whole.withdrawals.without_recipients.is_empty());

    let p = planned_without(w, &archive, &w.recovery, None, &[stolen])
        .await
        .unwrap();
    assert_ne!(p.digest, whole.digest);
    let wraps = row(&p, "data-key-wrap");
    assert_eq!((wraps.left_out, wraps.to_write()), (3, 6));
    assert_ne!(wraps.expected_sha384, wraps.sha384);
    assert_eq!(p.withdrawals.without_recipients, [label(stolen)]);
    assert_eq!(p.withdrawals.wraps_left_out, 3);
    let said = p.to_text();
    assert!(said.contains("--without-recipient: 3;"), "{said}");

    let audit = Audit::up().await;
    let without = BTreeSet::from([label(stolen)]);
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
    assert_eq!(held.len(), 6);
    assert!(!held.iter().any(|k| k.ends_with(&label(stolen))));
    assert_eq!(
        held.iter().filter(|k| k.ends_with(&label(&kept))).count(),
        3
    );
    let facts = audit.facts();
    assert_eq!(facts.len(), 2);
    for (fact, _) in &facts {
        let said = &fact["unmapped"]["sluis"];
        assert_eq!(
            said["without_recipients"],
            serde_json::json!([label(stolen)])
        );
        assert_eq!(said["wraps_left_out"], 3);
    }
}

/// With a prepared document: the lost node's wraps of the archive are left out and the new node's are added.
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
    assert_eq!((wraps.added, wraps.left_out, wraps.to_write()), (3, 3, 6));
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
    assert!(why.contains("no data key wrap of the archive"), "{why}");

    // A new node that has no wrap: the stolen node's were the only ones that a node could open.
    w.recipients(&[&Key::new(), &w.recovery]);
    let why = refused(&[&w.node]).await;
    assert!(why.contains("data keys with no wrap"), "{why}");
}

/// The label of an address is taken as it is, and a thumbprint as `key check` prints it gives the same.
#[test]
fn a_recipient_is_named_by_its_label_or_its_thumbprint() {
    let key = Key::new();
    let named = label(&key);
    assert_eq!(recipient_label(&named), Some(named.clone()));
    assert_eq!(recipient_label(key.recipient().thumbprint()), Some(named));
    assert_eq!(recipient_label("node-1"), None);
}
