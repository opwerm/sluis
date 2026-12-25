#![allow(refining_impl_trait)] // the generated trait returns `impl Encodable`; a concrete type is fine
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The two facts of the backup job pass the emitter, which refuses a record that does not fit its row of the action table.

mod common;

use common::{PATIENCE, World, until};
use exporter::audit::{Auditor, Backup};
use sluis_audit::Config;

#[tokio::test]
async fn a_completed_and_a_failed_backup_are_each_one_fact() {
    let w = World::new().await;
    let audit = Auditor::new(Config {
        actor: "exporter".into(),
        boundary: "dev".into(),
        release: "0.0.0-test".into(),
        transport_socket: w.dir.path().join("emit.sock"),
        key_socket: None,
        now: None,
    })
    .unwrap();
    let digest = "0".repeat(96);
    let done = Backup {
        archive: "a1b2c3",
        destination: "local",
        started_at: 1,
        ended_at: 2,
        kinds: &[("Person", 2), ("KeyRevocation", 0)],
        bytes: Some(4096),
        sha384: Some(&digest),
        recipients: &["restore-key", "recovery-key"],
        failure: None,
    };
    audit.backup_ended(&done).await;
    audit
        .backup_ended(&Backup {
            kinds: &[],
            bytes: None,
            sha384: None,
            recipients: &[],
            failure: Some("destination_unavailable"),
            ..done
        })
        .await;
    until(PATIENCE, "both facts arrive", || {
        w.spool.of("backup.completed").len() == 1 && w.spool.of("backup.failed").len() == 1
    })
    .await;
    assert_eq!(audit.lost(), 0);
}
