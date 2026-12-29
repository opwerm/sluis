#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `programs` over the real policy, key@ and store@: the rig of `kv` has them all, with the documents of the local installation. The
//! tests themselves are Go, beside the actor (`actors/programs/internal/programsd/rig_test.go`), and call it over TLS with atoom's
//! generated client; this runs them in order and changes the rig between them.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use common::Rig;

const PACKAGE: &str = "actors/programs/internal/programsd";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The Go tests of the package as one program.
fn binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let bin = Path::new(env!("CARGO_TARGET_TMPDIR")).join("programs-rig");
        let out = Command::new("go")
            .current_dir(root())
            .args(["test", "-c", "-tags", "sluis_test", "-o"])
            .arg(&bin)
            .arg(format!("./{PACKAGE}"))
            .output()
            .expect("go test: is Go on the PATH (devbox)?");
        assert!(
            out.status.success(),
            "the Go tests do not build:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        bin
    })
}

/// Runs one Go test over the rig. It must pass, and it must have run.
async fn go(rig: &Rig, test: &str) {
    let mut c = Command::new(binary());
    c.current_dir(root().join(PACKAGE))
        .args(["-test.v", "-test.timeout=5m"])
        .arg(format!("-test.run=^{test}$"))
        .env("SLUIS_PROGRAMS_RIG", rig.run.path());
    // The test process serves policy and store@, so its runtime must go on.
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains(&format!("--- PASS: {test} ")),
        "{test}:\n{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// verifies: REQ-KEYS-306, REQ-KEYS-307, REQ-KEYS-309, REQ-KEYS-310, REQ-KEYS-313, REQ-KEYS-315, REQ-KEYS-316, REQ-KEYS-318, REQ-KEYS-329
#[tokio::test(flavor = "multi_thread")]
async fn a_program_seals_and_opens_over_the_real_actors() {
    let rig = Rig::pair("900s").await;
    go(&rig, "TestRigAnOpenMakesNoKey").await;
    let wraps = rig.ids("data-key-wrap").await;
    let made = wraps.iter().filter(|id| id.starts_with("program/")).count();
    assert_eq!(made, 0, "a key was made without a seal: {wraps:?}");
    go(&rig, "TestRigSealsAndOpens").await;
    go(&rig, "TestRigKeepsKvAndProgramsApart").await;

    // What was said: a record of programs for each call, one of policy for each question, and no value and no address anywhere.
    let records = rig.others.records();
    let of = |action: &str| records.iter().filter(|r| r.action() == action).count();
    assert!(of("program.seal") >= 3 && of("program.open") >= 10 && of("program.deny") == 4);
    assert!(of("policy.decide") >= of("program.seal") + of("program.open"));
    let said = rig.everything_said();
    for secret in ["the root value", "the index value", "album"] {
        assert!(!said.contains(secret), "{secret:?} was written down");
    }

    // The second board has no wrap of the keys yet: as if it had joined after they were made.
    let label = second_label(&rig).await;
    let wraps = rig.take_out(&["/data-key-wrap/program/", &label]).await;
    assert_eq!(wraps.len(), 2, "a wrap of each key for the second node");
    go(&rig, "TestRigWaitsForTheWrap").await;
    rig.put_back(wraps).await;
    go(&rig, "TestRigOpensWithTheWrap").await;
}

/// The label of the second node's pair, as the id of a wrap has it: the KeyPlan lists the nodes in order.
async fn second_label(rig: &Rig) -> String {
    let plan = std::fs::read_to_string(rig.run.path().join("docs/key-plan.jws")).unwrap();
    let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
    plan["default"]["recipients"][1]
        .as_str()
        .unwrap()
        .to_owned()
}
