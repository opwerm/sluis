//! What is sluis's own in an archive: its labels and the kinds that it backs up. The rest of the library takes both from its caller.

use aws_lc_rs::digest::{Context, SHA384};

use crate::Labels;
use crate::json::hex;

/// The version of the schemas of the kinds that this release writes and restores.
pub const SCHEMA_VERSION: &str = "v2alpha1";

/// The `config_digest` of a manifest of sluis, over the `Boundary` and the `BackupPlan` as store@ serves them (the
/// messages' bytes). A restore takes it of its target in the same way, so the two can be compared.
#[must_use]
pub fn config_digest(boundary: &[u8], backup_plan: &[u8]) -> String {
    let mut digest = Context::new(&SHA384);
    for (name, value) in [("boundary", boundary), ("backup-plan", backup_plan)] {
        digest.update(name.as_bytes());
        digest.update(&(value.len() as u64).to_be_bytes());
        digest.update(value);
    }
    hex(digest.finish().as_ref())
}

/// The labels of sluis's archives. A change of one of them is another format.
pub const LABELS: Labels = Labels {
    format: "sluis-backup-archive",
    wrap: "sluis-wrap-v1",
    purpose: "backup-archive",
};

/// The kinds an archive of sluis holds: every kind that the kind registry marks backed up, and no other (REQ-BACKUP-045). It is what
/// the writer gives [`crate::Builder::new`]; a reader takes the kinds from the manifest.
#[must_use]
pub fn backed_up_kinds() -> Vec<String> {
    sluis_registry::kinds()
        .iter()
        .filter(|k| k.backed_up)
        .map(|k| k.segment.to_owned())
        .collect()
}

/// What a backed-up kind is, as far as the order of a backup and of a restore goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Every kind that is neither of the other two, so also a kind this list does not know yet. A test makes whoever adds a
    /// backed-up kind say which it is.
    Value,
    /// The data key wraps, which open the sealed values.
    Wrap,
    /// The revocations and deletions: what takes something back.
    Withdrawal,
}

/// The class of a kind, by its name in an address.
#[must_use]
pub fn class(kind: &str) -> Class {
    match kind {
        "data-key-wrap" => Class::Wrap,
        "key-revocation" | "revocation" | "ssh-revocation" | "tombstone" => Class::Withdrawal,
        _ => Class::Value,
    }
}

/// The order in which a writer reads the store, which has no read at one point in time: the wrap of a value that was read is
/// read after it, and the withdrawals are as late as the read allows.
pub const READ_ORDER: [Class; 3] = [Class::Value, Class::Wrap, Class::Withdrawal];

/// The order in which a restore writes: no value stands without its wrap, and the withdrawals come after what they take back.
pub const RESTORE_ORDER: [Class; 3] = [Class::Wrap, Class::Value, Class::Withdrawal];
