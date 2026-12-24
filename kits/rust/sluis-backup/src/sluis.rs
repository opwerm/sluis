//! What is sluis's own in an archive: its labels and the kinds that it backs up. The rest of the library takes both from its caller.

use crate::Labels;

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
