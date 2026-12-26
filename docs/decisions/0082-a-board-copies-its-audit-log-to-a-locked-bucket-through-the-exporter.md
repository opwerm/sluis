# 0082 — A board copies its audit log to a locked bucket, through the exporter

**Status:** Accepted; partly superseded by 0090
**Date:** 2026-12-24

Proposal: [issue #834](https://github.com/truvity/sluis/issues/834).

> **Superseded (in part) by [0090](/decisions/0090-a-node-adds-its-backups-to-two-locked-buckets-through-a-driver-that-alone-holds-the-cloud-identity/)** (2026-12-26). The exporter's S3 driver holds the cloud credential, and on a test installation the lock may be shorter than the log is kept.

## Context

A restore checks an archive against the audit log and then applies the revocations and erasures that came after it ([0010](/decisions/0010-backup-and-recovery/#roll-forward)). It therefore needs a log that outlives the state.

On a board it does not. The writer keeps the log on the board's own disk, and a lost board takes both. The other boards are planned as witnesses. A witness can prove that a log was changed, but it does not hold the log.

0010 does not archive the log with the state, because a copy would be "a second, unlocked place for evidence". A bucket whose objects cannot be deleted before their retention ends is not an unlocked place.

## Decision

- **An installation on boards copies each board's audit log to a bucket with object lock.** The records are sealed before they reach the disk, and the copy holds the same bytes.
- **The exporter makes the copy, through its `blob` port.** It is the only unit with a cloud credential ([0076](/decisions/0076-the-backup-archive-is-written-once-through-the-blob-port-and-a-node-signs-in-with-roles-anywhere-until-it-has-its-own-identity/)). It reads the log through a read-only driver, and the writer gets no credential and no way out.
- **The copy only adds objects.** A full tile and a sealed segment never change. A checkpoint does, so each copied checkpoint is a new object named after the size of its tree.
- **A checkpoint is copied last,** after everything it covers. A copy that was interrupted is then a shorter log and never a broken one.
- **The interval is declared in the `BackupPlan`.** Records younger than the last copy are lost with the board. The age of the last copy is a metric with an alert.
- **The lock's retention is at least that of the log.** The configuration check refuses a shorter one.
- **A restore may read the copy in place of the log.** It verifies the checkpoint's signature and the tree before it uses a record.

This record partly supersedes [0010](/decisions/0010-backup-and-recovery/): "The audit log is not archived with the state", for boards. The log still is not part of the archive.

## Consequences

- A restore after the loss of a board can re-apply revocations and erasures up to the last copy.
- Without witnesses, the copy proves that nobody changed it after it was written. It does not prove that the board wrote the truth.
- An erased person stays unreadable in the copy, because the key is destroyed and not the record. The ciphertext stays until the lock ends.
- The exporter gains read access to the sealed log, and backups need a cloud account.

## Roads not taken

- **The writer writes to the bucket directly.** No copy to make, but the writer needs a cloud credential and the network for every batch.
- **The other boards hold the copies.** No cloud, but boards usually share a site, so one event takes all of them.
- **Only the operator copies the log.** Nothing to build, but nobody notices when it stops, and a restore cannot rely on it.
- **The log inside the archive.** One object to keep, but the archive holds a moment, and the restore needs what came after it.

## Follow-ups

- The backup job, the copy and `sluis restore` ([#834](https://github.com/truvity/sluis/issues/834), [#835](https://github.com/truvity/sluis/issues/835)).
