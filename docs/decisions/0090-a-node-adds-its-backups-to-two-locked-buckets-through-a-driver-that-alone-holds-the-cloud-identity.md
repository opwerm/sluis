# 0090 — A node adds its backups to two locked buckets through a driver that alone holds the cloud identity

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-26

> **Amended 2026-12-26.** Under "Decision", "There are two buckets": the copy of the audit log locks in GOVERNANCE mode on a production installation too, so an administrator with the right to bypass the lock can still lift it ([REQ-BACKUP-086](/requirements/backup/#REQ-BACKUP-086)). A mistake, such as an object under a wrong prefix, can then be repaired. The price: whoever takes over such an administrator can erase the copy. The writer's role and the reader's role never have that right. This closes one half of the open follow-up; the period of the lock, and the lock mode of the archives in production, stay open. Everything else stands.

Proposal: [issue #834](https://github.com/truvity/sluis/issues/834).

## Context

[0076](/decisions/0076-the-backup-archive-is-written-once-through-the-blob-port-and-a-node-signs-in-with-roles-anywhere-until-it-has-its-own-identity/) lets the backup credential only add objects, and gives the node's certificate to `exporter@` alone. [0082](/decisions/0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter/) copies the audit log of a board to a locked bucket. The job was first built to list the destination and to read each archive back, which such a credential cannot do. atoom's S3 driver of the `blob` port is released. A default object lock is a property of a bucket, and the driver sends no retention of its own.

## Decision

- **The backup job only adds.** It never lists the destination and never reads an object back. The answer to a create carries the SHA-384 of the bytes given, which replaces the read-back. The job's own state file says when the next archive is due.
- **The S3 driver of `exporter@` holds the cloud identity, not `exporter@`.** The certificate of a node is loaded only into the driver's unit. The driver signs in with IAM Roles Anywhere through the SDK's `credential_process`, with no local credential server and no static key. The interim still ends with the node agent.
- **A certificate authority of its own issues these certificates and nothing else.** A node that also does other work then shares no trust with the installation's secrets service.
- **There are two buckets:** one for archives and one for the copy of the audit log. Both lock in GOVERNANCE mode.
  - An archive is locked for 35 days.
  - In the test phase the copy of the log is locked for 35 days and no object expires. The period for production is set before the first installation with real data. The lock must then not be shorter than the retention of the log.
- **The writer's role may only put,** with `If-None-Match`, under the node's prefix. It cannot read, list or delete.
- **A separate reader role is assumed by an operator for a restore,** never by a node. store@ gets no driver for a bucket: the operator downloads the archive and gives it to `store restore` as a file.
- **The copy of the log holds only objects written once:** tiles, bundles, segments, and `checkpoints/<size>` last. The pointers that the writer overwrites, `checkpoint` and `state/writer-state`, are never copied. A reader takes the largest checkpoint.
- **One checkpoint is copied for each interval.** A copy also runs right after each stored archive, so that `backup.completed`, which names the archive's digest, leaves the node with it.
- **A separate cloud account for backups** is not needed for a test installation. It is needed before the first installation with real data.
- **The buckets use no key of the cloud's key service.** The bucket's own encryption is enough: we encrypt the archive, and the records of the log are sealed. The dedicated key that wraps an archive key on AWS ([0010](/decisions/0010-backup-and-recovery/#the-archive-key)) is not changed.

This supersedes, in [0076](/decisions/0076-the-backup-archive-is-written-once-through-the-blob-port-and-a-node-signs-in-with-roles-anywhere-until-it-has-its-own-identity/): that `exporter@` signs in and has the certificate; its driver does. In [0082](/decisions/0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter/): that the exporter is the unit with the cloud credential, and, on a test installation, that the lock is at least as long as the retention of the log. In [0010](/decisions/0010-backup-and-recovery/): that the backup job holds the bucket credential. The rest of the three records stands.

The requirements are [REQ-BACKUP-052](/requirements/backup/#REQ-BACKUP-052), [REQ-BACKUP-066](/requirements/backup/#REQ-BACKUP-066) and [REQ-BACKUP-071](/requirements/backup/#REQ-BACKUP-071) to [REQ-BACKUP-081](/requirements/backup/#REQ-BACKUP-081).

## Consequences

- Built: the job only adds, and the S3 driver ([the backup job](/reference/backup-archive/#the-backup-job)). Planned: the buckets, the roles, the certificate authority and the copy of the log.
- Damage to an object after the write is found only by a restore or a drill.
- Two instances of the job with separate state would each make an archive. A lost state file costs one extra archive.
- Whoever takes over a node's root can take its certificate and add objects. They cannot read or delete any.
- An installation keeps one more certificate authority, and a certificate that expires.
- Until the period for production is set, an object of the copied log can be deleted after 35 days. A longer default lock covers only new objects, so the old ones are locked again then.
- The restore cannot read the copy yet. Until it can, the operator keeps the digest of an archive outside the node too.

## Roads not taken

- **Read each archive back.** It needs a credential that reads every earlier archive.
- **`exporter@` holds the identity.** The job would hold the key to the cloud, and the driver is what calls it.
- **A static access key.** A long-lived secret.
- **Reuse an existing certificate authority.** A node that does other work would get a name under the trust of the secrets service.
- **One bucket.** The default lock would be the same for archives and the log.
- **A lock of 1 year now.** Test data would stay locked for a year. A later lock can be longer; to shorten one that is set takes the administrator's bypass.
- **A lock of 5 years now.** The same, and every early mistake would stay for five years.
- **A KMS key for the buckets.** A key to keep and a right for the writer, over data that is already encrypted or sealed.
- **A bucket driver for store@.** The store would get a cloud identity and a way out for a rare act.
- **Copy the pointers.** It overwrites objects, which the writer's role refuses.
- **A separate account now.** Work before anything runs, with no real data to protect.

## Follow-ups

- The buckets, the roles and the copy of the log ([#834](https://github.com/truvity/sluis/issues/834)).
- Open: the period of the lock of the copied log for production, and whether production locks in compliance mode, as [REQ-BACKUP-023](/requirements/backup/#REQ-BACKUP-023) says it should ([#834](https://github.com/truvity/sluis/issues/834)).
