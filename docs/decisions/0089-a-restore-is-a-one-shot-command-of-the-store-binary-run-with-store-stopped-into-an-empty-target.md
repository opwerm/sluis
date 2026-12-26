# 0089 — A restore is a one-shot command of the store binary, run with store@ stopped, into an empty target

**Status:** Accepted; partly superseded by 0091
**Layer:** core
**Date:** 2026-12-25

Proposal: [issue #835](https://github.com/truvity/sluis/issues/835).

> **Superseded (in part) by [0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/)** (2026-12-26). That the restore does not read the audit log, that a restore needs the private key of a listed node, and that there is no roll-forward and no list of newer secrets.

## Context

[0010](/decisions/0010-backup-and-recovery/#restore) decides that an operator restores through store@, not how the process runs. It offers `--overwrite` and proves provenance from the audit log. The store port's `Restore` writes an item at its version only where nothing is ([store port](https://github.com/opwerm/atoom/blob/master/store/docs/store-port.md#restore)), so there is no overwrite to offer. No local copy of the audit log exists yet.

## Decision

- **The commands are `store restore plan` and `store restore apply`** of the store binary. They run once, while store@ and every actor are stopped, host the state block themselves and call the drivers. The durable driver is started with `--allow-restore` for that window only. No service of sluis serves `Restore` on its socket.
- **The target is empty:** neither its durable nor its temp store holds an item. There is no overwrite. `apply` may resume a restore that stopped, only with the same plan digest.
- **`apply` is bound to the plan by the plan digest,** over the archive, the target and what would be written.
- **The operator gives the archive's SHA-384,** taken from the audit fact `backup.completed`. It is required. The restore does not read the audit log.
- **The order** is the `MaintenanceMode` item, the data key wraps, the other values, then revocations and tombstones. Counts and digests are read back, and the store opens last. While the item says `restoring`, store@ refuses every write.
- **No lease is restored.** The next holder starts at token 1, which is safe only while **nothing outside the store keeps or checks a fencing token of sluis**: a holder has its token in memory, and is stopped during a restore. If that changes, the restore must write an ended lease above every token given.
- **The restore makes a random mark,** keeps it in `MaintenanceMode`, and the KV service makes it part of every ETag. An ETag from before the restore is refused. The version number that `cas` compares is not marked and **can repeat**.
- **The first restore needs the private key of a listed node,** one that the data key wraps are made for. The backup recovery key is listed too, but no actor can open a wrap with it, so it does not count.
- **After a restore the data keys of the KV stores are rotated** with `sluis key rotate`.
- **Everyone signs in again.** Spent grants and replay guards are temp items and are gone, so the operator waits out their longest lifetime (one hour today) before opening to users.

This supersedes, in [0010](/decisions/0010-backup-and-recovery/#restore): the command `sluis restore` and how it runs; `--overwrite`, with what it says of add-only kinds; and, until the restore reads a copy of the audit log, the provenance check. The rest of 0010 stands. The first restore has no roll-forward and no list of newer secrets.

The requirements are [REQ-BACKUP-067](/requirements/backup/#REQ-BACKUP-067) to [REQ-BACKUP-070](/requirements/backup/#REQ-BACKUP-070).

## Consequences

- None of this is built. The first item that an actor writes makes a target not empty, so the restore runs before the first start or after the state is wiped.
- A failed read-back, or an item that the store holds differently, is repaired by wiping the target and starting again.
- A lost single node cannot be restored yet.
- Provenance rests on the operator and on an audit log that survived. Without the fact there is no restore.
- Without roll-forward, what was revoked or erased after the archive comes back.
- The command runs with store@'s uid. The backup job's uid stays separate.

## Roads not taken

- **A restore mode of exporter@'s job.** A job with egress would get the right to write any version.
- **An actor or job `restore`.** store@ would keep serving, so "closed" would rest on a rule, and `Restore` would be on a socket.
- **`sluis restore` in the Go CLI.** A second implementation of the archive reader, with the same socket.
- **Overwrite.** The store port cannot write over an item.
- **Restoring leases.** The archive holds none, and nothing outside the store would notice.
- **Rewrap with the backup recovery key first.** It is a new use of that key and delays the first restore.
- **Generations for every data key first.** It changes the seal and grant paths, and is larger than the restore.
- **Reading the audit copy now.** The copy and its witnesses are not built.
- **No provenance check.** Anyone with a public recipient key can make an archive that opens.

## Follow-ups

- Rewrap the data keys with the backup recovery key, before the first rehearsal on a board: the [drill](/decisions/0010-backup-and-recovery/#the-drill) starts from the archive and that key alone ([#835](https://github.com/truvity/sluis/issues/835)).
- Open: provenance read from the copy of the audit log ([#835](https://github.com/truvity/sluis/issues/835)).
- Open: data keys other than a KV store's cannot be rotated on demand; that is built before production use ([#835](https://github.com/truvity/sluis/issues/835)).
