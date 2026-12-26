---
title: Restore from a backup
description: "The steps of a restore: stop, empty the target, plan, apply, start, and what does not come back."
status: partial
---

A restore writes a [backup archive](/reference/backup-archive/) into an **empty** target with `store restore plan` and `apply`, while store@ and every actor are stopped. The commands and their exit codes are in the [command reference](/reference/cli/#store-restore-plan); the reasons are in [ADR 0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/).

## Before you start

You can restore only when you have all of these:

- **The key of a node.** A node that the target's KeyPlan lists still has its private key, so that the data keys open. The recovery key of the BackupPlan does not count here. Without such a node there is no restore yet.
- **The archive**, in a folder as `<boundary>/<name>.sluis-backup`. It is at most 8 MiB, of the same boundary, and of this release or an older one.
- **A private key of a recipient** of the archive, P-384 in PKCS#8 DER. A key on a card or in a KMS cannot be used yet, so a restore needs a software key that was a recipient when the archive was made.
- **The SHA-384 of the archive**, from the audit fact `backup.completed` that names it. Take it from the audit log, not from the file: the archive does not say who wrote it.
- **The target's configuration**, its secrets and the same release or a newer one.

## What you lose

- **Everyone signs in again.** Sessions, refresh tokens, grants and replay guards are not in an archive.
- **Everything since the archive is gone**: values written, and accounts and clients added.
- **What was revoked or erased since the archive comes back.** The roll-forward from the audit log is not built. Read the log from the archive's time, and revoke and erase again before users are let in.
- **A value that changed after the archive is the old one.** A secret that was made at its provider after the archive is not in sluis: rotate it.

## Steps

1. **Stop** store@ and every actor. Keep running the engine of the durable and temp stores, their drivers, the config source, the secret source and the audit transport. The transport must take facts of the actor `store`.
2. **Empty the target.** Wipe the data of the durable store and of the temp store, and delete the `job-state.json` of exporter@. Keep the key volumes, the backups and the audit log. A restore never writes over an item; a target that is not empty is refused.
3. **Start the durable driver with `--allow-restore`**, for this time only. Without it `apply` refuses before the first write.
4. **Plan.** Nothing is written.

   ```
   store restore plan --bootstrap FILE --from DIR --identity FILE --expect-sha384 HEX
   ```

   Check the archive's name and time, the boundary, the items of each kind and the word `empty` for the target. Keep the **plan digest**.
5. **Apply**, with the same flags and the digest of the plan.

   ```
   store restore apply --bootstrap FILE --from DIR --identity FILE --expect-sha384 HEX --plan-digest HEX
   ```

   It writes the items, reads them all back, records `restore.completed` and opens the store. If it stops, the store stays closed to writes; [the exit code](/reference/cli/#store-restore-apply) says whether to run it again or to wipe the target and start over.
6. **Start the durable driver again without `--allow-restore`.**
7. **Start store@**, then the other actors.
8. **Give each KV store a new data key** with `sluis key rotate`.
9. **Wait one hour** before users are let in, so that no spent grant or replayed request is accepted again.
10. **Revoke and erase again** what was revoked or erased after the archive (see above).

## Try it on the local installation

`just local-restore-smoke` does all of this on the [local installation](/contributing/local-harness/): it **deletes the data of the local run's stores**, restores them from an archive it made and compares every item. The same steps by hand are `deploy/local/local.sh restore-window`, `restore plan`, `restore apply` and `restore-end`.
