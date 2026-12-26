---
title: Restore from a backup
description: "The steps of a restore: stop, empty the target, plan, apply, start, what a lost node needs, and what does not come back."
status: partial
---

A restore writes a [backup archive](/reference/backup-archive/) into an **empty** target with `store restore plan` and `apply`, while store@ and every actor are stopped. The commands and their exit codes are in the [command reference](/reference/cli/#store-restore-plan); the reasons are in [ADR 0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/) and [ADR 0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/).

## Before you start

You can restore only when you have all of these:

- **A node that can open the data keys.** Either a node that the target's KeyPlan lists still has its private key, or you [wrap the data keys for a new node](#when-the-nodes-key-is-lost) with the backup recovery key.
- **The archive**, in a folder as `<boundary>/<name>.sluis-backup`. It is at most 8 MiB, of the same boundary, and of this release or an older one.
- **A private key of a recipient** of the archive, P-384 in PKCS#8 DER. A key on a card or in a KMS cannot be used yet, so a restore needs a software key that was a recipient when the archive was made.
- **The SHA-384 of the archive**, from the audit fact `backup.completed` that names it. Take it from the audit log, not from the file: the archive does not say who wrote it.
- **The target's configuration**, its secrets and the same release or a newer one.

## What you lose

- **Everyone signs in again.** Sessions, refresh tokens, grants and replay guards are not in an archive.
- **Everything since the archive is gone**: values written, and accounts and clients added.
- **A value that changed after the archive is the old one.** A secret that was made at its provider after the archive is not in sluis: rotate it. With [the audit log](#what-was-withdrawn-after-the-archive), `prepare` lists these secrets.
- **Without the audit log, what was withdrawn since the archive comes back:** revoked keys and deleted secrets.

## What was withdrawn after the archive

An archive holds what was there when it was made. A key that was revoked later, and a KV secret that was deleted later, are in the audit log. Have [a copy of the log](/reference/backup-archive/#the-copy-of-the-audit-log) on your own machine and give it to [`store restore prepare`](/reference/cli/#store-restore-prepare), with or without a new node:

```
store restore prepare --boundary NAME --from DIR --identity FILE --expect-sha384 HEX --log DIR/main --log-key main.vkey --out prepared.json
```

- `--identity` is a key that opens the data keys, so the backup recovery key will do.
- `--log` is the folder of one log in the copy. **Its name is the log's id**, as `AuditLog` has it. `--log-key` is that log's `verifier_key`. Give both once for each log and each copy.
- The log must hold the fact `backup.completed` of the archive, so take the copy after that fact was filed.
- `prepare` cannot know what was recorded after the newest checkpoint of the copy. It prints the time of the newest record: compare it with the time you lost the service.

The document then revokes the keys again and leaves the deleted secrets out. The lists that `prepare` prints are for you alone and are not in the document. Keep them: write the withheld secrets again, and write or rotate those that were written since the archive. Records of a tenant that is newer than the archive cannot be opened: when `prepare` says that some of them may be deletions or revocations, they were **not** applied, so compare the secrets with that tenant before users are let in.

## When the node's key is lost

The recovery key stays on your own machine. It is never copied to a node.

1. **On the new node**, with store@ stopped, start key@ once. It makes its wrapping key and stops before it writes to the store. `key check` then prints the wrapping public key and its id.
2. **List that thumbprint** as a recipient in the target's KeyPlan.
3. **On the node, make a P-384 key pair for this restore alone.** Its public half goes to your machine; its private half, in PKCS#8 DER, stays on the node.
4. **On your machine**, run [`store restore prepare`](/reference/cli/#store-restore-prepare) with the recovery key, the two public keys, the thumbprint typed from the node's console and [the copy of the audit log](#what-was-withdrawn-after-the-archive). Keep the SHA-384 of the document that it prints.
5. **Copy the document to the node.** In the steps below, `--identity` is then the private key of step 3, and `--prepared FILE --expect-prepared-sha384 HEX` takes the place of `--without-log`.
6. **After the start**, revoke the token keys of the lost node with `sluis key revoke`, reason `lost-board`: until then the new key waits to sign. Then delete the private key of step 3.

## When the node was stolen

A restore keeps the data key wraps of the archive as they are, also those of a node that is gone: for a node that broke that is right. For a node that was **stolen**, leave its wraps out:

1. Take the node's recipient out of the target's KeyPlan.
2. Add `--without-recipient T` to `plan` and `apply`, where `T` is the thumbprint that the KeyPlan listed for it (the `wrapping key id:` of `key check`), or the recipient label that the ids of its wraps end with. Give it once for each stolen node. It works with `--prepared` and with `--without-log`.

The plan shows how many wraps are left out, and `restore.started` records the labels.

**This protects nothing that the thief has already read.** Whoever has the stolen node's key and an older copy of its wraps, from the node or from an earlier archive, can still use the data keys, which are the same after the restore. New generations of the data keys are the other half of the answer and are not built yet: only the data key of a KV store can be rotated (`sluis key rotate`), and that protects what is written afterwards. Treat every secret that the node could read as known to the thief: rotate it at its provider, and revoke the node's token keys.

## Steps

1. **Stop** store@ and every actor. Keep running the engine of the durable and temp stores, their drivers, the config source, the secret source and the audit transport. The transport must take facts of the actor `store`.
2. **Empty the target.** Wipe the data of the durable store and of the temp store, and delete the `job-state.json` of exporter@. Keep the key volumes, the backups and the audit log. A restore never writes over an item; a target that is not empty is refused.
3. **Start the durable driver with `--allow-restore`**, for this time only. Without it `apply` refuses before the first write.
4. **Plan.** Nothing is written.

   ```
   store restore plan --bootstrap FILE --from DIR --identity FILE --expect-sha384 HEX --without-log
   ```

   Check the archive's name and time, the boundary, the items of each kind and the word `empty` for the target. Keep the **plan digest**.
5. **Apply**, with the same flags and the digest of the plan.

   ```
   store restore apply --bootstrap FILE --from DIR --identity FILE --expect-sha384 HEX --without-log --plan-digest HEX
   ```

   It writes the items, reads them all back, records `restore.completed` and opens the store. If it stops, the store stays closed to writes; [the exit code](/reference/cli/#store-restore-apply) says whether to run it again or to wipe the target and start over.
6. **Start the durable driver again without `--allow-restore`.**
7. **Start store@**, then the other actors.
8. **Give each KV store a new data key** with `sluis key rotate`.
9. **Wait one hour** before users are let in, so that no spent grant or replayed request is accepted again.
10. **Write again** the secrets that `prepare` listed. If no log was read, **revoke and delete again** what was revoked or deleted after the archive.

## Try it on the local installation

`just local-restore-smoke` does the [steps](#steps) on the [local installation](/contributing/local-harness/), with the node's key kept: it **deletes the data of the local run's stores**, restores them from an archive it made and compares every item. The same steps by hand are `deploy/local/local.sh restore-window`, `restore plan`, `restore apply` and `restore-end`.
