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
- **A private key of a recipient** of the archive, P-384 in PKCS#8 DER. A key on a card or in a KMS cannot be used yet, so a restore needs a software key that was a recipient when the archive was made. For an archive of [pairs](#a-restore-with-pairs) it is an unlocked pair file. On your own machine, `prepare` also takes a file that is locked with a passphrase: [of a P-384 key](#the-recovery-key-as-a-locked-file) or [of a pair](#a-recovery-pair-as-a-locked-file). `plan` and `apply` take only an unlocked key, and never the recovery key.
- **The SHA-384 of the archive**, from the audit fact `backup.completed` that names it. Take it from the audit log, not from the file: the archive does not say who wrote it.
- **The target's configuration**, its secrets and the same release or a newer one.

## What you lose

- **Everyone signs in again.** Sessions, refresh tokens, grants and replay guards are not in an archive.
- **Everything since the archive is gone**: values written, and accounts and clients added.
- **The [holds of people](/reference/cli/#holding-a-person) are those of the archive.** A hold made after it is gone, and a person released after it is held again ([compare them with the audit log](#after-a-restore-compare-the-holds-with-the-audit-log)).
- **A value that changed after the archive is the old one.** A secret that was made at its provider after the archive is not in sluis: rotate it. With [the audit log](#what-was-withdrawn-after-the-archive), `prepare` lists these secrets.
- **Without the audit log, what was withdrawn since the archive comes back:** revoked keys and deleted secrets.

## One recovery key

A `BackupPlan` with [`one_recovery_key_until`](/reference/signed-config/#one-recovery-key) names the backup recovery key and no other recipient. Know what that means before you use it:

- **If you lose the key, or its passphrase, every archive is lost with it.** Nothing else opens them. Only the boards that still run hold the data.
- **Then act at once:** make a new recovery key, put its public key in the `BackupPlan` and in the `recovery_keys` of the `KeyPlan`, publish the plans, and make a new archive. Do this while a board still runs.
- **Every restore needs the recovery key,** also when no node is lost: `plan` and `apply` never take it, and there is no restore key. So follow [the steps for a lost node](#when-the-nodes-key-is-lost) and give `prepare` `--for-archive`, `--for-node` and `--for-node-thumbprint`, with the key of the node that you restore to.
- **The date is a reminder, not a limit.** No metric gives it yet, so put it in your calendar some weeks early. An installation runs and starts after it. store@ warns in its log, and `sluis config check` refuses the plan until you add a second key or give a later date.

## The recovery key as a locked file

A self-hosted installation can hold the backup recovery key as a software key in a file that is locked with a passphrase ([ADR 0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)). Only `store restore prepare` opens it: it asks for the passphrase once, on your terminal, without echo. It takes the passphrase from nowhere else, so it refuses without a terminal.

This is for a P-384 key. For a pair see [A recovery pair as a locked file](#a-recovery-pair-as-a-locked-file).

### Make it

sluis does not make the key. Use OpenSSL 3, on your own machine:

1. Make the key and lock it. The unlocked key goes through the pipe and is never written to a disk. `openssl` asks for the new passphrase twice.

   ```sh
   umask 077
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 |
     openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 5000000 -out recovery.pem
   ```

2. Write the public key, which is all that the installation gets. `openssl` asks for the passphrase.

   ```sh
   openssl pkey -in recovery.pem -pubout -outform DER | openssl base64 -A
   ```

3. Put that value in the `BackupPlan`, as the `public_key` of the recipient with `role: recovery`. To open the data keys, the key has to be [a recipient of their wraps](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap) too.
4. Keep the file and the passphrase apart, so that whoever finds one does not have the other. Without both, the key is gone.

A key opens only what was made after it was listed. When you replace one, keep the old file until the last archive from before is gone.

### What `prepare` opens

A PKCS#8 `EncryptedPrivateKeyInfo` in PEM or DER, with PBES2 (RFC 8018), AES-256-CBC and this key derivation, so that `openssl pkcs8` opens the same file without sluis:

| Key derivation | At least | At most |
|---|---|---|
| PBKDF2 with HMAC-SHA-256, -384 or -512 | 600,000 rounds | 10,000,000 rounds |

Anything else is refused before the passphrase is asked for. A PKCS#8 file locked with scrypt is not accepted, because scrypt is outside the [approved set of algorithms](/decisions/0006-keys-and-sealing/#algorithms). The one exception is [the file of a pair](#a-recovery-pair-as-a-locked-file).

If the command is killed while it asks for the passphrase, `stty sane` gives the echo of the terminal back.

### Keep the open key off the disk

While `prepare` works, the passphrase and the open key are in its memory. It wipes them when it is done, but it does not keep that memory out of swap or out of a core file. This holds for both kinds of locked file, so do this before you run it:

1. Turn swap off: `sudo swapoff -a`. Then `swapon --show` prints nothing. `sudo swapon -a` turns it on again.
2. Put `prlimit --core=1` before the command, so that a crash writes no core file: `prlimit --core=1 store restore prepare …`. A limit of 0 is not enough: a system that hands core files to a program, such as `systemd-coredump`, still gives it the memory.
3. Do not let the machine hibernate meanwhile: that writes the memory to the disk.

### Check that it opens

Do this after you make the key, and again from time to time.

1. Run the command of step 2 above and compare its output with the `public_key` in the `BackupPlan`. This needs `openssl` alone.
2. Run `prepare` with the file over a recent archive, without the three flags of a new node. It writes a document that you can delete. It shows that sluis opens the file and that the key is a recipient of the archive.

   ```sh
   store restore prepare --boundary NAME --from DIR --identity recovery.pem --expect-sha384 HEX --without-log --out drill.json
   ```

## A recovery pair as a locked file

A recovery key that is a [pair](#a-restore-with-pairs) is kept in one file, `recovery-software.age`, which holds both private halves under a passphrase. [ritueel](https://github.com/opwerm/ritueel) makes it, and not sluis. `store restore prepare` opens the file as it is and asks for the passphrase in the same way as [for a P-384 key](#the-recovery-key-as-a-locked-file).

### Make it and keep it

1. Make the pair with ritueel: [Make a recovery pair](https://github.com/opwerm/ritueel/blob/main/docs/guides/make-a-recovery-pair.md) has the steps. The result is `recovery-software.age` and the public record `recovery-software-pair.json`. ritueel shows the label of the pair: write it down.
2. Write the public pair, which is all that the installation gets, and compute its label from it. **Go on only when it is the label that ritueel showed:**

   ```sh
   for half in mlkem1024 p384; do
     jq -r ".$half" recovery-software-pair.json | base64 -d
   done > recovery-pair.pub
   base64 -w0 recovery-pair.pub; echo
   openssl dgst -sha256 -binary recovery-pair.pub | basenc --base32 -w0 | tr -d '=' | tr 'A-Z' 'a-z'; echo
   ```

   The public pair goes into the `BackupPlan`, as the `public_key` of the recipient with `role: recovery`. In the `KeyPlan` it goes into `recovery_keys`, and the label into `recipients` ([The two forms](/reference/signed-config/#the-two-forms-of-a-keyplan-and-a-backupplan)).
3. Keep the file and the passphrase apart. The file may lie in a password manager. The passphrase is on paper, and never in that password manager.
4. Do not keep the file only inside a backup that this pair opens.
5. Keep the public record and the label too, apart from the file.

Whoever has the file can try passphrases on a machine of their own, so the passphrase is all that protects it.

### What `prepare` opens of a pair

Only [the file that ritueel makes](https://github.com/opwerm/ritueel/blob/main/docs/reference/recovery-software.md), version 1 (ADR 0102). It is a file of the format [age](https://age-encryption.org/v1) with one passphrase:

| Part | What is accepted |
|---|---|
| Size | At most 8 KiB, with a content of at most 4 KiB |
| Form | Binary, not armoured |
| Recipient | Exactly one, of the type `scrypt` |
| Work factor | From 18 to 22. ritueel writes 18 |
| Passphrase | 15 characters to 1,024 bytes of UTF-8, without control characters, used as it is typed |

Any other age file is refused before the passphrase is asked for, also one that `age` opens. The command also refuses a content that is not whole or not canonical, and a pair whose public halves are not those of its private ones.

**It takes memory:** a little more than 256 MiB at a work factor of 18, twice as much for each step more, and 4 GiB at 22. When less is available, the command says so with both numbers before it asks for the passphrase. When other programs take the memory meanwhile, the system may end the command instead: close them and run it again. The file is not changed.

[Keep the open key off the disk](#keep-the-open-key-off-the-disk) here too.

### Check that the pair opens

Do this after you make the pair, and again from time to time: run `prepare` with the file over a recent archive, without the three flags of a new node.

```sh
store restore prepare --boundary NAME --from DIR --identity recovery-software.age --expect-sha384 HEX --without-log --out drill.json
```

- It prints `--identity is the pair with the label` and the label, before it reads the archive. **Compare the label** with the one that you kept for this pair.
- When it writes the document, the file opens and the pair is a recipient of the archive. Delete the document.
- A wrong passphrase and a damaged file have different answers. A change of the few lines that the passphrase opens cannot be told from a wrong passphrase.

## What was withdrawn after the archive

An archive holds what was there when it was made. A key that was revoked later, and a KV secret that was deleted later, are in the audit log. Have [a copy of the log](/reference/backup-archive/#the-copy-of-the-audit-log) on your own machine and give it to [`store restore prepare`](/reference/cli/#store-restore-prepare), with or without a new node:

```
store restore prepare --boundary NAME --from DIR --identity FILE --expect-sha384 HEX --log DIR/main --log-key main.vkey --out prepared.json
```

- `--identity` is a key that opens the data keys, so the backup recovery key will do.
- `--log` is the folder of one log in the copy. **Its name is the log's id**, as `AuditLog` has it. `--log-key` is that log's `verifier_key`. Give both once for each log and each copy.
- The log must hold the fact `backup.completed` of the archive, so take the copy after that fact was filed.
- Take the `store` program of the release that the node ran, or a later one. An older one refuses the log, and a build without a version is older than every release.
- The list of what was written since starts 60 seconds before the archive, so a secret that was written just before it is named too, and is restored.
- `prepare` cannot know what was recorded after the newest checkpoint of the copy. It prints the time of the newest record: compare it with the time you lost the service.

The document then revokes the keys again and leaves the deleted secrets out. The lists that `prepare` prints are for you alone and are not in the document. Keep them: write the withheld secrets again, and write or rotate those that were written since the archive. Records of a tenant that is newer than the archive cannot be opened: when `prepare` says that some of them may be deletions or revocations, they were **not** applied, so compare the secrets with that tenant before users are let in.

## When the node's key is lost

The recovery key stays on your own machine. It is never copied to a node.

The recovery key opens the data keys only if the KeyPlan listed it before the node was lost ([The backup recovery key](/runtimes/bare-metal/#the-backup-recovery-key)).

Keep these off the node while it works, beside the archive and the copy of the log:

- the log's `verifier_key`;
- the `kid`s of the issuer's published key set (`jwks_uri`): step 6 needs those of the node's token keys.

1. **On the new node**, with store@ stopped, start key@ once. It makes its keys, then fails because it cannot reach the store, and has written nothing to it. `key check` then prints `wrapping public key:` and `wrapping key id:`, and after them fails for the same reason (`check: refused`, exit 3). Both failures are expected here.
2. **List that thumbprint** as a recipient in the target's KeyPlan.
3. **On the node, make a P-384 key pair for this restore alone.** Its public half goes to your machine; its private half, in PKCS#8 DER, stays on the node.
4. **On your machine**, run [`store restore prepare`](/reference/cli/#store-restore-prepare) with the recovery key, the two public keys, the thumbprint typed from the node's console and [the copy of the audit log](#what-was-withdrawn-after-the-archive). Keep the SHA-384 of the document that it prints.
5. **Copy the document to the node.** In the steps below, `--identity` is then the private key of step 3, and `--prepared FILE --expect-prepared-sha384 HEX` takes the place of `--without-log`.
6. **After the start**, revoke the token keys of the lost node with `sluis key revoke`, reason `lost-board`: until then the new key waits to sign, and a sign-in is refused. Then delete the private key of step 3.

The new node starts a new audit log under the same id. Give [its copy of the log](/reference/backup-archive/#the-copy-of-the-audit-log) another, empty destination, and keep the old copy.

### A restore with pairs

A [plan of pairs](/reference/signed-config/#the-two-forms-of-a-keyplan-and-a-backupplan) names pairs of an ML-KEM-1024 key and a P-384 key; [Move an installation to pairs](/operations/pairs/) has the steps. **Do not use one where the backup matters yet:** the move has not been run on a board yet.

The steps for a lost node are the same, with these differences:

1. `key check` also prints `pair public key:` and `pair label:`. These two are what you need of the node.
2. List the label in `recipients` of the target's KeyPlan and the public pair in `node_keys`. The node's wrapping key goes into the slot map, as for every node.
3. **On the node, make a pair for this restore alone.** Its public half goes to your machine; the file stays on the node.

   ```sh
   store restore pair --out restore-pair.json
   ```

4. Give `prepare` the [locked file of the recovery pair](#a-recovery-pair-as-a-locked-file) as `--identity`, the public pair of step 3 as `--for-archive`, the node's public pair as `--for-node`, and its label as `--for-node-thumbprint`.
5. `--identity` of `plan` and `apply` is `restore-pair.json`.
6. Delete `restore-pair.json` when the restore is done.

**An older archive can be restored for a node with a pair.** Then `--identity` in step 4 is the P-384 recovery key as before, and the target's KeyPlan is one of pairs. Every data key gets a pair wrap for the new node, and the older wraps of the archive are restored too, also those that key@ [deleted](/operations/pairs/#delete-the-older-wraps) after the archive was made. With `remove_unlisted_wraps` in the target's KeyPlan, the next pass of key@ deletes them again, but only on a node that has an older wrap itself. A new node has none and leaves them. To keep them out, name each older label with [`--without-recipient`](#when-the-node-was-stolen), or make a new archive after the older wraps are gone. The other way is refused: an archive for pairs is not opened up to a P-384 key alone.

## When the node was stolen

A restore keeps the data key wraps of the archive as they are, also those of a node that is gone: for a node that broke that is right. For a node that was **stolen**, leave its wraps out:

1. Take the node's recipient out of the target's KeyPlan.
2. Add `--without-recipient T` to `plan` and `apply`, where `T` is the thumbprint that the KeyPlan listed for it (the `wrapping key id:` of `key check`), or the recipient label that the ids of its wraps end with. Give it once for each stolen node. It works with `--prepared` and with `--without-log`.
3. **For a node with a pair, give it twice:** with the `pair label:` and with the `wrapping key id:`. A node that moved to pairs keeps its older wraps, and its key opens those too. When the archive has wraps under one of them only, the commands refuse the two together. Then run `plan` without the flag: the list of the next step shows which labels the archive has.
4. **Run `plan` again and read its list** `data key wraps for recipients that the target's KeyPlan does not list`. It has the labels whose wraps the restore would write, each with the number of wraps. The commands cannot tell which labels belong to one node, so check that no label of the stolen node is left in it: neither its `pair label:` nor the label of its `wrapping key id:`. A node that only broke may stay in the list. When the list is empty, the plan does not print it.

The list names a P-384 key by its recipient label. To get it from a `wrapping key id:`, put the id in `T`:

```sh
printf '%s=' "$T" | basenc --base64url -d | basenc --base32 -w0 | tr -d '=' | tr 'A-Z' 'a-z'; echo
```

The plan also shows how many wraps are left out, and `restore.started` records the labels.

**An installation that keeps running needs no restore for this.** Take the stolen board out of the `KeyPlan` and set [`remove_unlisted_wraps`](/reference/signed-config/#wraps-for-recipients-that-are-not-listed): the other boards then delete its wraps from the store. The archives from before still hold them.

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
11. **[Compare the holds with the audit log](#after-a-restore-compare-the-holds-with-the-audit-log).**

## After a restore: compare the holds with the audit log

A restore brings back the holds as they were in the archive, and `prepare` does not look at them. Do this before users are let in.

1. Run [`sluis persons holds`](/reference/cli/#holding-a-person), or as root on a node [with `--local`](/reference/cli/#the---local-form). It lists at most 1000 holds and says when there are more.
2. In the audit log, read the records `person.hold` and `person.release` that are newer than the archive. They name the operator, or root and its node, and the other person by a pseudonym.
3. **A hold that the log has and the list has not:** hold the person again. The log does not say who they are by name, so ask the operator that it names.
4. **A person the log says was released, and the list still has:** release them again. The pseudonym of the release is that of the earlier `person.hold` record, whose operator and time are those of the entry in the list.

The log is not a full list of the holds. A hold is made even when its record cannot be written, and a crash between the two leaves a hold with no record; `holds` shows it. A `person.release` record that is followed by a failed one for the same call is a release that did not happen.

## Try it on the local installation

`just local-restore-smoke` does the [steps](#steps) on the [local installation](/contributing/local-harness/), with the node's key kept: it **deletes the data of the local run's stores**, restores them from an archive it made and compares every item. The same steps by hand are `deploy/local/local.sh restore-window`, `restore plan`, `restore apply` and `restore-end`.

`just local-lost-node-smoke` does [the path of a lost node](#when-the-nodes-key-is-lost): it **deletes every volume of the local run**, brings up a node with a new key, restores onto it and checks the values, the revoked keys, a sign-in and the audit log. `just local-lost-node-smoke stolen` also [leaves the old node's wraps out](#when-the-node-was-stolen). It needs a run of P-384 keys (`SLUIS_LOCAL_KEY_FORM=p384 just local-up`), and [moves that run to pairs](/operations/pairs/#the-local-installation) before the node is lost. After the archive it also [deletes the older wraps](/operations/pairs/#delete-the-older-wraps), so it shows what an older archive brings back. The other smokes run on pairs, which is what a new local run has.