---
title: Restore from a backup
description: "The steps of a restore: stop, empty the target, plan, apply, start, what a lost node needs, and what does not come back."
status: partial
---

A restore writes a [backup archive](/reference/backup-archive/) into an **empty** target with `store restore plan` and `apply`, while store@ and every actor are stopped. The commands and their exit codes are in the [command reference](/reference/cli/#store-restore-plan); the reasons are in [ADR 0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/) and [ADR 0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/).

## Before you start

You can restore only when you have all of these:

- **A node that can open the data keys.** Either a node that the target's KeyPlan lists still has its private key, or you [wrap the data keys for a new node](#when-the-nodes-key-is-lost) with the backup recovery key.
- **The archive**, in a folder as `<boundary>/<name>.sluis-backup`. It is at most 8 MiB, of the same boundary, and of this release or an older one. An archive that is wrapped for a P-384 key alone is refused by name: only [the build that made it](/operations/pairs/#move-an-older-installation) restores it.
- **The pair of a recipient** of the archive, in a file. A key on a card or in a KMS cannot be used yet, so a restore needs a software pair that was a recipient when the archive was made. For `plan` and `apply` it is an unlocked pair file, and never the recovery pair. On your own machine, `prepare` also takes [a file that is locked with a passphrase](#a-recovery-pair-as-a-locked-file).
- **The SHA-384 of the archive**, from the audit fact `backup.completed` that names it. Take it from the audit log, not from the file: the archive does not say who wrote it.
- **The target's configuration**, its secrets and the same release or a newer one.

## What you lose

- **Everyone signs in again.** Sessions, refresh tokens, grants and replay guards are not in an archive.
- **Everything since the archive is gone**: values written, and accounts and clients added.
- **The [holds of people](/reference/cli/#holding-a-person) are those of the archive.** A hold made after it is gone, and a person released after it is held again ([compare them with the audit log](#after-a-restore-compare-the-holds-with-the-audit-log)).
- **A value that changed after the archive is the old one.** A secret that was made at its provider after the archive is not in sluis: rotate it. With [the audit log](#what-was-withdrawn-after-the-archive), `prepare` lists these secrets.
- **Without the audit log, what was withdrawn since the archive comes back:** revoked keys, deleted secrets, and passkeys that an operator removed. A stolen passkey signs in again then. So give the log to `prepare`, or [compare the passkeys](#after-a-restore-without-the-log-compare-the-passkeys) before you let people in.

## One recovery key

A `BackupPlan` with [`one_recovery_key_until`](/reference/signed-config/#one-recovery-key) names the backup recovery key and no other recipient. Know what that means before you use it:

- **If you lose the key, or its passphrase, every archive is lost with it.** Nothing else opens them. Only the boards that still run hold the data.
- **Then act at once:** make a new recovery pair, put its public pair in the `BackupPlan` and in the `recovery_keys` of the `KeyPlan` and its label in `recipients`, publish the plans, and make a new archive. Do this while a board still runs.
- **Every restore needs the recovery key,** also when no node is lost: `plan` and `apply` never take it, and there is no restore key. So follow [the steps for a lost node](#when-the-nodes-key-is-lost) and give `prepare` `--for-archive`, `--for-node` and `--for-node-thumbprint`, with the pair of the node that you restore to.
- **The date is a reminder, not a limit.** No metric gives it yet, so put it in your calendar some weeks early. An installation runs and starts after it. store@ warns in its log, and `sluis config check` refuses the plan until you add a second key or give a later date.

## A recovery pair as a locked file

A self-hosted installation can hold the backup recovery key as a software pair in one file, `recovery-software.age`, which holds both private halves under a passphrase ([ADR 0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)). [ritueel](https://github.com/opwerm/ritueel) makes it, and not sluis. Only `store restore prepare` opens it: it asks for the passphrase once, on your terminal, without echo. It takes the passphrase from nowhere else, so it refuses without a terminal.

### Make it and keep it

1. Make the pair with ritueel: [Make a recovery pair](https://github.com/opwerm/ritueel/blob/main/docs/guides/make-a-recovery-pair.md) has the steps. The result is `recovery-software.age` and the public record `recovery-software-pair.json`. ritueel shows the label of the pair: write it down.
2. Write the public pair, which is all that the installation gets, and compute its label from it. **Go on only when it is the label that ritueel showed:**

   ```sh
   for half in mlkem1024 p384; do
     jq -r ".$half" recovery-software-pair.json | base64 -d
   done > recovery-pair.pub
   basenc --base64url -w0 recovery-pair.pub; echo
   openssl dgst -sha256 -binary recovery-pair.pub | basenc --base32 -w0 | tr -d '=' | tr 'A-Z' 'a-z'; echo
   ```

   The public pair goes into the `BackupPlan`, as the `public_key` of the recipient with `role: recovery`. In the `KeyPlan` it goes into `recovery_keys`, and the label into `recipients` ([The pairs of the plans](/reference/signed-config/#the-pairs-of-a-keyplan-and-a-backupplan)).
3. Keep the file and the passphrase apart. The file may lie in a password manager. The passphrase is on paper, and never in that password manager.
4. Do not keep the file only inside a backup that this pair opens.
5. Keep the public record and the label too, apart from the file.

Whoever has the file can try passphrases on a machine of their own, so the passphrase is all that protects it. Without both, the pair is gone.

A pair opens only what was made after it was listed. When you replace one, keep the old file until the last archive from before is gone.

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

If the command is killed while it asks for the passphrase, `stty sane` gives the echo of the terminal back.

A locked file of one private key alone, such as the PKCS#8 file that `openssl` makes, is refused without a question for its passphrase.

### Keep the open key off the disk

While `prepare` works, the passphrase and the open pair are in its memory. It wipes them when it is done, but it does not keep that memory out of swap or out of a core file. So do this before you run it:

1. Turn swap off: `sudo swapoff -a`. Then `swapon --show` prints nothing. `sudo swapon -a` turns it on again.
2. Put `prlimit --core=1` before the command, so that a crash writes no core file: `prlimit --core=1 store restore prepare …`. A limit of 0 is not enough: a system that hands core files to a program, such as `systemd-coredump`, still gives it the memory.
3. Do not let the machine hibernate meanwhile: that writes the memory to the disk.

### Check that the pair opens

Do this after you make the pair, and again from time to time: run `prepare` with the file over a recent archive, without the three flags of a new node.

```sh
store restore prepare --boundary NAME --from DIR --identity recovery-software.age --key-plan key-plan.jws --expect-sha384 HEX --without-log --out drill.json
```

- It prints `--identity is the pair with the label` and the label, before it reads the archive. **Compare the label** with the one that you kept for this pair.
- When it writes the document, the file opens and the pair is a recipient of the archive. Delete the document.
- A wrong passphrase and a damaged file have different answers. A change of the few lines that the passphrase opens cannot be told from a wrong passphrase.

## What was withdrawn after the archive

An archive holds what was there when it was made. A key that was revoked later, a KV secret that was deleted later, and a passkey that [an operator removed](/reference/cli/#the-passkeys-of-a-person) later are in the audit log. Have [a copy of the log](/reference/backup-archive/#the-copy-of-the-audit-log) on your own machine and give it to [`store restore prepare`](/reference/cli/#store-restore-prepare), with or without a new node:

```
store restore prepare --boundary NAME --from DIR --identity FILE --key-plan FILE --expect-sha384 HEX --log DIR/ID --log-key ID.vkey --out prepared.json
```

- `--identity` is a key that opens the data keys, so the backup recovery key will do.
- `--key-plan` is the `KeyPlan` document that was in force when the archive was made. Take it from the history of your configuration, and never from the archive or from a node that is not trusted: `prepare` opens only wraps that a node of this plan made. Leave a node out of it, in a copy, only when you know why.
- `--log` is the folder of one log in the copy. **Its name is the log's id**, as `AuditLog` has it. `--log-key` is that log's `verifier_key`. Give both once for each log and each copy. In an installation of several boards, each board has [a log of its own](/runtimes/bare-metal/#the-audit-log-of-each-board), so give every board's copy and key, also that of a board that is gone:

  ```
  --log COPY1/audit/board-1 --log-key board-1.vkey --log COPY2/audit/board-2 --log-key board-2.vkey --log COPY3/audit/board-3 --log-key board-3.vkey
  ```

  `prepare` does not know how many logs there are, so a copy that is left out goes unnoticed. Boards whose logs have one name each have a copy of their own too: give each folder, and each board's key.
- The log must hold the fact `backup.completed` of the archive, so take the copy after that fact was filed.
- Take the `store` program of the release that the node ran, or a later one. An older one refuses the log, and a build without a version is older than every release.
- The list of what was written since starts 60 seconds before the archive, so a secret that was written just before it is named too, and is restored.
- `prepare` cannot know what was recorded after the newest checkpoint of the copy. It prints the time of the newest record: compare it with the time you lost the service.

The document then revokes the keys again, and leaves the deleted secrets and the removed passkeys out. The lists that `prepare` prints are for you alone and are not in the document. Keep them: write the withheld secrets again, and write or rotate those that were written since the archive. Records of a tenant that is newer than the archive cannot be opened: when `prepare` says that some of them may be deletions or revocations, they were **not** applied, so compare the secrets and [the passkeys](#after-a-restore-without-the-log-compare-the-passkeys) with that tenant before users are let in.

## When the node's key is lost

The recovery key stays on your own machine. It is never copied to a node.

The recovery key opens the data keys only if the KeyPlan listed it before the node was lost ([The backup recovery key](/runtimes/bare-metal/#the-backup-recovery-key)).

Keep these off the node while it works, beside the archive and the copy of the log:

- the `verifier_key` of each log;
- the `KeyPlan` that was in force when the archive was made, for `--key-plan`;
- the `kid`s of the issuer's published key set (`jwks_uri`): step 7 needs those of the node's token keys.

1. **On the new node**, with store@ stopped, start key@ once. It makes its keys and its pair, then fails because it cannot reach the store, and has written nothing to it. `key check` then prints `wrapping public key:`, `pair public key:` and `pair label:`, and after them fails for the same reason (`check: refused`, exit 3). Both failures are expected here.
2. **List that pair in the target's KeyPlan:** the label in `recipients`, the public pair in `node_keys`, and the wrapping public key in the slot map, as for every node. The slot map has one entry for a node name. So when the new node has the name of the lost one, its key takes the place of the old one there, and the old pair leaves the other two lists.
3. **On the node, make a pair for this restore alone.** Its public half goes to your machine; the file stays on the node.

   ```sh
   store restore pair --out restore-pair.json
   ```

4. **On your machine**, run [`store restore prepare`](/reference/cli/#store-restore-prepare) with the [locked file of the recovery pair](#a-recovery-pair-as-a-locked-file) as `--identity`, the public pair of step 3 as `--for-archive`, the node's public pair as `--for-node`, its label, typed from the node's console, as `--for-node-thumbprint`, the earlier `KeyPlan` as `--key-plan`, and [the copy of the audit log](#what-was-withdrawn-after-the-archive). Keep the SHA-384 of the document that it prints.
5. **Copy the document to the node.** In the steps below, `--identity` is then `restore-pair.json`, and `--prepared FILE --expect-prepared-sha384 HEX` takes the place of `--without-log`.
6. **After `apply` and before key@ starts, name the recovery pair on the node.** `plan` and `apply` print its label. Compare it with the one that you kept, and write it as key@'s user into key@'s state directory (on a board, `/var/lib/sluis-state/NAME/key`):

   ```sh
   printf '%s\n' LABEL | sudo -u sluis-key-NAME tee STATE-DIR/restore-maker >/dev/null
   ```

   key@ opens the wraps of the document [only while this file is there](/reference/signed-config/#the-pair-that-made-the-wraps-of-a-restore), and removes it when it has made every wrap itself. Without the file it refuses every use of a data key. Do not remove the file by hand: `key check` says `restore not finished` until key@ has done it.
7. **After the start**, revoke the token keys of the lost node with `sluis key revoke`, reason `lost-board`: until then the new key waits to sign, and a sign-in is refused. Then delete `restore-pair.json`.

The new node begins a new audit log. **Give it a new name,** an `id` and an `origin` that no log of this boundary had ([the audit log of each board](/runtimes/bare-metal/#the-audit-log-of-each-board)): two logs of one name cannot be told apart by a witness or by an auditor. Give [its copy of the log](/reference/backup-archive/#the-copy-of-the-audit-log) another, empty destination, and keep the old copy.

### Older wraps in an archive

An archive of an installation that [moved to pairs](/operations/pairs/#move-an-older-installation) can still hold wraps of data keys for a P-384 key alone, and an archive of a build that knew pairs before this release holds wraps of the first form for pairs. **A restore leaves both out**, because nothing in this release opens one. `prepare`, `plan` and `apply` print how many there are. When a data key has no other wrap, the restore is refused: restore such an archive with the build that made its wraps.

### Wraps and keys that are left out

`prepare` opens only what a node of `--key-plan` made. It passes over other wraps for `--identity` and says how many there were. More than 0 is not usual: find out where they came from. When two nodes of the plan made wraps that hold different keys, the item of the data key says which is right, and the other one is passed over.

Two more things are left out and counted: items whose id or value is not one of a wrap, and data keys that have no item of their own or no wrap, which key@ would not use either.

A data key or a wrap with an end date, other index rows or an impossible version is restored without them, and `plan` counts those too.

**A data key that nobody can open stops the restore.** The refusal names it, as `TENANT/PURPOSE/GENERATION`. It can be an unknown key, and also a real one whose wraps are damaged. So look first:

1. Try the archive before this one. When the key is missing there, or opens there, you know more.
2. When nothing was sealed under the key, give `prepare` the name from the refusal: `--without-key TENANT/PURPOSE/GENERATION`, once for each key. For many keys, let `--closed-keys FILE` write all names, look through them, and give the file back with `--without-keys-from FILE`. The restore then has neither the key nor its wraps. Values that were sealed under it stay closed for ever. `prepare`, `plan` and `apply` say how many keys were left out.

## When the node was stolen

A restore keeps the data key wraps for pairs as they are in the archive, also those for and by a node that is gone: for a node that broke that is right. For a node that was **stolen**, leave them out:

1. Take the node's pair out of the target's KeyPlan: out of `recipients`, `node_keys` and the slot map.
2. Add `--without-recipient LABEL` to `plan` and `apply`, where `LABEL` is the label of its pair, as the KeyPlan listed it (the `pair label:` of `key check`). Give it once for each stolen node. It works with `--prepared` and with `--without-log`.
3. **Run `plan` again and read its list** `data key wraps for or by pairs that the target's KeyPlan does not list`. It has the labels whose wraps the restore would write, each with the number of wraps. Check that no label of the stolen node is left in it: a board that lost its pair and made a new one has two. A node that only broke may stay in the list. When the list is empty, the plan does not print it.

The plan also shows how many wraps are left out, and `restore.started` records the labels.

**A withdrawal that was declared is not lost by a restore.** When the board was withdrawn with [`sluis key revoke --node`](/reference/cli/#a-stolen-board) after the archive was made, the audit log says so, and a restore that is given the log withdraws it again: `prepare` prints `nodes to withdraw, by the label of their pair` ([REQ-BACKUP-114](/requirements/backup/#REQ-BACKUP-114)). It then also warns about each withdrawn node whose wraps the archive has, because the restore keeps them until step 2 names the node ([REQ-BACKUP-115](/requirements/backup/#REQ-BACKUP-115)). An entry of the archive alone proves nothing: compare it with your own record of the withdrawal before you leave out the wraps. A withdrawn pair is refused as the new node.

**An installation that keeps running needs no restore for this.** Withdraw the board first, with `sluis key revoke --node` on a board that is left ([A board](/security/incident-response/#a-board)): it stops new wraps and its PIN at once. Then take the stolen board out of the `KeyPlan` and set [`remove_unlisted_wraps`](/reference/signed-config/#wraps-for-recipients-that-are-not-listed): the other boards then delete its wraps from the store. The archives from before still hold them.

**This protects nothing that the thief has already read.** Whoever has the stolen node's key and an older copy of its wraps, from the node or from an earlier archive, can still use the data keys, which are the same after the restore. New generations of the data keys are the other half of the answer: [`sluis key rotate`](/reference/cli/#sluis-key-rotate) makes one of every data key that seals, and that protects what is written afterwards. No command retires a generation yet. Treat every secret that the node could read as known to the thief: rotate it at its provider, and revoke the node's token keys.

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

   It writes the items, reads them all back, records `restore.completed` and opens the store. If it stops, the store stays closed to writes; [the exit code](/reference/cli/#store-restore-apply) says whether to run it again or to wipe the target and start over. Before you wipe, check that this is the right target: two installations that both keep the name `dev` are not told apart.
6. **Start the durable driver again without `--allow-restore`.**
7. **Start store@**, then the other actors.
8. **Give each KV store a new data key** with `sluis key rotate`. The archive holds the older keys, so see to the other rotations too, before the nodes seal for users: for each entry of "other data keys that were rotated" that `prepare` printed, name the generation that is printed with it in [`least_generations`](/reference/signed-config/#the-least-generation-of-a-key) of the `KeyPlan`, and then rotate that key with [`sluis key rotate`](/reference/cli/#sluis-key-rotate). Keep this order. With the entry a node refuses to seal under an older generation, and the rotation makes the number above the entry. Without it, the rotation could give the number of the lost generation to another key. **A generation that was retired after the archive is back with it** (`prepare` lists them), and it has to be retired again, **but not at once**: the archive can hold values under it, and the times in it can let key@ ask for no wait. Move the values again until a run moves nothing, and only then retire ([After a restore](/operations/rotate-keys/#after-a-restore)). An archive from before the rotation has no higher generation, so the order is: name a generation above the retired one in `least_generations`, rotate, move the values until a run moves nothing, wait, move them once more, then retire.

   A rotation of an `evidence` key is one that an older archive cannot make up for: `prepare` refuses such an archive together with a log that holds records under the newer key, and says which generation is missing. Use an archive taken after the rotation, and [take and verify one](/reference/cli/#sluis-key-rotate) after every such rotation.
9. **Wait one hour** before users are let in, so that no spent grant or replayed request is accepted again.
10. **Write again** the secrets that `prepare` listed. If no log was read, **revoke and delete again** what was revoked or deleted after the archive.
11. **[Compare the holds with the audit log](#after-a-restore-compare-the-holds-with-the-audit-log).** If no log was read, [compare the passkeys](#after-a-restore-without-the-log-compare-the-passkeys) too.

## After a restore: compare the holds with the audit log

A restore brings back the holds as they were in the archive, and `prepare` does not look at them. Do this before users are let in.

1. Run [`sluis persons holds`](/reference/cli/#holding-a-person), or as root on a node [with `--local`](/reference/cli/#the---local-form). It lists at most 1000 holds and says when there are more.
2. In the audit log, read the records `person.hold` and `person.release` that are newer than the archive. They name the operator, or root and its node, and the other person by a pseudonym.
3. **A hold that the log has and the list has not:** hold the person again. The log does not say who they are by name, so ask the operator that it names.
4. **A person the log says was released, and the list still has:** release them again. The pseudonym of the release is that of the earlier `person.hold` record, whose operator and time are those of the entry in the list.

The log is not a full list of the holds. A hold is made even when its record cannot be written, and a crash between the two leaves a hold with no record; `holds` shows it. A `person.release` record that is followed by a failed one for the same call is a release that did not happen.

## After a restore without the log: compare the passkeys

`store restore prepare --log` leaves out each passkey that an operator removed after the archive. With `--without-log` they are all back, and each one signs in again. Do this before users are let in.

1. In the audit log, read the records `person.passkey_remove` with the outcome `success` that are newer than the archive. Each one names the operator, or root and its node, the person by a pseudonym, and the passkey by its id in the store.
2. Ask the operator who the person is. The log does not say it by name.
3. Run [`sluis persons passkeys`](/reference/cli/#the-passkeys-of-a-person) for that person. If the id of the record is in the list, remove the passkey again.

**When you cannot read the log at all,** hold each person whose passkey was stolen until you have compared their list with them.

## Try it on the local installation

`just local-restore-smoke` does the [steps](#steps) on the [local installation](/contributing/local-harness/), with the node's key kept: it **deletes the data of the local run's stores**, restores them from an archive it made and compares every item. The same steps by hand are `deploy/local/local.sh restore-window`, `restore plan`, `restore apply` and `restore-end`.

`just local-lost-node-smoke` does [the path of a lost node](#when-the-nodes-key-is-lost): it **deletes every volume of the local run**, brings up a node with a new key, restores onto it and checks the values, the revoked keys, a sign-in and the audit log. `just local-lost-node-smoke stolen` also [leaves the old node's wraps out](#when-the-node-was-stolen). Before the node is lost, it replaces the recovery pair, and after the archive it [deletes the wraps for the first one](/operations/pairs/#delete-the-wraps-of-a-pair-that-left-the-plan). So it also shows that an archive brings back wraps that were deleted.

`just local-lost-node-smoke withdrawn` restores nothing: it takes a stolen node out with the command, by [the steps for a stolen board](/security/incident-response/#a-board).