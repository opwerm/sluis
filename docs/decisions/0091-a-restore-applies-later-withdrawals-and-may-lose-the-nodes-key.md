# 0091 — A restore applies later withdrawals and may lose the node's key

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-26

> **Amended 2026-12-26.** Under "Decision", "The old wraps are restored as they are": this stays the rule for a node that broke. For a node that was stolen, the operator names it, and the restore leaves its data key wraps out ([REQ-BACKUP-087](/requirements/backup/#REQ-BACKUP-087)). The target's `KeyPlan` must no longer list that node, and every data key must keep a wrap for a recipient that the `KeyPlan` lists. This stops the stolen key from opening the restored store. It does not protect what the thief already has: the data keys that the node's key opened stay the same until each has a new generation, which is not built yet. This closes the open follow-up about a stolen node. Everything else stands.

Proposal: [issue #835](https://github.com/truvity/sluis/issues/835).

> **Amended 2026-12-30 by [0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/).** `store restore prepare` now takes the `KeyPlan` that was in force when the archive was made (`--key-plan`), and opens only wraps that a node of it made. The wraps that it adds are made by the pair of `--identity`, which must be in `recovery_keys` of the target's `KeyPlan`. key@ opens these only while the file `restore-maker` in its own state directory names that pair. The operator writes it on the node, and key@ removes it when it has made every wrap itself. `--without-recipient` leaves out the wraps for and by the named pair.

## Context

[0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/) built the first restore. It does not read the audit log, so what was withdrawn after the archive comes back. It needs the private key of a listed node, so the loss of a single node cannot be restored. Both can be closed with two things that are kept off the node: the backup recovery key and the copy of the audit log ([0082](/decisions/0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter/)). Today only two kinds of withdrawal can come back: a key revocation, and a KV delete or destroy. No code writes a hold, an erasure or a shred yet.

## Decision

- **An offline command, `store restore prepare`, runs on the operator's machine.** It reads the archive and a copy of the audit log. It dials nothing and writes one small document. The document holds tenant ids and KV store names, inside the addresses of the data key wraps. It holds no KV path, no secret's name, no value and no unwrapped key.
- **The backup recovery key is used there and nowhere else, and never on a node.** With it the command may open an archive; open the archive's data key wraps, to wrap those keys again for a named node key; and open audit records, to find withdrawals. Only the document leaves the machine. Any other private key that the archive lists serves too, so a restore with a surviving node can roll forward as well.
- **The document is bound by its digest.** `store restore plan` and `apply` take the one file that `prepare` wrote, with its SHA-384, which the operator gives. When a new node key is named, every run makes fresh random wraps, so a second run writes a different document; only without one is the document the same again. The plan digest covers it, and `restore.started` records it. The archive is not changed.
- **The board does not trust the document.** It refuses one made for another archive. The document may only add data key wraps and key revocations, and withhold KV secrets and versions. An added wrap is of a key that the archive already has, for a recipient that the target's `KeyPlan` lists. A withheld address is in the archive.
- **A secret that was deleted or destroyed after the archive is withheld as a whole.** The KV tables are sealed, and the board does not edit them.
- **A secret that was written after the archive is restored with its old value and listed,** so that the operator writes or rotates it again. Settings of a secret that changed are listed too.
- **Every audit action says what a restore does with it** ([the action table](https://github.com/truvity/sluis/blob/main/docs/architecture/audit-actions.yaml), `roll_forward`): `withdraws`, `list` or `none`. The command refuses a log with an action or a release that it does not know.
- **Provenance comes from the log.** The command checks the signature of the newest checkpoint of the copy, with a verifier key that the operator keeps, and the tree under it. The log must hold `backup.completed` with the archive's SHA-384.
- **A restore without the log is explicit.** `--without-log` is part of the plan digest and of `restore.started`. A plan with neither a prepared document nor `--without-log` is refused.
- **The public key of the new node is given with its thumbprint apart from the file,** and the `KeyPlan` lists it. A second key, made for this one restore, opens the archive on the board and is then deleted.
- **The old wraps are restored as they are.**
- **The operator revokes the signing keys of the lost node** with `sluis key revoke` after the start.

This supersedes, in [0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/): that the restore does not read the audit log; that the recovery key does not count, so that a restore needs a node's key; and that there is no roll-forward and no list of newer secrets. In [0010](/decisions/0010-backup-and-recovery/#roll-forward): that every restore needs the log; and, until the copy has witnesses, the witnessed checkpoint. The rest of both records stands. In [0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key): that a data key is opened only in the memory of `key@`. This command opens the data keys that it wraps again, and those that open audit records, in its own memory on the operator's machine. Principle 1 on the [principles](/principles/) page says the same of `key@`, and this record departs from it here only: when the node's key is lost, no `key@` can open anything, and a command that dials nothing, away from every node, is the smallest place to do it. The merge rules of the kind registry still say how a kind merges; the action table says which audit actions a restore acts on. A tightening or an erasure that gets its first writer later is still applied again, and its action says so.

The requirements are [REQ-BACKUP-009](/requirements/backup/#REQ-BACKUP-009), [REQ-BACKUP-031](/requirements/backup/#REQ-BACKUP-031), [REQ-BACKUP-034](/requirements/backup/#REQ-BACKUP-034), [REQ-BACKUP-064](/requirements/backup/#REQ-BACKUP-064) and [REQ-BACKUP-082](/requirements/backup/#REQ-BACKUP-082) to [REQ-BACKUP-085](/requirements/backup/#REQ-BACKUP-085).

## Consequences

- Built: `roll_forward` in the action table, and the new members of `restore.started` and `restore.completed`. Planned: the command, the checks of the board and the flags.
- Some things can still come back. A record after the last copy is lost with the node. A KV delete can lack its record after a crash. The plan output says so.
- A shorter but genuine copy that still holds `backup.completed` cannot be detected. The command prints the size and the time of the checkpoint.
- The recovery key can read the audit log, with what it holds about persons. The operator's machine holds data keys and opened records in memory while the command runs, outside `key@`.
- Whoever can replace the node's public key in the command gets every data key. The separate thumbprint and the `KeyPlan` are the two checks.
- Rust opens what only Go sealed before. Shared test vectors hold the two together.
- The new node has new signing keys and a new log key, so relying parties see new key ids, and its audit log starts at zero and is copied to a new place.
- Until the lost node's keys are revoked, signing is refused: the restored ring still counts the dead key as active.

## Roads not taken

- **Open the log inside `plan` on the board.** The board would need a key that opens audit records.
- **A Go command reads the log.** It needs a second reader of archives in Go, which [0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/) refused.
- **Put the recovery key on the board.** One stolen board would then hold the key to every archive.
- **The operator types the list of withdrawals.** A missed line brings a revoked key back.
- **Edit the sealed KV tables, to restore the other versions.** It needs new code that seals and replaces an item.
- **Withhold the secrets written after the archive.** Safer against a leaked old value, but the service is without its secrets.
- **Refuse a restore without the log.** A restore must be possible on the worst day.
- **Drop the wraps of the lost node.** They are ciphertext for a key that is gone; dropping them matters when a board is stolen, not lost.

## Follow-ups

- Build of the command, the board's checks and the runbook ([#835](https://github.com/truvity/sluis/issues/835)).
- Open: the recovery key is kept in a cloud key service ([0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)). The command reads a private key from a file at first, so only a test key serves; using the key in the service is not built ([#835](https://github.com/truvity/sluis/issues/835)).
- Open: restore the other versions of a secret with one deleted version, before a store holds real secrets ([#835](https://github.com/truvity/sluis/issues/835)).
- Open: witnesses of the copied log, which would show a copy that was cut short ([#835](https://github.com/truvity/sluis/issues/835)).
- Open: whether the wraps of a stolen node are dropped, before the first installation with real data ([#835](https://github.com/truvity/sluis/issues/835)).
