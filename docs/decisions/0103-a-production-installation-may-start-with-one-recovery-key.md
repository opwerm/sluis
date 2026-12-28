# 0103 — A production installation may start with one recovery key, and says so

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-28

Proposal: [issue #1208](https://github.com/truvity/sluis/issues/1208).

## Context

[0010](/decisions/0010-backup-and-recovery/) closes every archive for two keys that are held apart, the key of the restore role and the backup recovery key. The configuration check refuses a production plan without both. The reason is that one key is a single point of loss.

On AWS the restore role has a KMS key. On boards nothing plays that part yet. The card of a board could be named, but no command opens an archive with it, so it would pass the check and help nobody. A second recovery key on a card, made in a ceremony, comes later than the first real secrets.

An operator could satisfy the check today by naming a second key that nobody keeps. That is worse than one key, because the plan then says something that is not true.

## Decision

- **A `BackupPlan` in production may name the recovery key alone when it says so.** A new field, `one_recovery_key_until`, holds a date. Without the field the check of 0010 stands.
- **The date is at most one year away when the plan is checked before it is published.** `sluis config check` refuses a later date, and a date that has passed.
- **A date never stops an installation that runs or starts.** The store does not judge it when it loads the plan: a board without a battery starts with a wrong clock, and a backup that has only one key is still a backup. The store warns in its log when it loads a plan whose date has passed. The operator sets a reminder some weeks before the date; a metric with the date follows when the store exports metrics.
- **The field is refused when the plan has a second key,** so that it is taken out when the reason is gone.
- **The operations page names what this means:** when the one key or its passphrase is lost, every archive is lost with it, and only the running boards still hold the data. The operator then makes a new recovery key at once and a new archive.

## Consequences

- Real secrets can start with one well kept recovery key, and the plan shows it to every reader.
- For that time, the loss of the recovery key and of all boards together loses the data.

## Roads not taken

- **Name the card of a board as the second key.** No command opens an archive with it. It becomes a real second key when a board can open its own archive, which is worth a decision of its own.
- **Two software keys from the first day.** Kept by the same person in the same places, they are lost together.
- **Take the check away.** An installation with one key would then look like one with two.

## Follow-ups

- The metric with the date, when the store exports metrics ([REQ-BACKUP-104](/requirements/backup/#REQ-BACKUP-104)).
- Decide later whether a board opens its own archives, so that a normal restore does not need the recovery key.
