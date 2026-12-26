# 0094 — The audit log's key stays in `key@`, and the other boards must cosign the log

**Status:** Proposed
**Layer:** core
**Date:** 2026-12-26

Proposal: [issue #955](https://github.com/truvity/sluis/issues/955).

## Context

The audit log records what sluis does, and `key@`, a part of sluis, holds the key that signs it. So the system that is watched holds the key of its own log. This matters more when sluis also keeps keys for other programs ([0093](/decisions/0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them/)), because the log is then the only trace of who used them.

Audit has already said what each arrangement proves ([audit 0009](https://github.com/truvity/audit/blob/master/docs/decisions/0009-witnesses-and-verification.md)). With the key in `key@`, the log's writer cannot sign at will. But whoever holds a whole board has both the writer and `key@`, and can sign a changed history. Another key on the same board does not help against that. Only a party that saw the original can show the change.

Audit makes a witness optional everywhere, because an installation with one node has nobody to ask.

## Decision

- **The key stays where it is:** purpose `audit-log`, one key for each board, used by that board's audit writer and by nobody else. The card's slot and its name do not change.
- **On an installation with two boards or more, the other boards are witnesses, and a checkpoint counts only when more than half of them cosigned it.** With two boards that is the one other board, with three it is both. A witness signs with a key of its own on its own board. This holds for the usage log too.
- **An installation may run without witnesses only under a written exception.** Audit does not build the exchange between witnesses yet, and an installation may need its keys before. The configuration check then warns at every run, and without the exception it refuses. The exception is a document of the installation, approved by its owner, and it says:
  - which logs and which programs it covers; each further program needs an approval of its own;
  - what protects the log meanwhile: at least a locked copy away from the boards ([0082](/decisions/0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter/)) and an alert when a copy is late or no longer continues the log;
  - what this does not protect against: false entries from a board that was taken over, a change of what was not copied yet, and an administrator who lifts the lock;
  - when it ends: once the other boards cosign, and at the latest on a date on which the owner looks at it again.
- **The log never waits for a witness.** The writer signs and stores each checkpoint at once. While too few witnesses are up, new checkpoints stay without enough cosignatures, and the next one that gets them covers them all. A verifier says up to which size the log is cosigned.
- **An installation with one board gets a warning.** Its protection is the locked copy of the log away from the board ([0082](/decisions/0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter/)).
- **The auditor gets the public keys of the logs and the witnesses once, by another way than the log.** Nothing in the copy can add a key.
- **A witness outside the installation is recommended where somebody must be convinced who does not trust the operator.** The boards of one installation have one operator, so their cosignatures do not bind that operator.
- **The witnesses are built before a program with real data uses the service of 0093,** except for a program that the written exception names.

## Consequences

- Whoever takes one board can add false entries from then on, but cannot change what the other boards have cosigned. More than half is needed for that: with one of two witnesses, the board could show each of them another history.
- Whoever takes every board, or administers them all, can still agree on a false log from that moment. The locked copy keeps what was written before.
- A bad release of sluis that reaches every board is the same case. Only a witness outside the installation covers it.
- With three boards, one that is down stops the cosigning, not the log. A board that is lost for good is taken out of the configuration.
- This depends on audit: the exchange between witnesses, the check of cosignatures and the report of the cosigned size are planned there and not built. sluis must first move to audit's writer. All of it comes before 0093, unless the installation has the written exception.

## Roads not taken

- **One cosignature is enough.** With three boards or more, a taken board can get one for each of two histories.
- **A key that audit's own program holds.** The program runs on the same board, so whoever has the board has the key, and in software it could also be copied.
- **A second card for audit alone.** It is on the same board and unlocked by the same start, so it stops only an error in `key@`.
- **Only the locked copy.** It keeps the old entries, but it does not show that two readers were given two histories.
- **Only a time stamp from an outside service.** It proves when a log existed, not that there was one log.

## Follow-ups

- The witness between boards, in audit's plan, and where a cosignature is stored ([#955](https://github.com/truvity/sluis/issues/955)).
