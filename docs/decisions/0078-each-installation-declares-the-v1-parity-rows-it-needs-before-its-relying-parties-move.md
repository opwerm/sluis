# 0078 — Each installation declares the v1 parity rows it needs before its relying parties move

**Status:** Accepted
**Date:** 2026-12-20

Proposal: [issue #2120](https://github.com/truvity/sluis/issues/2120).

## Context

[0001](/decisions/0001-v1-and-v2-lines/#cutover-from-v1) moves no relying party until v2 covers every required v1 parity row, and leaves the required rows to the roadmap, as one list. It also requires an inventory of the relying parties and consumers first.

An installation that uses only part of v1 would wait for parts that it never runs.

## Decision

- **Each installation declares the v1 parity rows that it needs,** from its inventory: what its relying parties and consumers use today.
- **No relying party of an installation moves until v2 covers every row that the installation declares.** A row that it does not declare does not hold it back.
- **The [v1 parity checklist](/features/) stays the one list of rows** that a declaration picks from.

This record partly supersedes [0001](/decisions/0001-v1-and-v2-lines/): the rule for which rows must be covered before a relying party moves. The rest of 0001 stands, the inventory included.

## Consequences

- A small installation can move before v2 has full parity.
- There is one list per installation, and more combinations to test.
- A consumer that the inventory missed finds its row absent after the move, and the move is undone by pointing it back.

## Roads not taken

- **One list of required rows for every installation.** One bar and one test, and the smallest installation waits for the largest.

## Follow-ups

- Open: where an installation writes its declaration ([#1017](https://github.com/truvity/sluis/issues/1017)).
