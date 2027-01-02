# 0118 — A boundary has its name in the data and the local name `dev` on a board

**Status:** Accepted
**Layer:** core
**Date:** 2027-01-01

Proposal: [issue #1216](https://github.com/truvity/sluis/issues/1216).

> **Amended 2027-01-02.** Under "Who owns a store": where a store names another boundary, the operator corrects the name, or gives each boundary a store of its own. This replaces "the operator empties the store or corrects the name". No command and no message advises to empty a store.

## Context

The name of a boundary is the first part of every address ([0004](/decisions/0004-the-data-model/)). It is bound into every sealed value, every wrap of a data key, every backup and every audit record, so it can never change. It has 1 to 32 characters and should say whose installation it is.

On a board the same name also stood in the names of Unix users, units, sockets and directories ([0003](/decisions/0003-units-transports-and-fusion/)). A Linux user name has at most 31 characters, and the prefix of an actor takes up to 28 of them. The packages therefore take one name, `dev`. An installation needs a name of its own in its data, without a new user, number or path on a board that already runs.

## Decision

### Two names

- **The boundary's name is in the data.** It is in addresses, sealed values, certificates, the audit log and backups. It names no user, unit or path on a board.
- **The local name is on the host.** It is in users, groups, units, sockets and directories. Nothing that is stored, signed or sealed takes a value from it, so an archive opens on a host whatever the local name there is.
- **The packages have one local name, `dev`, with uid block 0.** Every board uses it, for production too. It says nothing about the environment, which the configuration declares.
- **The local name never changes.** The numbers of the users own the files, so both are fixed together.
- **Where no local name is given, it is the boundary's name.** Containers and functions stay as they are.

### How a host learns the boundary's name

- **The package gives the name `dev`, and a file of the operator in `/etc/sluis/local` replaces it.** A host of the boundary `dev` needs no file.
- **A guard runs before every other unit.** It compares that name with the bootstrap file and with the claim, a file of root's that holds the boundary's name. It also checks the users, groups and numbers of the installed packages.
- **The guard writes the claim once, at the first start.** Over state that exists without a claim it writes it for the name `dev` only.
- **Every program checks the claim itself,** before it opens anything. A missing claim or another name means no start. The restore command does the same.
- **`key@`, `exporter@`, `store@` and the audit writer compare the `Boundary` document too,** each with the name it was started with.

### Who owns a store

- **Each store says whose it is.** `store@` and the restore create one item, the owner item, in the durable and in the temp store before any other write. It holds the boundary's name. It is created only if absent, never changed, and never expires.
- **Its key is outside every boundary,** so it is no item of a kind: no listing shows it, no archive holds it, and it does not count when a restore asks whether its target is empty.
- **Another name there is refused.** There is no flag to go on: the operator empties the store or corrects the name.
- **A store without the item is looked at once.** If it holds a key of another boundary, it is refused. Otherwise it gets its owner item.

### A second boundary on one host

It is refused. The message says that the directories of the sockets belong to the users of one boundary, and that a second one needs a host of its own.

### What an operator sees

Units and users say `dev` on every board. So the guard's line in the journal, `sluis doctor` and `sluis node status` begin with the boundary's name, and a command that is given another boundary than the host's is refused with both names.

### What this changes

- **0003 and 0011:** where a path, a user or a unit of a board has `<boundary>`, it is the local name.
- **0005, 0008 and 0063, for now:** a boundary below L3 is to share the engine of its parent. Until that is built, a store serves one boundary. The change that builds it also says how a parent admits a child in its owner item.

## Consequences

- An installation can have any name of up to 32 characters, and an update moves no user, number or file.
- A wrong name stops at the first start, also when only one of several boards has it, because the boards share the store.
- A production board shows `dev` in its units and users for good.
- An installation that wants its own name writes one file on each host.
- An older release ignores the claim and the owner item, so the way back to it stays open for a boundary named `dev`.
- A boundary is still never renamed. To change a name, start empty.

## Roads not taken

- **A second packaged local name, `b1`, with block 1.** A host serves one boundary, so it would have no use yet. Its numbers lie in the range that systemd gives to services with dynamic users. It comes with the change that lets two boundaries share a host, if that is built.
- **Shorter user names.** They would rename the users of every board that runs, and the limit would only move.
- **One name only, without a boundary in the user names.** Two boundaries could never share a host, and every user would be renamed as well.
- **The long name in the paths, the local name in the users only.** It needs a file for each unit on every host, and these files go stale with an update.
- **Only the guard checks.** A program that is started without it would open a store under a wrong name.

## Follow-ups

- The two names, the guard, the checks and the owner item: [#1216](https://github.com/truvity/sluis/issues/1216).
- Open: two boundaries on one host, with a second local name.
