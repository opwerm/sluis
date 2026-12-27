# 0088 — The backup job writes through a blob driver of its own, and only exporter@ may list the tenants of a backed-up kind

**Status:** Accepted; partly superseded by 0096
**Layer:** core
**Date:** 2026-12-25

Proposal: [issue #834](https://github.com/truvity/sluis/issues/834).

> **Superseded (in part) by [0096](/decisions/0096-key-lists-the-tenants-that-hold-data-key-wraps-so-that-a-new-recipient-reaches-every-one/)** (2026-12-26). That no actor but exporter@ has `list_tenants` on any kind: key@ has it on `DataKeyWrap`.

## Context

[0076](/decisions/0076-the-backup-archive-is-written-once-through-the-blob-port-and-a-node-signs-in-with-roles-anywhere-until-it-has-its-own-identity/) writes the archive once through the `blob` port. The actor registry gives that port to the audit pieces alone, and exporter@ is in the data family.

The job reads every backed-up kind in full. A tenant kind is listed one tenant at a time, and no actor may ask the store which tenants have items. The job also takes a lease, and a lease whose version can start again is no fencing token.

## Decision

- **A port may name the actors of another family that have it too.** `blob` names exporter@. The protocol is shared, never a driver: exporter@'s driver is `drivers/exporter/fs`, with its own user, socket and directory. It declares no pointer, so an object is written once, and the port has no delete.
- **The rule table gains the verb `list_tenants`.** exporter@ has it on each backed-up kind that has tenants. No other actor has it on any kind. The answer is tenant ids and no item.
- **`Lease` is a lease kind of the state block** (atoom record 0042), with a hold longer than the longest backup interval.
- **One lease is declared:** the id `exporter/backup`, held by exporter@. store@ refuses every other write of a lease.
- **An archive is at most 8 MiB.** The driver of exporter@, and only it, reads a message of that size and 64 KiB more; every other socket keeps the default. The job refuses a larger archive.
- **A run is asked for with `SIGUSR1`.** The job has no socket, so nothing over the network can start it.

## Consequences

- exporter@'s unit requires the driver. It is idle until a backup plan is configured.
- A second holder of a lease changes the rule of store@.
- A compromised exporter@ learns the tenant ids, which it can read as items of the `Tenant` kind already.
- The `blob` port carries an object in one message, so the job and the driver hold the whole archive in memory. At nearly 8 MiB the job's process peaked at 72 MiB of its 96 MiB, and the driver's at 47 MiB of its 64 MiB (debug builds, 2026-12-25). At 16 MiB both passed or nearly passed their limits.
- A larger installation cannot be backed up until the port streams.

## Roads not taken

- **A port of its own, `backup-blob`.** Two names for one protocol and one set of drivers.
- **The `blob` port for the data family.** store@ would have it too, and it needs no blob.
- **The job walks the `Tenant` kind instead of asking for tenants.** Items of a tenant that has no `Tenant` item would be missed, and a backup must not depend on that.
- **Every actor keeps the lease.** No other job holds one today.

## Follow-ups

- A bucket behind the `blob` port, and the restore ([#834](https://github.com/truvity/sluis/issues/834)).
- Streaming in the `blob` port, which lifts the bound of 8 MiB.
