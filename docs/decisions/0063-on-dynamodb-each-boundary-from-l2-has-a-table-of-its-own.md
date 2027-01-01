# 0063 — On DynamoDB each boundary from L2 has a table of its own, and its store@ role reaches only that table

**Status:** Accepted
**Date:** 2026-12-04

Proposal: [issue #2039](https://github.com/truvity/sluis/issues/2039).

> **Amended 2027-01-01 by [0118](/decisions/0118-a-boundary-has-its-name-in-the-data-and-the-local-name-dev-on-a-board/).** A store names the one boundary that owns it and refuses every other. A boundary below L3 that shares the engine of its parent is not built; the change that builds it says how the parent admits it.

## Context

The ladder of [0008](/decisions/0008-boundaries-and-tenants/#the-ladder) gives an L2 boundary "its own store@ and its own units, with their own uid or role, on the parent's engine under its own address prefix", and an L3 boundary "its own engine (an rqlite cluster, a DynamoDB table or a PostgreSQL database), bucket and queue". [0005](/decisions/0005-the-store/#engines) has "a table per installation, reachable by store@'s role only", and says that "a boundary below L3 is served under its address prefix by its parent's store". [0011](/decisions/0011-runtimes-and-installations/) gives every `actor@boundary` on Lambda its own function and role.

On DynamoDB that leaves the L2 prefix held by store@ alone. atoom's `dynamodb` driver keeps every item of a table under one partition key, with the item's key as the sort key ([layout](https://github.com/truvity/atoom/blob/master/store/dynamodb/docs/layout.md), READ 2026-12-03, atoom v0.14.0), so IAM cannot tell one boundary's items from another's in one table. An L2 boundary's store@ role that may use the parent's table may read, change and delete every boundary's items in it. Only the scope that store@ starts its block with, and from L1 the sealing under each boundary's own wrapping key, stand in the way: sealed values stay unreadable, but plain and hashed kinds are readable and every item is writable.

A partition layout that IAM could scope with `dynamodb:LeadingKeys` was weighed in atoom and dropped by the maintainer on 2026-12-03: the driver keeps its single-partition layout, and atoom does not change. Whether one partition key carries the load is a measurement, tracked in atoom ([atoom #144](https://github.com/truvity/atoom/issues/144)), not a design question here.

IAM already separates tables: a role's policy names table ARNs. An on-demand table is billed for the requests it serves and the data it stores, not for idle capacity (AWS pricing pages, read 2026-11-03, as [0008](/decisions/0008-boundaries-and-tenants/#example-installations) records). No sluis Lambda installation is built ([0011](/decisions/0011-runtimes-and-installations/)), so no table exists that would have to be split.

This record partly supersedes 0005 and 0008. The parts it replaces, for the DynamoDB engine only:

- In 0005, "Engines": the DynamoDB row's "A table per installation, reachable by store@'s role only", and the bullet "A store serves a boundary at L3 or above. A boundary below L3 is served under its address prefix by its parent's store."
- In 0008, "The ladder": the L2 row's "on the parent's engine under its own address prefix", and the L3 row's "a DynamoDB table" as what L3 adds.

## Decision

### A table per boundary from L2

- **On DynamoDB each boundary from L2 has its own table,** in its parent's account and Region, and its store@ role is allowed that table's ARN and its stream's ARN and nothing else. The policy is generated from the boundary declarations, as every holder's IAM policy is ([0002](/decisions/0002-families-of-actors/)). A compromised store@ of one L2 boundary can neither read nor change another boundary's items at the engine.
- **An L1 boundary stays in its parent's table,** under its own address prefix, served by its parent's store@ and so by its parent's role. Its separation stays its own wrapping key ([0008](/decisions/0008-boundaries-and-tenants/#the-ladder)).
- **The restore identity of `sluis restore` is allowed the target boundary's table only** ([0010](/decisions/0010-backup-and-recovery/#restore)), so a restore into one boundary cannot overwrite another.
- **rqlite and PostgreSQL are unchanged.** On rqlite an L2 boundary keeps its prefix in the parent's cluster, held by store@ alone; the `postgres` driver's design is its own ([#1238](https://github.com/truvity/sluis/issues/1238)).

### What L3 adds on DynamoDB

- **L3 adds a bucket, a queue, a backup plan and a restore target of its own,** and the failure domain they make: on DynamoDB its own table is already L2's.

### Tenants

- **Tenants inside a boundary share its table and are not separated by IAM.** A tenant is L0: the store's rule with a grant sealed for the tenant, key@'s grant check, and the tenant's own data keys, each wrap bound to its seal scope ([0008](/decisions/0008-boundaries-and-tenants/#tenants), [0064](/decisions/0064-on-aws-a-data-key-is-wrapped-by-ecdh-to-a-kms-key-agreement-key/)). No per-tenant role, session tag or credential is added.

## Consequences

- The L2 row of the ladder is held by the engine on DynamoDB, with no change in atoom: a second store@ on DynamoDB is a second access boundary, not only a second process.
- Each table has its own stream, so the exporter@ of a boundary, woken by its table's stream ([0009](/decisions/0009-export/#on-lambda)), sees only its own boundary's changes.
- A boundary's table is its own unit of throughput. Whether one partition key carries a boundary's load is measured in atoom ([atoom #144](https://github.com/truvity/atoom/issues/144)) and on sluis's path by the capacity spike ([0037](/decisions/0037-capacity-is-measured-before-it-is-promised/#the-spike)).
- Each L2 boundary on DynamoDB adds a table to create, to name in the region guard ([0010](/decisions/0010-backup-and-recovery/#residency)) and to back up through its store@; idle, it costs nothing.
- On DynamoDB the gap between L2 and L3 narrows to a bucket, a queue, a backup and a restore target; on rqlite it stays an engine.

## Roads not taken

- **A partition layout scoped by `dynamodb:LeadingKeys`.** It needs a new layout in atoom's driver and a migration rule for tables; the maintainer declined it on 2026-12-03, since a table per boundary gives the same separation with no change.
- **A role or session tag per tenant.** STS on the hot path to repeat a check that the store's rule, the sealed grant and key@ already make.
- **Keep L2 on the parent's table, held by store@'s scope.** The ladder's L2 row would stay a claim that the engine does not check.
- **A table per tenant.** Thousands of tables for a separation that the tenant's data keys and the store's rules already give.

## Follow-ups

- The IAM policy of each store@ role and of the restore identity, one table each, generated from the boundary declarations, with the `dynamodb` driver of the Lambda installation: [#1792](https://github.com/truvity/sluis/issues/1792).
