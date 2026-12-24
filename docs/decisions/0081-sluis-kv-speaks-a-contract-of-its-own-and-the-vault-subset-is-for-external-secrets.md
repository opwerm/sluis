# 0081 — `sluis kv` speaks a contract of its own, and the Vault subset is for External Secrets

**Status:** Proposed
**Date:** 2026-12-24

Proposal: [issue #798](https://github.com/truvity/sluis/issues/798).

## Context

[0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/) gives KV two kinds of users. External Secrets reads through a subset of Vault's KV v2 calls, and staff use `sluis kv`. The record describes the Vault calls in detail and does not say what `sluis kv` speaks.

KV for staff is built first. The part for External Secrets comes with the first installation that moves its secrets ([0075](/decisions/0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it/)). The Vault subset of 0047 has no undelete, no destroy of one version and no rewrap, which `sluis kv` needs (REQ-KV-032).

## Decision

- **`kv` serves a ConnectRPC contract, `KvService`,** as every other actor does ([0003](/decisions/0003-units-transports-and-fusion/)). It has one call for each command of REQ-KV-032.
- **`sluis kv` is its only client outside the node.** It uses the person's token for the audience `kv`, from the exchange. `entry` routes the contract and limits sizes and rates.
- **The rules live behind the contract:** policy, versions, `cas`, limits and the required audit fact. The Vault subset is later a second front on the same code and adds no rule of its own.
- **The Vault subset is not built in this step.** Neither are its login and the managed prefixes of 0047.

## Consequences

- The first step needs no workload login and no compatibility tests against Vault.
- KV has two fronts later. A test must show that both give the same answer to the same request.
- A tool that speaks Vault cannot use KV until the second front exists.

## Roads not taken

- **The Vault paths first, with `sluis kv` as their client.** One surface, but the subset lacks three of the commands and would pull the work for External Secrets forward.
- **Only the socket on the node.** The smallest step, but staff could not reach KV from their own machine.

## Follow-ups

- The contract, its limits and the first end-to-end test on the local installation ([#798](https://github.com/truvity/sluis/issues/798)).
