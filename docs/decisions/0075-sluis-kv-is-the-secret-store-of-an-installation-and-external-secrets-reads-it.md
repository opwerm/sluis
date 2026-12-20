# 0075 — sluis KV is the secret store of an installation, and External Secrets reads it

**Status:** Accepted
**Date:** 2026-12-20

Proposal: [issue #2116](https://github.com/truvity/sluis/issues/2116).

## Context

[0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/) designs KV and the Vault KV v2 subset through which External Secrets reads it. [0049](/decisions/0049-ssm-stays-the-only-secret-store-for-now/) set the second part aside: SSM stays the only secret store for now, and the option is weighed when v2 reaches parity.

An installation that leaves its cloud cannot keep its secrets in a cloud parameter store: its consumers would still depend on a cloud account. The secrets of an installation and of its operator are to leave SSM.

## Decision

- **sluis KV is the secret store of an installation.** The static secrets that its consumers read, sluis's own and the operator's, live in KV and leave SSM.
- **External Secrets reads KV through the subset of 0047,** which is built with the first installation that moves its secrets, with the workload exchange for its login and the External Secrets job in CI.
- **The secrets that sluis generates for a consumer live in KV,** and `ClientSecretExport` is retired, as 0047 says.
- **The secrets that sluis needs to start stay in its secret source** and never in KV: a systemd credential on a self-hosted node, the cloud's parameter store on a cloud.

This record partly supersedes [0049](/decisions/0049-ssm-stays-the-only-secret-store-for-now/). It replaces every decision of 0049 but one: the KV product of 0047 stays as decided.

## Consequences

- A self-hosted installation serves its consumers with no cloud account.
- Every read of a secret by a consumer is an audit fact of sluis.
- Consumers depend on sluis being up for a new or changed secret. An installation moves its secrets only when it can run that way.
- The requirement rows of the facade move back from the backlog to the core milestone, and keep their ids.

## Roads not taken

- **KV only for installations without a cloud.** Two paths to test and document for one job.
- **Keep SSM until parity (0049).** A self-hosted installation keeps a cloud dependency for as long as parity takes.

## Follow-ups

- The order in which an installation moves its consumers off SSM ([#2116](https://github.com/truvity/sluis/issues/2116)).
- The pages that call SSM the only secret store ([#2116](https://github.com/truvity/sluis/issues/2116)).
