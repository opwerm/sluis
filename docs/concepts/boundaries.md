---
title: Boundaries and federation
description: "Boundaries in sluis: environment and customer kinds, the ladder from L0 to L4, tenants, the audit scope, example installations, federation and issuers."
status: target
sidebar:
  order: 4
---

A **boundary** is the unit of keys and policy in sluis: what one compromised or misconfigured part cannot cross. Every address starts with the boundary. A boundary has its own key@ and wrapping key from level L1, its own issuer, its own SPIFFE trust domain, its own policy bundle and its own audit scope. The record is [ADR 0008](/decisions/0008-boundaries-and-tenants/); the issuers are in [ADR 0017](/decisions/0017-identity-and-sign-in/#issuers).

Built today: the `Boundary` config kind, one boundary for each installation, and the checks of the store and of key@ that every level relies on. Planned: `Tenant` items and the tenant lifecycle, promotion, a parent boundary, several boundaries in one installation, and federation.

## Kinds of boundary

| Kind | Holds | Holds an authority key |
|---|---|---|
| **Environment** | The machine plane of one environment (clusters, hosts, workloads, certificates, SSH and workload identity) and the identity plane of the companies that work in it, as tenants | Yes |
| **Customer** | The keys, issuer or failure domain of a party that needs its own, such as a regulated customer | Yes, its own |

A **company is a tenant** of an environment boundary, not a boundary. Its directory, chat workspace, code host and provider accounts, its upstream, people and operator delegation are kinds of that tenant. A party that needs authority keys is a customer boundary and never a tenant. Production never shares a key or a store with development. A boundary may have a parent: below L2 the parent's store serves it under its address prefix.

## The ladder

Each boundary declares a level, and each level includes the ones below it. A tenant is L0 and is not a boundary.

| Level | Adds |
|---|---|
| **L0 tenant** | Separation by the store's rules, a grant sealed for the tenant, and the tenant's own five data keys |
| **L1 keys** | Its own key@ and wrapping key (a KMS key, or a card of its own, such as a second card per board), so its own authority keys, intermediates and issuer. It uses the parent's store@, units and engine (planned) |
| **L2 process** | Its own store@ and its own units, with their own uid or role, on the parent's engine under its own address prefix (planned) |
| **L3 engine** | Its own engine (an rqlite cluster, a DynamoDB table or a PostgreSQL database), bucket and queue |
| **L4 runtime** | Its own runtime: its own cloud account, cluster or hosts, joined to the others by declared trust |

- **The level follows the need.** A boundary pays only for the level it declares.
- **L1 boundaries on a shared engine are to be separated by their own wrapping keys,** not by the engine. L1 and L2 on the parent's engine are planned: today a store serves one boundary.
- **Two independent checks hold at every level:** the store's rule with a grant sealed for the tenant, and key@'s grant check. A level adds separation under them, never instead of them ([ADR 0007](/decisions/0007-policy-and-sealed-grants/#two-independent-checks)).

## Tenants

A **tenant** is a scope inside a boundary with its own settings, clients (resource clients only, [ADR 0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)) and five data keys: `data`, `pseudonym`, `evidence`, `chain` and `credential` ([Keys](/concepts/keys/#data-keys)). It is the second address dimension, used by durable and temp kinds only. By default a tenant has no authority key and no wrapping key (a tenant declared to keep its keys in a customer account has them there, [ADR 0006](/decisions/0006-keys-and-sealing/#where-a-tenants-keys-live)), and it may exist in several boundaries, each holding its own copy with its own data keys.

Tenants of one boundary share its actors, its authority keys and its fate: a flaw in shared code reaches every tenant of the boundary. That is the accepted L0 risk, and a tenant that cannot accept it is **promoted** to a boundary of its own. Promotion moves the tenant's kinds to the new boundary and rewraps its data keys for the new boundary's wrapping key; the tenant keeps its name, its clients' names and its settings ([ADR 0008](/decisions/0008-boundaries-and-tenants/#promotion)). Until the runbook that tests it has run, no installation relies on a promotion.

A tenant's life is create, suspend and erase. Suspending is a tightening and takes effect at once. Erasing deletes the tenant's `data`, `pseudonym`, `chain` and `credential` wraps, which is the crypto-shred, then its plain items; its `evidence` wrap goes when the evidence retention ends ([ADR 0008](/decisions/0008-boundaries-and-tenants/#tenant-lifecycle)). An entry of [`least_generations`](/reference/signed-config/#the-least-generation-of-a-key) that is left for a key of that tenant still lets [`sluis key rotate`](/reference/cli/#sluis-key-rotate) make the key again, so remove the entry.

### The audit scope

sluis maps a boundary to an audit scope, in audit's neutral terms (log, project, tenant, scope). One audit serves one scope, and evidence of one scope is never sealed, indexed or read with the keys of another. sluis is a project of each scope it runs in, and its actors are components of that project. A tenant stays a tenant: it is the party whose records and keys they are ([ADR 0008](/decisions/0008-boundaries-and-tenants/#boundaries), [audit 0003](https://github.com/truvity/audit/blob/master/docs/decisions/0003-the-neutral-model.md), [Audit](/concepts/audit/)).

## Example installations

- **A three-board installation** is one boundary. Its tenants are L0 scopes, its keys are wrapped for each board's card and for the backup recovery key, and its engine is one rqlite cluster over the boards.
- **An installation with a development, a staging and a production boundary** has three environment boundaries, each at L4, with its own cloud account or cluster, keys, store, issuer and audit scope. The companies that work there are tenants of every boundary, and their people sign in once at the front.
- **A customer installation with one boundary per regulated customer plus one shared customer boundary** has customer boundaries at L3: a regulated customer has an engine, a bucket and a queue of its own, and the shared boundary serves the other customers as tenants, each with its own data keys. A customer that outgrows the shared boundary is promoted.

A boundary stays the unit of keys, policy and audit for a customer's infrastructure. Customers get no sign-in session in sluis: a customer's token reaches it only as the subject of an exchange for a resource client ([ADR 0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)).

L3 for a regulated customer is a cost choice, not a requirement: the public texts ask for separation, key control, a segregated restore and an exit, and the price of L3 is low ([ADR 0008](/decisions/0008-boundaries-and-tenants/#example-installations) has the texts and the pricing).

## Installation-wide settings and scale

An installation is not a scope. Settings that are the same everywhere, such as the trust anchors and the front host, are one plain config document that infrastructure code writes into every boundary's config source; no boundary reads another's ([ADR 0008](/decisions/0008-boundaries-and-tenants/#installation-wide-settings)).

An installation is designed for about **5 to 10 customer boundaries** and **thousands of tenants** in them. Customer boundaries are few because each pays for keys, a yearly certification of its intermediates, an issuer host and its own units. A cohort that must be separate moves to an installation of its own. This is a design size, not a measured capacity ([ADR 0008](/decisions/0008-boundaries-and-tenants/#scale)).

## A federation of installations

One sluis, as people see it, is a **federation**: one front plus one installation for each L4 boundary, under one operator and joined by declared trust. People get one sign-in address, one console and one identity plane. Boundaries below L4 run inside the installation that hosts their parent.

```mermaid
flowchart LR
  people(["People, CLI, CI"]) --> front
  subgraph front["Front installation"]
    fe["entry, signin,<br/>console, exchange"]
  end
  subgraph dev["dev (L4)"]
    de["entry@dev<br/>and its actors"]
  end
  subgraph prd["prod (L4)"]
    pe["entry@prod<br/>and its actors"]
  end
  front -->|"declared trust,<br/>mTLS with SPIFFE IDs"| dev
  front -->|"declared trust,<br/>mTLS with SPIFFE IDs"| prd
```

- **Calls between boundaries use mutual TLS with SPIFFE IDs** ([Identity](/concepts/identity/#trust-domains)). The target decides again with its own policy and never takes the caller's decision as its own.
- **A sensitive boundary verifies the person's passkey assertion itself,** against its own challenge, so a compromised front cannot act there on a person's behalf.
- **Each installation runs its own `entry`.** The front never holds another boundary's keys.
- **What is shared:** the front, the console, the roots ([ritueel](https://ritueel.id) plans and records each use of a root key) and the operator.
- **Accepted risks:** a compromise of the roots; the operator who deploys sluis and the cluster administrators; a compromise of a boundary's `ca`, which reaches the workloads of every tenant in that boundary; a bug in a shared policy definition; data held outside sluis. See the [threat model](/security/threat-model/#accepted-risks).
- **A test installation is separate.** It serves no real user and trusts nothing of the federation.

## Issuers and tokens

Each environment boundary has its own issuer, and each tenant has an issuer host of its own, which a boundary serves. The group issuer sits at the front, for example `https://sluis.example.com`, and an environment's issuer is `https://sluis.<env>.example.com`: one web origin per host, no path. A boundary has no sign-in of its own; its `entry@<boundary>` takes the group issuer as its upstream, and the CLI signs in once at the front and then exchanges tokens at each boundary's own token endpoint ([ADR 0017](/decisions/0017-identity-and-sign-in/#issuers)).

Discovery and the key set are static documents in a bucket of the boundary, so verification survives a compute outage. A token's `aud` is exactly one registered `client_id`, never a URL, and `sub` is the person's opaque random id. The claims, their lifetimes and the binding rules are [ADR 0020](/decisions/0020-grant-vocabulary-and-token-claims/#the-claims-of-a-token) and [ADR 0038](/decisions/0038-fapi-2-profile/#binding-is-declared-per-audience); the person's subject is on [Identity](/concepts/identity/#a-persons-subject).
