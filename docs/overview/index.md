---
title: Overview
description: Start here. What sluis is and does, who it is for, what it leaves out, how v2 relates to v1, how it is put together, and a map of the docs.
status: partial
sidebar:
  order: 1
---

sluis is an open-source identity and access broker for people, robots and external systems. It sits between the identity providers that already know who someone is and the systems that need a credential before they let that someone in.

## What it does

Each line says where it stands. "Built" means the v2 code does it today, some of it since the release `v2.0.0-alpha.1`; "planned" names the part of the [roadmap](/roadmap/#delivery-order) that builds it.

- It **federates sign-in** from upstream identity providers, so people use the accounts they already have. Built for a generic OpenID Connect provider.
- It **issues OIDC tokens** and **exchanges tokens** (RFC 8693): a person or a client presents a token and receives a sluis token for the system it wants to reach. Built. A CI job or another program presenting a token from the system it runs on is planned, in the stage "Console and controllers".
- It **keeps static secrets** that cannot be short-lived: versioned values in named stores, with a policy per path and an audit record for every read. Built, with `sluis kv` for people; other programs reading it, such as External Secrets, is planned in the same stage.
- It **mints short-lived downstream credentials**, such as cloud credentials, GitHub installation tokens and certificates. Nothing it hands out is meant to outlive the task. Planned: Cloudflare and GitHub in the stage "Console and controllers", certificates with the PKI, SSH and database add-on at the end.
- It **reconciles directory facts** from workspace directories and GitHub teams, so that policy can say "members of this team" without sluis owning the team. Planned, in the stage "Console and controllers".
- It **emits a tamper-evident audit record of every flow,** refusals included, to [audit](https://github.com/truvity/audit), which keeps the log ([Audit](/concepts/audit/)). Built: the emitters and the log still run from this repository and move to audit in steps.

sluis is not one program. The part that holds a key is small and parses no internet input, the part that decides is separate from the part that signs, and only the parts for storage and for keys hold a credential ([Families](/architecture/components/#the-three-families)).

## Who it is for

sluis is for engineers who run the identity layer of a small organisation, a platform team or a self-hosted lab, and want it small, auditable and cheap to run. [Why sluis](/why/) shows the problems it is made for.

The people who work with an installation are these.

- **Operators** install it on a workstation or on three single-board computers today; AWS Lambda and Kubernetes are planned. The same programs and configuration are to run on all four ([Runtimes](/runtimes/)). Boards, Lambda and Kubernetes are the **shapes** a production installation takes, and the local installation is for development ([glossary](/concepts/#shape)).
- **Platform and security engineers** write the policy that says who may get which credential, and read the audit trail that says who did.
- **Integrators** add sign-in providers, directory sources and credential minters as adapters, small programs of their own behind a fixed contract ([Integrations](/integrations/)).

## What it leaves out

- **It is not a general secrets engine.** Its KV service keeps versioned static secrets, but sluis has no transit engine, lease system or dynamic secrets. Use a secrets manager for those ([Data](/concepts/data/), [ADR 0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)).
- **It has no users of its own and holds no roots.** People come from the identity provider you have, and root keys belong to the sister product [ritueel](https://ritueel.id). The reasons are in [what sluis is, and is not](/principles/#what-sluis-is-and-is-not).

## v1 and v2

v1 is the sluis in production use today, a set of AWS Lambda functions on the `master` branch of [truvity/sluis](https://github.com/truvity/sluis). v2 is a rewrite that shares no history with v1; its first alpha, [`v2.0.0-alpha.1`](https://github.com/truvity/sluis/releases/tag/v2.0.0-alpha.1), was published on 2026-11-08. The first goal of v2 is one real installation that runs on it instead of v1, a self-hosted one on three boards; other installations, the rest of the [v1 features](/features/) and the PKI, SSH and database add-on come after it. The two lines coexist until v2 does everything the installations need from v1 and the applications that trust v1 have moved, one at a time ([ADR 0001](/decisions/0001-v1-and-v2-lines/)). The stages, and what each milestone is done when, are on the [roadmap](/roadmap/), and [Project status](/status/) shows how far each has got. The v1 documentation is at [/v1/](/v1/).

## The layers

This is how sluis is put together. You do not need it to follow the rest of the page.

sluis v2 is a **core** and **add-ons** ([ADR 0044](/decisions/0044-sluis-is-a-core-and-add-ons/)).

- The **core** is what every installation runs: sign-in and tokens, the exchange of a subject's token for a resource client ([ADR 0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)), grants, the hosts of atoom's blocks, KV, the console and the hardening of the issuer. It installs and runs without any add-on.
- **Add-ons** are optional, and no core actor calls one: Cloudflare and GitHub, which the first installation needs, and PKI with SSH and database access, which comes last.

```mermaid
flowchart TB
  subgraph addons["Add-ons: optional"]
    direction LR
    cfa["Cloudflare"] ~~~ gha["GitHub"] ~~~ pki["PKI, SSH, database"]
  end
  subgraph core["Core: what every installation runs"]
    direction LR
    work["entry, signin, exchange,<br/>policy, signer, console, kv"] --> hosts["store@, key@, exporter@"]
  end
  addons --> core
  hosts --> atoom["atoom: ports, drivers, blocks"]
  work -.-> audit["audit"]
  addons -.-> ritueel["ritueel: roots"]
```

The console is part of the core and is not built yet. The order in which the layers are built is on the [roadmap](/roadmap/).

An installation serves one environment, its [boundary](/concepts/boundaries/). Its staff and operators sign in at an upstream identity provider, with a passkey that sluis checks as the faster way; the customers of a product sign in at an identity provider outside sluis, whose tokens the product uses. sluis takes such a token only as the subject of an exchange for a resource client (an AWS role, Kubernetes, a database, SSH, a minter or KV), gives customers no sign-in session, and issues no token with a customer, an organisation or a product ([ADR 0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/), [ADR 0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)).

## What it is built on

sluis v2 uses three other products, each with a repository and records of its own. A fact lives in one of them, and the others link to it.

| Product | What it owns |
|---|---|
| [sluis](https://github.com/opwerm/sluis) | Identity: actors, boundaries and tenants, issuers, tokens, sign-in, clients, grants, integrations, KV and the add-ons. |
| [atoom](https://github.com/opwerm/atoom) | Ports, drivers and blocks, and the tests that every driver passes. sluis's data, keys and export actors host its blocks. |
| [audit](https://github.com/truvity/audit) | The audit log: records, the usage stream, the writer, the witness, the index and the reader. |
| [session](https://github.com/truvity/session) | Browser sessions for websites behind a proxy. |

## Map of the documentation

| Section | What you find there |
|---|---|
| [Design principles](/principles/) | The yardstick the decision records follow. |
| [Concepts](/concepts/) | The model and its vocabulary: [families of actors](/architecture/components/#the-three-families), [data](/concepts/data/), [keys](/concepts/keys/), [boundaries](/concepts/boundaries/), [identity](/concepts/identity/) and [audit](/concepts/audit/). |
| [Integrations](/integrations/) | Every system sluis connects to, and how to set it up. |
| [Architecture](/architecture/) | The three zoom levels, the components and the deployment, and the registries behind them ([Kinds](/reference/kinds/), [Rules](/reference/rules/), [Actors](/reference/actors/)). |
| [Security](/security/threat-model/) | The threat model and break-glass recovery. |
| [Runtimes](/runtimes/) | Bare-metal, serverless and Kubernetes, and the four tested installations. |
| [Reference](/reference/) | The specifications the core is built against. |
| [Local installation](/runtimes/local/) | A step-by-step install on a single node. |
| [Distribution](/distribution/packages/) | Packages, platforms and release signing. |
| [Standards](/standards/) | The specifications sluis follows and how conformance is proved. |
| [Decisions](/decisions/), [Roadmap](/roadmap/), [Project status](/status/) | The reasoning, the order of delivery and where the work stands. |
| [Contributing](/contributing/) | How to work on sluis: the workflow, the design method, the tools and the rules for pages and records. |

A badge beside each title says whether the page describes a design not built yet, something partly built or something shipped. Plain prose is the design; a **Proposed** note names the open issue that will settle it. The rules are in [Target-state pages](/contributing/pages/).
