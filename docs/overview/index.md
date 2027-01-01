---
title: Overview
description: Start here. What sluis is and does, who it is for, what it leaves out, how v2 relates to v1, how it is put together, and a map of the docs.
status: partial
sidebar:
  order: 1
---

sluis is an open-source identity and access broker. People, programs and AI agents prove who they are with the account they already have, and sluis gives them short-lived access to the systems they may use. It sits between the identity providers that already know who someone is and the systems that need a credential before they let that someone in.

**Version 1 is in service. Version 2 is in test:** it runs, but not yet for work you depend on. It has test data only, and today it gives tokens to people only. These pages describe version 2, the design included; [v1 and v2](#v1-and-v2) says how the two relate.

## What it does

- It **federates sign-in** from upstream identity providers, so people use the accounts they already have.
- It **issues OIDC tokens** and **exchanges tokens** (RFC 8693): a person or a program presents a token and receives a sluis token for the system it wants to reach.
- It **keeps static secrets** that cannot be short-lived: versioned values in named stores, with a policy per path and an audit record for every read.
- It **mints short-lived downstream credentials**, such as cloud credentials, GitHub installation tokens and certificates. Nothing it hands out is meant to outlive the task.
- It **reads and keeps memberships**: groups come from the company's directory, and the teams of GitHub and the channels of Slack follow them.
- It **emits a tamper-evident audit record of every flow,** refusals included, in the format of [audit](https://github.com/truvity/audit) ([Audit](/concepts/audit/)).

### What sluis hands out and connects to

State of 1 January 2027. "In service" means that it does real work today. "In test" means that it runs, but not yet for work you depend on, and with test data only. A step is one of the [roadmap](/roadmap/#what-comes-next), and it has no date.

| | Version 1 | Version 2 |
|---|---|---|
| Short-lived tokens for people, for one system at a time | in service | in test |
| Sign-in through any OpenID Connect provider | no, Google Workspace only | in test |
| Access to Kubernetes from such a token | in service | in test, against a real API server |
| Access to AWS from such a token | in service | in test, against a stand-in for AWS |
| Credentials for programs and CI jobs, from a proof of who they are, with no stored secret | in service | the proof of a job is checked and gets nothing yet; planned, step 5 |
| Short-lived Cloudflare API tokens and R2 credentials | in service | R2 credentials built, in the next version, not yet tried against a real bucket; API tokens planned; no step of their own |
| GitHub App tokens, limited to repositories and permissions | in service | designed; no step yet |
| Sign-in of AI agents to MCP servers, with no registration by hand (client ID metadata documents) | in service | designed, not built; an agent named in the configuration signs in, in test |
| Google Workspace: sign-in and directory | in service | sign-in as with any OpenID Connect provider, in test; live accounts in step 5; directory designed, no step yet |
| Membership of GitHub teams, from groups | in service | designed; no step yet |
| Membership of Slack channels, from groups | in service | planned, before version 2 replaces version 1 |
| Microsoft Entra | no | no plan yet |
| KV: a store for secrets, with versions, rules by path and a record of every read | no | in test for people; reading by Kubernetes planned, step 6 |
| Keys for other programs: a program locks its data with a key that never leaves sluis | no | in test, with test keys; real use from step 4 |

sluis is not one program. The part that holds a key is small and parses no internet input, the part that decides is separate from the part that signs, and only the parts for storage and for keys hold a credential ([Families](/architecture/components/#the-three-families)).

## Who it is for

sluis is for engineers who run the identity layer of a small organisation, a platform team or a self-hosted lab, and want it small, auditable and cheap to run. [Why sluis](/why/) shows the problems it is made for.

The people who work with an installation are these.

- **Operators** install it on a workstation or on three single-board computers today; AWS Lambda and Kubernetes are planned. The same programs and configuration are to run on all four ([Runtimes](/runtimes/)). Boards, Lambda and Kubernetes are the **shapes** a production installation takes, and the local installation is for development ([glossary](/concepts/#shape)).
- **Platform and security engineers** write the policy that says who may get which credential, and read the audit trail that says who did.
- **Integrators** add sign-in providers, directory sources and credential minters as adapters, small programs of their own behind a fixed contract ([Integrations](/integrations/)).

## What it leaves out

- **It is not a general secrets engine.** Its KV service keeps versioned static secrets, but sluis has no transit engine, lease system or dynamic secrets. Use a secrets manager for those ([Data](/concepts/data/), [ADR 0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)). If you want only a store for secrets, you must still run sluis, and while sluis is down no secret can be read.
- **It has no users of its own and holds no roots.** To your applications sluis is the identity provider: they sign people in through it with OpenID Connect. But it keeps no list of users and version 2 stores no password. People come from the identity provider you have, and the sister product [ritueel](https://ritueel.id) plans and records each use of a root key. The reasons are in [what sluis is, and is not](/principles/#what-sluis-is-and-is-not).

## v1 and v2

v1 is the sluis in service today, a set of AWS Lambda functions on the `master` branch of [truvity/sluis](https://github.com/truvity/sluis). v2 is a new program that shares no history with v1; its latest release is the alpha [`v0.1.0-alpha.2`](https://github.com/opwerm/sluis/releases/tag/v0.1.0-alpha.2) of 2027-01-01. The releases of v2 are numbered from 0.1.0 ([ADR 0087](/decisions/0087-the-module-path-is-sluis-id-and-releases-restart-at-0-1-0/)). The first goal of v2 is one real installation that runs on it instead of v1, a self-hosted one on three boards; other installations, the rest of the [v1 features](/features/) and most of the PKI, SSH and database add-on come after it. The two lines coexist until v2 does everything the installations need from v1 and the applications that trust v1 have moved, one at a time ([ADR 0001](/decisions/0001-v1-and-v2-lines/)). The order of the work, and what each milestone is done when, are on the [roadmap](/roadmap/), and [Project status](/status/) shows how far each has got. The v1 documentation is at [/v1/](/v1/).

## The layers

This is how sluis is put together. You do not need it to follow the rest of the page.

sluis v2 is a **core** and **add-ons** ([ADR 0044](/decisions/0044-sluis-is-a-core-and-add-ons/)).

- The **core** is what every installation runs: sign-in and tokens, the exchange of a subject's token for a resource client ([ADR 0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)), grants, the hosts of atoom's blocks, KV, the console and the hardening of the issuer. It installs and runs without any add-on.
- **Add-ons** are optional, and no core actor calls one: Cloudflare and GitHub, which the first installation needs, and PKI with SSH and database access, whose certificate authority comes before AWS Lambda ([roadmap](/roadmap/#what-comes-next)).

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
  addons -.-> ritueel["ritueel: root keys"]
```

The console is part of the core. A small first console is built, with its pages: it shows the people and ends their access ([ADR 0111](/decisions/0111-a-small-console-shows-the-people-and-ends-access/)). The rest of the console is not built. The order of the work is on the [roadmap](/roadmap/).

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
| [Runtimes](/runtimes/) | Where sluis runs: one workstation and your own boards today; AWS Lambda and Kubernetes are planned. |
| [Reference](/reference/) | The specifications the core is built against. |
| [Try sluis](/runtimes/trial/) | Start it on one Linux computer with one command. |
| [Local installation](/runtimes/local/) | The same from a checkout, for developing sluis. |
| [Distribution](/distribution/packages/) | Packages, platforms and release signing. |
| [Standards](/standards/) | The specifications sluis follows and how conformance is proved. |
| [Decisions](/decisions/), [Roadmap](/roadmap/), [Project status](/status/) | The reasoning, the order of delivery and where the work stands. |
| [Contributing](/contributing/) | How to work on sluis: the workflow, the design method, the tools and the rules for pages and records. |

A badge beside each title says whether the page describes a design not built yet, something partly built or something shipped. Plain prose is the design; a **Proposed** note names the open issue that will settle it. The rules are in [Target-state pages](/contributing/pages/).
