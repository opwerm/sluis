---
title: Roadmap
description: What is being built now and what comes next in sluis v2, and what each milestone is done when.
status: page
---

This page says what is being built now, what comes next, and what each milestone is done when. The reasoning is in [ADR 0044](/decisions/0044-sluis-is-a-core-and-add-ons/) (the layers) and [ADR 0011](/decisions/0011-runtimes-and-installations/) (the installations). The work is tracked in the `Product milestone` field of the public [sluis v2 board](https://github.com/orgs/truvity/projects/9), and [Project status](/status/) shows how far each milestone has got.

v1 keeps its own roadmap on the [sluis v1 board](https://github.com/orgs/truvity/projects/10), on `master`. New feature requests target v2 ([ADR 0001](/decisions/0001-v1-and-v2-lines/)).

## Delivery order

The first goal is one real installation that runs on v2 instead of v1: a self-hosted one on three boards ([ADR 0077](/decisions/0077-the-boards-installation-is-brought-up-before-the-lambda-installation/)). Stages 1 to 5 built what that installation needs first. The [steps that come next](#what-comes-next) are in order. No stage and no step has a date, and the order is a plan, not a promise.

**Nothing of v2 is ready for real use before step 4.** Until then it runs with test data and test keys.

### Stages 1 to 5

| Stage | What it brings | State |
|---|---|---|
| **1. Platform** | sluis installed, upgraded and rolled back on a board from packages, with one command | Done |
| **2. Sign-in** | A person signs in through an upstream identity provider, with a passkey as the second way; confidential clients; the OpenID test plans | Done |
| **3. Operator access** | Device login, the CLI, token exchange, `kubectl` and AWS, signing out of the browser | Done |
| **4. Secrets and recovery** | The key-value store; backup and restore; the audit log copied off the board | Done |
| **5. Web apps and MCP** | Sign-out started by an app, back-channel logout and a page of one's own sign-ins, which work; an operator who lists and ends them; agent sessions with consent, MCP clients | Built for a client that the configuration names. Open: an MCP client that nobody registered, known by its metadata document |

### What comes next

| Step | What it brings | State |
|---|---|---|
| **1. A trial** | A release that you can [try on one computer](/runtimes/trial/) with one command | Done: released in `v0.1.0-alpha.2` |
| **2. Three boards together** | Three boards run one installation with test keys, and a test cuts the power of all of them at once | Open. The deploy and the smoke test on three boards are built; the power test is not done |
| **3. Release 0.1.0** | From this release on, every update works from the version before | Open |
| **4. Real keys on the boards** | Real keys, after the loss of a board and a restore have been practised on the boards, and with the network between the boards closed | Open. Keys on a card, restore and the withdrawal of a stolen board are built. The practice on boards is not done, and the network is not closed yet |
| **5. The move from v1** | Programs and people move from v1 to v2, one at a time, and v1 stops there. This needs the discovery document and the key set reachable from outside, sign-in with live accounts, live AWS roles and tokens for CI jobs | Open |
| **6. Secrets and certificates** | The key-value store for secrets and the certificate authority take over from the tools used today. Both come before AWS Lambda | Built in part: people can use the key-value store, and the authority makes one certificate, for the token-signing key. Reading secrets from a cluster and issuing other certificates are not built |
| **7. AWS Lambda** | The [Lambda installation](#the-core-is-done-when) | Planned |
| **8. Kubernetes** | The [Kubernetes installation](#the-core-is-done-when) | Planned |

Three things have no fixed place beside these steps.

| What | State |
|---|---|
| **Short-lived keys for Cloudflare R2** | Built, and in the next version. Not yet tried against a real bucket: only against a stand-in for Cloudflare |
| **The rest of the console** | Open. The [small console](/decisions/0111-a-small-console-shows-the-people-and-ends-access/), which shows people and ends access, is built |
| **Approvals by chat** | Open, not built |

Older records speak of stage 7 of this page. That is step 4 now: the steps take the place of the earlier stages 6 to 9.

## The layers

sluis is a **core** and **add-ons** ([ADR 0044](/decisions/0044-sluis-is-a-core-and-add-ons/)). The core is what every installation runs; no core actor calls an add-on. There is no customer identity layer: the customers of a product sign in at an identity provider outside sluis, and the product uses its tokens ([ADR 0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/)). The layers say what a part is. The milestones below say what a part is done when, and they are not layers.

The ports, drivers and blocks that the core hosts are [atoom](https://github.com/opwerm/atoom)'s, and the audit log is [audit](https://github.com/truvity/audit)'s. Their plans are theirs: [atoom's plan](https://github.com/opwerm/atoom/blob/master/docs/plan.md) holds the blocks, the driver packages and the Lambda extension zips. [audit's records](https://github.com/truvity/audit/tree/master/docs/decisions) hold the log, the index and the writer.

## What runs today

The latest release of v2 is the alpha `v0.1.0-alpha.2` of 2027-01-01. The decision records, the requirements and the design pages are ahead of the code. Each line is a proof you can run: `devbox run -- just <recipe>`, described on [The local test harness](/contributing/local-harness/#recipes) and [Bare metal](/runtimes/bare-metal/#deploy-and-prove-on-three-boards).

| Proof | State | Recipe |
|---|---|---|
| **The spine** | On the local installation, a client asks `policy` for a decision and `signer` for a token, the token verifies against the key set that `entry` serves, the run's records are in the audit log, and `audit verify` checks the log | `local-up`, then `local-smoke` |
| **The boards** | On an additional, external testing area of three boards over one three-node rqlite cluster, the same spine runs against each board in turn, and each later board finds the earlier boards' signing key | `build-arm64`, `boards-deploy`, then `boards-smoke` |
| **The person** | `signin` seals the facts of a sign-in session chain, `signin` and `exchange` alone open them ([ADR 0006](/decisions/0006-keys-and-sealing/#data-keys)), `sluis login` signs a person in through an upstream identity provider, and `sluis token` exchanges the token for an audience (RFC 8693) | `local-up`, then `local-person-smoke` |
| **Passkeys** | A person adds a passkey and signs in with it, in a real headless Chromium with a virtual authenticator | `local-up`, then `local-passkey-smoke` |
| **Packages and the release candidate** | `.deb` and `.rpm` packages build, a throwaway apt and dnf repository installs from them, and the `Candidate` workflow builds the release once, so the tag run publishes the candidate's bytes and builds nothing | `release-packages`, `release-repo-smoke` |
| **The key-value store** | A person runs each command of `sluis kv` on a secret, across a new generation of the store's key | `local-up`, then `local-kv-smoke` |
| **Backup and restore** | A run makes a backup, loses its data and restores it; in a second proof a new node takes the place of a lost one | `local-up`, then `local-restore-smoke`, `local-lost-node-smoke` |
| **The console** | In a real browser an operator ends sign-ins, blocks a person and removes a passkey | `local-up`, then `local-console-smoke` |
| **The trial** | The release file of the trial starts with Docker and `openssl`, a person signs in with a browser, and it is removed again ([Try sluis](/runtimes/trial/)) | `deploy/trial/test.sh`, in the release candidate |

The deny matrix of the local installation also runs (`local-deny`): every caller against every socket, at the socket and at the guard. CI runs it and the smokes of the local installation on every push to `main` and before a release. There is no Lambda installation and no Kubernetes installation yet.

## The milestones

A milestone says what a part of the product is done when, for every installation. The [delivery order](#delivery-order) says what is built next. The issues and the requirements are counted by milestone, so [Project status](/status/) shows milestones and not stages.

1. **Core.** Everything an installation needs.
2. **Customer identity and quota.** The exchange for resource clients, for every subject alike, and the usage record. The name is the one the board option carries; the layer of that name is withdrawn.
3. **Parity with v1,** with the console.
4. **The PKI, SSH and database add-on.**

An installation moves from v1 as [ADR 0001](/decisions/0001-v1-and-v2-lines/#cutover-from-v1) says: no relying party of an installation moves until v2 covers every parity row that the installation declares as needed ([ADR 0078](/decisions/0078-each-installation-declares-the-v1-parity-rows-it-needs-before-its-relying-parties-move/)).

The milestone slugs of `docs/requirements/index.yaml` are `core`, `customer-identity`, `quota`, `parity`, `pki-ssh-db` and `backlog`. A requirement record names its milestone, so that `just check-requirements` can compare a record with the milestone of its issues ([Requirements](/contributing/decisions/#requirements)).

### Core

The core is the first working version, completed and polished on every installation. Its parts:

- **The core features,** including the hardening below.
- **KV** ([ADR 0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)): stores, policy by path, a data key per store and a blocking audit fact ([ADR 0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)). The part that serves External Secrets is built with the first installation that moves its secrets out of SSM ([ADR 0075](/decisions/0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it/)). The `k8s-sa-token` verifier is not a part of KV and does not wait for KV: it is built with the Kubernetes installation ([ADR 0069](/decisions/0069-the-k8s-sa-token-verifier-is-in-the-core-and-is-built-with-the-kubernetes-installation/)).
- **The installations:** local, boards, Lambda and Kubernetes. Local comes first, because the others reuse its smoke tests. The boards come after local, then Lambda, then Kubernetes ([ADR 0077](/decisions/0077-the-boards-installation-is-brought-up-before-the-lambda-installation/)). The boards' deploy and smoke test are already built; their hardening is the Boards row below ([ADR 0011](/decisions/0011-runtimes-and-installations/)).
- **Release management** on every installation.

#### The core is done when

Every part below is done. The proof of each part is a command or a CI job, and the same smoke tests run on every installation.

| Part | Done when |
|---|---|
| **Core features** | Every requirement row of the core milestone is done (the counts are on [Project status](/status/)), including the parts of v1's contract that live in the core: group strings and per-audience narrowing of the groups claim, `sub` formats, per-audience lifetimes, RS256 per audience where a relying party needs it, confidential and public clients with PKCE, and RP-initiated logout. Device login (RFC 8628) is built: it is for a person on a machine without a browser, behind the normal sign-in with multi-factor authentication, and off for a client unless its configuration turns it on ([#855](https://github.com/truvity/sluis/issues/855)). |
| **Hardening** | Each of these is proved by a test or a CI job. The FAPI 2.0 profile that a client declares ([0038](/decisions/0038-fapi-2-profile/#the-profile)), with the FAPI 2.0 conformance suite in CI beside the Basic suite ([#912](https://github.com/truvity/sluis/issues/912), [#929](https://github.com/truvity/sluis/issues/929)); a relying party that cannot do PAR or DPoP does not have to use it. Refresh-token reuse detection beyond the last 16 rotations ([#1639](https://github.com/truvity/sluis/issues/1639)). RP-initiated and back-channel logout, and ending a browser sign-in stops silent re-admission ([#779](https://github.com/truvity/sluis/issues/779), [#780](https://github.com/truvity/sluis/issues/780), [#1625](https://github.com/truvity/sluis/issues/1625)). Sign-in sessions listed and revoked by the person and by an operator ([#793](https://github.com/truvity/sluis/issues/793)). Passkey tiers and step-up, enforcement off by default ([#795](https://github.com/truvity/sluis/issues/795), [#885](https://github.com/truvity/sluis/issues/885)). A compromised key revoked, then replaced ([0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/)). Rate and abuse limits in `entry` ([0036](/decisions/0036-volumetric-abuse/)). |
| **KV** | The `kv` actor serves versioned static secrets in stores that no tenant owns ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)): `sluis kv` for staff, a data key per store, and a blocking audit fact for every successful access. KV is a resource client, so a token for it comes by exchange ([0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)). It is built before parity. Not in this part, and built with the first installation that moves its secrets out of SSM ([0075](/decisions/0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it/)): the Vault KV v2 subset that External Secrets reads, the login of that facade, the moving of generated secrets into KV and the External Secrets job in CI. The `k8s-sa-token` verifier is not among them: it is a core part of its own ([0069](/decisions/0069-the-k8s-sa-token-verifier-is-in-the-core-and-is-built-with-the-kubernetes-installation/)). |
| **Local** | One command brings up a full local installation, from source and from released images, and the smoke tests pass on it. A contributor guide says how. |
| **Boards** | [#1584](https://github.com/truvity/sluis/issues/1584) is closed: mutual TLS on Raft, flood handling and a firewall that fails closed. A rebuild and a lost-board rehearsal pass. `cloudflared` is deployed by the scripts, and atoom's `yubikey-piv` driver is installed from its package. The audit blob is `fs`; a bucket driver belongs to the Cloudflare add-on. |
| **Lambda** | Every function runs behind the vendored, pinned Lambda Web Adapter: an app zip and a config layer, plus one merged drivers layer only where a driver's language differs from the function's ([0011](/decisions/0011-runtimes-and-installations/)). The drivers are atoom's, and atoom has released `store/dynamodb`, `key/awskms`, `source/ssm`, `source/appconfig`, `blob/s3`, `transport/sqs` and a Lambda extension zip for its AWS drivers. sluis uses only `blob/s3` of these today, for the backup archives; the Lambda installation is decided and not built. exporter@ is woken by DynamoDB Streams and a daily run ([0009](/decisions/0009-export/#on-lambda)). The installation sits behind the Cloudflare edge ([0011](/decisions/0011-runtimes-and-installations/#the-cloudflare-edge)), runs with test clients only, and passes the same smoke tests as local. Audit's pieces run as audit's distribution record says. |
| **Kubernetes (EKS)** | The Helm chart ([#844](https://github.com/truvity/sluis/issues/844), [#876](https://github.com/truvity/sluis/issues/876)) installs on a test cluster and passes the same smoke tests. Its store is atoom's `postgres` store driver on CloudNativePG (released by atoom, not yet used by sluis), the key driver is `aws-kms`, the blob is S3, and the audit transport is NATS JetStream. The edge is the cluster's own Cloudflare tunnel and gateway. A key driver for a cluster without AWS is later. The `k8s-sa-token` verifier of `exchange` does not wait for it: it is built with the first program that needs it, on every installation ([0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/)). |
| **Release management** | One release carries the packages, the images, the chart and the Lambda zips at one version, and a release candidate is built before each tag ([0013](/decisions/0013-release-train-packaging-and-distribution/)). Upgrade and rollback are tested on every installation. The CHANGELOG is kept. |

The core runs without an intermediate certificate: the token certificate is off, the key set carries no `x5c` chain, and a board needs no slot 9c ([0044](/decisions/0044-sluis-is-a-core-and-add-ons/), [0006](/decisions/0006-keys-and-sealing/#the-token-certificate)). Root custody reaches an installation through the hand-off to [ritueel](https://ritueel.id); the core does not wait for it.

Out of the core, and still out: a key driver for a cluster without AWS, workload identity beyond the `k8s-sa-token` verifier ([#870](https://github.com/truvity/sluis/issues/870)), federation, the other proof verifiers, the signing API ([#890](https://github.com/truvity/sluis/issues/890)), the console beyond [the small one](/decisions/0111-a-small-console-shows-the-people-and-ends-access/) (it is core and is built with Parity), `ca` beyond the token certificate, the Cloudflare and GitHub add-ons, and the mixed shape of [ADR 0011](/decisions/0011-runtimes-and-installations/) ([#1809](https://github.com/truvity/sluis/issues/1809)).

### Customer identity and quota

This milestone has two parts.

1. **The exchange for resource clients** ([0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/), [0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/), [0032](/decisions/0032-customer-identity-installations/)). sluis has two kinds of client. A token for a resource client (an AWS role, Kubernetes, a database, SSH, a vendor minter, KV) is obtained by exchange, and a token for a sign-in client (a staff web tool, the console) by sign-in only. `exchange` issues tokens only for resource clients, whatever the subject token is: sluis's own sign-in, a token of the installation's trusted context realm (RFC 8693), or a workload's token. Who gets which resource, and with what scope, is a Cedar policy decision on facts of the subject token: its issuer and realm, its subject, and the customer and the product. Only staff and operators sign in to sluis, and a customer's token reaches it only as the subject of an exchange. The token carries none of `customer`, `org` and `product`: products use the group's identity provider's tokens and never a sluis token. The `ExchangeTrust` config kind declares the realm, and the central realm is never trusted. Boundaries stay the unit of keys, policy and audit for a customer's infrastructure, and tenant clients are resource clients only. Issues: [#782](https://github.com/truvity/sluis/issues/782), [#785](https://github.com/truvity/sluis/issues/785), [#961](https://github.com/truvity/sluis/issues/961).
2. **Quota,** which has no limit check: sluis has no quota limits, and the planned limit check ([#1846](https://github.com/truvity/sluis/issues/1846)) is withdrawn ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)). A sluis operation emits its usage record to [audit](https://github.com/truvity/audit/blob/master/docs/decisions/0006-the-usage-class.md), which never drops it, and the operation fails when the record is not accepted. Balances, plans and prices live in the product, and so do its quota limits. The organisation is left out of the policy facts, and sluis looks it up nowhere ([0053](/decisions/0053-the-limit-counter-is-keyed-by-customer-and-product-and-sluis-never-uses-the-organisation/)). Issue: [#841](https://github.com/truvity/sluis/issues/841).

**Done when** a sluis sign-in token, a token of the trusted realm and a workload token are each exchanged for a sluis token for a resource client, with none of the three claims, on the local installation, and a token of another realm, or a request for a sign-in client, is refused; and an operation that produces a usage record fails when the record cannot be stored.

### Parity

v2 covers every v1 parity row that is required. The rows are the issues labelled [`parity`](https://github.com/truvity/sluis/issues?q=is%3Aissue+label%3Aparity), listed on the [v1 parity checklist](/features/); the rest of the group is Backlog. Which rows an installation needs, it declares from its inventory ([0078](/decisions/0078-each-installation-declares-the-v1-parity-rows-it-needs-before-its-relying-parties-move/)). The list for all installations is decided when parity is planned in detail, which waits until the exchange for resource clients is done. Open: that list.

The console is part of the core layer and is counted in this milestone ([0027](/decisions/0027-the-console/)).

**Done when** every required parity row is done and has its evidence, and the console is built. An installation may move from v1 earlier, once the rows it declares are done: [ADR 0001](/decisions/0001-v1-and-v2-lines/#cutover-from-v1) says how.

### The PKI, SSH and database add-on

After parity. The add-on replaces OpenBao. Its certificate authority is wanted at [step 6](#what-comes-next), before the Lambda installation. Open: where its SSH and database parts stand in that order.

- **The add-on.** Leaf profiles and the revocation list ([#913](https://github.com/truvity/sluis/issues/913)); `ssh-ca`, which turns a sluis token into a short-lived SSH user certificate and issues host certificates under the SSH CA that ritueel lists ([#925](https://github.com/truvity/sluis/issues/925), [0023](/decisions/0023-certificate-authorities/)); PostgreSQL client certificates for CloudNativePG ([#926](https://github.com/truvity/sluis/issues/926)). The token certificate and the `x5c` chain come on with it.
- **Entry conditions.** A ritueel release candidate with a software root exists, and a cloud root is adopted. Until then the add-on runs on the test harness's root.

**Done when** an operator gets an SSH certificate and a PostgreSQL client certificate from a sluis token.

The Cloudflare and GitHub add-ons have no milestone: each is built when a consumer needs it ([ADR 0044](/decisions/0044-sluis-is-a-core-and-add-ons/#the-add-ons)). The first installation needs Cloudflare. Short-lived keys for [R2](#what-comes-next) come first; the rest of that add-on is planned. Slack has no step, and nothing in that installation waits for it. The GitHub add-on has no step either: the CI jobs of that installation get their GitHub tokens [from GitHub itself](/integrations/github/#when-you-do-not-need-it). Reading people and groups from a directory, Google Workspace or Microsoft Entra, is in the design and has no step: that installation has a few people, who are [named in its configuration](/integrations/google-workspace/#when-you-do-not-need-the-directory). Signing in with a Google account does not need the directory, and sign-in with live accounts belongs to [step 5](#what-comes-next).

## Keys and signing, decided on 2026-11-30

These rows were decided by the maintainer on 2026-11-30. Each lands in the milestone of the part it changes.

| Row | What | Depends on | Records |
|---|---|---|---|
| **Intermediates in OpenBao: deferred** | Deferred by the maintainer on 2026-12-01. Intermediates stay in KMS through atoom's `key/awskms`. An OpenBao Transit key driver is not planned for now; its draft record is kept in [atoom#123](https://github.com/truvity/atoom/pull/123), closed unmerged | a host that needs OpenBao | none yet |
| **One wrapping recipient per environment** | One shared wrapping recipient per environment, passed to seal through `Options.Recipients`. On a board, wrapping stays asymmetric; on AWS a data key is under a symmetric KMS key ([ADR 0074](/decisions/0074-on-aws-a-data-key-is-a-blob-under-one-symmetric-kms-key-and-is-also-wrapped-for-the-backup-recovery-key/)) | atoom's `seal` block (built) | [0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap) |
| **The audit-log key is audit's** | After the switch to audit's writer, the key of the audit log is audit's per-project key. Each boundary is one audit project | the switch to audit's writer | [0028](/decisions/0028-audit-pieces/), [0029](/decisions/0029-the-audit-log/), [0008](/decisions/0008-boundaries-and-tenants/) |
| **The group's installations use the vendor roots** | The roots of the group's own installations are the vendor roots. This is a deployment choice, made possible because the core runs without its `ca` ([#2016](https://github.com/truvity/sluis/pull/2016)). Roots per installation stay a capability of the product | none | [0024](/decisions/0024-root-custody-and-the-signing-api/), [0044](/decisions/0044-sluis-is-a-core-and-add-ons/) |

## Cancelled

These are not planned. Their records are superseded, and their requirement rows are withdrawn.

- **A customer-facing broker:** customer pages, customer connections, the end-user lifecycle and pairwise subjects. Customers sign in through the upstream identity provider ([0032](/decisions/0032-customer-identity-installations/); the superseded records are in the [archive](/decisions/archive/0031-ciam-is-a-broker/)).
- **A sluis sign-in session for customers.** Only staff and operators sign in to sluis, and a customer's token reaches it only as the subject of an exchange ([0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)).
- **A sluis token for products.** A sluis token carrying a customer, an organisation and a product, and services calling each other with it. Products use the group's identity provider's tokens ([0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/)).
- **An allowance and balance engine inside sluis.** Plans and balances live in the product; sluis keeps no quota limit either ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)).
- **A signing purpose for configuration (`config-publisher`).** No configuration is signed, so the signing API has no such purpose to offer ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)).
- **OpenBao as a secrets or PKI engine that sluis drives.** The PKI, SSH and database add-on replaces it instead. OpenBao as a key store for intermediates is deferred (see above).

## Later

**The backlog** holds the plans that nothing above needs: the v1 parity rows that are not required, the isolation harness and generators, the extra board rows, the extras of the Cloudflare and GitHub add-ons, the reconcilers, and libraries in languages other than Go and Rust. It also holds CIBA in poll mode with a passkey on the approving device, once a real consumer exists ([#980](https://github.com/truvity/sluis/issues/980)); ACME for host certificates ([#978](https://github.com/truvity/sluis/issues/978)); a FIPS build variant when a customer needs one ([#868](https://github.com/truvity/sluis/issues/868)); and other clouds and stores.

**Staff keys** are Backlog: card binding per employee, and a company's own OpenPGP keys for its staff synced to their GitHub accounts ([0043](/decisions/0043-a-person-binds-their-own-keys-to-their-identity-in-sluis/), [0042](/decisions/0042-sluis-syncs-company-issued-openpgp-keys-to-staff-github-accounts/)). Binding is for staff and operators only: a customer has no sluis session ([0052](/decisions/0052-a-customer-has-no-sluis-session-so-0043-binds-staff-keys-only/)). No milestone waits for them. They need the hardware-attested sign-in, the directory and `adapter-github` first.

**Keys for other programs** are in test, with test keys, and have no step of their own: a program locks its own data with a key that sluis keeps and never gives out. The decision is [ADR 0093](/decisions/0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them/). The service holds nothing real before [step 4](#what-comes-next), because that needs keys on hardware, a second board, and boards that cosign each other's audit log ([ADR 0094](/decisions/0094-the-audit-logs-key-stays-in-key-and-the-other-boards-must-cosign-the-log/), a proposal) or a written exception from that.

**An SSH agent in the `sluis` command,** so that `ssh` and `git` use a short-lived certificate without a key file, is planned with the [SSH add-on](#the-pki-ssh-and-database-add-on), which issues the certificates. An agent for OpenPGP signatures is a later idea with no design.

**Signing of release artifacts** is Backlog: a release carries checksums and SBOMs, and its tag is signed by hand ([0013](/decisions/0013-release-train-packaging-and-distribution/#signing-and-checksums)). The signing API ([#890](https://github.com/truvity/sluis/issues/890)) is a separate thing and is in parity.

## Where the work is tracked

The `Product milestone` field of the [board](https://github.com/orgs/truvity/projects/9) carries the milestones, under the names in `docs/requirements/index.yaml`. The v1 features that v2 must match are the issues labelled [`parity`](https://github.com/truvity/sluis/issues?q=is%3Aissue+label%3Aparity). Spike results are in the records they settled, such as [ADR 0012](/decisions/0012-the-language-follows-the-executable/#the-spikes-are-gates), and on the issue of each spike.
