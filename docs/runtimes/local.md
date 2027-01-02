---
title: The local installation
description: "Run sluis on one workstation with Docker Compose: start it, sign in, verify a token and find the audit record."
status: partial
sidebar:
  order: 5
---

The [local installation](/runtimes/#local) is the core of sluis on one workstation: Docker Compose, one container per actor and per driver, an rqlite engine of one node, and software keys. It is for development, continuous integration and the integration tests. It proves behaviour, not availability, and it serves no real user ([ADR 0011](/decisions/0011-runtimes-and-installations/#the-local-installation)). sluis decides which drivers this installation runs.

It is built. The smokes of this page run in CI on every push to `main` and before a release, so a step that stops working fails the build. `local-up` starts the core, which leaves the token certificate off, so the key set carries no `x5c` chain; the opt-in preset `certificate` turns it on ([The hand-off of the intermediate](/contributing/local-harness/#the-hand-off-of-the-intermediate)).

:::tip
Do you only want to look at the console? The [start page](/) leads to a live demo that needs no installation. This page is for running sluis.
:::

:::caution
The steps follow the recipes of a checkout of `opwerm/sluis`. A step that names a recipe runs today; a step that says "planned" does not exist yet and links its issue. Outputs are examples, not captured logs.
:::

## What you get

You finish with a running installation, a sign-in through a real identity provider (Keycloak, run beside it), a token you verified yourself and the audit records of your sign-in.

Sign-in in this installation goes through the Keycloak that it starts. A direct sign-in with your own Google or Microsoft Entra client does not work here yet. Groups are not read from a directory: who may do what is written in the policy files.

## Prerequisites

- A Linux workstation with Docker, devbox and `git`. Every command runs as `devbox run -- just <recipe>` from the root of the checkout. The first run installs the toolchain and builds every executable and image, which takes a while.
- Docker Engine 28.0.0 or later, on a network that you do not trust. The installation publishes its ports on `127.0.0.1`, but with an Engine before 28.0.0 other computers of the same network can still reach them ([Docker's page on published ports](https://docs.docker.com/engine/network/port-publishing/)).
- A checkout of [`opwerm/sluis`](https://github.com/opwerm/sluis) at the tag [`v0.1.0-alpha.2`](https://github.com/opwerm/sluis/releases/tag/v0.1.0-alpha.2). A fresh clone starts on `main`, which this page describes and which can be ahead of the tag. The installation's files are `tests/installations/local/` (the bootstrap file, the config documents, the policy and the identity provider's realm) and `deploy/local/` (the Compose project, generated from the registries, and its scripts).
- A free `/24` subnet for the project's network, and the address of the identity provider that this subnet reaches. `local-up` picks a free `/24` of `10.99.0.0/16` from the project name when `SLUIS_LOCAL_SUBNET` is not set. A host firewall may drop the subnet Docker picks on the way to the identity provider, so set `SLUIS_LOCAL_SUBNET` where only some subnets are let through. The steps below set one.
- No hosts file, browser or certificate import is needed for the recipes. They are needed only to sign in with your own browser and CLI ([Trust the harness CA](#trust-the-harness-ca)).

## Start

Sign-in goes through an upstream identity provider, never through accounts in sluis. `local-idp` starts a Keycloak container with the reviewed realm of the tests (the users `alice` and `bob`, each with a password and a one-time password) and writes a file of random secrets for the run. `local-up` then builds the executables and the images, makes the state of the run below `.cache/local` and starts the project. It returns when every service that has a health check is healthy.

```sh
# Example: the subnet and its first address are yours to choose
export SLUIS_LOCAL_SUBNET=10.99.8.0/24
export SLUIS_UPSTREAM_TARGET=10.99.8.1:8180
export SLUIS_KEYCLOAK_SECRETS="$PWD/.cache/idp.env"

devbox run -- just local-idp .cache/idp.env
devbox run -- just local-up
devbox run -- just local-status
```

- **`SLUIS_UPSTREAM_TARGET`** is the `host:port` of the identity provider as the project's network reaches it: the first address of the subnet (the network's gateway) and port 8180, where `local-idp` publishes Keycloak. The repository names no real value.
- **`SLUIS_KEYCLOAK_SECRETS`** names the file `local-idp` writes. Its values are random and never printed.
- **`local-status`** lists each service with its user id, state and health. `local-logs store key` shows the logs of the services named.

The keys of a run are pairs of an ML-KEM-1024 and a P-384 key ([The first start](/contributing/local-harness/#the-first-start)). The keys are software keys. key@'s `software` driver refuses to start in a production boundary and warns in a staging one, so these keys guard development data only ([0006](/decisions/0006-keys-and-sealing/#floors-in-code)). To run the images of a release instead of building them, see [Images](/contributing/local-harness/#images). To see what store@ reads at start and to validate it, see [Read the bootstrap file](/contributing/local-harness/#read-the-bootstrap-file) and [Check the configuration](/contributing/local-harness/#check-the-configuration).

## Sign in as alice

The realm sends `amr` with `mfa` after the one-time password, so the local policy's multi-factor rule passes ([Sign-in](/contributing/local-harness/#sign-in)). The local policy binds `alice` to the grant name `dev:example-app:user` ([a worked example](/reference/policy/#a-worked-example)).

```sh
devbox run -- just local-login-headless
```

The recipe runs the real `sluis login --issuer https://sluis.dev.local.test`. A harness fills in Keycloak's form and computes the one-time code from the user's secret, where a browser and an authenticator would. The CLI reaches the forwarder through a CONNECT proxy of the test process, so no hosts file is needed.

```text
# Example output
signed in to https://sluis.dev.local.test
subject  pm4x7q2wz5c3nbr6dy7vjk5tha
```

The subject is an opaque random id of 26 base32 characters that sluis assigned at the first sign-in, the same for every client and never an e-mail address ([0017](/decisions/0017-identity-and-sign-in/#subjects)). With your own browser and CLI you run `SSL_CERT_FILE=.cache/local/ca/ca.pem sluis login --issuer https://sluis.dev.local.test` yourself; `sluis` is the binary that `local-up` built at `dist/local/bin/cli/sluis`.

### Trust the harness CA

`local-up` made a certificate authority for the run, the harness CA, and a leaf for the forwarder that ends TLS. The CA's certificate is `.cache/local/ca/ca.pem`. The recipes trust it through `SSL_CERT_FILE`, so they need nothing from you. Never import it into the system trust store; `local-down` deletes it. To reach the installation by hand, give `curl` the CA and a name mapping, with the project on its default port 8443:

```sh
# Example
curl --cacert .cache/local/ca/ca.pem --resolve sluis.dev.local.test:8443:127.0.0.1 \
  https://sluis.dev.local.test:8443/.well-known/openid-configuration
```

To sign in with your own browser and CLI, set `SLUIS_LOCAL_PORT=443` before `local-up`, add three lines to the hosts file and import `ca.pem` into a browser profile made for this project ([Host names](/contributing/local-harness/#host-names), [TLS](/contributing/local-harness/#tls)):

```text
127.0.0.1 sluis.dev.local.test
127.0.0.1 sluis-audit.dev.local.test
127.0.0.1 sluis-console.dev.local.test
```

## Get a token and verify it

```sh
devbox run -- just local-person-smoke
```

The recipe signs `alice` in, runs `sluis token --audience example-db`, which has `exchange` do the token exchange of RFC 8693, prints the claims of the ID token and of the exchanged token, and checks both against `/jwks`. `example-db`, the database of the example application, is a resource client and asks for multi-factor authentication no older than 900 seconds, so a later run asks for a new sign-in.

A sluis token is a standard JWS. Any JOSE library verifies it against the key set of the boundary's issuer, which exporter@ publishes as a static document; sluis needs no client library. Save the key set that the discovery document points to, then verify a token you made with `sluis token`:

```python
# Example
import jwt  # pip install "pyjwt[crypto]"

issuer = "https://sluis.dev.local.test"
keys = jwt.PyJWKSet.from_json(open("jwks.json").read())  # saved from the jwks_uri of the discovery document

token = open("token.jwt").read().strip()
kid = jwt.get_unverified_header(token)["kid"]
key = next(k for k in keys.keys if k.key_id == kid)
claims = jwt.decode(token, key.key, algorithms=["ES384"], issuer=issuer, audience="example-db")
print(claims["sub"], claims["groups"])
```

ES384 is the default; an audience whose client names `signing_alg: RS256` gets RS256 ID tokens from a separate key ([0006](/decisions/0006-keys-and-sealing/#named-exceptions)). `local-up` adds that key's purpose to the run's `KeyPlan`, so discovery lists RS256 beside ES384; a run of the preset `certificate` does not. The issuer is the `dev` boundary's own: a relying party that pins another boundary's issuer refuses this token ([0017](/decisions/0017-identity-and-sign-in/#issuers)).

## Find the audit record

Your sign-in and the token are audit records of the `dev` boundary, written by audit's writer to its `fs` blob and indexed for search. Each names you by a keyed pseudonym, not by subject or e-mail. They appear a few seconds after the event: the writer seals every 5 seconds and the indexer follows.

```sh
devbox run -- just local-audit-search 'action:signer.sign since:2m'
```

A word like `key:value` is a filter (`action`, `status`, `actor`, `trace`, `record`, `project`, `tenant`, `since`) and any other word is free text. The log, its reader and `audit verify` are [audit's](https://github.com/truvity/audit/blob/master/docs/reference/audit-verify.md); this page only runs them. What is built today: `sluis audit verify`, in sluis's CLI, checks a log in a local directory with one log key, offline, and both person and spine smokes run it. A search command is planned in audit; until it exists, search is the harness recipe above, which calls audit's [reader API](https://github.com/truvity/audit/blob/master/docs/reference/reader-api.md).

## Stop, or start again

```sh
devbox run -- just local-down      # removes the containers, the volumes and the state of the run
docker rm -f sluis-idp             # removes the identity provider that local-idp started
```

`local-down` deletes the harness CA, the credentials, the config and the data. The next `local-up` is a first start with a new CA, and a browser profile that trusted the old one trusts nothing that exists any more.

## Recipes

The recipes you are most likely to use. Run each as `devbox run -- just <recipe>`. The full table is on [The local test harness](/contributing/local-harness/#recipes).

| Recipe | What it does |
|---|---|
| `local-idp` | Starts the test Keycloak and writes the secrets file |
| `local-up` | Builds and starts the project |
| `local-status`, `local-logs` | The state of each service; the logs of the services named |
| `local-login-headless` | Signs one user in, headless |
| `local-person-smoke` | Signs a person in, exchanges a token, verifies it and finds the audit records |
| `local-audit-search` | Searches the audit log |
| `local-down` | Stops the project and deletes its volumes and the state of the run |

## How it is put together

[The local test harness](/contributing/local-harness/) describes the parts, for people who work on them:

- <a id="topology"></a>[Topology](/contributing/local-harness/#topology): the services, their identities and the network.
- <a id="images"></a>[Images](/contributing/local-harness/#images): running the published images of a release instead of building them.
- <a id="host-names"></a>[Host names](/contributing/local-harness/#host-names): the names, the dev domain and the virtual authenticator.
- <a id="tls"></a>[TLS](/contributing/local-harness/#tls): the harness CA, its leaf and the roads not taken.
- <a id="the-first-start"></a>[The first start](/contributing/local-harness/#the-first-start): the steps `local-up` takes.
- <a id="the-hand-off-of-the-intermediate"></a>[The hand-off of the intermediate](/contributing/local-harness/#the-hand-off-of-the-intermediate): the opt-in preset `certificate`.
- <a id="a-boards-intermediate"></a>[A board's intermediate](/contributing/local-harness/#a-boards-intermediate): the same hand-off for a board.
- <a id="sign-in"></a>[Sign-in](/contributing/local-harness/#sign-in): how the tests sign in, and the passkey browser test.

## Limits

This is a development installation and it serves no real user. The limits of the installation are on [Runtimes](/runtimes/#local): a software key can be read by anyone who can read its volume, one node proves behaviour and not availability, and the platform controls of the other installations are not exercised. The CA is the extra limit of this page: its key is a file with no passphrase, so the trust a browser gives it lasts as long as the run and no longer.

## Where to go next

The other installations, [boards](/runtimes/#boards) on [bare-metal](/runtimes/bare-metal/), [lambda](/runtimes/#lambda) on [serverless](/runtimes/serverless/) and [kubernetes](/runtimes/#kubernetes), all part of the core and being built; and [Break-glass recovery](/security/break-glass/) when sign-in fails.
