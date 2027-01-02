---
title: Bootstrap file
description: "The bootstrap file of store@: what an installation declares per runtime, every key, the checks on it, why a change needs a restart, and the example."
status: target
sidebar:
  order: 3
---

The bootstrap file is the one local file store@ reads at start. It says where things are: the boundary and one driver socket for each of store@'s four ports. It holds no key: no configuration is signed, so there is no publisher to pin ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). Everything else is a config document ([Config documents](/reference/signed-config/)). The reasons and the roads not taken are in [0005](/decisions/0005-the-store/#the-bootstrap-file); this page fixes the shape of the file, schema v1.

The file is sluis's, and so is the strict profile that reads it ([Format](#format)). How a source driver reads a file belongs to atoom. There is no environment-variable configuration driver: configuration comes through the source port, and the environment carries start-up settings only ([atoom 0010](https://github.com/opwerm/atoom/blob/master/docs/decisions/0010-distribution-per-driver-and-lambda.md)).

Schema v1 has only the keys that code of the core reads ([principle 8](/principles/#8-nothing-without-a-consumer)). A key joins the schema with the pull request that reads it. Adding a key or a value is compatible; removing or changing one is a new schema version beside v1 ([0013](/decisions/0013-release-train-packaging-and-distribution/#compatibility-between-releases)).

## What an installation declares

Every installation declares the same keys. What differs is the driver of each destination ([The four destinations](#the-four-destinations)) and where the file comes from:

| Installation | Runtime | The file is | `config_source` | `secret_source` | `durable`, `temp` |
|---|---|---|---|---|---|
| local | bare-metal, 1 node | `/etc/sluis/bootstrap.d/<boundary>.yaml` | `file` | `credential` | `rqlite`, one node |
| boards | bare-metal, 3 nodes | The same, placed by IaC | `file` | `credential` | `rqlite`, one cluster over the three nodes |
| lambda | serverless | A file in the function's package or layer | `file` from a layer, or `appconfig` (planned) | `ssm` (planned) | `dynamodb` |
| kubernetes | kubernetes | A mounted ConfigMap | `file` from a ConfigMap, or `appconfig` (planned) | `ssm` (planned) | `postgres` (planned) |

Every Lambda function runs behind the Web Adapter ([0011](/decisions/0011-runtimes-and-installations/#the-lambda-shape)); the file is the same one as on a host. The local and boards rows are built; `sluis config check --runtime` refuses a driver that does not fit the runtime.

## Where it lives

- **`--bootstrap FILE` points store@ at the file.** The platform provides it: a file of root's in `/etc/sluis/bootstrap.d/` on a board or in the local installation, a mounted ConfigMap in a pod, a file in the function's package or layer on Lambda. The registries render its fragments, and IaC places them ([0001](/decisions/0001-v1-and-v2-lines/)).
- **A host has the file of its boundary in `/etc/sluis/bootstrap.d/<boundary>.yaml`.** The name is the boundary's ([Names](#schema-and-validation)). The file holds one `boundary`, and a host serves one boundary: a second one needs a host and stores of its own. The systemd generator reads the directory and creates the instances for the file ([Bare-metal](/runtimes/bare-metal/#what-runs-where)). The stores tell installations apart by this name alone: two that both keep the name `dev` are not told apart, only different names are.
- **Only store@ reads it.** key@ and the card driver of key@ do not: they read the `KeyPlan`, the `Boundary` and the key revocation declaration themselves from the boundary's config directory, which they have read-only (`--config-dir`; [Config documents](/reference/signed-config/#key-and-the-card-driver), [0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)). No other actor reads the bootstrap file, and it is not a kind ([0004](/decisions/0004-the-data-model/#what-is-not-data)).
- **store@ refuses a file that another uid can write.** The owner must be root or store@'s own uid, and the mode must not allow a write by group or others.
- **It holds no credential.** The engine login and the access to the secret source are platform-provided: a systemd credential, an IAM role or a service account ([0004](/decisions/0004-the-data-model/#what-is-not-data)). A driver's own settings (the rqlite address, a DynamoDB table, an AppConfig profile, a parameter prefix, the directory of the `file` driver) belong to the driver and its unit, not to this file.
- **It holds no telemetry setting.** Telemetry is the standard `OTEL_*` environment variables ([0016](/decisions/0016-telemetry/)).

## Format

- **YAML that is plain JSON data, read by one strict profile.** Go and Rust read YAML with different parsers ([Approved libraries](/reference/approved-libraries/#yaml-reader)), and a parser as it comes does not give the same document in both. The profile removes the choice. A config document is not read by it: its payload is JSON in the Protobuf JSON mapping, which atoom's state block reads ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/), [Config documents](/reference/signed-config/#the-payload)). The profile reads this file and the YAML that sluis still reads (the grant vocabulary, a key revocation declaration), and the vectors that hold both readers to it are sluis's: [`yaml-vectors.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/kits/conformance/config/yaml-vectors.json).
- **What a writer must know:** one document; no anchors, aliases, merge keys, tags or duplicate keys; no tab. A plain scalar is `null`, `true`, `false` or a number that matches the JSON grammar, and any other plain scalar is a string, so `yes`, `010`, `0x1F` and `2026-11-01` are strings and a field that wants a number refuses them. A quoted scalar is always a string. A hash is written quoted.
- **An error names the path or the line and column, never the value.**

### Durations

- **A duration is written with a unit:** one whole number followed by one unit, `s`, `m`, `h` or `d`, such as `30s`, `15m`, `12h` or `30d`, in this file ([0004](/decisions/0004-the-data-model/#schemas-are-protobuf)). A config document writes a duration as the Protobuf JSON mapping does, in seconds (`"900s"`; [0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/)). There are no fractions and no compounds such as `1h30m`, and an ISO 8601 string is refused. The loader converts it to a Protobuf `Duration`, and the generated JSON Schema checks the pattern `^[0-9]+(s|m|h|d)$`. Write the unit that reads best: `12h`, not `43200s`.
- **Bounds are not in the format.** The range of a duration, such as the one hour of a token lifetime, is a protovalidate rule and is checked at load ([Schema and validation](#schema-and-validation)).

## Schema and validation

- **The schema is the JSON Schema generated from the Protobuf message of the file,** draft 2020-12, with the `$id` `https://sluis.id/schema/bootstrap/v1/bootstrap.schema.json`. The message is `Bootstrap` in [`proto/sluis/config/v2alpha1/bootstrap.proto`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/proto/sluis/config/v2alpha1/bootstrap.proto), its rules are protovalidate rules, and `tools/gen/configschema` makes the schema from them. The schema is committed as [`schema/bootstrap/v1/bootstrap.schema.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/schema/bootstrap/v1/bootstrap.schema.json), which CI compares with what the message makes (`just config-schema-check`). `unevaluatedProperties: false` is on every object, so an unknown key is an error that names its path.
- **The order of validation is fixed.** The reader applies the strict profile, the binary validates the document against the embedded JSON Schema, decodes it, and then checks the decoded document against the rules of the message. The binary that reads the file is store@, and `sluis config check` applies the same schema and rules offline; each applies the schema to the whole file before it decodes anything, so a file that one refuses at the schema, both refuse. The JSON Schema is a derived subset: cross-field rules, duration ranges, exact byte lengths and the strictness of a URI are enforced by protovalidate only, so a file that the schema accepts can still be refused at load ([#1177](https://github.com/truvity/sluis/issues/1177), measured 2026-11-03).
- **An error names a path and a rule, and never a value.** The path is made of the keys of this page and the positions of list items; a key that the page does not list is shown as `<key>`. When a file has several faults the error names the first by path, then by rule, the same one in every binary. The words are `required`, `unknown key`, `must be a string` (or a mapping, a list, a boolean, a number), `not in the form the schema requires`, `too short`, `too long`, `too few items`, `too many items`, `not the value the schema requires` and `retired key`.
- **The vectors** are [`kits/conformance/config/schema-vectors.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/kits/conformance/config/schema-vectors.json): one document of the example for local, changed by one fault at a time, with the verdict and the words. The Go package `kits/go/configschema` and the Rust crate `sluis-schema` run the same file ([REQ-DATA-038](/requirements/data/#REQ-DATA-038)).
- **`$schema`** may name the `$id` above, for editors. A file that names another `$id` is refused.
- **The identifier never changes, and CI judges it.** `just config-schema-compat` compares the committed schemas with the `schema/` directory of the newest stable release tag `v0.*` (before there is a stable one, the newest pre-release; before any `v0.*` tag, `v2.0.0-alpha.1`): every schema is still there, at the same path and with the same `$id`, and accepts whatever the release's accepted. A key that goes, a type or a pattern that changes, a key that becomes required and a bound that is tighter each fail the check; the way out is a new version under a new path, beside the old one ([0013](/decisions/0013-release-train-packaging-and-distribution/#compatibility-between-releases)). With no release tag yet the recipe prints `NOT RUN`.
- **The name** of a boundary is lower-case kebab-case, 1 to 32 characters, starting with a letter: a boundary name appears in unit names, sockets and addresses (`store@<boundary>`). On boards and virtual machines the packages take the name `dev` only for now ([Bare-metal](/runtimes/bare-metal/#what-runs-where)).

## Keys

| Key | Required | Read by | What it says |
|---|---|---|---|
| `$schema` | no | every binary that reads it | The schema `$id`, for editors |
| `boundary` | yes | store@ | The boundary this store@ serves. Every address it handles begins with it ([0004](/decisions/0004-the-data-model/#the-address)) |
| `start_timeout` | no | store@ | How long store@ waits at start for each driver to pass its `check` and for the config source to answer, a duration. Default `30s`. When it passes, store@ does not start ([0005](/decisions/0005-the-store/#configuration-loading)) |
| `config_source` | yes | store@ | The destination of the config class ([below](#the-four-destinations)) |
| `secret_source` | yes | store@ | The destination of the secret class |
| `durable` | yes | store@ | The destination of the durable class |
| `temp` | yes | store@ | The destination of the temp class |
| `publishers` | no | nobody: IGNORED | The publisher keys of an earlier release's signed config. Read and ignored, with a warning at start ([below](#no-publishers)) |

### The four destinations

A destination names the driver behind one of store@'s four ports and the Unix socket where store@ reaches it ([Store API](/reference/store-api/#the-four-ports-downward)). The durable and temp destinations may name one engine, and they stay two keys because the classes differ in backup and in time to live.

| Field | Required | Meaning |
|---|---|---|
| `driver` | yes | The driver of the port. The values are those of the installation ([below](#drivers)) |
| `socket` | yes | The absolute path of the driver's Unix socket, under `/run/sluis/store/<boundary>/` on a host. On Kubernetes it is the path on the `emptyDir` that store@ and its driver share |

#### Drivers

The drivers are atoom's. Each port has one driver until a second real installation needs another ([0005](/decisions/0005-the-store/#drivers)). The values the core accepts are the local installation's and the boards'; the drivers of the other tested installations are added with them ([0011](/decisions/0011-runtimes-and-installations/#installations)).

| Key | Values in v1 | Added with |
|---|---|---|
| `config_source` | `file` | `appconfig`, with the serverless installation |
| `secret_source` | `credential` | `ssm`, with the serverless and Kubernetes installations |
| `durable`, `temp` | `rqlite` | `dynamodb`, with the serverless installation; `postgres`, with the Kubernetes installation |

`sluis config check --runtime serverless` refuses a driver that does not fit the runtime, such as `rqlite`. An in-memory engine exists for tests only and is not a value of this file in a release.

- **The durable and temp drivers are `strict`.** A driver declares its durability in atoom's `Capabilities` call. At start the state block refuses a durable driver that does not declare `strict`, and store@ asks the temp driver and refuses one that declares `lossy`, because a temp kind holds rotation state, leases and replay guards ([0005](/decisions/0005-the-store/#drivers)). `sluis config check --runtime` refuses a `lossy` driver offline, from the same table of drivers as the runtime check. Every value above is `strict`.
- **A secret's name in the secret source is derived** from its kind and id, `<segment>--<id>`: the `UpstreamSecret` of the upstream `workforce` is `upstream-secret--workforce`, and the `InstallationClientSecret` of the client `dev` is `installation-client-secret--dev` ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/#what-sluis-adopts-from-atooms-choices)). The id is one kebab-case part, and the whole name at most 63 characters, so the id of a confidential client is at most 35 characters and an upstream's at most 46: store@ and `sluis config check` refuse one whose id cannot name its secret. A public or an exchange client has no secret, so its id may be up to 128 characters and may hold colons (`aws:reports:admin`). A secret is read only for a confidential client or an upstream that the config set in force declares. With the `credential` driver the name is the name of the systemd credential; no config document names a secret.

### No publishers

Earlier releases pinned the public keys of the publishers that signed config in a `publishers` block, with a `co_signs` list for a regulated party. No configuration is signed any more ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). What takes its place is the source: only owners write it, a regulated party's change needs two approvers, and each reader reads it under its own identity ([Config documents](/reference/signed-config/#the-trusted-source)).

The block stays a key of schema v1, so that a file of an earlier release is still read: a schema never accepts less under the same path ([0004](/decisions/0004-the-data-model/)). It is **ignored**. Nothing is checked against its keys, and store@ logs a warning at every start while the block is there:

```text
bootstrap: the publishers block is IGNORED: configuration is no longer signature-checked (record 0071); store@ trusts the source it reads, and no key in this block is used. Delete the block from the bootstrap file.
```

A file that still has the block does not mean signing is enforced. Delete the block from every bootstrap file when you move to this release; there is no key to rotate and none to restart for. The key leaves the schema with bootstrap v2.

## What `sluis config check` checks

Beyond the schema and protovalidate, `sluis config check` runs these on the file ([Commands](/reference/cli/#sluis-config-check-and-explain)). store@ makes the same checks at start, except the one on the drivers below, and does not start on a failure.

- no two destinations share a socket path;
- the file's mode allows no write by group or others, as in [Where it lives](#where-it-lives).

`sluis config check` also checks every `driver` against the runtime that the caller names with `--runtime`. store@ does not know the runtime and does not make this check at start. That is the safe direction: the check is stricter than store@, so it can refuse a set that store@ would load, and it cannot pass a set that store@ refuses ([REQ-DATA-090](/requirements/data/#REQ-DATA-090)).

`sluis config check` does not check the file's owner. It often runs on a CI runner or a workstation, where the file belongs to whoever checked it out, so the owner is a check of the installation, not of the file ([#1419](https://github.com/truvity/sluis/issues/1419)). store@ still refuses, at start, a file whose owner is neither root nor its own uid.

## A change needs a restart

The bootstrap file is the only setting whose change needs a restart ([0005](/decisions/0005-the-store/#configuration-loading)). It names the processes store@ talks to, and they cannot change under a running store. Every other change, a new policy or a new client, is a config document and reloads as a whole snapshot ([Config documents](/reference/signed-config/#the-snapshot)).

## The example for local

The local installation ships an example bootstrap file, [`tests/installations/local/bootstrap.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/tests/installations/local/bootstrap.yaml). It serves the boundary `dev` with one rqlite node behind both engine ports ([0011](/decisions/0011-runtimes-and-installations/#the-local-installation)) and pins no key. This copy is checked against that file (`just check-examples`).

<!-- example: tests/installations/local/bootstrap.yaml -->
```yaml
# The bootstrap file of store@ on the local installation (ADR 0011): the boundary `dev`, a
# directory of plain config documents, and one rqlite node behind both engine ports.
# No configuration is signed, so the file pins no key.
# Schema v1: https://sluis.id/reference/bootstrap-file/
$schema: https://sluis.id/schema/bootstrap/v1/bootstrap.schema.json
boundary: dev
start_timeout: 30s

config_source: { driver: file, socket: /run/sluis/store/dev/config-source.sock }
secret_source: { driver: credential, socket: /run/sluis/store/dev/secret-source.sock }
durable: { driver: rqlite, socket: /run/sluis/store/dev/durable.sock }
temp: { driver: rqlite, socket: /run/sluis/store/dev/temp.sock }
```
