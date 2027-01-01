---
title: Audit
description: "What sluis emits to audit and where it goes: the emit port, the action table, the scope mapping, and the rules sluis keeps. The audit itself is truvity/audit."
status: partial
sidebar:
  order: 6
---

Audit is a product of its own, [truvity/audit](https://github.com/truvity/audit), and a neighbour of sluis, not a sluis family. It owns the log, the records, the pieces, the search and the verification. **This page says what sluis hands to audit and which rules sluis keeps; everything about the log is in audit's documentation** ([why it moved](/decisions/0028-audit-pieces/)).

## What audit is for sluis

Every flow in sluis is audited, refusals included, and sluis has no audit family of actors ([0002](/decisions/0002-families-of-actors/)). Audit's emitter library is a part of each sluis process, and the seal host of sluis's key service ([0006](/decisions/0006-keys-and-sealing/)) signs and seals for audit. Where audit runs beside sluis, the two share one scope: sluis is one project of it and a product that keeps its audit trail beside sluis is another ([0008](/decisions/0008-boundaries-and-tenants/)). Audit also runs without sluis ([audit 0001](https://github.com/truvity/audit/blob/master/docs/decisions/0001-purpose-scope-and-neighbours.md)).

## What every sluis actor emits

- **Every actor has an emit port** to audit's emitter, in Go and Rust ([0002](/decisions/0002-families-of-actors/#ports-of-a-work-actor)). One call builds one message, and the transport carries it to audit's writer.
- **A security record never blocks an operation that does not need it.** A fact that cannot be delivered is lost, and the loss is counted ([audit 0005](https://github.com/truvity/audit/blob/master/docs/decisions/0005-the-security-class.md)). The actions that issue something use the required call and fail when the record is not durable ([0029](/decisions/0029-the-audit-log/)).
- **A usage record exists only for an action that carries a meter.** Its emit blocks and is never dropped ([audit 0006](https://github.com/truvity/audit/blob/master/docs/decisions/0006-the-usage-class.md), [0046](/decisions/0046-limits-on-the-request-path-and-usage-in-audit/)).
- **The action table is sluis's.** [`docs/architecture/audit-actions.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/docs/architecture/audit-actions.yaml) lists each action, its OCSF class and activity, its outcomes and the members of `unmapped.sluis` it carries. Audit's generator makes the schemas and the emitters' tables from it ([audit's action table](https://github.com/truvity/audit/blob/master/docs/reference/action-table-and-catalogue.md), [0030](/decisions/0030-audit-records-and-the-usage-stream/)).
- **The scope mapping is sluis's.** A boundary is an audit scope, an actor is a component named `<actor>@<boundary>`, a tenant is audit's tenant, and the product object is `unmapped.sluis` ([audit 0003](https://github.com/truvity/audit/blob/master/docs/decisions/0003-the-neutral-model.md)). A person is a pseudonym in a record, made from the identifier sluis chooses.

## Where the records go

Audit's transport carries each message to the project's writer, which seals it into a signed, witnessed log, one audit per scope ([audit 0002](https://github.com/truvity/audit/blob/master/docs/decisions/0002-pieces-and-holders.md), [audit 0008](https://github.com/truvity/audit/blob/master/docs/decisions/0008-the-log.md)). Readers use audit's reader and its `audit verify`, which works from the bucket alone and checks the history of checkpoints too ([log layout](https://github.com/truvity/audit/blob/master/docs/reference/log-layout.md), [audit 0012](https://github.com/truvity/audit/blob/master/docs/decisions/0012-search-and-the-reader-api.md), [audit 0014](https://github.com/truvity/audit/blob/master/docs/decisions/0014-the-front-the-console-page-and-audit-verify.md)). sluis's console embeds audit's console page and owns nothing of it ([0027](/decisions/0027-the-console/#the-audit-page)).

## The rules sluis keeps at the boundary

- **A read of the audit is an audited action.** A search is the action `reader.search` in the action table. The rows for get, export and tail come with those calls.
- **The grant comes from sluis's policy.** Today the audit reader asks `policy` for a grant, and key@ opens a tenant's records only under a grant that `policy` sealed ([0007](/decisions/0007-policy-and-sealed-grants/)). Planned: audit decides with Cedar as a library and its own schema, and sluis's grants are one input ([audit 0013](https://github.com/truvity/audit/blob/master/docs/decisions/0013-access.md)).
- **sluis has no limit check.** It keeps no counter of use and checks no limit; a product checks its own quota ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)).
- **Break-glass recovery does not wait for audit.** It spools its record locally and delivers it later ([Break-glass recovery](/security/break-glass/)).
- **The requirements that stay in sluis** are at [REQ-AUDIT](/requirements/audit/).

## Tenants, encryption and erasure

Evidence is sealed under each tenant's `evidence` key ([audit 0011](https://github.com/truvity/audit/blob/master/docs/decisions/0011-evidence-encryption-and-pseudonyms.md)). The tenants' keys are the boundary's. A tenant's exit deletes its `data`, `pseudonym`, `chain` and `credential` wraps at once, and its `evidence` wrap when the evidence retention ends ([0008](/decisions/0008-boundaries-and-tenants/#tenant-lifecycle), [0006](/decisions/0006-keys-and-sealing/#erasing-a-tenant)).

### Records that name no tenant

A record that concerns no tenant belongs to the scope's own tenant, the operator's. In sluis that is the boundary's default tenant ([audit 0025](https://github.com/truvity/audit/blob/master/docs/decisions/0025-a-record-with-no-tenant.md)). sluis's writer wrote that tenant into the entry. audit's writer writes none: the entry has no `metadata.tenant_uid`, and the record is sealed under the scope's own `evidence` key at the address `[scope, "-", kind, id]`. A log that sluis began and audit's writer continues holds both forms.

- **The indexer files an entry that names no tenant under the operator's tenant,** read from `Boundary`'s `default_tenant`. An entry that names a tenant is filed under that tenant, as before. A boundary that declares no default tenant has nowhere to file such an entry, and the log halts at it.
- **Only a grant on the operator's tenant reads it,** or a grant on every tenant (`*`). A tenant's grant never reads it. This holds because the operator's tenant is never a customer's: no customer's tenant has the id of the default tenant ([0058](/decisions/0058-the-operators-tenant-is-its-own/)). Until `Tenant` items exist that is a deployment rule; the local installation's default tenant is `operator`. policy decides as for any tenant, because the row's tenant is the operator's. The reader opens the record at the scope's own address, under that grant.
- **Open: opening such a record live.** key@ opens `evidence` only under a tenant's key today. The scope's own `evidence` key comes with the step in which key@ hosts atoom's `seal` block. Until then, the indexer and the reader are tested against the fixture that audit's writer makes (`third_party/audit/go-writer`, pinned in `third_party/audit/PIN`, checked by `just check-audit-fixture`), and its stand-in for key@ answers from what that writer's seal port opened.

## The AuditLog: two kinds, one source

The writer moves to audit, and sluis switches to it later ([audit 0020](https://github.com/truvity/audit/blob/master/docs/decisions/0020-the-writer-moves-here-first-and-reads-nats-jetstream.md)). sluis is prepared for the switch ([#2000](https://github.com/truvity/sluis/issues/2000), done): the indexer and the reader already read the entries that audit's writer writes for records that name no tenant ([above](#records-that-name-no-tenant)). Until audit's reader replaces sluis's (audit's plan, step 3), a project's `AuditLog` is published in two kinds, rendered from one source. Neither is signed:

| Document | Kind | Read by |
|---|---|---|
| `audit-log.json` in audit's config directory, a plain `{kind, seq, payload}` document | `audit.config.v1alpha1.AuditLog` ([audit 0023](https://github.com/truvity/audit/blob/master/docs/decisions/0023-the-fields-of-the-configuration-kinds.md), [fields](https://github.com/truvity/audit/blob/master/docs/reference/config-kinds.md)) | audit's writer |
| `audit-log.jws` in sluis's config directory, the plain payload (the `file` driver keeps the extension, [Config documents](/reference/signed-config/#the-document)) | sluis's `AuditLog` ([kinds](/reference/kinds/#auditlog)) | sluis's writer, indexer, reader and `policy` |

- **A log's name says which writer it is.** Each writer has a log of its own. The local installation has one node and one audit log, `main`. On [boards](/runtimes/bare-metal/#the-audit-log-of-each-board) the audit log's `id` is the board's node name, and its `origin` ends in it; an installation whose logs already have a name keeps it.
- **The source is in audit's shape.** The lock mode is `bucket.lock_mode`, and the document has `scope` (the boundary's name), `bucket` and `products`. sluis's document is its projection: `project`, `lock_mode` and each log's `kind`, `id` and `origin`. The local installation's source is `tests/installations/local/audit/audit-log.yaml`, and `just auditlog-gen` renders both payloads.
- **`just check-auditlog` holds the two together** (in `just go-test`). audit's own loader, pinned in `tools/auditlog/go.mod`, reads the audit document, sluis's schema and message read sluis's, and every shared field must agree.
- **Before sluis runs audit's writer, the operator publishes the audit-shaped `AuditLog`** for each project of each boundary. The values come from that boundary's sluis `AuditLog`: the same project and logs, `bucket.lock_mode` from sluis's `lock_mode`, and the `scope`, `bucket` and `products` that sluis's kind does not have. `AuditCatalogue` keeps its fields and numbers ([audit 0023](https://github.com/truvity/audit/blob/master/docs/decisions/0023-the-fields-of-the-configuration-kinds.md#consequences)), so its document is not changed. A sluis `AuditLog` that is already deployed stays as it is, because sluis's actors still read it.
- **Neither reader verifies a signature.** No sluis configuration is signed ([ADR 0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)), and store@ ignores the `publishers` block of sluis's bootstrap file. Since audit v0.27.0, audit's writer reads plain `{kind, seq, payload}` documents. It trusts them by who may write the source, not by a signature ([audit 0041](https://github.com/truvity/audit/blob/master/docs/decisions/0041-configuration-is-trusted-by-who-may-write-it-not-by-a-signature.md)).
- **sluis's kind retires at audit's step 3,** when audit's reader replaces sluis's indexer and reader. From then on, only audit's kind is published.

An example payload of audit's kind, with example values only (JSON; the comments are not part of a payload):

```jsonc
{
  "default": {
    "project": "example-a",
    "scope": "dev",
    "bucket": { "driver": "s3", "name": "example-a-audit", "lock_mode": "compliance", "bucket_guard": "require" },
    "logs": [
      // terms-allow: origin (the origin line of a checkpoint)
      { "kind": "audit", "id": "main", "origin": "audit.example.com/dev/example-a/audit/main", "retention_days": 400 },
      // terms-allow: origin (the origin line of a checkpoint)
      { "kind": "usage", "id": "main", "origin": "audit.example.com/dev/example-a/usage/main", "retention_days": 2600 }
    ],
    "products": ["example-a"]
  }
}
```

## The audit front

An audit has a front of its own, owned by audit, on a host that is a sibling of sluis's host and never a child of it ([audit 0014](https://github.com/truvity/audit/blob/master/docs/decisions/0014-the-front-the-console-page-and-audit-verify.md)). Every passkey verifier of sluis lists it ([0017](/decisions/0017-identity-and-sign-in/)). Planned: the build is [#985](https://github.com/truvity/sluis/issues/985).

## Built and planned

| Part | State |
|---|---|
| Emitters in Go and Rust, the security class, the action table | Built here. They move to audit in steps. |
| The writer, the first indexer and reader, `sluis audit verify` | Built here, as audit pieces. The registry still lists them as actors of this repository. |
| The usage part of a message, the `Meter` kind | Planned ([#841](https://github.com/truvity/sluis/issues/841)). |
| The witness, the audit front and console page, audit's own Cedar policy | Planned, in audit. |

Audit's own pages say what is built there: its [README](https://github.com/truvity/audit/blob/master/README.md) and [reference](https://github.com/truvity/audit/blob/master/docs/reference/README.md). The command is `sluis audit verify` until it is renamed to `audit verify`.
