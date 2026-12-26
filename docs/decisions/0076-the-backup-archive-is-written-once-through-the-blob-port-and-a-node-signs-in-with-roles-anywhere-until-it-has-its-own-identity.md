# 0076 — The backup archive is written once through the blob port, and a node signs in with IAM Roles Anywhere until it has its own identity

**Status:** Accepted; partly superseded by 0090
**Date:** 2026-12-20

Proposal: [issue #2118](https://github.com/truvity/sluis/issues/2118).

> **Superseded (in part) by [0090](/decisions/0090-a-node-adds-its-backups-to-two-locked-buckets-through-a-driver-that-alone-holds-the-cloud-identity/)** (2026-12-26). The S3 driver of `exporter@`, not `exporter@`, has the certificate and signs in.

## Context

[0010](/decisions/0010-backup-and-recovery/) has `exporter@` write the backup archive to a bucket destination with a write-only credential. A destination publishes public material ([0009](/decisions/0009-export/)), its bucket driver belongs to the Cloudflare add-on, and atoom's `destination` port takes documents of at most 2 MiB that may be replaced. An archive fits none of that.

atoom's `blob` port writes an object once and has no delete, and its S3 driver is released.

On a self-hosted node the designed credential is a workload token from the node agent ([0022](/decisions/0022-workload-identity-and-host-enrolment/)), which is planned, and a cloud accepts it only when the discovery document and the key set are public.

## Decision

- **The archive is written through atoom's `blob` port, by its S3 driver, as a new object.** `exporter@` never replaces one.
- **The credential may only add objects** (REQ-BACKUP-052), with the right to make a data key when the bucket encrypts under a KMS key.
- **Until the node agent exists, `exporter@` alone signs in with IAM Roles Anywhere** through the signing helper's `credential_process` mode, which opens no local port. No other unit has that certificate.
- **The interim ends with the node agent.** `exporter@` then signs in with its workload token, as every other unit does.

This record partly supersedes [0010](/decisions/0010-backup-and-recovery/): the archive goes through the `blob` port and not to a bucket destination. The rest of 0010 stands.

## Consequences

- A self-hosted installation can back up before sluis issues workload identities.
- The installation keeps a host certificate and its authority for one unit until the interim ends.
- The interim works with AWS only. The identity design still serves three clouds.

## Roads not taken

- **Workload identity first.** There is no backup until the node agent and the public documents exist.
- **A write-only access key sealed in sluis.** The simplest, and a long-lived secret.
- **The `destination` port.** It is made for small public documents that may be replaced and deleted.

## Follow-ups

- Open: the largest archive; the S3 driver takes 64 MiB in one object unless the host raises it ([#2118](https://github.com/truvity/sluis/issues/2118)).
- The identity page, which says that sluis does not use IAM Roles Anywhere's helper server, and now uses its process mode for one unit ([#2118](https://github.com/truvity/sluis/issues/2118)).
