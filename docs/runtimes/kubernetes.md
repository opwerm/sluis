---
title: Kubernetes
description: "The kubernetes runtime runs sluis on PostgreSQL and AWS KMS: a pod and service account per actor, sidecar drivers, a NetworkPolicy per callee, cells, one chart."
status: target
sidebar:
  order: 4
---

**The kubernetes runtime is planned and not built:** it runs sluis as pods, one per actor and per holder, installed from one Helm chart.

The tested installation is [kubernetes](/runtimes/#kubernetes), part of the core: Amazon EKS with AWS KMS keys, a PostgreSQL store through CloudNativePG and S3 blobs ([0011](/decisions/0011-runtimes-and-installations/#kubernetes)). The chart ([#844](https://github.com/truvity/sluis/issues/844), [#876](https://github.com/truvity/sluis/issues/876)), atoom's `store/postgres` driver and the transport driver are all planned.

**sluis writes no Kubernetes object,** except an exported Secret on the [direct path](/decisions/0009-export/#destinations). cert-manager, trust-manager and External Secrets stay its clients. External Secrets reads SSM until an installation moves its secrets into sluis KV. Reading KV through the Vault KV v2 subset is planned and comes with the first installation that makes the move ([0075](/decisions/0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it/)).

## Topology

```mermaid
flowchart LR
  gw["Gateway<br/>or Ingress"] --> relay
  subgraph epod["entry pod"]
    relay["edge relay<br/>no key"] -- "Unix socket" --> entry["entry"]
  end
  entry -- "gRPC" --> work["work actor pods"]
  work -- "gRPC" --> spod
  work -- "gRPC" --> kpod
  subgraph spod["store@ pod"]
    store["store@"] --> sdrv["driver sidecars"]
  end
  subgraph kpod["key@ pod"]
    key["key@"] --> kdrv["KMS sidecar"]
  end
  sdrv --> aws["CloudNativePG, S3, SSM"]
  kdrv --> kms["AWS KMS"]
```

## What runs where

The pod is the [unit](/decisions/0003-units-transports-and-fusion/#units), named after the actor and the boundary (`ca-prod`), with its own service account and a unique user id pinned as in the local installation. The namespace runs at the `restricted` Pod Security level.

- **Drivers** are [atoom's](https://github.com/truvity/atoom/blob/master/docs/packages.md) images, run as native sidecars in their holder's pod. A driver is never a pod of its own, because its socket cannot leave the pod. Only the holder and the driver share that volume, and only the driver gets the cloud token ([0005](/decisions/0005-the-store/#drivers)).
- **Fusion** is an explicit choice, and a holder is never fused with a work actor ([Fusion](/decisions/0003-units-transports-and-fusion/#fusion)).
- **An adapter is a pod of its own,** with egress only to its vendor's hosts. For `adapter-upstream-oidc` these are the hosts of the one declared upstream; there is no egress proxy.
- **No RBAC.** The chart renders no role or binding, not even for leases, which are a temp kind in the engine. The exception is exporter@ on the direct path, which may write only the named Secrets in the named namespaces.
- **Cells** keep most calls on one node: one replica of each actor is co-scheduled ([Cells](/decisions/0003-units-transports-and-fusion/#cells)).

## The call graph

The call graph of the actor registry is enforced in the pod's code and again by the cluster ([0003](/decisions/0003-units-transports-and-fusion/#the-call-graph)): a NetworkPolicy per callee, egress denied by default, and a projected service-account token with one audience per callee. Inside a pod, a callee's socket volume is mounted only into the containers that may use it, and the callee reads the caller's uid with `SO_PEERCRED`. Mutual TLS between callers is later work.

## Keys

- **AWS KMS only,** in the [layout per boundary](/decisions/0006-keys-and-sealing/#keys-per-boundary-on-aws). Each key policy names key@'s role alone. No card runs on Kubernetes.
- **No software key in production.** Only the `kubernetes-dev` preset allows the `software` driver ([floors](/decisions/0006-keys-and-sealing/#floors-in-code)).
- A cluster without AWS is not part of the core: the store does not tie Kubernetes to AWS, the keys do.

## Identity

- **A work pod has no cloud identity.** A driver container exchanges its projected token for the holder's cloud role by `AssumeRoleWithWebIdentity` ([0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)). The role trusts the cluster's issuer, that holder's audience, and the installation's namespace and ServiceAccount.
- **EKS Pod Identity is not used for a holder's pod,** because its credentials reach every container of the pod. `sluis-node` serves as a fallback only.
- The workload tokens are signed by the cluster's key, not a sluis key, so the P-384 rule does not cover them.
- Pods must not reach the node's instance metadata service.

## Data and audit

- **Store:** one CloudNativePG cluster holds the store and the audit index as separate databases and roles. Only store@'s `postgres` driver reaches the store's database ([engines](/decisions/0005-the-store/#engines)).
- **Audit:** [audit's](https://github.com/truvity/audit/blob/master/docs/decisions/0016-distribution-and-the-lambda-shape.md) pieces, with S3 for the blob, NATS JetStream for the transport (SQS stays possible) and PostgreSQL for the index. A request never waits for the writer or the index. The NATS credentials use the Ed25519 [named exception](/decisions/0006-keys-and-sealing/#named-exceptions).

## Edge

A gateway cannot route to a Unix socket, so `entry`, which has no TCP listener and is probed with an `exec` probe, is reached in one of two modes:

- **Edge relay, the default.** A key-less container in `entry`'s pod listens on the pod address and forwards to its socket. The cluster's own gateway or Ingress routes to it.
- **`cloudflared` in `entry`'s pod, optional,** for a cluster without its own Cloudflare tunnel. The pod then accepts no inbound connection.

The installation sits behind the Cloudflare edge; the shared rules, and who applies them, are in [the edge](/decisions/0011-runtimes-and-installations/#the-cloudflare-edge). The console runs as its own Deployment on its own host behind the same gateway ([0027](/decisions/0027-the-console/#the-browser)).

:::note[Proposed]
The relay serves a health endpoint for the gateway, passes the client address in `X-Forwarded-For` and strips that header unless the request comes from a configured trusted proxy, and can terminate TLS when the hop from the gateway must be encrypted. The relay's details are built with the chart: [#876](https://github.com/truvity/sluis/issues/876).
:::

## Packaging and the baseline

- One image per process and one chart, `oci://ghcr.io/truvity/sluis/charts/sluis`, with the presets `install` and `kubernetes-dev` ([Packages](/distribution/packages/), [0013](/decisions/0013-release-train-packaging-and-distribution/#packaging-per-runtime)).
- What the images and the chart need is in [Runtime dependencies](/distribution/dependencies/).
- The values schema is [generated from Protobuf](/decisions/0004-the-data-model/#schemas-are-protobuf).
- **A cluster must meet the baseline before the chart installs:** native sidecars, the `restricted` Pod Security level, projected service-account tokens and a CNI that enforces NetworkPolicy. Cilium is optional, for egress by host name, and the chart can then render a CiliumNetworkPolicy. OpenShift and sandboxed runtimes such as gVisor and Kata are not supported.

## Testing

- A smoke test on kind installs the chart with the `kubernetes-dev` preset under the `restricted` level, with no cloud credentials. It checks `SO_PEERCRED` across containers, the socket and NetworkPolicy deny matrices, the edge, the probes, a rolling upgrade, and that the render holds no RBAC objects.
- The EKS installation runs the same [conformance plans](/standards/conformance/#how-the-tests-run-in-ci) as the others.
- Integration tests on a development EKS cluster cover the cluster's issuer at AWS, the key policies and the IAM conditions on the bucket and the queue, from a short-lived runner inside the VPC ([#891](https://github.com/truvity/sluis/issues/891)).

## Limits and residual risk

- **Identity is as strong as the cluster.** A cluster administrator, a compromised node or a permissive admission policy can mint a token for any audience of a ServiceAccount, or open a shell in a container ([accepted risks](/security/threat-model/#accepted-risks)).
- All containers of a pod share its egress allow-list, so each adapter has a pod of its own and a holder's pod holds only the holder and its drivers.
- Separation between containers depends on unique uids, on no container changing its uid, and on `shareProcessNamespace` being off; `SO_PEERCRED` behaviour is confirmed on every container runtime that is claimed.
- A pod per actor and per holder costs memory and start-up time; both are [measured](/decisions/0037-capacity-is-measured-before-it-is-promised/), and so are the chart's requests and limits.
- Do not run the installation that signs people in to a cluster on that same cluster without [break-glass recovery](/security/break-glass/), which needs no Kubernetes.
