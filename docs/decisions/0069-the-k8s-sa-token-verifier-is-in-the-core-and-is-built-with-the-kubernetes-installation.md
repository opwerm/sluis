# 0069 — The `k8s-sa-token` verifier is in the core and is built with the Kubernetes installation, not with KV

**Status:** Accepted; partly superseded by 0109
**Date:** 2026-12-15

Proposal: [issue #2094](https://github.com/truvity/sluis/issues/2094).

> **Superseded (in part) by [0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/).** The verifier is built with the first program that needs it, on every installation, and not with the Kubernetes installation. The rest stands.

## Context

[0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange) lists `k8s-sa-token` among the proof kinds of `exchange`: a projected Kubernetes ServiceAccount token, verified offline against the cluster's key set. [0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/) gave KV a login for External Secrets that uses this verifier, and called the verifier and the declared tenant of a workload "the slice of workload exchange that KV needs".

[0049](/decisions/0049-ssm-stays-the-only-secret-store-for-now/) made "sluis KV serving External Secrets" a later option, and the slice went with it: the verifier was no longer planned work. [0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/) and the [roadmap](/roadmap/) repeated that. Other pages never followed. The [policy reference](/reference/policy/), the [Kubernetes integration](/integrations/kubernetes/) and the table of 0022 still say that KV reads with the verifier, so the slice is in the core. The texts disagree.

The reason to build the verifier does not depend on KV. A product on Kubernetes needs to know which workload calls it, and that is a projected ServiceAccount token that the platform already issues to every pod. Waiting for a decision at parity, on a later option about KV, would leave that proof unbuilt in the milestone where the Kubernetes installation is built.

## Decision

Owner decision, 2026-12-15.

- **The `k8s-sa-token` proof kind of `exchange` is a core part, on its own and not tied to KV.** It is built with the Kubernetes installation, in the core milestone for Kubernetes.
- **The KV facade for External Secrets stays the later option of [0049](/decisions/0049-ssm-stays-the-only-secret-store-for-now/):** the Vault KV v2 subset that External Secrets reads and its login, the moving of generated secrets into KV, and the External Secrets job in CI. Nothing else of 0049 changes.
- **The verifier checks a projected ServiceAccount token offline,** against the cluster's published key set and calls no cluster API, as [0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange) says. The ID it gives the workload is the one of 0022's table: `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`.

### What this supersedes

- **[0049](/decisions/0049-ssm-stays-the-only-secret-store-for-now/), in part.** In "Decision", the words "the slice of workload exchange built for that login" in the fourth bullet, which make the slice a part of the later option. In "Consequences", the words "the slice of workload exchange for it" in the first bullet. The rest of the bullet and of the record stands.
- **[0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/), in part.** In "KV is built now, without External Secrets", the words "its `k8s-sa-token` login slice" in the last bullet, which keep the verifier in the backlog. The facade and the moving of generated secrets stay there.
- **[0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/), through 0049.** The sentence in "External Secrets reads a Vault KV v2 subset" that makes the verifier and the declared tenant of a workload "the slice of workload exchange that KV needs", built with KV. The verifier is built with the Kubernetes installation. The declared tenant of a workload is a field of `ExchangeTrust` ([0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)) that the verifier needs in the same way, and it is built with it.

The status lines of 0049 and 0051 name this record, as the format allows one number. What each was superseded by before stands: 0049 by [0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/) in the parts it names, and 0051 by [0053](/decisions/0053-the-limit-counter-is-keyed-by-customer-and-product-and-sluis-never-uses-the-organisation/).

## Consequences

- Products on Kubernetes get a workload name before KV exists, and KV, when it is built, reads a workload with a verifier that is already there.
- The roadmap, the policy reference, the Kubernetes integration page, the identity concept page and the table of 0022 say one thing. The core milestone for Kubernetes grows by one verifier, with its conformance tests: the per-cluster fixtures of [REQ-WORKLOAD-002](/requirements/workload/#REQ-WORKLOAD-002).
- The verifier needs the cluster's key set in `ExchangeTrust` and the cache kind `VerifierKeyCache`, and no credential for the cluster. That is the cost it had inside KV, and it does not grow.
- The KV core stays as [0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/) built it, without the facade, and no KV step waits for the verifier.

## Roads not taken

- **Keep the verifier in the later option with KV.** Products need workload names from Kubernetes before KV exists, and the later option has no date.
- **Make it an add-on.** It is the platform's default workload proof on Kubernetes, so a core without it is missing a proof that every installation of that runtime uses.

## Follow-ups

- Issue [#1854](https://github.com/truvity/sluis/issues/1854) sits in the milestone "Core: kv". Now that this record is accepted, it moves to the Kubernetes core milestone, and the requirement row [REQ-WORKLOAD-002](/requirements/workload/#REQ-WORKLOAD-002) moves with it.
- The names of workloads that other clouds issue, and the parser, are in [0070](/decisions/0070-a-workloads-name-is-its-spiffe-id-with-azure-and-aws-role-forms-and-one-kit-to-make-and-read-them/).
