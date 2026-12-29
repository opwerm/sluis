# 0109 — A Kubernetes token proves a workload before the Kubernetes installation is built, and may be shown more than once

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-29

Proposal: [issue #784](https://github.com/truvity/sluis/issues/784).

## Context

A program that runs on Kubernetes has a projected ServiceAccount token: a JWT that the cluster signs, for one audience, with the namespace, the ServiceAccount and the pod in it. [0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange) lists it as the proof kind `k8s-sa-token`. [0069](/decisions/0069-the-k8s-sa-token-verifier-is-in-the-core-and-is-built-with-the-kubernetes-installation/) puts its verifier in the core and builds it together with the installation of sluis **on** Kubernetes.

Those two things are not the same. sluis on boards can serve programs that run in a cluster beside it, and the first programs that are to get storage keys from sluis are of that kind. They need the verifier long before a Helm chart exists.

`exchange` can already verify a token of an issuer that `ExchangeTrust` names. It then refuses every workload, because `policy` has no facts for one. Three things in what is written do not fit a Kubernetes token:

- **The proof is accepted once.** 0022 checks every proof that carries a `jti` against `ReplayGuard`. A Kubernetes token carries a `jti`, and the kubelet keeps the same token in the file until 80 % of its life has passed ([Kubernetes](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/), read 2026-12-29). With a token of one hour, a program that asks twice in 48 minutes would be refused the second time: after a restart of its container, or for a second target.
- **The name of the cluster is nowhere.** The SPIFFE ID has a `<cluster>` part. The token names only its issuer, and `TrustedIssuer` has no field for the name.
- **The keys come from the network.** `jwks_uri` is fetched. Whoever can write the place where a cluster publishes its keys can then make a token for any program of that cluster.

## Decision

- **The `k8s-sa-token` verifier is built with the first program that needs it,** on every installation, and not with the Kubernetes installation. It stays a core part.
- **A Kubernetes token may be shown more than once while it is valid.** `ReplayGuard` is not asked for this proof kind. For every other proof kind that carries a `jti` the rule of 0022 stays.
- **In exchange, the token must be short and for sluis alone:**
  - the audience is one that the trust entry names, and it must be the only one in the token;
  - its whole life, from `iat` to `exp`, is one hour at most, and a token without either is refused;
  - it is bound to a pod: a token without the pod's name and UID is refused, so an old token from a Secret or one made by hand with `kubectl create token` for no pod does not pass.
- **A trust entry of this kind names the cluster,** in a new field `cluster`. Two entries may not have the same cluster or the same issuer. The tenant of its workloads is the boundary's default tenant until tenants are items of their own and an entry can name one, as 0022 says.
- **The keys of a cluster can stand in the configuration.** An entry has either `jwks_uri` or the new field `keys`, never both. `keys` holds public keys member by member, as the keys of a client do. It is recommended for a cluster of one's own: its keys change rarely, sluis then needs no network to check a token, and only who may write the configuration can add a key ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). A new key of the cluster is added there **before** the cluster signs with it.
- **A boundary names its trust domain,** in a new field `trust_domain` of `Boundary`. 0022 says that each boundary has one, and nothing said its name. A boundary with a trust entry of this kind must have it.
- **`policy` gets the facts** `cluster`, `namespace` and `serviceaccount` on the entity `Workload`. A workload's exchange is an action of its own, so no rule that was written for people lets a workload in. Without a rule everything is refused. The pod is not a fact for policy, because its name changes with every start.
- **The workload's name is its SPIFFE ID,** as 0022 and 0070 say. It is the `sub` of a token that sluis issues to it.
- **The audit record of each exchange holds** the SPIFFE ID, the pod's name and UID, and the `jti` as a hash, for success and for a refusal of a token whose signature is right and that has a pod and a `jti`. So two uses of one token can be found, although both are allowed.

### What this supersedes

- **[0069](/decisions/0069-the-k8s-sa-token-verifier-is-in-the-core-and-is-built-with-the-kubernetes-installation/), in part.** In "Decision", the words "It is built with the Kubernetes installation, in the core milestone for Kubernetes" of the first bullet. The rest stands.
- **[0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange), in part.** The sentence "A proof that carries a `jti` is checked against the self-scoped temp kind `ReplayGuard`" no longer holds for `k8s-sa-token`.

## Consequences

- Programs in a cluster get tokens and storage keys from sluis on boards, and hold no secret of their own.
- **Whoever copies a pod's token can use it at sluis until it ends,** one hour at most. What it yields is what policy gives that ServiceAccount, and every use is in the audit log. With the guard, the thief would need to be first; the guard would not stop one who reads the file in the pod, because they can ask for the next token too.
- **sluis does not see that a pod or a ServiceAccount was deleted.** Its token works until it ends. To stop a workload at once, change the policy.
- **The administrators of a cluster can be any program of it.** They can make a token for each ServiceAccount. An installation that must keep one program apart from them does not run it in that cluster.
- When the keys of a cluster change without an entry in the configuration, its programs are refused until it is added. The refusal names the unknown key id in the log.

## Roads not taken

- **Keep the guard, and let each program ask the cluster for a fresh token for each request.** The SDKs of the clouds read a token from a file and do not do this.
- **Ask the cluster with the TokenReview API.** It would see a deleted pod. But sluis would need a credential for each cluster, and could not answer while the cluster's API is away, which is when a cluster that starts again needs its storage keys. REQ-WORKLOAD-002 forbids it.
- **Only `jwks_uri`, as today.** Simple, and right for an issuer that somebody else runs. For one's own cluster it makes the web address of the key set as important as the keys of sluis.
- **Mutual TLS with a certificate for each pod.** It needs the certificate authority of sluis, which is planned later, and something in each pod that renews the certificate.

## Follow-ups

- The endpoint where an AWS SDK fetches storage keys with this token is part of the record about those keys.
- The page of the [Kubernetes integration](/integrations/kubernetes/), the table of 0022, the [policy reference](/reference/policy/) and the [roadmap](/roadmap/).
- Requirement rows: a token for more audiences, one that lives too long and one without a pod are refused; a second use of a valid token is accepted and recorded; an entry with both or neither of `keys` and `jwks_uri` is refused.
