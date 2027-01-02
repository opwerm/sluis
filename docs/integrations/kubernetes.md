---
title: Kubernetes API server
description: How sluis verifies Kubernetes ServiceAccount tokens against a cluster's published keys, and how an API server trusts sluis as its OIDC issuer.
status: partial
sidebar:
  order: 7
---

Kubernetes appears twice here. A **workload** in a cluster proves itself to sluis with its ServiceAccount token, and a cluster's **API server** trusts sluis to say who a person or a CI job is. Only the first is an integration; the second is a client profile. Running sluis itself in pods is a runtime, on [Kubernetes](/runtimes/kubernetes/).

## What it's for

- **Planned: a service in one cluster calls a service in another.** The caller's ServiceAccount token goes to sluis, which returns a token for the callee's audience with the groups policy gives that ServiceAccount. The callee verifies one token format whatever cluster the caller is in. Released: sluis checks and records the ServiceAccount token. The workload gets nothing for it yet.
- **An engineer uses `kubectl` with their own identity.** Their directory group is the `groups` claim, and RBAC binds that group. No kubeconfig holds a long-lived credential.
- **A CI job deploys to a cluster.** It exchanges its CI identity for the cluster's audience; policy matchers on repository and branch decide which jobs may.
- **A controller reads sluis's data as itself**, proving who it is with its ServiceAccount token.
- **Many clusters, no credentials for them.** sluis checks a token against the cluster's published key set; it needs no kubeconfig and calls no cluster API.

## Integration kinds

| Kind | What it does for Kubernetes |
|---|---|
| `WorkloadVerifier` | The `k8s-sa-token` verifier driver of `exchange` checks a projected ServiceAccount token against the issuing cluster's published key set and returns `cluster`, `namespace` and `name` as attributes. It holds no secret ([0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)). It is built in part: a token is checked and recorded ([The token of a workload](#the-token-of-a-workload)), and what a workload may get for it is planned ([0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/)). |

Kubernetes has no adapter and no connection: nothing of a cluster is stored in sluis, and no credential for a cluster exists. The keys of a cluster stand in the configuration, or its published key set is cached as the temp kind `VerifierKeyCache`, for as long as HTTP caching allows and 24 hours at most.

Signing in to the API server is a client profile: each cluster is one OIDC client (`k8s:<cluster>`) that reads the `groups` claim, and sluis lists those clusters for the person. sluis has no minter for Kubernetes: the API server trusts sluis as an issuer, so a service-account token is not minted ([0025](/decisions/0025-integrations/#credential-minters)).

sluis does **not** call `TokenReview`, which would need a kubeconfig per cluster; a published key set needs none. Nothing in sluis depends on a cluster checking a token: break-glass recovery is passkeys only ([Break-glass recovery](/security/break-glass/)). sluis also writes no Kubernetes objects, except a Secret that the exporter writes when an installation chooses the direct path (planned) ([0009](/decisions/0009-export/#destinations)); clusters pull what they need.

## What sluis asks the vendor for

**For the verifier:** the cluster's issuer URL and its public keys, or the address of its key set. A cluster is declared once in `ExchangeTrust`; an entry that is malformed is refused when the configuration loads, and `sluis config check` reports it before it is published.

**For the API server sign-in:** nothing from the cluster. The cluster's owner points the API server at sluis's issuer URL, the client id, the username claim and the `groups` claim, and binds RBAC to the group names.

The signing algorithm has to match, so the API server must accept ES384. An `AuthenticationConfiguration` file does; with the older flags, set `--oidc-signing-algs=ES384`. Access and exchanged tokens are always ES384, and the per-audience RS256 exception changes only the ID tokens of a client, so it does not help an API server that accepts nothing but RS256 ([0006](/decisions/0006-keys-and-sealing/#named-exceptions)).

## The token of a workload

A pod asks Kubernetes for a token whose audience is sluis, with a [projected volume](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection), and Kubernetes keeps a valid one in the file:

```yaml
volumes:
  - name: sluis-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: https://sluis.example.com
            expirationSeconds: 3600
```

The same token stays in the file for most of its life, so the program may show it more than once. In exchange sluis refuses a token that

- is for any audience beside the one that the entry names;
- lives longer than an hour from `iat` to `exp`, or has no `iat`;
- names no pod, as an old token from a Secret does, or has no `jti`.

**Whoever copies the token of a pod can use it at sluis until it ends.** Every use is in the audit log, also a refused one: when the signature is right and the token names its pod and has a `jti`, the record names the workload, the pod and a digest that is the same for each use of one token.

The cluster is an entry of `ExchangeTrust`, and the `Boundary` has a `trust_domain`, the first part of the name of each workload: `spiffe://prod.example.com/k8s/main/ns/storage/sa/backups`.

```json
{"default": {"issuers": [{
  "issuer": "https://k8s.example.com",
  "proof_kind": "k8s-sa-token",
  "cluster": "main",
  "audiences": ["https://sluis.example.com"],
  "keys": [{"kid": "...", "kty": "RSA", "alg": "RS256", "use": "sig", "n": "...", "e": "AQAB"}]
}]}}
```

`keys` holds the public keys of the cluster, member by member as `kubectl get --raw /openid/v1/jwks` prints them. sluis then needs no network to check a token, and only who may write the configuration can add a key. **Add a new key before the cluster signs with it:** until then the tokens of the new key are refused, and the log names the unknown key id. For a cluster that somebody else runs, use `jwks_uri`, the address of the key set, in place of `keys`; an entry has one of the two. Outside development sluis fetches keys from public addresses only, so a cluster on a private network needs `keys`. A key id in `keys` has at most 128 characters ([0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/)).

## What policy controls

- **Which ServiceAccounts count as which group**, by cluster, namespace and name.
- **Which groups may sign in to which cluster.** Each cluster's client has `requires`, and the exchange for a cluster a person is not granted is refused. A list of the granted clusters is planned; the issuer has no endpoint for it yet.
- **Group names.** RBAC binds the names as policy spells them, so a typo is a silent denial. Render the policy and read the names before binding.
- **Lifetime.** A revocation reaches the API server when the token expires, so keep the client's cap short and tell the cluster's owners.

## What is audited

- Each token exchange for a workload (cluster, ServiceAccount, audience) and each refusal.
- Each sign-in to a cluster's client.
- Declaring or removing a cluster.

## Setup

Names and keys are [illustrative](/integrations/#examples-are-illustrative).

1. Declare the cluster for the verifier ([The token of a workload](#the-token-of-a-workload)).
2. Point the API server at sluis: an EKS identity-provider configuration, the `--oidc-*` flags, or an `AuthenticationConfiguration` file.
3. Write the groups and the client in the policy.
4. A person runs `sluis login`, then [`sluis kubeconfig`](/reference/cli/#credentials-for-kubectl-and-the-aws-tools) with the cluster's audience, server and CA; `kubectl` then runs `sluis kube` for each token. A CI job uses the exchange action (planned) with `audiences: k8s:<cluster>`.

```bash
sluis kubeconfig --audience k8s:prod --server https://k8s.example.com:6443 \
  --certificate-authority ca.pem --name prod > prod.kubeconfig
KUBECONFIG=prod.kubeconfig kubectl auth whoami
```

```yaml
# InstallationClient, a config kind (example)
client:
  id: k8s:prod
  groups_claim: groups
```

**Tested.** `just local-kube-smoke` runs a real API server against the [local installation](/runtimes/local/), on every push to `main` and before a release (`tests/e2e/kube` in the v2 source). It trusts the issuer through an `AuthenticationConfiguration` with the username from `sub`, the groups from `groups` and both prefixes empty, so RBAC binds the group names as the policy spells them. It shows that `kubectl` works with the file `sluis kubeconfig` prints, also when several calls refresh at once; that a read outside the binding is 403 and a token for another audience 401; and that `kubectl` fails after `sluis logout`. A token already issued stays valid at the API server until it expires.

Keep the cloud's own cluster access as the cluster's break-glass path until a policy-granted admin has used the cluster, and test it on a schedule.
