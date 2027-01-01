---
title: Cloudflare
description: "How a program gets a short-lived key for a bucket of Cloudflare R2 from sluis, and how sluis will mint Cloudflare API tokens."
status: target
sidebar:
  order: 6
---

sluis has two parts for Cloudflare. **Keys for buckets of R2** are built: a program shows its Kubernetes token and gets a key that ends within the hour. **API tokens** (DNS, Workers) are planned, and the rest of this page is their design.

## Keys for buckets of R2

A program that keeps files in R2 needs no stored key. It asks sluis for one, with what every AWS SDK already has, and sluis signs it ([0107](/decisions/0107-storage-keys-for-r2-are-signed-by-sluis-from-one-key-per-service/)).

```text
program ── its Kubernetes token ──> entry ──> exchange ── "may it?" ──> policy
program <── key, 1 hour ────────────────────── exchange <── signs ───── adapter-cloudflare
program ── the key ──> R2
```

### What you declare

1. **A parent key for each service, made by hand at Cloudflare:** an R2 API token with *Object Read & Write* or *Object Read* for the buckets of that service only. Use one for each service and not one for each bucket: Cloudflare's log then names the service, and rolling the key stops that service alone. The secret source holds it as `minter-secret--<name>`, a JSON object:

   ```json
   { "access_key_id": "...", "secret_access_key": "..." }
   ```

2. **The limits, in `MinterBounds`:** which buckets and prefixes any target of the installation may reach, with which parent keys, what a key may do there at most, and how long it may live at most. The installation's owner approves a change of this document. Without it sluis hands out no key.

   ```json
   {
     "default": {
       "r2": [
         {
           "account": "0123456789abcdef0123456789abcdef",
           "bucket": "build-cache",
           "prefixes": ["linux/"],
           "access": "read-write",
           "parents": ["runners"]
         }
       ]
     }
   }
   ```

3. **The target, an `InstallationMinterTarget` of its own:** which bucket, what a key may do there, how long it lives, and the name of the service's parent key. The id of the document is the name of the target. It goes through the normal review of configuration.

   ```json
   {
     "build-cache": {
       "lifetime": "3600s",
       "r2": {
         "account": "0123456789abcdef0123456789abcdef",
         "bucket": "build-cache",
         "prefixes": ["linux/"],
         "access": "read-write",
         "parent": "runners"
       }
     }
   }
   ```

   `lifetime` is between 15 minutes and 12 hours, and 1 hour when it is absent. `prefixes` may be absent, and the key then reaches the whole bucket. **A prefix is a string prefix of the object names, not a folder:** `linux` also reaches `linux-secret/x`, so end it in `/` unless you mean that. No prefix starts with `/`, has `//`, has `.` or `..` between slashes, holds `"` or `\` (each is doubled in the audit record of a key, which has a size limit), or holds the shape of an e-mail address, which no audit record may hold. `jurisdiction` is `eu` or `fedramp` for a bucket that has one. `access` is `read` or `read-write`, for objects only.

   **Each prefix of the limits ends in `/`,** because a target's prefix is compared with it as a string.

   `parents` lists the parent keys that a target of the bucket may name, at least one. It is what keeps the key of one service from a target of another.

   **A target must fit wholly in one entry of the limits** for its bucket (the same account, jurisdiction and name): its `parent` is one of the entry's `parents`, each of its prefixes begins with a prefix of the entry, `read-write` needs an entry that says `read-write`, and its lifetime is not longer than the entry's `max_lifetime`, which is 1 hour when it is absent. An entry without `prefixes` allows the whole bucket; an entry with them refuses a target without. A target that no entry allows is refused, with the reason, by `sluis config check` and when the configuration loads.

4. **The cluster, in `ExchangeTrust`,** so that sluis can check its tokens ([0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/)).

5. **The rule, in the policy.** Without a rule nobody gets a key.

   ```text
   @id("runners-build-cache")
   permit (
     principal is Workload,
     action == Action::"credential.mint",
     resource == MintTarget::"build-cache"
   ) when {
     principal has cluster && principal.cluster == "main" &&
     principal has namespace && principal.namespace == "runners" &&
     principal has service_account && principal.service_account == "runner"
   };
   ```

   **Name the action, and name the cluster.** Two rules are easy to write too wide:

   - A `permit` that leaves the action open and leaves room for a workload and a target, such as `permit (principal is Workload, action, resource)` or one over `resource in Boundary::"…"`, would also give out keys. Where the installation has a target, **`policy` refuses the whole policy set that holds such a rule.** `sluis config check` refuses such a rule too, in its line `policy`, before the rules are loaded: see [how to tell](#removing-a-target-or-tightening-the-limits). A rule that names `Action::"credential.mint"` says that it means it, however wide it is otherwise.
   - A rule that does not say `principal.cluster` lets in the service account of that namespace and name **of every cluster that `ExchangeTrust` trusts**, not only yours. Nothing refuses it: always write `principal has cluster && principal.cluster == "…"`.

### What the program needs

A projected ServiceAccount token with the audience that `ExchangeTrust` names, and two variables:

```yaml
env:
  - name: AWS_CONTAINER_CREDENTIALS_FULL_URI
    value: https://sluis.example/credentials/build-cache
  - name: AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
    value: /var/run/secrets/sluis/token
```

The SDK then asks sluis for a key, and again before the key ends. The program must trust the certificate of sluis, and must use the S3 address of the account.

- **An old SDK gives up sooner.** The Go modules `config` before 1.34 ask five minutes before the end and fail when sluis does not answer. Later ones ask fifteen minutes before and go on with the key that they have.
- **The variables name one source of keys for a whole program.** A program that uses R2 and Amazon S3 takes one of them from a profile of its AWS configuration file.
- **A program that takes only a key and a secret cannot use this.** The key works only with its session token.
- **Do not publish `/credentials/` to the internet.** Only programs of your own network ask for it.
- **R2 says `SignatureDoesNotMatch` for a key that has ended,** with the status 403, and not `ExpiredToken` (measured once). It reads like a wrong secret. Look at the end of the key first: a program that keeps a key past its end gets this answer.

### How often a program may ask

Two limits hold back a program that asks in a loop. Both answer 429 with `Retry-After`.

- **Each service account,** by cluster, namespace and name, after its token is checked: 300 requests at once, and after that one more every second. So 50 pods of one service account can start together and ask six times each. An SDK asks once when it starts and again before the key ends. The limit is fixed, and each instance of `exchange` counts on its own.
- **Each source address,** at `entry`, before the token is looked at: 300 requests a minute, `credentials_address` in `RateBound`. It counts all targets together and all programs behind one address, so raise it where many pods share an address. It counts a request before the token is checked, also one that has no token or a bad one: **one program that asks in a loop without a good token gets every program behind the same address the answer 429,** until it stops. Raising the limit does not cure that. Look for the program that asks.

### When it does not work

sluis answers each refusal with the same 403, so a program cannot find out which targets there are. The audit log says why: look for `exchange.refused` with the time of the request. `policy` means that no rule allows it or that there is no `InstallationMinterTarget` of this name, `target` that the name in the address cannot be one, and `signature`, `token_audience` or `expired` that the token is not good. An answer 503 is a part of sluis that is away, or a parent key that is missing: `cloudflare.key` then has the reason `parent`.

### Taking a key back

One key cannot be taken back. It ends by itself, after an hour when the target says nothing else, and after 12 hours at most. To stop everything of one service at once, roll its parent key at Cloudflare and give sluis the new one: the keys that were made from the old one stop (measured once: within seconds), and the programs fetch new ones.

### Removing a target, or tightening the limits

The configuration loads as a whole, and one fault refuses all of it: **the old one stays in force**, with the target and the wider limits, and no other change of that configuration applies either. Two changes need a second one with them:

- **To remove a target,** remove the rules that name it in the same change. A rule that names a target that no document declares refuses the configuration.
- **To tighten the limits,** change or remove each target that no longer fits in the same change. That includes taking a parent key out of `parents`.

Run `sluis config check` before you publish, and check after the load that the new configuration is in force. To stop keys at once, do not wait for a change: roll the parent key at Cloudflare.

**`sluis config check` finds a rule that leaves the action open** (step 5 above) before the rules are loaded: its line `policy` is then `fail`. Where that line says `not-run`, nothing checked the rules: only `policy` refuses such a set, when it reads it. A running `policy` then keeps the rules that it had, so no later change of the rules applies while the rule stays, and at its next start `policy` does not start. `policy` reads the set again every 30 seconds. After you publish, wait for that and, **before you restart anything**, look for the refusal: in the log of `policy`, the error `a policy set was refused; the set in force stays`, whose `faults` field says why; in the audit log, the action `policy.reload.refused`. If it is there, remove the rule or name its action, and publish again.

### What is recorded

`exchange.key` has the program, its pod, the target, the decision and the end of the key. `cloudflare.key` has the same decision, the account and jurisdiction, the bucket, the prefixes, the access and the parent key's name. No record holds a key, its session token or the parent's secret.

## API tokens

Cloudflare is a **credential minter**. It cannot accept an external issuer for API tokens, so sluis mints for it, from a tenant's own connection, for declared targets only ([0025](/decisions/0025-integrations/#credential-minters)). A tenant's Cloudflare account is a connection that holds one account-level token able to create other tokens, sealed. The Cloudflare adapter opens it at key@ for a mint, and hands out expiring tokens, each cloned from a **prototype** token that a person reviewed. What it hands out is never recorded. AWS, which federates and needs no minter, is on [its own page](/integrations/aws/).

[0113](/decisions/0113-rights-of-a-cloudflare-token-come-from-the-configuration/) changes this design: there are no prototypes, the rights of a token come from the configuration, and the targets of the installation are `InstallationMinterTarget` documents.

The adapter belongs to the Cloudflare add-on, built on the shared Cloudflare client, and the core holds no Cloudflare credential ([0044](/decisions/0044-sluis-is-a-core-and-add-ons/#the-add-ons)). This part of it is planned.

## What Cloudflare is for

- **A release job updates DNS for one zone.** It exchanges its CI identity for a token that can edit DNS on that zone only and expires within the hour.
- **An engineer makes an ad hoc change.** They sign in, ask for a target, and get a token that is gone by the end of the day, instead of a long-lived token in a password manager.
- **Infrastructure-as-code runs mint on demand.** Each run asks for its own token; nothing is kept. Cloudflare's list hides a token that has expired (measured on 8 October 2026), so the adapter deletes expired tokens by the ids in its record of mints, and only those under the name prefix that sluis gives its tokens ([0113](/decisions/0113-rights-of-a-cloudflare-token-come-from-the-configuration/)).

## Kinds of Cloudflare integration

| Kind | What it does for Cloudflare |
|---|---|
| `CredentialMinter` | Opens a mint grant sealed by `policy`, checks the target, creates a token by cloning the prototype with an expiry, and deletes expired tokens by the ids in its record of mints. |

That is the only kind. The adapter is separate from the exporter's Cloudflare bucket driver, which mints R2 temporary credentials for sluis's own buckets with the boundary's parent token; the two share a library but not a credential ([0013](/decisions/0013-release-train-packaging-and-distribution/#packaging-per-runtime), [0009](/decisions/0009-export/#destinations)).

## Connections and targets

| Kind | Class | Holds |
|---|---|---|
| `MinterBounds` | Config | The limits of the installation: what any target may reach at most, and the longest lifetime. Built for buckets of R2; the rest is planned |
| `InstallationMinterTarget` | Config | One target of the installation, inside those limits. Built for buckets of R2 |
| `MinterConnection` | Durable, per tenant, sealed | The tenant's Cloudflare account and the minting token |
| `MinterTarget` | Durable, tenant-adjustable, plain | One thing the tenant may mint: a prototype token or a DNS zone, with the lifetime asked for |

- **A tenant declares its targets inside the bounds.** The store refuses a target outside `MinterBounds`, and a request for a target that is not declared is refused with `NOT_FOUND`.
- **An IaC tool that creates a target through the API** makes durable data of the tenant, not config.
- **A minter whose "tenant" is not a sluis tenant,** such as the NATS operator, keeps its credential as the secret kind `MinterSecret`, bounded by `MinterBounds`, and its targets are `InstallationMinterTarget` documents (planned) ([0025](/decisions/0025-integrations/#credential-minters)).

## What sluis asks Cloudflare for

| Token | Held by | Permissions |
|---|---|---|
| **The minter token** | The tenant's `MinterConnection`, sealed | The account's API-token management permission, read and write, nothing else. |
| **A prototype token, one per target** | Cloudflare only; its value is never read | The rights a minted token should have, such as *DNS write* on one zone or *Bucket item write* on one bucket. Created, then **disabled**, so it is a template. |

**The minter is the sharpest credential in the integration.** A token that can create tokens can create anything the account owner can, and Cloudflare does not let you cap that on the token (checked against the live API in October 2026). The protection is on sluis's side:

- The adapter refuses a prototype that is active, missing, or grants token administration, billing, account settings, memberships or access-identity rights. This refusal list is a floor in code: configuration can add names, not remove them.
- A target can list the permission groups its prototype may hold (`allowed_permission_groups`); anything else is refused. Prefer setting it.
- The minter credential is sealed at rest, opened only by the adapter for one call, and never leaves it.

Cloudflare's own limits apply: about 1,200 API requests per five minutes per user, and 500 tokens per account.

## What policy controls

- **Who may mint which target.** A grant maps a group to targets. Pin a CI job by the verified attributes of its identity (repository, ref, workflow file), not by a workflow name.
- **How much.** Live tokens per caller and per target, and mints per caller per hour, are enforced **before** the adapter is called, and sluis has no limit check on the request path ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)). The adapter enforces only Cloudflare's limits.
- **The caps are counted from sluis's own record of its mints, never from Cloudflare's list** ([REQ-EXCH-022](/requirements/exch/#REQ-EXCH-022)). Listing every token of an account on each mint made a mint cost several seconds in v1. The record holds, for each mint, the token's identifier, a digest of the caller, the target and the expiry, and **nothing else**: never the credential or its value, the account or a token name ([REQ-EXCH-026](/requirements/exch/#REQ-EXCH-026), [REQ-EXCH-016](/requirements/exch/#REQ-EXCH-016)). It is one item for each mint, kept until the token is deleted, with an index on the caller's digest. A mint whose record cannot be read fails with `UNAVAILABLE` ([REQ-EXCH-023](/requirements/exch/#REQ-EXCH-023)).
- **The record is checked against Cloudflare at a fixed interval.** A crash between creating a token and writing its record leaves a live token that no cap counts. A periodic pass lists the account once, records what the record lacks, forgets an entry for a token that Cloudflare confirms is gone, and counts each correction in a metric ([REQ-EXCH-024](/requirements/exch/#REQ-EXCH-024), [REQ-EXCH-025](/requirements/exch/#REQ-EXCH-025)). The caps are soft between two passes and across replicas, and the pass is where that error ends.
- **A kind with a bound counts every field it writes** ([REQ-DATA-111](/requirements/data/#REQ-DATA-111)).
- **The lifetime** per target, under the longest lifetime that `MinterBounds` allows.

A token request is a standard token exchange with `audience=cloudflare:<target>`.

## What is audited

- Each mint: the target, the caller, the grant and the expiry. **The token value is never recorded.**
- Each refusal and its reason: not granted, target refused, cap exceeded, rate limited.
- Each connection made, changed or disconnected, without its credential.

## Setup

The minting token and the prototype tokens are made by hand ([the setup pattern](/integrations/connecting/#cloudflare-the-minting-token)). Names and keys are [illustrative](/integrations/#examples-are-illustrative).

1. Create the minter token with token-management permission only, and enter it through the console or the API, or from standard input: `sluis integrations connect cloudflare --account main`.
2. Create each prototype token with the rights a minted token should have, then disable it.
3. Declare the targets, and write the grants in the policy.

```yaml
# MinterTarget items of a tenant, written through the API (example)
targets:
  - id: dns-example
    prototype: <prototype-token-id>
    allowed_permission_groups: ["DNS Write"]
    lifetime: 1h
```

```text
$ sluis cloudflare token dns-example
CLOUDFLARE_API_TOKEN=...
```
