# 0107 — Temporary keys for R2 are signed by sluis from one key per service

**Status:** Accepted
**Layer:** add-on
**Date:** 2027-01-01

Proposal: [issue #817](https://github.com/truvity/sluis/issues/817).

## Context

A program that keeps files in Cloudflare R2 needs an S3 key. Cloudflare accepts no external issuer for R2, so somebody must make the keys. v1 does it with a token that may create tokens. [0025](/decisions/0025-integrations/#credential-minters) calls such a token the sharpest credential of the integration: Cloudflare cannot limit it, so whoever has it can create any token of the account.

Cloudflare has temporary credentials for R2 ([documentation](https://developers.cloudflare.com/r2/api/s3/temporary-credentials/), read 2026-12-28). They come from a parent key and can be **signed locally**, without a call to Cloudflare. One credential is for exactly one bucket, can be limited to prefixes and to reading, and never has more rights than its parent. When the parent is revoked or rolled, all its temporary credentials stop.

We signed keys and used them against R2. **Measured once, on 31 December 2026, with one account:**

- "Lives at most 7 days" is what Cloudflare documents for its API call. R2 accepted a signed key that lives 8 days. So nothing but the signer limits the life of a signed key.
- After the parent was rolled, a key signed before it was refused (seen after 2 s), and the new secret worked at once. After the parent was deleted, a key signed before it was refused too (after 4 s).
- R2 answers a key that has ended with 403 `SignatureDoesNotMatch`, not `ExpiredToken`.

## Decision

- **For R2, sluis holds one parent key for each service that uses R2.** The key has only the buckets of that service, with "Object Read & Write" or "Object Read". Two services that share a bucket have two keys. sluis holds no token that can create tokens for this.
- **So Cloudflare sees who is calling too.** A temporary credential carries the key id of its parent, and Cloudflare's [data access logs](https://developers.cloudflare.com/r2/buckets/data-access-logs/) name the key id of each object request. That log is a help and not a proof: Cloudflare says that events may be missing, and a refused request is not in it. The record of who got a key is sluis's own audit log.
- **A service never sees its parent key.** It proves who it is to sluis, with its Kubernetes token.
- **The temporary credential is signed inside sluis.** No call to Cloudflare is made for a key. So keys are given out also while Cloudflare's API is down, and its limit of 500 tokens does not matter.
- **The parent key is sealed, and only the actor that signs opens it.** Whoever takes over that actor reaches the buckets of the services that it holds keys for, and nothing else of the account.
- **A target belongs to one service and names the bucket, the prefixes and the rights.** `policy` decides who gets a key for a target, as for every minter. A prefix is a string prefix of the object names and not a folder, so each prefix of the limits ends in `/`.
- **sluis sets the longest life itself:** 1 hour when a target says nothing, and 12 hours at most. The schema of the limits and of the targets refuses more.
- **Programs fetch the key with what every AWS SDK already has:** the container credentials endpoint. The program gets `AWS_CONTAINER_CREDENTIALS_FULL_URI` with the address of the target at sluis, and `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` with the file of its own Kubernetes token. The SDK asks again before the key ends. Current versions for Go and JavaScript ask fifteen minutes before the end of a key of one hour, and go on with the old key when sluis does not answer. Older Go versions ask five minutes before and fail at the first call without an answer. No secret is stored in the cluster.
- **A person and a CI job** use `credential_process` with the `sluis` command.
- **A key begins when `policy` decided, and nothing in it is random.** So a grant that is used a second time gives the very same key with the same end. A signed key needs no marker of a spent grant ([0007](/decisions/0007-policy-and-sealed-grants/)): there is nothing to win by using the grant again.
- **Every key is an audit fact before it is given:** caller, target, rights and end. The key is never recorded.
- **One key cannot be taken back,** so it is short-lived. To stop everything at once an operator rolls the parent key of that service at Cloudflare and gives sluis the new one. The other services do not notice.
- **The targets are the installation's, not a tenant's.** Each is an `InstallationMinterTarget`, and `MinterBounds` holds only the limits that every target stays inside (the bucket, the prefixes, the access, the longest life and the parent keys that a target may name), so the two can have different approvals ([0113](/decisions/0113-rights-of-a-cloudflare-token-come-from-the-configuration/)). Each parent key is a `MinterSecret`. No tenant makes a target.
- **`policy` answers one new question: `credential.mint`,** whether this workload may have a key for this target. The rule names the cluster, the namespace and the service account. No rule means no key. It is an action of its own, so no rule that is written for people lets a program in. A `permit` that leaves the action open and has room for a workload and a target would give keys without saying so, so where the installation has a target, `policy` refuses the whole set that holds one. A rule that does not name `principal.cluster` admits the same service account name of every trusted cluster; nothing refuses that, so a rule must say the cluster.
- **The way of a request:** `entry` takes it, `exchange` checks the Kubernetes token ([0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/)) and asks `policy`, and the Cloudflare adapter opens the grant that `policy` sealed, signs, and answers. `exchange` never sees a parent key, and the adapter never sees a Kubernetes token.
- **The rules of 0025 that count minted tokens do not hold here** (REQ-EXCH-022 to REQ-EXCH-026). A signed key is no object at Cloudflare: there is no list to compare with, no limit to stay under and nothing to sweep. The audit log has each key that was given, and a limit for each caller holds back a program that asks in a loop: `exchange` takes 300 requests of one service account at once and one a second after that, and answers the rest with 429 and `Retry-After`. The limit of `entry` by source address comes before it.
- **Cloudflare API tokens stay a separate minter** (DNS, Workers, tunnels). They need the token that creates tokens. [0113](/decisions/0113-rights-of-a-cloudflare-token-come-from-the-configuration/) says where their rights come from, and uses the same kind of target.

## Consequences

- The most used Cloudflare keys no longer depend on the most dangerous token.
- Each service needs one parent key, made by hand or by the infrastructure code, and entered once. An account may have 500 tokens, which is far more than the services of an installation.
- A service with two buckets has one parent key and two targets, because one temporary credential is for one bucket.
- The two variables name one source of keys for a whole program. A program that reads R2 and writes to another S3 store takes one of them from a profile of its AWS configuration file.
- A program that starts while sluis is away gets no key and must try again.
- A signed link ends with the key that signed it, so it can be shorter than the program asked for, down to five minutes with an older SDK and fifteen with a current one.
- A program must trust the certificate of sluis for this call. Each SDK has a setting for that. The `aws` command has none that works here and uses `credential_process`.
- A program must send the session token with each request. Every AWS SDK does. A program that takes only a key and a secret cannot use this and needs a change or a key of another kind.
- A stolen temporary key works until it ends: at most an hour, or as long as its target says, and never more than 12 hours.
- A program sees 403 `SignatureDoesNotMatch` for a key that has ended, which reads like a wrong secret.
- Whoever steals a parent key can sign for the buckets of that service until the key is rolled.

## Roads not taken

- **One parent key for each bucket.** Cloudflare's log would show the bucket twice and not the caller, and stopping one service would stop all that share the bucket.
- **Clone a token for each request, as v1 does.** It needs the token that creates tokens, a call to Cloudflare for each key, a list of what was made, and a sweep.
- **Cloudflare's API call for temporary credentials.** It gives the same credential, needs one more token, and stops with Cloudflare's API.
- **Write rotating keys into the key-value store, and let a tool copy them into the cluster.** Then every key lies in two stores, and a program must notice the change.
- **Our own object store.** It is another project's decision, and this works for it too when it accepts the same credentials.

## Follow-ups

- The `sluis` command as a `credential_process`, for people and CI jobs.
- A key that the adapter signed has not been used against R2: the measurement signed with a script of the same format.
