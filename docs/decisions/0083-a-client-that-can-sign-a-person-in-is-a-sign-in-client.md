# 0083 — A client that can sign a person in is a sign-in client, and every other client is a resource client

**Status:** Accepted
**Date:** 2026-12-24

Proposal: [issue #961](https://github.com/truvity/sluis/issues/961).

## Context

[0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/) divides clients into resource clients and sign-in clients, and lets `exchange` issue tokens for resource clients only. It says that the division is a property of the client, that it is separate from the client `kind` of [0021](/decisions/0021-clients/), and that no flag marks an audience. It does not say how `exchange` tells the two apart.

## Decision

- **A client is a sign-in client when it can sign a person in:** its `kind` is `public`, it has a redirect, or it has `device_authorization`. Every other client is a resource client. No field names the division.
- **An exchange for a sign-in client is refused as an unknown client is,** with the same `invalid_target` after the same calls. The audit record says `sign_in_client`.
- **The loader refuses a redirect on an `exchange` client,** as it already refuses the other settings of a sign-in there.

## Consequences

- An existing document needs no new field, and a client cannot say one thing and do another.
- An application that needs a token for its own backend names the backend as a client of its own. A policy that let a confidential client exchange a token for itself has no effect when that client also signs people in.
- Adding a redirect to a resource client ends the exchange for it. The audit reason names why.
- A confidential client with no redirect may ask for an exchange and be the target of one.

## Roads not taken

- **Only `kind: exchange` is a resource client.** Simpler to read, but 0051 keeps the two apart, and a service that authenticates with a secret could then never be a target.
- **A field that names the division.** Explicit, but a second place that can disagree with the redirects, and close to the flag that 0051 rules out.

## Follow-ups

- A token of the trusted realm and a workload's token as the subject of an exchange, under the same rule ([#961](https://github.com/truvity/sluis/issues/961)).
- The rule for a `TenantClient`, which is always a resource client, when the kind gets its writer.
