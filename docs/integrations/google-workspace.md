---
title: Google Workspace
description: How sluis signs people in with Google accounts, and the planned reading of users, groups and domains from a Workspace directory.
status: target
sidebar:
  order: 3
---

Google Workspace is the corporate directory in the common case. In the design, people sign in with their Google account, and sluis reads the tenant's users, groups and domains as facts. `adapter-upstream-oidc@<boundary>` does both jobs, with two separate credentials.

Only the first job is built. A person can sign in with a Google account, through sluis's generic OpenID Connect sign-in. This has not yet been tried with live Google accounts. **Reading the directory is planned and not built** ([0025](/decisions/0025-integrations/#built-and-planned)). sluis does not read groups from Google. Who may do what is written in the configuration, person by person, and a change of a Google group has no effect in sluis. See [When you do not need the directory](#when-you-do-not-need-the-directory) and [Policy](/reference/policy/).

## What it's for

- **People sign in with the account they already have.** An engineer opens a console or runs `sluis login`, is routed to the right tenant by the domain of their e-mail address, passes the tenant's MFA, and returns with a sign-in session at sluis. sluis never sees a password.
- **Policy talks about groups that already exist** (planned, with the directory). "Members of `platform-engineers@example.org` may assume this role" needs the group's membership, which the adapter supplies and keeps fresh.
- **A leaver loses access when the directory says so** (planned, with the directory). Membership changes reach sluis on the next refresh. A failed read is an error, never an empty answer that would remove everyone.

## When you do not need the directory

An installation with a few people can sign them in with Google and leave the directory out. sluis then holds no credential for your Workspace directory.

- **Groups are bindings in the configuration.** A binding names a person by the account they sign in with, never by an e-mail address ([Policy](/reference/policy/)). A change to a Google group has no effect in sluis.
- **An operator holds a person who leaves,** with `sluis persons hold`, which also ends their sign-ins ([0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/)). sluis does not see that a Google account was closed. Without a hold, the person's own session lasts until its absolute limit, 24 hours by default ([0018](/decisions/0018-sign-in-sessions/)), and an agent they allowed goes on until the limit of its session, 30 days by default ([The sign-in of an agent client](/integrations/applications/#the-sign-in-of-an-agent-client)). A passkey they added at sluis signs them in until their last sign-in at Google is older than `upstream_recheck`, 14 days by default. So the hold is a required step when somebody leaves, not a precaution.

Once it is built, the directory will be worth its credential when people come and go often, or when Google groups must decide who may do what.

## Integration kinds

| Kind | What it does for Google |
|---|---|
| `Upstream` | Runs the sign-in: sends the person to Google, exchanges the code, checks the returned ID token (signature, issuer, audience, `azp`, `nonce` and the time claims), and returns a verified identity to `signin` ([0025](/decisions/0025-integrations/#the-upstream-contract)). |
| `FactsSource` (planned) | Reads users, groups and domains into directory facts of the tenant, refreshed on an interval, and answers "which groups is this person in" with its freshness: `as_of`, `max_age` and whether the answer is authoritative. |

## Connections

The two jobs use different credentials, so they are **two connections**. One adapter serves both, because it holds neither at rest, and a compromise of one connection does not reach the other.

| Credential | Kind | Class | Made by |
|---|---|---|---|
| The sign-in client of the operator | `Upstream` and `UpstreamSecret` | Config and secret | Hand or IaC, in a reviewed file |
| The directory | `DirectoryConnection`, written by `adapter-upstream-oidc` | Durable, per tenant, credential sealed | The UI or the API |

- **A tenant's directory is read through its own connection.** The facts are the temp kinds `DirectoryUser`, `DirectoryGroup` and `DirectoryMembership` of that tenant, sealed because they hold names and addresses, with a time to live of 24 hours by default and 7 days at most ([0025](/decisions/0025-integrations/#what-an-integration-may-return)).
- **A scheduled re-sync asks `policy` for a grant** for one tenant at a time, because no caller starts it. On boards, a full re-sync is many commits of the cluster; its measured cost is in [0037](/decisions/0037-capacity-is-measured-before-it-is-promised/#board-capacity) ([#1180](https://github.com/truvity/sluis/issues/1180)).
- **The operator's own company is a tenant,** so its directory connection is durable too.

## What sluis asks the vendor for

For sign-in, an OAuth client of type *Web application* with the scopes `openid`, `email` and `profile`, nothing else. For the directory, four read-only Admin SDK scopes (users, groups, group members, domains), granted in one of three ways, from least to most standing power:

| Method | What the connection holds |
|---|---|
| Workload Identity Federation with delegation (keyless) | Nothing long-lived: the adapter exchanges its own workload token for a short-lived service-account identity. |
| Service-account key with delegation | A JSON key, sealed. Some organisations forbid creating keys. |
| Admin consent | A Super Admin's refresh token, sealed, which dies with that account. |

The keyless method is the target for new installations. It needs the GCP exchange ([#871](https://github.com/truvity/sluis/issues/871)); until that is built, an installation uses a key or admin consent. The [setup patterns](/integrations/connecting/#google-workspace) describe the three and their steps.

## What policy controls

- **Which domains route to which upstream**: the operator declares them in the `Upstream` ([0025](/decisions/0025-integrations/#the-upstream-contract)); an address whose domain no upstream declares goes to the client's default upstream.
- **Which groups are read.** The mirrored groups can be narrowed, so a policy can refer only to those.
- **Who may sign in at all.** Sign-in proves an identity; whether it is admitted to a client is the client's `requires`.
- **Freshness.** How long held facts may be used when the directory cannot be read; after that window sluis refuses rather than guesses, and a person disabled in the directory is refused at once ([0017](/decisions/0017-identity-and-sign-in/#directory-outages)).

sluis finds the person by the issuer and the Google `sub`, never by e-mail: a different `sub` is a different person, and a sign-in is refused when the configured subject claim contradicts the claim pinned for the issuer ([0019](/decisions/0019-person-and-upstream-link/#linking-an-upstream-account)). Whether Google verified the e-mail is a fact that policy may read. The person's sluis subject is an opaque id, never the e-mail address ([0017](/decisions/0017-identity-and-sign-in/#subjects)).

## What Google says about the sign-in

Read on 2026-11-06:

- **Google sends `amr` and `auth_time` only when the request asks for them.** The sign-in request has to carry a `claims` parameter that names both, and Google sends them only to verified apps, per its [announcement of 2026-06-16](https://developers.googleblog.com/en/enhance-security-and-trust-new-session-metadata-in-sign-in-with-google/). The values it documents are `pwd`, `mfa`, `hwk`, `swk`, `tel` and `sms` (RFC 8176 names). The claim can still be absent. Google's [OpenID reference](https://developers.google.com/identity/openid-connect/reference) lists no `acr` among the ID-token claims and documents no `acr_values` support.
- **Until the generic upstream can send a configured `claims` parameter ([#1154](https://github.com/truvity/sluis/issues/1154)), a Google sign-in reaches policy with no `amr`,** which policy treats as unknown ([Policy](/reference/policy/#context)). That issue gates every use of Google's evidence, so it comes first.
- **Whether a passkey sign-in yields `hwk` or `swk` is not known (to be confirmed).** The test is one afternoon: sign in with a hardware security key, with a synced passkey, with a phone prompt and with a one-time code, and record the `amr` of each. Until it is done, nobody relies on `hwk` from Google, and a synced passkey is not assumed to yield `swk`.
- **Workspace has no documented switch for attestation.** The 2-step verification setting "Only security key" accepts security keys and passkeys alike, and no Admin console setting that requires a device-bound key or restricts models was found.

What sluis does with it ([0017](/decisions/0017-identity-and-sign-in/#what-an-upstream-adds-to-a-tier)):

- **An `amr` from Google is a hint.** Google decides it and sluis cannot check how the person authenticated. It counts toward the hardware-attested tier only through the connection's mapping table, never above the connection's ceiling ([REQ-AUTHN-087](/requirements/authn/#REQ-AUTHN-087)).
- **A missing `amr` is unknown, and unknown is refused** for a grant that demands the tier. The signing and key-administration grants do not rely on Google at all: a boundary verifies the person's own security-key assertion.

## What is audited

Each sign-in (client, class of sign-in session) and each refusal; a directory connected, changed or disconnected; a failed directory read, as a failure. No Google credential or refresh token is ever recorded.

## Setup

The full flow is in [the setup patterns](/integrations/connecting/#google-workspace); names and keys are [illustrative](/integrations/#examples-are-illustrative).

### Sign-in only

These steps do not need the directory. A Google sign-in tells sluis nothing yet about a second factor, so a rule that asks for one refuses the person ([What Google says about the sign-in](#what-google-says-about-the-sign-in)).

1. In Google Cloud, create a project and an OAuth client of type *Web application*. Its redirect URI is your sluis issuer address followed by `/callback`.
2. Commit the `Upstream` with its client id and subject claim, and put the client secret in the secret source.

```yaml
# Upstream, a config kind (example); its secret is an UpstreamSecret in the secret source
upstreams:
  - id: google
    issuer: https://accounts.google.com
    client_id: 123456789012-example.apps.googleusercontent.com
    subject_claim: sub
```

### The directory (planned)

The directory is not built, so these steps cannot be done today. They describe the design. The `sluis integrations connect` command does not exist yet.

1. In the same project, enable the Admin SDK API.
2. In the Admin console, authorise the service account for the four scopes (domain-wide delegation), or consent as a Super Admin.
3. Connect the directory in the console or through the API, and choose which domains the tenant serves. The planned command is `sluis integrations connect google-workspace --tenant acme`. The adapter will read one page of users before it keeps the connection.
