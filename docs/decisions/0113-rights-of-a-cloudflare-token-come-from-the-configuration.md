# 0113 — The rights of a Cloudflare API token come from the configuration, and one issuing token per account makes it

**Status:** Accepted
**Layer:** add-on
**Date:** 2027-01-01

Proposal: [issue #816](https://github.com/truvity/sluis/issues/816).

## Context

Cloudflare accepts no external issuer for its API, so sluis makes API tokens (DNS, Workers, tunnels) with a token that may make tokens. R2 keys need none ([0107](/decisions/0107-storage-keys-for-r2-are-signed-by-sluis-from-one-key-per-service/)).

[v1 ADR 0070](https://github.com/truvity/sluis/blob/master/docs/decisions/0070-cloudflare-tokens-and-r2-credentials-by-prototype-clone.md) reads the rights of each new token from a disabled **prototype** token in Cloudflare: a second copy of the rights, which can be changed without a review.

About the issuing token:

- **Measured by us, 8 October 2026.** A token with only "Account API Tokens" read and write, made in the dashboard, made tokens with DNS write on all zones, Account Settings write and R2 storage write. We did not measure one made by a limited member.
- **Documented by Cloudflare.** Such a token can [change](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/update/) other tokens and [give them a new value](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/subresources/value/methods/update/). An account has at most [500 account tokens](https://developers.cloudflare.com/fundamentals/api/reference/limits/). A member with the role "API Token Provisioning" can make tokens [only with permissions that the member has](https://developers.cloudflare.com/changelog/post/2026-10-01-account-api-token-provisioning/).
- **Reported by others.** A token made by a token [cannot be given the right to manage tokens](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/1).

## Decision

Of this, v2 has the kind `InstallationMinterTarget` and `MinterBounds` as limits only, for the R2 keys of 0107. The API tokens are not built.

- **One issuing token for each Cloudflare account** of the installation, with "Account API Tokens" read and write and nothing else. It is a `MinterSecret`, made by hand, sealed, and opened only by the Cloudflare adapter.
- **A token is made when it is asked for,** for one caller and one target. It lives one hour, or less when the target says so. sluis stores no token that it made. There are no prototypes.
- **`policy` decides who gets it** (`credential.mint`, as in 0107).
- **The targets of the installation have a kind of their own,** `InstallationMinterTarget`: config, one item for each target, for API tokens and for R2. `MinterBounds` holds only limits.

### Three layers, with different writers

| Layer | What it says | Who changes it |
|---|---|---|
| **Floor,** in code | Rights that no configuration can give: managing tokens, members, billing, account settings, identity providers ([0025](/decisions/0025-integrations/#credential-minters)) | A release of sluis |
| **Outer limits,** `MinterBounds` | The permission groups and resources that any target may use, and the longest lifetime. What is not listed is refused | Only the installation's owner approves |
| **Targets,** `InstallationMinterTarget` | For each target: permission groups, resources, lifetime | The normal review of configuration |

sluis cannot tell who approved a change: configuration is not signed, and the path to it is the trust ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). The two kinds are two documents, so that the source can ask for a different approval for each.

### Names are checked at load

- At each load a target is checked against the floor and the limits by the names of its permission groups.
- The adapter then finds each name in Cloudflare's list of permission groups and checks that the group fits the resource. A name that is not found refuses that target only. When the list cannot be read, the target gives `UNAVAILABLE`.
- Cloudflare can still refuse a combination. So when the rights of a target change, sluis makes one trial token with an end one minute later and deletes it. When Cloudflare refuses it, the target is refused, and the reason is in the log.

### Records and clean-up

- **At each load,** for each target whose rights changed: an audit fact with what was added and removed. sluis keeps the last loaded rights, which are not secret, to compare. A metric counts the loads that widen rights, for an alert.
- **At each mint and refusal:** the caller, the target and the end. Never the token.
- A token's name has sluis's own prefix, the target, a digest of the caller and the time.
- Every token has an end. Cloudflare's list hides an expired token (measured by us, 8 October 2026), and v1's code says that it still counts towards 500. So sluis deletes expired tokens by the ids in its record of mints, and only those with its prefix. An entry stays until the token is deleted.
- A pass compares the record with Cloudflare's list more often than the shortest lifetime, to find a token made just before a crash.
- The caps on mints and on live tokens hold ([REQ-EXCH-022](/requirements/exch/#REQ-EXCH-022)).

### When something is away

Without sluis or without Cloudflare's API there is no new token, and tokens that are out work until their end. R2 keys are still signed while Cloudflare's API is down. An administrator of the account can always make a token in the dashboard.

### To stop everything

1. Delete the issuing token at Cloudflare.
2. Delete the tokens with sluis's prefix. We have not measured whether step 1 ends them.
3. After a theft, delete **every token that you do not know,** and check the members of the account.
4. Roll the R2 parent keys one by one (0107).

Removing a target stops new tokens when a configuration without it loads. The configuration loads as a whole: removing a target that a rule of `policy` still names, or tightening the limits so that a target that is still there no longer fits, refuses the **whole** new configuration, and the old one stays in force. So a rule and its target, or a limit and its target, change in the same change.

### What this replaces

- In 0025, the **prototype token** as a kind of target, and `MinterBounds` as the place of the installation's targets. Every target of the installation is an `InstallationMinterTarget`.
- 0107 uses the same kind for its R2 targets.

## Consequences

- **Whoever steals the issuing token has the whole account.** The floor and the limits are kept by sluis and not by Cloudflare. They stop a wrong configuration, not a thief. Tokens that the thief makes can have any name and no end.
- Whoever can change the targets can give any right inside the limits. Whoever can change the limits can give any right above the floor.
- A program that cannot ask sluis needs a standing token made by hand.
- REQ-EXCH-013 and REQ-EXCH-017 change with the build.

## Roads not taken

- **Prototype tokens, as in v1.** A second copy that drifts and needs the strongest token at each change.
- **Levels of tokens that make tokens, one for each area.** By the reports they cannot be made, and by our measurement they would not be limited to an area.
- **Narrow standing tokens instead of an issuer.** Long-lived secrets in several places.
- **One Cloudflare account for each area.** A real limit, but a zone lives in one account.

## Follow-ups

- Open: **the member test.** Are tokens made with a limited member's token limited too? If so, one such member makes the issuing token.
- Open: whether the issuing token can give another token a new value and use it, and whether an expired token counts towards 500.
- Open: whether a tenant's own account follows the same rule, with the rights in `MinterTarget`.
- Build ([#816](https://github.com/truvity/sluis/issues/816), [#1011](https://github.com/truvity/sluis/issues/1011)): the kind, the adapter, the checks, the record of mints, the clean-up and the audit facts.
