# 0079 — The GitHub reconciler also manages a closed list of organisation settings

**Status:** Proposed
**Date:** 2026-12-21

Proposal: [issue #2119](https://github.com/truvity/sluis/issues/2119).

## Context

[0026](/decisions/0026-reconcilers/) limits a reconciler to membership. Its roads not taken give the reason: managing settings widens what the vendor credential may do and what a bug can break.

An installation that runs a GitHub organisation keeps the organisation's settings in code beside its membership. Replacing the tools that manage that organisation needs the settings as well as the membership, or a second tool keeps managing half of it.

## Decision

- **The GitHub reconciler also manages the organisation settings on one closed list,** and no others. A setting that is not on the list is not managed; a new setting needs a new record.
- **A setting change goes through the same dry run and the same held changes as a membership change** ([0026](/decisions/0026-reconcilers/)). A setting that cannot be read is never treated as unset.
- **The list:**
  - member privileges: the default repository permission; whether members may create repositories (public, private, internal) or Pages sites (public, private); whether members may fork private repositories; whether a web commit needs a sign-off;
  - projects: whether the organisation and its repositories may have projects;
  - defaults for a new repository: the dependency graph, Dependabot alerts and security updates, the advanced security features, secret scanning and its push protection;
  - the organisation's Actions policy: which actions are allowed, for which repositories, whether an action must be pinned to a commit, the default permissions of a workflow token, and whether a workflow may approve a pull request.
- **Not on the list:** repositories and their settings, branch protection and rulesets, a team's own settings, apps, secrets and variables, webhooks and billing.
- **An installation declares which of the listed settings it manages.** The connection of an installation that manages none keeps the narrower, membership-only permission.

This record partly supersedes [0026](/decisions/0026-reconcilers/): the rule that a reconciler manages membership only, for the GitHub reconciler. Every other part of 0026 stands.

## Consequences

- One place declares the organisation, its membership and its settings.
- The connection of an installation that manages settings holds the organisation administration permission, and a bug in the reconciler can change a setting as well as a member. The closed list, the dry run and the held changes bound that, and the narrower permission stays for installations that do not opt in.
- Each listed setting needs a declared value type and a test against a fake of the vendor.
- Drift in a managed setting is reported on the next pass and corrected under the same hold as a membership change.

## Roads not taken

- **Membership only, as 0026 is written.** The smallest credential; a second tool keeps managing the organisation, and two places declare one organisation.
- **Settings managed by infrastructure code outside sluis.** sluis stays small; the settings and the membership of one organisation are declared in two places.
- **Any setting the vendor interface exposes.** One rule and no list to keep; the credential is as wide as the vendor allows, and a change in the vendor interface changes what sluis can break.

## Follow-ups

- When this record is Accepted, 0026 takes the status `Accepted; partly superseded by 0079`.
- Open: where an installation declares the settings it manages ([#1220](https://github.com/truvity/sluis/issues/1220)).
