# Governance

This file says who decides what in sluis, how a decision is made and kept, and how releases are numbered.
It describes the project as it is today: one maintainer, a young v2 line, and a plan to tighten the rules before production use.

## Branches and versions

- **v2** is in this repository, [opwerm/sluis](https://github.com/opwerm/sluis), on `main`. It is built from scratch and shares no history with v1.
- **v1** is in [truvity/sluis](https://github.com/truvity/sluis), on `master`. It continues its agreed roadmap releases and takes fixes until it is switched off ([ADR 0001](docs/decisions/0001-v1-and-v2-lines.md)). Any other v1 feature needs a decision issue first. New feature requests target v2.
- v2 is built alongside v1 and has to reach parity with v1 as it is at cutover.
- v1 is supported until it is switched off after the last relying party has moved to v2. There is no fixed end date. See [ADR 0001](docs/decisions/0001-v1-and-v2-lines.md).
- New issues of v2 are opened in this repository, and issues of v1 in truvity/sluis. The earlier issues of both lines stay in truvity/sluis: there, an issue with the label `line:v1` is about v1, and one without it is about v2. The boards of the earlier issues are [sluis v2](https://github.com/orgs/truvity/projects/9) and [sluis v1](https://github.com/orgs/truvity/projects/10).
- At cutover `master` of truvity/sluis is renamed `v1`. Before the rename, workflow triggers, dependency-bot settings and rulesets there learn the new name.
- The releases of v2 are numbered `v0.x` and start at 0.1.0 ([ADR 0087](docs/decisions/0087-the-module-path-is-sluis-id-and-releases-restart-at-0-1-0.md)). Pre-releases are named `v0.x.y-alpha.N`; the one published before this rule is `v2.0.0-alpha.1`. The Go module path is `sluis.id`.
- **A published version is never reused, moved or deleted.** Module proxies cache every version they have seen, so reuse breaks checksums. A mistake is fixed by the next version.
- Published history is not rewritten, and released versions and their tags never are. The decision records and documentation were rewritten once, cleanly, by new commits on 2026-11-21; from then on records are append-only (see "Changing a decision" below).
- From 0.1.0 on, an update from one release to the next always works and keeps the stored data and the configuration.
- The interfaces for other programs are frozen from 1.0.0 on. Until then a minor release may change them, and other programs may need a change after an update; the CHANGELOG names each such change and carries an upgrade note. From 1.0.0 on, compatibility follows semantic versioning: a breaking change ships in a major release, and protocol contracts are checked for breaking changes.

## Roles

**Maintainer.** One person is the maintainer today. The maintainer decides scope, accepts ADRs, grants compatibility exceptions, merges and cuts releases.

**Reviewers.** Anyone may review a pull request. A review from a non-maintainer is welcome and is read, but it does not replace the maintainer's decision. Reviewers who work in a part of the code for a long time may be named as code owners when the rules tighten (see below).

**Review agent.** An AI agent that reviews pull requests adversarially. It reads the diff, looks for faults and missing tests, and reports findings on the pull request. It is read-only: it does not edit the branch, approve alone, merge or decide scope. It is a different agent from the one that wrote the change.

**Contributors.** Anyone who sends an issue or a pull request. See [CONTRIBUTING.md](CONTRIBUTING.md). A contributor may be a person or an AI agent working for a person. The person is responsible for the work.

## Scope

sluis issues credentials and brokers identity. It is not a general-purpose secrets engine (no dynamic secrets, leases or transit) and not a data-path proxy. Its KV core service holds static secrets under the same policy, keys and audit ([0047](docs/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns.md)).
New scope enters only through an ADR that names its owner, its boundary and its non-goals.
A change to the design model (the shape of components and how they depend on each other) also needs an ADR.

## How a decision is made

1. **Proposal.** Open an issue with the *Decision proposal* form. State the question, the context, the options with pros and cons, and the options you would not take. Label `status:needs-decision` is added.
2. **Discussion.** Comments on the issue. The maintainer may also discuss it internally. Internal discussion can hold material that must not be public, such as details of a private deployment.
3. **ADR pull request.** When the direction is clear, someone opens a pull request that adds `docs/decisions/NNNN-title.md` with status `Proposed`. It follows the [template](docs/decisions/0000-template.md), lists the roads not taken (one line each) and names its follow-ups with their issues. The order of work is in [Decision records](docs/contributing/decisions.md); the format and the status values are in the [decisions README](docs/decisions/README.md).
4. **Accepted.** A record is `Accepted` only when every part of it is decided. The maintainer merges it with status `Accepted`, and that merge is the decision. A record with a part still open is merged as `Proposed`, with the open part tracked in an issue the record links, and a later pull request sets it to `Accepted` once the part is decided. A rejected proposal is merged with status `Rejected`, so the reasoning is kept.
5. **Changing a decision.** The records were rewritten once, cleanly, so that each states the current design and stands alone; the earlier text stays in git history and the old addresses redirect. From that rewrite on, records are append-only: a new ADR supersedes the old one, the old status line says so (`Superseded by NNNN`, or `Accepted; amended by NNNN`), the old record moves to the archive, and a number is never reused. A decision lives in one repository: atoom, audit and session have their own records. The details are in the [decisions README](docs/decisions/README.md).

Small changes that follow existing ADRs need no proposal. A pull request is enough.

### From internal reasoning to a public ADR

Draft ADRs, research and stakeholder input are written in internal discussion first. They may name deployments, accounts, teams and people.
Only the final ADR is public. When the maintainer decides:

- the final ADR is written fresh for the public repository, not copied;
- it keeps the question, the options, the decision, the consequences and the roads not taken;
- it names no private deployment, account, hostname, ticket or person other than the maintainer, and uses neutral examples (`example.com`, `acme`);
- the internal draft is marked as decided and links to the public ADR.

Roadmap, features, architecture and decisions are public. Internal reasoning and per-deployment rollout notes are not.

## Review rules

**Now.** Every change to `main` goes through a pull request. The maintainer reviews it, and the review agent reviews it too. The maintainer merges when checks pass, and findings from the review agent are answered or fixed. Changes that touch keys, secrets, authorisation, PKI or audit also carry a short security note in the pull request: what could go wrong, and which test shows it does not.

**Agents.** An agent working for the maintainer may merge its own pull request when checks are green and review is done. It never decides scope, never merges another author's pull request, and never changes governance files without the maintainer.

**Later.** The rules tighten before sluis serves customers' infrastructure calls in production, and before 1.0 in production. The bar is:

- a `CODEOWNERS` file;
- two approvals on a pull request;
- a named security owner for security-sensitive paths;
- a long-term support line;
- an independent penetration test;
- FAPI certification where the profile claims it.

When a rule on this list takes effect, an ADR records the date and this file is updated in the same pull request. Rulesets on `main` follow once checks exist.

## Standards

Every standard sluis claims is listed in a register with a support level, the reason, how it is verified and the evidence. A deliberate deviation from a standard needs an ADR.

## Public repository hygiene

This repository is public. Code, docs, the CHANGELOG, tests, commit messages and pull requests name no real organisation account, hostname, cluster, ticket or secret path, and no person other than the maintainer. Use neutral examples.

## Changing these rules

Open a pull request that changes this file. The maintainer decides. A change that makes the rules looser needs an ADR.
