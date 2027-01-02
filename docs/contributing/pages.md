---
title: Pages and writing style
description: How a page of the sluis site marks what is built and decided, where a page lives, how big its diagrams may be, and how it is written.
status: page
sidebar:
  order: 5
---

The pages on this site describe the design of sluis v2: what it is meant to be. A page is not a promise that the thing is released: [What works](/what-works/) says what is. The [writing style](#writing-style) below holds for everything in the repository, commit messages included.

## Where a page lives

Docs live next to the thing they describe: the format of the decision records is in `docs/decisions/`, the format of the requirements in `docs/requirements/`, and a page about a part of sluis sits in that part's section of the site. When the thing changes, its docs change in the same pull request.

A fact is stated once, on the page that owns it, and the other pages link there ([Design principles](/principles/), [How we design](/contributing/design/#state-each-rule-once)). The owner of a fact is the repository that owns the thing:

| Repository | Owns |
|---|---|
| [atoom](https://github.com/opwerm/atoom) | Ports, drivers, blocks and kits: the store API and its loading, configuration documents, the card driver, driver packaging and conformance, the policy bundle, and the mechanics of sealing, signing and export |
| [audit](https://github.com/truvity/audit) | The audit log, its records and classes, meters, the writer, witness, indexer and reader, the audit front and `audit verify` |
| [session](https://github.com/truvity/session) | Browser sessions for websites |
| sluis (this repository) | Actors, boundaries and tenants, issuers, tokens and claims, sign-in, clients, workload identity, grants, integrations, the exchange for resource clients, KV, the add-ons, its installations and release train, and its console |

A page here says what sluis adds as a host or a consumer and links the owner's page. A link to another repository is an absolute URL on its default branch: `https://github.com/truvity/<repo>/blob/master/<path>` for audit and session, `https://github.com/opwerm/atoom/blob/master/<path>` for atoom and `https://github.com/opwerm/sluis/blob/main/<path>` for sluis. Where the owner has no page yet, link the record or its plan and write "Open:" with what is missing; never invent a page. Estate details (who runs what where) are not written here at all. The terms of the model are defined once in [`docs/glossary.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/docs/glossary.yaml) and shown at [the vocabulary](/concepts/). The words that sluis shares with [ritueel](https://ritueel.id) are in `docs/shared-terms.yaml`, one wording in both repositories with one owner for each word: change a word you own there and in ritueel's copy together, and never edit the wording of a word the other product owns (`just check-shared-terms` compares the file with the pinned copy in `third_party/ritueel/`, offline). State the design as plain fact and link the decision record for the reasoning; history stays in git and the records. v1 behaviour is described only on the [v1 parity checklist](/features/).

### Moving a page

Moving or renaming a page needs a line in the `redirects` map of `site/astro.config.mjs` in the same pull request, pointing at the final page. Without it the old address becomes a 404, and a link on another site breaks. Check after the deploy that the old address answers 301 to the new one ([After every deploy](/contributing/tools/#after-every-deploy)). A decision record that is merged or renumbered is recorded in `docs/decisions/renumbered.json` instead, and the redirects follow from it ([Changing a decision](/contributing/decisions/#changing-a-decision)).

### Home pages

The first screen of the home page says what sluis is, who it is for, what state it is in, and where to go next, on one screen of a desktop. It says the state once. The reader's pain comes straight after it: what goes wrong for them today. What the project does about each pain, with an honest status for each (designed, built, planned), is on [Why sluis](/why/). Neither page opens with the architecture. Changes to the site's layout, home page, Worker or headers follow [Changing the site](/contributing/tools/#changing-the-site).

## Page format

Pages are Markdown (`.md`). A page is MDX (`.mdx`) only when it places components, which today is the home page (`docs/index.mdx`), [Why sluis](/why/) (`docs/why.mdx`) and the identity explorer (`docs/architecture/identity-explorer.mdx`). The reasons: `.md` renders readably on GitHub and in other tools, reviews stay text-only, and a broken component in `.mdx` breaks the whole build. Starlight's Markdown already has asides, code blocks, tables and links, so a page that wants any of those stays `.md`. `just check-mdx-pages` fails an `.mdx` file that imports no component or places none ("use .md: MDX only for pages that place components").

Pages have no "Edit page" link: the site publishes no link into the repository that holds these pages.

## Status

Every page has a required `status` in its front matter, checked in CI:

| Status | Badge | Use it for |
|---|---|---|
| `target` | Version 2: in test | A page that describes the design, none of it released. |
| `partial` | Version 2: in test | A page that describes the design, part of it released. |
| `page` | none | A page about the project itself, or a page that says the state of each thing itself. |

`target` and `partial` show one badge and one sentence, because one wording is true on every such page: sluis version 2 is in test, it runs but not yet for work you depend on, and the page may describe more than is released. What is released, what comes in the next release and what is planned is said on one page only, [What works](/what-works/). The sentence also starts the page in `llms.txt`. When a page and a [decision record](/decisions/) disagree, the record is the reasoning and the page is fixed.

## Asides

How settled a point is shows in how it is written:

- Plain prose is **decided**.
- `:::note[Proposed]` is for a point that is really undecided, and it links its open tracking issue.
- A proposed note with no issue is either written as plain text, when the point is decided, or deleted, when nothing needs it.
- A plain `:::note` or `:::caution` is a warning to the reader, not a status.

```md
:::note[Proposed]
Each node agent holds its own signing key ([#NNN](https://github.com/truvity/sluis/issues/NNN)).
:::
```

## Diagrams

Mermaid diagrams (a ```` ```mermaid ```` fence) are drawn at their natural size; a wide one scrolls in its box, and **Expand** opens it fullscreen with pan and zoom. A diagram that needs the zoom to be read is too big; keep it to a size a reader takes in at a glance:

- At most about 6 participants in a sequence diagram.
- Short labels, on nodes and on messages: a few words, not a sentence. Put the detail in the text beside the diagram.
- Split a big flow into several small diagrams, each with a heading and a line of prose.
- Prefer `flowchart LR` for a wide flowchart, with a few nodes per column, over `TB` with a long row.

## Writing style

Write for an engineer who has not followed the discussion.

### Plain and short

- Say the verdict first, then the reasons.
- Use plain words and short sentences. Prefer the active voice: "the writer seals the batch", not "the batch is sealed".
- Use a table to compare options, versions or numbers, not a paragraph.
- One idea per paragraph. Cut a word that adds nothing.

### Terms

- Write the product as a **core** and **add-ons** ([0044](/decisions/0044-sluis-is-a-core-and-add-ons/)). Do not call them building blocks, modules or phases; a step of the roadmap is a milestone.
- Use the names of the glossary and the registries. A driver, a port or a block that atoom owns is called by atoom's name.

### Dated and checkable

- Date every claim that can rot: a measurement, a version, a price, the state of an upstream project. "Measured 2026-10-31" lets the next reader judge it.
- Name the version of a tool or a standard when the claim depends on it.

### Instructions

- In guidance for people and agents, prefer soft wording ("prefer", "avoid") and say why. Keep "never" and "must" for the rules that have no exception, such as secrets and the public-content rules.
- Write steps as numbered lists in the imperative.

### Files

- Use the `.yaml` extension for YAML files, not `.yml`. The exceptions are the file names a tool requires: `.github/ISSUE_TEMPLATE/config.yml` and `.yarnrc.yml`. `just check-yaml-ext` checks it.
- After an edit, reflow the paragraph you changed so it keeps the wrapping the file already uses.
- Text files use LF line endings; `.gitattributes` enforces it.
