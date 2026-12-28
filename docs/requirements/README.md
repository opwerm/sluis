# sluis requirements

This directory is the source of truth for what sluis v2 must do. Each requirement is one clause with one
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) keyword and one testable behaviour. The files are YAML; the website
generates its pages from them and test tools read the same data.

| File | Content |
|---|---|
| `index.yaml` | The vocabularies, the areas and the gap keys. The only place that declares them. |
| `<area>.yaml` | The requirements of one area, named by the lower-case area code (`authn.yaml`). |
| `archive/<area>.yaml` | The withdrawn rows of an area, or the whole file of a retired area (see "Ids" and "What moved"). |
| `standards.yaml` | The standards register as data: the ids (`ST-nn`, `NC-nn`) that records cite. |
| `attestations.yaml` | The records of manual checks: who checked a requirement, when, and what (see "Attestations"). |
| `requirements.schema.json` | JSON Schema 2020-12 for `index.yaml`, every area file and `attestations.yaml`. Objects are closed. |

## What the build makes from it

- [sluis.id/requirements/](https://sluis.id/requirements/): counts, the areas, and one table of all records with a filter by area,
  level, status, source and runtime.
- `/requirements/<area>/`: one page per area, with standards, features, decisions and verification for each record. The withdrawn rows of the archive follow the live rows under their own heading.
- `/requirements/matrix/`: requirement to standard, issue or feature, and verification, and back.
- `/requirements/coverage/`: statistics, MUST records without a conformance suite or test vectors, open records by decision,
  and register rows that no requirement cites.
- `/requirements.json`: every record flattened, with the `evidence` the build found for it (the tagged tests and the attestations). Test tools in any language read this file and nothing else.
- [sluis.id/status/](https://sluis.id/status/): the records per milestone, with the evidence-backed count beside done and partial.

`just site-lint` checks the files (`site/scripts/check-requirements.mjs`): the schema, one keyword per statement and a level that matches
it, unique ids, a verification for every MUST, known standards and open decisions, and a scan for ticket keys and private names.
It also computes the coverage figure that the [conformance page](../standards/conformance.md) shows: the requirements, and the MUSTs,
whose verification includes a conformance suite or test vectors. The page holds no number: the site build draws the table from the catalogue (`site/src/remark-coverage.mjs`), and the lint prints the same figures in its summary.

## Ids

An id is `REQ-<AREA>-<nnn>`, for example `REQ-AUTHN-002`.

- It is stable and never reused. Ids are not renumbered when records are added, split or withdrawn, so a link or a test name keeps working.
- The area prefix equals the `area` field and the file it sits in.
- A longer record that is cut into clauses keeps its id for the first clause. Each further clause gets the next free id in the same area
  and `split_from: <original id>`. Clauses sit next to their parent in the file, so ids are not always in order.
- A rule that moves to another area is withdrawn in its old area and written as a new record in its new area, because the area prefix equals the file. The old record's `superseded_by` names the new one. The data model and the store moved to `DATA` this way (decisions [0004](../decisions/0004-the-data-model.md) and [0005](../decisions/0005-the-store.md)).
- Records are not merged and never deleted. A record that no longer applies gets `status: withdrawn` and `superseded_by: [ids]`. A record about a subject that moved to another product (root custody moved to ritueel; the audit log moved to audit) gets `status: withdrawn` and `moved_to` instead.
- **Archive.** A withdrawn row keeps its full text, so withdrawn rows leave the live file. An area whose records are all withdrawn is **retired**: `retired: true` in `index.yaml`, its file is `archive/<area>.yaml`, and the site leaves it out of the area lists. An area that also has live records names an `archive:` file in `index.yaml` (`archive/<area>.yaml`) and moves its withdrawn rows there. In both cases the ids keep resolving for tags, citations and links, and the counts stay the same. `just site-lint` refuses a retired area with a record that is not withdrawn, a retired area whose file is outside `archive/`, and an archive file with a record that is not withdrawn.
- A test may keep its `verifies:` tag on a row that moved to audit until the code moves too. The lint accepts that evidence, and an attestation, on such a row without a warning.

## Milestones

A record's `milestone` is the milestone of the [roadmap](../roadmap.md) in which its work is done. The slug is the key in `index.yaml`; the board option is the name that `index.yaml` maps it to, and the status page lists the options in the order of the board. The product is a core and add-ons ([0044](../decisions/0044-sluis-is-a-core-and-add-ons.md), [0048](../decisions/0048-product-apis-take-the-identity-providers-tokens.md)); a milestone is a step of delivery, and a layer is a part of the product. The milestone `customer-identity` keeps its name, because the board option carries it, and it is not a layer.

| Slug | Board option | Layer | What belongs to it |
|---|---|---|---|
| `core` | Core | core | What every installation needs: the actors and flows, the hosts of atoom's blocks (store, key), policy, KV, built before parity (with its External Secrets facade, built with the first installation that moves its secrets, ADR 0075), the security hardening, and the local, boards, Lambda and Kubernetes installations with release management. |
| `customer-identity` | Customer identity | core | The exchange of a token of the trusted context realm, or of any other subject, for a sluis token for a resource client, with policy on the facts of the subject token (ADR 0048, ADR 0051). A sluis token never carries customer, org or product, and no customer signs in to sluis. Not the cancelled broker. |
| `quota` | Quota | core | Usage evidence and meters (ADR 0046); sluis has no quota limit and no limit check (ADR 0067). Usage records are audit's. Not an allowance or a balance. |
| `parity` | Parity | core | What v1 does and the core does not yet: integrations, clients, the console, backup and restore, what sluis emits to audit. Re-planned after the core and customer identity. |
| `pki-ssh-db` | PKI, SSH and database | add-on | The certificate, SSH and database add-on: the intermediate hand-off, certificate profiles, SSH certificates, database client certificates. |
| `backlog` | Backlog | not scheduled | Superseded designs that stay for the record, and later drivers and features. |

The board may still carry earlier option names. Until it is renamed, `just check-requirements` warns, with a board at hand, that an option is missing, and the status page puts the records of a missing option under "Unassigned".

## What moved

The areas below changed home or shape. Ids are kept everywhere, so a link or a tag keeps working.

| Area | What it is now |
|---|---|
| `AUDIT` | "Audit: what sluis emits and embeds". The audit log is [audit's](https://github.com/truvity/audit/blob/master/docs/requirements/README.md) now. Fourteen rows stay live, the ones audit marks `owner: sluis`: REQ-AUDIT-019, 078, 079, 081, 122, 123, 159, 160, 165, 180, 181, 182, 184 and 185. Every other row is `withdrawn` with `moved_to` audit's file, in `archive/audit.yaml`; its tests keep their tags here until the code moves. |
| `QUOTA` | "Limits": usage evidence and meters ([0046](../decisions/0046-limits-on-the-request-path-and-usage-in-audit.md)), and the rule that sluis has no quota limit ([0067](../decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota.md)). The withdrawn rows (allowance, balances, the usage stream, the limit check) are in `archive/quota.yaml`. |
| `SECRETS`, `VAULT` | Retired: all rows withdrawn, files in `archive/`. |
| `ACCT`, `REG` | Not retired, because a few rows are live (a planned claims rule, the e-mail notifier, two done rows on factor changes). Their withdrawn rows are in `archive/acct.yaml` and `archive/reg.yaml`. |
| `SESS` | The code stays `SESS`, because tests carry the ids. The title is "Sign-in sessions, refresh and logout" and the actor is `signin`. The executable is still named `session` until a planned step renames it; paths such as `actors/session/` follow the executable. |

## Record fields

| Field | Rule |
|---|---|
| `statement` | One sentence ending in a period with exactly one of MUST, MUST NOT, SHOULD, SHOULD NOT, MAY. Names a role (sluis, an operator, a relying party), never a person or a company. |
| `rationale` | One sentence ending in a period. |
| `level` | MUST, SHOULD or MAY; equals the class of the keyword (MUST NOT counts as MUST). |
| `source` | Where the requirement comes from (not the storage class of ADR 0004), a category: `v1-parity`, `stakeholder-ciam`, `stakeholder-integrator`, `security-review`, `design-decision`, `standard`. |
| `status` | `done` (implemented, and a test that carries the record's id proves it: see "How a test names a requirement"), `planned` (an agreed feature or design covers it), `partial` (the plan is weaker), `open` (needs a decision or has no plan), `out-of-scope` (a boundary kept as a refusal), `withdrawn`. |
| `runtimes` | `all`, or a list of `bare-metal`, `serverless`, `kubernetes`. |
| `standards` | `{id, section, depth}`: an id from `standards.yaml`, the section, and `Full` or `Partial`. |
| `features` | Optional: `parity` (part of v1 parity, no single issue) or `design` (specified, no issue yet). Issue numbers go in `issues`, never here. |
| `milestone` | The Product milestone of the record: a key of `milestones` in `index.yaml` (`core`, `customer-identity`, `quota`, `parity`, `pki-ssh-db`, `backlog`; see [Milestones](#milestones)), which maps it to the name of an option of the board's `Product milestone` field. Required for every live record (a record that is not `withdrawn`): the switch below is on. The slugs are tags that rows carry, so they stay when the roadmap changes its names. |
| `issues` | Optional: the numbers of the truvity/sluis issues that deliver the record, for example `[915]`. Unique positive integers, at least one when present. They are the work; the `milestone` is where the record belongs. `just check-requirements` warns when a board is at hand and none of the issues is in the record's milestone. |
| `tests` | Optional: the repository paths of the files that hold the tests, for example `[core/authn/authorize_test.go]`, as an index for the reader. Each path is relative to the repository root, names an existing file, and the file names the record's id. What counts as evidence is the tag, not this list. |
| `actors` | Optional: the actors that implement the record, by their names in the [actor registry](../architecture/actors.yaml), for example `[policy]`. Each must be an actor whose requirement areas include the record's area; `just check-actors` checks it. A withdrawn record keeps no `actors`. |
| `verification` | `{kind, ref}`; `kind` is `conformance-suite`, `test-vectors`, `integration-test` or `manual`. Every MUST needs at least one. |
| `gap` | Required for an `open` or `partial` record: a key of `gaps` in `index.yaml` that says what is missing. |
| `manual_reason` | Required for a MUST verified by manual review only; forbidden otherwise. |
| `superseded_by` | A `withdrawn` record needs this or `moved_to`: the ids of the records that replace it. |
| `moved_to` | A `withdrawn` record that moved to another product: the URL of the truvity/ritueel issue that carries it, or the URL of [audit's requirements file](https://github.com/truvity/audit/blob/master/docs/requirements/audit.yaml), optionally with `#REQ-AUDIT-nnn` (the id is the same there). The site shows "Moved to ritueel" or "Moved to audit". |

## How a test names a requirement

A test that proves a requirement carries its id in a **tag**, one rule for Go and for Rust: the id follows `verifies:` in the comment block directly above the test function (no blank line between them).

```go
// verifies: REQ-AUTHN-002
func TestAuthorizeRefusesPlainChallenges(t *testing.T) { /* send code_challenge_method=plain, expect invalid_request */ }
```

```rust
/// verifies: REQ-AUTHN-002, REQ-AUTHN-003
#[tokio::test]
async fn authorize_refuses_plain_challenges() { /* ... */ }
```

- Several ids go in one tag, separated by commas. The tag is for the test that fails when the behaviour breaks; a test that only touches the behaviour does not carry it.
- A table-driven Go test whose cases prove different records names the id at the start of the case, in a string literal that begins `REQ-...-nnn/`. That is the same tag, on that line, in exactly three places inside the test function: the first argument of `t.Run` (`t.Run("REQ-AUTHN-002/plain_method", ...)`), the key of a map of cases, or the `name:` field of a struct of cases. The same string in a `t.Fatalf`, `t.Log` or any other string, or outside the test function, is not a tag.
- A Go test function named `TestREQ_AUTHN_002_...` is read as a tag too. This and the case name are the spellings that tests used before the comment tag; write new tests with the comment.
- Rust: `#[test]`, `#[tokio::test]`, `#[rstest]` and `#[test_case]` count. The doc comment (`///`) goes above or between the attributes.
- The comment line must start with `verifies:` (after `//` or `///`); "no longer verifies:" in a sentence is not a tag. A Go test is `func TestXxx(t *testing.T)`.
- An id that is only mentioned (in a comment inside a body, in an assertion message, in the doc of a function that is not a test) is not a tag, and a test with no tag is ignored.
- **A test that CI does not run is no evidence.** The collector leaves out Rust tests with `#[ignore]` (on either side of `#[test]`) and Rust tests behind a `#[cfg(...)]` other than `cfg(test)`, on the test or on its module (or `#![cfg(...)]` on the file); Go files whose `//go:build` line is not satisfied by the tags CI runs with (`sluis_test`, on Linux; `atoom_card` is not one of them); and Go tests whose first statement is an unconditional `t.Skip`.
- **Smoke programs have no tag form.** A program under `tests/e2e/` or a `main` with `harness = false` is not a `#[test]` or a `func TestXxx(t *testing.T)`, and it does not run in CI. A requirement that only such a smoke proves stays `partial` with `gap: smoke-not-in-ci` ("covered only by a smoke that does not run in CI", declared in `index.yaml`), and becomes `done` in the pull request that adds a test CI runs.

`site/scripts/collect-evidence.mjs` scans `actors/`, `cli/`, `drivers/`, `kits/`, `sdk/`, `tests/` and `tools/` (Go `*_test.go` files and Rust files; `testdata/`, `target/` and `node_modules/` are skipped) and writes the evidence map `REQ id -> [file:line test]`. `site/scripts/collect-evidence.mjs --out evidence.json` prints it. The status page and `/requirements.json` use the same map.

## Evidence and status

`just check-requirements` judges the status against the evidence (the tagged tests, and the attestations below):

| Rule | Result |
|---|---|
| A `done` record lacks evidence for any one of its verification kinds | error (L21). A test kind (`conformance-suite`, `test-vectors`, `integration-test`) needs a tagged test; `manual` needs an attestation. A record verified by `[integration-test, manual]` needs both. |
| A planned, open or withdrawn record has evidence | warning that names it: the status is behind the tests (L21). A `partial` record, and an `out-of-scope` one whose refusal is tested, may have evidence. |
| A tag names an id the catalogue lacks | error (L21) |
| A `partial` or `open` record has no `gap:` | error, as before (L15) |
| `milestone:` names a key `index.yaml` does not declare | error (L20) |
| A live record has no `milestone:` | error (L20) |
| A record names a milestone and none of its issues is in it on the board | warning (L20); needs the board: `--board <file>` (JSON of `{options, issues: [{number, milestone}]}`), or `GH_TOKEN`/`GITHUB_TOKEN` to read the project as the status page does. Without either the check says so and skips this comparison. |

**The switch.** `MILESTONE_REQUIRED` at the top of `site/scripts/check-requirements.mjs` is `true`: every live record names its milestone, and a missing one is an error. `--require-milestone` forces it on whatever the constant says.

## Attestations

A requirement verified by manual review has no test to tag. It counts as evidenced when `attestations.yaml` holds an entry for it:

```yaml
schema: 1
attestations:
  - req: REQ-EXAMPLE-001
    by: <commit e-mail of the person who checked>
    on: "2026-11-04"
    checked: "The sign-in page was read against the record in the browser and in the text-only view."
```

`req` is a live record that has a `manual` verification; `by` is the commit e-mail of the person who checked, the address on their commits to this public repository (the maintainer's or a reviewer's own; a noreply address where they use one), never a login; `on` is the UTC date; `checked` is one sentence on what was checked. `agent_run: true` is optional and says that an agent ran the check; `by` is then the person who stands behind it and accepts what the agent reports, not the person who typed the commands. Leave it out when the person ran the check; it is never `false`. An entry for a record without a manual verification, for an unknown record, or dated in the future is an error. An attestation is not renewed by itself: when the behaviour changes, the pull request that changes it adds a new entry or moves the record back.

## Adding a requirement

1. Pick the area and the next free number in it. Never reuse an id, not even of a withdrawn record.
2. Write one clause: one keyword, one behaviour, one sentence. If you want to write "and" between two behaviours, write two records.
3. Fill the traceability: the standards it implements (`section` when `depth` is `Full`), the issues that deliver it (`issues`; `features: [design]`
   when there is none yet), and how it is verified. A MUST needs a verification.
4. Set the `milestone`. Set the status honestly. A new record is `done` only when its verifying test, tagged with `verifies:`, lands in the same pull request; the evidence check enforces it (see "Marking a requirement done" in the [contributing page](../contributing/decisions.md#marking-a-requirement-done)). An `open` or `partial` record names a `gap` key; an undecided point it waits for is an issue in `issues`.
5. Keep it public. No names of people or companies, no tickets, no addresses, no mention of any private infrastructure; the lint scans for them.
6. Run `devbox run -- just check`. The pages and `requirements.json` are generated, never committed.

To add an area, declare it in `index.yaml` (`areas`), create `<area>.yaml` with `schema: 1`, `area` and `requirements`, and keep the file name equal to the lower-case code.
