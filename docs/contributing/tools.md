---
title: Tools, checks and verification
description: Where the sluis tools come from, which recipe runs a check, how to run commands from an agent shell, and when a result counts as verified.
status: partial
sidebar:
  order: 2
---

## Tools come from devbox

Every tool the repository uses is pinned in `devbox.json`, at an exact version, and locked in `devbox.lock`. Run commands inside the devbox environment: `devbox shell`, or one command at a time with `devbox run -- <command>`.

- Pin exact versions, of tools and of the standards they implement. A range is not a pin.
- Prefer a pinned release binary over a container for a tool.
- Do not use testcontainers.

The sluis command is built, not pinned: `just build-cli` writes `bin/sluis` from this checkout, with the release build's version stamp. Inside devbox `bin/` is first on `PATH`, so `sluis version` runs that build. Before a build, `sluis` is `command not found` (exit 127). Only that recipe writes into `bin/`, and it writes only `sluis`, so no pinned tool is shadowed.

Entering the checkout can load that environment through direnv. The root `.envrc` runs `devbox generate direnv --print-envrc`; after `direnv allow` in your checkout, the shell gets the devbox environment, and `bin/` is on `PATH` there too. Run `direnv allow` yourself, once per worktree: an agent does not allow it for you.

## Standards first

Follow specifications and standards. Where a standard exists for a protocol, a format or an algorithm, do not invent one; a deliberate deviation from a standard needs a [decision record](/contributing/decisions/). Pin the version of the standard you follow, as you pin the version of a tool.

## Run the recipe, not the tool

The `Justfile` holds the recipes, and CI runs the same recipes. Run the recipe, not the bare tool underneath it: the recipe carries the flags, the order and the extra checks that CI applies.

| Recipe | What it checks |
|---|---|
| `just check` | Everything a pull request must pass: `check-rules`, `site-check`, `site-workers` and `console-check` |
| `just check-rules` | The repository rules, below, after a self-test of the checks |
| `just check-decisions` | The decision records: file names, the template's sections, the status, the index rows |
| `just check-requirements` | The requirements catalogue: schema, ids, statement and traceability rules |
| `just check-public` | Content that must not be public, in every tracked text file |
| `just check-yaml-ext` | YAML files use `.yaml` |
| `just units-check` | The systemd units: the committed files are what the generator makes, each keeps the sandbox baseline and its exposure score, and the page shows their memory limits ([The sandbox and the memory of a unit](/runtimes/bare-metal/#the-sandbox-and-the-memory-of-a-unit)). Part of `just check-code-go` |
| `just check-devbox-envs` | The small devbox environments of the CI jobs, in `.github/devbox/`, hold a part of `devbox.json` at the same versions. `just devbox-envs` makes them again |
| `just check-conflict-markers` | no tracked text file holds a committed conflict marker (a line that starts with seven `<` or seven `>` and a space) |
| `just check-licenses` | The licence rule for Rust: `cargo deny check licenses` over `Cargo.lock`, with the allow list in `deny.toml`. The `advisories` job runs it ([Advisories](#advisories)) |
| `just check-advisories` | The advisory gate: `govulncheck` over every Go module, `cargo audit` over every `Cargo.lock`, and `osv-scanner` over the lock files. Needs the network. Not part of `just check`; the `advisories` job (`advisories.yaml`) runs it ([Advisories](#advisories)) |
| `just check-mdx-pages` | Markdown everywhere: an `.mdx` file under `docs/` imports a component and places it ([Page format](/contributing/pages/#page-format)) |
| `just check-agent-links` | `AGENTS.md` exists, `CLAUDE.md` imports it, and every path that they and the skills point to exists |
| `just site-check` | The site: `site-lint`, `site-build`, `site-render` and `site-links` |
| `just site-lint` | Page descriptions and statuses, open-decision ids, and the requirements catalogue |
| `just site-build` | A strict site build: no warning and no broken internal link |
| `just site-links` | Every link in the built site, internal and external |
| `just site-render` | Every diagram is drawn, in light and dark mode |
| `just site-workers` | The Cloudflare Workers build with a fake KV id: the strict build for the Worker, `/v1/`, the headers and redirects checks, and `wrangler deploy --dry-run`. Part of `just check`; the `workers` job of `checks.yaml` runs it |
| `just site-test-worker` | The Worker's tests (`site/scripts/check-worker.mjs`): the status API, the webhook signature, the CI token rules and the KV write rules, with GitHub and KV faked. Part of `just site-workers` |
| `just console-check` | The pages of the console (`console/`): the generated types are current (`console-gen-check`), the linter, the types and the licences (`console-lint`), two builds with the same bytes (`console-build`), the unit tests, and every screen and action in Chromium against a fake server (`console-test`). The `console` job of `light.yaml` and `checks.yaml` runs it |

Read the recipe, and the workflow in `.github/workflows/` that calls it, to know what CI really runs. Build and test recipes for the code arrive with the code, and this table grows with them.

## Advisories

`just check-advisories` (the `advisories` job, defined once in `.github/workflows/advisories.yaml`; `checks.yaml` always runs it, on `main` and on `release/**` branches among others, and `checks` needs it; `light.yaml` runs it for a pull request that changes dependencies, and `light` then needs it to pass) fails on a known advisory that affects a dependency sluis ships ([REQ-SUPPLY-030](/requirements/supply/#REQ-SUPPLY-030)). The tools are pinned in `devbox.json` like the others: `govulncheck`, `cargo-audit`, `osv-scanner` and `cargo-deny`. The program that runs them is `tools/advisories/`.

- **What fails.** `govulncheck` (source mode) fails on a vulnerability whose function sluis calls, in every Go module. It runs twice, once for the default build and once with the build tag `atoom_card`, which holds [atoom's card driver](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/README.md) and is cgo: the second run needs `gcc`, `pkg-config` and `libpcsclite-dev` on the host (the `advisories` job installs them, and names the host's compiler in `SLUIS_ADVISORIES_CC` and `SLUIS_ADVISORIES_PKG_CONFIG`, because devbox sets `CC` to a compiler that does not search `/usr/include`), and fails when it cannot build. `osv-scanner` cannot stand in for it: its call analysis ignores build tags and calls tagged code not called. Locally, `just check-advisories -skip-card` leaves the card scan out and prints a warning. `cargo audit` fails on a vulnerability in any `Cargo.lock`; its warnings (unmaintained, unsound, yanked) are printed and do not fail. `osv-scanner` reads `go.mod`, `Cargo.lock`, `site/yarn.lock` and `console/yarn.lock`, and fails on anything it reports, except a Go vulnerability it says is not called; the gate prints how many of those it skipped, and fails when a lock file gets no result from it. The `golang.org/x/crypto` advisories that are skipped today wait for a bump, which Renovate opens. `cargo audit` is the Rust advisory check; `cargo deny` is used for licences only (`deny.toml` has no advisory section), so the two do not duplicate. The `deny` job of `checks.yaml` is the deny matrix of the local installation and has nothing to do with `cargo deny`. The three overlap, and one ignore entry covers every alias of an advisory.
- **The ignore list.** `tools/advisories/ignore.yaml` lists the exceptions: an advisory id, a reason, and an expiry date no more than 90 days ahead ([REQ-SUPPLY-034](/requirements/supply/#REQ-SUPPLY-034)). A past date fails the gate again, and an entry that no finding uses is reported. Fix the dependency first; an entry is for a fix that is not released yet, or for code that is shipped nowhere (a build tool, say), and the reason says which.
- **Why a green commit can turn red.** A new advisory is published without a commit in this repository. The job then fails on the next run, on `main`, on a `release/**` branch and on a pull request that changes dependencies alike. That is the gate working: bump the dependency (a `cargo update -p <crate> --precise <version>`, or a `resolutions` entry in `site/package.json` for a package that a tool pins exactly), or add a dated entry with a reason.
- **Databases.** `govulncheck` asks vuln.go.dev and `osv-scanner` asks api.osv.dev for the packages of the lock files, so neither keeps a database. `cargo audit` keeps the RustSec database in `~/.cargo/advisory-db`, which the job caches by ISO week and brings up to date before every scan.

## The site

The site is built from `docs/` and `site/` with Astro Starlight, and every page is prerendered into static files.

- `just site-dev` serves it on `http://localhost:4321` and reloads the page on each change; it runs `astro dev`.
- `just site-build` makes the strict build into `site/dist`, the same build CI checks.
- The [project status](/status/) page and `/data/repo.json` are built with the rest ([ADR 0014](/decisions/0014-the-site-is-static-on-cloudflare-workers/)). The page reads the v2 project board during the build, with the token in `GH_TOKEN` or `GITHUB_TOKEN`. Reading an organisation's project needs a token that may read it: locally, `GH_TOKEN=$(gh auth token) devbox run -- just check`. The `GITHUB_TOKEN` of GitHub Actions cannot read organisation projects, so `site.yaml` mints a short-lived read-only token from the `sluis-status` GitHub App instead (`actions/create-github-app-token`, with the repository variable `SLUIS_STATUS_APP_CLIENT_ID` and the secret `SLUIS_STATUS_APP_KEY`); a pull request build has neither, says "project data not available at build time" on the page and in its log, and does not fail. `site/scripts/check-repo-json.mjs` checks `/data/repo.json` against its schema, `site/public/data/repo.schema.json`, and against the records it is built from.

How the site is hosted is decided in [ADR 0014](/decisions/0014-the-site-is-static-on-cloudflare-workers/). `site.yaml` builds it for Cloudflare Workers and deploys it on every push to `main`, after its checks have passed. Nothing is published to GitHub Pages: the names `sluis.id` and `www.sluis.id` are custom domains of the Worker. The build has two targets, chosen by `SLUIS_TARGET` (`pages`, the default, or `workers`). They build the same pages.

- **Pages** is the plain static build. It writes `site/dist` and turns the renamed-page redirects of `astro.config.mjs` into meta-refresh pages. `just site-build` and the pull request checks use it; nothing deploys it. The name is historical.
- **Workers** goes through the `@astrojs/cloudflare` adapter and writes `site/dist/client`, the Worker's assets directory, with the Worker configuration, and turns the redirects into a `_redirects` file. Every docs page is prerendered, so Pagefind search keeps working. Only `/api/*` runs as Worker code: the [live status API](#the-live-status-api). The experimental route cache `cacheCloudflare()` stays off, because it bills static asset requests.
- `site/wrangler.jsonc` names the Worker `sluis-site`, a KV binding `STATUS` and the static assets. It holds no account id and no namespace id. The id of the KV namespace is the environment variable `SLUIS_STATUS_KV_ID`: Wrangler does not read variables in its configuration, so `site/scripts/set-kv-id.mjs` (`just site-kv-id`) writes the id into the configuration that the build generated, just before a deploy. Until then the build holds a placeholder id and cannot be deployed; `just site-workers` sets a fake one.
- `workers_dev` and `preview_urls` are off, for good. Wrangler turns both on by default, and each publishes a hostname that contains the operator's account subdomain. There is no preview per pull request for that reason ([ADR 0014](/decisions/0014-the-site-is-static-on-cloudflare-workers/)); a pull request is judged by `just site-workers` in CI, and you can serve the same build with `yarn wrangler dev` in `site/`.
- The adapter and Wrangler are pinned at releases at least two weeks old (see `site/package.json`). The adapter's Vite plugin is pinned to 1.64.0 in `resolutions` so that it brings that Wrangler and no newer one, and `.yarnrc.yml` adds the `prismjs` package that the adapter imports without declaring, and five packages that Starlight asks Vite to pre-bundle through the wrong owner (without them a cold build warns, and the strict build fails). Drop them when an upgrade makes them unnecessary.
- `site/public/_headers` holds the Content-Security-Policy and the other security headers. Inline scripts are listed by hash, and `site/scripts/check-csp.mjs` (run by `check-built.sh`) fails when a page runs one that is not listed, or a listed one is gone, and prints the hashes to paste. The site loads nothing from outside except Cloudflare Web Analytics, which the CDN injects at the edge (privacy-first, no cookies, pinned by an integrity hash): `script-src` names `https://static.cloudflareinsights.com` and `connect-src` names `https://cloudflareinsights.com`, and the check fails on any other external host. Two further exceptions are written in the file: `style-src` keeps `'unsafe-inline'` for the style attributes of Starlight and Mermaid, and `/v1/*` has its own policy with inline scripts, because MkDocs Material emits a different one on almost every page.
- **The deploy** is the `deploy-workers` job of `.github/workflows/site.yaml`. It runs on a push to `main` and on a manual run from `main`, after the `build` job has passed, and never on a pull request. The `build` job makes the strict build for the Worker, with the v1 documentation under `/v1/` and a `build.json` stamp with the commit, checks and renders it, and hands the output on as an artifact. The deploy job builds nothing: it writes the KV id into the Worker configuration of that output, from a secret that only this job can read, and runs `just site-deploy`, which is `yarn wrangler deploy` in `site/`. What is deployed is what was checked. Deploys never overlap: a deploy waits for the one that is running, and a newer one replaces a deploy that is still waiting.
- The job runs in the GitHub environment `cloudflare`. The environment allows deployments from `main` only, and has no required reviewers. It holds three secrets:

  | Secret | Value |
  |---|---|
  | `CLOUDFLARE_API_TOKEN` | A Cloudflare API token limited to deploying this one Worker, with an expiry |
  | `CLOUDFLARE_ACCOUNT_ID` | The identifier of that account |
  | `SLUIS_STATUS_KV_ID` | The id of the KV namespace for the `STATUS` binding |

  The maintainer creates the token and rotates it before it expires; a deploy that fails with an authentication error is the sign that it has. The token is long-lived; it cannot create or delete Workers, and only `main` can read it. The job gives each secret to the one step that needs it, and checks first that all three are set, without printing them. GitHub masks a secret's value in the log, and no step prints the KV id or the account id. The status page data comes from the `sluis-status` GitHub App, as in the `build` job.
- Security headers and redirects are files in the repository, and the Worker, its KV namespace and the routes of the domain are declared in the operator's own infrastructure code, outside it. The deploy uploads a new version of the Worker and changes none of them. `just site-workers` and every pull request check hold no Cloudflare credential.

## The live status API

The [project status](/status/) page shows live issue figures and the checks on `main`, read by the site's Worker ([ADR 0014](/decisions/0014-the-site-is-static-on-cloudflare-workers/)). The Worker is `site/src/worker/`, a plain module that `wrangler deploy` bundles; it has no Astro server in it. `wrangler.jsonc` runs it first for `/api/*` only, so a static page never invokes it.

| Route | What it does |
|---|---|
| `GET /api/status` | The live status as JSON: per milestone the issue figures, the open issues and the build-time requirement and decision counts, the latest run of each workflow on `main`, and the coverage and conformance summaries. `cache-control: public, max-age=60`; 503 until the first refresh |
| `GET /api/status/live/` | The data part of the status page as HTML, drawn by `site/src/lib/status-html.ts`, the renderer the build uses for the snapshot. The page's script (`site/src/scripts/status-live.ts`) swaps it in; when it cannot, the snapshot stays and the page says so with its time |
| `POST /api/hooks/github` | A webhook delivery from the `sluis-status` GitHub App. The Worker checks `X-Hub-Signature-256` against the webhook secret, answers at once and refreshes the board in the background |
| `POST /api/ci` | A summary from a CI run on `main`: `{"coverage": {"percent": 81.5}}`, `{"conformance": {"passing": 3, "total": 4}}` or both. Authenticated by the run's GitHub Actions OIDC token, pinned to the audience `https://sluis.id/api/ci`, the repository, `refs/heads/main` and the workflows listed in `site/src/worker/verify.ts`; no secret is stored for it |

- **The data** is two documents in the KV namespace `STATUS`: `board` (the project board and the runs on `main`) and `ci` (the summaries). The Worker joins the board with the `/data/repo.json` of the same deployment, read from the static assets.
- **Refreshes** come from webhooks within seconds, and from a cron every 15 minutes that catches missed deliveries. A refresh reads the board with GraphQL and the runs with a conditional request, and writes KV only when the content changed or the stored copy is more than an hour old. Each document stops writing for the rest of the UTC day at its cap (800 for `board`, 100 for `ci`), inside the Free plan's 1,000 writes a day.
- **Secrets.** The Worker reads GitHub as the read-only `sluis-status` App: its client id (`GITHUB_APP_CLIENT_ID`) and private key (`GITHUB_APP_PRIVATE_KEY`, the PKCS#1 PEM that GitHub issues), and checks webhooks with `GITHUB_WEBHOOK_SECRET`. The deploy job uploads all three with each version (`wrangler deploy --secrets-file`) from the repository variable `SLUIS_STATUS_APP_CLIENT_ID`, the secret `SLUIS_STATUS_APP_KEY` and the `cloudflare` environment's secret `SLUIS_STATUS_WEBHOOK_SECRET`. Nobody runs `wrangler secret put`; rotating a secret is changing it in GitHub and running the Site workflow. Without the webhook secret, `/api/hooks/github` answers 503 and the cron alone refreshes.
- **The webhook** is set on the App by the maintainer: the URL `https://sluis.id/api/hooks/github`, content type `application/json`, the same secret as `SLUIS_STATUS_WEBHOOK_SECRET`, and the events Issues, Label, Projects v2 item and Workflow run. The App's permissions stay read-only: issues, organisation projects, actions, checks and metadata.
- **Locally**, `just site-test-worker` runs the tests. To see the Worker, run `just site-workers`, put a document into the local KV with `yarn wrangler kv key put --local --config dist/client/wrangler.json --binding STATUS board --path <file>` in `site/`, then `yarn wrangler dev` there.

## Changing the site

These rules hold for a change to the site itself: the layout, the home page, the Worker, the headers. A change to the text of a page follows [Pages and writing style](/contributing/pages/). The `site-change` skill (`.claude/skills/site-change/SKILL.md`) is the checklist.

- **HSTS is one-way.** The domain is a custom domain of the Worker with `ssl: strict` and DNSSEC, and it serves `Strict-Transport-Security` for one year with `includeSubDomains` and `preload`. The domain is submitted to the browsers' preload list. Never lower the header, never shorten `max-age`, and never serve a name of the domain over plain HTTP.
- **The Content-Security-Policy is exact.** It is the one in `site/public/_headers`, described under [The site](#the-site): `'self'` plus exactly the two hosts of Cloudflare Web Analytics, `https://static.cloudflareinsights.com` in `script-src` and `https://cloudflareinsights.com` in `connect-src`, and the inline scripts by hash. Do not widen it to make something work; change the something.
- **No remote assets.** No remote font, script, image or style. Use inline SVG, and embed icons: CC0 icons (simple-icons) are inlined and used nominatively, to name a product and not to imply an endorsement. `site/scripts/check-csp.mjs` fails on any other external host.
- **Moving a page** needs a line in the `redirects` map of `site/astro.config.mjs` (it becomes a 301 in the Worker's `_redirects` file) in the same pull request, pointing at the final page so nothing chains. After the deploy, check that the old URL answers 301 to the new one ([After every deploy](#after-every-deploy)).
- **Link checking is bounded.** `just site-links` runs lychee with `-v`, so a stall names its URL, under `timeout --foreground 240` and at most three tries; `lychee.toml` bounds each request (`timeout`, `max_retries`, `max_redirects`). A host that loops on redirects (`www.rfc-editor.org` does) is excluded there, with a dated comment saying why. lychee sends one request for a 5xx, so `just site-links` checks the links of external hosts that failed on a 5xx, a network error or a timeout again (after 15 s, then 45 s) and `site/scripts/links-report.mjs` judges the result by `SLUIS_LINKS_MODE`. In `lenient` mode (the Light workflow sets it for a pull request, the Checks workflow for the merge queue) a 5xx, a network error or a timeout from an external host that persists is a warning, reported and not failing. In `strict` mode (a push to `main` or a `release/**` branch, and the default on your machine) only a 5xx from `github.com` or `raw.githubusercontent.com` is a warning, so a host that is gone is noticed. In both modes a 4xx (a 404, a 410) and every internal link fail. `just site-test-links` tests that judgement on fake reports, with no network; 5xx results are not kept in the lychee cache. A CI job that runs far past its usual time is a finding, not bad luck: cancel one run to read its log, find the URL it stalled on, fix the bound or the exclusion, then run again.
- **A strict build fails on one warning.** `site/scripts/strict-build.sh` fails on any warning. A slow external fetch can raise one (fonts in the v1 documentation build did). Retry that one failure, and only that one; keep strict mode for everything else. Do not turn the check off to get a green run.
- **Do not re-run an old pull request run to pick up a fix.** A re-run uses the merge commit the first run made, and so the old configuration. After a fix lands on `main`, a stuck pull request needs a fresh push or a rebuilt branch ([When `main` has moved on](/contributing/workflow/#when-main-has-moved-on)).
- **See the change, do not assume it.** Build with `just site-build`, serve `site/dist` (`python3 -m http.server -d site/dist`), and take screenshots with headless Chrome at desktop width (1440 px) and phone width (390 px), in light and dark (`site/scripts/check-render.mjs` shows how to emulate `prefers-color-scheme`). Look at them and fix what is off before you open the pull request, and give the screenshot paths in the report. Nothing scrolls sideways at 375 px.
- **The home page says what sluis is, then starts from the reader's pain** ([Pages and writing style](/contributing/pages/#home-pages)).

### After every deploy

The merge to `main` starts the `deploy-workers` job of the `Site` workflow; wait for it to pass, then check the live site with `curl`, and say what you ran:

1. A page answers 200: `curl -sSI https://sluis.id/`.
2. A moved page answers 301 with the new address in `location`.
3. The headers are intact: `strict-transport-security` is `max-age=31536000; includeSubDomains; preload`, and `content-security-policy` is the one in `site/public/_headers`.
4. The status API answers: `curl -sS https://sluis.id/api/status` is JSON with 200, or 503 with `retry-after` until the first refresh.
5. The webhook refuses an unsigned delivery: `curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://sluis.id/api/hooks/github` prints `401`. A `503` means the webhook secret did not reach the Worker, and is a finding.

## Which code jobs run

`.github/workflows/light.yaml` has these code jobs: `code-go-checks`, `code-go-tests` (two parts), `code-tools` and `code-rust`. A job runs only when the change holds a file that it can depend on; `tools/ci/changed-jobs.sh` decides and writes the reason in the log of the job `changes`.

It also has the job `advisories` ([Advisories](#advisories)), which runs on a pull request alone, and only when the script answers `deps`:

- **What counts.** A manifest or a lock file anywhere (`go.mod`, `go.sum`, `go.work*`, `Cargo.toml`, `Cargo.lock`, `package.json`, `yarn.lock`, `package-lock.json`, `pnpm-lock.yaml`), `rust-toolchain.toml`, `devbox.json` and `devbox.lock`, and the check itself: the `Justfile`, `tools/advisories/`, `advisories.yaml`, `deny.toml`, `osv-scanner.toml` and `.cargo/audit.toml`.
- **A file it does not know** does not count, unlike for the code jobs: a lock file cannot be recognised by its name. Add a new kind of lock file to `judge_deps` in the script; `go test ./tools/ci` fails when `tools/advisories` scans one that the script misses.
- **In doubt it runs** too: a pull request whose base cannot be read, or with no changed file.

The job `restore-smokes` runs the [backup, restore and lost-node smokes](/contributing/local-harness/) on the local installation, about 20 minutes, so that a broken restore is found before the merge. It too runs on a pull request alone (on `main` and on `release/**` branches Checks runs them), and only when the script answers `restore`:

- **What counts.** The actors `key`, `store` and `exporter`, their drivers, the kits and contracts that these, the CLI and the smoke programs are built of, the schemas of the key plan, the backup plan, the boundary and the bootstrap file, `deploy/local/`, `tests/installations/local/` (with the identity provider), `tests/e2e/person/`, the harness programs they use, the recipes, the versions of the dependencies and toolchains, `light.yaml` and the script itself.
- **What does not.** Pages, the website, the other actors and their drivers, other workflows, and other tests and tools. The script names each of them.
- **In doubt it runs:** a file that neither list of `judge_restore` names, a base that cannot be read, a change with no file. `go test ./tools/ci` fails when a program under these smokes is built of a file that would not run them.

And it has the job `conformance`, the [OpenID conformance suite](/standards/conformance/#what-is-released) (`conformance.yaml`). The script has no say in it: it runs in every run, and `light` needs it to pass.

The tests of the main Go module are the slowest check, so they run beside the contracts and the lint, in two parts:

- **The jobs.** `code-go-checks` runs `just check-code-go-checks`. `code-go-tests` runs `just check-code-go-tests 1` and `just check-code-go-tests 2`. On your machine `just check-code-go` still runs everything, one step after another.
- **The two parts** are made by `tools/ci/go-test-part.sh` from `go list ./...`. A new package runs in part 2 by itself.
- **Large packages** are shared between the parts by the names of their tests: part 1 runs the names that the script's `cut` matches, and part 2 runs all the others. A new test needs nothing.
- **When a part gets slow,** change the lists or the `cut` in the script. `go test ./tools/ci` checks that every package and every test is still in exactly one part.

How `changed-jobs.sh` decides:

- **In doubt a job runs.** The script lists what cannot affect a job, so a new folder runs all the code jobs and `restore-smokes` until it is listed. A run by hand, a base it cannot read and a change to what the jobs run with (the `light.yaml` workflow, the actions, `tools/ci/`, the `Justfile`, the devbox files, the Rust toolchain) run them too.
- **What it compares with.** A pull request: its base. A push to `main`: the newest commit of `main` whose run passed, so that a job which failed runs again until it passes.
- **Every night** everything runs on `main`, whatever changed.
- **A new input.** When a test or a crate starts to read a file outside its own folder, `go test ./tools/ci` fails until the script runs that job for it.

To ask about a change yourself: `git diff --name-only <base> | bash tools/ci/changed-jobs.sh --files`.

## The build cache of the code jobs

The jobs `code-go-checks`, `code-go-tests` and `code-rust` of `.github/workflows/light.yaml` start from the Go and Cargo files of an earlier run on `main`. The cache makes a build quicker and decides nothing: every test of a job that runs does run (`-count=1`), and a run of `code-rust` on `main` compiles the whole Cargo workspace. A job that does not run saves nothing, so the cache of its last run stays. After a green run on `main` the job `caches` keeps the newest copy in GitHub's cache of each job, operating system and architecture (and of each leg of the preview build, and of the caches `release` and `smokes` of Checks) and removes the older ones. The Rust toolchain is not in these caches: it installs in seconds.

GitHub keeps 10 GB of caches for a repository. `tools/workflows/cache_rules_test.go` names every job that saves one, with its size, and holds the sum at 8.5 GB or less; a new cache is added there with the minutes it saves, and one that saves less than a minute is not worth having. Outside `light.yaml`, Checks keeps `smokes` (also restored by `smokes-browser`, `deny`, `smokes-certificate`, `os-containers` and the job `conformance` of Light) and `release` (also restored by a candidate rehearsal), Preview keeps its Rust and Go build output, and the advisory check the RustSec database. A job that restores the Go module cache empties it first (`tools/ci/archive.sh clear ~/go/pkg/mod`): `setup-devbox` has already put the Go toolchain there, read-only, and the restore would fail on it.

- **Where it is.** On our own runners, an archive on the runner's disk, written by each green run on `main` (`tools/ci/archive.sh`). On every runner, a copy in GitHub's cache, written once a day. The steps are in `.github/actions/build-cache/`.
- **Who may write it.** Only a run on `main`. A job of a pull request can reach the runner's disk, so the archive there is not trusted by itself: `main` keeps its SHA-256 in GitHub's cache, where a pull request cannot replace it, and a job checks the archive against it before it unpacks one file.
- **Without a cache** a job is slower and does the same. A missing or damaged archive is a line in the log, not a failure.
- **What Cargo compiles.** Cargo compares file times, and a checkout makes every file new. `tools/ci/source-times.sh` compares contents with the build on `main`, and gives the old time to the files that are the same. On a pull request Cargo then compiles the changed crates and the crates that use them.
- **Releases** do not use this cache.

`go test ./tools/ci` tests the scripts of `tools/ci/`.

## Local work

- Work in a fresh clone, or a worktree off `origin/main`, under your own scratch area ([Branches and pull requests](/contributing/workflow/)). Never work inside someone else's checkout, and never run a command in a checkout that is not yours.
- Run the narrow recipes while you work: `just check-rules`, `just site-lint` and `just site-build`, and `just check-actors`, `just check-examples` and `just check-installations` where the change touches them. Rely on GitHub CI for the rest.
- Cargo does not install the Rust toolchain by itself (`devbox.json` sets `RUSTUP_AUTO_INSTALL=0`). The recipes that run cargo install the pinned toolchain first (`just rust-toolchain`, a check of a fraction of a second once it is there). In a new worktree, run `devbox run -- just rust-toolchain` once before a bare `devbox run -- cargo ...`. If a build says `detected conflict` or a component is missing, the same recipe names what is missing, removes the half-made toolchain and installs it again; do not copy `.devbox/virtenv/rustup` from another worktree.
- If `just` is not on `PATH`, run it through devbox: `devbox run -c <dir> -- just <recipe>`.
- If `yarn` fails with `EXDEV` in a scratch area, set `YARN_GLOBAL_FOLDER` to a folder on the same filesystem as the checkout.
- Never print a token, a password or a secret. Read a credential file at run time, from the command that needs it, and do not echo it.
- A deletion that a safety check refuses is left to the maintainer: report the exact command, and do not work around the check.

## Commands from an agent shell

An AI agent's shell may reset its working directory between calls, so a `cd` in one call is gone in the next. Use absolute paths:

- `git -C /abs/path/to/worktree status`, `go -C /abs/path ...`, `cargo --manifest-path /abs/path/Cargo.toml ...`;
- or `cd /abs/path && devbox run -- just check` as one command.

Never run `go mod init`, `go get` or `cargo init` outside the repository: in the wrong directory they create or change a module that is not this one.

## Hardware tokens

Tests that use a hardware token, a smart card or a security key use dedicated test devices only, never a device someone uses for real work. Select the test device by its reader and its serial number, never by "the first one found", and reset it to its factory state when the test is done. A serial number is not written into the repository.

### The card driver against a real YubiKey

`.github/workflows/hardware.yaml` runs one test, `TestRealCard` of `drivers/key/yubikey-piv`, against a YubiKey in an external test board. A person starts it, from `main`; no pull request, push or schedule can.

1. Register the board's runner for one job, which gives its one-time label.
2. `gh workflow run hardware.yaml --ref main -f runner=sluis-hw-<8 hex digits> -f reader='<reader of the test key>' -f serial=<serial of the test key>`

All three inputs are required. `reader` is the exact PC/SC reader name, such as `Yubico YubiKey OTP+FIDO+CCID 00 00`: letters, digits, spaces and `._+()[]/-`, at most 127. The run connects to that reader only, so other keys in the board's readers are not touched. `serial` is checked against the key in that reader and never chooses one. Both are checked before anything is asked of the key and before any PIN.

**Finding the reader's name.** Name a reader that does not exist: the refusal lists the names there are, and no card is connected to.

```sh
sudo /usr/libexec/sluis/drivers/key/yubikey-piv check --environment development --reader none
```

The run uses a card service of its own (below), which may number the readers differently from the board's: the two digit pairs at the end of a name are an index, not a property of the key. A run with a name its card service does not know is refused the same way, and its log lists the names it sees. Check the name again after keys are added, removed or moved.

GitHub's runners build the test and an archive for the board (`deploy/boards/hardware-build.sh`), and try the archive with no card. The board checks its SHA-256 and runs it (`deploy/boards/hardware-run.sh`), as an ordinary user. The card driver needs a `pcscd`, so the archive brings one, which runs for the job only and as that user. No smart-card service of the board may hold the key.

**The key must be a test key.** The test makes keys in the PIV slots below, and nothing else on the key changes: no PIN, PUK or management key, no certificate, not the attestation slot `f9`.

| Slot | Purpose | Algorithm |
|---|---|---|
| `9a` | `token-signing` | ES384 |
| `9c` | `x509-intermediate` | ES384 |
| `9d` | `wrapping` | ECDH-P384 |
| `82` | `ssh-user` | ES384 |
| `83` | `ssh-host` | ES384 |
| `84` | `audit-log` | ES256 |
| `85` | `release-signing` | ES384 |
| `86` | `workload-issuer` | ES384 |
| `87` | `pin-release` | ES384 |
| `88` | `token-signing-rs256` | RS256 |

- **What the key must be:** firmware 5.7 or later, the factory PIN and the factory management key. An empty slot gets a key; a key that an earlier run made is used again. A key of another kind in one of the slots fails the test and is not replaced.
- **What the test refuses:** a run that names no reader, a reader that is not there, a key with another serial than the one that was named, a key with fewer than three PIN attempts left, and a key that the factory PIN does not open. The PIN is sent once, so a wrong key loses one attempt. It also refuses to run in CI unless the run was started by hand by this workflow.
- **The keys stay on the test key.** This is the one exception to the reset above: the board has no tool for it, and the next run adopts the keys, which is a part of the test. Reset the key before you use it for anything else.
- **What it covers:** the check of the key and its attestations, making or adopting each key, one signature or key agreement with each key, checked outside the driver, the refusal of a second user while the driver holds the key, and a restart that starts locked, adopts the same keys and signs after the unlock.
- **What it does not cover:** a wrong PIN, a blocked PIN, a touch, a key that is unplugged while the driver holds it, the PIN release between two boards, key@ in front of the driver, the hardening of the process, and the `pcscd` and the units of a real board.

## When a result counts

- Measure before you fix. Find the cause in numbers or in a log line before you change anything.
- Read what a tool printed, not only its exit code. A tool can exit 0 and say it did nothing.
- A green check that tests nothing is not green. A check that finds nothing to check, an empty list of files or an empty sweep, fails rather than passes.
- Say what you ran, with the command and its result. Plausible output that nobody ran is not a contribution.
