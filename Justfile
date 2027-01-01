# Recipes for the sluis.id website (Astro Starlight, source in site/, content in
# docs/). Run them inside the devbox shell (`devbox shell`, or `devbox run -- just <recipe>`).

set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Install the site's dependencies exactly as the lockfile says.
site-install:
    cd site && yarn install --immutable

# The site on http://localhost:4321 with live reload.
site-dev: site-install
    cd site && yarn dev

# A strict build into site/dist: no warnings, no broken internal link, and the
# built output has what it must (search index, Mermaid, llms.txt, the landing text).
site-build: site-install
    site/scripts/strict-build.sh
    site/scripts/check-built.sh site/dist

# a Proposed note that links its issue on every page in docs/, and the requirements
# registered open-decision ids on every page in docs/, and the requirements
# catalogue in docs/requirements/ (schema, statement rules, traceability, public safety).
site-lint: site-install check-requirements
    site/scripts/check-descriptions.mjs
    site/scripts/check-status.mjs

# The requirements catalogue in docs/requirements/: every file valid against
# requirements.schema.json (ids REQ-<AREA>-NNN), ids unique across files, and the
# statement, traceability and public-safety rules of the script's header.
check-requirements: site-install
    site/scripts/check-requirements.mjs

# Every link in the built site, internal and external (lychee.toml). Needs `just site-build`.
#
# lychee has been seen to run for ever without a line of output (2026-11-01, every run of
# the job for 20 minutes until its timeout), and `--no-progress` left nothing to say on
# which link. Each try is bounded to 4 minutes (a normal run takes well under one), is
# verbose so that the log names the link it stopped at, and a try that hit the bound is
# repeated, twice. A run that ends in lychee's own verdict (a dead link) is not repeated.
#
# lychee writes a JSON report and site/scripts/links-report.mjs judges it. lychee sends one
# request for a 5xx (its max_retries covers network errors and timeouts only, with a growing
# wait), so the links of an external host that failed on a 5xx, a network error or a timeout
# are checked again here, after 15 s and then 45 s. What still fails then depends on
# SLUIS_LINKS_MODE (strict when unset; the Light workflow sets lenient for a pull request and the
# Checks workflow for the merge queue; a push and the night are strict):
#   lenient: a 5xx, a network error or a timeout from an external host is a warning, reported
#            and not failing (kubernetes.io failed four pull requests on 2026-11-06 and passed
#            on a rerun);
#   strict:  a 5xx from github.com or raw.githubusercontent.com is a warning (those hosts
#            answered 504 to CI runners on 2026-11-05 for pages that loaded a moment later);
#            a 5xx from another host, a network error and a timeout fail.
# In both: a 4xx (a 404, a 410) and every internal link fail.
# A link answered with 429 is accepted (lychee.toml); links-report.mjs counts those and warns with
# the hosts, so that a throttle is seen, and never fails on them.
site-links:
    #!/usr/bin/env bash
    set -euo pipefail
    dir="$(mktemp -d)"
    trap 'rm -rf "$dir"' EXIT
    check() { # check <timeout s> <report> <input or option>...: lychee's exit status, 124 when it hit the bound
      local bound="$1" report="$2" rc=0
      shift 2
      timeout --foreground "$bound" lychee --config lychee.toml --root-dir "$PWD/site/dist" --no-progress -v --format json --output "$report" "$@" || rc=$?
      return "$rc"
    }
    for attempt in 1 2 3; do
      rc=0
      check 240 "$dir/r1.json" 'site/dist/**/*.html' || rc=$?
      if [ "$rc" -eq 124 ]; then
        echo "site-links: lychee did not finish in 240 s (try $attempt of 3)" >&2
        continue
      fi
      args=("$dir/r1.json" "$rc")
      last="$dir/r1.json"
      for round in 2 3; do
        site/scripts/links-report.mjs retry-urls "$last" > "$dir/urls$round.txt"
        [ -s "$dir/urls$round.txt" ] || break
        echo "site-links: checking $(wc -l < "$dir/urls$round.txt") links again after a server error, network error or timeout (round $round of 3)" >&2
        sleep $((round == 2 ? 15 : 45))
        rrc=0
        check 240 "$dir/r$round.json" --cache=false "$dir/urls$round.txt" || rrc=$?
        if [ "$rrc" -eq 124 ]; then
          echo "site-links: the repeated check did not finish in 240 s" >&2
          # a pull request judges what the rounds so far found; main does not let it pass
          [ "${SLUIS_LINKS_MODE:-strict}" = lenient ] && break
          exit 1
        fi
        args+=("$dir/r$round.json" "$rrc")
        # the next round repeats what is still a 5xx after the merge so far
        site/scripts/links-report.mjs merge "${args[@]}" > "$dir/m$round.json"
        last="$dir/m$round.json"
      done
      exec site/scripts/links-report.mjs judge "${args[@]}"
    done
    echo "site-links: lychee did not finish in 3 tries" >&2
    exit 1

# The self-test of the link check's judgement (site/scripts/links-report.test.mjs): a 404 on
# any host fails, a 504 on github.com warns, a 504 on another host fails in strict mode and
# warns in lenient mode, as do a network error and a timeout; an internal link always fails.
# Fake reports, no network, no lychee.
site-test-links:
    node --test site/scripts/links-report.test.mjs

# Open the built site in headless Chrome and assert that every Mermaid diagram is
# drawn (an <svg> in each pre.mermaid), the explorers' script ran and the console
# is clean, in light and dark mode. Needs Chrome or Chromium (CHROME, or
# google-chrome / chromium on PATH) and `just site-build`. Screenshots: pass a
# directory, `just site-render site/dist /tmp/shots`.
site-render dist='site/dist' shots='':
    site/scripts/check-render.mjs {{ dist }} {{ shots }}

# What a pull request must pass.
site-check: site-lint site-test-links site-build site-render site-links

# Refresh v1-src from the newest stable v1 release tag (or the tag given) and build
# the v1 documentation into site/dist/v1. The Site workflow picks the tag by the
# same rule (site/scripts/latest-v1-tag.sh). Needs python3, jq, curl.
site-v1 tag='':
    #!/usr/bin/env bash
    set -euo pipefail
    tag='{{ tag }}'
    v1=https://github.com/truvity/sluis # v1 and its tags stay there
    [ -n "$tag" ] || tag=$(site/scripts/latest-v1-tag.sh "$v1" | cut -d' ' -f1)
    echo "v1 documentation: $tag"
    git fetch --quiet --no-tags "$v1" "+refs/tags/$tag:refs/tags/$tag"
    rm -rf v1-src && mkdir v1-src
    git archive "$tag" | tar -x -C v1-src
    site/scripts/build-v1.sh v1-src site/dist
    site/scripts/check-built.sh site/dist

# Everything the Site workflow builds: the site and v1 under /v1/.
site-all: site-check site-v1

# The strict build for the Cloudflare Worker (ADR 0014), into site/dist/client. The KV id in it is a placeholder.
site-build-worker: site-install
    SLUIS_TARGET=workers site/scripts/strict-build.sh

# Put the KV id of SLUIS_STATUS_KV_ID into the Worker build, before a deploy.
site-kv-id:
    site/scripts/set-kv-id.mjs site/dist/client

# The Cloudflare Workers build (ADR 0014), as site.yaml makes it, and
# a dry-run deploy that uploads nothing and needs no Cloudflare credential: the strict
# build for the Worker into site/dist/client, v1 under /v1/ when v1-src holds a v1 tag
# (see site-v1), the build checks (headers, redirects, Git LFS), the Worker's tests and
# `wrangler deploy --dry-run` on the generated configuration, which bundles the Worker.
# The KV id is a fake one: the real id is a secret of the deploy environment.
site-workers: site-test-worker site-build-worker
    if [ -d v1-src ]; then site/scripts/build-v1.sh v1-src site/dist/client; fi
    site/scripts/check-built.sh site/dist/client
    SLUIS_STATUS_KV_ID=ffffffffffffffffffffffffffffffff site/scripts/set-kv-id.mjs site/dist/client
    cd site && WRANGLER_SEND_METRICS=false yarn wrangler deploy --dry-run

# The v1 documentation, from the checkout in v1-src, into a built site; and the checks of a built site.
site-build-v1 dist='site/dist':
    site/scripts/build-v1.sh v1-src {{ dist }}

site-check-built dist='site/dist':
    site/scripts/check-built.sh {{ dist }}

# The tests of the site's Worker (site/src/worker/: the status API, the webhook and CI
# checks, the KV write rules), in Node with GitHub and KV faked. No network, no credential.
site-test-worker: site-install
    site/scripts/check-worker.mjs

# Deploy the Workers build in site/dist/client to Cloudflare. Only the deploy job of
# site.yaml runs this, after `site-kv-id` with the real KV id in
# SLUIS_STATUS_KV_ID. Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID. `secrets` is
# a JSON file of Worker secrets to upload with the version (absolute path); the deploy job
# writes it from GitHub secrets and deletes it afterwards.
site-deploy secrets='':
    cd site && WRANGLER_SEND_METRICS=false yarn wrangler deploy {{ if secrets != '' { '--secrets-file ' + quote(secrets) } else { '' } }}

# Repository rules (tools/checks/). Each check fails when it finds nothing to check.

# Decision records in docs/decisions/: NNNN-kebab-case.md names, the template's
# fields and sections in order, a status the README allows, every road not taken
# with its pros, cons and reason, and a README index row per record with its status.
check-decisions:
    tools/checks/decisions.mjs

# Public content of every tracked text file: no account-id-shaped number other than
# a documented placeholder, no private key block, no well-known token prefix, and no
# term of the private deny-list (PUBLIC_CONTENT_DENYLIST, a repository secret; the
# check skips that part, saying so, when the variable is empty, and fails instead
# when REQUIRE_DENYLIST=true). No tracked file is over 1 MiB or a compiled executable.
check-public:
    tools/checks/public-content.mjs

# The same scan over the commit messages of BASE..HEAD (BASE defaults to origin/main)
# and the pull request title and body in PR_TITLE and PR_BODY. Not part of
# check-rules: on `main` itself the range is empty, and an empty sweep fails.
check-messages:
    tools/checks/public-messages.mjs

# The download commands of the trial's page name the newest version of CHANGELOG.md.
check-trial-version:
    tools/checks/trial-version.mjs

# YAML files use .yaml, except the names a tool requires (.github/ISSUE_TEMPLATE/config.yml, .yarnrc.yml).
check-yaml-ext:
    tools/checks/yaml-ext.mjs

# The small devbox environments of the CI jobs (.github/devbox/) hold a part of devbox.json at the same versions.
check-devbox-envs:
    tools/checks/devbox-envs.mjs

# Make the small devbox environments again, after a change to devbox.json or to the packages of a small one.
devbox-envs:
    tools/checks/devbox-envs.mjs --write

# No tracked text file holds a committed conflict marker (a line that starts with seven < or seven > and a space).
check-conflict-markers:
    tools/checks/conflict-markers.mjs

# Markdown everywhere; MDX only for a page that places components: every docs/**/*.mdx imports
# a component and places it ("Page format" in docs/contributing/pages.md).
check-mdx-pages:
    tools/checks/mdx-pages.mjs

# Every path that AGENTS.md, CLAUDE.md, .claude/skills/*/SKILL.md and .claude/agents/*.md
# point to exists. Fails when AGENTS.md is missing or CLAUDE.md does not import it.
check-agent-links:
    tools/checks/agent-links.mjs

# The actor registry, docs/architecture/actors.yaml: the four families, the credential holders, the
# ports, calls and egress, against the decision records that name actors, the identity explorer's
# roles, the requirement records' `actors:` and the generated tables on docs/reference/actors.md. Each
# actor has the GitHub label `actor:<name>` that the registry lists. A decision record that does not name
# an actor only warns; `--strict-adrs` makes it an error.
check-actors *args: site-install
    tools/checks/actors.mjs {{ args }}

# Rewrite the generated tables on docs/reference/actors.md from the registry.
actors-write: site-install
    tools/checks/actors.mjs --write

# The kind registry (docs/architecture/kinds.yaml), the key registry (docs/architecture/keys.yaml) and the
# actor registry against each other: one writer per kind except the declared self-scoped kinds, every writer
# and reader an actor, a time to live on every temp kind, no tenant scope on a config or secret kind, the AWS
# baseline of one symmetric key, four P-384 keys and the audit log's P-256 key, and the card slot plan without a collision.
# Every key purpose an actor uses is defined in keys.yaml with the ops it allows.
check-registries: site-install
    tools/checks/registries.mjs

# The generated pages, each a block between markers on a page with a hand-written introduction. The
# check fails while the block is stale; the -write recipe rewrites it. Links to decision records on the
# page are checked too: a record or heading that does not exist is an error.

# The vocabulary page, docs/concepts/index.md, from docs/glossary.yaml: the terms by category and the retired terms.
check-glossary-page: site-install
    tools/checks/glossary-page.mjs

# Rewrite the generated block of docs/concepts/index.md.
glossary-write: site-install
    tools/checks/glossary-page.mjs --write

# The go-writer fixture of truvity/audit (issue #2000): every file of third_party/audit/go-writer/ has the sha256 that
# third_party/audit/PIN records, the PIN lists no file the copy lacks, and it names truvity/audit, a full commit and the
# fixture's path. Offline: it never fetches audit (`audit-fixture-verify` does).
check-audit-fixture:
    tools/checks/audit-fixture.mjs

# Copy the go-writer fixture of truvity/audit at COMMIT (a full commit id) into third_party/audit/go-writer/ and write its PIN.
# Needs the network. Running it again at the same commit changes nothing.
audit-fixture-sync commit:
    tools/audit/fixture.sh sync {{ commit }}

# Fetch truvity/audit at the PIN's commit and fail when third_party/audit/go-writer/ or the PIN differs from it. Needs the network.
audit-fixture-verify:
    tools/audit/fixture.sh verify

# The terms shared with ritueel, docs/shared-terms.yaml: byte-identical to the pinned copy of ritueel's file
# (third_party/ritueel/), the copy against its sha256 in third_party/ritueel/PIN, the file's shape, and the
# shared words of docs/glossary.yaml against it. Offline: it never fetches ritueel.
check-shared-terms: site-install
    tools/checks/shared-terms.mjs

# The kinds page, docs/reference/kinds.md, from the kind registry: class, scope, treatment, profile, writer,
# readers, time to live, exportable, backed up, the layered groups and what is not data.
check-kinds-page: site-install
    tools/checks/kinds-page.mjs

# Rewrite the generated block of docs/reference/kinds.md.
kinds-write: site-install
    tools/checks/kinds-page.mjs --write

# The rules page, docs/reference/rules.md, from the kind registry (actor x kind x verb) and the actor registry (the call graph).
check-rules-page: site-install
    tools/checks/rules-page.mjs

# Rewrite the generated block of docs/reference/rules.md.
rules-write: site-install
    tools/checks/rules-page.mjs --write

# The keys page, docs/reference/keys.md, from the key registry and the actor registry: purposes per algorithm, the
# AWS baseline, the purposes enabled on use, the data keys and the board slot plan.
check-keys-page: site-install
    tools/checks/keys-page.mjs

# Rewrite the generated block of docs/reference/keys.md.
keys-write: site-install
    tools/checks/keys-page.mjs --write

# Rewrite every generated page of the registries (actors, vocabulary, kinds, rules, keys).
pages-write: actors-write glossary-write kinds-write rules-write keys-write

# An exception is a path exclude or skip_records rule of the glossary's `lint` section, a rule's
# context_allow, or `terms-allow: <id>` on the line or the line before it. `--quiet` prints the summary only.
# The retired terms of docs/glossary.yaml in the docs and the site content, in ERROR mode: a hit fails the run.
check-terms *args: site-install
    tools/checks/terms.mjs --error {{ args }}

# Example files shown on a page (a fenced block after `<!-- example: <path> -->` in docs/) equal
# the files themselves, such as the local installation's example install file.
check-examples:
    tools/checks/examples.mjs

# The example installations under tests/installations/: every upstream's `org` names a company
# boundary, the vocabulary file has the shape of docs/reference/vocabulary.md, and every grant name
# in a client's `requires`, a policy file, the links and the test vectors is declared in it.
check-installations: site-install
    tools/checks/installations.mjs

# The checks above against scratch repositories that must pass or must fail.
check-selftest: site-install
    tools/checks/selftest.mjs

# Every repository rule.
check-rules: check-selftest check-decisions check-requirements check-actors check-registries check-glossary-page check-shared-terms check-audit-fixture check-kinds-page check-rules-page check-keys-page check-terms check-examples check-installations check-public check-yaml-ext check-devbox-envs check-conflict-markers check-mdx-pages check-agent-links check-trial-version atoom-check

# Everything a pull request must pass.
check: check-rules site-check site-workers console-check

# The pages of the console: a static bundle (React, TypeScript), source in console/ (console/README.md).

# Install the packages exactly as console/yarn.lock says. No install script of a package runs (console/.yarnrc.yml).
console-install:
    cd console && yarn install --immutable

# Generate the types of the operator API from proto/sluis/console into console/src/gen.
console-gen: console-install
    cd console && yarn gen

# console-gen must leave no difference: the committed types are what the generator makes.
console-gen-check: console-gen
    git diff --exit-code -- console/src/gen
    @test -z "$(git ls-files --others --exclude-standard -- console/src/gen)" || { echo "console-gen-check: untracked generated files" >&2; exit 1; }

# The formatter, the linter, the types and the licences of the packages (`yarn format` in console/ repairs the first).
console-lint: console-install
    cd console && yarn lint
    cd console && yarn types
    cd console && yarn licences

# The bundle into console/dist, built twice into different folders: both must hold the same bytes.
console-build: console-install
    #!/usr/bin/env bash
    set -euo pipefail
    second=$(mktemp -d)
    trap 'rm -rf "$second"' EXIT
    cd console
    yarn build
    yarn build "$second/dist" >/dev/null
    diff -r dist "$second/dist" || { echo "console-build: two builds differ" >&2; exit 1; }

# The unit tests, and every screen and action in a headless Chromium against the fake server (console/fake), at 390 and 1440
# pixels, with the check for accessibility. The browser is $CHROME, or the one that Playwright keeps in ~/.cache.
console-test: console-build
    cd console && yarn test
    cd console && yarn test:browser

# The built pages on http://localhost:24680, with the fake server and made-up people behind them.
console-dev: console-build
    cd console && yarn fake

# A picture of every screen, light and dark, 390 and 1440 pixels wide: `just console-shots /tmp/shots`.
console-shots dir: console-build
    cd console && yarn shots "$(realpath -m '{{ dir }}')"

# Everything about the pages of the console.
console-check: console-gen-check console-lint console-test

# Code: the Go module (go.mod) and the Cargo workspace (Cargo.toml). CI runs `check-code`.

# Build every Go package.
go-build:
    go build ./...

# Build the sluis command-line tool into bin/sluis, with the flags and the version stamp of the release build
# (deploy/local/build.sh), so that `sluis` on PATH inside devbox is this checkout's code. SLUIS_VERSION sets the
# version; without it the build says 0.0.0-dev, as the release build does.
build-cli:
    mkdir -p bin
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X sluis.id/kits/go/version.Version=${SLUIS_VERSION:-0.0.0-dev}" -o bin/sluis ./cli/sluis

# Test every Go package with the race detector, uncached. The tag sluis_test adds the test seams (the name
# resolver of kits/go/rpc) that a normal build does not contain.
# The run is verbose so that a test that skips shows its `SKIP: <reason>` line in the log (a skip is not a pass).
# The lines of passing tests (RUN, PAUSE, CONT, NAME, PASS) are dropped, which keeps the output about as long as
# before; failures, skips, logs and the package lines stay. The exit status is that of go test.
go-test: go-test-main go-test-tools

# The tests of the main Go module (go.mod): the first part of `go-test`.
go-test-main: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    # With -race one package can come close to the 10 minutes Go allows by default. CI sets a longer limit of its own.
    export GOFLAGS="${GOFLAGS:--timeout=1200s}"
    go test -race -count=1 -v -tags sluis_test ./... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/'

# The tests of the packages tool and of the other Go modules: the second part of `go-test`.
go-test-tools: check-packages check-auditlog

# Run the Go fuzz targets of session's client parameters for a bounded time each (default 30 s): the authorization
# request's strings (scope, state, nonce, challenge, redirect_uri) and the token request's (code, verifier). `just go-test`
# already runs their seeds on every run.
go-fuzz-session time="30s":
    go test -tags sluis_test ./actors/session/internal/sessiond -run '^$' -fuzz '^FuzzAuthorizeParameters$' -fuzztime {{time}}
    go test -tags sluis_test ./actors/session/internal/sessiond -run '^$' -fuzz '^FuzzTokenParameters$' -fuzztime {{time}}

# Run the Go fuzz target of the wrap for a key pair for a bounded time (default 30 s): what the opening does with any octets.
# `just go-test` already runs its seeds on every run. The bound of the minimizer is needed: without it Go spends up to 60 s on making
# each new input shorter, and tries no other one meanwhile.
go-fuzz-wrap time="30s":
    go test -tags sluis_test ./actors/key/internal/wrap -run '^$' -fuzz '^FuzzOpenPair$' -fuzztime {{time}} -fuzzminimizetime 10x

# Lint the Go module, and the packages tool and the AuditLog renderer, which are modules of their own.
go-lint:
    golangci-lint run ./...
    cd tools/release/packages && golangci-lint run --config ../../../.golangci.yaml ./...
    cd tools/auditlog && golangci-lint run --config ../../.golangci.yaml ./...

# The two AuditLog documents of the local installation from their one source (issue #2000, "two kinds, one source"):
# tests/installations/local/audit/audit-log.yaml, in the shape of audit's kind (audit.config.v1alpha1, audit record 0023), renders
# audit-log.json beside it, the payload audit's writer reads, and tests/installations/local/config/audit-log.json, sluis's own kind,
# which sluis's writer, indexer, reader and policy read until audit's reader replaces them (audit plan step 3). Run it after the
# source changes. tools/auditlog is a module of its own, so audit's loader and the atoom release it is built on are in no other build.
auditlog-gen:
    go -C tools/auditlog run . -write

# The agreement check of the two AuditLog documents (in go-test): the rendered files are what the source renders; audit's own loader
# (github.com/truvity/audit/config, pinned in tools/auditlog/go.mod) takes the audit document, wrapped as a plain {kind, seq, payload}
# document in a config directory, with no signature and no key; sluis's schema and message take sluis's; and the two agree on the
# project, the lock mode, every log's kind, id and origin, and the scope, which is the boundary's name.
check-auditlog:
    go -C tools/auditlog vet ./...
    go -C tools/auditlog test -race -count=1 ./...

# Build the Cargo workspace.
rust-build: rust-toolchain
    cargo build --workspace

# Test the Cargo workspace.
rust-test: rust-toolchain
    cargo test --workspace

# Check each Rust package with a binary that a change since `base` can affect, alone: `cargo check --package P`, as the release
# builds it (`cargo zigbuild --package P`), so Cargo resolves the features of P without those a sibling would add. The packages
# are the ones whose directory holds a changed file, and all of them when the lock file, the toolchain or a crate below kits/rust
# changed (tools/release rust-changed). With nothing to check it says so.
rust-check-isolated base: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t pkgs < <(go run ./tools/release rust-changed -base "{{ base }}")
    if [ "${#pkgs[@]}" -eq 0 ]; then
        echo "rust-check-isolated: no Rust package with a binary is affected by the change"
        exit 0
    fi
    for p in "${pkgs[@]}"; do
        echo "rust-check-isolated: cargo check --package $p"
        cargo check --locked --package "$p"
    done

# One smoke test for each host that runs an atoom driver (github.com/opwerm/atoom, pinned: third_party/atoom/README.md), the tests named
# `the_atoom_driver_smoke_...` (Rust) and `TestAtoomDriverSmoke...` (Go): the host starts the driver behind sluis's guarded socket, with the
# process's own uid as the caller the host admits, and one round trip comes back. atoom's conformance kits for its drivers run in atoom's CI
# (decision D4 A of atoom's extraction: atoom is low level, sluis runs its product conformance, and a new atoom is the trigger to run that
# again, which every change of the pin does in CI). Hosts: source (file, credential), blob (fs, read-only fs), transport (spool), index
# (sqlite), store (rqlite, needs rqlited; and the in-memory engine behind store@'s guard), destination (directory), key (software; the card
# driver needs a card and has none here). `just check-code` runs the same tests inside `cargo test --workspace` and `go test`.
atoom-smoke: rust-toolchain rqlite-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    export SLUIS_REQUIRE_RQLITED=1
    echo "atoom-smoke: the Rust hosts"
    cargo test --locked --workspace -- the_atoom_driver_smoke_ --test-threads=4
    echo "atoom-smoke: the key host"
    go test -count=1 -tags sluis_test -run '^TestAtoomDriverSmoke' ./drivers/key/software/ ./drivers/exporter/s3/
    echo "atoom-smoke: done"

# Format check and Clippy over the Cargo workspace.
rust-lint: rust-toolchain rust-feature-guard
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# The test-only features must never be on a normal dependency edge: `test-identities` of sluis-kit (the name resolver
# seam) and `test-audit-timeout` of store (the limit of an emit). Only a dev-dependency may turn them on, so no product
# binary has them. `-e normal` leaves the dev edges out. An empty sweep is a failure: the tree must show sluis-kit and store.
rust-feature-guard: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    tree=$(cargo tree --workspace -e normal --prefix none -f '{p} [{f}]')
    for crate in sluis-kit store; do
        grep -q "^$crate v" <<<"$tree" || { echo "::error::cargo tree -e normal does not list $crate: the guard checked nothing" >&2; exit 1; }
    done
    for feature in test-identities test-audit-timeout; do
        if grep -n "$feature" <<<"$tree"; then
            echo "::error::the feature $feature is on a normal dependency edge" >&2
            exit 1
        fi
    done
    echo "rust-feature-guard: test-identities and test-audit-timeout are on no normal edge"

# The pinned rqlite release (v10.6.6) for the tests of the rqlite driver: the linux-amd64 and
# linux-arm64 archives from the GitHub release, verified against the SHA-256 written here, unpacked
# to .cache/rqlite/linux-<arch>/ (rqlited and rqlite). Idempotent: an archive that is there and
# verifies is not downloaded again. rqlite runs as a plain process, never in a container.
#
# The digests are the ones GitHub publishes for the release assets (MEASURED 2026-11-04, `gh release
# view v10.6.6 -R rqlite/rqlite --json assets`). The release has no checksum file of its own.
rqlite-fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    version=v10.6.6
    declare -A sums=(
        [amd64]=b0fdc2d526b03c0d933e27bf84f53d447791d1a6e331e74fa2013750bf621aba
        [arm64]=8da274ea338e156522c00ec63650c1a3cdd1db1c3dd127b43fe955f221009c21
    )
    dir=.cache/rqlite
    mkdir -p "$dir"
    for arch in amd64 arm64; do
        name="rqlite-$version-linux-$arch"
        archive="$dir/$name.tar.gz"
        if [ -x "$dir/linux-$arch/rqlited" ] && [ -f "$archive" ] \
            && echo "${sums[$arch]}  $archive" | sha256sum --check --status; then
            echo "rqlite-fetch: $arch is there"
            continue
        fi
        curl --fail --silent --show-error --location --retry 3 --output "$archive.part" \
            "https://github.com/rqlite/rqlite/releases/download/$version/$name.tar.gz"
        echo "${sums[$arch]}  $archive.part" | sha256sum --check --status \
            || { echo "::error::$name.tar.gz does not match its SHA-256" >&2; rm -f "$archive.part"; exit 1; }
        mv "$archive.part" "$archive"
        rm -rf "$dir/linux-$arch" "$dir/$name"
        tar -xzf "$archive" -C "$dir"
        mv "$dir/$name" "$dir/linux-$arch"
        [ -x "$dir/linux-$arch/rqlited" ] || { echo "::error::$name.tar.gz holds no rqlited" >&2; exit 1; }
        echo "rqlite-fetch: $arch fetched"
    done

# The OCSF toolkit and the schema it checks against, for `just ocsf-check` (REQ-AUDIT-100): a virtualenv with the schema
# compiler, the OCSF schema at the pinned commit compiled to one file, and the toolkit binary, all below .cache/ocsf and
# nothing installed globally. The pins, with their digests, are in tools/ocsf/pins.env and tools/ocsf/requirements.txt (pip
# runs with --require-hashes). Needs Python 3.14 or later (devbox has it), git, curl and network.
ocsf-fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    source tools/ocsf/pins.env
    dir=.cache/ocsf
    mkdir -p "$dir"
    # The schema compiler, hash-pinned, in a virtualenv of its own.
    if [ ! -x "$dir/venv/bin/ocsf-schema-compiler" ]; then
        rm -rf "$dir/venv"
        python3 -m venv "$dir/venv"
        "$dir/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes --no-deps --only-binary=:all: -r tools/ocsf/requirements.txt
    fi
    # The OCSF schema at the pinned commit, and its compiled form.
    if [ ! -f "$dir/schema/.pinned-$OCSF_SCHEMA_COMMIT" ]; then
        rm -rf "$dir/schema"
        git init -q "$dir/schema"
        git -C "$dir/schema" fetch -q --depth=1 https://github.com/ocsf/ocsf-schema.git "$OCSF_SCHEMA_COMMIT"
        git -C "$dir/schema" checkout -q FETCH_HEAD
        [ "$(git -C "$dir/schema" rev-parse HEAD)" = "$OCSF_SCHEMA_COMMIT" ] || { echo "::error::the OCSF schema is not at the pinned commit" >&2; exit 1; }
        grep -q "\"version\": \"$OCSF_SCHEMA_VERSION\"" "$dir/schema/version.json" || { echo "::error::the pinned commit is not OCSF $OCSF_SCHEMA_VERSION" >&2; exit 1; }
        touch "$dir/schema/.pinned-$OCSF_SCHEMA_COMMIT"
        rm -f "$dir/compiled.json"
    fi
    if [ ! -f "$dir/compiled.json" ]; then
        "$dir/venv/bin/ocsf-schema-compiler" "$dir/schema" > "$dir/compiled.json.part" 2> "$dir/compile.log" \
            || { cat "$dir/compile.log" >&2; exit 1; }
        [ "$(jq -r .version "$dir/compiled.json.part")" = "$OCSF_SCHEMA_VERSION" ] \
            || { echo "::error::the compiled schema is not OCSF $OCSF_SCHEMA_VERSION" >&2; exit 1; }
        mv "$dir/compiled.json.part" "$dir/compiled.json"
    fi
    # The toolkit, by the sha256 that GitHub publishes for the asset.
    case "$(uname -m)" in
        x86_64) arch=amd64; sum=$OCSF_TOOLKIT_SHA256_AMD64 ;;
        aarch64|arm64) arch=arm64; sum=$OCSF_TOOLKIT_SHA256_ARM64 ;;
        *) echo "::error::no OCSF toolkit pin for $(uname -m)" >&2; exit 1 ;;
    esac
    if [ ! -x "$dir/toolkit/ocsf-toolkit" ] || [ ! -f "$dir/toolkit/.pinned-$OCSF_TOOLKIT_VERSION-$arch" ]; then
        archive="$dir/ocsf-toolkit_${OCSF_TOOLKIT_VERSION}_linux_${arch}.tar.gz"
        curl --fail --silent --show-error --location --retry 3 --output "$archive.part" \
            "https://github.com/ocsf/ocsf-toolkit/releases/download/$OCSF_TOOLKIT_VERSION/$(basename "$archive")"
        echo "$sum  $archive.part" | sha256sum --check --status \
            || { echo "::error::$(basename "$archive") does not match its SHA-256" >&2; rm -f "$archive.part"; exit 1; }
        mv "$archive.part" "$archive"
        rm -rf "$dir/toolkit" "$dir/toolkit.part"
        mkdir "$dir/toolkit.part"
        tar -xzf "$archive" -C "$dir/toolkit.part" --strip-components=1
        [ -x "$dir/toolkit.part/ocsf-toolkit" ] || { echo "::error::the archive holds no ocsf-toolkit" >&2; exit 1; }
        touch "$dir/toolkit.part/.pinned-$OCSF_TOOLKIT_VERSION-$arch"
        mv "$dir/toolkit.part" "$dir/toolkit"
    fi
    echo "ocsf-fetch: OCSF $OCSF_SCHEMA_VERSION ($OCSF_SCHEMA_COMMIT), toolkit $OCSF_TOOLKIT_VERSION"

# The example record of every action of the table, checked by the OCSF toolkit against the pinned OCSF schema
# (REQ-AUDIT-100). Fails on any error finding: there is no list of tolerated findings (ADR 0030, "The OCSF attributes a class
# requires"). A record that is not valid OCSF is a bug in an emitter or in the table.
ocsf-check: ocsf-fetch
    SLUIS_REQUIRE_OCSF=1 SLUIS_OCSF_DIR="$PWD/.cache/ocsf" go test -count=1 -v ./tools/ocsf

# Every code check. It is three parts, which CI runs as jobs side by side (.github/workflows/light.yaml); a check belongs
# to exactly one of them, so that the three together are this recipe.
check-code: check-code-go check-code-tools check-code-rust

# The first part of `check-code`: contracts and registry drift, the Go lint and the tests of the main Go module. CI runs
# it as three jobs: `check-code-go-checks` and `check-code-go-tests` 1 and 2.
check-code-go: rust-toolchain rqlite-fetch check-code-go-checks
    SLUIS_REQUIRE_RQLITED=1 SLUIS_REQUIRE_SYSTEMD_ANALYZE=1 just go-test-main

# The tests of `check-code-go` in two parts, which together are `just go-test-main` (tools/ci/go-test-part.sh says how the
# tests are divided). ocsf-fetch, so that the test of tools/ocsf runs in its part too and does not skip.
check-code-go-tests part: rust-toolchain rqlite-fetch ocsf-fetch
    SLUIS_REQUIRE_RQLITED=1 SLUIS_REQUIRE_SYSTEMD_ANALYZE=1 SLUIS_REQUIRE_OCSF=1 bash tools/ci/go-test-part.sh {{part}}

# Everything of `check-code-go` but the tests: contracts and registry drift, and the Go lint. It needs no Rust toolchain.
# An empty sweep is a failure: the Go module must hold a package. The proto and registry steps run once their recipes exist.
check-code-go-checks:
    #!/usr/bin/env bash
    set -euo pipefail
    go_packages=$(go list ./... | wc -l)
    [ "$go_packages" -gt 0 ] || { echo "::error::go list ./... found no package" >&2; exit 1; }
    echo "$go_packages Go packages"
    for step in proto-check registry-check audit-check audit-compat config-schema-check config-schema-compat ocsf-check; do
        if just --summary | tr ' ' '\n' | grep -qx "$step"; then
            just "$step"
        else
            echo "SKIP: $step not yet defined"
        fi
    done
    just go-lint

# The second part of `check-code`: the tests of the other Go modules. It needs Go and no Rust toolchain.
check-code-tools:
    SLUIS_REQUIRE_RQLITED=1 just go-test-tools

# The third part of `check-code`: the Cargo workspace, which must hold a package.
check-code-rust: rust-toolchain rqlite-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    rust_packages=$(cargo metadata --format-version 1 --no-deps | jq '.workspace_members | length')
    [ "$rust_packages" -gt 0 ] || { echo "::error::cargo metadata found no workspace member" >&2; exit 1; }
    echo "$rust_packages Rust packages"
    # CI must run the rqlite driver's tests, never skip them for want of the binary (rqlite-fetch).
    SLUIS_REQUIRE_RQLITED=1 just rust-lint rust-test

# The advisory gate (REQ-SUPPLY-030), as the job of advisories.yaml runs it: govulncheck over every Go module
# (the default build, and the card driver with the tag atoom_card), cargo audit over every Cargo.lock and osv-scanner over
# the lock files (go.mod, Cargo.lock, site/yarn.lock, console/yarn.lock). It fails on a known advisory that affects us, unless
# tools/advisories/ignore.yaml lists it with a reason and an expiry date. Needs the network (vuln.go.dev, api.osv.dev, the
# RustSec database), and for the card build gcc, pkg-config and libpcsclite-dev on the host; `just check-advisories
# -skip-card` leaves that scan out and says so. `-only go` runs one scan of go, rust, osv.
check-advisories *args: rust-toolchain
    go run ./tools/advisories {{ args }}

# The licence rule for Rust (REQ-SUPPLY-045): `cargo deny check licenses` over Cargo.lock, with the allow list of deny.toml,
# which is the list on docs/reference/approved-libraries.md. About a second, no network. Go is not checked yet (a follow-up,
# see "The check" on that page). The job of advisories.yaml runs it.
check-licenses: rust-toolchain
    cargo deny --locked check licenses

# Registry codegen: the enforcement tables of the three registries (docs/architecture/actors.yaml,
# kinds.yaml and keys.yaml) as kits/go/registry/zz_registry.go and
# kits/rust/sluis-registry/src/generated.rs, and from kinds.yaml the declarations of atoom's state block, sluis's and audit's,
# with the descriptor set of the config messages (kits/rust/sluis-registry/declarations, ADR 0066; it runs `buf build`).
# Run it after a registry or a config message changes.
registry-gen:
    go run ./tools/gen/registry

# The generated registry files are current, and the uid list only grew. Fails while a generated file
# differs from the registries or is not committed. The uid list is compared with main's, which CI
# fetches first (a shallow checkout has no origin/main); a failed fetch fails the recipe, and only a main
# that has no uids.yaml yet makes the test print SKIP.
registry-check:
    #!/usr/bin/env bash
    set -euo pipefail
    just registry-gen
    paths="kits/go/registry/zz_registry.go kits/rust/sluis-registry/src/generated.rs kits/rust/sluis-registry/declarations"
    # shellcheck disable=SC2086
    git diff --exit-code -- $paths
    # shellcheck disable=SC2086
    [ -z "$(git ls-files --others --exclude-standard -- $paths)" ] || { echo "::error::a generated registry file is not committed" >&2; exit 1; }
    git rev-parse -q --verify refs/remotes/origin/main >/dev/null || git fetch -q --depth=1 origin main:refs/remotes/origin/main
    go test -count=1 -v -run 'TestUIDsAppendOnly' ./tools/gen/registry

# The audit action table (docs/architecture/audit-actions.yaml, ADR 0030): the JSON Schema of the audit records, one
# example record for each action, and the table with its schemas as Go and Rust code for the emitters.
# Run it after the table changes.
audit-gen:
    go run ./tools/gen/audit

# The files audit-gen makes are what the table makes, and the Go and Rust emitters read the same schemas the same way
# (REQ-AUDIT-114). Fails while a generated file differs from the table or is not committed.
audit-check:
    #!/usr/bin/env bash
    set -euo pipefail
    go run ./tools/gen/audit -check
    paths="kits/conformance/audit/schema kits/conformance/audit/action-vectors.json kits/go/audit/zz_table.go kits/rust/sluis-audit/src/generated.rs"
    # shellcheck disable=SC2086
    [ -z "$(git ls-files --others --exclude-standard -- $paths)" ] || { echo "::error::a generated audit file is not committed" >&2; exit 1; }

# The table does not remove or retype a member of unmapped.sluis against the table of the newest stable release tag of the same
# major version, or the newest pre-release before there is a stable one (tools/checks/baseline-tag.sh; REQ-AUDIT-119). With no release tag yet it says so and does not pass: a check that cannot run is
# reported as not run.
audit-compat:
    #!/usr/bin/env bash
    set -euo pipefail
    tag=$(tools/checks/baseline-tag.sh)
    if [ -z "$tag" ]; then
        echo "::notice::audit-compat: NOT RUN, there is no release tag yet to compare the table with"
        echo "audit-compat: NOT RUN, there is no release tag yet to compare the table with"
        exit 0
    fi
    old=$(mktemp)
    trap 'rm -f "$old"' EXIT
    git show "$tag:docs/architecture/audit-actions.yaml" > "$old"
    # Between two pre-releases nothing is promised (ADR 0013): against an alpha the findings are printed as a warning and do not
    # fail; against a stable release (v0.N.N) they fail the build.
    go run ./tools/gen/audit -against "$old" -tag "$tag"
    echo "audit-compat: done against $tag"

# The JSON Schema of the configuration files (ADR 0004, "Schemas are Protobuf"), generated from their Protobuf messages into
# schema/<name>/<version>/<name>.schema.json: the golden files that CI compares, the public identifiers of the schemas, and what
# every binary embeds. Run it after a message of tools/gen/configschema/schema.go (roots) changes. It runs `buf build`.
config-schema-gen:
    go run ./tools/gen/configschema

# The schemas are what the messages make (REQ-DATA-037): fails while a committed schema differs from the messages, no message
# makes a committed schema, or a generated schema is not committed.
config-schema-check:
    #!/usr/bin/env bash
    set -euo pipefail
    go run ./tools/gen/configschema -check
    [ -z "$(git ls-files --others --exclude-standard -- schema)" ] || { echo "::error::a generated schema is not committed" >&2; exit 1; }

# The published schemas do not change (REQ-DATA-040): against the schema directory of the newest stable release tag of the same
# major version (the newest pre-release before there is a stable one: tools/checks/baseline-tag.sh), every schema is still there with the same $id, and accepts whatever the release's accepted. A key may be added and a
# bound loosened; anything else is a new version under a new path, beside the old one. With no release tag yet it says so and
# does not pass: a check that cannot run is reported as not run.
config-schema-compat:
    #!/usr/bin/env bash
    set -euo pipefail
    tag=$(tools/checks/baseline-tag.sh)
    if [ -z "$tag" ]; then
        echo "::notice::config-schema-compat: NOT RUN, there is no release tag yet to compare the schemas with"
        echo "config-schema-compat: NOT RUN, there is no release tag yet to compare the schemas with"
        exit 0
    fi
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    if ! git cat-file -e "$tag:schema" 2>/dev/null; then
        echo "config-schema-compat: $tag published no schema, so nothing can have changed"
        exit 0
    fi
    git archive "$tag" schema | tar -x -C "$dir"
    go run ./tools/gen/configschema -against "$dir/schema"
    echo "config-schema-compat: the schemas are compatible with $tag"

# Contracts: the Protobuf services under proto/ and the Go code generated from them (gen/go/).

# atoom (github.com/opwerm/atoom) is held at one released version in go.mod, Cargo.toml and third_party/atoom, the vendored proto files that
# proto/ imports (third_party/atoom/README.md). `just atoom-sync X.Y.Z` moves all of them to the release (idempotent; needs the network), then
# `just proto-gen` regenerates.
atoom-sync version: rust-toolchain
    tools/atoom/atoom.sh sync {{ version }}

# The places of the atoom pin agree, the vendored files are what third_party/atoom/PIN says, the runtime pins are atoom's, the tag still names
# the pinned commit and atoom's CI job `check` is green on it. Needs the network (GitHub API, GH_TOKEN or GITHUB_TOKEN when set) and fails
# closed: a pin that cannot be checked is refused.
atoom-check:
    tools/atoom/atoom.sh check

# Lint proto/ and regenerate gen/go/ (Protobuf and Connect). Rust is generated by its own build.
proto-gen:
    buf lint
    buf generate

# proto-gen must leave no difference: the committed gen/go/ is what the generators make.
proto-check: proto-gen
    git diff --exit-code -- gen/go proto
    @test -z "$(git ls-files --others --exclude-standard -- gen/go proto)" || { echo "proto-check: untracked generated files" >&2; exit 1; }

# The boards: cross-compile for arm64, generate the systemd units, and put them on the boards over SSH.
# The hosts are never in the repository: SLUIS_BOARDS and SLUIS_BOARD_SSH_USER (and SLUIS_BOARD_SSH_AUTH_SOCK)
# come from the environment, the run.env of the build. See deploy/boards/boards.sh.

# Every executable of actors/, drivers/ and cli/ for the boards (Go with CGO off, Rust through zig, static musl)
# into dist/arm64/, each checked to be a statically linked ARM aarch64 ELF.
build-arm64: rust-toolchain
    deploy/boards/build-arm64.sh

# The musl allocator of the zig that links the Rust executables (devbox.json) must reuse memory that another thread freed: with
# zig 0.16.0 they grew until the kernel killed them. See the head of the C file.
musl-alloc-check:
    #!/usr/bin/env bash
    set -euo pipefail
    out=$(mktemp -d)
    trap 'rm -rf "$out"' EXIT
    cargo-zigbuild zig cc -- -target "$(uname -m)-linux-musl" -O2 -static tools/musl-alloc/cross_thread_free.c -o "$out/check"
    "$out/check"

# The executables that link a C library (deploy/boards/native.list: the card driver, which talks to pcscd through
# libpcsclite) for one architecture, built natively inside an Ubuntu 22.04 userland with docker buildx, and with QEMU for the other
# architecture than this machine's, into dist/native/<arch>/. SLUIS_VERSION is the version to stamp: `release-build` packs only
# executables of its own version. CI builds the same on a hosted runner of each architecture (native.yaml).
build-native arch="arm64":
    deploy/boards/build-native.sh {{ arch }}

# The native executables for the boards deploy: `build-arm64` leaves them out of its cross-compile (CGO off) and picks this output up.
build-arm64-native: (build-native "arm64")

# The systemd units, users and directories of the boards, from the registries, into deploy/boards/units/.
# `go test ./tools/gen/units` (part of go-test) fails while the committed files differ from what this makes.
units-gen:
    go run ./tools/gen/units

# The sandbox and the memory limits of the systemd units: the committed files are what the generator makes, each unit keeps
# every line of the baseline, none scores above its limit in `systemd-analyze security` (systemd comes from devbox.json), and
# docs/runtimes/bare-metal.md shows their memory limits. A missing systemd-analyze fails it. `check-code-go` runs the same tests.
units-check:
    SLUIS_REQUIRE_SYSTEMD_ANALYZE=1 go test -count=1 -v -run '^(TestGolden|TestThePageShowsTheMemoryLimits)$|Baseline|Expos|Hardening' ./tools/gen/units

# The release train (ADR 0013, docs/distribution/packages.md). .goreleaser.yaml is generated from the tree: one build and
# one archive per executable, for amd64 and arm64. `go test ./tools/gen/release` (part of go-test) fails while the committed
# file differs from what this makes.
release-gen:
    go run ./tools/gen/release

# A quick dry run of the archives: GoReleaser builds every archive and the checksums into dist/release, and nothing is
# published and no image is built (that is `release-rehearsal`, which needs Docker). The executables that link a C library must be there,
# at the version of the snapshot (`build-native`, once for each architecture; the build says which version). It needs no tag (the version is
# v0.1.0-alpha.0 and the commit), no token and no network beyond the module caches. Then `tools/release` checks what came
# out against the configuration: every archive, its hash in SHA256SUMS and in its .sha256, a static ELF of the
# architecture, the version stamped.
release-snapshot: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    export GORELEASER_CURRENT_TAG=v0.1.0-alpha.0
    # GoReleaser runs the SBOM command in dist/, so it is found on PATH.
    export PATH="$PWD/tools/release:$PATH"
    just console-build
    tools/release/zig-wrappers.sh
    goreleaser release --timeout 100m --snapshot --clean --skip=publish,announce,validate --config .goreleaser.yaml
    go run ./tools/release check-dist -config .goreleaser.yaml -dist dist/release

# The build half of a release: GoReleaser builds every executable, the archives, the checksums and the SBOMs of the archives into
# dist/release. It publishes nothing and it holds no credential: the build runs the build scripts and macros of every
# dependency, so the tokens are taken out of its environment (the job `build` of release.yaml gives it none, and the rehearsal has
# none). The executables that link a C library are taken from dist/native, where `build-native` (in CI native.yaml) has put them at the same
# version, and the build fails without them. The version is that of GORELEASER_CURRENT_TAG, v0.1.0-alpha.0 when unset; `skip` is what GoReleaser leaves out, and a
# release leaves out `validate` only if it must not check the tag against HEAD.
release-build skip="announce,publish,validate" config=".goreleaser.yaml" arch="": rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    export GORELEASER_CURRENT_TAG=${GORELEASER_CURRENT_TAG:-v0.1.0-alpha.0}
    unset GITHUB_TOKEN GH_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL
    # GoReleaser runs the SBOM command in dist/, so it is found on PATH.
    export PATH="$PWD/tools/release:$PATH"
    # The pages of the console, which the archive of its actor holds: from the packages of console/yarn.lock, and no script of one runs.
    just console-build
    tools/release/zig-wrappers.sh
    # Every program for two architectures from the sources takes about an hour, which is GoReleaser's own limit.
    goreleaser release --timeout 100m --clean --skip={{ skip }} --config "{{ config }}"
    go run ./tools/release check-dist -config .goreleaser.yaml -dist dist/release -arch "{{ arch }}"
    # The audit catalogue of this release, from the table of this commit: the writer of an installation refuses every record that
    # the release's emitters send without a catalogue for their version (REQ-AUDIT-146). It is made here, in the job that holds no
    # credential and already runs the third-party code of the build, and not in the job that publishes: that job checks it
    # against the tagged tree with no third-party code (tools/release check-catalogue).
    go run ./tools/gen/audit -catalogue dist/release/audit-catalogue.json -release "$(jq -r .version dist/release/metadata.json)"

# The packages of the release (ADR 0013, REQ-DEPLOY-002): tools/release/packages builds a .deb and an .rpm of every package for amd64
# and arm64 with the nfpm library, from the executables of the archives in dist/release, into dist/packages (emptied first), and
# `tools/release check-packages` reads them back and checks them. Run after `release-build` (or `release-snapshot`); it holds no
# credential (the tokens are taken out of its environment, as release-build does) and fetches only Go modules. The builder is a
# module of its own (tools/release/packages/go.mod) so nfpm and its dependencies are in no other build; the check is the library
# tools/release/pkgs, which tools/release links and which a test keeps to the standard library and one YAML module, so the job that
# publishes never links nfpm.
release-packages arch="":
    #!/usr/bin/env bash
    set -euo pipefail
    unset GITHUB_TOKEN GH_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL
    root=$PWD
    if [ -d "$root/dist/packages" ]; then
        find "$root/dist/packages" -mindepth 1 -maxdepth 1 -type f -delete
    fi
    go -C tools/release/packages run . build -dist "$root/dist/release" -out "$root/dist/packages" -images "$root/deploy/release/images.yaml" -actors "$root/docs/architecture/actors.yaml" -units "$root/deploy/boards/units" -arch "{{ arch }}"
    go run ./tools/release check-packages -dist dist/release -packages dist/packages -arch "{{ arch }}"

# A THROWAWAY apt and dnf repository of the packages in dist/packages, into dist/repo (emptied first): the apt tree (a pool,
# dists/stable/main/binary-<arch>/Packages and a Release file) and one dnf tree per architecture (repodata/ as createrepo makes it),
# written in Go by tools/release/repo, so no createrepo, dpkg or apt tool is needed. It is UNSIGNED, for tests only, and NOT the
# publication site (docs/distribution/packages.md, "A throwaway repository for tests"); a client has to be told to trust it. Run
# after `release-packages`. Like it, this holds no credential and the job that publishes never links it.
release-repo:
    #!/usr/bin/env bash
    set -euo pipefail
    unset GITHUB_TOKEN GH_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL
    root=$PWD
    rm -rf "${root:?}/dist/repo"
    go -C tools/release/packages run . repo -packages "$root/dist/packages" -out "$root/dist/repo"

# Build the throwaway repository (`release-repo`) and serve it on a LOOPBACK address until interrupted, printing a line for each
# request, to install the release by hand: the lines for sources.list and for a .repo file are printed first. Port 0 picks a free
# one (the address is on the first line the server prints). A container reaches it with `docker run --network host`. The server
# refuses any address that is not a loopback IP address.
release-repo-serve port="8765": release-repo
    #!/usr/bin/env bash
    set -euo pipefail
    port={{ port }}
    if [ "$port" != 0 ]; then
        echo "apt:  deb [trusted=yes] http://127.0.0.1:$port/apt stable main"
        echo "dnf:  baseurl=http://127.0.0.1:$port/dnf/\$basearch  gpgcheck=0  repo_gpgcheck=0"
    fi
    go -C tools/release/packages run . serve -dir "$PWD/dist/repo" -addr "127.0.0.1:$port"

# Install the release from the throwaway repository, in containers (needs Docker): `sluis-cli` alone, and `sluis` alone (so that
# apt or dnf resolve its dependency on `sluis-cli` and on systemd through the repository), on Ubuntu 26.04 with apt and on Rocky
# Linux 10 and Amazon Linux 2023 with dnf. Nothing is mounted into a container: the server's log shows the packages were
# fetched over HTTP. With platform names (ubuntu, rocky, al2023) only those run. The release rehearsal runs it after
# `release-packages`; about a minute. See tools/release/repo-smoke.sh.
release-repo-smoke *platforms: release-repo
    #!/usr/bin/env bash
    set -euo pipefail
    # The packages of the build are real programs: `sluis version` must say the version of the build. (SLUIS_SMOKE_EXPECT_VERSION=
    # set to nothing skips that, for packages made of stand-in files.)
    SLUIS_SMOKE_EXPECT_VERSION=${SLUIS_SMOKE_EXPECT_VERSION-$(jq -r .version dist/release/metadata.json)} tools/release/repo-smoke.sh dist/repo {{ platforms }}

# The preview packages of the commit that is checked out (docs/distribution/packages.md, "Preview packages"): the build and the packages
# of a release, at the version tools/release/preview-version.sh gives the commit, into dist/preview/<version>, the directory the
# preview repository is made from. It needs the history and the tags. With an architecture (amd64 or arm64) it builds that one alone:
# preview.yaml does so for arm64, the architecture of the test hosts. Before it:
# `SLUIS_VERSION=$(tools/release/preview-version.sh) just build-native <arch>`.
preview-packages arch="":
    #!/usr/bin/env bash
    set -euo pipefail
    version=$(tools/release/preview-version.sh)
    config=.goreleaser.yaml
    if [ -n "{{ arch }}" ]; then
        config=$(mktemp)
        trap 'rm -f "$config"' EXIT
        tools/release/preview-config.sh "{{ arch }}" >"$config"
    fi
    GORELEASER_CURRENT_TAG="v$version" just release-build "announce,publish,validate" "$config" "{{ arch }}"
    just release-packages "{{ arch }}"
    [ "$(jq -r .version dist/release/metadata.json)" = "$version" ] || { echo "preview-packages: the build is not of $version" >&2; exit 1; }
    rm -rf "dist/preview/$version"
    mkdir -p "dist/preview/$version"
    cp dist/packages/*.deb dist/packages/*.rpm dist/packages/SHA256SUMS "dist/preview/$version/"
    echo "preview-packages: $(du -sh "dist/preview/$version")"

# One part of the Rust executables of a preview build, for one target, into dist/preview-rust: preview.yaml runs the parts beside each
# other and joins them with `SLUIS_RUST_PREBUILT=1 just preview-packages`. See tools/release/preview-rust.sh.
preview-rust target part: rust-toolchain
    tools/release/preview-rust.sh {{ target }} {{ part }}

# Install one build of a directory of preview builds, and upgrade to it from the older ones, in containers and from a signed
# repository (needs Docker and gpg; about two minutes): see tools/release/preview-smoke.sh. The build under test is `version`, by
# default the one of this commit. dist/preview needs an older build beside it: an earlier run of `preview-packages`, or a copy of the
# packages of the last release (`install-previous`) under the name of its version.
preview-smoke builds="dist/preview" version=`tools/release/preview-version.sh` *platforms:
    tools/release/preview-smoke.sh {{ builds }} {{ version }} {{ platforms }}

# The packages of the previous release, for the upgrade and the downgrade of the install tier: its published archives, packaged by this
# tree (no release has published packages yet), into dist/previous. Fetches from GitHub, anonymously; every file is held to the sums of
# that release. See deploy/verify/previous.sh.
install-previous:
    deploy/verify/previous.sh

# The install tier (docs/distribution/packages.md, "The install tier"): the lifecycle of the packages on Ubuntu 26.04, Rocky Linux 10 and
# Amazon Linux 2023 in systemd containers, and its evidence in dist/verify. It needs the packages of the release under test in
# dist/packages, built with `GORELEASER_CURRENT_TAG=v$(deploy/verify/versions.sh current) just release-build release-packages`, and
# `install-previous`. IT REFUSES TO RUN OUTSIDE GITHUB CI: the containers need --privileged and run the packages' scripts, and a
# workstation must not do that. The job `install` of checks.yaml runs it.
install-verify:
    deploy/verify/run.sh --gate

# The tests of the package tool and of its library: they build the packages of this tree's plan (deploy/release/images.yaml and the
# actor registry) from archives of small static ELF files, read them back, and break one thing at a time (a template left in a
# dependency, a dash in a version, a mode, a script that enables a unit or deletes state, a driver with a service, a .deb that
# differs from its .rpm). The check of the packages of a real build is `release-packages`. About ten seconds with a warm Go cache;
# the first run fetches the Go modules of nfpm.
check-packages:
    #!/usr/bin/env bash
    set -euo pipefail
    go vet ./tools/release/pkgs ./tools/release/repo
    go test -race -count=1 ./tools/release/pkgs ./tools/release/repo
    cd tools/release/packages
    go vet ./...
    go test -race -count=1 ./...

# The publish half of a release, from the files of a CANDIDATE: the job `release` of release.yaml downloads the artifacts of the green
# run of candidate.yaml for the tagged commit (dist/release, dist/packages and dist/candidate/evidence.json) and builds nothing. In
# two stages that the workflow runs as two steps with an upload between them (`all`, the default, runs both, as the rehearsal does).
#   push:   check the archives and the audit catalogue, then (a release only) hold every file to publish to the candidate's evidence
#           (check-candidate: the digests the install tier installed) and the packages to the plan (check-packages), then push the
#           image of every actor and driver and the engine that is not in the registry yet, and write dist/release/digests.txt. Each
#           digest is also appended to dist/pushed.txt the moment its image is pushed; the workflow uploads that file as the record of
#           this attempt, whether the stage passed or not.
#   finish: write release-images.txt, run the release test of the images against the registry, make the SBOM of each image from the
#           registry, add the list, the SBOMs, the sums of the packages and the evidence to SHA256SUMS (the one anchor of trust of an
#           unsigned release), check them, bring the GitHub draft to hold exactly the files of the release (a re-run uploads only what
#           is missing: tools/release assets-plan), pull every image anonymously by its digest, and make the release public.
# A tag in the registry is kept only if an earlier attempt of THIS run pushed it and its digest is still the recorded one (the
# records are the artifacts `pushed-digests-<attempt>` of the run, written by the job `release`, which nobody with only package write
# can forge; no job of the tag run runs dependency build code, so a record of this attempt or a later one, or a name this job did not
# write, is the only forgery left and is refused); any other existing tag is refused by name, so a running job never publishes an
# image that somebody else pushed under the version (REQ-SUPPLY-037). A draft of an earlier attempt is kept and converged by its id,
# after it is read again and still a draft (more than one draft of the tag are deleted by their ids and made again); a release that
# is public is never touched.
# SLUIS_PUBLISH_PREFIX is where the images go (ghcr.io/opwerm/sluis by default); SLUIS_PUBLISH_FRESH=1 says the registry is a
# throwaway one (a rehearsal: no GitHub release, no credential, no record, no candidate, the version is its only tag). Otherwise this
# is a release: it needs GITHUB_REF_NAME (the tag, which names the version of the build), GITHUB_TOKEN and `docker login ghcr.io`.
# docs/distribution/packages.md, "Releasing", says what a failure leaves and how to run the failed job again.
release-publish stage="all": rqlite-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    stage={{ stage }}
    case "$stage" in all | push | finish) ;; *) echo "release-publish: the stage is '$stage', want all, push or finish" >&2; exit 2 ;; esac
    dist=${SLUIS_DIST:-dist/release}
    published=ghcr.io/opwerm/sluis # where a release publishes, and nowhere else
    prefix=${SLUIS_PUBLISH_PREFIX:-$published}
    fresh=${SLUIS_PUBLISH_FRESH:-}
    host=${prefix%%/*}
    repo_prefix=${prefix#*/}
    case "$host" in localhost*|127.0.0.1*) base="http://$host" ;; *) base="https://$host" ;; esac
    version=$(jq -r .version "$dist/metadata.json")
    # The candidate's other files sit beside the release directory: the packages, and the evidence of the install tier.
    pkgdir=${SLUIS_PACKAGES:-$(dirname "$dist")/packages}
    evidence=${SLUIS_EVIDENCE:-$(dirname "$dist")/candidate/evidence.json}
    recorded=
    if [ -z "$fresh" ]; then
        : "${GITHUB_TOKEN:?release-publish: GITHUB_TOKEN is not set}"
        : "${GITHUB_REPOSITORY:?release-publish: GITHUB_REPOSITORY is not set}"
        tag=${GITHUB_REF_NAME:?release-publish: GITHUB_REF_NAME (the tag) is not set}
        [[ "$tag" =~ ^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-alpha\.(0|[1-9][0-9]*))?$ ]] || { echo "release-publish: $tag is not a release tag" >&2; exit 1; }
        [ "$tag" = "v$version" ] || { echo "release-publish: the tag $tag is not v$version, the version of the build" >&2; exit 1; }
        # metadata.json comes out of the build job, which runs the code of every dependency: the commit it names must be the
        # commit of the tag, and a full one (it is a label of every image and an argument of git).
        commit=$(jq -r .commit "$dist/metadata.json")
        [ "$commit" = "${GITHUB_SHA:?release-publish: GITHUB_SHA is not set}" ] || { echo "release-publish: the build says it built $commit, not the tag's commit $GITHUB_SHA" >&2; exit 1; }
        [ "$prefix" = "$published" ] || { echo "release-publish: a release publishes to $published, not $prefix" >&2; exit 1; }
        export SLUIS_REGISTRY_TOKEN="$GITHUB_TOKEN" SLUIS_REGISTRY_USER="${GITHUB_ACTOR:-token}"
        # What the releases of this tag are now: `<id> <draft>` lines. A release that is public is never touched; the early look is the
        # fast refusal, and the late look, just before anything is deleted, is the one that counts (the owner may have published the
        # draft in between).
        list_releases() { gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq ".[] | select(.tag_name == \"$tag\") | [.id, .draft] | @tsv"; }
        early=$(list_releases) || { echo "release-publish: could not list the releases" >&2; exit 1; }
        if awk -F '\t' 'NF && $2 != "true" { found = 1 } END { exit !found }' <<<"$early"; then
            echo "release-publish: $tag already has a public release: a release is never overwritten" >&2; exit 1
        fi
        # "Immutable releases" is the documented prerequisite of a release (docs/distribution/packages.md): a published release and its
        # assets cannot change. The job fails closed (owner decision D8 A, 2026-11-12): when it cannot establish that the release will
        # be immutable, it stops before it changes anything. The setting is read first (`enabled`); the token of a workflow has no
        # administration permission, so that read is usually refused (HTTP 403 or 404), and then the releases API says it instead:
        # each release has an `immutable` flag that contents: read can see. The most recent published release must carry it (the
        # setting was on when it was published), and the release made here is read again after it is published and must carry it
        # too. Any other failure of the read (the network, a 5xx, an answer that does not parse) stops the job as well.
        imm_err=$(mktemp)
        if imm=$(gh api "repos/$GITHUB_REPOSITORY/immutable-releases" --jq .enabled 2>"$imm_err"); then
            [ "$imm" = true ] || { echo "release-publish: immutable releases are not enabled for $GITHUB_REPOSITORY (the API says '$imm'): turn the setting on first (repository Settings, General, Releases, Immutable releases), because a published release must not be changeable" >&2; exit 1; }
        elif grep -Eq '\(HTTP (403|404)\)' "$imm_err"; then
            echo "release-publish: the setting 'immutable releases' of $GITHUB_REPOSITORY cannot be read with this token (it needs Administration: read): the most recent published release is checked instead" >&2
            last=$(gh api "repos/$GITHUB_REPOSITORY/releases?per_page=30" --jq '[.[] | select(.draft == false)] | .[0] // empty | "\(.tag_name) \(.immutable // false)"') || { echo "release-publish: could not read the published releases to find out whether they are immutable, so the release stops (it fails closed)" >&2; exit 1; }
            read -r last_tag last_imm <<<"$last"
            [ -n "$last_tag" ] || { echo "release-publish: $GITHUB_REPOSITORY has no published release, so the immutable-releases setting cannot be shown from one, and it cannot be read directly: the release stops (it fails closed). Turn on 'Immutable releases' (repository Settings, General, Releases) and give the job a token with Administration: read, or publish once by hand" >&2; exit 1; }
            [ "$last_imm" = true ] || { echo "release-publish: the most recent published release of $GITHUB_REPOSITORY, $last_tag, is not immutable (the API says '$last_imm'), so the setting 'immutable releases' is off or was off when it was published: turn it on first (repository Settings, General, Releases, Immutable releases); the release stops (it fails closed)" >&2; exit 1; }
        else
            echo "release-publish: the setting 'immutable releases' of $GITHUB_REPOSITORY could not be read ($(tr '\n' ' ' <"$imm_err")), so the release stops (it fails closed): run the job again; if it keeps failing, check the setting (repository Settings, General, Releases, Immutable releases)" >&2
            exit 1
        fi
        rm -f "$imm_err"
        if [ "$stage" != finish ]; then
            # The images of earlier attempts of this run, from the digests they recorded as artifacts (pushed-digests-<attempt>): only
            # those tags may be kept. No job of the tag run runs dependency build code (the candidate was built in another run), so the only
            # job that writes a record is this one, and it writes the record of its own attempt after this check: a record of this
            # attempt or a later one, or a name this job does not write, is another's and stops the job before anything is pushed. An
            # upload with a name that exists fails (it does not overwrite).
            attempt=${GITHUB_RUN_ATTEMPT:-1}
            run=${GITHUB_RUN_ID:?release-publish: GITHUB_RUN_ID is not set}
            arts=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$run/artifacts" --jq '.artifacts[] | select(.name | startswith("pushed-digests")) | [.name, .id, .created_at, .expired] | @tsv') || { echo "release-publish: could not list the artifacts of the run" >&2; exit 1; }
            work=$(mktemp -d)
            zips=()
            seen=" "
            while IFS=$'\t' read -r name aid _ expired; do
                [ -n "$name" ] || continue
                [[ "$name" =~ ^pushed-digests-([1-9][0-9]*)$ ]] || { echo "release-publish: the run holds an artifact named '$name', which this job did not write" >&2; exit 1; }
                n=${BASH_REMATCH[1]}
                if [ "$n" -ge "$attempt" ]; then
                    echo "release-publish: the run already holds $name, and only this attempt (number $attempt) or a later one writes that: another job of the run wrote it, so the record is not trusted and nothing is pushed" >&2; exit 1
                fi
                seen="$seen$n "
                [ "$expired" = false ] || { echo "release-publish: the record of attempt $n has expired: a tag it pushed will not be kept" >&2; continue; }
                gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$aid/zip" >"$work/pushed-$n.zip" || { echo "release-publish: could not download the record of attempt $n" >&2; exit 1; }
                zips+=("$work/pushed-$n.zip")
            done <<<"$arts"
            if [ "$attempt" -gt 1 ]; then
                for n in $(seq 1 $((attempt - 1))); do
                    case "$seen" in *" $n "*) ;; *) echo "release-publish: attempt $n left no record of its pushes: a tag it pushed will not be kept" >&2 ;; esac
                done
                go run ./tools/release recorded -out "$work/recorded.txt" ${zips[@]+"${zips[@]}"}
                recorded="-recorded $work/recorded.txt"
            fi
            buildkit_image='moby/buildkit:v0.29.0@sha256:0039c1d47e8748b5afea56f4e85f14febaf34452bd99d9552d2daa82262b5cc5'
            builder="sluis-release-builder-$$"
            trap 'docker buildx rm --force "$builder" >/dev/null 2>&1 || true' EXIT
            docker buildx create --name "$builder" --driver docker-container --driver-opt "image=$buildkit_image" >/dev/null
            export BUILDX_BUILDER="$builder"
        fi
    fi
    if [ "$stage" != finish ]; then
        go run ./tools/release check-dist -exact -config .goreleaser.yaml -dist "$dist"
        # The audit catalogue comes out of the build job (release-build). This job holds the tokens and runs no dependency build code, and no Go module but
        # yaml/v3, so it does not trust the file: it must name this version, list the actions of the table of this tree, and hold, as
        # JSON, the committed schemas of this tree. Without a catalogue for the version the writer of an installation refuses every
        # record that the release's emitters send (REQ-AUDIT-146), so the release stops here, before anything is pushed.
        go run ./tools/release check-catalogue -dist "$dist" -root .
        if [ -z "$fresh" ]; then
            # The tag run builds nothing: it publishes the bytes of a candidate that was built and installed on every system and both
            # architectures. Every file it will publish is held to the digests of the candidate's evidence, and the packages to the
            # plan of this tree (their executables are the archives', their units and scripts the plan's), before anything is pushed.
            go run ./tools/release check-candidate -dist "$dist" -packages "$pkgdir" -evidence "$evidence" -version "$version" -commit "$commit"
            go run ./tools/release check-packages -dist "$dist" -packages "$pkgdir" -images deploy/release/images.yaml
        fi
        # A tag that is in the registry and was not recorded by an earlier attempt of this run is refused here, before the first push,
        # and again by publish-images (check, then act: the window is the time between them, and check-images verifies the result).
        # The journal gets the digest of each image as soon as it is pushed; the workflow uploads it after this stage, pushed or failed.
        journal="$(dirname "$dist")/pushed.txt"
        rm -f "$journal"
        # shellcheck disable=SC2086 # `-recorded FILE` is two words
        go run ./tools/release preflight -dist "$dist" -prefix "$prefix" $recorded
        # shellcheck disable=SC2086
        go run ./tools/release publish-images -dist "$dist" -prefix "$prefix" -journal "$journal" $recorded
    fi
    if [ "$stage" = push ]; then exit 0; fi
    go run ./tools/release release-images -dist "$dist"
    go run ./tools/release check-images -dist "$dist" -registry "$base" -repo-prefix "$repo_prefix" ${fresh:+-fresh}
    if [ -n "$fresh" ]; then export SLUIS_SBOM_INSECURE=1; fi
    tools/release/sbom-images.sh "$dist/release-images.txt" "$dist"
    sboms=()
    for f in "$dist"/*.sbom.spdx.json; do
        case "$f" in *.tar.gz.sbom.spdx.json) ;; *) sboms+=("$(basename "$f")") ;; esac
    done
    candidate_sums=()
    if [ -z "$fresh" ]; then
        # The sums of the packages and the evidence become files of the release directory, so that SHA256SUMS lists them: from it a
        # reader reaches every package (SHA256SUMS.packages) and the report that says they were installed (evidence.json).
        cp "$pkgdir/SHA256SUMS" "$dist/SHA256SUMS.packages"
        cp "$evidence" "$dist/evidence.json"
        candidate_sums=(SHA256SUMS.packages evidence.json)
    fi
    # The release file of the trial (docs/runtimes/trial.md): the files of the local installation of this tree, the list of images and
    # the catalogue above, and the pages of the console out of its archive. It builds nothing.
    deploy/trial/pack.sh "$dist"
    go run ./tools/release sums-add -dist "$dist" release-images.txt audit-catalogue.json "sluis-trial_$version.tar.gz" "${sboms[@]}" ${candidate_sums[@]+"${candidate_sums[@]}"}
    if [ -z "$fresh" ]; then
        go run ./tools/release check-sums -dist "$dist" -candidate
    else
        go run ./tools/release check-sums -dist "$dist"
    fi
    go run ./tools/release check-dist -exact -late -config .goreleaser.yaml -dist "$dist"
    go run ./tools/release check-sboms -config .goreleaser.yaml -dist "$dist" -sboms "$dist"
    if [ -z "$fresh" ]; then
        notes=$(mktemp)
        # The notes are the summary: the section up to its `### All changes`, when it has one, and then a link to the whole of it.
        # (GitHub refuses notes of more than 125,000 characters, and the links to docs/ work only in the file.)
        awk -v v="$version" '$0 ~ "^## \\[?" v "\\]?( |$)" {on=1; next} /^## / {on=0} on && /^### All changes$/ {on=0} on' CHANGELOG.md >"$notes"
        grep -q '[^[:space:]]' "$notes" || { echo "release-publish: CHANGELOG.md has no section '## $version' with text: rename '## Unreleased' in the pull request that merges before the tag" >&2; exit 1; }
        printf '\nAll changes: https://github.com/%s/blob/%s/CHANGELOG.md\n' "$GITHUB_REPOSITORY" "$tag" >>"$notes"
        # Every file of the release: the archives with their checksums and SBOMs, SHA256SUMS, the list of images, the image SBOMs, the
        # audit catalogue, the sums of the packages and the evidence, and the packages themselves.
        assets=("$dist"/*.tar.gz "$dist"/*.tar.gz.sha256 "$dist"/*.sbom.spdx.json "$dist"/SHA256SUMS "$dist"/release-images.txt "$dist"/audit-catalogue.json \
            "$dist"/SHA256SUMS.packages "$dist"/evidence.json "$pkgdir"/*.deb "$pkgdir"/*.rpm)
        prerelease=false
        pre=()
        case "$version" in *-*) pre=(--prerelease); prerelease=true ;; esac
        # The look is taken again now, just before anything is changed: if any release of this tag is public by now (the owner
        # published the draft in the UI), the job stops. A draft is read again by its id and says draft before it is touched, and it
        # is touched by its id, never by its tag, which would resolve to the public release.
        late=$(list_releases) || { echo "release-publish: could not list the releases" >&2; exit 1; }
        if awk -F '\t' 'NF && $2 != "true" { found = 1 } END { exit !found }' <<<"$late"; then
            echo "release-publish: $tag has a public release now: it is not touched" >&2; exit 1
        fi
        drafts=$(grep -c . <<<"$late" || true)
        if [ "$drafts" -gt 1 ]; then
            # More than one draft of the tag cannot be told apart: all are deleted, by their ids, and one is made.
            while IFS=$'\t' read -r id _; do
                [ -n "$id" ] || continue
                [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/$id" --jq .draft)" = true ] || { echo "release-publish: release $id of $tag is not a draft any more: it is not touched" >&2; exit 1; }
                echo "release-publish: the draft $id of $tag, from an earlier attempt, is deleted" >&2
                gh api -X DELETE "repos/$GITHUB_REPOSITORY/releases/$id"
            done <<<"$late"
            drafts=0
        fi
        if [ "$drafts" -eq 0 ]; then
            # A draft with the notes and no file: the files are uploaded to it by its id below.
            gh release create "$tag" --draft --verify-tag --title "$tag" --notes-file "$notes" ${pre[@]+"${pre[@]}"}
        fi
        # From here the release is operated on by its id, which is read once, here: the tag names exactly one release, a draft (the
        # one an earlier attempt left, or the one made just now). GitHub's listing can lag behind the create by some seconds, so a
        # listing with no release of the tag is read again, ten times at most; any other answer is taken as it is.
        for try in 1 2 3 4 5 6 7 8 9 10; do
            made=$(list_releases) || { echo "release-publish: could not list the releases" >&2; exit 1; }
            if [ -n "$made" ] || [ "$try" -eq 10 ]; then break; fi
            sleep "${SLUIS_LISTING_RETRY_SECONDS:-3}"
        done
        [ "$(grep -c . <<<"$made")" -eq 1 ] || { echo "release-publish: $tag has $(grep -c . <<<"$made") releases where one draft is wanted (someone else made or kept one, or the listing still lags behind the create: either way it fails closed); nothing more is done, and running the job again converges the draft" >&2; exit 1; }
        IFS=$'\t' read -r rid isdraft <<<"$made"
        [ "$isdraft" = true ] || { echo "release-publish: the release $rid of $tag is not a draft; it is not touched" >&2; exit 1; }
        if [ "$drafts" -eq 1 ]; then
            # A draft of an earlier attempt: its title, notes and pre-release flag are set again, as this attempt has them.
            [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/$rid" --jq .draft)" = true ] || { echo "release-publish: the release $rid of $tag is not a draft any more; it is not touched" >&2; exit 1; }
            # The PATCH does not mention `draft`: a request that leaves it out cannot unpublish a release the owner published since.
            # It names the tag, because GitHub takes the tag away from a draft that is changed without it.
            gh api -X PATCH "repos/$GITHUB_REPOSITORY/releases/$rid" -f tag_name="$tag" -F prerelease="$prerelease" -f name="$tag" -F body=@"$notes" >/dev/null
        fi
        # The assets: the draft is brought to hold exactly the files of the release. A file that is there complete (its size and, when
        # the API gives one, its digest) is kept, so a re-run uploads only what is missing; one that is unfinished or different is
        # deleted by its asset id and uploaded again. Three rounds, because an upload can fail half way; the plan being empty after
        # them is the check that the draft is the release.
        work=$(mktemp -d)
        printf '%s\n' "${assets[@]}" >"$work/files"
        : >"$work/uploaded"
        list_assets() { gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$rid/assets?per_page=100" --jq '.[]' | jq -s . >"$work/remote.json"; }
        # Every change to the release is preceded by a read of the release by its id: the owner may publish the draft in the UI at any
        # moment, and an asset of a public release must not be deleted or added to (a public release is immutable, and burns the version).
        still_draft() { [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/$rid" --jq .draft)" = true ] || { echo "release-publish: the release $rid of $tag is not a draft any more; nothing more is changed" >&2; exit 1; }; }
        upload_asset() {
            # The name is URL-encoded; the token goes to curl in a configuration file and not on its command line.
            local enc
            enc=$(jq -rn --arg n "$2" '$n | @uri')
            curl --proto '=https' --tlsv1.2 --fail --silent --show-error --retry 3 --retry-all-errors --retry-delay 5 -X POST \
                --config <(printf 'header = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN") \
                -H 'Accept: application/vnd.github+json' -H 'Content-Type: application/octet-stream' \
                --data-binary @"$1" "https://uploads.github.com/repos/$GITHUB_REPOSITORY/releases/$rid/assets?name=$enc" >/dev/null
        }
        for round in 1 2 3; do
            still_draft
            list_assets || { echo "release-publish: could not list the assets of the draft" >&2; exit 1; }
            go run ./tools/release assets-plan -uploaded "$work/uploaded" -remote "$work/remote.json" -files "$work/files" >"$work/plan"
            [ -s "$work/plan" ] || break
            echo "release-publish: round $round: $(grep -c . "$work/plan") steps to bring the draft $rid to the files of the release" >&2
            while IFS=$'\t' read -r act a b; do
                still_draft
                case "$act" in
                delete) gh api -X DELETE "repos/$GITHUB_REPOSITORY/releases/assets/$a" ;;
                upload)
                    if upload_asset "$a" "$b"; then echo "$b" >>"$work/uploaded"; else echo "release-publish: the upload of $b failed; the next round tries again" >&2; fi ;;
                esac
            done <"$work/plan"
        done
        list_assets || { echo "release-publish: could not list the assets of the draft" >&2; exit 1; }
        go run ./tools/release assets-plan -verify -uploaded "$work/uploaded" -remote "$work/remote.json" -files "$work/files" >/dev/null || { echo "release-publish: the draft does not hold the files of the release (a name that GitHub changed on upload shows above as a file to upload and an asset that is no file of the release); it stays a draft" >&2; exit 1; }
        # The last check, with the draft in place: every image can be pulled by its digest with no credential. GitHub documents a new
        # package as private by default and has no API to change that afterwards; the first alpha created its 23 packages public with
        # no step of ours, so nothing here makes a package public. If one ever comes out private, the release stops here, as a
        # draft, naming the page where its owner changes it; running the failed job again finishes the release.
        go run ./tools/release check-public -list "$dist/release-images.txt"
        again=$(list_releases) || { echo "release-publish: could not list the releases" >&2; exit 1; }
        [ "$again" = "$made" ] || { echo "release-publish: the releases of $tag changed while the draft was checked ('$made' became '$again'); it is not made public" >&2; exit 1; }
        [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/$rid" --jq .draft)" = true ] || { echo "release-publish: the release $rid of $tag is not a draft any more; it is not touched" >&2; exit 1; }
        gh api -X PATCH "repos/$GITHUB_REPOSITORY/releases/$rid" -f tag_name="$tag" -F draft=false
        # The release is public now. It must be immutable (a release that is not has files that can still be changed): the flag is read
        # again, a few times because it is set as the release is published. If it is not set, or cannot be read, the job fails loudly.
        flag=
        for try in 1 2 3; do
            if flag=$(gh api "repos/$GITHUB_REPOSITORY/releases/$rid" --jq '.immutable // false') && [ "$flag" = true ]; then break; fi
            flag=${flag:-unreadable}
            [ "$try" -eq 3 ] || sleep "${SLUIS_IMMUTABLE_RETRY_SECONDS:-3}"
        done
        [ "$flag" = true ] || { echo "release-publish: the release $tag (id $rid) was PUBLISHED WITHOUT IMMUTABILITY (the API says '$flag'): its files can still be changed. The owner must check it now: turn on 'Immutable releases' (repository Settings, General, Releases), and decide whether this version can be kept. The job fails (it fails closed)" >&2; exit 1; }
    else
        go run ./tools/release check-public -list "$dist/release-images.txt"
    fi

# The whole release, rehearsed against a throwaway registry (CI runs this on every push to main and to a release/** branch:
# the job `release` of checks.yaml). It is the two halves of a release, `release-build` and `release-publish`, in one job: GoReleaser builds with no
# credential, and the images are pushed to a registry that this recipe starts on a free loopback port and removes at the end,
# with no credential, no token and no GitHub release. It needs Docker, and no tag (the version is v0.1.0-alpha.0). The checks
# are those of a release: the archives, the list of images, the release test of the images (the version tag alone, both platforms,
# every layer by its hash, the executable of its archive), the SPDX SBOMs, and SHA256SUMS. With SLUIS_REHEARSAL_LOCAL=1 it also
# starts the local installation from these images and runs the two smokes.
release-rehearsal: rqlite-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    # Pinned by digest (MEASURED 2026-11-07): the registry that holds the images of the run, and the BuildKit that builds
    # them. The default Docker builder cannot build a multi-platform image on every runner, so a builder of its own is made;
    # it shares the host's network, which is how it reaches the registry on the loopback address.
    registry_image='registry:3@sha256:38907510915c3f1604c7e83d6ab602ab3020d092f73bdaed8696773693ff768c'
    buildkit_image='moby/buildkit:v0.29.0@sha256:0039c1d47e8748b5afea56f4e85f14febaf34452bd99d9552d2daa82262b5cc5'
    port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    registry="sluis-release-registry-$$"
    builder="sluis-release-builder-$$"
    project_up=
    cleanup() {
        local rc=$?
        if [ -n "$project_up" ]; then
            [ "$rc" -eq 0 ] || { deploy/local/local.sh status >&2 || true; deploy/local/local.sh logs >&2 || true; }
            deploy/local/local.sh down >/dev/null 2>&1 || true
        fi
        docker buildx rm --force "$builder" >/dev/null 2>&1 || true
        docker rm --force "$registry" >/dev/null 2>&1 || true
    }
    trap cleanup EXIT
    just release-build
    just release-packages
    # The packages install from a repository: apt and dnf resolve them in containers on Ubuntu 26.04, Rocky Linux 10 and Amazon
    # Linux 2023 (an unsigned throwaway repository on the loopback address; docs/distribution/packages.md).
    just release-repo-smoke
    docker run --detach --name "$registry" --publish "127.0.0.1:$port:5000" "$registry_image" >/dev/null
    docker buildx create --name "$builder" --driver docker-container --driver-opt network=host --driver-opt "image=$buildkit_image" >/dev/null
    for _ in $(seq 1 30); do
        curl --fail --silent "http://127.0.0.1:$port/v2/" >/dev/null && break
        sleep 1
    done
    curl --fail --silent "http://127.0.0.1:$port/v2/" >/dev/null || { echo "release-rehearsal: the throwaway registry does not answer" >&2; exit 1; }
    export BUILDX_BUILDER="$builder"
    # The publish half gets what the release job gets: the files of the artifact that the build job uploads (the list of
    # .github/workflows/release.yaml, which a test holds equal to this one) in a directory of their own, nothing else.
    rm -rf dist/handoff
    mkdir -p dist/handoff
    cp dist/release/*.tar.gz dist/release/*.tar.gz.sha256 dist/release/*.tar.gz.sbom.spdx.json dist/release/SHA256SUMS dist/release/metadata.json dist/release/audit-catalogue.json dist/handoff/
    SLUIS_DIST=dist/handoff SLUIS_PUBLISH_PREFIX="localhost:$port/sluis" SLUIS_PUBLISH_FRESH=1 just release-publish
    # With SLUIS_REHEARSAL_LOCAL set, the last proof: the local installation starts under Compose from these images, pinned by the
    # digests of release-images.txt and pulled from the throwaway registry, with nothing built, and both smokes pass against
    # it. That is the first "done when" line of the first working version, run against the images of this commit. It needs the
    # upstream the smokes need (SLUIS_UPSTREAM_TARGET and SLUIS_KEYCLOAK_SECRETS, as the job smokes of checks.yaml makes them).
    if [ -n "${SLUIS_REHEARSAL_LOCAL:-}" ]; then
        # The preset `certificate`, so that the release's ca image and its command-line tool run the hand-off too.
        export SLUIS_LOCAL_IMAGES=release SLUIS_RELEASE_IMAGES="$PWD/dist/handoff/release-images.txt" SLUIS_RELEASE_CATALOGUE="$PWD/dist/handoff/audit-catalogue.json" SLUIS_LOCAL_PRESET=certificate
        project_up=1
        # The smokes mount their executable into any image of the project: the release's signer image, by digest.
        SLUIS_SMOKE_IMAGE=$(grep -m1 '/actor-signer:' dist/handoff/release-images.txt)
        export SLUIS_SMOKE_IMAGE
        # The command-line tool of the release: its tarball, unpacked where the hand-off at the end of `up` and the smokes look
        # for it. The hand-off runs it (the real `sluis key request` and `key install` against key@ of the release's image).
        arch=$(go env GOARCH)
        mkdir -p dist/local/bin/cli
        tar -xzf "dist/handoff/sluis_0.1.0-alpha.0_linux_$arch.tar.gz" -C dist/local/bin/cli sluis
        deploy/local/local.sh up
        just local-smoke
        just local-person-smoke
        just local-handoff-check
        # The release file of the trial, as a person runs it: up with nothing but Docker and openssl, a sign-in in a real browser, down.
        # The project of the smokes above goes first, so that the machine holds one installation at a time.
        deploy/local/local.sh down
        deploy/trial/test.sh dist/handoff/sluis-trial_0.1.0-alpha.0.tar.gz
    fi

# Write the boards' config as plain documents (no configuration is signed) and make the seed that boards-deploy installs
# (the bootstrap file, the credentials). The state is below .cache/boards and never committed. The first run needs the
# operator's pairs of the BackupPlan in the state, in the file backup-pairs (deploy/boards/prepare.sh).
boards-prepare:
    deploy/boards/prepare.sh

# Install rqlite on every board of SLUIS_BOARDS from the upstream release package (v10.6.6), pinned by sha256 in
# deploy/boards/rqlite.pins: apt-get install on Ubuntu, dnf install on Rocky. A drop-in of rqlited.service sets the board's HTTP and
# Raft addresses and, on every node, -bootstrap-expect N and -join with the Raft addresses of all N boards (SLUIS_BOARDS), so that a
# node without state never forms a cluster of its own; it starts all nodes, then waits until each is a ready voter and /nodes
# holds N nodes. The first step on a fresh board, before boards-deploy. No TLS and no authentication: see deploy/boards/rqlite.sh.
# SLUIS_BOARDS_DRY_RUN=1 prints the plan.
boards-rqlite:
    deploy/boards/rqlite.sh

# Copy the executables that exist in dist/arm64, with their units, to every board; verify; start in order. It refuses
# a seed whose documents are signed, as an older prepare made them ("just boards-prepare" again); no configuration is signed.
# Idempotent. SLUIS_BOARDS_DRY_RUN=1 stages and prints the plan without touching a board. SLUIS_BOARDS_PROFILE=m1 deploys the
# twelve units of the M1 spine. It ends with boards-avc.
boards-deploy:
    deploy/boards/boards.sh deploy

# Remove what boards-deploy added, as the board's manifest lists it, then stop and disable rqlited. The package, the drop-in and
# /var/lib/rqlite stay, and so does the state of the units, unless SLUIS_PURGE_STATE=1.
boards-undeploy:
    deploy/boards/boards.sh undeploy

# Give the PIN of the card to the card driver of ONE board: `SLUIS_BOARDS=<board> just boards-unlock` on a terminal asks for the PIN
# without echo; from a script, pipe it in from where it is kept. Either way the PIN is read from standard input and reaches `sudo
# /usr/bin/sluis node unlock <host> --boundary dev` on the board through ssh's standard input; it is never an argument
# and never printed. The host key of the board must be known already: run `boards-status` for it once first, without the PIN.
boards-unlock:
    deploy/boards/boards.sh unlock

# Read only: on a board where SELinux is enforcing, the AVC and USER_AVC records since boot; it fails on an enforced denial in the
# domain of the units or the card service, of an executable of the deploy, or on a sluis or rqlite path, and when auditd is not
# recording. boards-deploy and boards-smoke run it at their end.
boards-avc:
    deploy/boards/boards.sh avc

# The M1 proof on every board of SLUIS_BOARDS in turn, over SSH (deploy/boards/smoke): a client under the uid of exchange asks
# policy for a token.exchange decision and signer for a token; the token is checked against /jwks of entry, the records of
# the run are found in the audit log, `sluis audit verify` checks the log, and SigningRing and DataKeyWrap are read through
# store@. From the second board on it must find the earlier boards' items, which shows the shared store. Run `just
# build-arm64` and `just boards-deploy` first. Exits non-zero on any failure, and when the AVC check that follows it (boards-avc)
# fails. CI builds it and does not run it.
boards-smoke:
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/arm64/smoke/spine ./tests/e2e/spine
    CGO_ENABLED=0 go build -trimpath -o dist/boardsmoke ./deploy/boards/smoke
    dist/boardsmoke && smoke=0 || smoke=$?; deploy/boards/boards.sh avc || smoke=1; exit "$smoke"

# Read only: the units of boards-deploy on every board, whether they are active, and rqlite (its unit, and whether its node is a ready
# voter), and whether the rqlite firewall is present and kept (boards-firewall); a board without it fails the run.
boards-status:
    deploy/boards/boards.sh status

# The peer-only firewall of rqlite (deploy/boards/firewall.sh, docs/runtimes/bare-metal.md "The rqlite firewall"): on ONE board named in
# SLUIS_FIREWALL_BOARDS (SLUIS_BOARDS stays all the boards, which are the peers), a table of its own that admits TCP 4002 from the
# loopback interface, the boards and SLUIS_FIREWALL_ADMIN_HOST (empty: no access for it), TCP 4001 from the loopback interface and the
# administration host alone, and drops both from everyone else; no other port, table or zone is touched. It loads the rules and arms a
# dead-man timer (SLUIS_FIREWALL_CONFIRM_SECONDS, 300) that takes them back; nothing is kept until boards-firewall-confirm.
# SLUIS_BOARDS_DRY_RUN=1 prints the exact rules and commands. No TLS and no authentication yet.
boards-firewall:
    deploy/boards/firewall.sh apply

# Prove, on the one board named, that ssh works, rqlite is a whole cluster (all voters, one leader), every other board reaches its Raft port and
# times out on its client port, and the administration host reaches both; only then keep the rules: the unit that loads them at boot, before rqlited, is started and enabled
# and the dead-man timer stopped. A failed proof keeps nothing.
boards-firewall-confirm:
    deploy/boards/firewall.sh confirm

# Take the rules back from the boards named (default all): no table, no unit, no timer, no file. Idempotent; the way out when a confirm does not
# pass and the timer is not awaited.
boards-firewall-remove:
    deploy/boards/firewall.sh remove

# Read only: the board check of REQ-DEPLOY-046. The rules are kept, the cluster is whole, the other boards and the administration host reach
# the ports they may, and a host that is not admitted (SLUIS_FIREWALL_OUTSIDE_HOST, or this workstation when no administration host is
# set) times out while the table's drop counter rises. With an administration host and no outside host there is no stranger: it fails, as not proven.
boards-firewall-check:
    deploy/boards/firewall.sh check

# Reboot ONE board (SLUIS_FIREWALL_BOARDS) and prove it comes back with the rules loaded before rqlited started, and a whole cluster, then
# run the check. With an administration host and no outside host it does not fail for the missing stranger: it says that half was not run.
# A card board comes back locked: boards-unlock it after.
boards-firewall-reboot-check:
    deploy/boards/firewall.sh reboot-check

# The hand-off of a board's intermediate, on the admin host (deploy/boards/handoff.sh; docs/runtimes/local.md, "A board's intermediate").
# `boards-handoff-root` makes the throwaway root for the boards' names, `boards-handoff-plan BOARD` prints the commands for the board
# run, `boards-handoff-certify BOARD` certifies the request of a board's card after checking its attestation. None of them touches a board.
boards-handoff-root:
    deploy/boards/handoff.sh root

boards-handoff-plan board:
    deploy/boards/handoff.sh plan {{ board }}

boards-handoff-certify board:
    deploy/boards/handoff.sh certify {{ board }}

# Read only: the wrapping key id and the public pair of key@ on every board, by running its check, into the files from which
# `boards-prepare` lists the pairs in the KeyPlan as the wrap recipients. The second step of the first deploy; see boards.sh.
boards-recipients:
    deploy/boards/boards.sh recipients

# Read only: key@'s own check on every board, printed as it is. It fails while a board's pair is not in the KeyPlan or the
# wrap set is incomplete: the check after a switch of the key driver, before the next board; see boards.sh.
boards-key-check:
    deploy/boards/boards.sh check

# The local installation (docs/runtimes/local.md): Docker Compose on this workstation, every actor and driver as its
# pinned uid, config written as plain documents by the harness. Needs Docker, and SLUIS_UPSTREAM_TARGET and SLUIS_KEYCLOAK_SECRETS in the
# environment (the run.env of the build); the repository names neither. Run them as `devbox run -- just local-up`.

# Generate deploy/local/compose.yaml and init.sh from the registries. `go test ./tools/gen/compose` (part of go-test)
# fails while the committed files differ from what this makes.
compose-gen:
    go run ./tools/gen/compose

# Build the executables and the images, make the state of the run (harness CA, config documents, credentials) and start the
# project; it returns when every service that has a health check is healthy. It starts the core: the token certificate off,
# no intermediate and no ca. `SLUIS_LOCAL_PRESET=certificate just local-up` is the opt-in preset that turns the token
# certificate on: the intermediate in the KeyPlan, ca, the hand-off and the x5c check of the key set (#1895).
local-up: rust-toolchain rqlite-fetch
    deploy/local/local.sh up

# Stop the project and delete its volumes and the state of the run (the CA, the credentials).
local-down:
    deploy/local/local.sh down

# Each service of the project with its uid, its state and its health.
local-status:
    deploy/local/local.sh status

# The logs of the project, or of the services named: `just local-logs store key`.
local-logs *services:
    deploy/local/local.sh logs {{ services }}

# The upstream identity provider for a run that signs people in: a Keycloak container with the realm of
# tests/installations/local/idp/realm.json (alice, with a password and a one-time password) and a secrets file of random
# values, for SLUIS_KEYCLOAK_SECRETS. `just local-idp .cache/idp.env`, then `SLUIS_KEYCLOAK_SECRETS=$PWD/.cache/idp.env`.
# It serves port 8180 (SLUIS_IDP_PORT); the container is `sluis-idp` (SLUIS_IDP_NAME), and `docker rm -f sluis-idp` removes it.
local-idp secrets:
    mkdir -p "$(dirname "{{ secrets }}")"
    tests/installations/local/idp/start.sh "{{ secrets }}"

# The smoke step of store@'s reading of a document: with one document replaced by a signed one, store@ refuses to start (it
# is not plain). Needs `local-up`.
local-smoke-tamper:
    deploy/local/local.sh tamper

# The hand-off of the boundary's intermediate (docs/runtimes/local.md, "The first start"), which `local-up` ends with under the
# preset `certificate`: the real `sluis key request` against key@, a throwaway root of the run certifies the request
# (tools/harness/certifier), the real `sluis key install` installs the answer. Run on its own it changes nothing once the
# intermediate is installed. Needs `SLUIS_LOCAL_PRESET=certificate just local-up`, and says so on a run of the core.
local-handoff:
    deploy/local/local.sh handoff

# The proof that a second hand-off changes nothing: the request and the certificate keep their bytes, and `key install` says
# already-installed. Exits non-zero on any difference. Needs the preset `certificate` (above). The job `smokes` of CI runs it in
# its `certificate` leg.
local-handoff-check:
    deploy/local/local.sh handoff-check

# The proof that the published key set carries the chain: every key of /jwks has an x5c chain of the token certificate, the
# intermediate and the root, which verifies to the root of the hand-off (REQ-PKI-034). `local-up` under the preset `certificate`
# runs it with a wait; this runs it once. Needs the preset (above). The job `smokes` of CI runs it in its `certificate` leg.
local-keyset-check:
    deploy/local/local.sh keyset-check

# The Rust toolchain that rust-toolchain.toml pins (channel, components, targets), installed on its own and checked. Nothing
# else installs it: devbox.json sets RUSTUP_AUTO_INSTALL=0, so a `cargo` or `rustc` that finds no toolchain fails at once and
# starts no download. That setting is the fix of "detected conflict: 'bin/cargo-clippy'" (2026-11): the python package of devbox
# makes .venv on the first `devbox run` of a checkout, and pip runs `rustc --version` with a timeout of 0.5 s to put the
# compiler in its user agent. In this directory that `rustc` is rustup's, and rustup installed the pinned toolchain by itself;
# pip killed it half way, which left bin/cargo-clippy without rustup's record of it, and the next install said "downloading 4
# components" and failed (a new worktree, or a CI job that starts with .venv missing: about one in fifty jobs).
#
# It is safe to run at any time and in parallel: a complete toolchain is a check of a fraction of a second; one that is not
# complete is installed under a lock, by one process at a time; a half-made one (a killed install, an older checkout) is named,
# removed and made again, up to three times. A run that ends without cargo, clippy, rustfmt and every pinned target fails here
# and not later in a recipe. The recipes that run cargo depend on it.
#
# Install and check the pinned Rust toolchain (`devbox run -- just rust-toolchain`).
rust-toolchain:
    #!/usr/bin/env bash
    set -euo pipefail
    home=${RUSTUP_HOME:?RUSTUP_HOME is not set (run it as: devbox run -- just rust-toolchain)}
    channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
    [ -n "$channel" ] || { echo "::error::rust-toolchain.toml names no channel" >&2; exit 1; }
    targets=$(grep -o '[a-z0-9_]*-[a-z0-9_]*-[a-z0-9_-]*' <<<"$(sed -n 's/^targets *= *//p' rust-toolchain.toml)")
    [ -n "$targets" ] || { echo "::error::rust-toolchain.toml names no target; the check below would check nothing" >&2; exit 1; }
    export RUSTUP_AUTO_INSTALL=0
    # What a complete toolchain lacks, on one line; nothing when it is complete.
    missing() {
        local m="" installed t
        cargo --version >/dev/null 2>&1 || m="$m cargo"
        rustc --version >/dev/null 2>&1 || m="$m rustc"
        cargo clippy --version >/dev/null 2>&1 || m="$m clippy"
        cargo fmt --version >/dev/null 2>&1 || m="$m rustfmt"
        installed=$(rustup target list --installed 2>/dev/null || true)
        for t in $targets; do grep -qx "$t" <<<"$installed" || m="$m target:$t"; done
        echo "${m# }"
    }
    done_line() { echo "rust-toolchain: $(rustc --version), targets: $(echo $targets)"; }
    if [ -z "$(missing)" ]; then done_line; exit 0; fi
    # One installer at a time (mkdir is atomic and portable); a lock whose process is gone is stale.
    mkdir -p "$home"
    lock="$home/.install.lock"
    waited=0
    until mkdir "$lock" 2>/dev/null; do
        holder=$(cat "$lock/pid" 2>/dev/null || true)
        if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then rm -rf "$lock"; continue; fi
        [ "$waited" -lt 600 ] || { echo "::error::rust-toolchain: $lock has been held by pid ${holder:-?} for ten minutes; if no rust-toolchain runs, remove it" >&2; exit 1; }
        [ "$waited" -ne 0 ] || echo "rust-toolchain: waiting for the install that pid ${holder:-?} runs" >&2
        sleep 1
        waited=$((waited + 1))
    done
    echo $$ >"$lock/pid"
    trap 'rm -rf "$lock"' EXIT
    # The install we waited for may have finished the job.
    if [ -z "$(missing)" ]; then done_line; exit 0; fi
    for attempt in 1 2 3; do
        if ls -d "$home/toolchains/$channel"-* >/dev/null 2>&1; then
            echo "::warning::rust-toolchain: the toolchain $channel in $home is not complete (missing: $(missing)); a killed or interrupted install leaves it so. Removing it and installing again." >&2
            rm -rf "$home/toolchains/$channel"-* "$home/downloads" "$home/tmp" "$home/update-hashes"
        fi
        if rustup toolchain install && [ -z "$(missing)" ]; then
            done_line
            exit 0
        fi
        echo "::warning::rust-toolchain: attempt $attempt failed; the rustup, cargo and rustc processes now:" >&2
        ps -eo pid,etimes,args | grep -E '[r]ustup|[c]argo|[r]ustc' >&2 || echo "(none)" >&2
        sleep $((attempt * 3))
    done
    echo "::error::rust-toolchain: the toolchain $channel could not be installed in three attempts (still missing: $(missing)); remove $home and run it again" >&2
    exit 1

# The deny matrix (ADR 0002, "Enforcement is tested"): for every caller and every socket of the local installation,
# a probe as the caller's uid checks that the call graph is enforced at the socket and at the guard. It starts a Compose
# project of its own, sluis-deny, and removes it; a `local-up` project is left alone. Exit 1 on any violation.
local-deny: rust-toolchain
    tests/deny/run.sh

# The M1 proof against the running local installation (`just local-up` first): a client under the uid of exchange asks
# policy for a token.exchange decision and signer for a token; the token is checked against /jwks through the forwarder
# (trusting only the harness CA), the records of the run are found in the audit log, `sluis audit verify` checks the log,
# and SigningRing and DataKeyWrap are read through store@. Exits non-zero on any failure. Needs Docker. The job `smokes` of CI runs it.
local-smoke:
    CGO_ENABLED=0 go build -o dist/local/spine ./tests/e2e/spine
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/spine

# The smoke of the sluis command-line tool against the running local installation (`just local-up` first): the release build
# of the CLI runs the commands of the first working version's table (docs/reference/cli.md) on this host and as root in a
# container of the installation, and the output and the exit code of each are checked: version, doctor, key status, config
# check and explain on the set the installation runs, node status and unlock where no card driver runs, and the three forms of
# key revoke (a drill for a key that does not exist: the only thing it writes is that revocation and its audit fact). The rows
# that other recipes run (login and token, audit verify, key request and install) are listed in tests/e2e/cli/commands.go, and
# `just go-test` fails for a row of the table that has no test. Exits non-zero on any failure. The job `smokes` of CI runs it.
local-cli-smoke:
    CGO_ENABLED=0 go build -o dist/local/cli-smoke ./tests/e2e/cli
    dist/local/cli-smoke

# The smoke of the key-value store against the running local installation (`just local-up` first, with the identity
# provider of `just local-idp`): alice signs in and runs each command of `sluis kv` on a secret of the store `dev`; in between
# root starts a new generation of the key of the store with `sluis key rotate`, and the values are rewrapped and read back; the generations are listed and a dry run of a retirement is refused. The
# records are found in the audit log and `sluis audit verify` checks the log. Each run leaves the key one generation more.
# Exits non-zero on any failure. Needs Docker.
local-kv-smoke:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person kv

# A program on Kubernetes gets a storage key (ADR 0107), against the running local installation (`just local-up` first): the
# run declares a cluster of its own and a rule, asks /credentials/example-cache through entry with a token it signs, and checks
# the key offline with the made-up parent key of the run. Cloudflare is not called. The job `smokes` of CI runs it.
local-program-key-smoke:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person program-key

# The smoke of exporter@'s backup job against the running local installation (`just local-up` first, with the identity
# provider of `just local-idp`): alice writes a KV secret and revokes a session of her own, the run gets a BackupPlan with
# two keys made for it, exporter@ is asked for an archive with SIGUSR1, and the archive, opened with the test key, is
# compared with what store@ holds; `backup.completed` is in the audit log. The plan asks for the copy of the audit log
# too: the copy's folder alone holds that fact and no pointer and passes `sluis audit verify`, and the driver over the
# writer's folder refuses a write. The run's own BackupPlan is put back. Needs Docker. The job `smokes` of CI runs it.
local-backup-smoke:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person backup

# The proof of a restore against the running local installation (`just local-up` first, with the identity provider of
# `just local-idp`; ADR 0089). IT DELETES THE RUN'S DATA and brings it back from a backup made in the same run: alice signs in,
# writes a KV secret and keeps a refresh token; the run is backed up; `local.sh restore-window` stops the actors and empties
# the durable and temp stores; `store restore plan` and `apply` restore, and a second apply is refused; everything starts
# again, a second archive holds the items of the first, the secret reads under a new ETag, the old refresh token is refused
# and `sluis audit verify` checks the log. It acts only on a project whose containers this checkout made. Needs Docker. The
# jobs `smokes` and `smokes-browser` of CI run it.
local-restore-smoke:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person restore

# The proof of a restore onto a NEW node against the running local installation (`just local-up` first, with the identity
# provider of `just local-idp`; ADR 0091). IT DELETES THE WHOLE RUN: the recovery pair of the run is replaced, after an archive
# key@ deletes the wraps for the first one (`local.sh remove-unlisted-wraps`), and after a copy of the audit log `local.sh
# lose-node` removes every container and volume; a new node makes its own key, `store restore prepare` wraps the data keys
# for it with the recovery pair, `plan` and `apply` restore, and what a user and the operator see is checked. `just
# local-lost-node-smoke stolen` also takes the lost node out of the KeyPlan and leaves its wraps out. The installation
# that stays is the new node's, with a new audit log. It acts only on a project whose containers this checkout made. Needs
# Docker. The job `smokes-browser` of CI runs the form `stolen`, last.
#
# `withdrawn` is another run, on a new installation (`just local-up`, at most ten minutes before): two more nodes join
# (`local.sh add-node`), the third is stolen, and an operator withdraws it with `sluis key revoke --node` and goes through the steps of
# docs/security/incident-response.md, "A board", with the exit code of each command checked. Nothing is restored. CI does not
# run it.
local-lost-node-smoke *variant:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person lost-node {{ variant }}

# The smoke of `sluis kube`, `sluis kubeconfig` and `sluis aws` against the running local installation (`just local-up` first,
# with the identity provider of `just local-idp`): etcd and a Kubernetes API server in containers on the project's network, images
# pinned by digest, which trust the installation's issuer; alice signs in, kubectl (from its pinned image) runs with the file
# `sluis kubeconfig` prints, and `sluis aws` is checked against a fake STS. It removes what it made. Exits non-zero on any
# failure. Needs Docker. The job `smokes` of CI runs it.
local-kube-smoke:
    CGO_ENABLED=0 go build -o dist/local/kube-smoke ./tests/e2e/kube
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/kube-smoke

# The smoke of deploy/envoy/mcp.yaml, the standard Envoy in front of an MCP server that checks no token
# (docs/integrations/envoy.md): the test reads that file, replaces addresses, ports and the issuer only, and runs the pinned
# Envoy image on the host's network against an issuer, a server and a data store in the test. It needs no local installation.
# Exits non-zero on any failure. Needs Docker on Linux. The job `smokes` of CI runs it. About half a minute, plus the image.
envoy-smoke:
    SLUIS_ENVOY_SMOKE=1 go test -count=1 -v ./tests/e2e/envoy/

# The OpenID Foundation conformance suite against the running local installation (`just local-up` first, with the identity
# provider of `just local-idp`): the suite in containers, every image pinned by digest, alice signing in where it asks a person to,
# each module judged against tests/conformance/expected.yaml, then the gate of requirement tests. The plans are the certification
# plans of Config, Basic, RP-Initiated Logout, Back-Channel Logout and Form Post OP; a run is not a certification
# (docs/standards/conformance.md). session is started again before and after the run, so that it can reach the suite. The
# workflow Conformance runs it.
local-conformance:
    tests/conformance/run.sh

# Search the audit log through the audit front of the running local installation (`just local-up` first): `just
# local-audit-search 'action:signer.sign since:2m'`. A word like key:value is a filter (action, status, actor, trace,
# record, project, tenant, since), any other word is free text; the tenant is the grant that is asked for, by default
# the operator's tenant (the boundary's default tenant, ADR 0058).
# The records appear a few seconds after the event: the writer seals every 5 s and the indexer follows.
local-audit-search *query:
    go run ./tools/harness/audit-search -ca .cache/local/ca/ca.pem {{ query }}

# REQ-AUDIT-180 on the running local installation (`just local-up` first): an installation with no traffic writes at most 60
# audit records an hour. It waits 90 s for the tail of what ran before, reads the audit log once through the audit front, and
# fails (1) over 3 records in the next 180 s (60 an hour, scaled to the window), (2) when the run holds a summary of folded
# refusals (key@ and the transport fold a flood past 10 a minute and stop its facts after about 5 minutes, which a window
# cannot see), and (3) when the run lacks one of the actions named in `expect` (the control: a 0 must not mean that the front
# saw nothing). It prints what wrote the records. It takes about 5 minutes. The health checks of the project (every 5 s) run
# all the while, so one that makes a refused call fails it. After the smokes, name what they wrote:
# `just local-idle-check key.start,signer.sign`, and `key.certificate.install` too under the preset `certificate`.
local-idle-check expect='key.start,policy.start':
    go run ./tools/harness/audit-search -ca .cache/local/ca/ca.pem -idle -idle-expect {{ expect }}

# The sign-in of `sluis login --issuer https://sluis.dev.local.test` for one user of the test identity provider (alice by
# default), headless: the harness fills in the identity provider's form and computes the TOTP code from the user's secret
# (SLUIS_KEYCLOAK_SECRETS), where a browser and an authenticator would. Prints what the CLI printed. Needs `local-up`.
local-login-headless user='alice':
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person login {{ user }}

# The browser proof of adding a passkey against the running local installation (`just local-up` first, with the identity provider of
# `local-idp`): a headless Chromium with a virtual authenticator, the root of the run in the NSS database of a home of its own, the
# registration flow, the script under its Content-Security-Policy, the Strict cookie, the sign-in with the passkey, and the refusals (tests/e2e/passkey/rig.mjs).
# Needs Chrome or Chromium and `certutil` (libnss3-tools; CERTUTIL names it). Deletes every passkey of the test tenant at the start and at the end (the ones it did not make as well; it prints a warning
# with the count it found) and lifts the hold it places. About 4 minutes. The job `smokes-browser` of CI runs it.
local-passkey-smoke:
    CGO_ENABLED=0 go build -o dist/local/spine ./tests/e2e/spine
    CGO_ENABLED=0 go build -o dist/local/audit-search ./tools/harness/audit-search
    SSL_CERT_FILE=.cache/local/ca/ca.pem node tests/e2e/passkey/rig.mjs

# The pages of the console in a real browser against the running local installation (`just local-up` first, with the identity provider of
# `local-idp`): an operator signs in, ends one sign-in and everything, blocks somebody with a reason, removes a passkey, lifts the block and
# signs out, and after each step a program of that person shows whether it is true (console/test/real/smoke.ts). The policy of the pages must
# stop nothing, and no page may ask another host for anything. SLUIS_CONSOLE_SHOTS names a directory for pictures. For an installation of
# its own, beside another one: `tests/e2e/console/run.sh all`. Needs a Chromium (CHROME) and `certutil`, as `local-passkey-smoke`.
local-console-smoke: console-install
    SSL_CERT_FILE="${SLUIS_CONSOLE_E2E_CA:-$PWD/.cache/local/ca/ca.pem}" node console/test/real/smoke.ts

# The M2 proof against the running local installation (`just local-up` first): the CLI signs alice in through the forwarder,
# entry, session, the upstream adapter and the identity provider; `sluis token --audience example-db` has exchange
# do the RFC 8693 exchange. It prints the claims of the ID token (sub the person's own subject, acr and amr as the upstream gave them) and of
# the exchanged token (groups narrowed to the audience), checks both against /jwks, finds the records of every step in the
# audit log and runs `sluis audit verify` on it. Exits non-zero on any failure. Needs Docker. The job `smokes` of CI runs it.
local-person-smoke:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person smoke

# The outside address, against the outside variant of the local installation (`SLUIS_LOCAL_OUTSIDE=1 just local-up`
# first; docs/contributing/local-harness.md): alice signs in through a stand-in for the tunnel's connector and the client
# refreshes there while home works, every path of home is outside a path that does not exist, the address header is the
# connector's, and a client's limit used up outside leaves home working. The job `smokes` of CI runs it last.
local-outside-smoke:
    CGO_ENABLED=0 go build -o dist/local/person ./tests/e2e/person
    SSL_CERT_FILE=.cache/local/ca/ca.pem dist/local/person outside
