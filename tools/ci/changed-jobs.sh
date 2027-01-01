#!/usr/bin/env bash
# Say which of the code jobs of light.yaml have to run: go (code-go-checks and code-go-tests), tools (code-tools), rust (code-rust),
# and whether the change can change a dependency (deps), for which a pull request runs the advisory check too, or can affect
# keys, storage or backup (restore), for which a pull request runs the backup, restore and lost-node smokes too.
#
#   EVENT=push GH_TOKEN=... GITHUB_REPOSITORY=... changed-jobs.sh   the change since the newest commit of main whose checks passed
#   EVENT=pull_request BASE=<commit> changed-jobs.sh                the change since <commit>
#   changed-jobs.sh --files                                         the changed paths are on the standard input, one on each line
#
# The answer is five lines on the standard output, `go=`, `tools=`, `rust=`, `deps=` and `restore=`, each `true` or `false`;
# the standard error says why.
# IN EVERY CASE OF DOUBT THE JOB RUNS: a run by hand or of the night, a base that is unknown or cannot be read, a change with no
# file, and a file that no rule below names. So the rules say only what CANNOT affect a job: a new folder runs all three code
# jobs until it is listed. `deps` is the exception for an unnamed file: see judge_deps.
# tools/ci/changed_test.go holds the rules to what the sources of each job name, and to the Go packages they are built of.
set -euo pipefail

declare -A why=() # a job that has to run, and the first reason

# mark <job>... -- <why>: the jobs run.
mark() {
    local jobs=() job
    while [ "$1" != -- ]; do jobs+=("$1"); shift; done
    shift
    for job in "${jobs[@]}"; do
        [ -n "${why[$job]:-}" ] || why[$job]=$1
    done
}

answer() {
    local job
    for job in go tools rust deps restore; do
        if [ -n "${why[$job]:-}" ]; then
            echo "changed-jobs: $job runs: ${why[$job]}" >&2
            echo "$job=true"
        else
            echo "changed-jobs: $job does not run: no changed file can affect it" >&2
            echo "$job=false"
        fi
    done
}

# Everything runs, whatever changed.
all() {
    mark go tools rust deps restore -- "$1"
    answer
    exit 0
}

# judge_deps <path>: mark `deps` when the file can change which dependency versions are shipped or built with, or how the
# advisory check (advisories.yaml, tools/advisories) judges them. It is apart from the rules of the code jobs, whose first
# match says nothing of this. A file that no rule here names does NOT mark it, because a new lock file cannot be recognised
# by its name: A NEW KIND OF LOCK FILE MUST BE ADDED HERE. tools/ci/changed_test.go holds these rules to the lock files
# that tools/advisories scans.
judge_deps() {
    case "$1" in
        # Manifests and lock files, wherever they are.
        go.mod | */go.mod | go.sum | */go.sum | go.work* | */go.work*) ;;
        Cargo.toml | */Cargo.toml | Cargo.lock | */Cargo.lock) ;;
        package.json | */package.json | yarn.lock | */yarn.lock | package-lock.json | */package-lock.json | pnpm-lock.yaml | */pnpm-lock.yaml) ;;
        # The toolchains and the tools: govulncheck reads the standard library of the Go that devbox pins.
        rust-toolchain.toml | devbox.json | devbox.lock) ;;
        # The check itself: its recipes, its program and ignore list, its job and the settings of its tools.
        Justfile | tools/advisories/* | .github/workflows/advisories.yaml) ;;
        deny.toml | osv-scanner.toml | */osv-scanner.toml | .cargo/audit.toml) ;;
        *) return 0 ;;
    esac
    mark deps -- "$1 changed"
}

# judge_restore <path>: mark `restore` when the file can affect keys, storage or backup, which the job restore-smokes of
# light.yaml proves on the local installation (the backup, restore and lost-node smokes). The same rule of doubt: the
# second list says what CANNOT affect them, and a file that neither list names runs them. The first list comes first,
# because a path of it may match a wider pattern of the second. tools/ci/changed_test.go holds the rules to what the
# executables under test are built of.
judge_restore() {
    case "$1" in
        # The job, its recipes, its toolchain and the versions of what it is built from.
        .github/workflows/light.yaml | tools/ci/changed-jobs.sh | tools/ci/archive.sh | Justfile) ;;
        devbox.json | devbox.lock | rust-toolchain.toml | go.mod | go.sum | Cargo.toml | Cargo.lock) ;;
        # The actors that hold the keys, the data and the secrets and make the backup, and their drivers.
        actors/key/* | actors/store/* | actors/kv/* | actors/exporter/* | drivers/key/* | drivers/store/* | drivers/exporter/*) ;;
        # The contracts and the schemas of the key plan, the backup, the boundary and the bootstrap file.
        proto/* | gen/* | third_party/* | schema/schema.go) ;;
        schema/key-plan/* | schema/backup-plan/* | schema/boundary/* | schema/bootstrap/* | schema/kv-store/* | schema/minter-bounds/* | schema/installation-minter-target/*) ;;
        # The installation, its identity provider, and the programs that drive the smokes.
        deploy/local/* | tests/installations/local/* | tests/e2e/person/* | cli/sluis/* | tools/internal/jsondoc/*) ;;
        tools/ci/retry.sh) ;;
        tools/harness/ca/* | tools/harness/config-seed/* | tools/harness/kclogin/* | tools/harness/upstream-subjects/*) ;;

        # What cannot affect them: pages, the website, the prose and what only GitHub or a release reads.
        docs/* | site/* | console/* | .claude/*.md | .github/ISSUE_TEMPLATE/* | lychee.toml | renovate.json) return 0 ;;
        AGENTS.md | CHANGELOG.md | CLAUDE.md | CONTRIBUTING.md | GOVERNANCE.md | README.md | SECURITY.md | LICENSE) return 0 ;;
        .github/workflows/* | .github/actions/* | .github/devbox/* | .github/dependabot.yaml) return 0 ;;
        .golangci.yaml | .goreleaser.yaml | tools/ci/*) return 0 ;;
        # The other actors and drivers, and the parts of the kits that the programs under test are not built of.
        actors/adapter-cloudflare/* | actors/adapter-upstream-oidc/* | actors/ca/* | actors/console/* | actors/entry/* | actors/exchange/* | actors/indexer/*) return 0 ;;
        actors/policy/* | actors/programs/* | actors/reader/* | actors/session/* | actors/signer/* | actors/writer/*) return 0 ;;
        actors/README.md | drivers/README.md | drivers/indexer/* | drivers/writer/* | cli/README.md) return 0 ;;
        kits/go/clientauth/* | kits/go/groupsclaim/* | kits/go/k8stoken/* | kits/go/lifetime/* | kits/go/tokencert/*) return 0 ;;
        kits/rust/sluis-kit-echo/* | kits/conformance/*) return 0 ;;
        schema/audit-catalogue/* | schema/audit-log/* | schema/exchange-trust/* | schema/front-host/*) return 0 ;;
        schema/installation-client/* | schema/rate-bound/* | schema/sign-in-methods/*) return 0 ;;
        schema/token-lifetime/* | schema/upstream/* | schema/program-trust/* | schema/program-keys/*) return 0 ;;
        # Other tests, tools and deployments.
        tests/auditcatalogue/* | tests/conformance/* | tests/deny/* | tests/deps/* | tests/e2e/*) return 0 ;;
        tests/jwtbcp/* | tests/keys/* | tests/testdata/*) return 0 ;;
        tools/advisories/* | tools/atoom/* | tools/audit/* | tools/auditlog/* | tools/checks/* | tools/configjson/*) return 0 ;;
        tools/gen/* | tools/ocsf/* | tools/release/* | tools/verify/* | tools/workflows/*) return 0 ;;
        tools/harness/audit-search/* | tools/harness/certifier/* | tools/harness/keyset-check/*) return 0 ;;
        tools/harness/r2-temp-credential-spike/*) return 0 ;;
        deploy/boards/* | deploy/release/* | deploy/vendor/* | deploy/verify/*) return 0 ;;

        *) mark restore -- "$1 changed, and no rule says that it cannot affect keys, storage or backup" ;;
    esac
    mark restore -- "$1 changed"
}

# judge <path>: mark the jobs that the file can affect. The first rule that matches decides, so the order matters.
judge() {
    local f=$1 said="$1 changed"
    judge_deps "$f"
    judge_restore "$f"
    case "$f" in
        # What the jobs run with.
        .github/workflows/light.yaml | .github/actions/* | tools/ci/* | Justfile | devbox.json | devbox.lock | rust-toolchain.toml)
            mark go tools rust -- "$said" ;;
        # The devbox of one job. The Go tests read devbox files too.
        .github/devbox/code-go/*) mark go -- "$said" ;;
        .github/devbox/code-tools/*) mark go tools -- "$said" ;;
        .github/devbox/code-rust/*) mark go rust -- "$said" ;;

        # Code and manifests, wherever they are: Go tests walk the whole repository for them.
        *.rs | Cargo.toml | */Cargo.toml | Cargo.lock) mark go rust -- "$said" ;;

        # Documentation that a test or a crate reads. The registries of the architecture are read by name; its pages are pages.
        docs/architecture/actors.yaml) mark go tools -- "$said" ;;
        docs/architecture/keys.yaml | docs/architecture/kinds.yaml) mark go rust -- "$said" ;;
        docs/architecture/audit-actions.yaml) mark go -- "$said" ;;
        docs/architecture/*.md) ;;
        docs/architecture/*) mark go tools rust -- "$said" ;;
        docs/distribution/dependencies.md | docs/concepts/audit.md) mark go tools -- "$said" ;;
        docs/reference/bootstrap-file.md | docs/reference/contracts.md | docs/reference/problems.md | docs/reference/policy-schema.cedarschema) mark go rust -- "$said" ;;
        docs/reference/cli.md | docs/reference/rules.md | docs/runtimes/bare-metal.md) mark go -- "$said" ;;
        docs/reference/approved-libraries.yaml) mark go -- "$said" ;;
        # Every other page, the website, and the prose at the top: no code job reads them.
        docs/*.md | docs/*.mdx) ;;
        site/*.go) mark go tools rust -- "$said" ;;
        site/*) ;;
        # The pages of the console: no Go or Rust program is built of them, and their own job runs always.
        console/*.go) mark go tools rust -- "$said" ;;
        console/*) ;;
        AGENTS.md | CHANGELOG.md | CLAUDE.md | CONTRIBUTING.md | GOVERNANCE.md | README.md | SECURITY.md | LICENSE) ;;
        .claude/*.md | .github/ISSUE_TEMPLATE/* | lychee.toml | renovate.json) ;;
        # The requirements catalogue: a Go test reads it.
        docs/requirements/*) mark go -- "$said" ;;

        # Other workflows, and the devbox files of other workflows: tests of the main Go module read them.
        .github/workflows/* | .github/dependabot.yaml) mark go -- "$said" ;;
        .github/devbox/packages/* | .github/devbox/rules/* | .github/devbox/site/* | .github/devbox/site-check/* | .github/devbox/console/* | .github/devbox/workflows/*)
            mark go -- "$said" ;;

        # Generated Go: the other modules import the messages of the configuration (config, and buf/validate), the programs
        # of the Rust tests those of key, policy, signer, store and type too.
        gen/go/sluis/entry/* | gen/go/sluis/exchange/* | gen/go/sluis/exporter/* | gen/go/sluis/integration/*) mark go -- "$said" ;;
        gen/go/sluis/reader/* | gen/go/sluis/session/*) mark go -- "$said" ;;
        gen/go/sluis/key/* | gen/go/sluis/kv/* | gen/go/sluis/policy/* | gen/go/sluis/signer/* | gen/go/sluis/store/* | gen/go/sluis/type/*) mark go rust -- "$said" ;;

        # The local installation: the AuditLog renderer (tools/auditlog) reads its audit documents and these two files.
        tests/installations/local/config/audit-log.json | tests/installations/local/config/boundary.json | tests/installations/local/audit/*)
            mark go tools rust -- "$said" ;;
        tests/installations/*) mark go rust -- "$said" ;;

        # What the release tools and their tests read. The Rust workspace does not, but for the program that it runs
        # (tools/release rust-changed, which is tools/release and tools/release/pkgs).
        tools/release/packages/* | tools/release/repo/*) mark go tools -- "$said" ;;
        tools/release/*.go) mark go tools rust -- "$said" ;;
        tools/release/* | .goreleaser.yaml | deploy/release/* | deploy/boards/*) mark go tools -- "$said" ;;

        # Go programs that a Rust test builds or runs, and Go files that a Rust test reads (tools/ci/changed_test.go).
        actors/key/* | actors/signer/tests/gojose/* | drivers/key/software/* | tools/verify/evidence/*) mark go rust -- "$said" ;;
        actors/programs/* | kits/go/k8stoken/*) mark go rust -- "$said" ;;
        actors/session/internal/sessiond/passkey.go | actors/exchange/internal/exchanged/subject.go) mark go rust -- "$said" ;;

        # The product program: the tests of the exporter verify the copy of the audit log with `sluis audit verify`.
        cli/sluis/* | tests/jwtbcp/*) mark go rust -- "$said" ;;

        # Trees of Go that neither the other modules nor the Rust workspace read.
        cli/* | actors/ca/* | actors/exchange/* | actors/session/* | actors/writer/* | actors/adapter-cloudflare/* | actors/adapter-upstream-oidc/*) mark go -- "$said" ;;
        tests/auditcatalogue/* | tests/conformance/* | tests/deny/* | tests/deps/* | tests/e2e/* | tests/jwtbcp/* | tests/keys/*) mark go -- "$said" ;;
        # A test of the release tools reads the glibc floor here (tools/release/pkgs/native_test.go).
        tools/gen/units/boards_scripts_test.go) mark go tools -- "$said" ;;
        tools/advisories/* | tools/atoom/* | tools/audit/* | tools/checks/* | tools/configjson/* | tools/gen/*) mark go -- "$said" ;;
        tools/harness/* | tools/internal/* | tools/ocsf/* | tools/workflows/*) mark go -- "$said" ;;
        deploy/local/* | deploy/vendor/* | deploy/verify/*) mark go -- "$said" ;;
        .golangci.yaml) mark go -- "$said" ;;
        tools/musl-alloc/*) mark go rust -- "$said" ;;

        # Go packages of the kit that nothing a Rust test builds, and no other module, imports.
        kits/go/clientauth/* | kits/go/groupsclaim/* | kits/go/lifetime/* | kits/go/tokencert/*) mark go -- "$said" ;;

        # The other Go modules (tools) do not read these, the Rust workspace may.
        actors/* | drivers/* | kits/rust/* | kits/conformance/* | proto/* | tests/testdata/* | third_party/*) mark go rust -- "$said" ;;
        kits/go/audit/* | kits/go/cli/* | kits/go/handoff/* | kits/go/pinrelease/* | kits/go/registry/* | kits/go/rpc/* | kits/go/store/* | kits/go/subject/* | kits/go/version/*) mark go rust -- "$said" ;;

        *) mark go tools rust -- "$1 changed, and no rule says what it cannot affect" ;;
    esac
}

judge_lines() {
    local f n=0
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        n=$((n + 1))
        judge "$f"
    done
    [ "$n" -gt 0 ] || mark go tools rust deps restore -- "no changed file was named"
}

if [ "${1:-}" = --files ]; then
    judge_lines
    answer
    exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [--files]" >&2; exit 2; }

base=${BASE:-}
case "${EVENT:-}" in
    pull_request) ;;
    push)
        # Not the commit before the push: that one may have failed, and a later commit that skips the job would then be green
        # although the job is still broken. So the change is that since the newest commit of main whose run of this workflow
        # passed; every job it skipped was passed by, or unaffected since, an earlier such commit.
        base=
        repo=${GITHUB_REPOSITORY:?changed-jobs: GITHUB_REPOSITORY is not set}
        passed=$(gh api "repos/$repo/actions/workflows/light.yaml/runs?branch=main&event=push&status=success&per_page=50" \
            --jq '.workflow_runs[].head_sha') || all "the runs of main could not be read"
        while IFS= read -r sha; do
            if [[ "$sha" =~ ^[0-9a-f]{40}$ ]] && git merge-base --is-ancestor "$sha" HEAD 2>/dev/null; then
                base=$sha
                break
            fi
        done <<<"$passed"
        ;;
    *) all "the event is '${EVENT:-}', which runs everything" ;;
esac

[ -n "$base" ] || all "no base commit is known"
git rev-parse -q --verify "$base^{commit}" >/dev/null || all "the base $base is not here"
# --no-renames: a file that moved out of a place that matters is named by its old path too.
files=$(git -c core.quotePath=false diff --name-only --no-renames "$base" HEAD) || all "the changes since $base could not be listed"
echo "changed-jobs: the change since $base:" >&2
printf '%s\n' "$files" >&2
judge_lines <<<"$files"
answer
