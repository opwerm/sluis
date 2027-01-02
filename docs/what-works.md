---
title: What works
description: Every function of sluis version 2, with its state (released, in the next release or planned) and what proves it.
status: page
badge: false
---

sluis version 2 is **in test**: it runs, but not yet for work you depend on. Use test data only.

This table lists each function once. It has three states:

- **released**: in version 0.1.0-alpha.2 of 1 January 2027. You can download it.
- **in the next release**: in the source on `main`, in no release yet.
- **planned**: no code yet. No date is promised.

The third column says what proves it: the test, and what the test runs against. A container and a stand-in are not the real thing, and the column says which one it was.

| Function | State | What proves it |
|---|---|---|
| **Sign-in and tokens** | | |
| A person signs in with the account at your OpenID Connect identity provider | released | Tested: [`tests/e2e/person/flow.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/flow.go), against Keycloak in a container. Tried once by hand with a Google account and a passkey on a hardware key. Microsoft Entra is not tried yet. |
| A person signs in with a passkey | released | Tested: [`tests/e2e/passkey/rig.mjs`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/passkey/rig.mjs), in a headless browser with a virtual authenticator. |
| Sign-in from a device that has no browser | released | Tested: [`tests/e2e/person/device.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/device.go), in containers. |
| `sluis login` and `sluis token` on the command line, with token exchange (RFC 8693) | released | Tested: [`cli/sluis/login_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/login_test.go), against a stand-in identity provider, and [`tests/e2e/person/smoke.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/smoke.go), in containers. |
| Discovery document and key set for your applications | released | Tested: [`actors/entry/tests/edge.rs`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/entry/tests/edge.rs) compares the served document with a fixed file. See [Examples](/examples/). |
| The OpenID Foundation's test plans Config OP, Basic OP, RP-Initiated Logout OP, Back-Channel Logout OP and Form Post OP | released | Run: [`tests/conformance/expected.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/conformance/expected.yaml), suite release-v5.3.4, in containers. This is not a certification. The file names the modules that do not pass. |
| An application proves itself with a signature (`private_key_jwt`) | released | Tested: [`tests/e2e/person/assertion.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/assertion.go), in containers. |
| A token for one declared resource (RFC 8707) | released | Tested: [`tests/e2e/person/resource.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/resource.go), in containers. |
| An AI agent gets a session only after the person allows it | released | Tested: [`tests/e2e/person/agent.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/agent.go), in containers. |
| Sign-out: `/end_session`, back-channel logout to your applications, and the page `/sessions` | released | Tested: [`tests/e2e/person/sessions.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/sessions.go), in containers. |
| Check a sluis token in front of your server with Envoy ([`deploy/envoy/mcp.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/deploy/envoy/mcp.yaml)) | released | Tested: [`tests/e2e/envoy/envoy_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/envoy/envoy_test.go), with Envoy 1.39.6 in a container. |
| Check a sluis token inside your Go server (`sluis.id/sdk/resource`) | released | Tested: [`sdk/resource/server_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/sdk/resource/server_test.go) and [`sdk/resource/token_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/sdk/resource/token_test.go). |
| **Access to your systems** | | |
| `sluis kube`: access to a Kubernetes cluster | released | Tested: [`tests/e2e/kube/`](https://github.com/opwerm/sluis/tree/v0.1.0-alpha.2/tests/e2e/kube), against a real Kubernetes API server. |
| `sluis aws`: short-lived AWS credentials | released | Tested: [`tests/e2e/kube/sts.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/kube/sts.go), against a stand-in for AWS. Not tried against AWS. |
| The token of a Kubernetes workload is checked and recorded. The workload gets nothing for it yet | released | Tested: [`actors/exchange/internal/exchanged/k8s_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/exchange/internal/exchanged/k8s_test.go). |
| **Secrets and keys** | | |
| Key-value store for secrets that cannot be short-lived (`sluis kv`) | released | Tested: [`tests/e2e/person/kv.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/kv.go), in containers, and [`cli/sluis/kv_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/kv_test.go). |
| Keys for other programs: a program locks its data with a key that stays in sluis | released | Tested: [`actors/programs/internal/programsd/service_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/programs/internal/programsd/service_test.go). On boards, with test keys only. See [Keys for other programs](/integrations/program-keys/). |
| A new generation of the data key, and the end of an old one | released | Tested: [`actors/key/internal/keyd/rotate_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/key/internal/keyd/rotate_test.go) and [`cli/sluis/keyrotate_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/keyrotate_test.go). |
| sluis stores no password | released | The list of everything sluis stores, [`docs/architecture/kinds.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/docs/architecture/kinds.yaml), has no kind for a password. |
| **People and the log** | | |
| Hold and release a person, end their sign-ins, remove a passkey | released | Tested: [`tests/e2e/person/persons.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/persons.go), in containers. A held person's refresh and new sign-in are refused. |
| The same on a node, as root, when nobody can sign in | released | Tested: [`tests/e2e/person/root.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/root.go), in containers, and [`cli/sluis/persons_local_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/persons_local_test.go). |
| See which programs were told that a session ended | released | Tested: [`cli/sluis/persons_logouts_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/persons_logouts_test.go). |
| Audit log of each step. `sluis audit verify` refuses a changed copy | released | Tested: [`tests/e2e/spine/verifyrefusal.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/spine/verifyrefusal.go), in containers. The last byte of every entry bundle is changed; the command ends with exit code 3 and names the files. |
| Each part of sluis reaches only the parts on its list | released | Tested: [`tests/deny/deny_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/deny/deny_test.go), on the installation for one machine. Every pair that is not on the list is refused. |
| Errors in one form, problem details (RFC 9457) | released | Tested: [`actors/entry/tests/edge.rs`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/entry/tests/edge.rs). The list is on [Problems](/reference/problems/). |
| **Configuration and console** | | |
| `sluis config check`: check the configuration without a running sluis | released | Tested: [`cli/sluis/configcheck_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/configcheck_test.go). See [Examples](/examples/). |
| Small console in the browser. It is off until you configure it | released | Tested: [`tests/e2e/console/run.sh`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/console/run.sh) and [`console/test/browser/flows.test.ts`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/console/test/browser/flows.test.ts), in a headless browser. See the [live demo](/demo/). |
| **Backup and loss** | | |
| Backup and restore | released | Tested: [`backup.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/backup.go) and [`restore.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/restore.go) in `tests/e2e/person/`, in containers. Rehearsed on one test board with test keys. |
| Replace a lost node | released | Tested: [`tests/e2e/person/lostnode.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/lostnode.go), in containers. |
| Withdraw a stolen board | released | Tested: [`tests/e2e/person/withdrawnnode.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/withdrawnnode.go), in containers. |
| **Install** | | |
| Install on one machine with Docker Compose | released | Its smoke tests run on every push to `main`: [`tests/e2e/spine/smoke.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/spine/smoke.go), [`tests/e2e/person/smoke.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/smoke.go). |
| Packages `.deb` and `.rpm`, for amd64 and arm64 | released | The [release](https://github.com/opwerm/sluis/releases/tag/v0.1.0-alpha.2) holds 46 `.deb` and 46 `.rpm` files with their checksums. Built and tested by [`tools/release/packages/`](https://github.com/opwerm/sluis/tree/v0.1.0-alpha.2/tools/release/packages). |
| Install, update and go back one version on a board, from packages | released | Tested: [`deploy/verify/lifecycle.sh`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/deploy/verify/lifecycle.sh), the packages in containers of the supported systems. On a board: by hand, on test boards, with test keys. |
| The packages and the deploy for three boards, with test keys | released | No automatic test. On test boards, with test keys. The power-cut test is planned. |
| A release with checksums, SBOMs and a signed git tag | released | The [release](https://github.com/opwerm/sluis/releases/tag/v0.1.0-alpha.2) on GitHub. |
| **In the next release** | | |
| Short-lived keys for Cloudflare R2 buckets, for a program on Kubernetes | in the next release | On `main`. Tried against a stand-in only, not against Cloudflare. |
| An audit log for each board | in the next release | On `main`; "Unreleased" in the [changelog](/changelog/). |
| The command `sluis node can-serve` | in the next release | On `main`; "Unreleased" in the [changelog](/changelog/). |
| `sluis config check` also refuses rules that the running sluis would refuse | in the next release | On `main`; "Unreleased" in the [changelog](/changelog/). |
| A `state` value of up to 1024 bytes at sign-in | in the next release | On `main`; "Unreleased" in the [changelog](/changelog/). |
| The new look of the console | in the next release | On `main`. The [live demo](/demo/) shows it. |
| **Planned** | | |
| Credentials for programs and CI jobs, from a proof of who they are, with no stored secret | planned | |
| Real keys on boards, for real use | planned | |
| The promise that an update keeps your data | planned | It starts with release 0.1.0. |
| The move from version 1 | planned | |
| Groups from your directory | planned | |
| GitHub: tokens of a GitHub App, and teams that follow your groups | planned | |
| Cloudflare API tokens. Slack channels that follow your groups | planned | |
| What a Kubernetes workload gets for its token. Secrets of the key-value store read from a cluster | planned | |
| An MCP client that nobody registered before (client ID metadata documents) | planned | |
| Certificates for SSH and for PostgreSQL | planned | |
| Installation on AWS Lambda and on Kubernetes | planned | See [Where it runs](/where-it-runs/). |
| Package repositories for `apt` and `dnf`, a chart, zips for AWS Lambda | planned | |
| Signed release files | planned | Released: checksums and a signed git tag. |
| Sign-in for recovery when your identity provider is down | planned | |
| Approval of a request in chat | planned | |
| The rest of the console | planned | |
| The power-cut test of three boards | planned | |
| SAML and SCIM | planned | Later than the rest. |

## Not planned

These are decisions, not delays: dynamic client registration, front-channel logout, OpenID Connect session management, rich authorization requests, the JWT bearer grant, and a FIPS build. The reasons are in [Standards](/standards/).

## What the states do not say

- "released" does not mean ready for work you depend on. All of version 2 is in test.
- A test in containers proves the behaviour on one machine. It does not prove it on your hardware or with your identity provider.
- sluis has had no independent security review.

What to take when sluis does not fit: [When not to use it](/when-not-to-use-it/). What changed in each release: [Changelog](/changelog/).
