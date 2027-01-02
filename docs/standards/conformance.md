---
title: Conformance
description: "What sluis proves in its own CI: the OpenID test plans v2 targets, the deny matrix, isolation vectors, driver host smoke tests and catalogue coverage."
status: partial
sidebar:
  order: 1
---

A claim of conformance is only worth what the test behind it is worth. sluis claims a profile only when a published test suite passes it, keeps the proof in the repository, and runs the suite often enough that the claim stays true. The standards themselves are in the [register](/standards/). The umbrella issue is [#850](https://github.com/truvity/sluis/issues/850).

This page is sluis's conformance: what the product proves in its own CI. atoom proves the contract of each driver and block, and sluis proves everything built on them ([Conformance beyond OpenID](#conformance-beyond-openid)).

## Which plans v2 targets

The plan names are the OpenID Foundation's; the exact plan identifiers are confirmed against the current suite release before the work on each starts. v2 keeps parity with v1 on the first four.

| Plan | What it covers | Status |
|---|---|---|
| Config OP | The discovery document and the key set | First wave |
| Basic OP | The code flow with PKCE (or the `nonce` for a confidential client that is set to it, [0021](/decisions/0021-clients/#the-client-declaration)), the ID token, UserInfo and refresh, for static client registration with discovery | First wave |
| RP-Initiated Logout OP | `end_session`, `id_token_hint`, post-logout redirects; every logout submission must include it | First wave |
| Back-Channel Logout OP | The signed logout token, its two-minute expiry and no `nonce` | First wave |
| Form Post OP | `response_mode=form_post` for the code flow; the auto-submit page has a strict CSP that allows its one script by hash, with a `form-action` of the redirect URI's origin | The certification plan runs, with a confidential client; one of its modules fails ([below](#what-is-released)) |
| WebAuthn, with a browser virtual authenticator and a software authenticator library | The passkey flow. sluis claims no FIDO conformance: the FIDO Alliance's conformance tools are not run, and no row relies on them (decided 2026-11-07) | With passkeys ([#885](https://github.com/truvity/sluis/issues/885)) |
| Relying-party plans (Basic RP, Config RP and the logout RP plans that apply) | sluis as a client of an upstream provider, through the [generic OIDC upstream](/integrations/oidc-upstream/) | Later ([#930](https://github.com/truvity/sluis/issues/930)) |
| FAPI 2.0 Security Profile (Final) OP | The sender-constrained variant sluis supports in the core, DPoP (mutual TLS binding comes later); needs PAR, `private_key_jwt`, DPoP, RFC 9207 and, for some variants, JAR | In the core, beside the Basic plans ([#929](https://github.com/truvity/sluis/issues/929)); not yet run in CI |
| FAPI 2.0 Message Signing OP | Signed requests and responses, on top of the Security Profile | With its first relying party ([#929](https://github.com/truvity/sluis/issues/929)) |
| CIBA, poll mode | Approval with a passkey on the approving device | Later: after the parity milestone, once a real consumer exists ([#980](https://github.com/truvity/sluis/issues/980)) |

The optional plans follow [ADR 0017](/decisions/0017-identity-and-sign-in/).

### The plans sluis does not claim

Users and auditors should not infer support from silence. These are not planned unless a decision changes them:

| Plan | Why not |
|---|---|
| Implicit OP and Hybrid OP | The implicit and hybrid response types are not served; code with PKCE replaces them. |
| Dynamic OP | Dynamic client registration is refused; Client ID Metadata Documents admit self-describing clients from allow-listed origins. |
| Session Management OP | A browser iframe mechanism. |
| Front-Channel Logout OP | Hidden iframes depend on third-party cookies, which browsers block. Back-channel logout is the path, and discovery does not advertise front-channel logout. |
| 3rd Party-Initiated Login OP | A sign-in starts at the client. Revisited if the console gets an app launcher. |
| FAPI 1.0 Advanced | Superseded by FAPI 2.0. |

A suite module may skip because the discovery document says a feature is not served. That is the intended outcome: **discovery is truthful**, and a skip is acceptable only when discovery explains it.

## How the tests run in CI

Conformance is a pipeline, not a ritual, because a run done by hand rots. The pipeline is [#931](https://github.com/truvity/sluis/issues/931), part of the core.

- **The suite** is a self-hosted instance of the open-source OpenID Foundation conformance suite.
- **Against the installations.** Each plan runs against the [local](/runtimes/#local) installation and the [lambda](/runtimes/#lambda) installation, through the [installation test harness](https://github.com/truvity/sluis/issues/877). The installation on [Kubernetes](/runtimes/#kubernetes) runs the same set, and FAPI 2.0 runs against the core issuer beside the Basic plans ([0038](/decisions/0038-fapi-2-profile/#the-profile)). Today only the local installation runs the suite; the others follow with their installations. The cloud installations run only in a restricted private runner group with no pull-request trigger ([#891](https://github.com/truvity/sluis/issues/891)).
- **When.** Against the local installation: on every pull request, every push to `main` and every night, and a failure stops the merge. Planned: the full set against the lambda and Kubernetes installations, nightly and on every release. A change that breaks a claimed plan fails CI.
- **The inputs.** sluis holds no accounts, even in tests. The harness signs people in through a real identity provider, Keycloak in a container on every push to `main` and nightly against two free cloud tenants ([ADR 0011](/decisions/0011-runtimes-and-installations/#the-local-installation)); the harness clients and that provider's realm are declared in a reviewed file. Passkeys are tested with a browser's virtual authenticator and a software authenticator library. The product carries no test code: the server under test is the released build, and only configuration differs.
- **The outputs.** Logs and result bundles are archived per release. Result exports hold client secrets, so what is published is the plan, the variant, the version and the counts.
- **The attended steps.** Some modules end at a page the suite cannot judge, such as an error page the issuer must show. The pipeline either compares the page automatically or hands it to a reviewer, as [#931](https://github.com/truvity/sluis/issues/931) settles.

## What is released

The core runs the suite in CI against the local installation, with the suite's certification plans for five profiles: Config OP, Basic OP, RP-Initiated Logout OP, Back-Channel Logout OP and Form Post OP (`oidcc-config-certification-test-plan`, `oidcc-basic-certification-test-plan`, `oidcc-rp-initiated-logout-certification-test-plan`, `oidcc-backchannel-rp-initiated-logout-certification-test-plan`, `oidcc-formpost-basic-certification-test-plan`). All but the first run with discovery, `client_registration=static_client` and confidential clients that may skip PKCE when the request carries a nonce; the logout plans run with `response_type=code`. **A run is not a certification, and the core cannot claim to be OpenID certified:** some modules do not pass, and some wait for a person ([what stands between](#what-stands-between-the-run-and-a-submission)). The FAPI 2.0 plans are not run in CI yet. The suite's comprehensive plan `oidcc-test-plan` ran as a public client before these; it no longer runs, because what it added (query variants of the redirect URI and a key rotation the runner does not do) is no part of a profile sluis claims.

- **The suite** is release v5.3.4 of the open-source suite, self-hosted: the Java application, MongoDB and the suite's nginx, in containers, every image pinned by digest (`tests/conformance/compose.yaml`). No account, no secret, no call outside the runner except the image pulls. A relay on the installation's Compose network gives the suite the issuer's name; the suite is a relying party of the released build, and nothing in the product knows about it.
- **The way back to the suite.** For back-channel logout sluis itself must reach the suite, and in the local installation `session` has no network. For the time of the run `run.sh` starts `session` again on the installation's network, with a CA made for the run as its trust roots, and at the end starts it again as it was. A second relay gives the suite the name `oidf-suite.local.test` there, and the suite's nginx has a certificate for that name. No check of sluis is changed: it delivers to `https` only, and it checks the certificate.
- **The browser step.** The suite needs a person to sign in. A runner (`tests/conformance/runner`) takes the addresses the suite asks a person to visit and signs a test user in at the identity provider's forms, in one browser per plan, then delivers the redirect to the suite. The modules that end on a page of sluis's own run in a second plan whose scripted browser reads the page for its heading; their result is REVIEW, the best the suite gives a page. Two modules (`prompt=login`, `max_age=1`) ask for a screenshot of the second sign-in; the runner has none, so it uploads a blank stand-in, only after the identity provider asked for the password again, and their result is REVIEW too.
- **The sign-out.** In the logout plans the runner reads sluis's page that asks the person, presses "Sign out", and follows the way back to the suite when the page has one. Eight modules of the RP-Initiated Logout plan end where sluis sends the person nowhere. They ask for a screenshot of that page, so the runner uploads a blank stand-in, only after its browser stayed on the page that says it is signed out, and their result is REVIEW.
- **The installation's part.** Three clients, `oidf-confidential`, `oidf-confidential-2` and `oidf-logout` (`kind: confidential`, `pkce: nonce`), whose secrets `local-up` makes; the last one alone has a `backchannel_logout_uri`, so that the sign-out of another plan sends the suite no logout token; the RS256 purpose in the run's `KeyPlan`, so that discovery lists RS256; and an identity provider that states the `acr` value `urn:example:acr:mfa`, because the suite asks for every value of `acr_values_supported` and `session` refuses a sign-in that meets none.
- **The table.** `tests/conformance/expected.yaml` lists every module of every plan with the result it must end in. The runner fails on any difference, in either direction: a pass that fails, a fail that passes, a skip that runs, a pass that skips, a module the table lacks or the suite lacks. A module expected to fail or to skip carries the words of its failure or the suite's reason, and `cleared_by` says which planned work should make it pass. **An unexpected skip never reads as a pass.** A change that moves a result edits the table in the same pull request, with the reason.
- **The runner's probes.** The suite sends a valid PKCE request or none, so the runner asks for what the suite does not, as the public client `oidf-suite`, which always needs PKCE: no challenge, the method `plain`, an unsupported `response_type` and none at the authorization endpoint, and at the token endpoint a wrong verifier, none, and the challenge used as the verifier. Each must be refused as it should; a probe that fails fails the run.
- **The gate.** The Go tests in `tests/conformance/runner/gate_test.go` carry the requirement tags. Each says which conditions of which module the suite must have judged a success, and which probes must have passed; they skip without a run, and `run.sh` fails when one skips or does not pass.
- **The rows.** Twelve rows are proved by the gate, some of them together with tests of the actors: REQ-AUTHN-002, 005, 030, 058, REQ-TOKEN-010, 013, 030 and REQ-SESS-004, 008, 009, 020, 053. The run is part of the required check, so a failure stops a merge, and the rows are `done`. REQ-AUTHN-005 is the exception: it asks for `iss` on every response and the suite samples them, so it stays `partial`. Other rows that name the suite have no test in the gate yet and stay `partial`.
- **What the suite shows** (Config, Basic and Form Post measured 2026-12-24 against the local installation; the two logout plans measured 2026-12-28 in CI; a run that differs from `expected.yaml` fails; the table is the current statement):

  | Plan | Modules | PASSED | WARNING | REVIEW | SKIPPED | FAILED |
  | --- | --- | --- | --- | --- | --- | --- |
  | Config OP | 1 | 1 | 0 | 0 | 0 | 0 |
  | Basic OP | 35 | 20 | 3 | 4 | 7 | 1 |
  | RP-Initiated Logout OP | 11 | 3 | 0 | 8 | 0 | 0 |
  | Back-Channel Logout OP | 2 | 2 | 0 | 0 | 0 | 0 |
  | Form Post OP | 35 | 20 | 3 | 4 | 6 | 2 |

  - **FAILED.** `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` in the Basic and the Form Post plan: the request carries neither a nonce nor a `code_challenge`, and sluis refuses it by design (RFC 9700 section 2.1.1). The unsigned request object module in the Form Post plan: the request object holds the only `response_mode=form_post`, sluis does not read a request object it refuses, so the error comes in the query.
  - **WARNING.** The ID token carries `groups` unasked; UserInfo takes no access token in a form body; an essential `name` claim is not returned.
  - **REVIEW.** In the Basic and the Form Post plan the two error pages of sluis, and the two second sign-ins whose screenshot a person reviews. In the RP-Initiated Logout plan the eight sign-outs that send the person nowhere: the address is not registered or has a query added, the hint is changed, foreign or absent, or the request names no address.
  - **SKIPPED.** `scopes_supported` lists `openid` only (six modules in the Basic and in the Form Post plan), until the upstream's claims allow-list (REQ-TOKEN-006); and request objects are not served (Basic plan).
- **When and what it costs.** The workflow `Light` calls `.github/workflows/conformance.yaml` in its job `conformance`, in every run: on every pull request, whatever it changes (documents too), on every push to `main` and every night. The required check `light` needs it, so a failed, skipped or cancelled run stops the merge. It runs once for a commit and can also be started by hand. In CI the job takes about 20 minutes (measured 2026-12-28; the 13 modules of the logout plans are 15 seconds of them), so every merge waits about that long. The run of the suite itself took 4 minutes 30 seconds on a development machine with the images already pulled (2026-12-24, without the logout plans); the modules that wait for an authorization code to age or for a new one-time password take most of it. A red run on `main` is handled as [After the merge](/contributing/workflow/#after-the-merge) says.

### What stands between the run and a submission

- **The failed modules.** A submission cannot hold one. The request with no nonce and no PKCE is a decision of sluis; the Form Post request object needs sluis to read `response_mode` from a request object it refuses, or to serve request objects.
- **The screenshots.** A person replaces the runner's blank stand-ins, those of the eight sign-outs too, and reviews the error pages.
- **The rest of the submission** ([below](#what-certification-means-and-when)): a tagged release.

### Another installation

The conformance run, the person smoke and the passkey rig can run against an installation that already runs elsewhere. With the variables unset they run against the local one.

| Variable | Meaning | Default |
| --- | --- | --- |
| `SLUIS_E2E_HOST` | its host name; another name than the default makes the run "remote" | `sluis.dev.local.test` |
| `SLUIS_E2E_FRONT` | `address:port` of its HTTPS forwarder; a remote conformance run and a remote run of the kube smoke need an IP address on port 443 | `127.0.0.1:8443` (`SLUIS_LOCAL_PORT`) |
| `SLUIS_E2E_CA` | PEM file of its CA | the local run's CA |
| `SLUIS_E2E_RP_ID` | the passkey relying party id | `local.test` |
| `SLUIS_E2E_CLIENT_SECRET` | the secret of the confidential client `example-app` | the local run's file |
| `SLUIS_E2E_EXCHANGE` | `1` runs the person smoke's exchange steps remotely | off |
| `SLUIS_E2E_OIDF_CLIENT_SECRET` | the secret of the confidential client `oidf-confidential` | the local run's file |
| `SLUIS_E2E_OIDF_CLIENT2_SECRET` | the secret of the confidential client `oidf-confidential-2` | the local run's file |
| `SLUIS_E2E_OIDF_LOGOUT_SECRET` | the secret of the confidential client `oidf-logout` | the local run's file |

The installation needs the clients and test users of `tests/installations/local/config`, and the identity provider stays at `http://127.0.0.1:8180/realms/sluis-test`, which whoever runs the tests makes work. For the conformance table it also needs:

- the three confidential clients of `installation-client.json`, each with a secret in its secret source under `installation-client-secret--oidf-confidential`, `installation-client-secret--oidf-confidential-2` and `installation-client-secret--oidf-logout`, and `oidf-suite` for the probes;
- for the Back-Channel Logout plan a way from sluis to `https://oidf-suite.local.test:8443` that ends at the suite's nginx, with a certificate sluis trusts. `run.sh` makes that way for the local installation alone. Without it the plan ends in a TIMEOUT, so name the other plans in `SLUIS_OIDF_PLANS`;
- the purpose `{"purpose": "token-signing-rs256", "algorithm": "RS256", "slot": "88"}` in its `KeyPlan`, which the committed `key-plan.json` does not list (on a card the key is made in that slot at the next start);
- `urn:example:acr:mfa` and `urn:sluis:acr:passkey` in the boundary's `acr_values_supported`, and an identity provider that states `urn:example:acr:mfa` when asked, as the realm of `tests/installations/local/idp/realm.json` does. A boundary that lists a value its provider never states fails `oidcc-ensure-request-with-acr-values-succeeds`.

The suite's exports of a run hold the three client secrets: keep them as you keep the secrets.

The person smoke and the kube smoke also need the CLI at `dist/local/bin/cli/sluis`, and the kube smoke needs the clients `k8s:local` and `aws:local:deployer`. Steps that read containers or local files print `skipped (remote): ...` and are not passes. The passkey rig cannot delete passkeys remotely, so they stay on the test user, who may have ten.

## What certification means, and when

Passing the suite on your own and **certification** are different things. In the OpenID Foundation's certification programme an implementer submits the suite's results for a **specific version** and **profile**, with a statement, and the Foundation lists the implementation as certified for it. A logout submission must include RP-Initiated Logout plus one other logout profile.

Certification is not a security audit, not a FIPS validation (sluis has no FIPS build; see the [register](/standards/#crypto-and-compliance)), and not a promise about the next release. An external penetration test and a certification are conditions for calling a profile that serves customers' infrastructure calls production-ready.

The submission package and the self-certification statement are assembled by a script from a release's archived results, so a submission is a by-product of a release, not a separate project.

:::note[Proposed]
Certification comes after v2 passes the first-wave plans in CI on a tagged release, and not before v2 reaches parity with v1; there is no date ([#931](https://github.com/truvity/sluis/issues/931)). FAPI 2.0 certification follows when PAR, DPoP and `private_key_jwt` ship ([#929](https://github.com/truvity/sluis/issues/929)).
:::

## Conformance beyond OpenID

OpenID plans cover the protocol surface. These cover what sits underneath, and each runs in sluis's own CI:

- **The deny matrix.** The kind registry and the actor registry generate tests that prove an actor cannot do what they do not say: every pair of actors is tried against both layers of the call graph ([Architecture](/architecture/), [0003](/decisions/0003-units-transports-and-fusion/#the-call-graph)).
- **The isolation vectors** ([#950](https://github.com/truvity/sluis/issues/950)). Every control of the [threat model](/security/threat-model/) has vectors in the [isolation area](/requirements/iso/) of the requirements catalogue. Each is an attempt that must fail at a named layer while the harness switches the other layers off. A vector that is refused even with every layer off is void, so a passing run proves each layer on its own.
- **The smoke test of each atoom driver host.** `just atoom-smoke` runs one test for each host that sluis keeps in `drivers/`: the host starts atoom's driver behind its guarded socket and one round trip comes back. It proves sluis's host, not the driver.
- **The vectors of the standards and of sluis's formats.** The config documents run as one set of vectors through the Rust and the Go reader ([Config documents](/reference/signed-config/#vectors)); the bootstrap file and the YAML profile have schema vectors that both readers must agree on; the policy example has Cedar test vectors ([Policy](/reference/policy/#test-vectors)); the canonical-JSON corpus belongs to audit.
- **The kits' conformance vectors** ([#861](https://github.com/truvity/sluis/issues/861)). The two kits, Go and Rust, pass one conformance suite ([0012](/decisions/0012-the-language-follows-the-executable/#the-rules), R9): Connect over Unix sockets with peer credentials, the typed store client, configuration from the generated JSON Schema, the CLI conventions and OpenTelemetry.
- **Policy tests** ([#852](https://github.com/truvity/sluis/issues/852)) for the grant naming, the matchers and the lifetimes, and a shared test for every credential-minter integration: create a credential, use it, let it expire, and sweep.

### What atoom proves

atoom proves the contract of each driver and block with the conformance kit of its port, run through the driver's socket, and with the driver's own integration tests; it proves nothing about a product built on top ([atoom 0014](https://github.com/opwerm/atoom/blob/master/docs/decisions/0014-what-atoom-proves.md)). The kits are [`store/conformance`](https://github.com/opwerm/atoom/blob/master/store/conformance/docs/suite.md), [`source/conformance`](https://github.com/opwerm/atoom/blob/master/source/conformance/docs/suite.md), `key/conformance`, `blob/conformance` and the kits of the other ports, each next to its port. A driver passes its suite or it is not a driver, and the in-memory driver passes too.

A requirement of sluis whose behaviour is atoom's is marked `gap: proved-in-atoom` in the catalogue. The mark says that the proof is atoom's kit in atoom's CI and that sluis runs only the smoke test of its host; it is not a failing test of this repository. Each time sluis takes a new atoom (a new pin, then a new release), it runs its own conformance again, because atoom's tests cannot see what sluis builds on its drivers.

## How much of the catalogue an external suite checks

The [requirements catalogue](/requirements/) says, for each requirement, how it is verified. A requirement is **externally checked** when its verification includes a published conformance suite or a set of test vectors, rather than only a test of sluis's own or a manual review. The site build computes the figures below from the catalogue, so they are never out of date.

[[coverage-table]]

## Where to follow it

[#850](https://github.com/truvity/sluis/issues/850), OpenID conformance; [#929](https://github.com/truvity/sluis/issues/929), FAPI 2.0; [#930](https://github.com/truvity/sluis/issues/930), the relying-party plans; [#931](https://github.com/truvity/sluis/issues/931), the pipeline; [#950](https://github.com/truvity/sluis/issues/950), the isolation vectors.
