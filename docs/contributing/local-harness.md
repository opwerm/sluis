---
title: The local test harness
description: "How the local installation is put together, for people who work on it: topology, recipes, images, host names, TLS, the first start, sign-in and the idle check."
status: partial
sidebar:
  order: 8
---

This page is for people who work on the harness of the [local installation](/runtimes/local/). To run sluis, follow that page first. It has the prerequisites, the start, a sign-in, a token and an audit record.

## Read the bootstrap file

store@ reads one local file at start, the [bootstrap file](/reference/bootstrap-file/): the boundary and a driver socket for each of its four ports. Everything else is a plain config document ([Config documents](/reference/signed-config/)). The local file, abridged:

```yaml
# Abridged from tests/installations/local/bootstrap.yaml
boundary: dev
start_timeout: 30s

config_source: { driver: file, socket: /run/sluis/store/dev/config-source.sock }
secret_source: { driver: credential, socket: /run/sluis/store/dev/secret-source.sock }
durable: { driver: rqlite, socket: /run/sluis/store/dev/durable.sock }
temp: { driver: rqlite, socket: /run/sluis/store/dev/temp.sock }
```

- **One rqlite node serves both engine ports,** the engine of the boards with a cluster of one ([0005](/decisions/0005-the-store/#engines)).
- **The config directory is the trust anchor of config.** The file pins no key, because no configuration is signed: store@ trusts the directory it reads, which only the repository's owners write and the services mount read-only ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)).
- **A duration carries a unit** in the bootstrap file: one whole number and `s`, `m`, `h` or `d` ([0004](/decisions/0004-the-data-model/#schemas-are-protobuf)). A config document writes it in seconds, as the Protobuf JSON mapping does (`"900s"`; [0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/)).

## Check the configuration

`sluis config check` validates the bootstrap file and the config documents the way store@ does at start: each document is plain, each item is valid for its message, and the whole set is valid against the registries ([the command](/reference/cli/#sluis-config-check-and-explain)). The documents are JSON in the Protobuf JSON mapping, one for every config kind, in `tests/installations/local/config/` ([Config documents](/reference/signed-config/#the-payload)). The smoke of the command-line tool runs it, with `doctor`, `key status` and the other commands of the first version, against the running installation:

```sh
devbox run -- just local-cli-smoke
```

Run by hand on the set the installation runs, with `--runtime bare-metal`, the command prints lines like these:

```text
# Example output, shortened
ok bootstrap
ok installation config_source.driver
ok installation secret_source.driver
ok installation durable.driver
ok installation temp.driver
ok document Boundary
ok document TrustAnchors
ok document RegulatedParty
ok document KeyPlan
ok client-authentication InstallationClient.example-app: client_secret
ok client-class InstallationClient.example-agent: agent
ok client-class InstallationClient.example-app: human
ok resource-scopes InstallationClient.example-db.resources[0]: example.read, example.write (changes)
ok lock-mode AuditLog.default.lock_mode: none
ok set
```

There is one `document` line for each of the 33 config kinds. A `fail` line exits 3.

## Topology

```mermaid
flowchart LR
  b["Browser or<br/>test harness"] -- "https" --> f["forwarder<br/>(TLS ends)"]
  f -- "Unix socket" --> e["entry"]
  e --> a["actors and<br/>drivers"]
  a -- "http" --> s["idp-loopback<br/>(socat)"]
  s --> i["Keycloak<br/>(beside the project)"]
```

| Service | Image | What it is |
|---|---|---|
| `init` | A pinned Alpine | A one-shot service. It makes the volumes (owner, group and mode of every socket directory) and puts in them the config, the bootstrap file, the credentials and the forwarder's certificate from the seed that `local-up` prepared. Every other service waits for it |
| The actors and drivers | The release's images | One container per actor and per driver, generated from the registries: store@, key@ (with the `software` driver) and exporter@ (with the directory driver); the work actors `entry` (one instance for the boundary, one for audit's front), `signin`, `exchange`, `policy`, `signer`, `adapter-upstream-oidc` and `kv` (which `entry` routes `sluis.kv.v2alpha1.KvService` to), and `ca`, an add-on that runs only under the Compose profile `certificate`, which `local.sh` names under the preset `certificate`; and audit's `writer`, `indexer` and `reader` with their drivers, whose code still sits in sluis. The container of `signin` is still named `session`, as its executable. A driver runs beside its holder, and only the holder mounts its socket volume |
| `rqlite` | The pinned rqlite release | The engine, one node. Its client API is on the loopback address, and the driver's container shares rqlite's network namespace (`network_mode: service:rqlite`), so the driver is its only client ([0005](/decisions/0005-the-store/#engines)) |
| `forwarder` | Caddy, pinned by digest | Ends TLS for the two hosts and forwards by `Host` to the socket of the `entry` that serves them. The only service that publishes a port, on the loopback address |
| `idp-loopback` | `socat`, pinned by digest | The adapter's only way out. It shares the adapter's network and forwards `127.0.0.1:8180` to `SLUIS_UPSTREAM_TARGET`, because the test upstream's issuer is a loopback address, which the plain-http floor accepts in a `development` boundary ([0011](/decisions/0011-runtimes-and-installations/#the-local-installation)) |
| Keycloak | Keycloak 26.8, from a reviewed realm-import file | The upstream identity provider, a test fixture of the repository, not part of the Compose project: `local-idp` starts it as the container `sluis-idp` on port 8180. Users and groups are created per test through its admin API |

- **Identities and network.** Every container runs as the `uid:uid` of its registry entry, so the peer-credential checks work as on a host. Socket directories are volumes mounted read-write into the owner and read-only into a caller; key@ has one volume per caller, and a caller mounts its own alone. No container has a network except the forwarder and the adapter's sidecar, and `session` for the time of a [conformance run](/standards/conformance/#what-is-released) (`local.sh logout-window`). `entry` has no `check` command, so its health is the forwarder's probe of the discovery document through it.
- **The forwarder serves the key set that exporter@ publishes.** The directory driver writes `jwks` to a volume the forwarder mounts read-only. For `/jwks` the forwarder answers from that file with `Cache-Control: public, max-age=300` and `Access-Control-Allow-Origin: *` <!-- terms-allow: origin (the CORS header name) -->; before exporter@ has written it, the request goes on to `entry`, whose live key set is the fallback ([0009](/decisions/0009-export/#publishing-public-material)). exporter@ reads its destinations from `tests/installations/local/exporter/destinations.json` until store@ serves that kind.
- **The forwarder is a generic reverse proxy and no code of the product:** TLS in, HTTP over a Unix socket out, routed by `Host`, the local counterpart of the edge in front of the other installations ([Deployment](/architecture/deployment/#listeners)). Nothing depends on it being Caddy. The images' dependencies are in one matrix, [Runtime dependencies](/distribution/dependencies/).
- **The Compose file is generated from the registries,** like the systemd units, with the uids pinned (`just compose-gen`); a test fails while the committed file differs from what the registries make ([0011](/decisions/0011-runtimes-and-installations/#consequences)).
- **The files of `deploy/local/`:** `compose.yaml` and `init.sh` (generated), `compose.release.yaml`, `Dockerfile` (one image for every executable), `Dockerfile.rqlite`, `Caddyfile`, `build.sh` and `local.sh` (what the recipes call).
- **A second project on one machine** sets `COMPOSE_PROJECT_NAME`, `SLUIS_LOCAL_PORT` and `SLUIS_LOCAL_TAG`; the first is left alone, and `local-smoke` follows the same three variables.

## The outside variant

`SLUIS_LOCAL_OUTSIDE=1 just local-up` starts the installation as it stands behind a tunnel ([The edge connector](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket)). It is off by default, and a run keeps the setting until `local-down`.

- The run's copy of the `Boundary` declares `edge: cloudflare`, and `entry` gets `--outside-socket-gid`, so it makes `dev-outside.sock`.
- `edge-connector` stands in for the tunnel's connector (`deploy/local/Caddyfile.outside`): Caddy as the connector's user, which drops what the visitor sent as `CF-Connecting-IP`, writes the peer's address there and forwards to that socket. It listens on `127.0.0.1:8444` (`SLUIS_LOCAL_OUTSIDE_PORT`).
- A second port, `127.0.0.1:8445` (`SLUIS_LOCAL_OUTSIDE_RAW_PORT`), forwards the headers as they were sent. It is for the tests, which send no address header there, or two.
- The forwarder and everything at home stay as they are.

`deploy/local/compose.outside.yaml` is written by hand and is no part of a deployment.

## Recipes

Run each as `devbox run -- just <recipe>`. The project needs Docker, and `SLUIS_UPSTREAM_TARGET` and `SLUIS_KEYCLOAK_SECRETS` in the environment.

| Recipe | What it does |
|---|---|
| `local-idp` | Starts the test Keycloak with the realm of `tests/installations/local/idp/realm.json` and writes the secrets file |
| `local-up` | Builds the executables and images (or, with `SLUIS_LOCAL_IMAGES=release`, pulls those of a release), makes the state of the run and starts the project; returns when every service with a health check is healthy ([The first start](#the-first-start)) |
| `local-status`, `local-logs` | Each service with its uid, state and health; the logs of the services named |
| `local-down` | Stops the project and deletes its volumes and the state of the run |
| `local-smoke` | The proof of the spine: a client under the uid of `exchange` asks `policy` for a `token.exchange` decision and `signer` for a token; the token is checked against `/jwks` through the forwarder, trusting only the harness CA; the records are found in the audit log and `sluis audit verify` checks it |
| `local-person-smoke` | The proof of the person: `sluis login` signs a person in through the forwarder, `entry`, `signin`, the upstream adapter and Keycloak, and `sluis token` exchanges the token for a resource client, also as the confidential client `example-app` (after a wrong secret is refused with `invalid_client`), and is refused one for `example-app` itself, a sign-in client. It checks that the ID token and the exchanged token have one `sub`, asks for `prompt=none` and `max_age`, which the browser session answers, and for `prompt=login`, which Keycloak answers, signs the CLI out with `sluis logout` and sees its refresh token refused, adds two passkeys with a software authenticator, has the operator remove one and root the other and sees each refused, finds the audit record of every step and runs `sluis audit verify` |
| `local-outside-smoke` | The outside address, on a run of [the outside variant](#the-outside-variant): alice signs in through it and the client refreshes there while home works; every path that the route table of `entry` marks as home only answers there as a path that does not exist; a request with no address header, or with two, is refused; a client's limit used up outside leaves home working; and `sluis node can-serve` sees the socket, run as the connector's user. It needs the identity provider of `local-idp` |
| `local-kv-smoke` | The key-value store from the command line: alice signs in and runs each command of `sluis kv` on a secret of the store `dev`. In between, root starts a new generation of the key of the store with `sluis key rotate`, and the values are rewrapped and read back; the generations of the key are listed, and a dry run of a retirement is refused. The records are found in the audit log, which `sluis audit verify` checks. It needs the identity provider of `local-idp`, and each run leaves the key of the store one generation more ([Commands](/reference/cli/#the-key-value-store)) |
| `local-program-key-smoke` | A program gets a key for a bucket of R2: the run declares a cluster with a key of its own in `ExchangeTrust` and a rule for one service account, asks `/credentials/example-cache` with a token it signs, and checks the answer offline with the made-up parent key of the run. Another service account and another signer get 403, and the records are found in the audit log. Cloudflare is not called ([Keys for R2](/integrations/cloudflare/#keys-for-buckets-of-r2)) |
| `local-backup-smoke` | exporter@'s backup job: alice writes a KV secret and revokes a session of hers, the run gets a `BackupPlan` with two keys made for it, and exporter@ is asked for an archive with `SIGUSR1`. The archive is opened with the test key and compared with what store@ holds, and `backup.completed` is found in the audit log. The plan also asks for the [copy of the audit log](/reference/backup-archive/#the-copy-of-the-audit-log): the copy's folder, judged alone, holds that fact and no pointer and passes `sluis audit verify`, and the read-only driver over the writer's folder refuses a write. The run's own plan is put back ([Backup archive](/reference/backup-archive/#the-backup-job)). It needs the identity provider of `local-idp` |
| `local-restore-smoke` | A restore from end to end ([Restore from a backup](/operations/restore/)): **it deletes the data of the local run's stores.** alice signs in, writes a KV secret and revokes a key, exporter@ makes an archive, the installation enters the restore window (`local.sh restore-window`), a wrong plan digest is refused, `store restore plan` and `apply` run, a second `apply` is refused, and everything starts again. The items of every backed-up kind are compared through a second archive; the KV secret reads with a new ETag, the refresh token from before is refused and `sluis audit verify` passes. It acts only on the containers of this checkout's project, and needs the identity provider of `local-idp` |
| `local-lost-node-smoke` | A lost node ([Restore from a backup](/operations/restore/#when-the-nodes-key-is-lost)): **it deletes every volume of the local run.** A new node with a new key takes the place of the old one and is restored from what was off it: an archive, the copy of the audit log, the log's verifier key and the backup recovery key. With the argument `stolen` the old node's wraps are left out. Before the node is lost, the recovery pair is replaced and key@ deletes the wraps for the first one, which the `KeyPlan` no longer lists. Run it last: what it leaves is another node, and a second run needs `local-down` and `local-up` first. With `withdrawn` it is another run, within ten minutes after `local-up`: two nodes join (`local.sh add-node`), the third is stolen, and the [steps for a stolen board](/security/incident-response/#a-board) are done with the real commands, whose exit codes are checked. CI does not run it |
| `local-login-headless` | The sign-in of `sluis login` for one user, headless ([Sign in as alice](/runtimes/local/#sign-in-as-alice)) |
| `local-passkey-smoke` | The browser proof of adding a passkey and of signing in with it ([Sign-in](#sign-in)): a headless Chromium, a virtual authenticator and the run's CA in an NSS database of its own (`tests/e2e/passkey/rig.mjs`). About 4 minutes; needs Chrome or Chromium and `certutil` (`libnss3-tools`) |
| `local-console-smoke` | The pages of the [console](/reference/contracts/#the-api-of-the-console) in a real browser against the real program (`console/test/real/smoke.ts`). Bob signs in at two computers, adds a passkey and allows an agent at two servers. Alice, an operator, ends one agent, one sign-in and then everything, blocks bob with a reason, removes the passkey and lifts the block; after each step a program of bob shows whether it is true. The Content-Security-Policy must stop nothing, and no page may ask another host for anything. About 3 minutes; needs what `local-passkey-smoke` needs. `tests/e2e/console/run.sh all` does the same on an installation of its own, beside another one |
| `local-cli-smoke` | The commands of the first version of the CLI against the running installation ([Check the configuration](#check-the-configuration)) |
| `local-audit-search`, `local-idle-check` | Search audit's log through its front; the idle check ([Idle](#idle)) |
| `local-smoke-tamper` | store@ refuses to start with one document changed so that it is invalid |
| `local-handoff`, `local-handoff-check`, `local-keyset-check` | The hand-off of the boundary's intermediate and its checks ([The first start](#the-hand-off-of-the-intermediate)): the second run makes, issues and installs nothing anew; every key of `/jwks` carries an `x5c` chain to the root. They need a run started with `SLUIS_LOCAL_PRESET=certificate`, and say so on a run of the core |
| `local-conformance` | The OpenID Foundation conformance suite ([Conformance](/standards/conformance/#what-is-released)): the suite in containers pinned by digest, the certification plans for Config, Basic, RP-Initiated Logout, Back-Channel Logout and Form Post with three confidential clients of the installation, each module judged against `tests/conformance/expected.yaml`. It starts `session` again before and after the run. It needs `local-idp` and `local-up`. A run is not a certification |
| `local-deny` | The deny matrix ([0002](/decisions/0002-families-of-actors/)): for every caller and socket, a probe as the caller's uid checks the call graph at the socket and at the guard. It starts a Compose project of its own and leaves a `local-up` project alone; `SLUIS_DENY_SUBNET` sets its subnet |

Two jobs of CI run the core, side by side, on every push to `main` and before a release. The `smokes` job runs the smokes, the idle check and the CLI smoke, and then starts the outside variant from nothing for `local-outside-smoke`. The `smokes-browser` job runs the restore smoke, then the passkey and console smokes in a browser and, last, the lost node smoke in its form `stolen`. The `smokes-certificate` job runs the preset `certificate`: `local-up` with the hand-off and the `x5c` check, the spine smoke, the hand-off check, the key set check and the CLI smoke. The `deny` job runs the matrix.

A pull request that can affect keys, storage or backup runs three of these smokes before the merge, in the job `restore-smokes` of the workflow `Light`: `local-backup-smoke`, `local-restore-smoke` and `local-lost-node-smoke stolen`, on a new installation and in that order. [Which code jobs run](/contributing/tools/#which-code-jobs-run) says which changes these are.

## Images

`local-up` builds every executable and image from the checkout by default, which is what a change to the code is judged by. It also runs the published images of a release and then builds nothing ([0013](/decisions/0013-release-train-packaging-and-distribution/#packaging-per-runtime)):

```sh
# Example
SLUIS_LOCAL_IMAGES=release SLUIS_LOCAL_VERSION=<version> devbox run -- just local-up
```

- **A release of this checkout.** The files of a checkout start the images that its own release has, from `ghcr.io/opwerm/sluis`. The images of `v2.0.0-alpha.1` are at `ghcr.io/truvity/sluis` and are fewer than this checkout starts: run them from a checkout of that tag, whose files name them.
- **The same services.** `compose.release.yaml` goes after `compose.yaml`, gives each service the release image that holds its executable (`ghcr.io/opwerm/sluis/actor-store`, `driver-store-rqlite`, `vendor-rqlite` for the engine) and runs it at its install path, `/usr/libexec/sluis/actors/<name>` or `/usr/libexec/sluis/drivers/<owner>/<name>`. Uids, groups, mounts and commands are those of `compose.yaml`.
- **By tag or by digest.** `SLUIS_LOCAL_VERSION` is the tag without the `v`. `SLUIS_RELEASE_IMAGES` names the `release-images.txt` of the release (a file or an `https` URL) and pins every image by digest, which reproduces a release exactly. `SLUIS_IMAGE_PREFIX` moves the namespace, for a registry mirror.
- **The catalogue.** `SLUIS_RELEASE_CATALOGUE` names the `audit-catalogue.json` of the release (a file or an `https` URL). The harness uses it in place of the checkout's catalogue, which names release `0.0.0`, because audit's writer refuses the records of a release newer than its catalogue ([Releasing](/distribution/packages/#the-audit-catalogue-of-a-release)).
- **The CLI.** Unpack `sluis` from the release archive before `local-up` and point `SLUIS_LOCAL_CLI` at it; the hand-off runs it.
- **Proved when a change can affect the release.** The `release` job of CI builds the release as a tag would, starts this installation from its images by digest with nothing built, and runs both smokes ([Releasing](/distribution/packages/#releasing)).

## Host names

| Host | Serves |
|---|---|
| `sluis.dev.local.test` | The `dev` boundary's issuer and API |
| `sluis-audit.dev.local.test` | Audit's front for the `dev` boundary, a sibling host with its own `entry` instance |
| `sluis-console.dev.local.test` | The [console](/reference/contracts/#the-api-of-the-console) of the `dev` boundary: its pages, and its API under `/api/`, with an `entry` instance of its own. `local-up` builds the pages from `console/`; `SLUIS_CONSOLE_BUNDLE` names a directory with other ones |
| `app.local.test` | Only the redirect address of the example client `example-app`; nothing listens there |

The forwarder serves the first three, and Keycloak is reached on the loopback address (see [Topology](#topology)). The passkey relying-party ID is `local.test`, the registrable parent of every host, as in production ([ADR 0017](/decisions/0017-identity-and-sign-in/#passkeys)). Planned, not built: a group issuer host (`sluis.local.test`), Keycloak inside the project behind the forwarder (`idp.local.test`), and the forwarder as a network alias of each host, so that a container sees the names a browser does.

- **Why `.test`.** RFC 6761 reserves it for testing, so nobody can register a name under it and the installation never collides with a real one. Resolvers answer it with an immediate negative ([RFC 6761, section 6.2](https://datatracker.ietf.org/doc/html/rfc6761#section-6.2)), so the harness maps the names, and the mapping is the one place that says "this is a test" ([ADR 0017](/decisions/0017-identity-and-sign-in/#issuers)).
- **A test harness** points its browser at the published port with a name mapping, for Chromium `--host-resolver-rules="MAP *.local.test 127.0.0.1:<port>"`, so the URLs carry no port and the issuer stays `https://sluis.dev.local.test`. A developer's own browser uses the hosts-file lines of [Trust the harness CA](/runtimes/local/#trust-the-harness-ca) and the project on port 443.

### The dev domain for the nightly runs

Planned; the code does not read it yet ([ADR 0011](/decisions/0011-runtimes-and-installations/#the-local-installation)). The nightly and pre-release runs sign in through the vendors' free test tenants, which accept a redirect host only under a public suffix ([Google](https://developers.google.com/identity/protocols/oauth2/web-server)) or `https` ([Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url)); `test` is no public suffix. Those runs use the same hosts under a configurable dev domain:

- **`SLUIS_DEV_DOMAIN`** is read by the runs against a vendor's tenant only; pull-request runs and a developer's local run keep the `.test` names. There is no Keycloak host: the vendor's tenant is the identity provider.
- **The public default is `127.0.0.1.nip.io`,** so anyone can register the redirect address at their own tenant and reproduce the run. The project's own CI sets the variable to a domain it controls, which is never written in this repository.
- **nip.io is a third-party DNS service with no stated guarantee,** and a resolver with DNS-rebinding protection can refuse a name that answers a loopback address. Then map the names in the test browser (`--host-resolver-rules`), use the hosts file, allow the domain at the resolver, or set `SLUIS_DEV_DOMAIN` to a domain you control.

### A virtual authenticator accepts `local.test`

WebAuthn lets a page claim an RP ID that is a registrable domain suffix of its host ([Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/)). Chromium decides "registrable" with its list of registries and counts an unknown top-level domain as one, so `test` is a registry and `local.test` is registrable. Measured with Chrome 156, headless, with the DevTools virtual authenticator (CTAP2, internal, resident keys, user verification on), one registration and one assertion per row:

| Page | RP ID | Result |
|---|---|---|
| `sluis.local.test` | `local.test` | works |
| `sluis.dev.local.test` | `local.test` | works: one credential for both hosts |
| `sluis.dev.local.test` | `sluis.local.test` | refused: not a suffix of the page's host |
| `sluis.local.test` | `test`, `other.test`, `dev.local.test` | refused |
| any, CA not trusted | | not a secure context: the certificate error stops the API first |

A browser that does not trust the chain cannot test a passkey at all, and `--ignore-certificate-errors` is no substitute: a real chain tests the real path, including the name constraints.

## TLS

The chain a browser sees today is the **harness CA** (`sluis TEST ONLY harness CA`, made by `tools/harness/ca`) and a leaf for the two hosts.

1. **The CA** has critical name constraints: DNS names under `local.test` and nothing else, so a leaf for any other name does not verify. It lasts 30 days and its key is a file below `.cache/local/ca`, with no passphrase.
2. **The leaf** is for `serverAuth`, valid seven days, made again at the next `up` when less than a day is left or when the CA is new. The forwarder serves it.
3. **Trust is per run.** The CA's certificate goes to the recipes (`SSL_CERT_FILE`), to the test harness's browser in a throwaway profile (Chromium on Linux reads an NSS database in `$HOME/.pki/nssdb`, so the harness gives the browser a home of its own with the CA imported and deletes it with the run) and to a developer's own browser in a separate profile made for the project. The machine's system trust store is not touched.
4. **`local-down` deletes the CA's key,** and the next `up` makes a new CA. A browser profile that trusted the old one trusts nothing that exists any more.

Open: a test root made by ritueel would replace the harness CA, so that the local run exercises the chain the other installations use. ritueel has no software-root mode yet; its [hand-off contract](https://ritueel.id/reference/hand-off-contract/) is the specification.

### Roads not taken

- **mkcert** installs a root into the system, Firefox and Java trust stores and keeps its key beside it. A CA trusted for one run, by a profile that is thrown away, does what it does with none of that reach, and with a name constraint.
- **A certificate from sluis's `ca` for the forwarder.** Public TLS ends at the edge, and the certificate there is never the internal CA's ([0023](/decisions/0023-certificate-authorities/#leaf-profiles)). The forwarder is the edge.
- **Certificate errors switched off, plain HTTP on `localhost`, a tunnel to a public name.** The first switches off the secure context the passkey tests need, an issuer must be an `https` URL, and a tunnel leaves the test names.
- **`*.localhost`, `*.internal`, `*.example`, a real domain.** A name with no registrable parent cannot share a passkey (`https://sluis.localhost` cannot claim the RP ID `localhost`, measured as above); `.internal` is used for the private zones of real environments ([0023](/decisions/0023-certificate-authorities/#the-intermediates-name-constraints)); `.example` is for documentation; a real name breaks "a test installation lives outside the sluis host names".

## The first start

`local-up` prepares the state, then starts the project in two steps, because the pair of key@ does not exist before the first start. A step is skipped when its output already exists, so a second `local-up` changes nothing.

**The keys are pairs** of an ML-KEM-1024 and a P-384 key ([0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)): the `KeyPlan` names the pair of key@'s node, and the committed `BackupPlan` has two pairs whose private halves nobody holds. The images of a release from before the pairs do not start this way: run them from a checkout of that release. A run from before the pairs, whose keys are P-384 keys alone, is refused: run `local-down` and make a new one.

1. **Prepare the state** below `.cache/local` (nothing of it is in the repository, and `local-down` deletes it): the harness CA and leaf ([TLS](#tls)); the `sub` of each test user, read from Keycloak's admin API as the realm's bootstrap administrator, because the policy binds a person by `sub` and never by user name ([REQ-SUBJ-044](/requirements/subj/#REQ-SUBJ-044)); the config documents and the bootstrap file; and the credentials (the upstream's client secret from the secrets file, and a random secret for each client of the installation).
2. **First start of key@.** The `KeyPlan` lists the pairs that may receive a wrap of a data key, each by its label, and key@ wraps to those and to no one else ([0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)). The pair is made at the first start, so it cannot be in the committed source, where `recipients: []`. `local-up` writes the config with the empty list and starts key@ with what it needs. key@ makes its pair and no data key, so no actor can start yet.
3. **List its pair, start the rest.** `local-up` runs key@'s `check` and keeps the `pair label:` and the `pair public key:` in `.cache/local/node-keys`. It writes the config again with the pair, puts the documents in the config volume and waits until `check` says that it is listed (`pair listed: true`). Then it starts everything else and waits until every service with a health check is healthy.
4. **Publish the log's verifier key.** audit's indexer verifies every checkpoint with the public key of the writer's log key, which the writer logs at start; `local-up` hands it to the indexer's volume.
5. **The hand-off,** under the preset `certificate` only (below).

**What persists.** The volumes hold the key files, the config, the software keys and the rqlite data. `docker compose down` keeps them, and the next `up` starts with the same issuers and keys. `local-down` removes the volumes and the state together; if the volumes are made again while the state is kept, `up` says so and stops, because the hand-off's answer would be refused as `key-mismatch`.

### The hand-off of the intermediate

The core leaves the token certificate off and needs no intermediate and no test certifier ([0044](/decisions/0044-sluis-is-a-core-and-add-ons/), [0006](/decisions/0006-keys-and-sealing/#the-token-certificate)). Turning it on belongs to the PKI add-on, and in the local installation to the opt-in preset `certificate`. `local-up` with no preset starts the core: no intermediate in the `KeyPlan`, `token_certificate` off, no `ca`, no hand-off and a key set with no `x5c`, and `sluis key status` lists no certificate. The preset adds the intermediate to the `KeyPlan` (the source does not list `x509-intermediate`; `local.sh` adds slot `9c` to the copy it signs), signs `token_certificate: true`, starts `ca` with the Compose profile `certificate` and ends with the hand-off below. Each key of `/jwks` then carries an `x5c` chain to the run's root:

```sh
# Example
SLUIS_LOCAL_PRESET=certificate devbox run -- just local-up
devbox run -- just local-handoff-check local-keyset-check
```

The preset belongs to the run: `local-up` keeps it in `.cache/local/preset`, the hand-off recipes read it there, and a second `local-up` with another preset stops and asks for `local-down` first.

The hand-off follows ritueel's [hand-off contract](https://ritueel.id/reference/hand-off-contract/) with a stand-in, because ritueel has no software-root mode yet ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-hand-off)). It runs the `sluis` CLI from `dist/local/bin/cli/sluis` or the file `SLUIS_LOCAL_CLI` names, and every step is kept, so a second run changes nothing:

1. `tools/harness/certifier init` makes a throwaway software root in `.cache/local/root`, with the CA bundle, the signed root list and the root's pin. Its key is a file with mode 0600 that no container mounts. The root says `TEST ONLY` in its subject, and its name constraints are critical: DNS names and mail addresses under `local.test`, and no IP address. A chain from it verifies for no other DNS name, IP address or mail address; it does not limit URI names.
2. The real `sluis key request --boundary dev --dns-zone dev.local.test` runs against the real key@, as root, in a one-shot container with no network.
3. `tools/harness/certifier certify` answers it: a strict DER reader, the contract's checks with the kit's own code (`kits/go/handoff`) and its reason codes in its order, the software store only, and a certificate valid for 13 months. It is not ritueel: it has no ceremony.
4. The real `sluis key install` checks the answer against the CA bundle, the root list and the root's pin and installs it through key@. `ca` then makes the token certificate, `signer` puts its chain in the key set and exporter@ publishes it.

## A board's intermediate

The boards take the same hand-off with a card, from the same test certifier with a throwaway root of its own. It is opt-in (`SLUIS_BOARDS_X509_INTERMEDIATE=1`) and belongs to the PKI add-on, since the core needs no intermediate. Nothing here has been run on a board.

- **What the certifier checks for a card,** in the contract's order. A PIV card is accepted only when the run pins the maker's attestation root and bundle, and then it takes cards only; a KMS key is refused. The evidence (`CheckPIVEvidence` in `kits/go/handoff`): the certificates lead to the pinned root, the token's certificate is a CA with path length 0 issued by a PIV attestation intermediate, the slot certificate names a slot the contract names, and the firmware, serial and policy extensions are present. The attested key is the request's. The policy: firmware 5.7.0 or newer, PIN once or always, the slot of the purpose (`9c`), a serial from `SLUIS_BOARD_CARD_SERIALS`, the one shape of request key@ signs, and names inside the root's zones.
- **Names.** A root permits the zones it was made for and nothing else, no IP address. A zone is a name under the reserved top-level domain `test`: the local root has `local.test`, the boards' root `boards.test`, and a board's request names `dev.boards.test`.
- **The key plan.** The shared source does not list `x509-intermediate`, because key@ makes a key for every purpose its plan lists, which on a card board is a key in slot `9c` at the next start. `SLUIS_BOARDS_X509_INTERMEDIATE=1 just boards-prepare` adds it to the boards' plan and signs `token_certificate: true` in the Boundary, then `just boards-deploy` and the unlock, as for any plan change. Without it the token certificate stays off, as in the core, and `boards-deploy` stages no `ca` and stops and disables a `sluis-ca@` unit that an earlier deploy started.
- **Where the root lives.** On the admin host only, in `$SLUIS_BOARDS_STATE/handoff/root/private` (mode 0600), which only the certifier reads. `deploy/boards/handoff.sh` trusts the repository's maker root under the driver's pin and nothing else, and refuses to run on a host that has `/etc/sluis`, `/usr/libexec/sluis` or `/opt/sluis`. What goes to a board is public. A new root makes every earlier answer useless.
- **The steps.** `just boards-handoff-root` once on the admin host; `just boards-handoff-plan <board>` prints the commands for the board: `sluis key request` as root there, the request and proof to the admin host, `just boards-handoff-certify <board>`, the answer and the public trust files back, and `sluis key install` with `--ca-bundle`, `--root-list` and `--root-pin`.
- **Not proven.** Everything on a card. No real attestation has been run through the check. The rule that the token's certificate is a CA with path length 0 comes from ritueel's measurement and no document of the maker confirms it, so the first board run may refuse a good card at `evidence.attestation[1].basic constraints`. The slot map changes when a purpose is added. `key request` as root on a board with SELinux enforcing is on the board run list.

## Sign-in

Tests sign in through the upstream identity provider, never through accounts in sluis ([0011](/decisions/0011-runtimes-and-installations/#the-local-installation)).

- **Every push to `main`: Keycloak,** from the reviewed realm `tests/installations/local/idp/realm.json`, imported by `local-idp` with secrets made for the run. The realm has the user `alice`, with a password and a one-time password. A test creates its users and groups through the admin API, and the harness drives the sign-in over HTTP with a client that follows redirects, with no browser. The client for sluis must not add `session_state` to the authorization response (`entry`'s callback takes the closed list of RFC 6749 and RFC 9207 only). Every ID token carries `amr`, so the local multi-factor rule (`context.amr.contains("mfa")`) passes ([REQ-TEST-010](/requirements/test/#REQ-TEST-010)):
  - **The mapper.** The client has the "Authentication Method Reference (AMR)" protocol mapper, available since Keycloak 24. Without it Keycloak sends no `amr`.
  - **The values.** The password execution has the reference value `pwd`, the one-time-password execution `otp`, and the step after it adds `mfa`. The harness computes each user's code ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)).
  - **The `acr`.** The client maps `urn:example:acr:mfa` to Keycloak's level 1 (`acr.loa.map`), so a request that asks for that value gets it: the boundary lists it in `acr_values_supported`, the conformance suite asks for every listed value, and `session` refuses a sign-in that meets none. The flow always asks for the password and the one-time password.
  - **Users are bound by `sub`,** the user's id in the realm, which Keycloak makes at import. The policy source names a user as `{{sub:alice}}`, and `local-up` fills in each id before it signs the `Policy` document; an unfilled placeholder is not signed. The deny matrix, with an empty realm, gives each user a random UUID that no account has.
  - **`default.reference.maxAge` is set on each execution.** Its default, 0, makes Keycloak add `amr` only when the token is minted in the same second as the authentication, so the test would fail at random. The realm sets a value that outlasts a run.
- **Passkeys: a browser** (`local-passkey-smoke`), with the RP ID `local.test`. It signs alice in, adds a device-bound and a synced passkey, and shows what the browser did: the page's script runs under its Content-Security-Policy, which holds the script's hash (a wrong hash stops it), and the cookie `__Host-sluis_ceremony` (`SameSite=Strict`) set after the cross-site redirect into `/callback` is sent on the page's post but not on a navigation from another site. It then signs alice in with the passkey, in the same browser: the client gets its code with no request to Keycloak, and the ID token carries `acr`, `amr` and `auth_time` of the passkey. The next request of that browser is answered from its session. Without the session cookie, the link of the sign-in page still leads through Keycloak, and a browser that has added no passkey goes to Keycloak at once. It also shows the refusals of the registration (an authentication that is not from the request, an origin that is not in the list, a held person) and checks the audit log for the reason of each. It deletes every passkey of the test tenant at the start and the end. What measuring it taught:
  - **The CA goes into the NSS database, or the page is not a secure context.** Without `certutil` the rig falls back to `--ignore-certificate-errors-spki-list` and says so; that does not test the chain.
  - **A navigation started by the protocol has no initiator, so it is not cross-site;** the page must start it (`location.href = …`). Chrome counts the scheme in a site, so `http://127.0.0.1` and `https://sluis.dev.local.test` are two sites. `test` is not on the public suffix list, so `app.local.test` and `sluis.dev.local.test` are one site.
- **Planned: Dex,** as an upstream that sends no `acr`, `amr` or `auth_time`, to prove that a missing value is treated as unknown ([Policy](/reference/policy/#context)).
- **Nightly and before a release:** two free cloud tenants on the private runner group ([#891](https://github.com/truvity/sluis/issues/891)), for the vendors' own `amr` values. Entra adds `amr` to the ID token only when the app registration lists it as an optional claim, so the nightly one does. Google adds `amr` and `auth_time` only when the request carries a `claims` parameter, which the generic upstream cannot send yet ([#1154](https://github.com/truvity/sluis/issues/1154)). The redirect addresses are on [the dev domain](#the-dev-domain-for-the-nightly-runs).

## Idle

An installation with no traffic writes at most 60 audit records an hour (audit's idle bound, REQ-AUDIT-180 in [audit's requirements](https://github.com/truvity/audit/blob/master/docs/requirements/README.md)). Every service has a health check that runs every 5 seconds, 720 runs an hour, and store@ and key@ audit every refusal ([0005](/decisions/0005-the-store/)), so a check whose call is refused fills the log on its own. So:

- **A health check asks for nothing that is absent and nothing its callee would refuse.** It lists a kind (an empty page is no refusal) in place of reading an item that may not exist. `exchange`'s check lists `SessionChain` by an index on a value no chain has; before, it read a chain that does not exist and asked key@ to open an envelope that cannot open. Measured on an idle project (2026-11-07): 709 `store.refused`, 154 `key.refuse` and 142 `policy.decide` records an hour before the change, none in 16 minutes after it. key@'s limiter does not keep an idle installation under the bound by itself, since it folds a caller's refusals into 10 facts a minute and a summary; only the absence of the refusal does.
- **`local-idle-check` measures the whole project, and a window alone cannot.** It waits 90 seconds, reads the audit log once, and fails on more than 3 records in the next 180 seconds (60 an hour, scaled); on a summary record with a `suppressed` number anywhere in the run, the trace of a flood that key@ stops reporting about 5.5 minutes after it began; and on a run that lacks the records the caller expects (`key.start`, and after the smokes `signer.sign`, and `key.certificate.install` under the preset `certificate`), the control that a 0 does not mean the front saw nothing. The boards have no periodic check.
- **The check cannot prove that key@ is reachable.** The one call `exchange` may make at key@ without an envelope or a grant is `PublicKey` for the purpose `enrolment`, which this installation's `KeyPlan` does not list, so key@ would refuse it and audit the refusal. A rule added only for a probe would widen `exchange`'s reach. `TestExchangeHasNoKeyCallThatARefusalFreeCheckCouldMake` fails when the registry gives `exchange` a `PublicKey` purpose that the installation plans. Until then, key@ being down shows at the first exchange, which fails closed (`unavailable`), and in key@'s own health check.
- **A start reads three things that are not there yet,** once each: `signer` reads the `SigningRing` before it makes the first key, and key@ reads the `DataKeyWrap` of the two data keys it makes first. Each is one `store.refused` per start, and the idle check, which starts 90 seconds later, does not count them.
