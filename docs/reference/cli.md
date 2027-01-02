---
title: Commands
description: "The sluis command tree of the core: conventions, global flags, each command, the JSON output and the exit codes."
status: partial
sidebar:
  order: 2
---

sluis has one command-line tool, `sluis`, a Go binary with subcommands for operators and users ([0013](/decisions/0013-release-train-packaging-and-distribution/#one-version), [0012](/decisions/0012-the-language-follows-the-executable/#per-actor-table)). This page fixes the commands of the core, their flags, their output and their exit codes ([#1097](https://github.com/truvity/sluis/issues/1097)). Every command in the table below is built. The rest of the tree belongs to the parity milestone and follows the same conventions ([Later commands](#later-commands)).

The exit codes and the JSON output follow ritueel's [commands](https://github.com/opwerm/ritueel/blob/main/docs/reference/cli.md#exit-codes), so an operator who runs both tools learns one scheme.

The CLI owns no mechanics that a neighbour owns. The card driver behind `sluis node` is atoom's, the audit log behind `sluis audit verify` is audit's, and each command here says what sluis adds and links the owner.

## Conventions

- **Noun, then verb:** `sluis key request`, `sluis config check`. A command that acts on the whole installation has no noun (`sluis doctor`).
- **Long flags only,** written `--flag value` or `--flag=value`. Positional arguments are used only where this page shows one.
- **Results go to standard output, everything a person reads goes to standard error:** prompts, progress, warnings. A script reads standard output and the exit code.
- **A PIN, a passphrase or a secret is never a flag or an environment variable.** It is typed at the terminal, or read from a file descriptor the caller names (`--secret-fd N`). A command that needs one and has no terminal and no descriptor exits 2.
- **Offline by default.** Only `--live`, `sluis login`, `sluis token`, `sluis logout`, `sluis kube`, `sluis aws`, `sluis kv`, `sluis sessions`, `sluis persons` and the confirmation of `sluis key revoke --declaration` talk to a running sluis (`sluis aws` also to AWS STS). `sluis persons --local` asks `session` on this node; `config check`, `config explain`, `doctor`, `kubeconfig` and the key commands read the host.
- **Colour** is off when standard output is not a terminal, with `--no-color`, or when `NO_COLOR` is set.
- **Errors name a path, never a value** ([0004](/decisions/0004-the-data-model/#schemas-are-protobuf)): `clients.example-app.redirects[0]: not an https URL`, not the URL.

## Global flags

| Flag | Meaning |
|---|---|
| `--bootstrap FILE` | The bootstrap file ([0005](/decisions/0005-the-store/#the-bootstrap-file)). The commands that read the host need it. |
| `--boundary NAME` | The boundary a command acts on. Needed when the host serves more than one boundary and the command is per boundary (the key commands, `token`). |
| `--output text\|json` | `text` by default. `json` prints one object on standard output ([JSON output](#json-output)). |
| `--log-level LEVEL` | `debug`, `info`, `warn` or `error`; `info` by default. |
| `--no-color` | No colour in text output. |
| `--help` | The command's help, on standard output, exit 0. |

## The first working version's commands

| Command | Reads | Writes | Exit codes |
|---|---|---|---|
| `sluis version` | Nothing | The version and the commit it was built from | 0 |
| `sluis config check DIR [--bootstrap FILE] [--helper PATH] [--runtime RUNTIME] [--against OLD]` | The bootstrap file and the config documents in `DIR`; with `--against`, the previous bootstrap file | Nothing | 0, 1, 2, 3 |
| `sluis config explain DIR [--bootstrap FILE] [--helper PATH] [--field PATH]` | As `check` | Nothing | 0, 1, 2, 3 |
| `sluis doctor [--socket PATH]` | The host: kernel, randomness, the platform's floor, the clock; with `--boundary`, key@'s driver and the intermediates, through key@ | Nothing | 0, 1, 2, 3, 10, 11, 12 |
| `sluis key request [--purpose PURPOSE] [--out DIR] [--dns-zone NAME] [--leaf-needs-ip] [--common-name NAME] [--ca-bundle FILE] [--stem NAME [--replace]] [--socket PATH]` | The key of the purpose, through key@'s admin socket; the boundary's DNS names from the flags | The request and the proof in `DIR`; the key is signed for through key@ | 0, 1, 2, 4 |
| `sluis key install DIR --ca-bundle FILE [--root-list FILE (--root-pin SHA256 [--min-sequence N] \| --accept-unanchored-list)] [--stem NAME] [--replace] [--requests DIR] [--socket PATH]` | The answers in `DIR`, the requests `key request` wrote, the CA bundle and, when sluis holds one, the signed root list | The certificate, as the kind `KeyCertificate`, through key@ | 0, 1, 2, 3, 4 |
| `sluis key status [--socket PATH]` | The keys and their certificates, through key@ | Nothing | 0, 1, 2, 10, 11, 12 |
| `sluis login [--issuer URL] [--device]` | The group issuer; the boundaries' token endpoints | Tokens in the user's cache | 0, 1, 2, 3 |
| `sluis token --audience CLIENT_ID` | The user's cache; the token endpoint | A refreshed or exchanged token in the cache; the access token on standard output | 0, 1, 2, 3 |
| `sluis logout [--issuer URL] [--local]` | The user's cache; the issuer's metadata and revocation endpoint | The end of the session at the issuer; the tokens are removed from the cache | 0, 1, 2, 3 |
| `sluis audit verify DIR --key VKEY` | The files of a tiled audit log in `DIR`, or of [a copy of one](/reference/backup-archive/#the-copy-of-the-audit-log), which has no `checkpoint` | Nothing | 0, 1, 2, 3 |
| `sluis node unlock NODE [--socket PATH] [--secret-fd N]` | The PIN, from standard input or the descriptor; the card driver's status | The PIN into the locked card driver of the node it runs on | 0, 1, 2, 3 |
| `sluis node status NODE [--socket PATH]` | The card driver's status: whether it holds the PIN | Nothing | 0, 1, 2, 3 |
| `sluis node can-serve NODE [--socket PATH] [--key-socket PATH] [--entry-socket PATH] [--entry-user USER] [--outside] [--outside-socket PATH] [--outside-user USER] [--rqlite-url URL] [--key-set]` | The state of the units, the card driver's and key@'s status, rqlite, `entry`'s health and sockets | Nothing; with `--key-set`, `entry`'s audit record of the call | 0, 1, 2, 3 |
| `sluis key revoke --kid KID --reason REASON [--out FILE]` | Nothing | A key revocation declaration, to `FILE` or standard output | 0, 2 |
| `sluis key revoke --declaration FILE [--socket PATH] [--issuer URL] [--entry-socket PATH] [--wait DURATION]` | The declaration; the issuer's discovery document and key set, and `entry`'s | The revocations, through key@ on the node it runs on, and whether the keys left the key sets | 0, 1, 2, 3, 5 |
| `sluis key revoke --node NODE --reason REASON [--confirm-node NODE] [--even-if-keys-are-lost] [--kid KID ...] [--out FILE] [--socket PATH] [--issuer URL] [--entry-socket PATH] [--wait DURATION]` | The KeyPlan and the data key wraps, through key@ on the node it runs on; the issuer's discovery document and key set, and `entry`'s | The revocations of the node's keys and of its pair, through key@; the declaration to `FILE` | 0, 1, 2, 3, 5 |
| `sluis key revoke --check (--declaration FILE \| --kid KID ...) [--issuer URL] [--entry-socket PATH] [--wait DURATION]` | The declaration file or the keys; the issuer's discovery document and key set, and `entry`'s | Whether the keys left the key sets; nothing is delivered | 0, 1, 2, 5 |
| `sluis key rotate --store NAME`, `--program-key PROGRAM.KEY` or `--purpose PURPOSE [--tenant TENANT]`, `[--generation N] [--socket PATH]` | The keys of the recipients and the generations of the key, through key@ | The next generation of one data key, through key@ on the node it runs on | 0, 1, 2, 3, 6 |
| `sluis key generations --store NAME`, `--program-key PROGRAM.KEY` or `--purpose PURPOSE [--tenant TENANT]`, `[--socket PATH]` | The generations of the key and the KeyPlan, through key@ | Nothing | 0, 1, 2, 3 |
| `sluis key retire --store NAME`, `--program-key PROGRAM.KEY` or `--purpose PURPOSE [--tenant TENANT]`, `--generation N [--dry-run] [--values-moved] [--compromised] [--confirm KEY/N] [--socket PATH]` | As `key generations` | Deletes one generation of one data key, through key@ on the node it runs on; with `--dry-run` nothing | 0, 1, 2, 3 |

### How each command is tested

Every row has a test in CI against the local installation that `just local-up` starts ([REQ-TEST-018](/requirements/test/#REQ-TEST-018)). The job `smokes` runs them; `tests/e2e/cli/commands.go` lists the test of each row, and `just go-test` fails for a row of the table that has none. The commands that need a card are attested from a run on real hardware, because CI has no card.

| Command | Test in CI | Attested on hardware |
|---|---|---|
| `version` | `just local-cli-smoke`: text and JSON, on the host and as root in a container, and the usage errors | |
| `config check`, `config explain` | `just local-cli-smoke`: the config set the installation runs, with the store executable of the build; a set with one payload changed is refused with exit 3 and explained as nothing | |
| `doctor`, `key status` | `just local-cli-smoke`: on the host and as root in a container, and as a user that is not root | |
| `key request`, `key install` | `just local-up` under the preset `certificate` ends with the hand-off against key@, and `just local-handoff-check` runs it again | [REQ-PKI-028](/requirements/pki/#REQ-PKI-028), [REQ-KEYS-246](/requirements/keys/#REQ-KEYS-246) |
| `login`, `token`, `logout` | `just local-person-smoke`, against the upstream identity provider's sign-in; after `logout` the refresh token is refused | |
| `audit verify` | `just local-smoke` and `just local-person-smoke` verify the log of the run, and the first also refuses a copy with every entry bundle changed | |
| `node unlock`, `node status` | `just local-cli-smoke`: where no card driver runs, the commands fail and claim no state, and `unlock` sends no PIN it was not given | [REQ-KEYS-086](/requirements/keys/#REQ-KEYS-086), [REQ-DEPLOY-045](/requirements/deploy/#REQ-DEPLOY-045) |
| `node can-serve` | `just local-cli-smoke`: where no unit of a node runs, the answer is never yes. `go test`: against stand-ins for systemd, the card driver, rqlite, key@ and `entry`, each failing part and a part that hangs | |
| `key revoke --kid`, `--declaration`, `--check` | `just local-cli-smoke`: the declaration is delivered for a key that does not exist (revoked, audited, absent from the public key set), delivered again as `already revoked`, and `--check` as the forwarder's user confirms it absent from both key sets and exits 5 for a key the installation publishes | |
| `key revoke --node` | `just local-cli-smoke`: key@ of the installation refuses a node that its KeyPlan does not have, and nothing is delivered. `go test`: the command against a stand-in for key@, and the call against key@ with three nodes: the declaration, each check, a delivery that stops half way | [REQ-KEYS-349](/requirements/keys/#REQ-KEYS-349), [REQ-KEYS-352](/requirements/keys/#REQ-KEYS-352) |
| `key rotate` | `just local-kv-smoke`: as root in a container of the installation, a new generation of the key of the store `dev`; `sluis kv rewrap` then moves its values. `go test`: against a stand-in for key@, and the call against key@ with two nodes and against `kv`; each `--purpose` against key@ with two nodes | [REQ-KV-034](/requirements/kv/#REQ-KV-034) |
| `key generations`, `key retire` | `just local-kv-smoke`: after the rotation, the generations of the store `dev` are listed, and a dry run of a retirement is refused with exit 3 because `least_generations` does not name the new one. `go test`: the commands against a stand-in for key@, and the calls against key@ with a moved clock. A deletion after the wait of an hour is not run in CI | [REQ-KEYS-381](/requirements/keys/#REQ-KEYS-381) |

On the local installation the confirmation cannot read both key sets in one process: key@'s admin socket serves root only and `entry`'s socket serves only the forwarder's user. `--declaration` run as root therefore ends with exit 5 and `entry`'s key set `unknown`, and `--check` run as the forwarder's user reads both.

### `sluis config check` and `explain`

`check` validates the bootstrap file and the config documents in `DIR` the way store@ does at start, with store@'s own code: the CLI runs the store executable of its release as a helper, so the check and store@ cannot disagree ([0012](/decisions/0012-the-language-follows-the-executable/#per-actor-table)). The documents and the loading rules are atoom's [state block](https://github.com/opwerm/atoom/blob/master/blocks/state/docs/state-block.md), whose offline check the helper runs with store@'s own rules of a set ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/)); [0005](/decisions/0005-the-store/#configuration-loading) and [Config documents](/reference/signed-config/) say what sluis adds.

**The access rules.** store@'s rules do not compile the Cedar rules against the schema: `policy` does. So a set that passes them is judged by `policy`'s own build too, in the line `policy`, which comes last. The CLI asks the store executable for what store@ would serve `policy` from `DIR` and gives it to the `policy` executable beside the store executable, which builds the set as at a start: no socket is opened and no key is used. A refusal is a `fail` with the words of `policy`, and the command exits 3: a running `policy` would refuse that set at its reload and keep the old rules, and would not start with it ([What `sluis config check` checks](/reference/policy/#what-sluis-config-check-checks)). The line is `not-run`, with `rules not checked` and the reason, when the set did not pass the lines above or when there is no `policy` executable there, as on a machine that has the CLI and the store package alone. In that last case the command also writes one line to stderr, that the access rules were not checked and what to install; stdout and the exit code are the same. `not-run` is not a `fail`, so a pipeline that must have the rules checked reads the `result` of the line `policy` and refuses a `not-run`. A `policy` of another release is an error (exit 1), as for `store`.

`check` tests:

- each document, one config kind at a time: each item parsed in the Protobuf JSON mapping into the kind's message and checked by its protovalidate rules; then the whole set, with store@'s rules of a set ([The snapshot](/reference/signed-config/#the-snapshot));
- the installation: a driver that does not fit the runtime or is `lossy` where the durable or temp class needs `strict`, a unit that holds a holder and a work actor, an enabled key purpose with no key or slot, and a production backup plan without a schedule or a retention ([0005](/decisions/0005-the-store/#drivers), [0003](/decisions/0003-units-transports-and-fusion/#fusion), [0006](/decisions/0006-keys-and-sealing/#key-purposes), [0010](/decisions/0010-backup-and-recovery/#what-the-archive-holds));
- the card slot map of the `KeyPlan`: two purposes in one slot, an enabled card-key purpose with no slot, a slot that is no slot of a board and a purpose listed twice are a `fail` of the `set` line that names the entry (`default.purposes[1].slot: shared with wrapping`). The slot rules are atoom's [slot plan](https://github.com/opwerm/atoom/blob/master/key/slotplan/docs/slot-plan.md), shared with key@'s own check on the same vectors ([REQ-PKI-037](/requirements/pki/#REQ-PKI-037), [REQ-PKI-038](/requirements/pki/#REQ-PKI-038), [REQ-PKI-042](/requirements/pki/#REQ-PKI-042)).

It prints one line per check: `ok`, `warn`, `fail` or `not-run`, then the name of the check and what it is about. After `bootstrap`, the `installation` lines and the `against` lines come one `document` line for every config kind, in the order of the [kind registry](/reference/kinds/), then one `client-authentication` line for every confidential client, the `client-class` and `resource-scopes` lines below, `recovery-keys` and `lock-mode` when the set has them, then `set`, which runs only when every document passed, and `policy`, the access rules above. `recovery-keys` is a warning, outside production, that a recovery key of the `BackupPlan` is not in the `KeyPlan`'s `recovery_keys`, so [no data key is wrapped for it](/runtimes/bare-metal/#the-backup-recovery-key). `edge` is a warning that a production `Boundary` declares no [`edge`](/reference/signed-config/#the-snapshot), so nothing is said of what stands between the installation and the internet ([REQ-SEC-025](/requirements/sec/#REQ-SEC-025)). `one-recovery-key` is a `fail`: the date of a `BackupPlan` with [one recovery key](/reference/signed-config/#one-recovery-key) has passed or is more than 366 days away. `explain` does not judge it. A `fail` exits 3; warnings, such as the lines of `--against`, exit 0. A `client-authentication` line says how that client [authenticates](/reference/contracts/#client-authentication), `private_key_jwt` or `client_secret`; `explain` shows the same as `InstallationClient.<id>.authentication`, which is `none` for a client that authenticates nowhere. Then come one `client-class` line for every client that signs a person in, `human` or `agent`, and one `resource-scopes` line for every resource with `agents`, with its [scopes](/integrations/applications/#scopes-and-agent-clients) and `(changes)` after one that changes something; `explain` shows an unwritten class as `human` and a resource with agents and no scope as one that no agent can get a token for. A set with an agent client also gets an `agent-limits` line, with the lifetimes and the cap of [agent sessions](/integrations/applications/#the-sign-in-of-an-agent-client), and an `agent-leavers` line for every upstream that declares `leavers`; when none does, that line is a `warn`. `explain` shows the unset values of these settings as they apply. For a set whose `AuditLog` declares a lock mode, the line `lock-mode` reports the lock mode the document declares, `none`, `removable` or `compliance` ([REQ-AUDIT-028](/requirements/audit/#REQ-AUDIT-028)); no file names the blob driver yet, so it is the declared mode and not one read from the driver. `DIR` defaults to the directory of the `file` config source that the bootstrap file names. The CLI finds the helper through `--helper`, the `SLUIS_STORE_HELPER` variable or the install path beside it, refuses a helper of another release, and `config check` runs on Linux only ([0013](/decisions/0013-release-train-packaging-and-distribution/#one-version)).

**The installation.** No file carries the runtime of an installation, so the caller names it: `--runtime bare-metal`, `serverless` or `kubernetes` ([0011](/decisions/0011-runtimes-and-installations/#runtime-kinds)). With it `check` tests each driver of the bootstrap file against what the driver declares it fits and prints one `installation` line per port, with the path of its `driver` field. A driver that does not fit is a `fail` that names the field and the runtime, never the driver ([REQ-DATA-072](/requirements/data/#REQ-DATA-072)). Without `--runtime` the line is `not-run`, with the flag to give. `not-run` is not a `fail`, so the exit code stays 0 when every other check passes: a pipeline that must have the drivers checked passes `--runtime`, or reads the `result` of each line in the JSON output and refuses a `not-run`. An empty `--runtime` is a usage error (exit 2), so an unset variable in `--runtime "$RUNTIME"` cannot turn the check off. The model is that one fact and a table of drivers in code (`actors/store/src/install.rs`). The roads not taken are a file of its own for the installation, a `runtime` key in the bootstrap file and the host's own state.

**`--against OLD`** compares the bootstrap file with the previous version and prints one `warn` line for each changed path, `added`, `changed` or `removed`, with the path and never the value, because a changed bootstrap file is a restart of store@. It compares the settings that `explain` prints, so writing a default is no change. When nothing differs the line is `ok against`. A previous file that cannot be read is a `fail` of the `against` check ([REQ-OPS-130](/requirements/ops/#REQ-OPS-130)). A config document needs no such line: every config change reloads as a whole snapshot.

**`--live`** is planned. It reads the durable kinds through the console API with the operator's own token. The first version has no console API, so both commands refuse the flag with a usage error (exit 2) that says why and run nothing: a pipeline never reads the answer of the files as the answer of a running installation.

**`explain`** prints what each setting resolves to and where the value comes from. It runs the same helper as `check`, with `--explain`, so the values are those store@ would run with and the CLI reads no document itself. It explains a set that passes `check` and nothing else: a set that fails is not explained, its failed lines are printed as `check` prints them, and the command exits 3. It names no runtime and takes no `--runtime`. `DIR` is required, and `--bootstrap` names the file (or `--boundary` finds it in `/etc/sluis/bootstrap.d/`). Planned: a default `DIR`. Each setting has:

| Member | Meaning |
|---|---|
| `path` | Where the setting is. In the bootstrap file it is the path `check` names (`durable.driver`, `secret_source.socket`). In a document it is `Kind.item.path` (`Upstream.workforce.issuer`); a kind with one item has the item `default`, and a list element is `[0]`. A `check` line and a path of `explain` name the same place, so one can be pasted into `--field`. |
| `value` | The effective value, as text, printed by the rules below. |
| `class` | The storage class of the kind, `config`. A setting of the bootstrap file and a built-in have `-`. |
| `layer` | The layer that set the value: `bootstrap`, `config` (a config document) or `built-in` (what the binary carries) ([0004](/decisions/0004-the-data-model/#layers-and-the-direction-rule)). |
| `version` | The version store@ reports for the document, or the release for a built-in; empty for the bootstrap file. A document has no sequence number of its own ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). |
| `source` | `bootstrap` for the file, `store@` for a built-in, or the document as the audit fact of a start names it, `Kind:seq:sha384` ([0005](/decisions/0005-the-store/#configuration-loading)). The text output shows the first twelve digits of the digest. |
| `checks` | JSON only: the checks of `check` that cover the setting. |
| `secret` | JSON only, and only when `true`: the value is the name of a credential in the secret source. |
| `digest` | JSON only, and only when `true`: the value is `sha384:` and the digest of what the file holds, not the value. |

`--field PATH` limits the output to the setting at `PATH` and the ones under it, at a boundary of the path (a `.` or a `[`). A path that names no setting is a usage error (exit 2), and so is an empty one. A setting that a file leaves out has no entry. The text output is a table; `--output json` prints the `fields` and the `checks` that ran.

**What `explain` prints, and what it never prints.** It fails closed: store@ holds a closed table of the fields of each kind it reads, each with the way it is printed (`actors/store/src/config/explain.rs`), and a field the table does not list is printed as its digest until someone decides that it may be shown. A test fails when the payload reads a key that the table does not cover. The ways are:

- **Shown:** a name, a number, an identifier. A duration is shown in its largest whole unit: a document writes `"900s"`, and `explain` shows `15m`.
- **No document names a credential.** A secret's name in the secret source is derived from its kind and id, such as `upstream-secret--workforce` ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/)), so no field of a document holds one, and the member `secret` of the JSON output is never `true` for a document. The command opens no socket and never holds a secret's value.
- **A URL has no query and no fragment:** `https://app.example.com/callback?<elided>`. A URL that holds user information is refused by `check` at load.
- **A public key is its pin,** the SHA-384 of its bytes, and an attestation is its digest.
- **A value that is longer than 256 bytes or holds an unsafe character is its digest,** `sha384:` and the SHA-384 of its bytes: a control character, an invisible format character or a line or paragraph separator. A Cedar text and a grant vocabulary, which store@ does not interpret, are one setting each. The CLI also shows such a character as `?` in text.
- **A refusal names a path and a rule, never a value,** as in `check`.

### `sluis doctor`

`doctor` checks the platform before a key is created: the kernel is 5.18 or newer, a hardware random generator is present or deliberately absent, the entropy pool is initialised, the systemd floor or its declared exception, the clock, and key@'s driver ([0006](/decisions/0006-keys-and-sealing/#algorithms)). It also prints the expiry warnings of `key status`. It exits 3 on a `fail`, then 1 when `kernel` or `entropy` did not run, otherwise with the highest finding: a `warn` line is a notice (10), and an expiry warning is its level. The version of systemd comes from the host's `systemctl` at a fixed path (`/usr/bin/systemctl`, then `/bin/systemctl`) and never from `$PATH`, so a script earlier in the path, run as root under `sudo -E`, cannot decide the floor check.

It only reads. It writes nothing, sets nothing (not the clock either), makes no key and prints no value of a key, a credential or a file. It takes no argument.

| Check (`name`, `path`) | `ok` | `warn` | `fail` | `not-run` |
|---|---|---|---|---|
| `kernel`, `kernel.release` | 5.18 or newer | older: do not make a key on a clone of the host | | not Linux, or a release it cannot read |
| `entropy`, `random.crng` | the kernel's generator is initialised (`getrandom` without waiting) | | not initialised: make no key until it is | not Linux, or the call was refused |
| `hwrng`, `random.hwrng` | always: it names the hardware generator, or says that there is none and that the kernel's own generator is then the only source | | | not Linux |
| `systemd`, `systemd.version` | 252 or newer | older: the declared exception, not a supported platform | | systemd is not the init (a container), or the version cannot be read |
| `clock`, `clock.sync` | the kernel says its clock is synchronised, with the offset | not synchronised (below) | | the kernel does not answer, as under a system-call filter that refuses `adjtimex`, or not Linux |

A missing hardware generator is a note and never a warning: the kernel's own generator is then sluis's only source of randomness. A check that cannot run is `not-run` and is never read as passed. If it is `kernel` or `entropy`, the checks that decide whether a key may be made here, the command exits 1 after it prints every line, so that `sluis doctor && make-key` cannot pass on a host where the generator was never asked. A `not-run` of another check changes no exit code; a pipeline that must have it run reads its `result` in the JSON output.

**The clock.** A host whose backup clock lost its time starts at an old date until the time service sets it. The check does not trust the kernel's flag alone: a date before sluis existed is a `warn` whatever the flag says, because the flag can say synchronised before the time service has set the clock. An unsynchronised clock is a `warn` (exit 10) and never a `fail`: the line says that this is the usual state of the first minute after a power cut and to run `doctor` again, and that a clock that stays so means the host has no working time source. The check asks the kernel with `adjtimex` and an empty request, which reads and sets nothing. A clock matters because audit's writer seals with its time ([REQ-AUDIT-017](/requirements/audit/#REQ-AUDIT-017)).

**Key@.** With `--boundary` (or `--socket PATH`), `doctor` also asks key@ on this node, over the status call of [`key status`](#the-key-commands) (root only), for where its keys are held and for the expiry of their certificates:

| Check (`name`, `path`) | `ok` | `warn` | `fail` |
|---|---|---|---|
| `key-store`, `key.store` | a card, or software in a development boundary | software in a staging boundary: the keys are not hardware-held | software in a production boundary, which key@'s floor refuses |
| `expiry`, the purpose | a certificate with time left, with the days | a notice, an alert or a critical alert, as `key status` says it; the exit code is its level (10, 11 or 12) | |
| `certificate`, the purpose | the intermediate (`x509-intermediate`) has no certificate installed and needs none, because the Boundary leaves the token certificate off, as the core does | the intermediate has no certificate installed where the Boundary turns the token certificate on | |

With no `--boundary`, or where key@ has no admin socket on this host, the `key-store` check is `not-run` and says why: `doctor` is also run before key@ exists. A key@ that has a socket and cannot answer ends the command with exit 1 after every line is printed, never as a pass. The exit code is 3 for a `fail`, then 1 for a key@ that could not be asked, then the highest level among the `warn` lines and the expiry levels.

### The key commands

The hand-off is ritueel's [hand-off contract, version 1](https://ritueel.id/reference/hand-off-contract/), which owns the files, the profiles, the reason codes and the test vectors; sluis refuses a version it does not know ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-hand-off)). The commands run as root on the node, because key@'s admin socket is root's.

- **`sluis key request`** asks key@ on this node for the key of the boundary's X.509 intermediate, has key@ sign a PKCS#10 request for it, and writes the request and the proof into `DIR` (default `/var/lib/sluis/keys/request/`), after a self-check: the files must pass the certifier's checks 1 to 5, or nothing is written. It prints the key's fingerprint, the SHA-256 of its DER `SubjectPublicKeyInfo`, which the person at the ceremony compares with the one the certifier shows. The files are `<stem>.csr.pem` and `<stem>.proof.json`. The stem is `<boundary>-<host name>-<first 8 hex digits of the SHA-256 of the request>`, so every request, of a renewal or of a second node of the boundary, has a name of its own: a certifier takes a request only under a name it has not seen. The host name is lower-cased and every other character than a letter, a digit or a hyphen becomes `-`; a stem of more than 63 characters is a usage error. `--stem NAME` names the files instead (lower-case letters, digits and hyphens), and a stem that exists is not replaced without `--replace`, because an answer to the old request would then be refused; `--replace` without `--stem` is a usage error. The request carries the profile the contract fixes: critical basic constraints (a CA, path length 0), key usage, name constraints and extended key usage. The subject is the common name: `sluis <boundary> intermediate` by default, or `--common-name` (1 to 64 printable ASCII characters). With `--ca-bundle` it also refuses a name that a root of the bundle has and the key of a root. The permitted DNS names are given by `--dns-zone`, repeated as needed, in the contract's strict lower-case form; at least one name is required, and the flag stands in until the `Boundary` kind declares the names. The request has no URI limit. It excludes every IP address; with `--leaf-needs-ip`, for an intermediate of which a leaf needs an IP address, it has no IP limit at all. `--trust-domain` and `--ip-range` are removed and are usage errors that say what to do instead ([0023](/decisions/0023-certificate-authorities/#the-intermediates-name-constraints)). So the intermediate does not limit URI names: whoever reads a SPIFFE name checks the trust domain itself. **A request is not authority:** the holder of the root decides what is certified. A key on a card brings the attestation of its slot, which the card driver has verified; `software` brings none. `--purpose` takes `x509-intermediate` only: the release-signing subkey joins with the signing API ([#890](https://github.com/truvity/sluis/issues/890)), and a key in AWS KMS is not requested yet ([#1069](https://github.com/truvity/sluis/issues/1069)).
- **`sluis key install DIR`** installs for the key of the boundary that `--boundary` names, on this node. It takes the requests in `--requests` that are for the key that key@ holds there, whatever their names are; a request of another key (another node, another boundary, a key that was replaced) is `skipped` with `another-key`. With `--stem` only that one request is read. It reads for each the answer in `DIR` (`<stem>.cert.pem`, and `<stem>.result.json` unless the CA is on [the floor](/decisions/0024-root-custody-and-the-signing-api/#the-floor)), and hands the certificate to key@ with the root certificate of the CA bundle that issued it, only after the requester's checks of the contract pass: the contract version and `request_sha256`, the certificate verifies to an anchor of `--ca-bundle`, its key is the request's, its subject and extensions are what the request asked, its validity is 12 to 14 months and has not ended, and the digests in the result file match. When sluis holds a signed root list (`--root-list`, with `root-list.jws` beside it), the CA bundle must be the bundle of that list and an answer whose `trust_sequence` is above the list's sequence is refused. The list is read by the checks of ritueel's reference against the initial pins given by `--root-pin`, which `--root-list` requires; `--accept-unanchored-list` reads it anyway, with the trust sequence and the signers reported as not run. `--min-sequence N` is the lowest sequence to accept, so an old list that is still signed cannot come back (`rollback`). A certificate does not replace an installed one that ends no later, or whose trust sequence is lower, unless `--replace` says so; a renewal needs nothing. Files are opened without following links and must be regular files of at most 1 MiB. A check that cannot run is listed in `not_run` of the JSON output and never reported as passed. A refusal exits 3 with the contract's code (`issuer`, `key-mismatch`, `profile`, `validity`, `version-unsupported`, `request-mismatch`, `malformed`, `ca-bundle-mismatch`, and the codes of the root list), and that answer is not installed; key@'s refusal exits 4. A request with no answer in `DIR` is `no-answer`. When more than one answer passes, only the newest is handed to key@, the one whose certificate ends last (then the higher trust sequence, then the later start), and the others are `skipped` with `older-answer`. The command does not choose between answers whose requests differ in subject or extensions, or between two certificates of which neither is newer: it installs nothing, marks them `choose-stem`, names them, and exits 3 until `--stem` says which. An answer file that cannot be read (a link, not a regular file, too large) is refused as `malformed`, and the other answers are still looked at. A failed answer is `skipped` with `older-certificate` and its code only when its own certificate can be read, starts earlier than the one installed and ends no later; any other failed answer, one the certifier refused among them, makes the command exit 3, also when a good answer is installed beside it. The times of the files play no part. A request that cannot be read is `skipped` with `unreadable` when it has no answer; an answer to it is refused as `malformed`. A script passes `--stem` with the stem that `sluis key request --output json` returned. When the names in the requests changed, or an answer was refused, remove the files of the earlier round. The token certificate is then issued on the node by the new intermediate ([0006](/decisions/0006-keys-and-sealing/#the-token-signing-key)). key@ itself refuses a certificate whose name constraints permit a URI or an IP range, or no DNS name.
- **`sluis key status`** lists each enabled key: its purpose, its slot on a card, its store, its fingerprint, its expiry and its warning level. It exits with the highest finding: a notice 60 days before an expiry (10), an alert 30 days before (11) and a critical alert 14 days before (12) ([0024](/decisions/0024-root-custody-and-the-signing-api/#lifetimes-and-the-warning)). It asks key@ over its admin socket (`/run/sluis/key/BOUNDARY/admin.sock`, `--socket PATH` names another) and reads and writes nothing, so a status can be run as often as a person likes.
  - **The expiry of a key** is the earliest end of validity among the certificates of its installed chain, in UTC, with the whole days left (negative once it has ended). A chain that has ended is critical (12): the renewal is overdue. A key with no chain has no expiry and no level; the intermediate with no chain is named on standard error and the exit stays 0, because the window between `key request` and `key install` is part of the hand-off.
  - **The fingerprint** is the SHA-256 of the DER public key, the one `key request` prints. The text output cuts it to 16 digits; the JSON object holds all 64.
  - **A clock that is not set is not judged.** When the date is before 2026, or before a certificate of an installed chain began, `key status` judges no expiry: it lists the keys with no days left and no level, says why on standard error and exits 1. Run it again in a minute.
  - **A certificate is installed or it is not:** `certificate` in the JSON object is `installed`, `none` or `invalid`. `invalid` is a certificate that key@ holds for the key and that cannot be used; the command exits 1 so that it is not read as `none`. An empty list of keys is a failure too, because key@ always holds at least its wrapping key.
  - **A key@ that cannot be asked is a failure (exit 1),** never an empty list. Warnings go to standard error and the table to standard output.
  - **Planned:** the metric `sluis.key.expiry` and its alert rule ([REQ-PKI-031](/requirements/pki/#REQ-PKI-031), [#1068](https://github.com/truvity/sluis/issues/1068)) wait for the telemetry kit. The OpenPGP subkey joins with the signing API.

The root list is part of `TrustAnchors`, the config kind that holds the root list, the CA bundle and the SSH CA key list ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-hand-off)); `sluis trust sync` fetches it at parity.

### `sluis node unlock`

A board starts locked: the card driver has no PIN. The PIN rules, the locked start and the driver's admin socket are the card driver's, which is atoom's ([slots, PIN and touch](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/docs/slots-pin-touch.md#the-locked-start-and-the-admin-socket)); [0006](/decisions/0006-keys-and-sealing/#touch-and-pin) says how key@ uses it. `sluis node unlock NODE` gives the driver the PIN. It runs on the node itself, as root, because the driver's admin socket is mode `0600`. An operator reaches it through a shell on the node and pipes the PIN, so the PIN crosses the network only inside that session.

- **The PIN is read from standard input** (one line), or from the descriptor named by `--secret-fd`. It is never a flag or an environment variable, and a terminal is refused because this tool cannot turn the echo off.
- **`NODE` must be the node the driver serves.** The command asks the driver first, and a different name exits 3 with the reason `node` before any PIN is sent.
- **A wrong PIN is tried once.** The card blocks after three wrong attempts. The command exits 3 with the reason `pin` and prints how many attempts the card still allows. With one attempt left the PIN is not sent at all: it exits 3 with `pin_retries`. A blocked card exits 3 with `pin_blocked`; the PUK is a ceremony of the owners and not a command.
- **`--socket PATH`** names the admin socket; by default it is `/run/sluis-drv-key-yubikey-piv-BOUNDARY/admin.sock`, from `--boundary`.

### `sluis node status`

`sluis node status NODE` says whether the card driver of the node it runs on holds the PIN. It is the read-only half of `unlock`: it asks the same status call on the admin socket and sends no PIN. It prints how many PIN attempts the card has left (`node NODE: PIN attempts left: 3`; `unknown while unlocked` while the driver holds the PIN; with one left, `ONE MORE WRONG PIN BLOCKS THE CARD`), then the last line, `node NODE is locked` or `node NODE is unlocked`, which scripts match whole. With `--output json` it prints `{ "node", "locked", "pin_retries" }`, where `pin_retries` is left out when it is unknown. The counter is read with a `VERIFY` that carries no PIN, so the command never burns an attempt. It runs on the node, as root, for the reason `unlock` does.

- **`NODE` must be the node the driver serves.** A different name exits 3 with the reason `node` and prints no state.
- **A driver that cannot be asked is a failure** (exit 1), never `locked` or `unlocked`.
- **`--socket PATH`** names the admin socket, as for `unlock`.

### `sluis node can-serve`

`sluis node can-serve NODE --boundary B` says by its exit code whether the node it runs on can serve sign-ins now, for a watchdog that takes the node out of service. It is a command of its own and not a flag of `node status`, because its exit codes mean something else: there, 3 is a refusal and never says that a node is locked.

| Exit code | Meaning |
|---|---|
| 0 | It can serve: every check below passed. |
| 3 | It cannot serve: a check failed, or an actor did not answer in time. `reasons` names the checks: `units`, `locked`, `card`, `store`, `keys`, `entry`, `outside` or `key_set`. |
| 1 | It could not find out: systemd could not be asked, the command may not open a socket, or `NODE` is not the node of the card driver. A check that failed outweighs one that could not be asked: the code is then 3. |
| 2 | Usage error. |

It prints one line on standard output; with `--output json`, `checks` lists `units`, `card`, `store`, `keys`, `entry`, then `outside` where that socket is checked and `key-set` with `--key-set`, each `ok`, `fail` or `not-run`. All checks run side by side and the command ends within 5 seconds, also when an actor hangs. It changes nothing and prints no PIN, key or key id.

| Check | What it asks | Audit record |
|---|---|---|
| `units` | `systemctl is-active` on `sluis-entry`, `-session`, `-signer`, `-policy`, `-exchange`, `-adapter-upstream-oidc`, `-store`, `-key`, the two `-drv-store-rqlite-*`, `-drv-store-credential` and `-drv-writer-spool` of the boundary | none |
| `card` | The status of the card driver, as `node status`: the node is unlocked. Not needed where key@ holds its keys in software | none |
| `store` | A linearizable `SELECT 1` of this node's rqlite (`--rqlite-url`, by default as the store driver's unit has it), which is answered only when a leader confirms it | none |
| `keys` | The status of key@, as `key status`: key@ lists the certificates in the store and asks its key driver what it is. Nothing is signed. Asked only when `store` is `ok` and no unit is down | none when answered; a list that store@ refuses is one `store.refused` |
| `entry` | `GET /healthz` on `entry`'s socket: the process of `entry` is alive | none while it is answered |
| `outside` | A connection, with no request, to `<boundary>-outside.sock` as the edge connector's user: the socket is there and listened on. It says nothing of the routes behind it, and `/healthz` is not served there. Checked with `--outside` (a boundary that declares `edge: cloudflare`; a missing socket is then a failure) or when the socket exists | none |
| `key-set` | Only with `--key-set`: `GET /jwks` on `entry`'s socket, which must list a key | **one for each call**, so a watchdog leaves it out |

- **Ask not more often than every 30 seconds.** The `card` check asks the card driver, which may be busy with the card.
- **A node that is well gets no audit record from it.** A store with no leader gets none either, because key@ is then not asked. What still leaves a `store.refused` is a leader lost between the `store` and the `keys` check, or a store driver that fails while its unit is active.
- **It runs on the node, as root.** The admin sockets of the card driver and key@ serve root only, and `entry` serves only its caller's user, so the command connects to `entry`'s socket as that user (`--entry-user`, by default `sluis-harness-forwarder-B`) on one thread and stays root for the rest. A wrong user is refused by `entry`, and `entry` audits each such refusal.
- **`--entry-socket PATH`** and **`--entry-user USER`** name another socket of `entry` and its caller, **`--outside-socket PATH`** and **`--outside-user USER`** the same for the connector's (by default `sluis-edge-connector-B`); **`--key-socket PATH`** names key@'s admin socket, and **`--socket PATH`** the card driver's.

### `sluis key revoke`

An operator revokes keys in two steps and a check ([0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-declaration)). The decision, which keys are compromised, belongs to the key ceremony, an offline procedure; the command writes the declaration and delivers it, and nothing in it is signed ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). What admits a declaration is the path that carries it. Neither step needs the token keys or sign-in.

1. **`sluis key revoke --boundary B --kid KID --reason REASON [--out FILE]`** writes the declaration for the keys: `--kid` is an RFC 7638 thumbprint and is repeated for each key, and `REASON` is `compromise`, `suspicion`, `lost-board` or `drill`. It names keys, never a purpose. A key id that is not a thumbprint, a key named twice or another reason exits 2. `--allow-unknown` lets key@ revoke keys it does not know, such as a lost board's own keys.
2. **The ceremony publishes it** as the plain document `key-revocation-declaration.jws` of the boundary's config source, which key@ reads itself and takes without a signature: only owners write the source, and key@ keeps a revoked key revoked even if the entry later leaves the source ([Declarations](/reference/signed-config/#declarations)). This is a normal configuration update. A declaration can also go straight to a node, in step 3.
3. **`sluis key revoke --boundary B --declaration FILE`** runs on any node of the boundary, as root, and delivers the declaration, a plain document, to key@'s admin socket (`--socket PATH` names another). It prints each key with `revoked` or `already revoked`. A refusal of key@ exits 3 with its reason and path: `schema`, `other-boundary`, `wrapping-key` or `unknown-kid`, and for a node that the declaration withdraws those of [a stolen board](#a-stolen-board); a signed document is refused as not plain. Each node of the declaration is printed by the label of its pair, with `withdrawn` or `already withdrawn`. A key@ that cannot be reached, or an audit fact that key@ could not make durable, exits 1; in the second case the keys are revoked, and key@ keeps the fact and sends it again by itself, about every 15 seconds and after a restart ([REQ-KEYS-360](/requirements/keys/#REQ-KEYS-360)). A declaration that key@ took in part exits 1 and prints each key as `revoked` or `not yet revoked`: deliver the same declaration again to complete it.

**The confirmation.** After the delivery the command checks that the keys have left every key set a verifier can be given ([REQ-KEYS-088](/requirements/keys/#REQ-KEYS-088), [0009](/decisions/0009-export/#confirmation), [0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#confirmation)). It does not trust a report: it fetches two addresses, the way a relying party does, and needs every revoked key absent from both:

- **The public key set,** the `jwks_uri` that the issuer's OpenID discovery document names, found at `ISSUER/.well-known/openid-configuration`. It is fetched with no credential, and its URL must have the issuer's origin: a `jwks_uri` on another origin is `could not tell`. `--issuer URL` names the issuer (no query); by default it is the issuer that `entry` reports on its socket. The issuer is `https`, or `http` on `127.0.0.1` or `[::1]` for development. <!-- terms-allow: origin (the web origin of RFC 6454) -->
- **The live key set of `entry`,** read from `entry`'s socket, which is what the edge falls back to. On bare-metal it is `/run/sluis/entry/BOUNDARY.sock`, and `--entry-socket PATH` names another. A socket is reached only on a node that runs `entry`, so the command runs there.

Both are checked by default, because each alone leaves a hole: the public address cannot see that `entry` still lists the key, and the socket cannot see a stale copy at the edge, which is what relying parties read.

**What a clean result proves.** One round that finds the keys absent is one sample of one address from this host. It does not speak for every node of a CDN, and the socket is the socket of one node. On a multi-node boundary, run the check again on each node with `--entry-socket`. If the purge failed, the stale window of an edge copy is 65 minutes ([REQ-EXPORT-023](/requirements/export/#REQ-EXPORT-023)) and can outlast `--wait`: check again later with `--check`.

**How the request is made.** Neither request is a cache-buster: a plain `GET` with no query, no `Cache-Control`, `Pragma` or conditional header, no credential and no `Accept` header, so a cache that has not dropped the key answers as it answers a verifier. A new HTTP/1.1 connection is opened for each request, with no proxy from the environment. The trust roots are the system's. A redirect is not followed. The answer is read up to 1 MiB after decompression.

**What is looked for.** The keys of the declaration, read from its payload, together with any key that key@ reported besides. A key is found by its `kid` and by its key: the RFC 7638 thumbprint of every listed EC, OKP or RSA key is compared with the revoked kids, so a key listed under another `kid` is `still listed`. A key of a type that sluis uses whose members cannot be read, a duplicate member, or a member in another case (`Keys`, `KID`) is `could not tell`. With no key to look for the result is `not confirmed`.

The command reads both addresses again every 2 seconds, for up to `--wait DURATION` (default 2 minutes, which covers the purge target of 60 seconds; `0` checks once; at most 30 minutes), and stops as soon as one round finds every key absent from both. It prints one line for each address with one of three results, then the warnings and the verdict:

- `confirmed absent`: the answer was a key set and none of the revoked keys is in it;
- `still listed: KID`: the key set lists the key; a copy that carries an `Age` header shows it (`the copy is 1200 s old`), which points at a stale edge;
- `could not tell: REASON`: the address is unreachable, answered other than 200, was too slow, was not a JSON key set, or its discovery document has no `jwks_uri`, names another issuer or sends the check to another origin. The command never reads a check that did not run as passed ([principle 4](/principles/#4-verify-never-trust-a-claim)). <!-- terms-allow: origin (the web origin of RFC 6454) -->

Warnings do not fail the check: an `--issuer` that differs from the issuer `entry` reports, or a public key set that shares no key with a non-empty live key set of `entry`. The last line is `confirmed` and the exit code 0 when every address is `confirmed absent`, otherwise `not confirmed` and exit code 5. The result is the last complete round. When `exporter@` could not read `KeyRevocation`, the published set stays as it was and the command says `not confirmed` ([REQ-EXPORT-024](/requirements/export/#REQ-EXPORT-024)). An audit fact that key@ could not make durable exits 1 and takes the place of exit 5. The command knows keys, not purposes: a key that was never published is `confirmed absent`, which says nothing about the purpose.

```text
AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8 revoked
public key set (https://sluis.example.com/jwks, issuer https://sluis.example.com from entry, 4 keys read): still listed: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8 (the copy is 1200 s old)
entry's live key set (/run/sluis/entry/dev.sock, issuer https://sluis.example.com from entry): could not tell: timed out
not confirmed
```

This ends with exit code 5 and the line `sluis key revoke: the keys are revoked in key@, but are not confirmed gone from every key set a verifier can be given` on standard error. With `--output json` the `revoke` object has a `confirmation` member ([JSON output](#json-output)). The flags `--issuer`, `--entry-socket` and `--wait` belong to `--declaration` and `--check`; with `--kid` and no `--check` they are a usage error.

**`sluis key revoke --boundary B --check (--declaration FILE | --kid KID ...)`** is the second look. It delivers nothing and asks key@ nothing: it reads the keys from the plain declaration file or from `--kid`, and runs the confirmation. A delivery again with the same declaration is a retry that completes what a failure stopped, and a revocation key@ has seen is never taken back, so `--check` is the way to look again later. The same flags and exit codes apply: 0, 5, and 2 for a usage error.

#### A stolen board

**`sluis key revoke --boundary B --node NODE --reason lost-board`** withdraws a board that was stolen or lost, as root on any board that is left. `NODE` is its name in the slot map of the KeyPlan, or the label of its pair. The command asks key@ what the KeyPlan has of the node, writes one declaration that names every signing key of its slots and its pair, and delivers it ([REQ-KEYS-352](/requirements/keys/#REQ-KEYS-352)). It does not wait for the reviewed change of the KeyPlan. From then on, on every board that reads the same store:

- no new data key and no rewrap makes a wrap for the node ([REQ-KEYS-346](/requirements/keys/#REQ-KEYS-346)), and no wrap that it made for another board is opened ([REQ-KEYS-347](/requirements/keys/#REQ-KEYS-347));
- the node gets no PIN, and no PIN is taken from it ([REQ-KEYS-348](/requirements/keys/#REQ-KEYS-348));
- its signing keys are revoked, as with `--kid`, and the confirmation above runs for them.

**Nothing is deleted.** The wraps that the node has already stay until the KeyPlan drops it and says [`remove_unlisted_wraps`](/reference/signed-config/#wraps-for-or-by-pairs-that-are-not-listed). The command ends with what is left to do, in the order of [the steps for a stolen board](/security/incident-response/#a-board): the boards that are to run it too, the declaration for the config source, or its file with `--out FILE`, the entries that leave the KeyPlan (`default.recipients[I]`, `default.node_keys[I]` and `default.slot_map[I]`, with their values), and the new data keys of the KV stores and of the programs.

**The checks.** key@ refuses, writes nothing and the command exits 3 with the reason:

| Reason | What it means |
|---|---|
| `unknown-node` | The KeyPlan of this node has no node of that name or label |
| `this-node` | The node is the one that the command runs on: use a board that is left |
| `last-board` | No other board of the KeyPlan is left that no declaration on this board withdraws. An entry that only the store has does not count here, because it does not say who wrote it. Put a board in its place first, or revoke the keys with `--kid` and take the board out of the KeyPlan |
| `keys-lost` | Data keys would be lost: this board can open them now, or another one can, and none that is left could after the withdrawal. The command names up to 64 of them. It also says how many of them have a wrap for a recovery key of the KeyPlan. `--even-if-keys-are-lost` goes on all the same; a restore with that recovery key can then bring back those, and only those ([the way back](/security/incident-response/#a-data-key-that-waits)) |
| `keys-not-counted` | key@ could not count the data keys that would be lost, because the store did not list them: nobody knows whether there are any, which is not the same as none. Look at the log of key@, which names the failure, and run the command again. `--even-if-keys-are-lost` goes on without the count ([REQ-KEYS-365](/requirements/keys/#REQ-KEYS-365)). The JSON output then has `keys_uncounted` |
| `recovery-recipient`, `unknown-recipient` | Only with `--declaration`: the document names a recovery key, or a pair that the KeyPlan does not list (`allow_unknown: true` admits it) |

**The count takes up to a minute** when keys would be lost ([REQ-KEYS-356](/requirements/keys/#REQ-KEYS-356)). A board makes its own wrap of a key that it has not used, such as that of a tenant of another board, only once an hour. So key@ first looks at every data key and makes the wraps that are missing, and then counts. When the minute ends before that, the command says that the number may still fall: run it again, and it goes on from there. A board opens about 40 data keys in a minute. Those of which it has no wrap of its own come first, so several runs are needed only when there are many such keys. A key that only the stolen board has counts too, also when nothing of yours is sealed under it: use `--even-if-keys-are-lost` when the count does not fall and the board is really stolen.

**Boards that only the store calls withdrawn** are named on the screen, and in `only_stored` of the JSON output. They count as boards that are left. When somebody withdrew them on another board, run the command for them on this board too: only a declaration that a board has counts there.

**Signing keys that the slot map does not list** are not in the declaration, and the command revokes none of them by itself. When the signing ring gives the node such keys, the command says how many there are and names up to 64 of them, on the screen before it asks for the name and again in its answer, each with the command that revokes it: the same one with `--kid KID`, and with `--even-if-keys-are-lost` when it had that flag ([REQ-KEYS-359](/requirements/keys/#REQ-KEYS-359)). In the JSON output they are `unlisted_keys`, with `unlisted_count`. Look first whether the key is of this board: the ring lies in the store and proves nothing, so the key may be that of a healthy board. A key that the slot map lists for another board, or that this board holds, is not named. An empty list proves nothing either. When the ring cannot be read, the command says so (`ring_unread`) and goes on.

**The name is given twice.** A pair that is withdrawn never comes back, so the command asks to type the node's name again. Where there is no terminal, `--confirm-node NODE` gives it; another name, or neither, exits 2 and nothing is done.

**A KeyPlan with no slot map** does not say which signing keys a node has. Then name the node by the label of its pair and each of its keys with `--kid`; `--kid` also adds a key to those of the slot map.

**The other boards** learn of a withdrawal from its item in the store. The board that took the declaration keeps it in its own state and writes the item again when somebody deletes it, and so does each board that reads the declaration in its config source ([REQ-KEYS-350](/requirements/keys/#REQ-KEYS-350)). So put it there too, once every board runs a release that knows `recipients:` ([Declarations](/reference/signed-config/#declarations)). An older release refuses the document, and goes on making wraps for the stolen board. With more than two boards, run the command on each board that is left, so that each one keeps the withdrawal itself.

**One boundary at a time.** The command withdraws the board in the boundary of `--boundary` alone. Repeat it for each boundary that the board was in.

A delivery that stopped half way exits 1 and prints what is not yet done. Give the same command again: it completes it.

:::note[Proposed]
Two points are open. On the serverless and Kubernetes runtimes `entry` has no socket on the node, and the command reaches its live key set as those runtimes are built ([#1714](https://github.com/truvity/sluis/issues/1714)); until then `--entry-socket` is the only way and the address is `could not tell` without it. Where `exporter@` publishes the static document, the command is to name that address apart from `entry`'s key set behind the forwarder, and to read the purge from the report ([#1453](https://github.com/truvity/sluis/issues/1453), [#1454](https://github.com/truvity/sluis/issues/1454)).
:::

### `sluis key rotate`

`sluis key rotate --boundary B --store NAME` gives one KV store a new data key ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)). `--program-key PROGRAM.KEY` in place of `--store` gives one to a key of a program, and `--purpose PURPOSE` to any other key that seals ([0115](/decisions/0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones/)). Exactly one of the three names the key. The command runs on any one node of the boundary, as root, and asks key@ over its admin socket (`--socket PATH` names another) for the next generation of the key, wrapped for every recipient of the boundary. The older generations stay, so no value becomes unreadable. [`sluis key retire`](#sluis-key-retire) deletes an old one, when its values are moved and its wait is over. The whole path is in [Rotate and retire a data key](/operations/rotate-keys/).

**Update every node before the first rotation.** A node of an older release goes on sealing at generation 1. **Retire no generation while any node runs an older release:** what it writes would be lost.

A generation says when it was made only when the kernel holds the clock of the board that made it to be synchronised, and a retirement waits from that time. When it does not, the command says so (`undated` in the JSON output): synchronise the clock and rotate once more.

| `--purpose` | `--tenant` | What is sealed under the older generations |
|---|---|---|
| `grant` | not allowed | Nothing to do: a grant lives a minute |
| `cookie` | not allowed | Nothing to do: it lasts a day at most |
| `chain` | required | Nothing to do: a session chain runs out by itself, after 90 days at most |
| `data` | the tenant whose key it is; left out, the boundary's own `data` key, which is another key | Of a tenant: [`sluis persons rewrap`](#after-a-new-generation-of-a-data-key) seals the records of its people again. Of the boundary's own: no command does, so the older generation must not be taken away |
| `credential` | required | [`sluis persons rewrap`](#after-a-new-generation-of-a-data-key) seals the passkeys again |
| `evidence` | required | It stays, and the older generation is never taken away |

`mac` and `pseudonym` get no new generation. One tenant is named for each call.

**A rotation of an `evidence` key asks for a backup.** What is recorded from then on is sealed under the new generation, which cannot be opened again after all nodes are lost unless a backup holds it. Once key@ has made the generation, the command sends `SIGUSR1` to `sluis-exporter@<boundary>` on its node ([the backup job](/reference/backup-archive/#the-backup-job)) and waits up to 2 minutes for exporter@ to record an archive that began after it. It then says when that archive began, or that it **could not confirm one** and why (`evidence-key-not-backed-up`); the rotation stands either way, and the exit code is the rotation's. It does not open the archive. **Verify it:** run [`store restore prepare`](#store-restore-prepare) on it with a copy of the audit log that holds its `backup.completed`, as in a drill; it writes a document and changes nothing. An archive from before the rotation does not have the new key, so an older archive cannot be restored together with the audit log.

A new tenant's first `evidence` key is made by its first use, with no command that asks for a backup: [`key generations`](#sluis-key-retire) and `just boards-key-check` warn while no recorded backup holds it.

A key that has no generation yet is refused with `no-key`: its first use makes it. The exception is a key that [`least_generations`](/reference/signed-config/#the-least-generation-of-a-key) names: the command then makes the generation above the entry, because nothing else can seal under that key. For a tenant's key it does so with no grant.

**When a node refuses to seal** because the newest generation is gone (`key.refuse` with `what: generation-gone`), run the command on that node. Another one may never have opened the generation that is gone, and could make its number again with another key. When the node is away, first set `least_generations` in the `KeyPlan` to the number that is gone. The same fact is also reported for a data key of a tenant whose keys were erased. Such a key has no item left, so the command answers `no-key` unless `least_generations` names that key; restart key@ on that node instead.

1. **Start the generation** with the command. It prints the number: `store dev: generation 2 of its key is made.` `--generation N` names the number that is wanted, so that a repeat makes no second key: the number that is the newest one already is answered as `was there already`, and nothing is made. Without it, each call makes one more.
2. **Move the older values** of a store or of a program; for a `--purpose`, see the table above. A program does it itself, when it opens a value and seals it again. For the `data` and `credential` keys of a tenant see [below](#after-a-new-generation-of-a-data-key). For a KV store use [`sluis kv rewrap NAME --generation N`](#the-key-value-store), as a person whom policy allows `kv.rewrap` on the store. Wait before it until key@ of every node knows the new generation: at its next pass over the wraps, after one minute at the most, or, when a pass fails, when its cache ends (`cache_ttl` of the `KeyPlan`). Until then another node may still seal a write under the older generation, which stays readable. With `--generation` the command exits 1 when a page was sealed under another one. After an older one, run it again. After a newer one that you did not make, somebody else can have its key: the command says whether its number goes into `least_generations`, as for exit 6, or is too far above for that.

3. **Name the generation in the `KeyPlan`** with [`least_generations`](/reference/signed-config/#the-least-generation-of-a-key), so that no board that starts later goes back to an older key.

A generation at which something stands already is passed over, so the number can be more than one above the newest, and at most 1024 above it ([a generation that is too far](/reference/signed-config/#a-generation-that-is-too-far)).

Exit 3 is a refusal of key@, and nothing was made:

| Reason | What it says |
|---|---|
| `no-key` | There is no such key yet: the store, program or tenant is misspelt, or nothing used the key yet |
| `purpose` | `--purpose` is not one of the six of the table above |
| `tenant` | `--tenant` is missing, is not allowed for this key, or is not the name of a tenant |
| `generation` | `--generation` is neither the newest number nor the next one, or none of the 1024 numbers above the newest is free: then set `least_generations` in the `KeyPlan` to a higher number and run it again |
| `recipient` | A node that the `KeyPlan` lists has published no wrapping key, or this node is not listed. A new key would open on fewer nodes than the old one |
| `schema` | The name is not the name of a store or of a key of a program, or two of the three options name the key |

**Exit 6: the generation is made, and the rotation is not finished.** The command says `generation 2 is made, but 1001 stands above it, and another board may use it: this is NOT finished.` This board did not go above 1001, because it does not open it, because it was too far before, or because it came while the command ran. Another board may open it. It then gives this board a wrap, and both seal under 1001, which a stolen board can have made ([REQ-KEYS-361](/requirements/keys/#REQ-KEYS-361)). Set `least_generations` to the number that the command names in the `KeyPlan` on every board, then rotate again directly after: until then a board that has read the entry refuses to seal for this key, or seals under that number. When the command names the same number again, this board has not read the new `KeyPlan` yet: wait a minute, and try again. When nobody made a key there, this costs one or two more rotations, and nothing else. The number is at most 1024 above the new generation.

**Never give `--generation` the number that exit 6 named.** It makes nothing. A board that uses that generation answers `was there already`, and exits 0.

**`was there already` says only that this board uses that generation.** Nothing was made, and key@ does not say who made it. It is a good one when a rotation of yours printed the number, and only then. `finished` in the JSON output says as little about that: it says that nothing stands at most 1024 above the generation. It is no word about the other boards either when the command names a generation that stands far above.

The command takes a rotation as finished only when key@ says so ([REQ-KEYS-364](/requirements/keys/#REQ-KEYS-364)). When it says that `key@ on this board does not say if another generation stands above it`, the exit code is 6 too, and no number is named. Either key@ made the generation and could not read the store after that, or it is older than the command and does not look. Run the command again with `--generation` and the number that it printed. When it says the same, update key@ on this board first, and run it once more.

**When the command names a generation that stands far above,** by more than 1024, its number has **no place in `least_generations`**, because an entry is never lowered ([REQ-KEYS-363](/requirements/keys/#REQ-KEYS-363)). The one exception is a number that a board which is left [sealed under](/security/incident-response/#a-board). The board that you ask passes it over, and so does every board that starts. A board that runs may have taken it earlier, by a generation between the two that is gone now, and it seals under it until it starts again. So this does not change the exit code of this board, and you look at the others: run the command that is printed, with `--generation N`, on every other board. It must say `was there already`. A board that refuses with `generation` is still on another one: restart key@ there, and run it again.

**Exit 0 speaks of the store as it is now.** While somebody else can still write the store, a generation that was taken away can come back, and nothing reports it when a board takes it again. First end that access, then rotate. Only `least_generations` holds the boards to your generation: when a board ever sealed under a higher number than the store shows, [name the highest one first](/security/incident-response/#a-board).

Exit 1 has three causes, and the command says which one:

- **key@ cannot be asked,** or cannot reach its store or driver. Nothing was made. Run the command again.
- **The node opens no generation that it can go on from** (`wrap`). Nothing was made: it goes above no number that it does not know. Run the command again: each run goes past up to 16 generations that do not open. When the answer stays the same, run it on another node, or put the number of the newest generation that is yours into `least_generations` and rotate then.
- **key@ could not make the audit fact durable.** The new generation stands, and the command says its number. Repeat with `--generation` and that number: without it, the repeat makes one more generation.

Nothing starts a new generation by itself, and nothing removes an old one by itself.

### `sluis key retire`

`sluis key generations` and `sluis key retire` are run as root on a node, as `sluis key rotate` is, and name the key with the same flags. The [runbook](/operations/rotate-keys/) says what to do before a retirement. **Retire no generation while any node runs an older release:** what it writes would be lost.

`sluis key generations` prints, for each generation, its number, when it was made (`not recorded` for one that an older release made), from when it can be retired, and in words why it cannot be retired now and what to do next. It deletes nothing.

For an `evidence` key it also reads what exporter@ of this node records of its last backup. It warns `evidence-key-not-backed-up` while no finished backup recorded there began after the newest generation was made, or when that cannot be told; the exit code does not change. A backup that another node made is not seen here: `just boards-key-check` looks at every board. That the archive opens is not checked, and the times compared are the clocks of the nodes.

`sluis key retire --generation N` asks key@ first, prints what will be gone for good and what has to be done before, asks for the key and the number again, and then deletes. **What is deleted comes back only from an archive.**

| Flag | Meaning |
|---|---|
| `--dry-run` | Delete nothing: print the same, and say whether key@ would take it. key@ judges again at the deletion |
| `--values-moved` | You state that no value that is still to be read is sealed under the generation. Needed for `data`, `credential`, a KV store and a program, because key@ cannot see the values |
| `--compromised` | Skip the wait, and with it the check that every node has a newer generation and the check of the clock. For `grant`, `cookie` and `chain` only. The command says first what ends for people and names the nodes that are behind |
| `--confirm KEY/N` | The key and the number again, for a script that has no terminal to type them at: `TENANT/PURPOSE/N` for a key of a tenant (`acme/data/1`), `PURPOSE/N` for another purpose (`cookie/1`), `store/NAME/N` or `program/PROGRAM.KEY/N`. A wrong one is answered with what was expected. At a terminal the same is typed |

It exits 0 when the generation is retired, when it was gone already, and for a dry run that key@ would take. Exit 2 is a usage error, a missing or wrong confirmation included: nothing was done. Exit 3 is a refusal, by its reason:

| `reason` | What it says | What to do |
|---|---|---|
| `purpose`, `tenant`, `compromised` | The flags name no key that can be retired so | Name the key as `key rotate` does; `evidence`, `mac` and `pseudonym` are never retired, and `--compromised` is for `grant`, `cookie` and `chain` |
| `no-key` | There is no key of that name | Check the name |
| `generation` | There is no such generation, and a lower one is there | `sluis key generations` |
| `order` | A lower generation is there | Retire that one first |
| `newest` | It is the newest one | Rotate first |
| `least` | `least_generations` does not name a higher one | Change the `KeyPlan` on every node |
| `nodes` | A node of the `KeyPlan` has not taken a newer generation; the message names it | Let it run, read the `KeyPlan` and open the new key, or take it out of the `KeyPlan` |
| `clock` | The clock of this node is not synchronised | Synchronise it, and run the command again |
| `wait` | The wait is not over | Wait until the time that `key generations` names |
| `made-at` | No higher generation says when it was made, or the message names a node that does not say when it took one | Rotate once more, and wait from then. A named node writes the time at a later pass, once its clock is synchronised |
| `values` | `--values-moved` is missing | Give it only when the values are moved. For the `data` and `credential` keys of a tenant, [`sluis persons rewrap`](#after-a-new-generation-of-a-data-key) moves the records of its people |
| `recipient` | The `KeyPlan` does not list this node | Run it on a node that it lists |

Exit 1 is everything else, and the command says whether anything was deleted: nothing when the audit fact could not be made durable or no higher generation opens (`wrap`). With `--compromised` the deletion does not wait for the audit fact, and exit 1 then says that the generation is gone and that the fact may be lost. **When it did not finish,** some items may be deleted and some not: run the same command again, with the same flags. The same holds when it was stopped before it said how it ended.

### `sluis login`, `sluis token` and `sluis logout`

- **`sluis login`** signs a person in at the group issuer with the authorization code flow, PKCE `S256` and a loopback redirect on `127.0.0.1` (RFC 8252), as the public client that config declares for the CLI, an `InstallationClient` ([0021](/decisions/0021-clients/#the-client-declaration)). It then exchanges that token silently (RFC 8693) at each boundary's own token endpoint, so the front never sees a boundary's tokens ([0017](/decisions/0017-identity-and-sign-in/#step-up)). `--issuer` names the group issuer the first time; afterwards it comes from the cache. A browser opens; with no browser the command prints the URL to standard error.
- **`sluis login --device`** signs in on a machine with no browser (RFC 8628). It prints the address and the code to standard error; the person opens the address on another device, signs in, types the code and approves. The command then polls at the interval the issuer gave, five seconds longer after each `slow_down`, and stops when the code expires or the person denies. It never opens a browser and never follows `verification_uri_complete`. The cache, and every rule about it, is that of `sluis login`. An issuer whose metadata names no device endpoint is refused.
- **`sluis token --audience CLIENT_ID`** prints an access token for that audience at the boundary given by `--boundary`, from the cache while it is valid, otherwise by a refresh or an exchange. The exchange is the public client's own: the CLI names itself with `client_id` and sends no secret ([0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)). A refusal exits 3 and looks the same for an unknown and a refused audience ([Contracts and errors](/reference/contracts/#oauth-and-openid-connect-endpoints)).
- **`sluis logout`** ends the sign-in of this workstation: it sends the refresh token to the issuer's revocation endpoint (RFC 7009), which ends that session and no other, and then removes the issuer's file from the cache. When the issuer does not take it (it cannot be reached, it refuses the client, or its metadata names no revocation endpoint), the file stays and the command fails, so that no session stays open unnoticed; run it again, or use `--local`, which only removes the file and leaves the session open until it expires. With nothing signed in it does nothing and exits 0. An access token that was already handed out stays valid until it expires, and the command says until when. The session of the browser at the identity provider is not touched.
- **The flags** `--issuer URL` (all three), `--client-id ID` (the client the CLI signs in as; `sluis-cli` unless named), `--no-browser` (print the URL, open nothing) and `--timeout DURATION` (how long login waits: 5 minutes for the browser, and with `--device` the life of the code, by default). An issuer that registers the CLI as a confidential client needs its secret on `--secret-fd N` for all three commands. An `http://` issuer is accepted only on `127.0.0.1` or `[::1]`; otherwise the issuer must be `https://`, and the trust roots are the system's, extended by `SSL_CERT_FILE`.
- **The cache** is `$XDG_CONFIG_HOME/sluis/tokens/` (`~/.config/sluis/tokens/` when the variable is unset), one file per issuer, mode `0600`. A file that another user can read is refused, not used.
- **The lock.** A refresh token works once, and presenting a spent one ends the whole session, while `kubectl` and the AWS tools start their helpers several times at once. So each issuer has a lock file beside its cache file (`flock`, mode `0600`, never followed as a link), and reading, refreshing, exchanging and writing happen under it, as do the writes of `login` and `logout`. The cache is read again after the lock is taken. A token that is already cached and valid is served without the lock. The wait for the lock is at most 30 seconds, then the command fails (exit 1). A lock file that is not a private regular file is refused (`cache.lock.type`, `cache.lock.mode`). The lock file stays after `logout`; it is empty.

### `sluis audit verify`

`audit verify` is audit's command: it checks a tiled log from its files alone, offline, with no server. The reference is [audit's `audit verify`](https://github.com/truvity/audit/blob/master/docs/reference/audit-verify.md) and the decision is [audit 0014](https://github.com/truvity/audit/blob/master/docs/decisions/0014-the-front-the-console-page-and-audit-verify.md).

Built: `sluis audit verify DIR --key VKEY [--key-file FILE] [--origin LINE]` runs it from sluis's CLI for a log in a local directory with one log key, and prints `ok` with the origin, the size and the root hash. It exits 3 for a refused log (the file at fault is in `reasons`) and 1 for a directory it cannot read. Planned: the command moves to audit and is renamed there, and sluis's CLI keeps no copy of it. <!-- terms-allow: origin (the C2SP checkpoint origin line) -->

## Credentials for kubectl and the AWS tools

These three commands turn a sign-in of [`sluis login`](#sluis-login-sluis-token-and-sluis-logout) into what `kubectl` and the AWS tools read. They are beside the first working version's table, not in it: no run against the local installation covers them yet ([REQ-TEST-018](/requirements/test/#REQ-TEST-018) holds that table).

| Command | Reads | Writes | Exit codes |
|---|---|---|---|
| `sluis kube --audience CLIENT_ID [--issuer URL]` | The user's cache; the token endpoint; `KUBERNETES_EXEC_INFO` | As `token`; an `ExecCredential` on standard output | 0, 1, 2, 3 |
| `sluis kubeconfig --audience CLIENT_ID --server URL [--certificate-authority FILE] [--name NAME] [--issuer URL]` | The certificate file | A kubeconfig on standard output; no file | 0, 1, 2, 3 |
| `sluis aws --audience CLIENT_ID --role-arn ARN --region REGION [--duration DURATION] [--issuer URL] [--sts-endpoint URL]` | The user's cache; the token endpoint; AWS STS | As `token`; `credential_process` JSON on standard output; no AWS credential on disk | 0, 1, 2, 3 |

| Command | Test in CI | Not tested |
|---|---|---|
| `kube` | `cli/sluis/kube_test.go`, against a fake issuer: the object, the version refusal; `lock_test.go`: parallel runs refresh once | Against a real API server |
| `kubeconfig` | `cli/sluis/kube_test.go`: the file, as YAML, and the refusals | `kubectl` reading it |
| `aws` | `cli/sluis/aws_test.go`, against a fake issuer and a fake STS: success, refusals, an oversized answer, a redirect, the endpoint rules, no secret in any error | Against AWS |

All three take `--boundary`, as `token` does. They take no `--secret-fd`, because neither `kubectl` nor an AWS profile passes a descriptor: they work with the CLI as a public client.

- **`sluis kube`** is a [client-go credential plugin](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins) of `client.authentication.k8s.io/v1`. It gets the token exactly as `sluis token` does and prints an `ExecCredential` with `status.token` and `status.expirationTimestamp`, and nothing else on standard output. The timestamp is 30 seconds before the token ends, so `kubectl` asks again in time. When `KUBERNETES_EXEC_INFO` names another `apiVersion`, it exits 2 before it asks for a token.
- **`sluis kubeconfig`** prints a complete kubeconfig with one cluster, one context and one user. The user is an `exec` entry that runs `sluis kube` from `PATH` (`interactiveMode: Never`, `provideClusterInfo: false`), with `--issuer` and `--boundary` when they were given here. `--server` is an `https` URL. The certificates of `--certificate-authority` are embedded as `certificate-authority-data`; a file that holds anything else in PEM, such as a private key, is refused (`kubeconfig.certificate_authority`). `--name` names the context, the cluster and the user; it is the audience when not set. The command needs no sign-in, writes no file and the output holds no credential. It does not list the clusters a person is granted: the issuer has no endpoint for that yet, so the person names the audience and the server.
- **`sluis aws`** exchanges for the audience and calls [`AssumeRoleWithWebIdentity`](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html) at `https://sts.REGION.amazonaws.com` with that token; the call is an unsigned HTTPS `POST`. `--sts-endpoint` names another endpoint, for another partition: `https`, or `http` on `127.0.0.1` or `[::1]`. A redirect is not followed and an answer above 64 KiB is refused. The role session name is `sluis-` and 32 hex digits of the SHA-256 of the subject: stable for a person and saying nothing about them. No session tags and no session policy are sent. `--duration` is 15 minutes to 12 hours; without it STS decides, and the role's own maximum may be lower. The AWS credentials are kept nowhere; the AWS tools cache them until their expiry. They do not end when the sluis token ends.
- **STS errors** become a closed list and STS's own text is dropped: exit 3 with `aws.access_denied`, `aws.invalid_identity_token`, `aws.token_expired`, `aws.claim_rejected`, `aws.request_invalid`, `aws.region_disabled` or `aws.refused`; exit 1 when AWS could not read the issuer's keys, throttled the call, or did not answer.

## The key-value store

`sluis kv` reads and writes the [KV stores](/reference/policy/#kv-stores-and-paths) as the signed-in person. It exchanges the sign-in for an access token for the audience `kv`, as [`sluis token`](#sluis-login-sluis-token-and-sluis-logout) does, and calls `sluis.kv.v2alpha1.KvService` at the issuer's address, through `entry` ([0081](/decisions/0081-sluis-kv-speaks-a-contract-of-its-own-and-the-vault-subset-is-for-external-secrets/)). What a person may do is policy's, and `kv` records every call.

| Command | Does | Exit codes |
|---|---|---|
| `sluis kv get STORE PATH [--version N] [--issuer URL]` | Prints the value of the current version, or of version `N` | 0, 1, 2, 3 |
| `sluis kv put STORE PATH [--file FILE] [--cas N] [--issuer URL]` | Writes the next version of the secret | 0, 1, 2, 3 |
| `sluis kv list STORE [FOLDER] [--issuer URL]` | Prints the names directly below the folder, one a line; a folder ends in `/`. Every page is read | 0, 1, 2, 3 |
| `sluis kv metadata STORE PATH [--issuer URL]` | Prints the version table and the settings of the secret, never a value | 0, 1, 2, 3 |
| `sluis kv metadata STORE PATH --if-match ETAG [--max-versions N] [--cas-required true\|false] [--delete-version-after DURATION] [--custom NAME=VALUE ... \| --no-custom] [--issuer URL]` | Changes the settings that are given, and prints the metadata after the change | 0, 1, 2, 3 |
| `sluis kv delete STORE PATH --versions N,N [--if-match ETAG] [--issuer URL]` | Hides versions. Their values are kept, and `undelete` brings them back | 0, 1, 2, 3 |
| `sluis kv undelete STORE PATH --versions N,N [--if-match ETAG] [--issuer URL]` | Brings hidden versions back. A destroyed version among them refuses the whole call | 0, 1, 2, 3 |
| `sluis kv destroy STORE PATH (--versions N,N [--if-match ETAG] \| --secret --if-match ETAG) [--issuer URL]` | Removes the values of versions for good, or with `--secret` the whole secret: every version and its metadata | 0, 1, 2, 3 |
| `sluis kv rewrap STORE [--generation N] [--issuer URL]` | Seals every value of the store, live and deleted, under the newest generation of its key ([`sluis key rotate`](#sluis-key-rotate)) | 0, 1, 2, 3 |

- **The value is never an argument,** because an argument stays in the shell history and shows in the process list. `put` reads it from standard input, or from the file of `--file` (`-` is standard input). It is one JSON object of at most 256 KiB, and it is stored byte for byte, a last newline included.

  ```sh
  sluis kv put dev team/db < value.json
  ```

- **`--cas N`** writes only when the current version is `N`; `0` writes only when there is no secret at the path. An empty value is a usage error, so an unset variable of a script cannot turn the check off. A store or a secret may require it.
- **A write is sent again when its outcome is open.** `put` makes one request id, and after `unavailable`, `aborted`, a passed deadline or a cut connection it sends the same request up to three more times, so that at most one version is written ([0085](/decisions/0085-kv-is-a-package-of-its-own-and-its-calls-can-be-sent-again/)). A write can be stored and still be answered with `unavailable`, when its audit record could not be written. When the attempts run out, the command says that the write is not confirmed: read the [metadata](#the-key-value-store) before writing again, because a new run is a new write.
- **`--if-match ETAG`** makes a change only when the secret is still as the caller has read it: `sluis kv metadata` prints the etag, and every change of the secret changes it. A change of settings and `destroy --secret` need it; `delete`, `undelete` and `destroy --versions` take it. An empty etag is a usage error, so an unset variable of a script cannot turn the check off.
- **After a restore, read the metadata again.** Every etag is another one ([`MaintenanceMode.mark`](https://github.com/opwerm/sluis/blob/main/proto/sluis/store/v2alpha1/maintenance.proto)), so an `--if-match` from before the restore is refused. Version numbers are not marked and can repeat: a `--cas`, or `--versions` without `--if-match`, that was kept from before can fit a version written since. The restore command is planned.
- **What is destroyed is named, and no command asks a question.** `delete`, `undelete` and `destroy` have no default version: `--versions` names them, up to 100 (`2` or `2,3`). `destroy` takes the whole secret only with `--secret` and an etag. A deleted value stays until it is destroyed: nothing removes it by itself yet ([REQ-KV-011](/requirements/kv/#REQ-KV-011)).
- **Settings.** What is not given stays as it is. `--max-versions 0` goes back to the number of the store, `--delete-version-after 0` is never, and the pairs of `--custom` replace all that are there. Custom metadata is not a place for a secret: it is an argument, and `metadata` prints it.
- **`rewrap`** goes through all pages of the store and prints how many versions it has seen, how many it moved and the lowest generation that a page was sealed under. It exits 1 when a page was sealed under a newer generation than `--generation N`: then the number you gave is not the newest one ([exit 6](#sluis-key-rotate) says what to do). It also exits 1 when the lowest one is older than `--generation N`, or older than the generation of another page: a key@ did not know the new key yet. Run it again; what is done stays done, and a run with nothing to do changes nothing.
- **The changes are sent again too,** as `put` is, because each names the state it asks for: a repeat finds it there and succeeds. When the attempts run out, the same command can be run again. `destroy --secret` differs: after an attempt that was cut off, `not found` (exit 1) says that no secret is at the path, not that this command removed it.
- **A refusal says no more than sluis does.** A path that is not there and a path that a rule closes give the same answer, unless policy allows the caller the path. No message holds a value or a token.

## The sign-ins of another person

`sluis sessions` lists and ends the browser sign-ins and the agent sessions of another person, for an operator ([0098](/decisions/0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows/), [0100](/decisions/0100-a-person-allows-an-agent-on-a-page-of-its-own-and-a-hold-ends-it/)). An agent session is a program that the person allowed to act for them. Signing out does not end it. It exchanges the sign-in for an access token for the audience `sessions`, as [`sluis token`](#sluis-login-sluis-token-and-sluis-logout) does, and calls `sluis.sessions.v2alpha1.SessionsService` at the issuer's address, through `entry`. [Policy](/reference/policy/) decides with the actions `session.list` and `session.end`; without a rule both are refused. A token that an agent uses for a person is refused. `session` records every call under the caller's name, with the person it is about as a pseudonym.

| Command | Does | Exit codes |
|---|---|---|
| `sluis sessions list --person UPSTREAM/VALUE [--issuer URL]` | Prints the person's browser sign-ins, the newest first, each with its number, its times and the applications signed in under it; then, in a list of their own, the agent sessions, each with its number, the client, the service it may use, its scopes, which of them change something, and its times | 0, 1, 2, 3 |
| `sluis sessions end --person UPSTREAM/VALUE --session N [--issuer URL]` | Ends the sign-in with the number `N` of the last list | 0, 1, 2, 3 |
| `sluis sessions end --person UPSTREAM/VALUE --agent N [--issuer URL]` | Ends the agent session with the number `N` of the last list | 0, 1, 2, 3 |
| `sluis sessions end --person UPSTREAM/VALUE --all [--issuer URL]` | Ends every sign-in and every agent session of the person | 0, 1, 2, 3 |

- **A person is named by an upstream account,** `<upstream>/<subject claim value>`, as the [policy files](/reference/policy/) name one.
- **`--person` alone does not say who exists.** An account that nobody has, and one of another tenant, is refused like any other that policy does not give the caller. Only a caller who may act on the account is told that no person has it (exit 1).
- **The number is of the list you saw.** `list` stores a sealed handle of its answer, and `end --session N` or `end --agent N` sends it: a session that began or ended since cannot move another one under the number. Sign-ins and agent sessions are numbered apart. A handle works for ten minutes and only for its caller. Without a list, or with one that is too old, `end --session` and `end --agent` are refused (exit 3): list again. The stored file is in `$XDG_CONFIG_HOME/sluis/sessions` and holds no token and no session id.
- **Ending does what "sign out everywhere" does** to each sign-in it ends: its refresh tokens are refused, and the applications that asked for it are told by back-channel logout. An access token that was already issued stays valid until it expires.
- **After `--all` and `--session` it says which programs were told,** and waits up to ten seconds for them ([Which programs were told](#which-programs-were-told)). After `--agent` it does not: an agent session has no session at a program.
- **One of `--session` and `--all` is required,** and not both.
- **Not everything may end in one call.** When a bound is reached, the command says `not everything ended, run it again` and exits 1. A sign-in that has ended while applications under it are left stays in the list, after the live ones and marked as ended, and its number ends the rest. Those applications renew no more.
- Text output names no session id. A step-up rule in policy may ask for a fresh `sluis login` (exit 3).
- **An operator who is held, or otherwise may not sign in, is refused** (exit 3), also with a token that is still valid. So it is for [`sluis persons`](#holding-a-person).

## Holding a person

`sluis persons` holds a person, releases one and lists who is held, for an operator ([0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/)). A held person is refused at every sign-in, refresh, exchange and step-up, from the next request on. An access token that is already out works until it expires. The commands use the same token as [`sluis sessions`](#the-sign-ins-of-another-person), for the audience `sessions`, and call `sluis.persons.v2alpha1.PersonsService` through `entry`. [Policy](/reference/policy/) decides with the actions `person.hold`, `person.release` and `person.holds`; without a rule all three are refused. A token that an agent uses for a person is refused.

| Command | Does | Exit codes |
|---|---|---|
| `sluis persons hold --person UPSTREAM/VALUE --reason TEXT [--keep-sign-ins] [--issuer URL]` | Holds the person, then ends every sign-in and agent session of theirs; with `--keep-sign-ins` it only holds | 0, 1, 2, 3 |
| `sluis persons release --person UPSTREAM/VALUE [--issuer URL]` | Takes the hold away | 0, 1, 2, 3 |
| `sluis persons holds [--issuer URL]` | Prints who is held, by whom, since when and why, the newest first | 0, 1, 2, 3 |

- **A person is named as for `sluis sessions`,** and an account that nobody has is answered the same way. A person who never signed in cannot be held.
- **You cannot hold yourself or release yourself,** whichever of your accounts you name (exit 3). Root on a node can ([below](#the---local-form)).
- **A reason is required:** 1 to 256 bytes, with no control or invisible characters. It is stored sealed, and only `holds` shows it. It is not in the audit log. It is a command argument, so your shell may keep it.
- **A second hold changes nothing,** and the command says that the person was held already. The first reason stays.
- **A hold is made even when it cannot be recorded.** The command then says that the person **is** held and that the audit record is missing, and exits 1.
- **A release is recorded first.** When the record cannot be made, the person stays held.
- **It ends the sign-ins too,** because the hold may be for a stolen account. After the hold is in place it calls [`sessions end --all`](#the-sign-ins-of-another-person), again while not everything ended, up to a bound. This needs the right to end sessions, `session.end`, so give it to everybody who may hold. When ending is refused or fails, the command says that the person **is** held and that the sign-ins were not all ended (exit 3 or 1).
- **Then it says which programs were told,** and waits up to ten seconds for them ([Which programs were told](#which-programs-were-told)). The person is out before the wait begins.
- **`--keep-sign-ins` is for somebody who comes back soon:** the held person is refused all the same, and a release gives them back the sign-ins that have not run out.
- **When the answer to `hold` is lost** or says that sluis cannot answer, the person may be held. Run `holds`.
- **The list is bounded:** at most 1000 holds, and at most 1.5 MiB. The command then says that there are more. Past 1000 holds, the listed ones are not sure to be the newest.
- **A hold that cannot be read** is counted and not listed. It still refuses its person.

### The passkeys of a person

`sluis persons passkeys` lists the passkeys that a person added, and `sluis persons remove-passkey` takes one away, for an operator ([0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/)). The next sign-in with that passkey is refused, and the others keep working. [Policy](/reference/policy/) decides with the actions `person.passkeys` and `person.passkey_remove`; without a rule both are refused.

| Command | Does | Exit codes |
|---|---|---|
| `sluis persons passkeys --person UPSTREAM/VALUE [--issuer URL]` | Prints the passkeys: id, when added, when last used, class, and the model when the authenticator names one | 0, 1, 2, 3 |
| `sluis persons remove-passkey --person UPSTREAM/VALUE --passkey ID [--keep-sign-ins] [--issuer URL]` | Removes the passkey, then ends every sign-in and agent session of the person; with `--keep-sign-ins` it only removes | 0, 1, 2, 3 |

- **`ID` is the id in the store,** as `passkeys` shows it. The list shows its first 12 characters, or more when two begin alike, and `--output json` shows all 52. `--passkey` takes the first 8 or more. If they fit two passkeys of the person, nothing is removed (exit 1).
- **The class** is `hardware`, or `synced` for a passkey that can leave its device.
- **You cannot remove a passkey of your own** (exit 3), because a thief who signs in with the stolen one could remove the good ones. Root on a node can ([below](#the---local-form)). You can list your own.
- **A removal is recorded first.** When the record cannot be made, nothing is removed. When the removal is recorded and then not made, the command says so and exits 1: run it again.
- **It ends the sign-ins too,** because sluis does not know which of them the thief started. This needs the right to end sessions, `session.end`. When ending is refused or fails, the command says that the passkey **is** removed and that the sign-ins were not all ended (exit 3 or 1). Then it says [which programs were told](#which-programs-were-told).
- **When the answer is lost,** run `passkeys` to see whether the passkey is still there.
- **The last passkey can be removed.** The person then signs in at the identity provider, and can add a new one.
- **An older backup still has the passkey.** [`store restore prepare`](#store-restore-prepare) leaves it out when it reads the audit log.

### After a new generation of a data key

sluis keeps the records of the people of a tenant sealed: the holds, the people, their links to upstream accounts and their names under the tenant's `data` key, and their passkeys under its `credential` key. After [`sluis key rotate`](#sluis-key-rotate) what is written uses the new generation, and what was there stays under the older one. `sluis persons rewrap` has `session` seal it all again ([0115](/decisions/0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones/#who-re-seals)). [Policy](/reference/policy/) decides with the action `person.rewrap`; without a rule it is refused. It takes the sign-in of an operator: there is no `--local` form.

| Command | Does | Exit codes |
|---|---|---|
| `sluis persons rewrap [--data-generation N] [--credential-generation N] [--issuer URL]` | Goes through every record of the people of your tenant and seals again each one that is under an older generation | 0, 1, 2, 3 |

- **Name the generations** that `sluis key rotate` printed. The command then exits 1 when a page was sealed under an older one, which happens while a node does not know the new generation yet: after one pass over the wraps, a minute at the most, or, when a pass fails, when its cache ends (`cache_ttl` of the `KeyPlan`). Without them a node that is behind goes unnoticed when it serves the whole run.
- **Retire an older generation only after a run that ends with exit 0 and seals nothing.** While a run reports records as changed or unreadable, or pages under an older generation, do not retire the old one: run it again. A run that stops is started again: what it did stays done.
- **It writes over nothing that changed under it.** A hold, a passkey or a name that somebody writes or removes while the run goes on is counted as changed and left as it is, and the command exits 1. A person who is held stays held all the time. A hold that is released and set again at the very moment of its write may keep the old reason, operator and time.
- **A record that does not open is left as it is,** and counted, with its kind and no name. The command exits 1. Do not retire the older generation of its key while there is one.
- **A call that runs at the same moment can be refused once:** a release of a hold, which says that the hold was changed, and a sign-in with a passkey, which the audit log then records as a reused one. Both work when repeated.
- **Each page is recorded** under your name, with counts and generations and nothing about a person. When that record cannot be made, the call fails and the writes of the page stay, with unchanged content.
- **It seals the records of your own tenant,** one tenant for each sign-in.
- **What was copied before stays readable** to whoever has the old key.

### Which programs were told

A program that keeps a session of its own goes on until it hears that the sign-in ended. `sluis persons logouts` lists the programs where a session of a person ended in the last 24 hours, and says whether sluis told each of them ([0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/)). `persons hold`, `persons remove-passkey` and `sessions end` print the same lines after they ended sign-ins.

| Command | Does | Exit codes |
|---|---|---|
| `sluis persons logouts --person UPSTREAM/VALUE [--issuer URL]` | Prints one line for each program, the ones to look at first on top | 0, 1, 2, 3 |

```text
programs where a session of this person ended in the last 24 hours:
  shop  given up 2026-12-28T10:00:03Z, attempts 1: end the session at the program
  chat  no logout address: it was not told, and its session lives until its own limit
  mail  not reached yet: attempts 1, the next one at 2026-12-28T10:00:16Z
  wiki  told 2026-12-28T10:00:03Z (2 sessions)
```

- **`given up`:** the program refused the notice, or did not answer after 20 attempts. End the session at the program ([A logout that was not delivered](/operations/logout-delivery/)).
- **`no logout address`:** the program declares no `backchannel_logout_uri`, so nobody told it. End the session at the program, or wait for its own limit.
- **`not reached yet`:** sluis goes on trying, for about eleven hours.
- **`told`:** the program answered with success. That does not prove that it ended its session.
- **One line for each program.** Where several sessions ended, the line shows the worst of them, in the order above, and how many there are: `(2 sessions)`, or `(1 of 3 sessions)` when the others are better off.
- **It lists every end of the last 24 hours,** also a sign-out of the person themselves. When there is none, it says `no session of this person ended at a program in the last 24 hours`. An access token of an agent is not in it: it has no session at a program, and it ends by itself.
- **The commands that end sign-ins wait up to ten seconds,** and ask at most five times while a program is not reached yet. Then they name the command that shows the rest. `sluis persons logouts` itself does not wait.
- **It needs the right to list sign-ins,** `session.list`, and is recorded as such a list. An operator without it still holds and ends: the command says that it may not show the programs, and its exit code does not change. The same goes for a list that fails for another reason.
- **An account that nobody has** is answered as for [`sluis sessions`](#the-sign-ins-of-another-person). No session id is shown.
- **The answer is bounded:** at most 1000 ended sessions. The command then says that not every program is listed.

### The `--local` form

With `--local` these commands run as root on a node where `session` runs, and need no sign-in ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)). This form is for the day on which the only operator's account is the stolen one, or on which no operator can sign in. It works for every person, the operator included. The steps are in [Shut out a stolen account](/operations/stolen-account/).

| Command | Does | Exit codes |
|---|---|---|
| `sluis persons hold --local --boundary B --person UPSTREAM/VALUE --reason TEXT [--keep-sign-ins] [--socket PATH]` | Holds the person, then ends every sign-in and agent session of theirs; with `--keep-sign-ins` it only holds | 0, 1, 2, 3 |
| `sluis persons release --local --boundary B --person UPSTREAM/VALUE [--socket PATH]` | Takes the hold away | 0, 1, 2, 3 |
| `sluis persons holds --local --boundary B [--socket PATH]` | Prints who is held | 0, 1, 2, 3 |
| `sluis persons passkeys --local --boundary B --person UPSTREAM/VALUE [--socket PATH]` | Prints the passkeys of the person | 0, 1, 2, 3 |
| `sluis persons remove-passkey --local --boundary B --person UPSTREAM/VALUE --passkey ID [--keep-sign-ins] [--socket PATH]` | Removes the passkey, then ends every sign-in and agent session of the person | 0, 1, 2, 3 |
| `sluis persons logouts --local --boundary B --person UPSTREAM/VALUE [--socket PATH]` | Prints [which programs were told](#which-programs-were-told) that a session of the person ended | 0, 1, 2, 3 |

- **It speaks to the admin socket of `session`,** `/run/sluis/session/BOUNDARY/admin.sock` (`--socket PATH` names another). The socket answers root alone. For another user the command exits 3 and says to run it as root. Where there is no socket it exits 1 and says to run it on a node where `session` runs.
- **It uses no token:** it reads no saved sign-in, asks no issuer and opens no browser. `--issuer` with `--local` is a usage error (exit 2), and so is `--socket` without it.
- **No policy rule is needed, and none can forbid it** ([Policy](/reference/policy/#root-on-a-node)).
- **One node is enough.** The hold is in the shared store, so every node refuses the person.
- **When the audit log cannot be written,** the person is held all the same and the command says so. Their sign-ins cannot be ended then, because `policy` records that decision before it gives the right. Run the same command again when the log is back: the hold and its first reason stay. A passkey is not removed without its record, here neither.
- **`holds` shows a hold of root** as `by root on node "NAME"`, in this form and in the other one.
- **It is there on bare metal and in the local installation.** On AWS Lambda there is no root on a node: use another operator, the identity provider or the policy files.

## `store restore prepare`

It runs on the operator's machine, before [`plan`](#store-restore-plan). It reads no bootstrap file and dials nothing. It opens a [backup archive](/reference/backup-archive/) with a key that the archive lists, such as the backup recovery key, wraps the data keys again for a new node, and writes one document.

```
store restore prepare --boundary NAME --from DIR [--archive NAME] --identity FILE --key-plan FILE --expect-sha384 HEX (--log DIR... --log-key FILE... | --without-log) [--without-key KEY...] [--for-archive PUB --for-node PUB --for-node-thumbprint LABEL] --out FILE
```

`--from`, `--archive`, `--identity` and `--expect-sha384` are those of `plan`, but here `--identity` may also be [a recovery pair in a locked file](/operations/restore/#a-recovery-pair-as-a-locked-file), the `recovery-software.age` that ritueel makes ([ADR 0102](/decisions/0102-the-restore-command-opens-ritueels-recovery-file/)).

The passphrase is asked once on the terminal (`/dev/tty`), without echo; no flag, environment variable or standard input gives it. For this file and for an unlocked [pair file](#store-restore-pair), the command writes `--identity is the pair with the label` and the label to standard error before it reads the archive, so that you can compare it. `plan` and `apply` refuse a locked file, because they run on a node. A file of one private key is refused (exit 3), and no passphrase is asked for it.

`--key-plan FILE` is the `KeyPlan` document that was in force when the archive was made, as a plain JSON document of at most 1 MiB. Its `node_keys` are the nodes whose data key wraps are opened; the command prints their labels to standard error. This file must come from the history of the configuration, and not from the archive.

Exactly one of these says what becomes of the audit log ([0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/)):

- `--log DIR` is the folder of one log in [a copy of the audit log](/reference/backup-archive/#the-copy-of-the-audit-log). The folder's name is the log's id. `--log-key FILE` holds the log's verifier key, as `sluis audit verify --key` takes it. Both may be given more than once, for more logs and copies;
- `--without-log` says that the log is not read, so nothing that was withdrawn after the backup is withheld. A passkey that an operator removed comes back and [signs in again](/operations/restore/#after-a-restore-without-the-log-compare-the-passkeys).

With `--log`, `prepare` checks each copy (the signature of the newest checkpoint, the root hash and every entry bundle), requires the fact `backup.completed` with the archive's SHA-384, and opens the records from a minute before the archive on with the archive's `evidence` keys. The document then has:

- a `KeyRevocation` for every key that a `key.revoke` record names;
- every item of a KV secret with a `kv.delete` or `kv.destroy` record left out: the secret and all its versions;
- every passkey with a `person.passkey_remove` record of the outcome `success` left out ([0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/)).

It prints, and does not write into the document: the keys to revoke; the nodes to withdraw; the secrets withheld; the passkeys withheld, each with its tenant and its id; the secrets written, their settings changed or undeleted since; the KV stores whose data key was rotated; the certificates installed; the other data keys that were rotated, each with its newest generation; the data key generations that were retired after the archive, which it brings back ([retire them again](/operations/restore/)); the number of sign-ins and of passkeys added; and the number of records that no key of the archive opens because their tenant is newer than the archive, and how many of those may be deletions or revocations, which are not applied.

The three flags of the new node are given together or not at all:

- `--for-node` is a file with the public [pair](/reference/signed-config/#the-pair-of-a-board) of the node's key@, as `key check` prints it (`pair public key:`), or its 1,665 bytes;
- `--for-node-thumbprint` is the label of that pair (`pair label:`), typed from the node's console and not copied with the file: whoever replaces the pair would get every data key. A value that is not a label is a usage error (exit 2);
- `--for-archive` is the public pair of [`store restore pair`](#store-restore-pair), made on the board for this restore. The archive key is wrapped for it, and the board opens the archive with its private halves.

A P-384 key alone is refused for `--for-node` and `--for-archive` (exit 3), and its thumbprint for `--for-node-thumbprint` (exit 2). A pair that [was withdrawn](#a-stolen-board) is refused for `--for-node` (exit 3), whether the audit log or an entry of the archive says so ([REQ-BACKUP-115](/requirements/backup/#REQ-BACKUP-115)): the restored store would withdraw it again, so make a new pair on the node.

A compromised retirement that was made while the spool of the audit transport was full can be missing from the retired generations.

**The wraps of a withdrawn node stay.** `prepare` warns about each withdrawn node that the archive has data key wraps for or by: its label, how many there are, and whether the audit log says that it was withdrawn or only an entry of the archive, which proves nothing (`withdrawn_with_wraps` in the JSON output). It leaves none of them out. For a node that was really stolen, give the label as `--without-recipient` to `plan` and `apply`.

**Which wraps are opened.** For each data key, `prepare` opens every wrap for `--identity` that a node of `--key-plan` made, and takes the key that the item of the data key names. A wrap by any other pair, one that does not open, and one that holds another key are passed over and counted (`wraps_passed_over` in the JSON output). Items that are no wrap by their id or their value are left out, and `plan` counts them (`unreadable_wraps_left_out`).

**`--without-key TENANT/PURPOSE[/OWNER]/GENERATION`** leaves out one data key with all its wraps, and may be given more than once. The tenant is `-` for a key of the boundary, of a KV store or of a program. The refusal of a data key that `--identity` does not open prints the name to give. What is sealed under the key stays closed, so read [when to use it](/operations/restore/#wraps-and-keys-that-are-left-out) first. A name that the archive has no data key of is refused.

The refusal names the first 20 keys. For more, `--closed-keys FILE` writes all names to a new file, one in a line, and `--without-keys-from FILE` reads such a file. Look at the names before you give them back. Without `--for-node` the names are those of the keys that no node of `--key-plan` has a wrap of, which `plan` would refuse. When no data key at all opens, the refusal says that `--identity` or `--key-plan` is the wrong one, and no names are written. The document lists the keys that were left out (`keys_left_out`), and `plan` and `apply` count them.

**Older wraps are left out.** An archive can hold data key wraps that an older release made for a P-384 key alone, or for a pair in the first form. Nothing in this release opens one, so `prepare` does not use them. It prints how many there are (`older_wraps_left_out` in the JSON output). A data key that has only such wraps cannot be opened: the refusal says to use the store program of the release that made them.

The document (canonical JSON) holds the archive's SHA-384, the wrap of the archive key, and one wrap for each data key for the node, made by the pair of `--identity`. The node opens them only when its operator [names that pair](/reference/signed-config/#the-pair-that-made-the-wraps-of-a-restore). It holds no KV path, no secret's name, no value and no unwrapped key; the address of a wrap names a tenant or a KV store by its id. The file is made with mode 0600 and is never written over. The command prints the SHA-384 of the document. The document has the form `restore-input/3` and is at most 64 MiB. `identity_thumbprint` and `node_thumbprint` hold the labels of pairs, 52 characters, and an added wrap names its form in `DataKeyWrap.form` and its maker in `DataKeyWrap.maker`.

It refuses, with exit 3, an archive that `--identity` does not open or whose SHA-384, boundary or schema version is another, [an archive that an older release closed to a P-384 key alone](/reference/backup-archive/) (`older-method`), a data key that `--identity` cannot open, a data key whose own item is damaged, a `--key-plan` that is no `KeyPlan` or lists no node, another label than the pair of `--for-node` has, a document above its limit, and an `--out` that exists. For a locked file it also refuses, with exit 3, [a form or a cost that is not accepted](/operations/restore/#what-prepare-opens-of-a-pair), a damaged file, a passphrase that does not open the file, a run without a terminal, and a machine with less memory available than the file takes. With `--log` it also refuses:

- a copy that does not verify, or whose newest checkpoint no `--log-key` signed;
- a log that holds no `backup.completed` of the archive;
- a record of an action that this release does not know, or has no code for, and a record of a newer release;
- a record that does not open (the name of the `--log` folder is not the log's id), that disagrees with its entry, or that lacks what its action needs.

No document is written then.

## `store restore pair`

It makes a pair of an ML-KEM-1024 key and a P-384 key for one restore, on the node that is restored. Its public half is the `--for-archive` of [`prepare`](#store-restore-prepare), and its file the `--identity` of `plan` and `apply`. It reads no bootstrap file and dials nothing.

```
store restore pair --out FILE
```

It prints the public pair (`pair public key:`, base64url without padding) and its label (`pair label:`), as text or with `--output json` (`pair_public_key`, `pair_label`). The file has mode 0600 and is never written over (exit 3).

**The file is not locked.** It is for one restore: delete it afterwards. Do not make a recovery key with this command.

A pair file is one JSON object, in canonical form ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)), with no newline and at most 4 KiB. The keys are in standard base64 with padding:

| Member | Content |
|---|---|
| `version` | `1` |
| `mlkem1024_seed` | The seed of the ML-KEM-1024 key, 64 bytes |
| `p384_private` | The P-384 private key, 48 bytes |
| `mlkem1024` | The ML-KEM-1024 encapsulation key, 1,568 bytes |
| `p384` | The P-384 public key, an uncompressed point, 97 bytes |

A file with another version, another, missing or repeated member, another spelling, or a public half that is not that of the private one is refused. The refusal shows nothing of the content.

## `store restore plan`

A command of the store binary, not of `sluis`, run with store@ and every actor stopped ([0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/)). It checks a [backup archive](/reference/backup-archive/) against the target and prints what a restore would write. [`store restore apply`](#store-restore-apply) writes it.

```
store restore plan --bootstrap FILE --from DIR [--archive NAME] --identity FILE --expect-sha384 HEX (--prepared FILE --expect-prepared-sha384 HEX | --without-log) [--without-recipient LABEL...]
```

Exactly one of the last two is given ([ADR 0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/)):

- `--prepared` is the document of [`prepare`](#store-restore-prepare), and `--expect-prepared-sha384` is the SHA-384 that it printed. When the document wraps for a new node, `--identity` is the file of the pair given to `--for-archive`.
- `--without-log` says that no audit log was read: what was withdrawn after the backup comes back, removed passkeys too.
- `--without-recipient LABEL` leaves out the data key wraps of the archive for and by one pair, that of a node that was [stolen](/operations/restore/#when-the-node-was-stolen). `LABEL` is the label of its pair, which `key check` prints (`pair label:`). A thumbprint is refused (exit 2). The flag may be given 16 times. Without it every wrap of this release's form is restored. It does not change the data keys, so it protects nothing that the holder of the node's key has already read.

`--from` is a folder that holds `<boundary>/<name>.sluis-backup`; without `--archive` the greatest name of the boundary is taken. `--identity` is the unlocked [pair file](#store-restore-pair) of a recipient of the archive: a key on a card or in a KMS cannot be used yet. `--expect-sha384` is the SHA-384 of the archive, from the audit fact `backup.completed`. The durable and temp drivers, the config source and the secret source of the bootstrap file must run.

It writes nothing and records no audit fact. It prints, as text or with `--output json` (one object of the plan itself, not the object of [`sluis`](#json-output)), the archive, the target, one line for each backed-up kind (also a kind the archive does not have), the data keys, what a prepared document adds and withholds, as counts, and the **plan digest**. When it would write data key wraps for or by pairs that the target's KeyPlan does not list, it also shows their labels, each with its number of wraps: at most 16 in the text, and all in the JSON member `unlisted_recipients`, which is there only then; this is a notice, which refuses nothing and is not in the digest. When the archive holds [older wraps](/operations/restore/#older-wraps-in-an-archive), the restore leaves them out, and the text and the JSON member `withdrawals.older_wraps_left_out` say how many. `withdrawals` also counts the items that are neither a data key nor a wrap (`unreadable_wraps_left_out`), the data keys that the operator named (`keys_left_out`), and the data keys and wraps with an end date, a version or index rows that key@ never gives one (`wraps_put_right`), which are written as key@ writes them. It prints no value, person, tenant name or address. The digest is the SHA-384 of the canonical JSON (RFC 8785), of the form `restore-plan/4`, of the archive's SHA-384, the target's boundary, release, config digest and recipients, the items, tenants and digest of each kind, the number of older wraps left out, the SHA-384 of the prepared document and whether the audit log was left unread. No clock and no random value goes into it.

**The board does not trust a prepared document.** It may add data key wraps and key revocations, and withhold KV secrets and versions and passkeys, and nothing else. An added wrap is of a data key that the archive has, at an address that it does not have, for the node whose pair label the document names, which is a recipient of the target's KeyPlan and not the recovery key. It has the one form that key@ opens, and the pair that made it is the identity that the document names and one of the target's `recovery_keys`. A revocation that the archive has already is left as it is. A withheld address is in the archive. The kind's row and its digest are those of the store after these changes.

It refuses, with exit 3:

- an archive larger than 8 MiB, one that does not open with the key or does not pass its checks, or one whose SHA-384 is not the expected one;
- an archive of another boundary or schema version, of a newer release, or with a kind that this release does not back up;
- a prepared document that does not have the expected SHA-384, is not of the form `restore-input/3` (a document of an older release is made again with `prepare`), names a key that is not a pair, is of another archive or boundary, or does more than the board takes (above);
- a `--without-recipient` that names the backup recovery key, a pair that the target's KeyPlan lists, or one that no data key wrap of the archive is for or by;
- a target in which a restore of this plan has finished;
- a target store that belongs to another boundary or, with no owner item, holds keys of one;
- a target whose config does not load, data keys that no node of the target's KeyPlan can open (the recovery key of the BackupPlan does not count, and neither does an older wrap), and KV items of a store that no KvStore document declares;
- a target that is not empty: its durable or temp store holds an item. An item past its expiry is absent to the store port and does not count; `apply` would be told that its key is taken;
- an archive with an item that the store would not take, by kind: a value or an index that is not of the kind, or a version above 2^62. This is checked last, so this refusal says that the archive passed every check before it.

`store check` gives the same refusal of the stores before a restart. A warning of it that a store was not checked is not a yes.

A target that is `restoring` under the same plan digest is reported as a resume, and under another digest is refused. Exit 1 is a driver or a source that did not answer, exit 2 a flag or a file that cannot be used.

## `store restore apply`

It writes the archive into the empty target and opens the store. It is run like [`plan`](#store-restore-plan), with the same flags and the digest that `plan` printed:

```
store restore apply --bootstrap FILE --from DIR [--archive NAME] --identity FILE --expect-sha384 HEX (--prepared FILE --expect-prepared-sha384 HEX | --without-log) [--without-recipient LABEL...] --plan-digest HEX [--transport-socket PATH]
```

Before it starts:

- store@ and every actor are stopped;
- the durable driver is started with `--allow-restore`, for this time only;
- the temp driver, the config source, the secret source and the audit transport of the boundary run. The transport must take facts of the actor `store`.

It does this, in this order:

1. It makes the plan again. It refuses when the digest is not `--plan-digest`, and it refuses all that `plan` refuses.
2. It refuses a durable driver that serves no `Restore`. Nothing is written so far.
3. It records `restore.started`. When the transport does not take the fact, nothing is written.
4. It writes `MaintenanceMode` with the state `restoring`, the plan digest, the archive's SHA-384 and a new random mark.
5. It writes the items: the data key wraps first, then the other values, then revocations and tombstones. A batch holds one storage class, at most 64 items and about 1 MiB. Versions, expiry times and index entries are those of the archive; an added item has version 1. A withheld item is not written.
6. It reads all items back from the drivers. The count and the digest of each kind must be those of the plan. An item that the plan does not hold is a mismatch.
7. It records `restore.completed`, and then sets `MaintenanceMode` to `open`. The mark stays.

The facts hold the archive's SHA-384, the plan digest, and the items of each kind or a reason. `restore.started` and `restore.completed` also say whether the log was left unread (`without_log`) or how many entries the copies held (`log_size`), and hold the SHA-384 of the prepared document, the label of the node's pair (`node_thumbprint`), and the counts of the wraps and revocations added and of the items withheld; with `--without-recipient`, the labels (`without_recipients`) and the number of wraps left out (`wraps_left_out`). They hold no person, tenant name or address.

It prints, for each kind, the items, how many were written, were already there or had expired, and how many were read back with their digest, and how many older wraps were left out (`older_wraps_left_out`). It does not print the mark. It then says what to do next:

1. Start the durable driver again without `--allow-restore`.
2. Delete the `job-state.json` of exporter@.
3. With a new node, before key@ starts: [name the pair](/reference/signed-config/#the-pair-that-made-the-wraps-of-a-restore) that prepared the document in the file `restore-maker`.
4. Start store@, then the other actors.
5. Give each KV store a new data key with `sluis key rotate`.
6. Wait one hour before users are let in: spent grants and replay guards are not restored.
7. With a new node: revoke the token keys of the lost node with [`sluis key revoke`](#sluis-key-revoke), reason `lost-board`; `--node` withdraws a node that the KeyPlan still lists beside another one. Until then the restored signing ring counts the lost node's key as active, and the new key waits to sign.

**Expiry.** The plan digest does not depend on the clock. An item can expire after the plan, or between a stop and a resume. Such an item is not written, or is gone at the read-back, and that is not a mismatch.

**A stop.** A restore that stopped leaves the store `restoring`, and store@ refuses every write. A `restore.failed` fact says why, when the transport takes it.

| Exit | What happened | What to do |
|---|---|---|
| 1 | A driver, a source or the transport did not answer. | Run the same command again. It goes on with the same mark. |
| 3, before `restore.started` | A check refused. Nothing was written. | Correct what the message names. |
| 3, after it | An address holds something else, a batch was refused, or the read-back differs. | Wipe the target and restore again. |

A finished restore is not run again: the command says so and exits 3.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success; for `key status` and `doctor`, nothing due. |
| 1 | Failure: something that should have worked did not, such as an unreadable file or a store that did not answer. |
| 2 | Usage error: an unknown command or flag, a missing argument, or a secret with no terminal and no descriptor. |
| 3 | Refused by a check or by policy: a schema error, a failed `doctor` or `config check` line, a hand-off answer that fails the requester's checks, a refused sign-in or token. |
| 4 | Refused by key@ or the card: a card that is locked or blocked, a PIN not delivered, a store that refuses the key's policy. |
| 5 | Not confirmed: `sluis key revoke` delivered the declaration, and a key set a verifier can be given still lists a revoked key or could not be checked. The `outcome` is `failed`. |
| 6 | Not finished: `sluis key rotate` made the generation, and one that stands above it can take its place, or key@ does not say that there is none. The `outcome` is `failed`. |
| 10, 11, 12 | `key status` and `doctor` only: notice, alert and critical. The highest finding wins. |

## JSON output

With `--output json`, a command prints **one JSON object on standard output** when it ends, followed by a newline, whatever its outcome. Only arguments so broken that `--output json` cannot be read print no object; the exit code is then 2.

Every object has these members:

| Member | Meaning |
|---|---|
| `output` | The version of this format, `1`. |
| `command` | The command, such as `key install`. |
| `exit_code` | The exit code the command returns. |
| `outcome` | `done`, `refused`, `usage` or `failed`, matching the exit code; `done` for 10 to 12, and `failed` for 5 and 6. |
| `reasons` | When refused: the codes, such as the hand-off contract's or a schema path. |
| `error` | When failed or a usage error: a message for a person. Its wording is not part of the format. |

And these where they apply:

| Member | Commands | Meaning |
|---|---|---|
| `version`, `commit` | `version` | The release version and the commit. |
| `checks` | `config check`, `config explain`, `doctor`, `node can-serve` | A list of `{ "name", "result", "path" }`; `result` is `ok`, `warn`, `fail` or `not-run`, and `path` names the field a check is about. `doctor` adds `note`, a sentence about what it found; `config check` adds `rule` to a failed line, and `node can-serve` adds `note`. |
| `fields` | `config explain` | A list of `{ "path", "value", "class", "layer", "version", "source", "checks" }`, with `"secret": true` when the value is a credential's reference and `"digest": true` when it is a digest ([`explain`](#sluis-config-check-and-explain)). |
| `keys` | `key request`, `key status` | A list of `{ "purpose", "boundary", "store", "slot", "fingerprint", "certificate", "not_after", "days_left", "level" }`; `certificate` is `installed` or `none` (`key status`); `level` is `none`, `notice`, `alert` or `critical`. |
| `requests` | `key request` | A list of `{ "stem", "kind", "files": [{ "path", "sha256" }] }`. |
| `installed` | `key install` | A list of `{ "stem", "outcome", "reasons" }`; `outcome` is `installed`, `already-installed`, `refused`, `no-answer` or `skipped`. |
| `token` | `token` | `{ "access_token", "expires_at", "audience", "issuer" }`. |
| `login` | `login` | `{ "issuer", "client_id", "subject", "expires_at" }`; no token. |
| `exec_credential` | `kube` | The `ExecCredential` object, with its own member names. Text output prints it alone. |
| `kubeconfig` | `kubeconfig` | The kubeconfig, as one string of YAML. Text output prints it alone. |
| `aws` | `aws` | `{ "Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration" }`, the names of `credential_process`. Text output prints it alone; an AWS profile needs the text form. |
| `kv` | every `kv` command | `{ "store" }`, with `path` or `folder`; `version` and `created_at` (`get`, `put`); `data`, the value as JSON, and `custom_metadata` (`get`); `names` (`list`); `metadata`, the `Metadata` of the contract in proto3 JSON with the proto names (`metadata`); `versions`, a list of `{ "version", "state", "created_at", "deleted_at" }` with the state `live`, `deleted` or `destroyed` (`delete`, `undelete`, `destroy --versions`); `secret_destroyed` (`destroy --secret`); `rewrap`, `{ "versions_seen", "versions_rewrapped", "generation" }`, also when the command fails after the first page (`rewrap`). Text output of `get` is the value alone. |
| `sessions` | `sessions list`, `sessions end` | `{ "person" }`; for `list` also `sign_ins`, a list of `{ "session", "started_at", "ends_at", "proved_at", "passkey", "applications": [{ "client", "refreshed_at" }], "application_sessions", "ended" }`, and `more`, `more_applications`, `unreadable`; for `end` also `sign_ins_ended`, `applications_ended`, `agent_sessions_ended`, `already_ended` and `incomplete`, the last also when the command fails; for `list` also `agents`, a list of `{ "agent", "client", "resource_client", "scopes", "changing_scopes", "started_at", "ends_at", "refreshed_at" }`, and `more_agents`. `end` also has the members of `persons logouts` below, after `--all` and `--session`. A member that is empty, zero or false is left out. |
| `persons` | every `persons` command | `{ "person" }` for all but `holds`. For `hold` also `held`, `already_held` and `record_missing`, and when it ends the sign-ins `sign_ins_ended`, `applications_ended`, `agent_sessions_ended` and `incomplete`; these are also there when the command fails after the hold. For `release` also `not_held`. For `holds`: `holds`, a list of `{ "person", "held_by", "held_by_node", "held_at", "reason" }`, with `held_by_node`, the node, for a hold of root in place of `held_by`, and `more` and `unreadable`. For `passkeys`: `passkeys`, a list of `{ "id", "added_at", "last_used_at", "class", "model" }`, which is there also when it is empty. For `remove-passkey`: `passkey`, the full id; `removed`; `passkeys_left`, there once the passkey is gone, also when it is 0; and the members of the ended sign-ins, as for `hold`. For `logouts`, and for `hold` and `remove-passkey` after they ended the sign-ins: `programs`, a list of `{ "client", "state", "sessions", "sessions_in_state", "attempts", "ended_at", "decided_at", "next_attempt" }`, which is there also when it is empty, with the state `given_up`, `no_address`, `not_reached` or `told`, the worst of the sessions that ended there; and `more_programs`. When the list cannot be had after an end, `programs_not_shown` says why in place of `programs`. A member that is empty, zero or false is left out. |
| `logout` | `logout` | `{ "issuer", "revoked", "removed" }`: `revoked` is `true` when the issuer took the refresh token, `removed` when the cache held a sign-in that is now gone. `issuer` is left out with `--local` or nothing signed in, unless `--issuer` named it. |
| `audit` | `audit verify` | The result of audit's command: `{ "origin", "size", "root_hash", "checkpoints", "entries" }` ([audit's reference](https://github.com/truvity/audit/blob/master/docs/reference/audit-verify.md)). | <!-- terms-allow: origin (the C2SP checkpoint origin line) -->
| `node` | `node unlock`, `node status` | `{ "node", "locked", "pin_retries" }`; no PIN. `node unlock` prints it after the PIN was taken, so `locked` is `false` (and has no `pin_retries`); `node status` prints what the driver says, with `pin_retries` left out when the driver cannot read the counter. |
| `revoke` | `key revoke` | `{ "written" }` for the declaration; for the delivery `{ "keys": [{ "kid", "already" }], "audited", "confirmation" }` (a declaration has no sequence, [0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). `confirmation`, which `--check` prints alone, is `{ "confirmed", "rounds", "kids", "warnings", "addresses": [{ "name", "address", "state", "issuer", "issuer_source", "keys", "listed", "found_by_key", "age", "reason" }] }`: `name` is `public` or `entry`, `state` is `absent`, `listed` or `unknown`, `issuer_source` is `entry` or `flag`, `keys` is the number of keys the set listed, and `reason` is a short sentence about what went wrong, never a value of the answer. A declaration that withdraws nodes adds `recipients`: `[{ "recipient", "already", "unknown", "pending" }]`. `--node` adds `node`: `{ "name", "recipient", "left", "keys_lost", "lost", "keys_recoverable", "declaration", "key_plan": [{ "path", "value" }], "remove_unlisted_wraps" }`, where `left` names the boards that are left, `keys_recoverable` is how many of the lost data keys have a wrap for a recovery key, and `key_plan` the entries that are to leave the KeyPlan, each whole. |
| `generations` | `key generations` | `{ "store", "program_key" or "purpose" with "tenant", "newest", "least_generation", "needs_values_moved", "may_be_compromised", "before_retiring", "generations": [{ "generation", "made_at", "item", "wrapped_here", "retirable_from", "refused", "refused_path", "next" }], "backup" }`: `item` is `false` for a generation of which only wraps are left, `refused` and `refused_path` are key@'s reason against a retirement now, and `next` says in words what to do; `backup`, for an `evidence` key, is `{ "state": "held", "not-held" or "unknown", "began_at", "says" }` |
| `retire` | `key retire` | `{ "store", "program_key" or "purpose" with "tenant", "generation", "dry_run", "already", "retired", "items_deleted", "audited", "compromised", "values_moved", "before_retiring" }`, also when the command is refused after it has asked key@ for the generations |
| `rotate` | `key rotate` | `{ "store", "program_key" or "purpose" with "tenant", "generation", "already", "audited", "finished", "above", "far", "backup" }`: the key as it was named (`tenant` only for a tenant's), the newest generation of it now, whether that one was there before the call, whether the audit fact is durable, whether the rotation is finished (which does not say who made the generation), with exit code 6 only the generation that stands above it, when key@ names one, and, when there is one, the lowest generation that stands more than 1024 above it, and, for an `evidence` key, `backup` as for `generations` |

Members are lower-case words with underscores; times are RFC 3339 in UTC; the object is not in canonical form. A new member is not a new version, so a reader ignores a member it does not know; a member renamed, removed or changed in meaning is version 2.

## Later commands

These come with the parity milestone and follow the conventions above ([#1097](https://github.com/truvity/sluis/issues/1097)); none is built:

- `sluis trust sync` and `trust enroll` ([0022](/decisions/0022-workload-identity-and-host-enrolment/#the-trust-bundle));
- `sluis pki` and `sluis ssh`, the commands for integrations, clients and credentials, and the rest of the replacements for v1's `sluisctl` sign-in helpers (listing what a person is granted, writing AWS profiles, database and vendor wrappers).

The rest of the audit commands (`audit read`, `audit search`, `audit reindex`) are audit's ([audit 0014](https://github.com/truvity/audit/blob/master/docs/decisions/0014-the-front-the-console-page-and-audit-verify.md)). Until a command is built, the integration pages that show one show the shape, not decided names ([Examples are illustrative](/integrations/#examples-are-illustrative)).
