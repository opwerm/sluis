# 0066 — store@ moves onto atoom's state block: it links the block in process, serves its contract, declares sluis's kinds as data and keeps its rules in the hooks, and no stored item moves

**Status:** Accepted; amended by 0067
**Date:** 2026-12-05

Proposal: [issue #1203](https://github.com/truvity/sluis/issues/1203).

> **Superseded (in part) by [0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/),** besides the amendment of 0067. Configuration is no longer signed. 0071 replaces, under "What moves, and what stays", signed config and `GetSignedConfig` among the mechanics the block takes, and the row "Signed config" of the table of what sluis needs (pinned publishers with `co_signs`, the `seq` rule and the second verifier): store@ loads plain documents in atoom's trusted-source mode. The JSON payload form, the derived secret names and the hooks stand.

## Context

[0005](/decisions/0005-the-store/) makes store@ "the thin host of atoom's state block" and lists what is atoom's: the store API, watch and its resume point, leases, time to live, signed-config loading and the durability of a driver. It also says that until the block moves, store@ implements those mechanics in `actors/store`, and its Follow-ups keep one `Open:` line: "sluis has no issue for its host change yet". This record is that host change: what sluis needs from the block, what atoom already has, the order of the pull requests, and what happens to stored data.

**What store@ is today** (READ 2026-12-05, sluis `main` at `078b99d4`, atoom v0.14.0 pinned in `third_party/atoom/PIN`). About 10,000 lines of Rust in `actors/store/src`: the service `sluis.store.v2alpha1.StoreService` (`Get`, `List`, `Write`, `Watch`, `GetSignedConfig`), the address and its driver key, the engine over atoom's store port, watch (`watch.rs`), signed config (`config/`, strict YAML in `yaml.rs`), the secret source (`secret.rs`), the bootstrap file, the rule check over tables generated from [kinds.yaml](https://github.com/truvity/sluis/blob/v2.0.0-alpha.1/docs/architecture/kinds.yaml) and `actors.yaml`, the sealed grant (`grant.rs`), the value checks (`messages.rs`) and the audit facts of refusals. The typed clients are `kits/rust/sluis-store` (`Store<K: Kind>`) and `kits/go/store` (`store.Client[T]`). store@ links none of `blocks/state` yet. The registry declares 110 kinds: 33 config, 5 secret, 42 durable and 30 temp. Four of the config kinds carry `owned_by: audit`.

**What atoom has** (READ 2026-12-05, atoom `master` at `13fb657`). The `state` block is designed in [atoom 0028](https://github.com/truvity/atoom/blob/master/docs/decisions/0028-the-state-block-and-its-registry-of-kinds.md), with its parts amended by 0030, 0031, 0032 and 0041, and its page is [state block](https://github.com/truvity/atoom/blob/master/blocks/state/docs/state-block.md). atoom 0028 already settled, with the maintainer's answers of 2026-11-30, that store@ links the Rust crate in process (no new hop), serves `atoom.state.v1alpha1.StateService` directly and retires sluis's `StoreService` at its next pin (Q5 A), keeps the driver key `<scope>/<tenant or ->/<kind>/<id>` byte for byte (Q6 A), and puts the sealed grant in the opaque `authorization` field (Q9 A). Which slice is released where:

| Slice of B7 | atoom record | State |
|---|---|---|
| 1: contract, registry and merge, `Describe`, hooks, `Get`, `Write`, typed clients | 0028 | Released in 0.13.0 |
| 2: `List`, `Watch`, page tokens, resume point and epoch, the Rust watch loop | 0028 | Released in 0.13.0 |
| A kind of either scope (`SCOPE_EITHER`) | [0030](https://github.com/truvity/atoom/blob/master/docs/decisions/0030-a-kind-of-either-scope.md) | Released in 0.13.0 |
| The rules hook's allow to the caller's own ids | [0031](https://github.com/truvity/atoom/blob/master/docs/decisions/0031-an-allow-to-the-callers-own-ids.md) | Released in 0.14.0 |
| 3: signed config as JSON typed by a Protobuf message, secrets by derived name | [0032](https://github.com/truvity/atoom/blob/master/docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md) | Released in 0.14.0 |
| 4: the thin main `block-state` | 0028, Q2 A | On `master`; release 0.15.0 is pending ([atoom #147](https://github.com/truvity/atoom/pull/147)) |
| 5: the store port's `Add`; the block's counter class and `Count` | 0028 Q7 A, [0041](https://github.com/truvity/atoom/blob/master/docs/decisions/0041-the-counters-of-the-state-block.md) | `Add` released in 0.13.0 in all four drivers; the block's counters merged on `master` ([atoom #146](https://github.com/truvity/atoom/pull/146)), released with 0.15.0 |
| Layered reads with provenance | 0028, "a later slice … after sluis's host change" | Not designed, no issue |

Two atoom issues hold what sluis v1 had and v2 still asks of the port and of driver selection. [atoom #94](https://github.com/truvity/atoom/issues/94) is decided by [atoom 0036](https://github.com/truvity/atoom/blob/master/docs/decisions/0036-store-port-parity-with-sluis-v1.md): a change log in `store/dynamodb`, measured first by [atoom #144](https://github.com/truvity/atoom/issues/144); a Go list-then-tail helper `store/follow`; the kit case `delete_absent_is_quiet`; and no watch loop in the block's Go client "until a Go host of the block asks". [atoom #96](https://github.com/truvity/atoom/issues/96) is decided by [atoom 0037](https://github.com/truvity/atoom/blob/master/docs/decisions/0037-driver-selection-and-registration.md): a Go registry of drivers that a host builds, an `Entry()` per driver and a check of each binding at start; a Rust registry "when sluis asks". Neither is built.

**What atoom's choices change for sluis.** atoom 0032 makes a config document's payload JSON in the standard Protobuf mapping, so a duration is `"900s"`; [0004](/decisions/0004-the-data-model/#schemas-are-protobuf) has config files in strict YAML with durations such as `15m`. atoom 0032 derives a secret's source name, `<segment>--<id>`, and offers no hook to name it otherwise; [0005](/decisions/0005-the-store/#secret-sources) has config name where a secret is (`Upstream.secret`, `InstallationClient.secret`). The block serves a secret as its raw bytes; store@ wraps it in the kind's message today (`UpstreamSecret`).

**Stored data.** v2 is in alpha, and between two alphas anything may change ([0013](/decisions/0013-release-train-packaging-and-distribution/#compatibility-between-releases)). Of the four tested installations, local is built and serves no real user, the boards installation has its deploy and smoke test built and its rehearsals planned, and Lambda and Kubernetes have no deploy code ([0011](/decisions/0011-runtimes-and-installations/#installations)); [0063](/decisions/0063-on-dynamodb-each-boundary-from-l2-has-a-table-of-its-own/) records that no DynamoDB table exists. Nothing is carried from v1: the cutover makes v2's state again ([0001](/decisions/0001-v1-and-v2-lines/#cutover-from-v1)). The repository records no v2 installation whose data must be kept.

## Decision

### What moves, and what stays

- **store@ links `atoom-blocks-state` in process** and starts one instance of the block for its boundary, the boundary being the instance's scope. It serves the block's router on its socket, behind its own guard, as it serves its own service today. Its four ports downward stay the bindings of 0005: durable, temp, config and secret.
- **The block takes the mechanics** that 0005 already called atoom's: the service and its checks of an address, a class, a TTL, a version, an index and a seal envelope; `List` and `Watch`; signed config, its snapshot, its reload, `GetSignedConfig` and the offline check; the secret source; and the refusal of a `lossy` driver for the durable class. store@'s own copies, and their tests, are deleted. atoom's kit is their proof, and sluis keeps its smoke tests of each host (`just atoom-smoke`).
- **sluis keeps its rules in the block's hooks.** The rules hook is the generated matrix of kind, actor and verb, the one writer, the self-scoped ids (`Allow::OwnIds` where a reader sees its own ids only, atoom 0031), `create_only`, the sealed grant opened by key@ and, when it is built, `MaintenanceMode`. The values hook is `messages.rs`. The config-set hook is the slot plan, step-up and rate-bound checks. The events hook turns the block's events into sluis's audit facts with their rate bound. The bootstrap file, the caller's identity from sluis's transport and `sluis config explain` stay sluis's.
- **sluis declares its kinds as data.** The generator of `tools/gen/registry` also writes sluis's `Declaration` from `kinds.yaml`: the class, the scope (`boundary` is `SCOPE_SCOPE`, `boundary+tenant` is `SCOPE_TENANT`, and `DataKeyWrap`, `KeyRevocation` and `RateWindow` are `SCOPE_EITHER`, atoom 0030), the treatment, the TTL, the indexes, `watchable` (a kind with `watched_by`, an exportable kind, or a config kind with readers), `self_scoped`, and for a config kind its payload form (`opaque` for `Policy`, `RegulatedPartyPolicy` and `GrantVocabulary`, else `items`) with its message and the descriptor set that `buf build` writes. A temp kind whose default TTL is prose in `kinds.yaml` declares its maximum only, and its writer always names a TTL.
- **Actors use atoom's typed clients.** `kits/rust/sluis-store` re-exports atoom's `State<K>` and keeps sluis's helpers over it (`RateWindow`'s bucket); `kits/go/store` wraps atoom's `state.Client[T]` and keeps sluis's (the grant as `authorization`, the sealed helper of [#1330](https://github.com/truvity/sluis/issues/1330)). `sluis.store.v2alpha1` is retired.
- **The four audit kinds are audit's declaration.** store@ merges two declarations, sluis's and audit's; while audit's release carries none, sluis generates it from its `owned_by: audit` rows under audit's name, and the rows leave `kinds.yaml` when audit ships its own. Which of these is the interim is Q4 below.

### What sluis adopts from atoom's choices

This part supersedes, once the record is accepted, the parts of earlier records named here.

- **A config document's payload is JSON in the standard Protobuf mapping** (atoom 0032). It replaces, in [0005](/decisions/0005-the-store/#configuration-loading), "every other kind is YAML or JSON read under the strict profile of the bootstrap file, with durations written as 0004 says", and in [0004](/decisions/0004-the-data-model/#schemas-are-protobuf), the bullet "Durations in configuration files are written with a unit" for signed config documents: a duration in one is `"900s"`. The bootstrap file keeps its format and its durations; it is not a config document. The payload stays the reviewed file, byte for byte, so the SHA-384 of an audit fact still matches `sha384sum` of the file at the commit.
- **A secret's source name is derived, `<segment>--<id>`** (atoom 0032). It replaces, in [0005](/decisions/0005-the-store/#secret-sources), "config names where the secret is in the source". The fields `Upstream.secret` and `InstallationClient.secret` are removed, and their schemas take a new `$id` ([0013](/decisions/0013-release-train-packaging-and-distribution/#compatibility-between-releases)); a document that still sets them is refused, naming the rule. The block answers a secret's raw bytes, and sluis's typed client builds the kind's message from them.
- **The contract on the wire is `atoom.state.v1alpha1`** (atoom 0028 Q5 A). It replaces, in [0005](/decisions/0005-the-store/#typed-clients), `store.Client[T]` and `Store<K: Kind>` as sluis's own clients: they are atoom's, re-exported. One generic service, typed clients and the rules on every call stay as 0005 says.

### What sluis needs, and where each part stands

| Capability | What sluis needs | atoom today | Where the gap is held |
|---|---|---|---|
| Versioned items | A version per item; `UPDATE` and `DELETE` at a version; `CREATE` only when absent | The block's `Write` and the port's `Transact` (0028; parity table of 0036) | None |
| Time to live | A default and a maximum per temp kind; an expired item reads as absent; a sweeper | `ttl_default`, `ttl_max`, the port's `expires_at` (0028, 0036) | None |
| Compare-and-swap and batches | All or none, at most 64 operations, conditions on several keys | `Write` and `Transact` (0028; store@'s `BATCH_MAX` is 64 too) | A quiet delete of an absent item is not yet a kit case: [#94](https://github.com/truvity/atoom/issues/94) (0036 Rule 5) |
| Paging and indexes | `List` by tenant or by a declared index, page tokens bound to the caller | Slice 2 (0.13.0); index entries on items | None. v1's set index is not carried (0036 Q4) |
| Watch | List then watch, a resume point and its epoch, the catching-up claim; policy, key@, `entry`, exporter@ and `LogLevelOverride` readers | Slice 2 on `memory`, `rqlite` and `postgres` | On `dynamodb`: [#94](https://github.com/truvity/atoom/issues/94) (0036 Rule 2), after the load test [#144](https://github.com/truvity/atoom/issues/144). A watch loop in the Go client, for key@: in neither issue (0036 Rule 4 waits for a Go host that asks; key@ is one) |
| Counters | None. sluis has no limit counter ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)); the limit check that 0046 and 0053 planned is withdrawn | The port's `Add` (0.13.0, four drivers); the block's counter class and `Count` (0041, release 0.15.0), which sluis does not use | None. `RateWindow` stays a temp kind written by compare-and-swap: a token bucket refills, and `Count` only adds |
| Sealing | The store keeps ciphertext, checks the envelope and never opens it; a purpose per segment | The block checks the envelope's version and length (`blocks/state/src/service.rs`); the values hook checks the rest | None |
| Rules | Deny by default; actor, kind and verb; own ids; one writer; the sealed grant; `create_only`; `MaintenanceMode`; audit facts of refusals | The async rules hook with `Allow::Any` and `Allow::OwnIds`, `authorization`, the events hook (0028, 0031) | None |
| Signed config | Pinned publishers with `co_signs`, the snapshot all or nothing, the `seq` rule, reload, the second verifier, the offline check | Slice 3 (0.14.0, 0032) | None. sluis converts its documents (above) |
| Secrets | Fetched on first use, held in memory, never logged | Slice 3 (0.14.0, 0032) | None. sluis renames its secrets (above) |
| Registry | sluis's kinds and audit's, merged; `Describe` | 0028 | audit's declaration is planned in audit, not shipped |
| Durability | `strict` for durable and for temp | The block refuses `lossy` for durable only | sluis-side: store@ asks its temp binding's `Capabilities` at start and refuses `lossy`, and `sluis config check` does the same offline |
| Layered reads | Provenance on a read, the direction rule on write against config bounds ([0004](/decisions/0004-the-data-model/#layers-and-the-direction-rule)) | `Provenance` is in the contract and empty; not designed | In neither issue: a new atoom issue (below) |
| Leases | A self-scoped temp kind with a fencing token | As 0028 keeps it: no lease call | None |
| Driver selection | Bindings per installation, a missing or weaker driver refused at start | The block checks durability, `counter` and `tail_log` at start | Go registry: [#96](https://github.com/truvity/atoom/issues/96) (0037), useful to key@ and the Go actors, not needed by store@. A Rust registry: not asked (store@ binds the sockets its bootstrap file names) |

Two atoom issues follow, filed on 2026-12-05:

- **[atoom #149](https://github.com/truvity/atoom/issues/149), "blocks/state: a watch loop in the Go client, for a Go host of the block"** (record 0036, Rule 4). key@ is the Go host that asks: [0006](/decisions/0006-keys-and-sealing/#the-cache) says it watches `DataKeyWrap`; with no Go watch client, it sees a deleted wrap only at its next rewrap pass, and it polls `PinRelease` and `PinReleaseRequest` with `List`.
- **[atoom #150](https://github.com/truvity/atoom/issues/150), "blocks/state: layered reads with provenance, and the direction rule on write"** (the later slice of record 0028). sluis's layered groups and combine rules are in `kinds.yaml`; the direction rule needs the config layer in the values hook, which sees only the item today.

### The order of the pull requests

Each step is one pull request. atoom's steps come first where a sluis step needs them; the sluis steps after S1 are each one sluis change.

| Step | Repository | What | Needs | Unblocks |
|---|---|---|---|---|
| A1 | atoom | Release 0.15.0 ([atoom #147](https://github.com/truvity/atoom/pull/147)): the thin main, the counters, the Lambda extension zips | Nothing | S1 on a release with every slice of the mechanics and the counters, so the breaking changes of the block are taken once |
| S1 | sluis | `just atoom-sync 0.15.0`: the `atoom-blocks-state` crate, the Go module `blocks/state`, the vendored `atoom/state/v1alpha1`; nothing calls them yet (built) | A1 | Every sluis step below |
| S2 | sluis | The generated `Declaration` of sluis's kinds and of audit's (Q4), with the descriptor set of the config messages, and a test that starts the block with both over `store/memory` (built) | S1 | S3; a declaration the block has accepted before any wire change |
| S3 | sluis | store@ hosts the block: the four bindings from the bootstrap file, the hooks, the strict check of the temp binding, the config documents converted to JSON (Q2), the secrets renamed, `Upstream.secret` and `InstallationClient.secret` removed; store@'s own mechanics and their tests deleted (built) | S2 | S4 and S5 |
| S4 | sluis | The Rust actors (`entry`, `policy`, `exporter`, `indexer`, `reader`, `signer`) on atoom's `State<K>` | S3 | S6 |
| S5 | sluis | The Go actors (`key`, `session`, `exchange`, `writer`, `ca`, `adapter-upstream-oidc`) on atoom's `state.Client[T]` through `kits/go/store` | S3 | S6 |
| S6 | sluis | `sluis.store.v2alpha1` retired: its proto, its generated code and the bridge (Q1 B); the pages follow ([Store API](/reference/store-api/), [Signed config](/reference/signed-config/), [Kinds](/reference/kinds/)) and 0005's built mark changes | S4, S5 | The quota, Lambda and Kubernetes steps below |
| A2 | atoom | The two new issues above ([#149](https://github.com/truvity/atoom/issues/149), [#150](https://github.com/truvity/atoom/issues/150)); #94's change log on `dynamodb` after #144 | Nothing in sluis | S7 and S9 |
| S7 | sluis | key@ watches `DataKeyWrap`, `KeyRevocation`, `PinRelease` and `PinReleaseRequest` with the Go watch loop, in place of its rewrap pass bound and its polling | A2's Go watch loop, S5 | 0006's cache rule as written |
| S8 | sluis | Withdrawn: there is no limit counter and no counter kind ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)) | None | Nothing |
| S9 | sluis | Lambda: the `dynamodb` binding, one table per boundary from L2 (0063), its role with `dynamodb:UpdateItem` for `Add`; watchable kinds only once #94's log ships ([#1792](https://github.com/truvity/sluis/issues/1792)) | S6, A2's change log | The Lambda installation |
| S10 | sluis | Kubernetes: the `postgres` binding, atoom's driver of 0.13.0 ([#1238](https://github.com/truvity/sluis/issues/1238), [#1833](https://github.com/truvity/sluis/issues/1833)) | S6 | The Kubernetes installation |
| S11 | sluis | audit's own declaration replaces the generated one, and the four `owned_by: audit` rows leave `kinds.yaml` | An audit release that carries its declaration | One registry row per kind, in the product that owns it |

S7 to S11 are independent of each other. Layered reads follow the new atoom issue and come after S6, as atoom 0028 orders them.

### Stored data

- **Nothing is migrated.** The driver key stays `<boundary>/<tenant or ->/<kind>/<id>` byte for byte (atoom 0028 Q6 A); a kind of either scope keeps `-` for no tenant (atoom 0030); a value stays the bytes of the kind's message, or its seal envelope; a version, an expiry and the change log's epoch are the driver's and do not change. A store that `actors/store` wrote is read by the block as it is.
- **What changes is not data.** The config documents and the secret names are written by IaC and the publishing pipeline ([0004](/decisions/0004-the-data-model/#storage-classes)): the local and boards installations make them again from the repository at deploy, and S3 changes their generators and fixtures.
- **A driver's own schema step is the driver's.** `store/rqlite` added its `counter` column itself at its first `serve` of 0.13.0, and sluis already runs that release.
- **This holds while no v2 installation keeps data.** If one does by S3, its operator rebuilds it from its deploy; a migration tool would be built only for a release after `v2.0.0` ([0001](/decisions/0001-v1-and-v2-lines/#n-and-n-1-inside-a-major-version)).

### The maintainer's answers

The maintainer decided on 2026-12-05: Q1 B, Q2 A, Q3 A, Q4 A. The principles settle these points, and they were not asked: sluis takes atoom's contract, names and formats rather than keeping its own beside them (principles 6 and 17); a Rust driver registry, `store/follow` and the thin main are not taken now, because store@ has no use for them (principle 8); the Go watch loop is asked for, because key@ is its consumer (principle 8); the steps are the same on every installation and only the bindings differ (principles 11 and 19).

**Q1. How the wire changes over.**

- **A. One pull request:** store@ hosts the block and every actor moves to atoom's clients at once (S3, S4 and S5 merged into one). Pros: no bridge, no window with two contracts. Cons: a pull request across store@, the twelve actors that call it and two kits, hard to review and to bisect.
- **B. A bridge in store@ for S3 to S6:** store@ serves `atoom.state.v1alpha1` and, beside it, `sluis.store.v2alpha1` mapped onto the same block, until S6 deletes the bridge. Pros: S3, S4 and S5 are small and land apart; every step passes the smoke tests. Cons: a mapping layer that lives for a few pull requests, which atoom 0028 Q5 B declined as a lasting shape.
- **Decided: B,** with the bridge deleted in S6 and no release tagged while it exists.

**Q2. When the config documents become JSON.**

- **A. In S3, by a conversion tool committed with its output.** Pros: store@'s YAML loader is deleted, not taught a second format; the tool is reviewed once and its output is the reviewed file. Cons: S3 grows by every fixture and the signed-config vectors.
- **B. Before S3:** store@'s own loader learns the Protobuf JSON mapping, the documents convert, then S3 swaps the loader. Pros: S3 stays smaller. Cons: a parser written to be deleted one pull request later.
- **C. The sources stay strict YAML, and the publishing pipeline signs JSON rendered from them.** Pros: people keep `15m` and YAML. Cons: the signed payload is no longer the reviewed file, so an audit fact's SHA-384 no longer matches `sha384sum` of the file at the commit ([Signed config](/reference/signed-config/#the-payload)), unless the rendered JSON is committed too.
- **Decided: A.**

**Q3. When the host change runs.**

- **A. Now, before the Lambda and Kubernetes installations and before the boards rehearsals.** Pros: the `dynamodb` and `postgres` bindings are built once, on the block; no installation holds data yet; the block's mechanics get their first real host. Cons: the core milestone carries the change; the boards smoke test is run again after S3.
- **B. After the core milestone.** Pros: the core is closed on store@'s own code. Cons: S9 and S10 would be built twice, and the boards installation may hold data by then.
- **Decided: A.**

**Q4. Audit's four kinds while audit ships no declaration.**

- **A. sluis generates an `audit` declaration from its `owned_by: audit` rows until audit's release carries one** (S2, then S11). Pros: `Describe` names the right owner from the first day; the switch in S11 changes where the declaration comes from and nothing stored, because a kind's address does not carry its declarer. Cons: sluis keeps a copy of audit's kinds for a while.
- **B. They stay in sluis's own declaration until audit ships its own.** Pros: one declaration. Cons: `Describe` says sluis declares audit's kinds, and S11 moves four kinds between declarations.
- **C. S3 waits for audit's declaration.** Pros: no copy at all. Cons: sluis's host change waits on another product's release.
- **Decided: A.**

## Consequences

- store@ shrinks to its bootstrap file, its hooks, its grant, its config-set checks and its audit facts, as 0005 meant. About 10,000 lines and the tests of the mechanics leave sluis; atoom's kit holds the mechanics, and sluis's tests hold its rules over the hooks.
- Every actor is rebuilt on atoom's stubs once. Between two alphas that break is allowed, and the CHANGELOG says it.
- Every config document of every installation is converted once, and every operator who writes one writes durations in seconds. The bootstrap file does not change.
- Every secret of every installation is renamed to `<segment>--<id>`: the systemd credentials of local and boards now, the SSM parameters of Lambda and Kubernetes when they are built.
- The Lambda installation's watchable kinds wait for #94's change log and its measurement; the head item caps a table's logged writes, and with a table per boundary from L2 (0063) the cap is per boundary. The kinds that sluis watches are low-rate (wraps, revocations, policy links, log overrides, pin releases), and the capacity spike of [0037](/decisions/0037-capacity-is-measured-before-it-is-promised/#the-spike) checks it.
- [#1792](https://github.com/truvity/sluis/issues/1792) names DynamoDB Streams for watch; atoom 0036 took an in-table log and declined Streams for the contract. The issue's scope follows atoom, and Streams stay only what wakes exporter@ on Lambda ([0009](/decisions/0009-export/#on-lambda)).
- sluis depends on atoom for one more release train: a fix in the block's mechanics is an atoom release and a pin, as for every driver today.
- Requirements stay as they are and are proved over the block: [REQ-DATA-001](/requirements/data/#REQ-DATA-001), [REQ-DATA-045](/requirements/data/#REQ-DATA-045) and [REQ-DATA-046](/requirements/data/#REQ-DATA-046).

## Roads not taken

- **Keep store@'s own mechanics and leave the block unused.** Two implementations of one design, against 0005 and atoom 0028.
- **Keep `sluis.store.v2alpha1` for good and map it onto the block.** Two contracts for one service, and the kit would test one that no actor calls; atoom 0028 Q5 B declined it.
- **Host the block through its thin main `block-state`.** store@ is a Rust host, and the socket would add a hop to every data call that the in-process crate does not.
- **Keep `Upstream.secret` and `InstallationClient.secret` as names in the source.** The block has no hook for a typed name, by atoom 0032, and a typed name drifts.
- **Make `RateWindow` a counter kind.** A token bucket refills over time, and `Count` only adds.
- **A Rust driver registry from atoom (record 0037, Q5) for store@.** store@ binds the sockets its bootstrap file names, and the block already checks each binding at start.
- **Ask atoom for a strict-temp option on the block.** sluis can ask its own temp binding at start; the rule is sluis's, not every host's.
- **A migration tool for stored items.** No v2 installation keeps data, and the driver key does not change.

## Follow-ups

- The two atoom issues above: [#149](https://github.com/truvity/atoom/issues/149) (the Go watch loop, for S7) and [#150](https://github.com/truvity/atoom/issues/150) (layered reads, after S6).
- audit's declaration of its four kinds, planned in audit's [config kinds](https://github.com/truvity/audit/blob/master/docs/reference/config-kinds.md) page.
- The Lambda binding and its watch: [#1792](https://github.com/truvity/sluis/issues/1792). The Kubernetes binding: [#1238](https://github.com/truvity/sluis/issues/1238), [#1833](https://github.com/truvity/sluis/issues/1833). The sealed helper of the Go kit: [#1330](https://github.com/truvity/sluis/issues/1330).
