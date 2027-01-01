---
title: Config documents
description: "What sluis supplies to configuration: plain documents, the trusted source, who reads it, what a set must satisfy, the declarations, and the vectors."
status: target
sidebar:
  order: 8
---

No configuration is signed ([0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)). Config reaches its readers as plain documents, one per config kind, read from a config source and loaded as a whole ([0005](/decisions/0005-the-store/#configuration-loading)). What makes a document trustworthy is the path it travels, and [The trusted source](#the-trusted-source) says what that path is.

This page keeps its address, `/reference/signed-config/`, and its file name, `signed-config.md`, though it no longer describes signed documents: the decision records link to that address and are not edited, and code and tools name the path. It says what sluis supplies as the host of the loading. The loading mechanics belong to atoom's [state block](https://github.com/opwerm/atoom/blob/master/blocks/state/docs/state-block.md), which reads documents through the [source port](https://github.com/opwerm/atoom/blob/master/source/docs/source-port.md). store@ hosts the block and loads its config through it ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/)); key@ and the card driver read the documents they act on themselves, with `kits/go/configpayload`.

## The trusted source

- **Only owners write the source.** The source of a boundary is written by the people who own the installation, through a reviewed change in a git repository. The branch protection of that repository is the control: who may merge, and how many approvers a change needs.
- **A regulated party's changes need two approvers.** A change to a regulated customer's policy (`RegulatedPartyPolicy`, planned) reaches the source only through a source that requires two approvers, one of them the party's ([0007](/decisions/0007-policy-and-sealed-grants/#a-regulated-partys-policy), [REQ-DATA-133](/requirements/data/#REQ-DATA-133)). Neither party can change the policy alone. The approval rule is a setting of the host of the source, so a reviewer reads that setting; no test of sluis can.
- **Each reader reads with its own identity, from a read-only location.** On a host and in the local installation the source is the config directory `/etc/sluis/config/<boundary>`, which root makes and every reader has read-only: the units of key@ and of the card driver carry `ReadOnlyPaths=/etc/sluis/config/<boundary>`, the compose file mounts it `:ro`, no unit writes it, and the user of store@ has no write access to it. The generators of the units and of the compose file, and their tests, enforce it. On another runtime the source is what the runtime mounts or fetches for the reader, read-only, under the reader's own identity.
- **key@ trusts the source it reads, not store@.** key@ and the card driver read the documents they act on from the source, and never take them from store@ ([key@ and the card driver](#key-and-the-card-driver)).
- **A rollback of the source is an accepted loss.** A document has no sequence number, so a source that serves an older plain document is believed until it serves a newer one, on every runtime. The mitigation is the write path (only owners write, two approvers for a regulated party) and the audit facts of a start and a reload, which name the SHA-384 of each document, so that a reviewer compares them with the head of the reviewed branch. A rollback cannot loosen a revocation ([Declarations](#declarations)).

## The document

- **One document holds one config kind,** for one boundary, with all the items of the kind. The document is its payload and nothing else: there is no header, no signature and no sequence number. A document in the signed form (a JWS in the general JSON serialisation, with a `payload` and `signatures`) is refused by key@ and by the card driver as not plain; `kits/go/configpayload` judges the shape and never reads a signature.
- **The config kinds are the `config` rows of the registry.** The `file` driver reads one file for each kind from `/etc/sluis/config/<boundary>/` on a host and in the local installation (a Lambda layer carries the same files). The name is the kebab-case name of the kind with the extension `.jws`, which the driver keeps from the time the files were signed: key@ reads `key-plan.jws`, `boundary.jws` and `key-revocation-declaration.jws`. The file holds the plain payload.
- **Every config kind has a document.** The block loads a document of every config kind at start, and a missing one refuses the start. A kind the boundary does not configure holds the empty mapping `{}`; an opaque kind holds its file, so an installation with no regulated party publishes a `RegulatedPartyPolicy` that forbids everything, as the local installation does.
- **The document is the file as it was reviewed.** A reviewer matches it to `sha384sum` of the file at the commit, and the audit fact of a start and a reload names that digest.

## The payload

- **The payload is the file as it was reviewed, byte for byte.**
- **The format depends on the kind.** The opaque kinds are one item, `default`, which is the payload as it is: a policy kind (`Policy`, `RegulatedPartyPolicy`) is Cedar text, and `GrantVocabulary` is the vocabulary file itself, which `policy` parses. Every other kind is JSON in the standard Protobuf JSON mapping ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/#what-sluis-adopts-from-atooms-choices)): a duration is a number of seconds with the unit `s` (`"900s"`, not `15m`), bytes are base64, and an enum is its name. The bootstrap file keeps its own format ([Format](/reference/bootstrap-file/#format)).
- **A JSON payload is a mapping from item id to item,** read under the block's strict profile: one JSON object, no duplicate member at any depth, at most 64 levels, each id an id of an address and each item an object. A singleton kind has one item, with the id `default` (`Boundary`, `KeyPlan`, `TokenLifetime`, `ExchangeTrust`, `ProgramTrust`, `RateBound`, `BackupPlan`). A keyed kind uses the name of each item as its id, for example `workforce` for an `Upstream` and `sluis-cli` for an `InstallationClient`.
- **The message is the schema** ([0004](/decisions/0004-the-data-model/#schemas-are-protobuf)). The block parses each item into the kind's message in `sluis.config.v2alpha1` and validates it with the message's protovalidate rules, standard and CEL; then store@'s config-set hook checks what a message cannot state ([The snapshot](#the-snapshot)). An unknown field is refused, so a retired field such as the `secret` of an `Upstream` or an `InstallationClient` is refused too, and an error names a path and a rule, never a value.
- **The JSON Schemas are for editors and the Go kit.** They are committed under `schema/<kind>/v<N>/` with the `$id` `https://sluis.id/schema/<kind>/v<N>/<kind>.schema.json`, and store@ no longer runs them at load. `Upstream` and `InstallationClient` have a `v2` schema without `secret`; the opaque kinds have none. A schema states the form of a value and is never stricter than the block's parse; the vectors that hold the Go and Rust schema readers to one another are [`schema-vectors.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/kits/conformance/config/schema-vectors.json) and [`domain-vectors.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/kits/conformance/config/domain-vectors.json).
- **A source written in YAML is converted once.** `go run ./tools/configjson -w FILE.yaml` writes the JSON of a YAML source beside it, durations in seconds; it refuses an unknown key, so remove a `secret` field first. The local installation's documents were converted by it.
- **A document is at most 3 MiB.** A reader refuses a larger one before it reads the payload, and `kits/go/configpayload` refuses to buffer more, so that a source that misbehaves cannot make a reader read without bound.

## key@ and the card driver

key@ reads three documents of its boundary itself, from `--config-dir` (the config directory, read-only), and takes none of them from store@:

- **The `KeyPlan`,** for the recipients of a wrap, the purposes, the slot map and the time to live ([0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)).
- **The `Boundary`,** for the environment that the floor of the software key driver reads ([0006](/decisions/0006-keys-and-sealing/#floors-in-code)).
- **The key revocation declaration** ([Declarations](#declarations)).

The yubikey-piv driver reads the `KeyPlan` itself, from the same directory, and checks the bytes that key@ passes for a PIN release against it ([0006](/decisions/0006-keys-and-sealing/#touch-and-pin)).

- **A refused document never replaces the one held.** A document that is signed, not plain, not the kind, not valid for its message or cannot be read is audited once for each distinct document and reason, with its SHA-384, and logged. After the start key@ keeps the value it holds. At the start, with nothing held, key@ does not start.
- **A change of the source is taken without a restart,** and the same document again changes nothing.
- **There is no sequence and no mark.** key@ keeps no highest document in its state directory. What it keeps there is the set of the keys it has seen revoked ([Declarations](#declarations)) and the [file of its board's pair](#the-pair-of-a-board).

## The snapshot

store@ loads the documents of its boundary as one set and swaps it atomically; the all-or-nothing mechanics are the block's. A failed reload keeps the set in force and reports the refusal once for each refused digest, and a cold start refuses on any failure and names the document. sluis decides what the set must satisfy:

1. **Every declared kind has items.** A boundary declares the config kinds its actors read (`Boundary.declared_kinds`). Every kind has a document ([The document](#the-document)), and a declared kind whose document holds no item is a failure, with no default in its place; `GrantVocabulary` must be declared. A kind that is not declared may hold the empty mapping.
2. **Each item passes its message and its rules,** then the checks of store@'s config-set hook: the rules of one item that a message cannot state (the URL rules, the lifetime caps, a client's profile and PKCE, the subject claim), and the rules of the set: the boundary is the one the bootstrap file names, the URL floors of the environment, the reserved client ids, RS256 and its purpose, the slot plan of the `KeyPlan`, and these:
   - links resolve, the config bounds sit inside the built-in bounds, and a template that a link names exists;
   - every grant name is in the vocabulary ([Policy](/reference/policy/#the-grant-vocabulary));
   - a `Boundary` that turns the token certificate on (`token_certificate: true`) has a `KeyPlan` that lists an ES384 `x509-intermediate` and an ES384 `token-signing` key ([0006](/decisions/0006-keys-and-sealing/#the-token-certificate));
   - a client of `session_class` `agent` is public or confidential, has a `display_name` and no `device_authorization`, and is not the `device_verification_client` of the `Boundary` or the `registration_client` of `SignInMethods`; only a resource with `agents` has `scopes`, each name once and not one of sluis's or OpenID Connect's, and a scope name has the same `changes` at every resource; the clients `kv` and `sessions` have no resource with `agents` ([Scopes and agent clients](/integrations/applications/#scopes-and-agent-clients));
   - an upstream's `leavers` is `operator-hold` or left out; `Boundary.agent_sessions_per_client` is at most 20; the three `agent_*` lifetimes of `TokenLifetime` are inside their maximums and hold together ([The sign-in of an agent client](/integrations/applications/#the-sign-in-of-an-agent-client));
   - every `acr` value the set asks for is one the `Boundary` lists in `acr_values_supported`: the `passkey_acr` of `SignInMethods` and the `acr_values` of each `@step_up` annotation of the `Policy` ([Step-up](/reference/policy/#step-up), [REQ-AUTHN-009](/requirements/authn/#REQ-AUTHN-009)). `signin` ignores an unlisted value, so a set that asks for one would look right and not work. store@ reads the annotations with a small lexer, not a Cedar parser; `policy` is the parser;
   - every KV store and group that a rule of the `Policy` names, also as the store of a path, is one a `KvStore` document declares, because a rule for another one never matches ([KV stores and paths](/reference/policy/#kv-stores-and-paths), [REQ-KV-040](/requirements/kv/#REQ-KV-040)). The refusal names the rule's `@id` and the name. store@ reads them with the same lexer;
   - the `registration_client` of `SignInMethods` names an `InstallationClient` that signs people in (public or confidential), because a passkey registration is admitted for it ([0017](/decisions/0017-identity-and-sign-in/#passkeys)). The refusal is the same whether the client is missing or is an exchange client. The client's `requires` grants decide who may register a passkey, so an operator pins a dedicated registration client.
   - the `edge` of the `Boundary` is `cloudflare`, `forwarder`, or left out ([0061](/decisions/0061-the-boundary-declares-its-edge-and-entry-takes-the-client-address-from-it/), [REQ-SEC-025](/requirements/sec/#REQ-SEC-025)). `cloudflare` gives `entry` a second socket for the edge's connector ([The edge connector](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket)); `entry` follows a change within about a minute;
   - the `console_client` of the `Boundary`, when there is one, names a public `InstallationClient` that signs people in, is no agent, has no `device_authorization`, and has all its `redirects` on one `https` host, which is not the host of the issuer. That host is a name of ASCII letters, digits and `-`, not an address, with no dot at its end, and the host of the issuer is ASCII with no dot at its end, because a browser reads other spellings as the same host. No other `InstallationClient` has one of its `redirects` or `post_logout_redirects`, its `backchannel_logout_uri` or the `uri` of one of its `resources` on the host of the console, because whoever answers there gets its cookie ([How the console acts for an operator](/architecture/#how-the-console-acts-for-an-operator));
   - an entry of `ExchangeTrust` has the proof kind `github-oidc` or `k8s-sa-token`, and an `issuer` that is neither another entry's nor the boundary's own; it has `keys` or a `jwks_uri`, never both; an entry of the proof kind `k8s-sa-token` names its `cluster`, which no other entry has, an audience, and one of the two sources of keys, and the `Boundary` has a `trust_domain` ([The token of a workload](/integrations/kubernetes/#the-token-of-a-workload));
   - every program and key of a program that a rule of the `Policy` names is one a `ProgramKeys` document declares ([Keys of programs](/reference/policy/#keys-of-programs));
   - a `ProgramTrust` names each issuer and each cluster once and never the boundary's own issuer, and the `Boundary` has a `trust_domain`. Its audience is no audience of an `ExchangeTrust` entry, of sluis itself, of a client or of a resource, and not the boundary's issuer ([REQ-KEYS-321](/requirements/keys/#REQ-KEYS-321)). A cluster that `ExchangeTrust` names too has the same issuer there ([REQ-KEYS-322](/requirements/keys/#REQ-KEYS-322));
   - an identity of `ProgramKeys` is on a cluster that the `ProgramTrust` names, has at least one right, has rights only to keys that the document lists, and is there once in all programs together ([Keys for programs](#keys-for-programs));
   - a `KeyPlan` and a `BackupPlan` name [pairs](#the-pairs-of-a-keyplan-and-a-backupplan) and nothing else;
   - a `BackupPlan` always wraps for a recovery key, names each pair once and keeps an archive at least as long as the interval; and a `Boundary` whose environment is `production` has a `BackupPlan` with an `interval`, a `retention`, a `restore` key and a `recovery` key, or the recovery key alone with [`one_recovery_key_until`](#one-recovery-key). There is no default for them, so a production installation that leaves one out does not load ([0010](/decisions/0010-backup-and-recovery/#what-the-archive-holds), [REQ-BACKUP-007](/requirements/backup/#REQ-BACKUP-007), [REQ-BACKUP-039](/requirements/backup/#REQ-BACKUP-039), [REQ-BACKUP-053](/requirements/backup/#REQ-BACKUP-053)). Another environment may have the empty mapping.
3. **An installation-wide document has the same content in every boundary's source,** and store@ reads its own boundary's only ([0008](/decisions/0008-boundaries-and-tenants/#installation-wide-settings)).

### One recovery key

A production installation may start with the backup recovery key as the only recipient of its archives, when its `BackupPlan` says so ([0103](/decisions/0103-a-production-installation-may-start-with-one-recovery-key/)). `one_recovery_key_until` is a date, `YYYY-MM-DD` in UTC. [What it means to lose that key](/operations/restore/#one-recovery-key) is on the operations page.

```json
{"default": {"interval": "86400s", "retention": "2592000s", "one_recovery_key_until": "2027-06-30",
  "recipients": [{"role": "recovery", "public_key": "BASE64-OF-THE-PUBLIC-KEY"}]}}
```

| Who | What it does with the field |
|---|---|
| The loader, in store@ and in `sluis config check` | refuses a text that is no calendar date, and the field in a plan with a second recipient, in every environment; in production, takes the recovery key alone only with the field |
| `sluis config check` | also refuses, as the line `one-recovery-key`, a date that has passed or is more than 366 days away ([REQ-BACKUP-100](/requirements/backup/#REQ-BACKUP-100)) |
| store@ at load | never refuses for the date ([REQ-BACKUP-101](/requirements/backup/#REQ-BACKUP-101)); it warns in its log when the date has passed |

store@ looks at the date when it loads the documents, at a start and at a reload, and not in between. No metric gives the date yet ([REQ-BACKUP-104](/requirements/backup/#REQ-BACKUP-104)).

### The pairs of a KeyPlan and a BackupPlan

A `KeyPlan` and a `BackupPlan` name their keys as pairs of an ML-KEM-1024 key and a P-384 key ([0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)):

| Field | What it holds |
|---|---|
| `KeyPlan.recipients` | labels of pairs, 52 characters |
| `KeyPlan.recovery_keys` | the joined public pair of each recovery key, 1,665 bytes |
| `KeyPlan.node_keys` | the joined public pair of each node, 1,665 bytes |
| `BackupPlan.recipients[].public_key` | a joined public pair, 1,665 bytes |

A joined public pair is the ML-KEM-1024 encapsulation key and then the uncompressed P-384 point; its label is the one of [the wrap for a pair](/reference/backup-archive/#the-wrap-for-a-pair).

**A P-384 key alone is refused by name,** in key@, the card driver, store@ and `sluis config check` alike ([REQ-KEYS-302](/requirements/keys/#REQ-KEYS-302), [REQ-BACKUP-107](/requirements/backup/#REQ-BACKUP-107)). A thumbprint of 43 characters in `recipients` is `the thumbprint of a P-384 key alone`, and a public key of 120 bytes is `a P-384 key alone`. The refusal says what to give in its place. A plan that mixes both is refused in the same way. An installation whose plans still name P-384 keys alone [moves first](/operations/pairs/#move-an-older-installation).

A `KeyPlan` with no `recipients`, no `recovery_keys` and no `node_keys` is allowed: it is the plan before the first pair is listed, and key@ makes no data key under it. The rules of a plan that names pairs are:

- the labels of `recovery_keys` and `node_keys` together are exactly `recipients`, none twice;
- no P-384 half appears twice;
- the P-384 half of a recovery key is no key of the slot map;
- each wrapping key of the slot map is the P-384 half of one entry of `node_keys`, and of one node only.

key@, the card driver and store@ hold a plan to the same rules. So a board that is taken out of the plan leaves `recipients`, `node_keys` and the slot map together. A `BackupPlan` names each pair and each P-384 half once.

key@ wraps each data key for every pair of the `KeyPlan`, and opens only wraps that a pair of `node_keys` made, and exporter@ wraps each archive for every pair of the `BackupPlan`. A recovery pair can be kept [in a locked file](/operations/restore/#a-recovery-pair-as-a-locked-file). [Pairs of keys](/operations/pairs/) has the steps, and says what has been rehearsed. The wraps count in the size of an archive: see [what fits](/reference/backup-archive/#the-backup-job).

<a id="wraps-for-recipients-that-are-not-listed"></a>

#### Wraps for or by pairs that are not listed

A wrap for or by a pair that leaves the list stays in the store. `KeyPlan.remove_unlisted_wraps` says what key@ does with them:

- **Absent or `false`:** nothing.
- **`true`:** the rewrap pass also deletes them. A plan that says so needs a `recipients` that is not empty.

**A deleted wrap comes back only from an archive.** key@ deletes one only when all of this holds:

- every listed recipient has a wrap of the data key by a listed board;
- this board is listed, and opened the wrap that it made for itself;
- the wrap to delete is of the one form that key@ makes, and is the one of its address;
- the write finds the board's own wrap and each wrap to delete unchanged.

Without the switch a board deletes only wraps for itself, those that other boards made, once it has its own, and wraps of its own making that are not as it made them, which it makes anew. Any other wrap stays, and so does a wrap [of an older form](/operations/pairs/#what-is-left-of-the-older-form), which an older release made: key@ never opens one, and replaces one only where it stands at the address of a wrap that this board makes. The opens count against the same limits as those that add wraps, and a data key is looked at once an hour at most. Each deleted wrap is an audit fact, `key.wrap.remove`. A data key whose own wrap does not open is `key.refuse` with `op: rewrap`, once for each start of key@.

`key check --wraps` prints `wraps for or by unlisted pairs`, the data keys that have one, those of them that this board cannot compare, and whether the plan removes them. It does not fail for them. [Pairs of keys](/operations/pairs/#delete-the-wraps-of-a-pair-that-left-the-plan) says when to set the switch.

#### The least generation of a key

After [`sluis key rotate`](/reference/cli/#sluis-key-rotate), new values must not go back to the older key. A process of key@ remembers the highest generation that it has opened. A board that starts knows nothing yet, so the plan can say it:

```yaml
default:
  least_generations:
    - { store: dev, generation: 2 }
```

An entry names one data key, each key once: a KV store (`store`), a key of a program (`program_key`, as `photos.root`), or a key by its `purpose` ([REQ-KEYS-380](/requirements/keys/#REQ-KEYS-380)):

| `purpose` | `tenant` |
|---|---|
| `grant`, `cookie` | none |
| `data` | the tenant whose key it is; left out, it is the boundary's own `data` key, which is another key |
| `chain`, `credential`, `evidence` | required |

```yaml
default:
  least_generations:
    - { purpose: cookie, generation: 2 }
    - { purpose: chain, tenant: acme, generation: 2 }
```

`mac` and `pseudonym` get no new generation and cannot be named, and a KV store and a key of a program are named with `store` and `program_key`, not with a purpose.

While the newest generation that opens is below the entry, or below what the process has opened, key@ refuses to seal for that key with `unavailable`, and writes `key.refuse` with `what: generation-gone`. Older values still open ([REQ-KEYS-339](/requirements/keys/#REQ-KEYS-339)). It makes no key for an entry that names a generation that never was.

**Name a purpose once its key has that generation, or rotate directly after.** An entry above the newest generation of a key stops every seal under it until [`sluis key rotate --purpose`](/reference/cli/#sluis-key-rotate) has made a generation that is not below the entry. For a key that has no generation yet, the entry is also what lets that command make one, above the entry. An entry for `grant` stops more: without a grant, no tenant's `data` or `evidence`, no KV store and no key of a program can be used.

**Update every node before the first entry with `purpose`.** An older release does not know `purpose` and `tenant` and refuses the whole `KeyPlan`, not the entry alone. A key@ that runs keeps the plan it holds, so it takes no later change of the document either, and one that starts does not start. store@ keeps its configuration set on a reload and refuses a cold start, and the card driver gives no PIN for such a plan.

That state says that a generation is gone from the store, as after a restore of an older time. When you know why, rotate the key again, on the board that refuses: the new generation is above each of these ([REQ-KEYS-340](/requirements/keys/#REQ-KEYS-340)).

##### A generation that is too far

The number of a generation only goes up and is never used twice, so there must always be room for the next rotations ([0112](/decisions/0112-a-stolen-board-is-withdrawn-by-one-declaration-and-only-the-keyplan-deletes-its-wraps/#how-far-a-generation-may-be-above-the-one-below-it)). So key@ takes a generation as the newest one only when it is **at most 1024 above the highest lower one that it takes** ([REQ-KEYS-354](/requirements/keys/#REQ-KEYS-354)). The first one is held to the greatest of 1, the entry in `least_generations`, and the highest generation within this rule that the process has opened.

- **What lies further is passed over,** by a seal and by a rotation, and key@ writes `key.refuse` with `what: generation-far` once. A value that was sealed under it still opens, and that changes nothing of what is taken. **Do not put its number into `least_generations`** unless a board that the `KeyPlan` lists, and that was not stolen, made it: rotations then go on from there, and an entry is never lowered. There are two exceptions, and after both you rotate directly: a number that `sluis key rotate` names as not finished, and, after a stolen board, [the highest number that a board which is left ever sealed under](/security/incident-response/#a-board).
- **An entry is at most 4294901759.** key@ and store@ refuse a `KeyPlan` with a higher one ([REQ-KEYS-362](/requirements/keys/#REQ-KEYS-362)), so that 65,536 numbers are left for rotations.
- **Raising an entry by more than 1024 is allowed.** Then rotate at once, on a board that has the new plan: until then the boards with the new plan refuse to seal for this key. A board that still has the old plan passes the new generation over, seals under the older one and reports it, until it reads the new plan. Then it takes the new generation, and says nothing more of it.
- **Keep an entry that is above 1024.** Without it, a board that starts takes no generation that is more than 1024 above the ones below it, and reports a good one.
- **Boards may disagree** for a while, when one has opened a generation that the other passes over. Each one goes on, and every value opens on both. When their two generations are at most 1025 apart, one more rotation on the board that is behind brings them together. It mostly says that it is not finished (exit 6), also when no board was stolen: rotate again as it says. When the two are further apart, a restart of the board that is ahead brings it back to the lower one, and an entry in `least_generations` brings the other one up.
- **When every generation of a key is too far,** key@ starts no second key beside them ([REQ-KEYS-358](/requirements/keys/#REQ-KEYS-358)). Without an entry in `least_generations`, a board that starts goes on with them, from the lowest one that it can open, and reports `generation-far`. A board without a wrap for any of them waits for one. With an entry, or on a board that has used a generation which is gone, key@ refuses to seal: what is left may be the key of a stolen board. When you know that it is yours, put its number into `least_generations`. Else rotate on that board.
- **A rotation says when it is not finished.** When a generation that the rotation did not go above stands above the new one, by 1024 at most, [`sluis key rotate`](/reference/cli/#sluis-key-rotate) names its number and exits 6. Put that number into `least_generations` on every board, and rotate again directly after ([REQ-KEYS-361](/requirements/keys/#REQ-KEYS-361)). The number of the generation that was made is not enough: another board can still bring back the one above it. A generation that stands further above is named too, on a line of its own, and its number stays out of the `KeyPlan` ([REQ-KEYS-363](/requirements/keys/#REQ-KEYS-363)).
- **After a stolen board, name a good generation.** Rotate until the command exits 0, put the new number into `least_generations`, and ask every other board for it with `--generation`. Give it the number that your rotation printed, never one that exit 6 named: a board says `was there already` of any generation that it uses. Exit 0 speaks of the store as it is now: first end the access of everybody else to the store. When a board ever sealed under a higher number than the store shows, name the highest one before you rotate ([step 5](/security/incident-response/#a-board)). A board that starts knows only what the store and the plan say, so the entry is what holds it to your generation.

**Updating boards that do not have this rule yet.** Every value opens on every board, whichever of them sealed it. While no generation is too far, old and new boards take the same one. Else they can seal under different ones until the last board is updated. So go in this order:

1. **Update all boards,** one at a time, best before you need it. If a board is already stolen, do not wait: run [the command](/reference/cli/#a-stolen-board) on an updated board, then update the others. Until the last one is updated, put no declaration that names a board into the config source, rotate nothing, run no `sluis kv rewrap`, and raise no entry by more than 1024.
2. **Rotate once,** on any board, when one of them reported `generation-far`. All of them take the new generation.
3. **Write each value again** that an old board sealed under a generation that was passed over, when a stolen board made that one.

**Nothing deletes a generation that was passed over.** Its item and its wraps stay in the store, and neither key@ nor a command removes them today. They cost nothing but their place and the report. Only a restore can leave it out, with [`--without-key`](/reference/cli/#store-restore-prepare), which the operator who restores gives. First write each value again that was sealed under it, because it would stay closed for ever: `sluis kv rewrap` does not do that, because it moves only values of generations below the newest one that is taken.

#### The slot map says which keys sign tokens

The signing ring, with the public keys of all boards, lies in the store. signer, entry, exporter@ and kv take from it only the keys that the slot map lists with the purpose for signing tokens, for the node and the algorithm of the entry ([REQ-KEYS-335](/requirements/keys/#REQ-KEYS-335)). A key that is only in the ring is in no key set, and kv refuses its tokens.

- **List the token keys of every board** in a `Boundary` whose environment is not `development`. Without a listed key for an algorithm, no key of that algorithm is taken there ([REQ-KEYS-336](/requirements/keys/#REQ-KEYS-336)). A development boundary takes the keys of an algorithm unchecked until the first key of that algorithm is listed.
- **A new board, or a new token key,** goes into the slot map before it signs. Every program sees the change within a minute.
- **A certificate chain** is served with a key only when its first certificate is for that key.

#### The pair of a board

The P-384 half of a board's pair is its wrapping key. It stays in the key store. The ML-KEM-1024 half is a software key that key@ makes itself. It is a file in key@'s state directory, `pair-<label of the wrapping key>.key`: a version line, the thumbprint of the wrapping key, the seed and the label of the pair. It is a regular file of key@'s user with mode 0600.

- **The serving process makes it** when there is none, before its first call to store@. `key check` never makes it, and says `pair: none yet`.
- **A file that is not as key@ wrote it stops key@:** damaged, of another owner, mode or type, or of another wrapping key. key@ makes no new pair in its place. The error names the file and says what to do.
- **A lost file is a new pair.** When the plan lists this board's P-384 key with the lost pair, key@ starts with a new one and warns with both labels. It opens no wrap and makes no data key until the plan lists the new pair and another board has wrapped the data keys for it.
- **`key check` prints** the joined public pair (`pair public key:`, for `node_keys`), its label (`pair label:`) and whether the plan lists it (`pair listed:`). With `--wraps` it also prints `wraps of a form that this release does not open`: the wraps that an older release left. It does not fail for them, but it fails for a data key that has no others.
- **Keep the file with the state directory.** Without it, a board opens no wrap. No archive holds it.

#### The pair that made the wraps of a restore

A new node gets its data keys from [`store restore prepare`](/reference/cli/#store-restore-prepare), as wraps that a recovery pair made. key@ opens none of them by itself: a running installation uses only what its own nodes made. So the operator names that one pair on the node, in the file `restore-maker` of key@'s state directory, before key@ starts. It holds the label of the pair and a newline.

- **key@ reads it at its start,** and refuses to start when the file is a link, is not of key@'s user or root, can be written by its group or by everybody, or holds anything else. The label must be one of `recovery_keys`; another one opens nothing, and `key check` fails for it.
- **While it is there,** key@ also opens the wraps that this pair made for this node. It makes its own wrap of each data key and deletes the other one. Its log and `key check` (`restore not finished`) say so, and `key.start` has the label.
- **key@ removes the file** when it has looked at every tenant and finds no wrap by that pair for this node. That takes a few minutes, and more with many tenants. From then on nothing by the recovery pair is opened.
- **In memory it stays on the board.** The unit of key@ gives it `--lock-memory`: the process writes no core file, no process of its own user can read its memory, and its memory never goes to swap. key@ does not start when the host does not allow this. The unit has `LimitMEMLOCK=infinity` for it. Without the flag, as in the local installation, nothing of this is done.

### Keys for programs

sluis keeps keys for other programs ([0093](/decisions/0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them/), [0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/)). Two kinds say which. The actor `programs` serves the keys ([Keys for a program](/integrations/program-keys/)); store@ and `sluis config check` check both kinds, and `policy` decides with `ProgramKeys`.

`ProgramTrust` has one item, `default`: the clusters whose ServiceAccounts may be programs.

| Field | What it holds |
|---|---|
| `audience` | the one audience of every token of a program, 1 to 512 characters of printable ASCII, such as `https://keys.example.com` |
| `issuers[].issuer` | the issuer URL of the cluster's tokens |
| `issuers[].cluster` | the name of the cluster, which `ProgramKeys` uses and which is a part of the name of each workload |
| `issuers[].keys` | 1 to 32 public keys of the issuer, as in `ExchangeTrust` |

```json
{"default": {"audience": "https://keys.example.com",
  "issuers": [{"issuer": "https://kubernetes.example.com", "cluster": "home",
    "keys": [{"kid": "example-1", "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "x": "BASE64URL", "y": "BASE64URL"}]}]}}
```

There is no field for the address of a key set, because sluis never fetches these keys ([REQ-KEYS-312](/requirements/keys/#REQ-KEYS-312)). When a cluster changes its key, list the new one beside the old one first.

`ProgramKeys` has one item for each program, and the id of the item is the program's name.

| Field | What it holds |
|---|---|
| `keys` | the names of 1 to 64 keys |
| `identities[].cluster`, `namespace`, `service_account` | one ServiceAccount, at most 64 for a program |
| `identities[].open` | the keys it may open values with |
| `identities[].seal` | the keys it may seal values with |

```json
{"photos": {"keys": ["root", "index"], "identities": [
  {"cluster": "home", "namespace": "photos", "service_account": "photos", "open": ["root", "index"]},
  {"cluster": "home", "namespace": "photos", "service_account": "photos-keeper", "open": ["index"], "seal": ["root", "index"]}]}}
```

- **The name of a program and of a key** is 1 to 32 characters of `a-z`, `0-9`, `_` and `-`, and not `-` alone. The key `root` of `photos` is `photos.root` in a rule and in a record.
- **The list is the most that anybody has.** A rule of the `Policy` can only take away ([Keys of programs](/reference/policy/#keys-of-programs), [REQ-KEYS-320](/requirements/keys/#REQ-KEYS-320)).
- **A key that leaves the list can no longer be opened,** and nothing is erased. It opens again when it is back in the list.
- **The names are those of Kubernetes:** a namespace is a DNS label, and a ServiceAccount a DNS subdomain name.

What the loader refuses is [above](#the-snapshot).

### The facts about a load, and the check before it

Each start and each reload is an audit fact, `store.start` and `store.reload`, that names, for each document of the set in force, its kind and the SHA-384 of its payload ([audit](https://github.com/truvity/audit/blob/master/docs/decisions/0005-the-security-class.md)). A monitor compares them with the head of the reviewed branch. A refused reload is `store.reload.refused`, with the document and the rule, and a reload that stays refused for the same reason is reported once, until a set loads.

`sluis config check` runs the same validation offline, as CI does before a document is published, and refuses what store@ refuses; `sluis config explain` shows the effective value of a setting with its provenance ([Commands](/reference/cli/#sluis-config-check-and-explain)). An error names the document and the place, never the value.

## The config sources sluis selects

The `file` driver (a directory, a mounted ConfigMap or a Lambda layer) is built; `appconfig` (an AWS AppConfig profile) is planned. Both are atoom's source drivers; the facts of each, such as how a newer version is signalled, are on atoom's [source port](https://github.com/opwerm/atoom/blob/master/source/docs/source-port.md) page. A Lambda layer cannot change under a running function, so a new layer is a new function version, and a config that must change without a deploy comes from AppConfig ([Serverless](/runtimes/serverless/)).

## Declarations

A declaration is a plain document that is not config: a person's act that one actor takes, and not a state that store@ loads. There is one kind, `KeyRevocationDeclaration`, with which a person revokes keys ([0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-declaration)).

- **A revocation has two parts.** The decision, which keys are compromised, and the key material that replaces them are the work of the key ceremony, an offline procedure that is not infrastructure code. Publishing the revocation is a normal configuration update through the same loop: the ceremony's declaration is the document `key-revocation-declaration.jws` of the config source, which key@ reads itself. A declaration also reaches key@ on its root-only admin socket (`sluis key revoke --declaration FILE`), as the same plain document ([0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/)).
- **key@ checks no signature on a declaration.** A signed document is refused as not plain. What admits a declaration is the path: the source's write path, or root on the node. A declaration can only tighten, which is why the path alone can carry it.
- **A revocation is sticky.** key@ keeps every key it has seen revoked in `revocations.sticky` in its state directory, restores it at every start and consults it at every Sign, so a revoked key stays revoked when its entry disappears from the source, whether by an edit, a revert or a rollback of the source. A key revoked on the admin socket is sticky too.
- **The audit fact of a declaration is kept until the audit log has it** ([REQ-KEYS-360](/requirements/keys/#REQ-KEYS-360)). key@ writes it into `revocations.unsent` in its state directory before it takes the declaration, and sends what is there at its start and at every reload. A repeat has the same message id, so the log stores it once; a fact that is too old for that is made again ([below](#a-kept-audit-fact-that-grew-too-old)). The file holds up to 16 facts. A document that is taken again while its fact waits, as one that the store stopped half way, is one fact, and it says in the end what was written in all. A file that is damaged is logged, renamed to `revocations.unsent.damaged-…` and ignored, and never stops the start. A document of the source is taken again at each start, which is a fact of its own with `retry: true`.
- <span id="a-kept-audit-fact-that-grew-too-old"></span>**A kept audit fact that grew too old is made again.** The audit library does not send a message that is more than 13 days old, because the writer of the log takes none that is older than 14 days. key@ then makes the fact again as a **repair**, while the kernel holds the clock of the node to be synchronised: a new message id and the time of now, the same action, outcome and members, and `original_id` with the id of the first message. That id is a UUIDv7, so it is where the time of the declaration stands; the record of `key.revoke` has no other member for it. `original_id` holds what the node's clock said then, also when that clock was wrong. A kept fact or repair that is dated more than an hour ahead of a synchronised clock is made again in the same way; an id that is not earlier than the new one cannot be named, so such a fact has no `original_id` of it. While the clock is not synchronised, the fact stays as it is. A line of the file whose record does not have the line's `id` and key ids is not sent. key@ writes the repair into the file before it sends it, so a stop between the two leaves one fact, and a repair that grows old itself keeps the same `original_id`. The answer to the declaration says `audited` only when the transport took the message. The fact is sent at the start of key@ and at every reload, which runs every 15 seconds, so a node that runs sends it soon after the transport takes again.

  | Alert | Meaning | What to do |
  |---|---|---|
  | `audit-fact-repaired` | A fact waited too long, or was dated ahead of the clock, and goes out as a repair, with the new `id` and the `original_id` | Find out why the audit transport took nothing for so long, and whether the node's clock was right. |
  | `audit-fact-unsent` | A fact cannot be sent or made again: the clock is not synchronised, its record cannot be decoded or is not the one of its line, or the file of the facts is damaged. The audit log does not have it | Read the error in the line. Where it is the clock, synchronise it: key@ then sends the fact. Otherwise read the file that the line names and record what it says by hand. Such a fact holds no other fact up. |
- **A document that does not parse, or that names a key id that key@ does not know and has no `allow_unknown: true`, is refused whole:** nothing of it is taken. Only when its `recipients` alone are refused are its signing keys revoked all the same ([REQ-KEYS-357](/requirements/keys/#REQ-KEYS-357)).
- **A removed entry is reported.** When a key that the source once named is no longer there, key@ writes the audit fact `key.revocation.removed` once per removal and counts it in `sluis_key_revocation_removed_total` on the admin socket, for an alert rule outside key@ to page on. The same removal is not reported again until the key came back and went again.
- **The payload is YAML under the strict profile,** read into `sluis.key.v2alpha1.KeyRevocationDeclaration`: `boundary`, `kids` (1 to 64 RFC 7638 thumbprints, each once; the list of the document of the source may be emptied, and key@ answers with the fact above), when a board is withdrawn `recipients` (the labels of the pairs of up to 64 nodes; `kids` may then be empty, and stands there as `kids: []`), `reason` (`compromise`, `suspicion`, `lost-board` or `drill`) and, when needed, `allow_unknown: true`, which revokes keys that key@ does not know. `sluis key revoke` writes it:

  ```yaml
  boundary: dev
  kids:
    - NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs
  reason: compromise
  ```

- **key@ refuses** a document that is signed or is not the strict profile (the path is named), another boundary (`other-boundary`), a wrapping key (`wrapping-key`, with the path), and, without `allow_unknown`, a key it does not know (`unknown-kid`). It knows a signing key it holds, a token key that `SigningRing` lists for any node, and a key that a `KeyCertificate` of a signing purpose certifies. A refused document of the source is audited once and changes nothing, so a bad edit never loosens a revocation. A declaration that a store@ failure stopped half way is refused as `partial` (unavailable), with the keys in the detail, and the same declaration again completes it.
- **`recipients` withdraws nodes** that were stolen or lost, while the KeyPlan still lists them: no wrap is made for such a node, none that it made for another one is opened, and it gets no PIN and gives none. [`sluis key revoke --node`](/reference/cli/#a-stolen-board) writes the document. A withdrawal is sticky like a revoked key. The label of a recovery key is refused (`recovery-recipient`), and so is a withdrawal that leaves no listed node (`last-board`) and, without `allow_unknown`, a pair that the KeyPlan does not list (`unknown-recipient`).
- **Only a declaration is remembered.** An item of `KeyRevocation` that a board sees in the store, and took no declaration for, has its effect while it is there, and no longer, because an item does not say who wrote it. It deletes no wrap, and no data is lost by it ([REQ-KEYS-351](/requirements/keys/#REQ-KEYS-351)). key@ writes the audit fact `key.refuse` for it once, with `node-withdrawn`. An item counts by its address, also when its value does not parse.
- **Update every board first.** key@ and the card driver of a release that does not know `recipients` refuse the document as a whole. The card driver then gives no PIN to any board. So put `recipients` into the config source when each board runs a release that knows it, and before that use the admin socket.

## Vectors

[`keyplan-payloads.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/tests/testdata/signed-config/keyplan-payloads.json) and [`boundary-payloads.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/tests/testdata/signed-config/boundary-payloads.json) hold the readers of key@ and of the card driver to the payloads of a `KeyPlan` and a `Boundary`, in the Protobuf JSON mapping; they keep the directory name `signed-config` that they had when the documents were signed. `kits/go/configpayload` has the vectors of the strict YAML profile, typed as the Rust reader of store@ types them (`yaml_vectors_test.go`), and the refusal of a signed document. `vectors.json` in the same directory holds the vectors of the signed form; the store@ change that stops reading that form retires it.
