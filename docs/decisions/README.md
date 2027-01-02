# Architecture decisions

One record per decision that shapes sluis from the outside: what a user must do, what an installation must accept, what a release removes.
A record says why the thing is shaped the way it is, what else was weighed, and what follows.
Explanation pages describe the target state and carry a status badge; a page marked `shipped` describes what shipped. When a page and a record disagree, the record is the reasoning and the page is fixed.

How a decision is made is in [GOVERNANCE.md](../../GOVERNANCE.md).

sluis shares its design with three neighbours, each with its own records: [atoom](https://github.com/truvity/atoom/tree/master/docs/decisions) (ports, drivers and blocks), [audit](https://github.com/truvity/audit/tree/master/docs/decisions) and [session](https://github.com/truvity/session/tree/master/docs/decisions). A decision lives in one repository; the others link to it. A record here whose subject moved keeps its number and says where it went.

## Numbering

v2 numbering starts again at `0001`. `0000` is the [template](0000-template.md).
v1 had its own records on the `master` branch. Refer to them as "v1 ADR NNNN" and link to `master`, for example "v1 ADR 0007". Do not renumber them and do not copy them here.
A v2 record that replaces a v1 decision says so in its context.

## Files

A record is `NNNN-short-title-in-kebab-case.md`. A new record takes the number after the highest one in use, archived records included. A decision that is planned but not written has an issue and no number: prose names the issue, never a future number.

A superseded record is moved to [archive/](archive/) under its own number and name and is never edited again. It is not an index row; the [archive table](#archive) lists it. A record that is superseded only in part stays where it is, and its status says which record supersedes it (`Accepted; partly superseded by NNNN`, or `Proposed; partly superseded by NNNN` for a proposal); the new record names the superseded parts exactly. A status names one record, so a record that a second record supersedes in another part keeps its status, and a note under its Proposal line names the second record and the parts it replaces.

## Format

Every record has these parts, in this order:

- **Status.** One of `Proposed`, `Accepted`, `Rejected`, `Superseded by NNNN`, `Accepted; amended by NNNN`, `Accepted; partly superseded by NNNN` or `Proposed; partly superseded by NNNN`.
- **Layer.** Optional. One of `core` or `add-on`: the layer of the product the decision belongs to ([0044](0044-sluis-is-a-core-and-add-ons.md)). A record with no Layer line is core, and so is a record that spans the layers, such as the runtimes or the release train. The layer `customer identity` was withdrawn by [0048](0048-product-apis-take-the-identity-providers-tokens.md); a record that carries it keeps it as decided (`customer identity`), and no new record takes it.
- **Date.** The day of the latest decision the record states.
- **Context.** The forces at play. What problem, what constraints, what the reader needs to know.
- **Decision.** What we do, in the active voice.
- **Consequences.** What gets easier, what gets harder, what must follow. Include costs.
- **Roads not taken.** Each other option that was weighed, one bullet each: the option in bold, then why it lost. This part is required.
- **Follow-ups.** The named tasks and planned records that follow, each with its issue, or "None.". A part that is still open is a line that starts `Open:`.

Under the status and the date, one line links the proposal issue: `Proposal: [issue #N](...)`.

## Rules

- **Records are append-only.** The records were rewritten once, cleanly, so that each one states the current design and stands alone; from that rewrite on, a record is not edited to change a decision. A changed mind gets a new record that supersedes the old one. The old record's status line changes to point at the new one and the record moves to the archive. Its body stays. When only a part is superseded, the record stays in place with the status line that says so, and the new record lists the parts.
- **Typos, links and built-or-planned marks** may be fixed in place. A record says what is built and what is planned; when something is built, the mark changes and nothing else.
- **One decision per record.** Keep it short. A page of reasoning is better than ten. A rule is stated in one record; the others link to it.
- **Accepted means decided.** An `Accepted` record has no open part: it does not say "not decided" or that another record will decide it. What it leaves out is under Follow-ups, with its issue, or as an `Open:` line. A record with an open decision at its centre is `Proposed`.
- **Public means generic.** A record names no private deployment, account, hostname, ticket or person other than the maintainer. Use neutral examples.
- **Draft ADRs are internal.** Reasoning starts in internal discussion. Only the final record is written here, once the maintainer has decided.
- **Standards.** A deliberate deviation from a standard in the register needs a record.
- **Scope.** New product scope, and changes to the design model, need a record.
- **Links.** A link to a record uses the site path, `/decisions/NNNN-slug/` or `/decisions/NNNN-slug/#heading`. CI checks that every "ADR NNNN" and every such link names a record that exists, and that every anchor is a heading in it.

## Index

The records, grouped in reading order. The Layer column is the record's own `Layer` line.

### The product, its lines and its actors

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0001](0001-v1-and-v2-lines.md) | v1 and v2 are two lines, releases of one major version work with the one before, and v2 replaces v1 by a parallel switch | core | Accepted; partly superseded by 0078 |
| [0078](0078-each-installation-declares-the-v1-parity-rows-it-needs-before-its-relying-parties-move.md) | Each installation declares the v1 parity rows it needs before its relying parties move | core | Accepted |
| [0044](0044-sluis-is-a-core-and-add-ons.md) | sluis is a core and add-ons, and no core actor calls an add-on | core | Accepted; partly superseded by 0048 |
| [0002](0002-families-of-actors.md) | Actors form three families: work actors hold no credential at rest, and only the data and keys families hold credentials | core | Accepted |
| [0003](0003-units-transports-and-fusion.md) | One model, many transports: a unit per actor, the same calls over sockets, invokes and pods, and fusion only by explicit choice | core | Accepted; partly superseded by 0073 |
| [0073](0073-each-node-presents-its-own-certificate-on-the-raft-port-and-its-peers-accept-only-the-declared-ones.md) | Each node presents its own certificate on the Raft port, and its peers accept only the certificates of the declared peers | core | Accepted |

### Data, keys, policy and boundaries

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0004](0004-the-data-model.md) | Data is kinds that sluis declares in the state registry, each with an address, one storage class, a treatment, a profile and one writer | core | Accepted; partly superseded by 0071 |
| [0005](0005-the-store.md) | store@ is the thin host of atoom's state block: it holds every storage credential, selects the stores of each class, enforces sluis's rules and supplies signed configuration | core | Accepted; partly superseded by 0063 |
| [0006](0006-keys-and-sealing.md) | key@ hosts atoom's seal block: it holds a boundary's keys, seals, opens and signs in place, with five data keys per tenant and one key per purpose and algorithm | core | Accepted; partly superseded by 0064 |
| [0101](0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key.md) | Every key that sluis stores is closed to a pair of a post-quantum key and a P-384 key | core | Accepted |
| [0064](0064-on-aws-a-data-key-is-wrapped-by-ecdh-to-a-kms-key-agreement-key.md) | On AWS a data key is wrapped by ECDH to a KMS key-agreement key, as on a card, and a boundary has no symmetric KMS key | core | Accepted; partly superseded by 0074 |
| [0074](0074-on-aws-a-data-key-is-a-blob-under-one-symmetric-kms-key-and-is-also-wrapped-for-the-backup-recovery-key.md) | On AWS a data key is a blob under one symmetric KMS key per installation, and is also wrapped for the backup recovery key | core | Accepted |
| [0007](0007-policy-and-sealed-grants.md) | Policy is Cedar in a Rust actor over four layers, and every tenant-scoped write carries a grant that policy sealed | core | Accepted; partly superseded by 0071 |
| [0008](0008-boundaries-and-tenants.md) | A boundary is the unit of keys and policy on a cumulative ladder from L0 to L4, and a tenant is a scope with data keys of its own | core | Accepted; partly superseded by 0063 |
| [0058](0058-the-operators-tenant-is-its-own.md) | The operator's tenant is the boundary's default tenant and is never a customer's tenant | core | Accepted |
| [0063](0063-on-dynamodb-each-boundary-from-l2-has-a-table-of-its-own.md) | On DynamoDB each boundary from L2 has a table of its own, and its store@ role reaches only that table | core | Accepted |
| [0066](0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves.md) | store@ moves onto atoom's state block: it links the block in process, serves its contract, declares sluis's kinds as data and keeps its rules in the hooks, and no stored item moves | core | Accepted; amended by 0067 |
| [0068](0068-a-periodic-pass-decides-from-non-secret-versions-and-opens-a-secret-only-to-act.md) | A periodic pass decides from non-secret versions and opens a secret only to act | core | Proposed |

### Identity, tokens and sessions

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0017](0017-identity-and-sign-in.md) | Each boundary has its own issuer, a token has one audience, staff sign in with passkeys and step-up, and break-glass recovery uses passkeys held in config | core | Accepted |
| [0019](0019-person-and-upstream-link.md) | A person is tied to an upstream account by issuer and subject claim | core | Accepted; amended by 0099 |
| [0020](0020-grant-vocabulary-and-token-claims.md) | Grant names come from a declared vocabulary, and a token carries fixed claims for one audience | core | Accepted; partly superseded by 0055 |
| [0055](0055-a-grant-name-is-three-segments-or-five.md) | A grant name is three segments or five, and its thing is one word or three | core | Accepted |
| [0018](0018-sign-in-sessions.md) | Sign-in sessions have two classes with limits per class, and session chains are temp kinds | core | Accepted; partly superseded by 0051 |
| [0059](0059-a-browser-sign-in-is-a-stored-browser-session-named-in-one-sealed-cookie.md) | A browser sign-in is a stored `BrowserSession` that sluis can end, and one sealed cookie names one per tenant | core | Accepted |
| [0060](0060-back-channel-logout-is-sent-from-an-outbox-that-signin-keeps.md) | Back-channel logout is sent from an outbox of temp items that `signin` keeps, with backoff and a dead-letter alarm | core | Accepted |
| [0098](0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows.md) | An operator ends a person's sign-ins as a signed-in person whom policy allows, and never as root on a node | core | Accepted |
| [0099](0099-an-operator-holds-and-releases-a-person-with-the-command-line.md) | An operator holds and releases a person with the command line, and only a release waits for its audit record | core | Accepted |
| [0105](0105-root-on-a-node-can-hold-a-person-without-a-sign-in.md) | Root on a node can hold a person without a sign-in | core | Accepted |
| [0106](0106-an-operator-takes-one-passkey-of-a-person-away.md) | An operator takes one passkey of a person away, and a restore does not bring it back | core | Accepted |
| [0107](0107-storage-keys-for-r2-are-signed-by-sluis-from-one-key-per-service.md) | Temporary keys for R2 are signed by sluis from one key per service | add-on | Accepted |
| [0108](0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended.md) | An operator sees which programs were told that a sign-in ended | core | Accepted |
| [0109](0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once.md) | A Kubernetes token proves a workload before the Kubernetes installation is built, and may be shown more than once | core | Accepted |
| [0110](0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor.md) | The actor `programs` serves the keys of other programs, on the one TCP port that an actor has on a board | core | Accepted |
| [0021](0021-clients.md) | Clients: installation clients are config, tenant clients are durable, and a self-described client is admitted only from allow-listed hosts | core | Accepted; partly superseded by 0051 |
| [0097](0097-a-token-names-the-agent-beside-the-person.md) | A token names the agent beside the person, and a server behind another gets a token of its own | core | Accepted |
| [0100](0100-a-person-allows-an-agent-on-a-page-of-its-own-and-a-hold-ends-it.md) | A person allows an agent on a page of its own, once for each session, and an operator's hold ends it when the person leaves | core | Accepted |
| [0104](0104-an-app-on-the-persons-computer-may-use-the-name-localhost.md) | An app on the person's own computer may use the name `localhost` in its redirect | core | Accepted |
| [0038](0038-fapi-2-profile.md) | FAPI 2.0 is a profile a client declares, with PAR, DPoP, private-key client authentication and its own signing algorithm, and sender constraint is declared per audience | core | Accepted |
| [0036](0036-volumetric-abuse.md) | Volumetric abuse is stopped at the edge first, and sluis bounds what one client or source can cost with a token bucket kept as a temp kind | core | Accepted; amended by 0061 |
| [0061](0061-the-boundary-declares-its-edge-and-entry-takes-the-client-address-from-it.md) | The boundary declares its edge, and `entry` takes the client address from the header of that edge | core | Accepted |
| [0022](0022-workload-identity-and-host-enrolment.md) | Workload identity follows SPIFFE, and hosts enrol the same way | core | Accepted; amended by 0070 |
| [0069](0069-the-k8s-sa-token-verifier-is-in-the-core-and-is-built-with-the-kubernetes-installation.md) | The `k8s-sa-token` verifier is in the core and is built with the Kubernetes installation, not with KV | core | Accepted; partly superseded by 0109 |
| [0070](0070-a-workloads-name-is-its-spiffe-id-with-azure-and-aws-role-forms-and-one-kit-to-make-and-read-them.md) | A workload's name is its SPIFFE ID, with an Azure managed-identity form and an AWS-role form, and one kit makes and reads them | core | Accepted |
| [0041](0041-a-compromised-key-is-revoked-then-replaced.md) | A compromised key is revoked, then replaced: it leaves at once, its replacement signs at once, and only a person declares | core | Accepted; partly superseded by 0062 |
| [0062](0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it.md) | A revocation declaration reaches `key@` through one admin path per runtime, and no `signer` relays it | core | Accepted; partly superseded by 0071 |
| [0071](0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back.md) | No configuration is signed: each reader trusts the source it reads, and a revocation, once seen, is never taken back | core | Accepted |
| [0112](0112-a-stolen-board-is-withdrawn-by-one-declaration-and-only-the-keyplan-deletes-its-wraps.md) | A stolen board is withdrawn by one declaration, and only the KeyPlan deletes its wraps | core | Accepted |
| [0115](0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones.md) | Every data key that seals gets new generations, and an operator retires the old ones | core | Accepted |
| [0113](0113-rights-of-a-cloudflare-token-come-from-the-configuration.md) | The rights of a Cloudflare API token come from the configuration, and one issuing token per account makes it | add-on | Accepted |
| [0116](0116-a-passkey-is-added-only-in-a-window-that-root-on-a-node-opens.md) | A passkey is added only in a short window that root on a node opens, and works after root confirms it | core | Accepted |
| [0117](0117-programs-on-the-own-network-reach-the-token-endpoint-through-a-forwarder-on-each-board.md) | Programs on the installation's own network reach the token endpoint through a forwarder on each board, on a third socket | core | Accepted |
| [0118](0118-a-boundary-has-its-name-in-the-data-and-the-local-name-dev-on-a-board.md) | A boundary has its name in the data and the local name `dev` on a board | core | Accepted |

### Customers and the group's identity provider

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0048](0048-product-apis-take-the-identity-providers-tokens.md) | Customers sign in at the group's identity provider, product APIs take its tokens, and sluis exchanges one only for calls down to infrastructure | core | Accepted; partly superseded by 0051 |
| [0050](0050-the-exchanged-token-carries-the-context-realms-pairwise-subject.md) | The token of an infrastructure exchange carries the context realm's pairwise subject, and any subject of sluis's own is derived per boundary | core | Accepted |
| [0051](0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what.md) | Exchange targets resource clients only, for every subject alike, and policy decides who gets what; only staff and operators sign in to sluis; the KV core is built now | core | Accepted; partly superseded by 0069 |
| [0083](0083-a-client-that-can-sign-a-person-in-is-a-sign-in-client.md) | A client that can sign a person in is a sign-in client, and every other client is a resource client | core | Accepted |
| [0053](0053-the-limit-counter-is-keyed-by-customer-and-product-and-sluis-never-uses-the-organisation.md) | The limit counter is keyed by the customer and the product, or by the tenant and the client, and sluis never uses the organisation | core | Accepted; partly superseded by 0067 |
| [0032](0032-customer-identity-installations.md) | Customers sign in through the upstream identity provider, realms follow boundaries, and a customer-identity installation serves one boundary whose tenants each have their own data keys | customer identity | Accepted; partly superseded by 0064 |

### Integrations and the console

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0025](0025-integrations.md) | Integrations are adapters, work actors that return facts or carry out authorised effects, hold nothing at rest, and mint only for declared targets | core | Accepted |
| [0026](0026-reconcilers.md) | A reconciler manages membership only, one per target under a lease | core | Accepted |
| [0079](0079-the-github-reconciler-also-manages-a-closed-list-of-organisation-settings.md) | The GitHub reconciler also manages a closed list of organisation settings | core | Proposed |
| [0027](0027-the-console.md) | The console checks delegation and routes writes, and its pages follow the storage class and profile of what they show | core | Accepted; amended by 0111 |
| [0111](0111-a-small-console-shows-the-people-and-ends-access.md) | A small console shows the people and ends access, and acts at the owner with the operator's own token | core | Accepted |
| [0054](0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md) | mimic is a test identity provider of fixed identities, on development only, that people and CI jobs reach through the stable sluis | core | Accepted; partly superseded by 0056 |
| [0056](0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named.md) | mimic shows a chooser of the tenant's fixed identities when a person names none | core | Accepted |
| [0057](0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md) | mimic holds virtual passkey keychains and mailboxes for its test identities, and serves only the test installations | core | Accepted |
| [0065](0065-the-issuer-hands-the-cli-the-bundle-of-private-roots.md) | The issuer hands a signed-in CLI the bundle of private roots, and the CLI trusts it by default for OpenBao and database servers | core | Accepted |

### Export, backup, KV and limits

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0009](0009-export.md) | exporter@ publishes the kinds marked exportable to destinations outside sluis, never to a secret source | core | Accepted |
| [0010](0010-backup-and-recovery.md) | A backup is a logical archive of the authoritative kinds through the store; a regional outage is accepted and a drill measures recovery | core | Accepted; partly superseded by 0082 |
| [0076](0076-the-backup-archive-is-written-once-through-the-blob-port-and-a-node-signs-in-with-roles-anywhere-until-it-has-its-own-identity.md) | The backup archive is written once through the blob port, and a node signs in with IAM Roles Anywhere until it has its own identity | core | Accepted; partly superseded by 0090 |
| [0082](0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter.md) | A board copies its audit log to a locked bucket, through the exporter | core | Accepted; partly superseded by 0090 |
| [0094](0094-the-audit-logs-key-stays-in-key-and-the-other-boards-must-cosign-the-log.md) | The audit log's key stays in `key@`, and the other boards must cosign the log | core | Proposed |
| [0088](0088-the-backup-job-writes-through-a-blob-driver-of-its-own-and-only-exporter-may-list-tenants.md) | The backup job writes through a blob driver of its own, and only exporter@ may list the tenants of a backed-up kind | core | Accepted; partly superseded by 0096 |
| [0096](0096-key-lists-the-tenants-that-hold-data-key-wraps-so-that-a-new-recipient-reaches-every-one.md) | key@ lists the tenants that hold data key wraps, so that a new recipient reaches every one | core | Accepted |
| [0089](0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target.md) | A restore is a one-shot command of the store binary, run with store@ stopped, into an empty target | core | Accepted; partly superseded by 0091 |
| [0090](0090-a-node-adds-its-backups-to-two-locked-buckets-through-a-driver-that-alone-holds-the-cloud-identity.md) | A node adds its backups to two locked buckets through a driver that alone holds the cloud identity | core | Accepted |
| [0091](0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key.md) | A restore applies later withdrawals and may lose the node's key | core | Accepted |
| [0102](0102-the-restore-command-opens-ritueels-recovery-file.md) | The restore command opens the recovery file that ritueel makes, as a named exception | core | Accepted |
| [0103](0103-a-production-installation-may-start-with-one-recovery-key.md) | A production installation may start with one recovery key, and says so | core | Accepted |
| [0047](0047-kv-is-a-core-service-of-stores-that-no-tenant-owns.md) | KV is a core service of stores that no tenant owns: policy decides by path, each store has its own data key, and External Secrets reads it through a Vault KV v2 subset | core | Accepted; amended by 0075 |
| [0049](0049-ssm-stays-the-only-secret-store-for-now.md) | SSM stays the only secret store for now, and External Secrets reading sluis KV is a later option | core | Accepted; partly superseded by 0075 |
| [0075](0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it.md) | sluis KV is the secret store of an installation, and External Secrets reads it | core | Accepted |
| [0081](0081-sluis-kv-speaks-a-contract-of-its-own-and-the-vault-subset-is-for-external-secrets.md) | `sluis kv` speaks a contract of its own, and the Vault subset is for External Secrets | core | Accepted |
| [0085](0085-kv-is-a-package-of-its-own-and-its-calls-can-be-sent-again.md) | KV is a package of its own, and its calls can be sent again | core | Accepted |
| [0086](0086-the-wrap-of-a-kv-stores-key-has-the-store-as-its-scope.md) | The wrap of a KV store's data key has the store as its scope, with the purpose `secret` | core | Accepted |
| [0093](0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them.md) | sluis keeps keys for other programs behind atoom's seal contract, and signs nothing for them | core | Accepted |
| [0046](0046-limits-on-the-request-path-and-usage-in-audit.md) | Limits are checked on the request path, balances live in the product, and usage records go to audit | core | Accepted; partly superseded by 0067 |
| [0067](0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota.md) | sluis has no quota limits, its operations are held back by rate limits and policy caps only, and a product checks its own quota | core | Accepted |

### Runtimes, release, telemetry and the site

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0011](0011-runtimes-and-installations.md) | Runtimes are three kinds, four installations are tested, and every Lambda function runs behind the Web Adapter | core | Accepted; partly superseded by 0077 |
| [0072](0072-a-bare-metal-installation-declares-its-edge-may-be-private-and-may-publish-only-discovery-and-the-key-set.md) | A bare-metal installation declares its edge, may be private, and may publish only the discovery document and the key set | core | Accepted |
| [0077](0077-the-boards-installation-is-brought-up-before-the-lambda-installation.md) | The boards installation is brought up before the Lambda installation | core | Accepted |
| [0012](0012-the-language-follows-the-executable.md) | The language follows the executable: Go by default, Rust at the edge, in the trusted base and on the smallest boards, and the AWS-backed drivers are Go | core | Accepted |
| [0013](0013-release-train-packaging-and-distribution.md) | One repository, one version, one release train, and packaging follows the runtime | core | Accepted; partly superseded by 0084 |
| [0080](0080-the-preview-repository-is-signed-with-a-preview-key-of-its-own.md) | The preview repository is signed with a preview key of its own | core | Accepted |
| [0084](0084-the-go-module-path-is-on-the-projects-own-domain.md) | The Go module path is on the project's own domain | core | Accepted; partly superseded by 0087 |
| [0087](0087-the-module-path-is-sluis-id-and-releases-restart-at-0-1-0.md) | The Go module path is `sluis.id`, and the releases of this line restart at 0.1.0 | core | Accepted |
| [0016](0016-telemetry.md) | Telemetry is OpenTelemetry with fixed conventions, and a log level is raised at run time only with an expiry | core | Accepted |
| [0037](0037-capacity-is-measured-before-it-is-promised.md) | Capacity is measured before it is promised: a dated spike of the signing path, the hops to store@ and key@ and the engines, and tokens stay signed in place meanwhile | core | Accepted |
| [0014](0014-the-site-is-static-on-cloudflare-workers.md) | The site is static on Cloudflare Workers, deployed by GitHub Actions, with a live status API, and it serves the whole family | core | Accepted |

### Add-ons

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0023](0023-certificate-authorities.md) | The ca and ssh-ca actors are the certificate authorities; every leaf has a fixed profile and a short lifetime | add-on | Accepted |
| [0024](0024-root-custody-and-the-signing-api.md) | sluis holds no root: it asks root custody to certify its intermediates, and signs artifacts through a signing API | add-on | Accepted |
| [0042](0042-sluis-syncs-company-issued-openpgp-keys-to-staff-github-accounts.md) | sluis syncs company-issued OpenPGP keys to staff GitHub accounts | add-on | Proposed |
| [0043](0043-a-person-binds-their-own-keys-to-their-identity-in-sluis.md) | A person binds their own keys to their identity in sluis | add-on | Proposed; partly superseded by 0052 |
| [0052](0052-a-customer-has-no-sluis-session-so-0043-binds-staff-keys-only.md) | A customer has no sluis session, so 0043 binds the keys of staff and operators only | add-on | Accepted |
| [0095](0095-a-person-may-keep-a-safe-in-sluis-that-sluis-cannot-open.md) | A person may keep a safe in sluis that sluis cannot open | add-on | Proposed |

### Moved to truvity/audit

| ADR | Decision | Layer | Status |
|-----|----------|-------|--------|
| [0028](0028-audit-pieces.md) | Audit is its own product, truvity/audit: its pieces, transport, search and front moved there | core | Accepted |
| [0029](0029-the-audit-log.md) | The audit log is audit's: the tiled log, sealing, witnesses, locks, pseudonyms, retention and tiers moved to truvity/audit | core | Accepted |
| [0030](0030-audit-records-and-the-usage-stream.md) | Audit records are OCSF events and usage is a separate stream: both moved to truvity/audit, and sluis keeps its action table and its `unmapped.sluis` fields | core | Accepted |
| [0040](0040-meters-and-usage-evidence.md) | Meters and usage evidence moved to truvity/audit: sluis declares its meters through audit's `Meter` kind | core | Accepted |

## Archive

Superseded records, kept as they were decided, under their own numbers. The site redirects the old addresses; [renumbered.json](renumbered.json) is the map.
Two records carry the number 0032: the one in the index above is current, and the archived one is the design it replaced.

| ADR | Decision | Status |
|-----|----------|--------|
| [0031](archive/0031-ciam-is-a-broker.md) | CIAM is a broker: a customer-identity product owns the accounts, sluis owns the session and the tokens, and the contract between them is written down | Superseded by 0032 |
| [0032](archive/0032-customer-identity-installations.md) | A customer-identity installation is a front and a few customer boundaries whose tenants each have their own data keys, a tenant's client IDs carry its name, and a move keeps every subject | Superseded by 0032 |
| [0033](archive/0033-customer-connections.md) | An installation federates to a fixed set of upstreams that its operator declares, and a customer installation sees exactly one | Superseded by 0032 |
| [0034](archive/0034-end-users-and-upstream-signals.md) | An end user is a person with five states, erased by deleting its records, and upstream signals end sessions or suspend and erase | Superseded by 0032 |
| [0035](archive/0035-customer-pages.md) | Customer pages are few, branded per client and login domain, and localised per request | Superseded by 0032 |
| [0039](archive/0039-quota-allowance.md) | Quota holds an allowance per tenant that the product pushes, counts it down, refuses at zero and records every fact | Superseded by 0046 |

## Renumbered in the clean rewrite of 2026-11-21

Most records kept their number. These did not, or left the list:

| Old | Now |
|-----|-----|
| 0015 evolution and compatibility | merged into [0001](0001-v1-and-v2-lines.md) |
| 0018 sessions | [0018](0018-sign-in-sessions.md), renamed (the actor is `signin`) |
| 0031, 0033, 0034, 0035 | archived; [0032](0032-customer-identity-installations.md) holds the customer-identity design |
| 0039 quota allowance | archived; [0046](0046-limits-on-the-request-path-and-usage-in-audit.md) |
| 0044 sluis v2 is a core and add-ons | [0044](0044-sluis-is-a-core-and-add-ons.md) |
| 0045 customers sign in upstream | claim set in [0020](0020-grant-vocabulary-and-token-claims.md), the rest in [0032](0032-customer-identity-installations.md) |
| 0046 usage records are never dropped | [0046](0046-limits-on-the-request-path-and-usage-in-audit.md); the usage class moved to audit |
| 0047 KV is an add-on | [0047](0047-kv-is-a-core-service-of-stores-that-no-tenant-owns.md), renamed |
| 0028, 0029, 0030, 0040 | keep their numbers as notes; the content is in [audit](https://github.com/truvity/audit/tree/master/docs/decisions) |

An "ADR NNNN" in an issue or a commit from before 2026-11-21 means the number the record had then; the old addresses redirect.
