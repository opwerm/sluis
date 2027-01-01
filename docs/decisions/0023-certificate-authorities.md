# 0023 — The ca and ssh-ca actors are the certificate authorities; every leaf has a fixed profile and a short lifetime

**Status:** Accepted
**Layer:** add-on
**Date:** 2026-11-21

Proposal: [issue #909](https://github.com/truvity/sluis/issues/909).

> **Amended 2026-12-27.** Under "The intermediate's name constraints": contract version 1 of ritueel accepts permitted IP ranges since ritueel's commit `18c9c78`, and a certifier no longer refuses every declared range. Each range equals an entry of the certifier's list, stands beside at least one permitted DNS name or URI host, and comes with no excluded subtree. With IPv4 ranges only, no IPv6 address is permitted, and the other way round. The default stays: with no range, both families are excluded. The harness's test certifier certifies a range only when it is given that list; its command gives none, because its own root permits no address.

> **Amended 2027-01-01.** Under "The intermediate's name constraints", "Leaf profiles", "Database client certificates", "Revocation" and "Consequences". Measured on Linux on this day with test keys, and decided from the results.
>
> - **The profile.** An intermediate's critical name constraints permit its DNS names. When no leaf of the intermediate needs an IP address, they also exclude `0.0.0.0/0` and `::/0`. When a leaf needs one, they say nothing about IP addresses: no range is permitted and none is excluded. They have no URI limit. ritueel's contract version 1 accepts both forms. This replaces the permitted URI and the permitted IP ranges above, and the note of 2026-12-27 where it is about declaring ranges. The leaf profiles keep their shapes, but the intermediate no longer limits the URI names in them.
> - **Why.** Chrome 159, Firefox 155 and rustls 0.23 refused a good leaf with a URI name, inside the permitted URI, under an intermediate that has a URI limit. Envoy 1.40.2 refused a leaf with an IP address under any IP limit, also with the address inside the permitted range. The DNS limit, and the exclusion of all IP addresses for leaves without one, worked in Go, OpenSSL, Java (PKIX), Envoy, Chrome, Firefox and rustls, with the root as the anchor. Java's other check, SunX509, refused every chain with critical name constraints on an intermediate.
> - **What it costs.** The intermediate does not stop any URI name, does not stop an IP address where one is needed, and does not limit subject names. A misconfigured `ca`, or whoever holds an intermediate's key, can write the SPIFFE ID of any trust domain or any subject, and a verifier that only builds a chain to the root accepts it. **So whoever reads a SPIFFE name checks the trust domain itself,** and also that the chain goes through an intermediate of that trust domain. The name alone proves nothing. "Consequences" below is true for DNS names only.
> - **The test of "an intermediate of that trust domain".** The public key of the intermediate in the verified chain equals the public key of an intermediate in the bundle of that trust domain. The test compares keys, not fingerprints of certificates, because the key stays when another root signs it again.
> - **Database client certificates.** A database that trusts the root and maps the subject would accept a leaf of another environment's intermediate. It has to trust only the intermediate of its own environment, where the program can use that as its anchor. PostgreSQL could not: the PostgreSQL 19.0 server, with the intermediate alone in `ssl_ca_file`, refused even a good client certificate, and it did not load the file in the `TRUSTED CERTIFICATE` form. No safe way for PostgreSQL has been measured. The profile is not built, and this question is open before it is built.
> - **One root signs.** One root signs every intermediate and every renewal. The second root signs no intermediate until a node is stolen. After the theft the roles change: the second root becomes the one that signs, and a new second root is made. The roots do not take turns: an intermediate lasts 13 months and the certifier lets it be renewed from 4 months before its end, so with turns one key can hold valid certificates of both roots for up to about four months. The person who signs keeps this order; no program enforces it today.
> - **A stolen node.** The second root certifies the other intermediates again, with the same keys, subjects and limits, and the first root leaves every trust file. No revocation list is used for this case, and it does not rest on the CRL of the root key that "Revocation" below names.
> - **What must hold before the theft:**
>   - both roots are in every trust file;
>   - each leaf's authority key identifier holds the key id only, without issuer name and serial (Go writes it so); other leaves are issued again;
>   - the second root has no certificate, still valid, for a key of the node. If it has one, this way does not work: make a new root, or wait for that certificate's end.
> - **What is done after the theft, in this order:**
>   1. If the second root is missing from a trust file, add it there and reload the reader, before any sender switches.
>   2. Issue the leaves under the stolen intermediate again under another intermediate. They stop working when the first root leaves.
>   3. The second root certifies every other intermediate of every environment, because removing the first root hits them all.
>   4. Every server and client that shows a certificate sends its leaf and the new intermediate only, never both intermediates, because OpenSSL-based programs and Envoy take the first that fits.
>   5. Remove the first root from every trust file, and reload or restart every reader that does not read its file again by itself. The stolen intermediate stays trusted by each reader until it has the new file.
>   6. Make a new second root and put it in every trust file.
> - **What is built.** `sluis key request` writes the DNS names and excludes all IP addresses. With `--leaf-needs-ip` it writes the DNS names and no IP limit. It writes no URI limit, and `--trust-domain` and `--ip-range` are removed and answer with what to do instead. key@ signs these two forms and no other: it refuses a URI limit, a permitted range and one excluded family alone. At install it refuses a certificate that permits a URI or an IP range, or no DNS name. A request is not authority: the holder of the root decides what is certified. The checks of `ca` on its leaves are planned with `ca`.

## Context

sluis signs certificates as well as tokens. X.509 certificates serve hosts, workloads, databases and sluis's own mutual TLS. SSH certificates let people and machines log in to hosts and let clients trust a host's key.

v1 never signed an SSH key (v1 ADR 0004, on `master`). People used opkssh, machines and hosts used a secret store's SSH engine (v1 ADR 0011), and clients trusted host CAs through a managed known-hosts file (v1 ADR 0016). Database client certificates also came from a secret store. That spread trust and audit over several systems. v2 uses sluis's own authorities only.

The forces:

- **A certificate that carries authority leaks it.** A certificate listing every host group grows with the organisation, shows the topology, and hits OpenSSH's cap of 256 principals. `sshd` reads `AuthorizedPrincipalsFile` per account at each login, so the host can hold the authority and the certificate only the identity.
- **Not every device can run a service.** Baseboard controllers and KVM appliances run OpenSSH and nothing else; some routers do not support OpenSSH certificates.
- **PostgreSQL's `cert` method trusts its CA file** and maps a name to a role, so a workload certificate whose common name equals a role would log in as that role. PostgreSQL 14 and later match the whole subject with `clientname=DN`, and check revocation only when a CRL is configured.
- **Relying parties read certificates as they implement the standards.** An X.509-SVID has exactly one URI SAN, the SPIFFE ID ([SPIFFE X509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)). TLS clients check a DNS or IP SAN. Many clients accept a certificate with no extended key usage for any use.
- **Revocation reaches few relying parties.** Most TLS and SPIFFE clients never fetch a CRL, and sluis runs no OCSP responder (REQ-PKI-008). A short lifetime is the control that works everywhere; a CRL helps only the relying parties that configure it, such as a database.
- **Name constraints are checked by verifiers, not by the issuer.** RFC 5280 constrains each name type separately: a type with no permitted subtree is unconstrained. ritueel's hand-off contract requires at least one permitted subtree, marked critical, in an intermediate request, and its certifier checks the names against its policy.
- **The keys are decided elsewhere.** Each boundary has one X.509 intermediate for its trust domain and separate SSH user and host CA keys, all held behind key@ ([0006](/decisions/0006-keys-and-sealing/)). The intermediates are certified through the hand-off to ritueel ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-hand-off)). Principle 2 asks for short leaves; principle 5 for profiles that the consumers implement.

## Decision

The core runs none of this. An installation that wants certificate authorities turns this add-on on, and the add-on starts when the root custody it needs exists ([0024](/decisions/0024-root-custody-and-the-signing-api/)). Built today: the `ca` actor in the form of `ca` v0, which can issue the token certificate and nothing else, and the key commands of 0024. Every other profile, `ssh-ca` and the revocation lists are planned ([roadmap](/roadmap/)).

### Two authorities, two actors

- **`ca@<boundary>` is the X.509 authority and `ssh-ca@<boundary>` the SSH authority.** They are separate actors because they hold different keys and serve different relying parties, and an installation does not fuse them ([0002](/decisions/0002-families-of-actors/), [0003](/decisions/0003-units-transports-and-fusion/)). Their language follows [0012](/decisions/0012-the-language-follows-the-executable/).
- **Each boundary has its own.** A host trusts exactly one sluis SSH CA, its environment's, plus the break-glass CA.
- **Issuance is bound to the requester.** The subject is the authenticated requester: a person's key from their sign-in, a workload from its exchanged proof, a host from its enrolment ([0022](/decisions/0022-workload-identity-and-host-enrolment/)). A request cannot name someone else.
- **Issuance needs a grant that `policy` sealed.** The grant names the tenant and what it allows, and `ca` opens it at key@ ([0007](/decisions/0007-policy-and-sealed-grants/)). A request the grant does not cover is refused.
- **key@ signs only what each purpose allows:** for `ca` a parseable TBSCertificate within its constraints, for `ssh-ca` an OpenSSH certificate body ([0006](/decisions/0006-keys-and-sealing/)). `ca` and `ssh-ca` hold no key; they ask key@ to sign in place.
- **Serials are random 128-bit numbers, and no serial ledger is kept.** The record of what was issued is the issuance log and the kinds below.

### What the authorities keep

- **`ca` writes `IssuedCertificate`, `Revocation`, `Crl` and `TrustBundle`; `ssh-ca` writes `IssuedSshCertificate`, `SshRevocation` and `Krl`.** Each kind has its actor as its one writer ([0004](/decisions/0004-the-data-model/)). An `IssuedCertificate` and an `IssuedSshCertificate` are durable and sealed, because the requester, the subject and the principals are personal data. The serial is the id, and a lookup by subject uses a keyed hash made by key@.
- **`Crl` and `Krl` are temp kinds derived from the revocations,** and `TrustBundle` is rendered by `ca` from `TrustAnchors` and `KeyCertificate`. They are public material and exportable: the exporter publishes them to a bucket ([0009](/decisions/0009-export/)), so they are served while the issuer's compute is down.
- **`PkiProfile` is the config kind that says which profiles `ca` and `ssh-ca` issue for whom.** The shape of each profile is built in, and the lifetimes under [Leaf profiles](/decisions/0023-certificate-authorities/#leaf-profiles) are floors in code.

### X.509

- **`ca` issues every leaf from the boundary's one intermediate.** The trust domain is the boundary ([0022](/decisions/0022-workload-identity-and-host-enrolment/)), so there is one intermediate per trust domain and none per use. Profiles keep the uses apart: each fixes the key usages, the extended key usage and a subject or SAN form that no other profile can produce. The profile of the intermediate itself is in ritueel's hand-off contract.
- **The leaf profiles are:** the host X.509-SVID, the workload X.509-SVID, sluis's own mutual-TLS certificates, the database client certificate ([Database client certificates](/decisions/0023-certificate-authorities/#database-client-certificates)), and the certificates cert-manager requests. The token certificate is a non-CA profile of [0006](/decisions/0006-keys-and-sealing/). Fields and lifetimes are in [Leaf profiles](/decisions/0023-certificate-authorities/#leaf-profiles).
- **The token certificate is optional per installation and off in the core.** The switch is `token_certificate` in the signed `Boundary`: a plain `true` or `false`, off when absent (REQ-PKI-057, REQ-PKI-058). The `ca` v0 code is built and stays; the core does not run it, so the core needs no intermediate and its key set carries no `x5c` chain. An installation that turns the certificate on needs an intermediate certified through [0024](/decisions/0024-root-custody-and-the-signing-api/).
- **Clusters keep cert-manager and trust-manager.** `ca` signs for cert-manager through an external issuer, shipped as its own chart; the issuer accepts a CSR with an empty subject and takes the identity from the requester. `ca` writes no Kubernetes object.
- **The trust bundle is rendered by `ca`.** Its content and how hosts sync it are in [0022](/decisions/0022-workload-identity-and-host-enrolment/).
- **ACME (RFC 8555) is planned after the leaf profiles** ([#978](https://github.com/truvity/sluis/issues/978)). Until then a host sends a CSR to `ca`'s issue call, through the enrolment API or the certificate module of `sluis-host`.

### The intermediate's name constraints

- **Each environment's intermediate is name-constrained to that environment.** `sluis key request` writes critical name constraints into the request ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-hand-off)), built from the boundary's declared names:
  - permitted URI: the boundary's SPIFFE trust domain ([0022](/decisions/0022-workload-identity-and-host-enrolment/));
  - permitted DNS: the boundary's public hosts (`sluis.<env>.example.com`), the environment's private zone under the reserved `.internal` top-level domain (for example `prod.example.internal`), and any further host zones the boundary declares;
  - permitted IP: only ranges the boundary declares; with none declared, the request excludes `0.0.0.0/0` and `::/0`, so no leaf of that intermediate can carry an IP address that verifies.
- **ritueel's contract version 1 accepts the default form and nothing else for IP addresses.** The excluded subtrees of a request are none, or exactly `0.0.0.0/0` and `::/0`, both present, in either order. Any other excluded subtree, an IP range or an e-mail name as a permitted subtree is refused with `policy`; sluis tests the contract's vectors for each. A request with no declared range is the form a certifier accepts. A boundary that declares IP ranges writes them as permitted IP subtrees, which a ritueel certifier refuses in version 1, and so does the harness's test certifier. Until a certifier accepts permitted IP ranges, a boundary's intermediate is certified without declared ranges. `sluis key request` keeps `--ip-range`, and its help text and the reference say that the flag is unusable with ritueel version 1.
- **Where an installation certifies the intermediates of several nodes, each carries one permitted DNS subtree, the same internal zone on every node.** ritueel's policy lists DNS names and a permitted name is inside only when it equals a listed entry, so the names a boundary declares are the entries the policy lists for it, one for one.
- **Every intermediate request states extended key usage `serverAuth` and `clientAuth`, in that order, not critical.** ritueel's contract requires the extension: a request without it, with a critical one, with `anyExtendedKeyUsage` or with any purpose besides these two is refused with `policy`, and the certificate carries exactly what was asked. The value is one fixed value for every intermediate, with no option: every leaf profile with an extended key usage is `serverAuth`, `clientAuth` or both, and the token certificate has none and is no TLS certificate. Verifiers read the extension of an intermediate as a limit on every certificate below it, so a profile that needs another purpose needs a new record before it exists.
- **The subject is one common name,** of 1 to 64 characters of printable ASCII (U+0020 to U+007E), with no space at either end and no two in a row, written as a PrintableString when the value fits its alphabet and as a UTF8String when it does not. ritueel refuses any other character, a longer value, the name of a root of the CA bundle and a request for the key of one. `sluis key request` refuses the first three before it asks key@ to sign, and key@ signs no other subject; the last two are refused when the host holds a CA bundle and names it with `--ca-bundle`.
- **The names are in the contract's strict form,** lower case: labels of letters, digits and hyphens of 1 to 63 characters with no hyphen at either end, a name of at most 253 characters, a last label that is not all digits, and no wildcard or trailing period. A URI constraint is a host or a period and a domain, with no scheme, port or path. ritueel's policy compares whole entries by equality, not by zone: a request for `a.example.org` is refused when the policy lists `example.org`, and `.example.org` is a different entry from `example.org`. A URI constraint with no leading period is read two ways: Go's standard library also permits the subdomains of the host, and OpenSSL permits only the host, as RFC 5280 says. A trust-domain host is therefore chosen with that split in mind. Excluded DNS subtrees and IP ranges beyond the two all-IP ranges are planned in the contract and not accepted yet.
- **A development intermediate cannot vouch for a production name.** Each environment declares its own zone, and the intermediates of two environments permit disjoint names.
- **`ca` refuses a leaf outside its intermediate's permitted subtrees** before it asks key@ to sign, so a mistake is a refusal at the issuer and not a certificate that verifiers reject.
- **The intermediate's other fields** (path length, validity of about 13 months) belong to ritueel's hand-off contract and are not repeated here.

### Leaf profiles

Every leaf has a random 128-bit serial, `basicConstraints` critical with CA false, a critical `keyUsage` of `digitalSignature` only, and its subject key's algorithm as [0006](/decisions/0006-keys-and-sealing/) allows. A profile fixes the rest, and no two profiles can produce the same certificate shape:

| Profile | Extended key usage | Names | Default lifetime | Maximum |
|---|---|---|---|---|
| Token signing (non-CA) | none | Subject `CN=token-signing, OU=<actor>@<boundary>`; no SAN | To the issuing intermediate's `notAfter` | The intermediate's `notAfter` |
| Workload X.509-SVID | `serverAuth`, `clientAuth` | Exactly one URI SAN, the workload's SPIFFE ID; empty subject | 1 hour | 24 hours |
| Host X.509-SVID | `serverAuth`, `clientAuth` | The host's URI SAN, plus its declared or derived DNS names ([SSH](/decisions/0023-certificate-authorities/#ssh)) | 24 hours | 7 days |
| sluis mutual TLS | `serverAuth`, `clientAuth` | Exactly one URI SAN, the actor's SPIFFE ID ([0002](/decisions/0002-families-of-actors/)) | 24 hours | 24 hours |
| Database client | `clientAuth` only | Subject `CN=<role>, OU=<requester>, O=sluis-database`; no SAN | Set by policy | 12 hours |
| cert-manager | `serverAuth`, and `clientAuth` when requested | DNS and URI names taken from the requester's identity, never from the request alone | The requested duration | 90 days |

Only the token signing row is built; the others are planned.

- **The token certificate cannot serve TLS or issue.** It has no SAN and no CA flag, so a TLS client's name check fails and a path validator refuses it as an issuer. When it is on, it is re-issued over the same key whenever its intermediate is renewed, so its `x5c` chain is never older than the intermediate.
- **Policy may shorten any lifetime, never lengthen it past the maximum.** The maxima are floors in code; `sluis config check` refuses a declared lifetime above one.
- **SSH certificate lifetimes** are under [SSH](/decisions/0023-certificate-authorities/#ssh).

### SSH

- **`ssh-ca` issues a short-lived user certificate to the holder of a sluis token, and a host certificate to an enrolled host.** The CA key is one that ritueel lists on its signed SSH CA key list ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-hand-off)); sluis's own SSH CA keys are anchors in that list, not a chain. The request is authenticated by the sluis token, and `ssh.certify` decides the lifetime. This replaces an opkssh-style flow, in which `sshd` checks an OpenID Connect token: a host needs no token verifier, only the SSH CA key list and the principals that `sluis-host` writes. Requirement REQ-SSH-004, which said that sluis provides no such sign-in, is withdrawn and replaced by REQ-SSH-011 (see `docs/requirements/ssh.yaml`).
- **A certificate carries identity only.** A person's carries `u:<person-key>`, the opaque person key; a machine's carries `w:<workload>`, named for the workload, not the instance.
- **The host holds the authority.** `sluis-host` writes `/etc/ssh/principals/<account>` from a signed bundle that Cedar policy computed. Each line has `expiry-time` set to the bundle's expiry, and `from=`, `command=` or `no-pty` where policy says so.
- **Grant principals `g:<account>@<group>` appear in a certificate in three cases only:** a host without the service (static mode), sluis's own hosts, which must not depend on sluis to be reached, and elevation (on request, with fresh MFA, for 15 to 60 minutes).
- **Break-glass is `bg:<scope>`, from an SSH CA that ritueel keeps and uses only in a ceremony.** The host takes its public key from the SSH CA key list that ritueel builds and signs and a pipeline outside ritueel publishes; its lines are written at install and never touched by the bundle.
- **Principals carry a kind prefix**, so kinds cannot collide.
- **Policy has two actions:** `ssh.login`, standing access, evaluated when the bundle is built; `ssh.certify`, evaluated at signing, which sets the lifetime, the extensions, the source address and any `g:` grants.
- **Groups come from declared rules** over attested and declared attributes; the console can only narrow them. `attested`, `declared` and `assigned` attributes may grant; `reported` attributes and plain cloud tags may not ([0022](/decisions/0022-workload-identity-and-host-enrolment/)).
- **Host names are declared for pets and derived for cattle**, plus aliases declared on a group. A host certificate never carries a name the host reported itself, and an alias two groups claim is refused.
- **Accounts:** role accounts by default (`ops` with sudo, `ops-ro`, forced-command accounts); per-person accounts opt-in per group, with stable UIDs, locked and never deleted when a person leaves. No one logs in as root. Appliances and small lab estates get sudo on `ops`; the data tier and tier 0 get elevation only.
- **Lifetimes are set by policy:** 12 hours for people, 15 minutes for elevation, 10 minutes for workloads by default. The key ID is `<installation>/<subject>/<session>`.
- **A stale bundle locks out normal logins.** After 24 hours without a fresh bundle the lines expire; each group can change the limit. Grant, elevation and break-glass lines are not in the bundle and keep working.
- **Hosts without the service:** static mode for OpenSSH devices that cannot run `sluis-host` (CA, principals and a long-lived host certificate written at install, the revocation list updated by hand); pinned host keys for devices without certificate support. Both stay hosts in sluis, so policy and inventory are complete.
- **`sluis-host` is a separate root service** under systemd. It never listens on the network: it fetches the bundle, verifies it, writes the files atomically and runs a reload hook. It fails static, keeping the last good bundle, and alerts when the revocation list or the host certificate gets old. It ships as signed deb and rpm packages.
- **`sshd` stays stock**, with `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `HostCertificate` and `RevokedKeys`. Clients trust a zone's host CA through a `@cert-authority` line per zone, which replaces v1's per-host known-hosts file.
- **SSH revocation is a key revocation list** (by serial and by key), the kind `Krl`, that `sluis-host` keeps current. Standing access ends when the next bundle drops a line, so the KRL is for stolen keys and certificates.

### Database client certificates

- **Self-run PostgreSQL and CNPG get short-lived client certificates from `ca`**, under the database client profile:
  - the common name (CN) is the **database role**; the organisational unit (OU) is the **person or workload** that asked, filled by `ca` from the authenticated requester, never from the request;
  - the profile has client-authentication usage only and a fixed subject form that no other profile can produce;
  - the database matches with `clientname=DN` and a **fixed regular-expression map** on the full subject, so a certificate of any other profile matches no role, and the full subject lands in the database's log.
- **Policy decides which roles a requester may ask for**, and each role's lifetime under a maximum.
- **Some names are reserved:** `ca` never issues for a replication role (such as CNPG's `streaming_replica`) or the database's owner role.
- **The private key stays on the client**, which sends a CSR.
- **People and machines use the flows they already have.** The `sluis` CLI requests a certificate for a key on the person's machine and starts the database tool with the standard libpq variables; a machine presents its workload proof in a token exchange. In Kubernetes, certificates reach pods first through the cert-manager issuer (namespace identity, key in a Secret), then through the `sluis agent` sidecar (identity per pod, shipped as an image and a snippet).
- **CNPG keeps a CA of its own for replication between its instances.** Its server certificates come from cert-manager, through the sluis-backed issuer, under the cert-manager profile. Client certificates for application roles come from the database client profile, and the server trusts sluis's chain for them beside the replication CA.
- **The wiring of a particular database stays outside sluis.** `pg_hba` lines, ident maps, roles and grants live in that database's own repository; sluis documents the scheme and prints reference snippets.
- **RDS and Aurora use IAM authentication, outside sluis.** sluis makes no RDS token and holds no database credential; a small helper makes the token from AWS credentials that sluis provides through `credential_process`.

### Issuance log and revocation

- **Every X.509 certificate `ca` issues is logged.** `ca` emits each certificate as an entry of an issuance log through [audit's emitter](https://github.com/truvity/audit/blob/master/docs/decisions/0002-pieces-and-holders.md), under its own audit project. The entries and checkpoints are in the C2SP `static-ct-api` format, signed through key@ with the issuance-log key ([0006](/decisions/0006-keys-and-sealing/)), which is enabled on use in every boundary that runs `ca`. `ca` holds no blob credential. The `ca` v0 that is built logs nothing, because it issues only the token certificate and the issuance log and its key (REQ-KEYS-063) belong to the leaf profiles.
- **Every certificate is audited:** the requester, the profile, the role where there is one, the serial, the validity and the public key hash.
- **Short lifetimes are the main control; revocation sits behind them.**

#### Revocation

- **Each intermediate has one static CRL of its leaves,** the kind `Crl`: a full list with no delta, signed by the intermediate and published in the boundary's bucket beside the key set. A database that configures the CRL checks it.
- **The CRL is re-signed every 24 hours with a `nextUpdate` of 7 days,** and at once after a revocation. A relying party that misses a day of fetches keeps a valid list.
- **A revoked serial stays on the list until its certificate expires.** In practice that matters only for profiles longer than a day: the host X.509-SVID, the database client at its maximum, and cert-manager certificates.
- **Leaves carry no CRL distribution point and no OCSP address.** A relying party that checks revocation configures the CRL's URL, as PostgreSQL does with `ssl_crl_file`.
- **The intermediate itself is revoked by the CRL of its root key, which ritueel signs** (valid 25 months), not by this one ([0024](/decisions/0024-root-custody-and-the-signing-api/#root-pins-and-the-root-list)).
- **SSH revocation** is the key revocation list under [SSH](/decisions/0023-certificate-authorities/#ssh).

## Consequences

- One SSH certificate works on every host of its environment, never reaches the 256-principal cap and shows nothing about the estate.
- Standing access is revoked by the next bundle, not by waiting for expiry. An outage longer than the staleness limit locks out normal logins, while grant, elevation and break-glass access keep working.
- Every host with standing access runs `sluis-host`; a host in static mode has a manual revocation list and CA rotation.
- The break-glass CA is a second trust root on each host, guarded by ritueel.
- Two CA actors mean two sets of profiles and conformance tests, two units, and two things to publish: X.509 anchors and CRLs, SSH CA keys and KRLs. On a 2 GB board two units cost memory: `ca` and `ssh-ca` hold 54.6 MiB together, so keeping them apart costs about 27 MiB per board, 1.4 % of it (measured 2026-11-03, [0037](/decisions/0037-capacity-is-measured-before-it-is-promised/)).
- One intermediate per boundary keeps the slot map and the yearly re-certification small. The cost is that separation between uses rests on the profiles and the databases' fixed subject maps, which are therefore tested as security controls.
- A workload or actor certificate stolen from memory is useless within a day, usually within an hour, with no revocation needed. The cost is issuance load: every workload renews about every 40 minutes and every actor daily, which `ca` and key@ must carry ([0006](/decisions/0006-keys-and-sealing/)).
- A misconfigured `ca` in one environment cannot produce a certificate that a verifier in another environment accepts for its names, provided the verifier enforces name constraints, which current TLS libraries do. Excluding all IP ranges by default means a host reached by address needs a declared range before it can get a certificate for it, and a ritueel certifier refuses a declared range in contract version 1.
- No database password is shared or rotated by hand. Revocation is weak unless the database configures the CRL, so lifetimes stay short. The first Kubernetes path puts a key in a Secret, readable by anyone who can read the Secret, until the sidecar ships. The fixed database subject form and the `O=sluis-database` marker are what the regular-expression map in each database matches; they are tested as security controls.
- The issuance log needs no store of its own and no blob credential in `ca`: audit's writer carries it, with its tiles and witnesses.
- `sluis config check` refuses a policy that uses `reported` attributes in a permit, and a `g:` grant outside the three allowed cases.
- To verify when built: the 256-principal cap; that `sshd` logs the key ID only at `LogLevel VERBOSE`; Cedar's datetime support for time-boxed grants; which `sshd` files are read per login and which need a reload.
- Threats addressed: T-8, T-9, T-19, T-20 and T-26, see the [threat model](/security/threat-model/).
- Requirements: [REQ-PKI-043](/requirements/pki/#REQ-PKI-043) to [REQ-PKI-049](/requirements/pki/#REQ-PKI-049).

## Roads not taken

- **opkssh as a second SSH path.** No CA key to protect, but a binary and policy files on every host, no host certificates and login audit left on each host; the token-to-certificate flow now does what it did, so a second path has no reason to exist.
- **A secret store's SSH or database engine.** The v1 path, but a second system with its own trust and audit and an admin credential for every database.
- **One `ca` actor for X.509 and SSH.** One process would hold two different authorities, and key@'s purpose check would be the only separation between them.
- **A separate intermediate per use (for example for databases, workloads or cert-manager).** Each costs a request, a certification, a card slot and a yearly renewal; profiles and fixed subject maps give the same separation.
- **Intermediates without name constraints.** Any intermediate of any environment could then vouch for production names, and ritueel's contract requires a permitted subtree.
- **Grant principals in every certificate.** Certificates would grow with the organisation, leak the topology and hit the 256 cap.
- **Bare user names, or principals prefixed by installation.** Any trusted CA could mint any name, or the prefix repeats what one CA per host already gives.
- **Reported attributes and cloud tags may grant.** Whoever can tag an instance could move it into a policy.
- **Lines that never expire, or `AuthorizedPrincipalsCommand` at each login.** A removed person keeps access on a host that stopped refreshing, or a moving part sits in the login path.
- **An emergency certificate from sluis as break-glass.** Useless when sluis is down, which is when break-glass is needed.
- **The person's name as CN mapped to a role, or PostgreSQL 18 OAuth.** A map per database listing people, or a validator module on every server plus device login, which is not built yet.
- **An OCSP responder.** An online service on the trust path for a control that short lifetimes already give; REQ-PKI-008 keeps it out until a record decides it.
- **A CRL distribution point in every leaf.** Few clients fetch it, and a client that does would make sluis's bucket a dependency of every TLS handshake.
- **Day-long workload certificates.** Simpler renewal, but a stolen workload key would stay useful for a day where an hour suffices for SPIFFE practice.
- **An extended key usage chosen for each intermediate, or none, or `clientAuth` or `serverAuth` alone.** A choice for each boundary is an option that nobody asked for and a way to issue the wrong profile; none is refused by the contract; one purpose would forbid the mutual-TLS and SVID profiles that need both.
- **An extended key usage for the token certificate.** No registered EKU means "signs JWTs"; the missing SAN and CA flag already keep it out of TLS and issuance.
- **The token certificate on in the core.** It would force every installation to certify an intermediate through a root custodian for a chain that no standard client reads.
- **The issuance log as a durable kind written by `ca`.** It would have no tiles and no witnesses, so a certificate could be dropped from it unseen.
- **A blob credential for `ca`, to keep its own log.** It would make `ca` a fifth kind of credential holder, against [principle 16](/principles/#16-few-credential-holders).

## Follow-ups

- ACME in `ca`: [#978](https://github.com/truvity/sluis/issues/978).
- Merkle Tree Certificates (`mtc-tlog`) on the post-quantum track: [#1029](https://github.com/truvity/sluis/issues/1029).
- The X.509 CA actor that implements the profiles: [#913](https://github.com/truvity/sluis/issues/913).
- The SSH authority and the certificates from a sluis token: [#925](https://github.com/truvity/sluis/issues/925).
- Open: whether audit declares the issuance log through its configuration kind or sluis keeps it as a log kind of its own; audit's [neutral model](https://github.com/truvity/audit/blob/master/docs/decisions/0003-the-neutral-model.md) names the question.
