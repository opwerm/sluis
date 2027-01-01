---
title: Backup archive
description: "The byte format of a backup archive: the header with the wrapped key, the encrypted chunks, the tar, the manifest, the items, and how to open one without sluis."
status: partial
sidebar:
  order: 9
---

A backup archive is one file: a tar of a manifest and one file for each backed-up kind, encrypted as a whole under a key made for that archive ([0010](/decisions/0010-backup-and-recovery/)). This page is the format, version 1. It is written so that a tool outside sluis can open an archive once it has one recipient's private key ([REQ-BACKUP-006](/requirements/backup/#REQ-BACKUP-006)).

**Built:** the format as a library, `kits/rust/sluis-backup`, which writes, reads and checks an archive, [the vectors](#vectors), and [the backup job](#the-backup-job) of exporter@, which writes to the directory of its blob driver, or to a bucket with the [S3 blob driver](/runtimes/bare-metal/#backups-to-a-bucket) (run from an external test board), [`store restore plan`](/reference/cli/#store-restore-plan), which checks an archive against a target, [`store restore apply`](/reference/cli/#store-restore-apply), which writes it, and [`store restore prepare`](/reference/cli/#store-restore-prepare), which wraps the data keys of an archive for a new node and reads what was withdrawn since from a copy of the audit log, on the operator's machine. `plan` and `apply` can leave out the data key wraps of a stolen node (`--without-recipient`). The three open an archive with [a pair in an unlocked file](/reference/cli/#store-restore-pair), and `prepare` also with [a recovery pair in a locked file](/operations/restore/#a-recovery-pair-as-a-locked-file). **Planned:** the wrap for the keys of a cloud or a card. The paths on this page are in the v2 source and come with the next release.

## At a glance

```text
sluis-backup-archive/v1\n
{"boundary":…,"recipients":[…],"salt":…}\n        the header, in clear
<HMAC-SHA384 of the two lines above, in base64>\n
chunk 0 | chunk 1 | … | the last chunk            nonce (12) | ciphertext (1 to 65536) | tag (16)
```

- **The JSON is canonical** ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) everywhere: the header, the manifest and every item. A reader refuses any other spelling, an unknown field and a field twice, so that two readers never see two things in one archive.
- **Bytes in JSON are standard base64 with padding,** a digest is SHA-384 in lower-case hex, a 64-bit number of an item is a string, and a time is RFC 3339 in UTC with a `Z` and no fraction, or one of 3, 6 or 9 digits that does not end in `000`. This is the standard Protobuf JSON mapping.
- **The algorithms are the approved set** ([0006](/decisions/0006-keys-and-sealing/#algorithms)): AES-256-GCM, HKDF-SHA384, HMAC-SHA384 and SHA-384, and for [the wrap for a pair](#the-wrap-for-a-pair) ECDH P-384, ML-KEM-1024, and SHA3-256 to join its two secrets. The construction is that of `age` (a wrapped file key, a MAC over the header, a chunked payload) with these algorithms in place of its own, which are not approved.

## The header

| Field | Meaning | Bounds |
|---|---|---|
| `boundary` | The boundary the archive was taken from | One part of an address |
| `recipients` | The archive key, wrapped once for each recipient | 1 to 16, none twice |
| `recipients[].method` | How the key was wrapped | 1 to 64 letters, digits and hyphens |
| `recipients[].recipient` | The name of the recipient's public key, a SHA-256 of it | By the method |
| `recipients[].enc` | What the sender adds for the recipient; empty when the method has nothing | By the method |
| `recipients[].wrapped` | The wrapped key | By the method |
| `salt` | The salt of the key derivation, random for each archive | 32 bytes |

There is one method. A reader refuses a header with a recipient outside its bounds:

| Method | `recipient` | `enc` | `wrapped` |
|---|---|---|---|
| `atoom-key-pair-v1`, [for a pair](#the-wrap-for-a-pair) | The label of the pair, 52 characters | Exactly 1665 bytes | Exactly 48 bytes |

**A reader refuses an archive of an earlier preview build by name.** Those builds could wrap the archive key for a P-384 key alone, with the method `ECDH-P384-HKDF-SHA384-A256KW`. An archive with one such recipient is refused whole (`older-method`), also when it has pairs beside it, before any key is used: [restore it with the build that made it](/operations/pairs/#move-an-older-installation).

- **The header is at most 64 KiB,** whatever its recipients are. A recipient that is a pair takes about 2.4 KB, so a header with 16 of them has about 39 KB.
- **It is in clear.** Whoever holds an archive sees the name of the boundary and which public keys can open it, and nothing else.
- **A reader passes over a recipient whose method it does not know,** the earlier one above excepted, so a later kind of key is a new method and not a new version of the format ([REQ-BACKUP-090](/requirements/backup/#REQ-BACKUP-090)). It does no key agreement with such a recipient and only holds it to wider bounds: a `recipient` of 1 to 128 letters, digits, `-` and `_`, an `enc` of at most 4096 bytes, and a `wrapped` of 1 to 4096 bytes. The writer writes no method that it does not know.
- **The third line authenticates the first two,** newlines included, with HMAC-SHA384 under a key made from the archive key. A recipient that is added, removed or changed by someone without the archive key is refused. It also binds the archive to one key: an archive whose wraps hold two different keys opens with one of them at most.

### The keys

The archive key is 32 random bytes, made for one archive and used for no other. Two keys are derived from it with HKDF-SHA384, with the header's `salt`:

| Key | Info | Length |
|---|---|---|
| Of the header's HMAC | `sluis-backup-archive/v1 header` | 48 bytes |
| Of the chunks, AES-256-GCM | `sluis-backup-archive/v1 payload` | 32 bytes |

### The wrap for a pair

The method `atoom-key-pair-v1` wraps the archive key for a pair of keys, one of ML-KEM-1024 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) and one of P-384. Whoever wants to open the wrap must break both ([0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)). It is HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in mode `base` for one message, with these parts:

| Part | Algorithm | Number |
|---|---|---|
| KEM | MLKEM1024-P384 of [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/) | `0x0051` |
| KDF | HKDF-SHA384 | `0x0002` |
| AEAD | AES-256-GCM | `0x0002` |

- **The public key** of a pair is 1665 bytes: the ML-KEM-1024 encapsulation key (1568), then the P-384 public key as a SEC 1 uncompressed point (97).
- **`recipient`** is the label of the pair: the SHA-256 of those 1665 bytes in lower-case base32 ([RFC 4648](https://www.rfc-editor.org/rfc/rfc4648)) without padding, 52 characters. The last one is `a` or `q`, because it holds only one bit of the digest; a reader refuses another.
- **`enc`** is the ML-KEM-1024 ciphertext (1568 bytes), then an ephemeral P-384 public key, made for this wrap, as a SEC 1 uncompressed point (97 bytes).
- **`wrapped`** is the archive key under AES-256-GCM (32 bytes), then the tag (16 bytes). The additional data is empty.

To open one:

1. Compare `recipient` with the label of your pair, and do nothing more when it is another one.
2. Decapsulate the ML-KEM ciphertext, and do the ECDH of the ephemeral point with the P-384 key. The first gives 32 bytes, the second 48.
3. The shared secret of the KEM is the SHA3-256 of these, one after the other: the ML-KEM secret, the ECDH secret, the ephemeral point, the recipient's own P-384 point, and the text `MLKEM1024-P384`.
4. The info of HPKE is the text `atoom-key-pair-v1`, one zero byte, and then: `sluis-wrap-v1`, the boundary, `-` (no tenant), `backup-archive`, the number 1 as 4 bytes, and the label of the pair. Each text after `sluis-wrap-v1` stands behind its length in 2 bytes, and all numbers are big-endian. So a wrap is bound to its method, its boundary, its purpose and its recipient.
5. Do the key schedule of RFC 9180, section 5.1, with the shared secret and this info, and open `wrapped` as the message with the number 0.

An ML-KEM ciphertext that was changed gives another secret and no error, so it is found in step 5. Only the public pair is needed to wrap. To open, only step 2 needs the private keys, and only its ECDH needs the P-384 key, so that one can stay in a card. A key that is wrapped for one more recipient later stands beside the archive and not in it: an archive is never changed after it was written.

## The chunks

The tar is cut into pieces of 65536 bytes; the last one holds what is left, at least one byte and at most 65536. Each piece is sealed with AES-256-GCM:

- **The nonce is random,** made by the cryptographic library for each chunk, and stands before the ciphertext. A nonce never comes from a caller or a counter ([0006](/decisions/0006-keys-and-sealing/#algorithms)). An archive has at most 2^32 chunks, 256 TiB, so that random nonces stay safe under one key.
- **The additional data is 9 bytes:** the number of the chunk from 0, as 8 bytes big-endian, and `01` for the last chunk or `00` for another. This is the STREAM construction ([Hoang, Reyhanitabar, Rogaway and Vizár, 2015](https://eprint.iacr.org/2015/189)). A chunk that is missing, moved, repeated, or taken from another archive does not open. An archive that is cut off between two chunks does not open either, because its last chunk does not say that it is the last. Nor does one with bytes after its end.

A reader gives out no byte of a chunk that it has not opened.

## The tar

A POSIX `ustar` tar, which any `tar` reads. It has one spelling, so the same content gives the same bytes:

- the files are `manifest.json`, then `<boundary>/<kind>.jsonl` for each kind of the manifest, in its order;
- each header has mode `0000600`, owner, group and time 0, type `0`, magic `ustar` and version `00`, no user or group name, and device numbers `0000000`; the boundary stands in the field `prefix` and the file name in the field `name`; the numbers have leading zeros and a NUL at the end, and the checksum is 6 digits, a NUL and a space;
- a file is filled up with zeros to a whole block of 512 bytes, and two blocks of zeros end the tar.

A reader builds each header from the manifest and compares it. A file is at most 8 GiB less one byte, the most a `ustar` header can say.

## The manifest

`manifest.json` is at most 1 MiB ([REQ-BACKUP-050](/requirements/backup/#REQ-BACKUP-050)):

| Field | Meaning |
|---|---|
| `format_version` | `1`. A reader looks at it first and refuses another version by its number ([REQ-BACKUP-044](/requirements/backup/#REQ-BACKUP-044)) |
| `boundary` | The boundary, the same as in the header |
| `created_at` | When the reading of the store began: everything acknowledged before it is in the archive |
| `read_until` | When the last item was read, in the same form as `created_at`. A writer and a reader refuse one that is earlier than `created_at`, compared as times and not as text |
| `release` | The release that wrote it |
| `config_digest` | The SHA-384 of the config in force. The job hashes the two documents it reads, `Boundary` and `BackupPlan`: each as its kind, its length in 8 bytes, and its bytes |
| `schema_version` | The version of the schemas of the kinds, which says how a value is read |
| `recipients` | The `recipient` of each of the header's recipients, in its order |
| `files` | For each kind, sorted by kind: `kind`, the number of `items`, the `bytes` of its file, and its `sha384` |

**The store has no read at one point in time,** so a writer reads item by item between `created_at` and `read_until`, in this order:

1. the values;
2. the data key wraps, so that the wrap of a value that was read is read after it;
3. the revocations and deletions, last, so that the archive has as late a state of them as the read allows.

The order of reading is not the order in the tar, which has the kinds sorted by name.

**A kind that had no item has an empty file,** so that the manifest shows it was read. The writer refuses an archive that leaves out a kind which the [kind registry](/reference/kinds/) marks backed up, and one that holds another kind ([REQ-BACKUP-045](/requirements/backup/#REQ-BACKUP-045)). A reader does not ask the registry: which kinds a release can restore is for the restore to decide.

## The items

Each line of a kind's file is one item and a newline, at most 4 MiB. The lines are sorted by the bytes of the address, and no address is there twice ([REQ-BACKUP-040](/requirements/backup/#REQ-BACKUP-040)):

| Field | Meaning |
|---|---|
| `address` | `<boundary>/<tenant or ->/<kind>/<id>` ([Address](/reference/store-api/#address)) |
| `version` | The version store@ counts, a string, from `"1"` |
| `value` | The kind's Protobuf message, or its envelope. A sealed value is still sealed and a hashed one is still a hash |
| `expires_at` | When the item expires; left out when it does not |
| `indexes` | The entries of the declared indexes, each a `name` and a `value`, sorted; left out when there are none |

## What a reader may conclude

- **An archive that was read to its end is whole:** every chunk opened, every count and digest is the manifest's, and nothing is missing or added. Until then an item that was read is authentic, and the archive may still be refused. A restore therefore reads the whole archive once before it writes anything ([REQ-BACKUP-003](/requirements/backup/#REQ-BACKUP-003)).
- **An archive is not one moment.** Each item is right by itself: it is what the store held when it was read. Two items that were written together may be one from before the change and one from after it, and an item that was added or deleted while the store was read may be there or not. So a restore replays the audit facts from `created_at`, not from `read_until`: a change after `created_at` may be missing from the archive, and applying again one that the archive already has is for the [merge rule of its kind](/decisions/0010-backup-and-recovery/#roll-forward) to settle. The restore is planned.
- **It does not say who wrote it.** Anyone with a recipient's public key can make an archive that opens, and anyone who holds an archive's key can write another one with it. The SHA-384 of the whole file, which the reader gives, is compared with the audit fact `backup.completed` ([REQ-BACKUP-009](/requirements/backup/#REQ-BACKUP-009), planned).
- **The lengths are visible.** The size of an archive tells the size of the state, and the chunks tell nothing more.

## The backup job

exporter@ runs it. Without a `BackupPlan` it is idle. With one, it makes an archive every `interval` (at least 5 minutes).

- **It only adds.** The job never lists the destination and never reads an object back ([REQ-BACKUP-052](/requirements/backup/#REQ-BACKUP-052)), so a credential that can only add an object is enough. An object is `<boundary>/<start in seconds, 10 digits>-<16 hex digits>.sluis-backup`.
- **When it is due.** The file `job-state.json` in exporter@'s state directory says when the last stored archive was begun, and which archive is not finished yet. No stored kind holds either. If the file is lost, the job makes one archive more. The file does not know when you change the destination: ask for a run then. [`sluis key rotate`](/reference/cli/#sluis-key-rotate) and `key generations` of an `evidence` key, and `just boards-key-check`, read it as root to say whether a backup began after the key was made.
- **One at a time.** A run holds the lease `exporter/backup` and renews it. A renewal that fails stops the run.
- **Reading.** Values, then data key wraps, then revocations and deletions. The tenants of a kind come from `ListTenants`, and are asked for again at the end.
- **Writing.** The archive is sealed in the state directory and created through the `blob` port. The port answers with the SHA-384 of the bytes it was given, which must be the archive's. Then the job writes `backup.completed`. A run that dies on the way is finished by the next one. If the job dies between the fact and the state file, the fact is said twice, with the same archive id and digest.
- **A send with no answer.** The sealed file stays in the state directory and is sent again under the same name, also after a restart. `already_exists` then means that it is stored: the name has 16 random hex digits and only this job sends to it. No new archive is made meanwhile. A file that is older than the interval is still sent, because it may already be stored and needs its `backup.completed`; a new run follows at once. A file that is gone or changed is not sent, and the run is `interrupted`.
- **What this does not prove.** Nothing reads the object later, so damage at the destination after the write is not seen by the job. A restore or a drill finds it.
- **Recipients.** The archive key is wrapped for every [pair](/reference/signed-config/#the-pairs-of-a-keyplan-and-a-backupplan) of the plan. The header, the manifest, `job-state.json` and the audit fact name each by its label. A plan with a key that cannot be read gets no archive, and never one for a part of its recipients. An archive that was sealed before the plan changed is sent as it is.
- **Failures.** `backup.failed` carries one of: `plan_invalid`, `store_unavailable`, `read_unstable`, `lease_lost`, `too_large`, `seal_failed`, `local_io`, `destination_unavailable`, `destination_refused`, `digest_mismatch`, `interrupted`. A send with no answer is one `destination_unavailable` for each try; the same archive id may be followed by `backup.completed`. The next scheduled run or send waits 5 minutes, or the interval if that is shorter. Each further failure in a row doubles the wait, up to the interval. A success ends the doubling, and so does a restart of exporter@. After you fix a cause, ask for a run instead of waiting.
- **The size bound.** The `blob` port carries an object in one message, so an archive is at most **8 MiB**. A larger one fails with `too_large`. Larger archives need streaming.
- **What fits.** Measured 2026-12-30 with three boards and one recovery key, five data keys for each tenant, tenant ids of 6 characters and nothing but the data key wraps in the store, so an installation holds fewer:
  - An archive holds about 95 tenants: each board has a wrap for itself and one for the recovery key, so a data key has six. Wraps for a P-384 key alone that an earlier build left in the store take room beside them.
  - A restore for a new node adds one wrap for each data key, about 2.9 KB in [the document](/reference/cli/#store-restore-prepare). That is about 2 MB for a full archive. The document may be 64 MiB. The first archive after such a restore can be larger than 8 MiB, and then the backup job fails with `too_large`.
- **Run now.** `SIGUSR1` to the exporter process asks for a run. Only root and exporter@'s own user can send it.

## The copy of the audit log

exporter@ also copies the audit log of its boundary to a second `blob` destination ([0082](/decisions/0082-a-board-copies-its-audit-log-to-a-locked-bucket-through-the-exporter/), [0090](/decisions/0090-a-node-adds-its-backups-to-two-locked-buckets-through-a-driver-that-alone-holds-the-cloud-identity/)), when the `BackupPlan` has `audit_log_copy_interval` (at least 5 minutes). Without it the copy is off.

**Built:** the job, and as its destination the folder driver or, on a board, the [S3 blob driver](/runtimes/bare-metal/#backups-to-a-bucket) with a bucket of its own (not yet run against a bucket). The operator makes the bucket, its object lock and the role. **Planned:** the check that the lock is not shorter than the log's retention, and a restore that reads the copy.

- **Two drivers.** The source is a read-only view of the writer's blob folder (`log-source.sock`). The destination has a socket of its own (`log-copy.sock`), served by the folder driver with a folder of its own or by the S3 driver. exporter@ holds no key of the writer and opens no sealed record.
- **What is copied.** For each log of kind `audit` in `AuditLog`: the entry bundles and hash tiles that the newest checkpoint needs and that were not sent, then the writer's segments (`state/seen/`) and quarantine objects (`quarantine/`) not sent, then `checkpoints/<size>` **last**. The pointers `checkpoint` and `state/writer-state` are never copied. sluis writes no usage log yet, so none is copied.
- **It only adds.** The destination is never listed or read. `already_exists` counts as copied only for an object that the copy was sending ([below](#a-log-that-is-not-the-one-copied)).
- **One checkpoint for each interval,** and a copy ten seconds after a stored archive. Records younger than the last copy are lost with the node.
- **The lease** is the backup's, `exporter/backup`: one job of exporter@ does one thing at a time, and store@ knows one lease of it. A long first copy delays a backup.
- **The state** is `log-copy.json` in exporter@'s state directory: for each log the size and root that were copied, and what of the segments was sent. Beside it, `log-copy.sending` holds the path of every object that the copy under way began to send, written and synced before the object goes; a complete copy removes it. Neither names the destination: to give the copy another one, follow [the steps below](#give-the-copy-another-destination), and everything is sent again.
- **The state grows with the log, and nothing bounds it.** It holds the path of every segment and quarantine object sent. None can be forgotten: the writer and the `blob` port delete nothing, so every path stays listed, and a new one can sort below those sent (a segment is named by an hour of record ids, which may be an older one, and a digest; a quarantine object by a digest). At the writer's top rate of one full batch of 256 records each 5 seconds, that is about 4,000 segment paths a day (about 3,500 spills of the remembered ids, the rest merges), 53 bytes each in the file: 0.2 MB a day, 77 MB a year. Each refused message adds 110 bytes. The job holds the set and its written form in memory, about 150 bytes a path, and rewrites the file every 64 objects, so in a process limited to 96 MiB the set is too large after about two months at that rate. At 10,000 records a day it is about 4,000 paths a year. These are estimates, not measurements.

### A log that is not the one copied

Before anything is sent, the job recomputes from the source's tiles the root at the newest size, at the size copied last and at the size an unfinished copy was sending towards. It does not check signatures: it has no log key. A source that is shorter, leads elsewhere, is signed for another log or lost its `checkpoint` is not copied.

**A run with something to send first asks about the destination.** It creates again the checkpoint that `log-copy.json` records as copied, before anything else: `already_exists` means that the copy is there. A destination that takes it is empty or another one, and the copy stops with the reason `destination_checkpoint_absent`; that one checkpoint is then in the wrong place. After a question with no answer, the next run raises `audit-log-copy-unverified` and goes on.

**An object that is there and that the copy has no record of ends the copy.** The destination's answer `already_exists` carries nothing about the object: not its bytes and not a digest. So it counts as copied only when `log-copy.json` or `log-copy.sending` says that the copy was sending that object. For any other, the job sends nothing more and raises `audit-log-copy-diverged` with the reason `destination_object_unknown` and the object's path. It does the same, with the reason `digest_mismatch`, when the destination answers with another tag than the object's. The stop is recorded in `log-copy.sending`: each later run raises the alert again and sends nothing, until `log-copy.json` is removed.

The copy goes on by itself after a crash, a lost lease or a send with no answer, because the object is recorded before it goes. A state of an earlier release is taken over: what the checkpoint it was sending towards covers counts as sent, and until the next complete copy so does a segment or quarantine object that is there.

| Why the copy stopped | What to check | How to go on |
|---|---|---|
| Another log copies to the same bucket and prefix, or folder | The destination settings of each node | Give each log a place of its own |
| `log-copy.json` is gone or older than the destination: removed, restored from a system backup, or a node that was reinstalled and kept its log | Verify the copy that is there | [Give the copy another destination](#give-the-copy-another-destination) |
| The destination was used before, for example after a switch back to an earlier driver | Which log it holds | The same |
| `digest_mismatch`: the destination took other bytes than were sent | The destination and its driver | The same |
| `destination_checkpoint_absent`: the destination was set to an empty or another one with `log-copy.json` kept | The destination setting; which place holds the copy | Set the earlier destination again and start from step 2 below, or give the copy a new, empty one |

#### Give the copy another destination

An empty destination is an empty folder, or for a bucket a new prefix inside what the role may write: a lock does not let you empty the old one. Keep what is there.

1. Verify the copy that is there.
2. Stop exporter@. Stop it first: a copy under way writes `log-copy.json` again.
3. Remove `log-copy.json`.
4. Set the new, empty destination, and restart the unit of its driver.
5. Start exporter@.

On a board with the S3 driver:

```sh
systemctl stop sluis-exporter@dev
rm -f /var/lib/sluis-state/dev/exporter/log-copy.json
# set SLUIS_LOG_COPY_PREFIX in /etc/sluis/log-copy-s3-dev.env to a new prefix
systemctl restart sluis-drv-exporter-s3-copy@dev
systemctl start sluis-exporter@dev
```

The job logs these alerts:

| Alert | Meaning | What to do |
|---|---|---|
| `audit-log-copy-stale` | The last complete copy is older than two intervals | Look for the failure before it |
| `audit-log-copy-failed` | A copy did not finish; it is tried again, later after each failure | `destination_refused` and `destination_unavailable` are the destination's; `source_unavailable` and `source_broken` are the log's |
| `audit-log-copy-diverged` | The source is not the log that was copied, grown, or the destination holds an object that the copy has no record of (`destination_object_unknown`) took other bytes than were sent (`digest_mismatch`), or does not hold the checkpoint recorded as copied (`destination_checkpoint_absent`) | Keep both. Find out why, as above. To go on, [give the copy another destination](#give-the-copy-another-destination) |
| `audit-log-copy-unverified` | No checkpoint was recorded as copied, and the destination already held objects that the copy was sending; or the question about the copied checkpoint had got no answer before | Verify the copy |

To verify a copy, run [`sluis audit verify`](/reference/cli/) on the directory of one log in it, with the log's verifier key. A copy has no `checkpoint` pointer, so the verifier takes the largest checkpoint.

## Open an archive without sluis

1. Read the three lines, and find the recipient with the label of your pair.
2. Unwrap the archive key with the steps of [the wrap for a pair](#the-wrap-for-a-pair).
3. Check the HMAC of the header.
4. Open the chunks in order and write the pieces to a file. Stop at the first one that does not open, and check that the last one says so.
5. Read the file with `tar`, and compare `sha384sum` of each `.jsonl` with the manifest.

`kits/conformance/backup/archive_test.go` does this in Go with nothing of sluis and nothing but the standard library.

## Vectors

`kits/conformance/backup/` has the vectors: whole archives, and refused ones that are parts of them put together. The second implementation, in Go, makes them and reads them; the Rust library reads the same ones, makes the same tar from the same state, and has one archive of its own among them, which Go opens. Each refusal has a name, and each of these faults has a vector:

- cut off before, between and inside chunks; chunks missing, swapped or repeated; a chunk or all the chunks of another archive; a changed nonce, byte or tag; bytes after the end;
- a changed salt, boundary, recipient, wrap, ephemeral key or MAC; another key; a header that is not canonical or is outside its bounds; another version;
- of the wrap for a pair: a changed half of `enc`, a changed `wrapped`, a part of another length, a label with another spelling, and a wrap for another pair or another boundary;
- a recipient with the method of an earlier build, alone and beside a pair;
- by a writer who holds the archive key: a manifest with a wrong count, size, digest, boundary, recipient or version, one without `read_until` or with one that is not a time, a `read_until` earlier than `created_at` (refused as `read-window`), one that is not canonical, files that are not the manifest's, a tar with another spelling, and items that are not sorted, not canonical, or of another kind or boundary.
