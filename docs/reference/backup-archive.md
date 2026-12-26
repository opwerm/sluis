---
title: Backup archive
description: "The byte format of a backup archive: the header with the wrapped key, the encrypted chunks, the tar, the manifest, the items, and how to open one without sluis."
status: partial
sidebar:
  order: 9
---

A backup archive is one file: a tar of a manifest and one file for each backed-up kind, encrypted as a whole under a key made for that archive ([0010](/decisions/0010-backup-and-recovery/)). This page is the format, version 1. It is written so that a tool outside sluis can open an archive once it has one recipient's private key ([REQ-BACKUP-006](/requirements/backup/#REQ-BACKUP-006)).

**Built:** the format as a library, `kits/rust/sluis-backup`, which writes, reads and checks an archive, [the vectors](#vectors), and [the backup job](#the-backup-job) of exporter@, which writes to the directory of its blob driver, or to a bucket with the [S3 blob driver](/runtimes/bare-metal/#backups-to-a-bucket) (not yet run on a board), [`store restore plan`](/reference/cli/#store-restore-plan), which checks an archive against a target, and [`store restore apply`](/reference/cli/#store-restore-apply), which writes it. **Planned:** the wrap for the keys of a cloud or a card. The paths on this page are in the v2 source and come with the next release.

## At a glance

```text
sluis-backup-archive/v1\n
{"boundary":…,"recipients":[…],"salt":…}\n        the header, in clear
<HMAC-SHA384 of the two lines above, in base64>\n
chunk 0 | chunk 1 | … | the last chunk            nonce (12) | ciphertext (1 to 65536) | tag (16)
```

- **The JSON is canonical** ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) everywhere: the header, the manifest and every item. A reader refuses any other spelling, an unknown field and a field twice, so that two readers never see two things in one archive.
- **Bytes in JSON are standard base64 with padding,** a digest is SHA-384 in lower-case hex, a 64-bit number of an item is a string, and a time is RFC 3339 in UTC with a `Z` and no fraction, or one of 3, 6 or 9 digits that does not end in `000`. This is the standard Protobuf JSON mapping.
- **The algorithms are the approved set** ([0006](/decisions/0006-keys-and-sealing/#algorithms)): AES-256-GCM, HKDF-SHA384, HMAC-SHA384, SHA-384, ECDH P-384 and AES key wrap. The construction is that of `age` (a wrapped file key, a MAC over the header, a chunked payload) with these algorithms in place of its own, which are not approved.

## The header

| Field | Meaning | Bounds |
|---|---|---|
| `boundary` | The boundary the archive was taken from | One part of an address |
| `recipients` | The archive key, wrapped once for each recipient | 1 to 16, none twice |
| `recipients[].method` | How the key was wrapped | 1 to 64 letters, digits and hyphens |
| `recipients[].recipient` | The [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint (SHA-256) of the recipient's public key | 43 characters |
| `recipients[].enc` | What the sender adds for the recipient; empty when the method has nothing | At most 1024 bytes |
| `recipients[].wrapped` | The wrapped key | 1 to 1024 bytes |
| `salt` | The salt of the key derivation, random for each archive | 32 bytes |

- **The header is at most 64 KiB.**
- **It is in clear.** Whoever holds an archive sees the name of the boundary and which public keys can open it, and nothing else.
- **A reader passes over a recipient whose method it does not know,** so a later kind of key is a new method and not a new version of the format.
- **The third line authenticates the first two,** newlines included, with HMAC-SHA384 under a key made from the archive key. A recipient that is added, removed or changed by someone without the archive key is refused. It also binds the archive to one key: an archive whose wraps hold two different keys opens with one of them at most.

### The keys

The archive key is 32 random bytes, made for one archive and used for no other. Two keys are derived from it with HKDF-SHA384, with the header's `salt`:

| Key | Info | Length |
|---|---|---|
| Of the header's HMAC | `sluis-backup-archive/v1 header` | 48 bytes |
| Of the chunks, AES-256-GCM | `sluis-backup-archive/v1 payload` | 32 bytes |

### The wrap for a P-384 key

The method `ECDH-P384-HKDF-SHA384-A256KW` is the scheme in which key@ wraps a data key ([0006](/decisions/0006-keys-and-sealing/#datakeywrap)):

1. `enc` is the public key of an ephemeral P-384 key pair, made for this wrap: a SEC 1 uncompressed point, 97 bytes. The shared secret is the ECDH of it with the recipient's key.
2. The key-encryption key is HKDF-SHA384 of the shared secret, 32 bytes, with an empty salt and this info: `sluis-wrap-v1`, the boundary, `-` (no tenant), `backup-archive`, the number 1 as 4 bytes, and the recipient's thumbprint. Each text stands behind its length in 2 bytes, and all numbers are big-endian. The first text has no length.
3. `wrapped` is the archive key under AES key wrap ([RFC 3394](https://www.rfc-editor.org/rfc/rfc3394)), 40 bytes.

Only the public key is needed to wrap. To open, only step 1 needs the private key, so it stays in its card or its cloud key store. A key that is wrapped for one more recipient later stands beside the archive and not in it: an archive is never changed after it was written.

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
| `recipients` | The thumbprints of the header's recipients, in its order |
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
- **When it is due.** The file `job-state.json` in exporter@'s state directory says when the last stored archive was begun, and which archive is not finished yet. No stored kind holds either. If the file is lost, the job makes one archive more. The file does not know when you change the destination: ask for a run then.
- **One at a time.** A run holds the lease `exporter/backup` and renews it. A renewal that fails stops the run.
- **Reading.** Values, then data key wraps, then revocations and deletions. The tenants of a kind come from `ListTenants`, and are asked for again at the end.
- **Writing.** The archive is sealed in the state directory and created through the `blob` port. The port answers with the SHA-384 of the bytes it was given, which must be the archive's. Then the job writes `backup.completed`. A run that dies on the way is finished by the next one. If the job dies between the fact and the state file, the fact is said twice, with the same archive id and digest.
- **A send with no answer.** The sealed file stays in the state directory and is sent again under the same name, also after a restart. `already_exists` then means that it is stored: the name has 16 random hex digits and only this job sends to it. No new archive is made meanwhile. A file that is older than the interval is still sent, because it may already be stored and needs its `backup.completed`; a new run follows at once. A file that is gone or changed is not sent, and the run is `interrupted`.
- **What this does not prove.** Nothing reads the object later, so damage at the destination after the write is not seen by the job. A restore or a drill finds it.
- **Failures.** `backup.failed` carries one of: `plan_invalid`, `store_unavailable`, `read_unstable`, `lease_lost`, `too_large`, `seal_failed`, `local_io`, `destination_unavailable`, `destination_refused`, `digest_mismatch`, `interrupted`. A send with no answer is one `destination_unavailable` for each try; the same archive id may be followed by `backup.completed`. The next scheduled run or send waits 5 minutes, or the interval if that is shorter. Each further failure in a row doubles the wait, up to the interval. A success ends the doubling, and so does a restart of exporter@. After you fix a cause, ask for a run instead of waiting.
- **The size bound.** The `blob` port carries an object in one message, so an archive is at most **8 MiB**. A larger one fails with `too_large`. Larger archives need streaming.
- **Run now.** `SIGUSR1` to the exporter process asks for a run. Only root and exporter@'s own user can send it.

## Open an archive without sluis

1. Read the three lines, and find the recipient with your key's thumbprint.
2. Do the ECDH in the key store, derive the key-encryption key, and unwrap the archive key.
3. Check the HMAC of the header.
4. Open the chunks in order and write the pieces to a file. Stop at the first one that does not open, and check that the last one says so.
5. Read the file with `tar`, and compare `sha384sum` of each `.jsonl` with the manifest.

`kits/conformance/backup/archive_test.go` does this in Go with nothing of sluis: the standard library and one function for the AES key wrap.

## Vectors

`kits/conformance/backup/` has the vectors: whole archives, and refused ones that are parts of them put together. The second implementation, in Go, makes them and reads them; the Rust library reads the same ones, makes the same tar from the same state, and has one archive of its own among them, which Go opens. Each refusal has a name, and each of these faults has a vector:

- cut off before, between and inside chunks; chunks missing, swapped or repeated; a chunk or all the chunks of another archive; a changed nonce, byte or tag; bytes after the end;
- a changed salt, boundary, recipient, wrap, ephemeral key or MAC; another key; a header that is not canonical or is outside its bounds; another version;
- by a writer who holds the archive key: a manifest with a wrong count, size, digest, boundary, recipient or version, one without `read_until` or with one that is not a time, a `read_until` earlier than `created_at` (refused as `read-window`), one that is not canonical, files that are not the manifest's, a tar with another spelling, and items that are not sorted, not canonical, or of another kind or boundary.
