# 0102 — The restore command opens the recovery file that ritueel makes, as a named exception

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-27

Proposal: [issue #1015](https://github.com/truvity/sluis/issues/1015).

## Context

The backup recovery key opens the backups when every board and every card is lost. With [0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/) it is a pair of an ML-KEM-1024 key and a P-384 key. sluis does not make the pair. An operator needs a program that makes it, and a file that keeps both private halves under a passphrase.

[ritueel](https://github.com/opwerm/ritueel) has both. It makes such a pair in software, and a pair for each root card. Its file for the software pair is specified and has test vectors ([the form](https://github.com/opwerm/ritueel/blob/main/docs/reference/recovery-software.md)). It is a file of the format `age` with one passphrase.

`age` uses scrypt, ChaCha20-Poly1305, HKDF-SHA-256 and HMAC-SHA-256. The first two are outside the approved set of [0006](/decisions/0006-keys-and-sealing/#algorithms), so `store restore prepare` refuses such a file today. It opens a P-384 key in a PKCS#8 file that is locked with PBKDF2 and AES-256-CBC, and nothing else.

## Decision

- **`store restore prepare` opens ritueel's file `recovery-software.age`, version 1.** This is a named exception to the approved set.
- **The exception is for this file and this command only.** scrypt and ChaCha20-Poly1305 are used to open it and for nothing else. Nothing that sluis stores, sends or signs uses them. The reader is in the program `store`, because `prepare` is a command of it, but only `prepare` calls it, on the operator's machine. The running service never does, and `plan` and `apply`, which run on a node, refuse the file. sluis never writes this format.
- **What the file protects does not change.** The wraps and the archives stay in the approved set. The exception is about how an operator keeps one private key outside the installation.

### What is accepted

- **Exactly ritueel's form:** one recipient of the type `scrypt`, a work factor from 18 to 22, at most 8 KiB, not armoured. Any other `age` file is refused, also one that `age` itself would open.
- **The whole file is checked before a key is used:** the authentication of the header, then every part of the content and its end, then the members of the content and their lengths. The two public halves are computed from the private ones and must be those in the file.
- **The pair must be a recipient of the archive.** The command compares the label of the pair and shows it, so that a person can compare it with the label that ritueel printed.
- **The passphrase is asked for on the terminal only,** as for the locked file of today.
- **The cost is judged first.** scrypt needs 256 MiB of memory at a work factor of 18 and 4 GiB at 22. The command says so and stops when the machine cannot give it, before it asks for the passphrase.

### How it is built

- **The primitives come from AWS-LC,** which sluis links already: scrypt through `aws-lc-sys`, the others through `aws-lc-rs`. No new crypto library enters.
- **sluis has its own small reader** and does not use the Rust crate `age` (the reason is under "Roads not taken"). The file needs one of the format's many ways only.
- **The call of scrypt is one unsafe block in one file,** and no pointer leaves it.
- **It is tested** with ritueel's vectors, with the public test files of `age`, above all those that must be refused, by opening the same file with atoom's program, and with a fuzz test.

### The locked PKCS#8 file

- **It stays as long as sluis opens the older form of a wrap,** because it holds a P-384 key alone. The version that refuses the older form ([0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/#moving-an-installation)) refuses this file too.

## Consequences

- An operator has one file for the software pair, and the program that makes it also checks it and reads it back.
- Guessing the passphrase costs memory as well as time, so it is harder than with PBKDF2. The passphrase stays the only protection of the file.
- An installation that wants a recovery key in software needs ritueel to make it.
- "Everything stays within the approved set" has one more exception. A FIPS build, if one is ever made, has to leave this reader out and needs another way to hold the recovery key.
- sluis has to follow a new version of ritueel's file. ritueel keeps version 1 readable, and sluis does too as long as a recovery key in this form can exist.
- [REQ-BACKUP](/requirements/backup/) and [REQ-KEYS](/requirements/keys/) get rows for the accepted form, its limits and the refusal of everything else when it is built.

## Roads not taken

- **ritueel writes a second file: PKCS#8 with PBES2.** No exception would be needed, and OpenSSL 3.5 opens both halves. But one pair would have two private files to keep and to test, a passphrase would be cheaper to guess, and AES-CBC does not notice a changed file by itself.
- **The operator opens the file with another program and gives sluis the open key.** The private key would stand unlocked in a file or a pipe.
- **A general reader for `age`.** It would bring X25519 and other ways to lock a file that nobody needs here. Each is one more thing to test.
- **The Rust crate `age`.** It is maintained (0.13.0 of 2026-12-01). But it always brings the crate `ml-kem`, which [0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/#algorithms) refuses because nobody has audited it, and a second set of crypto libraries beside AWS-LC, X25519 and P-256 among them (read in its `Cargo.toml` on 2026-12-27).

## Follow-ups

- The reader, its requirements and its tests: planned with the restore for a pair, before stage 7 of the [roadmap](/roadmap/).
- A step that takes in the public file of a pair and shows the SHA-256 of the file and the label of the pair: planned with it.
- The pair of a root card: its ML-KEM half is on paper only and its P-384 half is in the card, so `prepare` has to ask for both. Planned; it is no part of this exception.
