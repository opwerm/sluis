# 0095 — A person may keep a safe in sluis that sluis cannot open

**Status:** Proposed
**Layer:** add-on
**Date:** 2026-12-26

Proposal: [issue #909](https://github.com/truvity/sluis/issues/909).

## Context

sluis removes passwords where it can: a person or a program proves who they are and gets short-lived access. Some passwords stay, because an outside service offers nothing else. People keep them in a password manager. A tool that guards root keys, such as [ritueel](https://ritueel.id), has the same need for its backup: a place that keeps a file and cannot read it.

KV is the wrong place for both. sluis opens a KV secret for whoever policy allows ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)), so whoever takes over sluis can read it.

Two things make this possible now. A FIDO2 security key can compute a secret of 32 bytes for an application, the same one each time, which nobody can compute without the key (`hmac-secret`, in browsers the PRF extension). And password managers have shown that a second, random secret beside the password makes a stolen server copy useless.

## Decision

### What it is

- **A safe is a set of boxes that one person, or a few, can open. A box is one item:** a password, a note or a file. The person's device closes and opens every box. sluis keeps closed boxes and never has a key for one.
- **KV and everything else stay as they are.** sluis must read those to do its work.
- **It is an add-on.** No core actor needs it, and nothing in it is a way to sign in to sluis. sluis itself still has no passwords.
- **sluis's web pages cannot open a safe.** Whoever takes over sluis could change the page. The clients are signed releases: the command line first, then desktop and mobile applications.

### The keys

| Key | Where it is | What it does |
|---|---|---|
| Box key | Made for each version of a box, closed under the safe key | Closes the content **and the name** of the box |
| Safe key | Random, closed for the account key of each member | Opens the boxes of one safe |
| Account key | A key pair of the person; the private half is closed by each opener | Opens the person's safes; makes sharing possible |
| Signing key | A key pair of the person, closed in the same way | Signs what the person shares |
| Opener | A FIDO2 key, or a Secret Key with a password, or a code on paper | Opens the two private halves |

- **Each opener opens alone,** and gives a symmetric key by HKDF:
  - **A FIDO2 key (recommended):** the output of `hmac-secret`, with the PIN or fingerprint of the key always asked for.
  - **A Secret Key and a password:** the Secret Key is 256 random bits, made on the device and never sent. The password is stretched with PBKDF2 and joined with it. Without the Secret Key, guessing passwords against a copy from sluis is hopeless.
  - **A code on paper:** 256 random bits, for the day when every device is gone.
- **The credential of a FIDO2 key for the safe is not the one for sign-in,** and it belongs to a relying party that has no web pages. Otherwise a page of a sluis that was taken over could ask the key for the secret.
- **A box is bound to its safe, its id and its version.** A box that sluis moves or swaps does not open.
- **The algorithms are those of [0006](/decisions/0006-keys-and-sealing/#algorithms).** Every format carries a version.

### What sluis still sees

| sluis sees | sluis does not see |
|---|---|
| Who has a safe, and who shares with whom | Names of safes and boxes, addresses, user names |
| How many boxes there are, their size in steps, and when each changed | What is in a box |
| Which openers exist, and when a device fetched something | Which box was opened: the device has them all |

- **sluis seals the closed boxes once more,** as all personal data, so a stolen backup does not show the left column either.
- **sluis can hold back a box or give an old one.** The client remembers the newest state it saw and warns. A new device cannot know. An owner who must be sure keeps the last count and fingerprint elsewhere.

### Rules

- **A safe is not used before it has two openers, on two different things.** The client asks for two FIDO2 keys, or one and the paper.
- **All openers lost means that the content is lost.** Nobody at sluis can help, and the client says so before the first box is closed.
- **An opener that is lost or stolen is removed by a new account key,** and every safe key is closed again. This does not take back what a thief already copied.
- **Sharing closes the safe key for the other person's public key, signed by the one who shares.** Both compare a short fingerprint once, by another way than sluis, because sluis could hand out a wrong public key.
- **Taking a member out makes a new safe key** for everything written afterwards. What the member has already seen should be changed.
- **The device keeps a closed copy and works without sluis.** A password that repairs sluis must be readable when sluis is down.
- **A safe can be told to keep old versions,** so that no version is changed or deleted before its time. A backup uses this.
- **A small program opens an exported safe with one opener and no sluis.** The format is published with test vectors.
- **What is needed to restore sluis never lies only in sluis.** The client warns about it, and the guide for backups says where the other copy goes.

## Consequences

- Whoever takes over sluis, its boards or its backup gets closed boxes. They can delete them or hold them back.
- Whoever takes over a person's unlocked device can read everything that person can. No design of this kind prevents that.
- A person can lose everything for good. That is the price of a sluis that cannot read.
- sluis cannot search, check for weak passwords or reset anything. The client does it or nobody does.
- The clients are the large part: signed applications for each desktop and phone, filling in of forms, and updates for years. The server part is small.
- The audit log says that a safe was fetched or changed. It cannot say which password was read.

## Roads not taken

- **Passwords in KV, protected by policy.** sluis can open KV, so whoever takes it over can too.
- **Only a password, without a Secret Key.** People choose passwords that can be guessed, and a stolen copy can be tried without limit.
- **sluis or an operator can recover a safe.** Then sluis can also read it.
- **A web page that opens a safe.** The page comes from the server that must not be trusted.
- **One key for sign-in and for the safe.** One mistake in a page of sluis would give away the safe.
- **Only FIDO2 keys, no other opener.** Support on phones differs, and a person with one key and no paper loses everything.

## Follow-ups

- Open, and first: whether sluis builds this or runs an existing password manager beside it, with sign-in through sluis. Ready applications exist for every device. Their formats are not ours, and most still ask for a password ([#909](https://github.com/truvity/sluis/issues/909)).
- Open: the kind of the account key. A pair of P-384 with ML-KEM-1024 also protects shared safes against a later quantum computer. The openers are symmetric and need no change ([#909](https://github.com/truvity/sluis/issues/909)).
- Open: whether a person may name a helper who can open the safe after a waiting time ([#909](https://github.com/truvity/sluis/issues/909)).
- To measure: `hmac-secret` with a security key on current iOS and Android, over NFC and USB, from an application ([#909](https://github.com/truvity/sluis/issues/909)).
- The requirement rows, the threat model and the place on the roadmap come with the acceptance ([#909](https://github.com/truvity/sluis/issues/909)).
