---
title: How it works
description: Who asks sluis, what it checks, which key signs and what is written down, in one drawing, and which parts come from atoom.
status: partial
---

sluis gives short-lived tokens to people and to the AI agents they allow. Programs and CI jobs are planned. For each request it checks who asks, decides by reviewed rules, signs with a key that stays in its place, and writes down what it did.

sluis v2 is in test: it runs, but not yet for work you depend on. This page describes the design. [What works](/what-works/) says for each function whether it is released, in the next release or planned.

## The way of a request

<div class="drawing-beside">
<div class="drawing">
<img class="dark:sl-hidden" src="/drawings/way-of-a-request-light.svg" alt="The way of a request, drawn as a canal lock: who asks, four steps inside the lock, a short-lived token out, and the audit log below." width="360" />
<img class="light:sl-hidden" src="/drawings/way-of-a-request-dark.svg" alt="The way of a request, drawn as a canal lock: who asks, four steps inside the lock, a short-lived token out, and the audit log below." width="360" />
</div>
<div class="beside">

1. **Who asks.** A person in a browser, a program or a CI job (planned), or an operator with the command-line tool.
2. **What is checked.** `entry` is the door: it checks the form of every request and holds no key and no data. Requests from the internet have a separate entrance. Then sluis asks who the caller is. A person signs in at the identity provider you already have, through `signin`; sluis stores no passwords. A program shows a proof of who it is (planned), for example the token that its cluster gave it, and `exchange` checks the proof. Last, `policy` decides by one reviewed set of rules what this caller may get.
3. **Which key signs.** `signer` builds the token and `key@` signs it. The signing key stays on a key card, in a key service or, for tests, in a file. Only `key@` uses it.
4. **What goes out.** A short-lived token. Your cloud, your cluster or your application checks it with the public keys that sluis publishes, so no secret is shared with them.
5. **What is written down.** Each program hands a record of what it did to the audit log. The log is signed with a key of its own.

</div>
</div>

## Three families

Every part of sluis is a small program with one job. There are three families.

| Family | Programs | What they hold |
|---|---|---|
| Work | `entry`, `signin`, `exchange`, `policy`, `signer`, `console`, `kv`, `programs`, `ca` and the adapters | No stored credential |
| Data | `store@`, `exporter@` | The credentials of the storage and of the backup places |
| Keys | `key@` | The PIN of the key card, or the right to use the key service |

Only `store@`, `exporter@` and `key@` hold stored credentials. So an installation has a few credentials to protect, not one set for each program. A work program can only ask these three, and they check each call against rules that are generated from reviewed lists: which program may read or write which kind of data, and which program may use which key.

A name such as `store@prod` ends in the [boundary](/concepts/boundaries/) that the program serves.

## What comes from atoom

<div class="drawing-beside">
<div class="drawing">
<img class="dark:sl-hidden" src="/drawings/families-and-atoom-light.svg" alt="The work programs of sluis, the three holders under them, and under a water line the ports and drivers of atoom." width="360" />
<img class="light:sl-hidden" src="/drawings/families-and-atoom-dark.svg" alt="The work programs of sluis, the three holders under them, and under a water line the ports and drivers of atoom." width="360" />
</div>
<div class="beside">

sluis is built on [atoom](https://atoom.id/), a set of open-source libraries for Go and Rust. atoom has its own words for its parts. A **port** is a contract: what a store or a queue must do. A **driver** is one way to answer a port, for example with PostgreSQL. A **block** is a larger part, built only from ports and other blocks.

From atoom, sluis takes:

- seven ports: store, key, source, blob, transport, index and destination;
- the drivers behind these ports. The code of a driver is atoom's. sluis starts each driver in a small program of its own, which checks who calls;
- the state block, which runs inside `store@` and keeps records, settings and secrets under one set of rules;
- the contract of the seal block, for the keys that sluis gives to other programs. sluis uses the contract only, not the block.

sluis writes the rest itself: every program of the three families, the rules and the lists they are generated from, the sealing of stored keys inside `key@`, the backups of `exporter@`, and the packages.

The person who installs sluis chooses the driver behind each port. This is why one sluis fits several places: see [Where it runs](/where-it-runs/). atoom's own page about this is [sluis on atoom](https://atoom.id/used-by/sluis).

</div>
</div>

## Where sluis ends

| Project | What it does | Where it meets sluis |
|---|---|---|
| [audit](https://truvity.github.io/audit/) | Owns the audit log: its records, the writer, the witness, the indexer and the reader | sluis hands its records over through audit's library |
| [session](https://truvity.github.io/session/) | Signs people in to the websites behind your gateway, at the OpenID Connect issuer you already have, and keeps their tokens on the server | session is a client of an OpenID Connect issuer that accepts `private_key_jwt`; sluis can be one |
| [ritueel](https://ritueel.id/) | Holds the use of root keys | Keys for other programs belong to sluis; the use of a root key belongs to ritueel |

`signin`, the sign-in program inside sluis, is not session.

## What is not solved

sluis does not remove every risk. The [table of leftover risks](/architecture/deployment/#residual-risk) names what stays with you. No version of sluis v2 is ready for real use yet: it runs with test keys and test data. The [roadmap](/roadmap/) names the steps that remain.

## Read on

- [Where it runs](/where-it-runs/): the four places, and the state of each.
- [What works](/what-works/): the state of each function.
- [Architecture](/architecture/): the design in full.
