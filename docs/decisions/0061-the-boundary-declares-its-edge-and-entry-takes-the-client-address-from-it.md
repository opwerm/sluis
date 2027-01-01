# 0061 — The `Boundary` declares its edge, and `entry` takes the client address from it

**Status:** Accepted
**Date:** 2026-11-30

Proposal: [issue #1896](https://github.com/truvity/sluis/issues/1896).

> **Amended 2027-01-01.** The mode follows the socket, not the boundary.
>
> **What changes.** With `edge: cloudflare`, `entry` of the identity front listens on a second Unix socket,
> `<boundary>-outside.sock`, beside the one it has. The derivation of the client address is a property of the socket a request came
> in on:
>
> | Socket | Who is admitted (kernel peer check) | Routes | Client address |
> | ------ | ----------------------------------- | ------ | -------------- |
> | `<boundary>.sock` | `harness-forwarder`, as before | all | the last `X-Forwarded-For` entry; `CF-Connecting-IP` is ignored |
> | `<boundary>-outside.sock` | `edge-connector` only | those the route table marks `outside` | `CF-Connecting-IP`; `X-Forwarded-For` is ignored |
>
> The second bullet of the Decision, "With `cloudflare`, the address is `CF-Connecting-IP` and `X-Forwarded-For` is ignored",
> is read as: **on the socket that admits the edge connector.** The same holds for `forwarder` and the first socket.
>
> **Why.** One installation can be reached two ways at once: by the edge from the internet, and by a forwarder at home. A mode
> for the whole boundary would make the home forwarder's requests carry an address in a header it does not write. It would also
> let whoever reaches that socket choose the address. Bound to the socket, each header is believed only from the one process that
> writes it, which the kernel names. That is the condition [0036](/decisions/0036-volumetric-abuse/#at-the-edge) already sets:
> the header is trusted because the entry point accepts the edge's traffic alone.
>
> **What stays.**
>
> - The field `Boundary.edge` with the values `cloudflare` and `forwarder`; no field reads as `forwarder`.
> - `sluis config check` warns when a production boundary declares no edge (REQ-SEC-025), and reads this field and no other.
> - On the forwarder's socket, a request with no usable address counts against its client only.
> - The limits by address and by user code (0036): the same items of the store for both sockets, so a second socket raises
>   none of them.
>
> **What changes besides, on the edge connector's socket.**
>
> - A request without exactly one usable `CF-Connecting-IP` is refused; it is not counted against its client only.
> - Each socket has its own limits per client, and its own for the clients that are not declared. A limit by client is so
>   counted once for each socket, and what arrives from the internet takes nothing from a client's limit at home.
> - One further limit per source address (IPv6 per /64), held in memory, is met before the route is looked for.
> - What no limit admitted and was refused, what a limit refused, and the public documents share audit records: the first ten
>   of a kind in a minute, then a number.
> - Its connections are bounded in number and in time, and a failed accept ends neither socket.
>
> **Also decided with it.**
>
> - The outside socket serves a fixed list of routes; a home-only path is answered as a path that does not exist.
> - `entry` reads `edge` when it starts. A change of the field takes effect at the next start of `entry`.
> - One process serves both sockets.
>
> **To confirm on a real tunnel, not checked yet:** that the edge replaces a `CF-Connecting-IP` which a visitor sent, and
> passes on one such header only. `entry` refuses a request with two.

## Context

[0036](/decisions/0036-volumetric-abuse/#at-the-edge) says that the address of a client comes from a source that the installation chooses: behind an edge that supplies the address in a header, that header; otherwise the last `X-Forwarded-For` entry, which the forwarder itself added. "An installation setting chooses the source, and the other header is ignored." It also says that a production installation on the internet declares its edge, and that `sluis config check` warns when it declares none ([REQ-SEC-025](/requirements/sec/#REQ-SEC-025)). The last `X-Forwarded-For` entry is built; the choice is planned, and no record says where the setting lives. This record amends 0036 with that place.

The address source is a fact of what stands in front of the boundary, not a bound on a rate. The same fact answers both questions: which header carries the client address, and whether an edge is declared at all.

The maintainer chose option B of question R1 on 2026-11-30.

## Decision

- **The config kind `Boundary` gains the field `edge`,** with the values `cloudflare` and `forwarder` ([0008](/decisions/0008-boundaries-and-tenants/)).
- **`entry` derives the client address from it.** With `cloudflare`, the address is `CF-Connecting-IP` and `X-Forwarded-For` is ignored. With `forwarder`, the address is the last `X-Forwarded-For` entry, as it is today, and `CF-Connecting-IP` is ignored. A request with no usable address in the header of its mode counts against its client only, as 0036 says.
- **A `Boundary` with no `edge` reads as `forwarder`,** which is the local installation and today's behaviour. `sluis config check` warns when a production installation's boundary on the internet has no `edge` (REQ-SEC-025); the warning reads this field and no other.
- **The header is trusted only because the entry point accepts the edge's traffic alone,** as 0036 says; declaring `cloudflare` on a boundary that others can reach directly is a configuration error that the documents of each shape warn about.

## Consequences

- One field answers both questions, so the warning and the source cannot disagree.
- `entry` reads `Boundary`, which it already may read; the rate bounds stay bounds.
- The code waits for the pull request that gives the operator a tenant of its own ([#2006](https://github.com/truvity/sluis/pull/2006)), which changes `Boundary` too. After it: the field, its schema and kind page, tests that the other header is ignored in each mode and that a request with no address counts per client only, and the documents of the edge rules per shape.
- Requirements: REQ-SEC-025, and the address rows of the rate limits ([#1896](https://github.com/truvity/sluis/issues/1896)).

## Roads not taken

- **A field of `RateBound` (option A).** The smallest change, since `entry` already reads it, but the source is a fact of the edge, not a bound, and the warning about a missing edge would read a rate document.
- **A new kind `Edge` (option C).** The cleanest separation, but a new kind with its schema, registry rows and page for one field that `Boundary` can hold.

## Follow-ups

- The field, the derivation in `entry` and the warning, after [#2006](https://github.com/truvity/sluis/pull/2006): [#1896](https://github.com/truvity/sluis/issues/1896).
