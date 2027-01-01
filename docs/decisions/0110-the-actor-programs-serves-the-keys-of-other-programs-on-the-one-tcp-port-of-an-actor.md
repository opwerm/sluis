# 0110 — The actor `programs` serves the keys of other programs, on the one TCP port that an actor has on a board

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-29

Proposal: [issue #2117](https://github.com/truvity/sluis/issues/2117).

> **Amended 2026-12-30.** systemd opens the port now and hands it over ([The port of programs](/runtimes/bare-metal/#the-port-of-programs)). Under "The port": "can connect to nobody" holds for a connection that the unit opens itself. It can turn one that it was given into one to another address, so the port has a list of the hosts that it talks with, and loopback and the addresses of the board stay out of it. The firewall and this list name hosts, so a `NetworkPolicy` of the cluster has to name the pods. One ServiceAccount may have 16 connections with an accepted call, one address 64, and all together 128. A connection without an accepted token has 10 seconds. Of the refusals over a limit one a minute is recorded for each identity and each limit, and a record that fails takes no minute. Under "Follow-ups": systemd hands the port over now. `programs` still refuses every boundary but a development one, no longer for its network but until the gate for real data on a board is passed ([REQ-DEPLOY-047](/requirements/deploy/#REQ-DEPLOY-047)).

## Context

[0093](/decisions/0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them/) decides that sluis keeps keys for other programs, and that a work actor of its own serves them over TLS. It leaves the name of the actor, its configuration, its answers and its limits to be written before it is built. This record writes them.

One rule stands in the way. [0003](/decisions/0003-units-transports-and-fusion/#listeners) says that no actor has a TCP listener on a board. `entry` needs none, because a connector in front of it brings the requests to its socket. The programs of 0093 run beside the boards, for example in a cluster, and they must reach their key when the internet and that connector are away.

## Decision

### The actor

- **The actor is named `programs`.** It is written in Go, because `exchange` has the check of these tokens in Go, and two copies in two languages would drift apart.
- **It serves `Seal`, `Open` and `Capabilities` of atoom's seal contract** and refuses every other call of it.
- **It holds no key of its own, but every opened key passes through its memory.** So it hardens itself before anything else, as `key@` does, compresses no answer, and clears each value after the answer.

### The port

- **`programs` has a TCP listener on a board. It is the one exception to 0003,** and only an installation that names a program in its configuration has it. The actor is in a package of its own, `sluis-programs`, so a board without it does not have the program.
- **systemd opens the port and hands it over.** The unit has no network of its own: it answers those who connect and can connect to nobody.
- **The firewall of the board opens the port for the declared hosts only.** The address of a caller says which host it comes from, never which program it is.
- **Open connections are capped for each source address,** and one over the cap is closed at once, so that one host cannot keep out the others.
- **TLS is version 1.3.** The certificate comes from outside sluis. A board that finds it not valid yet, as after a power cut with a wrong clock, tries again without end.

### Who asks

- **Two kinds of configuration.** `ProgramTrust` names the clusters whose tokens are taken, with their public keys and one audience. `ProgramKeys` names a program, its keys, and which ServiceAccount may open and which may seal each of them.
- **The keys of a cluster stand in the configuration and are never fetched.** The audience may not be one that `ExchangeTrust` takes, so that a token for one door is no token for the other.
- **The rules for the token are those of [0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/):** one audience and no second, an hour at most, bound to a pod. It may be shown more than once.
- **`policy` decides on all keys of a call at once,** with the actions `program.open` and `program.seal`. The shipped rule allows what `ProgramKeys` lists. A rule of the operator can forbid more.
- **The sealed grant names the keys,** and never a tenant or a KV store beside them.

### The key

- **A key is named `<program>.<key>`.** Each part has 1 to 32 of the characters `a-z`, `0-9`, `-` and `_`, and is not `-` alone.
- **`key@` binds a value to its full address:** the name of the key and a SHA-384 over all parts of the address that the program gives, each with its length. `key@` reads the name from that address, so the key that was allowed, the key that is used and the address that is bound are one text.

### The answers

A program built with atoom's library stops when it is refused and waits when the service is not ready. So the two must never be confused.

- **What is not loaded, not reached or not recorded is `unavailable`,** with one word that says why: `starting`, `keys`, `locked`, `store`, `key`, `policy`, `wrap` or `record`. `wrap` is a board that has no copy of the key yet, because it is new.
- **`permission_denied` is final:** the program may not use the key, or the value does not open at this address.
- **An `Open` is all or none.** One key that is not allowed refuses the call.
- **Every use of a key and every refusal is recorded before its answer.** A caller without a good token is counted and logged with a limit, and not recorded, because anybody who reaches the port could fill the log. For the same reason a call that has to wait before anything was decided is only logged, and of the refusals over a limit one a minute is recorded for each identity, with the number of the others.

### The limits

One request has at most 64 KiB and 64 values. One identity may make 60 calls a minute, 10 at once. All of them together have at most 100 calls at once, so that no number of callers takes the memory of the actor.

### What this changes

- **0003, in one point:** "No actor has a TCP listener on a board" has the exception above.

## Consequences

- A board has a second port that is open to other machines, beside the port between the boards. It parses input before it knows who sends it.
- A flaw in `programs` can reach the keys of the programs, for as long as it lasts. It cannot reach a key of sluis itself, and the unit cannot send what it finds to anywhere but the caller.
- A right that is taken back stops the next call. What a program has opened before, it keeps, so a stolen identity is answered with new keys.
- A restore of a backup that is older than a key loses that key. A program keeps its old way until a backup holds the new key.

## Roads not taken

- **Through `entry`.** Reading a disk would then depend on the connector and on the internet, and the actor that parses the public's input would see the keys of programs.
- **A relay in front that ends TLS and forwards to a socket.** It would see every opened key as well, and be one more program to trust.
- **`programs` binds the port itself.** It would need a network, and a flaw in it could then send keys to anybody.
- **Client certificates in place of tokens.** Somebody must issue and renew them for each program, and a cluster gives out its tokens by itself.
- **One kind of configuration in place of two.** The clusters are trusted by whoever runs the boards, and the keys belong to a program. They change at other times and are read by other people.
- **An own word for every cause in a refusal.** It would tell a caller which part of its guess was right.

## Follow-ups

- The rows [REQ-KEYS-306](/requirements/keys/#REQ-KEYS-306) to [REQ-KEYS-330](/requirements/keys/#REQ-KEYS-330) say what is tested ([#2117](https://github.com/truvity/sluis/issues/2117)).
- Until atoom's listener takes a port that is handed over, `programs` binds its port itself and its unit has a network. So it refuses to start unless the boundary is a development one, and holds no real key ([#2117](https://github.com/truvity/sluis/issues/2117)).
- The cap on open connections for each source address waits for the same change ([#2117](https://github.com/truvity/sluis/issues/2117)).
- The local installation does not run `programs`: no cluster whose tokens it could check belongs to it ([#2117](https://github.com/truvity/sluis/issues/2117)).
- The memory of the unit is measured on a board, and its limit follows ([#2117](https://github.com/truvity/sluis/issues/2117)).
- Open, from 0093: how a person's tool proves who it acts for ([#2117](https://github.com/truvity/sluis/issues/2117)).
