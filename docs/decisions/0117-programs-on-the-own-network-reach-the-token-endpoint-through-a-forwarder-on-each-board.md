# 0117 — Programs on the installation's own network reach the token endpoint through a forwarder on each board, on a third socket

**Status:** Accepted
**Layer:** core
**Date:** 2027-01-01

Proposal: [issue #776](https://github.com/truvity/sluis/issues/776).

## Context

An installation on boards behind the Cloudflare edge ([0072](/decisions/0072-a-bare-metal-installation-declares-its-edge-may-be-private-and-may-publish-only-discovery-and-the-key-set/), [0061](/decisions/0061-the-boundary-declares-its-edge-and-entry-takes-the-client-address-from-it/)) also has programs on its own network. They exchange a Kubernetes token ([0109](/decisions/0109-a-kubernetes-token-proves-a-workload-and-may-be-shown-more-than-once/)), fetch storage keys ([0107](/decisions/0107-storage-keys-for-r2-are-signed-by-sluis-from-one-key-per-service/)), and read the key set. Pages behind a sign-in proxy make their token calls from there too. None of this should stop when the line to the internet or the edge is away.

`entry` has no TCP listener ([0003](/decisions/0003-units-transports-and-fusion/#listeners)). So something in front of it must take these calls.

## Decision

### The door

- **An HTTPS forwarder on each board brings these calls to a third socket of `entry`.** The first socket and the edge connector's socket stay as they are.
- **The forwarder has a user of its own,** and `entry` serves on this socket only that user.
- **The socket serves three things:** `POST /token` (token exchange, refresh, authorization code), `GET /jwks` and `GET /credentials/<target>`. Every other path, method and grant is refused by `entry`. The forwarder keeps the same list, as a second lock and not as the control.
- **The forwarder can reach nothing else.** It gets its port already open, has no network of its own, and opens only this socket.
- **Only named sources of the network can connect** to its port.
- **The port of `programs` keeps key operations only** ([0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/)).
- **No program uses the door** before it is tested as the forwarder's user on a board, and before the gate for real data is passed ([REQ-DEPLOY-047](/requirements/deploy/#REQ-DEPLOY-047)). That gate is held by code, for this socket and for the edge connector's socket.

### Which board a program calls

- **Each board has its own name. There is no shared name and no floating address.**
- **A caller that can hold several boards holds all of them** and uses another one when a connection fails or the answer is 503.
- **The sign-in proxy holds all boards** as the endpoints of its token and key set backend, with a TCP health check. It checks each board's certificate against that board's name.
- **A program that takes one URL is given one board.** Programs are spread over the boards. When that board is out, the operator changes the URL. Such a program, an AWS SDK for example, has no second address.
- **A board that cannot serve closes the door.** A watchdog asks `sluis node can-serve`. After three answers "cannot" (exit 3) it stops the forwarder, and after two answers "can" it starts it. "Could not find out" (exit 1) changes nothing. So a caller sees a refused connection and not a slow failure. The watchdog runs where there are two boards or more.
- **A locked or switched-off board** needs nothing from the callers that hold several boards. It comes back by itself when it serves again.
- **A stolen board** is taken out of every list of callers and out of the name service at once, and gets no new certificate. The rest of the procedure for a stolen node ([0023](/decisions/0023-certificate-authorities/)) applies.

### The certificate

- **One certificate for each board, for that board's name only, living 30 days at most.**
- **The board renews it by itself,** with a new key each time, when half of the life is left. The forwarder then takes the new files.
- **Programs trust these names, and no other name, for sluis.** They verify against the installation's own root. No program skips verification, not even while a renewal fails.
- **On the first day the private certificate authority that the installation already has issues it,** under the same root, and renewal is automatic from that day.
- **Later `ca` issues it,** as a host certificate with the board's name ([0023](/decisions/0023-certificate-authorities/#leaf-profiles)). The board asks over its own socket, not through this door. Programs change nothing, because the root is the same. A host certificate lives seven days at most, so renewal is then daily.
- **The first authority is not retired** before another one issues and renews these certificates.
- **When renewal fails,** the old certificate goes on serving, the board tries again, and an alert fires after one day and again at 10 days left (at 3 days left for a certificate of seven). An expired certificate closes the door on that board, like any other reason that it cannot serve.

### A security fix of the forwarder

- **The forwarder is a released program, pinned by version and checksum.**
- **The operator learns of a fix in two ways:** from the releases and advisories of the project, which open a change of the pin by themselves, and from a weekly scan of the pinned binary for known weaknesses, its Go libraries included.
- **A serious fix that this setup can reach is on every board within 72 hours.** Others follow within 30 days.
- **One board first:** the new version runs the tests of the door there, and then goes to the others. The previous version stays on the board, and going back is a change of the pin.
- **If the fix cannot be applied in time, the door is closed.** People's sign-in through the edge goes on; programs on the network wait.

### Limits

Calls of programs come from few addresses, because a cluster's pods leave it under the address of their node. So a limit by address is a limit by node.

**The card is protected by a bound on signings, not on calls.** The bounds on calls only hold back a program that asks in a loop. The numbers for `/token` are the first ones: the test of the real pages, at the speed of a card, settles them before the first page uses the door, and a change of them needs no new record.

| What | Bound | Why |
|---|---|---|
| Signings of this socket that have started or wait, on one board | 30 | A card makes about six signatures a second and a person's tokens need two, so 30 are done in 10 seconds, which is as long as the signer waits. Refreshes of one token that arrive together share one signing and count once. Past the bound the answer is 429, and no code or refresh token is spent. |
| `/token`, one address | 10 a second, 100 at once | A sign-in proxy can send one refresh for each parallel request of a page, and several pages share the address of a node. A call costs a signature only after its client has proved itself. |
| `/token`, all sources of this socket | 20 a second, 128 at once | As many as the connections below. |
| `/credentials`, one address | 300 a minute | Programs ask once or twice an hour each. The limit of each service account (0107) holds too. |
| `/jwks`, one address | 600 a minute | It signs nothing and a verifier asks every few minutes. |
| Open requests of one address | 100 | The same number as its calls at once: a lower one would refuse what the line above allows. |
| Connections (128), their life, header size, records of refusals | as on the edge connector's socket | The same parser and the same memory. |
| A request without the caller's address | refused | A limit needs it. |

The address is the one that the forwarder writes; what the caller wrote is dropped. This socket's totals are its own, so a flood here leaves the other sockets their calls. The card is still one card: a busy door slows signing at the other.

## Consequences

- Programs on the network keep working when the edge or the line is away, as long as one board serves.
- **The forwarder sees in clear what passes it: Kubernetes tokens, client secrets, refresh tokens and storage keys,** and also codes and access tokens. Whoever takes it over holds them while it runs. It cannot sign, cannot open a sealed value and reaches no key of `programs`.
- **Keys for programs are not part of this.** [0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/) refused a relay that ends TLS in front of them, and that stands.
- **Secrets and certificates for programs are not covered.** This door does not give them out.
- A large program is added to every board, with its patches, its memory and its certificate.
- A program that takes one URL is not carried over to another board by itself.
- [0072](/decisions/0072-a-bare-metal-installation-declares-its-edge-may-be-private-and-may-publish-only-discovery-and-the-key-set/) is amended: an installation that declares the Cloudflare edge may also run a forwarder for its own network, on a socket of its own.

## The strongest argument against

A large program, made to serve anything, ends TLS where every one of these tokens and keys passes in clear, and strangers on the network reach it before anything is checked. `sluis` already serves TLS itself on one port. It could serve these calls there, and no forwarder would see anything.

**Answer.** That port belongs to the one actor that holds keys of programs. Token calls there would put the parsing of every token request beside those keys, need a weaker rule for which audience a token may have, and give one port two meanings. Pages with a sign-in proxy need an HTTPS front on the board in any case. With the forwarder the split stays: what it can lose is what passes through it, for as long as it is taken over. We accept that price, and hold it down with a user of its own, three routes, no network, few sources and a deadline for fixes. If no page needed the forwarder, this answer would be much weaker, and we would look again.

## Roads not taken

- **The token calls on the port of `programs`.** See above.
- **A floating address with one shared name.** A program with one URL would follow it. But every board would hold a key for the name that all callers use, a stolen board included, for up to the life of its certificate; one board would carry all the load; and it needs all boards on one network segment. We look again if an outage of a program with one URL starts to matter.
- **Names in the cluster that point to the boards.** Plain names do not check health, and a shared name has the same cost in certificates.
- **A gateway in the cluster as the one client of the boards.** It is a second program that sees every token and key, programs would trust its name instead of the boards', and programs outside the cluster would hang on the cluster.
- **The first socket for the forwarder.** That socket serves more than these three things.
- **These calls through the edge.** They would stop with the line, and every pod leaves the network under one address.
- **A certificate from a public authority.** Programs would need no root, but the names of the boards would be public for good, each board would need a right to change DNS, and renewal would need the internet; with a life of 30 days at most a long outage would close the door.

## Follow-ups

- The third socket, its routes, grants and bounds in `entry`, and the gate of REQ-DEPLOY-047 for it ([#776](https://github.com/truvity/sluis/issues/776)).
- `sluis node can-serve` checks the third socket, and the watchdog.
- Dated notes in 0061 and 0072.
- The certificate client of the board, and the move to `ca`.
- Test what the sign-in proxy does with several boards: health check, name check of each certificate, and the host name it sends.
- A list of boards for the programs that sluis ships.
