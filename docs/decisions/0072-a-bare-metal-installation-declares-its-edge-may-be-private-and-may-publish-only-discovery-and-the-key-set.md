# 0072 — A bare-metal installation declares its edge, may be private, and may publish only the discovery document and the key set

**Status:** Accepted
**Date:** 2026-12-19

Proposal: [issue #2112](https://github.com/truvity/sluis/issues/2112).

> **Amended 2027-01-01 by [0117](/decisions/0117-programs-on-the-own-network-reach-the-token-endpoint-through-a-forwarder-on-each-board/).** Under "Decision": an installation that declares the Cloudflare edge may also run a forwarder for its own network, on a socket of its own.

## Context

[0011](/decisions/0011-runtimes-and-installations/#the-cloudflare-edge) says that every production installation sits behind the Cloudflare edge, and that the boards installation needs a Cloudflare account for its tunnel. [0044](/decisions/0044-sluis-is-a-core-and-add-ons/) says that a board installation has no Cloudflare dependency and that the core holds no vendor credential. Both cannot hold.

[0061](/decisions/0061-the-boundary-declares-its-edge-and-entry-takes-the-client-address-from-it/) already lets a boundary declare its `edge` as `cloudflare` or `forwarder`, and `entry` takes the client address from that.

A cloud that trusts sluis through OpenID Connect federation fetches the discovery document and the key set over the public internet. A private installation that signs in to such a cloud needs those two documents to be public, and nothing else.

## Decision

- **A bare-metal installation serves production through the edge its boundary declares** ([0061](/decisions/0061-the-boundary-declares-its-edge-and-entry-takes-the-client-address-from-it/)). With `cloudflare`, `cloudflared` is the edge. With `forwarder`, an HTTPS forwarder that the operator runs stands in front of `entry`, on a private or a public address.
- **A private installation may publish the discovery document and the key set alone,** through any public path that forwards those two and nothing else. The issuer is one URL: a verifier on the public side and a person on the private side see the same issuer.
- **Without the Cloudflare edge, the limits on requests are `entry`'s own** ([0036](/decisions/0036-volumetric-abuse/#inside-sluis)). There is no edge rule, bot protection or WAF in front.
- **Lambda and Kubernetes are unchanged.** They sit behind the Cloudflare edge as [0011](/decisions/0011-runtimes-and-installations/#the-cloudflare-edge) says.

## Consequences

- A bare-metal installation needs no Cloudflare account unless it declares `cloudflare`. 0044 and the runtimes agree again.
- An operator who publishes the installation on a public address without an edge carries the exposure that the edge would have taken.
- There are two ways to serve a bare-metal installation, and each needs its own documented setup.
- The boards scripts deploy `cloudflared` only for `cloudflare` ([REQ-DEPLOY-061](/requirements/deploy/#REQ-DEPLOY-061), which replaces REQ-DEPLOY-059).

## Roads not taken

- **Every production installation behind the Cloudflare edge.** It contradicts 0044 and puts one vendor in the path of every sign-in.
- **A private installation that publishes nothing.** A cloud that fetches the key set could not trust it.
- **A forwarder built into sluis.** It would be a second TLS server to build and keep, while `entry` stays socket-only and any standard forwarder does the job.

## Follow-ups

- The `edge` field of the `Boundary` ([#1896](https://github.com/truvity/sluis/issues/1896)).
- The boards deploy of `cloudflared` ([#1838](https://github.com/truvity/sluis/issues/1838)).
