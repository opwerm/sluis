# 0062 — A revocation declaration reaches `key@` through one admin path per runtime, and no `signer` relays it

**Status:** Accepted; partly superseded by 0071
**Date:** 2026-11-30

Proposal: [issue #1361](https://github.com/truvity/sluis/issues/1361).

> **Superseded (in part) by [0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/).** Configuration is no longer signed. 0071 replaces "The authority stays the publisher's signature" and the publisher's signature as "the authority" in the Context: the authority of a declaration is the path that carries it (the source's write path, or root on the node), and key@ checks no signature. One admin path per runtime and no relay by a `signer` stand.

## Context

[0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-declaration) says that a revocation declaration reaches `key@` on its admin socket, which only root on the node reaches, and that "the `signer` of any node may relay the same bytes". The relay by the operator command is built ([REQ-KEYS-090](/requirements/keys/#REQ-KEYS-090)); the relay by a `signer` is planned, and 0041 counts it as production-blocking. [0006](/decisions/0006-keys-and-sealing/) restates the same relay.

0041 does not say how a declaration reaches a `signer`, nor how a `signer` reaches `key@`. Today `key@` serves `Revoke` only on its admin socket, outside the actor call graph, and no `signer` holds a path to it. Building the relay means opening one of those two paths. The relay exists for one case: the owner of the key is down, and the operator must still reach a `key@` that takes the declaration. Any node's `key@` already takes a declaration for another node's key (0041, "The declaration"), so what the operator needs is a way to reach some `key@`, not a second carrier.

This record partly supersedes 0041 and 0006. The parts it replaces:

- In 0041, "The declaration": the clause "so the `signer` of any node may relay the same bytes".
- In 0041, "The token-signing key": "and the `signer` of any node" in the bullet on who may relay, and "Planned: the relay by the `signer` of any node".
- In 0041, "The tighten-only record": "and the `signer` of any node may relay it when the owner is down".
- In 0041, "Built and planned", and the production-blocking line of its Follow-ups: the relay by any node's `signer`.
- In 0006, "Any node's `signer`, and the operator, may revoke any node's key": "and a `signer` may relay it when the owner is down".

Everything else in 0041 and 0006 stands: only a person declares, the publisher's signature is the authority, and any node's `key@` takes a declaration for any node's key.

The maintainer chose option B of question Q36 on 2026-11-30.

## Decision

- **No `signer` relays a declaration.** A declaration reaches `key@` only on the admin socket of `key@`, delivered by `sluis key revoke`. `signer` has no path to that socket and never carries a declaration.
- **A person reaches the admin socket of `key@` through one admin path per runtime,** and each is the path an operator of that runtime already holds:
  - **Bare metal and boards:** a root shell on any node, as today ([REQ-KEYS-090](/requirements/keys/#REQ-KEYS-090)). The socket is `<run-dir>/admin.sock`, which only root on the node reaches.
  - **Kubernetes:** `kubectl exec` into the `key@` pod, to run `sluis key revoke` against the socket that already exists there. Who may exec into that pod is the cluster's access control; the socket is not exposed outside the pod.
  - **Serverless:** a direct admin invoke of the `key@` function under an operator role. The invoke carries the declaration bytes to the same handler the socket serves; the right to invoke is the cloud's access control, and no public route reaches it.
- **The owner being down changes nothing.** The operator takes the admin path to any other node's `key@`, which takes the declaration for the down node's key, as 0041 says.
- **The authority stays the publisher's signature.** Each admin path only carries the bytes. The path decides who can deliver, never what is revoked.

## Consequences

- The production-blocking relay item of 0041 is gone. What a production installation needs instead is the admin path of its runtime, built with the runtime: the Kubernetes one with the `key@` pod, the serverless one with the `key@` function.
- No new socket, endpoint or call is added to `signer`, `entry` or the actor call graph, so the call graph keeps no edge into `Revoke`.
- An operator needs the runtime's own admin access (root on a node, exec into a pod, invoke on a function) during an incident. That access is held anyway to run the installation; its loss is a loss of the installation's administration, not a loss of revocation alone.
- Requirements: [REQ-KEYS-261](/requirements/keys/#REQ-KEYS-261) (the relay by a `signer`) is withdrawn and superseded by [REQ-KEYS-280](/requirements/keys/#REQ-KEYS-280) (Kubernetes) and [REQ-KEYS-281](/requirements/keys/#REQ-KEYS-281) (serverless). REQ-KEYS-090 stays the bare-metal and board path.

## Roads not taken

- **A: a public revocation endpoint through `entry`, then `signer`, then `key@`.** It opens a path from the internet into `Revoke`, where today none exists, so every bug on that path becomes a way to stop sign-in or to probe the key plan, for a case the runtime's own admin access already covers.
- **C: a root-only admin socket on `signer`, which forwards to `key@`.** It adds a second admin socket and a `signer` edge into `Revoke` that only repeats what the admin socket of `key@` already does; root on the node reaches that socket directly.

## Follow-ups

- The Kubernetes admin path, with the `key@` pod ([#1802](https://github.com/truvity/sluis/issues/1802)).
- The serverless admin invoke, with the `key@` function ([#1791](https://github.com/truvity/sluis/issues/1791)).
