# 0105 — Root on a node can hold a person without a sign-in

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-28

Proposal: [issue #793](https://github.com/truvity/sluis/issues/793).

> **Amended 2026-12-28 by [0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/).** Under "Decision": the closed list of what `policy` allows root on a node has two calls more, to list the passkeys of a person and to remove one, and `sluis persons passkeys` and `remove-passkey` take `--local` too.

> **Amended 2026-12-29 by [0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/).** Under "Decision": the closed list also has `session.list`, for one call: root on a node reads at which programs a session of a person ended and whether each was told, with `sluis persons logouts --local`. The list of a person's sign-ins themselves is not on the socket.

> **Amended 2027-01-01 by [0116](/decisions/0116-a-passkey-is-added-only-in-a-window-that-root-on-a-node-opens/).** Under "Decision": the closed list of what `policy` allows root on a node also has opening and closing the window in which one person adds a passkey, and confirming that passkey. The commands are `sluis persons allow-passkey` and `confirm-passkey`, with `--local`.

## Context

[0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/) gives an operator the command that shuts a person out. The operator is a signed-in person, and cannot hold themselves.

An installation with one operator therefore has no way to shut out the operator's own account. When the operator's passkey is stolen, the thief can sign in, and the operator can only end sign-ins that the thief starts again. A second operator would help, but a small installation has none, and that person must be reachable at that moment.

Root on a node already delivers a key revocation and starts a new data key, over a socket that key@ serves to root alone ([0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/)). Neither needs a sign-in.

## Decision

- **`session` serves a second socket on each node, for root alone,** made and guarded as the admin socket of key@ is: in the actor's own run directory, and the kernel's word for who is calling is read before the request.
- **`sluis persons hold`, `release` and `holds` take `--local`.** Then the command speaks to that socket, uses no token and opens no browser. Without the flag nothing changes.
- **`hold --local` ends the sign-ins and the agent sessions of the person too,** unless `--keep-sign-ins` is given. It is the command for a stolen account.
- **It works for every person, the operator included.** The rule of 0099 that nobody holds themselves is about a signed-in operator, and root on a node is not a person that sluis knows.
- **`policy` answers a question of its own for root on a node.** It allows these calls, and the sign-in ends that belong to them, and nothing else. No policy file grants it, and none can take it away: a mistake in the files must not close the last way in. `policy` still gives the grant under which `session` writes, so that store@ and key@ check it as they do every other.
- **The hold is in the shared store,** so one command on one node works for every node.
- **The audit log names the caller as root on that node,** with the node's name, and the person by a pseudonym. As in 0099, a hold is made even when it cannot be recorded, and a release is recorded first.
- **Only a node that runs `session` has it.** On AWS Lambda there is no root on a node; there the operator uses the identity provider or the policy files.

## Consequences

- An operator whose passkey is stolen shuts their own account out with one command on a node, and lets it back in the same way after the passkey is replaced.
- An access token that is out already works until it expires, as with every hold.
- Whoever is root on a node can hold and release everybody. They gain no reach by it: root on a node can already stop sluis or change its configuration.
- The command needs `session`, `policy`, store@ and key@ to run. When they do not, nobody can sign in either.

## Roads not taken

- **A second operator only.** It works from anywhere, but it needs another person with full rights who can be reached.
- **A list of held persons in the configuration.** Each node reads its own copy, so one node would shut the person out and the next would not.
- **Change the store by hand.** The hold is stored sealed, so a script would need the data keys.
- **Let the operator hold themselves with their own token.** The thief has the same right, and could release it.

## Follow-ups

- The socket, the question to `policy`, the flag, and a test on the local installation in which the only operator is held and released.
- One lost passkey can be removed while another one works.
