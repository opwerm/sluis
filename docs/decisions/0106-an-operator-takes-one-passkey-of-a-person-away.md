# 0106 — An operator takes one passkey of a person away, and a restore does not bring it back

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-28

Proposal: [issue #885](https://github.com/truvity/sluis/issues/885).

## Context

A person can add up to ten passkeys and can remove none. When one is lost or stolen, an operator can hold the person ([0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/)), and root on a node can hold the operator ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)). But a hold shuts out the whole person. When it is released, the stolen passkey signs in again.

A thief who has only a passkey cannot add another one: adding needs a fresh sign-in at the identity provider. So taking the stolen one away ends the matter.

## Decision

- **`sluis persons passkeys --person ACCOUNT`** lists the passkeys of a person: a short id, when it was added, when it was last used, its class, and the model that the authenticator names, when it names one.
- **`sluis persons remove-passkey --person ACCOUNT --passkey ID`** takes one away. The next sign-in with it is refused. The others keep working.
- **It ends the sign-ins and the agent sessions of the person too,** because sluis does not know which of them the thief started. `--keep-sign-ins` leaves them.
- **Both take `--local`,** as root on a node ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)). `policy` gets an action for each. Without a rule nobody may do them, except root on a node.
- **An operator cannot take away their own passkeys with a token.** A thief who signs in with the stolen passkey has the same right, and would remove the good ones. For an operator's own account it is done as root on a node.
- **The removal is recorded before it is made, and is not made without the record.** The hold is what shuts a thief out at once and waits for nothing. The record of the removal is what a restore needs.
- **A restore leaves a removed passkey out.** `store restore prepare` reads the record in the audit log and withholds that passkey from an older archive, as it does for a deleted secret. The record names the passkey by the keyed hash that is its id in the store, never by the credential id.
- **The last passkey can be removed.** The person then signs in at the identity provider and adds a new one.

## Consequences

- After a theft: hold, look at the list, remove the stolen passkey, release. When it is not clear which one was stolen, remove all of them.
- An access token that is out already works until it expires, as with a hold.
- A restore without the audit log brings a removed passkey back. The page of the restore says so, and says to compare.
- An operator can remove the passkeys of any other person. That is a nuisance and gives no access: the person can still sign in at the identity provider.

## Roads not taken

- **A page on which people remove their own passkeys, now.** It is useful, and needs a fresh sign-in at the identity provider as adding does. A stolen passkey can be handled without it, so it comes with the console.
- **Remove a passkey by a sign-in with another passkey.** The stolen one could then remove the good one.
- **Mark the passkey as blocked and keep it.** Nobody needs to take a removal back: a person adds a passkey in a minute.
- **Remove all passkeys at each hold.** A hold is also used for people who are away or under question, and they come back.

## Follow-ups

- The two calls of `session`, the two actions of `policy`, the audit action that a restore acts on, and the pages of the command line and of the restore.
- A test on the local installation: two passkeys, one removed, the other signs in; and a restore from an archive made before the removal.
- A page for a person's own passkeys: with the console.
