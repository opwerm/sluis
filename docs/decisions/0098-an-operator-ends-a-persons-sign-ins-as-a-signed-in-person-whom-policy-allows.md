# 0098 — An operator ends a person's sign-ins as a signed-in person whom policy allows, and never as root on a node

**Status:** Accepted
**Date:** 2026-12-27

Proposal: [issue #793](https://github.com/truvity/sluis/issues/793).

> **Amended 2026-12-27.** For policy the other person is the `Account` that the operator named. `session` looks for the person behind it only after policy has allowed the call, so a refusal does not tell whether the person exists. A rule can therefore choose the other person by account or tenant, and by nothing else about them. The calls and the two commands are built.

> **Amended 2026-12-28 by [0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/).** Root on a node that runs `session` ends all sign-ins and agent sessions of a person as a part of `sluis persons hold --local`, the command for a stolen account. Root lists nobody's sign-ins, and `sluis sessions` stays a signed-in operator's alone.

## Context

An operator must be able to list and end the sign-ins of another person ([REQ-SESS-006](/requirements/sess/#REQ-SESS-006), [REQ-SESS-056](/requirements/sess/#REQ-SESS-056)): somebody left, or a laptop was lost. [0059](/decisions/0059-a-browser-sign-in-is-a-stored-browser-session-named-in-one-sealed-cookie/#ending-a-session-is-a-store-delete) says that operators do this through a command-line interface and an API of `signin`. It does not say on whose authority.

sluis has two kinds of operator commands today:

- **`sluis key revoke` and `sluis key rotate`** run as root on a node, over the admin socket of key@ ([0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/)). They must work when nobody can sign in.
- **`sluis kv`** runs on the operator's own machine, with the token of a signed-in person, and `policy` decides on each call ([0081](/decisions/0081-sluis-kv-speaks-a-contract-of-its-own-and-the-vault-subset-is-for-external-secrets/)).

Who is signed in, where and since when is personal data. A list of another person's sessions is an operator's read that is audited under the operator's name ([0027](/decisions/0027-the-console/#reads)). The console will need the same calls.

## Decision

- **The operator is a signed-in person, and `policy` decides.** `sluis sessions` uses the person's token for the audience `sessions`, as `sluis kv` does for `kv`. `session` serves the calls, and `entry` routes them and limits sizes and rates. The console uses the same calls when it is built.
- **There are two commands:**
  - `sluis sessions list --person ACCOUNT` shows what the page of the person's own sign-ins shows.
  - `sluis sessions end --person ACCOUNT` ends one of them (`--session`, a number of the list) or all of them (`--all`). One of the two flags is required.
- **A person is named by the upstream account,** `<upstream>/<subject claim value>`, as in the policy files, so an operator does not have to look up an opaque subject.
- **Policy has two new actions, `session.list` and `session.end`.** The principal is the operator and the resource is the other person. Without a rule nobody may do either. A rule can ask for a recent sign-in of the operator, as for any other action.
- **The deletes are made under a grant that policy gives the operator.** It does not depend on what the other person may do. So the sign-ins of a person who is held, or who lost access to every client, can be ended.
- **What ends** is what ends when the person signs out everywhere: the browser sessions and their chains. Applications that registered a logout address are told ([0060](/decisions/0060-back-channel-logout-is-sent-from-an-outbox-that-signin-keeps/)).
- **Each call is audited under the operator's name** and names the other person. The record of a list is made before the answer is given.
- **Only a person makes these calls.** A token that an agent uses for a person is refused.

## Consequences

- An operator needs no shell on a node for a daily task, and the audit log names a person and not a node.
- Ending sign-ins does not keep the person out: they can sign in again. Holding the person does ([0019](/decisions/0019-person-and-upstream-link/)). An operator who acts on a stolen account holds the person first and then ends the sign-ins. The command that holds a person is not built, and it is the next step after this one.
- When no operator can sign in, these commands do not work. What ends everybody's browser sessions then is a new generation of the `cookie` key ([0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/)).
- The policy schema gains two actions, so a policy that is written for them needs this version of `policy` or a later one.

## Roads not taken

- **Root on a node, over an admin socket of `session`.** It is the smallest step and it works when sign-in is broken. But everybody with root could read who is signed in, the audit log could name only the node, and the console would need the other road anyway.
- **Both roads.** The second road would be a way around policy, and it would need its own tests and its own rule for who may use it.
- **Wait for the console.** The console is planned for later, and until then nobody could end the sign-ins of a person who left.

## Follow-ups

- The calls, the two policy actions and the commands ([#793](https://github.com/truvity/sluis/issues/793)).
- The command that holds a person.
