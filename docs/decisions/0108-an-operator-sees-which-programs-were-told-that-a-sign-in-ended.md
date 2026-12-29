# 0108 — An operator sees which programs were told that a sign-in ended

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-29

Proposal: [issue #780](https://github.com/truvity/sluis/issues/780).

## Context

`sluis persons hold` stops a person at sluis and ends their sign-ins and agent sessions ([0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/)). A program that keeps a session of its own goes on until it is told. `session` tells each program that declares a `backchannel_logout_uri`, and tries again for about eleven hours ([0060](/decisions/0060-back-channel-logout-is-sent-from-an-outbox-that-signin-keeps/)).

The operator sees none of this. The answer of the command says how many applications ended, and not which ones, whether a program was reached, or that a program has no address at all. In a theft that is the next question: where is the thief still signed in?

The outbox cannot answer it today. An item holds the client and the `sid` and no person, and it is deleted when the program has answered.

## Decision

- **An item of the outbox stays until it expires, 24 hours after the end of the session.** A program that answered makes the item `done` in place of deleting it. `pending` and `dead` stay as they are. No state extends the time.
- **An item names the person by the keyed index that a browser session already has.** The index value is made with a key of the installation, so the item still holds no subject and no account. Nobody finds the person of an item without that key. The item also names the tenant, so that the list of a person holds only sessions of the caller's tenant.
- **A program without an address leaves an item too, `untold`.** The loop never sends it. It says that a session of this program ended at sluis and that nobody told the program. A program that loses its address while its item waits becomes `untold` as well.
- **`sluis persons logouts --person ACCOUNT` lists the items of a person,** also with `--local` for root on a node ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)). There is one line for each program:

  | Line | Meaning |
  |---|---|
  | told, with the time | The program answered that it ended its session. |
  | not reached yet, with the attempts and the time of the next one | `session` goes on trying. |
  | given up | The program refused, or never answered. End the session at the program. |
  | no logout address | The program was not told. Its session lives until its own limit. |

  When several sessions ended at one program, the line shows the worst of them and how many there are. The order from the worst is: given up, no logout address, not reached yet, told.
- **`hold`, `remove-passkey` and `sluis sessions end` print the same lines at the end.** They wait up to ten seconds for the first attempts, and then name the command that shows the rest. The wait is in the command. No call of `session` waits for a program.
- **The rule for it is that of `session.list`.** Who may read the sign-ins of a person may read this, and no new action is added. The reading is recorded as that of a list is. For root on a node `policy` adds `session.list` to its closed list.
- **An operator without that right loses nothing else.** The hold and the ended sign-ins stand, the command says that it may not show the programs, and its exit code does not change.

## Consequences

- After a hold an operator knows where to go by hand, and in which order.
- "Told" says that the program answered with success. It does not prove that the program ended its session.
- An ended session costs one item for a day, also at a program without an address. The items are in the temp class, so a restore loses them, as it loses the sessions.
- An agent's access token is not in the list: it has no session at a program, and it ends by itself within minutes. An agent client that declares an address is told as before, and is then in the list.
- `store@` gets an index for one kind. It must be updated before `session`.
- The loop that sends reads only the items that wait, by an index on their state. An older version wrote its items without the index, so the loop also reads every item at its start and every five minutes.
- While old and new versions of `session` run side by side, the list of a person may miss a program: an older one names no person in its items and deletes the item of a program that answered.

## Roads not taken

- **A sealed receipt in the answer, which a second call takes back.** It needs no change of the item. But only the operator who ran the command has it, and a hold from another machine, or a person's own sign-out, could not be looked at.
- **The subject in the item, as it is.** The item would be personal data in clear text in the temp class.
- **Reading the audit log.** Every delivery is recorded already, but the log names no person beside the `sid`, and the command would need the right to read the log.
- **Waiting in the command until every program was told.** A program that is down would hold the operator for hours.

## Follow-ups

- A list of the programs without an address in the page [Shut out a stolen account](/operations/stolen-account/), made from the configuration.
