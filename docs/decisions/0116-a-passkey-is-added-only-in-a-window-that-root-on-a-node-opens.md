# 0116 — A passkey is added only in a short window that root on a node opens, and works after root confirms it

**Status:** Accepted
**Layer:** core
**Date:** 2027-01-01

Proposal: [issue #885](https://github.com/truvity/sluis/issues/885).

## Context

A passkey lasts: it signs its person in until somebody removes it. It is added after a fresh sign-in at the upstream, held to the rule of a client that the operator names ([0017](/decisions/0017-identity-and-sign-in/#passkeys)).

All of that happens in a browser. Whoever can read or change the traffic in front of the node, such as the operator of a proxy that ends TLS, sees it as it happens. On an installation that people reach over the internet, a fresh sign-in alone then does not make sure that the new passkey is the person's own.

Root on a node is a way to `session` that does not cross that path ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)). A passkey has no name, and its class and model are not proven today.

## Decision

- **`SignInMethods` gets the setting `registration`: `operator` or `open`.** Absent means `operator`: closed. `open` is what 0017 describes. The local installation and test installations write `open`.
- **Under `operator`, root on a node opens a window for one person:** `sluis persons allow-passkey --local --boundary B --person UPSTREAM/VALUE`. It lasts 10 minutes, or 1 to 15 with `--for`. `--from ADDRESS` accepts a registration from that client address only. `--close` ends it. One window is open at a time in a tenant. It is in the shared store, so every node sees it, and it ends by its time even when nothing removes it.
- **`session` checks the window** when the registration starts, after the upstream sign-in and when the browser's answer arrives. The sign-in has to begin after the window opened. The person still signs in at the upstream and `policy` still decides, as before. When the window cannot be read, nothing is registered.
- **A window admits one passkey.** `session` marks the window used, at the version that it read, before it writes the passkey. Of two nodes only one succeeds, and a write that fails after that costs a new window.
- **The new passkey does not sign in until root confirms it.** The command waits, and shows the id of the passkey, when it was added, its class, its model and the client address, and how many registration pages the window gave out. It asks whether to keep it. `yes` confirms. `N` removes it and ends the person's sign-ins, as every removal does ([0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/)).
- **A command that is lost confirms nothing.** Without a terminal, or after a lost connection, the passkey stays unconfirmed, and the list of the person's passkeys marks it. `sluis persons confirm-passkey --local` confirms it later, also after the window ended; it shows the same facts and asks the same question first. `--output json` and a call without a terminal need the id of the passkey. And `remove-passkey --local` removes it.
- **`policy` allows the new calls for root on a node alone,** as it does the calls of 0105. No signed-in person can make them.
- **Opening a window, closing it and confirming a passkey are audited.** No window is opened and no passkey confirmed when that cannot be recorded. The record of a registration names the passkey.

Every new passkey is added this way, a first one too. Passkeys that are there already count as confirmed.

## Consequences

- A fresh upstream sign-in that somebody else sees or makes no longer gives a lasting passkey by itself.
- Each new passkey needs an operator with root on a node, at that time. Two passkeys need two windows. The person must have signed in at the upstream once before.
- **An installation with no root on a node,** such as one on AWS Lambda, cannot open a window. It has to say `open`, or nobody adds a passkey there. So does any installation that wants passkeys added without an operator, before it upgrades.
- Every node has to run the new release before the installation is reachable over the internet: an older one checks neither the window nor the confirmation.
- The clocks of the nodes have to agree, because each node ends a window by its own clock.
- **What this does not stop.** A party on the path can still act on a live sign-in, also during a window, and can put a passkey of its own in the place of the person's there. The confirmation is the moment to look: the time, the address, the number of pages. None of these is proof. The address is what the proxy in front reports, so it does not help against that proxy itself. A doubtful passkey is answered with `N`.

## Roads not taken

- **Keep the fresh sign-in alone.** It is what the party on the path sees.
- **A code that the command prints and the person types into the page.** It crosses the same path as the answer, so it adds typing and no protection.
- **A passkey that works at once, and is only shown.** A wrong one would work until somebody acts, and for good when nobody looks.
- **Open by default.** A forgotten line would leave an installation open, and closed costs one command.
- **Take the setting from the declared edge ([0061](/decisions/0061-the-boundary-declares-its-edge-and-entry-takes-the-client-address-from-it/)).** It says who hands over the client address, not whether people come from the internet.
- **An operator who is signed in opens the window.** Their sign-in crosses the same path.

## Follow-ups

- The setting, the window, the confirmation, the commands, the audit actions and their tests; the pages of the command line, policy, contracts and a stolen account ([#885](https://github.com/truvity/sluis/issues/885)).
- `config check` refuses `open` on a bare-metal installation behind a proxy that ends TLS, once the edge is declared there.
