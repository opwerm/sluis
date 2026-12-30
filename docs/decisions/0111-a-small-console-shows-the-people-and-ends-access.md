# 0111 — A small console shows the people and ends access, and acts at the owner with the operator's own token

**Status:** Proposed
**Layer:** core
**Date:** 2026-12-30

Proposal: [issue #960](https://github.com/truvity/sluis/issues/960).

## Context

[0002](/decisions/0002-families-of-actors/#the-console) and [0027](/decisions/0027-the-console/) decide how the console works: an actor `console` of its own behind `entry`, on a host of its own, with pages that are static files, no token in the browser, and an owner that decides again about every write. They describe ten sections, and nothing of them is built.

An operator has a smaller need today: somebody left, or a laptop was stolen. The calls for that exist, and `sluis persons` and `sluis sessions` use them ([0098](/decisions/0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows/), [0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/), [0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/), [0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/)). Three things are missing for a page:

- **A list of the people.** The commands take an account, `<upstream>/<subject claim value>`, and nothing shows which accounts there are.
- **Names.** sluis knows a person as a random id and an account that is often a number. Nobody finds a colleague by that.
- **The way of the operator to the owner.** 0027 leaves open how the verified operator reaches the actor that owns the data. Only `signin` can open the cookie, and [REQ-ISO-120](/requirements/iso/#REQ-ISO-120) asks the owner to decide by itself.

## Decision

### What the small console is

- **It is the console of 0002 and 0027 with fewer pages,** and not a second design. The actor, its host, the static pages, the `__Host-` cookie and the second check at the owner stay as they are there.
- **It has one section, People,** and shows five things of a person: who they are, their sign-ins, their agents, their passkeys, and which programs were told that access ended. It blocks a person and lifts the block.
- **Every call goes to `signin`,** which owns all of this data. The console writes no kind. The two kinds that 0027 lets it write come with their own pages.
- **It has operators and no viewers.** Each action has its own policy action, as for the commands, and without a rule nobody may do anything. The role `viewer` of 0027 comes with the first page that a viewer may see.
- **It is never placed behind a proxy that signs people in,** such as the one that protects other websites. That proxy itself needs sluis. The page that ends a stolen sign-in must not hang on one more session that can be stolen.

### Names and e-mail addresses

- **`signin` keeps the name and the e-mail address of a person, encrypted.** The kind is `PersonName`, sealed under the tenant's data key as the other records of a person are. It also holds the account, because the calls name a person by it, and the time.
- **They are what the identity provider said at the last sign-in there.** Each sign-in through the provider writes them again, and a value that the provider no longer sends is gone. A sign-in with a passkey, or in a browser that is signed in already, changes nothing.
- **The upstream's `scopes` decide what is read.** `profile` gives the name and `email` the address. An installation that asks for neither keeps neither ([REQ-FED-005](/requirements/fed/#REQ-FED-005)).
- **They are shown and used for nothing else.** They identify nobody, policy does not see them, and they are in no log and no audit record. A person can often choose their name at the provider, so a page always shows the account beside it.
- **A sign-in never fails because of them.** A value that is too long or has invisible characters is left out, and a write that fails is logged without the value.
- **There is one item for a person,** so whatever removes the `Person` removes one more item with it. sluis cannot erase one person today ([0019](/decisions/0019-person-and-upstream-link/#states)): the names go with the tenant's keys, as everything of a person does.

### The list of the people

- **`ListPeople` is a new call of the persons service,** with the policy action `person.list`. It answers with the account, the name, the address, the time and whether the person is blocked, sorted by name, 1000 people at most.
- **It is recorded under the operator's name before it is answered,** as the other lists are.
- **People without a stored name are counted.** They signed in last before names were kept, and appear at their next sign-in at the provider.
- **Root on a node does not get it.** Root can block an account ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)) and lists nobody.

### What an operator needs to end something

- **More than one factor for every page.**
- **A sign-in of at most 15 minutes ago for each action:** ending a sign-in or an agent, removing a passkey, blocking and lifting a block. Policy can make this shorter and not longer. The limit is built in for the console's client alone, so a rule that somebody forgot does not open it. 0027 lets a step that only takes access away pass without this. Here it does not, because somebody at an unlocked computer could block everybody.
- **Two steps for each ending.** The first shows exactly what will end, how much, and what stays. The second does it.
- **Nobody blocks themselves or removes a passkey of their own.** The owner refuses it already, and the page does not offer it.
- **Everything is audited under the operator's name.** The reason of a block is shown to other operators and is in no audit record.

### How the operator reaches the owner

This closes the open point of 0027. **The console acts with an access token of the operator, made for the audience of the owner**, as the command line does today.

- The console is a declared sign-in client. The operator signs in as at every other program, and the browser gets a cookie for the console's host that `signin` seals.
- For each request the console hands the cookie to `signin` in a call that only `console` may make, and gets a token for the audience `sessions` that lives for minutes. `signin` checks that the sign-in still lives, and `policy` decides whether this person may have such a token. The token never reaches the browser, and the console keeps none.
- The console calls the owner with that token. The owner checks the signature, the audience and the sign-in behind it, and asks `policy` about the operator and the other person.

The choices were:

| Choice | For | Against |
|---|---|---|
| **1. A token of the operator for the owner's audience** (recommended) | The owner believes nothing that the console says. Every call for operators works today exactly like this, so there is one check and one set of tests. An owner that cannot open the cookie, such as `exchange`, can check a token too. Audit's pages take one already (0027) | One new call at `signin`. A token lives for minutes, but the owner looks at the sign-in on every call, so a token of a sign-in that ended is refused |
| **2. The console passes the cookie on, and the owner opens it** | No new token. Enough for the small console, whose only owner is `signin` | The other owners cannot open it and would need another way later. Every call for operators gets a second way in. The credential that stands for the whole sign-in travels further than it must |
| **3. `policy` seals a grant that names the operator** | Grants exist | A grant is opened by `key@`, for the store and the keys, and not by an owner. And `policy` would hear from the console who the operator is, so the console's word stays the base |
| **4. The owner trusts `console` and takes the operator's name from the call** | The least to build | A flaw in the console is then every operator at every owner. 0027 excludes it |

### Where the two steps are made

**The owner makes the confirmation.** The first call asks `signin`, which seals what it is about to end into a handle, with the operator, the person and an end after a few minutes. The second call brings the handle. The numbered lists of `sluis sessions` work like this. The console then needs no key to sign with, and a handle cannot say more than the owner saw. The other choice is that the console signs it, as 0027 can be read. It costs the console a key right, and the owner would do whatever a flawed console confirms.

## Consequences

- An operator finds a person by name and stops them without a shell and without knowing an account.
- sluis stores personal data that it did not store before: a name and an address for each person who signs in. They are in the backups too, sealed.
- Whoever gets the right `person.list` can read the names and addresses of everybody in the tenant. It is a right of its own, so nobody has it because they may block people.
- The list shows people who signed in at the provider, with what was true then. Somebody who only uses a passkey keeps an old name until the provider is asked again.
- The console needs a host and a certificate, and the host is added to the allow-list of the passkeys (0027).
- When sluis cannot sign anybody in, the console is closed too. `sluis persons hold --local` on a node still works.
- 0027 stands. Its pages come one after another on the same actor. This record is stricter than 0027 for a step that only takes access away.

## Roads not taken

- **Pages for operators inside `signin`.** They would stand beside the page of a person's own sign-ins, which is the fastest to build. But the operator's pages would share the host and the cookie of every sign-in, and the actor that parses the internet's sign-ins would serve them. 0002 separates the two.
- **No names: show the accounts.** It stores nothing new, and nobody recognises a colleague by a number.
- **Names from a directory of the identity provider.** It would show people who never signed in. It needs a standing right to read the whole directory.
- **Names in the record `Person`.** Every sign-in would write the record that also holds the passkey handle, and one field would have another rule of access than the rest.
- **Names in the configuration.** They would stand in a repository and be wrong after every change.
- **A list in pages by key.** The keys are random, so a page would show names in no order, and sorting needs all of them. Past 1000 people a search at `signin` is the better answer.

## Follow-ups

- The names, `ListPeople` and its policy action ([#793](https://github.com/truvity/sluis/issues/793)). They do not depend on the choice above.
- The call that gives the console a token, and the cookie of the console's host ([#960](https://github.com/truvity/sluis/issues/960)).
- The first of the two steps at `signin`, and the 15 minutes for the console's client ([#960](https://github.com/truvity/sluis/issues/960)).
- The actor `console` and its pages ([#831](https://github.com/truvity/sluis/issues/831)).
- When this record is accepted: a note in 0027 that the open point is closed, and one in 0019 about the new record of a person.
