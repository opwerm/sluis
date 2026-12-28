# 0099 — An operator holds and releases a person with the command line, and only a release waits for its audit record

**Status:** Accepted
**Date:** 2026-12-27

Proposal: [issue #793](https://github.com/truvity/sluis/issues/793).

> **Amended 2026-12-28 by [0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/).** Under "Who may": root on a node that runs `session` holds and releases every person too, the operator included, without a sign-in and without a policy rule. For a signed-in operator nothing changes, so nobody holds or releases themselves with a token.

> **Amended 2026-12-28.** Under "The commands": `hold` also ends every sign-in and agent session of the person, after the hold is in place, unless `--keep-sign-ins` is given. `--end-sign-ins` is gone. The command is used for a stolen account, where nobody remembers an extra option, and since [0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/) the form for root did this already, so the same command did two different things. The road "`hold` always ends the sign-ins too" is taken with that option as its answer to a suspension that is short. An operator without the right to end sign-ins still holds the person; the command says that the sign-ins were not ended and exits 3.

## Context

A person who is held is refused at every sign-in, refresh, exchange and step-up ([0019](/decisions/0019-person-and-upstream-link/#states)). The hold is built: `signin` reads it on each of these, it is stored sealed, and it is in the backup. But 0019 says that an operator sets it on the console, and the console is planned for later. So today nobody can hold a person.

[0098](/decisions/0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows/) gives an operator the commands that end the sign-ins of another person. That does not keep the person out: they can sign in again. An operator who acts on a stolen account needs both.

## Decision

### The commands

- **`sluis persons hold --person ACCOUNT --reason TEXT`** holds a person. The reason is required.
- **`sluis persons release --person ACCOUNT`** takes the hold away.
- **`sluis persons holds`** lists who is held, by whom, since when and why.
- **A hold ends no sign-in by itself,** as in [0018](/decisions/0018-sign-in-sessions/). With `--end-sign-ins`, `hold` also ends every sign-in of the person, after the hold is in place. That part needs the right to end sign-ins as well.

### Who may

- **The operator is a signed-in person whom `policy` allows,** as in 0098: the same token, the same way of naming the other person, and the same refusal that does not tell whether the person exists. A token that an agent uses for a person is refused.
- **`policy` has three new actions:** `person.hold`, `person.release` and `person.holds`. Without a rule nobody may do any of them. A rule can give the right to hold to more people than the right to release.
- **An operator cannot hold themselves.** It would be a mistake, and they could not undo it.

### What happens

- **A hold works from the next request on.** An access token that is already out works until it expires.
- **A hold is made even when it cannot be recorded.** Shutting somebody out must not wait for the audit log. The command then says that the record is missing and ends with an error.
- **A release is recorded first.** When the record cannot be made, the person stays held.
- **Both are audited under the operator's name** and name the other person by a pseudonym. The reason is not in the audit log: it is free text, so it is stored sealed and shown only by `holds`.
- **A second hold on a held person changes nothing,** and the first reason stays.

### What this amends

- **[0019](/decisions/0019-person-and-upstream-link/#states), in part:** a hold is set and lifted with the command line too, and not only on the console. The console uses the same calls when it is built.

## Consequences

- An operator can shut out a stolen account with one command.
- A person who has never signed in cannot be held, because sluis does not know them yet. Such a person is kept out at the identity provider or in the policy files.
- An operator with the right to hold can hold every other operator. The policy files can forbid it for named accounts, and an installation should do that for at least one account.
- A restore brings back the holds of the archive. A hold that was set after the archive was made is gone, and a hold that was lifted since is back. The operator compares `holds` with the audit log after a restore.
- The policy schema gains three actions, so a policy that is written for them needs this version of `policy` or a later one.

## Roads not taken

- **Wait for the console.** Until then the only way to shut a person out would be a change of the policy files and its rollout, or the identity provider.
- **A list of held persons in the configuration.** It would be reviewed like any other change, but it takes a rollout, and the names of held people would stand in a repository.
- **`hold` always ends the sign-ins too.** It is what an operator wants for a stolen account. For somebody who is only suspended for a while it throws away sessions that a release would give back, and it needs a second right that the operator may not have.
- **A hold that ends by itself at a set time.** A forgotten end date would let a stolen account back in. It can be added later without changing this.

## Follow-ups

- The calls, the three policy actions and the commands ([#793](https://github.com/truvity/sluis/issues/793)).
- The runbook after a restore: compare the holds with the audit log ([#793](https://github.com/truvity/sluis/issues/793)).
