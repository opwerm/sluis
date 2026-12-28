# 0100 — A person allows an agent on a page of its own, once for each session, and an operator's hold ends it when the person leaves

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-27

Proposal: [issue #794](https://github.com/truvity/sluis/issues/794).

> **Amended 2026-12-28 by the note in [0018](/decisions/0018-sign-in-sessions/#agent-sessions).** "The cap on sessions of one client" holds for each resource. Where it is checked does not change.

## Context

[0018](/decisions/0018-sign-in-sessions/#agent-sessions) says how long an agent session lives and that it starts from a consent. [0097](/decisions/0097-a-token-names-the-agent-beside-the-person/) says what its tokens carry. Four things are open before it can be built:

- **How a declared client becomes an agent.** 0018 says that a client never declares its own class, and 0021 that the class comes from policy. No field or rule exists for it.
- **How sure sluis must be that the person is there** when they give weeks of access to a program.
- **What an application gets that asks for `openid`.** An ID token is for the client and not for a resource, and 0097 gives tokens of an agent session to declared resources only.
- **What ends the session when the person leaves.** 0018 promises that it ends at once when the directory disables the person, and [REQ-SESS-040](/requirements/sess/#REQ-SESS-040) refuses an agent session where sluis cannot be told. sluis is not told by any directory today. A human session needs no such signal, because it ends after 24 hours; an agent session lasts 30 days.

## Decision

### Which client is an agent

- **The operator declares it,** in the field `session_class` of `InstallationClient`: `agent`, or nothing for a person's client. The declaration is reviewed configuration of the installation and not a statement of the client, so the rule of 0018 holds. A client that is known by its metadata document gets the class from `ClientDocumentGate`, as 0021 says.
- **A client has one class.** The command line of a person and a client that uses the device grant are never agents.

### The consent

- **One consent starts one session.** It is written on the session chain and nowhere else. To revoke the consent is to end that session. Two installations of the same program are two consents.
- **The page is shown at every authorization of an agent client,** and `prompt=none` is answered with `consent_required`.
- **The person signed in at most 15 minutes ago, with more than one factor.** Otherwise they sign in again first. It is the rule of the page that approves a device.
- **The page shows** the name of the client and where the answer goes, the resource, each scope with its text, until when the consent lasts, that signing out does not end it, and where to end it. A scope that changes something is not chosen beforehand.
- **The choice can only make the request smaller.** What was offered is sealed in the page, and the answer is accepted once, from the same browser session, within five minutes.
- **No ID token is issued.** `openid` is accepted, because many clients always send it, and has no effect.
- **The cap on sessions of one client is checked again when the code is redeemed,** in the same write that makes the session, so that two answers at the same time cannot pass it together.

### When the person leaves

- **An upstream declares how sluis learns that a person has left,** in the field `leavers`. The one value today is `operator-hold`: the operators of this installation hold a person who leaves ([0019](/decisions/0019-person-and-upstream-link/)). A signal from a directory can become a second value.
- **Without the declaration the upstream gets no agent sessions.** This is what REQ-SESS-040 asks. People sign in as before.
- **A hold stops every agent of the person at the next refresh or exchange,** and tokens that are out end within 30 minutes, or five where a scope changes something. An operator who ends all sign-ins of the person ([0098](/decisions/0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows/)) ends the agent sessions too, so that the end of the hold does not bring them back.

### What this changes in other records

- In 0018, "the directory disabling the person" ends an agent session at once only where a directory tells sluis. Until one does, the operator's hold takes its place.
- In 0021, "the class of a session comes from policy, not from the client" means the reviewed configuration of the installation: `session_class` for a declared client and `ClientDocumentGate` for the others.

## Consequences

- A small installation can use agents now, and says in its configuration what it takes on: to hold a person who leaves.
- **An operator who forgets leaves an agent working for up to 30 days** after the person left, with the rights that `policy` still gives the account. Removing the person's grants from policy stops the agent as well.
- A person whose sign-in has only one factor at the upstream needs a passkey before they can allow an agent.
- A program that renews its access asks the person again after 30 days at the latest.

## Roads not taken

- **Agent sessions of 24 hours until a directory signal exists.** Nobody has to remember anything, and every agent asks its person again each day. A page that comes daily is answered without reading.
- **Wait for the directory signal.** It is the best answer and a piece of work of its own; no agent could work until then.
- **Thirty days with no declaration.** The promise of 0018 would be broken silently.
- **One consent for all sessions of a client.** Ending one computer's agent would end all of them, and the page would not be shown for the second one.
- **An ID token that names the agent.** It would be a token of an agent session for somebody who is not a declared resource.
- **Any live sign-in is enough for the page.** Whoever sits down at an open browser could give away weeks of access.

## Follow-ups

- Build ([#794](https://github.com/truvity/sluis/issues/794)): the declaration, the signer's rules for `act` and `scope`, the lists of the person and the operator, the page, the first token, the refresh.
- A command with which an operator holds a person; until it exists, no upstream can honestly declare `operator-hold`.
- A signal from a directory ([#916](https://github.com/truvity/sluis/issues/916)).
