# 0092 — A person may approve a sign-in from chat, and that session is weak

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-26

Proposal: [issue #909](https://github.com/truvity/sluis/issues/909).

## Context

[0017](/decisions/0017-identity-and-sign-in/) signs staff in with an upstream sign-in or a passkey. Some sign-ins need less: a person opens a dashboard on a machine that has none of their passkeys, and has a chat application open on their phone. A message in that chat with a button to approve the sign-in would do.

Such an approval is not phishing-resistant. An attacker can start a sign-in and hope that the person approves it, or send so many requests that one is approved. Whoever controls the chat account, or the chat vendor, can approve too. So it can never stand for a sign-in of 0017, and it needs limits of its own.

## Decision

- **An approval in chat may start a session, when the installation turns it on.** It is off by default.
- **Two consents come first:** the operator turns the method on for the installation, and the person turns it on for themselves. The person does that after a passkey or an upstream sign-in, never after an approval in chat.
- **The person picks a number, not only "yes".** The sign-in page shows one number, and the message offers three. A wrong pick ends the attempt.
- **An approval is bound to one attempt.** It works once, for about two minutes, and only in the browser that started the attempt.
- **The session is marked weak,** with an `acr` value of its own. It meets neither of [the two tiers](/decisions/0017-identity-and-sign-in/#two-tiers-of-staff-sign-in), and it is no fresh authentication for a step-up.
- **A weak session cannot reach what matters most:** administration, keys, signing, linking an account, adding a passkey, and recovery.
- **Each client opts in.** A client that does not accept weak sessions sends the person to a passkey or an upstream sign-in.
- **It is never used for device login, and never for KV.** Both would turn one tap into a token on another machine or into a secret.
- **The method is built no earlier than the stage "Web apps and MCP"** of the [roadmap](/roadmap/#delivery-order). Nothing of it is built.

This amends 0017: under "Who signs in at sluis", a third way in is allowed beside the upstream sign-in and the passkey. Everything else there stands.

The requirements are [REQ-AUTHN-122](/requirements/authn/#REQ-AUTHN-122) to [REQ-AUTHN-127](/requirements/authn/#REQ-AUTHN-127).

## Consequences

- A person can open a service of low value with a phone and a chat account.
- An installation that turns it on trusts the chat vendor for these sessions, and only for them.
- Policy and every client must be able to tell a weak session from another one, so the `acr` value is part of the token's contract.
- An attacker can still annoy a person with requests. A limit for each person and an audit record of every attempt are part of the design.

## Roads not taken

- **One button without a number.** A tired person approves a request they did not start.
- **On by default.** An installation would trust a chat vendor without having chosen to.
- **A normal session after an approval in chat.** The weakest way in would then decide how safe every service is.
- **Approval in chat for device login.** The person cannot see which machine gets the token, which is how such logins are phished.
- **No approval in chat at all.** Safest, but people then keep long sessions open on machines that are not theirs.

## Follow-ups

- The adapter that sends the message and takes the answer, with the choice of the first chat vendor ([#909](https://github.com/truvity/sluis/issues/909)).
