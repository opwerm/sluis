# 0060 — Back-channel logout is sent from an outbox of temp items that `signin` keeps

**Status:** Accepted
**Date:** 2026-11-30

Proposal: [issue #780](https://github.com/truvity/sluis/issues/780).

> **Amended 2026-12-29 by [0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/).** Under "Decision": a 2xx answer does not delete the item. The item becomes `done`, and like every other it stays until it expires, 24 hours after the end of the session. It names the person by the keyed index that a browser session has, and still holds no subject. A client without a logout address leaves an item too, `untold`, which is never sent. So an operator can see which programs were told.

## Context

[0018](/decisions/0018-sign-in-sessions/#human-sessions) says that the person's sign-out ends the browser session and every human session under it, "with back-channel logout to the clients that registered for it (planned)". [0059](/decisions/0059-a-browser-sign-in-is-a-stored-browser-session-named-in-one-sealed-cookie/) gives the browser session its shape. What is left is who sends the logout tokens.

A client that registers a back-channel logout URI receives a logout token for each of its sessions that ends ([REQ-SESS-009](/requirements/sess/#REQ-SESS-009), [REQ-SESS-038](/requirements/sess/#REQ-SESS-038)), carrying the `sid` ([REQ-SESS-053](/requirements/sess/#REQ-SESS-053)). A receiver may be down, so delivery retries with exponential backoff ([REQ-SESS-010](/requirements/sess/#REQ-SESS-010)), and a delivery that is given up raises an alarm ([REQ-SESS-021](/requirements/sess/#REQ-SESS-021)): a missed logout leaves a session alive at the client.

No core actor calls a relying party today. `signin` already reaches outside hosts: it fetches client metadata documents from allow-listed hosts ([0021](/decisions/0021-clients/)), and the actor registry lists that egress.

The maintainer chose option A of question S3 on 2026-11-30.

## Decision

- **`signin` keeps an outbox of temp items, one per client and `sid`.** When a session ends at a client that registered a back-channel logout URI, `signin` writes a `LogoutDelivery` item for that client and that `sid`, in the same step as the end of the session. A global sign-out writes one for each ended session and each such client (REQ-SESS-038). The item holds the client, the `sid`, the number of attempts and the time of the next one; it holds no subject, because the logout token carries the `sid` ([0018](/decisions/0018-sign-in-sessions/#session-chains)).
- **A sender loop in `signin` delivers the items.** It makes the first attempt at once, and each later one after an exponential backoff (REQ-SESS-010). Each attempt carries a fresh logout token that `signer` signs, with `typ` `logout+jwt`, `iss`, `aud`, `iat`, an `exp` of at most two minutes, `jti`, `sid`, the back-channel logout event and no `nonce` (REQ-SESS-009). A replica claims an item by a conditional update before it sends, so two replicas do not send the same attempt. A 2xx answer deletes the item.
- **A delivery that runs out of attempts is dead-lettered and raises an alarm** (REQ-SESS-021): the item is marked dead, an audit record names the client and the `sid`, and a metric that an alarm watches counts it. A dead item stays until its time to live ends, so an operator can list it.
- **The item's time to live is its retry window,** 24 hours, the human absolute limit of [0018](/decisions/0018-sign-in-sessions/#human-sessions), after which the session would have ended anyway at a client that honours the limits sluis gave it.
- **`signin` reaches only the logout URIs of declared clients.** Its egress in the actor registry gains the back-channel logout URIs of the installation's clients; a URI is never taken from a request.

## Consequences

- A receiver that is down for a while still gets its logout, and one that never answers is seen as an alarm, not as silence.
- Every ended session at a registered client costs one temp write and one delete, and each attempt a signature at `signer`.
- `signin` gains a loop and outbound calls to relying parties. Its egress widens to the declared logout URIs, and the actor registry and the sandbox rules follow when it is built.
- The outbox is lost with the temp class, like the sessions it reports on: after a restore, pending logouts are not sent, and people sign in again anyway.
- Requirements: REQ-SESS-009, REQ-SESS-010, REQ-SESS-021, REQ-SESS-038 and REQ-SESS-053.

## Roads not taken

- **A new egress actor (option B).** A new actor, its unit, its registry rows and a call edge from `signin`, for one kind of call that `signin` already knows when to make.
- **Delivery through exporter@ (option C).** exporter@ publishes kinds to destinations outside sluis ([0009](/decisions/0009-export/)); a logout is not an export, and it would make exporter@ a holder of sign-in state.
- **One attempt, no outbox.** A receiver that is down at that moment never learns of the logout, which fails REQ-SESS-010.
- **A durable outbox.** It would survive a restore, but the sessions it reports on would not, and every sign-out would be a durable write.

## Follow-ups

- Back-channel logout built: [#780](https://github.com/truvity/sluis/issues/780), after RP-initiated logout ([#779](https://github.com/truvity/sluis/issues/779)).
- Open: how the sender loop is woken between requests on the Lambda installation, decided when that installation is built ([#780](https://github.com/truvity/sluis/issues/780)).
