---
title: A logout that was not delivered
description: "What the alarm on sluis_logout_dead_letter_total means, how to find the application, and what to do about the session it may still hold."
status: partial
---

sluis tells an application that a sign-in session ended ([Telling applications of a sign-out](/architecture/#telling-applications-of-a-sign-out)). When it gives a delivery up, the application **may still hold a session that has ended at sluis**. sluis cannot end it: its refresh is refused, but the application's own session lasts as long as the application lets it.

## The signal

`session` counts the deliveries that it gave up on `sluis_logout_dead_letter_total`, a counter that starts at zero when the process starts. It has no label. It is served as `GET /metrics` on the socket `<boundary>.metrics.sock` in the directory of `session`'s own socket, with mode 0600, so the actor and root on the node read it:

```bash
curl --unix-socket /run/sluis/session/<boundary>.metrics.sock http://session/metrics
```

Raise an alarm when the counter grows. Each replica counts its own. sluis installs no scraper and no alarm rule.

## What happened

The audit log has one record `session.logout_delivery` with the outcome `failure` for each delivery given up, with `client_id`, `sid`, the number of attempts and the reason:

| Reason | Meaning | What to look at |
|---|---|---|
| `refused` | The application answered 400: it did not accept the token. It was not tried again. | The application's log. Common causes: it does not accept `typ` `logout+jwt`, it expects another issuer or client id, its clock is more than two minutes off, or it asks for a `sub`. |
| `exhausted` | No attempt got a 2xx answer. | Whether the application was up, whether `session` can reach the address (name resolution, firewall, TLS certificate), and whether it answers with a redirect, which sluis does not follow. |

A link-local, multicast or unspecified address is never connected to, and a loopback address only in a development boundary. Such a delivery ends as `exhausted`.

An outage of sluis's own `signer` or `key@` uses up no attempt: the application is told when they are back. Only when that takes 23 hours is the delivery given up, as `exhausted` with few attempts or none.

A record of a delivery given up and no record at all are different things: each delivery that got through has a `success` record.

## What to do

1. Find the application from `client_id`.
2. Fix what the reason points at.
3. End the session in the application, by its `sid`, with the application's own means. sluis does not send a given-up delivery again: the item stays in the store, marked dead, until 24 hours after the session ended, and then it is gone.

## What is not counted

- A delivery whose client was removed, or whose address was removed, is dropped.
- When every replica of `session` is down for the 24 hours that a delivery lives, it expires without a try and without a count.
- Pending deliveries are not part of a backup: after a restore they are not sent ([Restore from a backup](/operations/restore/)).
