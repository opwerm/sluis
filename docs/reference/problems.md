---
title: Problem types
description: "Every kind of error that sluis sends as problem details (RFC 9457): the address in its type, the HTTP status, what it means and what to do."
status: partial
sidebar:
  order: 13
---

When sluis refuses a request, the answer is a small JSON document, problem details ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)). Its `type` is one of the addresses below, and each address leads to its part of this page. **Built:** all of them.

An address never changes its meaning. A new kind of error gets a new address.

## What an answer holds

```json
{"status":404,"title":"Not found","type":"https://sluis.id/problems/not-found"}
```

- **`type` says which kind of error it is.** Compare it as text. A program does not need to open it.
- **`code` is there on the Connect services only,** those of KV, sessions, persons and the audit search. It is the [Connect code](/reference/contracts/#connect-codes), and it tells apart two errors that have the same status.
- **`reason` is there on the API of the console only.** Its pages choose their next step by it, for example a new sign-in ([The API of the console](/reference/contracts/#the-api-of-the-console)).
- **The answer does not say why.** It is the same for a thing that you may not see and for a thing that does not exist, and it repeats nothing of your request. The operator finds the reason in the audit log, by the correlation id in the header `Atoom-Correlation-Id`.

The token, device authorization and revocation endpoints do not use these types. They answer with `error` and `error_description`, as OAuth asks ([OAuth and OpenID Connect endpoints](/reference/contracts/#oauth-and-openid-connect-endpoints)).

## The types

| `type` | Status | Meaning | What to do |
|---|---|---|---|
| [`https://sluis.id/problems/invalid-request`](#invalid-request) | 400 | The request does not have the right form, or cannot be done as things are now | Correct the request |
| [`https://sluis.id/problems/unauthenticated`](#unauthenticated) | 401 | There is no valid token | Sign in again |
| [`https://sluis.id/problems/forbidden`](#forbidden) | 403 | You are not allowed to do this | Ask the operator for access |
| [`https://sluis.id/problems/not-found`](#not-found) | 404 | There is nothing here, or nothing that you may see | Check the address and the names |
| [`https://sluis.id/problems/method-not-allowed`](#method-not-allowed) | 405 | The address does not take this HTTP method | Use a method of the `Allow` header |
| [`https://sluis.id/problems/conflict`](#conflict) | 409 | Another change came first | Read again, then repeat |
| [`https://sluis.id/problems/too-large`](#too-large) | 413 | The body is too large | Send less |
| [`https://sluis.id/problems/unsupported-media-type`](#unsupported-media-type) | 415 | The `Content-Type` is not the one of the endpoint | Correct the header |
| [`https://sluis.id/problems/rate-limited`](#rate-limited) | 429 | A limit was reached | Wait, then repeat |
| [`https://sluis.id/problems/server-error`](#server-error) | 500 | sluis has a fault | Tell the operator |
| [`https://sluis.id/problems/not-implemented`](#not-implemented) | 501 | This installation does not serve the function | Do not repeat |
| [`https://sluis.id/problems/unavailable`](#unavailable) | 503 | sluis cannot answer now | Repeat later |
| [`https://sluis.id/problems/deadline-exceeded`](#deadline-exceeded) | 504 | The answer took too long | Check, then repeat |

### invalid-request

A parameter or a field is missing, unknown, sent twice or malformed. On a Connect service `code` says more: `invalid_argument` is a request to correct, and `failed_precondition` is a good request that the present state does not allow, such as a change of a version that is no longer the newest.

### unauthenticated

The call has no token, or a token that is expired, revoked or not made for this service.

### forbidden

sluis knows who you are, and no rule gives you this. Some rules ask for a recent sign-in, so signing in again can help. sluis also refuses a request that a page of another site made your browser send.

### not-found

The address is not one of sluis, or the object is not there. The answer is the same when the object exists and you may not know that.

### method-not-allowed

The `Allow` header lists the methods that the address takes.

### conflict

Somebody else changed the object between your read and your write, or created it first. `code` is `aborted` or `already_exists`.

### too-large

Each endpoint has a limit for its body. sluis stops reading at the limit.

### unsupported-media-type

A form is sent as `application/x-www-form-urlencoded`, and a call of a Connect service as `application/json`.

### rate-limited

Too many requests came from one address or one client, or one call asked for too much. The header `Retry-After` gives the seconds to wait. The answer does not say which limit it was. The limits are on [Contracts and errors](/reference/contracts/#limits-at-the-edge).

### server-error

This is a bug or a wrong installation, and a correct request can get it too. Give the operator the correlation id.

### not-implemented

The installation does not have the function, or runs an older release.

### unavailable

A part that sluis needs is down. sluis refuses then, and never answers on a weaker basis.

### deadline-exceeded

sluis stopped waiting. The work may have been done, so check before you repeat a change.
