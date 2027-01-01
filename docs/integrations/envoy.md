---
title: Envoy in front of a server that checks no token
description: "For an operator of an MCP server that cannot check a sluis token itself: a standard Envoy with a fixed file, what it checks and how to run it."
status: partial
sidebar:
  order: 12
---

An MCP server that somebody else wrote often checks no token at all. Put a standard [Envoy](https://www.envoyproxy.io/) in front of it, in the same pod, with a fixed configuration. No controller and no code of ours is needed.

The files are in [`deploy/envoy`](https://github.com/opwerm/sluis/tree/main/deploy/envoy):

- [`mcp.yaml`](https://github.com/opwerm/sluis/blob/main/deploy/envoy/mcp.yaml), the configuration, with example names;
- [`store-token.yaml`](https://github.com/opwerm/sluis/blob/main/deploy/envoy/store-token.yaml), for the [optional way out](#the-way-out).

The configuration was tested with Envoy 1.39.6. The test is [`tests/e2e/envoy`](https://github.com/opwerm/sluis/tree/main/tests/e2e/envoy), and `just envoy-smoke` runs it. It reads `mcp.yaml` itself and replaces only addresses, ports and the issuer. Another version of Envoy may behave in another way, so run the test with yours.

## When to use it

- **Use it** for a server that you cannot or will not change.
- **Use the [Go library](/integrations/resource-server/) instead** for a server of your own in Go. The library knows who is calling, can ask for a scope per tool, and can exchange the token for a server behind. Envoy does none of that here.

## What you declare

Declare one resource client with one resource, `agents: true` and one scope, as under [Scopes and agent clients](/integrations/applications/#scopes-and-agent-clients). The file uses these example values:

| In the file | What it is |
|---|---|
| `https://sluis.example.org` | The issuer |
| `https://mcp.example.org/db` | The resource's URI. Its path, `/db`, is the path Envoy serves |
| `example-db` | The resource client. It is the `aud` of every token |
| `example.read` | The scope every call needs |

Replace them all. The comment at the top of the file lists them. The scope is also in a regular expression, with its dot written as `\.`.

The server behind listens on `127.0.0.1:8000`, at the path `/mcp`. Envoy listens on port 8080 without TLS, so something in front of the pod ends TLS. The admin address is on `127.0.0.1` only.

## What the file checks

A call gets to the server only when all of this holds:

- the signature, against the issuer's keys;
- `typ` is `at+jwt` and `alg` is `ES384`;
- `iss` is the issuer, and `aud` is one string, your client id;
- the token has not expired, `nbf` has passed, and it claims to live at most one hour;
- `scope` holds the scope as a whole word;
- `act.sub` is there, and `act` holds no second `act`. So a person's own token is refused;
- `sub`, `jti` and `sid` are there;
- `client_id` is equal to `act.sub`. So the token of a [server in front](/integrations/applications/#a-server-in-front-of-another) is refused;
- a `POST` is one readable JSON-RPC call, or an answer to the server. A batch, a body that is not JSON and a body of another content type are refused. A body over 4 MiB gets 413.

The server behind never gets the `Authorization` header. Everything else is refused.

| Answer | Why |
|---|---|
| 401 with `WWW-Authenticate` | No token, or a token that does not pass the checks of signature, issuer, audience or time. The header names the metadata, so an MCP client finds the sign-in |
| 403 `insufficient_scope` | A valid token that the other rules refuse. The same header text comes for each of them, also when the scope is not the reason |
| 503 with `Retry-After` | The keys could not be fetched. Nothing is wrong with the caller's token |

Envoy also serves the [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728) at `/.well-known/oauth-protected-resource/db`, without a token.

## What the server behind must not do

- **It must listen only on the loopback address** of the same pod. A server that listens on the pod's address can be reached around Envoy, with no check at all.
- **It does not get the name of the person or the agent.** Envoy sends it no token and no header about the caller. Do not let it trust such a header: a caller can send one.
- **Stop a stock server's own usage reports,** if it has them, with its own settings.

## The log line

Envoy writes one JSON line to its standard output for each request:

```json
{"audit":"mcp","time":"…","status":200,"ms":5,"why":"via_upstream","resource":"example-db","person":"…","agent":"…","client":"…","method":"tools/call","answer":1,"tool":"read_row","http":"POST","path":"/db"}
```

It holds no query, no argument of a call and no token.

## The way out

The server may need to call a data store with the pod's own token, for instance a projected ServiceAccount token. The second listener in `mcp.yaml` does this. The server calls `http://127.0.0.1:8001`, and Envoy sends the call to `store.example.org` over TLS with the token from a file in the `Authorization` header. An `Authorization` header from the server is replaced.

Put `store-token.yaml` at `/etc/envoy/store-token.yaml`, and mount the token at `/var/run/secrets/store/token`. If the server needs no such token, delete the three parts of `mcp.yaml` that are marked `optional`.

**Keep this listener on `127.0.0.1`.** Whoever can reach it calls the store as the pod.

| The token file | What happens |
|---|---|
| Replaced by a move, as Kubernetes renews it | The new token is sent, with no restart |
| Empty | Nothing is sent to the store. The server gets 503 |
| Removed | Envoy keeps sending the old token. Only a counter shows it |
| Changed in place | Envoy keeps sending the old token |
| Ends with a line end | Nothing is sent. The server gets 503 |

## Operations

**Alert on these counters,** from the admin address. `/ready` answers 200 while the keys are missing and while the token file is empty, so it shows neither.

| Counter | It means |
|---|---|
| `http.mcp.jwt_authn.jwks_fetch_failed` | The keys could not be fetched |
| `http.out.credential_injector.failed` | A call to the store had no token to send |
| `sds.store-token.key_rotation_failed` | A renewed token file could not be read. The old token is in use |

`http.mcp.jwt_authn.denied` and `http.mcp.rbac.denied` count refused calls.

**When a signing key is withdrawn, restart every such Envoy.** Do not wait for the next fetch of the keys: while sluis does not answer, Envoy keeps the keys it has.

**A stream lives at most one hour** after its token was checked, also when the token expires or the right is withdrawn in that hour.

**Size.** On a small arm64 board, with one worker, Envoy used 63 MB of memory, was ready in 0.4 s, and took about 6 ms of processor time for each call, the check of the signature included.

## Limits

- **With Envoy's own OpenID Connect sign-in** (its `oauth2` filter, which this file does not use), a page address of up to 652 bytes works: Envoy puts it into `state`, and sluis takes a `state` of up to 1024 characters.
- **There is no right per tool.** One scope opens the whole server. The tool name in the log is what the caller wrote, and no rule may depend on it: servers read JSON in different ways. In a test, one stock server ignored `Name` and `Method` written with a capital letter, and another refused them.
- **One endpoint** in the file. A second one needs its own provider, routes and rules.
- **The server behind has to answer within 60 seconds** with its response headers. A stream may then go on.
