---
title: A resource server in Go
description: "For an author of a Go server, such as an MCP server: check a sluis token, publish the metadata, exchange it, and what each error means."
status: partial
sidebar:
  order: 11
---

The package `sluis.id/sdk/resource` is for a server that takes sluis access tokens: an MCP server, or the program behind one. It checks the token of each caller, serves the server's [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728), and exchanges the token when the server stands in front of another ([0021](/decisions/0021-clients/#mcp-authorization), [0097](/decisions/0097-a-token-names-the-agent-beside-the-person/#the-second-server)). It imports the standard library and go-jose only, and no MCP SDK.

The interface may change until sluis 1.0.0 ([0087](/decisions/0087-the-module-path-is-sluis-id-and-releases-restart-at-0-1-0/)). For a server that you cannot change, use [Envoy in front of it](/integrations/envoy/).

## What you declare

Each resource is a resource client in sluis, with a `resources` entry ([A token for a resource](/integrations/applications/#a-token-for-a-resource), [Scopes and agent clients](/integrations/applications/#scopes-and-agent-clients)). Your server has one **endpoint** for each. Two endpoints of one server have different client ids and never take each other's token.

| Field of `Endpoint` | What it is |
|---|---|
| `Resource` | The declared URI: `https`, with no query, fragment or percent-encoding |
| `ClientID` | The resource client. It is the `aud` of every token of this endpoint |
| `Name` | The name in the metadata |
| `Scopes` | The scopes the metadata advertises |
| `Required` | The scopes every request needs |
| `AllowPerson` | Also take a token without `act` |
| `Fronts` | The client ids of the servers in front of this one |

An endpoint is **closed by default**. It takes the token of an agent session, straight from the agent, and nothing else.

- `AllowPerson` also takes a person's own token, or a workload's. Such a token has no `scope`, so `Required` is not asked of it. A tool that a person may use checks `Caller.Agent` before it calls `Require`.
- `Fronts` makes the endpoint a server behind. It then takes the token of one of those servers and nothing else: not the agent's own token and not a person's.

## Check a token and publish the metadata

```go
server, err := resource.New(resource.Config{
	Issuer: "https://sluis.example.org",
	Endpoints: []resource.Endpoint{{
		Resource: "https://db.example.org/", ClientID: "example-db", Name: "Example database",
		Scopes: []string{"example.read"}, Required: []string{"example.read"},
	}},
	Refused: func(ctx context.Context, r resource.Refusal) {
		slog.InfoContext(ctx, "refused", "endpoint", r.Endpoint, "reason", r.Reason)
	},
})
if err != nil {
	return err
}
defer server.Close()

protected, err := server.Protect("example-db", tools)
if err != nil {
	return err
}
path, metadata, err := server.Metadata("example-db")
if err != nil {
	return err
}
mux.Handle("/", protected)
mux.Handle(path, metadata)
```

`Config.HTTPClient` sets the client that asks the issuer, for instance with a CA of your own. The issuer uses `https`. Redirects are never followed.

The token is read from one `Authorization: Bearer` header only, and checked as [Verifying tokens](/integrations/applications/#verifying-tokens) says. The keys come from the issuer's discovery document and are kept no longer than their `max-age`, and never longer than five minutes. Your handler gets no `Authorization` header.

Serve the metadata at the path `Metadata` returns. It needs no sign-in: a client reads it before it has a token.

## Who is calling

```go
func readRow(ctx context.Context) error {
	caller, _ := resource.CallerFrom(ctx)
	// caller.Person decides which rows, caller.Agent which program asks.
	if err := resource.Require(ctx, "example.write"); err != nil {
		return err // a *resource.ScopeError
	}
	// ...
}
```

`Caller` holds `sub`, `act.sub`, `client_id`, `sid`, `scope`, `groups`, `auth_time`, `acr`, `amr` and `exp`. It holds no token. `Require` asks for one more scope than the endpoint does. A person's own token has no scope, so `Require` refuses it.

## Exchange for a server behind

A server in front never passes the caller's token on. It exchanges it for a token for the server behind ([the request and the answer](/reference/contracts/#the-exchange-of-a-server-in-front)). The server in front declares `keys`, and the policy names the pair ([A server in front of another](/integrations/applications/#a-server-in-front-of-another)).

Make a PKCS#8 key, and declare its public half in the client's `keys`:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out client-key.pem
```

```go
key, err := resource.ReadKey("client-key.pem")
if err != nil {
	return err
}
exchanger, err := resource.NewExchanger(resource.ExchangerConfig{
	Issuer: "https://sluis.example.org", ClientID: "example-db", Key: key, KeyID: "db-1",
})
if err != nil {
	return err
}
defer exchanger.Close()

source, err := exchanger.Source("example-behind") // add scope names to ask for fewer
if err != nil {
	return err
}
transport, err := source.Transport("https://behind.example.org", nil)
if err != nil {
	return err
}
behind := &http.Client{Transport: transport}
```

Make the request behind with the context of the caller's request. That context is what names the caller:

```go
req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://behind.example.org/rows", nil)
```

- In an MCP tool, use the context that the tool handler gets, and check that your MCP SDK makes it from the HTTP request of that call. A context kept from an earlier request names the caller of that request.
- The transport sends the token to its one origin only, and the origin uses `https`. For a server behind with a certificate of your own CA, give `Transport` a base transport that trusts it. A request for another origin, a redirect included, fails with `ErrOrigin` and nothing is sent.
- `source.Token(ctx)` gives the token itself, for a transport of another kind.
- A token is kept in memory per caller's token, audience and scopes, and renewed shortly before its end. It is never used past its end or past the end of the caller's token.
- One endpoint has one exchanger: the client id and the key are the endpoint's own.

:::caution
When the exchange fails, the request fails. Do not send it with an identity of your own instead: that would give the person rights they may not have.
:::

## What the server behind does

The server behind uses the same package, with `Fronts` set to the client ids of the servers in front. It does not trust a header that says who is calling. It decides with `Caller.Person`, `Caller.Agent` and `Caller.Scopes`, and can read in `Caller.Client` which server asked. The exchanged token lives 300 seconds at most.

## Errors

### What a caller of your server gets

| Answer | `Reason` | What it means to the person |
|---|---|---|
| 401, no `error` | `no_token` | Their program has not signed in yet. It reads the metadata and starts the sign-in |
| 401 `invalid_token` | any other word of the list but the two below | The token is not good here: expired, for another resource, or from a kind of caller the endpoint does not take. Their program refreshes, or signs in again |
| 403 `insufficient_scope` | `insufficient_scope` | They did not allow the program a scope the resource needs. The program asks them again |
| 503 with `Retry-After` | `unavailable` | sluis does not answer. Nothing they did is wrong. Try again later |

The body says nothing about why. The word goes to `Config.Refused`, for your log. It is from a closed list and never holds a token or a claim's value.

A tool that needs one more scope gets a `*resource.ScopeError`. Tell the person which scope to allow.

### What the exchange gives

| Error | When | What to tell the person |
|---|---|---|
| `ErrNoCaller` | The context did not come from a request that `Protect` let through | Nothing: it is a mistake in the program |
| `*RefusedError` | sluis says no, or would say no, so nothing is sent. `Code` is the OAuth error | They may not do this now. Trying again does not help until something changes |
| `*UnavailableError` | sluis did not answer, answered 5xx or 429, or answered something that is no answer | Try again later |

The codes are those of [the exchange](/reference/contracts/#the-exchange-of-a-server-in-front):

| `Code` | Look at |
|---|---|
| `invalid_target` | The server behind, and the policy rule that names the pair |
| `invalid_scope` | The person did not allow the scope, or lost it |
| `invalid_request` | The token or the agent's session is over: the program signs in again |
| `unauthorized_client` | A person's own token cannot be exchanged |
| `invalid_client` | Your server's key or `kid` does not match what is declared |

Find the type with `errors.As`. An RPC library may give every error of a transport one code of its own: Connect reports a refusal as `unavailable` too. Look at the type before that code, or the program tries again after a refusal.

A refusal is answered again for five seconds without asking. While sluis does not answer, a kept token that is still valid is used.

## Test your server

The package `sluis.id/sdk/resource/resourcetest` is an issuer in the process: discovery, keys and the exchange, with tokens of each kind, also wrong in one chosen way. It can be switched off, told to refuse, and it counts the requests. It listens on `127.0.0.1` with `http`, so the configuration under test sets `LoopbackHTTP`. A program that is no test panics at start when it links the package.

The example of the Go package shows a server with two endpoints and one program behind them.
