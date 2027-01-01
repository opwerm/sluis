---
title: Contracts and errors
description: "How every sluis contract is written: Protobuf packages and versions, which services are public, deadlines, ids, idempotency, pagination and the error model."
status: target
sidebar:
  order: 4
---

Every major component of sluis is a ConnectRPC contract, written in Protobuf under `proto/`, even when caller and callee share a process ([0002](/decisions/0002-families-of-actors/#contracts); in process the call goes over an in-memory transport, [atoom 0009](https://github.com/opwerm/atoom/blob/master/docs/decisions/0009-connectrpc-in-process.md)). The one exception is Cedar, which is used as a library ([Policy](/reference/policy/#what-atoom-supplies)). This page is the rule book every `proto/` file and every HTTP endpoint follows. The endpoints themselves are on [Architecture](/architecture/#the-external-api-surface); which actor may call which is the call graph of the [actor registry](/reference/actors/).

## Packages and files

- **One package per owner, and one service per owning actor.** A contract belongs to the actor that serves it, or to the port or the integration kind it defines:

  | Owner | Package | Example service |
  |---|---|---|
  | An actor | `sluis.<actor>.v2alpha1` | `sluis.exchange.v2alpha1.ExchangeService`, `sluis.store.v2alpha1.StoreService` |
  | A port, served by its drivers | `sluis.port.<port>.v2alpha1` | none today: every port is atoom's |
  | The integration contracts | `sluis.integration.v2alpha1` | `IntegrationService`, `UpstreamService`, `FactsSourceService` |
  | Types shared by several packages | `sluis.type.v2alpha1` | `Address`, `Grant`, `HttpReply` |
  | Types shared with atoom's ports and drivers, which atoom owns | `atoom.common.v1alpha1` | `Refusal`, `IndexEntry` ([atoom](https://github.com/opwerm/atoom/tree/master/common), vendored under `third_party/atoom`) |
  | A port that atoom owns, served by its drivers | `atoom.<port>.v1alpha1` (the index: `v1alpha2`) | `atoom.key.v1alpha1.KeyStoreService`, `atoom.store.v1alpha1.ItemService`, `atoom.source.v1alpha1.SourceService`, `atoom.blob.v1alpha1.BlobService`, `atoom.transport.v1alpha1.TransportService`, `atoom.index.v1alpha2.IndexService`, `atoom.destination.v1alpha1.DestinationService` (vendored under `third_party/atoom`) |

- **A hyphen in an actor's name becomes an underscore:** `sluis.ssh_ca.v2alpha1`.
- **Files live at the package's path:** `proto/sluis/exchange/v2alpha1/exchange.proto`. The Go and Rust code is generated from them and is not committed under `proto/`.
- **Style:** services are `<Noun>Service`; a method is a verb or a verb and a noun (`Get`, `Cas`, `IssueCertificate`); its messages are `<Method>Request` and `<Method>Response`; fields are `snake_case`; every enum's zero value is `<ENUM>_UNSPECIFIED` and means "not set". A field number is never reused: a removed field becomes `reserved`.

## Versions

- **`v2alpha1` until 1.0.0** ([0087](/decisions/0087-the-module-path-is-sluis-id-and-releases-restart-at-0-1-0/)). The name of a package says which contract it is, not which release speaks it. Before 1.0.0 a minor release may change a contract that other programs call, and the CHANGELOG names the change. The parts of sluis itself are different: from 0.1.0 on, those of two neighbouring releases work together, so that an update can roll ([0001](/decisions/0001-v1-and-v2-lines/#n-and-n-1-inside-a-major-version)).
- **`v2` from 1.0.0 on, frozen under the compatibility rule.** A field, a method, a service or an enum value may be added; nothing may be removed, renamed, renumbered or changed in meaning. A breaking change is a new package version beside the old one, for a deprecation window.
- **CI checks `proto/` for breaking changes** against the last release once `v2` exists ([GOVERNANCE.md](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/GOVERNANCE.md)).

## Surfaces

| Surface | Who calls it | How | Where it is defined |
|---|---|---|---|
| OAuth and OpenID Connect endpoints | Browsers, clients, relying parties | Plain HTTP on the issuer's origin, not Connect: `entry` parses and routes each request to `signin` or `exchange` | The standards ([Endpoints](/architecture/#oidc-and-oauth-endpoints)) |
| Discovery and the key set | Anyone | Static documents in a bucket of the boundary ([0017](/decisions/0017-identity-and-sign-in/#issuers)) | The standards |
| Public Connect services: the [API of the console](#the-api-of-the-console) (JSON only, on a host of its own), the signing API, KV (`sluis.kv.v2alpha1.KvService`), an operator's view of the sign-ins and agent sessions of another person, and of the programs that were told of an end (`sluis.sessions.v2alpha1.SessionsService`), an operator's holds of people and the passkeys of a person (`sluis.persons.v2alpha1.PersonsService`) and the writing of limits (planned) | The console's single-page application, declared clients, CI jobs | Connect over HTTPS through `entry`, JSON or binary Protobuf | `proto/`, published as generated OpenAPI |
| Internal services: actor to actor | The callers the call graph allows; `sluis.session.v2alpha1.ConsoleService` takes `console` alone ([How the console acts for an operator](/architecture/#how-the-console-acts-for-an-operator)) | Connect over a Unix socket with peer credentials, a Lambda invoke, in-cluster gRPC with a projected service-account token whose audience the callee checks, behind a NetworkPolicy (mutual TLS between callers is later work), or HTTPS with mutual TLS between boundaries; binary Protobuf | `proto/` |
| Admin sockets of `key@` and `session` | Root on the node, with the `sluis` command | Connect over a Unix socket of its own, `/run/sluis/<actor>/<boundary>/admin.sock`, mode 0600. The uid of the peer is read from the kernel before the request, and only root passes. No token is read; `session` refuses a request that carries one. `session` serves the calls of `PersonsService` there and `End` and `ListLogouts` of `SessionsService`, and nothing else ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/), [0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/)) | `proto/` |
| Port contracts | The owning holder's port library | Connect over the driver's Unix socket | atoom's `<port>/proto/`, vendored under `third_party/atoom/proto` ([atoom's architecture](https://github.com/opwerm/atoom/blob/master/docs/architecture.md)) |
| Integration contracts | Core actors | As internal services | `proto/sluis/integration/` ([Integration contracts](/architecture/components/#integration-contracts)) |

- **`entry` serves no business logic of its own.** It validates each request against closed parameter lists generated from these contracts and from the standards, and forwards it to the owning actor ([0002](/decisions/0002-families-of-actors/#work-actors)).
- **An internal service is never reachable through `entry`.** The generated routing table lists the public methods only; any other path is refused as unknown.
- **The call graph is default deny.** A caller may call a method only if the actor registry names the edge; one interceptor in every process enforces it, and each transport enforces it again ([0003](/decisions/0003-units-transports-and-fusion/#the-call-graph)).

## Every call

- **A deadline.** Every call carries one (`Connect-Timeout-Ms`); a method without one gets the default its contract declares. A callee never extends its caller's deadline, and passes what is left to the calls it makes.
- **A correlation id.** `entry` gives every request a random 128-bit id (UUID version 4), returns it to the caller in a response header, and passes it in the metadata of every internal call that request causes. A client cannot choose it; one it sends is ignored. A support question with the id finds the records of the request ([0016](/decisions/0016-telemetry/#the-correlation-id)). The OCSF field `metadata.correlation_uid` of an audit record holds the W3C trace id, not this id ([0016](/decisions/0016-telemetry/#pointing-from-audit-to-a-trace)).
  - **The header is `Atoom-Correlation-Id`,** the name of atoom's call context, which also fixes its format and what a client and a server do with it ([call context](https://github.com/opwerm/atoom/blob/master/docs/call-context.md)). The old name `Sluis-Correlation-Id` is no longer read.
  - **Built:** the rename (step B14 of atoom's [plan](https://github.com/opwerm/atoom/blob/master/docs/plan.md)). The kits send `Atoom-Correlation-Id` and `entry` returns it, since atoom 0.12.0, and since atoom 0.14.0 a server reads the new name only: a peer that still sends only `Sluis-Correlation-Id` reaches the handler with no correlation id.
- **Trace context.** W3C Trace Context headers are passed on; only internal actors use a remote parent, and the telemetry rules are [0016](/decisions/0016-telemetry/). A span never carries what an audit record says ([0016](/decisions/0016-telemetry/#pointing-from-audit-to-a-trace)).
- **Idempotency.** Every public method that changes something takes a `request_id` field, chosen by the client, unless a repeat of the same request changes nothing, which its contract then says; `entry` also accepts an `Idempotency-Key` header and copies it in, and refuses both with different values. A request id is scoped to the client and the method and remembered for 24 hours with its outcome. A repeat returns the first outcome; a contract may remember an id longer, as KV does for as long as the version that the write made; a reused id with another payload is refused (`failed_precondition`); a repeat while the first is still running is `aborted` (HTTP 409). A usage record has an idempotency key of its own, which is audit's ([the usage class](https://github.com/truvity/audit/blob/master/docs/decisions/0006-the-usage-class.md)).
- **A check before a change.** A resource that several callers change carries an `etag` in its contract, and a method that changes it takes `if_match`: the change happens only while the resource still has that etag, and is refused otherwise (`failed_precondition`). A plain HTTP front maps the two to the headers `ETag` and `If-Match`. KV is the first contract with it ([0085](/decisions/0085-kv-is-a-package-of-its-own-and-its-calls-can-be-sent-again/)).
- **Pagination by cursor.** A list method takes `page_size` and `page_token`, and returns `next_page_token`, empty on the last page. Every contract declares a default and a maximum `page_size`; a larger request is cut to the maximum and a negative one is `invalid_argument`. A token is opaque, bound to the query that made it and to the caller, and expiring; a token used with another query, or one that does not decode, is `invalid_argument`. The target type is `bytes`. The item, index and reader contracts carry it as `bytes` today; sluis's store service ([Store API](/reference/store-api/#the-service)) and atoom's blob port still carry it as a `string`, and changing them is planned.

- **A refused call is audited.** The guard that wraps every server (`MayCall` in the Go kit, `may_call` in the Rust kit) refuses a call with `permission_denied` and the reason `caller` (no known peer, or a uid of another boundary) or `call_graph` (a known caller that the call graph does not allow), before the message is decoded. The callee audits each such refusal as a fact that names the caller and the method and never the payload. The kits log the refusal today; the audit fact is planned.

### The token exchange request

`sluis.exchange.v2alpha1.TokenExchangeRequest` is the Connect form of an RFC 8693 request that `entry` parses from the token endpoint. It carries the RFC 8693 parameters (`grant_type`, `subject_token`, `subject_token_type`, `audience`, `resource`, `scope`, `requested_token_type`, `client_id`, and `actor_token` with its type, which is refused) and the client's authentication:

| Field | Carries | When |
|---|---|---|
| `authorization` | The HTTP `Authorization` header, for HTTP Basic (`client_secret_basic`) | Now |
| `client_secret` | The secret in the body (`client_secret_post`) | Now |
| `client_assertion_type`, `client_assertion` | A signed client assertion, `private_key_jwt` (RFC 7523 section 2.2) | Now |

A request that carries two of `authorization`, `client_secret` and an assertion is refused with `invalid_request`, because a client uses one method in a request (RFC 6749, section 2.3). The same fields are on `TokenRequest`, `RevokeRequest` and `DeviceAuthorizationRequest` of `session`; [Client authentication](#client-authentication) says what is accepted. A public client sends `client_id` and no secret, and is served only when it is a client of the `native` profile exchanging a token issued to itself: the `client_id` must be the client of the subject token, and any other request without credentials is `invalid_client`. A confidential client authenticates, and its subject token may be a public native client's. The rules, and the restriction on which tokens may be subjects (lifting it needs a guard against exchanging an exchanged token first), are in [0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange); a failed authentication is `invalid_client` with the uniform answer of [Uniform refusals at the edge](#uniform-refusals-at-the-edge). Discovery advertises `token_endpoint_auth_methods_supported` for the endpoint as a whole, because RFC 8414 has no list per grant: `none`, `client_secret_basic`, `client_secret_post` and `private_key_jwt`. A public client uses `none` for `authorization_code` and `refresh_token`; a confidential client uses one of the other three for every grant.

One more client authenticates here and nowhere else: a resource client that declares `keys`, which is a [server in front](#the-exchange-of-a-server-in-front) of another. It alone may send `scope`.

### Client authentication

A confidential client authenticates at `/token` (every grant it uses, the token exchange and the device grant included), at `/revoke` and at `/device_authorization`. Which way is its declaration's, never the request's:

- A client that declares no `keys` authenticates with its secret, by HTTP Basic or in the body. An assertion from it is refused.
- A client that declares `keys` authenticates with a signed assertion only. Its secret is refused, and it needs no `InstallationClientSecret`; one that the secret source holds anyway is read by nobody. There is no fallback from one way to the other.

A resource client (kind `exchange`) may declare `keys` too. It never has a secret. Its assertion authenticates it at the token exchange only, as a [server in front](#the-exchange-of-a-server-in-front); at every other endpoint it is refused as before.

The assertion (RFC 7523 section 3; OpenID Connect Core section 9):

| Part | Rule |
|---|---|
| `client_assertion_type` | Exactly `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` |
| `client_assertion` | A compact JWS of at most 4096 bytes |
| `alg` | `ES256` or `ES384`, and the one that fits the key |
| `kid` | Required. It is looked up in the client's own declared `keys` and nowhere else |
| `jwk`, `jku`, `x5u`, `x5c`, `crit`, `b64` | Refused in the header |
| `iss`, `sub` | Both the client id |
| `aud` | The issuer, as a string or as an array of exactly that one value. **The URL of the token endpoint is not accepted** |
| `exp` | Required, not passed, and at most 60 seconds ahead plus 30 seconds of clock skew |
| `iat`, `nbf` | Optional. Neither may be more than 30 seconds in the future, and with `iat` the assertion lives at most 60 seconds (`exp` − `iat`) |
| `jti` | Required, 1 to 128 characters. An assertion is accepted once, whether `session` or `exchange` sees it |
| `client_id` | Optional beside an assertion; when present it is the same client |

Every refusal is the same `invalid_client` with status 401, whether the client is unknown, has no keys, or signed wrongly; the reason is in the log and the audit record (`client_assertion`, `client_assertion_replay`). A store that cannot take the mark of a `jti` is `unavailable`, not a refusal of the client. The assertion is never logged or recorded.

Changing how a client authenticates does not end its sessions ([0021](/decisions/0021-clients/#the-client-declaration)): its refresh tokens then need the new way. A spent code presented with an assertion that does not authenticate ends nothing.

Discovery names `ES256` and `ES384` in `token_endpoint_auth_signing_alg_values_supported` and `revocation_endpoint_auth_signing_alg_values_supported`.

### Resources

A sign-in can name one [declared resource](/integrations/applications/#a-token-for-a-resource) with `resource` (RFC 8707; [0021](/decisions/0021-clients/#resources)). The access token is then for the resource client.

| Where | `resource` |
|---|---|
| Authorization request (`GET` or `POST`) | None, or one declared URI, matched byte for byte. Anything else (several, empty, relative, with a fragment, not declared) goes back to the client's `redirect_uri` with `error=invalid_target` |
| Device authorization | The same, answered with status 400 `invalid_target` |
| `/token`, `authorization_code` and `refresh_token` | Left out, or the one that the sign-in named; anything else is `invalid_target`, and it spends neither the code nor the refresh token |
| `/token`, `device_code` | Not a parameter: the device authorization said it |
| `/token`, token exchange | Refused with `invalid_target`: an exchange names its `audience` |

`audience` stays refused at the authorization request. The repeated field `resource` of `AuthorizeRequest`, `TokenRequest` and `DeviceAuthorizationRequest` carries every value that was sent, so that `session` decides; `entry` picks none.

With a resource:

- The access token's `aud` is the id of the resource client, `client_id` is the client that asked, and `groups` is narrowed to the resource client as at an exchange. The ID token is the same as without a resource. No claim holds the URI.
- The access token lives for the shortest of the issuer's lifetime, the asking client's `ttl_cap`, the resource client's `ttl_cap` and the resource's `ttl_cap`, and never past the session chain.
- The person has to satisfy the asking client's `requires`, the resource client's `requires` and the resource's `requires`. `policy` is asked `token.issue` for the asking client, then `token.exchange` about the resource client with the asking client as the requester, so a rule on that pair applies, a step-up included. A refusal tells the client no reason; the record and the log say `resource_denied`.
- The session chain records the resource. Every refresh checks the declaration, the entitlement and policy again. A resource that is not declared any more, or that another client declares now, refuses the refresh with `invalid_target`; the chain does not end.
- The token is not the client's own, so UserInfo refuses it, and the token exchange does not take it as a subject token.

### Tokens of an agent session

`session` issues such a token when an agent client redeems the code of a consent ([The sign-in of an agent client](/integrations/applications/#the-sign-in-of-an-agent-client)), and at each refresh of the session that the redemption made. It is for a declared resource, every other part of sluis that takes a sluis access token refuses it ([0097](/decisions/0097-a-token-names-the-agent-beside-the-person/)), and no ID token comes with it.

The redemption:

| | |
|---|---|
| Grant | `authorization_code` with `code`, `redirect_uri` and `code_verifier`, within 60 seconds of the person's **Allow** and while the browser sign-in in which it was pressed lives |
| Answer | `access_token`, `token_type` (`Bearer`), `expires_in`, `scope` and `refresh_token`. No `id_token` |
| Lifetime | The shortest of `TokenLifetime.agent_access_token`, `TokenLifetime.access_token`, 300 seconds when a scope changes something, the `ttl_cap` of the agent client, of the resource client and of the resource, and what is left of the consent |
| Refusals | `invalid_grant` for a code that is unknown, expired or used, for one whose sign-in has ended, and for a consent that does not hold any more (the hold, `policy`, `leavers`, a scope, the cap); `invalid_target` for a resource that takes no agents any more. A code presented again ends the session it made |

The refresh:

| | |
|---|---|
| Grant | `refresh_token` with `refresh_token`; `scope` for a part of what the person allowed, and `resource` if it is the one of the session. A refresh token is replaced at each use, as a person's is: the one before it is answered again for 30 seconds with the same successor, and after that it ends the session |
| Answer | The same members and the same lifetime as at the redemption, with a new `refresh_token`. `scope` names the scopes of this token, so read it at every answer |
| Scopes | Those that the person allowed, that the request asks for (all when it has no `scope`), that the resource still declares and that the person still holds. One that changes something now and did not at the consent is left out. A scope that is left out is back when the reason is gone: the session keeps what the person allowed |
| Limits | The session ends 14 days after its last refresh (`agent_refresh_idle`) and 30 days after the consent (`agent_session_absolute`), however often it is refreshed. The person's sign-out does not matter |
| Refusals that end nothing | `invalid_grant` while an operator holds the person, `policy` does not admit them to the client or the resource, or the upstream declares no `leavers`; `invalid_target` while the resource takes no agents or belongs to another client; `invalid_scope` for a scope that the person did not allow, and when no scope is left. The same refresh token works again when the reason is gone |
| Refusals that are final | `invalid_grant` for a session past its limits, one that the person or an operator ended, and a refresh token that was used before |

An access token of an agent session has two claims more than another one:

| Claim | Value |
|---|---|
| `act` | `{"sub": "<agent client id>"}`, with no other member and never nested |
| `scope` | Scope names with one space between two, at least one, none twice, at most 16 |

`signer` signs a token with them only when all of this holds, and refuses every other with the reason `claims` and the path of the claim:

- It is an access token. An ID token and a logout token never have `act` or `scope`.
- Both are there.
- `act.sub` is a client with `session_class: agent`. An agent client gets no access token without the two claims and no ID token.
- `act.sub` is the `client_id`, from every caller but `exchange`. From `exchange` the two differ, and the token has the form of [a server in front](#the-exchange-of-a-server-in-front): `signer` holds it to that form itself.
- The audience is a resource client with a resource that has `agents`, and its resources with `agents` declare every scope.
- It lives `TokenLifetime.agent_access_token` at most (30 minutes unset, 1 hour at most), and 300 seconds at most when a scope changes something. The other caps of a lifetime hold too.

UserInfo and the sessions service of `session` and KV refuse a token that has `act` or `scope`, whatever its audience and whatever the claim holds. So does `exchange` for a subject token, from every client but the server in front that the token is for. A resource client with the id `kv` or `sessions` cannot declare a resource with `agents`.

### The exchange of a server in front

A server that stands in front of another, such as an MCP server before the program that holds the data, exchanges the agent's token for a token for the program behind it ([0097](/decisions/0097-a-token-names-the-agent-beside-the-person/#the-second-server)). Both are resource clients. The server in front declares `keys`; the server behind has a resource with `agents`.

The request is a token exchange at `/token`:

```http
POST /token HTTP/1.1
Host: sluis.example.test
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&subject_token=eyJ...the agent's token...
&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
&audience=example-behind
&scope=example.read
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=eyJ...signed by the server in front...
```

`scope` is optional and narrows the new token. `actor_token` and `resource` are refused, as in every exchange. The answer:

```json
{
  "access_token": "eyJ...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "example.read"
}
```

There is no refresh token. The new token has these claims:

| Claim | Value |
|---|---|
| `sub`, `act`, `sid`, `auth_time`, `acr`, `amr` | As in the agent's token |
| `client_id` | The server in front |
| `aud` | The server behind |
| `scope` | See below |
| `groups` | What the person holds, narrowed to the server behind |
| `exp` | At most 300 seconds ahead, and never past the agent's token or the session. `ttl_cap` of the server behind and of its resources, the issuer's lifetime and `TokenLifetime.agent_access_token` hold too |

A scope is in the new token when all of this holds: the agent's token has it, and the request when it names any; the resource that the person allowed still declares it; a resource of the server behind with `agents` declares it; the person holds what every such resource and scope requires; and if it changes something, at either server, the person was told so when they allowed it.

`exchange` refuses unless all of this holds:

- The server in front authenticates with its assertion, and is the audience of the agent's token. It presents an agent's token only, never a person's.
- The token has `act` with the one member `sub`, the client is its own `client_id` and has `session_class: agent`, and the token has `scope` and `sid`. A token that this exchange issued is therefore never exchanged again.
- The session of the agent is alive: it exists, is not past its end and has not paused longer than `agent_refresh_idle`. The person's consent names this server and every scope of the token, and no operator holds the person.
- The audience is another resource client with a resource that has `agents`.
- `policy` allows two questions about the server behind, with the server in front as the requester: `token.exchange` and [`token.exchange_agent`](/reference/policy/#actions). No rule permits the second until you write it, so a pair of servers that no rule names is refused.

| Refusal | `error` |
|---|---|
| No assertion, a secret, a replayed or a wrong assertion | `invalid_client` (401) |
| A person's token from a server in front | `unauthorized_client` |
| The token or the session does not fit | `invalid_request` |
| The audience is unknown, is no server behind, is the server in front, or `policy` refuses the pair | `invalid_target`, the same for all |
| A requested scope that the token does not have, or no scope is left | `invalid_scope` |

A store, `policy`, `key@`, `signer` or audit that does not answer gives no token. Each exchange and each refusal is an audit fact with the person, the agent, the server in front, the server behind and the scopes.

The server behind verifies the token offline, as every resource server does, and decides with `sub`, `act` and `scope`. `client_id` tells it which server asked. The Go library does both sides ([A resource server in Go](/integrations/resource-server/)).

### The API of the console

The pages of the [small console](/decisions/0111-a-small-console-shows-the-people-and-ends-access/) call `sluis.console.v2alpha1`: `OperatorService` for the operator's own sign-in, and `PeopleService` for the people. The console front of `entry` serves both and hands each call to the actor `console`. The comments of the two files under `proto/sluis/console/v2alpha1/` say what each answer means and how a page uses it. The rest that a page and the actor `console` agree on:

- **One host, one prefix.** The bundle is at the root of the console's host, and the API under `/api/`: `POST /api/sluis.console.v2alpha1.PeopleService/ListPeople`. A page uses relative addresses and knows no other host. Every path outside `/api/` and `/assets/` that is no file of the bundle gives its `index.html`, so a page can have an address of its own. Below `/assets/` a name that is not there is 404: a page of an older bundle hears that its script is gone, and does not get a page in its place.
- **`entry` serves the bundle itself,** from the directory of its option `--bundle`. It reads every file once, when it starts, and answers from memory: a request names an entry of a closed table and never a path on the disk. It does not start with a bundle that holds a link, a file of another type, more than 256 files or more than 8 MiB. A file whose name ends in `-` and at least 16 hex digits of its content is `immutable` for a year; everything else is `no-store`. A new bundle is read at the next start.
- **JSON only, POST only,** with the header `Sluis-Console-Api: 1`. A call from a page of another host is refused: `Origin` must be there and be the console's own, and `Sec-Fetch-Site` must be `same-origin` when it is there. A call without an `Origin` is refused too, so no other token against forged calls is needed.
- **A refusal is problem details** ([Uniform refusals](#uniform-refusals-at-the-edge)) with one more member, `reason`: the message `Problem` in JSON. `entry` passes the reason only on this front, and only a word of the contract.
- **The sign-in comes back to `/callback`, a page of the bundle,** which posts the code to `FinishSignIn`. So no GET changes anything, and the console makes no HTML. This address is the one `redirect` of the console's client. The page takes the code out of the address first and then sends `FinishSignIn` exactly once: a second one with the same code is a replay, and ends the sign-in that the first one made. When it hears nothing, it asks with `WhoAmI`.
- **After any refusal of a Confirm the page reads the person again,** and also when no answer came. The call can have done a part of its work, or all of it.
- **`Release` lifts whatever block is there.** It cannot name the block that it means, so one that another operator sets just before it is lifted too; a page therefore reads the person again when it asks, and shows the block as it is then.
- **Both cookies are `__Host-`, `HttpOnly`, `Secure` and `SameSite=Strict`:** the one of the session, and one that lives for ten minutes and holds the `state` and the PKCE verifier of a sign-in. No script reads them. A cookie of the session that is there twice, or that no sluis set, counts as none, and `StartSignIn` takes it away, so it never stands in the way of a new sign-in.
- **`SignOut` ends the sign-in, and then takes both cookies away.** A copy of the cookie gives nothing from then on. Without a cookie it takes both away all the same. There is one exception: where policy gives no right to end the sign-in (`not_ended`), as for a held operator under a rule that forbids a held person everything, the browser loses its cookies and the sign-in stays. A copy of the cookie gives nothing while that rule holds, and works again when policy changes back, until the sign-in runs out. When `signin` does not answer, `SignOut` is refused with `REASON_UNAVAILABLE` and the browser keeps its cookie: the sign-in may still be there, and with the cookie the operator can try again.
- **`you` marks the operator.** It comes from the accounts of the operator's sign-in, for the list and for one person. A page offers no block and no removal of a passkey there, which sluis refuses with `REASON_SELF`. When `signin` does not say who the operator is, both calls are refused, and no list goes out without the mark.
- **The content security policy** of the pages is `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. The bundle has no inline script, no inline style, no `data:` address and nothing from another host.
- **Every method says what it does,** by the option `call`: whether it reads, prepares or ends something, which method shows first what it ends, the policy actions, and whether it needs a sign-in of the last 15 minutes. A test holds the contract to these rules.

## Errors

### Connect codes

A Connect error has a code and, inside sluis, an `atoom.common.v1alpha1.Refusal` detail with a reason from a closed list. The codes sluis uses, with the HTTP status of the Connect protocol:

| Code | HTTP | When |
|---|---|---|
| `invalid_argument` | 400 | The request does not fit the contract: a missing or malformed field, a value outside its range, a bad page token |
| `unauthenticated` | 401 | No credential, or one that does not verify |
| `permission_denied` | 403 | The caller is known and is not allowed this |
| `not_found` | 404 | No such object, or one the caller may not know exists |
| `already_exists` | 409 | A create-only write found the key taken |
| `aborted` | 409 | A compare-and-set lost to another writer, or a repeat of a request that is still running |
| `failed_precondition` | 400 | The state does not allow it: a reused request id with another payload, a revision the caller did not read |
| `resource_exhausted` | 429 | A quota or a rate limit, with `Retry-After` |
| `deadline_exceeded` | 504 | The deadline passed |
| `unimplemented` | 501 | A method or a feature the callee does not serve |
| `unavailable` | 503 | A dependency is down; sluis fails closed and never answers on a weaker basis |
| `internal` | 500 | A bug |

The integration contracts keep their own closed list as the `Refusal` reason, each with one Connect code ([Integration contracts](/architecture/components/#integration-contracts)):

| Reason | Code |
|---|---|
| `UNAVAILABLE` | `unavailable` |
| `UPSTREAM_REJECTED` | `failed_precondition` |
| `INVALID` | `invalid_argument` |
| `NOT_FOUND` | `not_found` |
| `RATE_LIMITED` | `resource_exhausted` |
| `UNSUPPORTED` | `unimplemented` |
| `STALE` | `failed_precondition` |

The guard of every server has two more reasons, both `permission_denied`: `caller` and `call_graph` ([Every call](#every-call)). The reasons of the store service are in [Store API](/reference/store-api/#refusals); those of each port are on its atoom page, such as the [store port](https://github.com/opwerm/atoom/blob/master/store/docs/store-port.md#refusals).

No vendor error text crosses the contract.

### Uniform refusals at the edge

A refusal tells a caller what to do, never why someone else may do more:

- **Inside sluis** the `Refusal` detail travels with the error, so the calling actor can act on it.
- **At `entry`** the detail is removed; the one exception is the closed list of reasons of the [console's API](#the-api-of-the-console), on the console's host alone. A public caller gets the status, one fixed body for it and the correlation id, nothing that names a client, an audience, a group, a grant or a policy rule. The reason goes into the audit record of the refusal.
- **The route decides the form of the body,** whoever refused and why. The token, device authorization and revocation endpoints answer as OAuth asks ([below](#oauth-and-openid-connect-endpoints)). Every other route answers with problem details ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)): `type`, `title` and `status`. The `type` is an address of this site for each kind of error, and never changes its meaning ([Problem types](/reference/problems/), [REQ-SEC-052](/requirements/sec/#REQ-SEC-052)).
- **A refusal of a public Connect service also has `code`,** the Connect code, for every status. For a refusal of its own `entry` gives the code of the status in the [table above](#connect-codes): `invalid_argument` for a 400, and also for a body that is too large (413) or of another media type (415); `unimplemented` for another method (405).
- **A refused and an unknown object look the same:** an audience the caller may not use and one that does not exist give the same answer ([Architecture](/architecture/#token-exchange-and-mint)).
- **Errors never show a value** of configuration or of a request, only the path of the field ([0004](/decisions/0004-the-data-model/#schemas-are-protobuf)).

### Limits at the edge

`entry` bounds what one client and one source address can cost on the endpoints that start work ([0036](/decisions/0036-volumetric-abuse/#inside-sluis)). The edge in front of the installation is the first line; these limits stay when it is not there.

| Limit | Endpoint | Counted by | Default |
|---|---|---|---|
| `token_client` | `/token` | the client | 1200 requests a minute |
| `token_address` | `/token` | the source address | 300 requests a minute |
| `authorize_client` | `/authorize` | the client | 1200 requests a minute |
| `authorize_address` | `/authorize`, `/passkeys/signin`, `/end_session`, `/sessions` and `/login/agent-consent`, which are one limit | the source address | 300 requests a minute |
| `recovery_address` | `/passkeys/add` and `/passkeys/register`, which are one limit | the source address | 30 requests a minute |
| `device_address` | `/device_authorization`; the polls that follow count at `/token` | the source address | 10 requests a minute |
| `device_entry_address` | the posts of the approval page, `/device` and `/device/decision`, which are one limit | the source address | 10 requests a minute |
| `device_user_code` | the same posts | the code that was typed | 5 requests in 10 minutes |
| `kv_address` | every method of `/sluis.kv.v2alpha1.KvService/`, which are one limit | the source address | 600 requests a minute |
| `sessions_address` | every method of `/sluis.sessions.v2alpha1.SessionsService/` and of `/sluis.persons.v2alpha1.PersonsService/`, which are one limit | the source address | 60 requests a minute |
| `console_address` | every method of the [console's API](#the-api-of-the-console), which are one limit | the sign-in, once `signin` has accepted it, and the source address before that | 240 requests a minute |
| `credentials_address` | `/credentials/<target>`, every target, which are one limit. `exchange` has a limit of its own for each program ([Keys for R2](/integrations/cloudflare/#how-often-a-program-may-ask)) | the source address | 300 requests a minute |

- **A stranger behind the same address does not stop a sign-in at the console that `entry` knows.** They can share an address, and then a stranger can empty its bucket. So a call with the cookie of a sign-in that `signin` has accepted counts in a bucket of that sign-in, with the same limit, and the bucket of the address is not asked. `entry` opens no cookie. It learns this from the answers: `console` answers a call that needs a sign-in only when `signin` has accepted the cookie, and `FinishSignIn` gives a new one. A refusal with `REASON_SIGNED_OUT` and a `SignOut` end it. These buckets are in the memory of `entry`, under a number that a hash with a random key makes of the cookie.
- **The rest of the console still counts by the address.** That is the first call of a sign-in after a restart of `entry`, and every new sign-in, which goes through `/authorize` and its limit `authorize_address` too. An action needs a sign-in of at most 15 minutes ago, so an operator has to renew theirs. While a stranger keeps one of the two limits of the address used up, nobody there can do that: an operator with an older sign-in can read but not act. There are two ways round: the [command line](/reference/cli/#holding-a-person) from another address, or `sluis persons hold --local` as root on a node.
- **A limit is a token bucket:** it admits `limit` requests in a burst and fills again in one `window`. A bucket is an item of the temp kind `RateWindow` (`<limit>/<subject>` in the id, the tenant `-`), lives as long as it takes to fill, and is not backed up, so an absent bucket is a full one.
- **The limits are the config kind `RateBound`** ([Kinds](/reference/kinds/#ratebound)), one optional document: a limit it names replaces the default, a limit it leaves out keeps it. Each is between 1 and 100000 requests, in a window between 1 second and 1 hour; the loader refuses anything else, and `entry` holds the same bounds when it reads. A tightened limit takes effect within five seconds.
- **A client is its id,** from `client_id` or from the user of a Basic `Authorization` header. A client id that the installation does not declare (`InstallationClient`) shares one bucket with every other, so a request cannot make a bucket by naming a client. The recovery routes name no client, and have no limit by client; `/device_authorization` has none either, and neither have `/credentials/` and the key-value, sessions and persons services, whose tokens `entry` does not read, and the console's API ([REQ-SEC-051](/requirements/sec/#REQ-SEC-051)).
- **A typed code is never stored either.** Its bucket is named by a `Mac` of the code's eight letters, label `sluis-rate-user-code-v1`. Whoever knows a code that is waiting can use its bucket up, and the person then asks the device for a new one.
- **A source address is never stored.** The id of its bucket is the first 128 bits of `Mac` at key@ over the `mac` key of the boundary, label `sluis-rate-address-v1`, of the address ([REQ-SEC-027](/requirements/sec/#REQ-SEC-027)). An IPv6 address counts as its /64.
- **The address is the last of `X-Forwarded-For`,** the one the forwarder wrote; `entry` serves no other peer, and what a client wrote in front of it is not read. A request that carries no usable address is not counted against an address, because one bucket for all of them would let anyone lock everyone out ([REQ-SEC-017](/requirements/sec/#REQ-SEC-017)); the forwarder of an installation must send the header.
- **The address is counted first, before the body is read; the client is counted when the request is well formed.** A source past its bound is refused before it can spend the bucket of a client.
- **A refusal is 429** with the fixed body of the route's form and `Retry-After: 5`, the same for every limit and every subject. The word of the limit is in the audit record only, as the reason of a failed `entry.token`, `entry.authorize`, `entry.passkeys_signin`, `entry.passkeys_add`, `entry.passkeys_register`, `entry.device_authorization`, `entry.device`, `entry.device_decision`, `entry.agent_consent`, `entry.end_session`, `entry.kv`, `entry.credentials`, `entry.sessions_api`, `entry.persons_api` or `entry.console_api`: `rate_token_client`, `rate_token_address`, `rate_authorize_client`, `rate_authorize_address`, `rate_recovery_address`, `rate_device_address`, `rate_device_entry_address`, `rate_device_user_code`, `rate_kv_address`, `rate_sessions_address`, `rate_console_address`, `rate_console_sign_in` or `rate_credentials_address`. The records are the count of refusals; on the console's host the count is the records without `suppressed` plus the sum of `suppressed` in the others.
- **On the console's host many refusals share a record.** What is refused there before a limit admitted it, such as a call without the version or from another site, an unknown path, a wrong method, or a call past its limit, costs its sender nothing. For each kind (route, status, reason and class of the method) the first ten in a minute have a record each. The rest make one record at the end of the minute, with their number in `suppressed` and the length of the window in `window_s`. A stop of `entry` writes that record too; a crash or a kill loses the numbers of the running minute. The answers are the same.
- **A limiter that cannot read or write its bucket, or ask key@, fails closed:** 503 with the fixed body, and the reason `rate_store` or `rate_key` in the audit record.

### What the outside socket takes

The [edge connector's socket](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket) has bounds beside the limits above. They are fixed, `RateBound` does not change them, and they are kept in memory, so a restart begins them again. The forwarder's socket has none of them. A source is an IPv4 address or an IPv6 /64.

| Bound | On | Default | Reason in the audit record |
|---|---|---|---|
| Requests of a source | every path, before the route is looked for | 600 a minute; 2400 a minute for one IPv6 /48 | `rate_outside_address` |
| Open requests of a source | every path | 24 at once; 32 for one IPv6 /48 | `open_outside_address` |
| Routes with no limit of their own | `/callback`, `/revoke` and `/userinfo`, which are one limit, for each source | 60 a minute; 240 a minute for one IPv6 /48 | `rate_outside_route_address` |
| Calls at `/token`, all sources together | `/token` | 2 a second, and 30 at once | `rate_outside_total` |
| Pages of a sign-in, all sources together | `/authorize`, `/callback`, `/passkeys/signin`, `/login/agent-consent` | 1 a second, and 20 at once | `rate_outside_total` |
| Other calls, all sources together | every other route that calls an actor | 1 a second, and 10 at once | `rate_outside_total` |
| Share of one source in each of the three, because programs behind one address share it | requests that are not well formed included; for one IPv4 address or one IPv6 /48 | `/token` 1 a second and 20 at once; sign-in pages 0.5 a second and 10; other calls 0.5 a second and 5 | `rate_outside_share` |
| ID tokens signed with RS256, all sources together | `session`, on the authorization code, refresh and device code grants | 1 a second, and 2 at once | `rate_outside_signing` |

A request past a bound is answered 429 with `Retry-After`, and `entry`'s audit record of it is shared with the others of its kind. The RS256 bound is met before a code is spent or a refresh token rotated, so the same request is good a moment later. The public documents (`/jwks` and discovery) call no actor and are not in the totals ([REQ-SEC-059](/requirements/sec/#REQ-SEC-059), [REQ-SEC-060](/requirements/sec/#REQ-SEC-060), [REQ-SEC-061](/requirements/sec/#REQ-SEC-061)).

### OAuth and OpenID Connect endpoints

These endpoints answer in the error format of their standard, as clients implement it ([principle 5](/principles/#5-open-standards-as-their-consumers-implement-them)):

| Endpoint | Errors |
|---|---|
| Authorization | Redirected to the client with `error` and `state` (RFC 6749, section 4.1.2.1): `invalid_request`, `unauthorized_client`, `access_denied`, `unsupported_response_type`, `invalid_scope`, `server_error`, `temporarily_unavailable`, and OpenID Connect's `login_required`, `consent_required`, `account_selection_required`, `request_not_supported`, `request_uri_not_supported` and `registration_not_supported`. A bad `redirect_uri` or `client_id` is never redirected: the browser gets an error page with the correlation id |
| Token | JSON with `error` (RFC 6749, section 5.2): `invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `unsupported_grant_type`, `invalid_scope`; RFC 8693 adds `invalid_target`, which is also the answer for a refused audience. Every 401 of the token endpoint, from `signin` or from `exchange`, carries `WWW-Authenticate` (an `invalid_client` is `Basic`; RFC 6749, section 5.2), and `entry` passes it on. `signin` and `exchange` do so today: `exchange` answers a failed client authentication with 401 `invalid_client` and answers a request that uses both methods with 400 `invalid_request` |
| Device authorization (`/device_authorization`) | JSON with `error`, as at the token endpoint: `invalid_request`, `invalid_client`, `invalid_scope`, and `unauthorized_client` for a client that is not set to the grant or is an [agent client](/integrations/applications/#scopes-and-agent-clients). A poll at the token endpoint has four more (RFC 8628, section 3.5): `authorization_pending`, `slow_down`, `access_denied` and `expired_token` |
| Passkey pages (`/passkeys/add`, `/passkeys/register`) | A fixed HTML page, status 400, with a reference line and no value of the request; the cookie is cleared ([0017](/decisions/0017-identity-and-sign-in/#passkeys)) |
| Device approval page (`/device`, `/device/decision`) | Fixed HTML pages. An unknown, an expired and an already decided code get one page, status 400. A form that is not this browser's, or a session that is no longer the one the page was shown to, gets one page that says to start again, status 403. A person who may not approve gets a refusal page, status 403. The reason is in the audit record only |
| Agent consent (`/login/agent-consent`) | The errors of the authorization request are redirects, as above. A sign-in of one factor gets a page that says a passkey is needed, status 403. An account whose upstream declares no `leavers` is `access_denied`, at the request and at the answer. A person with as many agent sessions of the client at the resource as the cap allows gets a page that links to `/sessions`, status 403, and no redirect. A post that is not the answer to the page this browser was shown, or comes after five minutes or after the sign-in is too old, gets one page that says to start again, status 403, and no redirect. A second **Allow** of one page gets the same page. The code and the other refusals of an answer (`access_denied`, `invalid_target`) go to the client in a page that sends the browser on. The reason is in the audit record only |
| Passkey sign-in (`/passkeys/signin`) | A refused passkey gets one HTML page, status 400, with a reference line. The page is the same for every reason, such as an unknown passkey, a held person, a wrong origin, a copied key or an expired request ([REQ-AUTHN-024](/requirements/authn/#REQ-AUTHN-024)); the reason is in the audit record of `session.passkey_signin` only. After a passkey that was accepted, the errors are those of the authorization endpoint, but the answer is a page that sends the browser on and not a redirect, because a browser holds a redirect after a form post to the `form-action` of the page |
| A protected resource (UserInfo) | `WWW-Authenticate` with `invalid_request`, `invalid_token` or `insufficient_scope` (RFC 6750), and `insufficient_user_authentication` with `acr_values` and `max_age` for step-up (RFC 9470) |

`error_description` is a fixed text per code, never built from the request.

**A refusal that `entry` itself makes** at the token, device authorization or revocation endpoint has the same form: `application/json` with `error` and `error_description` and nothing else ([REQ-SEC-053](/requirements/sec/#REQ-SEC-053)). `error` follows from the status:

| Status | `error` |
|---|---|
| 400, 405, 413, 415 | `invalid_request`, or `unsupported_grant_type` for a grant that sluis does not serve |
| 401 | `invalid_client` |
| 403 | `access_denied` |
| 429, 503, 504 | `temporarily_unavailable` |
| Any other | `server_error` |

At every other endpoint a refusal of `entry` is problem details ([Uniform refusals at the edge](#uniform-refusals-at-the-edge)), also where the endpoint's own errors, in the table above, have another form.

## Open items

None on this page: what it fixes follows from 0002, 0004, 0046, v1's uniform refusals ([#796](https://github.com/truvity/sluis/issues/796)) and the standards. The list of `Refusal` reasons is written with the first contract that needs one. The message itself is atoom's (`atoom.common.v1alpha1`).
