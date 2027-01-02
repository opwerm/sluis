---
title: Architecture
description: "How sluis v2 is put together, in three zoom levels, with the black box on this page and two registries that generate every rule of access."
status: target
sidebar:
  order: 0
---

The architecture of sluis is described at three zoom levels ([0002](/decisions/0002-families-of-actors/#three-zoom-levels)). Each level answers one question, and the output of one level is the input of the next.

| Level | Question | What it produces | Where |
| ----- | -------- | ---------------- | ----- |
| **L1, the black box** | What does sluis do, for whom, and which resources does it touch to do it? | The use cases, the external API, and the resources each use case touches | [This page](#the-black-box) |
| **L2, the components** | Which actor owns each operation, through which contract and which of its ports? | Actors in three families, their ports, the call graph and one writer per kind | [Components and units](/architecture/components/) |
| **L3, the units** | What runs where, with which credentials, and what enforces that on each installation? | The units, the holders and their drivers, the enforcement and the listeners of each installation | [Components and units](/architecture/components/#units-on-each-installation), [Deployment and listeners](/architecture/deployment/) |

## The registries are the spine

Two registries state the rules, and a third lists the keys.

| Registry | It states | Page |
| -------- | --------- | ---- |
| The **kind registry** | Every kind of data, its storage class, treatment and profile, its one writer, and the rules over it: which actor may get, list, create, update, delete or watch it ([0004](/decisions/0004-the-data-model/#kinds)) | [Kinds](/reference/kinds/), [Rules](/reference/rules/) |
| The **actor registry** | Every actor, its family, language and placement, the actors it calls, the hosts it may reach and the key purposes it uses ([0002](/decisions/0002-families-of-actors/#registries-generate-the-enforcement)) | [Actors](/reference/actors/) |
| The **key registry** | Every key purpose, its algorithm, its key type on AWS, its card slot on a board and the actor that uses it ([0006](/decisions/0006-keys-and-sealing/#key-purposes)) | [Keys](/reference/keys/) |

Nothing that enforces least privilege is written by hand. The registries generate it, for every installation:

```mermaid
flowchart LR
  kr["kind registry<br/>rules over kinds"] --> gen
  ar["actor registry<br/>calls, egress, purposes"] --> gen
  kk["key registry<br/>purposes and slots"] --> gen
  gen(["generators"])

  gen --> rules["store rule table<br/>key@ grant checks"]
  gen --> iam["IAM and trust policies<br/>KMS key policies"]
  gen --> units["systemd units and<br/>sandbox drop-ins"]
  gen --> net["nftables per uid<br/>NetworkPolicy"]
  gen --> cg["call graph<br/>default deny"]
  gen --> tests["deny-matrix tests<br/>blast-radius report"]
```

Three consequences follow:

- **A change in permissions is a change in a registry.** A pull request that adds a use case says which actor owns each step and which rows of the registries change. The blast-radius report of every actor is checked in, so a reviewer sees what the change grants.
- **The same actors run on every installation.** An installation may fuse several work actors into one unit, but the unit then holds the union of their rules and never a holder ([the fusion rule](/architecture/components/#the-fusion-rule)). Boards, Lambda and Kubernetes differ in the mechanism that enforces the registries, not in the actors ([0003](/decisions/0003-units-transports-and-fusion/#transports)).
- **Enforcement is tested, not assumed.** The deny matrix is generated from the same data: for every pair of actors, actor X is denied actor Y's kinds, keys and sockets, and a test proves it.

## Ground rules

- **Every contract is Protobuf served over ConnectRPC,** even when caller and callee share a process ([0002](/decisions/0002-families-of-actors/#contracts)). The contracts are in `proto/`.
- **A work actor holds no storage, key or export credential at rest.** It reaches data at store@ and keys at key@ through its ports, and hands its audit records to audit's emitter through its emit port ([0002](/decisions/0002-families-of-actors/#work-actors)).
- **Integrations return facts, or carry out effects that core has already authorised. They never decide.** An adapter receives a grant that `policy` decided and key@ sealed, and opens a tenant's connection credential at key@ for each call. Caps and rate limits live in core ([0025](/decisions/0025-integrations/#the-rule)).
- **Core calls adapters, and an adapter calls only `policy`.**
- **Drivers are atoom's separate binaries,** and the platform starts them. There are no Go `.so` plugins and no WebAssembly ([0005](/decisions/0005-the-store/#drivers)).

## Pages

| Page | Level | What it covers |
| ---- | ----- | -------------- |
| This page | L1 | Who uses sluis, the external API surface, and the use case by resource matrix |
| [Components and units](/architecture/components/) | L2, L3 | The actors and their three families, the foundation and the layers, naming, the call graph, one writer per kind, the fusion rule, the units on each installation and the source layout |
| [Deployment and listeners](/architecture/deployment/) | L3 | What enforces the registries on each installation, what accepts connections and where, and the residual risk |
| [Identity explorer](/architecture/identity-explorer/) | L1 to L3 | An interactive view of the actors and their calls on the shared foundation |

Related: [Concepts](/concepts/) explains the vocabulary ([families](/architecture/components/#the-three-families), [data](/concepts/data/), [keys](/concepts/keys/)), [Integrations](/integrations/) the integration model, and [Runtimes](/runtimes/) where sluis runs. To try sluis rather than read about it, follow the [local installation](/runtimes/local/).

## The black box

At the first zoom level sluis is one box. This section says who talks to it, what they can call, and which resources it touches to answer. How the box is split into actors is on [Components and units](/architecture/components/).

### Who uses sluis

```mermaid
flowchart LR
  person["People"]
  robot["Robots"]
  rp["Relying parties"]
  op["Operators"]
  aud["Auditors"]

  subgraph sluis_boundary["sluis"]
    sluis["identity and<br/>access broker"]
  end

  up["Upstream identity<br/>providers"]
  facts["Directory and<br/>team systems"]
  vendors["Downstream<br/>systems"]
  platform["Platform"]
  roots["Root keys<br/>(ritueel)"]

  person -->|"sign in, sign out"| sluis
  robot -->|"exchange a token"| sluis
  rp -->|"discover, verify"| sluis
  op -->|"manage, rotate"| sluis
  aud -->|"query, verify"| sluis

  sluis -->|"federates sign-in"| up
  sluis -->|"reads facts"| facts
  sluis -->|"mints, provisions"| vendors
  sluis -->|"keys, data"| platform
  sluis -->|"certificate requests"| roots
```

| Party | What they do with sluis |
| ----- | ----------------------- |
| **People** | From a browser or a CLI, sign in through an upstream identity provider, refresh, and sign out. They see their own sign-ins and end them ([The person's own sign-ins](#the-persons-own-sign-ins)). On a machine with no browser they sign in with device login, for a client whose configuration turns it on ([Device login](#device-login)) |
| **Robots** | CI jobs, workloads and services present a platform token (a GitHub Actions token, a Kubernetes ServiceAccount token, an AWS web-identity token) and exchange it for an access token, a downstream credential, or a certificate |
| **Relying parties** | Apps and cloud APIs read discovery and the key set, then verify tokens offline with any standard JOSE library. sluis needs no client library |
| **Operators** | Through the console and the CLI, connect integrations, manage clients and secrets, and, once the optional token certificate is on (off in the core), request and install the certificates of the intermediates (`sluis key request`, `install`, `status`). The backup is a job of exporter@, and an operator restores with `store restore`, first [`plan`](/reference/cli/#store-restore-plan), then [`apply`](/reference/cli/#store-restore-apply) ([0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/)) |
| **Auditors** | Auditors and independent verifiers query the audit trail and verify it without trusting sluis's index or data |
| **Upstream identity providers** | Workspace directories and generic OpenID Connect authenticate people. sluis federates sign-in and never stores a password for a person |
| **Directory and team systems** | The source of facts: who is in which group or team. sluis reads and reconciles them, and policy maps the facts to grants |
| **Downstream systems** | Cloud APIs, GitHub and chat workspaces receive the credentials sluis mints and the desired state it provisions |
| **Platform** | A cloud key service or a card, an engine, a blob, a transport and the sources of config and secrets hold keys, data, objects and messages |
| **Root custody** | [ritueel](https://ritueel.id) plans and records each use of a root key (in a ceremony, with a person present, a cloud root included), certifies sluis's intermediates, and builds and signs the root list, the CA bundle, the revocation lists and the SSH CA key list; a pipeline outside ritueel publishes them. sluis holds intermediates only and never generates a root ([0024](/decisions/0024-root-custody-and-the-signing-api/#sluis-holds-no-root)) |

### The external API surface

Four kinds of caller identity reach the box, and these are all it has to verify: a person's session cookie, a person's bearer (the access token of a live sign-in), a workload's platform token or the token of the installation's trusted context realm (only as the subject of an exchange, [0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/)), and a confidential client's secret. No product service writes a limit into sluis, so there is no fifth ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)). Only discovery and the key set are public.

#### OIDC and OAuth endpoints

Served at the root of the public host, for example `https://sluis.example.com`.

| Endpoint | Method and path | Caller |
| -------- | --------------- | ------ |
| Discovery | `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server` | Anyone. Public, CORS-open, no credentials |
| Key set | `GET /jwks`, found by a relying party through the `jwks_uri` of discovery | Anyone. Public |
| Liveness | `GET /healthz` (`HEAD` too), no parameter | The platform's or the forwarder's probe. `entry` answers it alone and writes no audit record for it ([audit 0004](https://github.com/truvity/audit/blob/master/docs/decisions/0004-the-record-format.md)) |
| Authorization | `GET /authorize` with the parameters in the query, or `POST /authorize` with them in a form body (OpenID Connect Core section 3.1.2.1); a closed list of parameters that it acts on; any other name is ignored and only the number of ignored names is audited, except `audience`, `authorization_details` and `dpop_jkt`, which are refused because each narrows or binds what is issued (PKCE `S256` only, `response_mode=query` or `form_post` ([0017](/decisions/0017-identity-and-sign-in/)), [`resource`](/reference/contracts/#resources), `prompt`) | A browser |
| Sign-in | `GET /login`, `GET /login/<provider>/start`, `GET /callback` | A browser, bound to the request by the `__Host-sluis_signin` cookie ([0025](/decisions/0025-integrations/#the-upstream-contract)). A returning browser needs no sign-in while its session lives ([Browser session](#browser-session)) |
| Passkeys | `GET /passkeys/add`, `POST /passkeys/register`, `POST /passkeys/signin` | A browser: to add a passkey, and to sign in with one ([Second factor](#second-factor)) |
| Token | `POST /token` with `authorization_code` or `refresh_token` | A client, public with PKCE or confidential with a secret. Codes and refresh tokens are single use. The tokens are signed before a code is spent or a refresh token replaced, so a client that gives up while it waits can try again with the one it has. Refreshes that arrive together on one node and would get the same tokens are answered with one pair of tokens |
| Device authorization | `POST /device_authorization`, and `POST /token` with the `device_code` grant (RFC 8628). In discovery when the `Boundary` names a `device_verification_client` ([Device login](#device-login)) | A client whose `InstallationClient` sets `device_authorization` |
| Device approval | `GET /device`, `POST /device`, `POST /device/decision` ([Device login](#device-login)) | A browser with a sign-in session with MFA |
| UserInfo | `GET\|POST /userinfo` | A bearer of a live sign-in |
| Revocation | `POST /revoke` (RFC 7009) | The client the token was issued to |
| Sign-out of the browser | `GET /signout`, `POST /signout` ([Sign-out of the browser](#sign-out-of-the-browser)) | A browser with a sign-in session |
| Sign-out started by a client | `GET\|POST /end_session` (OpenID Connect RP-Initiated Logout 1.0; `end_session_endpoint` in discovery) ([Sign-out started by a client](#sign-out-started-by-a-client)) | A browser |
| The person's own sign-ins | `GET /sessions`, `POST /sessions` ([The person's own sign-ins](#the-persons-own-sign-ins)) | A browser with a sign-in session |
| Another person's sign-ins | `POST /sluis.sessions.v2alpha1.SessionsService/List` and `/End`, Connect ([Commands](/reference/cli/#the-sign-ins-of-another-person)) | An operator with an access token for the audience `sessions`, whom `policy` allows |
| Holding a person | `POST /sluis.persons.v2alpha1.PersonsService/Hold`, `/Release`, `/ListHolds`, `/ListPasskeys`, `/RemovePasskey` and `/Rewrap`, Connect ([Commands](/reference/cli/#holding-a-person)) | The same |
| Back-channel logout | A signed `logout+jwt` that sluis posts to the `backchannel_logout_uri` of a client (OpenID Connect Back-Channel Logout 1.0; `backchannel_logout_supported` in discovery) ([Telling applications of a sign-out](#telling-applications-of-a-sign-out)) | The relying party |
| Recovery | `POST /login/recovery`, a passkey assertion | An operator, when no upstream can vouch: see [Break-glass recovery](/security/break-glass/) |
| Agent consent | `POST /login/agent-consent`, the answer of the consent page; no `GET` shows the page ([Scopes and agent clients](/integrations/applications/#scopes-and-agent-clients)) | A person signed in with MFA at most 15 minutes ago ([0100](/decisions/0100-a-person-allows-an-agent-on-a-page-of-its-own-and-a-hold-ends-it/)) |

#### Token exchange and mint

Both are `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693). The `subject_token` is a Kubernetes ServiceAccount token from any known cluster, a GitHub Actions token (the GitHub add-on), an AWS web-identity token, a token from a peer sluis, a token of the installation's trusted context realm (only for a resource client, [0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)), or the access token of a live sign-in presented by a client that is allowed to re-audience it. The `actor_token` is refused.

| Result | Selected by | Notes |
| ------ | ----------- | ----- |
| An access token for another audience | `audience` | Never an ID token. A refusal looks like an unknown audience; the reason is only in the audit record |
| A GitHub installation token (GitHub add-on) | `requested_token_type=urn:sluis:params:oauth:token-type:github-installation-token`, `audience=github-app:<id>`, `repositories`, `scope` | The first grant that covers the whole request wins. Grants are never added together |
| A cloud API token or object-store credential (Cloudflare add-on) | `requested_token_type=urn:sluis:params:oauth:token-type:cloudflare-token`, `audience=cloudflare:<preset>`, `lifetime` | Caps and rate limits are checked in core before the adapter is asked |
| Cloud credentials for a person or robot | `audience` naming a cloud role | The cloud accepts a short-lived token that sluis signed, and returns its own credentials |

`GET /.access/grants` answers "what do I hold" for a bearer of a live sign-in; `Explain` answers "why".

#### Console API

Connect services (JSON or protobuf over HTTP) on the console's own host, under one fixed prefix ([0027](/decisions/0027-the-console/#the-browser)), package `sluis.console.v2alpha1` until the contract is frozen ([Contracts and errors](/reference/contracts/#packages-and-files)), served by the `console` actor through `entry`. Console calls use the same-origin HttpOnly session cookie, and the browser holds no token. A workload may call them with its own platform token; some services also accept a CLI bearer. The roles are `viewer` and `operator`, scoped to a tenant or to all ([0027](/decisions/0027-the-console/#roles)). The console checks the operator's delegation and routes each write to the actor that owns the kind, and the write is audited under the signed-in person's name ([0002](/decisions/0002-families-of-actors/#the-console)). The single-page application is a separate artifact on the same origin ([The console's static host](/architecture/deployment/#the-consoles-static-host)).

An operator's list and end of another person's sign-ins is built (`sluis.sessions.v2alpha1.SessionsService`, served by `signin`). Planned, and none of them built yet: `AccessService` (`WhoAmI`, `Explain`, the effective policy, recovery status, group search), `BackupService` (status and history, read-only), and one service per adapter (connect, reconnect, probe, refresh, disconnect; for a minter, list, rotate and revoke what it minted).

Browser redirect routes under `/connect/<integration>/`, on the console's host, complete the provider flows.

##### How the console acts for an operator

The program `console` serves the API of the [small console](/reference/contracts/#the-api-of-the-console), and its pages are a separate bundle ([0111](/decisions/0111-a-small-console-shows-the-people-and-ends-access/)). It holds no right over a person: it asks `sluis.session.v2alpha1.ConsoleService`, which only the actor `console` may call, for a token of the operator, and calls the owner with it. Of the other calls that `signin` serves, the console may make the few that it reads with and the one that lifts a hold, by a closed list. At store@ it reads the two kinds in which its own client stands, `Boundary` and `InstallationClient`, and what every actor reads. It uses no key of key@ and sends no audit record: the owner that decides writes it. It is off until the `Boundary` names a `console_client` ([what that client must be](/reference/signed-config/#the-snapshot)).

- **The sign-in gives a cookie and no token.** The console hands the authorization code to `ConsoleSignIn` and gets the cookie `__Host-sluis_console` for its host, sealed under the boundary's `cookie` key. The token endpoint refuses the console's client. Nothing renews this sign-in, so it also ends at the idle limit of a refresh.
- **For each request the cookie becomes a token.** `OperatorToken` gives a token of the operator for the audience `sessions`, for at most five minutes. It is refused when the sign-in or its browser session has ended, when the operator used one factor only or is held, and when `policy` says no. `policy` is asked twice: whether the person may use the console's client (`token.issue`), and whether that client may get a token for `sessions` (`token.exchange`).
- **The cookie also says who the operator is.** `Operator` gives the accounts of the sign-in, the name and address that are kept of the person, when they last proved who they are, until when that is new enough for an action, and when the sign-in at the console ends. It is refused as `OperatorToken` is, but does not ask about the audience `sessions`. A look at oneself is not recorded; a refusal is.
- **Signing out of the console ends that sign-in and nothing else.** `ConsoleSignOut` deletes the session chain of the cookie, however old the sign-in is, so the cookie gives no token any more and a token that is out does nothing. The browser stays signed in at sluis and at its other programs. A cookie of no live sign-in is answered as one that has ended. Policy decides this delete too: where it gives no grant, as for a held operator under a rule that forbids a held person everything, the answer is `not_ended`. The sign-in then stays in the store and gives no token while that rule holds. When the hold is lifted it works again until it runs out, so the console takes the cookie from the browser in every case.
- **The console reads with that token** through the services of the command line, and needs more than one factor there too.
- **One person by account** comes from `GetPerson`, for the page of that person. It needs the right to the whole list, `person.list`, and is recorded as a look at that person, whom the record names by pseudonyms. Of somebody of whom nothing is kept the answer is the account and whether they are held.
- **Names are those of the configuration of now.** The lists and the first call of an ending name each program and service as its `InstallationClient` does, and say what each scope of an agent lets it do. What is no longer declared has no name. A list never fails because the names cannot be read: it is then answered without them.
- **Each action needs a sign-in of at most 15 minutes ago,** lifting a hold included. This is built in for the console's client, and `policy` can only shorten it ([Step-up](/reference/policy/#step-up)). A sign-in whose time nobody stated counts as too old. The command line keeps its own rules.
- **An ending, the removal of a passkey and a hold take two calls,** and the calls that do it in one are refused to the console. The first shows what will end, how much, and what stays, and gives a sealed handle. The second brings the handle. Both check the token, the 15 minutes, `policy` and the person again.
- **The first call says how long a token still works.** A program that only checks a signature takes a token that is out until it expires. `tokens_work_for` is the longest lifetime of the tokens of what would end, by the configuration of now, and is absent when nothing would end. A token from before a lifetime was shortened can work longer, and none works longer than an hour.
- **A handle works once, within five minutes,** for the sign-in of the operator it was made for, and for one person and one action.
- **A sign-in that was shown ends with everything under it,** however many applications that is, and also those that began between the two calls. Otherwise whoever has the browser would save the sign-in with one more application. The first call says how many applications a sign-in has, and the answer and the audit record of the second say how many, at least, ended that had not been shown.
- **What stands by itself and began between the two calls does not end:** another sign-in, an agent session, or an application under no sign-in that was shown. The answer says how much is left, and the operator takes the two steps again.
- **The sign-ins end before their applications.** From then on nothing begins under one, and no application of it renews. When the time of the call runs out, the answer says `incomplete`. A new list then shows that the sign-in has ended and how many applications under it are left, and the two steps for that entry or for everything end the rest. A sign-in that ran out before an application under it looks the same: nothing in the store says why a sign-in is gone. A token that is out works until it ends, and can be exchanged while its application is left.
- **What has ended is always in the answer or in the record.** When `policy` takes the right away in the middle of an ending, the answer has the counts of what ended and says `incomplete`; a refusal by `policy` means that nothing ended. A caller that goes away stops the ending after the item that `signin` is ending, and the audit record `session.end` has the counts all the same. After any refusal of a second call, and after one that was not answered, the console reads the person again.
- **An application that is redeeming its code at that moment does not escape.** `signin` reads the browser sign-in again once it has written the new session. Either the ending finds that session, or the redemption finds the sign-in gone, ends the session itself and answers `invalid_grant`; no number of the ending has it then. A session that is left all the same ends at its first renewal, which is refused, and the application is told of the sign-out as the others were. For a person who is held by then, `policy` gives no grant to end it: the renewal is refused and the application is told, and the session stays in the lists until it expires or an operator ends it.
- **A hold ends nothing by itself,** as everywhere in sluis: it refuses the next sign-in, refresh and exchange. The console ends the rest with the two steps of an ending.
- **These rules belong to the sign-in, not to the configuration of the moment.** The session chain says that the sign-in was made at the console. When `console_client` is cleared or names another client, a token that the console still has is refused for every call of an operator, and does not become a token of the command line.

#### Audit read

sluis does not serve the audit trail. Audit's own front serves it, on a host of its own, and sluis's console embeds audit's page with an exchanged token of at most five minutes ([0027](/decisions/0027-the-console/#the-audit-page)). Independent verification does not call sluis: an auditor checks the log with `audit verify`. Both belong to audit ([audit 0014](https://github.com/truvity/audit/blob/master/docs/decisions/0014-the-front-the-console-page-and-audit-verify.md)).

#### Operator and automation

| Surface | Crosses the boundary as |
| ------- | ----------------------- |
| `sluis` CLI, login, token, exchange, credential helpers for kubeconfig and cloud SDKs | The endpoints above, with results cached under the user's config directory |
| `sluis config check`, `sluis config explain` | Offline by default, with no call to sluis. With `--live` they read the durable kinds through the console API, with an operator's credentials |
| `sluis doctor`, and `store restore` ([`plan`](/reference/cli/#store-restore-plan) and [`apply`](/reference/cli/#store-restore-apply)) | On the host. `store restore` is a command of the store binary, run once with store@ and every actor stopped ([0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/)) |
| Scheduled work (directory refresh, reconcile passes, rotation, backup) | Events from a timer, a queue or a platform scheduler, not user API. A job that must run once takes a lease ([0003](/decisions/0003-units-transports-and-fusion/#units)) |

#### Browser session

A person who has signed in stays signed in, in that browser, for at most the human absolute limit of 24 hours ([0059](/decisions/0059-a-browser-sign-in-is-a-stored-browser-session-named-in-one-sealed-cookie/)). The session is a `BrowserSession` in the store. The cookie `__Host-sluis_session` only names it, is sealed under the boundary's `cookie` key, and holds one entry for each tenant (at most eight; one more drops the oldest sign-in).

- **It is made at the end of a sign-in,** at `/callback` and at `POST /passkeys/signin`. A new authentication of the same person updates the time, `acr` and `amr` of the session and never its start. Another person in the same browser gets a new session with a new id.
- **`/authorize` reads it once for each request.** A live session that meets the request (`max_age`, `acr_values`, `login_hint`) answers it with a code, with no page and no request to the upstream. `policy` decides and a hold is checked as at a sign-in, and the tokens carry the time, `acr` and `amr` of the session's latest authentication.
- **`prompt=none` is answered from it alone:** a code, or `login_required`. The upstream is not asked. `prompt=login` never uses it.
- **When it is not enough,** the request goes to a sign-in as from a browser that has none. A session that a passkey made is not enough once the last sign-in at the upstream is older than `upstream_recheck`, or when passkeys are turned off.
- **A session whose item is gone is over,** whatever the browser holds.

##### Sign-out of the browser

A person signs a browser out at `/signout` ([0018](/decisions/0018-sign-in-sessions/#human-sessions)). The page says what ends and what stays, and only its button signs out.

- **What ends:** the `BrowserSession` of the tenant, its entry in the cookie, and every human session chain that names it: the applications this browser signed in to and the devices that were approved in it. Their refresh tokens are refused from then on. An access token that was handed out works until it expires at whoever checks it by its signature alone.
- **What stays:** agent sessions, the person's sign-ins in other browsers and the chains started there, and the session at the identity provider, so the next sign-in may need no password.
- **The post** is believed only with the sealed form cookie, the token of the form, the browser session the page was shown to, and Fetch Metadata that says the post came from the page itself. The session that ends is the one the cookie names, so a request can end nobody else's.
- **Nothing outlives it.** A chain that names a browser session lives only while that item exists: a code redeemed after the sign-out or while it runs, an approved device that had not polled yet, and a chain that the listing missed are all refused.
- **Policy decides the deletes,** as for every end of a chain. Where it gives no grant, as for a held person, the browser forgets the session, the page says that the sessions were not ended, and the refresh tokens are refused by the same policy.
- **Applications are told,** those that registered an address for it ([Telling applications of a sign-out](#telling-applications-of-a-sign-out)).

##### Sign-out started by a client

A web application sends the browser to `/end_session`, with GET or POST, to sign the person out and get them back (OpenID Connect RP-Initiated Logout 1.0; [#779](https://github.com/truvity/sluis/issues/779)). The parameters are `id_token_hint`, `client_id`, `post_logout_redirect_uri` and `state`; every other name is ignored, `logout_hint` and `ui_locales` among them, and a repeated one is refused.

- **The person always confirms,** on sluis's page, whatever the hint says, so another site cannot end a session by itself. The page has a button that signs out and one that keeps the person signed in. Its post is the post of `/signout`, with the same checks, and what ends is what ends there.
- **The hint** is an ID token of this issuer, signed by a key that is in the published key set, a key that no longer signs included, and its `aud` is the client. Its expiry is not checked ([REQ-SESS-008](/requirements/sess/#REQ-SESS-008)). A hint that fails any of this, and a hint of another client than `client_id` names, leaves a page that still signs out and sends the person nowhere. The hint is in no log and no audit record.
- **The way back** needs a known client, from the hint or from `client_id`, and a `post_logout_redirect_uri` that is one of the `post_logout_redirects` of that client's `InstallationClient`, matched as a redirect URI is: exactly, except for the port of a loopback address of a `native` client. Then `state` goes back unchanged; an address of more than 1024 bytes, or a `state` of more than 1024 bytes or not of printable ASCII, means no way back. In every other case the person ends on the signed-out page.
- **A post from another site** arrives without the session cookie, which is `SameSite=Lax`. sluis answers with a page of its own, whose button posts the same values again. The values are fields of that form, and sluis puts none of them in a URL.
- **A browser with no session** is told that it is not signed in, with a link back to the application when the way back is good.

##### The person's own sign-ins

A person sees at `/sessions` where they are signed in and ends what they do not want ([#793](https://github.com/truvity/sluis/issues/793)). The page of `/signout` links to it. The page needs a live browser session. Without one it says that nobody is signed in in this browser and nothing else, so it tells nobody whether there are sign-ins elsewhere.

- **What it shows:** the live browser sessions of the person in this tenant, this browser first, and then their agent sessions (below). For each: when it began, when it ends, when the person last proved who they are and whether with the identity provider or a passkey, and the applications signed in under it, by client id, each with the time of its last refresh. It shows no address of a machine and no name of a browser, because none is stored. Times are UTC. No session id and no `sid` is in the page or in a URL.
- **What it does not show:** sign-ins in another tenant, and sessions that an application keeps itself.
- **Agents.** Each agent session ([0100](/decisions/0100-a-person-allows-an-agent-on-a-page-of-its-own-and-a-hold-ends-it/)) that has not reached its end: the client's display name, the service it may use, each allowed scope with the declared text and whether it changes something, since when, when it last renewed its access, and until when. A client, service or scope that is no longer declared is shown by its name and marked. A button ends one: the chain is deleted, so its refresh token is refused at once, and a client with a logout address is told.
- **Signing out keeps agents.** Signing a browser out, ending a sign-in and "Sign out everywhere" end no agent session, the agent goes on renewing its access, and the page says so. An agent that was allowed and has not fetched its first token yet has no session: its code lives for one minute, and ends with the browser sign-in in which it was allowed. The person ends agents one by one; an operator's `sluis sessions end --all` ends them all, and so does `sluis persons hold` unless `--keep-sign-ins` is given.
- **The buttons** end one sign-in, or every one, this browser included. Ending this browser's own is the sign-out of `/signout`. A button names its entry by a list that is sealed for this person, this browser session and this page, and that lives five minutes. Each entry is also checked against the person when it is opened. The post has the checks of the post of `/signout`.
- **What ends** is what a sign-out of that browser ends: the session, its human chains, and so its refresh tokens and the devices approved in it that have not polled yet. Applications with a logout address are told. An access token works until it expires, and an application that keeps a session of its own without a logout address keeps it.
- **Sign out everywhere** reads the person's sign-ins again until it finds none, at most 20 times and within the time of the request. What a finished one guarantees: every sign-in that was there when it last looked is over. A sign-in that begins after that stays.
- **A failure half-way** leaves this browser signed in where it can, and the page says that not all ended. The same button ends the rest.
- **A long list** shows 50 sign-ins and 50 agent sessions, and says that there are more. "Sign out everywhere" ends the further sign-ins too. Ending agents shows the further ones.
- **A sign-in that cannot be read,** as after damage in the store, is not listed, and the page says that there is one. Nothing in it says whose it is, so it is not deleted; it admits nobody, and it expires. "Sign out everywhere" ends the chains that name it.
- **Audit:** `entry.sessions` for the request, and `session.signout` with the number of chains that ended, and for "everywhere" the number of sessions (`sessions_ended`). For an agent it has `agent_sessions_ended` and the client id in `agent_client`, never a scope or the resource. Looking at the page records no step of `session`.

The functions behind the page find all sign-ins of a subject of a tenant, end one and end all. An operator whom policy allows calls the same functions for another person, with `sluis sessions` ([Commands](/reference/cli/#the-sign-ins-of-another-person); [ADR 0098](/decisions/0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows/)).

An operator also holds a person and releases them, with `sluis persons` ([Commands](/reference/cli/#holding-a-person); [ADR 0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/)). A hold is an item of the kind `PersonHold`, sealed, with who set it, when and why. `session` and `exchange` see that it exists at every sign-in, refresh, exchange and step-up, and `policy` refuses anybody who is not live. The hold itself ends no sign-in: the command ends them right after it, unless `--keep-sign-ins` is given.

When the stolen account is the only operator's, root on a node holds the person with `sluis persons hold --local`, over a socket of `session` that answers root alone ([Shut out a stolen account](/operations/stolen-account/); [ADR 0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)). It needs no sign-in and no policy rule, and it ends the person's sign-ins and agent sessions too.

An operator, or root on a node, also lists the passkeys of a person and removes one ([Commands](/reference/cli/#the-passkeys-of-a-person); [ADR 0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/)). The removal is recorded first and not made without its record, because a restore from an older backup reads that record and leaves the passkey out. The grant that `policy` gives for it deletes a passkey and no item of another kind.

So that an operator can recognise who an account is, `session` keeps the name and the e-mail address that the upstream gave at the person's last sign-in there ([ADR 0111](/decisions/0111-a-small-console-shows-the-people-and-ends-access/)). They are an item of the kind `PersonName`, sealed, written again at each such sign-in, and in no log, audit record or question to `policy`. A new person, or one who signs in with a passkey, is found by the link of their account as before. `session` lists the people with `ListPeople`, under the policy action `person.list` and recorded before it is answered. An answer has at most 1000 people, and fewer when a page would need more than 1 MiB of JSON for them; it then says that there are more. `entry` does not route this call: it is for the coming console, on the node.

##### Telling applications of a sign-out

A web application that keeps a session of its own sets `backchannel_logout_uri` in its `InstallationClient`, and sluis posts a logout token there when a sign-in session of the application ends (OpenID Connect Back-Channel Logout 1.0; [ADR 0060](/decisions/0060-back-channel-logout-is-sent-from-an-outbox-that-signin-keeps/); [#780](https://github.com/truvity/sluis/issues/780)). The address is `https`; a development boundary also takes `http` on `127.0.0.1` or `[::1]`. It holds no user information and no fragment, and an exchange client has none.

- **What sends one:** the person's sign-out, for each session that it ends, whether at `/signout`, `/end_session` or `/sessions`, an operator's `sluis sessions end` or the console, and the reuse of a code or of a refresh token. A session that a sign-out did not reach sends one at its next renewal, which is refused, also when the person is held by then. Nothing else: the client that revokes its own token knows, and a session that runs out ends at the client by the same limit. One exception: when `session_absolute` is raised while a person is signed in, a later session of an application can outlast the sign-in, and its next renewal sends one although nobody signed out. The store does not say which of the two it was, and the session is over either way. A sign-out of everybody at once, and one that the identity provider starts, are not built.
- **The token** has `typ` `logout+jwt`, the algorithm of the client's ID tokens, and the claims `iss`, `aud`, `iat`, `exp` (two minutes), `jti`, `sid` and `events`, and no other. It has no `sub`: the application ends the session with that `sid`, which its ID tokens carried.
- **The request** is a `POST` with the form field `logout_token`. A 2xx answer ends the delivery. A 400 says that the application refused the token, and it is not tried again. Every other answer, a redirect included, and no answer within 10 seconds are retried with a new token.
- **A sign-out never waits** for an application and never fails because of one. It writes what is owed in the same step as the end of the session, and `session` sends it from a loop. The waits start at 10 seconds, double to at most an hour, and stop after 20 attempts, about 11 hours.
- **A delivery that is given up** stays in the store until 24 hours have passed, is in the audit log, and counts on `sluis_logout_dead_letter_total` ([A logout that was not delivered](/operations/logout-delivery/)).
- **An operator can see who was told.** What became of a delivery stays in the store until 24 hours after the end of the session, also when the application answered. An application without an address has an entry too, which is never sent. An entry names the person by a keyed hash, and no subject or account. `sluis persons logouts` lists the entries of a person, one line for each application, and the commands that end another person's sign-ins show them at once ([Commands](/reference/cli/#which-programs-were-told); [ADR 0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/)).

#### Second factor

sluis runs a **generic WebAuthn relying party**: a passkey is the fast sign-in path and counts as phishing-resistant multi-factor authentication. A full sign-in at the upstream provider, with its own multi-factor authentication, is still required at an interval that policy sets and for high-privilege grants, requested by RFC 9470 step-up ([0017](/decisions/0017-identity-and-sign-in/#step-up)). Adding a passkey and signing in with it run on the local installation; the sign-in tiers and step-up are part of the core hardening (H5, [#795](https://github.com/truvity/sluis/issues/795), [#885](https://github.com/truvity/sluis/issues/885)). Until they land, sluis takes the upstream provider's multi-factor result as a fact.

How a person signs in with a passkey:

1. **The page.** When the [browser session](#browser-session) does not answer the request, `/authorize` shows a page with two choices, "Use a passkey" and "Continue with your account at" the host of the upstream's issuer. It does so when the browser has the cookie `__Host-sluis_passkey`, or when the client asks for the passkey `acr` of the installation in `acr_values`. Every other browser goes to the upstream at once. A request with `prompt=none` gets no page and no upstream. The cookie is set when a passkey is added in that browser and again when one is used, lasts 90 days, and has the same value for everyone.
2. **The passkey.** The page asks for no name, and what it sends to the browser is the same for everyone but for the challenge ([REQ-AUTHN-020](/requirements/authn/#REQ-AUTHN-020)). The answer goes to `POST /passkeys/signin`. It works once, within five minutes, and for the authorization request that made the page only.
3. **The upstream, from time to time.** When the last sign-in of the person at the upstream is older than `upstream_recheck` of `SignInMethods` (14 days by default), the browser goes to the upstream for the same request, with a `max_age` of that length. The time that counts is the `auth_time` of the upstream, so an answer from an old single sign-on session does not count as a sign-in. An upstream that states no `auth_time` is taken at the time of its answer. That sign-in counts for all passkeys that the person added under the same upstream account.
4. **The decision.** `policy` decides as for any other sign-in, and the client gets its code. The tokens carry the passkey `acr`, `amr` with `mfa` (and `swk` for a synced passkey), and the time at which the passkey was used as `auth_time`.

#### Device login

A person signs in on a machine that has no browser (RFC 8628). The machine shows a short code, and the person types it on a page in a browser elsewhere and approves. `sluis login --device` is such a machine: it prints the address and the code, polls at the interval it is told, and keeps the tokens as `sluis login` does.

The page is on when the `Boundary` names a `device_verification_client`: the client that the sign-in of the page is decided on, because `policy` decides on a client and a person who opens the page names none. Without it discovery names neither the endpoint nor the grant, and the page answers with a fixed refusal.

1. **The codes.** The machine posts its `client_id` and a `scope` to `/device_authorization`, and a confidential client its secret, as at `/token`. The client needs `device_authorization: true` in its `InstallationClient`; any other gets `unauthorized_client`. The answer holds a `device_code`, a `user_code` such as `WDJB-MJHT` (8 random letters of the 20 consonants of RFC 8628 section 6.1), the `verification_uri` (`<issuer>/device`), `expires_in` and `interval`.
2. **No link with the code in it.** The answer leaves out `verification_uri_complete`, which RFC 8628 makes optional. Remote phishing is the main threat to this grant: an attacker starts it on a machine of their own and sends the victim a link. With the code in the link one click is left to do. A person who has to type the code has a reason to ask which machine shows it.
3. **One item.** `signin` keeps one `DeviceCode`. Its id is a keyed hash of the user code, and the device code is that id and a random secret of 256 bits, of which the item holds a hash. The address and the user-agent of the request are sealed in the item, for the page to show.
4. **The polls.** The machine asks `/token` every 5 seconds. `authorization_pending` tells it to go on, and `slow_down` that it came too early, which adds 5 seconds to the interval. A poll that arrives while another one of the machine is being answered with tokens is told `slow_down` too. A poll may be one second early, because a timer is not exact. `access_denied` and `expired_token` end it. An unknown code, a wrong secret and a code of another client are all `invalid_grant`, and change nothing.
5. **The end.** The codes end after 9 minutes and the item after 10 ([REQ-AUTHN-049](/requirements/authn/#REQ-AUTHN-049)). In the minute between them a machine that still polls is told `expired_token`, and the end is recorded. A machine that has stopped polling leaves no record of the end.
6. **The tokens.** An approved code is redeemed once, by the code that redeems an authorization code: `policy` decides at that moment, and the lifetimes, the scopes, the claims and the session chain are those of a sign-in in a browser ([REQ-AUTHN-119](/requirements/authn/#REQ-AUTHN-119)). A code that is used a second time ends the session that it began, as an authorization code does.

##### The page

1. **A signed-in person.** `GET /device` takes no parameter, so no link carries a code. It needs a [browser session](#browser-session) whose latest authentication has `mfa` in its `amr` and is at most 15 minutes old, of a person who is not held and whom `policy` admits to the verification client. Without one the person signs in at the upstream as for any client, and the callback sends the browser back to the page. A session that is there and is not enough asks the upstream with `prompt=login`. A sign-in that still has no `mfa` is refused, and nothing is kept of it ([REQ-AUTHN-116](/requirements/authn/#REQ-AUTHN-116)).
2. **The code.** The person types it. A code that is malformed, unknown, over, decided or used gets one and the same page. The entries are limited per source address and per code ([REQ-AUTHN-118](/requirements/authn/#REQ-AUTHN-118)).
3. **What asks.** The page shows the client, the scope, the IP address, the time and the user-agent of the machine's request, and the code, with a warning not to approve a sign-in that someone else started ([REQ-AUTHN-117](/requirements/authn/#REQ-AUTHN-117)). Deny and Approve are two buttons, and nothing happens without one.
4. **The answer.** A post is believed only with the sealed form cookie (`__Host-sluis_form`, `SameSite=Strict`, 5 minutes), the token of the form, which the cookie holds too, the browser session that the page was shown to, and a Fetch Metadata that says the post came from the page itself. The code that is decided is the one in the cookie, not a field. Each page has a new token, so of two tabs only the later one can be answered. The page may not be framed.
5. **The record.** The request shown, the approval, the denial and each refusal are in the audit log, with the person once there is one.

A chain that an approval began names the browser session that it was approved in.

#### Added in v2

These operations are new in v2; their paths and RPC names are fixed when each is built:

- certificates for workloads, people and hosts, in the PKI, SSH and database add-on after parity: a Connect call for cert-manager's external-issuer library, and `sluis pki` and `sluis ssh` ([0023](/decisions/0023-certificate-authorities/));
- static publication: public `GET` of CA certificates, CRLs, trust bundles, SSH CA keys and the key revocation list, exported by exporter@ with the directory driver in the core, and with the bucket driver and the edge purge in the Cloudflare add-on ([0009](/decisions/0009-export/#what-is-exportable));
- limits: sluis has no quota limits, no limit check and no limit that a product writes ([0067](/decisions/0067-sluis-has-no-quota-limits-its-operations-are-held-back-by-rate-limits-and-policy-caps-only-and-a-product-checks-its-own-quota/)); usage records go to audit ([0046](/decisions/0046-limits-on-the-request-path-and-usage-in-audit/)); there is no allowance or balance in sluis;
- KV: `sluis kv` for staff, and the Vault KV v2 subset that External Secrets reads ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/#what-kv-is), [0075](/decisions/0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it/));
- the signing API: `SigningService.SignDetached`, a Connect call served by `exchange` through `entry`, for a caller with a CI identity token ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-signing-api)).

### Resources each use case touches

A use case touches the resources of four ports, and every call crosses a holder:

- **Keys** at key@: `seal`, `open`, `sign` and `mac` ([0006](/decisions/0006-keys-and-sealing/#seal-and-open)).
- **Config and secret kinds,** read-only through store@: plain documents and the values of a secret source.
- **Durable and temp kinds,** read and written through store@, with the verbs `get`, `list`, `create`, `update`, `apply` and `delete`.
- **External** systems, reached by an adapter or by a verifier of `exchange`: `fetch` (an external read) and `call` (an external write).

Every use case also emits an audit fact through the emit port, which the matrix does not repeat. Reading and verifying the audit trail is audit's. `r` marks an operation on the request path (the caller waits); `b` marks one in the background.

| Use case | Keys at key@ | Config, secret | Durable | Temp | External |
| -------- | ------------ | -------------- | ------- | ---- | -------- |
| Sign in through an upstream | open r, seal r, sign r | get r | get, create, update r | get, create, update, delete r | fetch r |
| Device login and its approval page | open r, seal r, sign r, mac r | get r | get r | get, create, update r | fetch r |
| Refresh, UserInfo, revoke, sign out, sign-in sessions | open r, sign r, mac r | get r | get r | get, list, update, delete r | call b |
| Agent sessions and resources | open r, sign r | get r | get r | create, get r | fetch r |
| Recovery sign-in | open r, sign r | get r | get r | create, get r | call r |
| Token exchange from a platform token | sign r, mac r | get r | get r | create, get r | fetch r |
| Mint a downstream credential | open r, seal r | get r | get r | create r | call r |
| Issue certificates | sign r, open r | get r | create r | | |
| Refresh directory facts, reconcile teams and channels | open b, mac b | get b | get b | create, delete b | fetch, call b |
| Connect a system | seal r, open r | get r | create, update r | create, get, delete r | call r |
| Resolve grants, answer "what do I hold" | seal r | get r | get r | get r | |
| Deliver policy and configuration | | get b | | | |
| Rotate a client secret | seal r, mac r | | create, update r | | |
| Export a kind | open b | | get, list b (watch) | | call b |
| Back up | wrap b | | get, list b | | call b |
| Restore | unwrap b | get b | restore, get, list b | | |
| Console reads and actions | open r | get r | get, list r | get r | |
| Rotate signing keys, request intermediates | sign b | get b | create b | | |
| Discovery and offline verification | | | | | static documents |

Three things follow from the matrix, and they shape L2 and L3:

- **Every sign-in-side use case is on the request path of store@ and key@.** The strongest consistency need is the store's: a single-use code, a refresh token and a revocation must each be linearizable ([0005](/decisions/0005-the-store/#engines)).
- **Downstream minting puts one to three external round trips on the caller's request path.** The decision, the opening of the connection credential and the vendor call are done by different actors, so the actor that decides never holds the vendor credential.
- **Reconcilers, refreshes and backups are background only.** They take a lease, hold the broadest grants and never need a listener.

### Two sequences

sluis is a single participant in both flows. Resources are named by class.

#### A CI job exchanges its token

Step 1: sluis verifies the job's token and checks the policy.

```mermaid
sequenceDiagram
  autonumber
  participant J as CI job
  participant S as sluis
  participant X as platform key set
  participant C as policy config
  J->>S: POST /token (exchange)
  S->>X: fetch key set, verify
  S->>C: match groups, check limits
```

sluis fetches and caches the platform's key set, verifies the signature, the expiry and the audience, matches the owner, repository and ref to groups, and checks the exchange limits.

Step 2: sluis records the exchange, signs the token and answers.

```mermaid
sequenceDiagram
  autonumber 4
  participant J as CI job
  participant S as sluis
  participant ST as sign-in state
  participant K as token signing key
  participant A as audit
  S->>ST: create the sign-in session chain
  S->>K: sign access token
  S--)A: emit the exchange fact
  S-->>J: token or refusal
```

The answer is an access token, or a refusal in fixed words plus a request id. No client secret is involved: the proof is the job's own token. A refused exchange answers like an unknown audience, so the caller learns nothing; the reason is only in the audit record, which covers success and refusal.

#### A downstream credential is minted

The request is the same token exchange with a `requested_token_type`, an `audience` and a `scope`, and the proof is verified as above. sluis checks that a grant covers the group, audience and scope and that the caller's caps allow it; the read of the caller's live credentials fails closed, and a refusal is `access_denied` with an audit record. Within the grant, sluis opens the tenant's connection credential, creates a downstream credential narrowed to the grant and answers with the credential and its expiry, shown once. The audit record never holds the value.

At L2 this one participant becomes several: the decision is made by `policy`, and the call that holds the vendor credential is made by an adapter that only carries out what core has authorised. The flow is drawn on [Components and units](/architecture/components/#integrations-return-facts-or-carry-out-authorized-effects).

Next: [Components and units](/architecture/components/) opens the box. [Runtimes](/runtimes/) shows the same box running on each runtime.
