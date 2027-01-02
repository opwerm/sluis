---
title: Examples
description: Five short examples of sluis version 2. Each command and each answer is fixed by a test in the repository.
status: page
badge: false
---

Each command and each answer on this page stands in a test of the repository. The line under each example names the test and says what it runs against.

All five are **released** in version 0.1.0-alpha.2. The names in them (`up/bob`, `dev`, `shop`, `wiki`) are the tests' own.

## 1. Shut out a stolen account

Somebody else can sign in as one of your people. Hold the person. sluis ends their sign-ins, and refuses their next sign-in and their next refresh.

```console
$ sluis persons hold --person up/bob --reason r
the person is held
ended: 2 browser sign-ins, 1 sessions of applications and devices, 0 agent sessions
no session of this person ended at a program in the last 24 hours
```

The second line counts what sluis ended. The third line is about your applications: see the next example.

Tested: [`cli/sluis/persons_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/persons_test.go), the command against a stand-in server. The whole way, with a held person who is then refused, runs in containers in [`tests/e2e/person/persons.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/persons.go).

Step by step: [A stolen account](/operations/stolen-account/).

## 2. See which programs were told

When a session ends, sluis tells the applications that the person was signed in to. An application without a logout address cannot be told. sluis says so, and does not hide it.

```text
programs where a session of this person ended in the last 24 hours:
  shop  no logout address: it was not told, and its session lives until its own limit
  wiki  told 2026-01-02T03:00:05Z
```

This is the end of the answer to a hold. `wiki` was told at the time shown. `shop` has no logout address: the person stays signed in there until the session of `shop` itself ends.

Tested: [`cli/sluis/persons_logouts_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/persons_logouts_test.go), against a stand-in server.

More: [Logout delivery](/operations/logout-delivery/).

## 3. Check the configuration before you use it

`sluis config check` reads a folder of configuration and says, check by check, whether sluis would take it. It needs no running sluis.

```console
$ sluis config check DIR --bootstrap b.yaml
ok bootstrap
ok document Boundary
ok set
```

Exit code 0: every check passed.

A configuration that breaks a rule is refused, and the line names the document and the rule:

```console
$ sluis config check DIR --bootstrap b.yaml
fail document TokenLifetime: step 6: default.access_token: above the built-in cap of one hour
```

Exit code 3: refused. Here a token was set to live longer than one hour, and sluis does not allow that.

Tested: [`cli/sluis/configcheck_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/configcheck_test.go). The test uses a stand-in for the checking program, so it proves the lines and the exit codes, not the rules themselves.

More: [Config documents](/reference/signed-config/).

## 4. Keep a secret that cannot be short-lived

Some secrets cannot be short-lived: the key of a payment provider, a password of an old system. The key-value store keeps them as versions under a path, in a store with a name. Here the store is `dev`.

Write a value. It comes from standard input or from a file, never from an argument, so it does not stay in the history of your shell.

```console
$ sluis kv put dev a
version 3
```

Read one version:

```console
$ sluis kv get dev a/b --version 2
{"a": "b"}
```

List what is under a path. A name that ends in `/` has more under it:

```console
$ sluis kv list dev apps/
a
b/
c
```

Each answer comes from its own test, so the three paths differ.

Tested: [`cli/sluis/kv_test.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/cli/sluis/kv_test.go), against a stand-in server. The whole way, with a signed-in person, runs in containers in [`tests/e2e/person/kv.go`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/tests/e2e/person/kv.go).

What the store does not do: [When not to use it](/when-not-to-use-it/).

## 5. What your application finds at sluis

An application that speaks OpenID Connect reads one document to find sluis. This is the document, for an installation at `https://sluis.example.test`:

```console
$ curl https://sluis.example.test/.well-known/openid-configuration
```

```json
{
  "issuer": "https://sluis.example.test",
  "authorization_endpoint": "https://sluis.example.test/authorize",
  "token_endpoint": "https://sluis.example.test/token",
  "jwks_uri": "https://sluis.example.test/jwks",
  "userinfo_endpoint": "https://sluis.example.test/userinfo",
  "revocation_endpoint": "https://sluis.example.test/revoke",
  "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"],
  "revocation_endpoint_auth_signing_alg_values_supported": ["ES256", "ES384"],
  "end_session_endpoint": "https://sluis.example.test/end_session",
  "backchannel_logout_supported": true,
  "backchannel_logout_session_supported": true,
  "response_types_supported": ["code"],
  "response_modes_supported": ["query", "form_post"],
  "grant_types_supported": [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["ES384"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"],
  "token_endpoint_auth_signing_alg_values_supported": ["ES256", "ES384"],
  "request_uri_parameter_supported": false,
  "scopes_supported": ["openid"],
  "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "groups"],
  "authorization_response_iss_parameter_supported": true
}
```

What it tells your application:

- sluis gives out a code only. PKCE uses `S256`.
- An application can prove itself with a signature: `private_key_jwt`.
- sluis tells your application when a session ends: `backchannel_logout_supported`.
- ID tokens are signed with `ES384`. The claims include `groups`.
- A token can be traded for a token for another system: the token-exchange grant.

The same document is served at `/.well-known/oauth-authorization-server`.

Tested: [`actors/entry/tests/edge.rs`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/entry/tests/edge.rs) compares the served document with [`discovery.json`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.2/actors/entry/tests/testdata/discovery.json). The `curl` line is not in the test; the test asks the program directly.

More: [Connect an application](/integrations/applications/).

## Next

- [See the live demo](/demo/): the console, with test data.
- [Install on one machine](/runtimes/local/).
- [What works](/what-works/): every function and its state.
