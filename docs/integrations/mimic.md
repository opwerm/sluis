---
title: mimic, the test upstream
description: What mimic is, the test identity provider of development that stands in for Google Workspace or Entra ID, and how to point a sluis upstream at it.
status: target
sidebar:
  order: 5
---

`mimic` is a small OpenID Connect provider for tests. It stands in for a company's Google Workspace or Microsoft Entra ID tenant, so a sluis installation, or a realm of the group's identity provider, has an upstream that a tester may sign in to. Its identities are fixed ones from its config, on made-up test domains, and every token names the real person or CI job behind it. It is developed, and its image is published, in [truvity/mimic](https://github.com/truvity/mimic). How to run and configure it is in [its documentation](https://github.com/truvity/mimic/blob/master/docs/mimic.md).

## Development only

mimic runs on development only, and refuses to start unless its config says so. An installation on staging or production refuses mimic's issuers as an upstream. That refusal belongs to the deployment that sets each upstream, because a copied config file could still name a mimic issuer.

mimic signs people in through the **stable sluis**, the released installation that people and jobs already sign in to. Never point the stable sluis at it: that installation would federate to mimic, which would sign in at that same installation, a loop that tests nothing.

## Point an upstream at it

Each tenant of mimic is one issuer, `<public_url>/<profile>/<tenant>`, where `<profile>` is `entra` or `google`. On the sluis side it is an ordinary [OpenID Connect upstream](/integrations/oidc-upstream/):

```yaml
# Upstream, a config kind (example); its secret is the UpstreamSecret upstream-secret--workforce
upstreams:
  - id: workforce
    issuer: https://mimic.devel.example.com/google/example-b
    client_id: sluis-example-b
    subject_claim: sub
    org_claim: hd                    # the google profile only: the tenant's test domain
    scopes: [profile, email]
    domains: [example-b.test]
```

- The client id and the secret are those of the tenant's client in mimic. Its redirect URIs hold the redirect URI of this sluis.
- The subject claim is `sub`, for the `entra` profile too.
- A request with no `login_hint` to a tenant of two or more identities gets mimic's chooser ([0056](/decisions/0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named/)).

## In sluis's own test

A test of `adapter-upstream-oidc` signs in through mimic, for both profiles: it starts mimic with the module's `mimictest` package and runs the whole code flow with PKCE, with no Keycloak realm. The module is a dependency of that test only, and no sluis program links it.
