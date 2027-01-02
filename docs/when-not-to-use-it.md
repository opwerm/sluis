---
title: When not to use it
description: The honest limits of sluis version 2, and what to take instead in each case.
status: page
badge: false
---

sluis does one job: people sign in with the account they already have, and get short-lived access to your systems. This page says where that job ends, and what to take instead.

## Not yet: work you depend on

sluis version 2 is **in test**. It runs, but not yet for work you depend on.

- Use test data and test keys only. Real keys on boards are planned.
- Until release 0.1.0 an update may lose your data. The promise that an update keeps your data starts with 0.1.0.
- sluis has had no independent security review.
- It is an open-source project with one maintainer. There is no support contract.

**Instead:** keep what you run. Try sluis beside it, with test data. [What works](/what-works/) says what is released.

## You need accounts and passwords

sluis creates no accounts and stores no password. There is no registration page and no "forgot password". People come from the identity provider you already have.

**Instead:** take an identity provider with users of its own. [Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html) has user registration, password reset, and users from LDAP and Active Directory. sluis can then stand behind it: the tests of sluis sign in through Keycloak.

## You need only one sign-in page in front of several identity providers

When your applications only need OpenID Connect sign-in, and no access to Kubernetes or AWS, no stored secrets and no log, sluis is more than you need.

**Instead:** [Dex](https://dexidp.io/docs/) is an identity service that uses OpenID Connect to sign people in to other applications. Its connectors pass the sign-in on to LDAP, SAML, GitHub, Google and others.

## You need only a login in front of web pages

sluis decides who somebody is and which systems they may use. It does not keep a person signed in on a website.

**Instead:** [session](https://truvity.github.io/session/) signs people in to the websites behind your gateway, at the OpenID Connect issuer you already have, and keeps their tokens on the server: no access or refresh token in the browser. session is a client of an OpenID Connect issuer that accepts `private_key_jwt`; sluis can be one. Tested with version 1; not yet with version 2. The sign-in filter of your gateway is the other choice.

## Programs and CI jobs must get credentials now

In version 2 this is planned. Released: people, and the AI agents a person allows. In the next release: short-lived keys for storage buckets, for a program on Kubernetes.

**Instead, until then:** let your cloud trust the token of your CI system directly.

## You need secrets made on demand, or encryption as a service

The key-value store of sluis keeps versioned values, with rules for each path and a log entry for each read. That is all it does. It makes no database password on demand, it has no leases, and it does not encrypt data that you send to it. While sluis is down, no secret can be read.

**Instead:** [OpenBao](https://openbao.org/docs/what-is-openbao/) is a secrets and encryption management system. It has [dynamic secrets for databases](https://openbao.org/docs/secrets/databases/), leases with renewal and revocation, and [encryption of data in transit](https://openbao.org/docs/secrets/transit/).

## You need a place for root keys

sluis holds no root key and never makes one. It holds the keys under the roots, and the keys that other programs use through it.

**Instead:** a root must sign the certificate of each board once a year. [ritueel](https://ritueel.id) plans and records each use of a root key, and is recommended for it. Any certificate authority that follows the [hand-off contract](/principles/) works.

## You need SAML or SCIM

Both are planned, later than the rest. sluis speaks OpenID Connect and OAuth 2.0 only.

**Instead:** [Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html) signs people in with external OpenID Connect or SAML identity providers.

## You need it on Windows, on AWS Lambda or as a chart

- Linux only: Ubuntu 26.04 LTS, Rocky Linux 10.x and Amazon Linux 2023, on amd64 and arm64.
- Released: one machine with Docker Compose, and boards with packages.
- Planned: AWS Lambda, Kubernetes, package repositories and a chart.

[Where it runs](/where-it-runs/) has the shapes.

## You need a certified product

- sluis runs five test plans of the OpenID Foundation. That is not a certification, and some test modules do not pass. [Conformance](/standards/conformance/) names them.
- The tests use one identity provider: Keycloak, in a container. Tried once by hand with a Google account and a passkey on a hardware key. Microsoft Entra is not tried yet.
- AWS access is tested against a stand-in for AWS, not against AWS.
- A FIPS build is not planned.

## Standards that are not planned

Dynamic client registration, front-channel logout, OpenID Connect session management, rich authorization requests and the JWT bearer grant are not planned. [Standards](/standards/) gives the reason for each.

## Still for you?

Then start with the [live demo](/demo/), read the [examples](/examples/), and [install it on one machine](/runtimes/local/).
