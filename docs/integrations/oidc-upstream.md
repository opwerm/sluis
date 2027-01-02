---
title: Generic OIDC and peer sluis
description: How sluis signs people in through any OpenID Connect provider, strictly and without trusting the provider's group claims, and how one sluis trusts another.
status: target
sidebar:
  order: 4
---

The **generic OpenID Connect upstream** is the same kind of integration as Google sign-in, for any provider that publishes OIDC discovery: a customer's identity provider, a partner's, or a CIAM product. `adapter-upstream-oidc@<boundary>` serves it, and it is built for sign-in. The upstreams are fixed config that the operator declares. A customer installation trusts one context realm of the group's identity provider, a Keycloak installation with a realm per context, and never the central realm above them; a customer's own identity provider is configured in that realm and never in sluis ([0032](/decisions/0032-customer-identity-installations/), [0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/)). A **peer sluis** is the case where the provider is another sluis installation (planned).

## What it's for

- **An organisation the operator has agreed with signs in with its own provider.** The operator declares it as an `Upstream`; sluis sends the person there and accepts the proof it returns.
- **A person is routed by the domain of their e-mail address.** `person@partner.example` goes to the upstream that declares that domain, `person@example.org` to the company directory. The operator declares which upstream serves which domain, so there is nothing to prove ([0025](/decisions/0025-integrations/#the-upstream-contract)).
- **The group's identity provider is the trusted context realm.** sluis hosts no customer accounts ([REQ-CIAM-017](/requirements/ciam/#REQ-CIAM-017)): the identity provider holds them, and the products use its tokens. `exchange` takes a token of the trusted realm only as the subject token, and issues a token only for a resource client ([0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/), [0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)); it issues no token with a customer, an organisation or a product. Customers get no sign-in session in sluis. This is planned.
- **One sluis trusts another.** An installation accepts people and programs vouched for by another installation, and the trust graph stays acyclic ([Boundaries](/concepts/boundaries/)).

## Integration kinds

| Kind | What it does |
|---|---|
| `Upstream` | `adapter-upstream-oidc` begins and completes a sign-in as an OpenID relying party: it exchanges the code at the provider and returns the verified assertion to `signin`. |
| `WorkloadVerifier` | Peer sluis only: `exchange` verifies the peer's tokens inbound ([0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)). |

## Connections

| Whose provider | Kind | Class | Made by |
|---|---|---|---|
| The operator's own (workforce, a partner the operator agreed with) | `Upstream` and `UpstreamSecret` | Config and secret | Hand or IaC |

- **A tenant has no connection of its own here.** The upstreams are the operator's config, and a customer's own provider is configured in the trusted context realm ([0032](/decisions/0032-customer-identity-installations/#realms-follow-boundaries)).
- **The client secret is the operator's.** It is an `UpstreamSecret` in the secret source, and the adapter keeps nothing at rest. A `private_key_jwt` key is refused, because it would be an authority key ([0025](/decisions/0025-integrations/#the-upstream-contract)).

## What sluis asks the vendor for

Only to be a registered client. sluis asks for `openid email profile` and holds one client id and one client secret per connection. It reads the provider's discovery document and key set from public URLs.

Every returned ID token is checked strictly: issuer and audience match, `nonce` matches the one sent, the signature verifies against the provider's keys, the configured subject claim is present, and the claim matches the one pinned for the issuer. Anything else is refused with `INVALID`; there is no lenient fallback ([0025](/decisions/0025-integrations/#the-upstream-contract)).

The subject claim is `sub` unless the connection says otherwise (`subject_claim`). Microsoft Entra needs `oid`, because its `sub` is different for each application. A person is found by the pair of the issuer and that claim's value, never by e-mail address ([0019](/decisions/0019-person-and-upstream-link/#linking-an-upstream-account)). The tests sign in through Keycloak on every push to `main`, and through Google Cloud Identity Free and Microsoft Entra ID Free every night ([0019](/decisions/0019-person-and-upstream-link/)).

**`signin` keeps the name and the e-mail address of a person** as the ID token of their last sign-in through the provider gave them, encrypted, for an operator to recognise the person by ([0111](/decisions/0111-a-small-console-shows-the-people-and-ends-access/)). `scopes` of the `Upstream` decides: `profile` gives the claim `name` and `email` the claim `email`. Without a scope that value is neither read nor kept, and what was kept goes at the person's next sign-in there. Nothing is decided by them, and a token without them signs the person in.

## What a connection can do

Beyond sign-in, a connection supports what a CIAM product or any strict provider needs:

- **Claim mapping per connection**, from the allow-listed claims of the provider to the facts sluis uses. The customer, the organisation and the product are not among the claims of a sluis token ([0048](/decisions/0048-product-apis-take-the-identity-providers-tokens/)).
- **`acr` and `amr` passthrough**, so policy sees how strongly a person signed in. A provider that sends them only on request, as Google does, needs a configured `claims` request parameter ([#1154](https://github.com/truvity/sluis/issues/1154)).
- **Step-up (RFC 9470).** When a grant needs a stronger sign-in than the session has, sluis sends the person back with a challenge for a higher `acr`, or asks for a passkey ([0017](/decisions/0017-identity-and-sign-in/#step-up)).
- **Sessions and step-up are for staff and operators.** Only they sign in to sluis. A customer's token enters sluis only as the subject of an exchange, so sluis keeps no session for a customer and does no silent renewal or step-up for one ([0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)).
- **Back-channel logout** from the upstream is planned, with RP-initiated logout ([0017](/decisions/0017-identity-and-sign-in/#optional-openid-flows)).
- **Rate limits** per connection, kept in sluis state ([0036](/decisions/0036-volumetric-abuse/#inside-sluis)).

The sign-in-only slice of the generic connector is built ([#1106](https://github.com/truvity/sluis/issues/1106)). The rest of it, [#916](https://github.com/truvity/sluis/issues/916), is the exchange of a trusted realm's token for a sluis token for a resource client ([0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)). A SAML identity provider and SCIM provisioning for AWS IAM Identity Center are Later ([#918](https://github.com/truvity/sluis/issues/918)).

The trusted context realm holds the tenants' identity providers and brokers their social login and SAML ([0032](/decisions/0032-customer-identity-installations/#realms-follow-boundaries)). If it cannot broker SAML for the organisations that need it, the SAML requirement ([REQ-FED-009](/requirements/fed/#REQ-FED-009)) is reopened.

An upstream declares the e-mail domains it serves, carries a `trust` level (`internal`, `partner` or `customer`) that limits what a sign-in through it may reach, and an `assurance` policy that limits how strong it counts ([Kinds](/reference/kinds/#upstream)). Both are set by the operator under review. A client may send `idp_hint` to choose among the upstreams it is allowed.

## What policy controls

- **Which upstreams exist, and for which domains.**
- **What a connection's claims are worth**: only the allow-listed claims are read, and the provider's groups and roles never are.
- **Admission.** A sign-in proves an identity; the client's `requires` and the policy decide what it reaches.
- **For a peer:** which peer issuers are trusted, and the audiences each may exchange for.

## What is audited

- Each sign-in through a connection: the connection, the class of sign-in session and the outcome.
- Each refusal, with its reason in the record (not shown to the caller): a missing subject claim, a contradicted pin, a bad `nonce`.
- The connection's lifecycle: created, changed, disconnected.
- For a peer, each inbound verification and outbound exchange.

## Setup

See [the generic OIDC pattern](/integrations/connecting/#generic-oidc-upstream); names and keys are [illustrative](/integrations/#examples-are-illustrative).

Commit the `Upstream` and put the secret in the secret source:

```yaml
# Upstream, a config kind (example); its secret is the UpstreamSecret upstream-secret--partner
# in the secret source, a name derived from the kind and the id
upstreams:
  - id: partner
    issuer: https://idp.example.org
    client_id: sluis-partner
    subject_claim: sub
    domains: [partner.example]       # the e-mail domains this upstream serves, declared by the operator
    trust: partner                   # what this sign-in may reach
    assurance:                       # how strong this sign-in counts
      ceiling: urn:example:acr:2
      max_age: 12h
```

## Register sluis at the provider

At every provider, sluis is a confidential client with one redirect address: your sluis issuer address followed by `/callback`, here `https://sluis.example.com/callback`. Register that address, copy the client id into the `Upstream` and put the client secret in the secret source. The provider must compare the address exactly, so the scheme, the host, the port and the path all match.

The steps in the providers' consoles were written from their documentation, read on 31 December 2026. They have not been followed click by click, and a console changes.

### Google

**You need:** a Google account and a project in the Google Cloud console. Google Workspace has [a page of its own](/integrations/google-workspace/).

1. In the Google Cloud console, choose a project, or [make one](https://developers.google.com/workspace/guides/create-project).
2. Open **Google Auth platform** > **Branding** ([Google's page](https://developers.google.com/workspace/guides/configure-oauth-consent)). A new project says that it is not configured yet: choose **Get started**. The wizard asks for an app name, a support address, the audience and a contact address. Choose **Internal** if you have a Google Workspace or Cloud organisation and want its accounts alone, and **External** otherwise.
3. Under **Clients**, choose **Create client**, with **Application type** `Web application`.
4. Under **Authorized redirect URIs**, add the redirect address and choose **Create**.
5. Copy the client ID and the client secret at once: Google [shows the full secret only once](https://support.google.com/cloud/answer/15549257).

The issuer is `https://accounts.google.com`. A changed redirect address [may take from 5 minutes to a few hours](https://support.google.com/cloud/answer/15549257) to take effect. For the name, e-mail and profile scopes, [users need no entry in the list of test users](https://support.google.com/cloud/answer/15549945).

| You see | Cause |
|---|---|
| `redirect_uri_mismatch` | The address at Google differs from the one sluis sends |
| `org_internal` | The audience is **Internal** and the account is not in that organisation |
| `invalid_client` | The client id or the secret is wrong |

### Microsoft Entra ID

**You need:** an account in an Entra tenant that may register applications (the role Application Developer or higher).

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **App registrations** > **New registration**.
2. Give it any name. For **Supported account types** choose **Single tenant only**. Add the redirect address for the platform **Web** and choose **Register**.
3. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.
4. Open **Certificates & secrets** > **Client secrets** > **New client secret**, add a description, choose an expiry and choose **Add**.
5. Copy the **Value** of the secret, not the secret ID. It is [never shown again](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials).

The issuer is `https://login.microsoftonline.com/<tenant-id>/v2.0`, with your tenant's ID and never `common`. Set `subject_claim: oid`. Your tenant may require an administrator to consent.

| You see | Cause |
|---|---|
| `AADSTS50011` | The redirect address differs from the one sluis sends |
| `AADSTS50194` | A single-tenant application was asked through `common` |
| `AADSTS7000215` | The secret is wrong, often the secret ID in place of its value |

Microsoft keeps the [list of codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes).

### Keycloak, or another OpenID Connect provider

**You need:** a provider that publishes OpenID Connect discovery over HTTPS, and the right to create a client there. In Keycloak:

1. Open your realm > **Clients** > **Create client**. **Client type** is `OpenID Connect`; the **Client ID** is yours to choose, such as `sluis`.
2. Turn **Client authentication** on and keep **Standard flow**.
3. Add the redirect address to **Valid redirect URIs** and choose **Save**.
4. On the **Credentials** tab, copy **Client Secret**.

The issuer is `https://<your Keycloak>/realms/<your realm>`; the discovery document is `/.well-known/openid-configuration` below it.

| You see | Cause |
|---|---|
| The provider says that the redirect URI is invalid | **Valid redirect URIs** differs from the redirect address |
| The sign-in fails after the provider's page | The client secret is wrong, or sluis cannot reach the provider |
