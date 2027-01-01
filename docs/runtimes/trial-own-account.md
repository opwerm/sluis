---
title: Bring your own Google, Entra or Keycloak account
description: "Sign in to the trial of sluis with your own Google, Microsoft Entra ID or Keycloak account, and give that account a right."
status: partial
sidebar:
  order: 6
---

:::caution
This is for trying sluis out only. No other people's accounts: only your own, with a test client of your own provider that you make for the trial and delete afterwards. Until version 0.1.0, an update may lose your data.

The steps with real Google and Entra accounts have not been tried yet. They were written from the vendors' documentation, read on 31 December 2026, and from the forms of the trial's Keycloak.
:::

The [trial](/runtimes/trial/) starts a Keycloak as its test identity provider. You add your provider to that Keycloak. sluis does not change: it sees only that Keycloak. You need the trial's release file and Docker, nothing else.

```mermaid
flowchart LR
  s["sluis"] --> k["the trial's Keycloak"] --> p["your Google, Entra<br/>or Keycloak"]
```

What was tried: the whole path, with a second realm of the trial's Keycloak standing in for the provider, and a headless Chrome.

## Before you start

[Start the trial](/runtimes/trial/#start) and [sign in as alice](/runtimes/trial/#sign-in) once. The commands below run in the trial's folder.

The addresses and names on this page, with the default ports. If you started the trial with another `SLUIS_TRIAL_IDP_PORT` or `SLUIS_TRIAL_PORT`, use yours in every address.

| What | Value |
|---|---|
| The trial's Keycloak | `http://127.0.0.1:9180` |
| Its realm | `sluis-test` |
| Its admin user and password | the last line of `./sluis-trial users` |
| Its logs | `./sluis-trial logs keycloak` |
| The console | `https://sluis-console.dev.localhost:9443/` |

The trial listens on `127.0.0.1` only, so no other computer reaches the Keycloak. It keeps what you add over `./sluis-trial down`, `up` and a restart of the computer.

## Open the trial's Keycloak

1. Open `http://127.0.0.1:9180/admin/`. Use `127.0.0.1`, not `localhost`: Keycloak builds the redirect address from the address you use.
2. Sign in as `admin` with the password that `./sluis-trial users` prints.
3. Choose **Manage realms**, then **sluis-test**. The menu must say `sluis-test` as the current realm. A provider added to another realm does not show on the sign-in page.
4. Choose **Identity providers**. The first time, you see the provider cards. Later, use **Add provider**.

Then follow one of the three sections below, and then [ask for a second factor](#ask-for-a-second-factor).

## Google

**You need:** a Google account, and a project in the Google Cloud console.

**Redirect address:** `http://127.0.0.1:9180/realms/sluis-test/broker/google/endpoint`

1. In the Google Cloud console, choose a project, or [make one](https://developers.google.com/workspace/guides/create-project): **IAM & Admin** > **Create a Project**.
2. Open the console's menu and choose **Google Auth platform** > **Branding** ([Google's page](https://developers.google.com/workspace/guides/configure-oauth-consent)). A new project says that it is not configured yet: choose **Get started**. The [wizard](https://developers.google.com/workspace/guides/configure-oauth-consent) asks for an app name and a support address, the audience, and a contact address. Choose **External** as the audience; choose **Internal** only if you have a Google Workspace or Cloud organisation and want its accounts alone. Agree to the policy and choose **Create**.

   With **External**, anybody with a Google account who can open this Keycloak gets a user in it, without any right. Run `allow` only for a user that you know is yours.
3. Under **Clients**, choose **Create client**. **Application type**: `Web application`. **Name**: any name.
4. Under **Authorized redirect URIs**, add the redirect address above. Choose **Create**.
5. Copy the client ID and the client secret now. Google [shows the full secret only once](https://support.google.com/cloud/answer/15549257).
6. In the trial's Keycloak, choose **Google**. Check that **Redirect URI** shows the address above.
7. Fill in **Client ID** and **Client Secret**. Leave the other fields. Choose **Add**.

Now go on to [ask for a second factor](#ask-for-a-second-factor).

If you change a redirect address at Google later, it [may take from 5 minutes to a few hours](https://support.google.com/cloud/answer/15549257) to take effect.

Google allows this address: localhost addresses, [also as IP addresses](https://developers.google.com/identity/protocols/oauth2/web-server), are exempt from the HTTPS rule and from the raw IP address rule. For the name, e-mail and profile scopes, [users need no entry in the list of test users](https://support.google.com/cloud/answer/15549945).

**Likely errors** (from Google's documentation):

| You see | Cause |
|---|---|
| `redirect_uri_mismatch` | The address in Google differs from the one Keycloak sends. Compare every character, `127.0.0.1` and the port included |
| `org_internal` | The audience is **Internal** and your account is not in that organisation |
| `invalid_client`, or Keycloak's "Unexpected error when authenticating with identity provider" | The client ID or secret is wrong |

## Microsoft Entra ID

**You need:** an account in an Entra tenant that may register applications (the role Application Developer or higher).

**Redirect address:** `http://127.0.0.1:9180/realms/sluis-test/broker/microsoft/endpoint`

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **App registrations** > **New registration**.
2. **Name**: any name. **Supported account types**: **Single tenant only**. Leave the redirect URI empty. Choose **Register**.
3. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.
4. Open **Manifest**. The page shows the [Microsoft Graph app manifest](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest); if it has two tabs, take **Microsoft Graph App Manifest**. Add the redirect address to `redirectUris` under `web`, and save:

   ```json
   "web": {
     "redirectUris": ["http://127.0.0.1:9180/realms/sluis-test/broker/microsoft/endpoint"]
   }
   ```

   Change only this list; keep the other fields of `web`. The form on **Authentication** [does not take `http` with `127.0.0.1`](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url#prefer-127001-over-localhost).
5. Open **Certificates & secrets** > **Client secrets** > **New client secret**. Add a description, choose an expiry, choose **Add**.
6. Copy the **Value** of the secret, not the secret ID. It is [never shown again](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials).
7. In the trial's Keycloak, choose **Microsoft**. Fill in **Client ID**, **Client Secret** (the value) and **Tenant ID**. Choose **Add**.

Do not leave **Tenant ID** empty. Keycloak then uses `common`, which a single-tenant application refuses.

Keycloak's Microsoft provider asks for the scope `User.read` and reads your profile from Microsoft Graph. A new registration already has that permission. Your tenant may require an administrator to consent.

Now go on to [ask for a second factor](#ask-for-a-second-factor).

**Likely errors** (from Microsoft's [list of codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)):

| You see | Cause |
|---|---|
| `AADSTS50011` | The redirect address in the manifest differs from the one Keycloak sends |
| `AADSTS50194` | **Tenant ID** is empty and the application is single-tenant |
| `AADSTS7000215`, or Keycloak's "Unexpected error when authenticating with identity provider" | The secret is wrong, often the secret ID in place of its value. `./sluis-trial logs keycloak` can say more |

## Keycloak

**You need:** a Keycloak with a realm where you may create a client. Its address must work both from your browser and from inside the trial's `keycloak` container. A hosted one with HTTPS does.

If you have none, you can start a second one on the same computer. Run this in the trial's folder; it uses the image that the trial already has:

```sh
export KC_BOOTSTRAP_ADMIN_PASSWORD="$(openssl rand -hex 16)"; echo "$KC_BOOTSTRAP_ADMIN_PASSWORD"
docker run -d --name other-keycloak -p 172.17.0.1:9280:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD \
  "$(grep -o 'quay.io/keycloak/keycloak@sha256:[0-9a-f]*' deploy/trial/compose.idp.yaml)" \
  start-dev --hostname=http://172.17.0.1:9280
```

`172.17.0.1` is the address of this computer on Docker's default network (`docker network inspect bridge` shows yours). The computer reaches it, and its containers do unless a firewall on the computer stops them; on a computer with `ufw` active they could not, and Keycloak then does not accept the discovery address. It is not `127.0.0.1`: [Docker's documentation](https://docs.docker.com/engine/network/port-publishing/) says that other computers on your network can reach such an address too, if they send their traffic for it through your computer. This Keycloak speaks plain HTTP, so do this only on a network you trust, make a user with no real data in it, and remove it when you are done: `docker rm -f -v other-keycloak`. Its admin console is at `http://172.17.0.1:9280/admin/`.

In the second Keycloak, make a realm and a user first (a realm is its own set of users and clients):

1. Open `http://172.17.0.1:9280/admin/` and sign in as `admin` with the password that the first command above printed.
2. Choose **Manage realms**, then **Create realm**. **Realm name**: `other`. Choose **Create**.
3. With `other` as the current realm, open **Users** and choose **Create new user** (or **Add user**). Fill in a made-up **Username**, **Email**, **First name** and **Last name**, and choose **Create**.
4. On the **Credentials** tab of that user, choose **Set password**. Turn **Temporary** off and save.

In the steps below, `<your realm>` is then `other`.

**Redirect address:** `http://127.0.0.1:9180/realms/sluis-test/broker/keycloak/endpoint`

The same fields work for another OpenID Connect provider.

1. In **the other** Keycloak, open your realm > **Clients** > **Create client**. **Client type**: `OpenID Connect`. **Client ID**: `sluis-trial`. Choose **Next**.
2. Turn **Client authentication** on. Keep **Standard flow**. Choose **Next**.
3. Add the redirect address to **Valid redirect URIs**. Choose **Save**.
4. On the **Credentials** tab, copy **Client Secret**.
5. In **the trial's** Keycloak, choose **OpenID Connect v1.0**, not **Keycloak OpenID Connect**. **Alias**: `keycloak`. **Display name**: any name. Check that **Redirect URI** shows the address above; it follows the alias.
6. **Discovery endpoint**: `https://<your Keycloak>/realms/<your realm>/.well-known/openid-configuration` (for the second one on this computer, `http://172.17.0.1:9280/realms/<your realm>/.well-known/openid-configuration`).
7. Fill in **Client ID** and **Client Secret**. Choose **Add**.

**Likely errors:**

| You see | Cause |
|---|---|
| The other Keycloak says the redirect URI is invalid | **Valid redirect URIs** differs from the redirect address |
| "Unexpected error when authenticating with identity provider" | Wrong client secret (tried), or the trial's Keycloak cannot reach the other Keycloak |
| The discovery endpoint is not accepted when you add it | The trial's Keycloak cannot reach that address; with a second Keycloak on this computer, often the computer's firewall |

## Ask for a second factor

The console takes no sign-in without a second factor, whatever right the account has. sluis cannot see what your provider asked of you, so the trial's Keycloak asks for a one-time code after your provider.

In the trial's Keycloak, open **Identity providers**, choose your provider, and set **Post login flow** to `sluis-after-provider`. Choose **Save**.

Never link your own account to the user `alice`, also when Keycloak offers it: you would then sign in as alice, with her rights.

## Sign in

1. Open the console's address in a new private window, so that you are not still signed in as `alice`, and choose **Sign in**.
2. Under the password form, choose your provider. Sign in there.

Keycloak may show **Update Account Information**, when your provider gave no e-mail address or name. Fill it in. The first time, it then asks you to set up a one-time password: scan the code with an authenticator app, and type the number it shows. Later sign-ins ask for the number only. This password is the trial's own, not your provider's.

**The first time, sluis refuses you.** This is expected, because your account has no right yet: the console says "The sign-in was not finished".

## Give yourself a right

sluis reads no groups from your provider. Rights are given person by person.

1. In the trial's Keycloak, realm `sluis-test`, open **Users** and choose your user. Copy the field **ID**. It looks like `0f3c…-…`. This is the value to use, not anything your provider shows.
2. Run, with your ID:

   ```sh
   ./sluis-trial allow <ID>
   ```

3. The command waits about 45 seconds, until sluis has read the new rule. Then sign in again.

If the console still says "The sign-in was not finished", check that **Post login flow** is set.

Run `allow` only for a user that you know is yours. It gives the account every right that `alice` has:

- every `admin` role of the test scope `dev`, and the user role of the example app in the scope `acme`;
- the key-value store `dev`: read, write, delete and destroy its secrets;
- other people's sign-ins: list them and end them;
- people: see who has signed in, with names and e-mail addresses; block and release a person; list and remove a person's passkeys.

It stays over `down` and `up`. To take it back:

```sh
./sluis-trial disallow <ID>
```

A console that the account has open loses the rights too: it shows "Needs an operator" and "You may not do this, or there is no such person". From the version after `0.1.0-alpha.2` on, that screen has a **Sign out** button. In `0.1.0-alpha.2` it has none: close that private window. The ID stays the same as long as the trial's data does.

## Remove your secrets

The client secret of your provider is in the database of the trial's Keycloak, in a Docker volume. **`./sluis-trial down` keeps it.** To remove it, with every other password and key of the trial:

```sh
./sluis-trial down --delete-data
```

Then delete the client or application that you made at your provider.

If you started the second Keycloak and keep the trial, remove both: run `docker rm -f -v other-keycloak`, and in the trial's Keycloak delete the provider under **Identity providers**. Until you delete it, its button stays on the sign-in page.
