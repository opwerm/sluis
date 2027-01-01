---
title: Try sluis
description: "Start sluis on one Linux computer with one command, sign in with your own browser, and remove it again. For trying out only."
status: partial
sidebar:
  order: 1
---

Start sluis on your own computer with one command, sign in at its console with your browser, and remove it again. Then, if you want, sign in with [your own Google, Entra or Keycloak account](/runtimes/trial-own-account/).

:::caution
This is for trying sluis out only. Put no real users and no real secrets into it. There is one exception, on [the second page](/runtimes/trial-own-account/): your own account, with a test client of your own provider, which you make for the trial and delete afterwards. Expect that an update may lose your data until version 0.1.0. It runs on one computer with keys in software, so anyone who administers that computer can read them.
:::

:::note
Take `v0.1.0-alpha.2` or newer.
:::

## What you need

- A Linux computer and a browser on it: Firefox, Chrome or Chromium. The trial was tried on x86-64 only. The images are made for arm64 too, but nobody has tried the trial there yet.
- [Docker Engine](https://docs.docker.com/engine/install/), **version 28 or newer**, with its [Compose plugin](https://docs.docker.com/compose/install/linux/), version 2.25 or newer. Your user must be able to use it without `sudo`: Docker's [post-installation step](https://docs.docker.com/engine/install/linux-postinstall/) adds you to the group `docker`; sign out and in again afterwards. Members of that group have the rights of root. `up` refuses an older Engine: [before 28.0.0](https://docs.docker.com/engine/network/port-publishing/), computers on the same network segment can reach a port that is published on `127.0.0.1`. `docker version` shows the version under **Server**.
- `openssl`, which most Linux systems have. The other tools are the ones every Linux has.

Nothing is built and nothing is installed on the computer. The first start downloads about 450 MB of images, so it needs the network, and the images take about 1.3 GB of disk space. `up` says which image it is at, and while it waits, how many parts are ready. On a test machine on 1 January 2027, the first start took three to four minutes, and a start after `down` under two. The running trial and the system under it used 2.0 to 2.2 GB of memory together; the test identity provider took about 750 MB of it.

## Start

This downloads the two files of version `0.1.0-alpha.2`, checks the archive, unpacks it and starts the trial:

```sh
curl -fLO https://github.com/opwerm/sluis/releases/download/v0.1.0-alpha.2/sluis-trial_0.1.0-alpha.2.tar.gz &&
curl -fLO https://github.com/opwerm/sluis/releases/download/v0.1.0-alpha.2/SHA256SUMS &&
sha256sum --check --ignore-missing SHA256SUMS &&
tar -xzf sluis-trial_0.1.0-alpha.2.tar.gz &&
cd sluis-trial_0.1.0-alpha.2 &&
./sluis-trial up
```

For another version, take `sluis-trial_<version>.tar.gz` and `SHA256SUMS` of the same release from the [releases page](https://github.com/opwerm/sluis/releases). A release has about 300 files, and the list on the page is long.

The releases are not signed yet. `SHA256SUMS` shows that the download is whole, and that the file is the one that the release page lists. It does not prove who made the release.

`up` makes its own certificate, passwords and keys, downloads the images of that release by their digests, starts them and prints where to go. It listens on `127.0.0.1` only, so no other computer reaches it. A second `up` is safe: it keeps what the first one made.

## Sign in

1. Open the console's address that `up` printed, by default `https://sluis-console.dev.localhost:9443/`. A browser resolves names that end in `.localhost` to your own computer, so you change no hosts file.
2. **Your browser warns about the certificate.** That is expected: it was made for this trial only, and no authority that your browser knows signed it. Choose "Advanced" and go on.
3. The console shows its own **Sign in** button. Choose it. The browser warns once more, now for the sign-in address: go on.
4. You arrive at a test identity provider. sluis keeps no passwords of its own, so this stands in for the one your organisation has. The user name is `alice`, and the password is in `state/users.txt`.
5. It asks for a one-time code. Run `./sluis-trial code alice` and type the number. You can instead add the key in `state/users.txt` to an authenticator app.

You are in the console, signed in through the identity provider.

### Sign in as bob

`bob` is the second made-up user and has no right to the console, so this shows what a refusal looks like. Use a **private window**: signing out of the console leaves you signed in at the test identity provider, so the same window signs alice in again without asking. In the private window, open the console, choose **Sign in**, and sign in as `bob` with the password from `state/users.txt` and `./sluis-trial code bob`. The console says "The sign-in was not finished", and that you may not use this console if it always ends there.

### If you would rather not see the warning

You may tell one browser to trust the certificate authority of the trial, `state/ca.pem`. Know what that means first: a trusted authority can vouch for web sites to that browser. This one is narrow. It is limited to names that end in `.localhost` and the address `127.0.0.1`, and its private key is deleted as soon as it has signed the trial's one certificate, so it can sign nothing else.

- In Firefox, import it under Settings, then Certificates, for websites only. It holds for that Firefox profile.
- Chrome and Chromium on Linux keep trusted authorities for your whole user account, not for one profile.

Do not add it to the trust store of the system. Remove it from the browser when you are done; it appears as "sluis trial CA". Passkeys work only when the browser trusts the certificate.

## Look around

```sh
./sluis-trial status        # what runs, and the addresses
./sluis-trial users         # state/users.txt: the made-up users and their passwords
./sluis-trial allow <ID>    # give another account of the test identity provider the rights that alice has
./sluis-trial disallow <ID> # take them back
./sluis-trial logs signer   # the logs of one part; with no name, of all
```

In `status`, `init` shows as `Exited`. That is normal: it puts the files in place and ends. If another part is not running, `status` says so: run `./sluis-trial up`.

The sign-in's discovery document is at `https://sluis.dev.localhost:9443/.well-known/openid-configuration`.

## Stop, start again, and remove

```sh
./sluis-trial down                  # stop; the data and the secrets stay
./sluis-trial up                    # the same trial again: same users, passwords and IDs
./sluis-trial down --delete-data    # remove everything that `up` made, secrets included
```

`down` removes the containers and the network. The data, the passwords and the keys stay, in Docker volumes and in the folder `state/`, so keep that folder.

A trial that was running when the computer restarted starts again by itself, when Docker does. A part that uses another container's network can stay down then: run `./sluis-trial up` if `status` shows a part that is not running. `up` waits until all of it is ready.

One `up`, `down`, `allow` or `disallow` runs at a time; a second one says so and does nothing.

`down --delete-data` removes the containers, their volumes, the network and `state/`: every password, key and secret of the trial, and the secret of an identity provider that you added. Add `--images` to remove the sluis images that this trial downloaded; those that were on the computer before stay.

**Run `down --delete-data` before you delete the folder.** If `state/` is gone already, `down --delete-data` in the same folder still removes what Docker's labels show that this folder made, and nothing else.

The images of four other programs stay (about 900 MB). If nothing else on the computer uses them, remove them too, in the trial's folder:

```sh
grep -ho 'image: [^$ ]*@sha256:[0-9a-f]*' deploy/local/compose.yaml deploy/trial/compose.idp.yaml | awk '{print $2}' | sort -u | xargs docker image rm
```

The unpacked folder, the `.tar.gz` and `SHA256SUMS` are yours to delete.

`down` and `down --delete-data` both say what they remove, and touch nothing that `up` did not make.

## If something does not work

- **A port is taken.** Run `./sluis-trial down --delete-data`, then start with other ports: `SLUIS_TRIAL_PORT=10443 SLUIS_TRIAL_IDP_PORT=10180 ./sluis-trial up`.
- **The browser waits for ever, although `status` shows every part running.** Most likely a VPN uses the same range of addresses as the trial's network. Run `./sluis-trial down --delete-data`, then `SLUIS_TRIAL_SUBNET=10.20.30.0/24 ./sluis-trial up`, with a range that nothing else uses. From the version after `0.1.0-alpha.2` on, `up` and `status` say it.
- **A project of that name is there.** Another folder started it, or kept its data. Run `down --delete-data` there, or choose a name: `SLUIS_TRIAL_NAME=sluis-trial-2`.
- **The trial is more than 30 days old.** Its certificate is over. Run `down --delete-data`, then `up`.
- **Anything else.** `./sluis-trial logs`, and [an issue](https://github.com/opwerm/sluis/issues) with what it says. With its made-up users, the logs of a trial hold no real data. If you added your own provider, they can hold your e-mail address and name: remove them before you post a log.

After a restart of the computer, the logs of `session`, `exporter` and `rqlite` can hold a few `ERROR` lines from the time when the other parts were still starting. They are expected, and stop when the trial is up.

## What it is not

It is not an installation to keep. It has one node, keys in software, a test identity provider with made-up users, no backup that anyone can open, and no upgrade from one version to the next.

## Where to go next

- [Bring your own Google, Entra or Keycloak account](/runtimes/trial-own-account/).
- [The local installation](/runtimes/local/), for developing sluis: it builds from a checkout.
- [Runtimes](/runtimes/): the installations for real use.
