---
title: Bare-metal
description: "The bare-metal runtime runs sluis as a systemd unit and uid per actor on boards, VMs or local Docker: call graph, deploy, card and capacity."
status: target
sidebar:
  order: 2
---

Bare-metal is the runtime where sluis owns its hosts: physical machines (single-board computers, servers), virtual machines (EC2 or any other provider) and local Docker on a workstation. Processes are long-running, the node has a persistent disk, actors and drivers talk over Unix sockets on the node, and systemd, or a container runtime for local Docker, starts everything ([what each runtime provides](/runtimes/#what-each-runtime-provides)).

The tested installations on bare-metal are [local](/runtimes/#local) and [boards](/runtimes/#boards); which drivers fit is on [Runtimes](/runtimes/#which-drivers-fit-which-runtime). The design is [0003](/decisions/0003-units-transports-and-fusion/); this page shows what it makes of a boards installation, three single-board computers with a YubiKey each. The operations of a particular set of boards are the operator's and are not here.

## What runs where

- **One systemd unit and one uid per actor and per boundary.** Each [actor](/architecture/components/#actors) instance, `actor@boundary`, is its own OS user and its own instance of a systemd template unit. The same holds for the holders store@, key@ and exporter@ ([0003](/decisions/0003-units-transports-and-fusion/#units)).
- **Drivers are systemd units too,** started by the platform beside their owner's unit. The drivers are [atoom's](https://github.com/opwerm/atoom/blob/master/docs/packages.md); sluis runs them and writes none. Nothing execs a driver, and an actor's unit may execute nothing but its own binary. Only the owner can open a driver's socket.
- **Templates and a generator.** The packages ship template units only (`sluis-<actor>@.service` and `.socket`, with `User=sluis-<actor>-%i`, `LoadCredentialEncrypted=` and `ListenStream=/run/sluis/<actor>/%i.sock`). A **systemd generator** reads the bootstrap files in `/etc/sluis/bootstrap.d/`, one for each boundary ([Where it lives](/reference/bootstrap-file/#where-it-lives)), and creates the instances and their `sysusers.d` entries, so a second [boundary](/concepts/boundaries/) on the same host is a second set of instances, not a second package. A driver unit has no `[Install]` section, because the owner's unit `Requires=` it.
- **For now the packages serve one boundary, named `dev`.** They bring the users and the directories of that name ready made, and the systemd generator is not built, so a boundary with another name cannot run from the packages yet. Use such an installation to try sluis, not for data that you have to keep: the name is part of every key's address and cannot be changed afterwards.
- **The units are generated from the registries:** the uid, the sockets, the callers and the egress of each unit come from the actor registry, and the rules from the kind registry ([0002](/decisions/0002-families-of-actors/#registries-generate-the-enforcement)). The packages ([Packages](/distribution/packages/)) install under `/usr/libexec/sluis/`, and the boards' deploy puts the executables in the same tree, so the unit files are the packages' unit files.
- **The node agent** (`sluis-node`, planned) issues each unit a short-lived workload token and asks key@ to sign it. It holds no key credential ([0022](/decisions/0022-workload-identity-and-host-enrolment/)). Fusion of work actors is an explicit installation choice, and a holder is never fused with a work actor ([0003](/decisions/0003-units-transports-and-fusion/#fusion)).

## Sockets and the call graph

A board has no TCP listener of any actor. The call graph is declared once in the actor registry and enforced twice ([0003](/decisions/0003-units-transports-and-fusion/#the-call-graph)):

- **In logic.** The generated client exists only for the callees an actor may call, and one interceptor in every process refuses a caller that is not listed.
- **In the unit.** The callee's Unix socket is owned by the callee's uid, with a group that holds only the uids of its allowed callers (mode `0660`). Each caller's sandbox makes only its allowed sockets visible (`BindPaths=` and `InaccessiblePaths=`, with `RestrictAddressFamilies=AF_UNIX` and `PrivateNetwork=yes`). The callee reads the caller's uid with `SO_PEERCRED`.

```mermaid
flowchart LR
  cf["cloudflared"] -- "Unix socket" --> entry["entry"]
  entry -- "Unix sockets" --> work["work actors"]
  work -- "data port" --> store["store@"]
  work -- "keys port" --> key["key@"]
  store -- "driver socket" --> eng["rqlite node"]
  key -- "driver socket" --> card["YubiKey"]
  eng -. "Raft, mutual TLS" .-> peers["peer boards"]
```

- **`entry` listens on a Unix socket only,** at `/run/sluis/entry/<boundary>.sock`, with `PrivateNetwork=yes`, seccomp and Landlock, so it has no network at all. What stands in front of it is the edge the boundary declares ([0072](/decisions/0072-a-bare-metal-installation-declares-its-edge-may-be-private-and-may-publish-only-discovery-and-the-key-set/)). With `cloudflare`, `cloudflared` connects outbound only, forwards to a second socket, `<boundary>-outside.sock`, which serves only the [outside routes](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket), and holds no key; each board runs its own, so the board opens no inbound port for sluis. With `forwarder`, an HTTPS forwarder that the operator runs listens on an address of the operator's choice.
- **Every other actor and every driver listens on a Unix socket** under `/run/sluis/<actor>/`, one per boundary. key@ serves each caller on a socket of its own, in a directory only that caller can open ([0006](/decisions/0006-keys-and-sealing/#exclusive-card-access)).
- **key@ and `session` have an admin socket each,** `/run/sluis/<actor>/<boundary>/admin.sock`, mode 0600, for root on the board alone. The actor reads the uid of the caller from the kernel before it reads the request, so neither unit sets `PrivateUsers=`, which would hide that the caller is root. key@ takes a revocation, the withdrawal of a stolen board and a new data key there, and `session` holds and releases a person ([Shut out a stolen account](/operations/stolen-account/)). `session` serves its socket only when `--admin-socket` names it, as its unit does, and then `--node` must name the board.
- **The only inbound and inter-node port is rqlite's Raft port,** and that of `programs` where an installation turns it on ([The port of programs](#the-port-of-programs)). The Raft port has mutual TLS, a certificate per node that the peers pin ([0073](/decisions/0073-each-node-presents-its-own-certificate-on-the-raft-port-and-its-peers-accept-only-the-declared-ones/)), and a firewall rule that admits it from the declared peers only ([0003](/decisions/0003-units-transports-and-fusion/#calls-between-nodes)). rqlite's client API is meant to listen on the loopback address, with store@'s driver as its only client ([0005](/decisions/0005-the-store/#engines)). Audit witnesses meet through the audit blob, not through a connection between boards.
- **Egress is denied by default** and generated from the registry: nftables per uid, and `PrivateNetwork=yes` for an actor whose registry row lists no outside host. Each unit is hardened (`ProtectSystem=strict`, an empty `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`) ([0003](/decisions/0003-units-transports-and-fusion/#units)).
- **The deny tests try every pair of actors** against both layers, and check that nothing else binds a TCP address apart from rqlite's client API and systemd for the port of `programs`.

:::note[Proposed]
Mutual TLS on the Raft port and a firewall that fails closed are not built ([#1584](https://github.com/truvity/sluis/issues/1584)); they are a gate before any real PIN or real data goes on a board ([REQ-DEPLOY-047](/requirements/deploy/#REQ-DEPLOY-047)). Today the boards run rqlite without TLS ([rqlite on the boards](#rqlite-on-the-boards)).
:::

## Deploy and prove on three boards

The boards installation is proved on an additional, external testing area of three single-board computers. Nothing about that area is part of the product or of any production installation.

The hosts and the account are never in the repository: `SLUIS_BOARDS` and the SSH settings come from the environment. The flow is a set of recipes, run as `devbox run -- just <recipe>`:

| Recipe | What it does |
|---|---|
| `build-arm64` | Cross-compiles every executable into `dist/arm64/` (Go with cgo off, Rust as static musl). The card driver, which links a C library, is built natively in an older userland ([0013](/decisions/0013-release-train-packaging-and-distribution/)). |
| `boards-prepare` | Makes the boards' plain config documents and the seed: the bootstrap file and the credentials. The seed is never committed. |
| `boards-rqlite` | Installs the engine on a board that does not have it ([rqlite on the boards](#rqlite-on-the-boards)), before the first deploy. |
| `boards-deploy` | Copies the executables with their generated units, users and directories to every board, installs the seed under `/etc/sluis`, starts the units in order and waits for them ([the end of a deploy](#the-end-of-a-deploy)). It is idempotent; `SLUIS_BOARDS_DRY_RUN=1` stages the plan without touching a board. |
| `boards-unlock` | Gives a locked card board its PIN ([The card driver](#the-card-driver)). |
| `boards-smoke` | Runs the first signing and sealing path on each board in turn, under the uid of each actor. From the second board on it requires the first boards' `SigningRing` key and `DataKeyWrap` item, which shows the one shared store. |
| `boards-status`, `boards-avc` | Read only: the units, rqlite's readiness, the firewall and the lock state; the SELinux denials ([SELinux](#selinux-and-the-firewall)). |
| `boards-firewall` | Restricts rqlite's ports ([The rqlite firewall](#the-rqlite-firewall)). |
| `boards-recipients`, `boards-key-check` | Read each board's recipient and slot-map entry for the `KeyPlan`, and check the wrap set ([the card driver](#the-card-driver)). `boards-key-check` runs `key check --wraps`, which counts, over every tenant, the data keys that lack a wrap for a listed recipient, and fails while there are any. It then warns `evidence-key-not-backed-up`, without failing, unless a board records a finished backup that began after the newest `evidence` data key was made ([the key commands](/reference/cli/#sluis-key-rotate)). |
| `boards-undeploy` | Removes what `boards-deploy` added. rqlite's package and data stay unless `SLUIS_PURGE_STATE=1` asks for them to go. |

**The environment of a routine redeploy.** A redeploy to boards that already run the card driver needs the same environment as the first deploy, apart from `SLUIS_BOARDS_KEY_DRIVER`, which can stay unset so that each board keeps the driver it runs: `SLUIS_BOARDS` (the boards), `SLUIS_BOARD_SSH_USER` and `SLUIS_BOARD_SSH_OPTIONS` (the ssh account and settings), and `SLUIS_BOARD_CARD_SERIALS` (`<board>=<serial>` pairs, space separated). `SLUIS_BOARD_CARD_SERIALS` is needed for every board that runs the card driver, whether or not the run names a key driver: a deploy that reaches such a board without its serial is refused before anything is written to any board (`boards: no card serial for the board ...`). A run that named `SLUIS_BOARD_CARD_READERS` names it again too.

**SSH.** The scripts take extra ssh arguments from `SLUIS_BOARD_SSH_OPTIONS`. `boards-unlock`, which sends the card's PIN through the session, refuses `StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null` and a `-t`, and forces `StrictHostKeyChecking=yes`, so nothing can make the PIN connection trust a key it has not been shown. The board's host key must therefore be known before the first unlock.

### The order of an update

**The audit writer of a node starts on its new version before key@ does.** An update may bring a record that an older writer refuses: a [repair](/reference/signed-config/#a-kept-audit-fact-that-grew-too-old) of key@ is one.

- **`boards-deploy` keeps this order.** It stops every unit of the board, replaces the executables and starts them again.
- **An upgrade of the packages does not.** `sluis-audit-writer` depends on `sluis-key`, so the scripts of `sluis-key` run first and restart key@ while the writer that runs is still the old one. Stop the writer over the upgrade, on each node, for each boundary:

  ```sh
  sudo systemctl stop sluis-writer@dev.service
  sudo apt upgrade 'sluis*'   # dnf upgrade 'sluis*'
  sudo systemctl start sluis-writer@dev.service
  ```

  The upgrade restarts only what runs, so it leaves the writer stopped. Records wait in the writer's spool meanwhile.

### What a board needs before the first deploy

The deploy installs no package of the card path; `boards-rqlite` is the only recipe that installs one. The scripts need `tar` and `nft` on the board and `jq` on the workstation, and the board image carries the card service. `boards-deploy` refuses a board without them before it sends anything, naming the fix ([runtime dependency matrix](/distribution/dependencies/)). Leave `nftables.service` disabled: its stock configuration begins with `flush ruleset`.

### rqlite on the boards

rqlite is not one of the units that `boards-deploy` installs. `boards-rqlite` puts it on a board from rqlite's own release packages, and `rqlited.service` is the unit the store drivers wait for.

1. **The package is pinned by sha256 in the repository** (`deploy/boards/rqlite.pins`). Upstream publishes no checksum file and no signature, so the pin is the whole trust. The digest is checked on the workstation and again on the board before the install runs as root.
2. **A drop-in sets the node, and no node can start a cluster of its own.** It runs `rqlited` with `-bootstrap-expect N` and `-join` with the Raft address of every board, the board itself included. A node with no state and no `-join` forms a cluster of one, so a board that was wiped and run through the recipe would form a second cluster beside the first: two leaders for one membership, divergent logs, lost writes. With `-bootstrap-expect` a node without state first tries to join a node that is in a cluster, so a wiped board comes back into the cluster of the others. There is no `-node-id`: the Raft address is the node id, so a board must come back at the address it had. To add a board, run the recipe with all the boards named.
3. **It starts every node, then waits** until each node is a reachable voter of a cluster with one leader and counts as many nodes as there are boards. A node that sees fewer is in a cluster of its own.

The recipe is idempotent, and a package upgrade is the same recipe.

**There is no TLS and no authentication on rqlite in this test installation.** The client and Raft ports listen on the board's address, so anyone who can reach them can read and write the store. That is acceptable for a test with the factory PIN on a network the operator controls, and not for anything else. Before any real PIN or key goes through these boards, a firewall must admit the Raft port from the other boards only and the client port from nobody else, and mutual TLS must replace it ([#1584](https://github.com/truvity/sluis/issues/1584)).

### The rqlite firewall

**Verdict.** `boards-firewall` restricts rqlite's two ports with one nftables table of its own, `inet sluis_rqlite`, generated from the list of boards. It touches no other port, table, firewalld zone or ufw rule. It adds no TLS or authentication: it narrows who can reach rqlite and does not make rqlite safe, because anyone who can use or forge an admitted address still reads and writes the store.

| Source of a packet | To the Raft port | To the client port |
|---|---|---|
| The loopback interface (the store drivers, the board's own probes) | admitted | admitted |
| Another board of the installation | admitted | dropped |
| One optional administration host the operator names | admitted | admitted |
| Anyone else, IPv4 or IPv6 | dropped | dropped |

- **A table of its own, loaded with `nft` on every supported system.** One mechanism for Ubuntu and Rocky, none of the image's state is touched, and removing it is deleting the table. firewalld, ufw and `/etc/nftables.conf` were not chosen (several mechanisms to merge with the image's state; the stock file replaces its rules), and neither was a default deny, because any port it missed would cut a board off.
- **The chain has the policy accept and these rules only:** the loopback accept, the accepts from the peers, and a rate-limited log and a counted drop of the two ports. Ssh, DNS, time and every outbound connection never meet a rule of ours. Its priority is before firewalld's and ufw's chains, and it opens nothing the image closes.
- **The file replaces the table in one transaction,** and its unit is ordered before the network and rqlite and is `PartOf=nftables.service`, because that service's stop flushes the whole ruleset.
- **A board is not cut off.** Apply arms a dead-man timer first and loads the rules second, and the file that boot loads is written only at the confirm; if ssh is lost the timer takes the rules back by itself. The confirm proves before it keeps: the board's rqlite is a ready voter with all voters reachable, each other board reaches the Raft port and times out on the client port, and ssh works. One board at a time is enforced.
- **If the rules fail to load at boot, the board fails open, loudly:** one journal line says the ports are not restricted, rqlite starts anyway, and `boards-status` fails for the board. This is the stance for the test installation ([0003](/decisions/0003-units-transports-and-fusion/#the-boot-failure-of-the-peer-only-firewall)); a firewall that fails closed is part of the gate before real PINs ([#1584](https://github.com/truvity/sluis/issues/1584)).
- **`boards-status` compares the loaded table with the kept copy** and reports `ABSENT`, `UNCONFIRMED` or `BROKEN`; `boards-firewall-check` is the read-only board check of [REQ-DEPLOY-046](/requirements/deploy/#REQ-DEPLOY-046). If a board is unreachable anyway, wait for the dead-man time, or use its serial console and run `sudo nft delete table inet sluis_rqlite`.

### Credentials are encrypted on the board

The units read their credentials with `LoadCredentialEncrypted=` (the systemd floor is 252). The deploy encrypts each credential on the board with `systemd-creds encrypt --with-key=host` into `/etc/sluis/credentials/<boundary>/<owner>/`, mode 0400, and removes the plain files of the stage. The key is the board's own host key, and a reflash makes a new one, so the deploy encrypts every credential again on every run, and a reflashed board needs nothing but the next deploy. A board below the floor, or without `systemd-creds`, is refused before any credential is written. How the `credential` driver reads the directory is [atoom's](https://github.com/opwerm/atoom/blob/master/source/credential/docs/credential.md).

### The secret of one more client

The packaged unit `sluis-drv-store-credential@.service` names the credentials of the [local installation](/runtimes/local/) only. A confidential client that you add, or an upstream, needs a drop-in for that unit beside its encrypted credential. Without the drop-in the driver does not hold the secret, and the token endpoint refuses the client with `invalid_client`.

1. **Encrypt the secret on the board** under its name, `installation-client-secret--<client id>` or `upstream-secret--<upstream id>` ([the names](/reference/bootstrap-file/)). The command reads the secret from standard input, and the credential holds **every byte it reads**. A client secret is compared as it is stored, so it must have no line end: with one, the token endpoint answers the client `invalid_client`, and no log line says why. `echo`, a here-string and a file that an editor saved all add one. Type the secret at the prompt of this command (bash), which passes it on without one:

   ```sh
   IFS= read -rsp 'secret: ' secret && printf '%s' "$secret" |
     systemd-creds encrypt --with-key=host --name=installation-client-secret--reports - \
       /etc/sluis/credentials/dev/sluis-drv-store-credential/installation-client-secret--reports
   unset secret
   ```

2. **Name it in a drop-in**, `/etc/systemd/system/sluis-drv-store-credential@.service.d/50-clients.conf`, with one line for each secret:

   ```ini
   [Service]
   LoadCredentialEncrypted=installation-client-secret--reports:/etc/sluis/credentials/%i/sluis-drv-store-credential/installation-client-secret--reports
   ```

3. **Load it**: `systemctl daemon-reload`, then `systemctl restart sluis-drv-store-credential@dev.service`. systemd reads credentials when a unit starts, so a changed secret needs the restart too. store@ requires the driver and restarts with it.

The lines add to those of the unit. A package update keeps the drop-in, and a reflash needs both files again.

### The card driver

The card driver is atoom's `key/yubikeypiv` ([README](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/README.md)). Its pages cover the card ([slots, PIN and touch](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/docs/slots-pin-touch.md)), the card service on a board ([PC/SC and cards on boards](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/docs/pcsc-and-cards-on-boards.md)), the card session after a restart ([restart and session reset](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/docs/restart-and-session-reset.md)) and what it needs at run time ([runtime dependencies](https://github.com/opwerm/atoom/blob/master/key/yubikeypiv/docs/runtime-dependencies.md)). A board runs it in place of the software key driver when the deploy runs with `SLUIS_BOARDS_KEY_DRIVER=yubikey-piv`, or, on a board that runs the packages, when [the board chooses it](#a-board-with-the-packages-chooses-the-card-driver). What sluis adds as the host:

- **The unit** `sluis-drv-key-yubikey-piv@.service` requires `pcscd.socket`, runs as its own uid under the hardening of every driver unit, and has a runtime directory of its own for the admin socket that takes the PIN. The unit of key@ requires the card driver in place of the software one.
- **The card service is closed to everyone else** by two locks: the socket of `pcscd` is readable by a group that only the card driver joins, and, where `pcscd` asks polkit, a rule admits root and the card driver's user and no one else ([0006](/decisions/0006-keys-and-sealing/#exclusive-card-access)).
- **The driver is bound to the board's card.** Its unit passes `--serial` from a file the deploy writes from `SLUIS_BOARD_CARD_SERIALS` (no serial is in the repository). A unit without the file does not start, and a card with another serial is not adopted. A routine redeploy of a board that runs the card driver needs the serial too, even with `SLUIS_BOARDS_KEY_DRIVER` unset.
- **A board with several readers names the one.** The unit also passes `--reader`, the exact PC/SC reader name, and the driver connects to that reader only; the serial is checked against its card and never chooses a reader. The deploy writes the name from `SLUIS_BOARD_CARD_READERS`: `<board>=<name>` pairs on one line, separated by `;`, because a name holds spaces. Without a name the driver opens the only reader there is, and refuses to start when there are several. To list the names without connecting to a card, name one that does not exist: `sudo /usr/libexec/sluis/drivers/key/yubikey-piv check --environment development --reader none` is refused with the list. The two digit pairs at the end of a name are the card service's index, so check the name again after readers are added, removed or moved.
- **The driver verifies a PIN release itself.** Its unit passes the boundary's config directory (`--config-dir`, read-only) and a state directory of its own. It serves the release ([atoom's PIN release](https://github.com/opwerm/atoom/blob/master/key/docs/key-port.md#the-pin-release)) on a second socket, `pin-release.sock` beside `key-store.sock`, with the same group, mode and peer check: only key@ connects. No flag names it. It takes a peer's key from its own read of the `KeyPlan`, and only for a board that the slot map and the recipients list and whose `pin-release` key the revocation declaration does not name. Before it seals its PIN it also checks the request: at most 5 minutes ahead and 15 minutes old by its clock, and no request id used for a second text. It holds the ids in memory.
- **key@ and the card driver come from one build.** They speak over that socket. A card driver whose socket key@ cannot reach is logged as a failed PIN release. The software driver has no PIN and no second socket.
- **The board starts locked.** The driver has no PIN until `sluis node unlock NODE` delivers it on the admin socket, as root on the board ([the command](/reference/cli/#sluis-node-unlock)). `boards-unlock` does it from the workstation for one board: the PIN comes from standard input, goes through the ssh session, and never into an argument, an environment variable or a log line. `boards-status` prints `locked` or `unlocked`, asked of the driver and not read from a journal.
- **Switching a board to the card, or back, goes one board at a time.** A new card is a new wrapping key and a new token key, and a data key is wrapped only to the keys the `KeyPlan` lists ([Who may receive a wrap](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)), so a switch is a rewrap. The deploy refuses a run that switches more than one board, and marks the switched board pending until `boards-key-check` shows its key listed and the wrap set complete.
- **The first board of a new `KeyPlan` needs its PIN by hand.** A peer releases a locked board only if its own `KeyPlan` lists the board. After a new `KeyPlan` that lists a key the old one does not, the first board to get the new `KeyPlan` has no peer that holds it, so the deploy ends `locked`, which is expected; the next boards then unlock from it with no operator step. Prefer one board at a time when the `KeyPlan` has changed.

### A board with the packages chooses the card driver

The card driver is in a package of its own, `sluis-driver-key-yubikey-piv`, and no other package needs it. **Installing it does not change which driver a board runs.** It adds the driver, its user and its unit, which nothing starts, and it brings the card service of the operating system with it. The files that make a board use the card are in `/usr/share/sluis/key-yubikey-piv/`, where neither systemd nor polkit reads them. A board without the package is as it was.

A board chooses the driver with links to those files, so an update of the package updates them too. The example is for the boundary `dev`, the one the packages are made for. Do one board at a time, because [a new card is a new wrapping key](#the-card-driver), and list the card's keys in the `KeyPlan` first:

1. **Install the package**, and name the board's card in `/etc/sluis/yubikey-piv-dev.env`, mode 0600. The reader is needed only on a board with several:

   ```sh
   SLUIS_CARD_SERIAL=1234567
   SLUIS_CARD_READER="the exact PC/SC reader name"
   ```

2. **Close the card service** to everyone but the driver. This also shuts out other programs of the board that use a card:

   ```sh
   mkdir -p /etc/systemd/system/pcscd.socket.d
   ln -s /usr/share/sluis/key-yubikey-piv/pcscd-socket.conf /etc/systemd/system/pcscd.socket.d/10-sluis.conf
   ln -s /usr/share/sluis/key-yubikey-piv/pcsc-polkit.rules /etc/polkit-1/rules.d/49-sluis-pcsc.rules
   ```

   Where `pcscd` runs as a user of its own (Ubuntu 26.04: `systemctl show -p User pcscd.service` prints a name), its directory must be that user's before the socket is made, or systemd gives the socket to that user and the driver is refused:

   ```sh
   echo 'd /run/pcscd 0755 pcscd pcscd -' > /etc/tmpfiles.d/sluis-pcscd-dev.conf
   systemd-tmpfiles --create /etc/tmpfiles.d/sluis-pcscd-dev.conf
   ```

3. **Choose the driver.** This link is the choice: it puts the form of key@ that requires the card driver in place of the packaged one. Without it key@ starts the software driver.

   ```sh
   ln -s /usr/share/sluis/key-yubikey-piv/sluis-key@.service /etc/systemd/system/sluis-key@.service
   ```

4. **Start it**: `systemctl daemon-reload`, `systemctl stop pcscd.service`, `systemctl restart polkit.service pcscd.socket`, `systemctl stop sluis-drv-key-software@dev.service`, then `systemctl restart sluis-key@dev.service`. The board is now locked until it gets its PIN ([the card driver](#the-card-driver)).

**To go back**, remove the links and the file in `/etc/tmpfiles.d`, then `systemctl daemon-reload` and start key@ again. Do it before you remove the package: with the package gone the link names no file, and systemd then finds no key@ at all, so key@ does not start. It does not fall back to the software driver. An update of the package restarts a running card driver, which locks the board until a peer or an operator gives the PIN.

### The backup recovery key

A lost board is restored with the backup recovery key only when every data key has a wrap for it ([The backup recovery key](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)). Listing the key in the `BackupPlan` opens the archives and not the data keys in them: the `KeyPlan` lists it too.

A production installation whose boards have no restore key names the recovery key alone in its `BackupPlan`, with `one_recovery_key_until`. Read [what that means](/operations/restore/#one-recovery-key) first.

1. **Make the recovery pair** off the boards, and take its public pair and its label. [A recovery pair as a locked file](/operations/restore/#make-it-and-keep-it) has the commands. It is the same pair as the `role: recovery` entry of the `BackupPlan`.
2. **Add both to the `KeyPlan`**: the public pair to `recovery_keys`, and the label to `recipients`. Several recovery pairs may be listed, each with its label.

   ```yaml
   default:
     recipients:
       - "<label of each board's pair>"
       - "<label of the recovery pair>"
     node_keys:
       - "<public pair of each board>"
     recovery_keys:
       - "<public recovery pair>"
   ```

3. **Run `sluis config check`, then deploy.** `boards-key-check` then prints `recovery recipients: 1` and the label as `recovery recipient id:`. The data keys that exist already get their wrap from the rewrap pass of a board that can open them; no sealed value changes. The boundary's own keys and the default tenant get it at once, and every other tenant from about a minute after the start, at most 60 keys a minute ([ADR 0096](/decisions/0096-key-lists-the-tenants-that-hold-data-key-wraps-so-that-a-new-recipient-reaches-every-one/)).
4. **Run `boards-key-check` again** until it passes: `data keys without a wrap for a listed recipient: 0`. Until then `store restore prepare` refuses an archive that holds a key without the wrap.

In a production `Boundary`, a `KeyPlan` with recipients and a `BackupPlan` whose recovery key is not in `recovery_keys` is refused; elsewhere `sluis config check` warns (`recovery-keys`).

### Pairs

The keys of an installation are [pairs](/operations/pairs/) of an ML-KEM-1024 key and a P-384 key. `boards-recipients` records each board's public pair, and writes a plan only when every board of the installation has given one. The pairs of the `BackupPlan` are the operator's, in the file `backup-pairs` in the state directory, which `boards-prepare` needs from the first time on ([Boards of the harness](/operations/pairs/#boards-of-the-harness)). `SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS=1` for one `boards-prepare` makes a plan with which key@ [deletes the wraps of a pair that left the plan](/operations/pairs/#delete-the-wraps-of-a-pair-that-left-the-plan); it is never recorded. A state directory of an earlier build with P-384 keys alone is refused: make that installation new.

### The audit log of each board

Each board writes an audit log of its own, with a log key of its own, so each log has its own name. `boards-deploy` writes the `AuditLog` of each board into that board's config directory: the audit log's `id` is the board's node name (`uname -n`, up to its first dot, in lower case) and its `origin` is `<host>/<boundary>/sluis/audit/<id>`, for example `sluis.boards.test/dev/sluis/audit/board-1`. The writer, the indexer and the copy of the log read only their own board's document.

- **A board that has a log keeps its name.** Before a deploy writes anything, it reads the `AuditLog` of every board and the logs on its disk, keeps the `id` and `origin` that it finds, and says so. A changed name would be refused by the writer, or begin another log. So an installation whose boards write a log of one name, such as `main`, keeps that name. The deploy refuses, with nothing written, when it cannot tell which name to keep: the document and the disk differ, the disk holds several logs and there is no document, or a board does not answer.
- **A board that replaces a broken one begins a new log under a new name,** for example `board-2`, never the old one. The old log ends in its copy. Two logs of one name cannot be told apart by a witness or by an auditor. The deploy records every name it gave in `log-names` in the state directory and never gives one twice: a board with no log whose node name is recorded there gets `-2`, `-3` and so on. Keep that file with the state directory. Without it, give the replacement a host name that no board of the installation had. The same holds for a board that was reinstalled and lost its log.
- **The verifier key of a log** is in the writer's log line `the log key`, as `verifier_key`. Keep one file for each board, `<id>.vkey`, off the boards: `sluis audit verify --key` and `store restore prepare --log-key` take it. The indexer reads `<id>.vkey` in `/etc/sluis/vkeys/<boundary>/`.

### Backups to a bucket

exporter@ writes two things through blob drivers: the backup job its archives, and the [copy of the audit log](/reference/backup-archive/#the-copy-of-the-audit-log) its objects. The **folder driver** (`drivers/exporter/fs`) is the default for both. The **S3 driver** (`drivers/exporter/s3`, atoom's [S3 blob driver](https://github.com/opwerm/atoom/blob/master/blob/s3/docs/s3.md) in sluis's host) writes them to buckets. A board gets it from a deploy with `SLUIS_BOARDS_BACKUP_DRIVER=s3`; unset, a board keeps the driver it runs. The deploy installs two units of the driver, `sluis-drv-exporter-s3@.service` for the archives and `sluis-drv-exporter-s3-copy@.service` for the copy of the log, and an exporter@ unit that requires them in place of the two of the folder driver. The folder driver's unit that reads the audit log for the copy is installed and required with either. The packages ship the driver's units and not that variant of the exporter@ unit. What is in the folders is not moved.

**After a switch of driver, send the log again.** The copy remembers what it sent in `log-copy.json` and never asks the destination what it holds. After a switch, in either direction, it would send only what is new, and the new destination would hold an unusable copy. Remove the file on the board after the deploy, and the next copy sends everything:

```sh
rm -f /var/lib/sluis-state/dev/exporter/log-copy.json
```

A copy that ran between the deploy and this step raises `audit-log-copy-unverified` at the next one; then [verify the copy](/reference/backup-archive/#a-log-that-is-not-the-one-copied).

**The role only adds.** Neither the job nor the copy lists or reads what it wrote, so the role of the board needs `s3:PutObject` under its prefix, in each of the two buckets, and nothing else ([REQ-BACKUP-052](/requirements/backup/#REQ-BACKUP-052)). Put versioning and Object Lock, with a default retention, on each bucket, and let its policy refuse a put without `If-None-Match`. [0090](/decisions/0090-a-node-adds-its-backups-to-two-locked-buckets-through-a-driver-that-alone-holds-the-cloud-identity/) decides two buckets, one for the archives and one for the log, because their locks may differ. The driver also works with one bucket and two prefixes; one default lock then covers both. An operator who restores reads with another role.

The driver sends each object once, with `If-None-Match: *` and its SHA-256, and has no delete. A refusal by S3 and an outage are both `unavailable` to the job, which keeps the archive and sends it again. The driver's journal line has the HTTP status and the S3 error code, and no address or credential.

**The units.** Only the S3 driver's two units have the node's certificate, the same one: a node has one identity. They run as the driver's own uid under the hardening of every driver unit, with a network. Each starts `/bin/sh`, which starts the credential helper, as a child in the same sandbox and under the same `MemoryMax`. No local credential server runs and no access key is stored. The instance metadata service is switched off.

**What the operator puts on the board** before the deploy, which refuses a board that lacks one of the files:

1. The credential helper, AWS's [`aws_signing_helper`](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html), as `/usr/local/bin/aws_signing_helper`, mode 0755. sluis does not package it.
2. `/etc/sluis/backup-s3-dev.env`, with the bucket of the archives, its region and a prefix that is empty or ends in `/`:

   ```sh
   SLUIS_BACKUP_BUCKET=example-backups
   SLUIS_BACKUP_REGION=eu-west-1
   SLUIS_BACKUP_PREFIX=node-1/
   ```

3. `/etc/sluis/log-copy-s3-dev.env`, the same for the copy of the audit log. **Give each board its own prefix.** Two boards in one place would write objects of the same names, and the destination keeps the first. `boards-deploy` refuses two boards with one bucket and prefix, and records each board's in `log-copy-places` in the state directory:

   ```sh
   SLUIS_LOG_COPY_BUCKET=example-audit-log
   SLUIS_LOG_COPY_REGION=eu-west-1
   SLUIS_LOG_COPY_PREFIX=node-1/
   ```

4. `/etc/sluis/backup-s3-dev.aws`, for both units, mode 0644. It holds no secret. The shell fills in `$CREDENTIALS_DIRECTORY`. Do not add `--debug`: the helper's messages go to the journal as they are.

   ```ini
   [default]
   credential_process = /usr/local/bin/aws_signing_helper credential-process --certificate $CREDENTIALS_DIRECTORY/backup-s3.crt --private-key $CREDENTIALS_DIRECTORY/backup-s3.key --trust-anchor-arn TRUST_ANCHOR_ARN --profile-arn PROFILE_ARN --role-arn ROLE_ARN
   ```

5. The certificate and its key, encrypted on the board ([above](#credentials-are-encrypted-on-the-board)) under the names `backup-s3.crt` and `backup-s3.key`. Encrypt them again after a reflash, and remove the plain key:

   ```sh
   install -d -m 0700 /etc/sluis/credentials /etc/sluis/credentials/dev /etc/sluis/credentials/dev/sluis-drv-exporter-s3
   for f in backup-s3.crt backup-s3.key; do
     systemd-creds encrypt --with-key=host --name="$f" "$f" "/etc/sluis/credentials/dev/sluis-drv-exporter-s3/$f"
   done
   ```

`check` of the driver reads its flags and the AWS config file. It does not start the helper or reach the bucket, so the first archive and the first copy are the first proof.

**What has run.** Since 26 December 2026 the driver has written archives from an external test board to a real bucket with a lock, and an archive was downloaded and opened there. The copy of the audit log has not run against a bucket. The tests run the driver against a small S3 server in the test process, with a credential process that only prints a key.

### SELinux and the firewall

On a board with SELinux enforcing (Rocky 10) the deploy ends its file work with `restorecon` over the paths it wrote, never forcing a label and never walking the state directories. **The sluis units run as `unconfined_service_t`:** the binaries are `bin_t`, and the policy of RHEL and Rocky starts a `bin_t` program from systemd unconfined. SELinux confines nothing of sluis; the isolation is the uids, the socket modes, the call-graph check and the systemd sandbox, as on Ubuntu, where the units run unconfined by AppArmor unless a profile names them. A policy module with a domain for each actor would be a third lock and is later work. [REQ-DEPLOY-033](/requirements/deploy/#REQ-DEPLOY-033) asks that sluis runs with no denial under each family's default policy; `boards-avc` reads the denials, and a virtual machine test (`deploy/boards/os-vm-test.sh`, each night) checks labels, which the container jobs cannot see.

**The firewall is the image's,** and sluis opens no port in it, also not for [`programs`](#the-port-of-programs): every other actor and driver listens on a Unix socket, and the inter-node ports are rqlite's, which is not sluis's unit. The one change sluis makes to the firewall is the table of `boards-firewall`. A future per-uid nftables egress table has to live beside firewalld's own table and beside `inet sluis_rqlite`, and must not be flushed by it.

## The socket of the edge connector

The edge connector's socket serves development installations for now ([REQ-DEPLOY-047](/requirements/deploy/#REQ-DEPLOY-047)). [The edge connector reaches a Unix socket](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket) says what it serves.

## The port of programs

`programs` serves [keys for other programs](/integrations/program-keys/) on a TCP port of its own ([0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/)). It has a package of its own, `sluis-programs`, so a board without it has no such program. **It is off until a board has the file that names the address and the certificate:** without it systemd skips both units, and no port is open. The boundary is `dev` here.

:::caution[For tests only]
`programs` serves only a boundary whose environment is `development`, and refuses every other one, until the gate for real data on a board is passed ([REQ-DEPLOY-047](/requirements/deploy/#REQ-DEPLOY-047)). Keep no value behind it that you cannot lose.
:::

**systemd opens the port and hands it over.** `sluis-programs@dev.socket` is the port, and `sluis-programs@dev.service` is the program, which has no network of its own: it answers those who connect, and it can open no connection of its own. It refuses to start when systemd gives it no port, more than one, or one on another address than its file names, and also when a drop-in gave it a network.

1. **Install the package `sluis-programs`** at the version of the other packages.
2. **Declare the clusters and the keys** in `ProgramTrust` and `ProgramKeys`, and the `trust_domain` in the `Boundary` ([Keys for programs](/reference/signed-config/#keys-for-programs)). The environment of the `Boundary` stays `development`.
3. **Put the certificate and its key on each board,** as PEM, the certificate with its chain. The name in it is the one that the programs call. sluis does not issue it. The files are read again when they change, so a renewal needs no restart.

   ```bash
   install -d -m 0750 -g sluis-programs-dev /etc/sluis/programs /etc/sluis/programs/dev
   install -m 0644 tls.crt /etc/sluis/programs/dev/tls.crt
   install -m 0640 -g sluis-programs-dev tls.key /etc/sluis/programs/dev/tls.key
   ```

4. **Open the port in the firewall for the hosts of the programs only.** sluis does not change the firewall. The firewall sees the node of a cluster and not the pod, so also let a `NetworkPolicy` in the cluster admit only the pods of the programs to this address ([Keys for a program](/integrations/program-keys/#what-to-plan-for)).
5. **Give the port its address and its callers,** in `/etc/systemd/system/sluis-programs@dev.socket.d/listen.conf`. The address is the one of this board on the network of the programs; `0.0.0.0` and `[::]` are refused. The empty line takes the address of the package away, which is `127.0.0.1:8443`. `IPAddressAllow=` names the hosts of step 4 once more, as addresses or networks. **Neither loopback, an address of the board nor an address of another board belongs in it:** a taken-over `programs` could then reach services that the boards keep to themselves.

   ```ini
   [Socket]
   ListenStream=
   ListenStream=192.0.2.11:8443
   IPAddressAllow=192.0.2.64/27
   ```

6. **Write `/etc/sluis/programs-dev.env`,** with the same address:

   ```ini
   SLUIS_PROGRAMS_LISTEN=192.0.2.11:8443
   SLUIS_PROGRAMS_CERT=/etc/sluis/programs/dev/tls.crt
   SLUIS_PROGRAMS_KEY=/etc/sluis/programs/dev/tls.key
   ```

7. **Turn on the port and the program.** On the test boards, `SLUIS_BOARDS_PROGRAMS=1` makes `boards-deploy` start both; the group of step 3 exists after a first deploy, or after `systemd-sysusers`.

   ```bash
   systemctl daemon-reload
   systemctl enable --now sluis-programs@dev.socket sluis-programs@dev.service
   ```

8. **Try it from a host of the programs.** A mistake in the address or in the list shows nowhere else, because the port opens all the same. This prints the certificate and `Verify return code: 0 (ok)`:

   ```bash
   openssl s_client -connect 192.0.2.11:8443 -servername keys.example.com -CAfile ca.crt </dev/null
   ```

9. **Try on the board that the list is in force.** The board is not on its own list, so this must end with the line `filtered`, after 3 seconds. It changes nothing.

   ```bash
   timeout 3 bash -c '</dev/tcp/192.0.2.11/8443'; [ $? = 124 ] && echo filtered || echo 'NOT filtered'
   ```

   `NOT filtered` means that a network of the list has an address of the board in it, that the kernel or systemd does not filter packets for a unit, that a firewall of the board refuses the connection, or that nothing listens on this address. No address of another board belongs in the list either; this test does not show that. On the test boards `boards-status` looks at the address, the list and the filter by itself.

- **The address is an IP address with a port.** `programs` has no network, so it can look up no name. An IPv6 address has brackets, `[2001:db8::11]:8443`. An address with an interface (`%eth0`) is not taken. The board may get the address later: the port opens without it, so a mistyped address shows only in step 8.
- **A host that `IPAddressAllow=` does not name gets no answer,** and its connection runs into a timeout. A port without the line answers nobody. The list works in both directions. So it also keeps a taken-over `programs` from using a connection that it was given to reach another host. **Keep it as short as the firewall rule.**
- **It starts without the internet and without sign-in.** It needs store@, `policy`, key@ and the audit writer. A program gets `unavailable` until they are ready, and until the board has its PIN.
- **A start that fails is tried again without end.** The journal says why: a port that is not the one of the file, or a certificate that is not valid yet because the clock is wrong. Connections wait meanwhile.
- **A restart or an update of the service leaves the port open.** Who connects meanwhile waits and is then answered. A changed address or list needs `systemctl daemon-reload` and `systemctl restart sluis-programs@dev.socket sluis-programs@dev.service`.
- **One ServiceAccount may have 16 connections with an accepted call, one address 64, and all together 128.** An IPv6 address counts with its /64. One more is closed at its first accepted call. The journal says so, and the audit log has it under `program.deny`, one a minute for a ServiceAccount and a limit. The pods of a node often share its address: a program needs one connection.
- **Four ServiceAccounts can fill one address.** Each may have 16 connections, and one address has 64. Every ServiceAccount of a declared cluster that shows a token for the service counts, also one that no `ProgramKeys` names. With IPv6 all nodes inside one /64 share these 64. No setting raises them. So let only the pods of your programs reach the service (`NetworkPolicy`), let each pod keep one connection, and plan at most 64 pods of programs behind one IPv4 address or one IPv6 /64: put more on other nodes, and with IPv6 on nodes in another /64.
- **A connection without an accepted token has 10 seconds.** One that is used stays open.
- **To take a right away,** change `ProgramKeys`; the next call is refused. A cluster key that leaves `ProgramTrust` is refused after 5 seconds at most.
- **To turn it off,** run `systemctl disable --now sluis-programs@dev.socket sluis-programs@dev.service` and remove the file. A stop of the service alone does not last: the next connection starts it again.
- **To go back to a version that opened the port itself,** first run `systemctl disable --now sluis-programs@dev.socket`, then install the older package, and run `systemctl start sluis-programs@dev.service`. The older program cannot open the port while systemd holds it, and it has no list of hosts of its own, so the firewall rule of step 4 must be there.
- **The journal has a line for a caller that is not let in,** with its source and the cause, at most a few a minute. Everything a known program does is in the audit log: `program.open`, `program.seal` and `program.deny`.

### The limits of a connection

The port of `programs` and the Unix sockets on which actors and drivers answer each other are atoom's listeners, and sluis sets their limits itself, with one of its own for the port ([the limits of a connection](https://github.com/opwerm/atoom/blob/v0.44.0/docs/socket-guard.md#the-limits-of-a-connection)). No flag or setting changes them.

| | The port of `programs` | A Unix socket |
|---|---|---|
| Streams on one connection at once | 16 | 250 |
| Largest HTTP/2 frame that is read | 16 KiB | 16 KiB |
| Of the messages on one connection, held before they are read | 256 KiB | no setting |
| An answer that makes no progress is ended after | 30 seconds | 2 minutes |
| Connections with no accepted call that have a place at once | 32, each for 10 seconds | no setting |
| Connections with an accepted call that have a place at once | 128, of one address 64, of one ServiceAccount 16 | no setting |

## The console

The [small console](/decisions/0111-a-small-console-shows-the-people-and-ends-access/) has a host of its own, with a front of `entry` of its own. **It is off until you install it and name its client.** A board without it runs as before.

1. **Update `sluis-store`, `sluis-key` and `sluis-identity`,** then install the package `sluis-console` at the same version. It holds the actor `console` and the pages, in `/usr/share/sluis/console`. The front is a unit of the package `sluis`, which must have the same version too.
2. **Without packages, put the pages there yourself.** `just console-build` makes them in `console/dist`; the directory is owned by root, with `index.html` at the top. `entry` reads the pages once, at its start, so restart `sluis-entry-console@dev.service` after a change. The package does that itself for a front that runs.
3. **Declare the client** in `InstallationClient`: public, for the sign-in of people, with the one redirect `https://<the console's host>/callback`. Then name it in `console_client` of the `Boundary` ([what that client must be](/reference/signed-config/#the-snapshot)). The host is used for nothing else.
4. **Send the console's host to `/run/sluis/entry/dev-console.sock`** in your forwarder. The other hosts stay on `/run/sluis/entry/dev.sock`. That socket admits the forwarder alone: the console is served at home, never on the [outside socket](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket).
5. **Start `sluis-console@dev.service` and `sluis-entry-console@dev.service`.** On the test boards, `SLUIS_BOARDS_CONSOLE=1` makes `boards-deploy` do it.

- **Without the pages systemd skips the front,** and without `console_client` the API answers 501 to everybody.
- **A change of the client takes effect within seconds.** The sign-ins of the old client no longer count.
- **Who may do what is in the policy,** not in the console ([Policy](/reference/policy/)). `session` decides about each call again, with a token of the operator.

## The adapter for Cloudflare

`adapter-cloudflare` signs [keys for buckets of R2](/integrations/cloudflare/). It is an add-on with a package of its own, `sluis-adapter-cloudflare`, so a board without Cloudflare has neither the program nor its unit.

1. **Update the other packages,** `sluis-store`, `sluis-key` and `sluis-identity` included, to the same version.
2. **Install the package `sluis-adapter-cloudflare`** at that version.
3. **Start `sluis-adapter-cloudflare@dev.service`.** On the test boards, `SLUIS_BOARDS_CLOUDFLARE=1` makes `boards-deploy` do it.

Without it a program that asks for a key of R2 gets the answer 503.

## Supported operating systems

The packages and the boards run on the same three distributions ([Packages](/distribution/packages/#supported-platforms)). The systemd floor is 252, the version in Amazon Linux 2023, so the units use `LoadCredentialEncrypted=` and the deploy refuses a board below it. There are no build profiles: the packaging is the build. One cluster may mix distributions, because the package set is the same, at the price of a wider test surface.

| | Ubuntu 26.04 LTS | Rocky Linux 10.x | Amazon Linux 2023 |
|---|---|---|---|
| systemd | 259 | 257 | 252 |
| glibc | 2.43 | 2.39 | 2.34 |
| Mandatory access control | AppArmor | SELinux, enforcing | SELinux, permissive by default |
| Firewall | `ufw`, off unless the image enables it | `firewalld`, zone `public` | none by default |
| pcscd | 2.4.1, runs as the user `pcscd`, `Requires=polkit.service` | 2.2.3, runs as root | not used |
| polkit | 127 | 125 | not used |
| Card packages | `pcscd`, `libccid`, `polkitd` | `pcsc-lite`, `pcsc-lite-ccid`, `polkit` | not used |
| The boards | yes | yes | no |

The boards' kernels are far above 5.18, which VM-clone reseeding needs (`sluis doctor` warns below it). The card driver is built natively in an older userland so that it asks for no glibc symbol newer than 2.34, the glibc of Amazon Linux 2023 ([atoom's packages](https://github.com/opwerm/atoom/blob/master/docs/packages.md#what-runs-where)).

CI runs the real deploy script against a systemd container of Ubuntu 26.04 and of Rocky 10, with stand-in executables: the refusal that names the card packages, the deploy of the card variant, the credentials, and the two locks of the card service against a real `pcscd`. It cannot check a card, a label, an AVC denial or the boards' kernel.

### The end of a deploy

`systemd-analyze verify` runs before anything starts and only reads the unit files, so it says nothing about a run. After the start, the deploy polls every unit for up to 60 seconds until each is `active (running)` and its restart counter has not changed for about 6 seconds. A unit that restarts, or is not active by then, is printed `unit <unit> FAILED` with the last lines of its journal, and the board's deploy fails.

The lock is asked of the card driver, not read from a journal: the deploy runs `sluis node status NODE` on the board, a read-only call on the driver's admin socket. A card board is locked after every deploy, because a restarted driver has no PIN. While it is locked key@ stays up and asks its peers for the PIN, and only an actor that signs or opens a key when it starts restarts until the PIN is given, so the units alone cannot tell a locked board from an unlocked one. A deploy ends in one of three states:

| State | Means | Exit status of the deploy script |
|---|---|---|
| `ok` | Every unit has settled, and the driver says unlocked (a board with the software key has no PIN). | 0 |
| `locked` | The driver says locked, and every unit that has not settled is waiting for it: its last error line is `unavailable: driver` or `failed_precondition: locked`. | 10; the board script prints `deployed, LOCKED` and the command that gives the PIN |
| `failed` | Everything else: a unit that has not settled and is not waiting for the lock, a card driver that is not up, or a lock state that cannot be read. `ok` is never said for a lock that nobody looked at. | 1 |

- **A unit that waits for the PIN does not die.** Every generated unit has `Restart=on-failure`, `RestartSec=2s` and `StartLimitIntervalSec=0`. The back-off grows in the program, not in the unit, because `RestartSteps=` is systemd 254's and the floor is 252: a program about to exit with a failure under systemd sleeps 2, 4, 8, 16, then 30 seconds for each further failure in a row (REQ-DEPLOY-052).
- **"Every unit is up" is a point-in-time check.** A unit that fails later is not seen by the deploy, and some units restart once or twice in the first minute after a boot while the card is locked. Read `boards-status` after the first minute and again after a night: a unit in `activating (auto-restart)`, or whose restart counter rises, is failing, whatever the deploy said. A restart-rate alert is not built.
- **The audit writer's own faults are audit's.** The state it keeps, a damaged segment, a quarantined message and the clock it trusts are in audit's [writer state](https://github.com/truvity/audit/blob/master/docs/reference/writer-state.md) and its [quarantine runbook](https://github.com/truvity/audit/blob/master/docs/runbooks/handle-quarantine.md).

## One node

A single node is one failure domain. Losing it stops sign-in until the node is rebuilt and its state restored.

- **Engine:** rqlite with one node, a cluster of one, or DynamoDB on an AWS VM. The local installation uses the same rqlite path.
- **Audit:** records go through audit's transport to its writer. On the boards the blob is the `fs` driver on the node's disk, so the sealed log is lost with the node (a reinstall, a failed eMMC) unless it was copied elsewhere, and records still in a local spool when a node dies are lost. Keep the blob store off the node if the audit trail has to outlive it, which is what the Cloudflare add-on's object storage is for.
- **Recovery** needs no cloud and no Kubernetes ([Break-glass recovery](/security/break-glass/)).

## N nodes

With three nodes the installation survives the loss of one.

- **Engine:** one rqlite cluster over the boards for the boundary. Every board holds the data and the temp data is replicated too, so any board serves any request, and each board's store@ talks to the rqlite node on its own board ([0005](/decisions/0005-the-store/#engines)). A quorum is two of three; a board that is down is replaced or repaired without losing data.
- **Peer traffic is the Raft port only.** No actor is called across nodes: a work actor asks the holders of its own node.
- **Audit:** each board keeps its own log, under [its own name](#the-audit-log-of-each-board), with its own writer and log key, and the other boards are its peer witnesses through the audit blob, so one compromised board cannot extend a log alone (planned; [audit 0009](https://github.com/truvity/audit/blob/master/docs/decisions/0009-witnesses-and-verification.md)).
- **Identity:** the boundary's issuer issues workload tokens, and its key set holds one key per board card ([0022](/decisions/0022-workload-identity-and-host-enrolment/)).
- Losing two boards of three stops writes, and sign-in with them, because grants and sign-in sessions need the store. Three boards usually share a site, a network and a power feed, so this is not a multi-site design.

## A reinstalled board

A board that was reinstalled from a fresh operating system has to become a member again, with the other boards left running. What a reinstall loses:

- **The SSH host keys,** so the operator's known-hosts entry no longer matches.
- **The local rqlite data.** The other boards hold every item, but the cluster still lists the old node, so the board must come back at the same Raft address ([rqlite on the boards](#rqlite-on-the-boards)).
- **The state directories of the units:** the software key driver's keys, the revocations that key@ has seen ([below](#the-revocations-a-board-keeps)), the unsealed audit spool and, with the `fs` blob, the board's own audit log ([One node](#one-node)). The board then begins a log under [a new name](#the-audit-log-of-each-board).
- **The encrypted credentials,** which the next deploy encrypts again.

Everything on the YubiKey survives, because the card is a separate device: a board that keeps its card keeps its recipient and its keys. A board with a replaced card, or one that ran the software key, has a new recipient and needs a new `KeyPlan` published.

**Trust does not rest on the SSH host keys.** A board is trusted because its recipient (the wrapping key in slot `9d`) and its slot-map entry (the key in slot `87` with the card's attestation) are listed in the `KeyPlan` that key@ reads from its read-only config directory ([Who may receive a wrap](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)). The PIN release between boards does not use SSH, so a board with no listed recipient gets no PIN from a peer and no data-key wrap, whatever its host keys say. If the old card or key may be in someone else's hands, this is a compromise, not a rebuild: revoke first ([0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/)).

## The card and its slots

A board's key mode is its YubiKey. key@ is the only process that talks to the card, with exclusive access, and every key of the board is born on it ([0006](/decisions/0006-keys-and-sealing/#keys-per-board)). The card runs firmware 5.7 or newer, the floor that fixes EUCLEAK, which atoom's card driver enforces ([0006](/decisions/0006-keys-and-sealing/#floors-in-code)).

sluis uses atoom's reference slot map, version 2, one slot per purpose and per algorithm ([the slot plan](/decisions/0006-keys-and-sealing/#the-slot-plan); [the map](https://github.com/opwerm/atoom/blob/master/key/slotplan/docs/slot-plan.md)). The three slots of a board that carries sign-in:

| Slot | Purpose |
|---|---|
| `9c` | The board's X.509 intermediate, certified by ritueel's root (generated only when the PKI add-on turns the token certificate on; the core needs no slot `9c`) |
| `9a` | Token signing |
| `9d` | Key agreement (ECDH): unwraps data keys, the boundary's `grant` data key among them |

The map goes on in slots `82` to `95`: the SSH authorities, the audit log key, the release subkey, the workload issuer, the PIN release key in `87` (the one slot that needs no PIN), further keys generated only when their purpose is enabled, and six rotation spares. The generated [keys page](/reference/keys/) lists every purpose with its algorithm, its key type on AWS and its slot. Grants do not use slot `9d` directly: they are sealed under a boundary data key, so a grant costs a memory operation, not an ECDH on the card. Timings of the card are on atoom's [algorithm page](https://github.com/opwerm/atoom/blob/master/key/docs/algorithms.md).

### Touch, PIN and the locked board

The rules are [0006](/decisions/0006-keys-and-sealing/#touch-and-pin); in short:

- **Cards are touch never and PIN once,** so a board signs unattended.
- **A board starts locked.** After a full power loss one person unlocks the first board, and that board then unlocks the others.
- **A peer releases the PIN through the store.** The locked key@ writes a `PinReleaseRequest` signed by the board's slot `87` key; an unlocked peer's key@ checks that the board is in the `KeyPlan`'s slot map and recipients and not revoked, and answers with a signed [`PinRelease`](/reference/kinds/#pinrelease) that carries the PIN sealed to a one-time key of the locked board. The sealed PIN crosses only the Raft port, inside the store's replication, so the flow adds no listener. A boundary has one PIN.
- **A board that waits for a peer writes next to nothing.** key@ polls the two PIN kinds with a listing and never with a lookup of an id, because store@ audits every refusal and a lookup of something not written yet is one.
- **key@ never retries a wrong PIN,** because the card blocks after three attempts and then needs the PUK. A released PIN that was sent to the card and got no answer stops the release in the same way. key@ logs the same error for both, and a person unlocks the board.
- **A watchdog asks [`sluis node can-serve`](/reference/cli/#sluis-node-can-serve)** before it leaves a board in service, because a locked board may still answer for its public documents. It asks not more often than every 30 seconds, and gives `--outside` where the boundary has the socket for the edge connector. On exit 0 it keeps the board's edge connector running; on exit 3, two or three times in a row so that an election of the store's leader does not count, it takes the connector out of service; on exit 1 or 2 it changes nothing and tells a person, because the watchdog could not ask and the board may be well.

### Other key modes

- **AWS KMS** is the key mode on an AWS virtual machine ([0006](/decisions/0006-keys-and-sealing/#keys-per-boundary-on-aws)). The key policy of every key names key@'s role alone, so no other actor and no instance role reaches KMS.
- **Software key:** development only; the code refuses it in production ([0006](/decisions/0006-keys-and-sealing/#floors-in-code)).

### The revocations a board keeps

key@ reads its `KeyPlan`, `Boundary` and revocation declaration as plain documents from `/etc/sluis/config/` on the board, which it cannot write ([Config documents](/reference/signed-config/#key-and-the-card-driver)). It keeps no mark of the highest document: a board that gets an older document believes it until it gets a newer one, and the mitigation is the write path of the source, not a number ([ADR 0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)).

What a board does keep in its state directory is the set of keys it has seen revoked (`revocations.sticky`), the audit facts of declarations that the audit log does not have yet (`revocations.unsent`, there only while one waits) and the [file of its pair](/reference/signed-config/#the-pair-of-a-board). A key in the set stays revoked when its entry leaves the config directory, and key@ writes the audit fact `key.revocation.removed` and counts `sluis_key_revocation_removed_total` for each entry that left, so that an alert outside key@ can page on it. To bring a revoked key back, which sluis does not do, make a new key.

The card driver reads the `KeyPlan` and the revocation declaration of a PIN release itself, from the same directory. It refuses the release with the reason `peer_keys` when a document is signed, not the kind or not valid, and with `refused` when its own rule does not allow the request ([The card driver](#the-card-driver)). It does not read the store, so a revocation that only the store holds is key@'s check.

## Board capacity

The record is [0037](/decisions/0037-capacity-is-measured-before-it-is-promised/#board-capacity); its numbers are not copied here. Measured on three boards of 2 GB with one rqlite cluster over the three, a YubiKey 5 Nano on firmware 5.8.0 in each, and 30 Go stand-ins for the units that run on a board (2026-10-31 to 2026-11-03): a typical loaded board uses 1,056 MiB of proportional memory, 53% of the board, and the worst board measured 58%. One rqlite cluster saturates at about 275 commits a second, with the leader's CPU 85% busy, against a design need of 7 to 73 estimated from the flows. A card signs about 7 times a second and opens a data key in about 143 ms, so the cards limit token signing before the store limits writes ([0012](/decisions/0012-the-language-follows-the-executable/) follows from it).

## The sandbox and the memory of a unit

Every unit is generated (`just units-gen`) with the same sandbox: no capability and no new privilege, a read-only system, no devices, no home directories, a system-call filter, a keyring and a `/tmp` of its own, and no network at all unless the actor registry gives it an egress class. `just units-check` holds the units to it, and CI runs the same tests:

- **The baseline.** Each directive of the sandbox stands in each unit exactly once with its value. A unit that drops, changes or overrides one fails the check. The list is `baseline` in `tools/gen/units/exposure_test.go`.
- **The score.** `systemd-analyze security --offline=yes` of the systemd that `devbox.json` pins gives each unit an exposure score, lower is better. A unit with no network may score 0.6, a unit with network egress 1.5, and the audit writer and key@, which read the state of the kernel clock, 1.7. The exceptions stand in the same file with their reasons.

The variant of key@ that a card board runs is checked like any other unit.

**A unit without a network has no way out through the sockets of the host either.** `PrivateNetwork=yes` does not shut Unix sockets. A process could ask the resolver of the host for a name, and send data out in that name, or talk to a service on D-Bus ([REQ-ISO-124](/requirements/iso/#REQ-ISO-124)). So such a unit has a `/run` of its own (`TemporaryFileSystem=/run:ro`), with nothing in it but `/run/sluis`, its credentials and the empty directories that systemd needs. Two kinds of units see the `/run` of the host, with the ways out shut one by one (`InaccessiblePaths=`):

- **The card driver** needs the card service in `/run/pcscd`. It reaches no resolver, no D-Bus and no name cache (`nscd`).
- **A unit with an egress class,** key@ among them, needs the resolver to find its hosts. It reaches no D-Bus and no `nscd`.

A program that you add to a unit in a drop-in finds nothing else of `/run` there.

### The memory limits

Each unit has a `MemoryMax=` and `MemorySwapMax=0`. The limit is a fuse, not a reservation: a unit that leaks is ended alone and starts again, and its neighbours keep their memory. No unit may swap, so that a unit at its limit does not grow on into swap, and no secret in memory is swapped to a disk.

The rule is three times the highest resident memory that was measured, rounded up to a multiple of 32 MiB, and never less than 64 MiB. Measured on 2026-12-23 on an x86-64 workstation with the local installation, `GOMEMLIMIT=24MiB` as in the units: idle, during sign-ins, under about 24 parallel requests for two minutes, and while the audit writer caught up after 90 seconds of absence. These are not figures of a board. An estimate is marked, with its reason.

| Unit | Limit (MiB) | Highest resident (MiB) |
|---|---|---|
| `sluis-adapter-cloudflare@.service` | 96 | estimate: it signs in memory and calls nobody outside |
| `sluis-adapter-github@.service` | 128 | estimate: as the upstream OIDC adapter |
| `sluis-adapter-slack@.service` | 128 | estimate: as the upstream OIDC adapter |
| `sluis-adapter-upstream-oidc@.service` | 128 | 32.4 |
| `sluis-ca@.service` | 64 | 12.8 |
| `sluis-console@.service` | 96 | estimate: as the signer |
| `sluis-drv-exporter-dir@.service` | 64 | 3.4 |
| `sluis-drv-exporter-fs@.service` | 64 | estimate: as the writer's blob driver, which is the same driver |
| `sluis-drv-exporter-s3@.service` | 128 | estimate: the driver held 51 MiB in its test with the largest archive, and the credential helper shares the limit and was not measured |
| `sluis-drv-exporter-s3-copy@.service` | 128 | estimate: as the S3 driver of the archives, which is the same program; no object of the log is larger than an archive may be, and it was not measured |
| `sluis-drv-exporter-fs-copy@.service` | 64 | estimate: as the writer's blob driver; it writes the copy of the audit log |
| `sluis-drv-exporter-fs-log@.service` | 64 | estimate: as the indexer's blob driver; it reads the audit log for that copy |
| `sluis-drv-indexer-fs@.service` | 64 | 4.4 |
| `sluis-drv-indexer-sqlite@.service` | 64 | 8.7 |
| `sluis-drv-key-software@.service` | 96 | 26.9 |
| `sluis-drv-key-yubikey-piv@.service` | 128 | estimate: the software driver and a margin, because its pages are locked in memory and a restart locks the board |
| `sluis-drv-store-credential@.service` | 64 | 3.4 |
| `sluis-drv-store-file@.service` | 64 | 5.9 |
| `sluis-drv-store-rqlite-durable@.service` | 64 | 5.4 |
| `sluis-drv-store-rqlite-temp@.service` | 64 | 5.6 |
| `sluis-drv-writer-fs@.service` | 64 | 5.0 |
| `sluis-drv-writer-spool@.service` | 64 | 9.8 |
| `sluis-entry-audit@.service` | 96 | 25.8 |
| `sluis-entry-console@.service` | 96 | estimate: as the identity front, and the pages, of which it holds at most 8 MiB |
| `sluis-entry@.service` | 96 | 30.6 |
| `sluis-exchange@.service` | 96 | 28.6 |
| `sluis-exporter@.service` | 96 | 27.4 |
| `sluis-indexer@.service` | 64 | 13.9 |
| `sluis-key@.service` | 128 | 36.2, on an arm64 test board on 2026-12-28, with its memory locked and with pairs |
| `sluis-kv@.service` | 96 | estimate: as the signer, until the actor is measured |
| `sluis-policy@.service` | 128 | 32.4 |
| `sluis-programs@.service` | 256 | estimate, 2027-01-01 |
| `sluis-reader@.service` | 96 | 26.9 |
| `sluis-session@.service` | 128 | 33.1 |
| `sluis-signer@.service` | 96 | 28.6 |
| `sluis-ssh-ca@.service` | 96 | estimate: as the signer |
| `sluis-store@.service` | 256 | 82.3 |
| `sluis-witness@.service` | 224 | estimate: as the audit writer |
| `sluis-writer@.service` | 224 | 69.9 |

**The sum of the limits does not fit on a 2 GB board, and is not meant to.** The 14 units of the smallest boards profile (`m1`) have limits of 1,504 MiB together, 1,536 MiB with the card driver. A board of 1,978 MiB that also runs another service with a limit of 1 GiB has about 895 MiB left beside rqlite (58 MiB measured), and about 695 MiB if 200 MiB must stay available. The operating system takes its share of that too, which was not measured here.

What the 14 units use is far less: the sum of their highest values is about 365 MiB. So one unit can run to its limit (the store adds the most, about 175 MiB) and the units stay under 695 MiB with about 155 MiB left for the operating system; several units that leak at once are not covered. Only a limit over all units together, a common slice, would hold the total, and there is none.

## Virtual machines (EC2)

An EC2 instance or an Auto Scaling group is a possible bare-metal installation, with the same units as on a board and the packages from the dnf repository on Amazon Linux 2023. EC2 is not a delivery target and is not tested.

## Local Docker

Docker on a workstation is the development and CI form of bare-metal, one node: the [local](/runtimes/#local) installation ([0011](/decisions/0011-runtimes-and-installations/#the-local-installation)). It runs as **Docker Compose, one container per actor and per driver**, each as its actor's uid, with Unix sockets on shared volumes under `/run/sluis/<actor>/`, so the call graph and the socket access lists are the ones the other installations enforce. Keys are **software keys** by default; a development card is opt-in, and only the key@ container reaches it. To try it, see [The local installation](/runtimes/local/). The first start, host names and TLS are on [The local test harness](/contributing/local-harness/).

## Identity and edge

- An actor's identity on a node is its uid, read through `SO_PEERCRED` on the Unix socket. On a cloud VM, calls to AWS use the actor's own IAM role, so CloudTrail names the actor and the instance.
- `cloudflared` is the edge connector on the boards installation, as described [above](#sockets-and-the-call-graph).
- **Consumers read KV.** KV is a core service ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/#what-kv-is)). External Secrets reads it through the Vault KV v2 subset, so the boards need no cloud for their consumers ([0075](/decisions/0075-sluis-kv-is-the-secret-store-of-an-installation-and-external-secrets-reads-it/)). The service is built; the subset is planned.
- **The console** is part of the core. `entry` serves its pages from a directory on the node, same-origin with its API ([The console](#the-console)). The pages are a separate artifact of the release, the package `sluis-console` ([Packages](/distribution/packages/)).

## Limits and residual risk

- The YubiKey is physical. Whoever holds the board and the card, and knows the PIN, can sign. Keep the board in a controlled place. The card's PIN policy limits the exposure of a lost board until it is replaced.
- eMMC wears under heavy writes. The spool and the data are small, and a blob store off the board keeps the audit chain. With the `fs` blob driver on the board, the audit chain is only as durable as the board's disk: a reinstall loses the log of that board.
- A root-level compromise of a node defeats host-asserted identities (uid, cgroup). On a cloud VM, KMS key policies and CloudTrail limit and record what the stolen identity can do.
- KMS is a regional service. A regional outage stops signing; there is no software fallback key, because the code refuses one in production.
- A burst beyond the signing rate of the cards queues ([Board capacity](#board-capacity)).
