---
title: Incident response for a compromised key
description: "What an operator does when a key is compromised or suspected: the command, the effect, what consumers see and the time a drill measured, for each kind of key."
status: target
sidebar:
  order: 2
---

This page is the operator's runbook for a key that may be in the wrong hands. The rules are in [ADR 0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/); this page says what to do, in what order, what stops, what people and relying parties see, and how long it takes. It describes the target state, and says for each step whether it can be done today (see [What exists today](#what-exists-today)). Every measured time below is marked "not yet measured" until the first drill has run ([REQ-OPS-079](/requirements/ops/#REQ-OPS-079), [REQ-OPS-080](/requirements/ops/#REQ-OPS-080)).

## Before you start

1. **Declare, do not wait.** A suspected compromise is handled as a compromise. A false alarm costs one refresh per client; a wait costs forged tokens ([ADR 0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#a-person-declares-and-a-suspicion-counts)).
2. **Only a person declares.** You write a declaration that names the keys (nothing signs it), and deliver it to `key@` ([`sluis key revoke`](/reference/cli/#sluis-key-revoke)) through the admin path of the runtime, or publish it in the config source like any change ([ADR 0071](/decisions/0071-no-configuration-is-signed-each-reader-trusts-the-source-it-reads-and-a-revocation-seen-is-never-taken-back/)); the admin path is: as root on any node on bare metal and boards, by `kubectl exec` into the `key@` pod on Kubernetes, or by an admin invoke of the `key@` function under an operator role on serverless ([ADR 0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/)). Any node's `key@` takes a declaration for another node's key, so a node that is down needs no relay. It needs neither sign-in nor the token keys, so it works when both are down. An alert never revokes on its own.
3. **If the compromise is in the key service itself** (a stolen role, a key policy that let someone else sign, a card in someone else's hands), remove that access first, in the key service. Then declare. A replacement key made under the same access is not a transition ([principle 2](/principles/#2-trust-is-layered-and-redundancy-is-not-a-defence-against-compromise)).
4. **Read the answer.** The command prints "not confirmed" until it has fetched the published key set from its public address and the live key set of `entry`, and found the key gone from both ([principle 4](/principles/#4-verify-never-trust-a-claim)). Treat "not confirmed" as not done.
5. **A revocation is an audit fact and an alert.** It names the keys, the reason and the path the declaration came by (the admin socket or the config source). The alert is an error line in the log of `key@` with the word `alert=key-revoked`, naming the keys revoked by that delivery, the reason, the node and whether the audit fact was made durable ([REQ-SEC-036](/requirements/sec/#REQ-SEC-036)); the rule that pages on it is part of the telemetry work for parity ([REQ-SEC-050](/requirements/sec/#REQ-SEC-050)), so until it exists someone has to read that log. Delivering the same declaration again, which revokes nothing new, raises none. An audit fact that the log does not get in time has [two alerts of its own](/reference/signed-config/#a-kept-audit-fact-that-grew-too-old).

A revocation is never undone. A restore, a roll-forward or a write by the key's own node cannot bring a revoked key back ([ADR 0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-tighten-only-record)).

## What exists today

| Step | Today |
|---|---|
| Declare the revocation of a signing key (`sluis key revoke --kid`, the plain declaration, delivery to `key@`'s admin socket) | Built, on a node as root |
| The confirmation against the published key set and the live key set of `entry`, and `--check` | Built; the edge purge (REQ-EXPORT-021, the bucket destination) is not: with a directory destination the public address is a file that `exporter@` writes and reads back |
| The key leaves the key sets (`exporter@`, `entry`, `signer`) and `signer` signs nothing with it | Built |
| The replacement signs at once when no other key is active | Built in `signer`; its key set reaches the public address only as fast as `exporter@` reads it back |
| The alert `alert=key-revoked` and the audit fact | Built (the log line and the fact); the alert rule is not |
| A stolen or lost board (`sluis key revoke --node`, [REQ-KEYS-352](/requirements/keys/#REQ-KEYS-352)) | Built, on a board that is left, as root; its wraps go with the reviewed change of the `KeyPlan` |
| A data key generation ([REQ-KEYS-262](/requirements/keys/#REQ-KEYS-262), v1 parity), `sluis node pin` | Not built; the steps below are the target |
| The checkpoint that names the last witnessed size, and a verifier that takes two log keys | Not built; they are audit's ([the log keys](#an-audit-issuance-or-witness-log-key)) |
| The roll-forward after a restore that re-applies revocations ([REQ-BACKUP-064](/requirements/backup/#REQ-BACKUP-064)) | Not built; [the restore](/reference/cli/#store-restore-apply) is. Until it is, a restored boundary has the revocations of its archive and no more. `key@` keeps the highest sequence number it took in its state directory, which a restore of the store does not touch, and refuses any lower one: deliver the **last** declaration again (it is a retry and finds the revocations that exist), and for the older ones that the archive lacks sign a **new** declaration naming those keys, with `allow_unknown`, because the restored `SigningRing` may not list them. A restore of `KeyRevocation` must write the index entry of each item, or `key@` and `signer` see it up to ten seconds late |
| The drill and the measured times | Not run; the table at the end is empty |

## A key that comes back after it left

`signer` keeps a record of the 1024 token-signing keys dropped from the key set last. If `key@` presents one of them again (a restored state of `key@`, a swapped card), `signer` refuses to sign with it, never adds it to the key set and logs `alert=signer-key-dropped` at every pass over the ring: every 30 seconds when idle, and about every 10 seconds under traffic. **There is no way back for that key, a key restored from a backup included: make a new key at `key@`.** A key that was dropped before this record existed, or more than 1024 drops ago, is not remembered and joins as a new key; do not rely on that. After a rollback of `signer` to a build that predates the record, a replacement for a revoked key waits for the 30-minute lead time instead of signing at once, for as long as the ring holds a record ([REQ-KEYS-079](/requirements/keys/#REQ-KEYS-079), [REQ-KEYS-089](/requirements/keys/#REQ-KEYS-089)).

## The token-signing key

This is the path with the most at stake, and the one a drill rehearses. The steps run in this order:

```mermaid
flowchart LR
  d["1 declare<br/>plain, as root"] --> k["2 the key leaves<br/>the key sets"]
  k --> r["3 the replacement<br/>signs"]
  k --> c["4 wait for<br/>confirmed"]
  c --> f["5 find the<br/>forgeries"]
```

1. **Declare.** `sluis key revoke --boundary B --kid KID --reason compromise --out revoke.yaml` (or `suspicion`), then `sluis key revoke --boundary B --declaration revoke.yaml` as root on any node. The declaration is a plain document and nothing signs it. The command asks `key@` to write a `KeyRevocation` item, and the `key@` of any node can, so a compromised or powered-off node does not block you. `store@` accepts only creates of that kind, so the revocation cannot be undone.
2. **The key leaves the key set at once.** `exporter@` and `entry` omit every revoked `kid` from every key set they publish. `exporter@` writes the new set to its destinations and reads it back from the public address. With the Cloudflare add-on the design adds, within 60 seconds, a purge of the edge copy ([Publishing public material](/decisions/0009-export/#the-order-and-the-time)); **that purge is not built** (it comes with the add-on's bucket destination, [REQ-EXPORT-021](/requirements/export/#REQ-EXPORT-021)), and the core holds no Cloudflare credential. In the core the edge caches the key set for less than the key pre-publish time, so a public address behind an edge cache may serve the old set until that cache time ends. `signer` neither promotes nor signs with the revoked `kid`.
3. **The replacement signs at once when no other key is active.** On a multi-node installation the other nodes' keys are already published and cached, so nothing else is needed when the compromise is one node's. On a single-key installation a new key is made, published and purged before its first token.
4. **Wait for "confirmed".** The command reads two addresses again and again for two minutes (`--wait`) and needs the key gone from both in the same round: the public key set, through the edge, and the live key set of `entry`, read from its socket, so run it on a node that runs `entry` (or name the socket with `--entry-socket`). It looks for the keys of the declaration you delivered, whatever key@ answered, and finds a key by its thumbprint as well as by its `kid`. It prints one line for each address with the issuer it read, the number of keys and `confirmed absent`, `still listed` or `could not tell`, and ends with `confirmed` (exit 0) or `not confirmed` (exit 5). Read the warnings too. If the public address still lists the key, the edge copy is stale or `exporter@` could not publish: the line shows the age of the copy; read the report (`ExportReport`) and purge the address by hand in the edge's own console or API (for Cloudflare, the purge of the URL). If only the live key set does, `entry` has not reread `KeyRevocation`: look at its answer. `could not tell` is not a pass: fix what the reason names (an unreachable address, no issuer, a timeout) and look again. Treat "not confirmed" as not done. Two limits: a clean result is one sample from this host, so it does not speak for every node of the edge, and the socket is one node's, so on a multi-node boundary run it on each node or name each socket in turn. If the purge failed, the stale window of an edge copy is 65 minutes and can outlast the wait; look again later. The second look is `sluis key revoke --boundary B --check --declaration revoke.yaml` (or `--check --kid KID`): it delivers nothing, and works after a later declaration, which a delivery of the old one would not.
5. **Find the forgeries.** Every signature is an audit fact, so a token in the window that has no matching fact is forged. A relying party that logs `jti` can do the same; ask the relying parties for their logs.

What people and relying parties see:

| Who | What they see |
|---|---|
| A relying party with a standard verifier | A token signed by the revoked key fails after its copy of the key set expires. A token with an unfamiliar `kid` makes it fetch the key set again. |
| A relying party with a verifier that does not fetch again | Its sign-ins fail until it fetches the set. This verifier breaks the standard; it is fixed, not accommodated, and no workaround exists in this path. |
| A person with a live session | A client holding a token the key signed refreshes once. The session and the refresh token are not affected. |
| A cloud that trusts the workload-issuer key | It forgets the key on its own schedule. See the table of measured times. |

The named exceptions (the per-audience RS256 key, the FAPI keys, the cloud-federation keys and the NATS keys) follow the same steps with their own purpose. For a NATS operator or account key, also reissue the account JWTs on the NATS side after the key is revoked here.

The certificate revocation list is no control for tokens. A standard verifier ignores the `x5c` chain, so the only revocation a token key has is its removal from the key set.

## Data keys

**Not built.** The revocation of a data key generation is [REQ-KEYS-262](/requirements/keys/#REQ-KEYS-262), v1 parity ([ADR 0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-declaration)); `sluis key revoke` takes `--kid`, a signing key's thumbprint, or `--node`, [a board](#a-board), and no generation. Every data key that seals gets a new generation with [`sluis key rotate`](/reference/cli/#sluis-key-rotate). That changes what is sealed afterwards only: the older generations still open, so whoever has one of `grant`, `cookie` or `chain` can still make values that are accepted, until the old generation is retired ([`sluis key retire --compromised`](/operations/rotate-keys/#a-compromised-key)). After a rotation of an `evidence` key, take a backup and verify it: an older archive cannot be restored together with the audit log. What follows is the target.

Declare the generation, by its exact name, with `sluis key revoke` and `--reason compromise`. `key@` makes a new generation that every later seal uses and refuses every seal under the compromised one. Whether it also stops opening the compromised generation depends on what the key protects: the integrity keys (`grant`, `cookie`, `chain`) stop opening at once, because a forged value is the threat; the confidentiality keys (`data`, `credential`, `pseudonym`, `evidence`) keep opening, because the thief already holds the key and refusing opens would only take the data offline. For `data` and `credential` the re-seal job rewrites every value and then the old wraps are deleted.

| Purpose | What stops | What people see | After the declaration |
|---|---|---|---|
| `grant` | Seals and opens under the old generation are refused | Nothing; a grant lives about 60 seconds | No re-seal |
| `cookie` | Seals and opens under the old generation are refused; every browser session of the boundary ends | People sign in again, silently while the upstream session lives | Refresh-token chains are not affected |
| `chain` | Seals and opens under the old generation are refused; that tenant's session chains end | That tenant's people sign in again | Only that tenant |
| `data` (a tenant's, or the boundary's) | Seals under the old generation are refused; it keeps opening until the re-seal ends, then its wraps are deleted | Nothing, apart from latency during the job | Re-seal runs in pages and can be resumed |
| `credential` (a tenant's) | Seals under the old generation are refused; it keeps opening until the re-seal ends, then its wraps are deleted | Nothing, apart from latency during the job | Re-seal runs in pages and can be resumed |
| `pseudonym` | The epoch ends; no new hash under it | Past audit records keep their pseudonyms | A new epoch starts at once |
| `evidence` | Seals under the old generation are refused; it keeps opening for the retention | Nothing; what it already sealed stays exposed (accepted) | New evidence is sealed under a new generation |

On Lambda a warm function keeps its cached keys until their time to live ends, so an integrity key's revoked generation can still open values for that long. This delay is accepted for now and revisited after the first drill ([Accepted risks](#accepted-risks)).

An archive keeps the wraps and the values it held. Re-sealing cannot reach it, and its retention is the bound on that exposure.

## A board

A board that was stolen, lost or is suspect goes in this order. Everything but `sluis node pin` is built.

**Update every board to this release,** best before you need it. If a board is already stolen, do not wait: run the command of step 2 on an updated board, then update the others, and only then do steps 3 and 5.

1. **Cut it off outside sluis.** Take the board out of the network, of the cluster of the database and of every other cluster that it is in, and end its certificate for the backup bucket. sluis reaches none of these. This can take long. Step 2 does not wait for it, but step 5 needs it done.
2. **Withdraw the board.** On any board that is left, as root:

   ```sh
   sudo sluis key revoke --boundary B --node NODE --reason lost-board
   ```

   It asks for the name of the board again, and then revokes every signing key of the board and its pair in one declaration ([A stolen board](/reference/cli/#a-stolen-board)). At once no `key@` makes a wrap for it, opens one that it made for another board, gives it a PIN or takes one from it, and `signer` signs nothing with its key. The other boards go on signing with theirs. When the command stops half way, give it again. **It usually ends with `not confirmed` (exit 5),** because `entry` serves its key set to the user of the forwarder and not to root. The withdrawal stands on this board all the same. Go on with the next steps, and confirm the signing keys with `sluis key revoke --check --kid KID` as a user who may read both key sets ([`sluis key revoke`](/reference/cli/#sluis-key-revoke)). When it names signing keys that the slot map does not list, look whether they are of this board, and then run the command that it prints for each. It covers one boundary: repeat it for each boundary that the board was in. **With more than two boards, run it on every board that is left.**
3. **Put the declaration into the config source,** for every board. When a declaration is there already, add the new names to its lists and keep every one that it has. **Every board must run this release before that:** an older one refuses the document and goes on making wraps for the stolen board. Until the document is there, a board that did not take the command knows the withdrawal only from the store, and loses it when somebody deletes the item there; the board that took the command writes it again.
4. **Take the board out of the `KeyPlan`.** A board that is not stolen and still runs, a suspect or a replaced one: **stop sluis on it first**, because what it seals afterwards is lost when an older key generation is [retired](/operations/rotate-keys/#6-retire). The command prints the entries. Have the change reviewed, with [`remove_unlisted_wraps: true`](/reference/signed-config/#wraps-for-or-by-pairs-that-are-not-listed): **the withdrawal itself deletes nothing**, and this change is what deletes the wraps of the board. Then wait on each board until `key check --wraps` says `wraps for or by unlisted pairs: 0`. While [a data key waits](#a-data-key-that-waits), it stays above 0 and the command ends with exit 3 and `the wrap set is incomplete`, on every board and for as long as the key is there: then the step is done when both counts, `data keys without a wrap for a listed recipient` and `wraps for or by unlisted pairs`, show nothing but the keys that wait. This step also ends a gap: a board looks at the withdrawals and then writes a wrap, and a withdrawal in that moment can still leave one new wrap for the stolen board.
5. **Give each KV store and each key of a program a new data key.** Start as soon as step 1 is done and step 2 is done on every board that is left. Do not wait for the review of step 4: **a key that the stolen board made before the withdrawal stays in use until this step.**

   **First look if step 2 is done everywhere.** On every board that is left, `key check` must say `node withdrawn: LABEL, by a declaration on this node`, with the label of the stolen board's pair. `by an entry in the store` is not enough: that ends when somebody deletes the entry, and the board can then take a generation that the stolen board made. Run step 2 there. The line is missing, and not needed, on a board whose `KeyPlan` does not list the stolen one any more. For a board that is off, run step 2 as soon as it starts, and then lines 1 to 5 again.

   For each store, and in the same way for each key of a program with `--program-key`:

   1. **Look for the highest number that was ever used.** When a board that is left sealed under a higher number than the store shows now, put the highest such number into [`least_generations`](/reference/signed-config/#the-least-generation-of-a-key) first, on every board, and go on with line 2 directly after. Else that generation can come back, and the boards seal under it again. Only the highest one stops it. You find it in three places:
      - the audit fact `key.refuse` with `what: generation-gone`: its `generation` is the highest one that this board had opened, or the entry of the `KeyPlan`;
      - `sluis kv rewrap`, which says `a page was sealed under generation` and the number. When that number is far above, the command says not to copy it. Here it counts all the same, because a board sealed under it;
      - the earlier audit facts `key.store_key.rotate` of the boards that are left, in `generation`.

      A number that was only reported as `generation-far` does not count. It counts when a board sealed under it too.
   2. **Rotate,** on one board: `sudo sluis key rotate --boundary B --store NAME`.
   3. **Repeat until it exits 0.** Exit 6 says "this is NOT finished": another generation stands above the new one, and the stolen board can have made it. Set [`least_generations`](/reference/signed-config/#a-generation-that-is-too-far) to the number that the command prints, on every board, as a small change of its own, and rotate again directly after. Directly, because a board that has read this entry refuses to seal for the key, or seals under that generation, until there is a newer one. When the command names **the same number again,** this board has not read the new `KeyPlan` yet: wait a minute, and try again. The generation that it made in between does no harm.
   4. **Name the good generation** in `least_generations`: the number that the rotation with exit 0 printed. It is above the number of line 1. Then no board goes back to an older one.
   5. **Ask every other board** for that number: `sudo sluis key rotate --boundary B --store NAME --generation N`. It must say `was there already`. A board that refuses with `generation` is still on another one: restart key@ there, and ask again.
   6. **Move the older values** of a store: `sluis kv rewrap NAME --generation N`. A program seals its own again.

   **Never give `--generation` the number that exit 6 named.** The answer `was there already` says only that the board uses that generation, and not who made it. When the command names a generation that stands **far above,** do not copy its number either, unless a board that is left sealed under it (line 1). Line 5 is what finds a board that still uses it. When it says that this board opens no generation (`wrap`), run it again: each run goes past some that do not open. If the answer stays the same, put the number of the newest generation that is yours into `least_generations`, and rotate then.

   **Exit 0 speaks of the store as it is now.** While somebody else can still write the store, a generation that was taken away can come back, and nothing reports it when a board takes it again. That is why step 1 comes first, and why lines 1 and 4 name the numbers in the `KeyPlan`. To look later, give line 5 again on each board. Go back to line 1 if a higher number appears. The data keys of the tenants and of the boundary's `grant`, `cookie` and `data` get a new generation too, with [`--purpose`](/reference/cli/#sluis-key-rotate) in place of `--store`. The older ones still open what is sealed under them, also what a thief seals, until they are retired: [`sluis key retire`](/reference/cli/#sluis-key-retire) does it, with `--compromised` for `grant`, `cookie` and `chain` ([how](/operations/rotate-keys/#a-compromised-key)). After a rotation of an `evidence` key, take a backup and verify it: an older archive cannot be restored together with the audit log ([how](/reference/cli/#sluis-key-rotate)).
6. **Change every secret that the board could read,** at its provider. The thief can have read the old value, and a new data key does not change that.
7. **Replace the board.** A new board has a new card and a new pair, and the other boards rewrap every data key for it. The withdrawn pair never comes back. For the X.509 intermediate of the board, do not wait for a CRL: follow [An X.509 intermediate](#an-intermediate-an-ssh-ca-and-a-release-subkey).

**When the command refuses.** `keys-lost` says that no board that is left could open some data keys after the withdrawal. The command first gives the board that it runs on up to a minute to make its own wraps, and says when the minute was too short: then run it again. When the count does not fall, only the stolen board has those keys, and you may not be using them at all. For a board that is really stolen, do not wait: `--even-if-keys-are-lost` goes on. Every board that is left refuses in the same way, so give the flag on each. The command says how many of the keys have a wrap for a recovery key of the `KeyPlan`: [a restore with that key](#a-data-key-that-waits) can bring back those. The others are lost: a key that the stolen board made without such a wrap, and every one of them when the `KeyPlan` lists no recovery key. `last-board` says that declarations on this board withdraw every other one: put a board in its place first, or revoke the signing keys with `--kid` and take the board out of the `KeyPlan` as in step 4. `keys-not-counted` says that the store did not list the data keys, so nothing was counted: see that the store answers and run the command again, or use `--even-if-keys-are-lost` when the board cannot wait. The log of `key@` then has the reason in a warning, and there is no audit record of it. The flag does not help when the store does not list the revocations (kind `key-revocation`): the command is then refused, as below.

**When it says `key@ could not be asked`** although `key@` and the store run, key@ may not be able to read a list from the store: the audit fact `key.refuse` then has the reason `store`. An answer of the store has at most 4 MiB. `store@` takes no value above 1.5 MiB and ends a page of a listing by its size, so an item above the limit that is stored is listed alone, and only one that does not fit an answer alone still stops the list; the items of `key@` have a few kilobytes. Finish step 1, look in the database for a very large item of the kinds `data-key-wrap` and `key-revocation`, delete it, and run the command again. Meanwhile the declaration in the config source works (step 3): write it as in [Declarations](/reference/signed-config/#declarations), because the command prints none when it refuses.

### A data key that waits

A data key whose only wraps were made by the withdrawn board does not open on the boards that are left, because the thief may know it. key@ makes no other one in its place and deletes nothing, so what is sealed under it waits.

- **A board that has the key open** at the time of the withdrawal saves it: it makes its own wrap, when the item of the key confirms it ([REQ-KEYS-355](/requirements/keys/#REQ-KEYS-355)). The board that takes the declaration does it at once, and seals nothing under a key that it could not save, so grants and cookies are refused too when it is their key. A board that learns of the withdrawal from the store does the same at its next pass, at most a minute later, and seals under the key until then.
- **The way back for the others is a restore,** when the key has a wrap for a recovery key; without one there is none. It is done with the recovery key and the `KeyPlan` from before the board was taken out. Keep that document. Make a backup of the store as it is now, and follow [When the node's key is lost](/operations/restore/#when-the-nodes-key-is-lost) for a board that is left, with its own pair as `--for-node` and the older `KeyPlan` as `--key-plan`: `prepare` then opens the wraps that the stolen board made for the recovery key. Give the label of the stolen board as `--without-recipient` to `plan` and `apply`.
- **Do it only for a key that you need.** The thief may know it, so rotate it afterwards, or write the values again under another key. Nobody has rehearsed this way back on boards yet.

### When boards withdrew different boards

A declaration counts on the board that has it, and on the others only as an item of the store. So these two cases stop the making of new data keys, and what is there still opens:

- **A board is left alone, and the other boards were withdrawn on different boards.** A board that only items leave alone makes no data key, because an item does not say who wrote it. `key check` says `by an entry in the store` for them. Run `sluis key revoke --node` on this board for each one of them, or put every declaration into the config source.
- **Two operators withdrew each other's board.** Each board is then withdrawn for the other one, and neither makes a data key. No withdrawal is taken back, so agree first on which board was stolen, and cut that one off. The good board needs a new pair: take a backup, and [restore it](/operations/restore/#when-the-nodes-key-is-lost) for the new pair with the recovery key and the older `KeyPlan`. Until then the good board goes on opening what it has, but its signing keys are revoked, so nobody signs in.

**A withdrawal that nobody declared** says that somebody else wrote the store. It costs service and never data: the board that it names gets no new wraps and no PIN from its peers until the item is gone, and nothing is deleted. Each `key@` that took no declaration for it writes the audit fact `key.refuse` with `node-withdrawn` once, and `key check` says `by an entry in the store`. After a real withdrawal the other boards say the same until step 3 is done.

**A suspected PIN** is changed with `sluis node pin`, which delivers the new PIN to the board over the unlock channel. Until that command exists, replace the board.

## The socket of the edge connector

**To stop serving the internet, stop the tunnel connector, or change the `Boundary`.** On bare metal with `edge: cloudflare`, `entry` has [a socket for the connector](/architecture/deployment/#the-edge-connector-reaches-a-unix-socket). It reads the `Boundary` about once a minute. One that no longer declares `edge: cloudflare` for development closes the socket and its connections, with no restart. While `entry` cannot read the `Boundary`, the socket stays open.

1. Stop `cloudflared`. It takes the public hostname down at once; the forwarder's socket at home is not touched.
2. To take the socket away too, change `edge` in the `Boundary`.
3. After about a minute, check that `<boundary>-outside.sock` is gone. If it is not, `systemctl restart sluis-entry@<boundary>.service`: a new `entry` makes the socket only when it has read a `Boundary` that declares it.

## An audit, issuance or witness log key

The log, its checkpoint keys, its witnesses and the key-change record are audit's ([audit 0008](https://github.com/truvity/audit/blob/master/docs/decisions/0008-the-log.md), [audit 0009](https://github.com/truvity/audit/blob/master/docs/decisions/0009-witnesses-and-verification.md)). The runbooks for verifying a log and for a failed verification are audit's too ([audit runbooks](https://github.com/truvity/audit/blob/master/docs/runbooks/README.md)). `ca`'s issuance log is written through audit's emitter and signed through key@ with the issuance-log key ([0023](/decisions/0023-certificate-authorities/#issuance-log-and-revocation)).

Declare the log key with `sluis key revoke --kid KID --reason compromise`, as for a token-signing key. **Built:** the declaration of the log key, as for a token-signing key. **Not built:** the checkpoint that names the last size a witness cosigned before the compromise, and a verifier that takes both keys, each with the size from which it applies; both are audit's ([audit 0009](https://github.com/truvity/audit/blob/master/docs/decisions/0009-witnesses-and-verification.md)). `sluis audit verify` takes one key (`--key` or `--key-file`) and checks the log against it alone, so today a log that spans a change of key cannot be verified as one by that command.

Where audit runs beside sluis, `key@` holds these keys, and sluis does this:

1. **Declare the key like any signing key:** `sluis key revoke --kid KID --reason compromise`. `key@` writes the `KeyRevocation` item and refuses to sign with the key at once, so the writer cannot sign another checkpoint with it. Built, as for a token-signing key.
2. **`key@` makes the replacement key,** and audit signs the key-change record with it. The next checkpoint carries the new key.
3. **What a verifier trusts is audit's call:** its list of keys, the size from which each applies, and the loss of fork detection when a witness key is revoked. `audit verify` is audit's command ([audit reference](https://github.com/truvity/audit/blob/master/docs/reference/audit-verify.md)).

The `evidence` and `pseudonym` keys follow the [data-key rule](#data-keys).

## An intermediate, an SSH CA and a release subkey

**Not built.** `ca`, the trust bundle, `sluis-host` and the release signing page do not exist yet; the revocation of an intermediate's or an SSH CA's key by `--kid` writes the `KeyRevocation` item, and nothing reads it for those purposes. What follows is the target.

- **An X.509 intermediate.** `sluis key revoke --kid KID --reason compromise`, with the key id of the intermediate's key, makes `ca` stop issuing and removes the certificate from the trust bundle it renders. That does not stop a verifier that anchors a root, so also do the steps below, in a root ceremony and on the hosts. No revocation list is used.
  - **This works only if, before the theft,** every leaf names its issuer by the key id alone (Go writes it so; other leaves are issued again), and the second root has signed nothing, still valid, for a key of the stolen node. The normal order keeps this: one root signs every intermediate and every renewal, and the second root signs none until a node is stolen. The person who signs keeps that order; no program enforces it. If the second root did sign the stolen key and that certificate is still valid, make a new root, or wait for the certificate's end.
  1. If the second root is missing from a trust file, add it there and reload the reader. Do this before any sender switches.
  2. Issue the leaves under the stolen intermediate again under another intermediate. They stop working when the first root leaves.
  3. The second root certifies every other intermediate of every environment again, with the same keys, subjects and limits. Removing the first root hits them all.
  4. Every server and client that shows a certificate sends its leaf and the new intermediate only, never both intermediates.
  5. Remove the first root from every trust file, which needs its stored removal authorisation, and reload or restart every reader that does not read its file again by itself. The stolen intermediate stays trusted by each reader until it has the new file.
  6. The second root now signs. Make a new second root and put it in every trust file.

  The reasons are in the note of 2027-01-01 of [ADR 0023](/decisions/0023-certificate-authorities/).
- **An SSH user CA or host CA.** A key revocation list cannot name certificates nobody knows exist. Replace the key on ritueel's signed list of SSH CA keys. `sluis-host` fetches the list at the interval the documentation states ([REQ-SSH-009](/requirements/ssh/#REQ-SSH-009)), and alerts when its copy is older than twice that interval ([REQ-SSH-010](/requirements/ssh/#REQ-SSH-010)). The time for a list to reach a host is the last row of the [measured times](#measured-times). For a host CA, also replace the `@cert-authority` line in every client's known-hosts file.
- **An OpenPGP release subkey.** Revoke it under both primaries, as the release signing page describes ([REQ-SUPPLY-012](/requirements/supply/#REQ-SUPPLY-012)).

## A wrapping key, a recipient or an archive key

**Not built** as commands: a wrapping key's replacement is a `KeyPlan` commit and a rewrap, and a recipient's revocation is [REQ-KEYS-262](/requirements/keys/#REQ-KEYS-262) (v1 parity). What follows is the target.

- **An AWS wrapping key.** Make a new KMS key, rewrap every data key under it, and only then disable the old key. Every data key is also wrapped for the backup recovery key, so the old archives stay restorable by the operator after the disable. KMS automatic rotation is not an answer: it keeps the old key material.
- **A customer-account KMS key.** The customer revokes the grant. sluis fails closed for that tenant and alerts.
- **The backup recovery key.** The operator makes a new key where the installation keeps it, puts it in the place of the old one in the lists of recipients, and every data key is wrapped for the new one. The old archives stay readable with the old key until they are gone.
- **The backup archive key.** Replace it and make the archives again. The old archives expire with their retention.
- **The enrolment key of `exchange`.** A bundle change replaces it.

An old archive stays readable by whoever held the old key until it expires. Disabling the key removes the route through the key service and not a copy of the key taken earlier.

## Measured times

Each figure is the time from the declaration to the first refusal by a verifier or a consumer, measured in a drill. None has been measured yet: each says so until a drill gives it a figure, a date, the versions and the installation.

| Key | Declaration to refusal | Date | Versions | Installation |
|---|---|---|---|---|
| Token-signing key, a standard verifier | not yet measured | | | |
| Token-signing key, the edge cache purged | not yet measured | | | |
| exporter@: the revocation seen to the read back completed (target 60 seconds) | not yet measured | | | |
| Workload-issuer key, AWS | not yet measured | | | |
| Workload-issuer key, GCP | not yet measured | | | |
| Workload-issuer key, Entra | not yet measured | | | |
| `cookie`, boards | not yet measured | | | |
| `cookie`, Lambda (the cache's time to live) | not yet measured | | | |
| A board's removal | not yet measured | | | |
| SSH CA list reaches a host (the stated refresh interval) | not yet measured | | | |
| X.509 trust bundle sync | not yet measured | | | |

## Accepted risks

These are written in the [threat model](/security/threat-model/#accepted-risks) and revisited at the stated point.

| Key | What a leak allows | Why it is accepted | Revisited |
|---|---|---|---|
| `mac` | The thief confirms guessed e-mail addresses or upstream ids offline against any id seen | A new key changes every link id, and a migration needs sealed inputs | At v1 parity, after a migration is measured |
| `evidence` (what it sealed before the declaration) | The thief reads a tenant's audit and usage evidence from before | Shredding it destroys evidence the law may require | When the first tenant with an evidence retention exits, or at v1 parity |
| Lambda cache | A warm function opens a revoked integrity-key generation until its entry expires | A shorter time to live costs key service calls | After the first drill |
| Static key set | The published key set keeps a revoked key until the exporter can read `KeyRevocation`; the edge's stale window is at most 65 minutes | A store outage must not stop verification for every relying party ([0009](/decisions/0009-export/)) | After a drill has measured how long the exporter goes blind |

## Drills

- **The token-signing key drill** runs at least once a year and after a change to the key path. It declares a compromise in a test installation, times the path above, lists the verifiers that fail and fills the table of measured times ([REQ-OPS-080](/requirements/ops/#REQ-OPS-080)).
- **The rotation drill** of a healthy key is separate ([REQ-OPS-078](/requirements/ops/#REQ-OPS-078)). The recovery sign-in and the backup restore have drills of their own ([REQ-AUTHN-073](/requirements/authn/#REQ-AUTHN-073), [REQ-OPS-040](/requirements/ops/#REQ-OPS-040)).

## Related

- [ADR 0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/), the rules and the roads not taken.
- The [threat model](/security/threat-model/), threats [T-8 and T-10](/security/threat-model/#keys-and-signing).
- [Break-glass recovery](/security/break-glass/), the operator's way in when no upstream can vouch.
- [Keys](/reference/keys/), the generated list of purposes, algorithms and slots.
