---
title: Shut out a stolen account
description: "How root on a node holds a person whose account is stolen, the only operator included, removes the stolen passkey and releases them."
status: partial
---

Somebody else can sign in as one of your people, and you want them out now. **Hold the person.** sluis then refuses them at every sign-in, refresh, exchange and step-up, on every node.

An operator who can sign in, and whose own account is not the stolen one, does it [from their own machine](/reference/cli/#holding-a-person), with the same commands without `--local` and `--boundary`. That needs the rights to hold a person and to end their sign-ins. This page is for the other case: the stolen account is the only operator's, or no operator can sign in. It needs root on one node where `session` runs, and no sign-in ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)).

1. **Connect to a node as root.** One node is enough, because the hold is in the shared store. You need the name of the boundary, and the person's account as the [policy files](/reference/policy/) name it, `<upstream>/<subject claim value>`.

2. **Hold the person.** This also ends all their sign-ins and agent sessions.

   ```bash
   sluis persons hold --local --boundary prod --person workforce/u-1001 --reason "stolen laptop"
   ```

   ```text
   the person is held
   ended: 2 browser sign-ins, 1 sessions of applications and devices, 1 agent sessions
   ```

   When the command says that the person IS held but that something else failed, the person is out. Run the same command again for the rest.

3. **Check it.**

   ```bash
   sluis persons holds --local --boundary prod
   ```

   ```text
   "workforce/u-1001"  held since 2026-12-28T10:00:00Z by root on node "node1": "stolen laptop"
   ```

4. **Know what still works, and until when.**
   - An access token that is already out works until it expires, after one hour at most, and sooner where a shorter lifetime is declared.
   - Credentials that another system gave for such a token, for example those of AWS, last as long as that system says.
   - An application with a session of its own keeps it until it ends there. An application that asked for it [is told](/architecture/#telling-applications-of-a-sign-out) that the sign-in ended. End the others in the application.

5. **Replace what was stolen at the identity provider.** Change the password there, and remove the lost device and its sessions. Then look in the audit log for what the account did since the theft, such as a hold, a release or a new passkey.

6. **Look at the passkeys of the person.** A passkey that was added at sluis signs in without the identity provider, so a new password does not stop it.

   ```bash
   sluis persons passkeys --local --boundary prod --person workforce/u-1001
   ```

   ```text
   k3vqm7x2a5bd  added 2026-03-02T08:12:40Z, last used 2026-12-27T17:55:03Z, class synced, model ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4
   zt4h6wnc2ryp  added 2026-09-14T09:30:11Z, never used, class hardware
   ```

   Ask the person when they added each one, and on which device.

7. **Remove the stolen passkey.** When it is not clear which one was stolen, remove all of them, one after the other.

   ```bash
   sluis persons remove-passkey --local --boundary prod --person workforce/u-1001 --passkey k3vqm7x2a5bd
   ```

   ```text
   the passkey k3vqm7x2a5bdfhjlnprtuwyac4eg6ik7moqsuwy2a4ce6gikmoqs is removed; the person has 1 left
   ended: 0 browser sign-ins, 0 sessions of applications and devices, 0 agent sessions
   ```

   When the command says that the passkey is NOT removed, run it again. It is not removed either when the removal cannot be recorded: the hold is what keeps the thief out until then. A person who has no passkey left signs in at the identity provider, and can then add a new one.

8. **Release the person** when what was stolen no longer signs in.

   ```bash
   sluis persons release --local --boundary prod --person workforce/u-1001
   ```

   ```text
   the person is released
   ```

   The sign-ins that the hold ended stay ended, so the person signs in again.

The audit log has a record of each step. It names root on that node, and the person by a pseudonym. The hold is made even when its record cannot be written; the release and the removal of a passkey are not. A passkey is named by its id in the store.

**Hold before you remove a passkey, and release after it.** A sign-in with the stolen passkey that is under way at the moment of the removal can otherwise start a session just after the others were ended.

**A restore from a backup that is older than the removal** leaves the passkey out only when you give it [the audit log](/operations/restore/#what-was-withdrawn-after-the-archive).

The command is there on [bare metal](/runtimes/bare-metal/) and in the [local installation](/runtimes/local/). On AWS Lambda there is no root on a node: keep the account out at the identity provider or in the policy files, or let another operator hold it.
