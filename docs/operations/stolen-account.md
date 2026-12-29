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
   ended: 2 browser sign-ins, 3 sessions of applications and devices, 1 agent sessions
   programs where a session of this person ended in the last 24 hours:
     chat  no logout address: it was not told, and its session lives until its own limit
     mail  not reached yet: attempts 1, the next one at 2026-12-28T10:00:16Z
     wiki  told 2026-12-28T10:00:03Z
   sluis goes on trying; this command shows the rest: sluis persons logouts --local --boundary prod --person "workforce/u-1001"
   ```

   The person is out at once. After that the command waits up to ten seconds for the programs to answer.

   When the command says that the person IS held but that something else failed, the person is out. Run the same command again for the rest.

3. **Go to the programs where the thief may still be signed in.** A program that keeps a session of its own goes on until it hears that the sign-in ended. Work from the top of the list to its end:

   | Line | What to do |
   |---|---|
   | `given up` | The program refused the notice, or did not answer for hours. End the person's session in the program, with its own means. Then look at [why it was not told](/operations/logout-delivery/). |
   | `no logout address` | Nobody told the program. End the person's session there too. It ends by itself only at the program's own limit. |
   | `not reached yet` | The program did not answer yet. sluis tries again for about eleven hours. Do not wait for it when the program matters: end the session there. |
   | `told` | The program answered that it took the notice. That does not prove that it ended the session, so check a program that matters. |

   Ask again later, until no line says `not reached yet`:

   ```bash
   sluis persons logouts --local --boundary prod --person workforce/u-1001
   ```

   The list holds every session of the person that ended in the last 24 hours, also one that they ended themselves. A program where the person had no session is not in it.

4. **Check the hold.**

   ```bash
   sluis persons holds --local --boundary prod
   ```

   ```text
   "workforce/u-1001"  held since 2026-12-28T10:00:00Z by root on node "node1": "stolen laptop"
   ```

5. **Know what else still works, and until when.**
   - An access token that is already out works until it expires, after one hour at most, and sooner where a shorter lifetime is declared.
   - Credentials that another system gave for such a token, for example those of AWS, last as long as that system says.

6. **Replace what was stolen at the identity provider.** Change the password there, and remove the lost device and its sessions. Then look in the audit log for what the account did since the theft, such as a hold, a release or a new passkey.

7. **Look at the passkeys of the person.** A passkey that was added at sluis signs in without the identity provider, so a new password does not stop it.

   ```bash
   sluis persons passkeys --local --boundary prod --person workforce/u-1001
   ```

   ```text
   k3vqm7x2a5bd  added 2026-03-02T08:12:40Z, last used 2026-12-27T17:55:03Z, class synced, model ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4
   zt4h6wnc2ryp  added 2026-09-14T09:30:11Z, never used, class hardware
   ```

   Ask the person when they added each one, and on which device.

8. **Remove the stolen passkey.** When it is not clear which one was stolen, remove all of them, one after the other.

   ```bash
   sluis persons remove-passkey --local --boundary prod --person workforce/u-1001 --passkey k3vqm7x2a5bd
   ```

   ```text
   the passkey k3vqm7x2a5bdfhjlnprtuwyac4eg6ik7moqsuwy2a4ce6gikmoqs is removed; the person has 1 left
   ended: 0 browser sign-ins, 0 sessions of applications and devices, 0 agent sessions
   programs where a session of this person ended in the last 24 hours:
     chat  no logout address: it was not told, and its session lives until its own limit
     mail  told 2026-12-28T10:00:17Z
     wiki  told 2026-12-28T10:00:03Z
   ```

   When the command says that the passkey is NOT removed, run it again. It is not removed either when the removal cannot be recorded: the hold is what keeps the thief out until then. A person who has no passkey left signs in at the identity provider, and can then add a new one.

9. **Release the person** when what was stolen no longer signs in.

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
