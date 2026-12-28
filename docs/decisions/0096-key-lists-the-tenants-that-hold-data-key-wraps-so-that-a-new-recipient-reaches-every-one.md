# 0096 — key@ lists the tenants that hold data key wraps, so that a new recipient reaches every one

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-26

Proposal: [issue #1216](https://github.com/truvity/sluis/issues/1216).

> **Amended 2026-12-28.** Under "Decision": with `remove_unlisted_wraps` in the `KeyPlan`, a pass also deletes the wraps for recipients that the plan does not list ([0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)). It then opens a data key for that too, one or two wraps of it, under the same limits and once in each walk. The wraps of the listed recipients stay, so this is no erasure. The note about an erasure holds as before.

## Context

key@ wraps each data key for every recipient of the `KeyPlan` ([0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)). A recipient that is added later (a board, a card, the backup recovery key) gets the wraps of the existing keys from the rewrap pass.

The pass lists wraps one tenant at a time, and key@ could name only the boundary, the default tenant and the tenants it had used since it started. The data keys of every other tenant kept their old wraps. The new recipient could not open them, and a restore could not open an archive that held them. [0088](/decisions/0088-the-backup-job-writes-through-a-blob-driver-of-its-own-and-only-exporter-may-list-tenants/) gave `list_tenants` to exporter@ alone.

## Decision

- **key@ has `list_tenants` on `DataKeyWrap`, and on no other kind.** The answer is tenant ids and no item. This supersedes, in 0088, "No other actor has it on any kind".
- **A pass runs every minute over the tenants key@ knows,** as before, so that it still drops the cached keys of an erased tenant.
- **A walk reaches every tenant that has a wrap.** It starts at the first pass a period after the start, at the next pass after the recipient list changed, and an hour after the last walk ended. It goes on from pass to pass until it has been over all of them.
- **A pass opens a data key only when a wrap of it is missing:** at most one each 500 ms and 60 a pass, and never into the cache.
- **A key that fails is not opened again before the next walk,** so that keys which do not open cannot keep the others waiting. Where the failure may pass (a key-store driver that does not answer, a store error, a change made at the same time) the next walk starts at once. A driver that does not answer also ends the opens of that pass.
- **A wrap is written only while the node's own wrap is unchanged.** One write updates that wrap and creates the missing ones, all or none. A key that was erased gets no wrap back.
- **`key check --wraps` counts the data keys of every tenant that lack a wrap for a listed recipient,** names no tenant, and fails while there are any. `boards-key-check` passes the flag. The health check does not, and says that it did not look.
- **An erasure deletes until a listing shows no wrap.** Nothing deletes wraps yet. Whatever does so must list again after it deleted, because a pass can add a wrap between its listing and its delete.

## Consequences

- A new recipient gets the wraps of idle tenants from about a minute after the start, at most 60 keys a minute: a thousand keys take about 17 minutes. `key check --wraps` says when they are all there.
- A key that does not open stays without the new wrap. The check counts it.
- Each rewrap of a key also writes the node's own wrap, so the version of that item moves.
- A compromised key@ learns the tenant ids. It holds the data keys of those tenants already.
- A walk reads the wraps of every tenant once an hour. A failure that may pass and never does, such as a write that store@ always refuses, makes walks follow each other.
- **A key erased and made again within one write is not told apart.** The guard is the version of the node's own wrap, and a new key starts at version 1 again. The write is still refused when the new key already has a wrap for one of the missing recipients, as it usually does, because a new key is wrapped for all of them at once. Where its maker did not know them yet, the wraps of the erased key would be written over. A random id in the guard is not cheap: a write of the store has the version as its only condition. Whoever builds erasure has to close this.

The requirements are REQ-KEYS-289 to REQ-KEYS-292, with REQ-KEYS-052 and REQ-KEYS-055.

## Roads not taken

- **Walk every tenant at every pass.** It reads the wraps of every tenant each minute.
- **Walk only at the start and when the list changes.** A key that failed once would wait for a restart.
- **Walk the `Tenant` kind.** Wraps of a tenant that has no `Tenant` item would be missed.
- **exporter@ hands key@ the list of tenants.** A new call between two actors, to give key@ ids it may safely read itself.
- **Wrap a tenant's keys when they are next used.** A restore needs the wraps of the tenants that nobody uses.
- **A new condition in the store contract for the guard.** It serves a deletion that nothing does yet.

## Follow-ups

None.
