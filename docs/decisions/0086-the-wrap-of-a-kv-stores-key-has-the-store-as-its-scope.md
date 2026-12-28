# 0086 — The wrap of a KV store's data key has the store as its scope, with the purpose `secret`

**Status:** Accepted
**Date:** 2026-12-24

Proposal: [issue #798](https://github.com/truvity/sluis/issues/798).

> **Amended 2026-12-28 by [0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/).** Under "Consequences": the fixed vector is now the row `kv-store` of `tests/testdata/key/pair-wrap-vectors.json`, for a pair. The file named there held the older form and is gone.

## Context

A wrap of a data key is bound to the boundary, the tenant, the purpose, the generation and the recipient ([DataKeyWrap](/decisions/0006-keys-and-sealing/#datakeywrap)). [0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/#what-kv-is) declares the purpose `secret` to atoom's `seal` block with the store as its scope, and that block binds a key with its scope in the place of the tenant. key@ bound a store's key in another way: no tenant, and the purpose `secret/<store>`. The block could not have opened such a wrap.

## Decision

- **key@ binds the wrap of a store's key with the store in the place of the tenant and the purpose `secret`.** The boundary, the generation and the recipient are bound as for every wrap.
- **No store is named `-`.** `-` stands for no tenant and no scope, so a store of that name would be bound as a key of the boundary. A group may still have the name.
- The wrap id (`secret/<store>/<generation>/<recipient>`) and the item's address do not change.
- **There is no second way to open an older wrap.** KV has not been switched on in any installation, so no such wrap exists.

## Consequences

- A store key that key@ made opens with the context that atoom makes for a scope. A fixed vector (`tests/testdata/key/kv-wrap-vector.json`) holds that.
- A tenant and a store of one name would have the same context for the purpose `secret`. No tenant has a key of that purpose, key@ reads no wrap id of one, and it refuses a store's wrap at a tenant's address.
- A store named `-` in a configuration is refused.

## Roads not taken

- **atoom adds a special case for sluis.** The block would carry one host's layout for good.
- **Leave both as they are and convert later.** A conversion rewrites every wrap of every installation that has used KV, and today none has.

## Follow-ups

None.
