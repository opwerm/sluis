# 0068 — A periodic pass decides from non-secret versions and opens a secret only to act

**Status:** Proposed
**Date:** 2026-12-12

Proposal: [issue #790](https://github.com/truvity/sluis/issues/790).

## Context

Owner decision, 2026-12-12: a cost seen in v1 is answered in v2 by a design rule, and v1 is not changed. This record is that rule, written for the maintainer to review.

**What v1 does** (READ 2026-12-12, v1 on `master`, `internal/issuerapp/clientsecrets.go` and `internal/clientcreds/reconcile.go`). The issuer has a scheduled pass over its generated client secrets, the clients being those written `secret: {generate: true}`. On Lambda an EventBridge Scheduler rule sends the issuer `{"kind":"clients"}` at `rate(15 minutes)` (`DefaultIssuerClientsSchedule`), which calls `ReconcileClientSecrets`, so a pass runs 96 times a day. The pass is meant to leave a settled secret alone. The doc comment of `Reconcile` says so ("A record that exists is left alone, always"), and the outcome it reports is `existing`. But it cannot know the record exists without reading it. For each generated client `reconcileOne` does this:

```go
got, err := store.Get(ctx, path)
switch {
case err == nil:
    rec, derr := DecodeRecord(got.Value)
    ...
    if !rec.Orphaned.IsZero() { return restore(ctx, id, store, lock) }
    return OutcomeExisting, nil
```

`store.Get` is a read of the Secrets port. On SSM the record is a SecureString, and a decrypted read of one is one KMS Decrypt. The pass then decodes the record, looks at one non-secret field (`Orphaned`), and drops the value. Its answer to "is there work?" never depended on the secret. It reads every record in full, every 15 minutes, whether or not anything changed.

**What it costs.** An operator saw about 4,200 KMS Decrypts a day on one custody key, which is 96 passes of about 44 stored secrets (UNVERIFIED here: reported on 2026-12-11 from one installation, not re-measured for this record). Each Decrypt is billed, but the larger cost is noise: the steady stream looks like use of the key, so a real read of a secret is hidden among them in key-usage alerting.

**What v2 has already.** v2 does not copy the pass, and most of the cost cannot arise:

- A generated client secret is the hashed kind `ClientSecret`. Only its hash is stored; it never reaches key@ and is never read back, and `signin` verifies a presented secret by comparing hashes ([0004](/decisions/0004-the-data-model/), [0021](/decisions/0021-clients/)). Nothing is opened to check a client.
- A generated secret is made when an operator or a product asks (create, rotate), by `exchange`. There is no pass whose job is to make sure that a record exists. An installation client's secret is read from the secret source that infrastructure code writes, and sluis does not generate it ([0021](/decisions/0021-clients/), Roads not taken).
- store@ keeps ciphertext and hashes as they are and never seals or opens ([0004](/decisions/0004-the-data-model/)); only key@ opens a value, and its cache bounds KMS requests by the number of (tenant, purpose) pairs and the time to live, not by the number of values ([0006](/decisions/0006-keys-and-sealing/#the-cache)).

So v2 has no `clients` pass. What remains is the pattern, which a v2 job can still repeat. The reconciler's full pass runs every 15 minutes by default and is the only path on Lambda, and it opens the tenant's connection credential at key@ for each call ([0026](/decisions/0026-reconcilers/)). A consumer that polls a KV entry reads, and so opens, on its own interval, and each read is an audit fact ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)). Any later job that checks a sealed value, or a secret-source value, on a timer would be the v1 pass again. The rule is for them.

## Decision

- **A periodic pass learns whether there is work from data that is not secret.** That is whether the item exists, the version every stored item carries, and any plain field of it. It never calls key@ to open a value, and never reads a secret-source value, to find out that nothing changed.
- **It opens a value only to act:** to create, adopt, rotate or restore, or when the version it reads differs from the version it last acted on (drift). A pass over items that have not changed opens nothing, so the opens it makes follow the changes and not the clock.
- **The version it last acted on is a plain field, not process memory.** It is kept with the item or with the job's own state, because a Lambda environment is not a process that lasts and a cold start would otherwise open everything once per environment. No fingerprint of the secret is made: the item version already says that it changed.
- **A job wakes on a change where the runtime pushes one, and the timer is the backstop.** This is the shape of [0026](/decisions/0026-reconcilers/): a delivered change wakes one pass, and the timed pass catches what a lost stream missed. On Lambda, where nothing is pushed, the timed pass is the only path, and it obeys the first two bullets.
- **A check that a stored value can still be opened is its own job on a long interval,** named as such, and not a side effect of the pass that looks for work. Its opens are expected, and so key-usage alerting can account for them.

## Consequences

- In the steady state a job costs no KMS request and no secret-source read. A real open of a secret stands out in key-usage alerting, because the background is quiet.
- A pass is cheaper and faster, and a pass over many tenants no longer opens a credential per tenant per tick unless that tenant changed.
- v1's pass noticed an unreadable record every 15 minutes (`the stored record is unreadable`). A pass that does not open a value learns of it at first use, or at the next run of the long-interval check. That is the price, and the check job is how an operator buys the detection back.
- A pass trusts the item version. A change that does not move it would be missed, so the store must move the version on every write ([0005](/decisions/0005-the-store/)); the pass is tested against that.
- A job that already acts only on change needs no work. The rule fixes how the next job is written, and the check is in its test: a pass over unchanged items against a key@ that counts opens makes none.
- v1 keeps its pass unchanged. Nothing is migrated.

## Roads not taken

- **Keep the opened value in the process between passes.** The pass would still open once per process, a secret would live in memory longer, and a Lambda environment loses it at each cold start.
- **Lengthen the interval.** It lowers the count and leaves the cause: the pass still opens everything it looks at, and a repair waits longer.
- **A fingerprint of the secret stored beside it, compared on each pass.** It is one more value derived from the secret to protect, and the item version already says whether the value changed.
- **Event-driven only, with no timer.** A lost event leaves drift unseen, and Lambda pushes nothing; [0026](/decisions/0026-reconcilers/) keeps the timed backstop for the same reason.
- **Leave out the key's usage from alerting.** It hides the reads the alert exists to show, which is the opposite of the aim.
- **A pass that makes sure a generated installation secret exists.** [0021](/decisions/0021-clients/) leaves the installation's client secrets to the secret source, so there is no record for the pass to settle.

## Follow-ups

- On acceptance, a requirement row for the rule (area `OPS`, tested by a pass over unchanged items that makes no open), with the first job that must meet it.
- The first job to meet it is the reconciler's full pass ([0026](/decisions/0026-reconcilers/)), when it is built: its test counts the opens of an unchanged pass.
