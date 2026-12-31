---
title: Policy
description: "The Cedar schema of sluis policy, its entities, actions and context, how grants and links reach the policy actor, the grant vocabulary, and a worked example."
status: target
sidebar:
  order: 7
---

`policy` decides every question of the form "does this person hold this grant name", "may this person have a token for this client" and "may this workflow have the release key sign" ([0007](/decisions/0007-policy-and-sealed-grants/)). It holds no key and no data of its own, and every fact it needs arrives in the request. It reads the reviewed policy through the store. Cedar itself, the policy bundle and the rules for loading it are atoom's ([below](#what-atoom-supplies)). This page fixes what sluis adds: what the request holds, the Cedar schema the policy is written against, how the grant names of a person are found, how template links reach `policy`, the vocabulary of grant names, and one policy file with test vectors. Who calls `policy` is in the [actor registry](/reference/actors/#policy). The policy documents are the config kinds `Policy` and `RegulatedPartyPolicy`, and the vocabulary is the config kind `GrantVocabulary` ([Kinds](/reference/kinds/)).

A **grant name** is an entry of the vocabulary, `<scope>:<thing>:<role>`, or `<scope>:<vendor>:<project>:<customer>:<role>` whose thing is the three words between the scope and the role ([0055](/decisions/0055-a-grant-name-is-three-segments-or-five/)). A **sealed grant** is one decision of `policy`, sealed by key@ ([0007](/decisions/0007-policy-and-sealed-grants/#sealed-grants)). The two are different things. The Cedar entity `Grant` below stands for a grant name, and this page says "grant" alone only for the sealed grant.

## What atoom supplies

- **Cedar is a library,** `cedar-policy` in Rust and `cedar-go` in Go, used directly. There is no policy engine port ([atoom 0011](https://github.com/opwerm/atoom/blob/master/docs/decisions/0011-cedar-as-a-library.md)). `policy` is written in Rust and uses `cedar-policy`; callers reach it through its ConnectRPC contract and never link Cedar.
- **atoom shares four things around the engine:** the policy bundle (schema, policies, templates and links in one document, read through the source port), the loading rules (validate in strict mode, compile once and swap atomically, keep the last good set on a failed reload, refuse a cold start with no valid set, no I/O during a decision), loaders in Go and in Rust, and a decision test set that runs against both engines.
- **Built and planned.** atoom has built all four ([its policy loader](https://github.com/opwerm/atoom/blob/master/policy/docs/policy-loader.md)). `policy` still has a loader of its own that follows the rules; adopting atoom's Rust loader is planned.
- **The schema, the layers, the grants and the vocabulary are sluis's,** and are described below.

## The schema is sluis's, the policy is the operator's

- **One schema, version 1, fixed by sluis and embedded in `policy`.** An operator writes policy against it and cannot add a type, an action or an attribute. This keeps every request checkable: `policy` validates each request against the schema and refuses one that does not fit, and every policy document against it at load and at every reload ([0007](/decisions/0007-policy-and-sealed-grants/#cedar-in-a-rust-actor)).
- **No namespace.** The names below are the whole vocabulary; nothing an operator writes can collide with them.
- **Adding is compatible.** A type, an action, an optional attribute or a new optional context name may be added in a release; removing or changing one is a new schema version beside this one, as for every schema ([0013](/decisions/0013-release-train-packaging-and-distribution/#compatibility-between-releases)).
- **The file is** [`policy-schema.cedarschema`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/docs/reference/policy-schema.cedarschema), in the Cedar schema syntax of Cedar 4.14.0 (language version 4.6, checked on 2026-11-01). This copy is checked against that file (`just check-examples`).

<!-- example: docs/reference/policy-schema.cedarschema -->
```text
// The Cedar schema of sluis policy, schema version 1 (the first working version).
// It is fixed by sluis and embedded in the `policy` actor; an operator writes policy against it
// and cannot add types, actions or attributes. Every request is validated against it.

// An upstream account, named by the upstream's declared name and the value of the upstream's
// subject claim: `<upstream>/<claim value>` (ADR 0019). An operator can name an account before
// its first sign-in, which the random subject of a person does not allow. `org` is the tenant
// (the company) of the account's sign-in: the tenant whose connection signed it in (ADR 0019).
entity Account = {
  upstream: String,
  org: String,
};

// A grant name of the vocabulary, written `<scope>:<thing>:<role>` (ADR 0020); a thing of three
// words, `<vendor>:<project>:<customer>`, makes a name of five segments (ADR 0055). The entity is
// called Grant; it stands for a grant name and never for the sealed grant of ADR 0007.
// `sensitive` is true when its scope is sensitive.
entity Grant = {
  scope: String,
  thing: String,
  role: String,
  sensitive: Bool,
};

// A person, known by the opaque `sub` of the issuer, and linked to the upstream account they
// signed in with. `org` is the tenant (the company) the person belongs to, and `state` is `live`
// or `held` (ADR 0019: an operator holds a person on the console). `grants` is the set of grant
// names the person holds. The asking actor does not send it: `policy` finds it with the action
// "grant.hold" and adds it before it decides any other action.
entity Person in [Account] = {
  org: String,
  state: String,
  grants?: Set<Grant>,
};

// A boundary, such as `dev`.
entity Boundary;

// A client of an issuer. The token's `aud` is exactly one client id, so a client is also the
// resource of a token request. `requires` is the client's declared list of grant names, and `kind`
// is `public`, `confidential` or `exchange`.
entity Client in [Boundary] = {
  kind: String,
  requires: Set<Grant>,
};

// A workload that proved its identity. For a GitHub Actions job the attributes are the claims of
// its verified token; a name the proof does not carry is absent. For a Kubernetes ServiceAccount
// (`verifier` is `k8s-sa-token`) they are the cluster, the namespace and the name of the account, and
// the workload is named `spiffe://<trust domain>/k8s/<cluster>/ns/<namespace>/sa/<name>` (ADR 0022).
entity Workload = {
  verifier: String,
  repository?: String,
  ref?: String,
  workflow?: String,
  environment?: String,
  event?: String,
  ref_type?: String,
  cluster?: String,
  namespace?: String,
  service_account?: String,
};

// Something of the installation that a program gets a short-lived key for, an `InstallationMinterTarget`, such as a bucket (ADR 0107).
entity MintTarget in [Boundary];

// A signing key of a boundary, named by its purpose, such as `release-signing`.
entity SigningKey in [Boundary];

// One log of a project of the boundary, named `<project>/<kind>` such as `sluis/audit`. The
// project is the `AuditLog` document's, and the kind is `audit` or `usage`. A read is decided on
// one log and never on the boundary at large; see "The audit reader" on the policy reference page.
entity AuditLog in [Boundary] = {
  project: String,
  kind: String,
};

// A group of KV stores: a label that a `KvStore` document names, so that one rule covers several stores
// (ADR 0047). It owns nothing.
entity KvGroup;

// A KV store, named as in its `KvStore` document. No tenant owns it. It is in its boundary and in the groups
// that its document names.
entity KvStore in [KvGroup, Boundary];

// A path in a KV store, `<store>/<path>`: a secret or a folder. Each prefix of a path is a node of its own, and a
// node is in the node above it, up to the store. So a rule on `infra/apps` holds for everything below that
// folder, and not for `infra/apps2`.
entity KvNode in [KvNode, KvStore];

// A program that sluis keeps keys for, named as in its `ProgramKeys` document (ADR 0110).
entity Program in [Boundary];

// A key of a program, `<program>.<key>`. `open` and `seal` are the workloads that the document of the program lists for
// this key. The list is the most that anybody has: a rule can only take away.
entity ProgramKey in [Program] = {
  open: Set<Workload>,
  seal: Set<Workload>,
};

// What the asking actor knows about how the person signed in. A name that the upstream did not
// send is absent, which a policy reads as unknown.
type Authentication = {
  acr?: String,
  amr?: Set<String>,
  // Seconds since the person last authenticated for this boundary, counted by the asking actor.
  auth_age?: Long,
  // For `token.exchange`: the client that asks for the exchange. A confidential client that authenticated, or the
  // public client that exchanges its own token (ADR 0022); or the client that asks `signin` for a declared resource
  // (ADR 0021). Absent for `token.issue`.
  requester?: Client,
};

// A person asks `kv` for something in a KV store. There is one action for each kind of access, and a
// rule that names one of them says nothing about the others.
action "kv.read", "kv.metadata.read", "kv.write", "kv.metadata.write", "kv.delete", "kv.undelete", "kv.destroy" appliesTo {
  principal: Person,
  resource: KvNode,
  context: Authentication,
};

// A list is asked on the folder whose names it returns, or on the store for the names at its top.
action "kv.list" appliesTo {
  principal: Person,
  resource: [KvNode, KvStore],
  context: Authentication,
};

// A rewrap seals a whole store under its newest key, so it is asked on the store.
action "kv.rewrap" appliesTo {
  principal: Person,
  resource: KvStore,
  context: Authentication,
};

// A workload asks `programs` to open, or to seal, values with keys of a program (ADR 0093). The question is about one key or
// several, and one that is denied denies all. What the `ProgramKeys` document lists is allowed with no rule at all.
action "program.open", "program.seal" appliesTo {
  principal: Workload,
  resource: ProgramKey,
  context: {},
};

// An operator asks to list, or to end, the browser sign-ins of another person (ADR 0098). The principal is the operator
// and the resource is the other person, named by an upstream account: `policy` is told nothing else about them. Without a
// rule nobody may do either.
action "session.list", "session.end" appliesTo {
  principal: Person,
  resource: Account,
  context: Authentication,
};

// An operator asks to hold another person, or to release them (ADR 0099). The resource is the other person, named as
// above. A rule can give the right to hold to more people than the right to release, and can forbid holding a named
// account. Without a rule nobody may do either.
action "person.hold", "person.release" appliesTo {
  principal: Person,
  resource: Account,
  context: Authentication,
};

// An operator asks who is held, by whom, since when and why (ADR 0099). The answer is about everybody, so the resource
// is the boundary and no account: a rule cannot narrow the list to some persons. Without a rule nobody may.
action "person.holds" appliesTo {
  principal: Person,
  resource: Boundary,
  context: Authentication,
};

// An operator asks who has signed in, with names and e-mail addresses (ADR 0111). The list is about everybody, so the resource
// is the boundary. Without a rule nobody may.
action "person.list" appliesTo {
  principal: Person,
  resource: Boundary,
  context: Authentication,
};

// An operator asks to seal the records of people again after a new generation of a data key (ADR 0115). It works on the
// records of everybody, so the resource is the boundary. Without a rule nobody may.
action "person.rewrap" appliesTo {
  principal: Person,
  resource: Boundary,
  context: Authentication,
};

// An operator asks for the passkeys of another person, or to remove one of them (ADR 0106). The resource is the other
// person, named as above; no rule can name one passkey. Without a rule nobody may do either.
action "person.passkeys", "person.passkey_remove" appliesTo {
  principal: Person,
  resource: Account,
  context: Authentication,
};

// Whether a person holds a grant. The policy files bind accounts to grant names with this action.
action "grant.hold" appliesTo {
  principal: Person,
  resource: Grant,
  context: {},
};

// A person asks for a token for a client, at a code exchange or a refresh.
action "token.issue" appliesTo {
  principal: Person,
  resource: Client,
  context: Authentication,
};

// A person's token is exchanged for a token for a client of a boundary (RFC 8693).
action "token.exchange" appliesTo {
  principal: Person,
  resource: Client,
  context: Authentication,
};

// A server in front of another exchanges an agent's token for a token for the server behind it (ADR 0097). The resource
// is the server behind, and `context.requester` the server in front. It is asked beside `token.exchange`, and both must
// allow. Without a rule that names the pair nobody may.
action "token.exchange_agent" appliesTo {
  principal: Person,
  resource: Client,
  context: Authentication,
};

// A workload asks for a signature by a signing key (ADR 0024). The context is the SHA-384 of the
// content in lower-case hex, and its length in bytes.
action "artifact.sign" appliesTo {
  principal: Workload,
  resource: SigningKey,
  context: {
    content_sha384: String,
    content_length: Long,
  },
};

// A program asks for a short-lived key for a target (ADR 0107). Without a rule that names both nobody gets one.
action "credential.mint" appliesTo {
  principal: Workload,
  resource: MintTarget,
  context: {},
};

// An operator asks to link a template in a boundary. The context names the template and the
// values of its slots, for the delegation policy to judge.
action "policy.link" appliesTo {
  principal: Person,
  resource: Boundary,
  context: {
    template: String,
    principal_account?: Account,
    resource_grant?: Grant,
  },
};
```

## Entity types

The types follow the [actor registry](/reference/actors/) and the [kinds](/reference/kinds/): a type exists when an actor of the core asks about it ([principle 8](/principles/#8-nothing-without-a-consumer)). The asking actor sends the facts as a slice of entities with the request; `policy` reads no item for them.

| Type | What it is | Facts sent by | Id |
|---|---|---|---|
| `Account` | An account of an upstream, named by the pair that links a person: the upstream's declared name and the value of its subject claim ([0019](/decisions/0019-person-and-upstream-link/#linking-an-upstream-account)) | `signin` or `exchange`, from the `UpstreamLink` of the person. As the resource of `session.list`, `session.end`, `person.hold`, `person.release`, `person.passkeys` and `person.passkey_remove` it is the account that the operator named, with the operator's tenant and nothing that says whether it exists | `<upstream>/<claim value>`, such as `workforce/u-1001`; never an e-mail address |
| `Person` | A person who signed in, `in` the `Account` they are linked by | The asker, from the sign-in session and the `Person` item | The opaque subject ([0019](/decisions/0019-person-and-upstream-link/#the-records)) |
| `Grant` | A grant name of the vocabulary, with its scope, thing, role and whether the scope is sensitive | `policy`, from the vocabulary | `<scope>:<thing>:<role>`, such as `dev:example-app:user` ([0020](/decisions/0020-grant-vocabulary-and-token-claims/#grant-names-and-the-vocabulary)), or five segments, such as `devel:shared:keycloak:example-a:act-as`, whose `thing` is `shared:keycloak:example-a` ([0055](/decisions/0055-a-grant-name-is-three-segments-or-five/)) |
| `Client` | A client of an issuer, and the resource of a token request | The asker, from the `InstallationClient` or `TenantClient` it read ([0021](/decisions/0021-clients/#the-client-declaration)) | `<boundary>/<client id>`, such as `dev/example-app` |
| `Boundary` | A boundary, and the place a link is made in | The asker, from the `Boundary` config kind | The boundary's name |
| `Workload` | A workload that proved its identity: in the core a Kubernetes ServiceAccount token (the `k8s-sa-token` verifier, [0069](/decisions/0069-the-k8s-sa-token-verifier-is-in-the-core-and-is-built-with-the-kubernetes-installation/)), and with the GitHub add-on a GitHub Actions job, checked by the `github-oidc` verifier | `exchange`, from the verified proof. For the keys of a program `programs`, and for a key for a target `exchange`, sends the cluster, the namespace and the name, and `policy` makes the id | `<verifier>/<proof subject>`; for the keys of a program and for `credential.mint` the SPIFFE ID, such as `spiffe://dev.local.test/k8s/home/ns/photos/sa/photos` |
| `MintTarget` | A thing that a program can get a short-lived key for, `in` its `Boundary` ([0107](/decisions/0107-storage-keys-for-r2-are-signed-by-sluis-from-one-key-per-service/)) | The asker names it; `policy` knows the targets from the `InstallationMinterTarget` config kind | The target's name, such as `build-cache` |
| `SigningKey` | A signing key of a boundary | `exchange` | The key's purpose, `release-signing` ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-signing-api)) |
| `KvGroup` | A group of KV stores, a label that owns nothing ([below](#kv-stores-and-paths)) | `policy`, from the `KvStore` config kind | The group's name, such as `local` |
| `KvStore` | A KV store, `in` the `Boundary` and the groups its document names | The asker names it; `policy` adds the groups from the `KvStore` config kind | The store's name, such as `dev` |
| `KvNode` | A path in a KV store, a secret or a folder, `in` the node above it and at the top `in` the store | `kv`, from the request | `<store>/<path>`, such as `dev/team/db` |
| `Program` | A program that sluis keeps keys for, `in` the `Boundary` ([below](#keys-of-programs)) | `policy`, from the question | The name of its `ProgramKeys` document, such as `photos` |
| `ProgramKey` | A key of a program, `in` its `Program`, with the workloads that may `open` and `seal` with it | The asker names it; `policy` fills `open` and `seal` from the `ProgramKeys` config kind | `<program>.<key>`, such as `photos.root` |
| `AuditLog` | One log of a project of the boundary, `in` the `Boundary`, with its `project` and its `kind` (`audit` or `usage`). Built today for the audit reader of this repository; it leaves sluis's schema when the reader moves ([below](#the-audit-reader)) | `reader`, from the `AuditLog` config kind | `<project>/<kind>`, such as `sluis/audit` |

- **A person is named by an account, because an operator cannot know a subject.** The subject is 128 random bits assigned at the first sign-in, so a binding or a link written before it names the account that will be linked. A binding never names an e-mail address, which does not identify ([0019](/decisions/0019-person-and-upstream-link/#what-policy-sees)).
- **`org` is the tenant the person belongs to,** the tenant of the client the person signs in to ([0019](/decisions/0019-person-and-upstream-link/#the-records)). The upstream's organisation id is not copied into `org`: the asker reads `org` from the person's item, and no policy document sets it. `Account.org` is, in the same way, the tenant of the sign-in that linked the account; a config `Upstream` names no tenant.
- **`state` is `live` or `held` in the first version.** An operator's `PersonHold` is a tightening that takes effect at once; `signin` computes the state and sends it, and the first `forbid` of the example refuses a person who is not live. Lifting a hold gives back only what the policy grants. The states `suspended` and `left` join with the directory at parity ([0019](/decisions/0019-person-and-upstream-link/#states)).
- **A client's id carries its boundary.** Client ids are unique per issuer, not across issuers ([0017](/decisions/0017-identity-and-sign-in/#audiences)), and a Cedar entity id must be unique, so `dev/example-app` and `prod/example-app` are two entities. A `Client` is `in` its `Boundary`, so a policy can say "any client of `dev`". `Client.requires` is the client's declared `requires`, a set of `Grant`.
- **`Workload` attributes are the verified claims of the proof.** For a GitHub Actions job they are the repository, the ref (`ref`), the kind of ref (`ref_type`, `branch` or `tag`), the workflow, the environment and the event that started the job (`event`, GitHub's `event_name`), such as `push`, `pull_request` or `pull_request_target` ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-signing-api)); a name the proof does not carry is absent, never an empty string, and a policy tests `has` before it reads. GitHub puts `event_name` in every token, so `exchange` refuses a `github-oidc` proof without one.
- **A pull request, and the events that can run its code, cannot sign, whatever the policy says.** The built-in layer has a `forbid` of `artifact.sign` (`builtin-workload-pull-request-no-sign`) that no operator policy can lift. It refuses a workload whose `ref` begins `refs/pull/`, whose `event` begins `pull_request` (`pull_request`, `pull_request_review`, `pull_request_review_comment` and `pull_request_target`), whose `event` is `issue_comment`, `workflow_run` or `merge_group`, or that comes from the `github-oidc` verifier with no `event`. A pull request runs the files it proposes, so a rule that names only the repository would let its author sign (REQ-WORKLOAD-007). `pull_request_target` runs in the base repository with its secrets and its ref is the base branch, but it checks out and runs what the author controls, so it is refused too. A workload that another verifier proves, with neither a `ref` nor an `event`, is not caught: its permit is the operator's.
- **Three more events are refused (decided 2026-11-06), and a pin on a branch protects nothing.** An `issue_comment` or `workflow_run` run executes on the default branch and can still run code that a pull request proposes (a comment, or a workflow that a pull request triggered). A `merge_group` run holds the changes of the pull requests in the queue. The guard refuses all three by default, by exact match, so a release signs from a `push` to a tag. The guard looks at the `ref` and the `event` and at nothing else, so a permit of `artifact.sign` should still name the `event` it accepts (for a release, `push`). A pin of `ref like "refs/heads/*"` protects nothing against a person with write access to the repository: they can push a branch of that name, so a permit that is meant to stop them pins a tag, an `environment` with required reviewers and one reviewed workflow.

### KV stores and paths

The key-value stores of an installation ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/)) are decided by path:

- **A rule on a folder holds for everything below it.** Every prefix of a path is a node, so `dev/team/db` is in `dev/team`, and that is in the store `dev`. A rule with `resource in KvNode::"dev/team"` covers the paths that exist and those that come later. It goes by whole segments: `dev/team2` is not in `dev/team`. A path is case-sensitive.
- **A rule on a group holds for every store whose `KvStore` document names the group.** `policy` reads those documents itself, as it reads the vocabulary, so the asker cannot say which groups a store is in. The stores and their groups are part of the digest.
- **With no KV rule, nothing is allowed.** The built-in layer opens no store.
- **A store that no `KvStore` document declares is denied,** also when a rule covers every store. The answer is the one that a store without a rule gets. Only the audit record tells the two apart, with the status code `unknown_store`.
- **A KV name in a rule must be one a request can have.** `KvNode::"dev/team/"` would never match, and a `forbid` that never matches forbids nothing, so `policy` refuses the set and names the rule.
- **A rule names only stores and groups that a `KvStore` document declares.** A misspelt name would never match either. store@ holds the whole config set, so store@ refuses it, and `sluis config check` before it: the refusal names the rule and the name ([REQ-KV-040](/requirements/kv/#REQ-KV-040)). The store of a path in `KvNode::"dev/team"` counts too. So a store that goes takes the rules that name it with it, in the same change of the configuration.
- **No tenant owns a store.** The tenant of the question is the tenant of the person who asks, and another one is refused.
- **What a person holds comes from the access token.** `kv` has the person's token for the audience `kv` and not their accounts, so it sends the grant names of the token's `groups`, which `policy` found when the token was issued. A role that is taken away, or a hold on the person, works in KV when the token ends.
- **Write a KV rule on a role or on every person, not on an `Account`.** A `permit` that names an account gives nothing here. A `forbid` that names one could be about the person who asks, and `policy` cannot tell, so while one covers KV, `policy` denies every such question; the audit record has the status code `account_rule`.

### Keys of programs

sluis keeps keys for other programs, and a Kubernetes ServiceAccount asks for them ([0093](/decisions/0093-sluis-keeps-keys-for-other-programs-behind-atooms-seal-contract-and-signs-nothing-for-them/), [0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/)). The actor `programs` answers it ([Keys for a program](/integrations/program-keys/)), and `policy` decides.

- **The document of the program is the list, and the list is the most that anybody has.** A `ProgramKeys` document says which ServiceAccount may open and which may seal with which key ([Config documents](/reference/signed-config/#keys-for-programs)). `policy` reads it itself, and it is part of the digest.
- **No rule is needed.** What the document lists is allowed by the built-in layer (`builtin-program-key-listed`).
- **A rule can only take away.** What the document does not list is denied by a `forbid` of the built-in layer (`builtin-program-key-unlisted`), also for a `permit (principal, action, resource)` ([REQ-KEYS-320](/requirements/keys/#REQ-KEYS-320)). A `forbid` of an operator narrows further, as `photos-keeper-never-opens-root` does [in the example](#a-worked-example).
- **The workload has one name,** its SPIFFE ID `spiffe://<trust domain>/k8s/<cluster>/ns/<namespace>/sa/<name>`. `policy` makes it of the facts in the question and the `trust_domain` of the `Boundary`. A rule may name the workload, or read `principal.cluster`, `principal.namespace` and `principal.service_account`, each after a test with `has`. The `verifier` is `k8s-sa-token`.
- **All or nothing.** A question names 1 to 64 keys, each once. One key that is denied denies the question, and the reasons are those of the keys that were denied.
- **A name in a rule must be one that is declared.** `policy` refuses a `Program` or a `ProgramKey` that no configuration can have, and store@ and `sluis config check` refuse one that no `ProgramKeys` document declares, as for KV.
- **No tenant owns a key of a program.** A question with a tenant is refused.

This rule of the example keeps one ServiceAccount from one key:

```text
@id("photos-keeper-never-opens-root")
forbid (
  principal == Workload::"spiffe://dev.local.test/k8s/home/ns/photos/sa/photos-keeper",
  action == Action::"program.open",
  resource == ProgramKey::"photos.root"
);
```

### What comes with parity

Each of these is added by the record or pull request that first asks about it, and is compatible with version 1:

| Added | By | Because |
|---|---|---|
| `Group`, and a binding that names a directory group | Directory sync ([#805](https://github.com/truvity/sluis/issues/805)) | The core reads no directory; internal groups are accounts ([0019](/decisions/0019-person-and-upstream-link/#what-policy-sees)) |
| `Target`, and the batch membership method | Reconcilers ([#1220](https://github.com/truvity/sluis/issues/1220)) | A directory adapter asks which people a connection's groups put in a target ([0026](/decisions/0026-reconcilers/#the-desired-state)) |
| `Host` and the action `cert.issue` | Host enrolment ([0022](/decisions/0022-workload-identity-and-host-enrolment/)) | Their first asker is `exchange` with a host proof |
| `Workload` as the principal of the KV actions | Workloads reading KV ([#798](https://github.com/truvity/sluis/issues/798)) | The first step of KV is for staff and has no workload login ([0081](/decisions/0081-sluis-kv-speaks-a-contract-of-its-own-and-the-vault-subset-is-for-external-secrets/)) |
| `Resource` | Declared resources ([#979](https://github.com/truvity/sluis/issues/979)) | A resource is a declared URL with its own `requires` ([0021](/decisions/0021-clients/#resources)) |
| Attributes for the claims of a token | The per-audience claim override ([#788](https://github.com/truvity/sluis/issues/788)) | The first version issues the fixed set of [0020](/decisions/0020-grant-vocabulary-and-token-claims/#the-claims-of-a-token) |

## Actions

| Action | Principal | Resource | Asked by | Meaning |
|---|---|---|---|---|
| `grant.hold` | `Person` | `Grant` | `policy`, for itself | Whether this person holds this grant name. The bindings of the policy documents are written on this action |
| `token.issue` | `Person` | `Client` | `signin` | Whether this person may have a token for this client, at a code exchange or a refresh |
| `token.exchange` | `Person` | `Client` | `exchange`, `signin` | Whether this person's token may become a token for this client, as when `sluis login` exchanges the token of the front issuer at a boundary. `signin` asks it, always with the requester, for the access token of a declared resource |
| `token.exchange_agent` | `Person` | `Client` | `exchange` | Whether the requester, a server in front of an agent, may get a token for this client, a server behind it ([0097](/decisions/0097-a-token-names-the-agent-beside-the-person/#the-second-server)). Asked beside `token.exchange`, and both must allow. The requester is required. No rule permits it until one names a pair, as `example-db-agents-to-example-behind` [in the example](#a-worked-example) |
| `credential.mint` | `Workload` | `MintTarget` | `exchange` | Whether this program may have a short-lived key for this target ([0107](/decisions/0107-storage-keys-for-r2-are-signed-by-sluis-from-one-key-per-service/), [Keys for R2](/integrations/cloudflare/#keys-for-buckets-of-r2)). A rule names the program by `cluster`, `namespace` and `service_account`, and `policy` alone makes its SPIFFE ID. A target that no `InstallationMinterTarget` document declares is denied under every rule, and a rule that names one does not load. Where there is a target, a `permit` that leaves the action open and has room for a `Workload` and a `MintTarget` does not load either: a rule that gives keys names `credential.mint`. A rule that does not name `principal.cluster` holds for the same service account name of every trusted cluster. The grant is for the adapter that makes the key and holds the one target and no other right |
| `artifact.sign` | `Workload` | `SigningKey` | `exchange` | Whether this workload may have this key sign this content ([0024](/decisions/0024-root-custody-and-the-signing-api/#the-signing-api)) |
| `audit.read` | `Actor` or `Person` | `AuditLog` | `reader` | Whether this reader may have a grant to open this tenant's evidence in this log of this project. Built today; see [the audit reader](#the-audit-reader) |
| `kv.read`, `kv.metadata.read`, `kv.write`, `kv.metadata.write`, `kv.delete`, `kv.undelete`, `kv.destroy` | `Person` | `KvNode` | `kv` | Whether this person may do this with this secret ([above](#kv-stores-and-paths)) |
| `kv.list` | `Person` | `KvNode` or `KvStore` | `kv` | Whether this person may see the names in this folder, or at the top of this store |
| `kv.rewrap` | `Person` | `KvStore` | `kv` | Whether this person may have a whole store sealed again under its newest key |
| `program.open`, `program.seal` | `Workload` | `ProgramKey` | `programs` | Whether this ServiceAccount may open, or seal, with these keys of a program ([above](#keys-of-programs)) |
| `session.list`, `session.end` | `Person` (the one who asks) | `Account` | `session` | Whether this person may list, or end, the browser sign-ins and agent sessions of the person behind this account ([0098](/decisions/0098-an-operator-ends-a-persons-sign-ins-as-a-signed-in-person-whom-policy-allows/), [0100](/decisions/0100-a-person-allows-an-agent-on-a-page-of-its-own-and-a-hold-ends-it/)). The context says how old the asker's sign-in is. The asker's grants are those of their own accounts, whoever the other person is. `session.list` also covers [which programs were told](/reference/cli/#which-programs-were-told) that a session of the person ended ([0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/)) |
| `person.hold`, `person.release` | `Person` (the one who asks) | `Account` | `session` | Whether this person may hold, or release, the person behind this account ([0099](/decisions/0099-an-operator-holds-and-releases-a-person-with-the-command-line/)). The context says how old the asker's sign-in is. A rule can give the right to hold to more people than the right to release, and can forbid holding a named account. The grant of a hold is handed out even when its audit record cannot be written; every other action is then refused |
| `person.holds` | `Person` (the one who asks) | `Boundary` | `session` | Whether this person may read who is held, by whom and why. The list is about everybody, so no rule can narrow it to some persons |
| `person.list` | `Person` (the one who asks) | `Boundary` | `session` | Whether this person may read who has signed in, with names and e-mail addresses ([0111](/decisions/0111-a-small-console-shows-the-people-and-ends-access/)). The list is about everybody, as that of `person.holds`, and neither action gives the other. The console's look at one person by account is the same question, and `policy` is not told whom it is about |
| `person.rewrap` | `Person` (the one who asks) | `Boundary` | `session` | Whether this person may have the records of people sealed again under the newest generation of their data keys ([0115](/decisions/0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones/#who-re-seals)). It shows nobody anything. The grant lists and updates, and `store@` takes it for the kinds of those records alone |
| `person.passkeys`, `person.passkey_remove` | `Person` (the one who asks) | `Account` | `session` | Whether this person may list the passkeys of the person behind this account, or remove one ([0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/)). No rule can name one passkey. The grant of a removal deletes passkeys and nothing else: `store@` refuses it for any other kind. Nobody can remove their own with a token, whatever a rule says. The end of the sign-ins that follows a removal is `session.end`, a question of its own |
| `policy.link` | `Person` (the one who asks) | `Boundary` | `exchange`, for a write that `console` routed | Whether this person may link this template, with these slot values, in this boundary |

There is no separate action for step-up. A request that needs a fresher or stronger authentication is denied by a policy that says so ([below](#step-up)), which keeps the one question "may this person have this token" in one place.

### Root on a node

One question is not in the schema, because no policy file has a say in it: root on a node holds a person, releases one, reads who is held, or ends the sign-ins and agent sessions of a person ([0105](/decisions/0105-root-on-a-node-can-hold-a-person-without-a-sign-in/)), or lists the passkeys of a person and removes one ([0106](/decisions/0106-an-operator-takes-one-passkey-of-a-person-away/)), or reads which programs were told that a session of a person ended ([0108](/decisions/0108-an-operator-sees-which-programs-were-told-that-a-sign-in-ended/)). It is the way in when the only operator's account is stolen.

- **`policy` allows it whatever the files say.** No rule grants it, and a `forbid` for everybody does not take it away. The reason of the decision is `builtin-node-root`, in the built-in layer.
- **Only `session` may ask,** and only for `person.hold`, `person.release`, `person.holds`, `person.passkeys`, `person.passkey_remove`, `session.list` and `session.end`. Any other actor or action is refused. `session` asks for `session.list` for the told programs alone: it does not list a person's sign-ins to root.
- **The principal is `NodeRoot`, with the name of the node.** A question that also names a person, a context, a client or an actor is refused, so root and a signed-in operator are never one caller.
- **The grant is that of an operator** for the same action: the same kinds, verbs and lifetime.
- **`policy` must run.** A `policy` that cannot start, for example because its files do not load, answers nobody.

### The audit reader

audit decides who may read its logs with the shared Cedar library and its own schema, not with this actor ([audit 0013](https://github.com/truvity/audit/blob/master/docs/decisions/0013-access.md), [0007](/decisions/0007-policy-and-sealed-grants/#cedar-in-a-rust-actor)). The entity `AuditLog` and the action `audit.read` are what the audit reader of this repository still asks `policy` today, and the example installation binds them. They leave sluis's schema when the reader moves to audit (planned); a grant of sluis can then be one input to audit's decision.

## Context

The context of `token.issue`, `token.exchange` and the KV actions is the same record, `Authentication`:

| Name | Type | Meaning |
|---|---|---|
| `acr` | `String` | The authentication class reference of the person's latest authentication, as the upstream or sluis states it |
| `amr` | `Set<String>` | The methods used, with the values of RFC 8176 (`pwd`, `mfa`, `hwk`) |
| `auth_age` | `Long` | Seconds since the person last authenticated for this boundary, counted by the asker from the sign-in session's `auth_time` |
| `requester` | `Client` | `token.exchange` and `token.exchange_agent` only. For `token.exchange_agent` it is the server in front, and it is always there. For `token.exchange` it is the client that asks for the exchange, which is a confidential client that authenticated, the public client exchanging its own token, or the client that asks `signin` for a declared resource ([ADR 0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)). A policy limits what a requester may get, as in `exchange-confidential-for-itself` |

- **An absent name is unknown.** An upstream such as Dex sends no `acr`, `amr` or `auth_time` ([ADR 0011](/decisions/0011-runtimes-and-installations/#the-local-installation)), and sluis never fills one in ([ADR 0020](/decisions/0020-grant-vocabulary-and-token-claims/#the-claims-of-a-token)). The asker leaves the names out, and a policy tests `context has amr` before it reads `context.amr` and treats absence as "not shown": a rule that requires multi-factor authentication is then not met.
- **`policy` has no clock.** The asker counts `auth_age`, so a request and its answer are the same on any day, which is what makes the vectors below repeatable ([principle 6](/principles/#6-generic-products-joined-by-a-contract)).
- **The values of `acr` are the installation's.** The example uses `urn:example:acr:mfa`.

`artifact.sign` carries `content_sha384`, the SHA-384 of the content in lower-case hex, and `content_length`. `grant.hold`, `program.open` and `program.seal` have no context. `policy.link` carries `template`, the template's id, and the slot values that the template has: `principal_account` for a `?principal` slot and `resource_grant` for a `?resource` slot. It holds what the delegation policy needs to judge the link, and nothing else.


## How a person's grants are found

[0020](/decisions/0020-grant-vocabulary-and-token-claims/#grant-names-and-the-vocabulary) has grant names, not groups, as what a person holds, and `policy` is where facts become grant names. `policy` decides a request about a person in two steps:

1. **Find the grant names.** For every grant name of the vocabulary, `policy` asks `grant.hold` for the person, with the bindings and links of the effective policy set as they stand. It then adds every grant name that a held role implies, by the ladder of the vocabulary, on the same scope and thing, and puts the full set into `Person.grants`.
2. **Decide the action** with the person's grant names in the entity. The standard rule `principal has grants && resource.requires.containsAny(principal.grants)` is the Cedar form of "at least one required grant name".

- **The answer carries the full set** of held grant names, so that the asker narrows the `groups` claim to the audience's `<scope>:<thing>` pairs ([0020](/decisions/0020-grant-vocabulary-and-token-claims/#the-claims-of-a-token)); admission was decided on the full set.
- **A sensitive grant name is held only by a binding that names it in full.** A grant name of a sensitive scope counts as held only when a determining policy has that grant name as its resource, `resource == Grant::"prod:example-app:admin"`; `policy` reads the scope of the determining policies for this ([REQ-POLICY-011](/requirements/policy/#REQ-POLICY-011)). A wildcard written as a condition on `resource.scope` or `resource.role` can give any other grant name, and Cedar alone would give it a sensitive one too.
- **The loader tries each binding.** It evaluates every static policy on `grant.hold` for a probe person of the account the policy names against every grant name of the vocabulary, and refuses a policy that no grant name satisfies ("a wildcard that expands to nothing", [REQ-POLICY-012](/requirements/policy/#REQ-POLICY-012)) and one that satisfies several roles of one scope and thing at once (a wildcard in the role position). A grant name that is not in the vocabulary, as a `Grant::"…"` in a policy document, is refused when the snapshot loads, with the path ([REQ-POLICY-010](/requirements/policy/#REQ-POLICY-010)).
- **The vocabulary is a config document of the boundary,** the kind `GrantVocabulary`; its shape is [below](#the-grant-vocabulary). `policy` builds the `Grant` entities from it: one for every scope, thing and role the document declares, with `sensitive` taken from the scope.

## What a decision holds

`policy`'s contract is a ConnectRPC service like the others ([Contracts and errors](/reference/contracts/)). It has two methods: the decision, whose request and answer are below, and a [batch membership method](#the-batch-membership-method) for directory adapters. The request and answer of a decision carry:

| In the request | |
|---|---|
| The question | The principal, action and resource as entity ids, the tenant the question is about, and the context. For a KV action the store and the path take the place of the resource. For the keys of a program the keys do, and there is no tenant |
| The facts | The slice of entities the question needs: the person with the account, the client with its `requires`, the boundary, or the workload and the key. For the keys of a program: the cluster, the namespace and the name of the ServiceAccount |

| In the answer | |
|---|---|
| The decision | `allow` or `deny`. A policy that errors counts as no permit; a request that does not fit the schema is refused, not decided |
| The reasons | The ids of the determining policies, each with its annotations and the layer it came from |
| The grant names | For a person: the full set of held grant names, after the ladder |
| The digest | The digest of the effective policy set, the vocabulary, the KV stores with their groups, the `ProgramKeys` documents, the trust domain and the schema version, for the audit record |
| The store and the path | For a KV action: what was decided on, for the audit record of `kv` |
| The workload | For the keys of a program: the SPIFFE ID that was decided on, for the audit record of `programs` |
| The sealed grant | On `allow` only: the sealed grant, sealed by key@ under the boundary's `grant` data key ([0007](/decisions/0007-policy-and-sealed-grants/#sealed-grants)). The grant of a KV action names the store that was decided on and no tenant ([0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/#storage-and-encryption)); an action that only reads gets no `seal` in it. The grant for the keys of a program names exactly the keys asked for, allows to open or to seal and not both, reaches no kind of the store, and ends after at most 60 seconds |

The `proto/` file is written with the first code. Every decision is audited with its reasons and the digest.

### The batch membership method

A directory adapter asks for the members of the targets its directory feeds, once per connection after each refresh ([0026](/decisions/0026-reconcilers/#the-desired-state)). It is the one place where `policy` answers about many subjects at once.

| In the request | |
|---|---|
| The connection | The directory connection and its tenant; policy reads the targets' ReconcileTarget itself |
| The facts | The directory groups and memberships of the connection that the adapter read, each with its age, as a slice of entities. The adapter counts the age; `policy` has no clock |

| In the answer | |
|---|---|
| The members | For each target, named with the tenant that owns its container, the vendor identifiers of the people the connection's groups are to put in it, as opaque references |
| The missing declarations | For each target that is owned by another company, whether the connection's company allows its group to be provisioned there; a target without the allowance is listed and gets no member |
| The reasons and the digest | As for a decision |
| The sealed grant | For each owner's tenant of a target both sides declared, the grant for writing its part, an empty part included |
| Withdrawn | Set on every member when the connection's tenant is `erasing`, so that the adapter writes each part as a withdrawal ([0026](/decisions/0026-reconcilers/#when-a-source-tenant-exits)) |

- **The answer is the decision, and the adapter only writes it.** The adapter adds, removes and reorders no member ([0025](/decisions/0025-integrations/#the-rule)).
- **A fact that has passed its `max_age` is stale,** and a target whose answer rests on it is listed as such, so that the adapter writes no part for it.


### Policy ids and annotations

- **Every policy and template carries an `@id`.** The id is stable and appears in the reasons, the audit record and the tests. A policy with no `@id`, or a repeated one, is refused at load.
- **The only annotation sluis reads is `@step_up`,** on a `forbid`. Other annotations are carried in the reasons and ignored.

## Step-up

[ADR 0017](/decisions/0017-identity-and-sign-in/#step-up) has `policy` decide which clients need multi-factor authentication and how fresh it must be, and the asker answer with RFC 9470. The two meet in an annotation:

- **A `forbid` that expresses a step-up rule carries `@step_up("acr_values=<values> max_age=<seconds>")`,** the values RFC 9470 puts in `insufficient_user_authentication`. The values must also be listed in the Boundary document's `acr_values_supported`: `signin` enforces `acr_values` against that list alone and ignores a value it does not list, Discovery shows the list the `entry` instance has read, which can lag the `signin` that enforces it by the 5 seconds of its cache. A step-up rule for an unlisted value would send the client back with a request that nothing holds to its level, so store@ and `sluis config check` refuse the set ([REQ-AUTHN-009](/requirements/authn/#REQ-AUTHN-009); [Signed config](/reference/signed-config/#the-snapshot)).
- **When the determining policies of a `deny` include one with `@step_up`,** `signin` answers `insufficient_user_authentication` with those values and the person signs in again. When there is none, the answer is a plain refusal, and it looks the same for an unknown and a refused client ([Contracts and errors](/reference/contracts/#oauth-and-openid-connect-endpoints)).
- **A rule is written with `unless`:** the `forbid` applies unless the context shows what is asked for. Unknown context therefore forbids, and the person is asked to step up.
- **A KV path or folder can need a recent sign-in** in the same way ([REQ-KV-036](/requirements/kv/#REQ-KV-036)): a `forbid` on the `KvNode`, `unless { context has auth_age && context.auth_age <= 300 }`, as `kv-restricted-fresh` in the example. A store has no setting for it. The annotation is in the answer, for `kv` to say what is missing.


## Template links

A template is policy declared in a `Policy` document, with `?principal` and `?resource` slots. A **link** gives the slots values and so makes a policy. Links are how a tenant, an operator and a product change policy at run time without a review of new logic: the logic is in the template, which a reviewer has seen ([0007](/decisions/0007-policy-and-sealed-grants/#template-links)). In the first version the templates bind an account to a grant name, or revoke a grant name from an account.

### Which layer a link is in

| Link | Kind | Class | Lasts | Written by |
|---|---|---|---|---|
| A template linked inside the tenant | `PolicyLink` | Durable, tenant layer | Until it is removed | `exchange` |
| A predefined policy that only forbids | `PredefinedPolicyLink` | Durable, operator layer | Until it is removed | `exchange` |
| A predefined policy that grants beyond config, such as break-glass | `PredefinedPolicyLinkTemporary` | Temp, operator layer | 1 hour by default, 24 hours at most | `exchange` |

- **A link inside a template is not a loosening.** The template is config's grant to the tenant layer, so a link within it is within the bound of the layer below and is durable, with no expiry ([0004](/decisions/0004-the-data-model/#what-a-loosening-is)).
- **The kind decides which write is a loosening.** The durable `PredefinedPolicyLink` accepts only a predefined policy that tightens, and only the temp kind accepts one that loosens ([0007](/decisions/0007-policy-and-sealed-grants/#template-links)). The store checks the kind and the policy named, and that the template exists in config.
- **A tightening takes effect on the next decision and lasts.** A template whose effect is `forbid` can only narrow what is permitted; the console offers those for "revoke a grant". Suspending a person is not a link: it is a `PersonHold`, which `signin` writes and sends as `state`.

### Making a link

1. A tenant admin or an operator asks the console for a link: a template id and the slot values. A product acting for its tenant makes the same request through its API.
2. `console` routes the write to the actor that owns the kind, which is `exchange` ([0027](/decisions/0027-the-console/#writes)).
3. `exchange` asks `policy` the question `policy.link`, with the person as principal, the boundary as resource and the template and slot values as context. A `deny` ends it.
4. On `allow`, `exchange` writes the link under a grant sealed for the tenant, and the audit record names who asked, the template, the slot values and the delegation policy that permitted it.

- **The delegation policy is Cedar too.** It is a set of ordinary policies in the `Policy` document, on the action `policy.link`. A template with no delegation policy cannot be linked by anyone, and a stolen session is bounded by it.
- **A link has** an id, the template id, the slot values as entity ids, who made it and when. A link made twice with the same template and slot values is one link.

### How links reach `policy`

- **`policy` reads the effective policy set,** `EffectivePolicySet(boundary, tenant)`, through the store: the four layers composed by union with Cedar forbid-wins, each part with the version it came from ([0004](/decisions/0004-the-data-model/#layered-and-linked-kinds)). The links are part of it. `policy` recompiles when the set changes, by watch, or by a re-read with an ETag on Lambda ([0005](https://github.com/opwerm/atoom/blob/master/store/docs/store-port.md)).
- **The request names the tenant,** and the asker sends only facts. `policy` links the templates in memory, validates the result, and evaluates. The digest of the set is in the audit record.
- **A link that cannot be applied denies the request.** An unknown template, a slot of the wrong type or a grant name the vocabulary no longer has means the layers have drifted, and ignoring the link could drop a `forbid`. The store refuses the write of such a link, and it refuses a config snapshot that removes a template a link names ([0005](/decisions/0005-the-store/#configuration-loading)), so the denial is the last line. It is audited with the link id.

### The grants of one tenant

A company is a tenant: its accounts and its grant names carry its `org`, and its administrators may bind accounts of their own `org` to grant names in their own scope, with no review of the operator's and no change to the policy documents. The delegation policy of the example below does this in one policy; the vectors show what it allows and what it refuses. In the example a company's scope has the company's name, which is the convention the delegation policy states ([0020](/decisions/0020-grant-vocabulary-and-token-claims/#grant-names-and-the-vocabulary): a scope is an environment, a company or `all`).

## The grant vocabulary

A grant name is `<scope>:<thing>:<role>`, or `<scope>:<vendor>:<project>:<customer>:<role>` ([0055](/decisions/0055-a-grant-name-is-three-segments-or-five/)), and every grant name a policy, a client or a token can name is declared in one document, the **vocabulary** ([0020](/decisions/0020-grant-vocabulary-and-token-claims/#grant-names-and-the-vocabulary)). It is the config kind `GrantVocabulary`: Fixed, written by the publishing pipeline, and read by `policy`, `exchange`, `signin`, `signer` and the console. This section fixes its shape for the core, schema v1. How grant names are found, bound and checked at run time is above.

Schema v1 has only the keys that code of the core reads ([principle 8](/principles/#8-nothing-without-a-consumer)). Adding a key or a value is compatible; removing or changing one is a new schema version beside v1.

### Format

- **The document is YAML read by the strict profile of the bootstrap file:** one document, plain JSON data, no anchors, aliases, merge keys, tags or duplicate keys ([Bootstrap file](/reference/bootstrap-file/#format)). It is a plain document like the others ([Config documents](/reference/signed-config/)). Unlike the other config kinds it is not JSON in the Protobuf mapping: the state block serves it as it is, one opaque item, and `policy` parses it ([0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/)).
- **The schema is the JSON Schema generated from the Protobuf message,** with the `$id` `https://sluis.id/schema/vocabulary/v1/vocabulary.schema.json`, embedded in `policy` and in the `sluis` command ([0004](/decisions/0004-the-data-model/#schemas-are-protobuf)). `unevaluatedProperties: false` is on every object, so an unknown key is an error that names its path. An error never shows a value. `$schema` may name the `$id`, for editors; a document that names another `$id` is refused.
- **Names.** A scope and a role are each 1 to 64 characters of ASCII letters, digits, `-` and `_`, as in a grant name. A thing is one such name, or exactly three joined by `:`, `<vendor>:<project>:<customer>` ([0055](/decisions/0055-a-grant-name-is-three-segments-or-five/)). A grant name is therefore three segments or five: the scope is the first, the role the last, and the thing is what lies between. `*` is in no name, and the colon is in none but a thing of three words, so a name cannot be split wrongly and a wildcard cannot be a name; a thing of two words or of four is refused, so a grant name of four segments or six never loads.

### Keys

| Key | Required | Meaning |
|---|---|---|
| `$schema` | no | The schema `$id`, for editors |
| `scopes` | yes | A mapping from a scope's name to its declaration. At least one |
| `things` | yes | A mapping from a thing's name to its declaration. At least one |

#### `scopes`

A scope is an environment, a company or `all` ([0020](/decisions/0020-grant-vocabulary-and-token-claims/#grant-names-and-the-vocabulary)). The document does not say which; a scope named like a boundary or a tenant means that boundary or tenant by convention, which is how the delegation policy of [The grants of one tenant](#the-grants-of-one-tenant) reads a company's scope. This is the convention of the core; at the parity milestone the delegation policy reads a tenant-to-scope list that config declares, and a scope that only shares a tenant's name is not claimed by it ([ADR 0007](/decisions/0007-policy-and-sealed-grants/#template-links), [REQ-POLICY-022](/requirements/policy/#REQ-POLICY-022)). `all` is an ordinary name with no meaning of its own: `all:x:admin` is a grant name like any other, and never implies `dev:x:admin`.

| Field | Required | Meaning |
|---|---|---|
| `sensitive` | no | `true` for a sensitive scope. Default `false`. A wildcard never reaches a sensitive scope: a grant name of it counts as held only when a policy names that grant name in full ([How a person's grants are found](#how-a-persons-grants-are-found)) |

A scope with no field is written `{}`.

#### `things`

A thing is a system, a project or an application. A project of a vendor and a customer is a thing of three words, written as a plain key with its colons (`shared:keycloak:example-a:`), and its grant names have five segments, such as `devel:shared:keycloak:example-a:act-as`. A thing of three words and a thing of one are different things: neither implies the other.

| Field | Required | Meaning |
|---|---|---|
| `roles` | yes | A mapping from a role's name to its declaration. At least one. The ladder of the thing |

#### A role

A role is written in one of two forms.

- **The short form is a list of role names,** the roles it implies: `admin: [operator]` means that holding `admin` holds `operator` too, transitively, on the same scope and the same thing. An empty list, `user: []`, implies nothing.
- **The long form is a mapping** when the role exists in some scopes only:

  | Field | Required | Meaning |
  |---|---|---|
  | `implies` | no | The same list as the short form. Default empty |
  | `scopes` | no | The scopes the role exists in. At least one, each declared in `scopes`. Default: every declared scope |

The two forms mean the same when the long form leaves `scopes` out, and the document may mix them.

### What the document declares

The grant names of an installation are the combinations the document lists: for every thing, every role of it, and every scope the role exists in, the grant name `<scope>:<thing>:<role>`, which has five segments when the thing has three words. `policy` builds one `Grant` entity for each, with its `scope`, `thing`, `role` and `sensitive` ([Entity types](#entity-types)), and finds the held grant names of a person by that set. A name that is not among them is not a grant name: a policy document, a client's `requires`, a binding or a link that names one is refused when the snapshot loads.

A role ladder is explicit. It never inherits across scopes: the roles a role implies are the ones of the same scope and thing. Implication is transitive, and the held set a token is narrowed from has the whole ladder expanded ([0020](/decisions/0020-grant-vocabulary-and-token-claims/#the-claims-of-a-token)).

A role that exists in some scopes only is written in the long form:

```yaml
# Example: a role only some scopes have
scopes:
  dev: {}
  prod: { sensitive: true }
things:
  deploy:
    roles:
      viewer: []
      releaser: { implies: [viewer], scopes: [dev, prod] }
      debugger: { implies: [viewer], scopes: [dev] }   # no debugger in prod
```

### What the vocabulary checks

Beyond the schema, which cannot state these rules:

- every role a role `implies` is a role of the same thing, and not the role itself;
- the ladder of a thing has no cycle;
- every scope a role names in `scopes` is declared, and none is repeated;
- a role exists in no scope its implied roles do not exist in: the scopes of a role are within the scopes of every role it implies, because holding the role holds those too;
- every grant name that a policy document, a client's `requires`, a binding or a link uses is a grant name the document declares ([What `sluis config check` checks](#what-sluis-config-check-checks)).

An error names the path in the document and never the value. The repository check `just check-installations` runs all of this on every example installation under `tests/installations/`: the document's shape, the rules above, and every grant name in the Cedar policy files and links beside it.

### The example vocabulary

The local installation's vocabulary is [`tests/installations/local/policy/vocabulary.yaml`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/tests/installations/local/policy/vocabulary.yaml). It declares four things: `example-app` and `kv`, the key-value stores, each with a ladder of three roles, the first in three scopes, one of them sensitive, and the second in the scope `dev` only; `sessions`, the sign-ins of other people, with one role in the scope `dev`; and `persons`, holding and releasing them, with two roles in the scope `dev`. The test vectors below run against it. This copy is checked against that file (`just check-examples`).

<!-- example: tests/installations/local/policy/vocabulary.yaml -->
```yaml
# The grant vocabulary of the local installation (ADR 0020). Schema v1:
# https://sluis.id/reference/policy/#the-grant-vocabulary
#
# A grant is <scope>:<thing>:<role>. Every scope has every thing, and every role of a thing exists
# in every scope unless the role names its `scopes`. A role implies the roles listed under it, on
# the same scope and thing.
$schema: https://sluis.id/schema/vocabulary/v1/vocabulary.schema.json

scopes:
  dev: {}                   # an environment
  acme: {}                  # a company
  prod: { sensitive: true } # named in full or not granted; a wildcard never reaches it

things:
  example-app:
    roles:
      user: []
      operator: [user]
      admin: [operator]
  kv:                       # the key-value stores of the group `local`, in the scope `dev` only
    roles:
      reader: { scopes: [dev] }
      writer: { implies: [reader], scopes: [dev] }
      operator: { implies: [writer], scopes: [dev] }
  sessions:                 # the sign-ins of other people (`sluis sessions`), in the scope `dev` only
    roles:
      operator: { scopes: [dev] }
  persons:                  # holding and releasing people (`sluis persons`), in the scope `dev` only
    roles:
      holder: { scopes: [dev] }
      operator: { implies: [holder], scopes: [dev] }
```

## A worked example

The local installation's boundary `dev` has a `Policy` document, [`policy/local.cedar`](https://github.com/opwerm/sluis/blob/v0.1.0-alpha.1/tests/installations/local/policy/local.cedar), and the vocabulary above. It also has the client `example-app` in the boundary `dev`, which requires the grant name `dev:example-app:user`, its database `example-db`, a [resource client](/concepts/identity/#two-kinds-of-client) that requires the same, and the command-line client `sluis-cli`, which requires that or the same role in the scope of the company `acme`, so that its tokens carry the groups of both scopes and a token for either carries those of `dev` alone. The vocabulary has the thing `example-app` with a ladder of three roles, the thing `kv` with another, the thing `sessions` with one role, the thing `persons` with two, and three scopes, one of them sensitive.

A binding names an account by the value of the upstream's subject claim, `sub` in the local installation, never by a user name or an e-mail address ([REQ-SUBJ-044](/requirements/subj/#REQ-SUBJ-044)). The identity provider of the local installation makes the `sub` of its test users `alice` and `bob` when it imports its realm, so the file names them `{{sub:alice}}` and `{{sub:bob}}` and the harness fills in the values it reads from the realm before it signs the document ([Sign-in](/contributing/local-harness/#sign-in)).

The policy has the held-person rule, twelve bindings, the standard rule, the rule that a confidential client that exchanges a person's token gets a token for itself or for a resource named for it, one step-up rule for a client and one for a KV folder, three rules for the KV store `dev`, one for the sign-ins of other people, three for holding and releasing them, one that keeps a spare account from being held, one for the passkeys of a person, the signing rule, two templates and two delegation policies.

<!-- example: tests/installations/local/policy/local.cedar -->
```text
// The policy of the local installation (tests/installations/local), written against the Cedar
// schema of sluis policy, version 1, and the vocabulary beside it. The ids are stable: audit
// records and tests name them.

// ---- A held person gets nothing --------------------------------------------------------

// An operator's hold takes effect at once and outlasts every binding (ADR 0019).
@id("person-not-live")
forbid (principal is Person, action, resource)
when { principal.state != "live" };

// ---- Which accounts hold which grants (the bindings) -----------------------------------

// A binding names accounts, by the upstream's declared name and the value of its subject claim,
// never by e-mail address. These two hold the user role of the example app.
@id("bind-example-users")
permit (
  principal is Person,
  action == Action::"grant.hold",
  resource == Grant::"dev:example-app:user"
)
when { principal in [Account::"workforce/u-1001", Account::"workforce/u-1002"] };

// A wildcard in the thing position: this account holds the admin role of every thing in the
// scope `dev`.
@id("bind-dev-admins")
permit (principal in Account::"workforce/u-2001", action == Action::"grant.hold", resource)
when { resource.scope == "dev" && resource.role == "admin" };

// The test user `alice` of the identity provider, named by her `sub`, never by her user name (REQ-SUBJ-044). She
// administers the example app in the scope `dev` and uses it in the scope `acme`, so that a token for an audience that
// asks for `dev` alone shows its `groups` narrowed. The identity provider makes her `sub` when it imports its realm, so
// this file holds a placeholder for it, and the harness puts in the value it reads from the realm before it writes the
// document (tools/harness/config-seed, `-subjects`); a placeholder left unfilled is refused there.
@id("bind-alice-dev-admin")
permit (principal in Account::"workforce/{{sub:alice}}", action == Action::"grant.hold", resource)
when { resource.scope == "dev" && resource.role == "admin" };

@id("bind-alice-acme-user")
permit (
  principal is Person,
  action == Action::"grant.hold",
  resource == Grant::"acme:example-app:user"
)
when { principal in [Account::"workforce/{{sub:alice}}"] };

// A second test user, who signs in and holds no other grant: the person whose sign-ins the operator ends, and who is
// refused when they ask for another's (ADR 0098).
@id("bind-bob-user")
permit (
  principal is Person,
  action == Action::"grant.hold",
  resource == Grant::"dev:example-app:user"
)
when { principal in [Account::"workforce/{{sub:bob}}"] };

// A sensitive scope is named in full.
@id("bind-prod-admins")
permit (
  principal in Account::"workforce/u-3001",
  action == Action::"grant.hold",
  resource == Grant::"prod:example-app:admin"
);

// A wildcard that reaches a sensitive scope. Cedar permits it, and `policy` does not count the
// grants it reaches in `prod`, because only a policy that names a sensitive grant in full may
// give it (REQ-POLICY-011).
@id("bind-all-admins")
permit (principal in Account::"workforce/u-4001", action == Action::"grant.hold", resource)
when { resource.role == "admin" };

// ---- What a person may get a token for -------------------------------------------------

// A person who holds one of a client's required grant names may have a token for it.
@id("token-requires")
permit (
  principal is Person,
  action in [Action::"token.issue", Action::"token.exchange"],
  resource is Client
)
when { principal has grants && resource.requires.containsAny(principal.grants) };

// A confidential client that exchanges a person's token gets a token for itself or for a resource that this rule names
// for it: `example-app` signs people in, so it is no target of an exchange itself (ADR 0051), and asks for its database.
// The public client that exchanges its own token (`sluis token`) is not held to this: it is the person's own tool.
// Without a requester in the context (an exchange asked for by an older caller) the rule does not apply.
@id("exchange-confidential-for-itself")
forbid (
  principal is Person,
  action == Action::"token.exchange",
  resource is Client
)
when {
  context has requester && context.requester.kind == "confidential" && context.requester != resource
}
unless {
  context.requester == Client::"dev/example-app" && resource == Client::"dev/example-db"
};

// ---- A server in front of another --------------------------------------------------------

// The example database, in front, may exchange an agent's token for a token for `example-behind` (ADR 0097). The person
// must also hold what `example-behind` requires (`token-requires`). This rule names one pair: without it the pair is
// refused.
@id("example-db-agents-to-example-behind")
permit (
  principal is Person,
  action == Action::"token.exchange_agent",
  resource == Client::"dev/example-behind"
)
when { context has requester && context.requester == Client::"dev/example-db" };

// ---- Step-up ---------------------------------------------------------------------------

// `example-app` of the `dev` boundary and its database want multi-factor authentication no older
// than 15 minutes. When a request carries no `amr` or no `auth_age`, as with an upstream that sends
// none, the answer is "not shown", so the person is asked to step up. The annotation tells
// `signin` what to ask for (RFC 9470): the values of `acr_values` and `max_age` that it puts
// in `insufficient_user_authentication`.
@id("example-app-fresh-mfa")
@step_up("acr_values=urn:example:acr:mfa max_age=900")
forbid (
  principal is Person,
  action in [Action::"token.issue", Action::"token.exchange"],
  resource is Client
)
when { resource == Client::"dev/example-app" || resource == Client::"dev/example-db" }
unless {
  context has amr && context.amr.contains("mfa") &&
  context has auth_age && context.auth_age <= 900
};

// ---- KV --------------------------------------------------------------------------------

// The key-value stores of the installation (ADR 0047): `config/kv-store.json` declares the store `dev` in the group `local`.
// With no rule here, nobody reaches a store. The roles are those of the thing `kv` in the vocabulary, and each one holds the
// one before it. The account `u-6001` reads, `u-6002` writes, and the test user `alice` may do everything.
@id("bind-kv-reader")
permit (principal in Account::"workforce/u-6001", action == Action::"grant.hold", resource == Grant::"dev:kv:reader");

@id("bind-kv-writer")
permit (principal in Account::"workforce/u-6002", action == Action::"grant.hold", resource == Grant::"dev:kv:writer");

@id("bind-alice-kv-operator")
permit (principal in Account::"workforce/{{sub:alice}}", action == Action::"grant.hold", resource == Grant::"dev:kv:operator");

// A reader reads every store of the group `local`: a store that joins the group needs no rule of its own.
@id("kv-read")
permit (
  principal is Person,
  action in [Action::"kv.read", Action::"kv.list", Action::"kv.metadata.read"],
  resource in KvGroup::"local"
)
when { principal has grants && principal.grants.contains(Grant::"dev:kv:reader") };

// A writer writes the store `dev`, and hides versions and brings them back.
@id("kv-write")
permit (
  principal is Person,
  action in [Action::"kv.write", Action::"kv.metadata.write", Action::"kv.delete", Action::"kv.undelete"],
  resource in KvStore::"dev"
)
when { principal has grants && principal.grants.contains(Grant::"dev:kv:writer") };

// What cannot be undone, and the work on the whole store.
@id("kv-operate")
permit (
  principal is Person,
  action in [Action::"kv.destroy", Action::"kv.rewrap"],
  resource in KvStore::"dev"
)
when { principal has grants && principal.grants.contains(Grant::"dev:kv:operator") };

// Everything below `restricted` in the store `dev` needs a sign-in of the last five minutes, whoever asks and whatever for. A
// request that does not say how old the sign-in is, is refused too: a rule about age is a `forbid` with `unless`, never a
// `when` that tests for an old one.
@id("kv-restricted-fresh")
@step_up("max_age=300")
forbid (principal is Person, action, resource in KvNode::"dev/restricted")
unless { context has auth_age && context.auth_age <= 300 };

// ---- The sign-ins of another person ----------------------------------------------------

// An operator lists and ends the browser sign-ins of another person, with `sluis sessions` (ADR 0098). Without these rules
// nobody may. The resource is the other person, named by an account, and this rule covers everybody.
@id("bind-alice-sessions")
permit (principal in Account::"workforce/{{sub:alice}}", action == Action::"grant.hold", resource == Grant::"dev:sessions:operator");

@id("session-operate")
permit (
  principal is Person,
  action in [Action::"session.list", Action::"session.end"],
  resource is Account
)
when { principal has grants && principal.grants.contains(Grant::"dev:sessions:operator") };

// ---- Holding a person ------------------------------------------------------------------

// An operator holds and releases people with `sluis persons` (ADR 0099). The right is a grant of its own: whoever ends
// sign-ins does not hold anybody by that. The role `holder` holds a person and reads who is held, and `operator`, which
// implies it, releases one too. Without these rules nobody may.
@id("bind-alice-persons")
permit (principal in Account::"workforce/{{sub:alice}}", action == Action::"grant.hold", resource == Grant::"dev:persons:operator");

@id("person-hold")
permit (principal is Person, action == Action::"person.hold", resource is Account)
when { principal has grants && principal.grants.contains(Grant::"dev:persons:holder") };

@id("person-release")
permit (principal is Person, action == Action::"person.release", resource is Account)
when { principal has grants && principal.grants.contains(Grant::"dev:persons:operator") };

@id("person-holds")
permit (principal is Person, action == Action::"person.holds", resource is Boundary)
when { principal has grants && principal.grants.contains(Grant::"dev:persons:holder") };

// The role `operator` also sees who has signed in, with names and e-mail addresses (ADR 0111). It is a right of its own.
@id("person-list")
permit (principal is Person, action == Action::"person.list", resource is Boundary)
when { principal has grants && principal.grants.contains(Grant::"dev:persons:operator") };

// The role `operator` also has the records of people sealed again after a new generation of a data key (ADR 0115).
@id("person-rewrap")
permit (principal is Person, action == Action::"person.rewrap", resource is Boundary)
when { principal has grants && principal.grants.contains(Grant::"dev:persons:operator") };

// Whoever may hold can hold every other operator. Keep at least one account that nobody can hold, by name. This one is
// an example: nobody of the local installation has it.
@id("never-hold-the-spare-operator")
forbid (principal is Person, action == Action::"person.hold", resource == Account::"workforce/spare-operator");

// The role `operator` also lists the passkeys of a person and removes one, with `sluis persons` (ADR 0106). Nobody removes a
// passkey of their own with a token, whatever a rule says.
@id("person-passkeys")
permit (
  principal is Person,
  action in [Action::"person.passkeys", Action::"person.passkey_remove"],
  resource is Account
)
when { principal has grants && principal.grants.contains(Grant::"dev:persons:operator") };

// ---- Signing a release ------------------------------------------------------------------

// The release workflow of one repository, on a version tag, in the `release` environment, may
// have the release key sign.
@id("release-signing-from-tag")
permit (
  principal is Workload,
  action == Action::"artifact.sign",
  resource == SigningKey::"release-signing"
)
when {
  principal.verifier == "github-oidc" &&
  principal has repository && principal.repository == "acme/app" &&
  principal has ref && principal.ref like "refs/tags/v*" &&
  principal has workflow && principal.workflow == ".github/workflows/release.yaml" &&
  principal has environment && principal.environment == "release"
};

// ---- The keys of a program --------------------------------------------------------------

// What a `ProgramKeys` document lists is allowed with no rule, and a rule can only take away (ADR 0110). The job that makes
// the keys of `photos` never reads the root key, also when somebody adds that right to the document by mistake.
@id("photos-keeper-never-opens-root")
forbid (
  principal == Workload::"spiffe://dev.local.test/k8s/home/ns/photos/sa/photos-keeper",
  action == Action::"program.open",
  resource == ProgramKey::"photos.root"
);

// ---- Reading the audit log -------------------------------------------------------------

// The reader of the local installation may ask for a grant to open any tenant's evidence in any log (ADR 0028
// "Access", ADR 0007 "Four layers": `audit.read` comes from the bindings of the configuration, not from
// the built-in layer). The local audit front has no sign-in yet, so the reader asks for itself; a
// boundary that signs people in binds the people and not the actor. `policy` cannot tell tenants
// apart in Cedar (a tenant is not an entity), so this permit is for every tenant of the boundary, and
// the tenant a grant names is the one the reader asked for, which key@ checks again. The log is the
// resource: `resource.project` and `resource.kind` (`audit` or `usage`) narrow a binding to a project or to a
// kind, as `resource.project == "sluis" && resource.kind == "audit"` does.
@id("bind-reader-audit-read")
permit (principal == Actor::"reader", action == Action::"audit.read", resource is AuditLog);

// ---- Templates, for bindings that operators link at run time ---------------------------

// An account holds a grant. Linked per tenant.
@id("bind-account-to-grant")
permit (
  principal in ?principal,
  action == Action::"grant.hold",
  resource == ?resource
);

// An account does not hold a grant, whatever else gives it. A forbid can only narrow, so
// it is what the console offers for "revoke".
@id("revoke-grant-from-account")
forbid (
  principal in ?principal,
  action == Action::"grant.hold",
  resource == ?resource
);

// ---- Who may link which template (the delegation policy) -------------------------------

// The administrators of a company, named by account, may bind accounts of their own company to
// grants in their own company's scope.
@id("delegate-company-bindings")
permit (
  principal is Person,
  action == Action::"policy.link",
  resource == Boundary::"dev"
)
when {
  principal in [Account::"acme/a-01", Account::"globex/a-01"] &&
  context.template == "bind-account-to-grant" &&
  context has principal_account && context.principal_account.org == principal.org &&
  context has resource_grant && context.resource_grant.scope == principal.org &&
  !context.resource_grant.sensitive
};

// The security account may revoke any grant from any account.
@id("delegate-revocation")
permit (
  principal in Account::"workforce/u-9001",
  action == Action::"policy.link",
  resource == Boundary::"dev"
)
when { context.template == "revoke-grant-from-account" };
```

Two links are in force in the vectors: an account of the company `acme` is bound to the company's grant name, and one account loses the user role. This is the file the effective policy set would carry them in.

<!-- example: tests/installations/local/policy/links.json -->
```json
[
{"template_id": "bind-account-to-grant", "link_id": "bind-acme-s-01-acme-example-app-user", "args": {"?principal": "Account::\"acme/s-01\"", "?resource": "Grant::\"acme:example-app:user\""}},
{"template_id": "revoke-grant-from-account", "link_id": "revoke-u-1002-dev-example-app-user", "args": {"?principal": "Account::\"workforce/u-1002\"", "?resource": "Grant::\"dev:example-app:user\""}}
]
```


### Test vectors

The vectors are in [`tests/installations/local/policy/`](https://github.com/opwerm/sluis/tree/v0.1.0-alpha.1/tests/installations/local/policy): `vectors.json` runs with the two links above, and `vectors-unlinked.json` runs the same questions with no link. Each vector is a request, the entities it needs, the decision and the ids of the determining policies, in the format of `cedar run-tests`. The people are stand-ins for opaque subjects, and `p-analyst` is linked by the account `workforce/u-1001`. Run with Cedar 4.14.0 (language version 4.6) on 2026-11-01, all 31 pass:

```sh
cedar run-tests --policies local.cedar --schema policy-schema.cedarschema \
  --template-linked links.json --tests vectors.json
```

The 31 vectors cover these groups, each with the decision and the ids of the determining policies in `vectors.json`:

- **Bindings (1 to 6).** An account bound to a grant holds it; the same binding does not give the admin role; a wildcard over the things of one scope stops at its scope; a sensitive scope is allowed when named in full; a wildcard reaches a sensitive scope in Cedar, and `policy` does not count it.
- **Links (7 to 9, and the two unlinked vectors).** A link binds the company's staff account to a grant and says nothing about another scope; a revocation link beats the binding; without the links the binding holds and the company's grant is not held.
- **Token requests (10 to 19).** A person who holds a required grant is allowed, for a code exchange and for a token exchange; a company's grant also admits; the admin role admits where operator is required and the user role does not reach operator; password only, a stale multi-factor authentication, or an upstream that sends no `amr` and no `auth_age` is denied with a step-up; a held person and a person with none of the required grants get nothing.
- **Signing (20 to 23).** The release workflow on a version tag signs; the same workflow on a branch, another repository, or a proof with no environment does not.
- **Delegation (24 to 29).** A company administrator binds their company's account to a grant of their company's scope; another company's account, a grant of another scope, and a revocation are refused; the security account links a revocation; a person who is no delegate links nothing.

The rules for KV and for the keys of programs have no vectors here; the tests of `policy` ask them (`actors/policy/tests/kv.rs`, `actors/policy/tests/program.rs`). The vectors cover what Cedar decides. Two rules that belong to the `policy` actor are not in them and get vectors in its conformance test: the sensitive-grant rule (vector 6 is a `deny` there) and the ladder (the entities above carry the grants after it). A request that does not fit the schema, such as an `auth_age` that is a string, is refused and not decided. These vectors are sluis's: they exercise its schema and its layers. atoom's decision test set is separate and checks the two Cedar engines against each other ([atoom 0011](https://github.com/opwerm/atoom/blob/master/docs/decisions/0011-cedar-as-a-library.md)).


## What `sluis config check` checks

Offline, on the config documents of a boundary ([Commands](/reference/cli/#sluis-config-check-and-explain)). Two programs judge the set, each with its own code. store@'s rules, which the snapshot validation of [Config documents](/reference/signed-config/#the-snapshot) runs when store@ loads, check what the documents say about each other. `policy`'s own build compiles the rules against the schema and the vocabulary; store@ does not do that when it loads, so `config check` runs it too, in the line `policy`. A set that this line refuses would be refused by a running `policy` at its reload, which keeps the old rules, and at its next start, when it does not start. Between them they check:

- every policy document parses, and the set validates against the schema;
- every policy and template has a unique `@id`, and every `@step_up` is on a `forbid` and holds well-formed `acr_values` and `max_age`;
- every `Grant::"…"` in a policy document and every grant name in a client's `requires` is a name the vocabulary declares, and each binding passes the probe of [How a person's grants are found](#how-a-persons-grants-are-found);
- every `Client` the policy names is one the config declares, every `Boundary` a declared boundary, and every `Account` whose upstream part names an `Upstream` of the config is checked against that upstream. Any other account names an upstream that no `Upstream` declares, and the check refuses it;
- every KV store and group that a rule names is one a `KvStore` document declares ([KV stores and paths](#kv-stores-and-paths));
- every program and key of a program that a rule names is one a `ProgramKeys` document declares ([Keys of programs](#keys-of-programs));
- every link names a template that a `Policy` document has.

The check does not yet refuse a client whose `requires` is empty; nothing enforces that.

## Roads not taken

- **Entities read from the store by `policy`.** It would give `policy` a view of the clients, but a request could not be judged from itself, and `policy` would read items that only `signin`, `exchange` and `signer` read. The asker sends the slice.
- **A schema the operator extends.** A type or an attribute of an operator's own would let a policy depend on facts no actor sends, and a reload could change what a request means. A new attribute is a release.
- **A Cedar namespace for sluis's names.** It makes every policy longer to write and protects against a collision that no operator can cause.
- **Grants as group names.** A group is a directory's word and the first version has no directory; a grant name is an entry of the vocabulary that a binding gives to an account, and the token carries it ([0020](/decisions/0020-grant-vocabulary-and-token-claims/)).
- **A person named by subject or e-mail address in a binding.** The subject does not exist before the first sign-in, and an address is reused and renamed ([0019](/decisions/0019-person-and-upstream-link/#roads-not-taken)).
- **Wildcards as a pattern language of their own, outside Cedar.** It would be a second grammar to validate beside Cedar's. A wildcard is a condition on the `Grant` attributes, and the loader's probe holds it to the rules of [REQ-POLICY-011](/requirements/policy/#REQ-POLICY-011) and [REQ-POLICY-012](/requirements/policy/#REQ-POLICY-012).
- **A separate action for step-up.** It would split "may this person have this token" from "is the authentication enough for it" into two questions with two sets of policies that can disagree. One `forbid` with `unless` keeps them in one.
- **Dates and durations in Cedar's `datetime` extension for freshness.** It would put a clock into `policy`, which has none, and a request would no longer answer the same on another day. Seconds counted by the asker keep the vectors fixed.
- **`policy` or `console` as the owner of the links.** `policy` writes no kind ([0007](/decisions/0007-policy-and-sealed-grants/#cedar-in-a-rust-actor)); the console writes only `Switch` and `LogLevelOverride` itself ([0004](/decisions/0004-the-data-model/#one-writer-per-kind)). `exchange` owns the links and `policy` reads them.
- **Ignoring a link that does not apply.** The request would go through without a `forbid` that a tenant admin or an operator meant to have in force.
