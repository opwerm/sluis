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
// `example-keys` is the client that the person smoke adds, with a key made for the run, and asks for the same database.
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
  [Client::"dev/example-app", Client::"dev/example-keys"].contains(context.requester) &&
  resource == Client::"dev/example-db"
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
