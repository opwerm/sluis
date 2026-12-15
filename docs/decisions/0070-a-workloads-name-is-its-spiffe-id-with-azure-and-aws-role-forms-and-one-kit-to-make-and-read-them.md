# 0070 — A workload's name is its SPIFFE ID, with an Azure managed-identity form and an AWS-role form, and one kit makes and reads them

**Status:** Proposed
**Date:** 2026-12-15

Proposal: [issue #2095](https://github.com/truvity/sluis/issues/2095).

## Context

A product is to check workload tokens that the cloud running the workload issues directly, with no sluis token in between. Three kinds are in view:

- a Kubernetes projected ServiceAccount token;
- an Entra managed-identity token;
- an AWS outbound identity federation token (`sts:GetWebIdentityToken`).

The product needs one naming of callers across the three, so that a rule written about a caller reads the same on every cloud. [0022](/decisions/0022-workload-identity-and-host-enrolment/#spiffe-identities) already names workloads by SPIFFE ID and has rows for a host, a Kubernetes ServiceAccount, a sluis actor, a CI job and an AWS role. It has no row for an Azure identity.

The code and the pages fall short of 0022 in three places:

- `kits/go/subject` makes only the ID of a CI job (`CIJobID`) and of a ServiceAccount (`ServiceAccountID`). It has no builder for an AWS role, no Azure form and no parser, so a reader of an ID must split the string itself. The trust domain is an argument of each builder.
- [0022](/decisions/0022-workload-identity-and-host-enrolment/#spiffe-identities) says that the `sub` of a workload token is its SPIFFE ID, and the page on [machine identity](/concepts/identity/) gave the workload token of a node agent a `sub` of `<actor>@<boundary>`.
- The claims that name an Entra managed identity in a token are `tid`, `oid` and `xms_mirid`. They are taken here from the owner decision and not yet checked against Microsoft's documentation (UNVERIFIED, 2026-12-15); the verifier of Azure checks them when it is built.

Owner decision, 2026-12-15: the canonical workload name is 0022's SPIFFE ID form, with matching Azure and AWS-role forms. These are names only, with no certificates. Certificates (SVIDs) stay with [#964](https://github.com/truvity/sluis/issues/964).

## Decision

Owner decision, 2026-12-15. The recommendation among options is marked; the maintainer's merge with `Accepted` is the decision.

1. **The Kubernetes and AWS-role rows of 0022 stay as they are:** `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>` and `spiffe://<trust-domain>/aws/<account>/role/<path>/<name>`.
2. **An Azure managed identity gets a row.** The options are:
   - **(a) `spiffe://<trust-domain>/azure/<tenant-id>/mi/<principal-object-id>`. Recommended.** The two parts are the `tid` and the `oid` of the token. Neither changes when the resource is renamed or moved. The readable resource path (`xms_mirid`) is a fact for audit and is never part of the name.
   - **(b) `spiffe://<trust-domain>/azure/<subscription>/<resource-group>/mi/<name>`.** It reads well, but a rename or a move of the resource changes who the workload is, and every rule written about it breaks.
3. **`kits/go/subject` gains two builders and a parser. All of it is planned.**
   - `AWSRoleID(trustDomain, account, path, name)` makes the AWS-role form.
   - `AzureManagedIdentityID(trustDomain, tenantID, principalObjectID)` makes the Azure form; the two IDs are written in lower case.
   - A parser reads a SPIFFE ID and returns the trust domain, the kind (the first segment of the path: `host`, `k8s`, `sluis`, `ci`, `aws` or `azure`) and the parts after it. It checks the form and the limits of the SPIFFE ID specification, as the builders do, and never whether a workload has that ID. A builder and the parser are inverse: the parser reads what a builder made.
4. **The `sub` of a workload JWT is its SPIFFE ID,** as [0022](/decisions/0022-workload-identity-and-host-enrolment/#spiffe-identities) says. `<actor>@<boundary>` stays the name of an actor in the layers that enforce it, such as its systemd unit, its Unix user and its function ([0002](/decisions/0002-families-of-actors/#names)), and is not an identity. The SPIFFE ID of the same actor is in the row of 0002's table and of 0022. The page on [machine identity](/concepts/identity/) says so in this pull request.

## Consequences

- A rule about a caller is written in one form on every cloud, and a product that checks a cloud's token reads the same ID from a Kubernetes pod, an Entra managed identity and an AWS role.
- The Azure ID is stable but not readable, so a person who reads an audit record needs the resource path beside it. That is why `xms_mirid` goes into audit.
- Two different Azure resources never share an ID, and one resource keeps its ID through a rename. The cost is that a workload that is deleted and made again is a new principal and a new ID, which is the cloud's own meaning of the object ID.
- The kit has one place that knows the forms. A verifier builds the ID of its proof with a builder, and a policy rule or a product reads it with the parser.
- The `<account>` segment of the AWS-role form is what the caller passes. Which spelling the verifier of the AWS-role proof passes is the open question that [0022](/decisions/0022-workload-identity-and-host-enrolment/#follow-ups) already lists for that proof, and this record does not answer it.
- This record makes no verifier, no certificate and no token. A verifier for Entra and one for AWS are separate work, designed when they are scheduled.
- The trust domain is given by the caller. A trust domain per boundary and how a receiver's audience maps to a client id come with sluis's own workload tokens, later, in their own records.
- 0022 changes by one row and by this decision on the Azure form, so its status says that it is amended. Its other parts stand.

## Roads not taken

- **The resource-path Azure form.** Readable, but a rename or a move changes the name of a workload, and a rule that pinned the old name stops matching or, worse, matches another resource.
- **`<actor>@<boundary>` as the `sub` of a workload token.** It names an actor in the layers that enforce it, not an identity, it carries no trust domain and no cloud, and it disagrees with 0022.
- **Certificates now, as X.509-SVIDs for every form.** The three clouds issue tokens, not certificates, and the certificates wait for the certificate authorities ([#964](https://github.com/truvity/sluis/issues/964)).
- **A string split in each verifier and each policy rule instead of a parser.** Each reader would re-implement the limits of the specification and could disagree with another on a segment.

## Follow-ups

- The builders and the parser of `kits/go/subject`, with the workload verifiers that use them: [#870](https://github.com/truvity/sluis/issues/870).
- SVIDs, the certificates for these names: [#964](https://github.com/truvity/sluis/issues/964).
