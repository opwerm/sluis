# 0104 — An app on the person's own computer may use the name localhost in its redirect

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-28

Proposal: [issue #775](https://github.com/truvity/sluis/issues/775).

## Context

An app on a person's computer gets its code on an address of that same computer. sluis takes such an address only as a loopback IP literal, `127.0.0.1` or `[::1]` ([0011](/decisions/0011-runtimes-and-installations/), [0021](/decisions/0021-clients/)). It refuses the name `localhost`, because [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) section 8.3 calls the name "NOT RECOMMENDED": it could stand for another address.

Real programs use the name. A widely used coding agent sends `http://localhost:<port>/callback`, and so do command-line tools for deployments. The [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations) says that a redirect must be `localhost` or `https`, and [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) section 2.1 writes its rule for native apps with `localhost`. Under the present rule those programs cannot sign in through sluis, and an operator cannot change what they send.

## Decision

- **A public client with the profile `native` may register an `http` redirect on the name `localhost`.** This holds in every environment, for a person's app and for an agent client. No other client may: a `browser`, `confidential` or `exchange` client is refused at load, in a development boundary too.
- **Only what is registered is accepted.** `localhost` never stands for `127.0.0.1` or `[::1]`, and neither stands for it. A client that uses both registers both.
- **The host is exactly `localhost`,** in small letters. `localhost.`, `app.localhost` and any other name are refused as before.
- **The port is free only when none is registered,** as for the IP literals. Scheme, path and query are compared exactly.
- **PKCE stays required.** It is for every public client, and no setting lifts it.
- **The consent page names the host.** It says that the answer goes to an application on this computer, and shows the host of the redirect, for `localhost` and for the IP literals alike.
- **It is for `redirects` only.** A post-logout redirect stays `https` or an IP literal.
- **sluis itself never uses the name.** An issuer, an upstream, a key set and a back-channel logout address on plain HTTP stay on an IP literal and in development only (REQ-SEC-037).
- **A client that describes itself with a document** ([0021](/decisions/0021-clients/#self-described-clients)) follows the same rule when that is built.

### Command-line tools whose client is confidential

- **They get no exception.** For OpenBao, `bao login` is one: the client is the OpenBao server, which has a secret, and by default the answer goes to `http://localhost:8250/oidc/callback` on the person's computer.
- **OpenBao has a mode without that address.** With `callbackmode=direct` the redirect is an `https` address of the OpenBao server ([its documentation](https://openbao.org/docs/auth/jwt/)), which a confidential client registers as usual. OpenBao then shows a page with the address of the computer that asked, and the person confirms there.

## Consequences

- An agent or a tool that sends `localhost` can sign a person in, after an operator has declared it.
- The name is as safe as the computer's own name lookup. Whoever can change that lookup, or can run a program there, can receive the code. Without the PKCE verifier the code is worth nothing.
- Another program on the same computer can pretend to be the client, as with an IP literal. That is a property of every public client, and the consent page and the audit record show which client asked.
- sluis departs from a "NOT RECOMMENDED" of RFC 8252 and says so in its table of standards.
- An operator of OpenBao has to change the mode of the role before its sign-in moves from v1.

## Roads not taken

- **Keep refusing the name.** It is the cleanest reading of RFC 8252, but the agent that people here use could not sign in.
- **Take `localhost` as another spelling of `127.0.0.1`.** An operator would then allow an address that the declaration does not show.
- **Allow it for confidential clients as well.** The code would travel to the person's computer in plain HTTP for a client whose server can take it over `https`.
- **Every name below `.localhost`.** No program was found that needs it.

## Follow-ups

- The rule in the loader and at the authorization endpoint, with vectors: built with this record. REQ-AUTHN-003 and REQ-AUTHN-004 change their text with it.
- A test of `bao login` in its direct mode against sluis: planned before that sign-in moves from v1.
