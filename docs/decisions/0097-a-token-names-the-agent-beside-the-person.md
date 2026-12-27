# 0097 — A token names the agent beside the person, and a server behind another gets a token of its own

**Status:** Proposed
**Layer:** core
**Date:** 2026-12-27

Proposal: [issue #822](https://github.com/truvity/sluis/issues/822).

## Context

An AI agent works for a person, for weeks, through a server that speaks the Model Context Protocol (MCP). [0018](/decisions/0018-sign-in-sessions/#agent-sessions) says how its session starts and ends, and [0021](/decisions/0021-clients/#mcp-authorization) says how its client is known. Neither says how a server that receives the token can tell an agent from the person. Three things are missing:

- **The mark.** `sub` is the person and `client_id` the program, for an agent and for the command line of the person alike. Nobody can write the rule "agents may read and not change".
- **What the person allowed.** The consent names scopes. No token has a `scope` claim.
- **The second server.** An MCP server is often a thin layer in front of the program that holds the data. That program has to apply rules about the person and the agent, and today it learns only which server asks. The token of the first server is not for it, and passing it on is the mistake that the audience exists to stop.

The rule that has to come out is [REQ-SESS-064](/requirements/sess/#REQ-SESS-064): an agent gets the smallest of three, what the program may do, what the person may do and what the person allowed this agent.

## Decision

### Three names in a token

| Claim | Whose name | Present |
|---|---|---|
| `sub` | the person | always |
| `act.sub` | the agent that acts for the person: the id of the client that the person consented to | in every token of an agent session, and in no other |
| `client_id` | the client that asked sluis for this token: the agent itself, or the server in front | always |

- **`act` is the claim of RFC 8693, with `sub` and nothing else.** `signin` sets it from the class of the session. No request can ask for it or leave it out.
- **`act` is never nested.** RFC 8693 forbids access decisions on a nested actor, and the agent is the one that the rules are about. The server that passes a call on stands in `client_id`.
- **No `act` means that no agent is known,** not that a person is at the keyboard. sluis cannot see that a program on the person's own computer uses the person's command line. A program that works for nobody in particular is a workload with its own `sub` and never has an `act`.
- **An agent is a client whose sessions have the class `agent`.** Every client known by its metadata document is one, whatever the document says.

### What the person allowed

- **A resource declares its scopes:** for each a name, a text for the consent page, and whether it changes anything. A scope may have a `requires` of its own. A name means the same at every resource that declares it, such as `mail.read` at the server in front and at the program behind.
- **The consent page lists the scopes that were asked for and that the person holds.** Those that change something are not chosen beforehand.
- **A token of an agent session has a `scope` claim** with what the person chose and still holds, worked out again at every refresh. Without a scope there is no token.
- **`groups` stays what the person may do,** narrowed to the audience ([0020](/decisions/0020-grant-vocabulary-and-token-claims/)). It is not what the agent may do.

### Who receives such a token

- **Only a declared resource gets a token of an agent session.** The declaration is the promise that its server reads `act` and `scope`. A server that knows only `groups` would give the agent every right of the person, so no other audience ever sees such a token, UserInfo included. sluis cannot check the promise. So the declaration has a field of its own for it, `agents`, which is off by default, and the page about declaring a resource says what a server has to do first.
- **The client of a resource is a resource client** ([0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/)). A sign-in that names a `resource` is the one other way to a token for it.
- **The server decides with all three.** It allows a call when its rules allow the person, its rules allow the agent, and the scope covers it. It can make the rights smaller and never larger.

### The second server

- **The server in front exchanges the token.** It authenticates with a proof of its own and no shared secret, presents the agent's token, and names the program behind it as the audience.
- **The new token** keeps `sub`, `act`, `sid` and the sign-in facts. Its `client_id` is the server in front, its `aud` the program behind. Its `scope` holds the names of the old one that the program behind declares too, or fewer. When none is left there is no token. It lives five minutes at most, and never longer than the token it came from.
- **`exchange` refuses unless all of this holds:** the audience of the token is the resource client of the server that asks; policy allows this server to ask for that audience; the session of the agent is alive and its consent stands.
- **An `actor_token` is refused,** as in every exchange ([REQ-EXCH-002](/requirements/exch/#REQ-EXCH-002)). The server says who it is as the client of the request, so it can never take the place of the agent in `act`.
- **One step and no more.** After an exchange `client_id` is no longer `act.sub`. A token in which the two differ is refused as the subject of an exchange.
- **The sidecar does it for a server that has one program behind it.** It verifies the caller, exchanges the token and forwards the call with the new token in place of the caller's. The server passes that on and handles no sign-in at all. A server with several programs behind it does the exchange itself.
- **The program behind verifies the token offline, as every resource server does.** It trusts no header that says who is calling.
- **A call that no person made stays a workload's call.** The program behind may accept the server's own workload token for it, from sluis or from the cluster. Such a call never gets a person's rights.

### When a consent ends

- **A refresh or an exchange fails at once.** A token that is out works until it expires: five minutes for the program behind, and up to 30 minutes for the server in front.
- **A token with a scope that changes something lives five minutes at most,** at every server. A change made in the server in front never reaches the program behind, so its own five minutes would not help.
- A resource that needs less says so with `ttl_cap`, for instance because its server refuses a token that lives longer than 15 minutes.
- **Each token of an agent session, and each exchange, is an audit fact** with the person, the agent, the server and the scopes.

### What this changes in other records

- In 0022, "it carries no `act` claim" holds for a token without an agent. "Only a token issued to a public client of the `native` profile may be the subject" gets one more case: a token with an `act`, under the conditions above.
- In 0051, a token for a resource client is obtained by exchange, or by a sign-in that names a resource.
- In 0021, the sidecar puts its own token in place of the caller's where a program behind it is configured. Its outbound forwarder is then not used.
- In 0020, the claims `act` and `scope` join the set.

## Consequences

- One rule file can say "this agent reads the mail folder and nothing else", because the program that holds the data sees the person, the agent and the server.
- A server in front that is broken into can act only for the agents whose tokens it holds, inside their scopes, and only until those expire. It cannot name another person.
- Every five minutes, for each agent that is active, the server in front asks sluis for a token. When sluis is down, agents stop within that time; people with a token go on.
- `act.sub` is the program, not one installation of it. The same program on two computers of a person is one agent for the rules, though it has two sessions. A name that the person gives at the consent can tell them apart later.
- A consent does not say which folders. That is for the rules of the program behind, which know folders; sluis does not.
- A stock MCP server needs the sidecar, as 0021 says already.
- Web pages behind a sign-in proxy stay closed to agents until the proxy hands `act` and `scope` to its rules and to the page. Until then such a page is not declared for agents.
- A person who gives an agent the password of their own command line hides the agent. Rules that must hold for agents have to be strict enough for the person too, or ask for a fresh passkey.

## Roads not taken

- **A claim of our own for the class of the session.** It would say "an agent" as well as `act` does, and no library would know it.
- **The server in front as the actor, the agent nested in it.** It is the picture in RFC 8693, and the same page forbids using the nested name in a decision.
- **The server in front tells the program behind who is calling, in a header.** Whoever takes over that server could then name any person.
- **Pass the agent's token on.** Its audience is another server. A program that accepted it would accept tokens stolen from every server.
- **One audience for both servers.** The token in the front server would open the program behind for 30 minutes, with every scope.
- **Ask sluis at every call whether the token still stands (introspection).** A consent would end at once, and every call would hang on sluis. It can be added for one resource later.
- **Folders and other details in the consent (RFC 9396).** sluis would have to know the things of every program. To be looked at again when a person wants to choose on the page.
- **Leave the limits to the agent.** The agent is what the limits are for.

## Follow-ups

- Build: resources ([#791](https://github.com/truvity/sluis/issues/791)), agent sessions ([#794](https://github.com/truvity/sluis/issues/794)), a client that proves itself with a key ([0038](/decisions/0038-fapi-2-profile/)), the sidecar ([#823](https://github.com/truvity/sluis/issues/823)). The requirements come with the code.
- Test it on a board with test data: a program behind an MCP server says, for each call, which person and which agent it was, and refuses what the consent leaves out.
