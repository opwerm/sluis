// Package resource is for a server that takes sluis access tokens: an MCP server, or the program behind one.
//
// A [Server] checks the token of each caller, answers a request that it does not take, and serves the server's
// protected resource metadata (RFC 9728). A server that stands in front of another one exchanges the caller's token for
// one for the server behind, with an [Exchanger].
//
// Everything is closed by default. An [Endpoint] takes the token of an agent session and no other, straight from the
// agent. A person's own token and a token from a server in front are each taken only where the endpoint says so.
//
// The package keeps no global state. It depends on the standard library and go-jose only.
//
// The interface may change until sluis 1.0.0 (ADR 0087). The documentation for an author of a server is the page
// "A resource server in Go" of the sluis site.
package resource
