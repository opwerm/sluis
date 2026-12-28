package lifetime

import "time"

// The defaults and the built-in maxima of agent sessions (ADR 0018, "Agent sessions"), and of the cap on how many one
// person has of one client at one resource. signer and store@ hold the same numbers in their own code;
// kits/conformance/token/agent-limits.json fixes them, and a test of each compares with it.
const (
	// AgentAccess is the lifetime of an agent's access token when TokenLifetime says none, and AgentAccessMaximum the
	// longest it may say.
	AgentAccess        = 30 * time.Minute
	AgentAccessMaximum = Maximum
	// AgentChangesMaximum is the longest an agent's access token lives when a scope in it changes something.
	AgentChangesMaximum = 5 * time.Minute

	// AgentSession is how long a consent lasts.
	AgentSession        = 30 * 24 * time.Hour
	AgentSessionMaximum = 90 * 24 * time.Hour

	// AgentIdle is how long an agent's refresh token may sit unused.
	AgentIdle        = 14 * 24 * time.Hour
	AgentIdleMaximum = 90 * 24 * time.Hour

	// AgentSessions is how many agent sessions of one client a person has at one resource at most, when Boundary says none.
	AgentSessions        = 5
	AgentSessionsMaximum = 20
)
