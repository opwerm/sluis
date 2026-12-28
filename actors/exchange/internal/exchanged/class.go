package exchanged

import configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"

const (
	// classHuman is the class of a person's own sessions, of a client that declares one and of a session chain.
	classHuman = "human"
	// classAgent is the class of an agent's client and of its session chain (ADR 0097).
	classAgent = "agent"
	// stateLive is the state of a person whom no operator holds.
	stateLive = "live"
)

// humanSessions says whether the client's sessions are a person's own (ADR 0018, "The classes"): a client that declares no
// class, or `human`. An `agent` client asks for no exchange itself and its token is not exchanged as a person's is: a
// server in front of it exchanges it (ADR 0097, agent.go). Nor does a client of any word this build does not know.
func humanSessions(c *configv2alpha1.InstallationClient) bool {
	class := c.GetSessionClass()
	return class == "" || class == classHuman
}
