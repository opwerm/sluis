package exchanged

import configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"

// classHuman is the class of a person's own sessions, of a client that declares one and of a session chain.
const classHuman = "human"

// humanSessions says whether the client's sessions are a person's own (ADR 0018, "The classes"): a client that declares no
// class, or `human`. An `agent` client neither asks for an exchange nor has its token exchanged, because the exchange
// of an agent's token is not built; nor does a client of any word this build does not know.
func humanSessions(c *configv2alpha1.InstallationClient) bool {
	class := c.GetSessionClass()
	return class == "" || class == classHuman
}
