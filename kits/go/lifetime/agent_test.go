package lifetime_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"sluis.id/kits/go/lifetime"
)

// The limits of agent sessions are the ones of the shared file, which signer and store@ are held to as well.
func TestTheAgentLimitsAreTheSharedOnes(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/token/agent-limits.json")
	if err != nil {
		t.Fatal(err)
	}
	type limit struct {
		Default int64 `json:"default"`
		Maximum int64 `json:"maximum"`
		Changes int64 `json:"changing_scope_maximum"`
	}
	var f struct {
		Access   limit `json:"access_token"`
		Absolute limit `json:"session_absolute"`
		Idle     limit `json:"refresh_idle"`
		Sessions limit `json:"sessions_per_client"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	s := func(d time.Duration) int64 { return int64(d / time.Second) }
	for _, c := range []struct {
		name      string
		got, want int64
	}{
		{"access default", s(lifetime.AgentAccess), f.Access.Default},
		{"access maximum", s(lifetime.AgentAccessMaximum), f.Access.Maximum},
		{"access with a changing scope", s(lifetime.AgentChangesMaximum), f.Access.Changes},
		{"session default", s(lifetime.AgentSession), f.Absolute.Default},
		{"session maximum", s(lifetime.AgentSessionMaximum), f.Absolute.Maximum},
		{"idle default", s(lifetime.AgentIdle), f.Idle.Default},
		{"idle maximum", s(lifetime.AgentIdleMaximum), f.Idle.Maximum},
		{"sessions default", lifetime.AgentSessions, f.Sessions.Default},
		{"sessions maximum", lifetime.AgentSessionsMaximum, f.Sessions.Maximum},
	} {
		if c.got != c.want || c.want == 0 {
			t.Errorf("%s: %d, the file says %d", c.name, c.got, c.want)
		}
	}
}
