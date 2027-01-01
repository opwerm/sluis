package pkgs

import (
	"strings"
	"testing"
)

// The package of programs ships the port beside the service. An update leaves the port open, and a removal closes it first, so that
// no connection starts the service again.
//
// verifies: REQ-KEYS-375
func TestAnUpdateLeavesThePortOfProgramsOpen(t *testing.T) {
	for _, s := range realSpecs(t) {
		if s.Name != "sluis-programs" {
			for name, body := range s.Scripts {
				if strings.Contains(body, ".socket") {
					t.Errorf("the script %s of %s names a port:\n%s", name, s.Name, body)
				}
			}
			continue
		}
		shipped := map[string]bool{}
		for _, f := range s.Extra {
			shipped[f.Path] = true
		}
		for _, u := range []string{"sluis-programs@.service", "sluis-programs@.socket"} {
			if !shipped[unitDir+u] {
				t.Errorf("sluis-programs lacks %s", u)
			}
		}
		if body := s.Scripts["postinst"]; !strings.Contains(body, "systemctl try-restart 'sluis-programs@*.service' || true") || strings.Contains(body, ".socket") {
			t.Errorf("the update restarts something else than the service:\n%s", body)
		}
		if body := s.Scripts["prerm"]; !strings.Contains(body, "systemctl stop 'sluis-programs@*.socket' 'sluis-programs@*.service' || true") {
			t.Errorf("the removal does not stop the port first:\n%s", body)
		}
		return
	}
	t.Error("there is no package sluis-programs")
}
