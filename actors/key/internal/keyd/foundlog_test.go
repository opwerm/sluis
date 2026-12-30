//go:build sluis_test

package keyd

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
)

// foundLines are the journal lines about the wraps of a data key, without what stands before the message.
func foundLines(log string) (out []string) {
	const message = `msg="the wraps of a data key are not as they should be"`
	for l := range strings.Lines(log) {
		if at := strings.Index(l, message); at >= 0 && strings.Contains(l[:at], "level=ERROR") {
			out = append(out, strings.TrimSpace(l[at:]))
		}
	}
	return out
}

// Alarm rules match this line by its message, by what=generation-gone and by the key that it names: a KV store, or the key of a program.
// So it is written here in full.
//
// verifies: REQ-KEYS-339
func TestTheLineAboutAGoneGenerationNamesTheKey(t *testing.T) {
	e, a, _ := twoNodes(t)
	plan := proto.Clone(e.plan).(*configv2alpha1.KeyPlan)
	plan.LeastGenerations = []*configv2alpha1.LeastGeneration{{Store: "team", Generation: 7}, {ProgramKey: "photos.root", Generation: 3}}
	e.putPlan(plan)
	log := captureLog(t)
	for range 2 {
		_ = a.srv.Rewrap(context.Background())
	}
	got := strings.Join(foundLines(log.String()), "\n")
	for _, want := range []string{
		`msg="the wraps of a data key are not as they should be" what=generation-gone purpose=secret generation=7 key=team`,
		`msg="the wraps of a data key are not as they should be" what=generation-gone purpose=program generation=3 key=photos.root`,
	} {
		if strings.Count(got+"\n", want+"\n") != 1 {
			t.Errorf("the lines are\n%s\nwant once\n%s", got, want)
		}
	}
}

// The data key of a tenant has no such name, and the line does not hold an empty one.
func TestTheLineAboutATenantsKeyNamesNoKey(t *testing.T) {
	_, a, _ := twoNodes(t)
	log := captureLog(t)
	a.srv.auditFound(t.Context(), keyRef{purpose: "pii", generation: 1, tenant: "acme"}, whatDoesNotOpen, "")
	want := `msg="the wraps of a data key are not as they should be" what=` + whatDoesNotOpen + ` purpose=pii generation=1`
	if got := foundLines(log.String()); len(got) != 1 || got[0] != want {
		t.Errorf("the lines are %q, want %q", got, want)
	}
}
