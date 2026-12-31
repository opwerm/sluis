//go:build sluis_test

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/cli"
)

// fakeAdmin is the part of key@'s admin service that lists and retires generations. It keeps what it was asked.
type fakeAdmin struct {
	fakeRotation
	list      *keyv2alpha1.ListKeyGenerationsResponse
	listErr   error
	retired   *keyv2alpha1.RetireKeyGenerationResponse
	retireErr error
	listed    []*keyv2alpha1.ListKeyGenerationsRequest
	asked     []*keyv2alpha1.RetireKeyGenerationRequest
}

func (f *fakeAdmin) ListKeyGenerations(_ context.Context, req *connect.Request[keyv2alpha1.ListKeyGenerationsRequest]) (*connect.Response[keyv2alpha1.ListKeyGenerationsResponse], error) {
	f.listed = append(f.listed, req.Msg)
	if f.listErr != nil {
		return nil, f.listErr
	}
	return connect.NewResponse(f.list), nil
}

func (f *fakeAdmin) RetireKeyGeneration(_ context.Context, req *connect.Request[keyv2alpha1.RetireKeyGenerationRequest]) (*connect.Response[keyv2alpha1.RetireKeyGenerationResponse], error) {
	f.asked = append(f.asked, req.Msg)
	if f.retireErr != nil {
		return nil, f.retireErr
	}
	return connect.NewResponse(f.retired), nil
}

var madeAt = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

// listOf is a key with the generations 1 and 2, of which the first is refused for the reason.
func listOf(refused string, values, compromise bool) *keyv2alpha1.ListKeyGenerationsResponse {
	return &keyv2alpha1.ListKeyGenerationsResponse{
		Newest: 2, LeastGeneration: 2, NeedsValuesMoved: values, MayBeCompromised: compromise, BeforeRetiring: "the words of key@",
		Generations: []*keyv2alpha1.KeyGeneration{
			{Generation: 1, MadeAt: timestamppb.New(madeAt), Item: true, WrappedHere: true, RetirableFrom: timestamppb.New(madeAt.Add(2 * time.Hour)), Refused: refused, RefusedPath: "generation"},
			{Generation: 2, MadeAt: timestamppb.New(madeAt), Item: true, WrappedHere: true, Refused: "order", RefusedPath: "generation"},
		},
	}
}

func retireArgs(sock string, more ...string) []string {
	return append([]string{"key", "retire", "--boundary", "prod", "--store", "dev", "--generation", "1", "--socket", sock}, more...)
}

// verifies: REQ-KEYS-381
func TestKeyGenerationsSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		refused string
		want    string
	}{
		{"", "can be retired now, when its values are moved"},
		{"wait", "wait until 2026-12-20T12:00:00Z"},
		{"least", "set least_generations of the KeyPlan to 2 or higher"},
		{"made-at", "rotate once more (`sluis key rotate --boundary prod --store dev`)"},
		{"nodes", "not every node has taken a newer generation yet: node2"},
		{"clock", "the clock of this node is not synchronised"},
		{"made-at/node", "do not say when they took a newer generation: node2"},
		{"wrap", "run the command on another node"},
	} {
		t.Run(c.refused, func(t *testing.T) {
			refused, _, ofNode := strings.Cut(c.refused, "/")
			f := &fakeAdmin{list: listOf(refused, true, false)}
			if ofNode {
				f.list.Generations[0].NodesBehind = []string{"node2"}
			}
			if c.refused == "nodes" {
				f.list.Generations[0].NodesBehind = []string{"node2"}
			}
			sock := serveKeyAdminStandIn(t, f)
			ta := newTestApp(t)
			if code := ta.do("key", "generations", "--boundary", "prod", "--store", "dev", "--socket", sock); code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, ta.err.String())
			}
			out := ta.out.String()
			for _, want := range []string{"store dev: newest generation that this node opens: 2; least_generations of the KeyPlan: 2",
				"generation 1  made 2026-12-20T10:00:00Z  can be retired from 2026-12-20T12:00:00Z", c.want, "the newest generation: it stays"} {
				if !strings.Contains(out, want) {
					t.Errorf("%q does not hold %q", out, want)
				}
			}
			if strings.Contains(out, "--compromised") {
				t.Errorf("%q names --compromised for a key that does not take it", out)
			}
			ta = newTestApp(t)
			ta.do("key", "generations", "--boundary", "prod", "--store", "dev", "--socket", sock, "--output", "json")
			g, _ := ta.object(t)["generations"].(map[string]any)
			rows, _ := g["generations"].([]any)
			if g["store"] != "dev" || g["least_generation"] != float64(2) || g["needs_values_moved"] != true || len(rows) != 2 {
				t.Errorf("the object: %v", g)
			}
		})
	}
}

// Nothing is deleted without the statement and the number, and a dry run deletes nothing at all.
//
// verifies: REQ-KEYS-381
func TestKeyRetireAsksBeforeItDeletes(t *testing.T) {
	for _, c := range []struct {
		name     string
		more     []string
		terminal bool
		typed    string
		exit     int
		asked    bool
		said     string
	}{
		{"dry run", []string{"--values-moved", "--dry-run"}, false, "", cli.ExitOK, false, "dry run: nothing was deleted"},
		{"no statement", []string{"--confirm", "store/dev/1"}, false, "", cli.ExitRefused, false, "Say --values-moved"},
		{"no terminal", []string{"--values-moved"}, false, "", cli.ExitUsage, false, "--confirm store/dev/1"},
		{"another number", []string{"--values-moved", "--confirm", "store/dev/2"}, false, "", cli.ExitUsage, false, "the confirmation is not store/dev/1: nothing was done"},
		{"the number alone", []string{"--values-moved", "--confirm", "1"}, false, "", cli.ExitUsage, false, "nothing was done"},
		{"typed wrong", []string{"--values-moved"}, true, "1\n", cli.ExitUsage, false, "Type store/dev/1 to go on"},
		{"typed", []string{"--values-moved"}, true, "store/dev/1\n", cli.ExitOK, true, "generation 1 is retired, 4 items deleted"},
		{"given", []string{"--values-moved", "--confirm", "store/dev/1"}, false, "", cli.ExitOK, true, "A restore from an archive"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeAdmin{list: listOf("", true, false), retired: &keyv2alpha1.RetireKeyGenerationResponse{Generation: 1, ItemsDeleted: 4, Audited: true}}
			sock := serveKeyAdminStandIn(t, f)
			ta := newTestApp(t)
			ta.terminal = func() bool { return c.terminal }
			ta.stdin = strings.NewReader(c.typed)
			if code := ta.do(retireArgs(sock, c.more...)...); code != c.exit {
				t.Errorf("exit %d: %s", code, ta.err.String())
			}
			if got := len(f.asked) == 1; got != c.asked {
				t.Errorf("key@ was asked to retire: %v", f.asked)
			}
			all := ta.out.String() + ta.err.String()
			for _, want := range []string{"GONE FOR GOOD", "BEFORE: the words of key@", "With --values-moved you state", c.said} {
				if !strings.Contains(all, want) {
					t.Errorf("%q does not hold %q", all, want)
				}
			}
			if c.asked && (!f.asked[0].GetValuesMoved() || f.asked[0].GetGeneration() != 1 || f.asked[0].GetStore() != "dev" || f.asked[0].GetCompromised()) {
				t.Errorf("key@ was asked %v", f.asked[0])
			}
		})
	}
}

// --compromised skips the wait and nothing else, for the keys that take it, and says what ends before it asks.
//
// verifies: REQ-KEYS-382
func TestKeyRetireOfACompromisedGeneration(t *testing.T) {
	cookie := func(more ...string) (*fakeAdmin, *testApp, int) {
		f := &fakeAdmin{list: listOf("wait", false, true), retired: &keyv2alpha1.RetireKeyGenerationResponse{Generation: 1, ItemsDeleted: 2, Audited: true}}
		sock := serveKeyAdminStandIn(t, f)
		ta := newTestApp(t)
		code := ta.do(append([]string{"key", "retire", "--boundary", "prod", "--purpose", "cookie", "--generation", "1", "--socket", sock}, more...)...)
		return f, ta, code
	}
	f, ta, code := cookie("--confirm", "cookie/1")
	if code != cli.ExitRefused || len(f.asked) != 0 || !strings.Contains(ta.err.String(), "wait until") {
		t.Errorf("without --compromised: exit %d, %s", code, ta.err.String())
	}
	f, ta, code = cookie("--compromised", "--confirm", "cookie/1")
	if code != cli.ExitOK || len(f.asked) != 1 || !f.asked[0].GetCompromised() {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	if said := ta.err.String(); !strings.Contains(said, "WHAT ENDS FOR PEOPLE") || !strings.Contains(said, "those people sign in again") {
		t.Errorf("what ends is not said: %q", said)
	}

	g := &fakeAdmin{list: listOf("wait", true, false)}
	sock := serveKeyAdminStandIn(t, g)
	ta = newTestApp(t)
	if code := ta.do(retireArgs(sock, "--compromised", "--values-moved", "--confirm", "store/dev/1")...); code != cli.ExitRefused || len(g.asked) != 0 {
		t.Errorf("a store key: exit %d, %s", code, ta.err.String())
	}
}

// The exit codes: a refusal is 3 with its reason, a run that did not finish is 1 and says to run the same command again, a generation that
// is gone already is 0.
//
// verifies: REQ-KEYS-381
func TestKeyRetireExitCodes(t *testing.T) {
	refusal := func(code connect.Code, reason, path string) error {
		return krefusal.New(code, reason, path)
	}
	for _, c := range []struct {
		name   string
		set    func(*fakeAdmin)
		exit   int
		reason string
		said   string
	}{
		{"refused by the list", func(f *fakeAdmin) { f.list = listOf("least", true, false) }, cli.ExitRefused, "least", "least_generations"},
		{"refused at the deletion", func(f *fakeAdmin) { f.retireErr = refusal(connect.CodeFailedPrecondition, "wait", "generation") }, cli.ExitRefused, "wait", "wait of this purpose"},
		{"stopped half way", func(f *fakeAdmin) { f.retireErr = refusal(connect.CodeUnavailable, "store", "") }, cli.ExitFailed, "", "run the same command again"},
		{"interrupted", func(f *fakeAdmin) { f.retireErr = connect.NewError(connect.CodeCanceled, errors.New("stopped")) }, cli.ExitFailed, "", "run the same command again"},
		{"no audit", func(f *fakeAdmin) { f.retireErr = refusal(connect.CodeUnavailable, "audit", "") }, cli.ExitFailed, "", "nothing was deleted"},
		{"older key@", func(f *fakeAdmin) { f.listErr = connect.NewError(connect.CodeUnimplemented, errors.New("no")) }, cli.ExitFailed, "", "older than this command"},
		{"no key", func(f *fakeAdmin) { f.listErr = refusal(connect.CodeFailedPrecondition, "no-key", "store") }, cli.ExitRefused, "no-key", "There is no key of that name"},
		{"gone already", func(f *fakeAdmin) {
			f.list.Generations = f.list.Generations[1:]
		}, cli.ExitOK, "", "it was retired already"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeAdmin{list: listOf("", true, false)}
			c.set(f)
			sock := serveKeyAdminStandIn(t, f)
			ta := newTestApp(t)
			if code := ta.do(retireArgs(sock, "--values-moved", "--confirm", "store/dev/1", "--output", "json")...); code != c.exit {
				t.Errorf("exit %d: %s", code, ta.out.String())
			}
			o := ta.object(t)
			said, _ := o["error"].(string)
			if c.exit == cli.ExitOK {
				r, _ := o["retire"].(map[string]any)
				if r["already"] != true || r["retired"] != false || len(f.asked) != 0 {
					t.Errorf("the object: %v", o)
				}
				return
			}
			if !strings.Contains(said, c.said) {
				t.Errorf("%q does not hold %q", said, c.said)
			}
			if reasons, _ := o["reasons"].([]any); c.reason != "" && (len(reasons) == 0 || reasons[0] != c.reason) {
				t.Errorf("reasons %v, want %s", reasons, c.reason)
			}
		})
	}
	ta := newTestApp(t)
	if code := ta.do("key", "retire", "--boundary", "prod", "--store", "dev"); code != cli.ExitUsage {
		t.Errorf("no --generation: exit %d", code)
	}
}

// A compromised generation does not wait for a node that is behind or for the clock: the command names the nodes before and after. A
// refusal "nodes" names them too.
//
// verifies: REQ-KEYS-382
func TestKeyRetireNamesTheNodesBehind(t *testing.T) {
	list := listOf("nodes", false, true)
	list.Generations[0].NodesBehind = []string{"node2"}
	f := &fakeAdmin{list: list, retired: &keyv2alpha1.RetireKeyGenerationResponse{Generation: 1, ItemsDeleted: 2, Audited: true, NodesBehind: []string{"node2"}}}
	sock := serveKeyAdminStandIn(t, f)
	ta := newTestApp(t)
	args := []string{"key", "retire", "--boundary", "prod", "--purpose", "cookie", "--generation", "1", "--socket", sock, "--confirm", "cookie/1"}
	if code := ta.do(args...); code != cli.ExitRefused || len(f.asked) != 0 || !strings.Contains(ta.err.String(), "node2") {
		t.Errorf("without --compromised: exit %d, %s", code, ta.err.String())
	}
	ta = newTestApp(t)
	if code := ta.do(append(args, "--compromised")...); code != cli.ExitOK || len(f.asked) != 1 {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	if said := ta.err.String(); !strings.Contains(said, "NODES BEHIND: node2") {
		t.Errorf("before the deletion: %q", said)
	}
	if out := ta.out.String(); !strings.Contains(out, "Behind when it was retired: node2") {
		t.Errorf("after it: %q", out)
	}

	refusal := krefusal.New(connect.CodeFailedPrecondition, "nodes", "keyplan.node_keys")
	var ce *connect.Error
	if !errors.As(refusal, &ce) {
		t.Fatal("not a connect error")
	}
	detail, err := connect.NewErrorDetail(&keyv2alpha1.NodesBehind{Nodes: []string{"node3"}})
	if err != nil {
		t.Fatal(err)
	}
	ce.AddDetail(detail)
	g := &fakeAdmin{list: listOf("", false, true), retireErr: refusal}
	sock = serveKeyAdminStandIn(t, g)
	ta = newTestApp(t)
	if code := ta.do("key", "retire", "--boundary", "prod", "--purpose", "cookie", "--generation", "1", "--socket", sock, "--confirm", "cookie/1"); code != cli.ExitRefused ||
		!strings.Contains(ta.err.String(), "Behind: node3") {
		t.Errorf("a refusal at the deletion: exit %d, %s", code, ta.err.String())
	}
}

func TestKeyRetirePointsToTheRewrapOfPeople(t *testing.T) {
	for _, c := range []struct{ purpose, tenant, want string }{
		{"data", "acme", "--data-generation"},
		{"credential", "acme", "--credential-generation"},
		{"data", "", ""},
		{"chain", "acme", ""},
	} {
		if got := personsRewrapFlag(c.purpose, c.tenant); got != c.want {
			t.Errorf("%s of %q: %q, want %q", c.purpose, c.tenant, got, c.want)
		}
	}
	if got := retireMeans("values", ""); !strings.Contains(got, "sluis persons rewrap") {
		t.Errorf("the refusal says %q", got)
	}
}

// The confirmation names the tenant, the key and the number; a node without a time is not called a node behind.
//
// verifies: REQ-KEYS-381
func TestKeyRetireConfirmationNamesTheKey(t *testing.T) {
	for _, c := range []struct {
		k    keySelector
		want string
	}{
		{keySelector{store: "dev"}, "store/dev/1"},
		{keySelector{program: "photos.root"}, "program/photos.root/1"},
		{keySelector{purpose: "data", tenant: "acme"}, "acme/data/1"},
		{keySelector{purpose: "cookie"}, "cookie/1"},
	} {
		if got := confirmation(&c.k, 1); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
	list := listOf("made-at", false, true)
	list.Generations[0].NodesBehind = []string{"node2"}
	f := &fakeAdmin{list: list, retired: &keyv2alpha1.RetireKeyGenerationResponse{Generation: 1, ItemsDeleted: 2, Audited: true}}
	sock := serveKeyAdminStandIn(t, f)
	ta := newTestApp(t)
	if code := ta.do("key", "retire", "--boundary", "prod", "--purpose", "cookie", "--generation", "1", "--socket", sock, "--compromised", "--confirm", "cookie/1"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, ta.err.String())
	}
	if said := ta.err.String(); !strings.Contains(said, "NODES WITHOUT A TIME: node2") || strings.Contains(said, "NODES BEHIND") {
		t.Errorf("before the deletion: %q", said)
	}
}
