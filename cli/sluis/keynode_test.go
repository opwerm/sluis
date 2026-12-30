//go:build sluis_test

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/pinrelease"
)

const stolenLabel = "wjgghbj62gvqm4cmda277jtyslkavo5536hifl5m2hrzi6p5j2aa"

// fakeNodeAdmin is a key@ whose KeyPlan has a node to withdraw.
type fakeNodeAdmin struct {
	fakeKeyAdmin
	node    *keyv2alpha1.DescribeNodeResponse
	refused error
	asked   string
	wait    uint32
	left    time.Duration // the time that the call had, when it came
	even    bool
	partial bool
}

func (f *fakeNodeAdmin) DescribeNode(ctx context.Context, req *connect.Request[keyv2alpha1.DescribeNodeRequest]) (*connect.Response[keyv2alpha1.DescribeNodeResponse], error) {
	f.asked, f.wait = req.Msg.GetNode(), req.Msg.GetWaitSeconds()
	if at, ok := ctx.Deadline(); ok {
		f.left = time.Until(at)
	}
	if f.refused != nil {
		return nil, f.refused
	}
	return connect.NewResponse(f.node), nil
}

func (f *fakeNodeAdmin) Revoke(_ context.Context, req *connect.Request[keyv2alpha1.RevokeRequest]) (*connect.Response[keyv2alpha1.RevokeResponse], error) {
	f.got, f.even = req.Msg.GetDeclaration(), req.Msg.GetEvenIfKeysAreLost()
	if f.refuse != nil {
		return nil, f.refuse
	}
	d, err := pinrelease.DecodeDeclaration(f.got, 1)
	if err != nil {
		return nil, krefusal.New(connect.CodeInvalidArgument, "schema", "kids")
	}
	out := &keyv2alpha1.RevokeResponse{Audited: true}
	for _, k := range d.GetKids() {
		out.Keys = append(out.Keys, &keyv2alpha1.RevokedKey{Kid: k})
	}
	for _, r := range d.GetRecipients() {
		out.Recipients = append(out.Recipients, &keyv2alpha1.RevokedRecipient{Recipient: r, Pending: f.partial})
	}
	if f.partial {
		e := krefusal.New(connect.CodeUnavailable, "partial", "")
		detail, derr := connect.NewErrorDetail(out)
		if derr != nil {
			return nil, derr
		}
		e.AddDetail(detail)
		return nil, e
	}
	return connect.NewResponse(out), nil
}

func stolenNode() *keyv2alpha1.DescribeNodeResponse {
	return &keyv2alpha1.DescribeNodeResponse{Node: "core2", Recipient: stolenLabel, NodeKey: make([]byte, 1665), Kids: []string{kidA, kidB},
		RecipientIndex: 1, NodeKeyIndex: 1, SlotMapIndex: 2, Left: []string{"core1", "core3"}}
}

// withdrawApp is an app beside a key@ that knows the node, whose keys no key set lists.
func withdrawApp(t *testing.T, f *fakeNodeAdmin) (*testApp, func(args ...string) int) {
	t.Helper()
	sock := serveKeyAdmin(t, f)
	issuer := servePublic(t, &keySetServer{kids: none})
	entrySock := serveEntry(t, &keySetServer{kids: none}, issuer)
	ta := newTestApp(t)
	ta.stdin = strings.NewReader("")
	return ta, func(args ...string) int {
		return ta.do(append([]string{"key", "revoke", "--boundary", "dev", "--socket", sock, "--entry-socket", entrySock, "--wait", "0"}, args...)...)
	}
}

// The command names every signing key of the node and its pair in one declaration, delivers it, and says what is left to do: the entries
// that leave the KeyPlan, and the document for the config source.
//
// verifies: REQ-KEYS-352
func TestKeyRevokeWithdrawsANode(t *testing.T) {
	f := &fakeNodeAdmin{node: stolenNode()}
	ta, run := withdrawApp(t, f)
	if code := run("--node", "core2", "--reason", "lost-board", "--confirm-node", "core2"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	d, err := pinrelease.DecodeDeclaration(f.got, 1)
	if err != nil {
		t.Fatal(err)
	}
	if f.asked != "core2" || f.even || d.GetBoundary() != "dev" || d.GetReason() != "lost-board" || !d.GetAllowUnknown() ||
		!slices.Equal(d.GetKids(), []string{kidA, kidB}) || !slices.Equal(d.GetRecipients(), []string{stolenLabel}) {
		t.Fatalf("the declaration = %v, even %t", d, f.even)
	}
	for _, want := range []string{
		kidA + " revoked\n", stolenLabel + " withdrawn\n", "confirmed\n", "nothing was deleted",
		"default.recipients[1]  " + stolenLabel + "\n", "default.node_keys[1]  AAAA", "(2220 characters)\n", "default.slot_map[2]  node: core2\n",
		"set remove_unlisted_wraps: true", "     recipients:\n       - " + stolenLabel + "\n", "wraps for or by unlisted pairs: 0",
		"Every board must run this release before that", "on wrapping new keys", "covers the boundary dev alone: repeat it",
	} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("the output does not say %q:\n%s", want, ta.out.String())
		}
	}
	// The steps, in the order to do them: the other boards come before the config source, and the document stands right under its line.
	rest := ta.out.String()
	for _, want := range []string{
		"1. Cut the board off", "2. Run this command on each board that is left now: core1, core3.",
		"3. Put this declaration into the config source of every board, as key-revocation-declaration.jws:\n     # A key revocation declaration", "     boundary: dev\n",
		"4. Take these entries out of the KeyPlan", "wraps for or by unlisted pairs: 0", "5. Give each KV store and each key of a program a new data key, as soon as 1 and 2 are done.",
		"sluis key rotate --boundary dev --store NAME\n", "sluis key rotate --boundary dev --program-key PROGRAM.KEY\n",
		"Exit 6 is not finished", "Set least_generations", "rotate again directly after", "wait a minute", "name each new generation in", "Exit 0 speaks of the store as it is now",
		"first end that access, then rotate, and rotate once more", "--generation N and the new number on every other board. It must say \"was there already\"", "restart key@ there",
		"sluis kv rewrap NAME --generation N", "6. Change every secret", "7. A board in its place",
	} {
		_, after, ok := strings.Cut(rest, want)
		if !ok {
			t.Fatalf("after the steps before it, the output does not say %q:\n%s", want, ta.out.String())
		}
		rest = after
	}
	if say := ta.err.String(); !strings.Contains(say, "boards that are left: core1, core3") || !strings.Contains(say, "up to a minute") || strings.Contains(say, "the store says") {
		t.Errorf("stderr = %q", say)
	}
	// key@ looks at every data key for as long, and the call does not end before that.
	if f.wait != 60 || f.left < 70*time.Second {
		t.Errorf("key@ was asked to wait %d s, and the call had %v", f.wait, f.left)
	}

	// As JSON, with the declaration in a file, and a key that is only in the published key set.
	kid := "S6so4ozvKppaEWY0wKql5mscesqW7SqnwqkfyQ_fabw"
	out := filepath.Join(t.TempDir(), "core2.yaml")
	if code := run("--node", "core2", "--reason", "lost-board", "--confirm-node", "core2", "--kid", kid, "--kid", kidA, "--out", out, "--output", "json"); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	r, _ := ta.object(t)["revoke"].(map[string]any)
	n, _ := r["node"].(map[string]any)
	plan, _ := n["key_plan"].([]any)
	if n["name"] != "core2" || n["recipient"] != stolenLabel || len(plan) != 3 || r["written"] != out || n["remove_unlisted_wraps"] != false {
		t.Fatalf("the object = %v", r)
	}
	if e, _ := plan[1].(map[string]any); len(e["value"].(string)) != 2220 {
		t.Errorf("node_keys is not whole: %v", e)
	}
	b, err := os.ReadFile(out) //nolint:gosec // the test's own temporary file
	if err != nil || string(b) != string(f.got) || n["declaration"] != string(f.got) {
		t.Errorf("the file, the JSON and the delivery are not one document: %v", err)
	}
	if d, err = pinrelease.DecodeDeclaration(f.got, 1); err != nil || !slices.Equal(d.GetKids(), []string{kidA, kidB, kid}) {
		t.Errorf("the kids = %v, %v", d.GetKids(), err)
	}

	// With the declaration in a file and one board left there is nothing to run elsewhere, and the file is named in place of the text.
	f.node.Left = []string{"core1"}
	if code := run("--node", "core2", "--reason", "lost-board", "--confirm-node", "core2", "--out", filepath.Join(t.TempDir(), "again.yaml")); code != 0 {
		t.Fatalf("exit %d; %s", code, ta.err.String())
	}
	if got := ta.out.String(); !strings.Contains(got, "2. No other board is left") || !strings.Contains(got, "again.yaml into the config source of every board, as key-revocation-declaration.jws.\n   Keep what") ||
		strings.Contains(got, "on every other board") {
		t.Errorf("the output = %s", got)
	}
}

// Signing keys that only the signing ring gives the node are told before the confirmation and in the answer, each with the command that
// revokes it. The declaration does not name them, and that command revokes it.
//
// verifies: REQ-KEYS-359
func TestKeyRevokeTellsTheKeysThatOnlyTheRingKnows(t *testing.T) {
	const x, y = "S6so4ozvKppaEWY0wKql5mscesqW7SqnwqkfyQ_fabw", "DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	f := &fakeNodeAdmin{node: stolenNode()}
	f.node.UnlistedKids, f.node.UnlistedCount = []string{x, y}, 5
	ta, run := withdrawApp(t, f)
	args := []string{"--node", "core2", "--reason", "lost-board"}
	command := func(kid string) string {
		return "    sluis key revoke --boundary dev --node core2 --reason lost-board --kid " + kid + "\n"
	}
	said := func(when, text string, count string, kids ...string) {
		t.Helper()
		shown := fmt.Sprintf("does not list: %s. Shown here: %d, and never more than 64\n", count, len(kids))
		for _, want := range []string{shown, "whoever can write the store", "and 3 more, which the published key set shows"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q is not said:\n%s", when, want, text)
			}
		}
		for _, kid := range []string{x, y} {
			if strings.Contains(text, command(kid)) != slices.Contains(kids, kid) {
				t.Errorf("%s: the command of %s:\n%s", when, kid, text)
			}
		}
	}
	ta.stdin, ta.terminal = strings.NewReader("no\n"), func() bool { return true }
	if code := run(args...); code != 2 || f.got != nil {
		t.Fatalf("exit %d, delivered %t", code, f.got != nil)
	}
	before, _, asked := strings.Cut(ta.err.String(), "Type its name to go on")
	if !asked {
		t.Fatalf("the name was not asked: %s", ta.err.String())
	}
	said("before the confirmation", before, "5", x, y)

	args = append(args, "--confirm-node", "core2")
	if code := run(args...); code != 0 || strings.Contains(string(f.got), x) || strings.Contains(string(f.got), y) {
		t.Fatalf("exit %d, delivered:\n%s", code, f.got)
	}
	said("in the answer", ta.out.String(), "5", x, y)
	if code := run(append(args, "--kid", x)...); code != 0 || !strings.Contains(string(f.got), "  - "+x+"\n") {
		t.Fatalf("with --kid: exit %d, delivered:\n%s", code, f.got)
	}
	said("after one is named", ta.out.String(), "4", y)
	if code := run(append(args, "--output", "json")...); code != 0 {
		t.Fatalf("exit %d", code)
	}
	r, _ := ta.object(t)["revoke"].(map[string]any)
	n, _ := r["node"].(map[string]any)
	keys, _ := n["unlisted_keys"].([]any)
	if len(keys) != 2 || n["unlisted_count"] != float64(5) {
		t.Fatalf("the object = %v", n)
	}
	if k, _ := keys[0].(map[string]any); k["kid"] != x || k["command"] != strings.TrimSpace(command(x)) {
		t.Errorf("the first key = %v", k)
	}
	if code := run(args...); code != 0 || strings.Contains(ta.out.String(), "--even-if-keys-are-lost") {
		t.Errorf("a command without the flag tells to give it: exit %d; %s", code, ta.out.String())
	}

	// With the flag, what the command prints for another run has it too: key@ would refuse that run without it.
	forced := append(slices.Clone(args), "--even-if-keys-are-lost")
	if code := run(forced...); code != 0 {
		t.Fatalf("with the flag: exit %d; %s", code, ta.err.String())
	}
	for _, want := range []string{strings.TrimSuffix(command(x), "\n") + " --even-if-keys-are-lost\n", "Give it --even-if-keys-are-lost there too"} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("with the flag, %q is not said:\n%s", want, ta.out.String())
		}
	}
	f.got = nil
	_, printed, _ := strings.Cut(ta.out.String(), "    sluis key revoke ")
	printed, _, _ = strings.Cut(printed, "\n")
	if code := run(append(strings.Fields(strings.TrimPrefix(printed, "--boundary dev ")), "--confirm-node", "core2")...); code != 0 || !f.even || !strings.Contains(string(f.got), "  - "+x+"\n") {
		t.Errorf("the command that was printed: exit %d, the flag passed on %t, delivered:\n%s", code, f.even, f.got)
	}

	f.node = stolenNode()
	if code := run(args...); code != 0 || strings.Contains(ta.out.String()+ta.err.String(), "signing ring") {
		t.Errorf("with none: exit %d; %s%s", code, ta.out.String(), ta.err.String())
	}
	f.node.Kids, f.node.UnlistedKids, f.node.UnlistedCount = nil, []string{x}, 1
	if code := run(args...); code != 2 || !strings.Contains(ta.err.String(), command(x)) {
		t.Errorf("with no listed key: exit %d; %s", code, ta.err.String())
	}
	f.node = stolenNode()
	f.node.RingUnread = true
	if code := run(args...); code != 0 || !strings.Contains(ta.err.String(), "ring could not be read") || !strings.Contains(ta.out.String(), "ring could not be read") {
		t.Errorf("a ring that was not read: exit %d; %s%s", code, ta.out.String(), ta.err.String())
	}
}

// The name of the node is given twice: typed at a terminal, or by a flag where there is none. Another name does nothing.
//
// verifies: REQ-KEYS-352
func TestKeyRevokeAsksForTheNameOfTheNodeAgain(t *testing.T) {
	for _, c := range []struct {
		name, typed string
		terminal    bool
		args        []string
		code        int
	}{
		{"typed", "core2\n", true, nil, 0},
		{"typed with no newline", " core2", true, nil, 0},
		{"another name typed", "core3\n", true, nil, 2},
		{"nothing typed", "\n", true, nil, 2},
		{"the end of the input", "", true, nil, 2},
		{"no terminal", "core2\n", false, nil, 2},
		{"the flag", "", false, []string{"--confirm-node", "core2"}, 0},
		{"the flag with another name", "core2\n", true, []string{"--confirm-node", "core1"}, 2},
	} {
		f := &fakeNodeAdmin{node: stolenNode()}
		ta, run := withdrawApp(t, f)
		ta.stdin, ta.terminal = io.Reader(strings.NewReader(c.typed)), func() bool { return c.terminal }
		if code := run(append([]string{"--node", "core2", "--reason", "lost-board"}, c.args...)...); code != c.code {
			t.Errorf("%s: exit %d, want %d; %s", c.name, code, c.code, ta.err.String())
		}
		if (f.got != nil) != (c.code == 0) {
			t.Errorf("%s: delivered %t", c.name, f.got != nil)
		}
	}
}

// What key@ refuses is said in plain words, with exit 3, and nothing is delivered. Data keys that would be lost are named.
//
// verifies: REQ-KEYS-349, REQ-KEYS-352, REQ-KEYS-356
func TestKeyRevokeRefusesANodeThatCannotGo(t *testing.T) {
	for reason, say := range map[string]string{
		"unknown-node": "no node of that name", "this-node": "run the command on a board that is left", "last-board": "no other board",
	} {
		f := &fakeNodeAdmin{refused: krefusal.New(connect.CodeFailedPrecondition, reason, "node")}
		ta, run := withdrawApp(t, f)
		if code := run("--node", "core2", "--reason", "lost-board", "--confirm-node", "core2"); code != 3 || f.got != nil || !strings.Contains(ta.err.String(), say) {
			t.Errorf("%s: exit %d, delivered %t; %s", reason, code, f.got != nil, ta.err.String())
		}
	}

	f := &fakeNodeAdmin{node: stolenNode()}
	f.node.KeysLost, f.node.Lost, f.node.KeysRecoverable = 3, []string{"data/1 of the tenant acme", "secret/team/2"}, 1
	ta, run := withdrawApp(t, f)
	args := []string{"--node", "core2", "--reason", "lost-board", "--confirm-node", "core2"}
	if code := run(args...); code != 3 || f.got != nil {
		t.Errorf("keys would be lost: exit %d, delivered %t", code, f.got != nil)
	}
	for _, want := range []string{"data keys that would be lost with it: 3", "data/1 of the tenant acme", "secret/team/2", "and 1 more", "--even-if-keys-are-lost",
		"of these, with a wrap for a recovery key of the KeyPlan: 1. Only those can come back", "What is sealed under the others stays closed"} {
		if !strings.Contains(ta.err.String(), want) {
			t.Errorf("stderr does not say %q: %s", want, ta.err.String())
		}
	}
	if strings.Contains(ta.err.String(), "may still fall") {
		t.Errorf("the walk ended, and stderr says that the number may fall: %s", ta.err.String())
	}
	f.node.MayFall = true
	if code := run(args...); code != 3 || f.got != nil || !strings.Contains(ta.err.String(), "the number may still fall") || !strings.Contains(ta.err.String(), "Run the command again") {
		t.Errorf("the walk did not end: exit %d, delivered %t; %s", code, f.got != nil, ta.err.String())
	}
	if code := run(append(args, "--even-if-keys-are-lost", "--output", "json")...); code != 0 || !f.even {
		t.Errorf("with the flag: exit %d, passed on %t; %s", code, f.even, ta.err.String())
	}
	node, _ := ta.object(t)["revoke"].(map[string]any)["node"].(map[string]any)
	if node["keys_lost"] != float64(3) || node["keys_recoverable"] != float64(1) {
		t.Errorf("the numbers of the answer: %v", node)
	}
	// The store alone says that another board is withdrawn: a person judges that.
	f.node.KeysLost, f.node.OnlyStored = 0, []string{"core3"}
	if code := run(args...); code != 0 || !strings.Contains(ta.err.String(), "no declaration on this board does: core3\n") {
		t.Errorf("a board that only the store withdraws: exit %d; %s", code, ta.err.String())
	}
	// key@ counts again when it takes the declaration.
	f.node.KeysLost, f.got, f.refuse = 0, nil, krefusal.New(connect.CodeFailedPrecondition, "keys-lost", "recipients")
	if code := run(args...); code != 3 || !strings.Contains(ta.err.String(), "data keys would be lost with this board") {
		t.Errorf("a refusal of the delivery: exit %d; %s", code, ta.err.String())
	}
}

// A delivery that stopped half way says which part is not done, and what is left to do; the same command again completes it.
//
// verifies: REQ-KEYS-350
func TestKeyRevokeReportsAWithdrawalInPart(t *testing.T) {
	f := &fakeNodeAdmin{node: stolenNode(), partial: true}
	ta, run := withdrawApp(t, f)
	args := []string{"--node", "core2", "--reason", "lost-board", "--confirm-node", "core2"}
	if code := run(args...); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, want := range []string{kidA + " revoked\n", stolenLabel + " not yet withdrawn\n", "deliver the same declaration again", "What is left to do"} {
		if !strings.Contains(ta.err.String(), want) {
			t.Errorf("stderr does not say %q: %s", want, ta.err.String())
		}
	}
	first := string(f.got)
	f.partial = false
	if code := run(args...); code != 0 || string(f.got) != first {
		t.Errorf("the same command again: exit %d, the same document %t; %s", code, string(f.got) == first, ta.err.String())
	}
}

// A plan with no slot map names a node by the label of its pair, and has none of its signing keys: they are named with --kid, or nothing
// is done. A mix with the other forms of the command is a usage error.
//
// verifies: REQ-KEYS-352
func TestKeyRevokeOfANodeWithoutASlotMap(t *testing.T) {
	f := &fakeNodeAdmin{node: stolenNode()}
	f.node.Node, f.node.Kids = "", nil
	ta, run := withdrawApp(t, f)
	args := []string{"--node", stolenLabel, "--reason", "lost-board", "--confirm-node", stolenLabel}
	if code := run(args...); code != 2 || f.got != nil || !strings.Contains(ta.err.String(), "--kid") {
		t.Errorf("with no key: exit %d; %s", code, ta.err.String())
	}
	if code := run(append(args, "--kid", kidA)...); code != 0 || strings.Contains(ta.out.String(), "slot_map") {
		t.Errorf("with a key: exit %d; %s%s", code, ta.err.String(), ta.out.String())
	}
	f.got = nil
	for name, extra := range map[string][]string{
		"a file": {"--declaration", "x"}, "the check": {"--check"}, "allow-unknown": {"--allow-unknown"}, "a bad key": {"--kid", "x"}, "a reason": {"--reason", "because"},
	} {
		if code := run(append(slices.Clone(args), extra...)...); code != 2 || f.got != nil {
			t.Errorf("%s: exit %d, delivered %t", name, code, f.got != nil)
		}
	}
	for name, alone := range map[string][]string{
		"--confirm-node": {"--kid", kidA, "--reason", "drill", "--confirm-node", "core2"}, "--even-if-keys-are-lost": {"--check", "--kid", kidA, "--even-if-keys-are-lost"},
	} {
		if code := ta.do(append([]string{"key", "revoke", "--boundary", "dev"}, alone...)...); code != 2 {
			t.Errorf("%s alone: exit %d", name, code)
		}
	}
}

// Data keys that key@ could not count are not said to be none: the command stops with its own reason, and goes on only with the flag.
//
// verifies: REQ-KEYS-365
func TestKeyRevokeStopsWhenTheKeysCouldNotBeCounted(t *testing.T) {
	f := &fakeNodeAdmin{node: stolenNode()}
	f.node.KeysUncounted = true
	ta, run := withdrawApp(t, f)
	args := []string{"--node", "core2", "--reason", "lost-board", "--confirm-node", "core2"}
	if code := run(args...); code != 3 || f.got != nil {
		t.Fatalf("exit %d, delivered %t", code, f.got != nil)
	}
	say := ta.err.String()
	for _, want := range []string{"would be lost with it: not counted", "the data keys could not be counted", "Nothing was done", "--even-if-keys-are-lost"} {
		if !strings.Contains(say, want) {
			t.Errorf("stderr does not say %q: %s", want, say)
		}
	}
	if strings.Contains(say, "would be lost with it: 0") {
		t.Errorf("stderr says that nothing is lost: %s", say)
	}
	if code := run(append(args, "--even-if-keys-are-lost", "--output", "json")...); code != 0 || !f.even {
		t.Fatalf("with the flag: exit %d, the flag passed on %t; %s", code, f.even, ta.err.String())
	}
	r, _ := ta.object(t)["revoke"].(map[string]any)
	if n, _ := r["node"].(map[string]any); n["keys_uncounted"] != true {
		t.Errorf("the object = %v", r)
	}
}
