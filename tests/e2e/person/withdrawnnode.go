package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/proto"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	policyv2alpha1 "sluis.id/gen/go/sluis/policy/v2alpha1"
	"sluis.id/gen/go/sluis/policy/v2alpha1/policyv2alpha1connect"
	signerv2alpha1 "sluis.id/gen/go/sluis/signer/v2alpha1"
	"sluis.id/gen/go/sluis/signer/v2alpha1/signerv2alpha1connect"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/rpc"
)

// The withdrawn node (`just local-lost-node-smoke withdrawn`, docs/security/incident-response.md, "A board"): one node of three
// is stolen, and an operator goes through the steps of the page with the real commands, whose exit codes are checked. Nothing is
// restored. node-2 and node-3 are key@ with a key store of its own, store@ and signer once more (`local.sh add-node`), on the one
// rqlite; the people's side of the installation stays with node-1. The thief keeps node-3 with all its volumes, its old
// configuration and its way to the database, which is worse than a board that was cut off.
//
// Before it is stolen node-3 makes generation 2 of the key of the KV store, whose wraps are good, so values are sealed under a key
// that only the stolen node made.
//
// The token keys of new nodes sign at once only in the first quarter of an hour of an installation (actors/signer/src/ring.rs), so
// this form runs soon after `just local-up`.

const (
	stolenNode = 3
	// planWait is how long a change of the KeyPlan may take to reach key@ of a node.
	planWait = 90 * time.Second
	// unlistedWait is how long key@ may take to delete the wraps of a node that left the plan.
	unlistedWait = 5 * time.Minute
)

var slotMapRE = regexp.MustCompile(`(?m)^slot map: (.+)$`)

// boardOut is the JSON object of the commands of an operator on a node.
type boardOut struct {
	Outcome string   `json:"outcome"`
	Reasons []string `json:"reasons"`
	Error   string   `json:"error"`
	Rotate  struct {
		Generation uint32 `json:"generation"`
		Already    bool   `json:"already"`
	} `json:"rotate"`
	Revoke struct {
		Keys       []revokedKey `json:"keys"`
		Audited    bool         `json:"audited"`
		Recipients []struct {
			Recipient string `json:"recipient"`
			Already   bool   `json:"already"`
		} `json:"recipients"`
		Node struct {
			Left            []string `json:"left"`
			KeysLost        uint32   `json:"keys_lost"`
			KeysRecoverable uint32   `json:"keys_recoverable"`
			Declaration     string   `json:"declaration"`
			KeyPlan         []struct {
				Path string `json:"path"`
			} `json:"key_plan"`
		} `json:"node"`
		Confirmation struct {
			Confirmed bool `json:"confirmed"`
			Addresses []struct {
				Name  string `json:"name"`
				State string `json:"state"`
			} `json:"addresses"`
		} `json:"confirmation"`
	} `json:"revoke"`

	code   int
	stderr string
}

// onNode is the name of a volume or service of a node: node-1 has those of the installation.
func onNode(name string, node int) string {
	if node == 1 {
		return name
	}
	return name + "-" + strconv.Itoa(node)
}

// onBoard runs `sluis key ...` as root on a node, as an operator does there, and returns its exit code with what it printed. key@'s
// admin socket serves root only; the capability opens a socket that key@'s user owns.
func (c *config) onBoard(ctx context.Context, node int, args ...string) (*boardOut, error) {
	return c.sluisIn(ctx, "0:0", "none", []string{"--cap-add", "DAC_OVERRIDE", "-v", c.project + "_" + onNode("run-key", node) + ":/run/sluis/key:ro",
		"-v", c.project + "_run-entry:/run/sluis/entry:ro"}, args...)
}

// sluisIn runs the CLI with `--output json` in a container.
func (c *config) sluisIn(ctx context.Context, user, network string, more []string, args ...string) (*boardOut, error) {
	a := append([]string{"run", "--rm", "--network", network, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--user", user, "-v", c.cli + ":/sluis:ro", "--entrypoint", "/sluis"}, more...)
	a = append(append(a, c.image()), args...)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", append(a, "--output", "json")...) //nolint:gosec // the arguments are built here
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return nil, err
	}
	o := &boardOut{code: cmd.ProcessState.ExitCode(), stderr: stderr.String()}
	if json.Unmarshal(stdout.Bytes(), o) != nil {
		return nil, fmt.Errorf("sluis %s: exit %d and no object: %s", strings.Join(args[:2], " "), o.code, firstLine(stderr.String()+stdout.String()))
	}
	return o, nil
}

// exits requires one of the exit codes.
func (o *boardOut) exits(what string, codes ...int) error {
	if slices.Contains(codes, o.code) {
		fmt.Printf("%-14s exit %d\n", what+":", o.code)
		return nil
	}
	return fmt.Errorf("%s: exit %d, want %v: %s %v %s\n%s", what, o.code, codes, o.Outcome, o.Reasons, o.Error, o.stderr)
}

// until tries f every few seconds until it is well or the time is over.
func until(ctx context.Context, limit time.Duration, f func() error) error {
	for deadline := time.Now().Add(limit); ; {
		err := f()
		if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		time.Sleep(3 * time.Second)
	}
}

// withdrawal is what one run holds of the three nodes.
type withdrawal struct {
	*lostNode
	labels map[int]string // the label of the pair of each node
	kids   []string       // the token keys of the stolen node, from its slot map
	token  string         // a token that the stolen node signed before the theft
	good   uint32         // the generation that is left in use
}

// withdraw is the whole run.
func (l *lostNode) withdraw(ctx context.Context) error {
	w := &withdrawal{lostNode: l, labels: map[int]string{}}
	for _, step := range []func(context.Context) error{w.threeNodes, w.theft, w.revoke, w.leavePlan, w.newKeys, w.thiefGetsNothing, w.restart} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}

// threeNodes makes the installation that loses a node: a recovery pair, a value, two more nodes, a token by the third, and a
// generation of the store's key that the third makes.
func (w *withdrawal) threeNodes(ctx context.Context) error {
	cfg := w.cfg
	if err := w.listFirstRecovery(ctx); err != nil {
		return err
	}
	fmt.Println("== 2. sluis login (alice), and the KV secret A")
	if _, err := w.s.login(ctx); err != nil {
		return fmt.Errorf("sluis login: %w", err)
	}
	var err error
	if w.a, err = w.put(ctx, "a"); err != nil {
		return err
	}
	fmt.Println("== 3. node-2 and node-3 join: key@, store@ and signer of their own, listed in the KeyPlan with the slot map")
	for _, n := range []int{2, stolenNode} {
		if _, err := cfg.local(ctx, "add-node", strconv.Itoa(n)); err != nil {
			return err
		}
	}
	for _, n := range []int{1, 2, stolenNode} {
		out, err := w.check(ctx, n)
		if err != nil {
			return err
		}
		label := pairLabelRE.FindStringSubmatch(out)
		if label == nil {
			return fmt.Errorf("key check of node-%d names no pair", n)
		}
		w.labels[n] = label[1]
		if n == stolenNode {
			if w.kids, err = tokenKids(out); err != nil {
				return err
			}
		}
	}
	for n := 1; n <= stolenNode; n++ {
		if err := until(ctx, 2*rewrapWait, func() error { return w.whole(ctx, n) }); err != nil {
			return err
		}
	}
	fmt.Println("wraps:         on each node key check finds no data key without a wrap for a listed recipient")

	fmt.Println("== 4. node-3 signs a token, opens a value, and makes generation 2 of the store's key")
	if err := until(ctx, 2*time.Minute, func() error {
		token, kid, err := w.signOn(ctx, stolenNode)
		if err != nil {
			return fmt.Errorf("node-3 signs no token (a new node signs at once only soon after `just local-up`): %w", err)
		}
		if !slices.Contains(w.kids, kid) {
			return fmt.Errorf("node-3 signed with %s, which its slot map does not list", kid)
		}
		w.token = token
		return w.accepted(ctx)
	}); err != nil {
		return err
	}
	fmt.Println("token:         signed by node-3 and accepted with the published key set")
	for _, n := range []int{2, stolenNode} {
		if err := w.opensOn(ctx, n); err != nil {
			return fmt.Errorf("before the theft: %w", err)
		}
	}
	fmt.Println("open:          node-2 and node-3 open what node-1 sealed")
	o, err := cfg.onBoard(ctx, stolenNode, "key", "rotate", "--boundary", boundary, "--store", kvStore)
	if err != nil {
		return err
	}
	if err := o.exits("rotate node-3", 0); err != nil {
		return err
	}
	if o.Rotate.Generation != 2 {
		return fmt.Errorf("node-3 made generation %d, want 2: this form needs a new installation", o.Rotate.Generation)
	}
	if err := until(ctx, kvNewKeyWait, func() error { return w.newest(ctx, 1, 2) }); err != nil {
		return err
	}
	// Under generation 2, which node-3 made.
	w.b, err = w.put(ctx, "b")
	return err
}

// theft: node-3 is cut off from the configuration and stopped.
func (w *withdrawal) theft(ctx context.Context) error {
	n := strconv.Itoa(stolenNode)
	fmt.Println("== 5. node-3 is stolen")
	if _, err := w.cfg.local(ctx, "cut-off-node", n); err != nil {
		return err
	}
	_, err := w.cfg.local(ctx, "stop-node", n)
	return err
}

// revoke is steps 2 and 3 of the page: the command on each node that is left, then the declaration in the config source.
func (w *withdrawal) revoke(ctx context.Context) error {
	cfg := w.cfg
	fmt.Println("== 6. sluis key revoke --node node-3 --reason lost-board, on node-1 and on node-2")
	command := []string{"key", "revoke", "--boundary", boundary, "--node", "node-3", "--reason", "lost-board", "--confirm-node", "node-3", "--wait", "0"}
	var declaration string
	for _, n := range []int{1, 2} {
		o, err := cfg.onBoard(ctx, n, command...)
		if err != nil {
			return err
		}
		what := fmt.Sprintf("revoke node-%d", n)
		// Not 0 but 5: root cannot read entry's live key set on its socket, so the command cannot confirm by itself (tests/e2e/cli,
		// checkDelivered). `--check` as the forwarder's user follows.
		if err := o.exits(what, 5); err != nil {
			return err
		}
		r := o.Revoke
		if !r.Audited || len(r.Recipients) != 1 || r.Recipients[0].Recipient != w.labels[stolenNode] {
			return fmt.Errorf("%s: the answer does not name the pair of node-3, or has no durable audit fact: %+v", what, r)
		}
		for _, kid := range w.kids {
			if !slices.ContainsFunc(r.Keys, func(k revokedKey) bool { return k.Kid == kid }) {
				return fmt.Errorf("%s does not revoke the token key %s of node-3", what, kid)
			}
		}
		if r.Node.KeysLost > 0 {
			return fmt.Errorf("%s counts %d data keys that are lost, want none", what, r.Node.KeysLost)
		}
		fmt.Printf("               keys %d, already withdrawn %t, boards left %v, keys lost %d (recoverable %d)\n",
			len(r.Keys), r.Recipients[0].Already, r.Node.Left, r.Node.KeysLost, r.Node.KeysRecoverable)
		if len(r.Node.KeyPlan) != 3 {
			return fmt.Errorf("%s names %d entries of the KeyPlan, want 3", what, len(r.Node.KeyPlan))
		}
		declaration = r.Node.Declaration
	}
	file := filepath.Join(w.operator, "key-revocation-declaration.yaml")
	if err := os.WriteFile(file, []byte(declaration), 0o600); err != nil {
		return err
	}
	if err := w.confirmed(ctx, file); err != nil {
		return err
	}
	if err := w.accepted(ctx); err == nil {
		return errors.New("the token that node-3 signed is still accepted with the published key set")
	}
	fmt.Println("token:         the one that node-3 signed is no longer accepted")

	fmt.Println("== 7. the declaration goes into the config source of node-1 and node-2")
	if _, err := cfg.local(ctx, "declaration", file); err != nil {
		return err
	}
	for _, n := range []int{1, 2} {
		if err := until(ctx, planWait, func() error { return w.saysOn(ctx, n, w.declared()) }); err != nil {
			return err
		}
	}
	fmt.Println("key check:     node-3 is withdrawn by a declaration on node-1 and on node-2")
	return nil
}

func (w *withdrawal) declared() string {
	return "node withdrawn: " + w.labels[stolenNode] + ", by a declaration on this node"
}

// confirmed runs `sluis key revoke --check` as the forwarder's user, who may read both key sets.
func (w *withdrawal) confirmed(ctx context.Context, declaration string) error {
	compose, err := os.ReadFile(filepath.Join(w.cfg.root, "deploy", "local", "compose.yaml"))
	if err != nil {
		return err
	}
	socat := regexp.MustCompile(`alpine/socat@sha256:[0-9a-f]{64}`).FindString(string(compose))
	uid, err := uidOf("harness-forwarder")
	if err != nil {
		return err
	}
	kids := []string{}
	for _, k := range w.kids {
		kids = append(kids, "--kid", k)
	}
	if b, err := os.ReadFile(declaration); err != nil || !strings.Contains(string(b), w.kids[0]) { //nolint:gosec // a file of this run
		return errors.Join(errors.New("the declaration does not name the token key of node-3"), err)
	}
	// The name of the issuer, for a container on the project's network.
	relay := w.cfg.project + "-withdrawn-relay"
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", relay, "--network", w.cfg.project+"_default", "--network-alias", host, //nolint:gosec // the arguments are built here
		"--user", "0:0", "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges:true",
		socat, "TCP-LISTEN:443,fork,reuseaddr", "TCP:forwarder:8443").CombinedOutput()
	if err != nil {
		return fmt.Errorf("the relay did not start: %s", firstLine(string(out)))
	}
	defer func() { _ = exec.Command("docker", "rm", "-f", relay).Run() }() //nolint:gosec // a name made here
	time.Sleep(2 * time.Second)
	o, err := w.cfg.sluisIn(ctx, uid+":"+uid, w.cfg.project+"_default", []string{"-v", w.cfg.project + "_run-entry:/run/sluis/entry:ro",
		"-v", filepath.Join(w.cfg.root, ".cache", "local", "seed", "ca", "ca.pem") + ":/ca.pem:ro", "-e", "SSL_CERT_FILE=/ca.pem"},
		append([]string{"key", "revoke", "--boundary", boundary, "--check"}, kids...)...)
	if err != nil {
		return err
	}
	return o.exits("revoke --check", 0)
}

// leavePlan is step 4: node-3 leaves the KeyPlan, with the switch that deletes its wraps, and each node says when none is left.
func (w *withdrawal) leavePlan(ctx context.Context) error {
	fmt.Println("== 8. node-3 leaves the KeyPlan, with remove_unlisted_wraps")
	if _, err := w.cfg.local(ctx, "drop-node", strconv.Itoa(stolenNode)); err != nil {
		return err
	}
	return w.clean(ctx)
}

// clean waits until `key check --wraps` of both nodes ends well and counts no wrap of an unlisted pair.
func (w *withdrawal) clean(ctx context.Context) error {
	for _, n := range []int{1, 2} {
		want := []string{"unlisted wraps are removed: true", "data keys without a wrap for a listed recipient: 0", "wraps for or by unlisted pairs: 0"}
		start := time.Now()
		if err := until(ctx, unlistedWait, func() error {
			out, err := w.cfg.local(ctx, w.checkArgs(n, "--wraps")...)
			if err != nil {
				return errors.Join(fmt.Errorf("key check --wraps of node-%d does not end as it should:\n%s", n, out), err)
			}
			// node-1, node-2 and the recovery pair.
			return says(out, append(want, "recipients listed: 3")...)
		}); err != nil {
			return err
		}
		fmt.Printf("node-%d:        key check --wraps: %s (after %s)\n", n, strings.Join(want[1:], ", "), time.Since(start).Round(time.Second))
	}
	return nil
}

// newKeys is step 5: a new data key for the store, its number in least_generations, and the older values under it.
func (w *withdrawal) newKeys(ctx context.Context) error {
	fmt.Println("== 9. sluis key rotate, least_generations, sluis kv rewrap")
	o, err := w.cfg.onBoard(ctx, 1, "key", "rotate", "--boundary", boundary, "--store", kvStore)
	if err != nil {
		return err
	}
	if err := o.exits("rotate node-1", 0); err != nil {
		return err
	}
	w.good = o.Rotate.Generation
	if _, err := w.cfg.local(ctx, "least-generation", strconv.FormatUint(uint64(w.good), 10)); err != nil {
		return err
	}
	for _, n := range []int{1, 2} {
		if err := until(ctx, planWait, func() error { return w.newest(ctx, n, w.good) }); err != nil {
			return err
		}
	}
	fmt.Printf("store %s:     generation %d is the newest one on node-1 and on node-2, and the KeyPlan names it\n", kvStore, w.good)
	moved, err := w.a.rewrap(ctx, w.good)
	if err != nil {
		return err
	}
	if moved < 2 {
		return fmt.Errorf("sluis kv rewrap moved %d versions, want at least A and B", moved)
	}
	fmt.Printf("kv rewrap:     exit 0, %d versions moved\n", moved)
	return w.works(ctx, "after the rotation")
}

// thiefGetsNothing starts the stolen node again as it was, with its way to the database.
func (w *withdrawal) thiefGetsNothing(ctx context.Context) error {
	fmt.Println("== 10. the thief starts node-3 again, with its volumes, its old configuration and the database")
	if _, err := w.cfg.local(ctx, "start-node", strconv.Itoa(stolenNode)); err != nil {
		return err
	}
	// It is up when its key check answers; whether signer is healthy does not matter here.
	var out string
	if err := until(ctx, 2*time.Minute, func() error {
		var err error
		out, err = w.cfg.local(ctx, w.checkArgs(stolenNode)...)
		if !strings.Contains(out, "pair label: "+w.labels[stolenNode]) {
			return errors.Join(errors.New("key@ of node-3 does not answer"), err)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "node withdrawn: ") || strings.HasPrefix(line, "recipients listed: ") {
			fmt.Println("node-3:       ", line)
		}
	}
	time.Sleep(rewrapWait) // its passes, and those of the others, run once more
	_, _, refused := w.signOn(ctx, stolenNode)
	if refused == nil {
		return errors.New("signer of the stolen node still signs a token")
	}
	fmt.Println("sign:          node-3 is refused:", refused)
	if err := w.accepted(ctx); err == nil {
		return errors.New("the token that node-3 signed is accepted again")
	}
	if refused = w.opensOn(ctx, stolenNode); refused == nil {
		return errors.New("the stolen node opens what node-1 seals now")
	}
	fmt.Println("open:          node-3 is refused:", refused)
	if err := w.opensOn(ctx, 2); err != nil {
		return err
	}
	fmt.Println("open:          node-2 opens what node-1 seals now")
	o, err := w.cfg.onBoard(ctx, stolenNode, "key", "rotate", "--boundary", boundary, "--store", kvStore)
	if err != nil {
		return err
	}
	if o.code == 0 {
		return fmt.Errorf("key@ of the stolen node made generation %d", o.Rotate.Generation)
	}
	fmt.Printf("rotate node-3: exit %d %v %s\n", o.code, o.Reasons, o.Error)
	return w.clean(ctx)
}

// restart: neither node goes back to anything older when its key@ starts again.
func (w *withdrawal) restart(ctx context.Context) error {
	fmt.Println("== 11. key@ of node-1 and of node-2 start again")
	for _, n := range []int{1, 2} {
		id, _, _, err := w.cfg.container(ctx, onNode("key", n))
		if err != nil {
			return err
		}
		if out, err := exec.CommandContext(ctx, "docker", "restart", id).CombinedOutput(); err != nil { //nolint:gosec // id is a container id that docker printed
			return fmt.Errorf("key@ of node-%d did not start again: %s", n, strings.TrimSpace(string(out)))
		}
	}
	if err := until(ctx, 2*time.Minute, w.cfg.requireHealthy); err != nil {
		return err
	}
	for _, n := range []int{1, 2} {
		if err := until(ctx, planWait, func() error { return w.newest(ctx, n, w.good) }); err != nil {
			return err
		}
		if err := until(ctx, planWait, func() error { return w.saysOn(ctx, n, "pair listed: true") }); err != nil {
			return err
		}
	}
	// Written after the start: it must be under the newest generation, so nothing is left to move.
	var err error
	if w.c, err = w.put(ctx, "c"); err != nil {
		return err
	}
	moved, err := w.c.rewrap(ctx, w.good)
	if err != nil {
		return err
	}
	if moved != 0 {
		return fmt.Errorf("after the start %d versions were under an older generation, want none", moved)
	}
	fmt.Printf("kv rewrap:     exit 0, nothing to move: C was sealed under generation %d\n", w.good)
	if err := w.works(ctx, "after the start"); err != nil {
		return err
	}
	if _, _, err := w.signOn(ctx, stolenNode); err == nil {
		return errors.New("signer of the stolen node signs again")
	}
	if err := w.opensOn(ctx, stolenNode); err == nil {
		return errors.New("the stolen node opens again what node-1 seals")
	}
	return w.clean(ctx)
}

// works is what a user sees: a new sign-in, and the values of before.
func (w *withdrawal) works(ctx context.Context, when string) error {
	time.Sleep(totpStep)
	again, err := newSession(w.cfg, "alice")
	if err != nil {
		return err
	}
	defer again.close()
	if _, err := again.login(ctx); err != nil {
		return fmt.Errorf("a sign-in %s: %w", when, err)
	}
	for name, k := range map[string]*kvSecret{"A": w.a, "B": w.b} {
		if out, err := again.kv(ctx, "", "get", kvStore, k.path); err != nil || out != k.value(1)+"\n" {
			return errors.Join(fmt.Errorf("%s does not read %s", name, when), err)
		}
	}
	fmt.Println(when + ": a sign-in works, A and B read")
	return nil
}

func (w *withdrawal) put(ctx context.Context, name string) (*kvSecret, error) {
	k, err := w.secret(name)
	if err != nil {
		return nil, err
	}
	_, err = w.s.kv(ctx, k.value(1), "put", kvStore, k.path, "--cas", "0")
	return k, err
}

func (w *withdrawal) checkArgs(node int, more ...string) []string {
	if node == 1 {
		return append([]string{"key-check"}, more...)
	}
	return append([]string{"key-check", "--node", strconv.Itoa(node)}, more...)
}

func (w *withdrawal) check(ctx context.Context, node int) (string, error) {
	return w.cfg.local(ctx, w.checkArgs(node)...)
}

func (w *withdrawal) saysOn(ctx context.Context, node int, lines ...string) error {
	out, err := w.check(ctx, node)
	if err != nil {
		return err
	}
	return says(out, lines...)
}

// whole requires that on the node no data key lacks a wrap for a listed recipient.
func (w *withdrawal) whole(ctx context.Context, node int) error {
	out, err := w.cfg.local(ctx, w.checkArgs(node, "--wraps")...)
	if err != nil {
		return err
	}
	return says(out, "data keys without a wrap for a listed recipient: 0", "recipients listed: 4")
}

// newest requires that the generation is the newest one of the store's key on the node: a rotation to that number makes nothing.
func (w *withdrawal) newest(ctx context.Context, node int, generation uint32) error {
	o, err := w.cfg.onBoard(ctx, node, "key", "rotate", "--boundary", boundary, "--store", kvStore, "--generation", strconv.FormatUint(uint64(generation), 10))
	if err != nil {
		return err
	}
	if o.code != 0 || !o.Rotate.Already || o.Rotate.Generation != generation {
		return fmt.Errorf("node-%d does not have generation %d as the newest one: exit %d, %+v %v %s", node, generation, o.code, o.Rotate, o.Reasons, o.Error)
	}
	return nil
}

// tokenKids are the thumbprints of the token keys in the slot map line of a key check.
func tokenKids(report string) ([]string, error) {
	line := slotMapRE.FindStringSubmatch(report)
	if line == nil {
		return nil, errors.New("key check has no slot map")
	}
	var entry struct {
		Slots []struct {
			Purpose string `json:"purpose"`
			Public  string `json:"public_key"`
		} `json:"slots"`
	}
	if err := json.Unmarshal([]byte(line[1]), &entry); err != nil {
		return nil, err
	}
	var kids []string
	for _, s := range entry.Slots {
		if !strings.HasPrefix(s.Purpose, "token-signing") {
			continue
		}
		der, err := base64.RawURLEncoding.DecodeString(s.Public)
		if err != nil {
			return nil, err
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, err
		}
		kid, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, err
		}
		kids = append(kids, base64.RawURLEncoding.EncodeToString(kid))
	}
	if len(kids) == 0 {
		return nil, errors.New("the slot map names no token key")
	}
	return kids, nil
}

// accepted verifies the token of node-3 with the published key set, as a relying party does.
func (w *withdrawal) accepted(ctx context.Context) error {
	var set jose.JSONWebKeySet
	if err := getJSON(ctx, w.s.hc, issuer+"/jwks", &set); err != nil {
		return fmt.Errorf("the published key set: %w", err)
	}
	if len(set.Keys) == 0 {
		return errors.New("the published key set is empty")
	}
	_, err := verifyToken(w.token, &set)
	return err
}

// ---- the steps in a container ----------------------------------------------------------------------------------------

// asService runs a step of this program as the user of a service, with its groups.
func (c *config) asService(ctx context.Context, service string, volumes []string, step ...string) ([]byte, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	_, user, groups, err := c.container(ctx, service)
	if err != nil {
		return nil, err
	}
	a := []string{"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", user}
	for _, g := range groups {
		a = append(a, "--group-add", g)
	}
	for _, v := range volumes {
		a = append(a, "-v", c.project+"_"+v+":ro")
	}
	a = append(append(a, "-v", self+":/person:ro", "--entrypoint", "/person", c.image(), "step"), step...)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", a...) //nolint:gosec // G204: the arguments are built here from the container and constants
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("step %s: %s", step[0], firstLine(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// signOn asks signer of a node for a token, as exchange does.
func (w *withdrawal) signOn(ctx context.Context, node int) (token, kid string, err error) {
	b, err := w.cfg.asService(ctx, "exchange", []string{"run-policy:/run/sluis/policy", onNode("run-signer", node) + ":/run/sluis/signer"}, "sign-token")
	if err != nil {
		return "", "", err
	}
	token = strings.TrimSpace(string(b))
	header, _, err := parseToken(token)
	if err != nil {
		return "", "", err
	}
	kid, _ = header["kid"].(string)
	return token, kid, nil
}

// opensOn seals at key@ of node-1 and opens at key@ of the node, as session does.
func (w *withdrawal) opensOn(ctx context.Context, node int) error {
	_, err := w.cfg.asService(ctx, "session", []string{"run-policy:/run/sluis/policy", "key-session:/run/sluis/key",
		onNode("key-session", node) + ":/run/sluis/other"}, "seal-and-open")
	return err
}

// decideFor asks policy for the decision of a person's action and returns the sealed grant and the names in it.
func decideFor(ctx context.Context, action, client string, storeVerbs, keyOps []string) (*policyv2alpha1.DecideResponse, error) {
	const principal = "p-alice"
	hc, url := rpc.Dial("/run/sluis/policy/" + boundary + ".sock")
	res, err := policyv2alpha1connect.NewPolicyServiceClient(hc, url, rpc.ClientOptions()...).Decide(ctx, connect.NewRequest(&policyv2alpha1.DecideRequest{
		Action:          action,
		Principal:       &policyv2alpha1.EntityRef{Type: "Person", Id: principal},
		Resource:        &policyv2alpha1.EntityRef{Type: "Client", Id: client},
		Tenant:          tenant,
		Context:         &policyv2alpha1.Authentication{Amr: []string{"pwd", "mfa"}, AmrPresent: true, AuthAge: proto.Int64(60)},
		Person:          &policyv2alpha1.PersonFacts{Subject: principal, Accounts: []string{"workforce/u-1001"}, State: "live", Org: tenant},
		Client:          &policyv2alpha1.ClientFacts{Id: client, Requires: []string{"dev:example-app:user"}, Kind: "public"},
		GrantStoreVerbs: storeVerbs,
		GrantKeyOps:     keyOps,
	}))
	if err != nil {
		return nil, describe("policy Decide", err)
	}
	if res.Msg.GetDecision() != policyv2alpha1.Decision_ALLOW {
		return nil, errors.New("policy did not allow the decision the local config allows")
	}
	return res.Msg, nil
}

// stepSignToken prints an access token by the signer whose socket the container has.
func stepSignToken() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, err := decideFor(ctx, "token.exchange", audience, []string{"get", "list"}, []string{"seal", "open"})
	if err != nil {
		return err
	}
	jti, err := randomB64(16)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{"iss": issuer, "sub": "p-alice", "aud": audience, "client_id": audience,
		"iat": now, "exp": now + 300, "jti": jti, "groups": d.GetGrantNames()})
	if err != nil {
		return err
	}
	hc, url := rpc.Dial("/run/sluis/signer/" + boundary + ".sock")
	st, err := signerv2alpha1connect.NewSignerServiceClient(hc, url, rpc.ClientOptions()...).
		SignToken(ctx, connect.NewRequest(&signerv2alpha1.SignTokenRequest{Typ: "at+jwt", ClaimsJson: claims}))
	if err != nil {
		return describe("signer SignToken", err)
	}
	fmt.Println(st.Msg.GetToken())
	return nil
}

// stepSealAndOpen seals a value at one key@ and opens it at another. The grant is of the first node too.
func stepSealAndOpen() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, err := decideFor(ctx, "token.issue", cliID, []string{"create"}, []string{"seal", "open"})
	if err != nil {
		return err
	}
	const value = "sealed by node-1"
	at := &typev2alpha1.Address{Kind: "person-hold", Tenant: tenant, Id: "00112233445566778899aabb"}
	at1, url := rpc.Dial("/run/sluis/key/key.sock")
	sealed, err := keyv2alpha1connect.NewKeyServiceClient(at1, url, rpc.ClientOptions()...).
		Seal(ctx, connect.NewRequest(&keyv2alpha1.SealRequest{Purpose: "data", Address: at, Plaintext: []byte(value), Grant: d.GetSealedGrant()}))
	if err != nil {
		return describe("key Seal on node-1", err)
	}
	other, url := rpc.Dial("/run/sluis/other/key.sock")
	opened, err := keyv2alpha1connect.NewKeyServiceClient(other, url, rpc.ClientOptions()...).
		Open(ctx, connect.NewRequest(&keyv2alpha1.OpenRequest{Grant: d.GetSealedGrant(),
			Items: []*keyv2alpha1.OpenItem{{Purpose: "data", Address: at, Envelope: sealed.Msg.GetEnvelope()}}}))
	if err != nil {
		return describe("key Open", err)
	}
	if p := opened.Msg.GetPlaintexts(); len(p) != 1 || string(p[0]) != value {
		return errors.New("key Open gave another value")
	}
	return nil
}
