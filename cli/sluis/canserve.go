package main

// `sluis node can-serve NODE` (cli.md): whether this node can serve sign-ins now, said by the exit code, for a watchdog
// that takes the node out of service. It only reads, and the probes are chosen to write no audit fact: a watchdog asks
// every few seconds for ever.
//
//   - units: `systemctl is-active` on the units a sign-in needs. It asks systemd and no actor.
//   - card: the Status call of the card driver's admin socket, as `node status` does. The driver writes no audit fact.
//   - keys: the Status call of key@'s admin socket, as `key status` does. It reads one kind of the store with a linearizable
//     list, which the store answers only with a leader, and asks the key driver for its capabilities. Neither key@ nor
//     store@ audits it. The answer is thrown away but for the name of the key store.
//   - entry: GET /healthz on entry's socket, as the one caller entry admits. An answered health probe is not audited.
//   - key set, only with --key-set: GET /jwks on the same socket. entry writes one audit record for each call.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/rpc"
)

// canServeBudget is the time all probes have together. The command ends within it, and a probe that did not answer is
// counted as such; it leaves room under the 5 seconds that cli.md promises for the start and the end of the process.
const canServeBudget = 4 * time.Second

// forwarderUserPrefix is the user of the only caller entry serves, without its boundary.
const forwarderUserPrefix = "sluis-harness-forwarder-"

// entrySocketDir is where entry listens: <dir>/<boundary>.sock.
const entrySocketDir = "/run/sluis/entry"

// signInUnits are the units a sign-in needs, without `@<boundary>.service`. The key driver is not among them: which one a
// board runs is its operator's choice, and the keys and card probes ask it.
var signInUnits = []string{
	"sluis-entry",
	"sluis-session",
	"sluis-signer",
	"sluis-policy",
	"sluis-exchange",
	"sluis-adapter-upstream-oidc",
	"sluis-store",
	"sluis-key",
	"sluis-drv-store-rqlite-durable",
	"sluis-drv-store-rqlite-temp",
	"sluis-drv-store-credential",
	"sluis-drv-writer-spool",
}

// canServeSeams replace what a test cannot have: systemd, another user, and four seconds.
type canServeSeams struct {
	// unitStates is the state of each unit, in order; nil asks systemctl.
	unitStates func(ctx context.Context, units []string) ([]string, error)
	// dialEntry connects to entry's socket as the user; nil is dialAsUser.
	dialEntry func(ctx context.Context, socket, user string) (net.Conn, error)
	// budget is canServeBudget when zero.
	budget time.Duration
}

// The state of one probe, in the words of the `checks` member: ok, fail ("cannot serve") and not-run ("could not find
// out"). A probe that does not apply is ok with a note.
type probe struct {
	result string
	// reason is the code of a fail, for `reasons`.
	reason string
	note   string
}

func probeOK(note string) probe { return probe{result: resultOK, note: note} }
func probeFail(reason, note string) probe {
	return probe{result: resultFail, reason: reason, note: note}
}
func probeUnknown(note string) probe { return probe{result: resultNotRun, note: note} }

type canServeOptions struct {
	cardSocket, keySocket, entrySocket, entryUser string
	keySet                                        bool
}

func (a *app) canServeCommand() command {
	var o canServeOptions
	return command{
		name: "node can-serve",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&o.cardSocket, "socket", "", "the admin socket of the card driver; by default "+adminSocketPrefix+"-<boundary>/admin.sock")
			fs.StringVar(&o.keySocket, "key-socket", "", "the admin socket of key@; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
			fs.StringVar(&o.entrySocket, "entry-socket", "", "the socket of entry; by default "+entrySocketDir+"/<boundary>.sock")
			fs.StringVar(&o.entryUser, "entry-user", "", "the user entry admits on that socket; by default "+forwarderUserPrefix+"<boundary>")
			fs.BoolVar(&o.keySet, "key-set", false, "also fetch the key set through entry; entry writes an audit record for each call")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 1 {
				return cli.Usage(errors.New("node can-serve takes one argument, the node"))
			}
			if a.boundary == "" || !validBoundary(a.boundary) {
				return cli.Usage(errors.New("name the boundary with --boundary"))
			}
			return a.canServe(ctx, positional[0], o, res)
		},
	}
}

// canServe runs the probes side by side within the budget and says the worst: exit 0 when every one is ok, 3 when one
// says that the node cannot serve, and 1 when none says so and one could not find out.
func (a *app) canServe(ctx context.Context, node string, o canServeOptions, res *result) error {
	cardSocket, err := a.adminSocket(o.cardSocket)
	if err != nil {
		return err
	}
	keySocket, err := a.keyStatusSocket(o.keySocket)
	if err != nil {
		return err
	}
	if o.entrySocket == "" {
		o.entrySocket = filepath.Join(entrySocketDir, a.boundary+".sock")
	}
	if o.entryUser == "" {
		o.entryUser = forwarderUserPrefix + a.boundary
	}
	budget := a.seams.budget
	if budget == 0 {
		budget = canServeBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	// A probe that hangs keeps its goroutine, which ends with the process: the channel has room for its answer.
	start := func(f func() probe) <-chan probe {
		ch := make(chan probe, 1)
		go func() { ch <- f() }()
		return ch
	}
	var store string // written by the keys probe, read only after its answer has arrived
	units := start(func() probe { return a.probeUnits(ctx) })
	card := start(func() probe { return probeCard(ctx, cardSocket, node) })
	keys := start(func() probe {
		p, s := probeKeys(ctx, keySocket)
		store = s
		return p
	})
	entry := start(func() probe { return a.probeEntry(ctx, o.entrySocket, o.entryUser, "/healthz", "entry") })
	var keySet <-chan probe
	if o.keySet {
		keySet = start(func() probe { return a.probeEntry(ctx, o.entrySocket, o.entryUser, "/jwks", "key_set") })
	}

	// await takes the answer of a probe, or `late` when the time is over and there is none.
	await := func(ch <-chan probe, late probe) (probe, bool) {
		select {
		case p := <-ch:
			return p, true
		case <-ctx.Done():
		}
		select {
		case p := <-ch:
			return p, true
		default:
			return late, false
		}
	}
	silent := func(reason, who string) probe { return probeFail(reason, who+" did not answer in time") }

	unitsP, _ := await(units, probeUnknown("systemd did not answer in time"))
	keysP, answered := await(keys, silent("keys", "key@ or the store"))
	cardP, _ := await(card, silent("card", "the card driver"))
	entryP, _ := await(entry, silent("entry", "entry"))
	// A node whose keys are held in software has no card and no PIN.
	if answered && store == "software" {
		cardP = probeOK("the keys are held in software: there is no card to unlock")
	}
	names := []string{"units", "card", "keys", "entry"}
	probes := []probe{unitsP, cardP, keysP, entryP}
	if o.keySet {
		p, _ := await(keySet, silent("key_set", "entry's key set"))
		names, probes = append(names, "key-set"), append(probes, p)
	}
	return canServeEnd(node, names, probes, res)
}

// canServeEnd turns the probes into the one line, the checks and the exit code.
func canServeEnd(node string, names []string, probes []probe, res *result) error {
	var reasons, failed, unknown []string
	for i, p := range probes {
		res.Checks = append(res.Checks, configCheck{Name: names[i], Path: names[i], Result: p.result, Note: p.note})
		switch p.result {
		case resultFail:
			reasons, failed = append(reasons, p.reason), append(failed, p.note)
		case resultNotRun:
			unknown = append(unknown, p.note)
		}
	}
	res.TextWithError = true
	switch {
	case len(failed) > 0:
		res.Text = fmt.Sprintf("node %s cannot serve sign-ins: %s", node, strings.Join(failed, "; "))
		return refused(reasons...)
	case len(unknown) > 0:
		res.Text = fmt.Sprintf("node %s: could not find out whether it can serve sign-ins: %s", node, strings.Join(unknown, "; "))
		return errors.New("could not find out")
	}
	res.Text = fmt.Sprintf("node %s can serve sign-ins", node)
	return nil
}

func (a *app) probeUnits(ctx context.Context) probe {
	units := make([]string, len(signInUnits))
	for i, u := range signInUnits {
		units[i] = u + "@" + a.boundary + ".service"
	}
	states := a.seams.unitStates
	if states == nil {
		states = systemctlStates
	}
	got, err := states(ctx, units)
	if err != nil || len(got) != len(units) {
		return probeUnknown("systemd could not be asked for the state of the units")
	}
	var down []string
	for i, s := range got {
		if s != "active" && s != "reloading" {
			down = append(down, "unit "+units[i]+" is "+quoteShort(s))
		}
	}
	if len(down) > 0 {
		return probeFail("units", strings.Join(down, ", "))
	}
	return probeOK("the units are active")
}

// systemctlStates asks systemd for the state of each unit; any user may ask. `is-active` prints one line for each unit
// and ends with a status that is not 0 when one is not active, which is an answer and no error.
func systemctlStates(ctx context.Context, units []string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", append([]string{"is-active", "--"}, units...)...) //nolint:gosec // fixed names and a validated boundary
	cmd.WaitDelay = 200 * time.Millisecond
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// forbidden says that this caller may not ask, which says nothing about the node.
func forbidden(err error) bool {
	return connect.CodeOf(err) == connect.CodePermissionDenied || errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, syscall.EPERM)
}

func probeCard(ctx context.Context, socket, node string) probe {
	hc, url := rpc.Dial(socket)
	c := keyv1alpha1connect.NewUnlockServiceClient(hc, url, rpc.ClientOptions()...)
	st, err := c.Status(ctx, connect.NewRequest(&keyv1alpha1.StatusRequest{}))
	switch {
	case err != nil && forbidden(err):
		return probeUnknown("the card driver's admin socket is for root")
	case err != nil:
		return probeFail("card", "the card driver does not answer")
	case st.Msg.GetNode() != node:
		return probeUnknown("the card driver serves another node than the one named")
	case st.Msg.GetLocked():
		return probeFail("locked", "the node is locked")
	}
	return probeOK("the node is unlocked")
}

// probeKeys asks key@ for its status, and returns the name of the key store when it answers.
func probeKeys(ctx context.Context, socket string) (probe, string) {
	hc, url := rpc.Dial(socket)
	c := keyv2alpha1connect.NewKeyStatusServiceClient(hc, url, rpc.ClientOptions()...)
	r, err := c.Status(ctx, connect.NewRequest(&keyv2alpha1.StatusRequest{}))
	switch {
	case err != nil && forbidden(err):
		return probeUnknown("the admin socket of key@ is for root"), ""
	case err != nil:
		// The reason of the refusal is a closed word of key@: "store" or "driver".
		return probeFail("keys", "key@ cannot read the store or reach its key driver, or does not answer"), ""
	case len(r.Msg.GetKeys()) == 0:
		return probeFail("keys", "key@ holds no key"), r.Msg.GetStore()
	}
	return probeOK("key@ answers, and the store answers a read that needs a leader"), r.Msg.GetStore()
}

// answerMax bounds what is read of an answer of entry.
const answerMax = 1 << 20

// probeEntry asks entry's socket for the path, as the user entry admits.
func (a *app) probeEntry(ctx context.Context, socket, as, path, reason string) probe {
	dial := a.seams.dialEntry
	if dial == nil {
		dial = dialAsUser
	}
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx, socket, as)
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://entry"+path, http.NoBody)
	if err != nil {
		return probeUnknown("no request for entry could be made")
	}
	resp, err := hc.Do(req)
	if err != nil {
		var noUser user.UnknownUserError
		switch {
		case errors.As(err, &noUser) || errors.Is(err, errCannotBecome) || forbidden(err):
			return probeUnknown("entry's socket cannot be opened as its caller (run as root, or check --entry-user)")
		}
		return probeFail(reason, "entry does not answer "+path)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, answerMax))
	if err != nil || resp.StatusCode != http.StatusOK {
		return probeFail(reason, "entry answers "+path+" with status "+strconv.Itoa(resp.StatusCode))
	}
	if path == "/jwks" {
		var set struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if json.Unmarshal(body, &set) != nil || len(set.Keys) == 0 {
			return probeFail(reason, "entry publishes no key set")
		}
	}
	return probeOK("entry answers " + path)
}

// errCannotBecome says that this process may not connect as the user.
var errCannotBecome = errors.New("cannot act as that user")

// dialAsUser connects to the Unix socket as the named user: entry reads the caller's uid from the kernel, and serves no
// other, root included.
func dialAsUser(ctx context.Context, socket, name string) (net.Conn, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, uerr := strconv.Atoi(u.Uid)
	gid, gerr := strconv.Atoi(u.Gid)
	if uerr != nil || gerr != nil {
		return nil, errCannotBecome
	}
	if uid == os.Geteuid() {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}
	return dialAs(ctx, socket, uid, gid)
}
