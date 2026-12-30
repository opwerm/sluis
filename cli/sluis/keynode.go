package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/rpc"
)

// `sluis key revoke --node` withdraws a board that was stolen or lost, as root on a board that is left (cli.md, "A stolen board"). key@ of
// this node says what the KeyPlan has of it; one declaration then names every signing key of its slots and the label of its pair, and is
// delivered as every declaration is. Nothing is deleted: the entries leave the KeyPlan by a reviewed change, whose lines the command prints.

// nodeOptions are the flags of `sluis key revoke --node`.
type nodeOptions struct {
	node, confirmed           string
	evenIfLost                bool
	kids                      []string
	reason, out, socketOfKeyd string
}

// withdrawnNodeOut is the `node` member of the `revoke` object.
type withdrawnNodeOut struct {
	// Name is the node's name in the slot map; empty when the KeyPlan has none for it.
	Name      string `json:"name,omitempty"`
	Recipient string `json:"recipient"`
	// Left are the nodes that are left and are not withdrawn.
	Left []string `json:"left"`
	// OnlyStored are those among Left that the store alone says are withdrawn.
	OnlyStored []string `json:"only_stored,omitempty"`
	// KeysLost is how many data keys were lost with it, and Lost names the first of them.
	KeysLost uint32   `json:"keys_lost"`
	Lost     []string `json:"lost,omitempty"`
	// KeysUncounted says that the store did not list the data keys, so KeysLost says nothing.
	KeysUncounted bool `json:"keys_uncounted,omitempty"`
	// KeysRecoverable is how many of those have a wrap for a recovery key, so that a restore can bring them back.
	KeysRecoverable uint32 `json:"keys_recoverable"`
	// UnlistedKeys are signing keys that the signing ring gives the node and that its slot map does not list. They are not revoked.
	// UnlistedCount is how many there are, when not all of them are named.
	UnlistedKeys  []unlistedKeyOut `json:"unlisted_keys,omitempty"`
	UnlistedCount uint32           `json:"unlisted_count,omitempty"`
	// RingUnread says that the signing ring could not be read, so nothing is known about such keys.
	RingUnread bool `json:"ring_unread,omitempty"`
	// Declaration is the document that was delivered, for the config source.
	Declaration string `json:"declaration"`
	// KeyPlan are the entries that are to leave the KeyPlan.
	KeyPlan []planEntryOut `json:"key_plan"`
	// RemoveUnlistedWraps says whether the KeyPlan has the switch already.
	RemoveUnlistedWraps bool `json:"remove_unlisted_wraps"`
}

// unlistedKeyOut is a signing key that only the signing ring knows, and the command that revokes it.
type unlistedKeyOut struct {
	Kid     string `json:"kid"`
	Command string `json:"command"`
}

// unlisted are the keys that only the signing ring gives the node, without those that this command revokes, and how many there are.
// With evenIfLost the command has that flag too: without it the same keys would be lost, and key@ would refuse.
func (a *app) unlisted(d *keyv2alpha1.DescribeNodeResponse, name, reason string, kids []string, evenIfLost bool) (keys []unlistedKeyOut, count uint32) {
	flag := ""
	if evenIfLost {
		flag = " " + evenIfLostFlag
	}
	count = d.GetUnlistedCount()
	for _, kid := range d.GetUnlistedKids() {
		if slices.Contains(kids, kid) {
			count--
			continue
		}
		keys = append(keys, unlistedKeyOut{kid, fmt.Sprintf("sluis key revoke --boundary %s --node %s --reason %s --kid %s%s", a.boundary, name, reason, kid, flag)})
	}
	return keys, count
}

// unlistedText says which signing keys are not revoked, and how to revoke each. It is empty when there is nothing to say.
func unlistedText(n *withdrawnNodeOut) string {
	if n.RingUnread {
		return "the signing ring could not be read, so signing keys of the node that the KeyPlan does not list are not known. Run the command again later, " +
			"or compare the published key set with the KeyPlan"
	}
	if n.UnlistedCount == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "NOT revoked: the signing ring gives the node signing keys that the KeyPlan does not list: %d. Shown here: %d, and never more than 64\n",
		n.UnlistedCount, len(n.UnlistedKeys))
	b.WriteString("  The ring is in the store, and whoever can write the store can have put them there. Look first if the key is of this node, and of no\n")
	b.WriteString("  healthy one: a revocation is for ever. For each one that is, run this, while the KeyPlan still has the node:")
	for _, k := range n.UnlistedKeys {
		b.WriteString("\n    " + k.Command)
	}
	if more := int(n.UnlistedCount) - len(n.UnlistedKeys); more > 0 {
		fmt.Fprintf(&b, "\n    and %d more, which the published key set shows", more)
	}
	return b.String()
}

// planEntryOut is one entry of the KeyPlan: its place, and its value or, in the slot map, the name of the node.
type planEntryOut struct {
	Path  string `json:"path"`
	Value string `json:"value"`
}

// whyNode are the refusals of a withdrawal in plain words.
var whyNode = map[string]string{
	"unknown-node": "the KeyPlan of this node has no node of that name or label",
	"this-node":    "this is the node that you name: run the command on a board that is left",
	"last-board": "no other board of the KeyPlan is left that is not withdrawn by a declaration on this board. Put a board in its place first, " +
		"or revoke the signing keys with --kid and take the board out of the KeyPlan",
	"keys-lost": "data keys would be lost with this board: no board that is left can open them. " + goOnAnyway,
	"keys-not-counted": "the data keys could not be counted: the store did not list them, so it is not known whether any would be lost with this board. " +
		"Nothing was done. Look at the log of key@ and the store, and run the command again. For a board that was really stolen and cannot wait, " +
		evenIfLostFlag + " withdraws it without the count: nothing is deleted",
}

// evenIfLostFlag withdraws a node although data keys are lost with it.
const evenIfLostFlag = "--even-if-keys-are-lost"

// goOnAnyway is the way out when data keys would be lost.
const goOnAnyway = "For a board that was really stolen, use " + evenIfLostFlag + ": nothing is deleted. A restore with a recovery key can bring back only " +
	"the data keys that have a wrap for it. What is sealed under the others stays closed"

// walkWait is how long key@ may look at the data keys before it counts those that would be lost, and walkGrace what the call takes beside it.
const (
	walkWait  = time.Minute
	walkGrace = 30 * time.Second
)

func (a *app) withdrawNode(ctx context.Context, o nodeOptions, confirm confirmOptions, res *result) error {
	if !slices.Contains(revokeReasons, o.reason) {
		return cli.Usage(errors.New("--reason must be compromise, suspicion, lost-board or drill"))
	}
	if err := checkKids(o.kids); err != nil {
		return err
	}
	socket, err := a.keyStatusSocket(o.socketOfKeyd)
	if err != nil {
		return err
	}
	hc, url := rpc.Dial(socket)
	a.say("key@ looks at the node. When data keys would be lost with it, this board first makes its own wraps of all that it can open: that takes up to a minute")
	dctx, cancel := context.WithTimeout(ctx, walkWait+walkGrace)
	defer cancel()
	r, err := keyv2alpha1connect.NewKeyAdminServiceClient(hc, url, rpc.ClientOptions()...).
		DescribeNode(dctx, connect.NewRequest(&keyv2alpha1.DescribeNodeRequest{Node: o.node, WaitSeconds: uint32(walkWait / time.Second)}))
	if err != nil {
		reason, ok := krefusal.Reason(err)
		if code := connect.CodeOf(err); !ok || code != connect.CodeFailedPrecondition && code != connect.CodeInvalidArgument {
			return fmt.Errorf("key revoke: %w", keyStatusError(err, socket))
		}
		if why := whyNode[reason]; why != "" {
			a.say(why)
		}
		return refused(reason, "node")
	}
	d := r.Msg
	name := d.GetNode()
	if name == "" {
		name = d.GetRecipient()
	}
	kids := slices.Clone(d.GetKids())
	for _, k := range o.kids {
		if !slices.Contains(kids, k) {
			kids = append(kids, k)
		}
	}
	node := &withdrawnNodeOut{
		Name: d.GetNode(), Recipient: d.GetRecipient(), Left: d.GetLeft(), OnlyStored: d.GetOnlyStored(), KeysLost: d.GetKeysLost(), Lost: d.GetLost(),
		KeysRecoverable: d.GetKeysRecoverable(), KeysUncounted: d.GetKeysUncounted(), RingUnread: d.GetRingUnread(), KeyPlan: planEntries(d), RemoveUnlistedWraps: d.GetRemoveUnlistedWraps(),
	}
	node.UnlistedKeys, node.UnlistedCount = a.unlisted(d, name, o.reason, kids, o.evenIfLost)
	unlisted := unlistedText(node)
	switch {
	case len(kids) == 0:
		if unlisted != "" {
			a.say(unlisted)
		}
		return cli.Usage(errors.New("the slot map of the KeyPlan has no signing key of this node: name each of them with --kid (they are in the published key set)"))
	case len(kids) > maxRevokeKids:
		return cli.Usage(fmt.Errorf("the node has more than %d signing keys: revoke the others with --kid first", maxRevokeKids))
	}
	a.sayNode(d, name, kids)
	if unlisted != "" {
		a.say(unlisted)
	}
	if d.GetKeysUncounted() && !o.evenIfLost {
		a.say(whyNode["keys-not-counted"])
		return refused("keys-not-counted", "node")
	}
	if d.GetKeysLost() > 0 && !o.evenIfLost {
		if d.GetMayFall() {
			a.say("data keys would be lost with this board, but the number may still fall: the minute was over before this board had looked at every data key. " +
				"Run the command again, it goes on from there. " + goOnAnyway)
		} else {
			a.say(whyNode["keys-lost"])
		}
		return refused("keys-lost", "node")
	}
	if err := a.nameAgain(name, o.confirmed); err != nil {
		return err
	}

	// allow_unknown: the document is also for the config source, where it stays after the plan has dropped the node.
	doc := a.declarationText(kids, []string{d.GetRecipient()}, o.reason, true)
	if o.out != "" {
		if err := writeDeclarationFile(o.out, doc); err != nil {
			return err
		}
	}
	err = a.deliver(ctx, []byte(doc), socket, o.evenIfLost, confirm, res)
	if res.Revoke == nil {
		// key@ refused it and wrote nothing.
		var re interface{ Reasons() []string }
		if errors.As(err, &re) && len(re.Reasons()) > 0 {
			if why := whyNode[re.Reasons()[0]]; why != "" {
				a.say(why)
			}
		}
		return err
	}
	res.Revoke.Written = o.out
	node.Declaration = doc
	res.Revoke.Node = node
	// A revocation that stopped half way, or one with no durable fact, prints on standard error: what is left stands there too.
	if err != nil && !errors.As(err, new(notConfirmedError)) {
		a.say(leftToDo(a.boundary, name, o.out, o.evenIfLost, res.Revoke.Node))
		return err
	}
	res.Text += "\n\n" + leftToDo(a.boundary, name, o.out, o.evenIfLost, res.Revoke.Node)
	return err
}

// checkKids holds the keys of --kid to their form.
func checkKids(kids []string) error {
	for i, k := range kids {
		if !thumbprintPattern.MatchString(k) {
			return cli.Usage(fmt.Errorf("--kid %d: not an RFC 7638 thumbprint", i+1))
		}
		if slices.Contains(kids[:i], k) {
			return cli.Usage(fmt.Errorf("--kid %d: listed twice", i+1))
		}
	}
	return nil
}

func (a *app) say(s string) { _, _ = fmt.Fprintln(a.stderr, s) }

// sayNode shows what the command is about to do.
func (a *app) sayNode(d *keyv2alpha1.DescribeNodeResponse, name string, kids []string) {
	a.say("the node " + name + " of the boundary " + a.boundary)
	a.say("  its pair: " + d.GetRecipient())
	for _, k := range kids {
		a.say("  signing key to revoke: " + k)
	}
	a.say("  boards that are left: " + strings.Join(d.GetLeft(), ", "))
	if by := d.GetOnlyStored(); len(by) > 0 {
		a.say("  the store says that these of them are withdrawn too, and no declaration on this board does: " + strings.Join(by, ", "))
		a.say("    Look at key.revoke in the audit log. When nobody withdrew them, somebody wrote the store. When somebody did, run this command for them")
		a.say("    on this board as well: here they are counted as boards that are left.")
	}
	lost := fmt.Sprint(d.GetKeysLost())
	if d.GetKeysUncounted() {
		lost = "not counted, because the store did not list them"
	}
	a.say("  data keys that would be lost with it: " + lost)
	for _, l := range d.GetLost() {
		a.say("    " + l)
	}
	if n := int(d.GetKeysLost()) - len(d.GetLost()); n > 0 {
		a.say(fmt.Sprintf("    and %d more", n))
	}
	if d.GetKeysLost() > 0 {
		a.say(fmt.Sprintf("  of these, with a wrap for a recovery key of the KeyPlan: %d. Only those can come back, by a restore with that key", d.GetKeysRecoverable()))
	}
	if d.GetWithdrawn() {
		a.say("  it is withdrawn already, by a declaration on this node or by an entry in the store: this delivery completes it")
	}
}

// nameAgain asks for the name of the node a second time: a pair that is withdrawn never comes back, so a healthy board that was named by
// mistake needs a new one. A script has no terminal, and names the node with --confirm-node.
func (a *app) nameAgain(name, confirmed string) error {
	if confirmed == "" {
		if !a.atTerminal() {
			return cli.Usage(errors.New("there is no terminal to type the node's name at: give it again with --confirm-node"))
		}
		_, _ = fmt.Fprint(a.stderr, "This cannot be taken back: the node needs a new pair to come back. Type its name to go on: ")
		line, err := bufio.NewReader(io.LimitReader(a.stdin, 256)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("key revoke: reading the node's name: %w", err)
		}
		confirmed = strings.TrimSpace(line)
	}
	if confirmed != name {
		return cli.Usage(fmt.Errorf("the name given to confirm is not that of the node, %s: nothing was done", name))
	}
	return nil
}

// atTerminal says whether standard input is a terminal.
func (a *app) atTerminal() bool {
	if a.terminal != nil {
		return a.terminal()
	}
	f, ok := a.stdin.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// planEntries are the entries of the KeyPlan that are to go, as key@ found them.
func planEntries(d *keyv2alpha1.DescribeNodeResponse) []planEntryOut {
	out := []planEntryOut{
		{fmt.Sprintf("default.recipients[%d]", d.GetRecipientIndex()), d.GetRecipient()},
		{fmt.Sprintf("default.node_keys[%d]", d.GetNodeKeyIndex()), base64.RawURLEncoding.EncodeToString(d.GetNodeKey())},
	}
	if d.GetNode() != "" {
		out = append(out, planEntryOut{fmt.Sprintf("default.slot_map[%d]", d.GetSlotMapIndex()), "node: " + d.GetNode()})
	}
	return out
}

// leftToDo is what the command cannot do, in the order to do it.
func leftToDo(boundary, name, out string, evenIfLost bool, n *withdrawnNodeOut) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if s := unlistedText(n); s != "" {
		b.WriteString(s + "\n\n")
	}
	line("the node %s is stopped inside sluis, and nothing was deleted. What is left to do:", name)
	line("1. Cut the board off, if it is not yet: the network, the cluster of the database, every other cluster it is in, and its certificate for the")
	line("   backup bucket. sluis reaches none of these.")
	if len(n.Left) > 1 {
		line("2. Run this command on each board that is left now: %s. This one is done.", strings.Join(n.Left, ", "))
		if evenIfLost {
			line("   Give it %s there too, as here: without it a board refuses when data keys would be lost.", evenIfLostFlag)
		}
	} else {
		line("2. No other board is left to run this command on.")
	}
	line("   The command covers the boundary %s alone: repeat it for every other boundary that the board was in.", boundary)
	if out != "" {
		line("3. Put the declaration of %s into the config source of every board, as key-revocation-declaration.jws.", out)
	} else {
		line("3. Put this declaration into the config source of every board, as key-revocation-declaration.jws:")
		for _, l := range strings.Split(strings.TrimSuffix(n.Declaration, "\n"), "\n") {
			line("     %s", l)
		}
	}
	line("   Keep what the document there names already. Every board must run this release before that: an older one refuses the document, and goes")
	line("   on wrapping new keys for the stolen board. Until the document is there, a board that did not run this command knows of the withdrawal")
	line("   only from the store.")
	line("4. Take these entries out of the KeyPlan, and have the change reviewed:")
	for _, e := range n.KeyPlan {
		v := e.Value
		if len(v) > 64 {
			v = v[:48] + fmt.Sprintf("... (%d characters)", len(v))
		}
		line("     %s  %s", e.Path, v)
	}
	if n.RemoveUnlistedWraps {
		line("   remove_unlisted_wraps is true there already: the boards then delete its wraps.")
	} else {
		line("   and set remove_unlisted_wraps: true, so that the boards delete its wraps.")
	}
	line("   Then wait on each board until key check --wraps says: wraps for or by unlisted pairs: 0")
	line("5. Give each KV store and each key of a program a new data key, as soon as 1 and 2 are done. Do not wait for the review of 4:")
	line("     sluis key rotate --boundary %s --store NAME", boundary)
	line("     sluis key rotate --boundary %s --program-key PROGRAM.KEY", boundary)
	line("   Exit 6 is not finished: a generation that the stolen board may have made stands above the new one. Set least_generations in the KeyPlan")
	line("   to the number that the command names, on every board, and rotate again directly after, until it exits 0. When it names the same number")
	line("   again, this board has not read the new KeyPlan yet: wait a minute, and try again. Then name each new generation in least_generations,")
	line("   so that no board goes back to an older one.")
	line("   Exit 0 speaks of the store as it is now. While somebody else can still write the store, a generation that was taken away can come back.")
	line("   So first end that access, then rotate, and rotate once more if a higher number appears.")
	if len(n.Left) > 1 {
		line("   Then run the same command with --generation N and the new number on every other board. It must say \"was there already\". A board that")
		line("   refuses with \"generation\" is still on another one, that of the stolen board perhaps: restart key@ there, and run the command again.")
	}
	line("   Then move the older values of each store: sluis kv rewrap NAME --generation N")
	line("6. Change every secret that the board could read, at its provider. Whoever has the board may have read it.")
	b.WriteString("7. A board in its place gets a new pair and new keys. The withdrawn pair never comes back.")
	return b.String()
}
