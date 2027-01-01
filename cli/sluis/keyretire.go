package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/rpc"
)

// `sluis key generations` and `sluis key retire` (cli.md, "sluis key retire"; ADR 0115) ask key@ on this node which generations a data
// key has, and to delete one. key@ decides and records; the command says what a refusal means and what to do next, and asks a person before
// a deletion. docs/operations/rotate-keys.md is the runbook.

// keySelector are the flags that name one data key, as for `key rotate`.
type keySelector struct {
	store, program, purpose, tenant, socket string
}

func (k *keySelector) flags(fs *flag.FlagSet) {
	fs.StringVar(&k.store, "store", "", "the KV store whose data key it is")
	fs.StringVar(&k.program, "program-key", "", "the key of a program, as photos.root")
	fs.StringVar(&k.purpose, "purpose", "", "the purpose of the key: grant, cookie, data, chain, credential or evidence")
	fs.StringVar(&k.tenant, "tenant", "", "the tenant whose key of the --purpose it is; with data, without it, the boundary's own")
	fs.StringVar(&k.socket, "socket", "", "key@'s admin socket; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
}

// checkSelector holds the flags to exactly one key and gives the socket.
func (a *app) checkSelector(command string, k *keySelector, positional []string) (string, error) {
	if len(positional) != 0 {
		return "", cli.Usage(errors.New(command + " takes no argument"))
	}
	named := 0
	for _, n := range []string{k.store, k.program, k.purpose} {
		if n != "" {
			named++
		}
	}
	if named != 1 {
		return "", cli.Usage(errors.New("name one key: a KV store with --store, the key of a program with --program-key, or a data key with --purpose"))
	}
	if k.tenant != "" && k.purpose == "" {
		return "", cli.Usage(errors.New("--tenant goes with --purpose"))
	}
	return a.keyStatusSocket(k.socket)
}

// name says which key it is.
func (k *keySelector) name() string {
	switch {
	case k.store != "":
		return "store " + k.store
	case k.program != "":
		return "program key " + k.program
	case k.tenant != "":
		return "purpose " + k.purpose + " of tenant " + k.tenant
	case k.purpose == "data":
		return "purpose data of the boundary"
	}
	return "purpose " + k.purpose
}

// flagsOfKey are the flags that name the key again, with the boundary.
func (k *keySelector) flagsOfKey(boundary string) string {
	o := &rotateOut{Store: k.store, ProgramKey: k.program, Purpose: k.purpose, Tenant: k.tenant}
	if boundary == "" {
		return o.flagsOfKey()
	}
	return "--boundary " + boundary + " " + o.flagsOfKey()
}

// generationOut is one generation in the `generations` member.
type generationOut struct {
	Generation uint32 `json:"generation"`
	// MadeAt is empty when the item of the key has no time, as one that an older release made.
	MadeAt string `json:"made_at,omitempty"`
	// Item is false when the generation has wraps and no item of the key: a retirement of it stopped half way, or it was erased.
	Item        bool `json:"item"`
	WrappedHere bool `json:"wrapped_here"`
	// RetirableFrom is when the wait is over, empty when key@ cannot tell.
	RetirableFrom string `json:"retirable_from,omitempty"`
	// Refused and RefusedPath are key@'s reason against a retirement now; empty when only --values-moved, where needed, is left.
	Refused     string `json:"refused,omitempty"`
	RefusedPath string `json:"refused_path,omitempty"`
	// NodesBehind are the nodes of the KeyPlan that have not taken a higher generation, with Refused "nodes", or that do not say when they
	// took it, with "made-at".
	NodesBehind []string `json:"nodes_behind,omitempty"`
	// Next says in words where the generation stands and what to do.
	Next string `json:"next"`
}

// generationsOut is the `generations` member of the JSON object of `sluis key generations`.
type generationsOut struct {
	Store            string          `json:"store,omitempty"`
	ProgramKey       string          `json:"program_key,omitempty"`
	Purpose          string          `json:"purpose,omitempty"`
	Tenant           string          `json:"tenant,omitempty"`
	Newest           uint32          `json:"newest"`
	LeastGeneration  uint32          `json:"least_generation"`
	NeedsValuesMoved bool            `json:"needs_values_moved"`
	MayBeCompromised bool            `json:"may_be_compromised"`
	BeforeRetiring   string          `json:"before_retiring"`
	Generations      []generationOut `json:"generations"`
	// Backup says, of an evidence key, whether a recorded backup holds these generations.
	Backup *backupOut `json:"backup,omitempty"`
}

// retireOut is the `retire` member of the JSON object of `sluis key retire`.
type retireOut struct {
	Store      string `json:"store,omitempty"`
	ProgramKey string `json:"program_key,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
	Tenant     string `json:"tenant,omitempty"`
	Generation uint32 `json:"generation"`
	DryRun     bool   `json:"dry_run"`
	// Already is true when there was nothing of the generation any more.
	Already      bool   `json:"already"`
	Retired      bool   `json:"retired"`
	ItemsDeleted uint32 `json:"items_deleted"`
	Audited      bool   `json:"audited"`
	Compromised  bool   `json:"compromised"`
	ValuesMoved  bool   `json:"values_moved"`
	// NodesBehind are the nodes that had not taken a higher generation: with --compromised they hold nothing back.
	NodesBehind []string `json:"nodes_behind,omitempty"`
	// BeforeRetiring is what had to be done before, in key@'s words.
	BeforeRetiring string `json:"before_retiring,omitempty"`
}

func when(t *timestamppb.Timestamp) string {
	if t == nil {
		return ""
	}
	return t.AsTime().UTC().Format(time.RFC3339)
}

// nextOf says where one generation stands and what to do. rows are all of them, the lowest first.
func (a *app) nextOf(k *keySelector, list *keyv2alpha1.ListKeyGenerationsResponse, i int) string {
	rows := list.GetGenerations()
	row := rows[i]
	g := row.GetGeneration()
	if row.GetRefused() == "purpose" {
		return "a generation of this key is never retired"
	}
	if i == len(rows)-1 {
		return "the newest generation: it stays"
	}
	above := rows[i+1].GetGeneration()
	switch row.GetRefused() {
	case "":
		if list.GetNeedsValuesMoved() {
			move := ""
			if flag := personsRewrapFlag(k.purpose, k.tenant); flag != "" {
				move = fmt.Sprintf(" (`sluis persons rewrap %s %d`, until it seals nothing)", flag, rows[len(rows)-1].GetGeneration())
			}
			return "can be retired now, when its values are moved" + move + ": `sluis key retire` with --values-moved"
		}
		return "can be retired now: `sluis key retire`"
	case "order":
		return fmt.Sprintf("retire generation %d first: the lowest goes first", rows[0].GetGeneration())
	case "least":
		return fmt.Sprintf("set least_generations of the KeyPlan to %d or higher for this key, on every node", above)
	case "wrap":
		return "this node opens no higher generation at or above least_generations: run the command on another node, or look at key@'s log"
	case "made-at":
		if len(row.GetNodesBehind()) > 0 {
			return "these nodes do not say when they took a newer generation: " + strings.Join(row.GetNodesBehind(), ", ") + ". " + howToDate + orCompromised(list)
		}
		return fmt.Sprintf("no higher generation says when it was made: rotate once more (`sluis key rotate %s`), and wait from then", k.flagsOfKey(a.boundary))
	case "wait":
		return "wait until " + when(row.GetRetirableFrom()) + orCompromised(list)
	case "nodes":
		return "not every node has taken a newer generation yet: " + strings.Join(row.GetNodesBehind(), ", ") +
			". " + howToCatchUp + orCompromised(list)
	case "clock":
		return "the clock of this node is not synchronised: synchronise it, and ask again" + orCompromised(list)
	}
	return fmt.Sprintf("key@ refuses it for generation %d: %s %s", g, row.GetRefused(), row.GetRefusedPath())
}

// personsRewrapFlag is the flag of `sluis persons rewrap` for a key whose records it seals again, "" for every other key.
func personsRewrapFlag(purpose, tenant string) string {
	switch {
	case tenant == "":
		return ""
	case purpose == "data":
		return "--data-generation"
	case purpose == "credential":
		return "--credential-generation"
	}
	return ""
}

// howToCatchUp is what to do about a node that is behind.
const howToCatchUp = "Each has to run, read the KeyPlan and open the new key (look at key@ there), which it says within a minute or so; " +
	"a node that is gone for good has to leave the KeyPlan"

// howToDate is what to do about a node whose own wrap has no time.
const howToDate = "Each writes the time within a minute or so, once its clock is synchronised and it runs this release"

// orCompromised adds the shorter way, for a key that takes it.
func orCompromised(list *keyv2alpha1.ListKeyGenerationsResponse) string {
	if !list.GetMayBeCompromised() {
		return ""
	}
	return ". Only when the key of this generation is compromised, retire it with --compromised"
}

func (a *app) generationsOut(k *keySelector, list *keyv2alpha1.ListKeyGenerationsResponse) *generationsOut {
	out := &generationsOut{
		Store: k.store, ProgramKey: k.program, Purpose: k.purpose, Tenant: k.tenant, Newest: list.GetNewest(), LeastGeneration: list.GetLeastGeneration(),
		NeedsValuesMoved: list.GetNeedsValuesMoved(), MayBeCompromised: list.GetMayBeCompromised(), BeforeRetiring: list.GetBeforeRetiring(),
		Generations: []generationOut{},
	}
	for i, r := range list.GetGenerations() {
		out.Generations = append(out.Generations, generationOut{
			Generation: r.GetGeneration(), MadeAt: when(r.GetMadeAt()), Item: r.GetItem(), WrappedHere: r.GetWrappedHere(),
			RetirableFrom: when(r.GetRetirableFrom()), Refused: r.GetRefused(), RefusedPath: r.GetRefusedPath(), NodesBehind: r.GetNodesBehind(), Next: a.nextOf(k, list, i),
		})
	}
	return out
}

// text is what a person reads of the generations.
func (o *generationsOut) text(name string) string {
	var b strings.Builder
	least := "none"
	if o.LeastGeneration != 0 {
		least = strconv.FormatUint(uint64(o.LeastGeneration), 10)
	}
	newest := "none"
	if o.Newest != 0 {
		newest = strconv.FormatUint(uint64(o.Newest), 10)
	}
	fmt.Fprintf(&b, "%s: newest generation that this node opens: %s; least_generations of the KeyPlan: %s", name, newest, least)
	for i, g := range o.Generations {
		made := g.MadeAt
		if made == "" {
			made = "not recorded"
		}
		fmt.Fprintf(&b, "\ngeneration %d  made %s", g.Generation, made)
		if g.RetirableFrom != "" && i < len(o.Generations)-1 {
			b.WriteString("  can be retired from " + g.RetirableFrom)
		}
		b.WriteString("\n  " + g.Next)
		if !g.Item {
			b.WriteString("\n  it has no key item: a retirement of it stopped half way, or it was erased. The same `sluis key retire` finishes a retirement")
		} else if !g.WrappedHere {
			b.WriteString("\n  this node has no wrap of it")
		}
	}
	return b.String()
}

// retireMeans says in words what a refusal is about and what to do, "" when the codes say enough.
func retireMeans(reason, path string) string {
	switch reason {
	case "purpose":
		return "--purpose is grant, cookie, data, chain, credential or evidence; a generation of evidence, mac or pseudonym is never retired"
	case "tenant":
		return "--tenant is the name of the tenant whose key it is: required with chain, credential and evidence, not allowed with grant and " +
			"cookie, and with data it may be left out, which names the boundary's own key"
	case "no-key":
		return "There is no key of that name: check the store, the program key or the tenant"
	case "schema":
		if path == "store" {
			return "key@ on this node is older than this command: update it on this node first"
		}
	case "generation":
		return "There is no such generation, and a lower one is there: `sluis key generations` lists them"
	case "order":
		return "A lower generation is there: that one goes first"
	case "newest":
		return "It is the newest generation: rotate first (`sluis key rotate`), and retire the older one after its wait"
	case "least":
		return "least_generations of the KeyPlan has to name a higher generation of this key first, on every node"
	case "wait":
		return "The wait of this purpose is not over: `sluis key generations` says from when"
	case "made-at":
		return "No higher generation, or a node that is named, says when it was made. For a generation: rotate once more, and wait from then. For a node: it " +
			"writes the time at a later pass, once its clock is synchronised"
	case "nodes":
		return "A node of the KeyPlan has not taken a newer generation and may still seal under this one. " + howToCatchUp
	case "clock":
		return "The clock of this node is not synchronised, so the wait cannot be counted: synchronise it, and run the command again"
	case "values":
		return "Say --values-moved, and only when no value that is still to be read is sealed under this generation. For the data and credential " +
			"keys of a tenant, `sluis persons rewrap` seals the records of its people again"
	case "compromised":
		return "--compromised is for grant, cookie and chain only: for every other key it would lose what is sealed under the generation"
	case "recipient":
		return "The KeyPlan does not list this node as a recipient: run the command on a node that it lists"
	case "wrap":
		return "This node opens no higher generation at or above least_generations, so it could not seal after the deletion. Nothing was deleted"
	}
	return ""
}

func retireRefusal(reason, path string) error {
	e := refused(reason)
	if path != "" && path != reason {
		e = refused(reason, path)
	}
	if why := retireMeans(reason, path); why != "" {
		var r *refusal
		if errors.As(e, &r) {
			r.error = fmt.Errorf("%w. %s", r.error, why)
		}
	}
	return e
}

// nodesBehind are the names that the detail of a refusal "nodes" carries.
func nodesBehind(err error) []string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return nil
	}
	for _, d := range ce.Details() {
		if v, err := d.Value(); err == nil {
			if m, ok := v.(*keyv2alpha1.NodesBehind); ok {
				return m.GetNodes()
			}
		}
	}
	return nil
}

// retireCallError maps the answer of key@ to the end of a command: a refusal exits 3, everything else 1.
func retireCallError(command, socket string, err error) error {
	reason, ok := krefusal.Reason(err)
	code := connect.CodeOf(err)
	if ok && (code == connect.CodeFailedPrecondition || code == connect.CodeInvalidArgument) {
		p, _ := krefusal.FieldPath(err)
		e := retireRefusal(reason, p)
		var r *refusal
		if names := nodesBehind(err); len(names) > 0 && errors.As(e, &r) {
			label := "Behind"
			if reason == "made-at" {
				label = "Nodes without a time"
			}
			r.error = fmt.Errorf("%w. %s: %s", r.error, label, strings.Join(names, ", "))
		}
		return e
	}
	if code == connect.CodeUnimplemented {
		return errors.New(command + ": key@ on this node is older than this command: update it on this node first")
	}
	if why := retireMeans(reason, ""); reason == "wrap" && why != "" {
		return fmt.Errorf("%s: %s (wrap)", command, why)
	}
	return fmt.Errorf("%s: %w", command, keyStatusError(err, socket))
}

func (a *app) listGenerations(ctx context.Context, command, socket string, k *keySelector) (keyv2alpha1connect.KeyAdminServiceClient, *keyv2alpha1.ListKeyGenerationsResponse, error) {
	hc, url := rpc.Dial(socket)
	c := keyv2alpha1connect.NewKeyAdminServiceClient(hc, url, rpc.ClientOptions()...)
	r, err := c.ListKeyGenerations(ctx, connect.NewRequest(&keyv2alpha1.ListKeyGenerationsRequest{Store: k.store, ProgramKey: k.program, Purpose: k.purpose, Tenant: k.tenant}))
	if err != nil {
		return nil, nil, retireCallError(command, socket, err)
	}
	return c, r.Msg, nil
}

// keyGenerationsCommand is `sluis key generations`.
func (a *app) keyGenerationsCommand() command {
	k := &keySelector{}
	return command{
		name:  "key generations",
		flags: k.flags,
		run: func(ctx context.Context, positional []string, res *result) error {
			socket, err := a.checkSelector("key generations", k, positional)
			if err != nil {
				return err
			}
			_, list, err := a.listGenerations(ctx, "key generations", socket, k)
			if err != nil {
				return err
			}
			res.Generations = a.generationsOut(k, list)
			res.Text = res.Generations.text(k.name())
			if k.purpose == "evidence" {
				if res.Generations.Backup = a.generationsBackup(res.Generations.Generations); res.Generations.Backup != nil {
					res.Text += "\n" + res.Generations.Backup.Says
				}
			}
			return nil
		},
	}
}

// retireOptions are the flags of `key retire` beside those that name the key.
type retireOptions struct {
	generation                       uint64
	dryRun, valuesMoved, compromised bool
	confirmed                        string
}

// keyRetireCommand is `sluis key retire`.
func (a *app) keyRetireCommand() command {
	k := &keySelector{}
	o := &retireOptions{}
	return command{
		name: "key retire",
		flags: func(fs *flag.FlagSet) {
			k.flags(fs)
			fs.Uint64Var(&o.generation, "generation", 0, "the generation to delete, the lowest one of the key")
			fs.BoolVar(&o.dryRun, "dry-run", false, "delete nothing: say what would happen")
			fs.BoolVar(&o.valuesMoved, "values-moved", false, "you state that no value that is still to be read is sealed under the generation")
			fs.BoolVar(&o.compromised, "compromised", false, "the generation is compromised: skip the wait, the check of the other nodes and of the clock (grant, cookie and chain only)")
			fs.StringVar(&o.confirmed, "confirm", "", "the key and the generation again, as TENANT/PURPOSE/N, PURPOSE/N, store/NAME/N or program/PROGRAM.KEY/N, where there is no terminal to type it at")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			socket, err := a.checkSelector("key retire", k, positional)
			if err != nil {
				return err
			}
			if o.generation == 0 || o.generation > math.MaxUint32 {
				return cli.Usage(errors.New("name the generation to delete with --generation N"))
			}
			if o.dryRun && o.confirmed != "" {
				return cli.Usage(errors.New("--dry-run deletes nothing and takes no --confirm"))
			}
			return a.retire(ctx, socket, k, o, res)
		},
	}
}

// endsNow says, per purpose that takes --compromised, what ends for people.
var endsNow = map[string]string{
	"grant":  "every grant that is sealed under it stops opening: a request that is under way with one fails, and is made again",
	"cookie": "every browser session and every sign-in under way that is under it ends: those people sign in again",
	"chain":  "every session that is under it ends: those people sign in again, and their agents need a new consent",
}

func (a *app) retire(ctx context.Context, socket string, k *keySelector, o *retireOptions, res *result) error {
	c, list, err := a.listGenerations(ctx, "key retire", socket, k)
	if err != nil {
		return err
	}
	generation := uint32(o.generation) //nolint:gosec // G115: the command held it to MaxUint32
	out := &retireOut{Store: k.store, ProgramKey: k.program, Purpose: k.purpose, Tenant: k.tenant, Generation: generation, DryRun: o.dryRun,
		Compromised: o.compromised, ValuesMoved: o.valuesMoved, BeforeRetiring: list.GetBeforeRetiring()}
	res.Retire = out
	rows := list.GetGenerations()
	at := -1
	for i, r := range rows {
		if r.GetGeneration() == generation {
			at = i
		}
	}
	name := k.name()
	if at < 0 {
		if len(rows) == 0 || rows[0].GetGeneration() < generation {
			return retireRefusal("generation", "generation")
		}
		out.Already, out.BeforeRetiring = true, ""
		res.Text = fmt.Sprintf("%s: there is nothing of generation %d: it was retired already, and generation %d is the lowest one. Nothing was done",
			name, generation, rows[0].GetGeneration())
		return nil
	}
	row := rows[at]
	// key@ judges again at the deletion; this is what it says now, so that nobody is asked to confirm what it would refuse.
	switch why := row.GetRefused(); {
	case why == "purpose":
		return retireRefusal(why, row.GetRefusedPath())
	case o.compromised && !list.GetMayBeCompromised():
		return retireRefusal("compromised", "compromised")
	case o.compromised && (why == "wait" || why == "made-at" || why == "nodes" || why == "clock"):
	case why == "wrap":
		return fmt.Errorf("key retire: %s (wrap)", retireMeans(why, ""))
	case why != "":
		a.say(fmt.Sprintf("%s, generation %d: %s", name, generation, a.nextOf(k, list, at)))
		return retireRefusal(why, row.GetRefusedPath())
	}
	a.sayRetirement(k, list, row, o)
	if list.GetNeedsValuesMoved() && !o.valuesMoved {
		return retireRefusal("values", "values_moved")
	}
	if o.dryRun {
		res.Text = fmt.Sprintf("dry run: nothing was deleted. Without --dry-run, key@ would be asked to retire generation %d of %s; it judges again then", generation, name)
		return nil
	}
	if err := a.keyAgain(k, generation, o.confirmed); err != nil {
		return err
	}
	a.say("asking key@ to delete it. When this command stops before it says how it ended, run the same command again, with the same flags")
	r, err := c.RetireKeyGeneration(ctx, connect.NewRequest(&keyv2alpha1.RetireKeyGenerationRequest{Store: k.store, ProgramKey: k.program,
		Purpose: k.purpose, Tenant: k.tenant, Generation: generation, Compromised: o.compromised, ValuesMoved: o.valuesMoved}))
	if err != nil {
		reason, _ := krefusal.Reason(err)
		code := connect.CodeOf(err)
		if code == connect.CodeFailedPrecondition || code == connect.CodeInvalidArgument || code == connect.CodeUnimplemented || reason == "wrap" {
			return retireCallError("key retire", socket, err)
		}
		if reason == "audit" {
			return errors.New("key retire: key@ could not make the audit fact durable, so nothing was deleted (audit). Look at the audit log's transport, and run the same command again")
		}
		return fmt.Errorf("key retire: it did not finish, and some items of generation %d may be deleted and some not: run the same command again, "+
			"with the same flags, which deletes what is left: %w", generation, keyStatusError(err, socket))
	}
	out.Already, out.ItemsDeleted, out.Audited = r.Msg.GetAlready(), r.Msg.GetItemsDeleted(), r.Msg.GetAudited()
	if out.Already {
		res.Text = fmt.Sprintf("%s: generation %d was gone already. Nothing was done", name, generation)
		return nil
	}
	out.Retired, out.NodesBehind = true, r.Msg.GetNodesBehind()
	res.Text = fmt.Sprintf("%s: generation %d is retired, %d items deleted.\nA restore from an archive that is older than this brings it back: retire it again then.",
		name, generation, out.ItemsDeleted)
	if list.GetNeedsValuesMoved() {
		res.Text += "\nBefore you retire it again after such a restore, move its values again, until a run moves nothing."
	}
	if len(out.NodesBehind) > 0 {
		res.Text += "\nBehind when it was retired: " + strings.Join(out.NodesBehind, ", ") + ". " + howToCatchUp + "."
	}
	if !out.Audited {
		a.say(res.Text)
		return errors.New("key retire: the generation is gone, but key@ did not say that the audit fact is durable")
	}
	return nil
}

// sayRetirement says, before anything is deleted, what goes for good and what the operator states.
func (a *app) sayRetirement(k *keySelector, list *keyv2alpha1.ListKeyGenerationsResponse, row *keyv2alpha1.KeyGeneration, o *retireOptions) {
	g := row.GetGeneration()
	made := when(row.GetMadeAt())
	if made == "" {
		made = "at a time that is not recorded"
	}
	a.say(fmt.Sprintf("retire generation %d of the key of %s, in the boundary %s (made %s)", g, k.name(), a.boundary, made))
	if !row.GetItem() {
		a.say("  a retirement of it stopped half way: this finishes it")
	}
	a.say(fmt.Sprintf("GONE FOR GOOD: the item of this generation and every wrap of it, for every node and every recovery key. Whatever is still\n"+
		"sealed under generation %d can never be read again. Only an archive that was taken before brings it back.", g))
	if o.compromised && len(row.GetNodesBehind()) > 0 && row.GetRefused() == "made-at" {
		a.say("NODES WITHOUT A TIME: " + strings.Join(row.GetNodesBehind(), ", ") + " do not say when they took a newer generation, so until when they sealed\n" +
			"  under this one is not known. --compromised does not wait: what one of them sealed under it is lost with the deletion.")
	}
	if o.compromised && len(row.GetNodesBehind()) > 0 && row.GetRefused() == "nodes" {
		a.say("NODES BEHIND: " + strings.Join(row.GetNodesBehind(), ", ") + " have not taken a newer generation. --compromised does not wait for them:\n" +
			"  what one of them seals under this generation after the deletion opens nowhere.")
	}
	if o.compromised {
		a.say("WHAT ENDS FOR PEOPLE, now and not after the wait: " + endsNow[k.purpose] + ".\n" +
			"  Another node stops using the generation at its next pass over the wraps, at the latest when its cache ends (cache_ttl of the KeyPlan).")
	}
	a.say("BEFORE: " + list.GetBeforeRetiring())
	if list.GetNeedsValuesMoved() {
		a.say("With --values-moved you state that no value that is still to be read is sealed under this generation. key@ does not check it.\n" +
			"  Rest it on what the BEFORE line asks for, not on the wait alone.")
	}
}

// confirmation is what an operator gives a second time before a deletion: the tenant, the key and the number together, because the
// number alone is nearly always 1 and says nothing about which key it is.
func confirmation(k *keySelector, generation uint32) string {
	n := strconv.FormatUint(uint64(generation), 10)
	switch {
	case k.store != "":
		return "store/" + k.store + "/" + n
	case k.program != "":
		return "program/" + k.program + "/" + n
	case k.tenant != "":
		return k.tenant + "/" + k.purpose + "/" + n
	}
	return k.purpose + "/" + n
}

// keyAgain asks for the key and the generation a second time, as `key revoke --node` asks for the name of the node: a generation that
// is deleted does not come back. A script has no terminal, and gives it with --confirm.
func (a *app) keyAgain(k *keySelector, generation uint32, confirmed string) error {
	want := confirmation(k, generation)
	if confirmed == "" {
		if !a.atTerminal() {
			return cli.Usage(fmt.Errorf("there is no terminal to type %s at: give it with --confirm %s", want, want))
		}
		_, _ = fmt.Fprintf(a.stderr, "This cannot be taken back. Type %s to go on: ", want)
		line, err := bufio.NewReader(io.LimitReader(a.stdin, 256)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("key retire: reading the confirmation: %w", err)
		}
		confirmed = strings.TrimSpace(line)
	}
	if confirmed != want {
		return cli.Usage(fmt.Errorf("the confirmation is not %s: nothing was done", want))
	}
	return nil
}
