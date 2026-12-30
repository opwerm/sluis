package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/kits/go/cli"
	"sluis.id/kits/go/rpc"
)

// `sluis key rotate` (cli.md, "The key commands"; ADR 0047) asks key@ on this node for the next generation of the data key of
// one KV store or of one key of a program. key@ decides; the command reports. The older values stay readable. `sluis kv rewrap`
// moves those of a store to the new key, and a program seals its own again.

// rotateOut is the `rotate` member of the JSON object of `sluis key rotate`.
type rotateOut struct {
	Store      string `json:"store,omitempty"`
	ProgramKey string `json:"program_key,omitempty"`
	// Generation is the newest generation of the key now.
	Generation uint32 `json:"generation"`
	// Already is true when that generation was there before the call.
	Already bool `json:"already"`
	// Audited is false when key@ could not make the audit fact durable. The new key stands.
	Audited bool `json:"audited"`
	// Finished is true when key@ says that nothing stands above this generation that could take its place on this node. A key@ of an older
	// release says nothing. It is no word about who made the generation, or about another node when Far is set.
	Finished bool `json:"finished"`
	// Above is a generation above this one that the rotation did not go above: it is not finished. 0 when there is none.
	Above uint32 `json:"above,omitempty"`
	// Far is a generation more than 1024 above this one: the node passes it over, and one that runs may still seal under it. 0 when there is none.
	Far uint32 `json:"far,omitempty"`
}

// maxLeast is the highest number that least_generations takes: key@ and store@ refuse a KeyPlan with a higher one (signed-config.md).
const maxLeast = math.MaxUint32 - 1<<16

// maxStep is how far above the one before it a generation may be, for a board that starts (signed-config.md, "A generation that is too far").
const maxStep = 1024

// goAbove says how the next rotation comes above a generation that somebody else can have made.
func goAbove(generation uint64) string {
	if generation > maxLeast {
		return fmt.Sprintf("No entry of least_generations takes so high a number, so do not put it into the KeyPlan: rotate again until the new generation is above %d", generation)
	}
	return fmt.Sprintf("Set least_generations to %d in the KeyPlan on every board, then rotate again directly after", generation)
}

// sayFar says which generation stands too far above the new one. It is empty when there is none.
func (o *rotateOut) sayFar(boundary string) string {
	if o.Far == 0 {
		return ""
	}
	which := "--store " + o.Store
	if o.ProgramKey != "" {
		which = "--program-key " + o.ProgramKey
	}
	if boundary != "" {
		which = "--boundary " + boundary + " " + which
	}
	return fmt.Sprintf("Generation %d stands far above it. Do NOT copy that number into least_generations. This board passes it over, but another "+
		"board that runs may still seal under it. Run this on every other board: sluis key rotate %s --generation %d. It must say \"was there already\". "+
		"Restart key@ on a board that refuses with \"generation\", and run it there again.", o.Far, which, o.Generation)
}

// notFinishedError ends a rotation whose new generation may not stay the newest one: exit 6.
type notFinishedError struct{ says string }

func (e notFinishedError) Error() string { return e.says }

// keyRotateCommand is `sluis key rotate`.
func (a *app) keyRotateCommand() command {
	var (
		store, program, socket string
		generation             uint64
	)
	return command{
		name: "key rotate",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&store, "store", "", "the KV store that gets a new data key")
			fs.StringVar(&program, "program-key", "", "the key of a program that gets a new data key, as photos.root")
			fs.Uint64Var(&generation, "generation", 0, "the generation to make, so that a repeat makes no second one; by default the one after the newest")
			fs.StringVar(&socket, "socket", "", "key@'s admin socket; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("key rotate takes no argument"))
			}
			if (store == "") == (program == "") {
				return cli.Usage(errors.New("name the KV store with --store, or the key of a program with --program-key"))
			}
			if generation > math.MaxUint32 {
				return cli.Usage(errors.New("--generation is too large"))
			}
			sock, err := a.keyStatusSocket(socket)
			if err != nil {
				return err
			}
			return a.rotateStoreKey(ctx, sock, &keyv2alpha1.RotateStoreKeyRequest{Store: store, ProgramKey: program, Generation: uint32(generation)}, res)
		},
	}
}

func (a *app) rotateStoreKey(ctx context.Context, socket string, req *keyv2alpha1.RotateStoreKeyRequest, res *result) error {
	hc, url := rpc.Dial(socket)
	c := keyv2alpha1connect.NewKeyAdminServiceClient(hc, url, rpc.ClientOptions()...)
	r, err := c.RotateStoreKey(ctx, connect.NewRequest(req))
	if err != nil {
		reason, ok := krefusal.Reason(err)
		if code := connect.CodeOf(err); ok && (code == connect.CodeFailedPrecondition || code == connect.CodeInvalidArgument) {
			if p, _ := krefusal.FieldPath(err); p != "" && p != reason {
				return refused(reason, p)
			}
			return refused(reason)
		}
		if reason == "wrap" {
			return errors.New("key rotate: key@ made no new generation (wrap): this board opens no generation of the key that it can go on from. " +
				"Run the command again: each run goes past up to 16 generations that do not open. When the answer stays the same, put the number of the newest " +
				"generation that is yours into least_generations of the KeyPlan, and rotate then")
		}
		return fmt.Errorf("key rotate: %w", keyStatusError(err, socket))
	}
	o := &rotateOut{Store: req.GetStore(), ProgramKey: req.GetProgramKey(), Generation: r.Msg.GetGeneration(), Already: r.Msg.GetAlready(), Audited: r.Msg.GetAudited(),
		Finished: r.Msg.GetFinished(), Above: r.Msg.GetAbove(), Far: r.Msg.GetFar()}
	res.Rotate = o
	far := o.sayFar(a.boundary)
	state := "is made"
	if o.Already {
		state = "was there already"
	}
	if !o.Finished {
		says := fmt.Sprintf("generation %d %s, but %d stands above it, and another board may use it: this is NOT finished. "+
			"%s. Do not give %d to --generation: that makes nothing", o.Generation, state, o.Above, goAbove(uint64(o.Above)), o.Above)
		if o.Above == 0 {
			says = fmt.Sprintf("generation %d %s, but key@ on this board does not say if another generation stands above it: do not take this as finished. "+
				"Run the command again with --generation %d. When it says the same, key@ is older than this command: update it on this board first", o.Generation, state, o.Generation)
		}
		if !o.Audited {
			says += ". key@ could also not make the audit fact durable"
		}
		if far != "" {
			says += "\n" + far
		}
		return notFinishedError{says}
	}
	name, older := "store "+o.Store, fmt.Sprintf("sluis kv rewrap %s --generation %d moves the older ones", o.Store, o.Generation)
	if o.ProgramKey != "" {
		name, older = "program key "+o.ProgramKey, "the program moves the older ones when it opens and seals them again"
	}
	res.Text = fmt.Sprintf("%s: generation %d of its key is made. New values use it; %s. Then set it in least_generations of the KeyPlan, so that no node goes back to an older one.",
		name, o.Generation, older)
	if o.Already {
		// Any generation that the board uses answers so, also one that nobody here asked for: no advice to keep it.
		res.Text = fmt.Sprintf("%s: generation %d of its key was there already. This board uses it, nothing was made, and key@ does not say who made it: "+
			"it is a good one only when a rotation of yours printed this number. If so, %s, and least_generations of the KeyPlan names it.", name, o.Generation, older)
	}
	if far != "" {
		res.Text += "\n" + far
	}
	if !o.Audited {
		// The text is printed only on success; a person reads what happened on standard error here.
		_, _ = fmt.Fprintln(a.stderr, res.Text)
		return errors.New("key rotate: the generation stands, but key@ could not make the audit fact durable")
	}
	return nil
}
