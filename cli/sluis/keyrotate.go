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

// `sluis key rotate` (cli.md, "The key commands"; ADR 0047, ADR 0115) asks key@ on this node for the next generation of one data key:
// of a KV store, of a key of a program, or of a key that seals, named by its purpose. key@ decides; the command reports. The older values
// stay readable. `sluis kv rewrap` moves those of a store to the new key, and a program seals its own again.

// rotateOut is the `rotate` member of the JSON object of `sluis key rotate`.
type rotateOut struct {
	Store      string `json:"store,omitempty"`
	ProgramKey string `json:"program_key,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
	Tenant     string `json:"tenant,omitempty"`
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
	// Undated is true when the generation does not say when it was made, so that no retirement can count its wait from it.
	Undated bool `json:"undated,omitempty"`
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

// flagsOfKey are the flags that name the key again.
func (o *rotateOut) flagsOfKey() string {
	switch {
	case o.ProgramKey != "":
		return "--program-key " + o.ProgramKey
	case o.Purpose == "":
		return "--store " + o.Store
	case o.Tenant == "":
		return "--purpose " + o.Purpose
	}
	return "--purpose " + o.Purpose + " --tenant " + o.Tenant
}

// olderByPurpose says, of each purpose that --purpose takes, what becomes of what the older generations sealed. It promises no command
// that there is not.
var olderByPurpose = map[string]string{
	"grant":  "nothing more is needed: a grant lives a minute",
	"cookie": "nothing more is needed: what an older generation sealed lasts a day at most",
	"chain":  "nothing more is needed: a session chain that exists runs out by itself, after 90 days at most",
	// Of the boundary's `data` key alone: a tenant's `data` and `credential` keys have `sluis persons rewrap` (next).
	"data":     "what an older generation sealed stays under it until it is written again, and no command seals all of it again yet, so do not take an older generation away",
	"evidence": "what is recorded stays under the generation that sealed it, and an older generation of this key is never taken away",
}

// backupNow opens what comes next after a rotation of an evidence key: what is recorded from then on is sealed under a key that an
// older archive does not have.
const backupNow = "Take a backup now and verify it: an older archive cannot be restored together with the audit log. "

// whatNext is the end of the text of a rotation that is finished.
func (o *rotateOut) whatNext() string {
	if o.Purpose == "evidence" {
		return backupNow + o.next()
	}
	return o.next()
}

// next is what comes next for the key and for what its older generations sealed.
func (o *rotateOut) next() string {
	name, older := "store "+o.Store, fmt.Sprintf("sluis kv rewrap %s --generation %d moves the older ones", o.Store, o.Generation)
	switch {
	// The records of people and the passkeys of a tenant are sealed again by one command; the boundary's `data` key by none.
	case o.Purpose == "data" && o.Tenant != "":
		name, older = "purpose data of tenant "+o.Tenant, fmt.Sprintf("sluis persons rewrap --data-generation %d, as a person of that tenant, moves the older ones", o.Generation)
	case o.Purpose == "credential":
		name, older = "purpose credential of tenant "+o.Tenant, fmt.Sprintf("sluis persons rewrap --credential-generation %d, as a person of that tenant, moves the older ones", o.Generation)
	case o.ProgramKey != "":
		name, older = "program key "+o.ProgramKey, "the program moves the older ones when it opens and seals them again"
	case o.Purpose != "":
		name, older = "purpose "+o.Purpose, olderByPurpose[o.Purpose]
		switch {
		case o.Tenant != "":
			name += " of tenant " + o.Tenant
		case o.Purpose == "data":
			name += " of the boundary"
		}
	}
	if !o.Already {
		return fmt.Sprintf("%s: generation %d of its key is made. New values use it; %s. Then set it in least_generations of the KeyPlan, so that no node goes back to an older one.",
			name, o.Generation, older)
	}
	// Any generation that the board uses answers so, also one that nobody here asked for: no advice to keep it.
	then := older + ", and least_generations of the KeyPlan names it."
	if o.Purpose != "" {
		then = "least_generations of the KeyPlan names it. Of the older values: " + older + "."
	}
	return fmt.Sprintf("%s: generation %d of its key was there already. This board uses it, nothing was made, and key@ does not say who made it: "+
		"it is a good one only when a rotation of yours printed this number. If so, %s", name, o.Generation, then)
}

// sayFar says which generation stands too far above the new one. It is empty when there is none.
func (o *rotateOut) sayFar(boundary string) string {
	if o.Far == 0 {
		return ""
	}
	which := o.flagsOfKey()
	if boundary != "" {
		which = "--boundary " + boundary + " " + which
	}
	return fmt.Sprintf("Generation %d stands far above it. Do NOT copy that number into least_generations. This board passes it over, but another "+
		"board that runs may still seal under it. Run this on every other board: sluis key rotate %s --generation %d. It must say \"was there already\". "+
		"Restart key@ on a board that refuses with \"generation\", and run it there again.", o.Far, which, o.Generation)
}

// sayUndated says what to do about a generation that does not say when it was made. It is empty when it says so.
func (o *rotateOut) sayUndated() string {
	if !o.Undated {
		return ""
	}
	return fmt.Sprintf("Generation %d does not say when it was made: the clock of the board that made it was not synchronised, or its release is older. "+
		"No older generation can be retired by it. Synchronise the clock of the board and rotate once more.", o.Generation)
}

// notFinishedError ends a rotation whose new generation may not stay the newest one: exit 6.
type notFinishedError struct{ says string }

func (e notFinishedError) Error() string { return e.says }

// keyRotateCommand is `sluis key rotate`.
func (a *app) keyRotateCommand() command {
	var (
		store, program, purpose, tenant, socket string
		generation                              uint64
	)
	return command{
		name: "key rotate",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&store, "store", "", "the KV store that gets a new data key")
			fs.StringVar(&program, "program-key", "", "the key of a program that gets a new data key, as photos.root")
			fs.StringVar(&purpose, "purpose", "", "the purpose of the key that gets a new generation: grant, cookie, data, chain, credential or evidence")
			fs.StringVar(&tenant, "tenant", "", "the tenant whose key of the --purpose it is; with data, without it, the boundary's own")
			fs.Uint64Var(&generation, "generation", 0, "the generation to make, so that a repeat makes no second one; by default the one after the newest")
			fs.StringVar(&socket, "socket", "", "key@'s admin socket; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("key rotate takes no argument"))
			}
			named := 0
			for _, n := range []string{store, program, purpose} {
				if n != "" {
					named++
				}
			}
			if named != 1 {
				return cli.Usage(errors.New("name one key: a KV store with --store, the key of a program with --program-key, or a data key with --purpose"))
			}
			if tenant != "" && purpose == "" {
				return cli.Usage(errors.New("--tenant goes with --purpose"))
			}
			if generation > math.MaxUint32 {
				return cli.Usage(errors.New("--generation is too large"))
			}
			sock, err := a.keyStatusSocket(socket)
			if err != nil {
				return err
			}
			return a.rotateStoreKey(ctx, sock, &keyv2alpha1.RotateStoreKeyRequest{Store: store, ProgramKey: program, Purpose: purpose, Tenant: tenant,
				Generation: uint32(generation)}, res)
		},
	}
}

// rotateRefusalMeans says in words what a refusal of a rotation by --purpose is about, "" when the codes say enough.
func rotateRefusalMeans(req *keyv2alpha1.RotateStoreKeyRequest, reason, path string) string {
	switch {
	case req.GetPurpose() == "":
		return ""
	case reason == "purpose":
		return "--purpose is grant, cookie, data, chain, credential or evidence: a KV store is named with --store and the key of a program " +
			"with --program-key, and mac and pseudonym get no new generation"
	case reason == "tenant":
		return "--tenant is the name of the tenant whose key it is: required with chain, credential and evidence, not allowed with grant and " +
			"cookie, and with data it may be left out, which names the boundary's own key"
	case reason == "no-key":
		return "There is no key of that purpose and tenant yet: its first use makes it. Check the name of the tenant"
	case reason == "schema" && path == "store":
		return "key@ on this board is older than this command and does not know --purpose: update it on this board first"
	}
	return ""
}

func (a *app) rotateStoreKey(ctx context.Context, socket string, req *keyv2alpha1.RotateStoreKeyRequest, res *result) error {
	hc, url := rpc.Dial(socket)
	c := keyv2alpha1connect.NewKeyAdminServiceClient(hc, url, rpc.ClientOptions()...)
	r, err := c.RotateStoreKey(ctx, connect.NewRequest(req))
	if err != nil {
		reason, ok := krefusal.Reason(err)
		if code := connect.CodeOf(err); ok && (code == connect.CodeFailedPrecondition || code == connect.CodeInvalidArgument) {
			p, _ := krefusal.FieldPath(err)
			e := refused(reason)
			if p != "" && p != reason {
				e = refused(reason, p)
			}
			if why := rotateRefusalMeans(req, reason, p); why != "" {
				var r *refusal
				if errors.As(e, &r) {
					r.error = fmt.Errorf("%w. %s", r.error, why)
				}
			}
			return e
		}
		if reason == "wrap" {
			return errors.New("key rotate: key@ made no new generation (wrap): this board opens no generation of the key that it can go on from. " +
				"Run the command again: each run goes past up to 16 generations that do not open. When the answer stays the same, put the number of the newest " +
				"generation that is yours into least_generations of the KeyPlan, and rotate then")
		}
		return fmt.Errorf("key rotate: %w", keyStatusError(err, socket))
	}
	o := &rotateOut{Store: req.GetStore(), ProgramKey: req.GetProgramKey(), Purpose: req.GetPurpose(), Tenant: req.GetTenant(), Generation: r.Msg.GetGeneration(), Already: r.Msg.GetAlready(), Audited: r.Msg.GetAudited(),
		Finished: r.Msg.GetFinished(), Above: r.Msg.GetAbove(), Far: r.Msg.GetFar(), Undated: r.Msg.GetUndated()}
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
		if o.Purpose == "evidence" {
			// A new generation is there, so the advice holds although the rotation is not finished.
			says += ".\n" + backupNow[:len(backupNow)-1] // without the trailing space
		}
		if far != "" {
			says += "\n" + far
		}
		if undated := o.sayUndated(); undated != "" {
			says += "\n" + undated
		}
		return notFinishedError{says}
	}
	res.Text = o.whatNext()
	if far != "" {
		res.Text += "\n" + far
	}
	if undated := o.sayUndated(); undated != "" {
		res.Text += "\n" + undated
	}
	if !o.Audited {
		// The text is printed only on success; a person reads what happened on standard error here.
		_, _ = fmt.Fprintln(a.stderr, res.Text)
		return errors.New("key rotate: the generation stands, but key@ could not make the audit fact durable")
	}
	return nil
}
