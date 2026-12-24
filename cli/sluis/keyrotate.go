package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"

	"connectrpc.com/connect"

	krefusal "github.com/truvity/atoom/common/refusal"
	keyv2alpha1 "sluis.id/v2/gen/go/sluis/key/v2alpha1"
	"sluis.id/v2/gen/go/sluis/key/v2alpha1/keyv2alpha1connect"
	"sluis.id/v2/kits/go/cli"
	"sluis.id/v2/kits/go/rpc"
)

// `sluis key rotate` (cli.md, "The key commands"; ADR 0047) asks key@ on this node for the next generation of the data key of
// one KV store. key@ decides; the command reports. The older values stay readable, and `sluis kv rewrap` moves them to
// the new key.

// rotateOut is the `rotate` member of the JSON object of `sluis key rotate`.
type rotateOut struct {
	Store string `json:"store"`
	// Generation is the newest generation of the store's key now.
	Generation uint32 `json:"generation"`
	// Already is true when that generation was there before the call.
	Already bool `json:"already"`
	// Audited is false when key@ could not make the audit fact durable. The new key stands.
	Audited bool `json:"audited"`
}

// keyRotateCommand is `sluis key rotate`.
func (a *app) keyRotateCommand() command {
	var (
		store, socket string
		generation    uint64
	)
	return command{
		name: "key rotate",
		flags: func(fs *flag.FlagSet) {
			fs.StringVar(&store, "store", "", "the KV store that gets a new data key")
			fs.Uint64Var(&generation, "generation", 0, "the generation to make, so that a repeat makes no second one; by default the one after the newest")
			fs.StringVar(&socket, "socket", "", "key@'s admin socket; by default "+keyAdminSocketPrefix+"/<boundary>/admin.sock")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("key rotate takes no argument"))
			}
			if store == "" {
				return cli.Usage(errors.New("name the KV store with --store"))
			}
			if generation > math.MaxUint32 {
				return cli.Usage(errors.New("--generation is too large"))
			}
			sock, err := a.keyStatusSocket(socket)
			if err != nil {
				return err
			}
			return a.rotateStoreKey(ctx, sock, store, uint32(generation), res)
		},
	}
}

func (a *app) rotateStoreKey(ctx context.Context, socket, store string, generation uint32, res *result) error {
	hc, url := rpc.Dial(socket)
	c := keyv2alpha1connect.NewKeyAdminServiceClient(hc, url, rpc.ClientOptions()...)
	r, err := c.RotateStoreKey(ctx, connect.NewRequest(&keyv2alpha1.RotateStoreKeyRequest{Store: store, Generation: generation}))
	if err != nil {
		reason, ok := krefusal.Reason(err)
		if code := connect.CodeOf(err); ok && (code == connect.CodeFailedPrecondition || code == connect.CodeInvalidArgument) {
			if p, _ := krefusal.FieldPath(err); p != "" && p != reason {
				return refused(reason, p)
			}
			return refused(reason)
		}
		return fmt.Errorf("key rotate: %w", keyStatusError(err, socket))
	}
	o := &rotateOut{Store: store, Generation: r.Msg.GetGeneration(), Already: r.Msg.GetAlready(), Audited: r.Msg.GetAudited()}
	res.Rotate = o
	state := "is made"
	if o.Already {
		state = "was there already"
	}
	res.Text = fmt.Sprintf("store %s: generation %d of its key %s. New values use it; sluis kv rewrap %s --generation %d moves the older ones.",
		store, o.Generation, state, store, o.Generation)
	if !o.Audited {
		// The text is printed only on success; a person reads what happened on standard error here.
		_, _ = fmt.Fprintln(a.stderr, res.Text)
		return errors.New("key rotate: the generation stands, but key@ could not make the audit fact durable")
	}
	return nil
}
