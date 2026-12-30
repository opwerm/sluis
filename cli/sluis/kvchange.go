package main

// The commands of `sluis kv` that change what is there: delete, undelete, destroy, the settings of `kv metadata`, and
// rewrap (docs/reference/cli.md, "The key-value store"). Each names the state it asks for, so a call whose outcome is open
// is sent again (kv.proto, "Safe repeats"). None asks a question: what is destroyed for good is named by flags.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	kvv2alpha1 "sluis.id/gen/go/sluis/kv/v2alpha1"
	"sluis.id/gen/go/sluis/kv/v2alpha1/kvv2alpha1connect"
	"sluis.id/kits/go/cli"
)

// kvRewrapPagesMax bounds the pages of one rewrap. A page moves at least one secret, and a store holds at most 10,000.
const kvRewrapPagesMax = 10_000

var (
	// kvChange are the words of a change that the same command makes again without harm.
	kvChange = kvWords{
		open:         "the change is not confirmed, and an attempt may have made it: the same command can be run again",
		precondition: "the secret is not as the command expects: it changed since --if-match was read, or a version to bring back is destroyed",
	}
	// kvDestroySecret differs: when the first attempt did the work, the next one finds no secret.
	kvDestroySecret = kvWords{
		open:         "the destroy is not confirmed, and an attempt may have done it: sluis kv metadata answers not found when the secret is gone",
		precondition: "nothing was destroyed: the secret changed since --if-match was read",
	}
	kvSettings = kvWords{
		open:         kvChange.open,
		precondition: "the settings are not changed: the secret changed since --if-match was read, or the store requires --cas for every write",
	}
	kvRewrapPage = kvWords{
		open: "a page is not confirmed, and an attempt may have done it: the same command can be run again",
	}
)

// kvVersionOut is a row of `versions` in the JSON output.
type kvVersionOut struct {
	Version   uint64 `json:"version"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at,omitempty"`
	DeletedAt string `json:"deleted_at,omitempty"`
}

// kvRewrapOut is `rewrap` in the JSON output. Generation is the lowest one that a page was sealed under, 0 when the store
// holds no secret.
type kvRewrapOut struct {
	VersionsSeen      uint64 `json:"versions_seen"`
	VersionsRewrapped uint64 `json:"versions_rewrapped"`
	Generation        uint32 `json:"generation"`
}

func kvIfMatchFlag(fs *flag.FlagSet, etag *string) {
	fs.Func("if-match", "change only when the secret still has this `etag`, which sluis kv metadata prints", func(s string) error {
		// An unset variable of a script must not turn the check off.
		if s == "" {
			return errors.New("the etag is empty")
		}
		*etag = s
		return nil
	})
}

func kvVersionsFlag(fs *flag.FlagSet, versions *[]uint64) {
	fs.Func("versions", "the `versions`, separated by commas: 2 or 2,3", func(s string) error {
		for _, f := range strings.Split(s, ",") {
			n, err := strconv.ParseUint(strings.TrimSpace(f), 10, 64)
			if err != nil || n == 0 {
				return errors.New("a version is a whole number from 1")
			}
			*versions = append(*versions, n)
		}
		return nil
	})
}

func (a *app) kvDeleteCommand() command {
	return a.kvVersionsCommand("kv delete", func(ctx context.Context, issuer, store, path, etag string, versions []uint64) ([]*kvv2alpha1.VersionInfo, error) {
		var reply kvv2alpha1.DeleteResponse
		req := &kvv2alpha1.DeleteRequest{Store: store, Path: path, Versions: versions, IfMatch: etag}
		err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceDeleteProcedure, req, &reply, kvChange)
		return reply.GetVersions(), err
	})
}

func (a *app) kvUndeleteCommand() command {
	return a.kvVersionsCommand("kv undelete", func(ctx context.Context, issuer, store, path, etag string, versions []uint64) ([]*kvv2alpha1.VersionInfo, error) {
		var reply kvv2alpha1.UndeleteResponse
		req := &kvv2alpha1.UndeleteRequest{Store: store, Path: path, Versions: versions, IfMatch: etag}
		err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceUndeleteProcedure, req, &reply, kvChange)
		return reply.GetVersions(), err
	})
}

// kvVersionsCommand is a command that changes named versions and nothing else.
func (a *app) kvVersionsCommand(name string, call func(ctx context.Context, issuer, store, path, etag string, versions []uint64) ([]*kvv2alpha1.VersionInfo, error)) command {
	var issuer, etag string
	var versions []uint64
	return command{
		name: name,
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			kvVersionsFlag(fs, &versions)
			kvIfMatchFlag(fs, &etag)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 2 {
				return cli.Usage(errors.New(name + " takes a store and a path"))
			}
			if len(versions) == 0 {
				return cli.Usage(errors.New("name the versions with --versions; sluis kv metadata prints them"))
			}
			infos, err := call(ctx, issuer, positional[0], positional[1], etag, versions)
			if err != nil {
				return err
			}
			return kvVersionsResult(positional[0], positional[1], infos, res)
		},
	}
}

func (a *app) kvDestroyCommand() command {
	var issuer, etag string
	var versions []uint64
	var secret bool
	return command{
		name: "kv destroy",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			kvVersionsFlag(fs, &versions)
			kvIfMatchFlag(fs, &etag)
			fs.BoolVar(&secret, "secret", false, "destroy the whole secret, every version and its metadata; needs --if-match")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 2 {
				return cli.Usage(errors.New("kv destroy takes a store and a path"))
			}
			switch {
			case secret == (len(versions) > 0):
				return cli.Usage(errors.New("name what is destroyed for good: --versions, or --secret for the whole secret, and not both"))
			case secret && etag == "":
				return cli.Usage(errors.New("--secret needs --if-match with the etag that sluis kv metadata prints"))
			}
			return a.kvDestroy(ctx, issuer, &kvv2alpha1.DestroyRequest{
				Store: positional[0], Path: positional[1], Versions: versions, Secret: secret, IfMatch: etag,
			}, res)
		},
	}
}

func (a *app) kvDestroy(ctx context.Context, issuer string, req *kvv2alpha1.DestroyRequest, res *result) error {
	words := kvChange
	if req.GetSecret() {
		words = kvDestroySecret
	}
	var reply kvv2alpha1.DestroyResponse
	if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceDestroyProcedure, req, &reply, words); err != nil {
		return err
	}
	if !req.GetSecret() {
		return kvVersionsResult(req.GetStore(), req.GetPath(), reply.GetVersions(), res)
	}
	res.KV = &kvOut{Store: req.GetStore(), Path: req.GetPath(), SecretDestroyed: true}
	res.Text = "the secret is destroyed"
	return nil
}

func kvVersionsResult(store, path string, infos []*kvv2alpha1.VersionInfo, res *result) error {
	if len(infos) == 0 {
		return errors.New("kv: the answer names no version")
	}
	o := &kvOut{Store: store, Path: path}
	lines := make([]string, 0, len(infos))
	for _, v := range infos {
		o.Versions = append(o.Versions, kvVersionOut{
			Version: v.GetVersion(), State: kvState(v), CreatedAt: kvTime(v.GetCreatedAt()), DeletedAt: kvTime(v.GetDeletedAt()),
		})
		lines = append(lines, kvVersionText(v))
	}
	res.KV = o
	res.Text = strings.Join(lines, "\n")
	return nil
}

// kvSettingsFlags adds the flags that change a setting. Each one that is given sets its field, and a field that is not set
// stays as it is.
func kvSettingsFlags(fs *flag.FlagSet, req *kvv2alpha1.PutMetadataRequest) {
	kvIfMatchFlag(fs, &req.IfMatch)
	fs.Func("max-versions", "keep this `number` of versions; 0 is the number of the store", func(s string) error {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return errors.New("it is a whole number from 0")
		}
		v := uint32(n)
		req.MaxVersions = &v
		return nil
	})
	fs.Func("cas-required", "`true` or false: whether every write must carry --cas", func(s string) error {
		if s != "true" && s != "false" {
			return errors.New("it is true or false")
		}
		v := s == "true"
		req.CasRequired = &v
		return nil
	})
	fs.Func("delete-version-after", "hide a new version this `duration` after it was written, such as 720h; 0 is never", func(s string) error {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return errors.New("it is a duration such as 720h, or 0")
		}
		req.DeleteVersionAfter = durationpb.New(d)
		return nil
	})
	fs.Func("custom", "a `NAME=VALUE` of the custom metadata, once for each; the ones given replace all that are there", func(s string) error {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return errors.New("it is NAME=VALUE")
		}
		if _, twice := req.GetCustomMetadata().GetPairs()[k]; twice {
			return errors.New("the name is given twice")
		}
		if req.CustomMetadata == nil {
			req.CustomMetadata = &kvv2alpha1.CustomMetadata{}
		}
		if req.CustomMetadata.Pairs == nil {
			req.CustomMetadata.Pairs = map[string]string{}
		}
		req.CustomMetadata.Pairs[k] = v
		return nil
	})
}

// kvSettingsGiven says whether the command changes a setting.
func kvSettingsGiven(req *kvv2alpha1.PutMetadataRequest) bool {
	return req.MaxVersions != nil || req.CasRequired != nil || req.GetDeleteVersionAfter() != nil || req.GetCustomMetadata() != nil
}

func (a *app) kvPutMetadata(ctx context.Context, issuer string, req *kvv2alpha1.PutMetadataRequest, res *result) error {
	var reply kvv2alpha1.PutMetadataResponse
	if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServicePutMetadataProcedure, req, &reply, kvSettings); err != nil {
		return err
	}
	return kvMetadataResult(req.GetStore(), req.GetPath(), reply.GetMetadata(), res)
}

func (a *app) kvRewrapCommand() command {
	var issuer string
	var generation uint64
	return command{
		name: "kv rewrap",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			fs.Uint64Var(&generation, "generation", 0, "the generation that sluis key rotate printed: exit 1 when a page was sealed under another one")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 1 {
				return cli.Usage(errors.New("kv rewrap takes a store"))
			}
			return a.kvRewrap(ctx, issuer, positional[0], generation, res)
		},
	}
}

// kvRewrap goes through every page of the store. What a page did stays done, so a run that fails is started again.
func (a *app) kvRewrap(ctx context.Context, issuer, store string, want uint64, res *result) error {
	o := &kvRewrapOut{}
	asked := want
	var token []byte
	for page := range kvRewrapPagesMax {
		var reply kvv2alpha1.RewrapResponse
		req := &kvv2alpha1.RewrapRequest{Store: store, PageToken: token}
		if err := a.kvCall(ctx, issuer, kvv2alpha1connect.KvServiceRewrapProcedure, req, &reply, kvRewrapPage); err != nil {
			if page == 0 {
				return err
			}
			return fmt.Errorf("the rewrap stopped after %d versions, which stay done; run it again: %w", o.VersionsSeen, err)
		}
		res.KV = &kvOut{Store: store, Rewrap: o}
		o.VersionsSeen += uint64(reply.GetVersionsSeen())
		o.VersionsRewrapped += uint64(reply.GetVersionsRewrapped())
		// A page with no secret names no generation.
		if g := reply.GetGeneration(); g != 0 {
			if o.Generation == 0 || g < o.Generation {
				o.Generation = g
			}
			// A page under a newer generation than the others shows that they are to be done again, whatever was asked for.
			want = max(want, uint64(g))
		}
		if token = reply.GetNextPageToken(); len(token) == 0 {
			return a.kvRewrapResult(store, o, asked, want, res)
		}
	}
	return errors.New("kv: the rewrap does not end")
}

// kvRewrapResult ends a rewrap. asked is the generation of --generation, 0 without it, and want the highest of it and of those that a page
// was sealed under: every page is to have it.
func (a *app) kvRewrapResult(store string, o *kvRewrapOut, asked, want uint64, res *result) error {
	if o.Generation == 0 {
		res.Text = "store " + store + " holds no secret"
		return nil
	}
	res.Text = fmt.Sprintf("store %s: %d versions seen, %d rewrapped, generation %d", store, o.VersionsSeen, o.VersionsRewrapped, o.Generation)
	if asked != 0 && want > asked {
		_, _ = fmt.Fprintln(a.stderr, res.Text)
		says := fmt.Sprintf("a page was sealed under generation %d, and %d was asked for: the generation that you made is not the newest one. "+
			"When you did not make %d, somebody else can have its key. ", want, asked, want)
		if want > asked+maxStep {
			// A board that starts passes it over, so its number has no place in the KeyPlan.
			return errors.New(says + fmt.Sprintf("Do NOT copy that number into least_generations. Run sluis key rotate --store %s --generation %d on every board: "+
				"it must say \"was there already\". Restart key@ on a board that refuses with \"generation\". Then run this command again", store, asked))
		}
		return errors.New(says + goAbove(want) + ", and run this command with the new number")
	}
	if uint64(o.Generation) < want {
		// The text is printed only on success; a person reads what happened on standard error here.
		_, _ = fmt.Fprintln(a.stderr, res.Text)
		return fmt.Errorf("the rewrap is not complete: a page was sealed under generation %d, which is older than %d. "+
			"key@ of a node may not know the new one yet: wait a minute and run the command again", o.Generation, want)
	}
	return nil
}
