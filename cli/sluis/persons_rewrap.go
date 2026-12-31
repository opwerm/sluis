package main

// `sluis persons rewrap` (docs/reference/cli.md): an operator has the records of the people of their tenant sealed again after a
// new generation of its `data` or `credential` key (ADR 0115). It calls Rewrap of PersonsService, page by page, until the run
// ends. It is an operator's call with a sign-in: there is no --local form.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"slices"
	"strings"

	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	"sluis.id/kits/go/cli"
)

// personsRewrapPagesMax bounds the pages of one run: a page holds 50 records, so this is far more than any tenant has.
const personsRewrapPagesMax = 1_000_000

// personsRewrapOut is `rewrap` in the JSON output. A generation is the lowest one that a page of its key was sealed under, 0 when
// there is no record of that key.
type personsRewrapOut struct {
	Seen                 uint64   `json:"seen"`
	Rewrapped            uint64   `json:"rewrapped"`
	Changed              uint64   `json:"changed"`
	Unreadable           uint64   `json:"unreadable"`
	UnreadableKinds      []string `json:"unreadable_kinds,omitempty"`
	DataGeneration       uint32   `json:"data_generation"`
	CredentialGeneration uint32   `json:"credential_generation"`
}

// generationSeen is what a run learnt of the generation of one key.
type generationSeen struct {
	asked, highest, lowest uint64
}

// page takes the generation that a page was sealed under; 0 names none.
func (g *generationSeen) page(n uint32) {
	v := uint64(n)
	if v == 0 {
		return
	}
	g.highest = max(g.highest, v)
	if g.lowest == 0 || v < g.lowest {
		g.lowest = v
	}
}

// behind says whether a page was sealed under an older generation than was asked for, or than another page.
func (g generationSeen) behind() bool {
	return g.lowest != 0 && g.lowest < max(g.asked, g.highest)
}

func (a *app) personsRewrapCommand() command {
	var issuer string
	var data, credential uint64
	return command{
		name: "persons rewrap",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			fs.Uint64Var(&data, "data-generation", 0, "the generation of the data key that sluis key rotate printed: exit 1 when a page was sealed under an older one")
			fs.Uint64Var(&credential, "credential-generation", 0, "the same for the credential key, which seals the passkeys")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("persons rewrap takes no argument"))
			}
			return a.personsRewrap(ctx, issuer, generationSeen{asked: data}, generationSeen{asked: credential}, res)
		},
	}
}

// personsRewrap goes through every page. What a page did stays done, so a run that fails is started again.
func (a *app) personsRewrap(ctx context.Context, issuer string, data, credential generationSeen, res *result) error {
	o := &personsRewrapOut{}
	token := ""
	for page := range personsRewrapPagesMax {
		var reply personsv2alpha1.RewrapResponse
		// The token is asked for each page: a long run outlives one.
		call, err := a.personsSignedIn(ctx, issuer)
		if err == nil {
			call.failure = personsRewrapFailure
			err = call.do(ctx, personsv2alpha1connect.PersonsServiceRewrapProcedure,
				&personsv2alpha1.RewrapRequest{PageToken: token}, &reply)
		}
		if err != nil {
			if page == 0 {
				return err
			}
			return fmt.Errorf("persons: the rewrap stopped after %d records, which stay done; run it again: %w", o.Seen, err)
		}
		res.Persons = &personsOut{Rewrap: o}
		o.Seen += uint64(reply.GetSeen())
		o.Rewrapped += uint64(reply.GetRewrapped())
		o.Changed += uint64(reply.GetChanged())
		o.Unreadable += uint64(reply.GetUnreadable())
		for _, k := range reply.GetUnreadableKinds() {
			if !slices.Contains(o.UnreadableKinds, k) {
				o.UnreadableKinds = append(o.UnreadableKinds, k)
			}
		}
		data.page(reply.GetDataGeneration())
		credential.page(reply.GetCredentialGeneration())
		o.DataGeneration, o.CredentialGeneration = uint32(data.lowest), uint32(credential.lowest) //nolint:gosec // they came as uint32
		if token = reply.GetNextPageToken(); token == "" {
			return a.personsRewrapResult(o, data, credential, res)
		}
	}
	return errors.New("persons: the rewrap does not end")
}

// personsRewrapResult ends a run. It is finished only when nothing changed under it, everything opened and no page was behind.
func (a *app) personsRewrapResult(o *personsRewrapOut, data, credential generationSeen, res *result) error {
	generation := func(g uint32) string {
		if g == 0 {
			return "no record"
		}
		return fmt.Sprintf("generation %d", g)
	}
	text := fmt.Sprintf("%d records seen, %d sealed again; data key: %s; credential key: %s",
		o.Seen, o.Rewrapped, generation(o.DataGeneration), generation(o.CredentialGeneration))
	var wrong []string
	if o.Unreadable > 0 {
		wrong = append(wrong, fmt.Sprintf("%d records do not open and are left as they are (%s): do NOT retire an older generation of their key",
			o.Unreadable, strings.Join(o.UnreadableKinds, ", ")))
	}
	if data.behind() || credential.behind() {
		wrong = append(wrong, "a page was sealed under an older generation than asked for, or than another page: a key was rotated during the run, "+
			"or a node does not know the newest generation yet; do NOT retire an older generation, run it again")
	}
	if o.Changed > 0 {
		wrong = append(wrong, fmt.Sprintf(
			"%d records were changed or removed while the run went on and were not written: do NOT retire an older generation, run it again", o.Changed))
	}
	if len(wrong) == 0 {
		if o.Rewrapped > 0 {
			text += "\nrun it again: retire an older generation only after a run that ends with exit 0 and seals nothing"
		}
		res.Text = text
		return nil
	}
	_, _ = fmt.Fprintln(a.stderr, text)
	return errors.New("persons: " + strings.Join(wrong, "; "))
}

// personsRewrapFailure is personsFailure for a call that names no person.
func personsRewrapFailure(status int, answer []byte) error {
	switch status {
	case http.StatusBadRequest:
		return sessionsRefused("persons.invalid", "sluis refused the request: run the command again")
	case http.StatusForbidden:
		return sessionsRefused("persons.denied",
			"not allowed: policy does not give you person.rewrap; some rules need a fresh sluis login")
	}
	return personsFailure(status, answer)
}
