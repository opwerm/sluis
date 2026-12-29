package main

// `sluis persons passkeys` and `sluis persons remove-passkey` (docs/reference/cli.md): an operator, or root on a node with
// --local, lists the passkeys of a person and removes one (ADR 0106). The command never sees a credential id: a passkey is
// named by its id in the store.
//
// The removal ends every sign-in and agent session of the person after the passkey is gone, unless --keep-sign-ins says
// otherwise: a sign-in that was made with a stolen passkey outlives it. The two are two rights, so the answer says which of them
// was done when only one was.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	krefusal "atoom.id/common/refusal"
	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	"sluis.id/kits/go/cli"
)

// shortPasskey is the fewest characters of an id that a list shows. The service takes 8 or more.
const shortPasskey = 12

// errNoSuchPasskey is the answer to an id that no passkey of the person has. The issuer does not say which of the two is unknown.
var errNoSuchPasskey = errors.New("persons: the person has no passkey with this id, or sluis knows no person by this account; " +
	"nothing is removed: sluis persons passkeys lists the ids")

// errPasskeyFits is the answer to the beginning of an id that more than one passkey has.
var errPasskeyFits = errors.New("persons: more than one passkey of the person begins with this id; nothing is removed: type more of the id")

// passkeyOut is one passkey of a person. None of the members is a name that somebody chose.
type passkeyOut struct {
	ID       string `json:"id"`
	AddedAt  string `json:"added_at,omitempty"`
	LastUsed string `json:"last_used_at,omitempty"`
	Class    string `json:"class,omitempty"`
	Model    string `json:"model,omitempty"`
}

func (a *app) personsPasskeysCommand() command {
	var issuer, person string
	var l localFlags
	return command{
		name: "persons passkeys",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			l.add(fs)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" {
				return cli.Usage(errors.New("persons passkeys takes --person <upstream>/<subject claim value>"))
			}
			way, err := a.personsWay(ctx, issuer, l)
			if err != nil {
				return err
			}
			return personsPasskeys(ctx, way, person, res)
		},
	}
}

func (a *app) personsRemovePasskeyCommand() command {
	var issuer, person, passkey string
	var keep bool
	var l localFlags
	return command{
		name: "persons remove-passkey",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			fs.StringVar(&passkey, "passkey", "", "the id that sluis persons passkeys shows, or its first 8 characters or more")
			fs.BoolVar(&keep, "keep-sign-ins", false, "only remove the passkey: end no sign-in and no agent session of the person")
			l.add(fs)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" || passkey == "" {
				return cli.Usage(errors.New("persons remove-passkey takes --person <upstream>/<subject claim value> and --passkey ID"))
			}
			way, err := a.personsWay(ctx, issuer, l)
			if err != nil {
				return err
			}
			return a.personsRemovePasskey(ctx, way, person, passkey, !keep, res)
		},
	}
}

func (p *personsSignIn) passkeys(ctx context.Context, person string) (*personsv2alpha1.ListPasskeysResponse, error) {
	var reply personsv2alpha1.ListPasskeysResponse
	err := p.call.do(ctx, personsv2alpha1connect.PersonsServiceListPasskeysProcedure, &personsv2alpha1.ListPasskeysRequest{Person: person}, &reply)
	return &reply, err
}

func (p *personsSignIn) removePasskey(ctx context.Context, person, passkey string) (*personsv2alpha1.RemovePasskeyResponse, error) {
	call := *p.call
	call.failure = removalFailure
	var reply personsv2alpha1.RemovePasskeyResponse
	err := call.do(ctx, personsv2alpha1connect.PersonsServiceRemovePasskeyProcedure,
		&personsv2alpha1.RemovePasskeyRequest{Person: person, Passkey: passkey}, &reply)
	return &reply, err
}

func (p *personsSignIn) endAfterRemoval(person string) string { return p.endAgain(person) }

func (p *personsSignIn) passkeysCommand() string { return "sluis persons passkeys" }

func (p *personsRoot) passkeys(ctx context.Context, person string) (*personsv2alpha1.ListPasskeysResponse, error) {
	r, err := p.persons.ListPasskeys(ctx, connect.NewRequest(&personsv2alpha1.ListPasskeysRequest{Person: person}))
	if err != nil {
		return nil, personsLocalError(err, p.socket)
	}
	return r.Msg, nil
}

func (p *personsRoot) removePasskey(ctx context.Context, person, passkey string) (*personsv2alpha1.RemovePasskeyResponse, error) {
	r, err := p.persons.RemovePasskey(ctx, connect.NewRequest(&personsv2alpha1.RemovePasskeyRequest{Person: person, Passkey: passkey}))
	if err != nil {
		return nil, removalLocalError(err, p.socket)
	}
	return r.Msg, nil
}

// endAfterRemoval names the one command of root that ends sign-ins: the same removal again finds no passkey, and ends nothing.
func (p *personsRoot) endAfterRemoval(string) string {
	return "sluis persons hold --local ends them, and sluis persons release --local lets the person in again"
}

func (p *personsRoot) passkeysCommand() string { return "sluis persons passkeys --local" }

// removalFailure is personsFailure for the removal of a passkey: the same codes say something else here.
func removalFailure(status int, answer []byte) error {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(answer, &p)
	switch status {
	case http.StatusBadRequest:
		if p.Code == "failed_precondition" {
			return sessionsRefused("persons.self",
				"you cannot remove a passkey of your own with a sign-in; nothing is removed: root on a node can, with --local")
		}
		return errRemovalInvalid
	case http.StatusNotFound:
		return errNoSuchPasskey
	case http.StatusConflict:
		return errPasskeyFits
	}
	return personsFailure(status, answer)
}

// removalLocalError is personsLocalError for the removal of a passkey.
func removalLocalError(err error, socket string) error {
	word, answered := krefusal.Reason(err)
	if answered {
		switch connect.CodeOf(err) {
		case connect.CodeInvalidArgument:
			return errRemovalInvalid
		case connect.CodeNotFound:
			if word == "passkey" {
				return errNoSuchPasskey
			}
		case connect.CodeAborted:
			return errPasskeyFits
		}
	}
	return personsLocalError(err, socket)
}

// errRemovalInvalid is the refusal of a request that names no person or no id.
var errRemovalInvalid = sessionsRefused("persons.invalid",
	"sluis refused the request, and nothing is removed: check --person and --passkey, the id of 52 characters or its first 8 or more")

func personsPasskeys(ctx context.Context, way personsWay, person string, res *result) error {
	reply, err := way.passkeys(ctx, person)
	if err != nil {
		return err
	}
	out := &personsOut{Person: person, Passkeys: []passkeyOut{}}
	for _, p := range reply.GetPasskeys() {
		out.Passkeys = append(out.Passkeys, passkeyOut{
			ID: p.GetId(), AddedAt: kvTime(p.GetAddedAt()), LastUsed: kvTime(p.GetLastUsedAt()), Class: p.GetClass(), Model: p.GetModel(),
		})
	}
	res.Persons, res.Text = out, passkeysText(out.Passkeys)
	return nil
}

// passkeysText is what a person reads: one line for each passkey, with an id that is as short as it can be and still names one.
func passkeysText(list []passkeyOut) string {
	if len(list) == 0 {
		return "the person has no passkey"
	}
	lines := make([]string, len(list))
	for i, p := range list {
		used := "never used"
		if p.LastUsed != "" {
			used = "last used " + p.LastUsed
		}
		line := fmt.Sprintf("%s  added %s, %s, class %s", shown(shortID(list, i)), p.AddedAt, used, shown(p.Class))
		if p.Model != "" {
			line += ", model " + shown(p.Model)
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}

// shortID is the beginning of the id of list[i] that no other id of the list has.
func shortID(list []passkeyOut, i int) string {
	id := list[i].ID
	for n := shortPasskey; n < len(id); n++ {
		alone := true
		for j, other := range list {
			alone = alone && (j == i || !strings.HasPrefix(other.ID, id[:n]))
		}
		if alone {
			return id[:n]
		}
	}
	return id
}

// shown is a word of the service as it is when it has only small letters, digits and `-`, and quoted otherwise: what the other side
// wrote must not steer the terminal.
func shown(s string) string {
	odd := strings.IndexFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' }) >= 0
	if s == "" || odd {
		return strconv.Quote(s)
	}
	return s
}

func (a *app) personsRemovePasskey(ctx context.Context, way personsWay, person, passkey string, end bool, res *result) error {
	reply, err := way.removePasskey(ctx, person, passkey)
	switch {
	case err == nil:
	case errors.Is(err, cli.ErrRefused), errors.Is(err, cli.ErrUsage), errors.Is(err, errNoSuchPerson), errors.Is(err, errNoSessionSocket),
		errors.Is(err, errNoSuchPasskey), errors.Is(err, errPasskeyFits):
		return err
	default:
		return fmt.Errorf("%w; run %s to see whether the passkey is still there", err, way.passkeysCommand())
	}
	left := reply.GetLeft()
	out := &personsOut{Person: person, Passkey: reply.GetPasskey(), Removed: !reply.GetIncomplete()}
	res.Persons = out
	if reply.GetIncomplete() {
		return errors.New("persons: the removal is recorded, but the passkey is NOT removed and no sign-in is ended: run the same command again")
	}
	out.PasskeysLeft = &left

	said := fmt.Sprintf("the passkey %s is removed; the person has %d left", shown(out.Passkey), left)
	if left == 0 {
		said = fmt.Sprintf("the passkey %s is removed; the person has none left: they sign in at the identity provider, and can then add a new one",
			shown(out.Passkey))
	}
	if !end {
		res.Text = said + "\ntheir sign-ins were not ended: one that was made with the passkey goes on"
		return nil
	}
	if err := endAll(ctx, way, person, out); err != nil {
		res.Text = said
		return fmt.Errorf("persons: the passkey IS removed; the sign-ins of the person were NOT all ended (%s): %w", way.endAfterRemoval(person), err)
	}
	var programs string
	programs, out.programsOut = a.told(ctx, way, person)
	res.Text = said + "\n" + endedText(out.SignInsEnded, out.ApplicationsEnded, out.AgentSessionsEnded) + "\n" + programs
	return nil
}
