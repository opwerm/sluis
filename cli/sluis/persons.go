package main

// `sluis persons` (docs/reference/cli.md): an operator holds a person, releases one and lists who is held (ADR 0099). It
// calls PersonsService of `entry` at the issuer as `sluis sessions` calls SessionsService (sessions.go), with the caller's
// access token for the same audience. No error message holds a token, a reason or anything the other side wrote.
//
// Without --end-sign-ins a hold ends no sign-in. With it, the command ends them all after the hold is in place, and says
// which of the two was done when only one was.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	personsv2alpha1 "sluis.id/gen/go/sluis/persons/v2alpha1"
	"sluis.id/gen/go/sluis/persons/v2alpha1/personsv2alpha1connect"
	"sluis.id/kits/go/cli"
)

const (
	// maxHolds is the most bytes of an answer: the list of holds is larger than the other answers of the command.
	maxHolds = 4 << 20
	// endRounds bounds the calls of `hold --end-sign-ins` while the service says that not everything ended.
	endRounds = 20
)

// errNoSuchPerson is the answer to an account that sluis knows no person by.
var errNoSuchPerson = errors.New("persons: sluis knows no person by this account")

// personsOut is the `persons` member of the JSON output (cli.md, "JSON output").
type personsOut struct {
	Person string `json:"person,omitempty"`
	// The members of `hold`. Held is true only when the service said so.
	Held          bool `json:"held,omitempty"`
	AlreadyHeld   bool `json:"already_held,omitempty"`
	RecordMissing bool `json:"record_missing,omitempty"`
	// What --end-sign-ins ended.
	SignInsEnded       uint32 `json:"sign_ins_ended,omitempty"`
	ApplicationsEnded  uint32 `json:"applications_ended,omitempty"`
	Incomplete         bool   `json:"incomplete,omitempty"`
	AgentSessionsEnded uint32 `json:"agent_sessions_ended,omitempty"`
	// The member of `release`.
	NotHeld bool `json:"not_held,omitempty"`
	// The members of `holds`.
	Holds      []holdOut `json:"holds,omitempty"`
	More       bool      `json:"more,omitempty"`
	Unreadable uint32    `json:"unreadable,omitempty"`
}

// holdOut is one held person.
type holdOut struct {
	Person string   `json:"person"`
	HeldBy []string `json:"held_by,omitempty"`
	HeldAt string   `json:"held_at,omitempty"`
	Reason string   `json:"reason"`
}

func (a *app) personsHoldCommand() command {
	var issuer, person, reason string
	var end bool
	return command{
		name: "persons hold",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			fs.StringVar(&reason, "reason", "", "why the person is held: up to 256 bytes, shown by sluis persons holds")
			fs.BoolVar(&end, "end-sign-ins", false, "then end every sign-in and agent session of the person")
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" || reason == "" {
				return cli.Usage(errors.New("persons hold takes --person <upstream>/<subject claim value> and --reason TEXT"))
			}
			return a.personsHold(ctx, issuer, person, reason, end, res)
		},
	}
}

func (a *app) personsReleaseCommand() command {
	var issuer, person string
	return command{
		name: "persons release",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" {
				return cli.Usage(errors.New("persons release takes --person <upstream>/<subject claim value>"))
			}
			return a.personsRelease(ctx, issuer, person, res)
		},
	}
}

func (a *app) personsHoldsCommand() command {
	var issuer string
	return command{
		name:  "persons holds",
		flags: func(fs *flag.FlagSet) { kvIssuerFlag(fs, &issuer) },
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("persons holds takes no argument"))
			}
			return a.personsHolds(ctx, issuer, res)
		},
	}
}

// personsSignedIn is the sign-in of the sessions commands, with the words of this service.
func (a *app) personsSignedIn(ctx context.Context, issuer string) (*sessionsCall, error) {
	call, err := a.sessionsSignedIn(ctx, issuer)
	if err != nil {
		return nil, err
	}
	call.words, call.failure, call.limit = "persons", personsFailure, maxHolds
	return call, nil
}

// personsFailure says in plain words what a refusal of `entry` means, as sessionsFailure does.
func personsFailure(status int, answer []byte) error {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(answer, &p)
	switch status {
	case http.StatusBadRequest:
		if p.Code == "failed_precondition" {
			return sessionsRefused("persons.self", "you cannot hold or release yourself")
		}
		return sessionsRefused("persons.invalid", "sluis refused the request: check --person and --reason")
	case http.StatusUnauthorized:
		return sessionsRefused("persons.token", "sluis refused the token: sign in again with sluis login")
	case http.StatusForbidden:
		return sessionsRefused("persons.denied",
			"not allowed: policy does not give you this; some rules need a fresh sluis login")
	case http.StatusNotFound:
		return errNoSuchPerson
	case http.StatusConflict:
		return errors.New("persons: the hold was changed while this ran")
	case http.StatusTooManyRequests:
		return errors.New("persons: too many requests: try again later")
	case http.StatusNotImplemented:
		return errors.New("persons: this sluis does not serve the command")
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return errors.New("persons: sluis cannot answer now")
	default:
		return fmt.Errorf("persons: sluis answered %d", status)
	}
}

// unsure adds what to do to an error that does not say whether the call was done.
func unsure(err error) error {
	if errors.Is(err, cli.ErrRefused) || errors.Is(err, cli.ErrUsage) || errors.Is(err, errNoSuchPerson) {
		return err
	}
	return fmt.Errorf("%w; run sluis persons holds to see whether the person is held", err)
}

func (a *app) personsHold(ctx context.Context, issuer, person, reason string, end bool, res *result) error {
	call, err := a.personsSignedIn(ctx, issuer)
	if err != nil {
		return err
	}
	var reply personsv2alpha1.HoldResponse
	if err := call.do(ctx, personsv2alpha1connect.PersonsServiceHoldProcedure,
		&personsv2alpha1.HoldRequest{Person: person, Reason: reason}, &reply); err != nil {
		return unsure(err)
	}
	out := &personsOut{Person: person, Held: true, AlreadyHeld: reply.GetAlreadyHeld(), RecordMissing: reply.GetRecordMissing()}
	res.Persons = out

	said := "the person is held"
	if out.AlreadyHeld {
		said = "the person was held already; the first reason stays"
	}
	// The sign-ins are ended whether or not the hold was recorded: shutting somebody out does not wait for the audit log.
	var endErr error
	if end {
		endErr = a.endAll(ctx, issuer, person, out)
		if endErr == nil {
			said += "\n" + endedText(out.SignInsEnded, out.ApplicationsEnded, out.AgentSessionsEnded)
		}
	}
	res.Text = said

	var missing string
	if out.RecordMissing {
		missing = "the person IS held, but the audit record of the hold is missing"
	}
	switch {
	case endErr != nil:
		if missing == "" {
			missing = "the person IS held"
		}
		return fmt.Errorf("persons: %s; their sign-ins were NOT all ended (run sluis sessions end --person %s --all): %w",
			missing, strconv.Quote(person), endErr)
	case missing != "":
		return errors.New("persons: " + missing)
	}
	return nil
}

// endAll ends every sign-in and agent session of the person with the call of `sluis sessions end --all`, again while the service says that
// some are left.
func (a *app) endAll(ctx context.Context, issuer, person string, out *personsOut) error {
	var err error
	for range endRounds {
		var ended result
		err = a.sessionsEnd(ctx, issuer, person, 0, 0, &ended)
		s := ended.Sessions
		if s == nil {
			return err
		}
		out.SignInsEnded += s.SignInsEnded
		out.ApplicationsEnded += s.ApplicationsEnded
		out.AgentSessionsEnded += s.AgentSessionsEnded
		out.Incomplete = s.Incomplete
		if !s.Incomplete {
			return err
		}
	}
	return err
}

func (a *app) personsRelease(ctx context.Context, issuer, person string, res *result) error {
	call, err := a.personsSignedIn(ctx, issuer)
	if err != nil {
		return err
	}
	var reply personsv2alpha1.ReleaseResponse
	if err := call.do(ctx, personsv2alpha1connect.PersonsServiceReleaseProcedure,
		&personsv2alpha1.ReleaseRequest{Person: person}, &reply); err != nil {
		return unsure(err)
	}
	res.Persons = &personsOut{Person: person, NotHeld: reply.GetNotHeld()}
	res.Text = "the person is released"
	if reply.GetNotHeld() {
		res.Text = "the person was not held"
	}
	return nil
}

func (a *app) personsHolds(ctx context.Context, issuer string, res *result) error {
	call, err := a.personsSignedIn(ctx, issuer)
	if err != nil {
		return err
	}
	var reply personsv2alpha1.ListHoldsResponse
	if err := call.do(ctx, personsv2alpha1connect.PersonsServiceListHoldsProcedure,
		&personsv2alpha1.ListHoldsRequest{}, &reply); err != nil {
		return err
	}
	out := &personsOut{More: reply.GetMore(), Unreadable: reply.GetUnreadable()}
	for _, h := range reply.GetHolds() {
		out.Holds = append(out.Holds, holdOut{
			Person: h.GetPerson(), HeldBy: h.GetHeldBy(), HeldAt: kvTime(h.GetHeldAt()), Reason: h.GetReason(),
		})
	}
	res.Persons, res.Text = out, holdsText(out)
	return nil
}

// holdsText is what a person reads. Accounts and reasons are written quoted: another person typed them, and they must not
// steer the terminal.
func holdsText(o *personsOut) string {
	var lines []string
	if len(o.Holds) == 0 && o.Unreadable == 0 && !o.More {
		lines = append(lines, "nobody is held")
	}
	for _, h := range o.Holds {
		by := make([]string, len(h.HeldBy))
		for i, x := range h.HeldBy {
			by[i] = strconv.Quote(x)
		}
		lines = append(lines, fmt.Sprintf("%s  held since %s by %s: %s",
			strconv.Quote(h.Person), h.HeldAt, strings.Join(by, ", "), strconv.Quote(h.Reason)))
	}
	if o.More {
		lines = append(lines, "there are more holds than are listed")
	}
	if o.Unreadable > 0 {
		lines = append(lines, fmt.Sprintf("%d holds cannot be read and are not listed; each still refuses its person", o.Unreadable))
	}
	return strings.Join(lines, "\n")
}
