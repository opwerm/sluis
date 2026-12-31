package main

// `sluis persons` (docs/reference/cli.md): an operator holds a person, releases one and lists who is held (ADR 0099). It
// calls PersonsService of `entry` at the issuer as `sluis sessions` calls SessionsService (sessions.go), with the caller's
// access token for the same audience. No error message holds a token, a reason or anything the other side wrote. With
// --local the caller is root on a node and there is no token (persons_local.go).
//
// `hold` ends every sign-in and agent session of the person after the hold is in place, unless --keep-sign-ins says
// otherwise, and says which of the two was done when only one was. Then it says which programs were told (persons_logouts.go).
// It is the same with and without --local. The passkeys of a person are in persons_passkeys.go.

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
	// endRounds bounds the calls of `hold` that end the sign-ins while the service says that not everything ended.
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
	// What `hold` or `remove-passkey` ended.
	SignInsEnded       uint32 `json:"sign_ins_ended,omitempty"`
	ApplicationsEnded  uint32 `json:"applications_ended,omitempty"`
	Incomplete         bool   `json:"incomplete,omitempty"`
	AgentSessionsEnded uint32 `json:"agent_sessions_ended,omitempty"`
	// The members of `logouts`, and of the two commands above after they ended sign-ins.
	programsOut
	// The member of `release`.
	NotHeld bool `json:"not_held,omitempty"`
	// The members of `holds`.
	Holds      []holdOut `json:"holds,omitempty"`
	More       bool      `json:"more,omitempty"`
	Unreadable uint32    `json:"unreadable,omitempty"`
	// The member of `passkeys`: a list also when the person has none.
	Passkeys []passkeyOut `json:"passkeys,omitzero"`
	// The member of `rewrap`, which names no person.
	Rewrap *personsRewrapOut `json:"rewrap,omitempty"`
	// The members of `remove-passkey`. Removed is true only when the passkey is gone.
	Passkey      string  `json:"passkey,omitempty"`
	Removed      bool    `json:"removed,omitempty"`
	PasskeysLeft *uint32 `json:"passkeys_left,omitempty"`
}

// holdOut is one held person.
type holdOut struct {
	Person string   `json:"person"`
	HeldBy []string `json:"held_by,omitempty"`
	// HeldByNode is the node whose root made the hold; then no operator did, and HeldBy is empty.
	HeldByNode string `json:"held_by_node,omitempty"`
	HeldAt     string `json:"held_at,omitempty"`
	Reason     string `json:"reason"`
}

func (a *app) personsHoldCommand() command {
	var issuer, person, reason string
	var keep bool
	var l localFlags
	return command{
		name: "persons hold",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			fs.StringVar(&reason, "reason", "", "why the person is held: up to 256 bytes, shown by sluis persons holds")
			fs.BoolVar(&keep, "keep-sign-ins", false, "only hold: end no sign-in and no agent session of the person")
			l.add(fs)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" || reason == "" {
				return cli.Usage(errors.New("persons hold takes --person <upstream>/<subject claim value> and --reason TEXT"))
			}
			way, err := a.personsWay(ctx, issuer, l)
			if err != nil {
				return err
			}
			return a.personsHold(ctx, way, person, reason, !keep, res)
		},
	}
}

func (a *app) personsReleaseCommand() command {
	var issuer, person string
	var l localFlags
	return command{
		name: "persons release",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			personFlag(fs, &person)
			l.add(fs)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 || person == "" {
				return cli.Usage(errors.New("persons release takes --person <upstream>/<subject claim value>"))
			}
			way, err := a.personsWay(ctx, issuer, l)
			if err != nil {
				return err
			}
			return personsRelease(ctx, way, person, res)
		},
	}
}

func (a *app) personsHoldsCommand() command {
	var issuer string
	var l localFlags
	return command{
		name: "persons holds",
		flags: func(fs *flag.FlagSet) {
			kvIssuerFlag(fs, &issuer)
			l.add(fs)
		},
		run: func(ctx context.Context, positional []string, res *result) error {
			if len(positional) != 0 {
				return cli.Usage(errors.New("persons holds takes no argument"))
			}
			way, err := a.personsWay(ctx, issuer, l)
			if err != nil {
				return err
			}
			return personsHolds(ctx, way, res)
		},
	}
}

// personsSignIn is an operator with a sign-in: PersonsService and SessionsService of `entry` at the issuer.
type personsSignIn struct {
	a      *app
	issuer string
	call   *sessionsCall
}

func (p *personsSignIn) hold(ctx context.Context, person, reason string) (*personsv2alpha1.HoldResponse, error) {
	var reply personsv2alpha1.HoldResponse
	err := p.call.do(ctx, personsv2alpha1connect.PersonsServiceHoldProcedure,
		&personsv2alpha1.HoldRequest{Person: person, Reason: reason}, &reply)
	return &reply, err
}

func (p *personsSignIn) release(ctx context.Context, person string) (*personsv2alpha1.ReleaseResponse, error) {
	var reply personsv2alpha1.ReleaseResponse
	err := p.call.do(ctx, personsv2alpha1connect.PersonsServiceReleaseProcedure,
		&personsv2alpha1.ReleaseRequest{Person: person}, &reply)
	return &reply, err
}

func (p *personsSignIn) holds(ctx context.Context) (*personsv2alpha1.ListHoldsResponse, error) {
	var reply personsv2alpha1.ListHoldsResponse
	err := p.call.do(ctx, personsv2alpha1connect.PersonsServiceListHoldsProcedure, &personsv2alpha1.ListHoldsRequest{}, &reply)
	return &reply, err
}

// end is the call of `sluis sessions end --all`.
func (p *personsSignIn) end(ctx context.Context, person string) (*sessionsOut, error) {
	var ended result
	err := p.a.sessionsEnd(ctx, p.issuer, person, 0, 0, &ended)
	return ended.Sessions, err
}

func (p *personsSignIn) endAgain(person string) string {
	return "run sluis sessions end --person " + strconv.Quote(person) + " --all"
}

func (p *personsSignIn) listCommand() string { return "sluis persons holds" }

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
func unsure(way personsWay, err error) error {
	if errors.Is(err, cli.ErrRefused) || errors.Is(err, cli.ErrUsage) || errors.Is(err, errNoSuchPerson) || errors.Is(err, errNoSessionSocket) {
		return err
	}
	return fmt.Errorf("%w; run %s to see whether the person is held", err, way.listCommand())
}

func (a *app) personsHold(ctx context.Context, way personsWay, person, reason string, end bool, res *result) error {
	reply, err := way.hold(ctx, person, reason)
	if err != nil {
		return unsure(way, err)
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
		endErr = endAll(ctx, way, person, out)
		if endErr == nil {
			var programs string
			programs, out.programsOut = a.told(ctx, way, person)
			said += "\n" + endedText(out.SignInsEnded, out.ApplicationsEnded, out.AgentSessionsEnded) + "\n" + programs
		}
	}
	res.Text = said

	var missing string
	if out.RecordMissing {
		missing = "the person IS held, but the audit record of the hold is missing"
		// The error is about the record. What was ended, and which programs know it, is still true.
		res.TextWithError = endErr == nil
	}
	switch {
	case endErr != nil:
		if missing == "" {
			missing = "the person IS held"
		}
		return fmt.Errorf("persons: %s; their sign-ins were NOT all ended (%s): %w", missing, way.endAgain(person), endErr)
	case missing != "":
		return errors.New("persons: " + missing)
	}
	return nil
}

// endAll ends every sign-in and agent session of the person, again while the service says that some are left.
func endAll(ctx context.Context, way personsWay, person string, out *personsOut) error {
	var err error
	for range endRounds {
		var s *sessionsOut
		s, err = way.end(ctx, person)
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

func personsRelease(ctx context.Context, way personsWay, person string, res *result) error {
	reply, err := way.release(ctx, person)
	if err != nil {
		return unsure(way, err)
	}
	res.Persons = &personsOut{Person: person, NotHeld: reply.GetNotHeld()}
	res.Text = "the person is released"
	if reply.GetNotHeld() {
		res.Text = "the person was not held"
	}
	return nil
}

func personsHolds(ctx context.Context, way personsWay, res *result) error {
	reply, err := way.holds(ctx)
	if err != nil {
		return err
	}
	out := &personsOut{More: reply.GetMore(), Unreadable: reply.GetUnreadable()}
	for _, h := range reply.GetHolds() {
		out.Holds = append(out.Holds, holdOut{
			Person: h.GetPerson(), HeldBy: h.GetHeldBy(), HeldByNode: h.GetHeldByNode(), HeldAt: kvTime(h.GetHeldAt()), Reason: h.GetReason(),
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
		if h.HeldByNode != "" {
			by = append(by, "root on node "+strconv.Quote(h.HeldByNode))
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
